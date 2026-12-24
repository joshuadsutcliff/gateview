use base64::Engine;
use chrono::Utc;
use pf_core::model::FirewallSnapshot;
use pf_core::parse_api::{parse_opnsense_api, parse_opnsense_api_hosts};
use pf_core::push_plan::PushOperation;
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

static STRICT_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
static INSECURE_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();

pub fn http_client(insecure_tls: bool) -> Result<&'static reqwest::Client, String> {
    let slot = if insecure_tls {
        &INSECURE_CLIENT
    } else {
        &STRICT_CLIENT
    };
    let res = slot.get_or_init(|| {
        reqwest::Client::builder()
            .danger_accept_invalid_certs(insecure_tls)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(12))
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(4)
            .build()
            .map_err(|e| format!("HTTP client error: {e}"))
    });
    res.as_ref().map_err(Clone::clone)
}

/// Confines key_file reads strictly inside ~/.config/gateview/ to prevent arbitrary local file reads.
pub fn load_key_file(path: &str) -> Result<(String, String), String> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| "HOME/USERPROFILE not set".to_string())?;
    let allowed_dir = PathBuf::from(&home).join(".config").join("gateview");
    load_key_file_in_dir(path, &allowed_dir)
}

/// Confines key_file reads strictly inside `allowed_dir`.
pub fn load_key_file_in_dir(path: &str, allowed_dir: &std::path::Path) -> Result<(String, String), String> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_default();
    let canonical_dir = std::fs::canonicalize(allowed_dir)
        .map_err(|_| format!("Key directory {} does not exist", allowed_dir.display()))?;
    let expanded = if let Some(rest) = path.strip_prefix("~/") {
        PathBuf::from(&home).join(rest)
    } else {
        PathBuf::from(path)
    };
    let canonical_target = std::fs::canonicalize(&expanded)
        .map_err(|e| format!("Key file not accessible: {e}"))?;
    if !canonical_target.starts_with(&canonical_dir) {
        return Err(format!(
            "Security block: key_file must reside inside {}",
            canonical_dir.display()
        ));
    }

    let text = std::fs::read_to_string(&canonical_target)
        .map_err(|e| format!("Failed reading key file: {e}"))?;
    let mut kv = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    let key = kv
        .remove("key")
        .ok_or_else(|| "Missing 'key=' in API key file".to_string())?;
    let secret = kv
        .remove("secret")
        .ok_or_else(|| "Missing 'secret=' in API key file".to_string())?;
    Ok((key, secret))
}

pub async fn fetch_opnsense_snapshot(
    base_url: &str,
    api_key: &str,
    api_secret: &str,
    insecure_tls: bool,
) -> Result<FirewallSnapshot, String> {
    let base = base_url.trim_end_matches('/');
    if !base.starts_with("https://") && !base.starts_with("http://") {
        return Err("URL must start with https:// or http://".to_string());
    }
    let auth_raw = format!("{api_key}:{api_secret}");
    let auth_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(auth_raw)
    );

    let client = http_client(insecure_tls)?;

    let rules_json = fetch_paginated(client, base, "/api/firewall/filter/searchRule", &auth_hdr, insecure_tls).await?;
    let aliases_json = fetch_paginated(client, base, "/api/firewall/alias/searchItem", &auth_hdr, insecure_tls)
        .await
        .unwrap_or_else(|_| serde_json::json!({"rows": []}));
    let stats_json = get_json(client, &format!("{base}/api/firewall/filter_util/ruleStats"), &auth_hdr, insecure_tls)
        .await
        .ok();
    let ifaces_json = get_json(client, &format!("{base}/api/interfaces/overview/export"), &auth_hdr, insecure_tls)
        .await
        .ok();
    let states_json = get_json(client, &format!("{base}/api/diagnostics/firewall/pf_states"), &auth_hdr, insecure_tls)
        .await
        .ok();

    // Best-effort DHCP leases and Unbound host overrides (degrades gracefully if API key lacks permission)
    let host_timeout = Some(Duration::from_secs(6));
    let dhcp_json = match get_json_with_timeout(
        client,
        &format!("{base}/api/dhcpv4/leases/searchLease?current=1&rowCount=500"),
        &auth_hdr,
        insecure_tls,
        host_timeout,
    )
    .await
    {
        Ok(v) => Some(v),
        Err(_) => get_json_with_timeout(
            client,
            &format!("{base}/api/kea/leases4/search?current=1&rowCount=500"),
            &auth_hdr,
            insecure_tls,
            host_timeout,
        )
        .await
        .ok(),
    };
    let unbound_json = get_json_with_timeout(
        client,
        &format!("{base}/api/unbound/settings/searchHostOverride?current=1&rowCount=500"),
        &auth_hdr,
        insecure_tls,
        host_timeout,
    )
    .await
    .ok();

    let host_label = base
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string();
    let captured_at = Utc::now().to_rfc3339();

    let mut snap = parse_opnsense_api(
        &host_label,
        &captured_at,
        &rules_json,
        &aliases_json,
        stats_json.as_ref(),
        ifaces_json.as_ref(),
        states_json.as_ref(),
    );
    snap.hosts = parse_opnsense_api_hosts(dhcp_json.as_ref(), unbound_json.as_ref());
    Ok(snap)
}

async fn fetch_paginated(
    client: &reqwest::Client,
    base: &str,
    endpoint: &str,
    auth_hdr: &str,
    insecure_tls: bool,
) -> Result<Value, String> {
    let page_size = 500usize;
    let mut current = 1usize;
    let mut all_rows: Vec<Value> = Vec::new();
    let mut total = 0usize;

    for _ in 0..20 {
        let url = format!("{base}{endpoint}?current={current}&rowCount={page_size}");
        let page = get_json(client, &url, auth_hdr, insecure_tls).await?;
        total = page
            .get("total")
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as usize;
        let rows = page
            .get("rows")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default();
        let got = rows.len();
        all_rows.extend(rows);
        if got == 0 || all_rows.len() >= total {
            break;
        }
        current += 1;
    }

    Ok(serde_json::json!({
        "total": total.max(all_rows.len()),
        "rows": all_rows
    }))
}

fn format_request_error(url: &str, err: &reqwest::Error, insecure_tls: bool) -> String {
    let mut chain = Vec::new();
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(src) = cur {
        chain.push(src.to_string());
        cur = src.source();
    }
    let detail = if chain.is_empty() {
        err.to_string()
    } else {
        chain.join(": ")
    };
    let lower = detail.to_lowercase();

    let is_tls_cert = lower.contains("certificate")
        || lower.contains("unknownissuer")
        || lower.contains("notvalidforname")
        || lower.contains("invalid peer")
        || lower.contains("tls")
        || lower.contains("handshake");

    if is_tls_cert && !insecure_tls {
        return format!(
            "TLS certificate check failed for {url} ({detail}). Enable the self-signed/insecure TLS option if OPNsense uses a self-signed certificate or you are connecting by IP address."
        );
    }
    if err.is_timeout() {
        return format!(
            "Connection to {url} timed out ({detail}). Verify the OPNsense IP/port and that your VLAN or VPN firewall rules allow traffic to the WebGUI port."
        );
    }
    if lower.contains("connection refused") || lower.contains("network is unreachable") {
        return format!(
            "Could not connect to {url} ({detail}). Verify the OPNsense IP, WebGUI port, and Listen Interfaces settings."
        );
    }
    format!("Request to {url} failed: {detail}")
}

async fn get_json(
    client: &reqwest::Client,
    url: &str,
    auth_hdr: &str,
    insecure_tls: bool,
) -> Result<Value, String> {
    get_json_with_timeout(client, url, auth_hdr, insecure_tls, None).await
}

async fn get_json_with_timeout(
    client: &reqwest::Client,
    url: &str,
    auth_hdr: &str,
    insecure_tls: bool,
    timeout: Option<Duration>,
) -> Result<Value, String> {
    let mut req = client.get(url).header("Authorization", auth_hdr);
    if let Some(t) = timeout {
        req = req.timeout(t);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format_request_error(url, &e, insecure_tls))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {} from {url}", resp.status()));
    }
    resp.json::<Value>()
        .await
        .map_err(|e| format!("JSON decode failed for {url}: {e}"))
}

pub async fn fetch_live_filter_logs(
    base_url: &str,
    api_key: &str,
    api_secret: &str,
    insecure_tls: bool,
) -> Result<Vec<Value>, String> {
    let base = base_url.trim_end_matches('/');
    let auth_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{api_key}:{api_secret}"))
    );
    let client = http_client(insecure_tls)?;

    let val = get_json_with_timeout(
        client,
        &format!("{base}/api/diagnostics/firewall/log?limit=120"),
        &auth_hdr,
        insecure_tls,
        Some(Duration::from_secs(10)),
    )
    .await?;
    Ok(val.as_array().cloned().unwrap_or_default())
}

pub async fn push_geoip_alias_to_opnsense(
    base_url: &str,
    api_key: &str,
    api_secret: &str,
    insecure_tls: bool,
    countries: &[String],
) -> Result<Value, String> {
    let base = base_url.trim_end_matches('/');
    let auth_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{api_key}:{api_secret}"))
    );
    let client = http_client(insecure_tls)?;

    let content = countries.join("\n");
    let alias_body = serde_json::json!({
        "alias": {
            "enabled": "1",
            "name": "Gateview_GeoIP_Block",
            "type": "geoip",
            "content": content,
            "description": "Managed by Gateview Geo-IP Country Blocker"
        }
    });

    // Check if alias already exists
    let existing = get_json(client, &format!("{base}/api/firewall/alias/getAliasUUID/Gateview_GeoIP_Block"), &auth_hdr, insecure_tls)
        .await
        .ok()
        .and_then(|v| v.get("uuid").and_then(|u| u.as_str()).map(|s| s.to_string()))
        .filter(|s| !s.is_empty());

    let url = if let Some(uuid) = existing {
        format!("{base}/api/firewall/alias/setItem/{uuid}")
    } else {
        format!("{base}/api/firewall/alias/addItem")
    };

    let resp = client
        .post(&url)
        .header("Authorization", &auth_hdr)
        .json(&alias_body)
        .send()
        .await
        .map_err(|e| format_request_error(&url, &e, insecure_tls))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {status} from {url}: {body}"));
    }
    let res_json: Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({"result": "ok"}));

    // Reconfigure aliases
    let reconf_url = format!("{base}/api/firewall/alias/reconfigure");
    let reconf_resp = client
        .post(&reconf_url)
        .header("Authorization", &auth_hdr)
        .json(&serde_json::json!({}))
        .send()
        .await
        .map_err(|e| format_request_error(&reconf_url, &e, insecure_tls))?;
    if !reconf_resp.status().is_success() {
        let status = reconf_resp.status();
        let body = reconf_resp.text().await.unwrap_or_default();
        return Err(format!("Alias saved but reconfigure failed (HTTP {status} from {reconf_url}): {body}"));
    }

    Ok(res_json)
}

pub async fn fetch_geoip_alias_countries(
    base_url: &str,
    api_key: &str,
    api_secret: &str,
    insecure_tls: bool,
) -> Option<Vec<String>> {
    let base = base_url.trim_end_matches('/');
    let auth_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{api_key}:{api_secret}"))
    );
    let client = http_client(insecure_tls).ok()?;
    let timeout = Some(Duration::from_secs(8));
    let uuid = get_json_with_timeout(
        client,
        &format!("{base}/api/firewall/alias/getAliasUUID/Gateview_GeoIP_Block"),
        &auth_hdr,
        insecure_tls,
        timeout,
    )
    .await
    .ok()
    .and_then(|v| v.get("uuid").and_then(|u| u.as_str()).map(|s| s.to_string()))
    .filter(|s| !s.is_empty())?;

    let item = get_json_with_timeout(
        client,
        &format!("{base}/api/firewall/alias/getItem/{uuid}"),
        &auth_hdr,
        insecure_tls,
        timeout,
    )
    .await
    .ok()?;
    let content = item
        .get("alias")
        .and_then(|a| a.get("content"))
        .and_then(|c| c.as_object())?;
    let mut selected: Vec<String> = content
        .iter()
        .filter_map(|(k, v)| {
            let is_sel = v
                .get("selected")
                .and_then(|s| s.as_i64().or_else(|| s.as_str().and_then(|x| x.parse().ok())))
                .unwrap_or(0)
                == 1;
            if is_sel && k.len() == 2 {
                Some(k.to_uppercase())
            } else {
                None
            }
        })
        .collect();
    selected.sort();
    Some(selected)
}

pub async fn push_geoip_wan_block_rule_to_opnsense(
    base_url: &str,
    api_key: &str,
    api_secret: &str,
    insecure_tls: bool,
) -> Result<Value, String> {
    let base = base_url.trim_end_matches('/');
    let auth_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{api_key}:{api_secret}"))
    );
    let client = http_client(insecure_tls)?;

    let rule_desc = "Gateview: Block staged Geo-IP countries on WAN";
    let rule_body = serde_json::json!({
        "rule": {
            "enabled": "1",
            "action": "block",
            "quick": "1",
            "interface": "wan",
            "direction": "in",
            "source_net": "Gateview_GeoIP_Block",
            "destination_net": "any",
            "log": "1",
            "description": rule_desc
        }
    });

    // Check if our managed WAN block rule already exists
    let existing_uuid = fetch_paginated(
        client,
        base,
        "/api/firewall/filter/searchRule",
        &auth_hdr,
        insecure_tls,
    )
    .await
    .ok()
    .and_then(|v| {
        v.get("rows").and_then(|r| r.as_array()).and_then(|rows| {
            rows.iter().find_map(|row| {
                let desc = row.get("description").and_then(|d| d.as_str()).unwrap_or("");
                let src = row.get("source_net").and_then(|s| s.as_str()).unwrap_or("");
                if desc == rule_desc || src == "Gateview_GeoIP_Block" {
                    row.get("uuid").and_then(|u| u.as_str()).map(|s| s.to_string())
                } else {
                    None
                }
            })
        })
    })
    .filter(|s| !s.is_empty());

    let url = if let Some(uuid) = existing_uuid {
        format!("{base}/api/firewall/filter/setRule/{uuid}")
    } else {
        format!("{base}/api/firewall/filter/addRule")
    };

    let resp = client
        .post(&url)
        .header("Authorization", &auth_hdr)
        .json(&rule_body)
        .send()
        .await
        .map_err(|e| format_request_error(&url, &e, insecure_tls))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {status} from {url}: {body}"));
    }
    let res_json: Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({"result": "ok"}));

    let apply_url = format!("{base}/api/firewall/filter/apply");
    let apply_resp = client
        .post(&apply_url)
        .header("Authorization", &auth_hdr)
        .json(&serde_json::json!({}))
        .send()
        .await
        .map_err(|e| format_request_error(&apply_url, &e, insecure_tls))?;
    if !apply_resp.status().is_success() {
        let status = apply_resp.status();
        let body = apply_resp.text().await.unwrap_or_default();
        return Err(format!("Rule saved but filter apply failed (HTTP {status} from {apply_url}): {body}"));
    }

    Ok(res_json)
}

// ---- Staged OPNsense MVC Filter Push & 60s Dead-Man's-Switch Rollback ----

#[derive(Debug, Clone, Serialize)]
pub struct OpnsenseFilterOpOutcome {
    pub op: String,
    pub target_uuid: Option<String>,
    pub summary: String,
    pub result: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpnsensePushApplyOutcome {
    pub completed_ops: Vec<OpnsenseFilterOpOutcome>,
    pub rollback_revision: Option<String>,
    pub rollback_supported: bool,
    pub savepoint_used: bool,
    pub apply_status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpnsenseBatchFailure {
    pub error: String,
    pub failed_op: String,
    pub completed_ops: Vec<OpnsenseFilterOpOutcome>,
    pub apply_called: bool,
    pub reverted_via_savepoint: bool,
    pub compensated_created_uuids: Vec<String>,
    pub cleanup_warnings: Vec<String>,
    pub outcome_unknown: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpnsenseProbeOutcome {
    pub reachable: bool,
    pub latency_ms: u64,
    pub status_code: Option<u16>,
    pub detail: String,
}

fn build_auth_header(api_key: &str, api_secret: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{api_key}:{api_secret}"))
    )
}

/// Validate an OPNsense rollback/savepoint revision token before interpolating into a URL path.
/// Blocks path traversal (`..`, `/`), query/fragment injection (`?`, `#`, `%`), and whitespace.
pub fn validate_revision_token(rev: &str) -> Result<&str, String> {
    let trimmed = rev.trim();
    if trimmed.is_empty() {
        return Err("Missing rollback_revision".to_string());
    }
    if trimmed.len() > 128 {
        return Err("Invalid rollback_revision: exceeds 128 characters".to_string());
    }
    if trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(
            "Invalid rollback_revision: only ASCII letters, digits, '.', '_', or '-' are permitted"
                .to_string(),
        );
    }
    Ok(trimmed)
}

/// Reject target URLs containing embedded userinfo (`https://user:pass@host`) so credentials
/// can never leak into logs or `push_audit_log.target_url`.
pub fn validate_target_url(base_url: &str) -> Result<&str, String> {
    let base = base_url.trim().trim_end_matches('/');
    let rest = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"))
        .ok_or_else(|| "Target URL must start with https:// or http://".to_string())?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("Target URL must include a host".to_string());
    }
    if authority.contains('@') {
        return Err(
            "Target URL must not contain embedded userinfo credentials (user:pass@host)".to_string(),
        );
    }
    Ok(base)
}

/// Extract a string or integer revision value from OPNsense JSON responses
/// (`rollback_revision` or `revision`), enforcing safe revision token characters.
fn extract_revision(val: &Value) -> Option<String> {
    for key in ["rollback_revision", "revision"] {
        if let Some(v) = val.get(key) {
            if let Some(s) = v.as_str().and_then(|s| validate_revision_token(s).ok()) {
                return Some(s.to_string());
            }
            if let Some(n) = v.as_i64() {
                return Some(n.to_string());
            }
            if let Some(n) = v.as_u64() {
                return Some(n.to_string());
            }
        }
    }
    None
}

/// Check OPNsense `ApiMutableModelControllerBase` logical failure payloads returned with HTTP 200 OK.
fn check_opnsense_logical_error(endpoint: &str, val: &Value) -> Result<(), String> {
    let result_str = val
        .get("result")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let status_str = val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if matches!(result_str.as_str(), "failed" | "error" | "not found")
        || matches!(status_str.as_str(), "failed" | "error" | "not found")
    {
        let validations = val
            .get("validations")
            .filter(|v| !v.is_null())
            .map(|v| format!(" validations={v}"))
            .unwrap_or_default();
        let msg = val
            .get("message")
            .and_then(Value::as_str)
            .map(|m| format!(" ({m})"))
            .unwrap_or_default();
        let label = if !result_str.is_empty() {
            result_str
        } else {
            status_str
        };
        return Err(format!(
            "OPNsense rejected {endpoint} with '{label}'{msg}{validations}"
        ));
    }
    if let Some(validations) = val.get("validations").and_then(Value::as_object)
        && !validations.is_empty()
    {
        return Err(format!(
            "OPNsense validation error on {endpoint}: {}",
            Value::Object(validations.clone())
        ));
    }
    Ok(())
}

async fn post_opnsense_json(
    client: &reqwest::Client,
    url: &str,
    auth_hdr: &str,
    body: &Value,
    insecure_tls: bool,
    timeout: Option<Duration>,
) -> Result<(u16, Value), String> {
    let mut req = client
        .post(url)
        .header("Authorization", auth_hdr)
        .json(body);
    if let Some(t) = timeout {
        req = req.timeout(t);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format_request_error(url, &e, insecure_tls))?;
    let status = resp.status();
    let code = status.as_u16();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        let snippet: String = text.chars().take(240).collect();
        return Err(format!("HTTP {status} from {url}: {snippet}"));
    }
    let text = resp
        .text()
        .await
        .map_err(|e| format_request_error(url, &e, insecure_tls))?;
    let parsed: Value = if text.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(&text)
            .map_err(|e| format!("Invalid JSON response from {url}: {e}"))?
    };
    Ok((code, parsed))
}

/// Optional OPNsense `<= 26.1` pre-mutation savepoint. Returns `Ok(None)` when the endpoint
/// returns HTTP 404/405 (e.g. OPNsense 26.7+ or servers using direct `apply` -> `rollback_revision`).
pub async fn create_filter_savepoint(
    client: &reqwest::Client,
    base: &str,
    auth_hdr: &str,
    insecure_tls: bool,
) -> Result<Option<String>, String> {
    let url = format!("{base}/api/firewall/filter/savepoint");
    let resp = client
        .post(&url)
        .header("Authorization", auth_hdr)
        .json(&serde_json::json!({}))
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|e| format_request_error(&url, &e, insecure_tls))?;
    let status = resp.status();
    if status.as_u16() == 404 || status.as_u16() == 405 {
        return Ok(None);
    }
    if !status.is_success() {
        let snippet = resp.text().await.unwrap_or_default();
        let short: String = snippet.chars().take(200).collect();
        return Err(format!(
            "OPNsense savepoint failed with HTTP {status}: {short}"
        ));
    }
    let val: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid JSON from OPNsense savepoint: {e}"))?;
    check_opnsense_logical_error("savepoint", &val)?;
    let rev = extract_revision(&val).ok_or_else(|| {
        "OPNsense savepoint returned HTTP 200 without a valid revision token".to_string()
    })?;
    Ok(Some(rev))
}

/// Best-effort revert to an OPNsense savepoint revision after a mid-batch failure before apply.
pub async fn revert_filter_savepoint(
    client: &reqwest::Client,
    base: &str,
    auth_hdr: &str,
    revision: &str,
    insecure_tls: bool,
) -> Result<(), String> {
    let rev = validate_revision_token(revision)?;
    let url = format!("{base}/api/firewall/filter/revert/{rev}");
    let (_, val) = post_opnsense_json(
        client,
        &url,
        auth_hdr,
        &serde_json::json!({}),
        insecure_tls,
        Some(Duration::from_secs(8)),
    )
    .await?;
    check_opnsense_logical_error("revert", &val)?;
    Ok(())
}

/// Fetch live MVC rule UUIDs from OPNsense before mutating so missing/drifted UUIDs fail fast.
async fn fetch_live_filter_uuids(
    client: &reqwest::Client,
    base: &str,
    auth_hdr: &str,
    insecure_tls: bool,
) -> Result<HashSet<String>, String> {
    let rules_json =
        fetch_paginated(client, base, "/api/firewall/filter/searchRule", auth_hdr, insecure_tls)
            .await?;
    let mut set = HashSet::new();
    if let Some(rows) = rules_json.get("rows").and_then(Value::as_array) {
        for row in rows {
            if let Some(uuid) = row.get("uuid").and_then(Value::as_str) {
                let trimmed = uuid.trim();
                if !trimmed.is_empty() {
                    set.insert(trimmed.to_ascii_lowercase());
                }
            }
        }
    }
    Ok(set)
}

/// Execute a staged OPNsense MVC filter push plan sequentially and apply with rollback revision.
///
/// Safety guarantees:
/// - Verifies every targeted existing UUID exists on live OPNsense before mutating.
/// - Checks both HTTP status AND OPNsense JSON `result == "failed"` / `validations`.
/// - On mid-batch failure, NEVER calls `/apply`; reverts via `savepoint` if supported or
///   compensates newly created rules via `delRule/{uuid}`.
/// - Supports both `savepoint` -> `apply/{rev}` (OPNsense <= 26.1) and direct
///   `apply` returning `rollback_revision`.
#[allow(dead_code)]
pub async fn execute_filter_push_batch(
    base_url: &str,
    api_key: &str,
    api_secret: &str,
    insecure_tls: bool,
    operations: &[PushOperation],
) -> Result<OpnsensePushApplyOutcome, Box<OpnsenseBatchFailure>> {
    execute_filter_push_batch_with_apply_timeout(
        base_url,
        api_key,
        api_secret,
        insecure_tls,
        operations,
        Duration::from_secs(15),
    )
    .await
}

pub async fn execute_filter_push_batch_with_apply_timeout(
    base_url: &str,
    api_key: &str,
    api_secret: &str,
    insecure_tls: bool,
    operations: &[PushOperation],
    apply_timeout: Duration,
) -> Result<OpnsensePushApplyOutcome, Box<OpnsenseBatchFailure>> {
    let base = validate_target_url(base_url).map_err(|e| {
        Box::new(OpnsenseBatchFailure {
            error: e,
            failed_op: "preflight".to_string(),
            completed_ops: vec![],
            apply_called: false,
            reverted_via_savepoint: false,
            compensated_created_uuids: vec![],
            cleanup_warnings: vec![],
            outcome_unknown: false,
        })
    })?;
    if operations.is_empty() {
        return Err(Box::new(OpnsenseBatchFailure {
            error: "No actionable OPNsense MVC filter operations in push plan.".to_string(),
            failed_op: "preflight".to_string(),
            completed_ops: vec![],
            apply_called: false,
            reverted_via_savepoint: false,
            compensated_created_uuids: vec![],
            cleanup_warnings: vec![],
            outcome_unknown: false,
        }));
    }

    let auth_hdr = build_auth_header(api_key, api_secret);
    let client = http_client(insecure_tls).map_err(|e| {
        Box::new(OpnsenseBatchFailure {
            error: e,
            failed_op: "client_init".to_string(),
            completed_ops: vec![],
            apply_called: false,
            reverted_via_savepoint: false,
            compensated_created_uuids: vec![],
            cleanup_warnings: vec![],
            outcome_unknown: false,
        })
    })?;

    // 1. If any operation targets an existing UUID, verify live existence before mutating anything.
    let existing_targets: Vec<&str> = operations
        .iter()
        .filter_map(|op| match op {
            PushOperation::UpdateRule { uuid, .. }
            | PushOperation::ToggleRule { uuid, .. }
            | PushOperation::DeleteRule { uuid, .. } => Some(uuid.as_str()),
            PushOperation::AddRule { .. } => None,
        })
        .collect();
    if !existing_targets.is_empty() {
        match fetch_live_filter_uuids(client, base, &auth_hdr, insecure_tls).await {
            Ok(live_uuids) => {
                let missing: Vec<&str> = existing_targets
                    .iter()
                    .copied()
                    .filter(|u| !live_uuids.contains(&u.to_ascii_lowercase()))
                    .collect();
                if !missing.is_empty() {
                    return Err(Box::new(OpnsenseBatchFailure {
                        error: format!(
                            "Pre-flight drift check failed: rule UUID(s) not found on live OPNsense firewall: {}. Re-sync the target before pushing.",
                            missing.join(", ")
                        ),
                        failed_op: "preflight_uuid_check".to_string(),
                        completed_ops: vec![],
                        apply_called: false,
                        reverted_via_savepoint: false,
                        compensated_created_uuids: vec![],
                        cleanup_warnings: vec![],
                        outcome_unknown: false,
                    }));
                }
            }
            Err(e) => {
                return Err(Box::new(OpnsenseBatchFailure {
                    error: format!("Pre-flight live rule check failed: {e}"),
                    failed_op: "preflight_uuid_check".to_string(),
                    completed_ops: vec![],
                    apply_called: false,
                    reverted_via_savepoint: false,
                    compensated_created_uuids: vec![],
                    cleanup_warnings: vec![],
                    outcome_unknown: false,
                }));
            }
        }
    }

    // 2. Attempt pre-mutation savepoint (skipped ONLY on HTTP 404/405).
    // Any transport/auth/5xx/JSON/logical failure aborts before mutating the firewall.
    let savepoint_rev = match create_filter_savepoint(client, base, &auth_hdr, insecure_tls).await {
        Ok(rev) => rev,
        Err(e) => {
            return Err(Box::new(OpnsenseBatchFailure {
                error: format!("Pre-mutation savepoint failed (no rules modified): {e}"),
                failed_op: "savepoint".to_string(),
                completed_ops: vec![],
                apply_called: false,
                reverted_via_savepoint: false,
                compensated_created_uuids: vec![],
                cleanup_warnings: vec![],
                outcome_unknown: false,
            }));
        }
    };

    // 3. Execute operations sequentially; on any error, abort BEFORE apply and clean up.
    let mut completed_ops: Vec<OpnsenseFilterOpOutcome> = Vec::new();
    let mut created_uuids: Vec<String> = Vec::new();

    for op in operations {
        let step_res: Result<OpnsenseFilterOpOutcome, (String, String)> = match op {
            PushOperation::AddRule {
                payload, summary, ..
            } => {
                let url = format!("{base}/api/firewall/filter/addRule");
                match post_opnsense_json(client, &url, &auth_hdr, payload, insecure_tls, None).await
                {
                    Ok((_, val)) => match check_opnsense_logical_error("addRule", &val) {
                        Ok(()) => {
                            let new_uuid = val
                                .get("uuid")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(String::from);
                            if let Some(ref u) = new_uuid {
                                created_uuids.push(u.clone());
                            }
                            let res_txt = val
                                .get("result")
                                .and_then(Value::as_str)
                                .unwrap_or("saved")
                                .to_string();
                            Ok(OpnsenseFilterOpOutcome {
                                op: "add_rule".to_string(),
                                target_uuid: new_uuid,
                                summary: summary.clone(),
                                result: res_txt,
                            })
                        }
                        Err(e) => Err(("add_rule".to_string(), e)),
                    },
                    Err(e) => Err(("add_rule".to_string(), e)),
                }
            }
            PushOperation::UpdateRule {
                uuid,
                payload,
                summary,
                ..
            } => {
                let url = format!("{base}/api/firewall/filter/setRule/{uuid}");
                match post_opnsense_json(client, &url, &auth_hdr, payload, insecure_tls, None).await
                {
                    Ok((_, val)) => match check_opnsense_logical_error("setRule", &val) {
                        Ok(()) => {
                            let res_txt = val
                                .get("result")
                                .and_then(Value::as_str)
                                .unwrap_or("saved")
                                .to_string();
                            Ok(OpnsenseFilterOpOutcome {
                                op: "update_rule".to_string(),
                                target_uuid: Some(uuid.clone()),
                                summary: summary.clone(),
                                result: res_txt,
                            })
                        }
                        Err(e) => Err((format!("update_rule:{uuid}"), e)),
                    },
                    Err(e) => Err((format!("update_rule:{uuid}"), e)),
                }
            }
            PushOperation::ToggleRule {
                uuid,
                enabled,
                summary,
                ..
            } => {
                let flag = if *enabled { "1" } else { "0" };
                let url = format!("{base}/api/firewall/filter/toggleRule/{uuid}/{flag}");
                match post_opnsense_json(
                    client,
                    &url,
                    &auth_hdr,
                    &serde_json::json!({}),
                    insecure_tls,
                    None,
                )
                .await
                {
                    Ok((_, val)) => match check_opnsense_logical_error("toggleRule", &val) {
                        Ok(()) => {
                            let res_txt = val
                                .get("result")
                                .and_then(Value::as_str)
                                .unwrap_or(if *enabled { "enabled" } else { "disabled" })
                                .to_string();
                            Ok(OpnsenseFilterOpOutcome {
                                op: "toggle_rule".to_string(),
                                target_uuid: Some(uuid.clone()),
                                summary: summary.clone(),
                                result: res_txt,
                            })
                        }
                        Err(e) => Err((format!("toggle_rule:{uuid}"), e)),
                    },
                    Err(e) => Err((format!("toggle_rule:{uuid}"), e)),
                }
            }
            PushOperation::DeleteRule { uuid, summary, .. } => {
                let url = format!("{base}/api/firewall/filter/delRule/{uuid}");
                match post_opnsense_json(
                    client,
                    &url,
                    &auth_hdr,
                    &serde_json::json!({}),
                    insecure_tls,
                    None,
                )
                .await
                {
                    Ok((_, val)) => match check_opnsense_logical_error("delRule", &val) {
                        Ok(()) => {
                            let res_txt = val
                                .get("result")
                                .and_then(Value::as_str)
                                .unwrap_or("deleted")
                                .to_string();
                            Ok(OpnsenseFilterOpOutcome {
                                op: "delete_rule".to_string(),
                                target_uuid: Some(uuid.clone()),
                                summary: summary.clone(),
                                result: res_txt,
                            })
                        }
                        Err(e) => Err((format!("delete_rule:{uuid}"), e)),
                    },
                    Err(e) => Err((format!("delete_rule:{uuid}"), e)),
                }
            }
        };

        match step_res {
            Ok(outcome) => completed_ops.push(outcome),
            Err((failed_op, error)) => {
                // Mid-batch failure: DO NOT call apply! Attempt clean rollback/compensation.
                let mut reverted_via_savepoint = false;
                let mut compensated_created_uuids = Vec::new();
                let mut cleanup_warnings = Vec::new();

                if let Some(ref rev) = savepoint_rev {
                    match revert_filter_savepoint(client, base, &auth_hdr, rev, insecure_tls).await
                    {
                        Ok(()) => {
                            reverted_via_savepoint = true;
                        }
                        Err(rev_err) => {
                            cleanup_warnings.push(format!(
                                "Savepoint revert ({rev}) failed: {rev_err}"
                            ));
                        }
                    }
                }

                if !reverted_via_savepoint {
                    // Compensate any newly created rules from this batch
                    for created in created_uuids.iter().rev() {
                        let del_url = format!("{base}/api/firewall/filter/delRule/{created}");
                        match post_opnsense_json(
                            client,
                            &del_url,
                            &auth_hdr,
                            &serde_json::json!({}),
                            insecure_tls,
                            Some(Duration::from_secs(6)),
                        )
                        .await
                        {
                            Ok((_, v)) if check_opnsense_logical_error("delRule", &v).is_ok() => {
                                compensated_created_uuids.push(created.clone());
                            }
                            Ok(_) | Err(_) => {
                                cleanup_warnings.push(format!(
                                    "Could not remove newly created rule {created} during rollback cleanup."
                                ));
                            }
                        }
                    }
                    if completed_ops
                        .iter()
                        .any(|c| c.op != "add_rule")
                    {
                        cleanup_warnings.push(
                            "Earlier update/toggle/delete operations remain staged in OPNsense config (not applied to pf) because no savepoint was available. Inspect Firewall -> Rules in OPNsense before clicking Apply."
                                .to_string(),
                        );
                    }
                }

                return Err(Box::new(OpnsenseBatchFailure {
                    error,
                    failed_op,
                    completed_ops,
                    apply_called: false,
                    reverted_via_savepoint,
                    compensated_created_uuids,
                    cleanup_warnings,
                    outcome_unknown: false,
                }));
            }
        }
    }

    // 4. All mutations succeeded -> call apply (with savepoint revision if present)
    let apply_url = if let Some(ref rev) = savepoint_rev {
        let safe_rev = validate_revision_token(rev).map_err(|e| {
            Box::new(OpnsenseBatchFailure {
                error: e,
                failed_op: "apply".to_string(),
                completed_ops: completed_ops.clone(),
                apply_called: false,
                reverted_via_savepoint: false,
                compensated_created_uuids: vec![],
                cleanup_warnings: vec![],
                outcome_unknown: false,
            })
        })?;
        format!("{base}/api/firewall/filter/apply/{safe_rev}")
    } else {
        format!("{base}/api/firewall/filter/apply")
    };
    let (_, apply_val) = match post_opnsense_json(
        client,
        &apply_url,
        &auth_hdr,
        &serde_json::json!({}),
        insecure_tls,
        Some(apply_timeout),
    )
    .await
    .and_then(|(code, val)| {
        // Reject empty, null, or field-less HTTP 200 bodies on /apply (e.g. proxy truncation)
        // as outcome_unknown instead of misclassifying them as direct-apply confirmation.
        let has_non_empty_str = |key: &str| {
            val.get(key)
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        };
        let has_apply_signal = has_non_empty_str("status")
            || has_non_empty_str("result")
            || extract_revision(&val).is_some();
        if !has_apply_signal {
            Err(format!(
                "Empty or unrecognized JSON response from {apply_url} (missing non-empty status/result/revision)"
            ))
        } else {
            Ok((code, val))
        }
    }) {
        Ok(v) => v,
        Err(e) => {
            let mut cleanup_warnings = vec![
                "Apply request failed or timed out; remote outcome is UNKNOWN (firewall may or may not have applied staged changes). Inspect OPNsense and verify connectivity before retrying."
                    .to_string(),
            ];
            if let Some(ref rev) = savepoint_rev {
                cleanup_warnings.push(format!(
                    "Savepoint revision '{rev}' was created prior to staging; verify whether OPNsense reverted automatically."
                ));
            }
            return Err(Box::new(OpnsenseBatchFailure {
                error: format!("Mutations staged but filter/apply outcome unknown: {e}"),
                failed_op: "apply".to_string(),
                completed_ops,
                apply_called: true,
                reverted_via_savepoint: false,
                compensated_created_uuids: vec![],
                cleanup_warnings,
                outcome_unknown: true,
            }));
        }
    };

    if let Err(e) = check_opnsense_logical_error("apply", &apply_val) {
        let mut reverted_via_savepoint = false;
        let mut cleanup_warnings = Vec::new();
        if let Some(ref rev) = savepoint_rev {
            match revert_filter_savepoint(client, base, &auth_hdr, rev, insecure_tls).await {
                Ok(()) => reverted_via_savepoint = true,
                Err(re) => cleanup_warnings.push(format!(
                    "filter/apply was rejected and savepoint revert '{rev}' failed ({re}); inspect Firewall -> Rules in OPNsense."
                )),
            }
        } else {
            cleanup_warnings.push(
                "filter/apply was rejected and staged mutations remain unapplied in OPNsense config; inspect Firewall -> Rules before applying."
                    .to_string(),
            );
        }
        return Err(Box::new(OpnsenseBatchFailure {
            error: e,
            failed_op: "apply".to_string(),
            completed_ops,
            apply_called: true,
            reverted_via_savepoint,
            compensated_created_uuids: vec![],
            cleanup_warnings,
            outcome_unknown: !reverted_via_savepoint,
        }));
    }

    let rollback_revision = extract_revision(&apply_val).or_else(|| savepoint_rev.clone());
    let rollback_supported = rollback_revision.is_some();
    let apply_status = apply_val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("OK")
        .trim()
        .to_string();

    Ok(OpnsensePushApplyOutcome {
        completed_ops,
        rollback_revision,
        rollback_supported,
        savepoint_used: savepoint_rev.is_some(),
        apply_status,
    })
}

/// Cancel the 60-second OPNsense auto-rollback window after connectivity is verified.
pub async fn cancel_filter_rollback(
    base_url: &str,
    api_key: &str,
    api_secret: &str,
    insecure_tls: bool,
    rollback_revision: &str,
) -> Result<Value, String> {
    let base = validate_target_url(base_url)?;
    let rev = validate_revision_token(rollback_revision)?;
    let auth_hdr = build_auth_header(api_key, api_secret);
    let client = http_client(insecure_tls)?;
    let url = format!("{base}/api/firewall/filter/cancelRollback/{rev}");
    let (_, val) = post_opnsense_json(
        client,
        &url,
        &auth_hdr,
        &serde_json::json!({}),
        insecure_tls,
        Some(Duration::from_secs(6)),
    )
    .await?;
    check_opnsense_logical_error("cancelRollback", &val)?;
    Ok(val)
}

/// Lightweight connectivity probe during the 60-second rollback countdown window.
/// Uses a dedicated 4-second timeout so UI heartbeats stay responsive.
pub async fn probe_opnsense_connectivity(
    base_url: &str,
    api_key: &str,
    api_secret: &str,
    insecure_tls: bool,
) -> OpnsenseProbeOutcome {
    let base = base_url.trim_end_matches('/');
    let auth_hdr = build_auth_header(api_key, api_secret);
    let client = match http_client(insecure_tls) {
        Ok(c) => c,
        Err(e) => {
            return OpnsenseProbeOutcome {
                reachable: false,
                latency_ms: 0,
                status_code: None,
                detail: e,
            };
        }
    };

    let probe_timeout = Duration::from_secs(4);
    let started = Instant::now();
    for path in ["/api/firewall/filter/get", "/api/firewall/filter/status"] {
        let url = format!("{base}{path}");
        match client
            .get(&url)
            .header("Authorization", &auth_hdr)
            .timeout(probe_timeout)
            .send()
            .await
        {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if resp.status().is_success() {
                    return OpnsenseProbeOutcome {
                        reachable: true,
                        latency_ms: started.elapsed().as_millis() as u64,
                        status_code: Some(code),
                        detail: format!("HTTP {code} OK ({path})"),
                    };
                }
                if code != 404 && code != 405 {
                    return OpnsenseProbeOutcome {
                        reachable: false,
                        latency_ms: started.elapsed().as_millis() as u64,
                        status_code: Some(code),
                        detail: format!("HTTP {code} from {path}"),
                    };
                }
            }
            Err(e) => {
                return OpnsenseProbeOutcome {
                    reachable: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    status_code: None,
                    detail: format_request_error(&url, &e, insecure_tls),
                };
            }
        }
    }

    OpnsenseProbeOutcome {
        reachable: false,
        latency_ms: started.elapsed().as_millis() as u64,
        status_code: Some(404),
        detail: "Probe endpoints returned HTTP 404".to_string(),
    }
}
