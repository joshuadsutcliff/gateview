use base64::Engine;
use chrono::Utc;
use pf_core::model::FirewallSnapshot;
use pf_core::parse_api::parse_opnsense_api;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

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
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(12))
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
    let canonical_dir = std::fs::canonicalize(&allowed_dir)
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

    let host_label = base
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string();
    let captured_at = Utc::now().to_rfc3339();

    Ok(parse_opnsense_api(
        &host_label,
        &captured_at,
        &rules_json,
        &aliases_json,
        stats_json.as_ref(),
        ifaces_json.as_ref(),
        states_json.as_ref(),
    ))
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
