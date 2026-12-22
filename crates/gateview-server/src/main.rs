mod db;
mod geoip;
mod opnsense_client;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
};
use chrono::{DateTime, Utc};
use db::{AlertSettings, FleetTarget, SnapshotDb, SnapshotSummary};
use pf_core::{
    audit::audit_snapshot_with_profile,
    diff::diff_snapshots,
    eval::simulate_packet,
    matrix::{build_topology_graph, build_zone_matrix},
    model::*,
    parse_xml::parse_config_xml,
    write_xml::{XmlPatchSummary, patch_config_xml},
};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tower_http::compression::CompressionLayer;

const INDEX_HTML: &str = include_str!("../../../web/index.html");
const THEME_JS: &str = include_str!("../../../web/theme.js");
const APP_CSS: &str = include_str!("../../../web/app.css");
const APP_JS: &str = include_str!("../../../web/app.js");
const TOPOLOGY_JS: &str = include_str!("../../../web/topology.js");
const WORLD_110M_JS: &str = include_str!("../../../web/world-110m.js");
const GEOIP_JS: &str = include_str!("../../../web/geoip.js");
const SAMPLE_XML: &str = include_str!("../../../fixtures/opnsense-sample.xml");
const CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'";
const REPORT_PRINT_SCRIPT: &str = "document.getElementById('printReportBtn')?.addEventListener('click',function(){window.print();});";
const REPORT_CSP_HEADER: &str = "default-src 'none'; script-src 'sha256-n/CnSBa2KiOkPNJZBaO/SebkfILY/fkHhSXPouZqK/k='; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'";

struct AppState {
    db: Mutex<SnapshotDb>,
    active_id: Mutex<i64>,
    active: Mutex<FirewallSnapshot>,
    csrf_token: String,
    geoip_resolver: geoip::GeoIpResolver,
}

#[derive(Serialize)]
struct SnapshotBundle {
    snapshot_id: i64,
    has_raw_xml: bool,
    snapshot: FirewallSnapshot,
    audit: AuditReport,
    matrix: ZoneMatrix,
    graph: TopologyGraph,
}

#[derive(Deserialize)]
struct ProfileQuery {
    profile: Option<String>,
}

#[derive(Deserialize)]
struct UploadXmlReq {
    filename: Option<String>,
    client_name: Option<String>,
    xml: String,
}

#[derive(Deserialize)]
struct ConnectOpnSenseReq {
    url: String,
    client_name: Option<String>,
    api_key: Option<String>,
    api_secret: Option<String>,
    key_file: Option<String>,
    insecure_tls: Option<bool>,
}

#[derive(Deserialize)]
struct CreateTargetReq {
    client_name: String,
    site_name: Option<String>,
    url: String,
    key_file: String,
    insecure_tls: Option<bool>,
    poll_interval_mins: Option<i64>,
    tags: Option<String>,
}

#[derive(Deserialize)]
struct CreateAcceptanceReq {
    hostname: Option<String>,
    rule_id: String,
    finding_code: String,
    reason: String,
    accepted_by: Option<String>,
    expires_at: Option<String>,
}

#[derive(Deserialize)]
struct LiveTrafficQuery {
    demo: Option<u8>,
}

#[derive(Deserialize)]
struct GeoIpBlocklistReq {
    countries: Vec<String>,
}

#[derive(Deserialize)]
struct GeoIpPushReq {
    countries: Vec<String>,
    dry_run: Option<bool>,
    push_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct GeoIpPushDiff {
    diff_source: String,
    existing: Vec<String>,
    added: Vec<String>,
    removed: Vec<String>,
    unchanged: Vec<String>,
}

#[derive(Deserialize)]
struct WhatIfReq {
    profile: Option<String>,
    rules: Vec<FilterRule>,
}

#[derive(Deserialize)]
struct ExportXmlReq {
    rules: Vec<FilterRule>,
}

#[derive(Serialize)]
struct ExportXmlResp {
    filename: String,
    xml: String,
    summary: XmlPatchSummary,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct MatrixDelta {
    src_zone: String,
    dst_zone: String,
    before: MatrixStatus,
    after: MatrixStatus,
}

#[derive(Serialize)]
struct WhatIfResult {
    score_before: u8,
    score_after: u8,
    matrix_deltas: Vec<MatrixDelta>,
    findings_added: Vec<AuditFinding>,
    findings_resolved: Vec<AuditFinding>,
}

#[derive(Deserialize)]
struct DiffQuery {
    a: i64,
    b: i64,
}

fn generate_csrf_token() -> String {
    let mut buf = [0u8; 24];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    // Cross-platform fallback (Windows/non-Unix) using OS-seeded RandomState + PID + timestamp.
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut out = String::with_capacity(48);
    let pid = std::process::id();
    for i in 0..3u64 {
        let mut h = RandomState::new().build_hasher();
        h.write_u32(pid);
        h.write_u64(i);
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        out.push_str(&format!("{:016x}", h.finish()));
    }
    out
}

fn check_csrf(st: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    let got = headers
        .get("x-gateview-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if got != st.csrf_token {
        return Err((
            StatusCode::FORBIDDEN,
            "Missing or invalid X-Gateview-Token CSRF header".to_string(),
        ));
    }
    Ok(())
}

fn bundle_for(st: &AppState, id: i64, snap: FirewallSnapshot, profile: &ComplianceProfile) -> SnapshotBundle {
    let (acceptances, has_raw_xml) = {
        let db = st.db.lock().unwrap();
        let acc = db.list_acceptances().unwrap_or_default();
        let has_xml = db.get_raw_xml(id).ok().flatten().is_some();
        (acc, has_xml)
    };
    let now_date = Utc::now().format("%Y-%m-%d").to_string();
    let audit = audit_snapshot_with_profile(&snap, profile, &acceptances, &now_date);
    let matrix = build_zone_matrix(&snap);
    let graph = build_topology_graph(&snap, &matrix);
    SnapshotBundle {
        snapshot_id: id,
        has_raw_xml,
        snapshot: snap,
        audit,
        matrix,
        graph,
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn send_webhook(cfg: &AlertSettings, title: &str, message: &str) -> Result<(), String> {
    if cfg.webhook_url.trim().is_empty() {
        return Err("Webhook URL is empty".to_string());
    }
    let client = opnsense_client::http_client(false)?;
    let webhook_timeout = Duration::from_secs(8);
    let resp = match cfg.webhook_type.to_lowercase().as_str() {
        "ntfy" => client
            .post(&cfg.webhook_url)
            .timeout(webhook_timeout)
            .header("Title", title)
            .header("Tags", "shield,warning")
            .body(message.to_string())
            .send()
            .await
            .map_err(|e| e.to_string())?,
        "slack" => client
            .post(&cfg.webhook_url)
            .timeout(webhook_timeout)
            .json(&serde_json::json!({ "text": format!("*{title}*\n{message}") }))
            .send()
            .await
            .map_err(|e| e.to_string())?,
        _ => client
            .post(&cfg.webhook_url)
            .timeout(webhook_timeout)
            .json(&serde_json::json!({
                "source": "gateview",
                "title": title,
                "message": message,
                "timestamp": Utc::now().to_rfc3339()
            }))
            .send()
            .await
            .map_err(|e| e.to_string())?,
    };
    if !resp.status().is_success() {
        return Err(format!("Webhook returned HTTP {}", resp.status()));
    }
    Ok(())
}

async fn sync_single_target(st: &Arc<AppState>, target: &FleetTarget) -> Result<FleetTarget, String> {
    let now_iso = Utc::now().to_rfc3339();
    let now_date = Utc::now().format("%Y-%m-%d").to_string();
    let (key, secret) = match opnsense_client::load_key_file(&target.key_file) {
        Ok(ks) => ks,
        Err(e) => {
            let _ = st.db.lock().unwrap().update_target_error(target.id, &now_iso, &e);
            return Err(e);
        }
    };

    let snap = match opnsense_client::fetch_opnsense_snapshot(
        &target.url,
        &key,
        &secret,
        target.insecure_tls,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            let _ = st.db.lock().unwrap().update_target_error(target.id, &now_iso, &e);
            return Err(e);
        }
    };

    let (new_id, drift_status, drift_summary, score, findings_len, has_high_finding, alert_cfg) = {
        let db = st.db.lock().unwrap();
        let prev_snap = target
            .last_snapshot_id
            .and_then(|pid| db.get(pid).ok().flatten());
        let acceptances = db.list_acceptances().unwrap_or_default();
        let audit = audit_snapshot_with_profile(&snap, &ComplianceProfile::Standard, &acceptances, &now_date);
        let new_id = db.insert(&snap, &target.client_name)?;

        let (d_status, d_summary) = if let Some(prev) = prev_snap {
            let d = diff_snapshots(&prev, &snap);
            let changes = d.added_rules.len()
                + d.removed_rules.len()
                + d.modified_rules.len()
                + d.added_aliases.len()
                + d.removed_aliases.len();
            if changes > 0 {
                (
                    "drifted".to_string(),
                    format!(
                        "+{} -{} ~{} rules, +{} -{} aliases",
                        d.added_rules.len(),
                        d.removed_rules.len(),
                        d.modified_rules.len(),
                        d.added_aliases.len(),
                        d.removed_aliases.len()
                    ),
                )
            } else {
                ("clean".to_string(), "No rule or alias drift".to_string())
            }
        } else {
            ("clean".to_string(), "Baseline snapshot captured".to_string())
        };

        let high = audit
            .findings
            .iter()
            .any(|f| !f.accepted && matches!(f.severity, Severity::Critical | Severity::High));
        db.update_target_sync(
            target.id,
            &now_iso,
            new_id,
            audit.score,
            audit.findings.len(),
            &d_status,
            &d_summary,
        )?;
        let alert_cfg = db.get_alert_settings().unwrap_or_default();
        (new_id, d_status, d_summary, audit.score, audit.findings.len(), high, alert_cfg)
    };

    if alert_cfg.enabled {
        let should_alert = (alert_cfg.alert_on_drift && drift_status == "drifted")
            || (alert_cfg.alert_on_high_finding && has_high_finding);
        if should_alert {
            let title = format!("Gateview Alert: {} ({})", target.client_name, target.site_name);
            let msg = format!(
                "Host: {}\nDrift: {} ({})\nScore: {}/100 ({} findings)\nSnapshot: #{}",
                target.url, drift_status, drift_summary, score, findings_len, new_id
            );
            let _ = send_webhook(&alert_cfg, &title, &msg).await;
        }
    }

    st.db
        .lock()
        .unwrap()
        .get_target(target.id)?
        .ok_or_else(|| "Target disappeared after sync".to_string())
}

#[tokio::main]
async fn main() {
    let db = SnapshotDb::open_default().expect("failed to open gateview SQLite database");
    let csrf_token = generate_csrf_token();

    let opnsense_url = std::env::var("GATEVIEW_OPNSENSE_URL").ok();
    let default_key = std::env::var("GATEVIEW_API_KEY_FILE").unwrap_or_else(|_| {
        format!(
            "{}/.config/gateview/opnsense-apikey.txt",
            std::env::var("HOME").unwrap_or_default()
        )
    });

    // Seed OPNsense target only when GATEVIEW_OPNSENSE_URL is explicitly configured
    if let Some(ref url) = opnsense_url {
        if db.list_targets().map(|t| t.is_empty()).unwrap_or(false)
            && std::path::Path::new(&default_key).exists()
        {
            let _ = db.insert_target(
                "Default",
                "Primary-Firewall",
                url,
                &default_key,
                false,
                60,
                "opnsense",
            );
        }
    }

    let initial_snap = if let Some(ref url) = opnsense_url {
        if std::path::Path::new(&default_key).exists() {
            match opnsense_client::load_key_file(&default_key) {
                Ok((k, s)) => match opnsense_client::fetch_opnsense_snapshot(url, &k, &s, false).await {
                    Ok(snap) => {
                        println!(
                            "Synced live OPNsense snapshot from {} ({} rules)",
                            url,
                            snap.rules.len()
                        );
                        snap
                    }
                    Err(e) => {
                        eprintln!("Live OPNsense startup sync skipped ({e}); loading sample fixture");
                        parse_config_xml(
                            SAMPLE_XML,
                            "fixture:opnsense-sample.xml",
                            &Utc::now().to_rfc3339(),
                        )
                        .expect("sample fixture valid")
                    }
                },
                Err(_) => parse_config_xml(
                    SAMPLE_XML,
                    "fixture:opnsense-sample.xml",
                    &Utc::now().to_rfc3339(),
                )
                .expect("sample fixture valid"),
            }
        } else {
            parse_config_xml(
                SAMPLE_XML,
                "fixture:opnsense-sample.xml",
                &Utc::now().to_rfc3339(),
            )
            .expect("sample fixture valid")
        }
    } else {
        parse_config_xml(
            SAMPLE_XML,
            "fixture:opnsense-sample.xml",
            &Utc::now().to_rfc3339(),
        )
        .expect("sample fixture valid")
    };

    let initial_raw_xml = if initial_snap.source.starts_with("fixture:") {
        Some(SAMPLE_XML)
    } else {
        None
    };
    let initial_id = db
        .insert_with_xml(&initial_snap, "Homelab", initial_raw_xml)
        .unwrap_or(1);
    let geoip_resolver = geoip::GeoIpResolver::load_default();
    if let Some(ref p) = geoip_resolver.status().path {
        println!("Loaded local GeoIP MMDB from {p}");
    }
    let state = Arc::new(AppState {
        db: Mutex::new(db),
        active_id: Mutex::new(initial_id),
        active: Mutex::new(initial_snap),
        csrf_token,
        geoip_resolver,
    });

    // Background scheduled polling task (checks every 60s)
    let bg_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await; // skip immediate tick on boot
        loop {
            interval.tick().await;
            let targets = bg_state.db.lock().unwrap().list_targets().unwrap_or_default();
            let now = Utc::now();
            for t in targets {
                if t.poll_interval_mins <= 0 {
                    continue;
                }
                let due = match t.last_sync_at.as_deref().and_then(|s| DateTime::parse_from_rfc3339(s).ok()) {
                    None => true,
                    Some(last) => (now - last.with_timezone(&Utc)).num_minutes() >= t.poll_interval_mins,
                };
                if due {
                    let _ = sync_single_target(&bg_state, &t).await;
                }
            }
        }
    });

    let upload_route = Router::new()
        .route("/api/upload-xml", post(upload_xml))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024));

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/theme.js", get(serve_theme_js))
        .route("/app.css", get(serve_app_css))
        .route("/app.js", get(serve_app_js))
        .route("/topology.js", get(serve_topology_js))
        .route("/world-110m.js", get(serve_world_110m_js))
        .route("/geoip.js", get(serve_geoip_js))
        .route("/api/snapshot", get(get_snapshot))
        .merge(upload_route)
        .route("/api/connect-opnsense", post(connect_opnsense))
        .route("/api/simulate", post(run_simulation))
        .route("/api/whatif", post(run_whatif))
        .route("/api/xml/export", post(export_patched_xml))
        .route("/api/live/traffic", get(get_live_traffic))
        .route("/api/geoip/traffic", get(get_live_traffic))
        .route("/api/geoip/blocklist", get(get_geoip_blocklist).put(put_geoip_blocklist))
        .route("/api/geoip/push-opnsense", post(push_geoip_opnsense))
        .route("/api/snapshots", get(list_snapshots))
        .route("/api/snapshots/{id}/select", post(select_snapshot))
        .route("/api/snapshots/{id}", delete(delete_snapshot))
        .route("/api/diff", get(get_diff))
        .route("/api/targets", get(list_targets).post(create_target))
        .route("/api/targets/sync-all", post(sync_all_targets))
        .route("/api/targets/{id}", delete(delete_target))
        .route("/api/targets/{id}/sync", post(sync_target))
        .route("/api/acceptances", get(list_acceptances).post(create_acceptance))
        .route("/api/acceptances/{id}", delete(delete_acceptance))
        .route("/api/alerts/config", get(get_alerts_config).put(save_alerts_config))
        .route("/api/alerts/test", post(test_alert_webhook))
        .route("/api/export/markdown", get(export_markdown))
        .route("/api/export/report", get(export_html_report))
        .layer(CompressionLayer::new())
        .with_state(state);

    let bind_addr =
        std::env::var("GATEVIEW_BIND").unwrap_or_else(|_| "127.0.0.1:8787".to_string());
    let url = format!("http://{bind_addr}");
    let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            println!("Gateview is already running at {url}; opening browser.");
            open_browser(&url);
            return;
        }
        Err(e) => panic!("failed to bind local listener {bind_addr}: {e}"),
    };
    println!("Gateview running at {url}");
    let open_url = url.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        open_browser(&open_url);
    });
    axum::serve(listener, app).await.expect("server failed");
}

fn open_browser(url: &str) {
    if std::env::var("GATEVIEW_NO_BROWSER").as_deref() == Ok("1") {
        return;
    }
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

fn fnv1a_etag(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("W/\"{hash:016x}\"")
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let target = etag.strip_prefix("W/").unwrap_or(etag).trim();
    if_none_match.split(',').any(|part| {
        let candidate = part.trim();
        candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate).trim() == target
    })
}

fn serve_static_asset(
    headers: &HeaderMap,
    content_type: &'static str,
    body: &'static str,
    etag: &'static str,
) -> Response {
    let not_modified = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|val| etag_matches(val, etag));

    if not_modified {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag),
                (header::CACHE_CONTROL, "public, no-cache"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
        )
            .into_response();
    }

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, "public, no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

async fn serve_index(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let injected = INDEX_HTML.replace(
        "<meta charset=\"UTF-8\" />",
        &format!(
            "<meta charset=\"UTF-8\" />\n<meta name=\"gateview-csrf\" content=\"{}\" />",
            st.csrf_token
        ),
    );
    (
        [
            (header::CONTENT_SECURITY_POLICY, CSP_HEADER),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(injected),
    )
}

async fn serve_theme_js(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        THEME_JS,
        ETAG.get_or_init(|| fnv1a_etag(THEME_JS.as_bytes())),
    )
}

async fn serve_app_css(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "text/css; charset=utf-8",
        APP_CSS,
        ETAG.get_or_init(|| fnv1a_etag(APP_CSS.as_bytes())),
    )
}

async fn serve_app_js(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        APP_JS,
        ETAG.get_or_init(|| fnv1a_etag(APP_JS.as_bytes())),
    )
}

async fn serve_topology_js(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        TOPOLOGY_JS,
        ETAG.get_or_init(|| fnv1a_etag(TOPOLOGY_JS.as_bytes())),
    )
}

async fn serve_world_110m_js(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        WORLD_110M_JS,
        ETAG.get_or_init(|| fnv1a_etag(WORLD_110M_JS.as_bytes())),
    )
}

async fn serve_geoip_js(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        GEOIP_JS,
        ETAG.get_or_init(|| fnv1a_etag(GEOIP_JS.as_bytes())),
    )
}

async fn get_snapshot(
    State(st): State<Arc<AppState>>,
    Query(q): Query<ProfileQuery>,
) -> Json<SnapshotBundle> {
    let id = *st.active_id.lock().unwrap();
    let snap = st.active.lock().unwrap().clone();
    let profile = ComplianceProfile::from_str_opt(q.profile.as_deref());
    Json(bundle_for(&st, id, snap, &profile))
}

async fn upload_xml(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ProfileQuery>,
    body: Bytes,
) -> Result<Json<SnapshotBundle>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();

    let (xml, filename, client_name) = if ct.contains("application/json") {
        let req: UploadXmlReq = serde_json::from_slice(&body)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON: {e}")))?;
        (
            req.xml,
            req.filename.unwrap_or_else(|| "uploaded-config.xml".into()),
            req.client_name.unwrap_or_default(),
        )
    } else {
        let xml_str = String::from_utf8(body.to_vec())
            .map_err(|_| (StatusCode::BAD_REQUEST, "XML must be UTF-8".to_string()))?;
        let fname = headers
            .get("x-gateview-filename")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("uploaded-config.xml")
            .to_string();
        let client = headers
            .get("x-gateview-client")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        (xml_str, fname, client)
    };

    let snap = parse_config_xml(&xml, &format!("xml:{filename}"), &Utc::now().to_rfc3339())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let id = st
        .db
        .lock()
        .unwrap()
        .insert_with_xml(&snap, &client_name, Some(&xml))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    *st.active_id.lock().unwrap() = id;
    *st.active.lock().unwrap() = snap.clone();
    let profile = ComplianceProfile::from_str_opt(q.profile.as_deref());
    Ok(Json(bundle_for(&st, id, snap, &profile)))
}

async fn connect_opnsense(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ProfileQuery>,
    Json(req): Json<ConnectOpnSenseReq>,
) -> Result<Json<SnapshotBundle>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let (key, secret) =
        if let Some(kf) = req.key_file.as_deref().filter(|s| !s.trim().is_empty()) {
            opnsense_client::load_key_file(kf).map_err(|e| (StatusCode::BAD_REQUEST, e))?
        } else {
            let k = req.api_key.unwrap_or_default();
            let s = req.api_secret.unwrap_or_default();
            if k.is_empty() || s.is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Provide api_key + api_secret or key_file path inside ~/.config/gateview/"
                        .to_string(),
                ));
            }
            (k, s)
        };
    let snap = opnsense_client::fetch_opnsense_snapshot(
        &req.url,
        &key,
        &secret,
        req.insecure_tls.unwrap_or(false),
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    let id = st
        .db
        .lock()
        .unwrap()
        .insert(&snap, req.client_name.as_deref().unwrap_or(""))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    *st.active_id.lock().unwrap() = id;
    *st.active.lock().unwrap() = snap.clone();
    let profile = ComplianceProfile::from_str_opt(q.profile.as_deref());
    Ok(Json(bundle_for(&st, id, snap, &profile)))
}

async fn run_simulation(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(query): Json<PacketQuery>,
) -> Result<Json<SimulationResult>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let snap = st.active.lock().unwrap().clone();
    let res = simulate_packet(&snap, &query).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(res))
}

async fn list_snapshots(
    State(st): State<Arc<AppState>>,
) -> Result<Json<Vec<SnapshotSummary>>, (StatusCode, String)> {
    let list = st
        .db
        .lock()
        .unwrap()
        .list()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(list))
}

async fn select_snapshot(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ProfileQuery>,
    Path(id): Path<i64>,
) -> Result<Json<SnapshotBundle>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let snap = st
        .db
        .lock()
        .unwrap()
        .get(id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("Snapshot {id} not found")))?;
    *st.active_id.lock().unwrap() = id;
    *st.active.lock().unwrap() = snap.clone();
    let profile = ComplianceProfile::from_str_opt(q.profile.as_deref());
    Ok(Json(bundle_for(&st, id, snap, &profile)))
}

async fn delete_snapshot(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<StatusCode, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let deleted = st
        .db
        .lock()
        .unwrap()
        .delete(id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, format!("Snapshot {id} not found")))
    }
}

async fn get_diff(
    State(st): State<Arc<AppState>>,
    Query(q): Query<DiffQuery>,
) -> Result<Json<SnapshotDiff>, (StatusCode, String)> {
    let db = st.db.lock().unwrap();
    let old = db
        .get(q.a)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("Snapshot {} not found", q.a)))?;
    let new = db
        .get(q.b)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("Snapshot {} not found", q.b)))?;
    Ok(Json(diff_snapshots(&old, &new)))
}

// ---- Fleet Target Routes ----
async fn list_targets(
    State(st): State<Arc<AppState>>,
) -> Result<Json<Vec<FleetTarget>>, (StatusCode, String)> {
    let list = st
        .db
        .lock()
        .unwrap()
        .list_targets()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(list))
}

async fn create_target(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateTargetReq>,
) -> Result<Json<FleetTarget>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    // Validate key_file confinement up front
    opnsense_client::load_key_file(&req.key_file).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let id = st
        .db
        .lock()
        .unwrap()
        .insert_target(
            &req.client_name,
            req.site_name.as_deref().unwrap_or(""),
            &req.url,
            &req.key_file,
            req.insecure_tls.unwrap_or(false),
            req.poll_interval_mins.unwrap_or(60),
            req.tags.as_deref().unwrap_or(""),
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let t = st
        .db
        .lock()
        .unwrap()
        .get_target(id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "Target missing".into()))?;
    Ok(Json(t))
}

async fn delete_target(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<StatusCode, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let deleted = st
        .db
        .lock()
        .unwrap()
        .delete_target(id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, format!("Target {id} not found")))
    }
}

async fn sync_target(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<FleetTarget>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let target = st
        .db
        .lock()
        .unwrap()
        .get_target(id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("Target {id} not found")))?;
    let updated = sync_single_target(&st, &target)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(updated))
}

async fn sync_all_targets(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<FleetTarget>>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let targets = st
        .db
        .lock()
        .unwrap()
        .list_targets()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    for t in &targets {
        let _ = sync_single_target(&st, t).await;
    }
    let refreshed = st
        .db
        .lock()
        .unwrap()
        .list_targets()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(refreshed))
}

// ---- Risk Acceptance Routes ----
async fn list_acceptances(
    State(st): State<Arc<AppState>>,
) -> Result<Json<Vec<RiskAcceptance>>, (StatusCode, String)> {
    let list = st
        .db
        .lock()
        .unwrap()
        .list_acceptances()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(list))
}

async fn create_acceptance(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateAcceptanceReq>,
) -> Result<Json<RiskAcceptance>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    if req.reason.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Reason is required".into()));
    }
    let now_iso = Utc::now().to_rfc3339();
    let host = req.hostname.unwrap_or_else(|| st.active.lock().unwrap().hostname.clone());
    let by = req.accepted_by.unwrap_or_else(|| "admin".into());
    let id = st
        .db
        .lock()
        .unwrap()
        .insert_acceptance(
            &host,
            &req.rule_id,
            &req.finding_code,
            &req.reason,
            &by,
            req.expires_at.as_deref(),
            &now_iso,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(RiskAcceptance {
        id,
        hostname: host,
        rule_id: req.rule_id,
        finding_code: req.finding_code,
        reason: req.reason,
        accepted_by: by,
        expires_at: req.expires_at.filter(|s| !s.trim().is_empty()),
        created_at: now_iso,
    }))
}

async fn delete_acceptance(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<StatusCode, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let deleted = st
        .db
        .lock()
        .unwrap()
        .delete_acceptance(id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, format!("Acceptance {id} not found")))
    }
}

// ---- Alert Webhook Routes ----
async fn get_alerts_config(
    State(st): State<Arc<AppState>>,
) -> Result<Json<AlertSettings>, (StatusCode, String)> {
    let cfg = st
        .db
        .lock()
        .unwrap()
        .get_alert_settings()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(cfg))
}

async fn save_alerts_config(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(cfg): Json<AlertSettings>,
) -> Result<Json<AlertSettings>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    st.db
        .lock()
        .unwrap()
        .save_alert_settings(&cfg)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(cfg))
}

async fn test_alert_webhook(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let cfg = st
        .db
        .lock()
        .unwrap()
        .get_alert_settings()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    send_webhook(
        &cfg,
        "Gateview Test Alert",
        "Webhook connection verified from Gateview MSP Fleet Engine.",
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(serde_json::json!({"status": "sent"})))
}

async fn export_markdown(
    State(st): State<Arc<AppState>>,
    Query(q): Query<ProfileQuery>,
) -> impl IntoResponse {
    let snap = st.active.lock().unwrap().clone();
    let acceptances = st.db.lock().unwrap().list_acceptances().unwrap_or_default();
    let now_date = Utc::now().format("%Y-%m-%d").to_string();
    let profile = ComplianceProfile::from_str_opt(q.profile.as_deref());
    let audit = audit_snapshot_with_profile(&snap, &profile, &acceptances, &now_date);
    let mut md = String::new();
    md.push_str(&format!("# Gateview Firewall Audit: {}\n\n", snap.hostname));
    md.push_str(&format!("- **Platform:** {:?}\n", snap.platform));
    md.push_str(&format!("- **Compliance Profile:** `{}`\n", audit.profile));
    md.push_str(&format!("- **Source:** `{}`\n", snap.source));
    md.push_str(&format!("- **Captured:** {}\n", snap.captured_at));
    md.push_str(&format!("- **Security Score:** {}/100 ({} accepted risks)\n", audit.score, audit.accepted_count));
    md.push_str(&format!(
        "- **Rules:** {} total ({} enabled, {} automatic)\n\n",
        audit.total_rules, audit.enabled_rules, audit.automatic_rules
    ));
    md.push_str("## Audit Findings\n\n");
    if audit.findings.is_empty() {
        md.push_str("No issues detected.\n\n");
    } else {
        for f in &audit.findings {
            let acc_tag = if f.accepted { " [ACCEPTED]" } else { "" };
            md.push_str(&format!(
                "- **[{:?}]{} {}** (`{}` on `{}`): {}\n",
                f.severity, acc_tag, f.title, f.code, f.interface, f.detail
            ));
        }
        md.push('\n');
    }
    md.push_str("## Interfaces\n\n| ID | Name | Device | CIDR | Status |\n|---|---|---|---|---|\n");
    for i in &snap.interfaces {
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            i.id,
            i.name,
            i.device,
            i.cidr.as_deref().unwrap_or("-"),
            i.status.as_deref().unwrap_or("-")
        ));
    }
    (
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        md,
    )
}

async fn export_html_report(
    State(st): State<Arc<AppState>>,
    Query(q): Query<ProfileQuery>,
) -> impl IntoResponse {
    let snap = st.active.lock().unwrap().clone();
    let acceptances = st.db.lock().unwrap().list_acceptances().unwrap_or_default();
    let now_date = Utc::now().format("%Y-%m-%d").to_string();
    let profile = ComplianceProfile::from_str_opt(q.profile.as_deref());
    let audit = audit_snapshot_with_profile(&snap, &profile, &acceptances, &now_date);
    let findings_html: String = if audit.findings.is_empty() {
        "<p class=\"ok\">No hygiene or security findings detected.</p>".to_string()
    } else {
        audit
            .findings
            .iter()
            .map(|f| {
                let acc_html = if f.accepted {
                    format!(
                        "<br/><span class=\"acc\">ACCEPTED: {} {}</span>",
                        html_escape(f.acceptance_reason.as_deref().unwrap_or("")),
                        f.acceptance_expires
                            .as_deref()
                            .map(|e| format!("(expires {})", html_escape(e)))
                            .unwrap_or_default()
                    )
                } else {
                    String::new()
                };
                format!(
                    "<tr><td><span class=\"sev {:?}\">{:?}</span></td><td><code>{}</code></td><td>{}</td><td><strong>{}</strong><br/><span class=\"muted\">{}</span>{}</td></tr>",
                    f.severity,
                    f.severity,
                    html_escape(&f.code),
                    html_escape(&f.interface),
                    html_escape(&f.title),
                    html_escape(&f.detail),
                    acc_html
                )
            })
            .collect()
    };
    let ifaces_html: String = snap
        .interfaces
        .iter()
        .map(|i| {
            format!(
                "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td></tr>",
                html_escape(&i.id),
                html_escape(&i.name),
                html_escape(&i.device),
                html_escape(i.cidr.as_deref().unwrap_or("-"))
            )
        })
        .collect();
    let matrix = build_zone_matrix(&snap);
    let matrix_rows_html: String = matrix
        .cells
        .iter()
        .filter(|c| c.status != MatrixStatus::ImplicitDeny)
        .map(|c| {
            let ports = if c.ports.is_empty() {
                "-".to_string()
            } else {
                c.ports.join(", ")
            };
            format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td><strong>{:?}</strong></td><td>{}P / {}B</td><td><code>{}</code></td></tr>",
                html_escape(&c.src_zone),
                html_escape(&c.dst_zone),
                c.status,
                c.pass_rules,
                c.block_rules,
                html_escape(&ports)
            )
        })
        .collect();
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Firewall Policy Audit: {host}</title>
<style>
  body {{ font-family: Inter, -apple-system, sans-serif; color: #0f172a; margin: 32px auto; max-width: 960px; line-height: 1.5; }}
  header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 22px; }}
  .score {{ font-size: 28px; font-weight: 800; color: {score_col}; }}
  h2 {{ margin-top: 26px; page-break-after: avoid; break-after: avoid; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0 24px; font-size: 13px; }}
  tr {{ break-inside: avoid; page-break-inside: avoid; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; text-transform: uppercase; font-size: 11px; letter-spacing: 0.6px; }}
  .muted {{ color: #475569; font-size: 12px; }}
  .acc {{ display: inline-block; margin-top: 4px; padding: 2px 6px; background: #e2e8f0; color: #334155; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .sev {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .Critical, .High {{ background: #fee2e2; color: #b91c1c; }}
  .Medium {{ background: #fef3c7; color: #b45309; }}
  .Low, .Info {{ background: #e0f2fe; color: #0369a1; }}
  .print-btn {{ padding: 8px 14px; background: #0f172a; color: #fff; border: none; border-radius: 6px; cursor: pointer; font-weight: 600; }}
  @media print {{ .print-btn {{ display: none; }} body {{ margin: 0; }} @page {{ margin: 14mm; }} }}
</style></head><body>
<header>
  <div><h1 style="margin:0;font-size:22px;">Firewall Policy Audit: {host}</h1><div class="muted">{plat:?} · Profile: {prof} · Source: {src} · {ts}</div></div>
  <div style="text-align:right;"><div class="score">{score}/100</div><button class="print-btn" id="printReportBtn" type="button">Print / Save PDF</button></div>
</header>
<h2>Summary</h2>
<p><strong>Rules:</strong> {tot} total ({en} enabled, {auto} automatic) &nbsp;|&nbsp; <strong>Interfaces:</strong> {ifn} &nbsp;|&nbsp; <strong>Aliases:</strong> {aln} &nbsp;|&nbsp; <strong>NAT Forwards:</strong> {natn} &nbsp;|&nbsp; <strong>Accepted Risks:</strong> {accn}</p>
<h2>Audit Findings ({fc})</h2>
<table><thead><tr><th>Severity</th><th>Code</th><th>Interface</th><th>Detail</th></tr></thead><tbody>{findings_html}</tbody></table>
<h2>Explicit Zone Reachability</h2>
<table><thead><tr><th>Source</th><th>Destination</th><th>Verdict</th><th>Rules</th><th>Ports</th></tr></thead><tbody>{matrix_rows_html}</tbody></table>
<h2>Interfaces &amp; Subnets</h2>
<table><thead><tr><th>ID</th><th>Zone</th><th>Device</th><th>CIDR</th></tr></thead><tbody>{ifaces_html}</tbody></table>
<script>{report_script}</script>
</body></html>"#,
        host = html_escape(&snap.hostname),
        plat = snap.platform,
        prof = html_escape(&audit.profile),
        src = html_escape(&snap.source),
        ts = html_escape(&snap.captured_at),
        score = audit.score,
        score_col = if audit.score >= 85 { "#15803d" } else if audit.score >= 60 { "#b45309" } else { "#b91c1c" },
        tot = audit.total_rules,
        en = audit.enabled_rules,
        auto = audit.automatic_rules,
        ifn = snap.interfaces.len(),
        aln = snap.aliases.len(),
        natn = snap.nat_rules.len(),
        accn = audit.accepted_count,
        fc = audit.findings.len(),
        findings_html = findings_html,
        matrix_rows_html = matrix_rows_html,
        ifaces_html = ifaces_html,
        report_script = REPORT_PRINT_SCRIPT,
    );
    (
        [
            (header::CONTENT_SECURITY_POLICY, REPORT_CSP_HEADER),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(html),
    )
}

fn compute_whatif(
    base: &FirewallSnapshot,
    modified_rules: Vec<FilterRule>,
    profile: &ComplianceProfile,
    acceptances: &[RiskAcceptance],
    now_date: &str,
) -> WhatIfResult {
    let mut after_snap = base.clone();
    after_snap.rules = modified_rules;

    let audit_before = audit_snapshot_with_profile(base, profile, acceptances, now_date);
    let audit_after = audit_snapshot_with_profile(&after_snap, profile, acceptances, now_date);

    let mat_before = build_zone_matrix(base);
    let mat_after = build_zone_matrix(&after_snap);

    let mut matrix_deltas = Vec::new();
    for ca in &mat_after.cells {
        if let Some(cb) = mat_before
            .cells
            .iter()
            .find(|x| x.src_zone == ca.src_zone && x.dst_zone == ca.dst_zone)
        {
            if cb.status != ca.status {
                matrix_deltas.push(MatrixDelta {
                    src_zone: ca.src_zone.clone(),
                    dst_zone: ca.dst_zone.clone(),
                    before: cb.status.clone(),
                    after: ca.status.clone(),
                });
            }
        }
    }

    let key = |f: &AuditFinding| format!("{}:{}", f.rule_id, f.code);
    let before_keys: std::collections::HashSet<String> = audit_before.findings.iter().map(key).collect();
    let after_keys: std::collections::HashSet<String> = audit_after.findings.iter().map(key).collect();

    let findings_added = audit_after
        .findings
        .into_iter()
        .filter(|f| !before_keys.contains(&key(f)))
        .collect();
    let findings_resolved = audit_before
        .findings
        .into_iter()
        .filter(|f| !after_keys.contains(&key(f)))
        .collect();

    WhatIfResult {
        score_before: audit_before.score,
        score_after: audit_after.score,
        matrix_deltas,
        findings_added,
        findings_resolved,
    }
}

async fn run_whatif(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WhatIfReq>,
) -> Result<Json<WhatIfResult>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let base = st.active.lock().unwrap().clone();
    let acceptances = st.db.lock().unwrap().list_acceptances().unwrap_or_default();
    let profile = ComplianceProfile::from_str_opt(req.profile.as_deref());
    let now_date = Utc::now().format("%Y-%m-%d").to_string();
    Ok(Json(compute_whatif(&base, req.rules, &profile, &acceptances, &now_date)))
}

async fn export_patched_xml(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ExportXmlReq>,
) -> Result<Json<ExportXmlResp>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let active_id = *st.active_id.lock().unwrap();
    let hostname = st.active.lock().unwrap().hostname.clone();
    let raw_xml = st
        .db
        .lock()
        .unwrap()
        .get_raw_xml(active_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "Active snapshot has no raw config.xml attached. Upload a config.xml backup to export a patched XML file."
                    .to_string(),
            )
        })?;
    let patched = patch_config_xml(&raw_xml, &req.rules)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let safe_host: String = hostname
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    let filename = format!("{}-gateview-patched.xml", if safe_host.is_empty() { "config" } else { &safe_host });
    Ok(Json(ExportXmlResp {
        filename,
        xml: patched.xml,
        summary: patched.summary,
        warnings: patched.warnings,
    }))
}

async fn get_live_traffic(
    State(st): State<Arc<AppState>>,
    Query(q): Query<LiveTrafficQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let blocked = st.db.lock().unwrap().get_geoip_blocklist().unwrap_or_default();
    let force_demo = q.demo.unwrap_or(0) == 1;
    let now_iso = Utc::now().to_rfc3339();

    let mut live_connected = false;
    let mut fallback_reason: Option<String> = None;
    let mut events: Vec<geoip::TrafficEvent> = Vec::new();

    if !force_demo {
        // Attempt live log fetch from first configured fleet target
        let target_opt = st
            .db
            .lock()
            .unwrap()
            .list_targets()
            .ok()
            .and_then(|v| v.into_iter().next());
        if let Some(t) = target_opt {
            match opnsense_client::load_key_file(&t.key_file) {
                Ok((k, s)) => match opnsense_client::fetch_live_filter_logs(&t.url, &k, &s, t.insecure_tls).await {
                    Ok(raw_logs) => {
                        live_connected = true;
                        for item in raw_logs.iter().take(120) {
                            let action = item.get("action").and_then(|x| x.as_str()).unwrap_or("block").to_lowercase();
                            let dir = item.get("dir").and_then(|x| x.as_str()).unwrap_or("in").to_lowercase();
                            let iface = item.get("interface").and_then(|x| x.as_str()).unwrap_or("wan").to_string();
                            let proto = item.get("protoname").and_then(|x| x.as_str()).unwrap_or("tcp").to_lowercase();
                            let src = item.get("src").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let dst = item.get("dst").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let dst_port = item.get("dstport").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let label = item.get("label").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let ts = item.get("__timestamp__").and_then(|x| x.as_str()).unwrap_or(&now_iso).to_string();
                            let ext_ip = if dir == "out" { &dst } else { &src };
                            let geo = st.geoip_resolver.lookup_ip(ext_ip);
                            events.push(geoip::TrafficEvent {
                                timestamp: ts,
                                action,
                                direction: dir,
                                interface: iface,
                                protocol: proto,
                                src_ip: src,
                                dst_ip: dst,
                                dst_port,
                                rule_label: label,
                                country_code: geo.code,
                                country_name: geo.name,
                                continent: geo.continent,
                                lat: geo.lat,
                                lon: geo.lon,
                                asn: String::new(),
                            });
                        }
                    }
                    Err(e) => {
                        fallback_reason = Some(format!("OPNsense live log fetch failed ({e}); showing synthetic RFC 5737 demo traffic."));
                    }
                },
                Err(e) => {
                    fallback_reason = Some(format!("OPNsense key file unavailable ({e}); showing synthetic RFC 5737 demo traffic."));
                }
            }
        } else {
            fallback_reason = Some("No OPNsense firewall target configured; showing synthetic RFC 5737 demo traffic.".to_string());
        }
    }

    let is_demo = force_demo || !live_connected;
    if is_demo {
        events = geoip::generate_demo_traffic(&now_iso);
    }

    let flows = geoip::aggregate_by_country(&events);
    let unknown_count = geoip::count_unknown_events(&events);
    let source_mode = if is_demo { "demo" } else { "live" };

    Ok(Json(serde_json::json!({
        "source_mode": source_mode,
        "live_connected": live_connected,
        "demo_mode": is_demo,
        "fallback_reason": fallback_reason,
        "fetched_at": now_iso,
        "mmdb_status": st.geoip_resolver.status(),
        "unknown_count": unknown_count,
        "events": events,
        "flows_by_country": flows,
        "blocked_countries": blocked,
        "countries": geoip::COUNTRIES.iter().map(|c| serde_json::json!({
            "code": c.0, "name": c.1, "continent": c.2, "lat": c.3, "lon": c.4
        })).collect::<Vec<_>>()
    })))
}

fn compute_geoip_diff(existing: &[String], desired: &[String], diff_source: &str) -> GeoIpPushDiff {
    let mut existing_norm: Vec<String> = existing
        .iter()
        .map(|s| s.trim().to_uppercase())
        .filter(|s| s.len() == 2)
        .collect();
    existing_norm.sort();
    existing_norm.dedup();

    let mut desired_norm: Vec<String> = desired
        .iter()
        .map(|s| s.trim().to_uppercase())
        .filter(|s| s.len() == 2)
        .collect();
    desired_norm.sort();
    desired_norm.dedup();

    let added = desired_norm
        .iter()
        .filter(|c| !existing_norm.contains(c))
        .cloned()
        .collect();
    let removed = existing_norm
        .iter()
        .filter(|c| !desired_norm.contains(c))
        .cloned()
        .collect();
    let unchanged = desired_norm
        .iter()
        .filter(|c| existing_norm.contains(c))
        .cloned()
        .collect();

    GeoIpPushDiff {
        diff_source: diff_source.to_string(),
        existing: existing_norm,
        added,
        removed,
        unchanged,
    }
}

fn build_opnsense_geoip_snippet(codes: &[String], push_mode: &str) -> String {
    let alias_payload = serde_json::json!({
        "alias": {
            "enabled": "1",
            "name": "Gateview_GeoIP_Block",
            "type": "geoip",
            "content": codes.join("\n"),
            "description": "Managed by Gateview Geo-IP Country Blocker"
        }
    });
    let mut out = format!(
        "# 1. OPNsense Geo-IP Alias (POST /api/firewall/alias/addItem or setItem/{{uuid}})\n{}\n# Then POST /api/firewall/alias/reconfigure\n",
        serde_json::to_string_pretty(&alias_payload).unwrap_or_default()
    );
    if push_mode == "alias_and_rule" {
        let rule_payload = serde_json::json!({
            "rule": {
                "enabled": "1",
                "action": "block",
                "quick": "1",
                "interface": "wan",
                "direction": "in",
                "source_net": "Gateview_GeoIP_Block",
                "destination_net": "any",
                "log": "1",
                "description": "Gateview: Block staged Geo-IP countries on WAN"
            }
        });
        out.push_str(&format!(
            "\n# 2. OPNsense WAN Inbound Block Rule (POST /api/firewall/filter/addRule)\n{}\n# Then POST /api/firewall/filter/apply\n",
            serde_json::to_string_pretty(&rule_payload).unwrap_or_default()
        ));
    } else {
        out.push_str(
            "\n# Note: push_mode is 'alias_only'. Bind 'Gateview_GeoIP_Block' as the Source in a WAN Block rule in OPNsense, or switch scope to 'Alias + WAN Block Rule'.\n",
        );
    }
    out
}

async fn get_geoip_blocklist(
    State(st): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let list = st
        .db
        .lock()
        .unwrap()
        .get_geoip_blocklist()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::json!({ "countries": list })))
}

async fn put_geoip_blocklist(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<GeoIpBlocklistReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    st.db
        .lock()
        .unwrap()
        .set_geoip_blocklist(&req.countries)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let list = st.db.lock().unwrap().get_geoip_blocklist().unwrap_or_default();
    Ok(Json(serde_json::json!({ "countries": list })))
}

async fn push_geoip_opnsense(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<GeoIpPushReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let dry_run = req.dry_run.unwrap_or(true);
    let push_mode = match req.push_mode.as_deref() {
        Some("alias_and_rule") => "alias_and_rule",
        _ => "alias_only",
    };
    let mut codes: Vec<String> = req
        .countries
        .iter()
        .map(|s| s.trim().to_uppercase())
        .filter(|s| s.len() == 2)
        .collect();
    codes.sort();
    codes.dedup();

    let preview_alias = serde_json::json!({
        "alias": {
            "enabled": "1",
            "name": "Gateview_GeoIP_Block",
            "type": "geoip",
            "content": codes.join("\n"),
            "description": "Managed by Gateview Geo-IP Country Blocker"
        }
    });
    let preview_rule = serde_json::json!({
        "rule": {
            "enabled": "1",
            "action": "block",
            "quick": "1",
            "interface": "wan",
            "direction": "in",
            "source_net": "Gateview_GeoIP_Block",
            "destination_net": "any",
            "log": "1",
            "description": "Gateview: Block staged Geo-IP countries on WAN"
        }
    });

    let target_opt = st
        .db
        .lock()
        .unwrap()
        .list_targets()
        .ok()
        .and_then(|v| v.into_iter().next());

    let mut live_existing: Option<Vec<String>> = None;
    if let Some(ref t) = target_opt {
        if let Ok((k, s)) = opnsense_client::load_key_file(&t.key_file) {
            live_existing = opnsense_client::fetch_geoip_alias_countries(&t.url, &k, &s, t.insecure_tls).await;
        }
    }

    let (diff_source, baseline) = if let Some(remote) = live_existing {
        ("live_opnsense_alias", remote)
    } else {
        // Compare against active snapshot's Gateview_GeoIP_Block alias if present, else empty baseline
        let snap_existing = st
            .active
            .lock()
            .unwrap()
            .aliases
            .get("Gateview_GeoIP_Block")
            .map(|a| a.values.clone())
            .unwrap_or_default();
        if snap_existing.is_empty() {
            ("new_alias", Vec::new())
        } else {
            ("snapshot_alias", snap_existing)
        }
    };

    let diff = compute_geoip_diff(&baseline, &codes, diff_source);
    let snippet = build_opnsense_geoip_snippet(&codes, push_mode);

    if dry_run {
        return Ok(Json(serde_json::json!({
            "dry_run": true,
            "push_mode": push_mode,
            "will_push_alias": true,
            "will_push_rule": push_mode == "alias_and_rule",
            "target_configured": target_opt.is_some(),
            "target_url": target_opt.as_ref().map(|t| t.url.clone()),
            "countries": codes,
            "diff": diff,
            "preview_alias": preview_alias,
            "preview_rule": if push_mode == "alias_and_rule" { Some(preview_rule) } else { None },
            "opnsense_snippet": snippet
        })));
    }

    let target = target_opt
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "No OPNsense fleet target configured".into()))?;
    let (key, secret) = opnsense_client::load_key_file(&target.key_file)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let alias_res = opnsense_client::push_geoip_alias_to_opnsense(
        &target.url,
        &key,
        &secret,
        target.insecure_tls,
        &codes,
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;

    let rule_res = if push_mode == "alias_and_rule" {
        Some(
            opnsense_client::push_geoip_wan_block_rule_to_opnsense(
                &target.url,
                &key,
                &secret,
                target.insecure_tls,
            )
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e))?,
        )
    } else {
        None
    };

    Ok(Json(serde_json::json!({
        "dry_run": false,
        "push_mode": push_mode,
        "will_push_alias": true,
        "will_push_rule": push_mode == "alias_and_rule",
        "target": target.url,
        "countries": codes,
        "diff": diff,
        "opnsense_response": alias_res,
        "opnsense_rule_response": rule_res,
        "opnsense_snippet": snippet
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whatif_resolves_shadowed_rule_and_improves_score() {
        let snap = parse_config_xml(SAMPLE_XML, "test", "2026-12-05").unwrap();
        let mut modified = snap.rules.clone();
        // Disable the shadowed rule (#4)
        modified[3].enabled = false;
        let res = compute_whatif(&snap, modified, &ComplianceProfile::Standard, &[], "2026-12-05");
        assert!(res.score_after > res.score_before);
        assert!(res.findings_resolved.iter().any(|f| f.code == "SHADOWED_RULE"));
    }

    #[test]
    fn geoip_diff_and_snippet_reflect_push_mode() {
        let existing = vec!["ru".to_string(), "cn".to_string()];
        let desired = vec!["CN".to_string(), "KP".to_string(), "KP".to_string()];
        let diff = compute_geoip_diff(&existing, &desired, "snapshot_alias");
        assert_eq!(diff.added, vec!["KP"]);
        assert_eq!(diff.removed, vec!["RU"]);
        assert_eq!(diff.unchanged, vec!["CN"]);

        let alias_only = build_opnsense_geoip_snippet(&["CN".into(), "KP".into()], "alias_only");
        assert!(alias_only.contains("Gateview_GeoIP_Block"));
        assert!(alias_only.contains("alias_only"));
        assert!(!alias_only.contains("/api/firewall/filter/addRule"));

        let alias_and_rule = build_opnsense_geoip_snippet(&["CN".into(), "KP".into()], "alias_and_rule");
        assert!(alias_and_rule.contains("/api/firewall/filter/addRule"));
        assert!(alias_and_rule.contains("/api/firewall/filter/apply"));
    }

    #[test]
    fn csp_and_etag_contracts_hold() {
        assert!(!CSP_HEADER.contains("script-src 'self' 'unsafe-inline'"));
        assert!(CSP_HEADER.contains("script-src 'self';"));
        assert!(REPORT_CSP_HEADER.contains("script-src 'sha256-"));
        assert!(!REPORT_CSP_HEADER.contains("script-src 'unsafe-inline'"));

        let tag = fnv1a_etag(b"hello gateview");
        assert!(tag.starts_with("W/\""));
        assert!(etag_matches(&tag, &tag));
        assert!(etag_matches(&format!("\"other\", {tag}"), &tag));
        assert!(etag_matches(tag.strip_prefix("W/").unwrap(), &tag));
        assert!(etag_matches("*", &tag));
        assert!(!etag_matches("W/\"deadbeef\"", &tag));
    }
}
