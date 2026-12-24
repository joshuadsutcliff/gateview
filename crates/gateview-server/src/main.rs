mod auth;
mod db;
mod geoip;
mod gitops;
mod mcp;
mod opnsense_client;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
};
use chrono::{DateTime, Utc};
use db::{AlertSettings, FleetTarget, GitOpsSettings, PushAuditEntry, SnapshotDb, SnapshotSummary};
use pf_core::{
    activity::{RuleActivity, compute_rule_activity},
    assertions::{
        ASSERTIONS_SCHEMA_V1, AssertionReport, AssertionTransition, PolicyAssertion,
        PolicyAssertionInput, diff_assertion_reports, evaluate_assertions,
        import_assertions_json_with_ids, validate_assertion_input,
    },
    audit::audit_snapshot_with_profile,
    consolidate::{ConsolidationCandidate, find_consolidation_candidates},
    diff::diff_snapshots,
    eval::simulate_packet,
    exposure::{ExposureBoard, build_exposure_board},
    hosts::{HostDirectory, HostRecord, parse_hosts_import_json},
    matrix::{build_topology_graph_with_activity, build_zone_matrix},
    model::*,
    parse_config::parse_firewall_config,
    parse_xml::parse_config_xml,
    push_plan::{
        ExposureDelta, LivePushPlan, PushOperation, build_live_push_plan_with_hosts,
        compute_exposure_delta,
    },
    write_xml::{XmlPatchSummary, patch_snapshot_xml},
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tower_http::compression::CompressionLayer;

const LIVE_PUSH_DISABLED_MSG: &str = "Live OPNsense push is experimental and disabled by default. Restart Gateview with GATEVIEW_ENABLE_LIVE_PUSH=1 to enable live firewall mutations. Dry-run previews and Patched XML Export remain available.";

const INDEX_HTML: &str = include_str!("../../../web/index.html");
const THEME_JS: &str = include_str!("../../../web/theme.js");
const APP_CSS: &str = include_str!("../../../web/app.css");
const APP_JS: &str = include_str!("../../../web/app.js");
const TOPOLOGY_JS: &str = include_str!("../../../web/topology.js");
const WORLD_110M_JS: &str = include_str!("../../../web/world-110m.js");
const GEOIP_JS: &str = include_str!("../../../web/geoip.js");
pub(crate) const SAMPLE_XML: &str = include_str!("../../../fixtures/opnsense-sample.xml");
const CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'";
const REPORT_PRINT_SCRIPT: &str = "document.getElementById('printReportBtn')?.addEventListener('click',function(){window.print();});";
const REPORT_CSP_HEADER: &str = "default-src 'none'; script-src 'sha256-n/CnSBa2KiOkPNJZBaO/SebkfILY/fkHhSXPouZqK/k='; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingPushState {
    Staging,
    AwaitingConfirm,
    Confirming,
    Confirmed,
    Expired,
    OutcomeUnknown,
}

#[derive(Debug, Clone)]
struct PendingPush {
    audit_id: i64,
    target_url_key: String,
    rollback_revision: String,
    deadline: tokio::time::Instant,
    state: PendingPushState,
}

fn normalize_target_url_key(url: &str) -> String {
    let trimmed = url.trim();
    if let Ok(parsed) = reqwest::Url::parse(trimmed) {
        let scheme = parsed.scheme().to_ascii_lowercase();
        if let Some(host) = parsed.host_str() {
            let port_part = parsed
                .port_or_known_default()
                .map(|p| format!(":{p}"))
                .unwrap_or_default();
            let path = parsed.path().trim_end_matches('/');
            return format!("{scheme}://{}{port_part}{path}", host.to_ascii_lowercase());
        }
    }
    trimmed.trim_end_matches('/').to_ascii_lowercase()
}

struct StagingGuard {
    state: Arc<AppState>,
    target_id: i64,
    url_key: String,
    disarmed: bool,
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if let Ok(mut map) = self.state.pending_pushes.lock()
            && let Some(p) = map.get(&self.target_id)
            && p.state == PendingPushState::Staging
            && p.target_url_key == self.url_key
        {
            map.remove(&self.target_id);
        }
    }
}

struct AppState {
    db: Mutex<SnapshotDb>,
    active_id: Mutex<i64>,
    active: Mutex<FirewallSnapshot>,
    csrf_token: String,
    auth: Arc<auth::AuthConfig>,
    live_push_enabled: bool,
    gitops_base_dir: PathBuf,
    gitops_lock: tokio::sync::Mutex<()>,
    in_flight_syncs: Mutex<std::collections::HashSet<i64>>,
    geoip_resolver: geoip::GeoIpResolver,
    pending_pushes: Mutex<std::collections::HashMap<i64, PendingPush>>,
    rollback_window_secs: u64,
    apply_timeout_secs: u64,
    max_snapshots_per_host: usize,
    #[cfg(test)]
    key_dir_override: Option<PathBuf>,
}

struct SyncInFlightGuard {
    state: Arc<AppState>,
    target_id: i64,
}

impl Drop for SyncInFlightGuard {
    fn drop(&mut self) {
        self.state
            .in_flight_syncs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.target_id);
    }
}

impl AppState {
    fn load_target_key_file(&self, key_file: &str) -> Result<(String, String), String> {
        #[cfg(test)]
        if let Some(ref dir) = self.key_dir_override {
            return opnsense_client::load_key_file_in_dir(key_file, dir);
        }
        opnsense_client::load_key_file(key_file)
    }
}

#[derive(Serialize)]
struct SnapshotBundle {
    snapshot_id: i64,
    has_raw_xml: bool,
    live_push_enabled: bool,
    snapshot: FirewallSnapshot,
    audit: AuditReport,
    matrix: ZoneMatrix,
    graph: TopologyGraph,
    assertions: Vec<PolicyAssertion>,
    assertion_report: AssertionReport,
    hosts: Vec<HostRecord>,
    persisted_host_ips: Vec<String>,
    rule_activity: Vec<RuleActivity>,
    consolidations: Vec<ConsolidationCandidate>,
    exposure: ExposureBoard,
}

#[derive(Serialize)]
struct HostsBundle {
    hosts: Vec<HostRecord>,
    persisted_ips: Vec<String>,
    counts_by_source: std::collections::BTreeMap<String, usize>,
}

#[derive(Deserialize)]
struct ImportHostsQuery {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    replace: Option<bool>,
}

#[derive(Serialize)]
struct ImportHostsResp {
    imported: usize,
    format: &'static str,
    mode: &'static str,
    hosts: Vec<HostRecord>,
    persisted_ips: Vec<String>,
}

#[derive(Serialize)]
struct AssertionsBundle {
    schema: &'static str,
    assertions: Vec<PolicyAssertion>,
    report: AssertionReport,
}

#[derive(Deserialize)]
struct RunAssertionsHttpReq {
    #[serde(default)]
    assertions: Option<Vec<PolicyAssertionInput>>,
}

#[derive(Deserialize)]
struct ImportAssertionsQuery {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    replace: Option<bool>,
}

#[derive(Serialize)]
struct ImportAssertionsResp {
    imported: usize,
    mode: &'static str,
    assertions: Vec<PolicyAssertion>,
    report: AssertionReport,
}

#[derive(Deserialize)]
struct ProfileQuery {
    profile: Option<String>,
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
    #[serde(default)]
    target_id: Option<i64>,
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
    #[serde(default)]
    extra_aliases: std::collections::HashMap<String, Alias>,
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
pub(crate) struct MatrixDelta {
    pub src_zone: String,
    pub dst_zone: String,
    pub before: MatrixStatus,
    pub after: MatrixStatus,
}

#[derive(Serialize)]
pub(crate) struct WhatIfResult {
    pub score_before: u8,
    pub score_after: u8,
    pub matrix_deltas: Vec<MatrixDelta>,
    pub findings_added: Vec<AuditFinding>,
    pub findings_resolved: Vec<AuditFinding>,
    pub assertions_before: AssertionReport,
    pub assertions_after: AssertionReport,
    pub assertion_regressions: Vec<AssertionTransition>,
    pub assertion_fixes: Vec<AssertionTransition>,
    pub exposure_delta: ExposureDelta,
}

#[derive(Deserialize)]
struct PushPlanReq {
    rules: Vec<FilterRule>,
    #[serde(default)]
    target_id: Option<i64>,
    #[serde(default)]
    record_audit: Option<bool>,
}

#[derive(Serialize)]
struct PushPlanResp {
    plan: LivePushPlan,
    live_push_enabled: bool,
    target_configured: bool,
    target_id: Option<i64>,
    target_url: Option<String>,
    target_label: Option<String>,
    target_mismatch_warning: Option<String>,
    rollback_window_secs: u64,
    audit_id: Option<i64>,
}

#[derive(Deserialize)]
struct PushApplyReq {
    rules: Vec<FilterRule>,
    #[serde(default)]
    target_id: Option<i64>,
    #[serde(default)]
    force_override: Option<bool>,
    #[serde(default)]
    allow_target_mismatch: Option<bool>,
}

#[derive(Serialize)]
struct PushApplyResp {
    audit_id: i64,
    target_id: i64,
    target_url: String,
    mode: String,
    rollback_revision: Option<String>,
    rollback_supported: bool,
    savepoint_used: bool,
    rollback_window_secs: u64,
    expires_at: Option<String>,
    completed_ops: Vec<opnsense_client::OpnsenseFilterOpOutcome>,
    unsupported_legacy_count: usize,
    override_used: bool,
}

#[derive(Deserialize)]
struct PushConfirmReq {
    target_id: i64,
    rollback_revision: String,
    #[serde(default)]
    audit_id: Option<i64>,
}

#[derive(Serialize)]
struct PushConfirmResp {
    audit_id: Option<i64>,
    target_id: i64,
    rollback_revision: String,
    mode: String,
    confirmed: bool,
    probe: opnsense_client::OpnsenseProbeOutcome,
    detail: String,
}

#[derive(Deserialize)]
struct PushProbeReq {
    target_id: i64,
    #[serde(default)]
    rollback_revision: Option<String>,
}

#[derive(Serialize)]
struct PushProbeResp {
    target_id: i64,
    reachable: bool,
    latency_ms: u64,
    status_code: Option<u16>,
    detail: String,
    remaining_secs: u64,
    expired: bool,
    state: String,
    audit_id: Option<i64>,
}

#[derive(Deserialize)]
struct DiffQuery {
    a: i64,
    b: i64,
}

fn generate_csrf_token() -> Result<String, String> {
    let buf = auth::random_bytes::<24>()?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn generate_assertion_id() -> Result<String, String> {
    let buf = auth::random_bytes::<8>()?;
    let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("asrt-{hex}"))
}

fn check_csrf(st: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    let got = headers
        .get("x-gateview-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth::ct_eq_secret(st.auth.compare_key(), &st.csrf_token, got) {
        return Err((
            StatusCode::FORBIDDEN,
            "Missing or invalid X-Gateview-Token CSRF header".to_string(),
        ));
    }
    Ok(())
}

fn bundle_for(st: &AppState, id: i64, snap: FirewallSnapshot, profile: &ComplianceProfile) -> SnapshotBundle {
    let (acceptances, has_raw_xml, assertions, db_hosts, history_jsons) = {
        let db = st.db.lock().unwrap_or_else(|e| e.into_inner());
        let acc = db.list_acceptances().unwrap_or_default();
        let has_xml = snap.platform.supports_xml_patch()
            && db.get_raw_xml(id).ok().flatten().is_some();
        let asrts = db.list_assertions().unwrap_or_default();
        let hosts = db.list_hosts().unwrap_or_default();
        // Extract raw JSON strings under the DB lock; deserialize outside to avoid blocking the server.
        let hist = db
            .list_snapshot_jsons_for_host(&snap.hostname, 365)
            .unwrap_or_default();
        (acc, has_xml, asrts, hosts, hist)
    };
    let history: Vec<FirewallSnapshot> = history_jsons
        .iter()
        .filter_map(|json| serde_json::from_str::<FirewallSnapshot>(json).ok())
        .collect();
    let persisted_host_ips: Vec<String> = db_hosts.iter().map(|h| h.ip.clone()).collect();
    let host_dir = HostDirectory::merge(&snap.hosts, &db_hosts);
    let now_date = Utc::now().format("%Y-%m-%d").to_string();
    let audit = audit_snapshot_with_profile(&snap, profile, &acceptances, &now_date);
    let matrix = build_zone_matrix(&snap);
    let rule_activity = compute_rule_activity(&snap, &history);
    let activity_map: std::collections::HashMap<String, RuleActivity> = rule_activity
        .iter()
        .map(|a| (a.rule_id.clone(), a.clone()))
        .collect();
    let graph = build_topology_graph_with_activity(&snap, &matrix, Some(&activity_map));
    let assertion_report = evaluate_assertions(&snap, &assertions);
    let consolidations = find_consolidation_candidates(&snap);
    let exposure = build_exposure_board(&snap, &host_dir);
    SnapshotBundle {
        snapshot_id: id,
        has_raw_xml,
        live_push_enabled: st.live_push_enabled,
        snapshot: snap,
        audit,
        matrix,
        graph,
        assertions,
        assertion_report,
        hosts: host_dir.records,
        persisted_host_ips,
        rule_activity,
        consolidations,
        exposure,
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

fn rules_structurally_equal_ignoring_stats(a: &FilterRule, b: &FilterRule) -> bool {
    a.id == b.id
        && a.order == b.order
        && a.enabled == b.enabled
        && a.floating == b.floating
        && a.automatic == b.automatic
        && a.quick == b.quick
        && a.action == b.action
        && a.interface == b.interface
        && a.direction == b.direction
        && a.ip_family == b.ip_family
        && a.protocol == b.protocol
        && a.src == b.src
        && a.src_not == b.src_not
        && a.src_port == b.src_port
        && a.dst == b.dst
        && a.dst_not == b.dst_not
        && a.dst_port == b.dst_port
        && a.gateway == b.gateway
        && a.log == b.log
        && a.description == b.description
}

/// Strict structural equality covering ALL snapshot config fields except `captured_at`,
/// `active_states`, `state_limit`, and `rule.stats`. Never relies on `diff_snapshots` alone.
fn snapshots_structurally_equal_ignoring_stats(a: &FirewallSnapshot, b: &FirewallSnapshot) -> bool {
    if a.platform != b.platform
        || !a.hostname.eq_ignore_ascii_case(&b.hostname)
        || a.source != b.source
        || a.rules.len() != b.rules.len()
        || a.interfaces.len() != b.interfaces.len()
        || a.aliases.len() != b.aliases.len()
        || a.nat_rules.len() != b.nat_rules.len()
        || a.hosts.len() != b.hosts.len()
    {
        return false;
    }
    if !a
        .rules
        .iter()
        .zip(b.rules.iter())
        .all(|(ra, rb)| rules_structurally_equal_ignoring_stats(ra, rb))
    {
        return false;
    }
    // Serialize non-volatile config sections to compare interfaces, aliases, nat_rules, and hosts strictly.
    let eq_ifaces = serde_json::to_value(&a.interfaces).ok() == serde_json::to_value(&b.interfaces).ok();
    let eq_aliases = serde_json::to_value(&a.aliases).ok() == serde_json::to_value(&b.aliases).ok();
    let eq_nat = serde_json::to_value(&a.nat_rules).ok() == serde_json::to_value(&b.nat_rules).ok();
    let eq_hosts = serde_json::to_value(&a.hosts).ok() == serde_json::to_value(&b.hosts).ok();
    eq_ifaces && eq_aliases && eq_nat && eq_hosts
}

/// Returns true ONLY when every rule's live stat presence is preserved, no counter dropped
/// (pf reload / reboot), and no rule transitioned between zero-hit and active.
fn stats_safe_to_coalesce(prev: &FirewallSnapshot, next: &FirewallSnapshot) -> bool {
    if prev.rules.len() != next.rules.len() {
        return false;
    }
    for (p, n) in prev.rules.iter().zip(next.rules.iter()) {
        match (&p.stats, &n.stats) {
            (None, None) => {}
            (Some(ps), Some(ns)) => {
                if ns.evaluations < ps.evaluations
                    || ns.bytes < ps.bytes
                    || ns.packets < ps.packets
                {
                    return false;
                }
                if (ps.packets == 0) != (ns.packets == 0) {
                    return false;
                }
            }
            _ => return false, // Never let a transient stats outage wipe live counters
        }
    }
    true
}

fn same_utc_day(a: &str, b: &str) -> bool {
    let Ok(da) = DateTime::parse_from_rfc3339(a.trim()) else {
        return false;
    };
    let Ok(db) = DateTime::parse_from_rfc3339(b.trim()) else {
        return false;
    };
    da.with_timezone(&Utc).date_naive() == db.with_timezone(&Utc).date_naive()
}

/// Persists a synced OPNsense API snapshot into SQLite, coalescing unchanged same-UTC-day polls
/// in-place when all safety invariants hold, and otherwise inserting a new immutable row.
fn persist_synced_snapshot(
    db: &SnapshotDb,
    target: &FleetTarget,
    snap: &FirewallSnapshot,
    prev_snap_opt: Option<&FirewallSnapshot>,
    drift_status: &str,
) -> Result<(i64, bool), String> {
    if drift_status == "clean"
        && let Some(prev_id) = target.last_snapshot_id
        && let Some(prev) = prev_snap_opt
        && db.get_raw_xml(prev_id).ok().flatten().is_none()
        && db
            .get_snapshot_client_name(prev_id)
            .ok()
            .flatten()
            .is_some_and(|c| c.trim() == target.client_name.trim())
        && prev.source.starts_with("opnsense-api:")
        && snapshots_structurally_equal_ignoring_stats(prev, snap)
        && stats_safe_to_coalesce(prev, snap)
        && same_utc_day(&prev.captured_at, &snap.captured_at)
        && db.is_latest_snapshot_for_host(&snap.hostname, prev_id).unwrap_or(false)
        && db
            .has_earlier_stat_api_snapshot_for_host(&snap.hostname, prev_id)
            .unwrap_or(false)
        && db.update_snapshot_in_place(prev_id, snap)?
    {
        return Ok((prev_id, true));
    }
    let new_id = db.insert(snap, &target.client_name)?;
    Ok((new_id, false))
}

async fn sync_single_target(st: &Arc<AppState>, target: &FleetTarget) -> Result<FleetTarget, String> {
    {
        let mut inflight = st.in_flight_syncs.lock().unwrap_or_else(|e| e.into_inner());
        if !inflight.insert(target.id) {
            return Err("Sync already in progress for this target".to_string());
        }
    }
    let _sync_guard = SyncInFlightGuard {
        state: Arc::clone(st),
        target_id: target.id,
    };

    let now_iso = Utc::now().to_rfc3339();
    let now_date = Utc::now().format("%Y-%m-%d").to_string();
    let (key, secret) = match st.load_target_key_file(&target.key_file) {
        Ok(ks) => ks,
        Err(e) => {
            let _ = st
                .db
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_target_error(target.id, &now_iso, &e);
            return Err(e);
        }
    };

    let snap = match tokio::time::timeout(
        Duration::from_secs(60),
        opnsense_client::fetch_opnsense_snapshot(
            &target.url,
            &key,
            &secret,
            target.insecure_tls,
        ),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let _ = st
                .db
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_target_error(target.id, &now_iso, &e);
            return Err(e);
        }
        Err(_elapsed) => {
            let msg = "OPNsense sync timed out after 60s".to_string();
            let _ = st
                .db
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_target_error(target.id, &now_iso, &msg);
            return Err(msg);
        }
    };

    // Preserve lock ordering (`active_id` before `db`) when running bounded retention pruning.
    let active_id = *st.active_id.lock().unwrap_or_else(|e| e.into_inner());

    let (
        new_id,
        drift_status,
        drift_summary,
        score,
        findings_len,
        has_high_finding,
        alert_cfg,
        gitops_cfg,
        acceptances,
        assertions,
        db_hosts,
    ) = {
        let db = st.db.lock().unwrap_or_else(|e| e.into_inner());
        let prev_snap = target
            .last_snapshot_id
            .and_then(|pid| db.get(pid).ok().flatten());
        let acceptances = db.list_acceptances().unwrap_or_default();
        let assertions = db.list_assertions().unwrap_or_default();
        let db_hosts = db.list_hosts().unwrap_or_default();
        let audit = audit_snapshot_with_profile(&snap, &ComplianceProfile::Standard, &acceptances, &now_date);

        let (d_status, d_summary) = if let Some(ref prev) = prev_snap {
            let d = diff_snapshots(prev, &snap);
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

        let (new_id, coalesced) =
            persist_synced_snapshot(&db, target, &snap, prev_snap.as_ref(), &d_status)?;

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
        if !coalesced {
            let _ = db.prune_old_auto_snapshots(st.max_snapshots_per_host, active_id);
        }
        let alert_cfg = db.get_alert_settings().unwrap_or_default();
        let gitops_cfg = db.get_gitops_settings().unwrap_or_default();
        (
            new_id,
            d_status,
            d_summary,
            audit.score,
            audit.findings.len(),
            high,
            alert_cfg,
            gitops_cfg,
            acceptances,
            assertions,
            db_hosts,
        )
    };

    // Re-syncing live firewall state resolves any stale OutcomeUnknown marker for this target/URL.
    {
        let target_url_key = normalize_target_url_key(&target.url);
        let mut pushes = st.pending_pushes.lock().unwrap_or_else(|e| e.into_inner());
        pushes.retain(|&tid, p| {
            !((tid == target.id || p.target_url_key == target_url_key)
                && p.state == PendingPushState::OutcomeUnknown)
        });
    }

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

    if gitops_cfg.enabled && gitops_cfg.auto_commit_on_drift && drift_status == "drifted" {
        let input = gitops::GitOpsSnapshotInput {
            client_name: target.client_name.clone(),
            snapshot: snap.clone(),
            raw_xml: None,
            acceptances,
            assertions,
            db_hosts,
            reason: drift_summary.clone(),
        };
        let _ = run_gitops_backup_locked(st, gitops_cfg, input).await;
    }

    st.db
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_target(target.id)?
        .ok_or_else(|| "Target disappeared after sync".to_string())
}

async fn run_gitops_backup_locked(
    st: &Arc<AppState>,
    cfg: GitOpsSettings,
    input: gitops::GitOpsSnapshotInput,
) -> Result<gitops::GitOpsRunResult, String> {
    // Run inside a detached task owning `Arc<AppState>` so caller cancellation (HTTP disconnect
    // or outer timeout) can NEVER drop `gitops_lock` while `spawn_blocking` is still mutating
    // the Git-Ops worktree.
    let st_owned = Arc::clone(st);
    tokio::spawn(async move {
        let _guard = st_owned.gitops_lock.lock().await;
        let base_dir = st_owned.gitops_base_dir.clone();
        let res = tokio::task::spawn_blocking(move || {
            gitops::execute_gitops_backup(&base_dir, &cfg, &input)
        })
        .await
        .map_err(|e| format!("Git-Ops worker failed: {e}"))?;

        match res {
            Ok(ok) => {
                let _ = st_owned
                    .db
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .update_gitops_run_result(
                        ok.commit_sha.as_deref(),
                        ok.commit_at.as_deref(),
                        None,
                    );
                Ok(ok)
            }
            Err(err) => {
                let _ = st_owned
                    .db
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .update_gitops_run_result(None, None, Some(&err));
                Err(err)
            }
        }
    })
    .await
    .map_err(|e| format!("Git-Ops coordinator task failed: {e}"))?
}

enum CliCommand {
    ServeHttp,
    RunMcp(mcp::McpOptions),
    ShowHelp,
}

fn parse_cli_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliCommand, String> {
    let mut iter = args.into_iter().skip(1);
    let mut mcp_mode = false;
    let mut snapshot_xml: Option<PathBuf> = None;
    let mut snapshot_config: Option<PathBuf> = None;
    let mut db_path: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        if arg == "--help" || arg == "-h" {
            return Ok(CliCommand::ShowHelp);
        } else if arg == "--mcp" {
            mcp_mode = true;
        } else if arg == "--snapshot-xml" {
            let val = iter
                .next()
                .ok_or_else(|| "Missing path value after --snapshot-xml".to_string())?;
            snapshot_xml = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--snapshot-xml=") {
            if val.is_empty() {
                return Err("Empty path value for --snapshot-xml=".to_string());
            }
            snapshot_xml = Some(PathBuf::from(val));
        } else if arg == "--snapshot-config" {
            let val = iter
                .next()
                .ok_or_else(|| "Missing path value after --snapshot-config".to_string())?;
            snapshot_config = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--snapshot-config=") {
            if val.is_empty() {
                return Err("Empty path value for --snapshot-config=".to_string());
            }
            snapshot_config = Some(PathBuf::from(val));
        } else if arg == "--db" {
            let val = iter
                .next()
                .ok_or_else(|| "Missing path value after --db".to_string())?;
            db_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--db=") {
            if val.is_empty() {
                return Err("Empty path value for --db=".to_string());
            }
            db_path = Some(PathBuf::from(val));
        } else {
            return Err(format!("Unknown argument: {arg}"));
        }
    }

    if !mcp_mode && (snapshot_xml.is_some() || snapshot_config.is_some() || db_path.is_some()) {
        return Err("--snapshot-config, --snapshot-xml, and --db require --mcp".to_string());
    }
    if snapshot_xml.is_some() && snapshot_config.is_some() {
        return Err("Specify either --snapshot-config or --snapshot-xml, not both".to_string());
    }

    if mcp_mode {
        Ok(CliCommand::RunMcp(mcp::McpOptions {
            snapshot_xml,
            snapshot_config,
            db_path,
        }))
    } else {
        Ok(CliCommand::ServeHttp)
    }
}

fn print_usage() {
    eprintln!(
        "Gateview {}\n\nUsage:\n  gateview [--mcp [--snapshot-config <path> | --snapshot-xml <path>] [--db <path>]]\n\nOptions:\n  --mcp                      Run read-only MCP JSON-RPC 2.0 server over stdio\n  --snapshot-config <path>   Evaluate any supported firewall config (OPNsense/pfSense XML, UniFi JSON, MikroTik .rsc, EdgeOS/VyOS config.boot, Proxmox .fw, nftables/UFW, Tailscale .hujson)\n  --snapshot-xml <path>      Alias for --snapshot-config (backward compatible)\n  --db <path>                Read-only SQLite database path override in --mcp mode\n  -h, --help                 Print this help message",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let cmd = match parse_cli_args(std::env::args()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}");
            print_usage();
            std::process::exit(2);
        }
    };

    match cmd {
        CliCommand::ShowHelp => {
            print_usage();
            return;
        }
        CliCommand::RunMcp(opts) => {
            if let Err(e) = mcp::run_mcp_stdio(opts) {
                eprintln!("gateview --mcp error: {e}");
                std::process::exit(1);
            }
            return;
        }
        CliCommand::ServeHttp => {}
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to start Tokio runtime");
    rt.block_on(serve_http());
}

async fn serve_http() {
    let bind_addr = std::env::var("GATEVIEW_BIND")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1:8787".to_string());

    let auth_cfg = match auth::AuthConfig::from_process_env(&bind_addr) {
        Ok(cfg) => Arc::new(cfg),
        Err(e) => {
            eprintln!("Gateview startup error: {e}");
            std::process::exit(1);
        }
    };
    if auth_cfg.weak_token_warning() {
        eprintln!(
            "Warning: GATEVIEW_AUTH_TOKEN is shorter than {} characters; use a 16+ character random token for production.",
            auth::RECOMMENDED_MIN_TOKEN_LEN
        );
    }
    if let Some(hdr) = auth_cfg.proxy_header() {
        eprintln!(
            "Auth guard enabled via trusted proxy header '{hdr}'. Ensure your reverse proxy strips any client-supplied '{hdr}' header."
        );
    }

    let live_push_enabled = std::env::var("GATEVIEW_ENABLE_LIVE_PUSH")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let max_snapshots_per_host = std::env::var("GATEVIEW_MAX_SNAPSHOTS_PER_HOST")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.max(10))
        .unwrap_or(db::DEFAULT_MAX_SNAPSHOTS_PER_HOST);

    let db = SnapshotDb::open_default().expect("failed to open gateview SQLite database");
    let _ = db.reconcile_stale_pending_pushes();
    let csrf_token = generate_csrf_token().expect("failed reading OS CSPRNG for CSRF token");
    let gitops_base_dir = gitops::default_gitops_base_dir();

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

    let existing_snaps = db
        .list()
        .expect("failed reading existing snapshots from SQLite database");

    let live_boot_snap = if let Some(ref url) = opnsense_url {
        if std::path::Path::new(&default_key).exists() {
            match opnsense_client::load_key_file(&default_key) {
                Ok((k, s)) => match opnsense_client::fetch_opnsense_snapshot(url, &k, &s, false).await {
                    Ok(snap) => {
                        println!(
                            "Synced live OPNsense snapshot from {} ({} rules)",
                            url,
                            snap.rules.len()
                        );
                        Some(snap)
                    }
                    Err(e) => {
                        eprintln!("Live OPNsense startup sync skipped ({e})");
                        None
                    }
                },
                Err(e) => {
                    eprintln!("Live OPNsense startup key load skipped ({e})");
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    // Reuse the latest existing DB snapshot on restart instead of duplicating SAMPLE_XML on every boot.
    let (initial_id, initial_snap) = if let Some(live_snap) = live_boot_snap {
        let id = db
            .insert_with_xml(&live_snap, "Homelab", None)
            .expect("failed inserting startup live snapshot");
        (id, live_snap)
    } else if let Some(latest) = existing_snaps.first()
        && let Some(loaded) = db
            .get(latest.id)
            .expect("failed loading latest existing snapshot")
    {
        (latest.id, loaded)
    } else {
        let sample = parse_config_xml(
            SAMPLE_XML,
            "fixture:opnsense-sample.xml",
            &Utc::now().to_rfc3339(),
        )
        .expect("sample fixture valid");
        let id = db
            .insert_with_xml(&sample, "Homelab", Some(SAMPLE_XML))
            .expect("failed seeding initial sample snapshot");
        (id, sample)
    };
    let geoip_resolver = geoip::GeoIpResolver::load_default();
    if let Some(ref p) = geoip_resolver.status().path {
        println!("Loaded local GeoIP MMDB from {p}");
    }
    let state = Arc::new(AppState {
        db: Mutex::new(db),
        active_id: Mutex::new(initial_id),
        active: Mutex::new(initial_snap),
        csrf_token,
        auth: Arc::clone(&auth_cfg),
        live_push_enabled,
        gitops_base_dir,
        gitops_lock: tokio::sync::Mutex::new(()),
        in_flight_syncs: Mutex::new(std::collections::HashSet::new()),
        geoip_resolver,
        pending_pushes: Mutex::new(std::collections::HashMap::new()),
        rollback_window_secs: 60,
        apply_timeout_secs: 15,
        max_snapshots_per_host,
        #[cfg(test)]
        key_dir_override: None,
    });

    // Background scheduled polling + state reaper + SQLite maintenance task (60s cadence)
    let bg_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await; // skip immediate tick on boot
        let mut tick_count: u64 = 0;
        loop {
            interval.tick().await;
            tick_count = tick_count.wrapping_add(1);

            // 1. Reap expired/terminal in-memory pending_pushes (never touch Staging/Confirming)
            reap_pending_pushes(&bg_state);

            // 2. Poll due fleet targets with per-target panic isolation and 60s timeout
            let targets = bg_state
                .db
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .list_targets()
                .unwrap_or_default();
            let now = Utc::now();
            for t in targets {
                if t.poll_interval_mins <= 0 {
                    continue;
                }
                let due = match t
                    .last_sync_at
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                {
                    None => true,
                    Some(last) => (now - last.with_timezone(&Utc)).num_minutes() >= t.poll_interval_mins,
                };
                if !due {
                    continue;
                }
                let already_running = bg_state
                    .in_flight_syncs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&t.id);
                if already_running {
                    continue;
                }
                let st_task = Arc::clone(&bg_state);
                let tid = t.id;
                // OPNsense fetch is bounded to 60s inside `sync_single_target`, and Git-Ops
                // has its own 30s local / 45s push timeouts while holding `gitops_lock` in a
                // detached task. Running `sync_single_target` directly inside a spawned task
                // isolates panics without cancelling `SyncInFlightGuard` mid-Git-Ops.
                let handle = tokio::spawn(async move { sync_single_target(&st_task, &t).await });
                if let Err(join_err) = handle.await {
                    let ts = Utc::now().to_rfc3339();
                    let _ = bg_state
                        .db
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .update_target_error(
                            tid,
                            &ts,
                            &format!("Scheduled poll task failed: {join_err}"),
                        );
                }
            }

            // 3. Hourly bounded retention & SQLite maintenance (PRAGMA optimize / WAL checkpoint)
            if tick_count.is_multiple_of(60) {
                let active_id = *bg_state.active_id.lock().unwrap_or_else(|e| e.into_inner());
                let db = bg_state.db.lock().unwrap_or_else(|e| e.into_inner());
                let _ = db.prune_old_auto_snapshots(bg_state.max_snapshots_per_host, active_id);
                let _ = db.prune_old_push_audit_rows(db::DEFAULT_MAX_PUSH_AUDIT_ROWS);
                db.run_maintenance();
            }
        }
    });

    let app = build_app(Arc::clone(&state));

    let url = format!("http://{bind_addr}");
    let no_browser = std::env::var("GATEVIEW_NO_BROWSER").as_deref() == Ok("1");
    let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            if auth::is_loopback_bind(&bind_addr) && !no_browser {
                println!("Gateview is already running at {url}; opening browser.");
                open_browser(&url);
                return;
            }
            eprintln!("Gateview failed to bind {bind_addr}: address already in use");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("Gateview failed to bind listener {bind_addr}: {e}");
            std::process::exit(1);
        }
    };
    if let Ok(local_addr) = listener.local_addr()
        && !local_addr.ip().is_loopback()
        && !auth_cfg.is_enabled()
    {
        drop(listener);
        eprintln!(
            "Gateview startup error: '{bind_addr}' resolved to non-loopback address {local_addr} without authentication; refusing to start."
        );
        std::process::exit(1);
    }
    println!(
        "Gateview running at {url} (auth: {}, live_push: {})",
        auth_cfg.auth_meta_value(),
        if live_push_enabled { "experimental-enabled" } else { "disabled" }
    );
    let open_url = url.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        open_browser(&open_url);
    });
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("server failed");
    state
        .db
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .run_maintenance();
}

fn reap_pending_pushes(st: &AppState) {
    let now_inst = tokio::time::Instant::now();
    let linger = Duration::from_secs(900); // keep terminal states 15m for late UI probes
    let mut expired_to_mark: Vec<(i64, String)> = Vec::new();
    let mut active_confirming_ids: std::collections::HashSet<i64> = std::collections::HashSet::new();

    {
        let mut map = st.pending_pushes.lock().unwrap_or_else(|e| e.into_inner());
        let mut remove_keys: Vec<i64> = Vec::new();
        for (&tid, p) in map.iter_mut() {
            match p.state {
                PendingPushState::Staging => {}
                PendingPushState::Confirming => {
                    active_confirming_ids.insert(p.audit_id);
                }
                PendingPushState::AwaitingConfirm => {
                    if now_inst >= p.deadline {
                        p.state = PendingPushState::Expired;
                        expired_to_mark.push((p.audit_id, p.rollback_revision.clone()));
                        if now_inst >= p.deadline + linger {
                            remove_keys.push(tid);
                        }
                    }
                }
                PendingPushState::Confirmed
                | PendingPushState::Expired
                | PendingPushState::OutcomeUnknown => {
                    if now_inst >= p.deadline + linger {
                        remove_keys.push(tid);
                    }
                }
            }
        }
        for k in remove_keys {
            map.remove(&k);
        }
    }

    let db = st.db.lock().unwrap_or_else(|e| e.into_inner());
    for (aid, rev) in expired_to_mark {
        let _ = db.update_push_audit_status(
            aid,
            "expired_unverified",
            Some(&rev),
            None,
            "Confirmation window expired without confirmation; remote rollback was not independently verified. Re-sync firewall to confirm state.",
        );
    }
    let _ = db.reconcile_expired_applied_pushes(&active_confirming_ids, 120);
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn is_public_route(method: &Method, path: &str) -> bool {
    match path {
        "/api/health" | "/login" | "/theme.js" | "/app.css" => {
            matches!(*method, Method::GET | Method::HEAD)
        }
        "/api/auth/login" => *method == Method::POST,
        _ => false,
    }
}

async fn auth_and_cache_middleware(
    State(st): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let peer_ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());

    if st.auth.is_enabled() && !is_public_route(&method, &path) {
        let now = auth::now_unix_secs();
        if !st.auth.is_authenticated(req.headers(), now, peer_ip) {
            if (path == "/" || path == "/index.html")
                && matches!(method, Method::GET | Method::HEAD)
                && st.auth.token_auth_enabled()
            {
                let had_stale_cookie = st.auth.has_session_cookie(req.headers());
                let location = if had_stale_cookie {
                    "/login?error=expired"
                } else {
                    "/login"
                };
                let mut resp = (
                    StatusCode::FOUND,
                    [
                        (header::LOCATION, location),
                        (header::CACHE_CONTROL, "no-store"),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    ],
                )
                    .into_response();
                if had_stale_cookie {
                    let is_secure = st.auth.is_request_secure(req.headers(), peer_ip);
                    let clear = st.auth.clear_session_cookie(is_secure);
                    if let Ok(hdr_val) = HeaderValue::from_str(&clear) {
                        resp.headers_mut().insert(header::SET_COOKIE, hdr_val);
                    }
                }
                return resp;
            }
            return (
                StatusCode::UNAUTHORIZED,
                [
                    (header::WWW_AUTHENTICATE, "Bearer realm=\"Gateview\""),
                    (header::CACHE_CONTROL, "no-store"),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                ],
                Json(serde_json::json!({ "error": "Authentication required" })),
            )
                .into_response();
        }
    }

    let mut resp = next.run(req).await;
    if path.starts_with("/api/") {
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        resp.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
    }
    resp
}

fn build_app(state: Arc<AppState>) -> Router {
    let upload_route = Router::new()
        .route("/api/upload-xml", post(upload_config))
        .route("/api/upload-config", post(upload_config))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024));

    Router::new()
        .route("/api/health", get(health_probe))
        .route("/login", get(serve_login))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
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
        .route("/api/whatif/push-plan", post(whatif_push_plan))
        .route("/api/whatif/push-apply", post(whatif_push_apply))
        .route("/api/whatif/push-confirm", post(whatif_push_confirm))
        .route("/api/whatif/push-probe", post(whatif_push_probe))
        .route("/api/push-audit", get(list_push_audit_http))
        .route("/api/xml/export", post(export_patched_xml))
        .route("/api/assertions", get(list_assertions).post(create_assertion))
        .route("/api/assertions/run", post(run_assertions_http))
        .route("/api/assertions/import", post(import_assertions_http))
        .route(
            "/api/assertions/{id}",
            put(update_assertion).delete(delete_assertion),
        )
        .route("/api/hosts", get(list_hosts_http))
        .route("/api/hosts/import", post(import_hosts_http))
        .route("/api/hosts/{ip}", delete(delete_host_http))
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
        .route("/api/gitops/config", get(get_gitops_config).put(save_gitops_config))
        .route("/api/gitops/run", post(run_gitops_http))
        .route("/api/export/markdown", get(export_markdown))
        .route("/api/export/report", get(export_html_report))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_and_cache_middleware,
        ))
        .layer(CompressionLayer::new())
        .with_state(state)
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
    cache_control: &'static str,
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
                (header::CACHE_CONTROL, cache_control),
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
            (header::CACHE_CONTROL, cache_control),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

async fn health_probe() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Json(serde_json::json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION")
        })),
    )
}

#[derive(Deserialize)]
struct LoginQuery {
    #[serde(default)]
    error: Option<String>,
}

async fn serve_login(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    Query(q): Query<LoginQuery>,
) -> Response {
    let peer_ip = ext
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    if !st.auth.is_enabled() || st.auth.is_authenticated(&headers, auth::now_unix_secs(), peer_ip) {
        return (
            StatusCode::FOUND,
            [
                (header::LOCATION, "/"),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
        )
            .into_response();
    }
    let err_code = if !st.auth.token_auth_enabled() {
        Some("disabled")
    } else {
        q.error.as_deref()
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_SECURITY_POLICY, CSP_HEADER),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(auth::render_login_html(err_code)),
    )
        .into_response()
}

#[derive(Deserialize)]
struct LoginPayload {
    token: String,
}

fn percent_decode_form_component(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn decode_form_token(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    for pair in text.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && percent_decode_form_component(k).as_deref() == Some("token")
        {
            return percent_decode_form_component(v);
        }
    }
    None
}

async fn auth_login(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Bytes,
) -> Response {
    let peer_ip = ext
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let is_json = ct.to_ascii_lowercase().contains("application/json");

    if !st.auth.token_auth_enabled() {
        if is_json {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Token authentication is not configured"})),
            )
                .into_response();
        }
        return (
            StatusCode::SEE_OTHER,
            [(header::LOCATION, "/login?error=disabled")],
        )
            .into_response();
    }

    let provided = if is_json {
        serde_json::from_slice::<LoginPayload>(&body)
            .ok()
            .map(|p| p.token)
    } else {
        decode_form_token(&body)
    };
    let Some(provided) = provided else {
        if is_json {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Malformed login payload"})),
            )
                .into_response();
        }
        return (
            StatusCode::SEE_OTHER,
            [(header::LOCATION, "/login?error=invalid")],
        )
            .into_response();
    };

    if !st.auth.verify_token(provided.trim()) {
        if is_json {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "Invalid access token"})),
            )
                .into_response();
        }
        return (
            StatusCode::SEE_OTHER,
            [(header::LOCATION, "/login?error=invalid")],
        )
            .into_response();
    }

    let is_secure = st.auth.is_request_secure(&headers, peer_ip);
    let cookie = match st.auth.mint_session_cookie(auth::now_unix_secs(), is_secure) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": e})),
            )
                .into_response();
        }
    };

    let Ok(cookie_hdr) = HeaderValue::from_str(&cookie) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if is_json {
        let mut resp = (
            StatusCode::OK,
            Json(serde_json::json!({"authenticated": true})),
        )
            .into_response();
        resp.headers_mut().insert(header::SET_COOKIE, cookie_hdr);
        resp
    } else {
        let mut resp = (
            StatusCode::SEE_OTHER,
            [(header::LOCATION, "/")],
        )
            .into_response();
        resp.headers_mut().insert(header::SET_COOKIE, cookie_hdr);
        resp
    }
}

async fn auth_logout(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Response, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let peer_ip = ext
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    let is_secure = st.auth.is_request_secure(&headers, peer_ip);
    let clear = st.auth.clear_session_cookie(is_secure);
    let cookie_hdr = HeaderValue::from_str(&clear)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut resp = (
        StatusCode::OK,
        Json(serde_json::json!({"authenticated": false})),
    )
        .into_response();
    resp.headers_mut().insert(header::SET_COOKIE, cookie_hdr);
    Ok(resp)
}

async fn serve_index(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let injected = INDEX_HTML.replace(
        "<meta charset=\"UTF-8\" />",
        &format!(
            "<meta charset=\"UTF-8\" />\n<meta name=\"gateview-csrf\" content=\"{}\" />\n<meta name=\"gateview-auth\" content=\"{}\" />\n<meta name=\"gateview-live-push\" content=\"{}\" />",
            st.csrf_token,
            st.auth.auth_meta_value(),
            if st.live_push_enabled { "enabled" } else { "disabled" }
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
        "public, no-cache",
    )
}

async fn serve_app_css(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "text/css; charset=utf-8",
        APP_CSS,
        ETAG.get_or_init(|| fnv1a_etag(APP_CSS.as_bytes())),
        "public, no-cache",
    )
}

async fn serve_app_js(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        APP_JS,
        ETAG.get_or_init(|| fnv1a_etag(APP_JS.as_bytes())),
        "private, no-cache",
    )
}

async fn serve_topology_js(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        TOPOLOGY_JS,
        ETAG.get_or_init(|| fnv1a_etag(TOPOLOGY_JS.as_bytes())),
        "private, no-cache",
    )
}

async fn serve_world_110m_js(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        WORLD_110M_JS,
        ETAG.get_or_init(|| fnv1a_etag(WORLD_110M_JS.as_bytes())),
        "private, no-cache",
    )
}

async fn serve_geoip_js(headers: HeaderMap) -> Response {
    static ETAG: OnceLock<String> = OnceLock::new();
    serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        GEOIP_JS,
        ETAG.get_or_init(|| fnv1a_etag(GEOIP_JS.as_bytes())),
        "private, no-cache",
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

async fn upload_config(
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

    let hdr_filename = headers
        .get("x-gateview-filename")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("uploaded-config")
        .to_string();
    let hdr_client = headers
        .get("x-gateview-client")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let (raw_config, filename, client_name) = if ct.contains("application/json") {
        // Support wrapper DTOs (`{"config": ...}`, `{"xml": ...}`, `{"content": ...}`) AND raw
        // firewall JSON payloads (e.g. UniFi ZBF JSON posted directly with application/json).
        let text = String::from_utf8(body.to_vec())
            .map_err(|_| (StatusCode::BAD_REQUEST, "Config must be valid UTF-8".to_string()))?;
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
            && let Some(obj) = val.as_object()
            && let Some(payload) = obj
                .get("config")
                .or_else(|| obj.get("xml"))
                .or_else(|| obj.get("content"))
                .and_then(|v| v.as_str())
        {
            let fname = obj
                .get("filename")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or(hdr_filename);
            let client = obj
                .get("client_name")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or(hdr_client);
            (payload.to_string(), fname, client)
        } else {
            (text, hdr_filename, hdr_client)
        }
    } else {
        let text = String::from_utf8(body.to_vec())
            .map_err(|_| (StatusCode::BAD_REQUEST, "Config must be valid UTF-8".to_string()))?;
        (text, hdr_filename, hdr_client)
    };

    let safe_filename = filename
        .rsplit(['/', '\\'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("uploaded-config");
    let snap = parse_firewall_config(
        &raw_config,
        safe_filename,
        &client_name,
        &Utc::now().to_rfc3339(),
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    // Only store raw_xml for genuine OPNsense/pfSense XML snapshots so non-XML platforms never
    // expose XML patch/export buttons.
    let raw_xml_opt = if snap.platform.supports_xml_patch() {
        Some(raw_config.as_str())
    } else {
        None
    };

    let id = st
        .db
        .lock()
        .unwrap()
        .insert_with_xml(&snap, &client_name, raw_xml_opt)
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

// ---- Policy Assertions Routes ----
async fn list_assertions(
    State(st): State<Arc<AppState>>,
) -> Result<Json<AssertionsBundle>, (StatusCode, String)> {
    let assertions = st
        .db
        .lock()
        .unwrap()
        .list_assertions()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let snap = st.active.lock().unwrap().clone();
    let report = evaluate_assertions(&snap, &assertions);
    Ok(Json(AssertionsBundle {
        schema: ASSERTIONS_SCHEMA_V1,
        assertions,
        report,
    }))
}

async fn create_assertion(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(input): Json<PolicyAssertionInput>,
) -> Result<(StatusCode, Json<PolicyAssertion>), (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let fallback_id = generate_assertion_id()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let validated = validate_assertion_input(input, Some(&fallback_id))
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let db = st.db.lock().unwrap();
    if db
        .get_assertion(&validated.id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .is_some()
    {
        return Err((
            StatusCode::CONFLICT,
            format!("Assertion '{}' already exists", validated.id),
        ));
    }
    let created = db
        .insert_assertion(&validated)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn update_assertion(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut input): Json<PolicyAssertionInput>,
) -> Result<Json<PolicyAssertion>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    input.id = Some(id.clone());
    let validated =
        validate_assertion_input(input, Some(&id)).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let updated = st
        .db
        .lock()
        .unwrap()
        .update_assertion(&id, &validated)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("Assertion '{id}' not found")))?;
    Ok(Json(updated))
}

async fn delete_assertion(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let deleted = st
        .db
        .lock()
        .unwrap()
        .delete_assertion(&id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, format!("Assertion '{id}' not found")))
    }
}

async fn run_assertions_http(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<AssertionReport>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let list = if body.iter().all(|b| b.is_ascii_whitespace()) {
        st.db
            .lock()
            .unwrap()
            .list_assertions()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
    } else {
        let req: RunAssertionsHttpReq = serde_json::from_slice(&body)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON: {e}")))?;
        if let Some(inputs) = req.assertions {
            if inputs.len() > pf_core::assertions::MAX_ASSERTIONS_BATCH {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "Assertion batch exceeds maximum of {} items",
                        pf_core::assertions::MAX_ASSERTIONS_BATCH
                    ),
                ));
            }
            let mut out = Vec::with_capacity(inputs.len());
            for (idx, item) in inputs.into_iter().enumerate() {
                let fb = format!("adhoc-{}", idx + 1);
                let v = validate_assertion_input(item, Some(&fb))
                    .map_err(|e| (StatusCode::BAD_REQUEST, format!("Assertion #{}: {e}", idx + 1)))?;
                out.push(v);
            }
            out
        } else {
            st.db
                .lock()
                .unwrap()
                .list_assertions()
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        }
    };
    let snap = st.active.lock().unwrap().clone();
    Ok(Json(evaluate_assertions(&snap, &list)))
}

async fn import_assertions_http(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ImportAssertionsQuery>,
    body: Bytes,
) -> Result<Json<ImportAssertionsResp>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let raw_str = std::str::from_utf8(&body)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Import payload must be valid UTF-8".to_string()))?;
    let val: serde_json::Value = serde_json::from_str(raw_str)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Malformed JSON: {e}")))?;

    let mut replace = q.replace.unwrap_or(false)
        || q.mode
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("replace"));

    let suite_json = if let Some(obj) = val.as_object()
        && obj.contains_key("suite")
    {
        if let Some(m) = obj.get("mode").and_then(|v| v.as_str()) {
            match m.trim().to_ascii_lowercase().as_str() {
                "replace" => replace = true,
                "merge" => replace = false,
                other => {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("Invalid import mode '{other}': must be 'merge' or 'replace'"),
                    ));
                }
            }
        }
        if let Some(s) = obj.get("suite").and_then(|v| v.as_str()) {
            s.to_string()
        } else if let Some(suite_val) = obj.get("suite") {
            serde_json::to_string(suite_val)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid suite JSON: {e}")))?
        } else {
            return Err((StatusCode::BAD_REQUEST, "Missing suite payload".to_string()));
        }
    } else {
        raw_str.to_string()
    };

    let mut id_gen_err: Option<String> = None;
    let validated = import_assertions_json_with_ids(&suite_json, |idx| {
        match generate_assertion_id() {
            Ok(id) => id,
            Err(e) => {
                id_gen_err = Some(e);
                format!("asrt-err-{idx}")
            }
        }
    })
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    if let Some(err) = id_gen_err {
        return Err((StatusCode::INTERNAL_SERVER_ERROR, err));
    }

    let (imported, assertions) = {
        let mut db = st.db.lock().unwrap();
        let count = db
            .import_assertions(&validated, replace)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let all = db
            .list_assertions()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        (count, all)
    };
    let snap = st.active.lock().unwrap().clone();
    let report = evaluate_assertions(&snap, &assertions);

    Ok(Json(ImportAssertionsResp {
        imported,
        mode: if replace { "replace" } else { "merge" },
        assertions,
        report,
    }))
}

// ---- Host Directory Routes ----
async fn list_hosts_http(
    State(st): State<Arc<AppState>>,
) -> Result<Json<HostsBundle>, (StatusCode, String)> {
    let db_hosts = st
        .db
        .lock()
        .unwrap()
        .list_hosts()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let snap_hosts = st.active.lock().unwrap().hosts.clone();
    let persisted_ips: Vec<String> = db_hosts.iter().map(|h| h.ip.clone()).collect();
    let merged = HostDirectory::merge(&snap_hosts, &db_hosts);
    let mut counts_by_source = std::collections::BTreeMap::new();
    for h in &merged.records {
        *counts_by_source
            .entry(h.source.as_str().to_string())
            .or_insert(0usize) += 1;
    }
    Ok(Json(HostsBundle {
        hosts: merged.records,
        persisted_ips,
        counts_by_source,
    }))
}

async fn import_hosts_http(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ImportHostsQuery>,
    body: Bytes,
) -> Result<Json<ImportHostsResp>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let raw_str = std::str::from_utf8(&body)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Host import payload must be valid UTF-8".to_string()))?;
    let parsed = parse_hosts_import_json(raw_str).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let replace = if let Some(ref m) = q.mode {
        m.eq_ignore_ascii_case("replace")
    } else if let Some(r) = q.replace {
        r
    } else {
        parsed.replace
    };

    let (imported, db_hosts) = {
        let mut db = st.db.lock().unwrap();
        let cnt = db
            .upsert_hosts(&parsed.records, replace)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let all = db
            .list_hosts()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        (cnt, all)
    };
    let snap_hosts = st.active.lock().unwrap().hosts.clone();
    let persisted_ips: Vec<String> = db_hosts.iter().map(|h| h.ip.clone()).collect();
    let merged = HostDirectory::merge(&snap_hosts, &db_hosts);
    Ok(Json(ImportHostsResp {
        imported,
        format: parsed.format,
        mode: if replace { "replace" } else { "merge" },
        hosts: merged.records,
        persisted_ips,
    }))
}

async fn delete_host_http(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(ip): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let deleted = st
        .db
        .lock()
        .unwrap()
        .delete_host(&ip)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((
            StatusCode::NOT_FOUND,
            format!("Persisted host entry for '{ip}' not found"),
        ))
    }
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
    if let Some(exp) = req.expires_at.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = exp.as_bytes();
        let valid_ymd = bytes.len() == 10
            && bytes[0..4].iter().all(u8::is_ascii_digit)
            && bytes[4] == b'-'
            && bytes[5..7].iter().all(u8::is_ascii_digit)
            && bytes[7] == b'-'
            && bytes[8..10].iter().all(u8::is_ascii_digit);
        if !valid_ymd {
            return Err((
                StatusCode::BAD_REQUEST,
                "expires_at must be an ASCII YYYY-MM-DD date".into(),
            ));
        }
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

// ---- Git-Ops Drift Backup Routes ----
#[derive(Deserialize)]
struct SaveGitOpsConfigReq {
    enabled: bool,
    #[serde(default)]
    repo_subdir: String,
    author_name: String,
    author_email: String,
    branch: String,
    auto_commit_on_drift: bool,
    auto_push: bool,
}

#[derive(Deserialize, Default)]
struct RunGitOpsReq {
    #[serde(default)]
    snapshot_id: Option<i64>,
    #[serde(default)]
    reason: Option<String>,
}

async fn get_gitops_config(
    State(st): State<Arc<AppState>>,
) -> Result<Json<GitOpsSettings>, (StatusCode, String)> {
    let cfg = st
        .db
        .lock()
        .unwrap()
        .get_gitops_settings()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(cfg))
}

async fn save_gitops_config(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SaveGitOpsConfigReq>,
) -> Result<Json<GitOpsSettings>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let candidate = GitOpsSettings {
        enabled: req.enabled,
        repo_subdir: req.repo_subdir,
        author_name: req.author_name,
        author_email: req.author_email,
        branch: req.branch,
        auto_commit_on_drift: req.auto_commit_on_drift,
        auto_push: req.auto_push,
        last_commit_sha: None,
        last_commit_at: None,
        last_error: None,
    };
    let validated = gitops::validate_gitops_settings(&candidate, &st.gitops_base_dir)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let saved = st
        .db
        .lock()
        .unwrap()
        .save_gitops_settings(&validated)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(saved))
}

async fn run_gitops_http(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let req: RunGitOpsReq = if body.is_empty() {
        RunGitOpsReq::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {e}")))?
    };

    let (cfg, input) = {
        let db = st.db.lock().unwrap();
        let cfg = db
            .get_gitops_settings()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        let snap_id = req.snapshot_id.unwrap_or_else(|| *st.active_id.lock().unwrap());
        let snap = if req.snapshot_id.is_some() {
            db.get(snap_id)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
                .ok_or_else(|| (StatusCode::NOT_FOUND, format!("Snapshot {snap_id} not found")))?
        } else {
            st.active.lock().unwrap().clone()
        };
        let client_name = db
            .get_snapshot_client_name(snap_id)
            .ok()
            .flatten()
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        let raw_xml = db.get_raw_xml(snap_id).ok().flatten();
        let acceptances = db.list_acceptances().unwrap_or_default();
        let assertions = db.list_assertions().unwrap_or_default();
        let db_hosts = db.list_hosts().unwrap_or_default();
        let reason = req
            .reason
            .unwrap_or_else(|| "manual backup trigger".to_string());
        (
            cfg,
            gitops::GitOpsSnapshotInput {
                client_name,
                snapshot: snap,
                raw_xml,
                acceptances,
                assertions,
                db_hosts,
                reason,
            },
        )
    };

    let result = run_gitops_backup_locked(&st, cfg, input)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let updated_cfg = st
        .db
        .lock()
        .unwrap()
        .get_gitops_settings()
        .unwrap_or_default();
    Ok(Json(serde_json::json!({
        "result": result,
        "config": updated_cfg
    })))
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

pub(crate) fn compute_whatif(
    base: &FirewallSnapshot,
    modified_rules: Vec<FilterRule>,
    extra_aliases: &std::collections::HashMap<String, Alias>,
    profile: &ComplianceProfile,
    acceptances: &[RiskAcceptance],
    assertions: &[PolicyAssertion],
    now_date: &str,
) -> WhatIfResult {
    let host_dir = HostDirectory::from_records(base.hosts.clone());
    compute_whatif_with_hosts(
        base,
        modified_rules,
        extra_aliases,
        profile,
        acceptances,
        assertions,
        &host_dir,
        now_date,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_whatif_with_hosts(
    base: &FirewallSnapshot,
    modified_rules: Vec<FilterRule>,
    extra_aliases: &std::collections::HashMap<String, Alias>,
    profile: &ComplianceProfile,
    acceptances: &[RiskAcceptance],
    assertions: &[PolicyAssertion],
    hosts: &HostDirectory,
    now_date: &str,
) -> WhatIfResult {
    let mut after_snap = base.clone();
    after_snap.rules = modified_rules;
    for (name, alias) in extra_aliases {
        after_snap.aliases.insert(name.clone(), alias.clone());
    }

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
            && cb.status != ca.status
        {
            matrix_deltas.push(MatrixDelta {
                src_zone: ca.src_zone.clone(),
                dst_zone: ca.dst_zone.clone(),
                before: cb.status.clone(),
                after: ca.status.clone(),
            });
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

    let assertions_before = evaluate_assertions(base, assertions);
    let assertions_after = evaluate_assertions(&after_snap, assertions);
    let delta = diff_assertion_reports(&assertions_before, &assertions_after);

    let exp_before = build_exposure_board(base, hosts);
    let exp_after = build_exposure_board(&after_snap, hosts);
    let exposure_delta = compute_exposure_delta(&exp_before, &exp_after);

    WhatIfResult {
        score_before: audit_before.score,
        score_after: audit_after.score,
        matrix_deltas,
        findings_added,
        findings_resolved,
        assertions_before,
        assertions_after,
        assertion_regressions: delta.regressions,
        assertion_fixes: delta.fixes,
        exposure_delta,
    }
}

async fn run_whatif(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WhatIfReq>,
) -> Result<Json<WhatIfResult>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let base = st.active.lock().unwrap().clone();
    let (acceptances, assertions, db_hosts) = {
        let db = st.db.lock().unwrap();
        (
            db.list_acceptances().unwrap_or_default(),
            db.list_assertions().unwrap_or_default(),
            db.list_hosts().unwrap_or_default(),
        )
    };
    let host_dir = HostDirectory::merge(&base.hosts, &db_hosts);
    let profile = ComplianceProfile::from_str_opt(req.profile.as_deref());
    let now_date = Utc::now().format("%Y-%m-%d").to_string();
    Ok(Json(compute_whatif_with_hosts(
        &base,
        req.rules,
        &req.extra_aliases,
        &profile,
        &acceptances,
        &assertions,
        &host_dir,
        &now_date,
    )))
}

fn normalize_url_host(url: &str) -> String {
    url.trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

fn resolve_push_target(
    db: &SnapshotDb,
    target_id: Option<i64>,
) -> Result<Option<FleetTarget>, (StatusCode, String)> {
    if let Some(tid) = target_id {
        let t = db
            .get_target(tid)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
            .ok_or_else(|| (StatusCode::NOT_FOUND, format!("Fleet target #{tid} not found")))?;
        Ok(Some(t))
    } else {
        let all = db
            .list_targets()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        Ok(all.into_iter().next())
    }
}

fn check_target_mismatch(base: &FirewallSnapshot, target: &FleetTarget) -> Option<String> {
    if let Some(api_host) = base.source.strip_prefix("opnsense-api:") {
        let snap_h = normalize_url_host(api_host);
        let tgt_h = normalize_url_host(&target.url);
        if !snap_h.is_empty() && !tgt_h.is_empty() && snap_h != tgt_h {
            return Some(format!(
                "Active snapshot was synced from '{snap_h}', but selected push target is '{tgt_h}' ({}).",
                target.client_name
            ));
        }
        None
    } else {
        Some(format!(
            "Active snapshot originated from offline source '{}' rather than a live OPNsense API sync of '{}' ({}). Sync from the target first or confirm target override before pushing.",
            base.source, target.url, target.client_name
        ))
    }
}

fn ops_summary_json(plan: &LivePushPlan) -> String {
    let mut add = 0usize;
    let mut update = 0usize;
    let mut toggle = 0usize;
    let mut delete = 0usize;
    let mut summaries: Vec<&str> = Vec::new();
    for op in &plan.operations {
        match op {
            PushOperation::AddRule { summary, .. } => {
                add += 1;
                summaries.push(summary);
            }
            PushOperation::UpdateRule { summary, .. } => {
                update += 1;
                summaries.push(summary);
            }
            PushOperation::ToggleRule { summary, .. } => {
                toggle += 1;
                summaries.push(summary);
            }
            PushOperation::DeleteRule { summary, .. } => {
                delete += 1;
                summaries.push(summary);
            }
        }
    }
    serde_json::json!({
        "add": add,
        "update": update,
        "toggle": toggle,
        "delete": delete,
        "unsupported_legacy": plan.unsupported_legacy_rules.len(),
        "summaries": summaries,
    })
    .to_string()
}

fn format_assertion_summary(plan: &LivePushPlan) -> String {
    let after = &plan.assertions_after;
    let regs = plan.safety_gate.assertion_regressions.len();
    if after.total == 0 {
        "0 assertions".to_string()
    } else if regs > 0 {
        format!(
            "{}/{} PASS ({} regression{})",
            after.passed,
            after.total,
            regs,
            if regs == 1 { "" } else { "s" }
        )
    } else {
        format!("{}/{} PASS", after.passed, after.total)
    }
}

async fn whatif_push_plan(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PushPlanReq>,
) -> Result<Json<PushPlanResp>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let base_id = *st.active_id.lock().unwrap();
    let base = st.active.lock().unwrap().clone();
    if !base.platform.supports_live_push() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Live push is not supported for {} snapshots (read-only); OPNsense MVC live push only targets OPNsense.",
                base.platform.display_name()
            ),
        ));
    }
    let (assertions, db_hosts, target_opt) = {
        let db = st.db.lock().unwrap();
        let asrts = db.list_assertions().unwrap_or_default();
        let hosts = db.list_hosts().unwrap_or_default();
        let tgt = resolve_push_target(&db, req.target_id)?;
        (asrts, hosts, tgt)
    };
    let host_dir = HostDirectory::merge(&base.hosts, &db_hosts);
    let plan = build_live_push_plan_with_hosts(&base, &req.rules, &assertions, &host_dir);
    let target_mismatch_warning = target_opt
        .as_ref()
        .and_then(|t| check_target_mismatch(&base, t));

    let audit_id = if req.record_audit.unwrap_or(false) {
        let tgt_url = target_opt
            .as_ref()
            .map(|t| t.url.clone())
            .unwrap_or_else(|| format!("dry-run:{}", base.hostname));
        let ops_json = ops_summary_json(&plan);
        let asrt_sum = format_assertion_summary(&plan);
        let detail = if plan.safety_gate.blocked_by_safety_gate {
            format!(
                "Dry-run blocked by safety gate: {}",
                plan.safety_gate.block_reasons.join("; ")
            )
        } else {
            format!("Dry-run plan generated ({} ops)", plan.operations.len())
        };
        st.db
            .lock()
            .unwrap()
            .insert_push_audit(
                target_opt.as_ref().map(|t| t.id),
                &tgt_url,
                "dry_run",
                &ops_json,
                &asrt_sum,
                None,
                None,
                Some(base_id),
                &detail,
            )
            .ok()
    } else {
        None
    };

    Ok(Json(PushPlanResp {
        plan,
        live_push_enabled: st.live_push_enabled,
        target_configured: target_opt.is_some(),
        target_id: target_opt.as_ref().map(|t| t.id),
        target_url: target_opt.as_ref().map(|t| t.url.clone()),
        target_label: target_opt.as_ref().map(|t| {
            if t.site_name.is_empty() {
                t.client_name.clone()
            } else {
                format!("{} ({})", t.client_name, t.site_name)
            }
        }),
        target_mismatch_warning,
        rollback_window_secs: st.rollback_window_secs,
        audit_id,
    }))
}

async fn whatif_push_apply(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PushApplyReq>,
) -> Result<Json<PushApplyResp>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    if !st.live_push_enabled {
        return Err((StatusCode::FORBIDDEN, LIVE_PUSH_DISABLED_MSG.to_string()));
    }
    let base_id = *st.active_id.lock().unwrap_or_else(|e| e.into_inner());
    let base = st.active.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if !base.platform.supports_live_push() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Live push is not supported for {} snapshots (read-only); OPNsense MVC live push only targets OPNsense.",
                base.platform.display_name()
            ),
        ));
    }
    let (assertions, db_hosts, target) = {
        let db = st.db.lock().unwrap_or_else(|e| e.into_inner());
        let asrts = db.list_assertions().unwrap_or_default();
        let hosts = db.list_hosts().unwrap_or_default();
        let tgt = resolve_push_target(&db, req.target_id)?.ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "No OPNsense fleet target configured. Add an OPNsense target in Fleet & Snaps before pushing live."
                    .to_string(),
            )
        })?;
        (asrts, hosts, tgt)
    };

    if let Some(mismatch) = check_target_mismatch(&base, &target)
        && !req.allow_target_mismatch.unwrap_or(false)
    {
        return Err((StatusCode::CONFLICT, mismatch));
    }

    let host_dir = HostDirectory::merge(&base.hosts, &db_hosts);
    let plan = build_live_push_plan_with_hosts(&base, &req.rules, &assertions, &host_dir);

    if plan.operations.is_empty() {
        let msg = if !plan.unsupported_legacy_rules.is_empty() {
            if base.platform.supports_xml_patch() {
                format!(
                    "No pushable OPNsense MVC operations: {} edited rule(s) are legacy/non-UUID XML rules. Sync live from OPNsense API or use Export Patched XML.",
                    plan.unsupported_legacy_rules.len()
                )
            } else {
                format!(
                    "No pushable OPNsense MVC operations: {} snapshots are read-only for live push.",
                    base.platform.display_name()
                )
            }
        } else {
            "No firewall rule changes to push.".to_string()
        };
        return Err((StatusCode::BAD_REQUEST, msg));
    }

    let force_override = req.force_override.unwrap_or(false);
    if plan.safety_gate.blocked_by_safety_gate && !force_override {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "Blocked by Pre-Flight Safety Gate: {}. Acknowledge risk and pass force_override=true to override.",
                plan.safety_gate.block_reasons.join("; ")
            ),
        ));
    }

    // Atomically reserve target (by id AND normalized firewall URL) as Staging BEFORE any
    // remote call so concurrent pushes cannot interleave mutations/savepoints.
    let target_url_key = normalize_target_url_key(&target.url);
    {
        let mut guard = st.pending_pushes.lock().unwrap_or_else(|e| e.into_inner());
        let now_inst = tokio::time::Instant::now();
        for (&existing_tid, existing) in guard.iter() {
            if existing_tid != target.id && existing.target_url_key != target_url_key {
                continue;
            }
            if existing.state == PendingPushState::Staging {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "Another push is currently staging mutations on '{}'; wait for it to finish before starting a new push.",
                        target.url
                    ),
                ));
            }
            if existing.state == PendingPushState::Confirming {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "A rollback confirmation request is currently in flight for '{}'; wait for it to finish before starting a new push.",
                        target.url
                    ),
                ));
            }
            if existing.state == PendingPushState::OutcomeUnknown {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "The previous live push on '{}' had an unknown apply outcome. Re-sync live state from OPNsense before staging another push.",
                        target.url
                    ),
                ));
            }
            if existing.state == PendingPushState::AwaitingConfirm && now_inst < existing.deadline {
                let rem = (existing.deadline - now_inst).as_secs();
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "Another staged push is currently awaiting confirmation on '{}' ({}s remaining in rollback window).",
                        target.url, rem
                    ),
                ));
            }
        }
        guard.insert(
            target.id,
            PendingPush {
                audit_id: 0,
                target_url_key: target_url_key.clone(),
                rollback_revision: String::new(),
                deadline: now_inst + Duration::from_secs(st.rollback_window_secs.max(60)),
                state: PendingPushState::Staging,
            },
        );
    }
    let staging_guard = StagingGuard {
        state: Arc::clone(&st),
        target_id: target.id,
        url_key: target_url_key.clone(),
        disarmed: false,
    };

    let (api_key, api_secret) = st
        .load_target_key_file(&target.key_file)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let ops_json = ops_summary_json(&plan);
    let asrt_sum = format_assertion_summary(&plan);
    let audit_id = st
        .db
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert_push_audit(
            Some(target.id),
            &target.url,
            "pending",
            &ops_json,
            &asrt_sum,
            None,
            None,
            Some(base_id),
            if force_override {
                "Safety gate overridden by operator; staging OPNsense MVC mutations"
            } else {
                "Staging OPNsense MVC mutations"
            },
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // Run remote batch + state transition + DB audit update in a detached task that owns
    // `staging_guard`. If the HTTP client disconnects/aborts mid-apply, the batch still completes,
    // records any late rollback_revision or outcome_unknown in SQLite, and keeps target locks honest.
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<PushApplyResp, (StatusCode, String)>>();
    let task_st = Arc::clone(&st);
    let task_ops = plan.operations.clone();
    let legacy_count = plan.unsupported_legacy_rules.len();
    let task_target = target.clone();
    let task_url_key = target_url_key;

    tokio::spawn(async move {
        // Explicitly move the whole StagingGuard into the detached task (preventing Rust 2021+
        // disjoint field capture of `.disarmed` alone) so the Staging lock survives client abort.
        let mut staging_guard = staging_guard;
        let apply_timeout = Duration::from_secs(task_st.apply_timeout_secs.max(1));
        let outcome = match opnsense_client::execute_filter_push_batch_with_apply_timeout(
            &task_target.url,
            &api_key,
            &api_secret,
            task_target.insecure_tls,
            &task_ops,
            apply_timeout,
        )
        .await
        {
            Ok(ok) => ok,
            Err(batch_err) => {
                let err_detail = serde_json::to_string(&batch_err)
                    .unwrap_or_else(|_| batch_err.error.clone());
                let err_mode = if batch_err.outcome_unknown {
                    "outcome_unknown"
                } else {
                    "failed"
                };
                if batch_err.outcome_unknown {
                    let mut map = task_st
                        .pending_pushes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    map.insert(
                        task_target.id,
                        PendingPush {
                            audit_id,
                            target_url_key: task_url_key,
                            rollback_revision: String::new(),
                            deadline: tokio::time::Instant::now(),
                            state: PendingPushState::OutcomeUnknown,
                        },
                    );
                    staging_guard.disarmed = true;
                }
                let _ = task_st
                    .db
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .update_push_audit_status(audit_id, err_mode, None, None, &err_detail);
                let _ = tx.send(Err((StatusCode::BAD_GATEWAY, err_detail)));
                return;
            }
        };

        if let Some(ref rev) = outcome.rollback_revision {
            let window_secs = task_st.rollback_window_secs;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(window_secs);
            let expires_at_iso =
                (Utc::now() + chrono::Duration::seconds(window_secs as i64)).to_rfc3339();
            let detail = if force_override {
                format!(
                    "Applied {} op(s) with safety-gate override; awaiting confirmation within {}s",
                    outcome.completed_ops.len(),
                    window_secs
                )
            } else {
                format!(
                    "Applied {} op(s); awaiting connectivity confirmation within {}s",
                    outcome.completed_ops.len(),
                    window_secs
                )
            };
            let _ = task_st
                .db
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_push_audit_status(
                    audit_id,
                    "applied",
                    Some(rev),
                    Some(&expires_at_iso),
                    &detail,
                );

            let pending = PendingPush {
                audit_id,
                target_url_key: task_url_key,
                rollback_revision: rev.clone(),
                deadline,
                state: PendingPushState::AwaitingConfirm,
            };
            task_st
                .pending_pushes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(task_target.id, pending);
            staging_guard.disarmed = true;

            // Background dead-man's-switch expiration tracker (marks audit row expired_unverified)
            let bg_st = Arc::clone(&task_st);
            let bg_tid = task_target.id;
            let bg_rev = rev.clone();
            let bg_audit = audit_id;
            tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                let should_mark = {
                    let mut map = bg_st.pending_pushes.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(p) = map.get_mut(&bg_tid)
                        && p.audit_id == bg_audit
                        && p.rollback_revision == bg_rev
                        && p.state == PendingPushState::AwaitingConfirm
                    {
                        p.state = PendingPushState::Expired;
                        true
                    } else {
                        false
                    }
                };
                if should_mark {
                    let _ = bg_st
                        .db
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .update_push_audit_status(
                            bg_audit,
                            "expired_unverified",
                            Some(&bg_rev),
                            None,
                            "Confirmation window expired without confirmation; remote rollback was not independently verified. Re-sync firewall to confirm state.",
                        );
                }
            });

            let _ = tx.send(Ok(PushApplyResp {
                audit_id,
                target_id: task_target.id,
                target_url: task_target.url,
                mode: "applied".to_string(),
                rollback_revision: Some(rev.clone()),
                rollback_supported: true,
                savepoint_used: outcome.savepoint_used,
                rollback_window_secs: window_secs,
                expires_at: Some(expires_at_iso),
                completed_ops: outcome.completed_ops,
                unsupported_legacy_count: legacy_count,
                override_used: force_override,
            }));
        } else {
            // Target applied directly without returning a rollback_revision (e.g. OPNsense 26.7+)
            let detail = format!(
                "Applied {} op(s) directly (target did not return a rollback_revision; no 60s auto-revert window active).",
                outcome.completed_ops.len()
            );
            let _ = task_st
                .db
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_push_audit_status(audit_id, "confirmed", None, None, &detail);
            let _ = tx.send(Ok(PushApplyResp {
                audit_id,
                target_id: task_target.id,
                target_url: task_target.url,
                mode: "confirmed".to_string(),
                rollback_revision: None,
                rollback_supported: false,
                savepoint_used: outcome.savepoint_used,
                rollback_window_secs: 0,
                expires_at: None,
                completed_ops: outcome.completed_ops,
                unsupported_legacy_count: legacy_count,
                override_used: force_override,
            }));
        }
    });

    match rx.await {
        Ok(Ok(resp)) => Ok(Json(resp)),
        Ok(Err(err)) => Err(err),
        Err(_) => {
            let _ = st
                .db
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_push_audit_status(
                    audit_id,
                    "outcome_unknown",
                    None,
                    None,
                    "Push apply worker terminated unexpectedly; remote firewall state is unknown.",
                );
            Err((
                StatusCode::BAD_GATEWAY,
                "Push apply worker terminated unexpectedly; remote firewall state is unknown."
                    .to_string(),
            ))
        }
    }
}

fn release_confirming_state(
    st: &AppState,
    target_id: i64,
    rev: &str,
    audit_id: i64,
    reason: &str,
) {
    let mut expired_now = false;
    {
        let mut map = st.pending_pushes.lock().unwrap();
        if let Some(p) = map.get_mut(&target_id)
            && p.rollback_revision == rev
            && p.state == PendingPushState::Confirming
        {
            if tokio::time::Instant::now() >= p.deadline {
                p.state = PendingPushState::Expired;
                expired_now = true;
            } else {
                p.state = PendingPushState::AwaitingConfirm;
            }
        }
    }
    if expired_now {
        let _ = st.db.lock().unwrap().update_push_audit_status(
            audit_id,
            "expired_unverified",
            Some(rev),
            None,
            &format!("{reason} and confirmation window expired without remote verification."),
        );
    }
}

async fn whatif_push_confirm(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PushConfirmReq>,
) -> Result<Json<PushConfirmResp>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    if !st.live_push_enabled {
        return Err((StatusCode::FORBIDDEN, LIVE_PUSH_DISABLED_MSG.to_string()));
    }
    let rev = opnsense_client::validate_revision_token(&req.rollback_revision)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?
        .to_string();

    // Atomically validate active PendingPush and transition AwaitingConfirm -> Confirming
    // under mutex BEFORE any .await. Never trust caller-supplied audit_id or bypass missing state.
    let (audit_id, expired_audit_to_mark) = {
        let mut map = st.pending_pushes.lock().unwrap();
        let Some(p) = map.get_mut(&req.target_id) else {
            return Err((
                StatusCode::CONFLICT,
                "No active staged push awaiting confirmation for this target.".to_string(),
            ));
        };
        if p.rollback_revision != rev {
            return Err((
                StatusCode::CONFLICT,
                "Rollback revision does not match the active staged push for this target."
                    .to_string(),
            ));
        }
        if let Some(req_aid) = req.audit_id
            && req_aid != p.audit_id
        {
            return Err((
                StatusCode::CONFLICT,
                "Audit record ID does not match the active staged push for this target."
                    .to_string(),
            ));
        }
        match p.state {
            PendingPushState::Staging => {
                return Err((
                    StatusCode::CONFLICT,
                    "Push is still staging mutations; wait for staging to complete.".to_string(),
                ));
            }
            PendingPushState::Confirmed => {
                return Err((
                    StatusCode::CONFLICT,
                    "This staged push was already confirmed.".to_string(),
                ));
            }
            PendingPushState::Confirming => {
                return Err((
                    StatusCode::CONFLICT,
                    "Confirmation is already in progress for this target.".to_string(),
                ));
            }
            PendingPushState::Expired => {
                return Err((
                    StatusCode::CONFLICT,
                    "Confirmation window expired before confirmation; remote rollback was not independently verified. Re-sync target to confirm state."
                        .to_string(),
                ));
            }
            PendingPushState::OutcomeUnknown => {
                return Err((
                    StatusCode::CONFLICT,
                    "Previous cancelRollback attempt failed; remote firewall state is unknown. Re-sync target to confirm state."
                        .to_string(),
                ));
            }
            PendingPushState::AwaitingConfirm => {
                if tokio::time::Instant::now() >= p.deadline {
                    p.state = PendingPushState::Expired;
                    (p.audit_id, Some(p.audit_id))
                } else {
                    p.state = PendingPushState::Confirming;
                    (p.audit_id, None)
                }
            }
        }
    };

    if let Some(exp_id) = expired_audit_to_mark {
        let _ = st.db.lock().unwrap().update_push_audit_status(
            exp_id,
            "expired_unverified",
            Some(&rev),
            None,
            "Confirmation arrived after confirmation window expired; remote rollback was not independently verified.",
        );
        return Err((
            StatusCode::CONFLICT,
            "The confirmation window expired before confirmation; remote rollback was not independently verified. Re-sync firewall to confirm state."
                .to_string(),
        ));
    }

    let target = match st.db.lock().unwrap().get_target(req.target_id) {
        Ok(Some(t)) => t,
        Ok(None) => {
            release_confirming_state(&st, req.target_id, &rev, audit_id, "Fleet target not found");
            return Err((
                StatusCode::NOT_FOUND,
                format!("Fleet target #{} not found", req.target_id),
            ));
        }
        Err(e) => {
            release_confirming_state(&st, req.target_id, &rev, audit_id, "Database error");
            return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
        }
    };
    let (api_key, api_secret) = match st.load_target_key_file(&target.key_file) {
        Ok(ks) => ks,
        Err(e) => {
            release_confirming_state(&st, req.target_id, &rev, audit_id, "Key file error");
            return Err((StatusCode::BAD_REQUEST, e));
        }
    };

    // 1. Verify target connectivity before cancelling rollback
    let probe = opnsense_client::probe_opnsense_connectivity(
        &target.url,
        &api_key,
        &api_secret,
        target.insecure_tls,
    )
    .await;
    if !probe.reachable {
        release_confirming_state(
            &st,
            req.target_id,
            &rev,
            audit_id,
            &format!("Target unreachable ({})", probe.detail),
        );
        return Err((
            StatusCode::BAD_GATEWAY,
            format!(
                "Cannot confirm rollback: target reachability probe failed ({}). OPNsense will auto-revert when the timer expires.",
                probe.detail
            ),
        ));
    }

    // 2. Call POST /api/firewall/filter/cancelRollback/{revision}
    match opnsense_client::cancel_filter_rollback(
        &target.url,
        &api_key,
        &api_secret,
        target.insecure_tls,
        &rev,
    )
    .await
    {
        Ok(_) => {
            {
                let mut map = st.pending_pushes.lock().unwrap();
                if let Some(p) = map.get_mut(&req.target_id)
                    && p.rollback_revision == rev
                {
                    p.state = PendingPushState::Confirmed;
                }
            }
            let _ = st.db.lock().unwrap().update_push_audit_status(
                audit_id,
                "confirmed",
                Some(&rev),
                None,
                &format!(
                    "Connectivity verified ({}ms) and rollback cancelled on OPNsense.",
                    probe.latency_ms
                ),
            );
            Ok(Json(PushConfirmResp {
                audit_id: Some(audit_id),
                target_id: req.target_id,
                rollback_revision: rev,
                mode: "confirmed".to_string(),
                confirmed: true,
                probe,
                detail: "Connectivity verified and OPNsense rollback cancelled. Changes are permanent."
                    .to_string(),
            }))
        }
        Err(err) => {
            {
                let mut map = st.pending_pushes.lock().unwrap();
                if let Some(p) = map.get_mut(&req.target_id)
                    && p.rollback_revision == rev
                {
                    p.state = PendingPushState::OutcomeUnknown;
                }
            }
            let _ = st.db.lock().unwrap().update_push_audit_status(
                audit_id,
                "outcome_unknown",
                Some(&rev),
                None,
                &format!("cancelRollback failed ({err}); remote firewall state is unverified. Re-sync firewall to confirm whether OPNsense reverted."),
            );
            Err((
                StatusCode::BAD_GATEWAY,
                format!(
                    "OPNsense cancelRollback failed ({err}). Remote firewall state is unverified; re-sync the target to confirm whether OPNsense reverted."
                ),
            ))
        }
    }
}

async fn whatif_push_probe(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PushProbeReq>,
) -> Result<Json<PushProbeResp>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;

    let (remaining_secs, expired, state_label, audit_id_opt, mark_expired_audit) = {
        let mut map = st.pending_pushes.lock().unwrap();
        if let Some(p) = map.get_mut(&req.target_id) {
            let rev_matches = req
                .rollback_revision
                .as_deref()
                .map(|r| r.trim() == p.rollback_revision)
                .unwrap_or(true);
            if rev_matches {
                let now_inst = tokio::time::Instant::now();
                let mut mark_db = None;
                if p.state == PendingPushState::AwaitingConfirm && now_inst >= p.deadline {
                    p.state = PendingPushState::Expired;
                    mark_db = Some((p.audit_id, p.rollback_revision.clone()));
                }
                let rem = if now_inst < p.deadline {
                    (p.deadline - now_inst).as_secs()
                } else {
                    0
                };
                let (exp, lbl) = match p.state {
                    PendingPushState::Staging => (false, "staging"),
                    PendingPushState::AwaitingConfirm => (false, "awaiting_confirm"),
                    PendingPushState::Confirming => (false, "confirming"),
                    PendingPushState::Confirmed => (false, "confirmed"),
                    PendingPushState::Expired => (true, "expired_unverified"),
                    PendingPushState::OutcomeUnknown => (true, "outcome_unknown"),
                };
                (rem, exp, lbl.to_string(), Some(p.audit_id), mark_db)
            } else {
                (0, false, "idle".to_string(), None, None)
            }
        } else {
            (0, false, "idle".to_string(), None, None)
        }
    };

    if let Some((aid, rev)) = mark_expired_audit {
        let _ = st.db.lock().unwrap().update_push_audit_status(
            aid,
            "expired_unverified",
            Some(&rev),
            None,
            "Confirmation window expired without confirmation; remote rollback was not independently verified. Re-sync firewall to confirm state.",
        );
    }

    let target = st
        .db
        .lock()
        .unwrap()
        .get_target(req.target_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("Fleet target #{} not found", req.target_id),
            )
        })?;
    let (api_key, api_secret) = st
        .load_target_key_file(&target.key_file)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let probe = opnsense_client::probe_opnsense_connectivity(
        &target.url,
        &api_key,
        &api_secret,
        target.insecure_tls,
    )
    .await;

    Ok(Json(PushProbeResp {
        target_id: req.target_id,
        reachable: probe.reachable,
        latency_ms: probe.latency_ms,
        status_code: probe.status_code,
        detail: probe.detail,
        remaining_secs,
        expired,
        state: state_label,
        audit_id: audit_id_opt,
    }))
}

async fn list_push_audit_http(
    State(st): State<Arc<AppState>>,
) -> Result<Json<Vec<PushAuditEntry>>, (StatusCode, String)> {
    let entries = st
        .db
        .lock()
        .unwrap()
        .list_push_audit(100)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(entries))
}

async fn export_patched_xml(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ExportXmlReq>,
) -> Result<Json<ExportXmlResp>, (StatusCode, String)> {
    check_csrf(&st, &headers)?;
    let active_id = *st.active_id.lock().unwrap();
    let active_snap = st.active.lock().unwrap().clone();
    if !active_snap.platform.supports_xml_patch() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "XML export is not supported for {} snapshots (read-only). Only OPNsense and pfSense config.xml backups support patched XML export.",
                active_snap.platform.display_name()
            ),
        ));
    }
    let raw_xml = st
        .db
        .lock()
        .unwrap()
        .get_raw_xml(active_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if raw_xml.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Active snapshot has no raw config.xml attached. Upload a config.xml backup to export a patched XML file."
                .to_string(),
        ));
    }
    let patched = patch_snapshot_xml(&active_snap, raw_xml.as_deref(), &req.rules)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let safe_host: String = active_snap
        .hostname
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

    let target_opt = {
        let db = st.db.lock().unwrap();
        if let Some(tid) = req.target_id {
            db.get_target(tid)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        } else {
            db.list_targets().ok().and_then(|v| v.into_iter().next())
        }
    };

    if !dry_run && !st.live_push_enabled {
        return Err((StatusCode::FORBIDDEN, LIVE_PUSH_DISABLED_MSG.to_string()));
    }

    let mut live_existing: Option<Vec<String>> = None;
    if let Some(ref t) = target_opt
        && let Ok((k, s)) = st.load_target_key_file(&t.key_file)
    {
        live_existing = opnsense_client::fetch_geoip_alias_countries(&t.url, &k, &s, t.insecure_tls).await;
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
            "live_push_enabled": st.live_push_enabled,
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

    if !st.live_push_enabled {
        return Err((StatusCode::FORBIDDEN, LIVE_PUSH_DISABLED_MSG.to_string()));
    }

    let target = target_opt
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "No OPNsense fleet target configured".into()))?;
    let (key, secret) = st
        .load_target_key_file(&target.key_file)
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
        let res = compute_whatif(
            &snap,
            modified,
            &std::collections::HashMap::new(),
            &ComplianceProfile::Standard,
            &[],
            &[],
            "2026-12-05",
        );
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

    #[test]
    fn cli_arg_parsing_handles_mcp_and_rejects_invalid_flags() {
        assert!(matches!(
            parse_cli_args(["gateview".to_string()]),
            Ok(CliCommand::ServeHttp)
        ));
        assert!(matches!(
            parse_cli_args(["gateview".to_string(), "--help".to_string()]),
            Ok(CliCommand::ShowHelp)
        ));
        let mcp = parse_cli_args([
            "gateview".to_string(),
            "--mcp".to_string(),
            "--snapshot-xml".to_string(),
            "/tmp/test.xml".to_string(),
            "--db=/tmp/test.db".to_string(),
        ])
        .unwrap();
        match mcp {
            CliCommand::RunMcp(opts) => {
                assert_eq!(opts.snapshot_xml, Some(PathBuf::from("/tmp/test.xml")));
                assert_eq!(opts.db_path, Some(PathBuf::from("/tmp/test.db")));
            }
            _ => panic!("expected RunMcp"),
        }
        assert!(parse_cli_args(["gateview".to_string(), "--snapshot-xml".to_string(), "a.xml".to_string()]).is_err());
        assert!(parse_cli_args(["gateview".to_string(), "--bogus".to_string()]).is_err());
    }

    #[tokio::test]
    async fn http_assertions_csrf_crud_import_run_and_whatif_deltas() {
        let complex_xml = include_str!("../../../fixtures/homelab-complex-test.xml");
        let snap = parse_config_xml(complex_xml, "xml:homelab-complex-test.xml", "2026-12-24T00:00:00Z")
            .unwrap();
        let db = SnapshotDb::open_in_memory().unwrap();
        let snap_id = db.insert_with_xml(&snap, "Lab", Some(complex_xml)).unwrap();
        let token = "test-csrf-token-12345".to_string();
        let state = Arc::new(AppState {
            db: Mutex::new(db),
            active_id: Mutex::new(snap_id),
            active: Mutex::new(snap.clone()),
            csrf_token: token.clone(),
            auth: Arc::new(auth::AuthConfig::disabled_for_test()),
            live_push_enabled: false,
            gitops_base_dir: std::env::temp_dir().join("gateview-test-unused-1"),
            gitops_lock: tokio::sync::Mutex::new(()),
            in_flight_syncs: Mutex::new(std::collections::HashSet::new()),
            geoip_resolver: geoip::GeoIpResolver::load_default(),
            pending_pushes: Mutex::new(std::collections::HashMap::new()),
            rollback_window_secs: 60,
            apply_timeout_secs: 15,
            max_snapshots_per_host: db::DEFAULT_MAX_SNAPSHOTS_PER_HOST,
            key_dir_override: None,
        });

        let app = build_app(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. Mutating routes MUST reject missing CSRF token with 403
        let unauth_post = client
            .post(format!("{base}/api/assertions"))
            .json(&serde_json::json!({
                "name": "Unauth test",
                "src_zone": "opt4",
                "src_ip": "10.0.40.50",
                "dst_ip": "10.0.20.10",
                "protocol": "tcp",
                "dst_port": 443,
                "expected_action": "block"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_post.status(), StatusCode::FORBIDDEN);

        let unauth_run = client
            .post(format!("{base}/api/assertions/run"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_run.status(), StatusCode::FORBIDDEN);

        let unauth_import = client
            .post(format!("{base}/api/assertions/import"))
            .json(&serde_json::json!([]))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_import.status(), StatusCode::FORBIDDEN);

        // 2. Create assertion with valid CSRF token
        let created_resp = client
            .post(format!("{base}/api/assertions"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "name": "IoT DNS to MGMT allowed",
                "src_zone": "opt4",
                "src_ip": "10.0.40.50",
                "dst_ip": "10.0.10.2",
                "protocol": "udp",
                "dst_port": 53,
                "expected_action": "pass",
                "notes": "Core DNS check"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(created_resp.status(), StatusCode::CREATED);
        let created: PolicyAssertion = created_resp.json().await.unwrap();
        assert!(created.id.starts_with("asrt-"));

        // 3. GET /api/assertions and GET /api/snapshot both include passing report
        let list_json: serde_json::Value = client
            .get(format!("{base}/api/assertions"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list_json["report"]["passed"], 1);
        assert_eq!(list_json["report"]["failed"], 0);

        let snap_bundle: serde_json::Value = client
            .get(format!("{base}/api/snapshot"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(snap_bundle["assertion_report"]["passed"], 1);
        assert_eq!(snap_bundle["assertions"].as_array().unwrap().len(), 1);

        // 4. What-If: disabling floating DNS pass rule flips assertion PASS -> FAIL (regression!)
        let mut modified_rules = snap.rules.clone();
        let dns_rule = modified_rules
            .iter_mut()
            .find(|r| r.description.to_lowercase().contains("dns") && r.floating)
            .expect("floating DNS pass rule exists in complex fixture");
        dns_rule.enabled = false;

        let whatif_json: serde_json::Value = client
            .post(format!("{base}/api/whatif"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "profile": "standard",
                "rules": modified_rules
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(whatif_json["assertions_before"]["passed"], 1);
        assert_eq!(whatif_json["assertions_after"]["failed"], 1);
        assert_eq!(
            whatif_json["assertion_regressions"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            whatif_json["assertion_regressions"][0]["assertion_id"],
            created.id
        );

        // 5. PUT update + POST run + POST import (valid + malformed) + DELETE
        let upd_resp = client
            .put(format!("{base}/api/assertions/{}", created.id))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "name": "IoT DNS paused",
                "src_zone": "opt4",
                "src_ip": "10.0.40.50",
                "dst_ip": "10.0.10.2",
                "protocol": "udp",
                "dst_port": 53,
                "expected_action": "pass",
                "enabled": false,
                "notes": "Updated"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(upd_resp.status(), StatusCode::OK);

        let run_json: serde_json::Value = client
            .post(format!("{base}/api/assertions/run"))
            .header("X-Gateview-Token", &token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(run_json["skipped"], 1);

        // Malformed import rejected cleanly without mutating DB
        let bad_imp = client
            .post(format!("{base}/api/assertions/import"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "schema": "gateview.assertions.v1",
                "assertions": [{
                    "name": "Bad IP",
                    "src_zone": "opt4",
                    "src_ip": "999.999.999.999",
                    "dst_ip": "10.0.20.10",
                    "protocol": "tcp",
                    "dst_port": 443,
                    "expected_action": "block"
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_imp.status(), StatusCode::BAD_REQUEST);

        let ok_imp = client
            .post(format!("{base}/api/assertions/import"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "mode": "merge",
                "suite": {
                    "schema": "gateview.assertions.v1",
                    "assertions": [{
                        "id": "imp-iot-block",
                        "name": "IoT lateral blocked",
                        "src_zone": "IOT",
                        "src_ip": "10.0.40.50",
                        "dst_ip": "10.0.20.10",
                        "protocol": "tcp",
                        "dst_port": 443,
                        "expected_action": "block",
                        "enabled": true,
                        "notes": "Imported"
                    }]
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_imp.status(), StatusCode::OK);
        let imp_body: serde_json::Value = ok_imp.json().await.unwrap();
        assert_eq!(imp_body["imported"], 1);
        assert_eq!(imp_body["report"]["passed"], 1);
        assert_eq!(imp_body["report"]["skipped"], 1);

        let del_unauth = client
            .delete(format!("{base}/api/assertions/imp-iot-block"))
            .send()
            .await
            .unwrap();
        assert_eq!(del_unauth.status(), StatusCode::FORBIDDEN);

        let del_ok = client
            .delete(format!("{base}/api/assertions/imp-iot-block"))
            .header("X-Gateview-Token", &token)
            .send()
            .await
            .unwrap();
        assert_eq!(del_ok.status(), StatusCode::NO_CONTENT);

        server_task.abort();
    }

    #[tokio::test]
    async fn http_hosts_csrf_crud_import_bundle_and_whatif_consolidation() {
        let complex_xml = include_str!("../../../fixtures/homelab-complex-test.xml");
        let snap = parse_config_xml(
            complex_xml,
            "xml:homelab-complex-test.xml",
            "2026-12-24T00:00:00Z",
        )
        .unwrap();
        let db = SnapshotDb::open_in_memory().unwrap();
        let snap_id = db.insert_with_xml(&snap, "Lab", Some(complex_xml)).unwrap();
        let token = "test-csrf-token-hosts".to_string();
        let state = Arc::new(AppState {
            db: Mutex::new(db),
            active_id: Mutex::new(snap_id),
            active: Mutex::new(snap.clone()),
            csrf_token: token.clone(),
            auth: Arc::new(auth::AuthConfig::disabled_for_test()),
            live_push_enabled: false,
            gitops_base_dir: std::env::temp_dir().join("gateview-test-unused-1"),
            gitops_lock: tokio::sync::Mutex::new(()),
            in_flight_syncs: Mutex::new(std::collections::HashSet::new()),
            geoip_resolver: geoip::GeoIpResolver::load_default(),
            pending_pushes: Mutex::new(std::collections::HashMap::new()),
            rollback_window_secs: 60,
            apply_timeout_secs: 15,
            max_snapshots_per_host: db::DEFAULT_MAX_SNAPSHOTS_PER_HOST,
            key_dir_override: None,
        });

        let app = build_app(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. CSRF required for POST /api/hosts/import and DELETE /api/hosts/{ip}
        let unauth_imp = client
            .post(format!("{base}/api/hosts/import"))
            .json(&serde_json::json!([{"ip": "10.0.20.10", "hostname": "proxy"}]))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_imp.status(), StatusCode::FORBIDDEN);

        let unauth_del = client
            .delete(format!("{base}/api/hosts/10.0.20.10"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_del.status(), StatusCode::FORBIDDEN);

        // 2. Import Tailscale JSON + simple JSON
        let ts_imp = client
            .post(format!("{base}/api/hosts/import"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "Self": {"HostName": "sigmamini", "DNSName": "sigmamini.tail.ts.net.", "TailscaleIPs": ["100.64.0.5"], "OS": "macOS"},
                "Peer": {"p1": {"HostName": "reverse-proxy", "DNSName": "reverse-proxy.lab.local.", "TailscaleIPs": ["10.0.20.10"], "OS": "linux"}}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ts_imp.status(), StatusCode::OK);
        let ts_body: serde_json::Value = ts_imp.json().await.unwrap();
        assert_eq!(ts_body["format"], "tailscale_status");
        assert_eq!(ts_body["imported"], 2);

        // 3. GET /api/hosts returns imported records
        let hosts_get: serde_json::Value = client
            .get(format!("{base}/api/hosts"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hosts_get["hosts"].as_array().unwrap().len(), 2);

        // 4. GET /api/snapshot returns Milestone 2 fields: hosts, rule_activity, consolidations, exposure
        let bundle: serde_json::Value = client
            .get(format!("{base}/api/snapshot"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bundle["hosts"].as_array().unwrap().len(), 2);
        assert!(!bundle["rule_activity"].as_array().unwrap().is_empty());
        assert!(bundle["exposure"]["summary"]["active_paths"].as_u64().unwrap() >= 4);
        let proxy_exp = bundle["exposure"]["paths"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["target"] == "10.0.20.10")
            .expect("exposure path for 10.0.20.10");
        assert_eq!(proxy_exp["target_hosts"][0]["hostname"], "reverse-proxy");

        // 5. What-If with extra_aliases resolves cleanly without UNRESOLVED_ALIAS
        let mut wi_rules = snap.rules.clone();
        wi_rules[0].dst_port = Some("GV_TestPorts".to_string());
        let mut extra_aliases = std::collections::HashMap::new();
        extra_aliases.insert(
            "GV_TestPorts".to_string(),
            Alias {
                name: "GV_TestPorts".into(),
                alias_type: "port".into(),
                values: vec!["80".into(), "443".into()],
                description: "Proposed port alias".into(),
                enabled: true,
            },
        );
        let wi_resp: serde_json::Value = client
            .post(format!("{base}/api/whatif"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "profile": "standard",
                "rules": wi_rules,
                "extra_aliases": extra_aliases
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !wi_resp["findings_added"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "UNRESOLVED_ALIAS")
        );

        // 6. DELETE /api/hosts/{ip}
        let del_ok = client
            .delete(format!("{base}/api/hosts/100.64.0.5"))
            .header("X-Gateview-Token", &token)
            .send()
            .await
            .unwrap();
        assert_eq!(del_ok.status(), StatusCode::NO_CONTENT);

        let del_missing = client
            .delete(format!("{base}/api/hosts/100.64.0.5"))
            .header("X-Gateview-Token", &token)
            .send()
            .await
            .unwrap();
        assert_eq!(del_missing.status(), StatusCode::NOT_FOUND);

        server_task.abort();
    }

    #[tokio::test]
    async fn http_whatif_push_csrf_safety_gate_and_mock_opnsense_lifecycle() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Shared mock OPNsense state tracking every API call made
        #[derive(Default)]
        struct MockOpnState {
            calls: Mutex<Vec<String>>,
            fail_set_rule: AtomicBool,
            use_savepoint: AtomicBool,
        }
        let mock_state = Arc::new(MockOpnState::default());
        let ms_clone = Arc::clone(&mock_state);

        let mock_app = Router::new()
            .route(
                "/api/firewall/filter/searchRule",
                get({
                    let ms = Arc::clone(&ms_clone);
                    move || async move {
                        ms.calls.lock().unwrap().push("GET searchRule".into());
                        Json(serde_json::json!({
                            "total": 2,
                            "rows": [
                                {"uuid": "14c59bec-d449-4e93-a089-a3de39db026e"},
                                {"uuid": "24c59bec-d449-4e93-a089-a3de39db026f"}
                            ]
                        }))
                    }
                }),
            )
            .route(
                "/api/firewall/filter/savepoint",
                post({
                    let ms = Arc::clone(&ms_clone);
                    move || async move {
                        ms.calls.lock().unwrap().push("POST savepoint".into());
                        if ms.use_savepoint.load(Ordering::SeqCst) {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({"revision": "sp-9001"})),
                            )
                        } else {
                            (
                                StatusCode::NOT_FOUND,
                                Json(serde_json::json!({"message": "not found"})),
                            )
                        }
                    }
                }),
            )
            .route(
                "/api/firewall/filter/addRule",
                post({
                    let ms = Arc::clone(&ms_clone);
                    move || async move {
                        ms.calls.lock().unwrap().push("POST addRule".into());
                        Json(serde_json::json!({
                            "result": "saved",
                            "uuid": "99999999-1111-2222-3333-444444444444"
                        }))
                    }
                }),
            )
            .route(
                "/api/firewall/filter/setRule/{uuid}",
                post({
                    let ms = Arc::clone(&ms_clone);
                    move |Path(uuid): Path<String>| async move {
                        ms.calls.lock().unwrap().push(format!("POST setRule/{uuid}"));
                        if ms.fail_set_rule.load(Ordering::SeqCst) {
                            // OPNsense returns HTTP 200 with logical failure JSON!
                            Json(serde_json::json!({
                                "result": "failed",
                                "validations": {"rule.destination_port": "invalid port"}
                            }))
                        } else {
                            Json(serde_json::json!({"result": "saved"}))
                        }
                    }
                }),
            )
            .route(
                "/api/firewall/filter/toggleRule/{uuid}/{flag}",
                post({
                    let ms = Arc::clone(&ms_clone);
                    move |Path((uuid, flag)): Path<(String, String)>| async move {
                        ms.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST toggleRule/{uuid}/{flag}"));
                        Json(serde_json::json!({"result": "disabled", "changed": true}))
                    }
                }),
            )
            .route(
                "/api/firewall/filter/delRule/{uuid}",
                post({
                    let ms = Arc::clone(&ms_clone);
                    move |Path(uuid): Path<String>| async move {
                        ms.calls.lock().unwrap().push(format!("POST delRule/{uuid}"));
                        Json(serde_json::json!({"result": "deleted"}))
                    }
                }),
            )
            .route(
                "/api/firewall/filter/apply",
                post({
                    let ms = Arc::clone(&ms_clone);
                    move || async move {
                        ms.calls.lock().unwrap().push("POST apply".into());
                        Json(serde_json::json!({
                            "status": "OK",
                            "rollback_revision": "rb-1700000001"
                        }))
                    }
                }),
            )
            .route(
                "/api/firewall/filter/apply/{rev}",
                post({
                    let ms = Arc::clone(&ms_clone);
                    move |Path(rev): Path<String>| async move {
                        ms.calls.lock().unwrap().push(format!("POST apply/{rev}"));
                        Json(serde_json::json!({
                            "status": "OK",
                            "rollback_revision": rev
                        }))
                    }
                }),
            )
            .route(
                "/api/firewall/filter/revert/{rev}",
                post({
                    let ms = Arc::clone(&ms_clone);
                    move |Path(rev): Path<String>| async move {
                        ms.calls.lock().unwrap().push(format!("POST revert/{rev}"));
                        Json(serde_json::json!({"status": "OK"}))
                    }
                }),
            )
            .route(
                "/api/firewall/filter/cancelRollback/{rev}",
                post({
                    let ms = Arc::clone(&ms_clone);
                    move |Path(rev): Path<String>| async move {
                        ms.calls
                            .lock()
                            .unwrap()
                            .push(format!("POST cancelRollback/{rev}"));
                        Json(serde_json::json!({"status": "OK"}))
                    }
                }),
            )
            .route(
                "/api/firewall/filter/get",
                get({
                    let ms = Arc::clone(&ms_clone);
                    move || async move {
                        ms.calls.lock().unwrap().push("GET filter/get".into());
                        Json(serde_json::json!({"filter": {}}))
                    }
                }),
            );

        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_url = format!("http://{mock_addr}");
        let mock_task = tokio::spawn(async move {
            axum::serve(mock_listener, mock_app).await.unwrap();
        });

        // Temporary confined key directory for test
        let key_dir = std::env::temp_dir().join(format!(
            "gateview-push-keydir-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&key_dir);
        std::fs::create_dir_all(&key_dir).unwrap();
        let key_file_path = key_dir.join("test-opnsense.txt");
        std::fs::write(&key_file_path, "key=TEST_KEY_ABC\nsecret=TEST_SECRET_XYZ\n").unwrap();

        // Build an OPNsense API snapshot matching mock_addr
        let snap = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: format!("opnsense-api:{mock_addr}"),
            hostname: mock_addr.to_string(),
            captured_at: "2026-12-24T00:00:00Z".into(),
            interfaces: vec![
                Interface {
                    id: "wan".into(),
                    name: "WAN".into(),
                    device: "em0".into(),
                    enabled: true,
                    cidr: Some("203.0.113.10/24".into()),
                    ip_address: Some("203.0.113.10".into()),
                    vlan_tag: None,
                    status: Some("up".into()),
                },
                Interface {
                    id: "lan".into(),
                    name: "LAN".into(),
                    device: "em1".into(),
                    enabled: true,
                    cidr: Some("10.0.10.1/24".into()),
                    ip_address: Some("10.0.10.1".into()),
                    vlan_tag: None,
                    status: Some("up".into()),
                },
                Interface {
                    id: "opt2".into(),
                    name: "IOT".into(),
                    device: "em2".into(),
                    enabled: true,
                    cidr: Some("10.0.30.1/24".into()),
                    ip_address: Some("10.0.30.1".into()),
                    vlan_tag: Some(30),
                    status: Some("up".into()),
                },
            ],
            aliases: std::collections::HashMap::new(),
            nat_rules: vec![],
            rules: vec![
                FilterRule {
                    id: "14c59bec-d449-4e93-a089-a3de39db026e".into(),
                    order: 1,
                    enabled: true,
                    floating: false,
                    automatic: false,
                    quick: true,
                    action: RuleAction::Pass,
                    interface: "lan".into(),
                    direction: Direction::In,
                    ip_family: IpFamily::Inet,
                    protocol: "any".into(),
                    src: "lan".into(),
                    src_not: false,
                    src_port: None,
                    dst: "any".into(),
                    dst_not: false,
                    dst_port: None,
                    gateway: None,
                    log: false,
                    description: "Allow LAN out".into(),
                    stats: None,
                },
                FilterRule {
                    id: "24c59bec-d449-4e93-a089-a3de39db026f".into(),
                    order: 2,
                    enabled: true,
                    floating: false,
                    automatic: false,
                    quick: true,
                    action: RuleAction::Block,
                    interface: "opt2".into(),
                    direction: Direction::In,
                    ip_family: IpFamily::Inet,
                    protocol: "any".into(),
                    src: "opt2".into(),
                    src_not: false,
                    src_port: None,
                    dst: "10.0.10.0/24".into(),
                    dst_not: false,
                    dst_port: None,
                    gateway: None,
                    log: true,
                    description: "Block IoT to LAN".into(),
                    stats: None,
                },
            ],
            active_states: None,
            state_limit: None,
            hosts: vec![],
        };

        let db = SnapshotDb::open_in_memory().unwrap();
        let snap_id = db.insert(&snap, "Lab").unwrap();
        let target_id = db
            .insert_target(
                "Lab",
                "Edge",
                &mock_url,
                key_file_path.to_str().unwrap(),
                false,
                0,
                "opnsense",
            )
            .unwrap();
        db.insert_assertion(&PolicyAssertion {
            id: "asrt-iot-block".into(),
            name: "Block IoT to LAN".into(),
            src_zone: "opt2".into(),
            src_ip: "10.0.30.50".into(),
            dst_ip: "10.0.10.20".into(),
            protocol: "tcp".into(),
            dst_port: Some(443),
            expected_action: pf_core::assertions::ExpectedAction::Block,
            enabled: true,
            notes: "".into(),
        })
        .unwrap();

        let token = "test-csrf-token-push".to_string();
        let state = Arc::new(AppState {
            db: Mutex::new(db),
            active_id: Mutex::new(snap_id),
            active: Mutex::new(snap.clone()),
            csrf_token: token.clone(),
            auth: Arc::new(auth::AuthConfig::disabled_for_test()),
            live_push_enabled: true,
            gitops_base_dir: std::env::temp_dir().join("gateview-test-unused-3"),
            gitops_lock: tokio::sync::Mutex::new(()),
            in_flight_syncs: Mutex::new(std::collections::HashSet::new()),
            geoip_resolver: geoip::GeoIpResolver::load_default(),
            pending_pushes: Mutex::new(std::collections::HashMap::new()),
            rollback_window_secs: 2,
            apply_timeout_secs: 15,
            max_snapshots_per_host: db::DEFAULT_MAX_SNAPSHOTS_PER_HOST,
            key_dir_override: Some(key_dir.clone()),
        });

        let app = build_app(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. CSRF enforcement on all 4 mutating /api/whatif/push-* routes
        for (path, payload) in [
            ("/api/whatif/push-plan", serde_json::json!({"rules": snap.rules})),
            ("/api/whatif/push-apply", serde_json::json!({"rules": snap.rules, "target_id": target_id})),
            ("/api/whatif/push-confirm", serde_json::json!({"target_id": target_id, "rollback_revision": "rb-1"})),
            ("/api/whatif/push-probe", serde_json::json!({"target_id": target_id})),
        ] {
            let r = client
                .post(format!("{base}{path}"))
                .json(&payload)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "CSRF must block {path}");
        }

        // 2. Safety gate blocks live push on assertion regression unless force_override=true
        let mut regressed = snap.rules.clone();
        regressed[1].action = RuleAction::Pass; // flips Block IoT to LAN -> FAIL!
        let plan_resp: serde_json::Value = client
            .post(format!("{base}/api/whatif/push-plan"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "rules": regressed,
                "target_id": target_id,
                "record_audit": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(plan_resp["plan"]["safety_gate"]["blocked_by_safety_gate"], true);
        assert!(
            mock_state.calls.lock().unwrap().is_empty(),
            "dry-run push-plan must make ZERO outbound OPNsense calls"
        );

        let blocked_apply = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "rules": regressed,
                "target_id": target_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_apply.status(), StatusCode::CONFLICT);
        assert!(mock_state.calls.lock().unwrap().is_empty());

        // 3. Partial-failure mid-batch test (addRule succeeds, setRule fails logically with HTTP 200)
        // Must NEVER call apply, and must compensate addRule via delRule!
        mock_state.fail_set_rule.store(true, Ordering::SeqCst);
        let mut partial_rules = snap.rules.clone();
        partial_rules[0].log = true; // UpdateRule (will fail)
        partial_rules.insert(
            0,
            FilterRule {
                id: "draft-safe".into(),
                order: 1,
                enabled: true,
                floating: false,
                automatic: false,
                quick: true,
                action: RuleAction::Block,
                interface: "wan".into(),
                direction: Direction::In,
                ip_family: IpFamily::Inet,
                protocol: "tcp".into(),
                src: "198.51.100.0/24".into(),
                src_not: false,
                src_port: None,
                dst: "any".into(),
                dst_not: false,
                dst_port: Some("23".into()),
                gateway: None,
                log: true,
                description: "Block Telnet scanner".into(),
                stats: None,
            },
        );
        let partial_resp = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "rules": partial_rules,
                "target_id": target_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(partial_resp.status(), StatusCode::BAD_GATEWAY);
        let partial_body = partial_resp.text().await.unwrap();
        assert!(partial_body.contains("\"apply_called\":false"));
        assert!(partial_body.contains("99999999-1111-2222-3333-444444444444"));
        {
            let calls = mock_state.calls.lock().unwrap();
            assert!(!calls.iter().any(|c| c.contains("apply")), "apply must NOT be called on mid-batch failure");
            assert!(
                calls.iter().any(|c| c == "POST delRule/99999999-1111-2222-3333-444444444444"),
                "must compensate newly created rule on partial failure: {calls:?}"
            );
        }

        // 4. Happy-path push -> apply (rollback_revision) -> probe -> confirm (cancelRollback)
        mock_state.fail_set_rule.store(false, Ordering::SeqCst);
        mock_state.calls.lock().unwrap().clear();
        let apply_resp = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "rules": partial_rules,
                "target_id": target_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(apply_resp.status(), StatusCode::OK);
        let apply_json: serde_json::Value = apply_resp.json().await.unwrap();
        assert_eq!(apply_json["mode"], "applied");
        assert_eq!(apply_json["rollback_supported"], true);
        let rev = apply_json["rollback_revision"].as_str().unwrap().to_string();
        assert_eq!(rev, "rb-1700000001");

        let probe_json: serde_json::Value = client
            .post(format!("{base}/api/whatif/push-probe"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "target_id": target_id,
                "rollback_revision": rev
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(probe_json["reachable"], true);
        assert_eq!(probe_json["expired"], false);

        let confirm_resp = client
            .post(format!("{base}/api/whatif/push-confirm"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "target_id": target_id,
                "rollback_revision": rev
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm_resp.status(), StatusCode::OK);
        let confirm_json: serde_json::Value = confirm_resp.json().await.unwrap();
        assert_eq!(confirm_json["mode"], "confirmed");
        assert!(
            mock_state
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == "POST cancelRollback/rb-1700000001")
        );

        // 5. Rollback timeout path: apply with savepoint, let 2s timer expire without confirm
        mock_state.use_savepoint.store(true, Ordering::SeqCst);
        mock_state.calls.lock().unwrap().clear();
        let apply2: serde_json::Value = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "rules": partial_rules,
                "target_id": target_id
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(apply2["rollback_revision"], "sp-9001");
        assert_eq!(apply2["savepoint_used"], true);

        tokio::time::sleep(Duration::from_millis(2200)).await;

        let expired_probe: serde_json::Value = client
            .post(format!("{base}/api/whatif/push-probe"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "target_id": target_id,
                "rollback_revision": "sp-9001"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(expired_probe["expired"], true);
        assert_eq!(expired_probe["state"], "expired_unverified");

        let late_confirm = client
            .post(format!("{base}/api/whatif/push-confirm"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "target_id": target_id,
                "rollback_revision": "sp-9001"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(late_confirm.status(), StatusCode::CONFLICT);

        // 6. Verify GET /api/push-audit records dry_run, failed, confirmed, and rolled_back with ZERO secrets
        let audit_list: Vec<PushAuditEntry> = client
            .get(format!("{base}/api/push-audit"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let modes: Vec<&str> = audit_list.iter().map(|e| e.mode.as_str()).collect();
        assert!(modes.contains(&"dry_run"), "missing dry_run in {modes:?}");
        assert!(modes.contains(&"failed"), "missing failed in {modes:?}");
        assert!(modes.contains(&"confirmed"), "missing confirmed in {modes:?}");
        assert!(
            modes.contains(&"expired_unverified"),
            "missing expired_unverified in {modes:?}"
        );
        let serialized_audit = serde_json::to_string(&audit_list).unwrap();
        assert!(!serialized_audit.contains("TEST_KEY_ABC"));
        assert!(!serialized_audit.contains("TEST_SECRET_XYZ"));

        // 7. Confirm path-traversal rejection & missing PendingPush rejection (Goldfish regression tests)
        let traversal_confirm = client
            .post(format!("{base}/api/whatif/push-confirm"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "target_id": target_id,
                "rollback_revision": "../apply"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(traversal_confirm.status(), StatusCode::BAD_REQUEST);

        let absent_confirm = client
            .post(format!("{base}/api/whatif/push-confirm"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "target_id": 9999,
                "rollback_revision": "rb-nonexistent",
                "audit_id": audit_list[0].id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(absent_confirm.status(), StatusCode::CONFLICT);

        server_task.abort();
        mock_task.abort();
        let _ = std::fs::remove_dir_all(&key_dir);
    }

    #[test]
    fn cli_arg_parsing_supports_snapshot_config_and_rejects_both_flags() {
        let parsed = parse_cli_args([
            "gateview".to_string(),
            "--mcp".to_string(),
            "--snapshot-config".to_string(),
            "/tmp/policy.hujson".to_string(),
        ])
        .unwrap();
        match parsed {
            CliCommand::RunMcp(opts) => {
                assert_eq!(opts.snapshot_config, Some(PathBuf::from("/tmp/policy.hujson")));
                assert_eq!(opts.snapshot_xml, None);
            }
            _ => panic!("expected RunMcp"),
        }

        // Cannot combine --snapshot-config and --snapshot-xml
        assert!(
            parse_cli_args([
                "gateview".to_string(),
                "--mcp".to_string(),
                "--snapshot-config=a.hujson".to_string(),
                "--snapshot-xml=b.xml".to_string(),
            ])
            .is_err()
        );
        // --snapshot-config without --mcp fails
        assert!(
            parse_cli_args([
                "gateview".to_string(),
                "--snapshot-config".to_string(),
                "a.hujson".to_string(),
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn http_upload_config_multivendor_csrf_and_capability_honesty() {
        let db = SnapshotDb::open_in_memory().unwrap();
        let snap = parse_config_xml(SAMPLE_XML, "fixture:opnsense-sample.xml", "2026-12-24T00:00:00Z")
            .unwrap();
        let init_id = db.insert_with_xml(&snap, "", Some(SAMPLE_XML)).unwrap();
        let token = "test-csrf-token-4a".to_string();
        let state = Arc::new(AppState {
            db: Mutex::new(db),
            active_id: Mutex::new(init_id),
            active: Mutex::new(snap),
            csrf_token: token.clone(),
            auth: Arc::new(auth::AuthConfig::disabled_for_test()),
            live_push_enabled: true,
            gitops_base_dir: std::env::temp_dir().join("gateview-test-unused-4"),
            gitops_lock: tokio::sync::Mutex::new(()),
            in_flight_syncs: Mutex::new(std::collections::HashSet::new()),
            geoip_resolver: geoip::GeoIpResolver::load_default(),
            pending_pushes: Mutex::new(std::collections::HashMap::new()),
            rollback_window_secs: 60,
            apply_timeout_secs: 15,
            max_snapshots_per_host: db::DEFAULT_MAX_SNAPSHOTS_PER_HOST,
            key_dir_override: None,
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let app = build_app(state);
        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let client = reqwest::Client::new();

        // 1. CSRF required on /api/upload-config
        let no_csrf = client
            .post(format!("{base}/api/upload-config"))
            .json(&serde_json::json!({
                "config": include_str!("../../../fixtures/unifi-zbf-sample.json"),
                "filename": "unifi-zbf-sample.json"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        // 2. Upload all 5 new vendor fixtures across /api/upload-config and backward-compatible /api/upload-xml
        let vendor_cases: &[(&str, &str, &str, &str)] = &[
            (
                "/api/upload-config",
                "unifi-zbf-sample.json",
                include_str!("../../../fixtures/unifi-zbf-sample.json"),
                "unifi",
            ),
            (
                "/api/upload-xml",
                "mikrotik-sample.rsc",
                include_str!("../../../fixtures/mikrotik-sample.rsc"),
                "mikrotik",
            ),
            (
                "/api/upload-config",
                "edgerouter-sample.boot",
                include_str!("../../../fixtures/edgerouter-sample.boot"),
                "edgeos",
            ),
            (
                "/api/upload-config",
                "proxmox-sample.fw",
                include_str!("../../../fixtures/proxmox-sample.fw"),
                "proxmox",
            ),
            (
                "/api/upload-config",
                "tailscale-policy-sample.hujson",
                include_str!("../../../fixtures/tailscale-policy-sample.hujson"),
                "tailscale",
            ),
        ];

        for (endpoint, fname, content, expected_plat) in vendor_cases {
            let body = if *endpoint == "/api/upload-xml" {
                serde_json::json!({ "xml": content, "filename": fname, "client_name": "Branch" })
            } else {
                serde_json::json!({ "config": content, "filename": fname, "client_name": "Branch" })
            };
            let resp = client
                .post(format!("{base}{endpoint}"))
                .header("X-Gateview-Token", &token)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "Upload failed for {fname} on {endpoint}"
            );
            let bundle: serde_json::Value = resp.json().await.unwrap();
            assert_eq!(bundle["snapshot"]["platform"], *expected_plat);
            assert_eq!(
                bundle["has_raw_xml"], false,
                "Non-XML platform {expected_plat} must report has_raw_xml = false"
            );
            assert!(!bundle["graph"]["nodes"].as_array().unwrap().is_empty());
        }

        // 3. Active snapshot is Tailscale: /api/xml/export and /api/whatif/push-apply must refuse honestly!
        let export_refused = client
            .post(format!("{base}/api/xml/export"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "rules": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(export_refused.status(), StatusCode::BAD_REQUEST);
        let export_msg = export_refused.text().await.unwrap();
        assert!(export_msg.contains("Tailscale"), "got: {export_msg}");

        let push_refused = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "rules": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(push_refused.status(), StatusCode::BAD_REQUEST);
        let push_msg = push_refused.text().await.unwrap();
        assert!(push_msg.contains("Tailscale"), "got: {push_msg}");

        // 4. Genuine OPNsense XML via /api/upload-config STILL sets has_raw_xml = true
        let xml_resp = client
            .post(format!("{base}/api/upload-config"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "config": SAMPLE_XML,
                "filename": "opnsense-sample.xml"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(xml_resp.status(), StatusCode::OK);
        let xml_bundle: serde_json::Value = xml_resp.json().await.unwrap();
        assert_eq!(xml_bundle["snapshot"]["platform"], "opnsense");
        assert_eq!(xml_bundle["has_raw_xml"], true);

        server_task.abort();
    }

    #[tokio::test]
    async fn http_auth_health_login_cookie_bearer_proxy_and_gitops_end_to_end() {
        let gitops_root = std::env::temp_dir().join(format!(
            "gateview-http-gitops-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&gitops_root);
        std::fs::create_dir_all(&gitops_root).unwrap();

        let xml_with_secrets = format!(
            "{}\n",
            SAMPLE_XML.replace(
                "<hostname>gateview-lab</hostname>",
                "<hostname>gateview-lab</hostname><user><name>admin</name><password>HTTP_TEST_SECRET_PW</password><apikeys><item><key>HTTP_API_KEY</key><secret>HTTP_API_SECRET</secret></item></apikeys></user>"
            )
        );
        let snap = parse_config_xml(&xml_with_secrets, "fixture:opnsense-sample.xml", "2026-12-24T12:00:00Z")
            .unwrap();
        let db = SnapshotDb::open_in_memory().unwrap();
        let init_id = db
            .insert_with_xml(&snap, "Homelab", Some(&xml_with_secrets))
            .unwrap();

        let csrf_token = "test-csrf-token-4b".to_string();
        let auth_secret = "gv-test-token-4b-0123456789abcdef";
        let auth_cfg = Arc::new(
            auth::AuthConfig::from_env_values(
                "0.0.0.0:8787",
                Some(auth_secret.to_string()),
                Some("Tailscale-User-Login".to_string()),
                false,
            )
            .unwrap(),
        );
        let state = Arc::new(AppState {
            db: Mutex::new(db),
            active_id: Mutex::new(init_id),
            active: Mutex::new(snap),
            csrf_token: csrf_token.clone(),
            auth: auth_cfg,
            live_push_enabled: false,
            gitops_base_dir: gitops_root.clone(),
            gitops_lock: tokio::sync::Mutex::new(()),
            in_flight_syncs: Mutex::new(std::collections::HashSet::new()),
            geoip_resolver: geoip::GeoIpResolver::load_default(),
            pending_pushes: Mutex::new(std::collections::HashMap::new()),
            rollback_window_secs: 60,
            apply_timeout_secs: 15,
            max_snapshots_per_host: db::DEFAULT_MAX_SNAPSHOTS_PER_HOST,
            key_dir_override: None,
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let app = build_app(state);
        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let no_redir_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1. /api/health returns 200 OK with strict version/status only, no-store, no auth required
        let health = no_redir_client
            .get(format!("{base}/api/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert_eq!(
            health.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let health_json: serde_json::Value = health.json().await.unwrap();
        assert_eq!(health_json["status"], "ok");
        assert_eq!(health_json["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(health_json.as_object().unwrap().len(), 2);

        // 2. Unauthenticated /api/snapshot, /app.js, and unknown paths return 401; / redirects 302 to /login
        assert_eq!(
            no_redir_client
                .get(format!("{base}/api/snapshot"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            no_redir_client
                .get(format!("{base}/app.js"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            no_redir_client
                .get(format!("{base}/nonexistent-route-probe"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let root_redir = no_redir_client.get(format!("{base}/")).send().await.unwrap();
        assert_eq!(root_redir.status(), StatusCode::FOUND);
        assert_eq!(
            root_redir.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/login")
        );

        // 3. /login, /theme.js, /app.css are public and /login carries strict script-src 'self' CSP
        let login_page = no_redir_client
            .get(format!("{base}/login"))
            .send()
            .await
            .unwrap();
        assert_eq!(login_page.status(), StatusCode::OK);
        let login_csp = login_page
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(login_csp.contains("script-src 'self';"), "csp: {login_csp}");
        assert!(!login_csp.contains("script-src 'self' 'unsafe-inline'"));
        let login_html = login_page.text().await.unwrap();
        assert!(login_html.contains("action=\"/api/auth/login\""));
        assert_eq!(
            no_redir_client
                .get(format!("{base}/theme.js"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            no_redir_client
                .get(format!("{base}/app.css"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // 4. Bearer token unlocks /api/snapshot and gated /app.js (with private, no-cache)
        let bearer_snap = no_redir_client
            .get(format!("{base}/api/snapshot"))
            .header(header::AUTHORIZATION, format!("Bearer {auth_secret}"))
            .send()
            .await
            .unwrap();
        assert_eq!(bearer_snap.status(), StatusCode::OK);
        let app_js_resp = no_redir_client
            .get(format!("{base}/app.js"))
            .header(header::AUTHORIZATION, format!("Bearer {auth_secret}"))
            .send()
            .await
            .unwrap();
        assert_eq!(app_js_resp.status(), StatusCode::OK);
        assert_eq!(
            app_js_resp.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("private, no-cache")
        );

        // 5. Trusted proxy header unlocks /api/snapshot
        let proxy_snap = no_redir_client
            .get(format!("{base}/api/snapshot"))
            .header("Tailscale-User-Login", "josh@example.ts.net")
            .send()
            .await
            .unwrap();
        assert_eq!(proxy_snap.status(), StatusCode::OK);

        // 6. Form login sets HttpOnly SameSite=Strict cookie; wrong password redirects with error=invalid
        let bad_login = no_redir_client
            .post(format!("{base}/api/auth/login"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("token=wrong-token")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_login.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            bad_login.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/login?error=invalid")
        );

        let good_login = no_redir_client
            .post(format!("{base}/api/auth/login"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!("token={auth_secret}"))
            .send()
            .await
            .unwrap();
        assert_eq!(good_login.status(), StatusCode::SEE_OTHER);
        let set_cookie = good_login
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("Set-Cookie missing")
            .to_string();
        assert!(set_cookie.contains("gateview_session="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // Cookie authenticates console + API
        let authed_index = no_redir_client
            .get(format!("{base}/"))
            .header(header::COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(authed_index.status(), StatusCode::OK);
        let index_html = authed_index.text().await.unwrap();
        assert!(index_html.contains("name=\"gateview-auth\" content=\"token+proxy\""));

        // 7. Git-Ops HTTP routes enforce CSRF, block traversal, commit sanitized files, and stay idempotent
        let no_csrf_put = no_redir_client
            .put(format!("{base}/api/gitops/config"))
            .header(header::COOKIE, &cookie_pair)
            .json(&serde_json::json!({
                "enabled": true,
                "repo_subdir": "ops",
                "author_name": "Gateview",
                "author_email": "gv@localhost",
                "branch": "main",
                "auto_commit_on_drift": true,
                "auto_push": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf_put.status(), StatusCode::FORBIDDEN);

        let traversal_put = no_redir_client
            .put(format!("{base}/api/gitops/config"))
            .header(header::COOKIE, &cookie_pair)
            .header("X-Gateview-Token", &csrf_token)
            .json(&serde_json::json!({
                "enabled": true,
                "repo_subdir": "../escape",
                "author_name": "Gateview",
                "author_email": "gv@localhost",
                "branch": "main",
                "auto_commit_on_drift": true,
                "auto_push": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(traversal_put.status(), StatusCode::BAD_REQUEST);

        let valid_put = no_redir_client
            .put(format!("{base}/api/gitops/config"))
            .header(header::COOKIE, &cookie_pair)
            .header("X-Gateview-Token", &csrf_token)
            .json(&serde_json::json!({
                "enabled": true,
                "repo_subdir": "ops-repo",
                "author_name": "Gateview Ops",
                "author_email": "ops@gateview.local",
                "branch": "main",
                "auto_commit_on_drift": true,
                "auto_push": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(valid_put.status(), StatusCode::OK);

        let no_csrf_run = no_redir_client
            .post(format!("{base}/api/gitops/run"))
            .header(header::COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf_run.status(), StatusCode::FORBIDDEN);

        let run1 = no_redir_client
            .post(format!("{base}/api/gitops/run"))
            .header(header::COOKIE, &cookie_pair)
            .header("X-Gateview-Token", &csrf_token)
            .json(&serde_json::json!({"reason": "milestone 4b test"}))
            .send()
            .await
            .unwrap();
        assert_eq!(run1.status(), StatusCode::OK);
        let run1_json: serde_json::Value = run1.json().await.unwrap();
        assert_eq!(run1_json["result"]["committed"], true);
        let sha1 = run1_json["result"]["commit_sha"].as_str().unwrap().to_string();
        assert_eq!(sha1.len(), 40);

        let sanitized_file = gitops_root
            .join("ops-repo")
            .join("homelab")
            .join("gateview-lab")
            .join("config-sanitized.xml");
        let sanitized_xml = std::fs::read_to_string(&sanitized_file).unwrap();
        assert!(!sanitized_xml.contains("HTTP_TEST_SECRET_PW"));
        assert!(!sanitized_xml.contains("HTTP_API_KEY"));
        assert!(!sanitized_xml.contains("HTTP_API_SECRET"));

        // Second run on unchanged snapshot is an idempotent no-op
        let run2 = no_redir_client
            .post(format!("{base}/api/gitops/run"))
            .header(header::COOKIE, &cookie_pair)
            .header("X-Gateview-Token", &csrf_token)
            .send()
            .await
            .unwrap();
        assert_eq!(run2.status(), StatusCode::OK);
        let run2_json: serde_json::Value = run2.json().await.unwrap();
        assert_eq!(run2_json["result"]["committed"], false);
        assert_eq!(run2_json["result"]["commit_sha"].as_str(), Some(sha1.as_str()));

        // 8. Logout enforces CSRF and clears cookie
        assert_eq!(
            no_redir_client
                .post(format!("{base}/api/auth/logout"))
                .header(header::COOKIE, &cookie_pair)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let logout = no_redir_client
            .post(format!("{base}/api/auth/logout"))
            .header(header::COOKIE, &cookie_pair)
            .header("X-Gateview-Token", &csrf_token)
            .send()
            .await
            .unwrap();
        assert_eq!(logout.status(), StatusCode::OK);
        let clear_cookie = logout
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(clear_cookie.contains("Max-Age=0"));

        server_task.abort();
        let _ = std::fs::remove_dir_all(&gitops_root);
    }

    #[tokio::test]
    async fn http_live_push_disabled_by_default_blocks_apply_and_geoip_keeps_plan_available() {
        let snap = parse_config_xml(SAMPLE_XML, "fixture:opnsense-sample.xml", "2026-12-24T00:00:00Z")
            .unwrap();
        let db = SnapshotDb::open_in_memory().unwrap();
        let snap_id = db.insert_with_xml(&snap, "Lab", Some(SAMPLE_XML)).unwrap();
        let token = "test-csrf-livepush-gate".to_string();
        let state = Arc::new(AppState {
            db: Mutex::new(db),
            active_id: Mutex::new(snap_id),
            active: Mutex::new(snap.clone()),
            csrf_token: token.clone(),
            auth: Arc::new(auth::AuthConfig::disabled_for_test()),
            live_push_enabled: false,
            gitops_base_dir: std::env::temp_dir().join("gateview-test-unused-5"),
            gitops_lock: tokio::sync::Mutex::new(()),
            in_flight_syncs: Mutex::new(std::collections::HashSet::new()),
            geoip_resolver: geoip::GeoIpResolver::load_default(),
            pending_pushes: Mutex::new(std::collections::HashMap::new()),
            rollback_window_secs: 60,
            apply_timeout_secs: 15,
            max_snapshots_per_host: db::DEFAULT_MAX_SNAPSHOTS_PER_HOST,
            key_dir_override: None,
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let app = build_app(state);
        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let client = reqwest::Client::new();

        // 1. Index HTML carries gateview-live-push meta tag ("disabled")
        let idx_html = client
            .get(format!("{base}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(idx_html.contains("name=\"gateview-live-push\" content=\"disabled\""));

        // 2. Dry-run /api/whatif/push-plan stays available (HTTP 200) and reports live_push_enabled=false
        let plan_resp = client
            .post(format!("{base}/api/whatif/push-plan"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "rules": snap.rules }))
            .send()
            .await
            .unwrap();
        assert_eq!(plan_resp.status(), StatusCode::OK);
        let plan_json: serde_json::Value = plan_resp.json().await.unwrap();
        assert_eq!(plan_json["live_push_enabled"], false);

        // 3. Live /api/whatif/push-apply returns actionable HTTP 403 WITHOUT mentioning X-Gateview-Token
        let apply_resp = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "rules": snap.rules }))
            .send()
            .await
            .unwrap();
        assert_eq!(apply_resp.status(), StatusCode::FORBIDDEN);
        let apply_msg = apply_resp.text().await.unwrap();
        assert!(apply_msg.contains("GATEVIEW_ENABLE_LIVE_PUSH=1"), "got: {apply_msg}");
        assert!(
            !apply_msg.contains("X-Gateview-Token"),
            "live-push 403 must not collide with CSRF rotation detector: {apply_msg}"
        );

        // 4. /api/whatif/push-confirm also returns HTTP 403 when disabled
        let confirm_resp = client
            .post(format!("{base}/api/whatif/push-confirm"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "target_id": 1, "rollback_revision": "rb-1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm_resp.status(), StatusCode::FORBIDDEN);

        // 5. Geo-IP push dry_run=true returns HTTP 200 with live_push_enabled=false; dry_run=false returns HTTP 403
        let geo_dry = client
            .post(format!("{base}/api/geoip/push-opnsense"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "countries": ["RU"], "dry_run": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(geo_dry.status(), StatusCode::OK);
        let geo_dry_json: serde_json::Value = geo_dry.json().await.unwrap();
        assert_eq!(geo_dry_json["live_push_enabled"], false);

        let geo_live = client
            .post(format!("{base}/api/geoip/push-opnsense"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "countries": ["RU"], "dry_run": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(geo_live.status(), StatusCode::FORBIDDEN);
        assert!(geo_live.text().await.unwrap().contains("GATEVIEW_ENABLE_LIVE_PUSH=1"));

        server_task.abort();
    }

    #[tokio::test]
    async fn http_fault_injection_truncated_apply_concurrent_staging_and_aborted_late_apply() {
        use std::sync::atomic::{AtomicU8, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Fault mode for mock /apply:
        // 0 = normal JSON with rollback_revision
        // 1 = truncated HTTP 200 JSON body (`{"status":"OK","rollb`)
        // 2 = empty HTTP 200 body (`""`)
        // 3 = late response (sleeps 350ms before returning rollback_revision)
        // 4 = stalled response past apply_timeout_secs (sleeps 2200ms)
        struct FaultMock {
            apply_mode: AtomicU8,
            hold_add_rule: tokio::sync::Mutex<Option<Arc<tokio::sync::Notify>>>,
            add_rule_entered: Arc<tokio::sync::Notify>,
            apply_entered: Arc<tokio::sync::Notify>,
            calls: Mutex<Vec<String>>,
        }
        let fm = Arc::new(FaultMock {
            apply_mode: AtomicU8::new(0),
            hold_add_rule: tokio::sync::Mutex::new(None),
            add_rule_entered: Arc::new(tokio::sync::Notify::new()),
            apply_entered: Arc::new(tokio::sync::Notify::new()),
            calls: Mutex::new(Vec::new()),
        });

        let mock_app = Router::new()
            .route(
                "/api/firewall/filter/savepoint",
                post({
                    let fm = Arc::clone(&fm);
                    move || async move {
                        fm.calls.lock().unwrap().push("savepoint".into());
                        (StatusCode::NOT_FOUND, Json(serde_json::json!({})))
                    }
                }),
            )
            .route(
                "/api/firewall/filter/addRule",
                post({
                    let fm = Arc::clone(&fm);
                    move || async move {
                        fm.calls.lock().unwrap().push("addRule".into());
                        let gate = fm.hold_add_rule.lock().await.clone();
                        if let Some(notify) = gate {
                            fm.add_rule_entered.notify_one();
                            notify.notified().await;
                        }
                        Json(serde_json::json!({
                            "result": "saved",
                            "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
                        }))
                    }
                }),
            )
            .route(
                "/api/firewall/filter/apply",
                post({
                    let fm = Arc::clone(&fm);
                    move || async move {
                        fm.calls.lock().unwrap().push("apply".into());
                        fm.apply_entered.notify_one();
                        match fm.apply_mode.load(Ordering::SeqCst) {
                            1 => (StatusCode::OK, "{\"status\":\"OK\",\"rollb").into_response(),
                            2 => (StatusCode::OK, "").into_response(),
                            3 => {
                                tokio::time::sleep(Duration::from_millis(350)).await;
                                Json(serde_json::json!({
                                    "status": "OK",
                                    "rollback_revision": "rb-late-42"
                                }))
                                .into_response()
                            }
                            4 => {
                                tokio::time::sleep(Duration::from_millis(2200)).await;
                                Json(serde_json::json!({
                                    "status": "OK",
                                    "rollback_revision": "rb-toolate"
                                }))
                                .into_response()
                            }
                            _ => Json(serde_json::json!({
                                "status": "OK",
                                "rollback_revision": "rb-normal-1"
                            }))
                            .into_response(),
                        }
                    }
                }),
            );

        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_url = format!("http://{mock_addr}");
        let mock_task = tokio::spawn(async move {
            axum::serve(mock_listener, mock_app).await.unwrap();
        });

        // Raw TCP server that sends HTTP 200 with Content-Length: 100 and closes after 12 bytes (TCP mid-body EOF)
        let raw_tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw_tcp_addr = raw_tcp_listener.local_addr().unwrap();
        let raw_tcp_url = format!("http://{raw_tcp_addr}");
        let raw_tcp_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = raw_tcp_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("/savepoint") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    } else if req.contains("/addRule") {
                        let body = r#"{"result":"saved","uuid":"bbbbbbbb-1111-2222-3333-444444444444"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if req.contains("/apply") {
                        // Send 200 OK claiming 100 bytes, write only 14 bytes, then drop socket!
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"status\":\"OK\"")
                            .await;
                        let _ = sock.shutdown().await;
                    }
                });
            }
        });

        let key_dir = std::env::temp_dir().join(format!(
            "gateview-fault-keydir-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&key_dir);
        std::fs::create_dir_all(&key_dir).unwrap();
        let key_file_path = key_dir.join("fault-opn.txt");
        std::fs::write(&key_file_path, "key=FAULT_KEY\nsecret=FAULT_SECRET\n").unwrap();

        let base_snap = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: format!("opnsense-api:{mock_addr}"),
            hostname: mock_addr.to_string(),
            captured_at: "2026-12-24T00:00:00Z".into(),
            interfaces: vec![Interface {
                id: "lan".into(),
                name: "LAN".into(),
                device: "em1".into(),
                enabled: true,
                cidr: Some("10.0.10.1/24".into()),
                ip_address: Some("10.0.10.1".into()),
                vlan_tag: None,
                status: Some("up".into()),
            }],
            aliases: std::collections::HashMap::new(),
            nat_rules: vec![],
            rules: vec![FilterRule {
                id: "14c59bec-d449-4e93-a089-a3de39db026e".into(),
                order: 1,
                enabled: true,
                floating: false,
                automatic: false,
                quick: true,
                action: RuleAction::Pass,
                interface: "lan".into(),
                direction: Direction::In,
                ip_family: IpFamily::Inet,
                protocol: "any".into(),
                src: "lan".into(),
                src_not: false,
                src_port: None,
                dst: "any".into(),
                dst_not: false,
                dst_port: None,
                gateway: None,
                log: false,
                description: "Allow LAN".into(),
                stats: None,
            }],
            active_states: None,
            state_limit: None,
            hosts: vec![],
        };

        let db = SnapshotDb::open_in_memory().unwrap();
        let snap_id = db.insert(&base_snap, "Lab").unwrap();
        let tid_main = db
            .insert_target("Lab", "Main", &mock_url, key_file_path.to_str().unwrap(), false, 0, "")
            .unwrap();
        // Second target pointing at the SAME normalized URL to verify cross-target URL lock
        let tid_alias = db
            .insert_target("Lab", "Alias", &format!("{mock_url}/"), key_file_path.to_str().unwrap(), false, 0, "")
            .unwrap();
        let tid_raw_tcp = db
            .insert_target("Lab", "RawTCP", &raw_tcp_url, key_file_path.to_str().unwrap(), false, 0, "")
            .unwrap();

        let token = "test-csrf-fault-inj".to_string();
        let state = Arc::new(AppState {
            db: Mutex::new(db),
            active_id: Mutex::new(snap_id),
            active: Mutex::new(base_snap.clone()),
            csrf_token: token.clone(),
            auth: Arc::new(auth::AuthConfig::disabled_for_test()),
            live_push_enabled: true,
            gitops_base_dir: std::env::temp_dir().join("gateview-test-unused-6"),
            gitops_lock: tokio::sync::Mutex::new(()),
            in_flight_syncs: Mutex::new(std::collections::HashSet::new()),
            geoip_resolver: geoip::GeoIpResolver::load_default(),
            pending_pushes: Mutex::new(std::collections::HashMap::new()),
            rollback_window_secs: 1,
            apply_timeout_secs: 1,
            max_snapshots_per_host: db::DEFAULT_MAX_SNAPSHOTS_PER_HOST,
            key_dir_override: Some(key_dir.clone()),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let app = build_app(Arc::clone(&state));
        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let client = reqwest::Client::new();

        // Draft adding 1 new rule
        let mut add_rules = base_snap.rules.clone();
        add_rules.push(FilterRule {
            id: "draft-new-1".into(),
            order: 2,
            enabled: true,
            floating: false,
            automatic: false,
            quick: true,
            action: RuleAction::Block,
            interface: "wan".into(),
            direction: Direction::In,
            ip_family: IpFamily::Inet,
            protocol: "tcp".into(),
            src: "198.51.100.0/24".into(),
            src_not: false,
            src_port: None,
            dst: "any".into(),
            dst_not: false,
            dst_port: Some("23".into()),
            gateway: None,
            log: true,
            description: "Block Telnet".into(),
            stats: None,
        });

        // ---- Fault Test (a): Truncated HTTP 200 JSON, Empty HTTP 200, AND Raw TCP mid-body EOF -> outcome_unknown: true ----
        // Also verify fail-closed HTTP 409 lock on OutcomeUnknown until target is re-synced.
        for mode in [1u8, 2u8] {
            state.pending_pushes.lock().unwrap().clear();
            fm.apply_mode.store(mode, Ordering::SeqCst);
            let resp = client
                .post(format!("{base}/api/whatif/push-apply"))
                .header("X-Gateview-Token", &token)
                .json(&serde_json::json!({ "rules": add_rules, "target_id": tid_main }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "mode={mode}");
            let body: serde_json::Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
            assert_eq!(body["outcome_unknown"], true, "mode={mode}: {body}");
            assert_eq!(body["apply_called"], true, "mode={mode}: {body}");
            let latest_audit = state.db.lock().unwrap().list_push_audit(1).unwrap().pop().unwrap();
            assert_eq!(latest_audit.mode, "outcome_unknown", "mode={mode}");

            // Fail-closed: a second push-apply while OutcomeUnknown MUST be rejected with 409 until re-sync
            let blocked_retry = client
                .post(format!("{base}/api/whatif/push-apply"))
                .header("X-Gateview-Token", &token)
                .json(&serde_json::json!({ "rules": add_rules, "target_id": tid_main }))
                .send()
                .await
                .unwrap();
            assert_eq!(blocked_retry.status(), StatusCode::CONFLICT, "OutcomeUnknown must block retry");
            assert!(blocked_retry.text().await.unwrap().contains("unknown apply outcome"));
        }

        // Raw TCP mid-body EOF on HTTP 200 /apply
        state.pending_pushes.lock().unwrap().clear();
        let tcp_resp = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({
                "rules": add_rules,
                "target_id": tid_raw_tcp,
                "allow_target_mismatch": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(tcp_resp.status(), StatusCode::BAD_GATEWAY);
        let tcp_body: serde_json::Value = serde_json::from_str(&tcp_resp.text().await.unwrap()).unwrap();
        assert_eq!(tcp_body["outcome_unknown"], true, "raw TCP EOF: {tcp_body}");
        assert_eq!(tcp_body["apply_called"], true);
        state.pending_pushes.lock().unwrap().clear();

        // ---- Fault Test (b): Concurrent Staging push requests -> HTTP 409 Conflict (same target AND same URL alias) ----
        fm.apply_mode.store(0, Ordering::SeqCst);
        let release_add = Arc::new(tokio::sync::Notify::new());
        *fm.hold_add_rule.lock().await = Some(Arc::clone(&release_add));

        let c1 = client.clone();
        let base1 = base.clone();
        let tok1 = token.clone();
        let rules1 = add_rules.clone();
        let req1_handle = tokio::spawn(async move {
            c1.post(format!("{base1}/api/whatif/push-apply"))
                .header("X-Gateview-Token", &tok1)
                .json(&serde_json::json!({ "rules": rules1, "target_id": tid_main }))
                .send()
                .await
                .unwrap()
        });
        // Wait until Request 1 is actively inside addRule (target is in PendingPushState::Staging)
        fm.add_rule_entered.notified().await;

        let calls_before_dup = fm.calls.lock().unwrap().len();
        let dup_same_id = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "rules": add_rules, "target_id": tid_main }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_same_id.status(), StatusCode::CONFLICT);
        assert!(dup_same_id.text().await.unwrap().contains("currently staging"));

        let dup_alias_url = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "rules": add_rules, "target_id": tid_alias }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_alias_url.status(), StatusCode::CONFLICT);
        assert_eq!(
            fm.calls.lock().unwrap().len(),
            calls_before_dup,
            "Conflicting concurrent requests must make ZERO outbound OPNsense calls"
        );

        // Release Request 1 and wait for it to finish and its 1s rollback window to expire
        *fm.hold_add_rule.lock().await = None;
        release_add.notify_one();
        let r1 = req1_handle.await.unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(1200)).await;

        // ---- Fault Test (c): Aborted client mid-/apply + late OPNsense response, AND stalled apply timeout ----
        // Subcase c1: Client disconnects 50ms after /apply starts while OPNsense responds 350ms later
        fm.apply_mode.store(3, Ordering::SeqCst);
        let c_abort = client.clone();
        let base_abort = base.clone();
        let tok_abort = token.clone();
        let rules_abort = add_rules.clone();
        let aborted_req = tokio::spawn(async move {
            let _ = c_abort
                .post(format!("{base_abort}/api/whatif/push-apply"))
                .header("X-Gateview-Token", &tok_abort)
                .json(&serde_json::json!({ "rules": rules_abort, "target_id": tid_main }))
                .send()
                .await;
        });
        fm.apply_entered.notified().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        aborted_req.abort(); // Simulate browser tab close / client abort mid-/apply!

        // Wait for late OPNsense response (350ms) to arrive at detached server task
        tokio::time::sleep(Duration::from_millis(500)).await;
        // Detached task MUST have recorded rollback_revision `rb-late-42` and locked the target during rollback window!
        let during_late_window = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "rules": add_rules, "target_id": tid_main }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            during_late_window.status(),
            StatusCode::CONFLICT,
            "Late apply response after client abort must still guard rollback window"
        );
        let audit_after_late = state.db.lock().unwrap().list_push_audit(1).unwrap().pop().unwrap();
        assert_eq!(audit_after_late.mode, "applied");
        assert_eq!(audit_after_late.rollback_revision.as_deref(), Some("rb-late-42"));

        // After 1s rollback window expires, audit row transitions cleanly to expired_unverified (never stuck at pending!)
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let audit_expired = state.db.lock().unwrap().list_push_audit(1).unwrap().pop().unwrap();
        assert_eq!(audit_expired.mode, "expired_unverified");

        // Subcase c2: Mock OPNsense stalls past apply_timeout_secs (1s) -> outcome_unknown: true
        fm.apply_mode.store(4, Ordering::SeqCst);
        let slow_resp = client
            .post(format!("{base}/api/whatif/push-apply"))
            .header("X-Gateview-Token", &token)
            .json(&serde_json::json!({ "rules": add_rules, "target_id": tid_main }))
            .send()
            .await
            .unwrap();
        assert_eq!(slow_resp.status(), StatusCode::BAD_GATEWAY);
        let slow_body: serde_json::Value = serde_json::from_str(&slow_resp.text().await.unwrap()).unwrap();
        assert_eq!(slow_body["outcome_unknown"], true);
        let audit_slow = state.db.lock().unwrap().list_push_audit(1).unwrap().pop().unwrap();
        assert_eq!(audit_slow.mode, "outcome_unknown");

        server_task.abort();
        mock_task.abort();
        raw_tcp_task.abort();
        let _ = std::fs::remove_dir_all(&key_dir);
    }

    #[tokio::test]
    async fn http_expired_session_cookie_redirects_with_expired_flag_and_clears_cookie() {
        let snap = parse_config_xml(SAMPLE_XML, "fixture:opnsense-sample.xml", "2026-12-24T00:00:00Z")
            .unwrap();
        let db = SnapshotDb::open_in_memory().unwrap();
        let snap_id = db.insert_with_xml(&snap, "Lab", Some(SAMPLE_XML)).unwrap();
        let auth_cfg = Arc::new(
            auth::AuthConfig::from_env_values(
                "0.0.0.0:8787",
                Some("gv-expiry-test-token-0123456789".to_string()),
                None,
                false,
            )
            .unwrap(),
        );
        let state = Arc::new(AppState {
            db: Mutex::new(db),
            active_id: Mutex::new(snap_id),
            active: Mutex::new(snap),
            csrf_token: "test-csrf-exp".into(),
            auth: auth_cfg,
            live_push_enabled: false,
            gitops_base_dir: std::env::temp_dir().join("gateview-test-unused-7"),
            gitops_lock: tokio::sync::Mutex::new(()),
            in_flight_syncs: Mutex::new(std::collections::HashSet::new()),
            geoip_resolver: geoip::GeoIpResolver::load_default(),
            pending_pushes: Mutex::new(std::collections::HashMap::new()),
            rollback_window_secs: 60,
            apply_timeout_secs: 15,
            max_snapshots_per_host: db::DEFAULT_MAX_SNAPSHOTS_PER_HOST,
            key_dir_override: None,
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let app = build_app(state);
        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1. Fresh visit without cookie -> /login (no expired banner)
        let fresh = client.get(format!("{base}/")).send().await.unwrap();
        assert_eq!(fresh.status(), StatusCode::FOUND);
        assert_eq!(
            fresh.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/login")
        );

        // 2. Stale/expired/wrong-key session cookie (simulating 24h expiry or container restart) -> /login?error=expired + Set-Cookie clear
        let stale = client
            .get(format!("{base}/"))
            .header(
                header::COOKIE,
                "gateview_session=v1.1000.2000.0123456789abcdef.invalid_sig_after_restart",
            )
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), StatusCode::FOUND);
        assert_eq!(
            stale.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/login?error=expired")
        );
        let set_cookie = stale
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(set_cookie.contains("Max-Age=0"), "stale cookie must be cleared: {set_cookie}");

        // 3. /login?error=expired renders clear explanation under strict CSP
        let login_exp = client
            .get(format!("{base}/login?error=expired"))
            .send()
            .await
            .unwrap();
        assert_eq!(login_exp.status(), StatusCode::OK);
        let html = login_exp.text().await.unwrap();
        assert!(html.contains("Your session expired or the server restarted"));

        server_task.abort();
    }

    #[test]
    fn sync_coalescing_deduplicates_same_day_clean_polls_preserves_resets_and_drift() {
        let db = SnapshotDb::open_in_memory().unwrap();
        let tid = db
            .insert_target("Lab", "Edge", "https://10.0.0.1", "/tmp/k", false, 60, "")
            .unwrap();

        let mk_snap = |ts: &str, evals: u64, packets: u64, has_stats: bool, log: bool| FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "opnsense-api:10.0.0.1".into(),
            hostname: "10.0.0.1".into(),
            captured_at: ts.into(),
            interfaces: vec![],
            aliases: std::collections::HashMap::new(),
            nat_rules: vec![],
            rules: vec![FilterRule {
                id: "11111111-2222-3333-4444-555555555555".into(),
                order: 1,
                enabled: true,
                floating: false,
                automatic: false,
                quick: true,
                action: RuleAction::Pass,
                interface: "lan".into(),
                direction: Direction::In,
                ip_family: IpFamily::Inet,
                protocol: "tcp".into(),
                src: "lan".into(),
                src_not: false,
                src_port: None,
                dst: "any".into(),
                dst_not: false,
                dst_port: Some("443".into()),
                gateway: None,
                log,
                description: "HTTPS".into(),
                stats: if has_stats {
                    Some(RuleStats {
                        evaluations: evals,
                        packets,
                        bytes: packets * 64,
                        states: 0,
                    })
                } else {
                    None
                },
            }],
            active_states: None,
            state_limit: None,
            hosts: vec![],
        };

        let mut target = db.get_target(tid).unwrap().unwrap();
        // Poll 1 (Day 1 baseline): inserted as #1
        let s1 = mk_snap("2026-12-01T00:00:00Z", 100, 0, true, false);
        let (id1, coal1) = persist_synced_snapshot(&db, &target, &s1, None, "clean").unwrap();
        assert!(!coal1);
        db.update_target_sync(tid, &s1.captured_at, id1, 90, 0, "clean", "").unwrap();
        target.last_snapshot_id = Some(id1);

        // Poll 2 (Day 1 01:00): NOT coalesced because baseline #1 must never be overwritten (keeps >=2 stat snapshots)
        let s2 = mk_snap("2026-12-01T01:00:00Z", 200, 0, true, false);
        let (id2, coal2) = persist_synced_snapshot(&db, &target, &s2, Some(&s1), "clean").unwrap();
        assert!(!coal2);
        assert_ne!(id2, id1);
        db.update_target_sync(tid, &s2.captured_at, id2, 90, 0, "clean", "").unwrap();
        target.last_snapshot_id = Some(id2);

        // Poll 3 (Day 1 02:00): COALESCED in-place onto #2!
        let s3 = mk_snap("2026-12-01T02:00:00Z", 350, 0, true, false);
        let (id3, coal3) = persist_synced_snapshot(&db, &target, &s3, Some(&s2), "clean").unwrap();
        assert!(coal3, "Same-day clean poll with earlier anchor must coalesce in-place");
        assert_eq!(id3, id2);
        assert_eq!(db.list().unwrap().len(), 2);

        // Poll 4 (Day 1 03:00 — transient ruleStats outage -> stats: None): MUST NOT coalesce (preserve live counters!)
        let s4_nostats = mk_snap("2026-12-01T03:00:00Z", 0, 0, false, false);
        let (id4, coal4) = persist_synced_snapshot(&db, &target, &s4_nostats, Some(&s3), "clean").unwrap();
        assert!(!coal4, "Transient stats outage must NOT overwrite live stats snapshot");
        assert_ne!(id4, id2);

        // Poll 5 (Day 1 04:00 — counter reset / reboot, evals dropped 350 -> 20): MUST NOT coalesce!
        let s5_reboot = mk_snap("2026-12-01T04:00:00Z", 20, 0, true, false);
        let (id5, coal5) = persist_synced_snapshot(&db, &target, &s5_reboot, Some(&s3), "clean").unwrap();
        assert!(!coal5, "Counter drop (reboot) must NOT coalesce");
        assert_ne!(id5, id2);

        // Poll 6 (Day 1 05:00 — rule.log toggled, which diff_snapshots ignores!): MUST NOT coalesce!
        let s6_log = mk_snap("2026-12-01T05:00:00Z", 400, 0, true, true);
        let (id6, coal6) = persist_synced_snapshot(&db, &target, &s6_log, Some(&s3), "clean").unwrap();
        assert!(!coal6, "Structural rule field change (log flag) must NOT coalesce");
        assert_ne!(id6, id2);

        // Poll 7 (Day 2 00:00 — new UTC day): MUST NOT coalesce!
        let s7_day2 = mk_snap("2026-12-02T00:00:00Z", 500, 0, true, false);
        let (id7, coal7) = persist_synced_snapshot(&db, &target, &s7_day2, Some(&s3), "clean").unwrap();
        assert!(!coal7, "New UTC day must create a fresh daily checkpoint");
        assert_ne!(id7, id2);
    }
}
