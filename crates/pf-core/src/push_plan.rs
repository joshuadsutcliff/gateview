use crate::assertions::{
    AssertionReport, AssertionTransition, PolicyAssertion, diff_assertion_reports,
    evaluate_assertions,
};
use crate::audit::audit_snapshot_with_profile;
use crate::exposure::{
    ExposureBoard, ExposurePath, ExposureRiskTier, ExposureSummary, build_exposure_board,
};
use crate::hosts::HostDirectory;
use crate::matrix::build_zone_matrix;
use crate::model::{
    ComplianceProfile, FilterRule, FirewallSnapshot, MatrixStatus, Platform,
};
use crate::write_xml::{
    action_to_str, check_anti_lockout, direction_to_str, find_undefined_proposed_alias,
    ip_family_to_str,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PushOperation {
    AddRule {
        temp_id: String,
        rule: FilterRule,
        payload: Value,
        summary: String,
    },
    UpdateRule {
        uuid: String,
        rule: FilterRule,
        payload: Value,
        changes: Vec<String>,
        summary: String,
    },
    ToggleRule {
        uuid: String,
        enabled: bool,
        description: String,
        summary: String,
    },
    DeleteRule {
        uuid: String,
        description: String,
        summary: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedLegacyRule {
    pub rule_id: String,
    pub attempted_action: String,
    pub description: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposureDelta {
    pub before: ExposureSummary,
    pub after: ExposureSummary,
    pub added_paths: Vec<ExposurePath>,
    pub resolved_paths: Vec<ExposurePath>,
    pub new_critical_or_high: Vec<ExposurePath>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushMatrixDelta {
    pub src_zone: String,
    pub dst_zone: String,
    pub before: MatrixStatus,
    pub after: MatrixStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyGate {
    pub assertion_regressions: Vec<AssertionTransition>,
    pub assertion_fixes: Vec<AssertionTransition>,
    pub anti_lockout_warnings: Vec<String>,
    pub new_critical_exposures: Vec<ExposurePath>,
    pub blocked_by_safety_gate: bool,
    pub block_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LivePushPlan {
    pub platform: Platform,
    pub source: String,
    pub hostname: String,
    pub operations: Vec<PushOperation>,
    pub unsupported_legacy_rules: Vec<UnsupportedLegacyRule>,
    pub warnings: Vec<String>,
    pub reordered: bool,
    pub score_before: u8,
    pub score_after: u8,
    pub assertions_before: AssertionReport,
    pub assertions_after: AssertionReport,
    pub exposure_delta: ExposureDelta,
    pub matrix_deltas: Vec<PushMatrixDelta>,
    pub safety_gate: SafetyGate,
    pub opnsense_api_preview: String,
}

/// Strict RFC-4122 36-character hex UUID check (`8-4-4-4-12` ASCII hex digits).
/// Never fabricates or guesses UUIDs.
pub fn is_valid_opnsense_uuid(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Normalize protocol string for OPNsense MVC `FilterController` (`ProtocolField` + `TCP/UDP`).
pub fn normalize_opnsense_protocol(proto: &str) -> String {
    let trimmed = proto.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("any") {
        "any".to_string()
    } else if trimmed.eq_ignore_ascii_case("tcp/udp") {
        "TCP/UDP".to_string()
    } else {
        trimmed.to_ascii_uppercase()
    }
}

/// Build the OPNsense MVC `/api/firewall/filter/{addRule,setRule}` JSON body for a `FilterRule`.
///
/// Explicitly sends `""` for cleared optional fields (`source_port`, `destination_port`, `gateway`)
/// because OPNsense `setRule` merges partial nodes via `setNodes()`. Maps `"floating"` back to `""`.
pub fn rule_to_opnsense_payload(rule: &FilterRule) -> Value {
    let iface = {
        let t = rule.interface.trim();
        if rule.floating && (t.is_empty() || t.eq_ignore_ascii_case("floating")) {
            ""
        } else {
            t
        }
    };
    let src = if rule.src.trim().is_empty() {
        "any"
    } else {
        rule.src.trim()
    };
    let dst = if rule.dst.trim().is_empty() {
        "any"
    } else {
        rule.dst.trim()
    };
    let src_port = rule
        .src_port
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any"))
        .unwrap_or("");
    let dst_port = rule
        .dst_port
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any"))
        .unwrap_or("");
    let gateway = rule.gateway.as_deref().map(str::trim).unwrap_or("");

    json!({
        "rule": {
            "enabled": if rule.enabled { "1" } else { "0" },
            "action": action_to_str(&rule.action),
            "quick": if rule.quick { "1" } else { "0" },
            "interface": iface,
            "direction": direction_to_str(&rule.direction),
            "ipprotocol": ip_family_to_str(&rule.ip_family),
            "protocol": normalize_opnsense_protocol(&rule.protocol),
            "source_net": src,
            "source_not": if rule.src_not { "1" } else { "0" },
            "source_port": src_port,
            "destination_net": dst,
            "destination_not": if rule.dst_not { "1" } else { "0" },
            "destination_port": dst_port,
            "gateway": gateway,
            "log": if rule.log { "1" } else { "0" },
            "description": rule.description.trim(),
        }
    })
}

fn norm_opt_field(v: &Option<String>) -> Option<&str> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any"))
}

fn describe_rule_changes(orig: &FilterRule, edited: &FilterRule) -> Vec<String> {
    let mut changes = Vec::new();
    if orig.enabled != edited.enabled {
        changes.push(format!("enabled: {} -> {}", orig.enabled, edited.enabled));
    }
    if orig.action != edited.action {
        changes.push(format!(
            "action: {} -> {}",
            action_to_str(&orig.action),
            action_to_str(&edited.action)
        ));
    }
    if orig.floating != edited.floating {
        changes.push(format!("floating: {} -> {}", orig.floating, edited.floating));
    }
    if orig.quick != edited.quick {
        changes.push(format!("quick: {} -> {}", orig.quick, edited.quick));
    }
    if orig.direction != edited.direction {
        changes.push(format!(
            "direction: {} -> {}",
            direction_to_str(&orig.direction),
            direction_to_str(&edited.direction)
        ));
    }
    if !orig.interface.eq_ignore_ascii_case(&edited.interface) {
        changes.push(format!("interface: {} -> {}", orig.interface, edited.interface));
    }
    if orig.ip_family != edited.ip_family {
        changes.push(format!(
            "ip_family: {} -> {}",
            ip_family_to_str(&orig.ip_family),
            ip_family_to_str(&edited.ip_family)
        ));
    }
    if !orig.protocol.eq_ignore_ascii_case(&edited.protocol) {
        changes.push(format!("protocol: {} -> {}", orig.protocol, edited.protocol));
    }
    if orig.src != edited.src || orig.src_not != edited.src_not {
        changes.push(format!(
            "src: {}{} -> {}{}",
            if orig.src_not { "!" } else { "" },
            orig.src,
            if edited.src_not { "!" } else { "" },
            edited.src
        ));
    }
    if norm_opt_field(&orig.src_port) != norm_opt_field(&edited.src_port) {
        changes.push(format!(
            "src_port: {} -> {}",
            norm_opt_field(&orig.src_port).unwrap_or("*"),
            norm_opt_field(&edited.src_port).unwrap_or("*")
        ));
    }
    if orig.dst != edited.dst || orig.dst_not != edited.dst_not {
        changes.push(format!(
            "dst: {}{} -> {}{}",
            if orig.dst_not { "!" } else { "" },
            orig.dst,
            if edited.dst_not { "!" } else { "" },
            edited.dst
        ));
    }
    if norm_opt_field(&orig.dst_port) != norm_opt_field(&edited.dst_port) {
        changes.push(format!(
            "dst_port: {} -> {}",
            norm_opt_field(&orig.dst_port).unwrap_or("*"),
            norm_opt_field(&edited.dst_port).unwrap_or("*")
        ));
    }
    if norm_opt_field(&orig.gateway) != norm_opt_field(&edited.gateway) {
        changes.push(format!(
            "gateway: {} -> {}",
            norm_opt_field(&orig.gateway).unwrap_or("default"),
            norm_opt_field(&edited.gateway).unwrap_or("default")
        ));
    }
    if orig.log != edited.log {
        changes.push(format!("log: {} -> {}", orig.log, edited.log));
    }
    if orig.description != edited.description {
        changes.push(format!(
            "description: '{}' -> '{}'",
            orig.description, edited.description
        ));
    }
    changes
}

/// Compute delta between two External Exposure Boards.
pub fn compute_exposure_delta(before: &ExposureBoard, after: &ExposureBoard) -> ExposureDelta {
    let before_map: HashMap<&str, &ExposurePath> =
        before.paths.iter().map(|p| (p.id.as_str(), p)).collect();
    let after_ids: HashSet<&str> = after.paths.iter().map(|p| p.id.as_str()).collect();

    let mut added_paths = Vec::new();
    let mut new_critical_or_high = Vec::new();

    for p in &after.paths {
        let is_high_risk = p.filter_permitted
            && matches!(p.risk_tier, ExposureRiskTier::Critical | ExposureRiskTier::High);
        match before_map.get(p.id.as_str()) {
            None => {
                added_paths.push(p.clone());
                if is_high_risk {
                    new_critical_or_high.push(p.clone());
                }
            }
            Some(prev) => {
                let prev_high = prev.filter_permitted
                    && matches!(
                        prev.risk_tier,
                        ExposureRiskTier::Critical | ExposureRiskTier::High
                    );
                if is_high_risk && !prev_high {
                    new_critical_or_high.push(p.clone());
                }
            }
        }
    }

    let resolved_paths = before
        .paths
        .iter()
        .filter(|p| !after_ids.contains(p.id.as_str()))
        .cloned()
        .collect();

    ExposureDelta {
        before: before.summary.clone(),
        after: after.summary.clone(),
        added_paths,
        resolved_paths,
        new_critical_or_high,
    }
}

fn format_opnsense_api_preview(
    platform: &Platform,
    ops: &[PushOperation],
    unsupported: &[UnsupportedLegacyRule],
) -> String {
    if !platform.supports_live_push() {
        let mut lines = vec![
            format!(
                "# {} snapshots are read-only for live push; OPNsense MVC live push only targets OPNsense.",
                platform.display_name()
            ),
        ];
        if !unsupported.is_empty() {
            lines.push(String::new());
            lines.push("# Staged edits (read-only / not pushed):".to_string());
            for u in unsupported {
                lines.push(format!(
                    "# - [{}] {}: {}",
                    u.attempted_action, u.rule_id, u.reason
                ));
            }
        }
        return lines.join("\n");
    }
    if ops.is_empty() && unsupported.is_empty() {
        return "# No firewall rule changes staged.".to_string();
    }
    let mut lines = Vec::new();
    lines.push("# OPNsense MVC Filter Staged Push Plan".to_string());
    lines.push("# Step 0 (on OPNsense <= 26.1): POST /api/firewall/filter/savepoint".to_string());
    lines.push(String::new());

    for (idx, op) in ops.iter().enumerate() {
        let n = idx + 1;
        match op {
            PushOperation::AddRule { payload, summary, .. } => {
                lines.push(format!("# {n}. ADD: {summary}"));
                lines.push("POST /api/firewall/filter/addRule".to_string());
                lines.push(serde_json::to_string_pretty(payload).unwrap_or_default());
            }
            PushOperation::UpdateRule {
                uuid,
                payload,
                summary,
                ..
            } => {
                lines.push(format!("# {n}. UPDATE: {summary}"));
                lines.push(format!("POST /api/firewall/filter/setRule/{uuid}"));
                lines.push(serde_json::to_string_pretty(payload).unwrap_or_default());
            }
            PushOperation::ToggleRule {
                uuid,
                enabled,
                summary,
                ..
            } => {
                let flag = if *enabled { "1" } else { "0" };
                lines.push(format!("# {n}. TOGGLE: {summary}"));
                lines.push(format!("POST /api/firewall/filter/toggleRule/{uuid}/{flag}"));
                lines.push("{}".to_string());
            }
            PushOperation::DeleteRule { uuid, summary, .. } => {
                lines.push(format!("# {n}. DELETE: {summary}"));
                lines.push(format!("POST /api/firewall/filter/delRule/{uuid}"));
                lines.push("{}".to_string());
            }
        }
        lines.push(String::new());
    }

    if !ops.is_empty() {
        lines.push("# Apply with 60-second dead-man's-switch rollback:".to_string());
        lines.push("POST /api/firewall/filter/apply  (or /api/firewall/filter/apply/{revision})".to_string());
        lines.push("{}".to_string());
        lines.push("# After verifying connectivity, commit and cancel auto-revert:".to_string());
        lines.push("POST /api/firewall/filter/cancelRollback/{rollback_revision}".to_string());
        lines.push("{}".to_string());
    }

    if !unsupported.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "# SKIPPED ({} unsupported legacy/non-UUID rule edit(s) — use Export Patched XML or sync live OPNsense API):",
            unsupported.len()
        ));
        for u in unsupported {
            lines.push(format!(
                "# - [{}] {}: {}",
                u.attempted_action, u.rule_id, u.reason
            ));
        }
    }

    lines.join("\n")
}

/// Determine why an existing rule cannot be mutated in-place via OPNsense MVC API, if ineligible.
fn check_mvc_rule_eligibility(base: &FirewallSnapshot, orig: &FilterRule) -> Option<String> {
    if !base.platform.supports_live_push() {
        return Some(format!(
            "Snapshot platform is {} (read-only for live push); OPNsense MVC live push only targets OPNsense rules.",
            base.platform.display_name()
        ));
    }
    if orig.automatic {
        return Some("Automatic/internal firewall rules cannot be mutated via API.".to_string());
    }
    if !is_valid_opnsense_uuid(&orig.id) {
        return Some(format!(
            "Rule '{}' does not carry a valid 36-character OPNsense MVC UUID (legacy/positional ID).",
            orig.id
        ));
    }
    if base.source.starts_with("xml:") || base.source.starts_with("fixture:") {
        return Some(format!(
            "Rule '{}' came from offline config.xml ('{}'), where legacy <filter> rules cannot be edited via /api/firewall/filter/. Sync from a live OPNsense API target or use Export Patched XML.",
            orig.id, base.source
        ));
    }
    None
}

/// Pure-Rust live push planner and pre-flight safety gate.
///
/// Computes exact OPNsense MVC operations (`AddRule`, `UpdateRule`, `ToggleRule`, `DeleteRule`),
/// flags legacy/non-UUID rules explicitly as `UnsupportedLegacyRule` without fabricating UUIDs,
/// and evaluates Policy Assertions, Anti-Lockout checks, External Exposure Board deltas, and
/// Zone Matrix deltas.
pub fn build_live_push_plan(
    base: &FirewallSnapshot,
    edited_rules: &[FilterRule],
    assertions: &[PolicyAssertion],
) -> LivePushPlan {
    let host_dir = HostDirectory::from_records(base.hosts.clone());
    build_live_push_plan_with_hosts(base, edited_rules, assertions, &host_dir)
}

/// Variant of `build_live_push_plan` that accepts an enriched `HostDirectory` (e.g. merged with SQLite host imports).
pub fn build_live_push_plan_with_hosts(
    base: &FirewallSnapshot,
    edited_rules: &[FilterRule],
    assertions: &[PolicyAssertion],
    hosts: &HostDirectory,
) -> LivePushPlan {
    let orig_by_id: HashMap<&str, &FilterRule> = base
        .rules
        .iter()
        .filter(|r| !r.automatic)
        .map(|r| (r.id.as_str(), r))
        .collect();

    let mut operations: Vec<PushOperation> = Vec::new();
    let mut unsupported_legacy_rules: Vec<UnsupportedLegacyRule> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut undefined_alias_blocks: Vec<String> = Vec::new();
    let mut kept_ids_in_order: Vec<&str> = Vec::new();
    let mut seen_ids: HashSet<&str> = HashSet::new();

    for r in edited_rules {
        if r.automatic {
            continue;
        }
        if !seen_ids.insert(r.id.as_str()) {
            warnings.push(format!(
                "Duplicate rule id '{}' ignored when building push plan.",
                r.id
            ));
            continue;
        }
        if let Some(&orig) = orig_by_id.get(r.id.as_str()) {
            kept_ids_in_order.push(r.id.as_str());
            let changes = describe_rule_changes(orig, r);
            if changes.is_empty() {
                continue;
            }
            let only_toggle = changes.len() == 1 && orig.enabled != r.enabled;
            let attempted = if only_toggle { "toggle" } else { "update" };
            if let Some(reason) = check_mvc_rule_eligibility(base, orig) {
                unsupported_legacy_rules.push(UnsupportedLegacyRule {
                    rule_id: orig.id.clone(),
                    attempted_action: attempted.to_string(),
                    description: r.description.clone(),
                    reason,
                });
                continue;
            }
            if !only_toggle && let Some(missing) = find_undefined_proposed_alias(r, base) {
                undefined_alias_blocks.push(format!(
                    "Rule '{}' references undefined proposed consolidation alias '{}'; create the alias on OPNsense before pushing.",
                    r.id, missing
                ));
            }
            if only_toggle {
                let state = if r.enabled { "Enable" } else { "Disable" };
                operations.push(PushOperation::ToggleRule {
                    uuid: orig.id.clone(),
                    enabled: r.enabled,
                    description: r.description.clone(),
                    summary: format!("{state} rule '{}' ({})", r.description, orig.id),
                });
            } else {
                let payload = rule_to_opnsense_payload(r);
                let summary = format!(
                    "Update {} {} {} -> {} ({})",
                    action_to_str(&r.action).to_uppercase(),
                    r.interface,
                    r.src,
                    r.dst,
                    changes.join(", ")
                );
                operations.push(PushOperation::UpdateRule {
                    uuid: orig.id.clone(),
                    rule: r.clone(),
                    payload,
                    changes,
                    summary,
                });
            }
        } else {
            // Newly authored rule
            if !base.platform.supports_live_push() {
                unsupported_legacy_rules.push(UnsupportedLegacyRule {
                    rule_id: r.id.clone(),
                    attempted_action: "add".to_string(),
                    description: r.description.clone(),
                    reason: format!(
                        "Snapshot platform is {} (read-only for live push); OPNsense MVC live push only targets OPNsense.",
                        base.platform.display_name()
                    ),
                });
                continue;
            }
            if let Some(missing) = find_undefined_proposed_alias(r, base) {
                undefined_alias_blocks.push(format!(
                    "New rule '{}' references undefined proposed consolidation alias '{}'; create the alias on OPNsense before pushing.",
                    r.id, missing
                ));
            }
            let payload = rule_to_opnsense_payload(r);
            let port_part = r
                .dst_port
                .as_deref()
                .map(|p| format!(":{p}"))
                .unwrap_or_default();
            let summary = format!(
                "Add {} {} {} {} -> {}{} ({})",
                action_to_str(&r.action).to_uppercase(),
                r.interface,
                r.protocol,
                r.src,
                r.dst,
                port_part,
                if r.description.is_empty() {
                    "no description"
                } else {
                    r.description.as_str()
                }
            );
            operations.push(PushOperation::AddRule {
                temp_id: r.id.clone(),
                rule: r.clone(),
                payload,
                summary,
            });
        }
    }

    // Deleted rules
    for orig in base.rules.iter().filter(|r| !r.automatic) {
        if !seen_ids.contains(orig.id.as_str()) {
            if let Some(reason) = check_mvc_rule_eligibility(base, orig) {
                unsupported_legacy_rules.push(UnsupportedLegacyRule {
                    rule_id: orig.id.clone(),
                    attempted_action: "delete".to_string(),
                    description: orig.description.clone(),
                    reason,
                });
            } else {
                operations.push(PushOperation::DeleteRule {
                    uuid: orig.id.clone(),
                    description: orig.description.clone(),
                    summary: format!("Delete rule '{}' ({})", orig.description, orig.id),
                });
            }
        }
    }

    // Check rule reordering
    let orig_kept_order: Vec<&str> = base
        .rules
        .iter()
        .filter(|r| !r.automatic && kept_ids_in_order.contains(&r.id.as_str()))
        .map(|r| r.id.as_str())
        .collect();
    let reordered = orig_kept_order != kept_ids_in_order;
    if reordered {
        warnings.push(
            "Rule ordering changed in What-If Sandbox. OPNsense MVC API evaluates rules by explicit sequence number; verify final rule placement in OPNsense after apply or export patched config.xml for exact order."
                .to_string(),
        );
    }
    let last_kept_idx = edited_rules
        .iter()
        .enumerate()
        .filter(|(_, r)| !r.automatic && orig_by_id.contains_key(r.id.as_str()))
        .map(|(i, _)| i)
        .next_back();
    let inserted_before_existing = last_kept_idx.is_some_and(|last_idx| {
        edited_rules.iter().enumerate().any(|(i, r)| {
            !r.automatic && !orig_by_id.contains_key(r.id.as_str()) && i < last_idx
        })
    });
    if inserted_before_existing {
        warnings.push(
            "Newly added rule(s) were placed before existing rules in What-If Sandbox. OPNsense MVC addRule appends rules without explicit sequence numbers, so the safety gate evaluated them at the end. Export patched config.xml for exact placement."
                .to_string(),
        );
    }

    // Build effective after_snap representing ONLY what will actually take effect on OPNsense:
    // keep all automatic rules and all untouched/skipped legacy rules from `base`, and apply
    // ONLY the actionable `operations` slice in actual remote order (surviving base rules keep
    // their base order; newly added rules are appended in authored order because MVC payloads
    // do not transmit explicit sequence reordering).
    let mut updated_by_uuid: HashMap<&str, &FilterRule> = HashMap::new();
    let mut toggled_by_uuid: HashMap<&str, bool> = HashMap::new();
    let mut deleted_uuids: HashSet<&str> = HashSet::new();
    let mut added_in_order: Vec<&FilterRule> = Vec::new();
    for op in &operations {
        match op {
            PushOperation::AddRule { rule, .. } => {
                added_in_order.push(rule);
            }
            PushOperation::UpdateRule { uuid, rule, .. } => {
                updated_by_uuid.insert(uuid.as_str(), rule);
            }
            PushOperation::ToggleRule { uuid, enabled, .. } => {
                toggled_by_uuid.insert(uuid.as_str(), *enabled);
            }
            PushOperation::DeleteRule { uuid, .. } => {
                deleted_uuids.insert(uuid.as_str());
            }
        }
    }

    let mut effective_rules: Vec<FilterRule> =
        Vec::with_capacity(base.rules.len() + added_in_order.len());
    // Preserve automatic rules from base
    for r in base.rules.iter().filter(|r| r.automatic) {
        effective_rules.push(r.clone());
    }
    // Preserve base user rule order (matching actual remote sequence)
    for orig in base.rules.iter().filter(|r| !r.automatic) {
        if deleted_uuids.contains(orig.id.as_str()) {
            continue;
        }
        if let Some(&upd) = updated_by_uuid.get(orig.id.as_str()) {
            effective_rules.push(upd.clone());
        } else if let Some(&en) = toggled_by_uuid.get(orig.id.as_str()) {
            let mut copy = orig.clone();
            copy.enabled = en;
            effective_rules.push(copy);
        } else {
            // Unchanged OR skipped unsupported legacy rule -> remains untouched on firewall
            effective_rules.push(orig.clone());
        }
    }
    // Newly created rules append at the end (no explicit sequence field is sent)
    for added in added_in_order {
        effective_rules.push(added.clone());
    }
    for (idx, r) in effective_rules.iter_mut().enumerate() {
        r.order = idx + 1;
    }

    let mut after_snap = base.clone();
    after_snap.rules = effective_rules;

    let audit_before =
        audit_snapshot_with_profile(base, &ComplianceProfile::Standard, &[], "2026-01-01");
    let audit_after =
        audit_snapshot_with_profile(&after_snap, &ComplianceProfile::Standard, &[], "2026-01-01");

    let assertions_before = evaluate_assertions(base, assertions);
    let assertions_after = evaluate_assertions(&after_snap, assertions);
    let asrt_delta = diff_assertion_reports(&assertions_before, &assertions_after);

    let exposure_before = build_exposure_board(base, hosts);
    let exposure_after = build_exposure_board(&after_snap, hosts);
    let exposure_delta = compute_exposure_delta(&exposure_before, &exposure_after);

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
            matrix_deltas.push(PushMatrixDelta {
                src_zone: ca.src_zone.clone(),
                dst_zone: ca.dst_zone.clone(),
                before: cb.status.clone(),
                after: ca.status.clone(),
            });
        }
    }

    let anti_lockout_warnings = check_anti_lockout(base, &after_snap);
    let mut block_reasons = Vec::new();
    if !base.platform.supports_live_push() {
        let msg = format!(
            "Platform '{}' is read-only for live push; OPNsense MVC live push only targets OPNsense.",
            base.platform.display_name()
        );
        warnings.push(msg.clone());
        block_reasons.push(msg);
    }
    if !asrt_delta.regressions.is_empty() {
        block_reasons.push(format!(
            "{} Policy Assertion(s) regressed from PASS to FAIL",
            asrt_delta.regressions.len()
        ));
    }
    if !anti_lockout_warnings.is_empty() {
        block_reasons.push(format!(
            "{} Anti-lockout safety warning(s) triggered",
            anti_lockout_warnings.len()
        ));
    }
    if reordered {
        block_reasons.push(
            "Rule ordering changed in What-If Sandbox. OPNsense MVC push does not update rule sequence numbers; revert ordering before pushing or export patched config.xml for exact order."
                .to_string(),
        );
    }
    if !undefined_alias_blocks.is_empty() {
        warnings.extend(undefined_alias_blocks.iter().cloned());
        block_reasons.push(format!(
            "{} rule(s) reference undefined proposed consolidation alias (GV_*)",
            undefined_alias_blocks.len()
        ));
    }
    let blocked_by_safety_gate = !base.platform.supports_live_push()
        || !asrt_delta.regressions.is_empty()
        || !anti_lockout_warnings.is_empty()
        || !undefined_alias_blocks.is_empty()
        || reordered;

    let safety_gate = SafetyGate {
        assertion_regressions: asrt_delta.regressions,
        assertion_fixes: asrt_delta.fixes,
        anti_lockout_warnings,
        new_critical_exposures: exposure_delta.new_critical_or_high.clone(),
        blocked_by_safety_gate,
        block_reasons,
    };

    let opnsense_api_preview =
        format_opnsense_api_preview(&base.platform, &operations, &unsupported_legacy_rules);

    LivePushPlan {
        platform: base.platform.clone(),
        source: base.source.clone(),
        hostname: base.hostname.clone(),
        operations,
        unsupported_legacy_rules,
        warnings,
        reordered,
        score_before: audit_before.score,
        score_after: audit_after.score,
        assertions_before,
        assertions_after,
        exposure_delta,
        matrix_deltas,
        safety_gate,
        opnsense_api_preview,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assertions::ExpectedAction;
    use crate::model::{Direction, Interface, IpFamily, Platform, RuleAction};

    fn api_snapshot_with_mixed_rules() -> FirewallSnapshot {
        FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "opnsense-api:10.0.0.1".into(),
            hostname: "edge-fw".into(),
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
            aliases: HashMap::new(),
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
                FilterRule {
                    id: "rule-3".into(),
                    order: 3,
                    enabled: true,
                    floating: false,
                    automatic: false,
                    quick: true,
                    action: RuleAction::Pass,
                    interface: "opt2".into(),
                    direction: Direction::In,
                    ip_family: IpFamily::Inet,
                    protocol: "tcp".into(),
                    src: "opt2".into(),
                    src_not: false,
                    src_port: None,
                    dst: "any".into(),
                    dst_not: false,
                    dst_port: Some("443".into()),
                    gateway: None,
                    log: false,
                    description: "Legacy non-UUID rule".into(),
                    stats: None,
                },
            ],
            active_states: None,
            state_limit: None,
            hosts: vec![],
        }
    }

    #[test]
    fn uuid_validation_is_strict_hex_36_chars() {
        assert!(is_valid_opnsense_uuid("14c59bec-d449-4e93-a089-a3de39db026e"));
        assert!(!is_valid_opnsense_uuid("w1000001-0000-0000-0000-000000000005"));
        assert!(!is_valid_opnsense_uuid("rule-1"));
        assert!(!is_valid_opnsense_uuid("02f4bab031b57d1e30553ce08e0ec131"));
        assert!(!is_valid_opnsense_uuid(""));
    }

    #[test]
    fn categorizes_add_update_toggle_delete_and_flags_legacy_without_fabricating_uuids() {
        let base = api_snapshot_with_mixed_rules();
        let mut edited = base.rules.clone();

        // Update rule 0 (change log)
        edited[0].log = true;
        // Delete rule 1 (valid UUID)
        edited.remove(1);
        // Edit rule 2 (legacy non-UUID 'rule-3')
        edited[1].dst_port = Some("8443".into());
        // Add brand-new rule
        edited.push(FilterRule {
            id: "draft-1".into(),
            order: 3,
            enabled: true,
            floating: true,
            automatic: false,
            quick: true,
            action: RuleAction::Block,
            interface: "floating".into(),
            direction: Direction::In,
            ip_family: IpFamily::Inet,
            protocol: "tcp/udp".into(),
            src: "198.51.100.0/24".into(),
            src_not: false,
            src_port: None,
            dst: "any".into(),
            dst_not: false,
            dst_port: Some("22".into()),
            gateway: None,
            log: true,
            description: "Block SSH scanners".into(),
            stats: None,
        });

        let plan = build_live_push_plan(&base, &edited, &[]);
        assert_eq!(plan.operations.len(), 3);
        assert!(plan.operations.iter().any(|op| matches!(op, PushOperation::UpdateRule { uuid, .. } if uuid == "14c59bec-d449-4e93-a089-a3de39db026e")));
        assert!(plan.operations.iter().any(|op| matches!(op, PushOperation::DeleteRule { uuid, .. } if uuid == "24c59bec-d449-4e93-a089-a3de39db026f")));
        assert!(plan.operations.iter().any(|op| match op {
            PushOperation::AddRule { payload, .. } => {
                payload["rule"]["interface"] == "" && payload["rule"]["protocol"] == "TCP/UDP"
            }
            _ => false,
        }));
        assert_eq!(plan.unsupported_legacy_rules.len(), 1);
        assert_eq!(plan.unsupported_legacy_rules[0].rule_id, "rule-3");
        assert_eq!(plan.unsupported_legacy_rules[0].attempted_action, "update");
    }

    #[test]
    fn blocks_safety_gate_on_assertion_regression_and_anti_lockout_and_detects_new_critical_exposure() {
        let base = api_snapshot_with_mixed_rules();
        let assertions = vec![PolicyAssertion {
            id: "asrt-1".into(),
            name: "Block IoT to LAN".into(),
            src_zone: "opt2".into(),
            src_ip: "10.0.30.50".into(),
            dst_ip: "10.0.10.20".into(),
            protocol: "tcp".into(),
            dst_port: Some(443),
            expected_action: ExpectedAction::Block,
            enabled: true,
            notes: "".into(),
        }];

        let mut edited = base.rules.clone();
        // Disable LAN pass rule -> triggers anti-lockout
        edited[0].enabled = false;
        // Change IoT block rule to Pass -> triggers assertion regression PASS -> FAIL
        edited[1].action = RuleAction::Pass;
        // Add WAN RDP pass rule -> triggers new Critical exposure
        edited.push(FilterRule {
            id: "draft-rdp".into(),
            order: 4,
            enabled: true,
            floating: false,
            automatic: false,
            quick: true,
            action: RuleAction::Pass,
            interface: "wan".into(),
            direction: Direction::In,
            ip_family: IpFamily::Inet,
            protocol: "tcp".into(),
            src: "any".into(),
            src_not: false,
            src_port: None,
            dst: "10.0.10.50".into(),
            dst_not: false,
            dst_port: Some("3389".into()),
            gateway: None,
            log: false,
            description: "Exposed RDP".into(),
            stats: None,
        });

        let plan = build_live_push_plan(&base, &edited, &assertions);
        assert!(plan.safety_gate.blocked_by_safety_gate);
        assert_eq!(plan.safety_gate.assertion_regressions.len(), 1);
        assert!(!plan.safety_gate.anti_lockout_warnings.is_empty());
        assert_eq!(plan.safety_gate.new_critical_exposures.len(), 1);
        assert_eq!(
            plan.safety_gate.new_critical_exposures[0].risk_tier,
            ExposureRiskTier::Critical
        );
        // Rule 0 only toggled enabled -> ToggleRule
        assert!(plan.operations.iter().any(|op| matches!(
            op,
            PushOperation::ToggleRule { uuid, enabled: false, .. }
            if uuid == "14c59bec-d449-4e93-a089-a3de39db026e"
        )));
    }

    #[test]
    fn offline_xml_rules_even_with_hex_uuids_flag_unsupported_legacy_never_mutated() {
        let xml = include_str!("../../../fixtures/homelab-complex-test.xml");
        let base = crate::parse_xml::parse_config_xml(
            xml,
            "xml:homelab-complex-test.xml",
            "2026-12-24",
        )
        .unwrap();
        let mut edited = base.rules.clone();
        // f1000001-0000-0000-0000-000000000001 has valid hex UUID syntax, but came from legacy <filter> XML!
        edited[0].enabled = false;
        let plan = build_live_push_plan(&base, &edited, &[]);
        assert!(plan.operations.is_empty(), "must not emit live MVC ops for legacy XML rules");
        assert_eq!(plan.unsupported_legacy_rules.len(), 1);
        assert!(plan.unsupported_legacy_rules[0].reason.contains("offline config.xml"));
    }

    #[test]
    fn safety_gate_blocks_undefined_gv_consolidation_alias_and_ignores_skipped_legacy_edits() {
        let base = api_snapshot_with_mixed_rules();
        let mut edited = base.rules.clone();
        // Mutate legacy rule-3 (will be skipped!) and add a rule referencing undefined GV_Ports_LAN_1
        edited[2].enabled = false;
        edited.push(FilterRule {
            id: "draft-cons".into(),
            order: 4,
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
            dst_port: Some("GV_Ports_LAN_1".into()),
            gateway: None,
            log: false,
            description: "Consolidated ports".into(),
            stats: None,
        });
        let plan = build_live_push_plan(&base, &edited, &[]);
        assert!(plan.safety_gate.blocked_by_safety_gate);
        assert!(
            plan.safety_gate
                .block_reasons
                .iter()
                .any(|r| r.contains("GV_*"))
        );
        assert_eq!(plan.unsupported_legacy_rules.len(), 1);
    }

    #[test]
    fn safety_gate_blocks_reordering_and_evaluates_actual_remote_order() {
        let base = api_snapshot_with_mixed_rules();
        // Rule 0: pass LAN any->any; Rule 1: block IoT 10.0.30.50->10.0.10.20:443
        // Place a new rule at position 0 (top) AND swap rule 0/1 order.
        let mut edited = base.rules.clone();
        edited.swap(0, 1);
        let assertions = vec![PolicyAssertion {
            id: "asrt-order".into(),
            name: "Block IoT to LAN".into(),
            src_zone: "opt2".into(),
            src_ip: "10.0.30.50".into(),
            dst_ip: "10.0.10.20".into(),
            protocol: "tcp".into(),
            dst_port: Some(443),
            expected_action: ExpectedAction::Block,
            enabled: true,
            notes: "".into(),
        }];
        let plan = build_live_push_plan(&base, &edited, &assertions);
        assert!(plan.safety_gate.blocked_by_safety_gate);
        assert!(
            plan.safety_gate
                .block_reasons
                .iter()
                .any(|r| r.contains("sequence numbers"))
        );
        // Verify a newly added rule placed at top in What-If is evaluated at the END (actual remote order)
        let mut edited_top_add = base.rules.clone();
        edited_top_add.insert(
            0,
            FilterRule {
                id: "draft-top-pass".into(),
                order: 1,
                enabled: true,
                floating: false,
                automatic: false,
                quick: true,
                action: RuleAction::Pass,
                interface: "opt2".into(),
                direction: Direction::In,
                ip_family: IpFamily::Inet,
                protocol: "tcp".into(),
                src: "any".into(),
                src_not: false,
                src_port: None,
                dst: "10.0.10.20".into(),
                dst_not: false,
                dst_port: Some("443".into()),
                gateway: None,
                log: false,
                description: "Draft top pass".into(),
                stats: None,
            },
        );
        let plan_add = build_live_push_plan(&base, &edited_top_add, &assertions);
        // In actual remote order (appended after existing IoT block rule), the block rule still hits first!
        assert!(
            plan_add.safety_gate.assertion_regressions.is_empty(),
            "appended new rule cannot outrank earlier block rule without explicit sequence support"
        );
        assert!(
            plan_add.warnings.iter().any(|w| w.contains("appends rules without explicit sequence numbers")),
            "inserting a new rule before existing rules must emit a placement warning"
        );
    }
}
