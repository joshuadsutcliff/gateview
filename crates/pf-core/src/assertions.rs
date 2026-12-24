use crate::eval::simulate_packet;
use crate::model::{FirewallSnapshot, PacketQuery, RuleAction, SimulationResult};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

pub const ASSERTIONS_SCHEMA_V1: &str = "gateview.assertions.v1";
pub const MAX_ASSERTIONS_BATCH: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExpectedAction {
    Pass,
    Block,
}

impl ExpectedAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Block => "block",
        }
    }

    pub fn from_str_strict(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pass" => Ok(Self::Pass),
            "block" => Ok(Self::Block),
            other => Err(format!(
                "Invalid expected_action '{other}': must be 'pass' or 'block'"
            )),
        }
    }

    pub fn matches_actual(&self, actual: &RuleAction) -> bool {
        match self {
            Self::Pass => matches!(actual, RuleAction::Pass),
            Self::Block => matches!(actual, RuleAction::Block | RuleAction::Reject),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssertionStatus {
    Pass,
    Fail,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAssertion {
    pub id: String,
    pub name: String,
    pub src_zone: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub protocol: String,
    pub dst_port: Option<u16>,
    pub expected_action: ExpectedAction,
    pub enabled: bool,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAssertionInput {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub src_zone: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub protocol: String,
    #[serde(default)]
    pub dst_port: Option<u16>,
    pub expected_action: ExpectedAction,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionSuiteEnvelope {
    pub schema: String,
    pub assertions: Vec<PolicyAssertionInput>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssertionSuiteExport<'a> {
    pub schema: &'static str,
    pub assertions: &'a [PolicyAssertion],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionOutcome {
    pub assertion_id: String,
    pub name: String,
    pub enabled: bool,
    pub status: AssertionStatus,
    pub expected_action: ExpectedAction,
    pub actual_action: Option<RuleAction>,
    pub matched_rule_id: Option<String>,
    pub matched_description: String,
    pub implicit_default: bool,
    pub trace_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionReport {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub results: Vec<AssertionOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionTransition {
    pub assertion_id: String,
    pub name: String,
    pub before: AssertionStatus,
    pub after: AssertionStatus,
    pub expected_action: ExpectedAction,
    pub actual_action_after: Option<RuleAction>,
    pub matched_rule_id_after: Option<String>,
    pub matched_description_after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionDelta {
    pub regressions: Vec<AssertionTransition>,
    pub fixes: Vec<AssertionTransition>,
    pub changes: Vec<AssertionTransition>,
}

pub fn validate_assertion_input(
    input: PolicyAssertionInput,
    fallback_id: Option<&str>,
) -> Result<PolicyAssertion, String> {
    let raw_id = input.id.as_deref().unwrap_or("").trim();
    let id = if !raw_id.is_empty() {
        raw_id.to_string()
    } else if let Some(fb) = fallback_id.map(str::trim).filter(|s| !s.is_empty()) {
        fb.to_string()
    } else {
        String::new()
    };
    if id.len() > 128 {
        return Err("Assertion id must be at most 128 characters".to_string());
    }
    if !id.is_empty() {
        if id == "." || id == ".." {
            return Err("Assertion id must not be '.' or '..'".to_string());
        }
        if !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
        {
            return Err(
                "Assertion id may only contain ASCII letters, digits, '.', '_', ':', or '-'"
                    .to_string(),
            );
        }
    }

    let name = input.name.trim().to_string();
    if name.is_empty() {
        return Err("Assertion name is required".to_string());
    }
    if name.len() > 200 {
        return Err("Assertion name must be at most 200 characters".to_string());
    }

    let src_zone = input.src_zone.trim().to_string();
    if src_zone.is_empty() {
        return Err("Assertion src_zone is required".to_string());
    }
    if src_zone.len() > 64 {
        return Err("Assertion src_zone must be at most 64 characters".to_string());
    }

    let src_ip_str = input.src_ip.trim().to_string();
    let src_addr: IpAddr = src_ip_str
        .parse()
        .map_err(|_| format!("Invalid src_ip '{src_ip_str}'"))?;

    let dst_ip_str = input.dst_ip.trim().to_string();
    let dst_addr: IpAddr = dst_ip_str
        .parse()
        .map_err(|_| format!("Invalid dst_ip '{dst_ip_str}'"))?;

    if src_addr.is_ipv4() != dst_addr.is_ipv4() {
        return Err(format!(
            "Address family mismatch between src_ip '{src_ip_str}' and dst_ip '{dst_ip_str}'"
        ));
    }

    let protocol = input.protocol.trim().to_ascii_lowercase();
    match protocol.as_str() {
        "tcp" | "udp" | "icmp" | "any" => {}
        other => {
            return Err(format!(
                "Invalid protocol '{other}': must be one of tcp, udp, icmp, any"
            ));
        }
    }

    if let Some(port) = input.dst_port {
        if port == 0 {
            return Err("dst_port must be between 1 and 65535".to_string());
        }
        if protocol == "icmp" {
            return Err("dst_port is not valid when protocol is 'icmp'".to_string());
        }
    }

    let notes = input.notes.unwrap_or_default().trim().to_string();
    if notes.len() > 1000 {
        return Err("Assertion notes must be at most 1000 characters".to_string());
    }

    Ok(PolicyAssertion {
        id,
        name,
        src_zone,
        src_ip: src_addr.to_string(),
        dst_ip: dst_addr.to_string(),
        protocol,
        dst_port: input.dst_port,
        expected_action: input.expected_action,
        enabled: input.enabled.unwrap_or(true),
        notes,
    })
}

pub fn validate_assertion(a: &PolicyAssertion) -> Result<PolicyAssertion, String> {
    validate_assertion_input(
        PolicyAssertionInput {
            id: Some(a.id.clone()),
            name: a.name.clone(),
            src_zone: a.src_zone.clone(),
            src_ip: a.src_ip.clone(),
            dst_ip: a.dst_ip.clone(),
            protocol: a.protocol.clone(),
            dst_port: a.dst_port,
            expected_action: a.expected_action,
            enabled: Some(a.enabled),
            notes: Some(a.notes.clone()),
        },
        None,
    )
}

pub fn export_assertions_json(assertions: &[PolicyAssertion]) -> Result<String, String> {
    let payload = AssertionSuiteExport {
        schema: ASSERTIONS_SCHEMA_V1,
        assertions,
    };
    serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("Failed serializing assertions JSON: {e}"))
}

pub fn import_assertions_json(raw: &str) -> Result<Vec<PolicyAssertion>, String> {
    import_assertions_json_with_ids(raw, |idx| format!("imported-{}", idx + 1))
}

pub fn import_assertions_json_with_ids<F>(
    raw: &str,
    mut id_gen: F,
) -> Result<Vec<PolicyAssertion>, String>
where
    F: FnMut(usize) -> String,
{
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Malformed JSON: {e}"))?;

    let inputs: Vec<PolicyAssertionInput> = if val.is_object() {
        let env: AssertionSuiteEnvelope = serde_json::from_value(val)
            .map_err(|e| format!("Invalid assertion suite schema: {e}"))?;
        if env.schema != ASSERTIONS_SCHEMA_V1 {
            return Err(format!(
                "Unsupported assertion suite schema '{}'; expected '{}'",
                env.schema, ASSERTIONS_SCHEMA_V1
            ));
        }
        env.assertions
    } else if val.is_array() {
        serde_json::from_value(val).map_err(|e| format!("Invalid assertion array: {e}"))?
    } else {
        return Err(
            "Assertion import must be a JSON object with schema/assertions or a JSON array"
                .to_string(),
        );
    };

    if inputs.is_empty() {
        return Err("Assertion suite must contain at least one assertion".to_string());
    }
    if inputs.len() > MAX_ASSERTIONS_BATCH {
        return Err(format!(
            "Assertion suite exceeds maximum batch size of {MAX_ASSERTIONS_BATCH} items"
        ));
    }

    let mut seen_ids = HashSet::new();
    let mut out = Vec::with_capacity(inputs.len());
    for (idx, item) in inputs.into_iter().enumerate() {
        let fallback = id_gen(idx);
        let validated = validate_assertion_input(item, Some(&fallback))
            .map_err(|e| format!("Assertion #{} invalid: {e}", idx + 1))?;
        if !seen_ids.insert(validated.id.clone()) {
            return Err(format!(
                "Duplicate assertion id '{}' in import batch",
                validated.id
            ));
        }
        out.push(validated);
    }

    Ok(out)
}

pub fn resolve_ingress_zone(snap: &FirewallSnapshot, zone_spec: &str) -> Result<String, String> {
    let trimmed = zone_spec.trim();
    if trimmed.is_empty() {
        return Err("Source zone is empty".to_string());
    }
    if trimmed.eq_ignore_ascii_case("floating") {
        return Ok("floating".to_string());
    }
    if let Some(iface) = snap
        .interfaces
        .iter()
        .find(|i| i.id.eq_ignore_ascii_case(trimmed) || i.name.eq_ignore_ascii_case(trimmed))
    {
        return Ok(iface.id.to_lowercase());
    }
    if snap.interfaces.is_empty() {
        return Ok(trimmed.to_lowercase());
    }
    Err(format!(
        "Unknown source zone '{trimmed}' (not defined in active snapshot interfaces)"
    ))
}

fn summarize_sim(sim: &SimulationResult, proto: &str) -> String {
    let mut parts = Vec::new();
    if let Some(ref nat) = sim.nat_match {
        let port_sfx = nat
            .rewritten_port
            .map(|p| format!(":{p}"))
            .unwrap_or_default();
        parts.push(format!("NAT->{}{}", nat.rewritten_dst, port_sfx));
    }
    let decision = format!("{:?}", sim.decision).to_uppercase();
    if sim.implicit_default {
        parts.push(format!(
            "{proto}: {decision} via implicit default deny ({} rules checked)",
            sim.trace.len()
        ));
    } else {
        let matched = sim.trace.iter().rev().find(|t| t.matched);
        let rule_ref = matched
            .map(|m| format!("#{}", m.order))
            .unwrap_or_else(|| "matched".to_string());
        let desc = if sim.matched_description.trim().is_empty() {
            matched
                .map(|m| m.description.as_str())
                .unwrap_or("unnamed rule")
        } else {
            sim.matched_description.as_str()
        };
        parts.push(format!(
            "{proto}: {decision} via rule {rule_ref} ({desc}; {} rules checked)",
            sim.trace.len()
        ));
    }
    let unresolved: Vec<&str> = sim
        .trace
        .iter()
        .filter(|t| t.reason.contains("unresolved external/GeoIP alias"))
        .map(|t| t.reason.as_str())
        .take(2)
        .collect();
    if !unresolved.is_empty() {
        parts.push(format!("warn: {}", unresolved.join("; ")));
    }
    parts.join(" | ")
}

fn eval_single_assertion(snap: &FirewallSnapshot, a: &PolicyAssertion) -> AssertionOutcome {
    if !a.enabled {
        return AssertionOutcome {
            assertion_id: a.id.clone(),
            name: a.name.clone(),
            enabled: false,
            status: AssertionStatus::Skipped,
            expected_action: a.expected_action,
            actual_action: None,
            matched_rule_id: None,
            matched_description: "Disabled".to_string(),
            implicit_default: false,
            trace_summary: "Skipped (assertion disabled)".to_string(),
            error: None,
        };
    }

    let valid = match validate_assertion(a) {
        Ok(v) => v,
        Err(err) => {
            return AssertionOutcome {
                assertion_id: a.id.clone(),
                name: a.name.clone(),
                enabled: true,
                status: AssertionStatus::Fail,
                expected_action: a.expected_action,
                actual_action: None,
                matched_rule_id: None,
                matched_description: "Invalid assertion parameters".to_string(),
                implicit_default: false,
                trace_summary: err.clone(),
                error: Some(err),
            };
        }
    };

    let ingress_id = match resolve_ingress_zone(snap, &valid.src_zone) {
        Ok(z) => z,
        Err(err) => {
            return AssertionOutcome {
                assertion_id: valid.id,
                name: valid.name,
                enabled: true,
                status: AssertionStatus::Fail,
                expected_action: valid.expected_action,
                actual_action: None,
                matched_rule_id: None,
                matched_description: "Unknown source zone".to_string(),
                implicit_default: false,
                trace_summary: err.clone(),
                error: Some(err),
            };
        }
    };

    let probes: Vec<&str> = if valid.protocol == "any" {
        if valid.dst_port.is_some() {
            vec!["tcp", "udp"]
        } else {
            vec!["tcp", "udp", "icmp"]
        }
    } else {
        vec![valid.protocol.as_str()]
    };

    let mut summaries = Vec::with_capacity(probes.len());
    let mut representative: Option<SimulationResult> = None;

    for proto in &probes {
        let query = PacketQuery {
            ingress_interface: ingress_id.clone(),
            src_ip: valid.src_ip.clone(),
            dst_ip: valid.dst_ip.clone(),
            protocol: (*proto).to_string(),
            dst_port: if *proto == "icmp" { None } else { valid.dst_port },
            src_port: None,
        };
        let sim = match simulate_packet(snap, &query) {
            Ok(s) => s,
            Err(err) => {
                return AssertionOutcome {
                    assertion_id: valid.id,
                    name: valid.name,
                    enabled: true,
                    status: AssertionStatus::Fail,
                    expected_action: valid.expected_action,
                    actual_action: None,
                    matched_rule_id: None,
                    matched_description: "Simulation error".to_string(),
                    implicit_default: false,
                    trace_summary: err.clone(),
                    error: Some(err),
                };
            }
        };
        let step_sum = summarize_sim(&sim, proto);
        if !valid.expected_action.matches_actual(&sim.decision) {
            let desc = if sim.matched_description.trim().is_empty() {
                sim.trace
                    .iter()
                    .rev()
                    .find(|t| t.matched)
                    .map(|m| format!("Rule #{} ({})", m.order, m.interface))
                    .unwrap_or_else(|| "Matched rule".to_string())
            } else {
                sim.matched_description.clone()
            };
            return AssertionOutcome {
                assertion_id: valid.id,
                name: valid.name,
                enabled: true,
                status: AssertionStatus::Fail,
                expected_action: valid.expected_action,
                actual_action: Some(sim.decision),
                matched_rule_id: sim.matched_rule_id,
                matched_description: desc,
                implicit_default: sim.implicit_default,
                trace_summary: if valid.protocol == "any" {
                    format!("Protocol 'any' failed on {step_sum}")
                } else {
                    step_sum
                },
                error: None,
            };
        }
        summaries.push(step_sum);
        if representative.is_none() {
            representative = Some(sim);
        }
    }

    let rep = representative.expect("probes is always non-empty");
    let desc = if rep.matched_description.trim().is_empty() {
        rep.trace
            .iter()
            .rev()
            .find(|t| t.matched)
            .map(|m| format!("Rule #{} ({})", m.order, m.interface))
            .unwrap_or_else(|| "Matched rule".to_string())
    } else {
        rep.matched_description
    };

    let trace_summary = if valid.protocol == "any" {
        format!(
            "All probed protocols ({}) passed: {}",
            probes.join(", "),
            summaries.join(" || ")
        )
    } else {
        summaries.into_iter().next().unwrap_or_default()
    };

    AssertionOutcome {
        assertion_id: valid.id,
        name: valid.name,
        enabled: true,
        status: AssertionStatus::Pass,
        expected_action: valid.expected_action,
        actual_action: Some(rep.decision),
        matched_rule_id: rep.matched_rule_id,
        matched_description: desc,
        implicit_default: rep.implicit_default,
        trace_summary,
        error: None,
    }
}

pub fn evaluate_assertions(
    snap: &FirewallSnapshot,
    assertions: &[PolicyAssertion],
) -> AssertionReport {
    let mut results = Vec::with_capacity(assertions.len());
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;

    for a in assertions {
        let outcome = eval_single_assertion(snap, a);
        match outcome.status {
            AssertionStatus::Pass => passed += 1,
            AssertionStatus::Fail => failed += 1,
            AssertionStatus::Skipped => skipped += 1,
        }
        results.push(outcome);
    }

    AssertionReport {
        total: assertions.len(),
        passed,
        failed,
        skipped,
        results,
    }
}

pub fn diff_assertion_reports(
    before: &AssertionReport,
    after: &AssertionReport,
) -> AssertionDelta {
    let before_map: HashMap<&str, AssertionStatus> = before
        .results
        .iter()
        .map(|r| (r.assertion_id.as_str(), r.status))
        .collect();

    let mut regressions = Vec::new();
    let mut fixes = Vec::new();
    let mut changes = Vec::new();

    for after_item in &after.results {
        if let Some(&prev_status) = before_map.get(after_item.assertion_id.as_str())
            && prev_status != after_item.status
        {
            let tr = AssertionTransition {
                assertion_id: after_item.assertion_id.clone(),
                name: after_item.name.clone(),
                before: prev_status,
                after: after_item.status,
                expected_action: after_item.expected_action,
                actual_action_after: after_item.actual_action.clone(),
                matched_rule_id_after: after_item.matched_rule_id.clone(),
                matched_description_after: after_item.matched_description.clone(),
            };
            if prev_status == AssertionStatus::Pass && after_item.status == AssertionStatus::Fail {
                regressions.push(tr.clone());
            } else if prev_status == AssertionStatus::Fail
                && after_item.status == AssertionStatus::Pass
            {
                fixes.push(tr.clone());
            }
            changes.push(tr);
        }
    }

    AssertionDelta {
        regressions,
        fixes,
        changes,
    }
}
