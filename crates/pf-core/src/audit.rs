use crate::compliance::run_compliance_checks;
use crate::model::*;
use crate::resolve::{
    ResolvedAddr, addr_subset_of, is_unresolved_addr, ports_subset_of, resolve_address,
    resolve_ports,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleRef {
    pub id: String,
    pub order: usize,
    pub interface: String,
    pub floating: bool,
    pub action: RuleAction,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedSpec {
    pub raw: String,
    pub negated: bool,
    pub status: String,
    pub cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleExplanation {
    pub rule: FilterRule,
    pub resolved_src: ResolvedSpec,
    pub resolved_dst: ResolvedSpec,
    pub resolved_dst_ports: Vec<String>,
    pub is_shadowed: bool,
    pub shadowed_by: Option<RuleRef>,
    pub is_duplicate: bool,
    pub duplicate_of: Option<RuleRef>,
    pub shadows_rules: Vec<RuleRef>,
    pub findings: Vec<AuditFinding>,
}

fn to_rule_ref(r: &FilterRule) -> RuleRef {
    RuleRef {
        id: r.id.clone(),
        order: r.order,
        interface: r.interface.clone(),
        floating: r.floating,
        action: r.action.clone(),
        description: rule_label(r),
    }
}

fn resolve_spec_detail(
    spec: &str,
    negated: bool,
    family: &IpFamily,
    snap: &FirewallSnapshot,
) -> ResolvedSpec {
    match resolve_address(spec, snap) {
        ResolvedAddr::Any => {
            let cidrs = match family {
                IpFamily::Inet => vec!["0.0.0.0/0".to_string()],
                IpFamily::Inet6 => vec!["::/0".to_string()],
                IpFamily::Inet46 => vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
            };
            ResolvedSpec {
                raw: spec.to_string(),
                negated,
                status: "any".to_string(),
                cidrs,
            }
        }
        ResolvedAddr::Cidrs(nets) => ResolvedSpec {
            raw: spec.to_string(),
            negated,
            status: "resolved".to_string(),
            cidrs: nets.into_iter().map(|n| n.to_string()).collect(),
        },
        ResolvedAddr::Unresolved(_) => ResolvedSpec {
            raw: spec.to_string(),
            negated,
            status: "unresolved".to_string(),
            cidrs: Vec::new(),
        },
    }
}

pub fn explain_rule(
    snap: &FirewallSnapshot,
    rule_id: Option<&str>,
    order: Option<usize>,
    profile: &ComplianceProfile,
    acceptances: &[RiskAcceptance],
    now_date: &str,
) -> Result<RuleExplanation, String> {
    let target = if let Some(id) = rule_id.map(str::trim).filter(|s| !s.is_empty()) {
        snap.rules
            .iter()
            .find(|r| r.id == id)
            .ok_or_else(|| format!("Rule with id '{id}' not found"))?
    } else if let Some(ord) = order {
        snap.rules
            .iter()
            .find(|r| r.order == ord)
            .ok_or_else(|| format!("Rule with order #{ord} not found"))?
    } else {
        return Err("Provide either rule_id or order".to_string());
    };

    let audit = audit_snapshot_with_profile(snap, profile, acceptances, now_date);
    let findings: Vec<AuditFinding> = audit
        .findings
        .into_iter()
        .filter(|f| f.rule_id == target.id)
        .collect();

    let user_rules: Vec<&FilterRule> = snap.rules.iter().filter(|r| !r.automatic).collect();
    let eval_order: Vec<&FilterRule> = if snap.platform.uses_floating_first() {
        let mut out: Vec<&FilterRule> = user_rules.iter().copied().filter(|r| r.floating).collect();
        out.extend(user_rules.iter().copied().filter(|r| !r.floating));
        out
    } else {
        user_rules.clone()
    };

    let mut shadowed_by = None;
    let mut duplicate_of = None;
    let mut shadows_rules = Vec::new();

    if let Some(pos) = eval_order.iter().position(|r| r.id == target.id)
        && target.enabled
    {
        for earlier in &eval_order[..pos] {
            if !earlier.enabled || !earlier.quick || earlier.action == RuleAction::Match {
                continue;
            }
            if !interface_covers(earlier, target) {
                continue;
            }
            if earlier.direction != Direction::Any && earlier.direction != target.direction {
                continue;
            }
            if earlier.ip_family != IpFamily::Inet46 && earlier.ip_family != target.ip_family {
                continue;
            }
            if earlier.floating == target.floating && is_duplicate(earlier, target) {
                duplicate_of = Some(to_rule_ref(earlier));
                break;
            }
            if rule_covers(earlier, target, snap) {
                shadowed_by = Some(to_rule_ref(earlier));
                break;
            }
        }

        if target.quick && target.action != RuleAction::Match {
            for later in &eval_order[pos + 1..] {
                if !later.enabled {
                    continue;
                }
                if !interface_covers(target, later) {
                    continue;
                }
                if target.direction != Direction::Any && target.direction != later.direction {
                    continue;
                }
                if target.ip_family != IpFamily::Inet46 && target.ip_family != later.ip_family {
                    continue;
                }
                if rule_covers(target, later, snap) {
                    shadows_rules.push(to_rule_ref(later));
                }
            }
        }
    }

    let resolved_dst_ports = match resolve_ports(target.dst_port.as_deref(), snap) {
        None => vec!["any".to_string()],
        Some(ranges) => ranges
            .into_iter()
            .map(|(lo, hi)| {
                if lo == hi {
                    lo.to_string()
                } else {
                    format!("{lo}-{hi}")
                }
            })
            .collect(),
    };

    Ok(RuleExplanation {
        rule: target.clone(),
        resolved_src: resolve_spec_detail(&target.src, target.src_not, &target.ip_family, snap),
        resolved_dst: resolve_spec_detail(&target.dst, target.dst_not, &target.ip_family, snap),
        resolved_dst_ports,
        is_shadowed: shadowed_by.is_some(),
        shadowed_by,
        is_duplicate: duplicate_of.is_some(),
        duplicate_of,
        shadows_rules,
        findings,
    })
}

pub fn audit_snapshot(snap: &FirewallSnapshot) -> AuditReport {
    audit_snapshot_with_profile(snap, &ComplianceProfile::Standard, &[], "")
}

pub fn audit_snapshot_with_profile(
    snap: &FirewallSnapshot,
    profile: &ComplianceProfile,
    acceptances: &[RiskAcceptance],
    now_date: &str,
) -> AuditReport {
    let mut findings = Vec::new();
    let user_rules: Vec<&FilterRule> = snap.rules.iter().filter(|r| !r.automatic).collect();
    let external_ifaces = crate::exposure::detect_external_interfaces(snap);

    // FreeBSD pf evaluates floating rules before interface rules; other platforms evaluate sequentially.
    let eval_order: Vec<&FilterRule> = if snap.platform.uses_floating_first() {
        let mut out: Vec<&FilterRule> = user_rules.iter().copied().filter(|r| r.floating).collect();
        out.extend(user_rules.iter().copied().filter(|r| !r.floating));
        out
    } else {
        user_rules.clone()
    };

    for (idx, rule) in eval_order.iter().enumerate() {
        // 1. Disabled rule check
        if !rule.enabled {
            findings.push(base_finding(
                "DISABLED_RULE",
                Severity::Info,
                &rule.id,
                &rule.interface,
                "Disabled rule present".into(),
                format!("Rule #{} ({}) is disabled.", rule.order, rule_label(rule)),
                None,
            ));
            continue;
        }

        // 2. Unresolved external/GeoIP/URL alias warning (Tailscale identity principals are first-class, not unresolved aliases)
        if is_unresolved_addr(&rule.src, snap) && !is_tailscale_identity_spec(&rule.src, snap) {
            findings.push(base_finding(
                "UNRESOLVED_ALIAS",
                Severity::Low,
                &rule.id,
                &rule.interface,
                format!("Unresolved source alias ({})", rule.src),
                format!(
                    "Rule #{} references external or unknown source '{}'; offline simulation cannot expand it.",
                    rule.order, rule.src
                ),
                None,
            ));
        }
        if is_unresolved_addr(&rule.dst, snap) && !is_tailscale_identity_spec(&rule.dst, snap) {
            findings.push(base_finding(
                "UNRESOLVED_ALIAS",
                Severity::Low,
                &rule.id,
                &rule.interface,
                format!("Unresolved destination alias ({})", rule.dst),
                format!(
                    "Rule #{} references external or unknown destination '{}'; offline simulation cannot expand it.",
                    rule.order, rule.dst
                ),
                None,
            ));
        }

        // 3. WAN allow-any / Broad allow-any check
        let is_external_iface = snap.platform.has_perimeter_wan()
            && rule.interface.split(',').any(|p| {
                external_ifaces
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(p.trim()))
            });
        if is_external_iface
            && rule.action == RuleAction::Pass
            && rule.src.eq_ignore_ascii_case("any")
            && rule.dst.eq_ignore_ascii_case("any")
            && rule.dst_port.is_none()
        {
            findings.push(base_finding(
                "WAN_ALLOW_ANY",
                Severity::Critical,
                &rule.id,
                &rule.interface,
                "WAN pass any-to-any rule".into(),
                format!("Rule #{} exposes all ports on WAN.", rule.order),
                None,
            ));
        } else if rule.action == RuleAction::Pass
            && rule.src.eq_ignore_ascii_case("any")
            && rule.dst.eq_ignore_ascii_case("any")
            && rule.dst_port.is_none()
            && rule.protocol.eq_ignore_ascii_case("any")
        {
            findings.push(base_finding(
                "BROAD_ALLOW_ANY",
                Severity::Medium,
                &rule.id,
                &rule.interface,
                "Overly broad pass any-to-any".into(),
                format!("Rule #{} on {} allows all traffic.", rule.order, rule.interface),
                None,
            ));
        }

        // 4. Shadowed / Duplicate check (floating -> interface included)
        for earlier in &eval_order[..idx] {
            if !earlier.enabled || !earlier.quick || earlier.action == RuleAction::Match {
                continue;
            }
            if !interface_covers(earlier, rule) {
                continue;
            }
            if earlier.direction != Direction::Any && earlier.direction != rule.direction {
                continue;
            }
            if earlier.ip_family != IpFamily::Inet46 && earlier.ip_family != rule.ip_family {
                continue;
            }

            if earlier.floating == rule.floating && is_duplicate(earlier, rule) {
                findings.push(base_finding(
                    "DUPLICATE_RULE",
                    Severity::Low,
                    &rule.id,
                    &rule.interface,
                    "Duplicate firewall rule".into(),
                    format!(
                        "Rule #{} duplicates earlier rule #{} ({}).",
                        rule.order,
                        earlier.order,
                        rule_label(earlier)
                    ),
                    Some(earlier.id.clone()),
                ));
                break;
            }

            if rule_covers(earlier, rule, snap) {
                let sev = if earlier.action != rule.action {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let scope_note = if earlier.floating && !rule.floating {
                    "floating quick rule"
                } else {
                    "earlier rule"
                };
                findings.push(base_finding(
                    "SHADOWED_RULE",
                    sev,
                    &rule.id,
                    &rule.interface,
                    format!("Unreachable {:?} rule (#{})", rule.action, rule.order),
                    format!(
                        "Never evaluated: {} #{} ({}) matches first with quick.",
                        scope_note,
                        earlier.order,
                        rule_label(earlier)
                    ),
                    Some(earlier.id.clone()),
                ));
                break;
            }
        }

        // 5. Live zero-hit rule check
        if let Some(st) = &rule.stats {
            if st.evaluations > 100 && st.packets == 0 {
                findings.push(base_finding(
                    "ZERO_HIT_RULE",
                    Severity::Low,
                    &rule.id,
                    &rule.interface,
                    "Zero-hit rule under live traffic".into(),
                    format!(
                        "Rule #{} ({}) had {} evaluations and 0 matched packets.",
                        rule.order,
                        rule_label(rule),
                        st.evaluations
                    ),
                    None,
                ));
            }
        }
    }

    // 6. Run selected compliance profile checks
    run_compliance_checks(snap, profile, &mut findings);

    // 7. Apply active, non-expired risk acceptances
    let mut accepted_count = 0usize;
    for f in &mut findings {
        if let Some(acc) = acceptances.iter().find(|a| {
            (a.hostname.is_empty() || a.hostname.eq_ignore_ascii_case(&snap.hostname))
                && a.rule_id == f.rule_id
                && a.finding_code.eq_ignore_ascii_case(&f.code)
                && !is_expired(a.expires_at.as_deref(), now_date)
        }) {
            f.accepted = true;
            f.acceptance_id = Some(acc.id);
            f.acceptance_reason = Some(acc.reason.clone());
            f.acceptance_expires = acc.expires_at.clone();
            accepted_count += 1;
        }
    }

    let mut penalty: u32 = 0;
    let mut info_penalty: u32 = 0;
    for f in &findings {
        if f.accepted {
            continue;
        }
        match f.severity {
            Severity::Critical => penalty += 30,
            Severity::High => penalty += 15,
            Severity::Medium => penalty += 7,
            Severity::Low => penalty += 3,
            Severity::Info => info_penalty = (info_penalty + 1).min(10),
        }
    }
    penalty += info_penalty;
    let score = 100u8.saturating_sub(penalty.min(100) as u8);

    AuditReport {
        profile: profile.as_str().to_string(),
        score,
        total_rules: snap.rules.len(),
        enabled_rules: snap.rules.iter().filter(|r| r.enabled).count(),
        automatic_rules: snap.rules.iter().filter(|r| r.automatic).count(),
        accepted_count,
        findings,
    }
}

fn is_expired(expires_at: Option<&str>, now_date: &str) -> bool {
    let Some(exp) = expires_at.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return false;
    };
    if now_date.is_empty() {
        return false;
    }
    let exp_day: String = exp.chars().take(10).collect();
    let now_day: String = now_date.chars().take(10).collect();
    exp_day < now_day
}

fn base_finding(
    code: &str,
    severity: Severity,
    rule_id: &str,
    interface: &str,
    title: String,
    detail: String,
    shadowed_by: Option<String>,
) -> AuditFinding {
    AuditFinding {
        code: code.to_string(),
        severity,
        rule_id: rule_id.to_string(),
        interface: interface.to_string(),
        title,
        detail,
        shadowed_by,
        accepted: false,
        acceptance_id: None,
        acceptance_reason: None,
        acceptance_expires: None,
    }
}

fn rule_label(r: &FilterRule) -> String {
    if r.description.is_empty() {
        format!("{} -> {}", r.src, r.dst)
    } else {
        r.description.clone()
    }
}

fn interface_covers(earlier: &FilterRule, later: &FilterRule) -> bool {
    if earlier.floating && earlier.interface.eq_ignore_ascii_case("floating") {
        return true;
    }
    let e_set: Vec<String> = earlier
        .interface
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .collect();
    later
        .interface
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .all(|li| e_set.iter().any(|ei| ei == &li))
}

fn is_duplicate(a: &FilterRule, b: &FilterRule) -> bool {
    a.action == b.action
        && a.protocol.eq_ignore_ascii_case(&b.protocol)
        && a.src.eq_ignore_ascii_case(&b.src)
        && a.src_not == b.src_not
        && a.dst.eq_ignore_ascii_case(&b.dst)
        && a.dst_not == b.dst_not
        && a.dst_port == b.dst_port
}

fn proto_covers(broad: &str, narrow: &str) -> bool {
    let b = broad.trim().to_lowercase();
    let n = narrow.trim().to_lowercase();
    if b.is_empty() || b == "any" || b == "*" {
        return true;
    }
    if b == "tcp/udp" {
        return n == "tcp" || n == "udp" || n == "tcp/udp";
    }
    b == n
}

fn is_tailscale_identity_spec(spec: &str, snap: &FirewallSnapshot) -> bool {
    if snap.platform != Platform::Tailscale {
        return false;
    }
    let s = spec.trim();
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("group:")
        || lower.starts_with("tag:")
        || lower.starts_with("autogroup:")
        || (lower.contains('@') && !lower.contains(' '))
    {
        return true;
    }
    snap.aliases.values().any(|a| {
        a.name.eq_ignore_ascii_case(s) && a.alias_type.eq_ignore_ascii_case("tailscale_identity")
    })
}

fn rule_covers(broad: &FilterRule, narrow: &FilterRule, snap: &FirewallSnapshot) -> bool {
    if !proto_covers(&broad.protocol, &narrow.protocol) {
        return false;
    }
    if !addr_subset_of(&narrow.src, narrow.src_not, &broad.src, broad.src_not, snap) {
        return false;
    }
    if !addr_subset_of(&narrow.dst, narrow.dst_not, &broad.dst, broad.dst_not, snap) {
        return false;
    }
    ports_subset_of(narrow.dst_port.as_deref(), broad.dst_port.as_deref(), snap)
}
