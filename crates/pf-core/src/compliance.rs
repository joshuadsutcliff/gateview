use crate::model::*;
use crate::resolve::resolve_ports;

/// Runs compliance-profile-specific checks and appends findings.
pub fn run_compliance_checks(
    snap: &FirewallSnapshot,
    profile: &ComplianceProfile,
    findings: &mut Vec<AuditFinding>,
) {
    if *profile == ComplianceProfile::Standard {
        return;
    }

    let user_rules: Vec<&FilterRule> = snap
        .rules
        .iter()
        .filter(|r| !r.automatic && r.enabled)
        .collect();

    let external_ifaces = crate::exposure::detect_external_interfaces(snap);

    match profile {
        ComplianceProfile::Standard => {}
        ComplianceProfile::CyberInsurance => {
            if snap.platform.has_perimeter_wan() {
                check_wan_risky_ports(snap, &user_rules, &external_ifaces, &[22, 23, 445, 3389], "CI_WAN_HIGH_RISK_PORT", Severity::Critical, findings);
                check_untrusted_isolation(snap, &user_rules, findings);
            }
            check_block_logging(&user_rules, "CI_BLOCK_NO_LOG", Severity::Medium, findings);
        }
        ComplianceProfile::Cis => {
            check_block_logging(&user_rules, "CIS_BLOCK_NO_LOG", Severity::Medium, findings);
            if snap.platform.has_perimeter_wan() {
                check_wan_risky_ports(snap, &user_rules, &external_ifaces, &[22, 23, 445, 3389], "CIS_WAN_MGMT_EXPOSED", Severity::High, findings);
            }
        }
        ComplianceProfile::PciDss => {
            if snap.platform.has_perimeter_wan() {
                check_wan_risky_ports(snap, &user_rules, &external_ifaces, &[21, 23, 80], "PCI_WAN_CLEARTEXT_PORT", Severity::High, findings);
                check_wan_logging(&user_rules, &external_ifaces, findings);
            }
            check_pci_internal_any_dest(&user_rules, &external_ifaces, findings);
        }
    }
}

fn is_external_rule_iface(iface: &str, external_ifaces: &[String]) -> bool {
    iface.split(',').any(|p| {
        external_ifaces
            .iter()
            .any(|e| e.eq_ignore_ascii_case(p.trim()))
    })
}

fn check_wan_risky_ports(
    snap: &FirewallSnapshot,
    rules: &[&FilterRule],
    external_ifaces: &[String],
    risky_ports: &[u16],
    code: &str,
    severity: Severity,
    findings: &mut Vec<AuditFinding>,
) {
    for r in rules {
        if r.action != RuleAction::Pass || !is_external_rule_iface(&r.interface, external_ifaces) {
            continue;
        }
        let ranges = resolve_ports(r.dst_port.as_deref(), snap);
        let exposed: Vec<u16> = match ranges {
            None => {
                // Any port exposed on WAN (if protocol is tcp/udp/any)
                if r.protocol == "tcp" || r.protocol == "any" || r.protocol == "tcp/udp" {
                    risky_ports.to_vec()
                } else {
                    vec![]
                }
            }
            Some(rs) => risky_ports
                .iter()
                .copied()
                .filter(|p| rs.iter().any(|(lo, hi)| p >= lo && p <= hi))
                .collect(),
        };
        if !exposed.is_empty() {
            let port_str: Vec<String> = exposed.iter().map(|p| p.to_string()).collect();
            findings.push(mk_finding(
                code,
                severity.clone(),
                &r.id,
                &r.interface,
                format!("WAN exposes restricted port(s): {}", port_str.join(", ")),
                format!(
                    "Rule #{} allows inbound WAN access to port(s) {} ({}).",
                    r.order,
                    port_str.join(", "),
                    r.description
                ),
            ));
        }
    }
}

fn check_untrusted_isolation(
    snap: &FirewallSnapshot,
    rules: &[&FilterRule],
    findings: &mut Vec<AuditFinding>,
) {
    for iface in &snap.interfaces {
        let lower = iface.name.to_lowercase();
        if !(lower.contains("iot") || lower.contains("guest") || lower.contains("dmz")) {
            continue;
        }
        // Check if any pass-any rule exists on this untrusted zone
        for r in rules {
            if r.action == RuleAction::Pass
                && r.interface.eq_ignore_ascii_case(&iface.id)
                && r.dst.eq_ignore_ascii_case("any")
                && r.dst_port.is_none()
            {
                findings.push(mk_finding(
                    "CI_UNTRUSTED_PASS_ANY",
                    Severity::High,
                    &r.id,
                    &iface.id,
                    format!("{} allows unrestricted egress", iface.name),
                    format!(
                        "Rule #{} permits {} to reach any IP and port, including RFC1918. Scope to WAN or block RFC1918 above.",
                        r.order, iface.name
                    ),
                ));
            }
        }
        // Check whether an RFC1918 block rule exists for this untrusted zone
        let has_rfc_block = rules.iter().any(|r| {
            (r.action == RuleAction::Block || r.action == RuleAction::Reject)
                && (r.interface == "floating"
                    || r.interface
                        .split(',')
                        .any(|p| p.trim().eq_ignore_ascii_case(&iface.id)))
                && (r.dst.eq_ignore_ascii_case("rfc1918") || r.dst.eq_ignore_ascii_case("10.0.0.0/8"))
        });
        if !has_rfc_block {
            findings.push(mk_finding(
                "CI_UNTRUSTED_NO_RFC1918_BLOCK",
                Severity::High,
                &format!("iface-{}", iface.id),
                &iface.id,
                format!("Untrusted zone {} lacks explicit RFC1918 block", iface.name),
                format!(
                    "Cyber-Insurance baseline requires an explicit RFC1918 block rule isolating {} from internal networks.",
                    iface.name
                ),
            ));
        }
    }
}

fn check_block_logging(
    rules: &[&FilterRule],
    code: &str,
    severity: Severity,
    findings: &mut Vec<AuditFinding>,
) {
    for r in rules {
        if (r.action == RuleAction::Block || r.action == RuleAction::Reject) && !r.log {
            findings.push(mk_finding(
                code,
                severity.clone(),
                &r.id,
                &r.interface,
                format!("Block rule #{} lacks logging", r.order),
                format!(
                    "Denied traffic on {} ({}) drops silently. Enable logging for triage.",
                    r.interface,
                    if r.description.is_empty() { &r.dst } else { &r.description }
                ),
            ));
        }
    }
}

fn check_pci_internal_any_dest(
    rules: &[&FilterRule],
    external_ifaces: &[String],
    findings: &mut Vec<AuditFinding>,
) {
    for r in rules {
        if r.action == RuleAction::Pass
            && !is_external_rule_iface(&r.interface, external_ifaces)
            && r.dst.eq_ignore_ascii_case("any")
            && r.dst_port.is_none()
        {
            findings.push(mk_finding(
                "PCI_UNRESTRICTED_EGRESS",
                Severity::High,
                &r.id,
                &r.interface,
                "Unrestricted egress (destination=any, port=any)".into(),
                format!(
                    "PCI-DSS requires explicit egress filtering; Rule #{} on {} permits any destination and port.",
                    r.order, r.interface
                ),
            ));
        }
    }
}

fn check_wan_logging(
    rules: &[&FilterRule],
    external_ifaces: &[String],
    findings: &mut Vec<AuditFinding>,
) {
    for r in rules {
        if is_external_rule_iface(&r.interface, external_ifaces) && !r.log {
            findings.push(mk_finding(
                "PCI_WAN_NO_LOG",
                Severity::Medium,
                &r.id,
                &r.interface,
                "WAN rule has logging disabled".into(),
                format!("PCI-DSS requires logging on all perimeter WAN rules (Rule #{}).", r.order),
            ));
        }
    }
}

fn mk_finding(
    code: &str,
    severity: Severity,
    rule_id: &str,
    interface: &str,
    title: String,
    detail: String,
) -> AuditFinding {
    AuditFinding {
        code: code.to_string(),
        severity,
        rule_id: rule_id.to_string(),
        interface: interface.to_string(),
        title,
        detail,
        shadowed_by: None,
        accepted: false,
        acceptance_id: None,
        acceptance_reason: None,
        acceptance_expires: None,
    }
}
