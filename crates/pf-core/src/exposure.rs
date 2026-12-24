use crate::hosts::{HostDirectory, PublicHostRef};
use crate::model::*;
use crate::resolve::{
    ResolvedAddr, StrictPorts, cidrs_overlap, resolve_address, resolve_address_strict,
    resolve_ports, resolve_ports_strict,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExposureRiskTier {
    Critical,
    High,
    Medium,
    Low,
}

impl ExposureRiskTier {
    pub fn from_str_strict(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            other => Err(format!(
                "Invalid risk_tier '{other}': must be critical, high, medium, or low"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureKind {
    NatForward,
    WanFilter,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposedPort {
    pub port: u16,
    pub service: String,
    pub severity: ExposureRiskTier,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposurePath {
    pub id: String,
    pub kind: ExposureKind,
    pub interface: String,
    pub protocol: String,
    pub source: String,
    pub source_restricted: bool,
    pub external_port: String,
    pub target: String,
    pub target_port: Option<String>,
    pub target_hosts: Vec<PublicHostRef>,
    pub rule_id: Option<String>,
    pub rule_order: Option<usize>,
    pub nat_rule_id: Option<String>,
    pub description: String,
    pub filter_permitted: bool,
    pub shadowed_by: Option<String>,
    pub log_enabled: bool,
    pub geoip_protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_mode: Option<String>,
    pub high_risk_ports: Vec<ExposedPort>,
    pub risk_tier: ExposureRiskTier,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExposureSummary {
    pub total_paths: usize,
    pub active_paths: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub unlogged_count: usize,
    pub geoip_protected_count: usize,
    pub nat_forward_count: usize,
    pub unpermitted_nat_count: usize,
    pub nat_data_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposureBoard {
    pub external_interfaces: Vec<String>,
    pub summary: ExposureSummary,
    pub paths: Vec<ExposurePath>,
}

const CRITICAL_PORTS: &[(u16, &str)] = &[
    (22, "SSH"),
    (23, "Telnet"),
    (445, "SMB"),
    (1433, "MSSQL"),
    (1521, "Oracle DB"),
    (2049, "NFS"),
    (2375, "Docker API"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (6379, "Redis"),
    (8006, "Proxmox"),
    (9200, "Elasticsearch"),
    (27017, "MongoDB"),
];

const HIGH_RISK_CLEARTEXT_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (25, "SMTP"),
    (53, "DNS"),
    (69, "TFTP"),
    (80, "HTTP"),
    (110, "POP3"),
    (143, "IMAP"),
    (161, "SNMP"),
    (389, "LDAP"),
    (514, "Syslog"),
];

const STANDARD_ENCRYPTED_PORTS: &[u16] = &[443, 500, 1194, 4500, 51820];

pub fn recompute_exposure_summary(paths: &[ExposurePath], nat_data_available: bool) -> ExposureSummary {
    let mut summary = ExposureSummary {
        total_paths: paths.len(),
        nat_data_available,
        ..Default::default()
    };
    for p in paths {
        if p.kind == ExposureKind::NatForward {
            summary.nat_forward_count += 1;
            if !p.filter_permitted {
                summary.unpermitted_nat_count += 1;
            }
        }
        if p.filter_permitted {
            summary.active_paths += 1;
            if !p.log_enabled {
                summary.unlogged_count += 1;
            }
            if p.geoip_protected {
                summary.geoip_protected_count += 1;
            }
        }
        match p.risk_tier {
            ExposureRiskTier::Critical => summary.critical += 1,
            ExposureRiskTier::High => summary.high += 1,
            ExposureRiskTier::Medium => summary.medium += 1,
            ExposureRiskTier::Low => summary.low += 1,
        }
    }
    summary
}

/// Builds a deterministic External Exposure Board summarizing every inbound path reachable from
/// WAN / external interfaces: inbound NAT/RDR port forwards and WAN filter pass rules, enriched
/// with resolved hostnames, high-risk port classification, logging status, and Geo-IP guard status.
pub fn build_exposure_board(snap: &FirewallSnapshot, hosts: &HostDirectory) -> ExposureBoard {
    if !snap.platform.has_perimeter_wan() {
        return ExposureBoard {
            external_interfaces: Vec::new(),
            summary: recompute_exposure_summary(&[], false),
            paths: Vec::new(),
        };
    }

    let external_interfaces = detect_external_interfaces(snap);
    let self_ips: HashSet<String> = snap
        .interfaces
        .iter()
        .filter_map(|i| i.ip_address.as_deref())
        .filter_map(crate::hosts::normalize_ip)
        .collect();

    // FreeBSD pf evaluates floating rules before interface rules; other platforms evaluate sequentially.
    let user_rules: Vec<&FilterRule> = snap
        .rules
        .iter()
        .filter(|r| !r.automatic && r.enabled && r.direction != Direction::Out)
        .collect();
    let eval_order: Vec<&FilterRule> = if snap.platform.uses_floating_first() {
        let mut out: Vec<&FilterRule> = user_rules.iter().copied().filter(|r| r.floating).collect();
        out.extend(user_rules.iter().copied().filter(|r| !r.floating));
        out
    } else {
        user_rules
    };

    let mut paths: Vec<ExposurePath> = Vec::new();
    let mut linked_filter_rule_ids: HashSet<String> = HashSet::new();

    // 1. Evaluate inbound NAT/RDR port forwards on external interfaces
    for nat in &snap.nat_rules {
        if !nat.enabled || !is_iface_in_set(&nat.interface, &external_interfaces) {
            continue;
        }
        let target_port_spec = nat.local_port.as_deref().or(nat.dst_port.as_deref());
        let matching_filters = find_matching_wan_filters_for_nat(
            nat,
            target_port_spec,
            &eval_order,
            &self_ips,
            snap,
        );

        // Select the broadest active (non-shadowed) matching filter rule so an earlier narrow
        // admin-only rule never masks a later wider rule, while preserving shadowed info if all
        // matching filter rules are shadowed.
        let mut active_candidates: Vec<(usize, &FilterRule, Option<String>, bool)> = Vec::new();
        let mut shadowed_fallback: Option<(usize, &FilterRule, String)> = None;

        for (pos, frule) in matching_filters {
            if let Some(sb) = find_shadowing_block(&eval_order, pos, frule, snap) {
                if shadowed_fallback.is_none() {
                    shadowed_fallback = Some((pos, frule, sb));
                }
            } else {
                // Only suppress this filter rule from Step 2 if the NAT forward fully covers its
                // destination & port scope — broad rules like `Pass wan any -> any` stay visible!
                if filter_rule_fully_covered_by_nat(frule, nat, target_port_spec, &self_ips, snap) {
                    linked_filter_rule_ids.insert(frule.id.clone());
                }
                let geo = find_ahead_geoip_guard(&eval_order, pos, frule, snap);
                let (eff_src, eff_src_not) = effective_nat_source(&nat.src, frule);
                let restricted = is_source_restricted(&eff_src, eff_src_not, snap);
                active_candidates.push((pos, frule, geo, restricted));
            }
        }

        // Prefer widest exposure among active matching filter rules:
        // unrestricted src first, then no GeoIP guard, then unlogged, then earliest order.
        active_candidates.sort_by(|a, b| {
            a.3.cmp(&b.3) // false (unrestricted) < true (restricted)
                .then_with(|| a.2.is_some().cmp(&b.2.is_some())) // None (unguarded) < Some
                .then_with(|| a.1.log.cmp(&b.1.log)) // false (unlogged) < true
                .then_with(|| a.0.cmp(&b.0))
        });

        let (
            rule_id,
            rule_order,
            filter_permitted,
            shadowed_by,
            log_enabled,
            geoip_info,
            effective_src,
            effective_src_not,
        ) = if let Some((_, frule, geo, _)) = active_candidates.first() {
            let (eff_src, eff_src_not) = effective_nat_source(&nat.src, frule);
            (
                Some(frule.id.clone()),
                Some(frule.order),
                true,
                None,
                frule.log,
                geo.clone(),
                eff_src,
                eff_src_not,
            )
        } else if let Some((_, frule, sb)) = shadowed_fallback {
            if filter_rule_fully_covered_by_nat(frule, nat, target_port_spec, &self_ips, snap) {
                linked_filter_rule_ids.insert(frule.id.clone());
            }
            let (eff_src, eff_src_not) = effective_nat_source(&nat.src, frule);
            (
                Some(frule.id.clone()),
                Some(frule.order),
                false,
                Some(sb),
                frule.log,
                None,
                eff_src,
                eff_src_not,
            )
        } else {
            (None, None, false, None, false, None, nat.src.clone(), false)
        };

        let source_restricted = is_source_restricted(&effective_src, effective_src_not, snap);
        let source_display = if effective_src_not {
            format!("!{effective_src}")
        } else {
            effective_src
        };
        let target_hosts = resolve_target_hosts(&nat.target, snap, hosts);
        let (high_risk_ports, wildcard_ports) = inspect_ports(&nat.protocol, target_port_spec, snap);
        let ext_port_display = nat.dst_port.clone().unwrap_or_else(|| "any".to_string());
        let (risk_tier, mut reasons) = score_exposure(
            filter_permitted,
            source_restricted,
            log_enabled,
            geoip_info.as_deref(),
            &high_risk_ports,
            wildcard_ports,
            target_port_spec,
            snap,
        );
        if !filter_permitted {
            if let Some(ref sb) = shadowed_by {
                reasons.insert(0, format!("NAT forward shadowed by earlier block rule ({sb})"));
            } else {
                reasons.insert(
                    0,
                    "No matching enabled WAN filter Pass rule (blocked by default deny)".to_string(),
                );
            }
        }

        paths.push(ExposurePath {
            id: format!("nat:{}", nat.id),
            kind: ExposureKind::NatForward,
            interface: nat.interface.clone(),
            protocol: nat.protocol.clone(),
            source: source_display,
            source_restricted,
            external_port: ext_port_display,
            target: nat.target.clone(),
            target_port: target_port_spec.map(str::to_string),
            target_hosts,
            rule_id,
            rule_order,
            nat_rule_id: Some(nat.id.clone()),
            description: if nat.description.is_empty() {
                format!("NAT port forward to {}", nat.target)
            } else {
                nat.description.clone()
            },
            filter_permitted,
            shadowed_by,
            log_enabled,
            geoip_protected: geoip_info.is_some(),
            geoip_mode: geoip_info,
            high_risk_ports,
            risk_tier,
            reasons,
        });
    }

    // 2. Evaluate direct WAN / external filter Pass rules (not fully covered by a NAT entry)
    for (pos, rule) in eval_order.iter().enumerate() {
        if rule.action != RuleAction::Pass {
            continue;
        }
        if !rule_targets_external_iface(rule, &external_interfaces) {
            continue;
        }
        if linked_filter_rule_ids.contains(&rule.id) {
            continue;
        }

        let shadowed_by = find_shadowing_block(&eval_order, pos, rule, snap);
        let filter_permitted = shadowed_by.is_none();
        let geoip_info = find_ahead_geoip_guard(&eval_order, pos, rule, snap);
        // Negated source (e.g. `!RFC1918`) matches the public Internet -> NOT source-restricted!
        let source_restricted = is_source_restricted(&rule.src, rule.src_not, snap);
        let target_hosts = resolve_target_hosts(&rule.dst, snap, hosts);
        let (high_risk_ports, wildcard_ports) =
            inspect_ports(&rule.protocol, rule.dst_port.as_deref(), snap);

        let (risk_tier, mut reasons) = score_exposure(
            filter_permitted,
            source_restricted,
            rule.log,
            geoip_info.as_deref(),
            &high_risk_ports,
            wildcard_ports,
            rule.dst_port.as_deref(),
            snap,
        );
        if let Some(ref sb) = shadowed_by {
            reasons.insert(0, format!("Rule shadowed by earlier quick block ({sb})"));
        }

        paths.push(ExposurePath {
            id: format!("rule:{}", rule.id),
            kind: ExposureKind::WanFilter,
            interface: rule.interface.clone(),
            protocol: rule.protocol.clone(),
            source: if rule.src_not {
                format!("!{}", rule.src)
            } else {
                rule.src.clone()
            },
            source_restricted,
            external_port: rule.dst_port.clone().unwrap_or_else(|| "any".to_string()),
            target: if rule.dst_not {
                format!("!{}", rule.dst)
            } else {
                rule.dst.clone()
            },
            target_port: rule.dst_port.clone(),
            target_hosts,
            rule_id: Some(rule.id.clone()),
            rule_order: Some(rule.order),
            nat_rule_id: None,
            description: if rule.description.is_empty() {
                format!("WAN Pass {} -> {}", rule.src, rule.dst)
            } else {
                rule.description.clone()
            },
            filter_permitted,
            shadowed_by,
            log_enabled: rule.log,
            geoip_protected: geoip_info.is_some(),
            geoip_mode: geoip_info,
            high_risk_ports,
            risk_tier,
            reasons,
        });
    }

    // Sort deterministically: active paths first, then Critical -> High -> Medium -> Low, then order/id
    paths.sort_by(|a, b| {
        b.filter_permitted
            .cmp(&a.filter_permitted)
            .then_with(|| a.risk_tier.cmp(&b.risk_tier))
            .then_with(|| a.rule_order.unwrap_or(usize::MAX).cmp(&b.rule_order.unwrap_or(usize::MAX)))
            .then_with(|| a.id.cmp(&b.id))
    });

    let nat_data_available = !snap.nat_rules.is_empty()
        || (snap.platform.has_perimeter_wan() && !snap.source.starts_with("opnsense-api:"));
    let summary = recompute_exposure_summary(&paths, nat_data_available);

    ExposureBoard {
        external_interfaces,
        summary,
        paths,
    }
}

fn effective_nat_source(nat_src: &str, frule: &FilterRule) -> (String, bool) {
    let nat_is_any = nat_src.trim().is_empty()
        || nat_src.trim().eq_ignore_ascii_case("any")
        || nat_src.trim() == "*"
        || nat_src.trim() == "0.0.0.0/0"
        || nat_src.trim() == "::/0";
    if !nat_is_any {
        (nat_src.to_string(), false)
    } else {
        (frule.src.clone(), frule.src_not)
    }
}

pub(crate) fn detect_external_interfaces(snap: &FirewallSnapshot) -> Vec<String> {
    let mut out = Vec::new();
    for iface in &snap.interfaces {
        let id_l = iface.id.trim().to_ascii_lowercase();
        let name_tokens: Vec<String> = iface
            .name
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect();
        let is_wan = id_l == "wan"
            || id_l.starts_with("wan")
            || name_tokens.iter().any(|t| {
                matches!(
                    t.as_str(),
                    "wan" | "wan1" | "wan2" | "isp" | "external" | "ext" | "internet" | "untrusted"
                )
            });
        if is_wan && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(&iface.id)) {
            out.push(iface.id.clone());
        }
    }
    if out.is_empty() && snap.platform.has_perimeter_wan() {
        out.push("wan".to_string());
    }
    out
}

fn is_iface_in_set(iface: &str, set: &[String]) -> bool {
    iface
        .split(',')
        .map(str::trim)
        .any(|part| set.iter().any(|e| e.eq_ignore_ascii_case(part)))
}

fn rule_targets_external_iface(rule: &FilterRule, external_interfaces: &[String]) -> bool {
    if rule.floating && rule.interface.trim().eq_ignore_ascii_case("floating") {
        return false;
    }
    is_iface_in_set(&rule.interface, external_interfaces)
}

fn is_nat_targeting_self(nat_target: &str, self_ips: &HashSet<String>) -> bool {
    let nat_target_norm = crate::hosts::normalize_ip(nat_target);
    nat_target_norm
        .as_deref()
        .is_some_and(|ip| self_ips.contains(ip) || ip == "127.0.0.1" || ip == "::1")
        || nat_target.trim().eq_ignore_ascii_case("(self)")
}

fn is_self_dst_macro(dst: &str, iface: &str) -> bool {
    let dl = dst.trim().to_ascii_lowercase();
    let iface_ip = format!("{}ip", iface.trim().to_ascii_lowercase());
    dl == "(self)" || dl == "this firewall" || dl == iface_ip
}

fn ip_family_compatible_with_target(family: &IpFamily, target: &str) -> bool {
    let Ok(ip) = target.trim().parse::<IpAddr>() else {
        return true;
    };
    match family {
        IpFamily::Inet => ip.is_ipv4(),
        IpFamily::Inet6 => ip.is_ipv6(),
        IpFamily::Inet46 => true,
    }
}

fn sources_may_overlap(nat_src: &str, rule_src: &str, rule_src_not: bool, snap: &FirewallSnapshot) -> bool {
    if rule_src_not {
        // Negated rule source (e.g. !RFC1918) overlaps unless nat_src is strictly inside rule_src
        return !strict_addr_subset_of(nat_src, false, rule_src, false, snap);
    }
    match (
        resolve_address_strict(nat_src, snap),
        resolve_address_strict(rule_src, snap),
    ) {
        (ResolvedAddr::Any, _) | (_, ResolvedAddr::Any) => true,
        (ResolvedAddr::Cidrs(a), ResolvedAddr::Cidrs(b)) => cidrs_overlap(&a, &b),
        _ => true,
    }
}

fn find_matching_wan_filters_for_nat<'a>(
    nat: &NatRule,
    target_port_spec: Option<&str>,
    eval_order: &[&'a FilterRule],
    self_ips: &HashSet<String>,
    snap: &FirewallSnapshot,
) -> Vec<(usize, &'a FilterRule)> {
    let nat_targets_self = is_nat_targeting_self(&nat.target, self_ips);
    let mut matches = Vec::new();

    for (pos, rule) in eval_order.iter().enumerate() {
        if rule.action != RuleAction::Pass {
            continue;
        }
        let iface_ok = (rule.floating && rule.interface.eq_ignore_ascii_case("floating"))
            || rule
                .interface
                .split(',')
                .any(|p| p.trim().eq_ignore_ascii_case(&nat.interface));
        if !iface_ok {
            continue;
        }
        if !ip_family_compatible_with_target(&rule.ip_family, &nat.target) {
            continue;
        }
        if !proto_covers(&rule.protocol, &nat.protocol) {
            continue;
        }
        if !sources_may_overlap(&nat.src, &rule.src, rule.src_not, snap) {
            continue;
        }
        if !strict_ports_subset_of(target_port_spec, rule.dst_port.as_deref(), snap) {
            continue;
        }

        let dst_ok = (rule.dst.trim().eq_ignore_ascii_case("any") && !rule.dst_not)
            || strict_addr_subset_of(&nat.target, false, &rule.dst, rule.dst_not, snap)
            || (nat_targets_self && is_self_dst_macro(&rule.dst, &nat.interface));

        if dst_ok {
            matches.push((pos, *rule));
        }
    }
    matches
}

/// Returns true ONLY when the NAT forward fully covers `frule`'s destination and port scope,
/// preventing a narrow NAT forward (e.g. `:443`) from suppressing a broad WAN filter rule
/// (e.g. `Pass wan in any -> any`) from appearing in Step 2.
fn filter_rule_fully_covered_by_nat(
    frule: &FilterRule,
    nat: &NatRule,
    target_port_spec: Option<&str>,
    self_ips: &HashSet<String>,
    snap: &FirewallSnapshot,
) -> bool {
    if frule.dst_not {
        return false;
    }
    let nat_targets_self = is_nat_targeting_self(&nat.target, self_ips);
    let dst_covered = if nat_targets_self && is_self_dst_macro(&frule.dst, &nat.interface) {
        true
    } else {
        strict_addr_subset_of(&frule.dst, false, &nat.target, false, snap)
    };
    if !dst_covered {
        return false;
    }
    strict_ports_subset_of(frule.dst_port.as_deref(), target_port_spec, snap)
}

fn strict_addr_subset_of(
    narrow_spec: &str,
    narrow_not: bool,
    broad_spec: &str,
    broad_not: bool,
    snap: &FirewallSnapshot,
) -> bool {
    if !broad_not && matches!(resolve_address_strict(broad_spec, snap), ResolvedAddr::Any) {
        return true;
    }
    if narrow_not != broad_not {
        return false;
    }
    if narrow_spec.trim().eq_ignore_ascii_case(broad_spec.trim()) {
        // Ensure a disabled alias never claims to shadow/cover itself as active traffic
        return !matches!(resolve_address_strict(broad_spec, snap), ResolvedAddr::Unresolved(_));
    }
    if broad_not {
        return false;
    }
    match (
        resolve_address_strict(narrow_spec, snap),
        resolve_address_strict(broad_spec, snap),
    ) {
        (_, ResolvedAddr::Any) => true,
        (ResolvedAddr::Cidrs(n_nets), ResolvedAddr::Cidrs(b_nets)) => {
            !n_nets.is_empty()
                && n_nets.iter().all(|nn| {
                    b_nets.iter().any(|bn| {
                        bn.trunc().contains(&nn.trunc().network())
                            && bn.prefix_len() <= nn.prefix_len()
                    })
                })
        }
        _ => false,
    }
}

fn strict_ports_subset_of(
    narrow: Option<&str>,
    broad: Option<&str>,
    snap: &FirewallSnapshot,
) -> bool {
    match (
        resolve_ports_strict(narrow, snap),
        resolve_ports_strict(broad, snap),
    ) {
        (_, StrictPorts::Any) => true,
        (StrictPorts::Ranges(n_ranges), StrictPorts::Ranges(b_ranges)) => n_ranges
            .iter()
            .all(|(nlo, nhi)| b_ranges.iter().any(|(blo, bhi)| *nlo >= *blo && *nhi <= *bhi)),
        _ => false,
    }
}

fn find_shadowing_block(
    eval_order: &[&FilterRule],
    pos: usize,
    pass_rule: &FilterRule,
    snap: &FirewallSnapshot,
) -> Option<String> {
    for earlier in &eval_order[..pos] {
        if !earlier.quick
            || !matches!(earlier.action, RuleAction::Block | RuleAction::Reject)
        {
            continue;
        }
        if is_geoip_rule(earlier, snap) {
            continue; // Geo-IP rule blocks only selected countries, not all traffic
        }
        if !iface_covers(earlier, pass_rule) {
            continue;
        }
        if earlier.direction != Direction::Any && earlier.direction != pass_rule.direction {
            continue;
        }
        if earlier.ip_family != IpFamily::Inet46 && earlier.ip_family != pass_rule.ip_family {
            continue;
        }
        if !proto_covers(&earlier.protocol, &pass_rule.protocol) {
            continue;
        }
        if strict_addr_subset_of(&pass_rule.src, pass_rule.src_not, &earlier.src, earlier.src_not, snap)
            && strict_addr_subset_of(&pass_rule.dst, pass_rule.dst_not, &earlier.dst, earlier.dst_not, snap)
            && strict_ports_subset_of(pass_rule.dst_port.as_deref(), earlier.dst_port.as_deref(), snap)
        {
            return Some(earlier.id.clone());
        }
    }
    None
}

fn find_ahead_geoip_guard(
    eval_order: &[&FilterRule],
    pos: usize,
    pass_rule: &FilterRule,
    snap: &FirewallSnapshot,
) -> Option<String> {
    for earlier in &eval_order[..pos] {
        if !earlier.quick
            || !matches!(earlier.action, RuleAction::Block | RuleAction::Reject)
        {
            continue;
        }
        if !is_geoip_rule(earlier, snap) {
            continue;
        }
        if !iface_covers(earlier, pass_rule) {
            continue;
        }
        if earlier.direction != Direction::Any && earlier.direction != pass_rule.direction {
            continue;
        }
        if earlier.ip_family != IpFamily::Inet46 && earlier.ip_family != pass_rule.ip_family {
            continue;
        }
        if !proto_covers(&earlier.protocol, &pass_rule.protocol) {
            continue;
        }
        if !strict_addr_subset_of(&pass_rule.dst, pass_rule.dst_not, &earlier.dst, earlier.dst_not, snap) {
            continue;
        }
        if !strict_ports_subset_of(pass_rule.dst_port.as_deref(), earlier.dst_port.as_deref(), snap) {
            continue;
        }
        return Some(if earlier.src_not {
            "allowlist".to_string()
        } else {
            "blocklist".to_string()
        });
    }
    None
}

fn is_geoip_rule(rule: &FilterRule, snap: &FirewallSnapshot) -> bool {
    let src_trim = rule.src.trim();
    if let Some(alias) = snap
        .aliases
        .values()
        .find(|a| a.name.eq_ignore_ascii_case(src_trim))
    {
        // Authoritative alias definition exists: disabled or non-geoip aliases NEVER match heuristics!
        return alias.enabled && alias.alias_type.eq_ignore_ascii_case("geoip");
    }
    let lower = src_trim.to_ascii_lowercase();
    lower.contains("geoip")
        || lower.contains("maxmind")
        || lower.contains("pfblocker")
        || lower.contains("blockedcountries")
        || lower.contains("allowedcountries")
}

fn iface_covers(earlier: &FilterRule, later: &FilterRule) -> bool {
    if earlier.floating && earlier.interface.eq_ignore_ascii_case("floating") {
        return true;
    }
    let e_set: Vec<String> = earlier
        .interface
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    later
        .interface
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .all(|li| e_set.iter().any(|ei| ei == &li))
}

fn proto_covers(broad: &str, narrow: &str) -> bool {
    let b = broad.trim().to_ascii_lowercase();
    let n = narrow.trim().to_ascii_lowercase();
    if b.is_empty() || b == "any" || b == "*" {
        return true;
    }
    if b == "tcp/udp" {
        return n == "tcp" || n == "udp" || n == "tcp/udp";
    }
    b == n
}

/// Returns true ONLY when the source specification provably restricts access to a finite set of
/// resolved CIDRs/hosts. Negated sources (`!RFC1918`), wildcards (`any`/`0.0.0.0/0`), and disabled
/// or partially unresolved aliases conservatively return `false` (unrestricted).
fn is_source_restricted(src: &str, src_not: bool, snap: &FirewallSnapshot) -> bool {
    if src_not {
        return false;
    }
    let l = src.trim().to_ascii_lowercase();
    if l.is_empty() || l == "any" || l == "*" || l == "0.0.0.0/0" || l == "::/0" {
        return false;
    }
    match resolve_address_strict(src, snap) {
        ResolvedAddr::Cidrs(nets) => !nets.is_empty(),
        ResolvedAddr::Any | ResolvedAddr::Unresolved(_) => false,
    }
}

fn resolve_target_hosts(
    target_spec: &str,
    snap: &FirewallSnapshot,
    hosts: &HostDirectory,
) -> Vec<PublicHostRef> {
    if let Some(direct) = hosts.lookup_public(target_spec) {
        return vec![direct];
    }
    match resolve_address(target_spec, snap) {
        ResolvedAddr::Cidrs(nets) => {
            let cidrs: Vec<String> = nets.into_iter().map(|n| n.to_string()).collect();
            hosts.resolve_in_cidrs(&cidrs)
        }
        _ => Vec::new(),
    }
}

fn inspect_ports(
    protocol: &str,
    port_spec: Option<&str>,
    snap: &FirewallSnapshot,
) -> (Vec<ExposedPort>, bool) {
    let proto_l = protocol.trim().to_ascii_lowercase();
    let is_l4 = matches!(proto_l.as_str(), "tcp" | "udp" | "tcp/udp" | "any" | "*");
    if !is_l4 {
        return (Vec::new(), false);
    }

    match resolve_ports_strict(port_spec, snap) {
        StrictPorts::Any => {
            let mut exposed = Vec::new();
            for &(port, svc) in CRITICAL_PORTS {
                exposed.push(ExposedPort {
                    port,
                    service: svc.to_string(),
                    severity: ExposureRiskTier::Critical,
                });
            }
            (exposed, true)
        }
        StrictPorts::Ranges(ranges) => {
            let mut exposed = Vec::new();
            for &(port, svc) in CRITICAL_PORTS {
                if ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi) {
                    exposed.push(ExposedPort {
                        port,
                        service: svc.to_string(),
                        severity: ExposureRiskTier::Critical,
                    });
                }
            }
            for &(port, svc) in HIGH_RISK_CLEARTEXT_PORTS {
                if ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi) {
                    exposed.push(ExposedPort {
                        port,
                        service: svc.to_string(),
                        severity: ExposureRiskTier::High,
                    });
                }
            }
            (exposed, false)
        }
        StrictPorts::Unresolved => {
            // Fall back to best-effort port extraction without falsely claiming all ports wildcarded
            let Some(ranges) = resolve_ports(port_spec, snap) else {
                return (Vec::new(), false);
            };
            let mut exposed = Vec::new();
            for &(port, svc) in CRITICAL_PORTS {
                if ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi) {
                    exposed.push(ExposedPort {
                        port,
                        service: svc.to_string(),
                        severity: ExposureRiskTier::Critical,
                    });
                }
            }
            for &(port, svc) in HIGH_RISK_CLEARTEXT_PORTS {
                if ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi) {
                    exposed.push(ExposedPort {
                        port,
                        service: svc.to_string(),
                        severity: ExposureRiskTier::High,
                    });
                }
            }
            (exposed, false)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn score_exposure(
    filter_permitted: bool,
    source_restricted: bool,
    log_enabled: bool,
    geoip_mode: Option<&str>,
    high_risk_ports: &[ExposedPort],
    wildcard_ports: bool,
    port_spec: Option<&str>,
    snap: &FirewallSnapshot,
) -> (ExposureRiskTier, Vec<String>) {
    let mut reasons = Vec::new();

    if !filter_permitted {
        return (ExposureRiskTier::Low, reasons);
    }

    let has_critical_port = high_risk_ports
        .iter()
        .any(|p| p.severity == ExposureRiskTier::Critical);
    let has_high_port = high_risk_ports
        .iter()
        .any(|p| p.severity == ExposureRiskTier::High);

    let is_standard_encrypted_only = if !wildcard_ports && high_risk_ports.is_empty() {
        if let StrictPorts::Ranges(ranges) = resolve_ports_strict(port_spec, snap) {
            !ranges.is_empty()
                && ranges
                    .iter()
                    .all(|&(lo, hi)| lo == hi && STANDARD_ENCRYPTED_PORTS.contains(&lo))
        } else {
            false
        }
    } else {
        false
    };

    if wildcard_ports {
        reasons.push("Exposes all destination ports from WAN".to_string());
    }
    if !high_risk_ports.is_empty() {
        let list: Vec<String> = high_risk_ports
            .iter()
            .take(6)
            .map(|p| format!("{} ({})", p.port, p.service))
            .collect();
        reasons.push(format!("High-risk port(s) exposed: {}", list.join(", ")));
    }
    if !source_restricted {
        reasons.push("Source unrestricted (any Internet host)".to_string());
    }
    if !log_enabled {
        reasons.push("Perimeter logging disabled".to_string());
    }
    if let Some(mode) = geoip_mode {
        reasons.push(format!("Geo-IP {mode} applies ahead of rule"));
    } else {
        reasons.push("No Geo-IP blocking rule ahead of path".to_string());
    }

    let tier = if wildcard_ports && !source_restricted {
        ExposureRiskTier::Critical
    } else if has_critical_port && !source_restricted {
        if geoip_mode == Some("allowlist") {
            ExposureRiskTier::High
        } else {
            ExposureRiskTier::Critical
        }
    } else if wildcard_ports || has_critical_port || (has_high_port && !source_restricted) {
        ExposureRiskTier::High
    } else if has_high_port
        || (!source_restricted && !is_standard_encrypted_only)
        || (!source_restricted && !log_enabled && geoip_mode.is_none())
    {
        ExposureRiskTier::Medium
    } else {
        ExposureRiskTier::Low
    };

    (tier, reasons)
}
