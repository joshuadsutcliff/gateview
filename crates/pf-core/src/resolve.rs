use crate::model::FirewallSnapshot;
use ipnet::IpNet;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

const MAX_ALIAS_DEPTH: usize = 32;
const MAX_ALIAS_MEMBERS: usize = 4096;

#[derive(Debug, Clone)]
pub enum ResolvedAddr {
    Any,
    Cidrs(Vec<IpNet>),
    Unresolved(String),
}

pub fn resolve_address(spec: &str, snap: &FirewallSnapshot) -> ResolvedAddr {
    let mut visited = HashSet::new();
    resolve_address_inner(spec.trim(), snap, &mut visited)
}

fn resolve_address_inner(
    spec: &str,
    snap: &FirewallSnapshot,
    visited: &mut HashSet<String>,
) -> ResolvedAddr {
    let lower = spec.to_lowercase();
    if lower.is_empty()
        || lower == "any"
        || lower == "*"
        || lower == "0.0.0.0/0"
        || lower == "::/0"
        || (snap.platform.is_host_firewall() && lower == "local")
    {
        return ResolvedAddr::Any;
    }

    // Direct CIDR or IP
    if let Ok(net) = spec.parse::<IpNet>() {
        return ResolvedAddr::Cidrs(vec![net]);
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        let net = IpNet::from(ip);
        return ResolvedAddr::Cidrs(vec![net]);
    }

    // Comma-separated list (OPNsense MVC multi-select)
    if spec.contains(',') {
        let mut all = Vec::new();
        for part in spec.split(',') {
            match resolve_address_inner(part.trim(), snap, visited) {
                ResolvedAddr::Any => return ResolvedAddr::Any,
                ResolvedAddr::Cidrs(mut v) => all.append(&mut v),
                ResolvedAddr::Unresolved(_) => {}
            }
        }
        return if all.is_empty() {
            ResolvedAddr::Unresolved(spec.to_string())
        } else {
            ResolvedAddr::Cidrs(all)
        };
    }

    // Interface address (e.g. "wanip", "lanip", "(self)")
    if lower == "(self)" || lower == "this firewall" {
        let mut ips = Vec::new();
        for iface in &snap.interfaces {
            if let Some(ip_s) = &iface.ip_address {
                if let Ok(ip) = ip_s.parse::<IpAddr>() {
                    ips.push(IpNet::from(ip));
                }
            }
        }
        return if ips.is_empty() {
            ResolvedAddr::Unresolved(spec.to_string())
        } else {
            ResolvedAddr::Cidrs(ips)
        };
    }

    if let Some(base) = lower.strip_suffix("ip") {
        if let Some(iface) = snap
            .interfaces
            .iter()
            .find(|i| i.id.eq_ignore_ascii_case(base) || i.name.eq_ignore_ascii_case(base))
        {
            if let Some(ip_s) = &iface.ip_address {
                if let Ok(ip) = ip_s.parse::<IpAddr>() {
                    return ResolvedAddr::Cidrs(vec![IpNet::from(ip)]);
                }
            }
        }
    }

    // Interface network (e.g. "lan", "wan", "opt1", "LAN net", "WAN network")
    let iface_key = lower
        .trim_end_matches(" network")
        .trim_end_matches(" net")
        .trim();
    if let Some(iface) = snap
        .interfaces
        .iter()
        .find(|i| i.id.eq_ignore_ascii_case(iface_key) || i.name.eq_ignore_ascii_case(iface_key))
    {
        if let Some(cidr_s) = &iface.cidr {
            if let Ok(net) = cidr_s.parse::<IpNet>() {
                return ResolvedAddr::Cidrs(vec![net.trunc()]);
            }
        }
        if let Some(ip_s) = &iface.ip_address {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                return ResolvedAddr::Cidrs(vec![IpNet::from(ip)]);
            }
        }
    }

    // Alias lookup (supports nested aliases with cycle guard)
    if let Some(alias) = snap
        .aliases
        .values()
        .find(|a| a.name.eq_ignore_ascii_case(spec))
    {
        if !visited.insert(alias.name.to_lowercase()) {
            return ResolvedAddr::Unresolved(spec.to_string());
        }
        let mut out = Vec::new();
        for val in &alias.values {
            match resolve_address_inner(val.trim(), snap, visited) {
                ResolvedAddr::Any => return ResolvedAddr::Any,
                ResolvedAddr::Cidrs(mut v) => out.append(&mut v),
                ResolvedAddr::Unresolved(_) => {}
            }
        }
        return if out.is_empty() {
            ResolvedAddr::Unresolved(spec.to_string())
        } else {
            ResolvedAddr::Cidrs(out)
        };
    }

    ResolvedAddr::Unresolved(spec.to_string())
}

pub fn ip_matches_spec(ip: IpAddr, spec: &str, negated: bool, snap: &FirewallSnapshot) -> bool {
    let raw_match = match resolve_address(spec, snap) {
        ResolvedAddr::Any => true,
        ResolvedAddr::Cidrs(nets) => nets.iter().any(|n| n.contains(&ip)),
        ResolvedAddr::Unresolved(_) => false,
    };
    if negated { !raw_match } else { raw_match }
}

pub fn resolve_ports(spec: Option<&str>, snap: &FirewallSnapshot) -> Option<Vec<(u16, u16)>> {
    let s = spec?.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("any") || s == "*" {
        return None; // None means any port
    }
    let mut visited = HashSet::new();
    let mut ranges = Vec::new();
    resolve_ports_inner(s, snap, &mut visited, &mut ranges);
    if ranges.is_empty() {
        None
    } else {
        Some(ranges)
    }
}

fn resolve_ports_inner(
    spec: &str,
    snap: &FirewallSnapshot,
    visited: &mut HashSet<String>,
    out: &mut Vec<(u16, u16)>,
) {
    for token in spec.split([',', ' ', '\n', '\r']) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((a, b)) = t.split_once('-').or_else(|| t.split_once(':')) {
            if let (Some(p1), Some(p2)) = (parse_single_port(a), parse_single_port(b)) {
                out.push((p1.min(p2), p1.max(p2)));
                continue;
            }
        }
        if let Some(p) = parse_single_port(t) {
            out.push((p, p));
            continue;
        }
        // Check port alias
        if let Some(alias) = snap
            .aliases
            .values()
            .find(|a| a.name.eq_ignore_ascii_case(t))
        {
            if visited.insert(alias.name.to_lowercase()) {
                for val in &alias.values {
                    resolve_ports_inner(val, snap, visited, out);
                }
            }
        }
    }
}

fn parse_single_port(s: &str) -> Option<u16> {
    if let Ok(p) = s.trim().parse::<u16>() {
        return Some(p);
    }
    match s.trim().to_lowercase().as_str() {
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "dns" | "domain" => Some(53),
        "http" => Some(80),
        "ntp" => Some(123),
        "imap" => Some(143),
        "snmp" => Some(161),
        "https" => Some(443),
        "smb" | "microsoft-ds" => Some(445),
        "syslog" => Some(514),
        "imaps" => Some(993),
        "openvpn" => Some(1194),
        "rdp" | "ms-wbt-server" => Some(3389),
        "wireguard" => Some(51820),
        _ => None,
    }
}

pub fn port_matches_spec(
    port: Option<u16>,
    spec: Option<&str>,
    snap: &FirewallSnapshot,
) -> bool {
    let Some(ranges) = resolve_ports(spec, snap) else {
        return true; // rule matches any port
    };
    let Some(p) = port else {
        return false; // rule requires specific port, packet has none
    };
    ranges.iter().any(|(lo, hi)| p >= *lo && p <= *hi)
}

pub fn is_unresolved_addr(spec: &str, snap: &FirewallSnapshot) -> bool {
    matches!(resolve_address(spec, snap), ResolvedAddr::Unresolved(_))
}

/// Returns true if every IP/CIDR covered by `narrow` is contained in `broad`.
pub fn addr_subset_of(
    narrow_spec: &str,
    narrow_not: bool,
    broad_spec: &str,
    broad_not: bool,
    snap: &FirewallSnapshot,
) -> bool {
    if !broad_not && matches!(resolve_address(broad_spec, snap), ResolvedAddr::Any) {
        return true;
    }
    if narrow_not != broad_not {
        return false;
    }
    if narrow_spec.eq_ignore_ascii_case(broad_spec) {
        return true;
    }
    if broad_not {
        // Negated specs only safely cover when identical
        return false;
    }
    let broad = resolve_address(broad_spec, snap);
    let narrow = resolve_address(narrow_spec, snap);
    match (narrow, broad) {
        (_, ResolvedAddr::Any) => true,
        (ResolvedAddr::Cidrs(n_nets), ResolvedAddr::Cidrs(b_nets)) => {
            !n_nets.is_empty()
                && n_nets.iter().all(|nn| {
                    b_nets
                        .iter()
                        .any(|bn| bn.trunc().contains(&nn.trunc().network()) && bn.prefix_len() <= nn.prefix_len())
                })
        }
        _ => false,
    }
}

/// Returns true if every port covered by `narrow` is contained in `broad`.
pub fn ports_subset_of(
    narrow: Option<&str>,
    broad: Option<&str>,
    snap: &FirewallSnapshot,
) -> bool {
    let Some(b_ranges) = resolve_ports(broad, snap) else {
        return true; // broad matches any port
    };
    let Some(n_ranges) = resolve_ports(narrow, snap) else {
        return false; // narrow matches any port, broad is restricted
    };
    n_ranges
        .iter()
        .all(|(nlo, nhi)| b_ranges.iter().any(|(blo, bhi)| *nlo >= *blo && *nhi <= *bhi))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictPorts {
    Any,
    Ranges(Vec<(u16, u16)>),
    Unresolved,
}

/// Strict recursive address resolver for safety-critical proofs (e.g. rule consolidation).
/// Unlike `resolve_address`, this honors `alias.enabled` and returns `ResolvedAddr::Unresolved`
/// whenever ANY comma element, nested alias member, cycle, or disabled alias fails to resolve.
pub fn resolve_address_strict(spec: &str, snap: &FirewallSnapshot) -> ResolvedAddr {
    let mut visited = HashSet::new();
    let mut memo = HashMap::new();
    let mut budget = MAX_ALIAS_MEMBERS;
    resolve_address_strict_inner(spec.trim(), snap, &mut visited, &mut memo, &mut budget, 0)
}

fn resolve_address_strict_inner(
    spec: &str,
    snap: &FirewallSnapshot,
    visited: &mut HashSet<String>,
    memo: &mut HashMap<String, ResolvedAddr>,
    budget: &mut usize,
    depth: usize,
) -> ResolvedAddr {
    if depth > MAX_ALIAS_DEPTH || *budget == 0 {
        return ResolvedAddr::Unresolved(spec.to_string());
    }
    let lower = spec.to_lowercase();
    if lower.is_empty()
        || lower == "any"
        || lower == "*"
        || lower == "0.0.0.0/0"
        || lower == "::/0"
        || (snap.platform.is_host_firewall() && lower == "local")
    {
        return ResolvedAddr::Any;
    }

    if let Ok(net) = spec.parse::<IpNet>() {
        *budget = budget.saturating_sub(1);
        return ResolvedAddr::Cidrs(vec![net]);
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        *budget = budget.saturating_sub(1);
        return ResolvedAddr::Cidrs(vec![IpNet::from(ip)]);
    }

    if spec.contains(',') {
        let mut all = Vec::new();
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return ResolvedAddr::Unresolved(spec.to_string());
            }
            match resolve_address_strict_inner(trimmed, snap, visited, memo, budget, depth + 1) {
                ResolvedAddr::Any => return ResolvedAddr::Any,
                ResolvedAddr::Cidrs(mut v) => {
                    if v.len() > *budget {
                        return ResolvedAddr::Unresolved(spec.to_string());
                    }
                    *budget = budget.saturating_sub(v.len());
                    all.append(&mut v);
                }
                ResolvedAddr::Unresolved(_) => return ResolvedAddr::Unresolved(spec.to_string()),
            }
        }
        return if all.is_empty() {
            ResolvedAddr::Unresolved(spec.to_string())
        } else {
            ResolvedAddr::Cidrs(all)
        };
    }

    if lower == "(self)" || lower == "this firewall" {
        let mut ips = Vec::new();
        for iface in &snap.interfaces {
            if let Some(ip_s) = &iface.ip_address
                && let Ok(ip) = ip_s.parse::<IpAddr>()
            {
                ips.push(IpNet::from(ip));
            }
        }
        return if ips.is_empty() {
            ResolvedAddr::Unresolved(spec.to_string())
        } else {
            ResolvedAddr::Cidrs(ips)
        };
    }

    if let Some(base) = lower.strip_suffix("ip")
        && let Some(iface) = snap
            .interfaces
            .iter()
            .find(|i| i.id.eq_ignore_ascii_case(base) || i.name.eq_ignore_ascii_case(base))
    {
        if let Some(ip_s) = &iface.ip_address
            && let Ok(ip) = ip_s.parse::<IpAddr>()
        {
            return ResolvedAddr::Cidrs(vec![IpNet::from(ip)]);
        }
    }

    let iface_key = lower
        .trim_end_matches(" network")
        .trim_end_matches(" net")
        .trim();
    if let Some(iface) = snap
        .interfaces
        .iter()
        .find(|i| i.id.eq_ignore_ascii_case(iface_key) || i.name.eq_ignore_ascii_case(iface_key))
    {
        if let Some(cidr_s) = &iface.cidr
            && let Ok(net) = cidr_s.parse::<IpNet>()
        {
            return ResolvedAddr::Cidrs(vec![net.trunc()]);
        }
        if let Some(ip_s) = &iface.ip_address
            && let Ok(ip) = ip_s.parse::<IpAddr>()
        {
            return ResolvedAddr::Cidrs(vec![IpNet::from(ip)]);
        }
    }

    if let Some(alias) = snap
        .aliases
        .values()
        .find(|a| a.name.eq_ignore_ascii_case(spec))
    {
        if !alias.enabled || alias.values.is_empty() {
            return ResolvedAddr::Unresolved(spec.to_string());
        }
        let alias_type_l = alias.alias_type.to_ascii_lowercase();
        if matches!(
            alias_type_l.as_str(),
            "geoip"
                | "urltable"
                | "urltable_ips"
                | "external"
                | "dynipv6host"
                | "mac"
                | "asn"
                | "tailscale_identity"
        ) {
            return ResolvedAddr::Unresolved(spec.to_string());
        }
        let alias_key = alias.name.to_lowercase();
        if let Some(cached) = memo.get(&alias_key) {
            return match cached {
                ResolvedAddr::Cidrs(v) if v.len() > *budget => {
                    ResolvedAddr::Unresolved(spec.to_string())
                }
                ResolvedAddr::Cidrs(v) => {
                    *budget = budget.saturating_sub(v.len());
                    cached.clone()
                }
                other => other.clone(),
            };
        }
        if !visited.insert(alias_key.clone()) {
            return ResolvedAddr::Unresolved(spec.to_string());
        }
        let mut out = Vec::new();
        for val in &alias.values {
            match resolve_address_strict_inner(val.trim(), snap, visited, memo, budget, depth + 1) {
                ResolvedAddr::Any => {
                    visited.remove(&alias_key);
                    memo.insert(alias_key, ResolvedAddr::Any);
                    return ResolvedAddr::Any;
                }
                ResolvedAddr::Cidrs(mut v) => {
                    if out.len().saturating_add(v.len()) > MAX_ALIAS_MEMBERS {
                        visited.remove(&alias_key);
                        memo.insert(alias_key, ResolvedAddr::Unresolved(spec.to_string()));
                        return ResolvedAddr::Unresolved(spec.to_string());
                    }
                    out.append(&mut v);
                }
                ResolvedAddr::Unresolved(_) => {
                    visited.remove(&alias_key);
                    let res = ResolvedAddr::Unresolved(spec.to_string());
                    memo.insert(alias_key, res.clone());
                    return res;
                }
            }
        }
        visited.remove(&alias_key);
        let res = if out.is_empty() {
            ResolvedAddr::Unresolved(spec.to_string())
        } else {
            ResolvedAddr::Cidrs(out)
        };
        memo.insert(alias_key, res.clone());
        return res;
    }

    ResolvedAddr::Unresolved(spec.to_string())
}

/// Strict recursive port resolver honoring `alias.enabled` and rejecting any unknown/unresolved token.
pub fn resolve_ports_strict(spec: Option<&str>, snap: &FirewallSnapshot) -> StrictPorts {
    let Some(raw) = spec.map(str::trim) else {
        return StrictPorts::Any;
    };
    if raw.is_empty() || raw.eq_ignore_ascii_case("any") || raw == "*" {
        return StrictPorts::Any;
    }
    let mut visited = HashSet::new();
    let mut memo = HashMap::new();
    let mut budget = MAX_ALIAS_MEMBERS;
    let mut ranges = Vec::new();
    if !resolve_ports_strict_inner(raw, snap, &mut visited, &mut memo, &mut budget, 0, &mut ranges)
        || ranges.is_empty()
    {
        StrictPorts::Unresolved
    } else {
        StrictPorts::Ranges(ranges)
    }
}

fn resolve_ports_strict_inner(
    spec: &str,
    snap: &FirewallSnapshot,
    visited: &mut HashSet<String>,
    memo: &mut HashMap<String, Option<Vec<(u16, u16)>>>,
    budget: &mut usize,
    depth: usize,
    out: &mut Vec<(u16, u16)>,
) -> bool {
    if depth > MAX_ALIAS_DEPTH || *budget == 0 {
        return false;
    }
    let mut saw_token = false;
    for token in spec.split([',', ' ', '\n', '\r']) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        saw_token = true;
        if let Some((a, b)) = t.split_once('-').or_else(|| t.split_once(':')) {
            if let (Some(p1), Some(p2)) = (parse_single_port(a), parse_single_port(b)) {
                if *budget == 0 {
                    return false;
                }
                *budget -= 1;
                out.push((p1.min(p2), p1.max(p2)));
                continue;
            }
            return false;
        }
        if let Some(p) = parse_single_port(t) {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            out.push((p, p));
            continue;
        }
        if let Some(alias) = snap
            .aliases
            .values()
            .find(|a| a.name.eq_ignore_ascii_case(t))
        {
            if !alias.enabled || alias.values.is_empty() {
                return false;
            }
            let key = alias.name.to_lowercase();
            if let Some(cached) = memo.get(&key) {
                match cached {
                    Some(v) if v.len() <= *budget => {
                        *budget -= v.len();
                        out.extend_from_slice(v);
                        continue;
                    }
                    _ => return false,
                }
            }
            if !visited.insert(key.clone()) {
                return false;
            }
            let mut local = Vec::new();
            for val in &alias.values {
                if !resolve_ports_strict_inner(val, snap, visited, memo, budget, depth + 1, &mut local)
                {
                    visited.remove(&key);
                    memo.insert(key, None);
                    return false;
                }
            }
            visited.remove(&key);
            if local.is_empty() || out.len().saturating_add(local.len()) > MAX_ALIAS_MEMBERS {
                memo.insert(key, None);
                return false;
            }
            out.extend_from_slice(&local);
            memo.insert(key, Some(local));
            continue;
        }
        return false;
    }
    saw_token
}

pub fn cidrs_overlap(a: &[IpNet], b: &[IpNet]) -> bool {
    a.iter().any(|na| {
        let ta = na.trunc();
        b.iter().any(|nb| {
            let tb = nb.trunc();
            ta.contains(&tb.network()) || tb.contains(&ta.network())
        })
    })
}

pub fn port_ranges_overlap(a: &[(u16, u16)], b: &[(u16, u16)]) -> bool {
    a.iter()
        .any(|(alo, ahi)| b.iter().any(|(blo, bhi)| *alo <= *bhi && *blo <= *ahi))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Alias, Platform};

    #[test]
    fn strict_alias_resolver_bounds_diamond_dag_and_depth() {
        let mut snap = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "test".into(),
            hostname: "fw".into(),
            captured_at: "2026-12-24".into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            rules: vec![],
            active_states: None,
            state_limit: None,
            hosts: vec![],
        };
        // 24-level diamond DAG (would be 2^24 expansions without memoization/budget!)
        snap.aliases.insert(
            "a0".into(),
            Alias {
                name: "a0".into(),
                alias_type: "host".into(),
                values: vec!["10.0.0.1".into()],
                description: "".into(),
                enabled: true,
            },
        );
        for i in 1..=24 {
            let prev = format!("a{}", i - 1);
            let name = format!("a{i}");
            snap.aliases.insert(
                name.clone(),
                Alias {
                    name,
                    alias_type: "host".into(),
                    values: vec![prev.clone(), prev],
                    description: "".into(),
                    enabled: true,
                },
            );
        }
        assert!(matches!(
            resolve_address_strict("a24", &snap),
            ResolvedAddr::Unresolved(_)
        ));
    }
}

