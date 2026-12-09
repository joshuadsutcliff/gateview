use crate::model::FirewallSnapshot;
use ipnet::IpNet;
use std::collections::HashSet;
use std::net::IpAddr;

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
    if lower.is_empty() || lower == "any" || lower == "*" || lower == "0.0.0.0/0" || lower == "::/0"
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

