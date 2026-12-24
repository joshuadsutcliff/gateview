use crate::model::*;
use crate::resolve::{ip_matches_spec, port_matches_spec};
use std::net::IpAddr;

pub fn simulate_packet(snap: &FirewallSnapshot, query: &PacketQuery) -> Result<SimulationResult, String> {
    let src_ip: IpAddr = query
        .src_ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid source IP: {}", query.src_ip))?;
    let mut dst_ip: IpAddr = query
        .dst_ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid destination IP: {}", query.dst_ip))?;
    let mut dst_port = query.dst_port;
    let proto = query.protocol.trim().to_lowercase();
    let ingress = query.ingress_interface.trim().to_lowercase();

    // Step 1: Check inbound NAT (rdr) rules on ingress interface
    let mut nat_match = None;
    for nat in &snap.nat_rules {
        if !nat.enabled {
            continue;
        }
        if !iface_matches(&nat.interface, &ingress) {
            continue;
        }
        if !proto_matches(&nat.protocol, &proto) {
            continue;
        }
        if !ip_matches_spec(src_ip, &nat.src, false, snap) {
            continue;
        }
        if !ip_matches_spec(dst_ip, &nat.dst, false, snap) {
            continue;
        }
        if !port_matches_spec(dst_port, nat.dst_port.as_deref(), snap) {
            continue;
        }
        if let Ok(new_ip) = nat.target.trim().parse::<IpAddr>() {
            dst_ip = new_ip;
            let new_port = nat
                .local_port
                .as_deref()
                .and_then(|p| p.parse::<u16>().ok())
                .or(dst_port);
            dst_port = new_port;
            nat_match = Some(NatMatch {
                rule_id: nat.id.clone(),
                description: nat.description.clone(),
                rewritten_dst: dst_ip.to_string(),
                rewritten_port: dst_port,
            });
            break;
        }
    }

    // Step 2: Build evaluation order. FreeBSD pf (OPNsense/pfSense) evaluates floating rules first,
    // then interface rules; all other vendors evaluate strictly in sequential rule order.
    let ordered: Vec<&FilterRule> = if snap.platform.uses_floating_first() {
        let mut out: Vec<&FilterRule> = snap
            .rules
            .iter()
            .filter(|r| {
                r.enabled
                    && !r.automatic
                    && r.floating
                    && (r.interface == "floating" || iface_matches(&r.interface, &ingress))
            })
            .collect();
        out.extend(snap.rules.iter().filter(|r| {
            r.enabled && !r.automatic && !r.floating && iface_matches(&r.interface, &ingress)
        }));
        out
    } else {
        snap.rules
            .iter()
            .filter(|r| {
                r.enabled
                    && !r.automatic
                    && ((r.floating && r.interface == "floating")
                        || iface_matches(&r.interface, &ingress))
            })
            .collect()
    };

    let mut trace = Vec::new();
    let mut last_match: Option<&FilterRule> = None;
    let include_out = snap.platform.is_host_firewall();

    for rule in ordered {
        if !include_out && rule.direction == Direction::Out {
            continue;
        }
        if !family_matches(&rule.ip_family, src_ip) {
            continue;
        }
        let (matched, reason) = evaluate_rule(rule, src_ip, dst_ip, &proto, query.src_port, dst_port, snap);
        trace.push(TraceStep {
            rule_id: rule.id.clone(),
            order: rule.order,
            interface: rule.interface.clone(),
            floating: rule.floating,
            action: rule.action.clone(),
            description: if rule.description.is_empty() {
                format!("{:?} {} -> {}", rule.action, rule.src, rule.dst)
            } else {
                rule.description.clone()
            },
            matched,
            reason,
        });

        if matched {
            if rule.action == RuleAction::Match {
                continue;
            }
            last_match = Some(rule);
            if rule.quick {
                return Ok(SimulationResult {
                    decision: rule.action.clone(),
                    implicit_default: false,
                    matched_rule_id: Some(rule.id.clone()),
                    matched_description: if rule.description.is_empty() {
                        format!("Rule #{} ({})", rule.order, rule.interface)
                    } else {
                        rule.description.clone()
                    },
                    nat_match,
                    trace,
                });
            }
        }
    }

    if let Some(rule) = last_match {
        Ok(SimulationResult {
            decision: rule.action.clone(),
            implicit_default: false,
            matched_rule_id: Some(rule.id.clone()),
            matched_description: if rule.description.is_empty() {
                format!("Rule #{} ({})", rule.order, rule.interface)
            } else {
                rule.description.clone()
            },
            nat_match,
            trace,
        })
    } else {
        Ok(SimulationResult {
            decision: RuleAction::Block,
            implicit_default: true,
            matched_rule_id: None,
            matched_description: "Implicit default deny (no rule matched)".to_string(),
            nat_match,
            trace,
        })
    }
}

fn evaluate_rule(
    rule: &FilterRule,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: &str,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    snap: &FirewallSnapshot,
) -> (bool, String) {
    if !proto_matches(&rule.protocol, proto) {
        return (false, format!("protocol mismatch (rule={}, pkt={})", rule.protocol, proto));
    }
    if !ip_matches_spec(src_ip, &rule.src, rule.src_not, snap) {
        let note = if crate::resolve::is_unresolved_addr(&rule.src, snap) {
            format!("source unresolved external/GeoIP alias ({})", rule.src)
        } else {
            format!("source mismatch (rule={})", rule.src)
        };
        return (false, note);
    }
    if !ip_matches_spec(dst_ip, &rule.dst, rule.dst_not, snap) {
        let note = if crate::resolve::is_unresolved_addr(&rule.dst, snap) {
            format!("destination unresolved external/GeoIP alias ({})", rule.dst)
        } else {
            format!("destination mismatch (rule={})", rule.dst)
        };
        return (false, note);
    }
    if !port_matches_spec(src_port, rule.src_port.as_deref(), snap) {
        return (
            false,
            format!(
                "source port mismatch (rule port={})",
                rule.src_port.as_deref().unwrap_or("any")
            ),
        );
    }
    if !port_matches_spec(dst_port, rule.dst_port.as_deref(), snap) {
        return (
            false,
            format!(
                "destination port mismatch (rule port={})",
                rule.dst_port.as_deref().unwrap_or("any")
            ),
        );
    }
    let quick_note = if rule.action == RuleAction::Match {
        "match (non-terminal)"
    } else if rule.quick {
        "quick (final)"
    } else {
        "non-quick (continues)"
    };
    (true, format!("matched, {quick_note}"))
}

fn iface_matches(rule_if: &str, query_if: &str) -> bool {
    rule_if
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(query_if))
}

fn proto_matches(rule_proto: &str, pkt_proto: &str) -> bool {
    let rp = rule_proto.trim().to_lowercase();
    if rp.is_empty() || rp == "any" || rp == "*" {
        return true;
    }
    if rp == "tcp/udp" {
        return pkt_proto == "tcp" || pkt_proto == "udp";
    }
    rp == pkt_proto
}

fn family_matches(fam: &IpFamily, ip: IpAddr) -> bool {
    match fam {
        IpFamily::Inet => ip.is_ipv4(),
        IpFamily::Inet6 => ip.is_ipv6(),
        IpFamily::Inet46 => true,
    }
}
