use crate::activity::{RuleActivity, RuleActivityStatus};
use crate::model::*;
use crate::resolve::{ResolvedAddr, resolve_address};
use std::collections::{BTreeSet, HashMap};

pub fn build_zone_matrix(snap: &FirewallSnapshot) -> ZoneMatrix {
    let mut zones: Vec<String> = snap.interfaces.iter().map(|i| i.id.clone()).collect();
    if zones.is_empty() {
        let mut set = BTreeSet::new();
        for r in &snap.rules {
            if !r.floating && !r.interface.is_empty() {
                set.insert(r.interface.clone());
            }
        }
        zones = set.into_iter().collect();
    }
    zones.push("any".to_string());

    let include_out = snap.platform.is_host_firewall();

    // FreeBSD pf evaluates floating rules first; other platforms evaluate strictly in sequential order.
    let ordered_rules: Vec<&FilterRule> = if snap.platform.uses_floating_first() {
        let mut out: Vec<&FilterRule> = snap
            .rules
            .iter()
            .filter(|r| {
                r.enabled
                    && !r.automatic
                    && (include_out || r.direction != Direction::Out)
                    && r.floating
            })
            .collect();
        out.extend(snap.rules.iter().filter(|r| {
            r.enabled
                && !r.automatic
                && (include_out || r.direction != Direction::Out)
                && !r.floating
        }));
        out
    } else {
        snap.rules
            .iter()
            .filter(|r| r.enabled && !r.automatic && (include_out || r.direction != Direction::Out))
            .collect()
    };

    let mut cells = Vec::new();
    for src_z in &zones {
        if src_z == "any" {
            continue;
        }
        for dst_z in &zones {
            let mut pass_rules = 0usize;
            let mut block_rules = 0usize;
            let mut allow_all = false;
            let mut ports = BTreeSet::new();
            let mut packets = 0u64;
            let mut backing_rule_ids = Vec::new();

            for r in &ordered_rules {
                let on_src = (r.floating && r.interface == "floating")
                    || r.interface
                        .split(',')
                        .any(|p| p.trim().eq_ignore_ascii_case(src_z));
                if !on_src {
                    continue;
                }
                if !dst_matches_zone(&r.dst, dst_z, snap) {
                    continue;
                }
                if let Some(st) = &r.stats {
                    packets += st.packets;
                }
                let covers_all_src = crate::resolve::addr_subset_of(src_z, false, &r.src, r.src_not, snap);
                let covers_all_dst = if dst_z == "any" {
                    matches!(resolve_address(&r.dst, snap), ResolvedAddr::Any)
                } else {
                    crate::resolve::addr_subset_of(dst_z, false, &r.dst, r.dst_not, snap)
                };
                let covers_all_proto_port =
                    r.protocol.eq_ignore_ascii_case("any") && r.dst_port.is_none();

                match r.action {
                    RuleAction::Pass => {
                        pass_rules += 1;
                        backing_rule_ids.push(r.id.clone());
                        if let Some(p) = &r.dst_port {
                            ports.insert(format!("{}/{}", r.protocol, p));
                        } else if r.protocol.eq_ignore_ascii_case("any") {
                            allow_all = true;
                            ports.insert("any".into());
                        } else {
                            ports.insert(r.protocol.clone());
                        }
                        if r.quick && covers_all_src && covers_all_dst && covers_all_proto_port {
                            break; // Terminal quick pass-all: lower rules are shadowed for this zone pair
                        }
                    }
                    RuleAction::Block | RuleAction::Reject => {
                        block_rules += 1;
                        backing_rule_ids.push(r.id.clone());
                        if r.quick && covers_all_src && covers_all_dst && covers_all_proto_port {
                            break; // Terminal quick block-all: lower rules are shadowed for this zone pair
                        }
                    }
                    RuleAction::Match => {}
                }
            }

            let status = if pass_rules == 0 && block_rules > 0 {
                MatrixStatus::Blocked
            } else if pass_rules == 0 {
                MatrixStatus::ImplicitDeny
            } else if allow_all && block_rules == 0 {
                MatrixStatus::AllowAll
            } else {
                MatrixStatus::AllowPartial
            };

            cells.push(MatrixCell {
                src_zone: src_z.clone(),
                dst_zone: dst_z.clone(),
                status,
                pass_rules,
                block_rules,
                ports: ports.into_iter().take(6).collect(),
                packets,
                backing_rule_ids,
            });
        }
    }

    ZoneMatrix { zones, cells }
}

pub fn build_topology_graph(snap: &FirewallSnapshot, matrix: &ZoneMatrix) -> TopologyGraph {
    build_topology_graph_with_activity(snap, matrix, None)
}

#[derive(Default)]
struct EdgeAccumulator {
    ports: BTreeSet<String>,
    rule_count: usize,
    packets: u64,
    bytes: u64,
    has_stats: bool,
    active_rules: usize,
    zero_hit_rules: usize,
    max_decay_days: Option<u32>,
}

pub fn build_topology_graph_with_activity(
    snap: &FirewallSnapshot,
    _matrix: &ZoneMatrix,
    activity: Option<&HashMap<String, RuleActivity>>,
) -> TopologyGraph {
    let mut nodes = Vec::new();
    let mut rule_counts: HashMap<String, usize> = HashMap::new();
    let mut pkt_counts: HashMap<String, u64> = HashMap::new();

    for r in &snap.rules {
        if r.automatic {
            continue;
        }
        for iface in r.interface.split(',') {
            let k = iface.trim().to_lowercase();
            *rule_counts.entry(k.clone()).or_default() += 1;
            if let Some(st) = &r.stats {
                *pkt_counts.entry(k).or_default() += st.packets;
            }
        }
    }

    for iface in &snap.interfaces {
        let lower_id = iface.id.to_lowercase();
        let lower_name = iface.name.to_lowercase();
        let kind = if lower_id == "wan"
            || lower_name.contains("wan")
            || (snap.platform == Platform::UniFi && lower_id == "external")
        {
            "wan"
        } else if lower_name.contains("vpn")
            || lower_name.contains("wg")
            || iface.device.starts_with("wg")
            || iface.device.eq_ignore_ascii_case("tailscale")
        {
            "vpn"
        } else if lower_name.contains("iot") || lower_name.contains("guest") || lower_name.contains("dmz") {
            "untrusted"
        } else if iface.vlan_tag.is_some() {
            "vlan"
        } else {
            "lan"
        };
        nodes.push(GraphNode {
            id: iface.id.clone(),
            label: iface.name.clone(),
            device: iface.device.clone(),
            cidr: iface.cidr.clone(),
            kind: kind.into(),
            rule_count: *rule_counts.get(&lower_id).unwrap_or(&0),
            packets: *pkt_counts.get(&lower_id).unwrap_or(&0),
        });
    }

    // Add "any" / Internet node
    nodes.push(GraphNode {
        id: "any".into(),
        label: "Internet / Any".into(),
        device: "0.0.0.0/0".into(),
        cidr: Some("0.0.0.0/0".into()),
        kind: "external".into(),
        rule_count: 0,
        packets: 0,
    });

    // Build crisp, non-spaghetti edges directly from explicit destinations (plus single edge to "any" for wildcards)
    let mut edge_acc: HashMap<(String, String, bool), EdgeAccumulator> = HashMap::new();
    let iface_ids: Vec<String> = snap.interfaces.iter().map(|i| i.id.clone()).collect();

    let include_out = snap.platform.is_host_firewall();

    for r in &snap.rules {
        if !r.enabled || r.automatic || (!include_out && r.direction == Direction::Out) {
            continue;
        }
        let is_pass = r.action == RuleAction::Pass;
        let is_block = r.action == RuleAction::Block || r.action == RuleAction::Reject;
        if !is_pass && !is_block {
            continue;
        }

        let src_zones: Vec<String> = if r.floating && r.interface.eq_ignore_ascii_case("floating") {
            iface_ids.clone()
        } else {
            r.interface
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };

        let dst_lower = r.dst.trim().to_lowercase();
        let target_zones: Vec<String> = if dst_lower == "any"
            || dst_lower == "*"
            || dst_lower == "0.0.0.0/0"
            || dst_lower == "::/0"
        {
            vec!["any".to_string()]
        } else if dst_lower == "rfc1918" {
            // Map RFC1918 rules to all non-WAN internal zones so isolation blocks
            // targeting SERVERS/MGMT/MEDIA are visible instead of collapsing to LAN only.
            iface_ids
                .iter()
                .filter(|z| !z.eq_ignore_ascii_case("wan"))
                .cloned()
                .collect()
        } else {
            iface_ids
                .iter()
                .filter(|z| dst_matches_explicit(&r.dst, z, snap))
                .cloned()
                .collect()
        };

        let port_label = if let Some(p) = &r.dst_port {
            p.clone()
        } else if r.protocol.eq_ignore_ascii_case("any") {
            "any".to_string()
        } else {
            r.protocol.clone()
        };
        let pkts = r.stats.as_ref().map(|s| s.packets).unwrap_or(0);
        let bytes = r.stats.as_ref().map(|s| s.bytes).unwrap_or(0);
        let rule_has_stats = r.stats.is_some();
        let act_opt = activity.and_then(|m| m.get(&r.id));
        let is_zero = match act_opt {
            Some(a) => a.status == RuleActivityStatus::ZeroHit,
            None => rule_has_stats && pkts == 0,
        };
        let is_active = match act_opt {
            Some(a) => matches!(a.status, RuleActivityStatus::Active | RuleActivityStatus::LowHit),
            None => rule_has_stats && pkts > 0,
        };
        let rule_decay = act_opt.and_then(|a| a.decay_days);

        for sz in &src_zones {
            for tz in &target_zones {
                if sz.eq_ignore_ascii_case(tz) {
                    continue;
                }
                let entry = edge_acc
                    .entry((sz.clone(), tz.clone(), is_pass))
                    .or_default();
                entry.ports.insert(port_label.clone());
                entry.rule_count += 1;
                entry.packets = entry.packets.saturating_add(pkts);
                entry.bytes = entry.bytes.saturating_add(bytes);
                if rule_has_stats {
                    entry.has_stats = true;
                }
                if is_active {
                    entry.active_rules += 1;
                }
                if is_zero {
                    entry.zero_hit_rules += 1;
                }
                if let Some(d) = rule_decay {
                    entry.max_decay_days = Some(entry.max_decay_days.map_or(d, |cur| cur.max(d)));
                }
            }
        }
    }

    let mut edges: Vec<GraphEdge> = edge_acc
        .into_iter()
        .map(|((source, target, is_pass), acc)| {
            let all_zero_hit = acc.has_stats
                && acc.rule_count > 0
                && acc.zero_hit_rules == acc.rule_count
                && acc.packets == 0;
            GraphEdge {
                id: format!("{source}->{target}:{}", if is_pass { "pass" } else { "block" }),
                source,
                target,
                action: if is_pass { RuleAction::Pass } else { RuleAction::Block },
                ports: acc.ports.into_iter().take(4).collect(),
                rule_count: acc.rule_count,
                packets: acc.packets,
                bytes: acc.bytes,
                has_stats: acc.has_stats,
                active_rules: acc.active_rules,
                zero_hit_rules: acc.zero_hit_rules,
                max_decay_days: acc.max_decay_days,
                all_zero_hit,
            }
        })
        .collect();
    edges.sort_by(|a, b| a.id.cmp(&b.id));

    TopologyGraph { nodes, edges }
}

fn zone_target_nets(target_iface: &Interface, snap: &FirewallSnapshot) -> Vec<ipnet::IpNet> {
    if let Some(target_cidr_s) = &target_iface.cidr
        && let Ok(target_net) = target_cidr_s.parse::<ipnet::IpNet>()
    {
        return vec![target_net.trunc()];
    }
    if let Some(alias) = snap.aliases.values().find(|a| {
        a.enabled
            && a.alias_type.eq_ignore_ascii_case("zone_network")
            && (a.name.eq_ignore_ascii_case(&target_iface.id)
                || a.name.eq_ignore_ascii_case(&target_iface.name))
    }) {
        return alias
            .values
            .iter()
            .filter_map(|v| v.trim().parse::<ipnet::IpNet>().ok().map(|n| n.trunc()))
            .collect();
    }
    Vec::new()
}

fn dst_matches_explicit(dst_spec: &str, dst_zone: &str, snap: &FirewallSnapshot) -> bool {
    let lower = dst_spec.trim().to_lowercase();
    if lower == "any" || lower == "*" || lower == "0.0.0.0/0" || lower == "::/0" {
        return false;
    }
    if lower == dst_zone.to_lowercase()
        || lower == format!("{}ip", dst_zone.to_lowercase())
        || lower == format!("{} net", dst_zone.to_lowercase())
    {
        return true;
    }
    let Some(target_iface) = snap
        .interfaces
        .iter()
        .find(|i| i.id.eq_ignore_ascii_case(dst_zone))
    else {
        return false;
    };
    let target_nets = zone_target_nets(target_iface, snap);
    if target_nets.is_empty() {
        return false;
    }
    match resolve_address(dst_spec, snap) {
        ResolvedAddr::Any => false,
        ResolvedAddr::Cidrs(nets) => nets.iter().any(|n| {
            target_nets
                .iter()
                .any(|t| t.contains(&n.addr()) || n.trunc().contains(&t.addr()))
        }),
        ResolvedAddr::Unresolved(_) => false,
    }
}

fn dst_matches_zone(dst_spec: &str, dst_zone: &str, snap: &FirewallSnapshot) -> bool {
    let lower = dst_spec.trim().to_lowercase();
    if dst_zone == "any" {
        return lower == "any" || lower == "*" || lower == "0.0.0.0/0" || lower == "::/0";
    }
    if lower == "any" || lower == "*" {
        return true;
    }
    if lower == dst_zone.to_lowercase()
        || lower == format!("{}ip", dst_zone.to_lowercase())
        || lower == format!("{} net", dst_zone.to_lowercase())
    {
        return true;
    }
    // Check if resolved destination CIDR overlaps the target interface CIDR (or UniFi zone_network alias)
    let Some(target_iface) = snap
        .interfaces
        .iter()
        .find(|i| i.id.eq_ignore_ascii_case(dst_zone))
    else {
        return false;
    };
    let target_nets = zone_target_nets(target_iface, snap);
    if target_nets.is_empty() {
        return false;
    }
    match resolve_address(dst_spec, snap) {
        ResolvedAddr::Any => true,
        ResolvedAddr::Cidrs(nets) => nets.iter().any(|n| {
            target_nets
                .iter()
                .any(|t| t.contains(&n.addr()) || n.trunc().contains(&t.addr()))
        }),
        ResolvedAddr::Unresolved(_) => false,
    }
}
