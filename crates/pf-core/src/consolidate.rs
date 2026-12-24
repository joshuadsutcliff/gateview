use crate::model::*;
use crate::resolve::{
    ResolvedAddr, StrictPorts, cidrs_overlap, port_ranges_overlap, resolve_address_strict,
    resolve_ports_strict,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsolidationKind {
    PortMerge,
    SrcHostMerge,
    DstHostMerge,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsolidationCandidate {
    pub id: String,
    pub kind: ConsolidationKind,
    pub interface: String,
    pub floating: bool,
    pub action: RuleAction,
    pub protocol: String,
    pub rule_ids: Vec<String>,
    pub rule_orders: Vec<usize>,
    pub rules_saved: usize,
    pub merged_rule: FilterRule,
    pub proposed_alias: Alias,
    pub summary: String,
    pub caveat: String,
}

/// Deterministically finds safe firewall rule consolidation candidates without violating pf
/// evaluation order or widening access across intervening conflicting rules.
///
/// Safety invariants:
/// 1. Only enabled, non-automatic, non-`Match` rules are considered.
/// 2. Candidate rules must match exactly on `(floating, interface, action, direction, ip_family,
///    quick, protocol, src_not, dst_not, src_port, gateway, log)` and differ on exactly ONE
///    mergeable dimension (`dst_port`, `src`, or `dst`), skipping exact duplicates.
/// 3. Negated dimensions (`src_not`/`dst_not`), wildcards (`any`/`0.0.0.0/0`), unresolved aliases,
///    and disabled aliases are NEVER merged.
/// 4. Non-consecutive `!quick` merges are forbidden (pf last-match semantics).
/// 5. For non-consecutive `quick` rules, moving rule `B` up to anchor `A` is allowed ONLY IF
///    every intervening enabled rule `M` between `A` and `B` in `eval_order` on an overlapping
///    interface/direction/family is either compatible (`M.action == B.action && M.quick &&
///    M.gateway == B.gateway && M.log == B.log`) OR provably disjoint from `B` via strict
///    resolvers (`resolve_address_strict` / `resolve_ports_strict`).
pub fn find_consolidation_candidates(snap: &FirewallSnapshot) -> Vec<ConsolidationCandidate> {
    let user_rules: Vec<&FilterRule> = snap
        .rules
        .iter()
        .filter(|r| !r.automatic && r.enabled)
        .collect();

    // FreeBSD pf evaluates floating rules first; other platforms evaluate strictly in sequential order.
    let eval_order: Vec<&FilterRule> = if snap.platform.uses_floating_first() {
        let mut out: Vec<&FilterRule> = user_rules.iter().copied().filter(|r| r.floating).collect();
        out.extend(user_rules.iter().copied().filter(|r| !r.floating));
        out
    } else {
        user_rules
    };

    let mut used_indices: HashSet<usize> = HashSet::new();
    let mut used_alias_names: HashSet<String> = snap
        .aliases
        .keys()
        .map(|k| k.to_ascii_lowercase())
        .collect();
    let mut candidates: Vec<ConsolidationCandidate> = Vec::new();

    for i in 0..eval_order.len() {
        if used_indices.contains(&i) {
            continue;
        }
        let anchor = eval_order[i];
        if anchor.action == RuleAction::Match {
            continue;
        }

        // Try dimensions in priority order: PortMerge, DstHostMerge, SrcHostMerge
        for kind in [
            ConsolidationKind::PortMerge,
            ConsolidationKind::DstHostMerge,
            ConsolidationKind::SrcHostMerge,
        ] {
            if !rule_eligible_for_kind(anchor, &kind, snap) {
                continue;
            }

            let mut group_indices = vec![i];
            let mut seen_dim_values: BTreeSet<String> = BTreeSet::new();
            seen_dim_values.insert(dim_key(anchor, &kind));

            for j in (i + 1)..eval_order.len() {
                if used_indices.contains(&j) {
                    continue;
                }
                let cand = eval_order[j];
                if !rules_compatible_for_kind(anchor, cand, &kind, snap) {
                    continue;
                }
                let dk = dim_key(cand, &kind);
                if seen_dim_values.contains(&dk) {
                    // Exact duplicate on the merge dimension; leave for DUPLICATE_RULE finding
                    continue;
                }
                // Verify safe hoisting of `cand` (index j) up to `anchor` (index i) across all
                // intervening rules not already in `group_indices`.
                if !can_safely_hoist(&eval_order, i, j, &group_indices, snap) {
                    continue;
                }
                seen_dim_values.insert(dk);
                group_indices.push(j);
            }

            if group_indices.len() >= 2
                && let Some(candidate) = build_candidate(
                    candidates.len() + 1,
                    kind,
                    &group_indices,
                    &eval_order,
                    snap,
                    &mut used_alias_names,
                )
            {
                for &idx in &group_indices {
                    used_indices.insert(idx);
                }
                candidates.push(candidate);
                break;
            }
        }
    }

    candidates
}

fn is_port_bearing_proto(proto: &str) -> bool {
    matches!(
        proto.trim().to_ascii_lowercase().as_str(),
        "tcp" | "udp" | "tcp/udp"
    )
}

fn rule_eligible_for_kind(r: &FilterRule, kind: &ConsolidationKind, snap: &FirewallSnapshot) -> bool {
    match kind {
        ConsolidationKind::PortMerge => {
            is_port_bearing_proto(&r.protocol)
                && matches!(
                    resolve_ports_strict(r.dst_port.as_deref(), snap),
                    StrictPorts::Ranges(_)
                )
        }
        ConsolidationKind::SrcHostMerge => {
            !r.src_not && is_concrete_host_or_net(&r.src, snap)
        }
        ConsolidationKind::DstHostMerge => {
            !r.dst_not && is_concrete_host_or_net(&r.dst, snap)
        }
    }
}

fn is_concrete_host_or_net(spec: &str, snap: &FirewallSnapshot) -> bool {
    match resolve_address_strict(spec, snap) {
        ResolvedAddr::Cidrs(nets) => !nets.is_empty(),
        ResolvedAddr::Any | ResolvedAddr::Unresolved(_) => false,
    }
}

fn rules_compatible_for_kind(
    a: &FilterRule,
    b: &FilterRule,
    kind: &ConsolidationKind,
    snap: &FirewallSnapshot,
) -> bool {
    if a.floating != b.floating
        || !a.interface.trim().eq_ignore_ascii_case(b.interface.trim())
        || a.action != b.action
        || a.direction != b.direction
        || a.ip_family != b.ip_family
        || a.quick != b.quick
        || !a.protocol.trim().eq_ignore_ascii_case(b.protocol.trim())
        || a.src_not != b.src_not
        || a.dst_not != b.dst_not
        || norm_opt(a.src_port.as_deref()) != norm_opt(b.src_port.as_deref())
        || norm_opt(a.gateway.as_deref()) != norm_opt(b.gateway.as_deref())
        || a.log != b.log
    {
        return false;
    }

    if !rule_eligible_for_kind(b, kind, snap) {
        return false;
    }

    match kind {
        ConsolidationKind::PortMerge => {
            a.src.trim().eq_ignore_ascii_case(b.src.trim())
                && a.dst.trim().eq_ignore_ascii_case(b.dst.trim())
                && norm_opt(a.dst_port.as_deref()) != norm_opt(b.dst_port.as_deref())
        }
        ConsolidationKind::SrcHostMerge => {
            a.dst.trim().eq_ignore_ascii_case(b.dst.trim())
                && norm_opt(a.dst_port.as_deref()) == norm_opt(b.dst_port.as_deref())
                && !a.src.trim().eq_ignore_ascii_case(b.src.trim())
                && same_address_family(&a.src, &b.src, snap)
        }
        ConsolidationKind::DstHostMerge => {
            a.src.trim().eq_ignore_ascii_case(b.src.trim())
                && norm_opt(a.dst_port.as_deref()) == norm_opt(b.dst_port.as_deref())
                && !a.dst.trim().eq_ignore_ascii_case(b.dst.trim())
                && same_address_family(&a.dst, &b.dst, snap)
        }
    }
}

fn same_address_family(spec_a: &str, spec_b: &str, snap: &FirewallSnapshot) -> bool {
    let (ResolvedAddr::Cidrs(na), ResolvedAddr::Cidrs(nb)) = (
        resolve_address_strict(spec_a, snap),
        resolve_address_strict(spec_b, snap),
    ) else {
        return false;
    };
    let a_v4 = na.iter().all(|n| matches!(n, ipnet::IpNet::V4(_)));
    let a_v6 = na.iter().all(|n| matches!(n, ipnet::IpNet::V6(_)));
    let b_v4 = nb.iter().all(|n| matches!(n, ipnet::IpNet::V4(_)));
    let b_v6 = nb.iter().all(|n| matches!(n, ipnet::IpNet::V6(_)));
    (a_v4 && b_v4) || (a_v6 && b_v6)
}

fn dim_key(r: &FilterRule, kind: &ConsolidationKind) -> String {
    match kind {
        ConsolidationKind::PortMerge => r
            .dst_port
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
        ConsolidationKind::SrcHostMerge => r.src.trim().to_ascii_lowercase(),
        ConsolidationKind::DstHostMerge => r.dst.trim().to_ascii_lowercase(),
    }
}

fn norm_opt(s: Option<&str>) -> Option<String> {
    s.map(|x| x.trim().to_ascii_lowercase())
        .filter(|x| !x.is_empty())
}

/// Checks whether rule at `target_idx` can be safely moved up to `anchor_idx` without changing
/// evaluation semantics for ANY packet relative to intervening rules `m` in `(anchor_idx..target_idx)`.
fn can_safely_hoist(
    eval_order: &[&FilterRule],
    anchor_idx: usize,
    target_idx: usize,
    already_in_group: &[usize],
    snap: &FirewallSnapshot,
) -> bool {
    let target = eval_order[target_idx];
    for (mid_idx, mid) in eval_order
        .iter()
        .enumerate()
        .take(target_idx)
        .skip(anchor_idx + 1)
    {
        if already_in_group.contains(&mid_idx) {
            continue;
        }
        // Check if `mid` even applies to overlapping traffic scope (interface, direction, ip_family)
        if !interfaces_overlap(mid, target) {
            continue;
        }
        if !directions_overlap(&mid.direction, &target.direction) {
            continue;
        }
        if !families_overlap(&mid.ip_family, &target.ip_family) {
            continue;
        }

        // For non-quick rules (pf last-match), NEVER allow non-consecutive merges across any
        // intervening rule on an overlapping interface/direction/family.
        if !target.quick || !mid.quick {
            return false;
        }

        // If `mid` has identical action, quick, gateway, and log, moving `target` above `mid`
        // yields the exact same terminal decision and side effects.
        let same_outcome = mid.action == target.action
            && mid.action != RuleAction::Match
            && norm_opt(mid.gateway.as_deref()) == norm_opt(target.gateway.as_deref())
            && mid.log == target.log;
        if same_outcome {
            continue;
        }

        // Otherwise `mid` conflicts (different action, Match, different gateway/log):
        // We MUST strictly prove `mid` and `target` are completely disjoint!
        if !rules_provably_disjoint(mid, target, snap) {
            return false;
        }
    }
    true
}

fn interfaces_overlap(a: &FilterRule, b: &FilterRule) -> bool {
    if (a.floating && a.interface.trim().eq_ignore_ascii_case("floating"))
        || (b.floating && b.interface.trim().eq_ignore_ascii_case("floating"))
    {
        return true;
    }
    let a_set: Vec<String> = a
        .interface
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    b.interface
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .any(|bi| a_set.iter().any(|ai| ai == &bi))
}

fn directions_overlap(a: &Direction, b: &Direction) -> bool {
    *a == Direction::Any || *b == Direction::Any || a == b
}

fn families_overlap(a: &IpFamily, b: &IpFamily) -> bool {
    *a == IpFamily::Inet46 || *b == IpFamily::Inet46 || a == b
}

fn protocols_overlap(a: &str, b: &str) -> bool {
    let al = a.trim().to_ascii_lowercase();
    let bl = b.trim().to_ascii_lowercase();
    if al.is_empty() || al == "any" || al == "*" || bl.is_empty() || bl == "any" || bl == "*" {
        return true;
    }
    if al == bl {
        return true;
    }
    if al == "tcp/udp" {
        return bl == "tcp" || bl == "udp";
    }
    if bl == "tcp/udp" {
        return al == "tcp" || al == "udp";
    }
    false
}

/// Returns `true` ONLY when we can mathematically prove no packet can match both `a` and `b`.
/// Any negated address, unresolved alias, or disabled alias conservatively returns `false`.
fn rules_provably_disjoint(a: &FilterRule, b: &FilterRule, snap: &FirewallSnapshot) -> bool {
    if !families_overlap(&a.ip_family, &b.ip_family) {
        return true;
    }
    if !protocols_overlap(&a.protocol, &b.protocol) {
        return true;
    }

    // Strict source disjointness
    if !a.src_not
        && !b.src_not
        && let (ResolvedAddr::Cidrs(na), ResolvedAddr::Cidrs(nb)) = (
            resolve_address_strict(&a.src, snap),
            resolve_address_strict(&b.src, snap),
        )
        && !cidrs_overlap(&na, &nb)
    {
        return true;
    }

    // Strict destination disjointness
    if !a.dst_not
        && !b.dst_not
        && let (ResolvedAddr::Cidrs(na), ResolvedAddr::Cidrs(nb)) = (
            resolve_address_strict(&a.dst, snap),
            resolve_address_strict(&b.dst, snap),
        )
        && !cidrs_overlap(&na, &nb)
    {
        return true;
    }

    // Strict destination port disjointness (only when both are port-bearing and concrete)
    if is_port_bearing_proto(&a.protocol)
        && is_port_bearing_proto(&b.protocol)
        && let (StrictPorts::Ranges(pa), StrictPorts::Ranges(pb)) = (
            resolve_ports_strict(a.dst_port.as_deref(), snap),
            resolve_ports_strict(b.dst_port.as_deref(), snap),
        )
        && !port_ranges_overlap(&pa, &pb)
    {
        return true;
    }

    false
}

fn build_candidate(
    seq: usize,
    kind: ConsolidationKind,
    group_indices: &[usize],
    eval_order: &[&FilterRule],
    snap: &FirewallSnapshot,
    used_alias_names: &mut HashSet<String>,
) -> Option<ConsolidationCandidate> {
    let rules: Vec<&FilterRule> = group_indices.iter().map(|&i| eval_order[i]).collect();
    let anchor = rules[0];

    let iface_tag: String = anchor
        .interface
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(10)
        .collect();
    let iface_tag = if iface_tag.is_empty() {
        "Rule".to_string()
    } else {
        iface_tag.to_uppercase()
    };

    let (alias_prefix, alias_type, values, summary) = match kind {
        ConsolidationKind::PortMerge => {
            let mut vals: BTreeSet<String> = BTreeSet::new();
            for r in &rules {
                if let StrictPorts::Ranges(ranges) =
                    resolve_ports_strict(r.dst_port.as_deref(), snap)
                {
                    for (lo, hi) in ranges {
                        if lo == hi {
                            vals.insert(lo.to_string());
                        } else {
                            vals.insert(format!("{lo}:{hi}"));
                        }
                    }
                }
            }
            if vals.len() < 2 {
                return None;
            }
            let list: Vec<String> = vals.into_iter().collect();
            let sum = format!(
                "Merge {} {} {} rules on {} ({} → {}) differing only by port ({})",
                rules.len(),
                anchor.protocol.to_uppercase(),
                format!("{:?}", anchor.action).to_uppercase(),
                anchor.interface,
                anchor.src,
                anchor.dst,
                list.join(", ")
            );
            (format!("GV_Ports_{iface_tag}"), "port", list, sum)
        }
        ConsolidationKind::SrcHostMerge => {
            let mut vals: BTreeSet<String> = BTreeSet::new();
            let mut has_net = false;
            for r in &rules {
                if let ResolvedAddr::Cidrs(nets) = resolve_address_strict(&r.src, snap) {
                    for n in nets {
                        let is_host = (matches!(n, ipnet::IpNet::V4(_)) && n.prefix_len() == 32)
                            || (matches!(n, ipnet::IpNet::V6(_)) && n.prefix_len() == 128);
                        if is_host {
                            vals.insert(n.addr().to_string());
                        } else {
                            has_net = true;
                            vals.insert(n.trunc().to_string());
                        }
                    }
                }
            }
            if vals.len() < 2 {
                return None;
            }
            let list: Vec<String> = vals.into_iter().collect();
            let sum = format!(
                "Merge {} {} rules on {} targeting {} ({}) differing only by source ({})",
                rules.len(),
                format!("{:?}", anchor.action).to_uppercase(),
                anchor.interface,
                anchor.dst,
                anchor.dst_port.as_deref().unwrap_or(&anchor.protocol),
                list.join(", ")
            );
            (
                format!("GV_Src_{iface_tag}"),
                if has_net { "network" } else { "host" },
                list,
                sum,
            )
        }
        ConsolidationKind::DstHostMerge => {
            let mut vals: BTreeSet<String> = BTreeSet::new();
            let mut has_net = false;
            for r in &rules {
                if let ResolvedAddr::Cidrs(nets) = resolve_address_strict(&r.dst, snap) {
                    for n in nets {
                        let is_host = (matches!(n, ipnet::IpNet::V4(_)) && n.prefix_len() == 32)
                            || (matches!(n, ipnet::IpNet::V6(_)) && n.prefix_len() == 128);
                        if is_host {
                            vals.insert(n.addr().to_string());
                        } else {
                            has_net = true;
                            vals.insert(n.trunc().to_string());
                        }
                    }
                }
            }
            if vals.len() < 2 {
                return None;
            }
            let list: Vec<String> = vals.into_iter().collect();
            let sum = format!(
                "Merge {} {} rules on {} from {} ({}) differing only by destination ({})",
                rules.len(),
                format!("{:?}", anchor.action).to_uppercase(),
                anchor.interface,
                anchor.src,
                anchor.dst_port.as_deref().unwrap_or(&anchor.protocol),
                list.join(", ")
            );
            (
                format!("GV_Dst_{iface_tag}"),
                if has_net { "network" } else { "host" },
                list,
                sum,
            )
        }
    };

    // Allocate a deterministic non-colliding alias name
    let mut suffix = seq;
    let alias_name = loop {
        let candidate_name = format!("{alias_prefix}_{suffix}");
        if used_alias_names.insert(candidate_name.to_ascii_lowercase()) {
            break candidate_name;
        }
        suffix += 1;
    };

    let rule_ids: Vec<String> = rules.iter().map(|r| r.id.clone()).collect();
    let rule_orders: Vec<usize> = rules.iter().map(|r| r.order).collect();
    let order_list: String = rule_orders
        .iter()
        .map(|o| format!("#{o}"))
        .collect::<Vec<_>>()
        .join(", ");

    let proposed_alias = Alias {
        name: alias_name.clone(),
        alias_type: alias_type.to_string(),
        values,
        description: format!("Proposed Gateview consolidation alias for rules {order_list}"),
        enabled: true,
    };

    let mut merged_rule = anchor.clone();
    match kind {
        ConsolidationKind::PortMerge => {
            merged_rule.dst_port = Some(alias_name.clone());
        }
        ConsolidationKind::SrcHostMerge => {
            merged_rule.src = alias_name.clone();
        }
        ConsolidationKind::DstHostMerge => {
            merged_rule.dst = alias_name.clone();
        }
    }
    let merged_desc = if anchor.description.is_empty() {
        format!("Consolidated rules {order_list}")
    } else {
        format!("{} [Consolidated {order_list}]", anchor.description)
    };
    merged_rule.description = merged_desc;

    // Combine stats across merged rules only if all have stats; otherwise clear to None
    if rules.iter().all(|r| r.stats.is_some()) {
        let mut combined = RuleStats::default();
        for r in &rules {
            if let Some(st) = &r.stats {
                combined.evaluations = combined.evaluations.max(st.evaluations);
                combined.packets = combined.packets.saturating_add(st.packets);
                combined.bytes = combined.bytes.saturating_add(st.bytes);
                combined.states = combined.states.saturating_add(st.states);
            }
        }
        merged_rule.stats = Some(combined);
    } else {
        merged_rule.stats = None;
    }

    Some(ConsolidationCandidate {
        id: format!("cons-{seq}"),
        kind,
        interface: anchor.interface.clone(),
        floating: anchor.floating,
        action: anchor.action.clone(),
        protocol: anchor.protocol.clone(),
        rules_saved: rule_ids.len() - 1,
        rule_ids,
        rule_orders,
        merged_rule,
        proposed_alias,
        summary,
        caveat: "Verify none of the merged or intervening rules rely on unmodeled pf attributes (schedules, tags, state limits, DSCP, or TCP flags) and create the proposed alias before applying to production.".to_string(),
    })
}
