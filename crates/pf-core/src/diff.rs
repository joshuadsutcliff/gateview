use crate::model::*;
use std::collections::HashMap;

pub fn diff_snapshots(old: &FirewallSnapshot, new: &FirewallSnapshot) -> SnapshotDiff {
    let old_map: HashMap<&str, &FilterRule> = old.rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let new_map: HashMap<&str, &FilterRule> = new.rules.iter().map(|r| (r.id.as_str(), r)).collect();

    let mut added_rules = Vec::new();
    let mut removed_rules = Vec::new();
    let mut modified_rules = Vec::new();

    for r in &new.rules {
        if let Some(prev) = old_map.get(r.id.as_str()) {
            let mut changes = Vec::new();
            if prev.enabled != r.enabled {
                changes.push(format!("enabled: {} -> {}", prev.enabled, r.enabled));
            }
            if prev.action != r.action {
                changes.push(format!("action: {:?} -> {:?}", prev.action, r.action));
            }
            if prev.src != r.src {
                changes.push(format!("src: {} -> {}", prev.src, r.src));
            }
            if prev.dst != r.dst {
                changes.push(format!("dst: {} -> {}", prev.dst, r.dst));
            }
            if prev.dst_port != r.dst_port {
                changes.push(format!("dst_port: {:?} -> {:?}", prev.dst_port, r.dst_port));
            }
            if prev.protocol != r.protocol {
                changes.push(format!("protocol: {} -> {}", prev.protocol, r.protocol));
            }
            if !changes.is_empty() {
                modified_rules.push(RuleChange {
                    rule_id: r.id.clone(),
                    interface: r.interface.clone(),
                    description: r.description.clone(),
                    changes,
                });
            }
        } else {
            added_rules.push(r.clone());
        }
    }

    for r in &old.rules {
        if !new_map.contains_key(r.id.as_str()) {
            removed_rules.push(r.clone());
        }
    }

    let added_aliases = new
        .aliases
        .keys()
        .filter(|k| !old.aliases.contains_key(*k))
        .cloned()
        .collect();
    let removed_aliases = old
        .aliases
        .keys()
        .filter(|k| !new.aliases.contains_key(*k))
        .cloned()
        .collect();

    SnapshotDiff {
        added_rules,
        removed_rules,
        modified_rules,
        added_aliases,
        removed_aliases,
    }
}
