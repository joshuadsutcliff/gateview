use crate::model::*;
use crate::parse_xml::{parse_action, parse_direction, parse_ip_family};
use serde_json::Value;
use std::collections::HashMap;

pub fn parse_opnsense_api(
    host_label: &str,
    captured_at: &str,
    rules_json: &Value,
    aliases_json: &Value,
    stats_json: Option<&Value>,
    interfaces_json: Option<&Value>,
    states_json: Option<&Value>,
) -> FirewallSnapshot {
    // 1. Parse live rule stats keyed by normalized UUID (dashes stripped)
    let mut stats_map: HashMap<String, RuleStats> = HashMap::new();
    if let Some(st) = stats_json.and_then(|v| v.get("stats")).and_then(|v| v.as_object()) {
        for (k, v) in st {
            let norm = k.replace('-', "").to_lowercase();
            stats_map.insert(
                norm,
                RuleStats {
                    evaluations: v.get("evaluations").and_then(|x| x.as_u64()).unwrap_or(0),
                    packets: v.get("packets").and_then(|x| x.as_u64()).unwrap_or(0),
                    bytes: v.get("bytes").and_then(|x| x.as_u64()).unwrap_or(0),
                    states: v.get("states").and_then(|x| x.as_u64()).unwrap_or(0),
                },
            );
        }
    }

    // 2. Parse interfaces from /api/interfaces/overview/export
    let mut interfaces = Vec::new();
    if let Some(arr) = interfaces_json.and_then(|v| v.as_array()) {
        for item in arr {
            let id = item
                .get("identifier")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if id.is_empty() || id == "lo0" {
                continue;
            }
            let device = item
                .get("device")
                .and_then(|x| x.as_str())
                .unwrap_or(&id)
                .to_string();
            let name = item
                .get("description")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&id)
                .to_uppercase();
            let status = item
                .get("status")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            let cidr = item
                .get("addr4")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let ip_address = cidr
                .as_deref()
                .and_then(|c| c.split('/').next())
                .map(|s| s.to_string());
            let enabled = item.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
            interfaces.push(Interface {
                id,
                name,
                device,
                enabled,
                cidr,
                ip_address,
                vlan_tag: None,
                status,
            });
        }
    }

    // 3. Parse aliases from /api/firewall/alias/searchItem
    let mut aliases = HashMap::new();
    if let Some(rows) = aliases_json.get("rows").and_then(|v| v.as_array()) {
        for a in rows {
            let name = str_field(a, "name");
            if name.is_empty() {
                continue;
            }
            let content = str_field(a, "content");
            let values = content
                .split(|c: char| c == '\n' || c == ',' || c == '\r')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            aliases.insert(
                name.clone(),
                Alias {
                    name,
                    alias_type: str_field(a, "type"),
                    values,
                    description: str_field(a, "description"),
                    enabled: str_field(a, "enabled") != "0",
                },
            );
        }
    }

    // 4. Parse rules from /api/firewall/filter/searchRule
    let mut rules = Vec::new();
    if let Some(rows) = rules_json.get("rows").and_then(|v| v.as_array()) {
        for (idx, r) in rows.iter().enumerate() {
            let uuid = str_field(r, "uuid");
            let norm_uuid = uuid.replace('-', "").to_lowercase();
            let prio_str = str_field(r, "prio_group");
            let prio_group: u64 = prio_str.parse().unwrap_or(0);
            let automatic = prio_group < 300000 || !uuid.contains('-');
            let iface = str_field(r, "interface");
            let floating = !automatic && (prio_group == 300000 || iface.is_empty() || iface.contains(','));
            let interface = if iface.is_empty() {
                "floating".to_string()
            } else {
                iface
            };
            let src = non_empty(str_field(r, "source_net"), "any");
            let dst = non_empty(str_field(r, "destination_net"), "any");
            let src_port = opt_non_empty(str_field(r, "source_port"));
            let dst_port = opt_non_empty(str_field(r, "destination_port"));
            let gateway = opt_non_empty(str_field(r, "gateway"));
            let description = str_field(r, "description");
            let stats = stats_map.get(&norm_uuid).cloned();
            let quick_str = str_field(r, "quick");
            let quick = quick_str == "1" || quick_str.eq_ignore_ascii_case("true");

            rules.push(FilterRule {
                id: if uuid.is_empty() {
                    format!("api-rule-{}", idx + 1)
                } else {
                    uuid
                },
                order: idx + 1,
                enabled: str_field(r, "enabled") != "0",
                floating,
                automatic,
                quick,
                action: parse_action(&str_field(r, "action")),
                interface,
                direction: parse_direction(&str_field(r, "direction")),
                ip_family: parse_ip_family(&str_field(r, "ipprotocol")),
                protocol: non_empty(str_field(r, "protocol"), "any").to_lowercase(),
                src,
                src_not: str_field(r, "source_not") == "1",
                src_port,
                dst,
                dst_not: str_field(r, "destination_not") == "1",
                dst_port,
                gateway,
                log: str_field(r, "log") == "1",
                description,
                stats,
            });
        }
    }

    // 5. Active states
    let active_states = states_json
        .and_then(|v| v.get("current"))
        .and_then(|x| x.as_str().and_then(|s| s.parse().ok()).or_else(|| x.as_u64()));
    let state_limit = states_json
        .and_then(|v| v.get("limit"))
        .and_then(|x| x.as_str().and_then(|s| s.parse().ok()).or_else(|| x.as_u64()));

    FirewallSnapshot {
        platform: Platform::OpnSense,
        source: format!("opnsense-api:{host_label}"),
        hostname: host_label.to_string(),
        captured_at: captured_at.to_string(),
        interfaces,
        aliases,
        nat_rules: Vec::new(),
        rules,
        active_states,
        state_limit,
        hosts: Vec::new(),
    }
}

/// Parses optional OPNsense live DHCP leases and Unbound host overrides into normalized `HostRecord`s.
pub fn parse_opnsense_api_hosts(
    dhcp_json: Option<&Value>,
    unbound_json: Option<&Value>,
) -> Vec<crate::hosts::HostRecord> {
    let mut raw = Vec::new();
    if let Some(rows) = dhcp_json.and_then(|v| v.get("rows")).and_then(Value::as_array) {
        for row in rows {
            let ip = str_field(row, "address");
            let ip = if ip.is_empty() { str_field(row, "ip") } else { ip };
            let hostname = str_field(row, "hostname");
            if ip.is_empty() || hostname.is_empty() {
                continue;
            }
            let mac = opt_non_empty(str_field(row, "mac")).or_else(|| opt_non_empty(str_field(row, "hwaddr")));
            let notes = str_field(row, "descr");
            let (h, d) = crate::hosts::split_host_and_domain(&hostname);
            if let Ok(rec) = crate::hosts::validate_host_record(crate::hosts::HostRecord {
                ip,
                hostname: h,
                domain: d,
                source: crate::hosts::HostSource::OpnsenseApi,
                mac,
                notes,
            }) {
                raw.push(rec);
            }
        }
    }
    if let Some(rows) = unbound_json.and_then(|v| v.get("rows")).and_then(Value::as_array) {
        for row in rows {
            if str_field(row, "enabled") == "0" {
                continue;
            }
            let rr = str_field(row, "rr");
            if !rr.is_empty() && !rr.eq_ignore_ascii_case("A") && !rr.eq_ignore_ascii_case("AAAA") {
                continue;
            }
            let ip = str_field(row, "server");
            let ip = if ip.is_empty() { str_field(row, "ip") } else { ip };
            let hostname = str_field(row, "hostname");
            let domain = str_field(row, "domain");
            let notes = str_field(row, "description");
            if ip.is_empty() || hostname.is_empty() {
                continue;
            }
            if let Ok(rec) = crate::hosts::validate_host_record(crate::hosts::HostRecord {
                ip,
                hostname,
                domain,
                source: crate::hosts::HostSource::OpnsenseApi,
                mac: None,
                notes,
            }) {
                raw.push(rec);
            }
        }
    }
    crate::hosts::HostDirectory::from_records(raw).records
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn non_empty(s: String, fallback: &str) -> String {
    if s.is_empty() {
        fallback.to_string()
    } else {
        s
    }
}

fn opt_non_empty(s: String) -> Option<String> {
    if s.is_empty() || s.eq_ignore_ascii_case("any") {
        None
    } else {
        Some(s)
    }
}
