use crate::hosts::{HostDirectory, HostRecord, HostSource, split_host_and_domain, validate_host_record};
use crate::model::*;
use crate::parse_xml::ParseError;
use ipnet::IpNet;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

#[derive(Debug, Clone)]
struct UnifiNetwork {
    id: String,
    name: String,
    cidr: Option<String>,
    ip_address: Option<String>,
    vlan_tag: Option<u16>,
    zone_id: Option<String>,
    enabled: bool,
}

fn str_field<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(Value::as_str).map(str::trim)
            && !s.is_empty()
        {
            return Some(s);
        }
    }
    None
}

fn bool_field(obj: &serde_json::Map<String, Value>, keys: &[&str], default: bool) -> bool {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if let Some(b) = v.as_bool() {
                return b;
            }
            if let Some(s) = v.as_str() {
                let l = s.trim().to_ascii_lowercase();
                if matches!(l.as_str(), "true" | "1" | "yes" | "enabled") {
                    return true;
                }
                if matches!(l.as_str(), "false" | "0" | "no" | "disabled") {
                    return false;
                }
            }
        }
    }
    default
}

fn u16_field(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<u16> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if let Some(n) = v.as_u64().and_then(|x| u16::try_from(x).ok()) {
                return Some(n);
            }
            if let Some(s) = v.as_str().and_then(|x| x.trim().parse::<u16>().ok()) {
                return Some(s);
            }
        }
    }
    None
}

fn slugify_zone(name: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    out.trim_matches('_').to_string()
}

fn extract_gateway_ip(cidr_or_ip: &str) -> (Option<String>, Option<String>) {
    let t = cidr_or_ip.trim();
    if let Ok(net) = t.parse::<IpNet>() {
        let ip = net.addr().to_string();
        return (Some(ip), Some(net.trunc().to_string()));
    }
    if let Ok(ip) = t.parse::<IpAddr>() {
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        return (Some(ip.to_string()), Some(format!("{ip}/{prefix}")));
    }
    (None, None)
}

fn parse_unifi_action(raw: &str) -> RuleAction {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" | "accept" | "pass" => RuleAction::Pass,
        "reject" => RuleAction::Reject,
        _ => RuleAction::Block,
    }
}

fn parse_unifi_proto(raw: &str) -> String {
    let l = raw.trim().to_ascii_lowercase();
    match l.as_str() {
        "" | "all" | "any" | "*" => "any".to_string(),
        "tcp_udp" | "tcp+udp" | "both" => "tcp/udp".to_string(),
        _ => l,
    }
}

fn parse_unifi_ip_family(raw: Option<&str>) -> IpFamily {
    match raw.unwrap_or("ipv4").trim().to_ascii_lowercase().as_str() {
        "ipv6" | "inet6" => IpFamily::Inet6,
        "both" | "ipv4_and_ipv6" | "all" | "inet46" => IpFamily::Inet46,
        _ => IpFamily::Inet,
    }
}

fn extract_endpoint_spec(
    ep: Option<&serde_json::Map<String, Value>>,
    zone_lookup: &HashMap<String, String>,
    group_id_to_name: &HashMap<String, String>,
    net_id_to_cidr: &HashMap<String, String>,
) -> (Option<String>, Option<String>, Option<String>, bool) {
    let Some(o) = ep else {
        return (None, None, None, false);
    };

    let zone = str_field(o, &["zone_id", "zone", "zone_name"])
        .map(|z| {
            zone_lookup
                .get(&z.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| slugify_zone(z))
        });

    let negated = bool_field(o, &["match_opposite_ips", "negate", "not"], false);

    // Address resolution priority: explicit IPs -> address/network group -> network_ids -> None (defaults to zone)
    let mut addr_tokens: Vec<String> = Vec::new();
    if let Some(ips) = o.get("ips").and_then(Value::as_array) {
        for v in ips {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                addr_tokens.push(s.to_string());
            }
        }
    }
    if let Some(s) = str_field(o, &["ip", "ip_address", "address", "cidr"])
        && !s.eq_ignore_ascii_case("any")
    {
        addr_tokens.push(s.to_string());
    }
    if let Some(gid) = str_field(o, &["ip_group_id", "address_group_id", "network_group_id", "group_id"]) {
        let gname = group_id_to_name
            .get(&gid.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| gid.to_string());
        addr_tokens.push(gname);
    }
    if let Some(gids) = o.get("ip_group_ids").or_else(|| o.get("group_ids")).and_then(Value::as_array) {
        for v in gids {
            if let Some(gid) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let gname = group_id_to_name
                    .get(&gid.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| gid.to_string());
                addr_tokens.push(gname);
            }
        }
    }
    if addr_tokens.is_empty()
        && let Some(nids) = o.get("network_ids").and_then(Value::as_array)
    {
        for v in nids {
            if let Some(nid) = v.as_str().map(str::trim).filter(|s| !s.is_empty())
                && let Some(cidr) = net_id_to_cidr.get(&nid.to_ascii_lowercase())
            {
                addr_tokens.push(cidr.clone());
            }
        }
    }

    let addr = if addr_tokens.is_empty() {
        None
    } else {
        Some(addr_tokens.join(","))
    };

    // Port resolution: explicit port / ports / port_group_id
    let mut port_tokens: Vec<String> = Vec::new();
    if let Some(p) = str_field(o, &["port", "dst_port"])
        && !p.eq_ignore_ascii_case("any")
        && p != "*"
    {
        port_tokens.push(p.to_string());
    } else if let Some(pn) = u16_field(o, &["port", "dst_port"]) {
        port_tokens.push(pn.to_string());
    }
    if let Some(ports) = o.get("ports").and_then(Value::as_array) {
        for v in ports {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty() && *s != "*") {
                port_tokens.push(s.to_string());
            } else if let Some(n) = v.as_u64().and_then(|x| u16::try_from(x).ok()) {
                port_tokens.push(n.to_string());
            }
        }
    }
    if let Some(pg) = str_field(o, &["port_group_id", "port_group"]) {
        let gname = group_id_to_name
            .get(&pg.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| pg.to_string());
        port_tokens.push(gname);
    }

    let port = if port_tokens.is_empty() {
        None
    } else {
        Some(port_tokens.join(","))
    };

    (zone, addr, port, negated)
}

pub fn parse_unifi_json(
    input: &str,
    filename: &str,
    client_name: &str,
    captured_at: &str,
) -> Result<FirewallSnapshot, ParseError> {
    let clean = input.strip_prefix('\u{feff}').unwrap_or(input);
    let root: Value = serde_json::from_str(clean).map_err(|e| ParseError::InvalidFormat {
        format: "UniFi JSON",
        detail: e.to_string(),
    })?;
    let Some(obj) = root.as_object() else {
        return Err(ParseError::InvalidFormat {
            format: "UniFi JSON",
            detail: "UniFi export must be a JSON object".to_string(),
        });
    };

    let hostname = str_field(obj, &["hostname", "site_name", "site", "controller_name", "name"])
        .map(str::to_string)
        .or_else(|| {
            let c = client_name.trim();
            if !c.is_empty() {
                Some(c.to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "unifi-gateway".to_string());

    // 1. Parse networks / VLANs
    let mut networks: Vec<UnifiNetwork> = Vec::new();
    let mut net_id_to_cidr: HashMap<String, String> = HashMap::new();
    if let Some(nets_arr) = obj
        .get("networks")
        .or_else(|| obj.get("networkconf"))
        .and_then(Value::as_array)
    {
        for (idx, n) in nets_arr.iter().enumerate() {
            let Some(no) = n.as_object() else {
                continue;
            };
            let id = str_field(no, &["id", "_id", "name"])
                .map(str::to_string)
                .unwrap_or_else(|| format!("net-{}", idx + 1));
            let name = str_field(no, &["name", "descr", "id"])
                .unwrap_or(&id)
                .to_string();
            let raw_sub = str_field(no, &["subnet", "ip_subnet", "cidr"]);
            let (ip_address, cidr) = raw_sub.map(extract_gateway_ip).unwrap_or((None, None));
            let vlan_tag = u16_field(no, &["vlan", "vlan_id", "vlan_tag"]);
            let zone_id = str_field(no, &["zone_id", "zone"]).map(str::to_string);
            let enabled = bool_field(no, &["enabled"], true);

            if let Some(ref c) = cidr {
                net_id_to_cidr.insert(id.to_ascii_lowercase(), c.clone());
                net_id_to_cidr.insert(name.to_ascii_lowercase(), c.clone());
            }
            networks.push(UnifiNetwork {
                id,
                name,
                cidr,
                ip_address,
                vlan_tag,
                zone_id,
                enabled,
            });
        }
    }

    // 2. Parse aliases / groups (firewall_groups, port_groups, network_groups, address_groups)
    let mut aliases: HashMap<String, Alias> = HashMap::new();
    let mut group_id_to_name: HashMap<String, String> = HashMap::new();
    for key in [
        "firewall_groups",
        "firewallgroup",
        "groups",
        "port_groups",
        "network_groups",
        "address_groups",
    ] {
        let Some(arr) = obj.get(key).and_then(Value::as_array) else {
            continue;
        };
        let default_type = if key == "port_groups" { "port" } else { "network" };
        for g in arr {
            let Some(go) = g.as_object() else {
                continue;
            };
            let Some(name) = str_field(go, &["name", "id", "_id"]).map(str::to_string) else {
                continue;
            };
            if let Some(id) = str_field(go, &["id", "_id"]) {
                group_id_to_name.insert(id.to_ascii_lowercase(), name.clone());
            }
            group_id_to_name.insert(name.to_ascii_lowercase(), name.clone());

            let raw_type = str_field(go, &["group_type", "type"]).unwrap_or(default_type);
            let alias_type = match raw_type.to_ascii_lowercase().as_str() {
                "port-group" | "port" | "ports" => "port",
                "ipv6-address-group" | "address-group" | "host" => "host",
                _ => "network",
            };
            let values: Vec<String> = go
                .get("group_members")
                .or_else(|| go.get("members"))
                .or_else(|| go.get("values"))
                .or_else(|| go.get("ports"))
                .or_else(|| go.get("addresses"))
                .and_then(Value::as_array)
                .map(|vals| {
                    vals.iter()
                        .filter_map(|v| {
                            v.as_str()
                                .map(|s| s.trim().to_string())
                                .or_else(|| v.as_u64().map(|n| n.to_string()))
                        })
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let description = str_field(go, &["description", "descr"])
                .unwrap_or("")
                .to_string();
            let enabled = bool_field(go, &["enabled"], true);

            aliases.insert(
                name.clone(),
                Alias {
                    name,
                    alias_type: alias_type.to_string(),
                    values,
                    description,
                    enabled,
                },
            );
        }
    }

    // 3. Parse Zones -> Interfaces + zone_network aliases for multi-network zones
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut zone_lookup: HashMap<String, String> = HashMap::new(); // raw zone id/name -> canonical interface id
    let mut external_zone_id: Option<String> = None;

    if let Some(zones_arr) = obj
        .get("zones")
        .or_else(|| obj.get("firewall_zones"))
        .and_then(Value::as_array)
    {
        for (idx, z) in zones_arr.iter().enumerate() {
            let Some(zo) = z.as_object() else {
                continue;
            };
            let raw_id = str_field(zo, &["id", "_id", "name"])
                .map(str::to_string)
                .unwrap_or_else(|| format!("zone-{}", idx + 1));
            let name = str_field(zo, &["name", "id", "_id"])
                .unwrap_or(&raw_id)
                .to_string();
            let slug = slugify_zone(&name);
            let iface_id = if slug.is_empty() {
                slugify_zone(&raw_id)
            } else {
                slug
            };

            zone_lookup.insert(raw_id.to_ascii_lowercase(), iface_id.clone());
            zone_lookup.insert(name.to_ascii_lowercase(), iface_id.clone());
            zone_lookup.insert(iface_id.to_ascii_lowercase(), iface_id.clone());

            if matches!(iface_id.as_str(), "external" | "wan" | "wan1")
                && external_zone_id.is_none()
            {
                external_zone_id = Some(iface_id.clone());
            }

            // Collect member networks referenced either by zone.network_ids or network.zone_id
            let mut explicit_net_ids: HashSet<String> = HashSet::new();
            if let Some(nids) = zo
                .get("network_ids")
                .or_else(|| zo.get("networks"))
                .and_then(Value::as_array)
            {
                for v in nids {
                    if let Some(s) = v.as_str() {
                        explicit_net_ids.insert(s.trim().to_ascii_lowercase());
                    }
                }
            }
            let member_nets: Vec<&UnifiNetwork> = networks
                .iter()
                .filter(|n| {
                    explicit_net_ids.contains(&n.id.to_ascii_lowercase())
                        || explicit_net_ids.contains(&n.name.to_ascii_lowercase())
                        || n.zone_id.as_deref().is_some_and(|zid| {
                            zid.eq_ignore_ascii_case(&raw_id)
                                || zid.eq_ignore_ascii_case(&name)
                                || zid.eq_ignore_ascii_case(&iface_id)
                        })
                })
                .collect();

            let (cidr, ip_address, vlan_tag, device) = if member_nets.len() == 1 {
                let n = member_nets[0];
                let dev = n
                    .vlan_tag
                    .map(|v| format!("br0.{v}"))
                    .unwrap_or_else(|| format!("unifi-{}", iface_id));
                (n.cidr.clone(), n.ip_address.clone(), n.vlan_tag, dev)
            } else if member_nets.len() > 1 {
                let cidrs: Vec<String> = member_nets
                    .iter()
                    .filter_map(|n| n.cidr.clone())
                    .collect();
                if !cidrs.is_empty() {
                    aliases.insert(
                        iface_id.clone(),
                        Alias {
                            name: iface_id.clone(),
                            alias_type: "zone_network".to_string(),
                            values: cidrs,
                            description: format!(
                                "UniFi zone '{}' subnets ({} VLANs)",
                                name,
                                member_nets.len()
                            ),
                            enabled: true,
                        },
                    );
                }
                (None, None, None, format!("unifi-zone-{}", iface_id))
            } else {
                let fallback_cidr = str_field(zo, &["cidr", "subnet"]).map(extract_gateway_ip);
                let (ip, c) = fallback_cidr.unwrap_or((None, None));
                (c, ip, None, format!("unifi-zone-{}", iface_id))
            };

            interfaces.push(Interface {
                id: iface_id,
                name,
                device,
                enabled: bool_field(zo, &["enabled"], true),
                cidr,
                ip_address,
                vlan_tag,
                status: Some("up".to_string()),
            });
        }
    } else {
        // Fallback when no explicit `zones` array: create one Interface per network
        for n in &networks {
            let slug = slugify_zone(&n.name);
            let iface_id = if slug.is_empty() { n.id.clone() } else { slug };
            zone_lookup.insert(n.id.to_ascii_lowercase(), iface_id.clone());
            zone_lookup.insert(n.name.to_ascii_lowercase(), iface_id.clone());
            if matches!(iface_id.as_str(), "external" | "wan" | "wan1")
                && external_zone_id.is_none()
            {
                external_zone_id = Some(iface_id.clone());
            }
            interfaces.push(Interface {
                id: iface_id,
                name: n.name.clone(),
                device: n
                    .vlan_tag
                    .map(|v| format!("br0.{v}"))
                    .unwrap_or_else(|| "br0".to_string()),
                enabled: n.enabled,
                cidr: n.cidr.clone(),
                ip_address: n.ip_address.clone(),
                vlan_tag: n.vlan_tag,
                status: Some(if n.enabled { "up" } else { "disabled" }.to_string()),
            });
        }
    }

    // Ensure every zone referenced by policies exists
    let ensure_zone = |z_id: &str, ifaces: &mut Vec<Interface>| {
        if z_id.is_empty() || z_id == "any" || z_id == "floating" {
            return;
        }
        if !ifaces.iter().any(|i| i.id.eq_ignore_ascii_case(z_id)) {
            ifaces.push(Interface {
                id: z_id.to_string(),
                name: z_id.to_uppercase(),
                device: format!("unifi-zone-{z_id}"),
                enabled: true,
                cidr: None,
                ip_address: None,
                vlan_tag: None,
                status: Some("up".to_string()),
            });
        }
    };

    // 4. Parse ZBF policies / firewall rules
    let mut raw_policies: Vec<(i64, usize, &serde_json::Map<String, Value>)> = Vec::new();
    if let Some(pol_arr) = obj
        .get("policies")
        .or_else(|| obj.get("firewall_policies"))
        .or_else(|| obj.get("zone_policies"))
        .or_else(|| obj.get("firewallrule"))
        .and_then(Value::as_array)
    {
        for (idx, p) in pol_arr.iter().enumerate() {
            if let Some(po) = p.as_object() {
                let sort_idx = po
                    .get("index")
                    .or_else(|| po.get("rule_index"))
                    .and_then(Value::as_i64)
                    .unwrap_or(idx as i64);
                raw_policies.push((sort_idx, idx, po));
            }
        }
    }
    raw_policies.sort_by_key(|(si, idx, _)| (*si, *idx));

    let mut rules: Vec<FilterRule> = Vec::new();
    for (_, orig_idx, po) in raw_policies {
        let id = str_field(po, &["id", "_id"])
            .map(str::to_string)
            .unwrap_or_else(|| format!("unifi-pol-{}", orig_idx + 1));
        let enabled = bool_field(po, &["enabled"], true);
        let action = parse_unifi_action(str_field(po, &["action"]).unwrap_or("block"));
        let protocol = parse_unifi_proto(str_field(po, &["protocol"]).unwrap_or("all"));
        let ip_family = parse_unifi_ip_family(str_field(po, &["ip_version", "ipprotocol"]));
        let log = bool_field(po, &["logging", "log"], false);
        let description = str_field(po, &["name", "description", "descr"])
            .unwrap_or("")
            .to_string();

        let predefined = bool_field(po, &["predefined"], false);
        let conn_state = str_field(po, &["connection_state_type"]).unwrap_or("");
        let automatic = predefined
            && (conn_state.eq_ignore_ascii_case("RESPOND_ONLY")
                || description.to_ascii_lowercase().contains("return traffic"));

        let (src_zone_o, src_addr_o, src_port_o, src_not) = extract_endpoint_spec(
            po.get("source").and_then(Value::as_object),
            &zone_lookup,
            &group_id_to_name,
            &net_id_to_cidr,
        );
        let (dst_zone_o, dst_addr_o, dst_port_o, dst_not) = extract_endpoint_spec(
            po.get("destination").and_then(Value::as_object),
            &zone_lookup,
            &group_id_to_name,
            &net_id_to_cidr,
        );

        let flat_src_zone = str_field(po, &["src_zone", "source_zone"]).map(|z| {
            zone_lookup
                .get(&z.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| slugify_zone(z))
        });
        let flat_dst_zone = str_field(po, &["dst_zone", "destination_zone"]).map(|z| {
            zone_lookup
                .get(&z.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| slugify_zone(z))
        });

        let src_zone = src_zone_o.or(flat_src_zone);
        let dst_zone = dst_zone_o.or(flat_dst_zone);

        if let Some(ref sz) = src_zone {
            ensure_zone(sz, &mut interfaces);
        }
        if let Some(ref dz) = dst_zone {
            ensure_zone(dz, &mut interfaces);
        }

        let (interface, floating) = match src_zone {
            Some(ref sz) if !sz.is_empty() && sz != "any" => (sz.clone(), false),
            _ => ("floating".to_string(), true),
        };

        let is_src_external = external_zone_id
            .as_deref()
            .is_some_and(|ez| ez.eq_ignore_ascii_case(&interface))
            || interface.eq_ignore_ascii_case("external")
            || interface.eq_ignore_ascii_case("wan");
        let src = src_addr_o
            .or_else(|| str_field(po, &["src_address"]).map(str::to_string))
            .unwrap_or_else(|| {
                if is_src_external || floating {
                    "any".to_string()
                } else {
                    interface.clone()
                }
            });

        let dst_is_external = dst_zone.as_deref().is_some_and(|dz| {
            external_zone_id
                .as_deref()
                .is_some_and(|ez| ez.eq_ignore_ascii_case(dz))
                || dz.eq_ignore_ascii_case("external")
                || dz.eq_ignore_ascii_case("wan")
        });
        let dst = dst_addr_o
            .or_else(|| str_field(po, &["dst_address"]).map(str::to_string))
            .unwrap_or_else(|| {
                if dst_is_external {
                    "any".to_string()
                } else {
                    dst_zone.unwrap_or_else(|| "any".to_string())
                }
            });

        let dst_port = dst_port_o
            .or_else(|| str_field(po, &["dst_port"]).map(str::to_string))
            .filter(|p| !p.eq_ignore_ascii_case("any") && p != "*");

        let order = rules.len() + 1;
        rules.push(FilterRule {
            id,
            order,
            enabled,
            floating,
            automatic,
            quick: true,
            action,
            interface,
            direction: Direction::In,
            ip_family,
            protocol,
            src,
            src_not,
            src_port: src_port_o,
            dst,
            dst_not,
            dst_port,
            gateway: None,
            log,
            description,
            stats: None,
        });
    }

    // 5. Parse Port Forwards -> NatRules
    let mut nat_rules: Vec<NatRule> = Vec::new();
    let wan_iface = external_zone_id.unwrap_or_else(|| "external".to_string());
    if let Some(pf_arr) = obj
        .get("port_forwards")
        .or_else(|| obj.get("portforward"))
        .and_then(Value::as_array)
    {
        for (idx, pf) in pf_arr.iter().enumerate() {
            let Some(pfo) = pf.as_object() else {
                continue;
            };
            let id = str_field(pfo, &["id", "_id"])
                .map(str::to_string)
                .unwrap_or_else(|| format!("unifi-nat-{}", idx + 1));
            let enabled = bool_field(pfo, &["enabled"], true);
            let proto = parse_unifi_proto(str_field(pfo, &["proto", "protocol"]).unwrap_or("tcp"));
            let src = str_field(pfo, &["src", "source"])
                .unwrap_or("any")
                .to_string();
            let dst_port = str_field(pfo, &["dst_port", "external_port"])
                .map(str::to_string)
                .or_else(|| u16_field(pfo, &["dst_port", "external_port"]).map(|n| n.to_string()));
            let target = str_field(pfo, &["fwd", "forward_ip", "target"])
                .unwrap_or("")
                .to_string();
            let local_port = str_field(pfo, &["fwd_port", "forward_port", "local_port"])
                .map(str::to_string)
                .or_else(|| u16_field(pfo, &["fwd_port", "forward_port", "local_port"]).map(|n| n.to_string()));
            let description = str_field(pfo, &["name", "description", "descr"])
                .unwrap_or("")
                .to_string();
            if target.is_empty() {
                continue;
            }
            nat_rules.push(NatRule {
                id,
                interface: wan_iface.clone(),
                protocol: proto,
                src,
                dst: "any".to_string(),
                dst_port,
                target,
                local_port,
                description,
                enabled,
            });
        }
    }

    // 6. Parse fixed IPs / clients -> HostDirectory
    let mut raw_hosts: Vec<HostRecord> = Vec::new();
    for key in ["clients", "fixed_ips", "dhcp_reservations", "hosts"] {
        let Some(arr) = obj.get(key).and_then(Value::as_array) else {
            continue;
        };
        for c in arr {
            let Some(co) = c.as_object() else {
                continue;
            };
            let Some(ip) = str_field(co, &["fixed_ip", "ip", "ip_address"]) else {
                continue;
            };
            let Some(raw_host) = str_field(co, &["hostname", "name", "local_dns_record"]) else {
                continue;
            };
            let (h, d) = split_host_and_domain(raw_host);
            let mac = str_field(co, &["mac", "mac_address"]).map(str::to_string);
            let notes = str_field(co, &["note", "notes", "description"])
                .unwrap_or("UniFi fixed IP")
                .to_string();
            if let Ok(rec) = validate_host_record(HostRecord {
                ip: ip.to_string(),
                hostname: h,
                domain: d,
                source: HostSource::ConfigDhcp,
                mac,
                notes,
            }) {
                raw_hosts.push(rec);
            }
        }
    }

    let hosts = HostDirectory::from_records(raw_hosts).records;

    Ok(FirewallSnapshot {
        platform: Platform::UniFi,
        source: format!("unifi:{filename}"),
        hostname,
        captured_at: captured_at.to_string(),
        interfaces,
        aliases,
        nat_rules,
        rules,
        active_states: None,
        state_limit: None,
        hosts,
    })
}
