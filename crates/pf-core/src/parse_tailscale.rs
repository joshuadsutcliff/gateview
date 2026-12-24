use crate::hosts::{HostDirectory, HostRecord, HostSource, split_host_and_domain, validate_host_record};
use crate::model::*;
use crate::parse_xml::ParseError;
use ipnet::IpNet;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

/// Strict single-pass O(N) HuJSON -> strict JSON sanitizer.
///
/// Strips `//` line comments, `/* ... */` block comments, and single trailing commas before
/// `}` or `]` outside quoted strings, while rejecting unterminated strings/block comments
/// and preserving syntax errors like `[,]` or `[1,,]` for `serde_json` to reject.
pub fn sanitize_hujson(input: &str) -> Result<String, ParseError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        InString { escaped: bool },
        InLineComment,
        InBlockComment,
    }

    let trimmed_bom = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut out = String::with_capacity(trimmed_bom.len());
    let mut chars = trimmed_bom.chars().peekable();
    let mut state = State::Normal;
    let mut last_sig: Option<char> = None;
    let mut pending_comma = false;

    while let Some(c) = chars.next() {
        match state {
            State::InString { escaped } => {
                out.push(c);
                if escaped {
                    state = State::InString { escaped: false };
                } else if c == '\\' {
                    state = State::InString { escaped: true };
                } else if c == '"' {
                    state = State::Normal;
                    last_sig = Some('"');
                }
            }
            State::InLineComment => {
                if c == '\n' {
                    out.push('\n');
                    state = State::Normal;
                }
            }
            State::InBlockComment => {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    out.push(' ');
                    state = State::Normal;
                } else if c == '\n' {
                    out.push('\n');
                }
            }
            State::Normal => {
                if c == '/' && chars.peek() == Some(&'/') {
                    chars.next();
                    state = State::InLineComment;
                    continue;
                }
                if c == '/' && chars.peek() == Some(&'*') {
                    chars.next();
                    state = State::InBlockComment;
                    continue;
                }
                if c.is_whitespace() {
                    out.push(c);
                    continue;
                }

                if pending_comma {
                    let is_valid_trailing = (c == '}' || c == ']')
                        && !matches!(last_sig, None | Some('[') | Some('{') | Some(','));
                    if !is_valid_trailing {
                        out.push(',');
                        last_sig = Some(',');
                    }
                    pending_comma = false;
                }

                if c == ',' {
                    pending_comma = true;
                    continue;
                }

                out.push(c);
                if c == '"' {
                    state = State::InString { escaped: false };
                } else {
                    last_sig = Some(c);
                }
            }
        }
    }

    match state {
        State::InString { .. } => {
            return Err(ParseError::InvalidFormat {
                format: "Tailscale HuJSON",
                detail: "Unterminated string literal".to_string(),
            });
        }
        State::InBlockComment => {
            return Err(ParseError::InvalidFormat {
                format: "Tailscale HuJSON",
                detail: "Unterminated block comment (missing '*/')".to_string(),
            });
        }
        State::Normal | State::InLineComment => {}
    }

    if pending_comma {
        // Preserve stray root-level trailing comma so serde_json rejects it cleanly.
        out.push(',');
    }

    Ok(out)
}

const MAX_TAILSCALE_RULES: usize = 20_000;

fn split_tailscale_dst(raw: &str) -> (String, Option<String>) {
    let s = raw.trim();
    if s == "*" || s == "*:*" {
        return ("any".to_string(), None);
    }
    // Bare IPv6 address or CIDR without `:port` suffix
    if s.parse::<IpAddr>().is_ok() || s.parse::<IpNet>().is_ok() {
        return (s.to_string(), None);
    }
    // Handle bracketed IPv6 e.g. [fd7a:115c:a1e0::1]:443 or [fd7a:115c:a1e0::1]:*
    if let Some(rest) = s.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .map(str::trim)
            .filter(|p| !p.is_empty() && *p != "*")
            .map(str::to_string);
        return (host.to_string(), port);
    }
    if let Some((target, port_raw)) = s.rsplit_once(':') {
        let t = target.trim();
        let p = port_raw.trim();
        // Guard against splitting bare identity selectors like `tag:servers`, `group:ops`,
        // or `autogroup:internet` when a partial/malformed ACL omits `:port`.
        let looks_like_bare_identity =
            matches!(t.to_ascii_lowercase().as_str(), "tag" | "group" | "autogroup")
                && p != "*"
                && !p
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '-' || c == ',');
        if looks_like_bare_identity {
            return (s.to_string(), None);
        }
        let target_norm = if t.is_empty() || t == "*" {
            "any".to_string()
        } else {
            t.to_string()
        };
        let port_norm = if p.is_empty() || p == "*" {
            None
        } else {
            Some(p.to_string())
        };
        return (target_norm, port_norm);
    }
    (s.to_string(), None)
}

fn parse_grant_ip_spec(raw: &str) -> (String, Option<String>) {
    let s = raw.trim();
    if s.is_empty() || s == "*" {
        return ("any".to_string(), None);
    }
    if let Some((proto, port)) = s.split_once(':') {
        let p_norm = proto.trim().to_ascii_lowercase();
        let proto_final = if p_norm.is_empty() || p_norm == "*" {
            "any".to_string()
        } else {
            p_norm
        };
        let port_trim = port.trim();
        let port_opt = if port_trim.is_empty() || port_trim == "*" {
            None
        } else {
            Some(port_trim.to_string())
        };
        return (proto_final, port_opt);
    }
    let lower = s.to_ascii_lowercase();
    if matches!(lower.as_str(), "tcp" | "udp" | "icmp" | "icmpv4" | "icmpv6" | "sctp") {
        return (lower, None);
    }
    ("tcp/udp".to_string(), Some(s.to_string()))
}

fn is_tailscale_identity(selector: &str) -> bool {
    let lower = selector.trim().to_ascii_lowercase();
    lower.starts_with("group:")
        || lower.starts_with("tag:")
        || lower.starts_with("autogroup:")
        || (lower.contains('@') && !lower.contains(' '))
}

fn derive_tailscale_hostname(filename: &str, client_name: &str) -> String {
    let client = client_name.trim();
    if !client.is_empty() {
        return client.to_string();
    }
    let stem = filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename)
        .split('.')
        .next()
        .unwrap_or("")
        .trim();
    if !stem.is_empty()
        && !stem.eq_ignore_ascii_case("policy")
        && !stem.eq_ignore_ascii_case("uploaded-config")
    {
        stem.to_string()
    } else {
        "tailscale-tailnet".to_string()
    }
}

pub fn parse_tailscale_policy(
    input: &str,
    filename: &str,
    client_name: &str,
    captured_at: &str,
) -> Result<FirewallSnapshot, ParseError> {
    let clean_json = sanitize_hujson(input)?;
    let root: Value = serde_json::from_str(&clean_json).map_err(|e| ParseError::InvalidFormat {
        format: "Tailscale HuJSON",
        detail: e.to_string(),
    })?;
    let Some(obj) = root.as_object() else {
        return Err(ParseError::InvalidFormat {
            format: "Tailscale HuJSON",
            detail: "Policy document must be a JSON object".to_string(),
        });
    };

    let mut aliases: HashMap<String, Alias> = HashMap::new();
    let mut raw_hosts: Vec<HostRecord> = Vec::new();
    let mut host_cidr_map: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();

    // 1. Parse `hosts` map: hostname -> IP or CIDR
    if let Some(hosts_obj) = obj.get("hosts").and_then(Value::as_object) {
        for (name, val) in hosts_obj {
            let Some(addr_raw) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let is_cidr = addr_raw.parse::<IpNet>().is_ok();
            let ip_only = addr_raw.parse::<IpAddr>().ok();
            let (ip_opt, cidr_opt, alias_type) = if let Some(ip) = ip_only {
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                (Some(ip.to_string()), Some(format!("{ip}/{prefix}")), "host")
            } else if is_cidr {
                let net: IpNet = addr_raw.parse().unwrap();
                let single_ip = if (net.addr().is_ipv4() && net.prefix_len() == 32)
                    || (net.addr().is_ipv6() && net.prefix_len() == 128)
                {
                    Some(net.addr().to_string())
                } else {
                    None
                };
                (single_ip, Some(net.to_string()), "network")
            } else {
                (None, None, "host")
            };

            host_cidr_map.insert(name.to_ascii_lowercase(), (ip_opt.clone(), cidr_opt.clone()));

            aliases.insert(
                name.clone(),
                Alias {
                    name: name.clone(),
                    alias_type: alias_type.to_string(),
                    values: vec![addr_raw.to_string()],
                    description: "Tailscale policy host".to_string(),
                    enabled: true,
                },
            );

            if let Some(ip_str) = ip_opt {
                let (h, d) = split_host_and_domain(name);
                if let Ok(rec) = validate_host_record(HostRecord {
                    ip: ip_str,
                    hostname: h,
                    domain: d,
                    source: HostSource::ConfigDhcp,
                    mac: None,
                    notes: "Tailscale policy host".to_string(),
                }) {
                    raw_hosts.push(rec);
                }
            }
        }
    }

    // 2. Parse `groups` map: group:name -> [member emails]
    if let Some(groups_obj) = obj.get("groups").and_then(Value::as_object) {
        for (group_name, val) in groups_obj {
            let members: Vec<String> = val
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let desc = if members.is_empty() {
                "Tailscale group".to_string()
            } else {
                format!("Tailscale group ({} members)", members.len())
            };
            aliases.insert(
                group_name.clone(),
                Alias {
                    name: group_name.clone(),
                    alias_type: "tailscale_identity".to_string(),
                    values: members,
                    description: desc,
                    enabled: true,
                },
            );
        }
    }

    // 3. Parse `tagOwners`: tag:name -> [owner groups/users] (store owners in description, NOT values)
    if let Some(tags_obj) = obj.get("tagOwners").and_then(Value::as_object) {
        for (tag_name, val) in tags_obj {
            let owners: Vec<String> = val
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let desc = if owners.is_empty() {
                "Tailscale tag".to_string()
            } else {
                format!("Tailscale tag (owners: {})", owners.join(", "))
            };
            aliases.insert(
                tag_name.clone(),
                Alias {
                    name: tag_name.clone(),
                    alias_type: "tailscale_identity".to_string(),
                    values: Vec::new(),
                    description: desc,
                    enabled: true,
                },
            );
        }
    }

    let mut zone_order: Vec<String> = Vec::new();
    let mut zone_seen: HashSet<String> = HashSet::new();
    let mut register_zone = |z: &str, aliases: &mut HashMap<String, Alias>| {
        let trimmed = z.trim();
        if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("any") {
            return;
        }
        let lower = trimmed.to_ascii_lowercase();
        if zone_seen.insert(lower) {
            zone_order.push(trimmed.to_string());
        }
        if is_tailscale_identity(trimmed)
            && !aliases.keys().any(|k| k.eq_ignore_ascii_case(trimmed))
        {
            aliases.insert(
                trimmed.to_string(),
                Alias {
                    name: trimmed.to_string(),
                    alias_type: "tailscale_identity".to_string(),
                    values: Vec::new(),
                    description: "Tailscale identity selector".to_string(),
                    enabled: true,
                },
            );
        }
    };

    let mut rules: Vec<FilterRule> = Vec::new();

    // 4. Parse legacy `acls`
    if let Some(acls) = obj.get("acls").and_then(Value::as_array) {
        for (acl_idx, entry) in acls.iter().enumerate() {
            let Some(eo) = entry.as_object() else {
                continue;
            };
            let action = match eo
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("accept")
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "accept" | "allow" | "pass" => RuleAction::Pass,
                "reject" => RuleAction::Reject,
                _ => RuleAction::Block,
            };
            let proto = eo
                .get("proto")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "*")
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| "any".to_string());
            let srcs: Vec<String> = eo
                .get("src")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let dsts: Vec<String> = eo
                .get("dst")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();

            for (si, raw_src) in srcs.iter().enumerate() {
                let is_wild_src = raw_src == "*" || raw_src.eq_ignore_ascii_case("any");
                if !is_wild_src {
                    register_zone(raw_src, &mut aliases);
                }
                for (di, raw_dst) in dsts.iter().enumerate() {
                    if rules.len() >= MAX_TAILSCALE_RULES {
                        return Err(ParseError::InvalidFormat {
                            format: "Tailscale HuJSON",
                            detail: format!(
                                "Expanded ACL/Grant rule count exceeds maximum limit of {MAX_TAILSCALE_RULES}"
                            ),
                        });
                    }
                    let (dst_target, dst_port) = split_tailscale_dst(raw_dst);
                    if dst_target != "any" {
                        register_zone(&dst_target, &mut aliases);
                    }
                    let order = rules.len() + 1;
                    let (interface, floating, src_field) = if is_wild_src {
                        ("floating".to_string(), true, "any".to_string())
                    } else {
                        (raw_src.clone(), false, raw_src.clone())
                    };
                    let desc = format!(
                        "ACL #{}: {} -> {}{}",
                        acl_idx + 1,
                        raw_src,
                        dst_target,
                        dst_port.as_deref().map(|p| format!(":{p}")).unwrap_or_default()
                    );
                    rules.push(FilterRule {
                        id: format!("ts-acl-{}-{}-{}", acl_idx + 1, si + 1, di + 1),
                        order,
                        enabled: true,
                        floating,
                        automatic: false,
                        quick: true,
                        action: action.clone(),
                        interface,
                        direction: Direction::In,
                        ip_family: IpFamily::Inet46,
                        protocol: proto.clone(),
                        src: src_field,
                        src_not: false,
                        src_port: None,
                        dst: dst_target,
                        dst_not: false,
                        dst_port,
                        gateway: None,
                        log: false,
                        description: desc,
                        stats: None,
                    });
                }
            }
        }
    }

    // 5. Parse modern `grants`
    if let Some(grants) = obj.get("grants").and_then(Value::as_array) {
        for (g_idx, entry) in grants.iter().enumerate() {
            let Some(eo) = entry.as_object() else {
                continue;
            };
            let srcs: Vec<String> = eo
                .get("src")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let dsts: Vec<String> = eo
                .get("dst")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();

            let ip_specs: Vec<(String, Option<String>)> = eo
                .get("ip")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(parse_grant_ip_spec)
                        .collect()
                })
                .unwrap_or_default();

            let app_caps: Vec<String> = eo
                .get("app")
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            let app_suffix = if app_caps.is_empty() {
                String::new()
            } else {
                format!(" [app: {}]", app_caps.join(", "))
            };

            let effective_specs: Vec<(String, Option<String>)> = if !ip_specs.is_empty() {
                ip_specs
            } else if !app_caps.is_empty() {
                vec![("any".to_string(), None)]
            } else {
                continue;
            };

            // Group specs by protocol so multiple ports on same proto merge cleanly per (src, dst)
            let mut by_proto: BTreeMap<String, Vec<Option<String>>> = BTreeMap::new();
            for (proto, port) in effective_specs {
                by_proto.entry(proto).or_default().push(port);
            }

            for (si, raw_src) in srcs.iter().enumerate() {
                let is_wild_src = raw_src == "*" || raw_src.eq_ignore_ascii_case("any");
                if !is_wild_src {
                    register_zone(raw_src, &mut aliases);
                }
                for (di, raw_dst) in dsts.iter().enumerate() {
                    let dst_norm = if raw_dst == "*" || raw_dst.eq_ignore_ascii_case("any") {
                        "any".to_string()
                    } else {
                        register_zone(raw_dst, &mut aliases);
                        raw_dst.clone()
                    };
                    for (pi, (proto, ports)) in by_proto.iter().enumerate() {
                        if rules.len() >= MAX_TAILSCALE_RULES {
                            return Err(ParseError::InvalidFormat {
                                format: "Tailscale HuJSON",
                                detail: format!(
                                    "Expanded ACL/Grant rule count exceeds maximum limit of {MAX_TAILSCALE_RULES}"
                                ),
                            });
                        }
                        let dst_port = if ports.iter().any(Option::is_none) {
                            None
                        } else {
                            let joined: Vec<&str> = ports
                                .iter()
                                .filter_map(Option::as_deref)
                                .collect();
                            if joined.is_empty() {
                                None
                            } else {
                                Some(joined.join(","))
                            }
                        };
                        let order = rules.len() + 1;
                        let (interface, floating, src_field) = if is_wild_src {
                            ("floating".to_string(), true, "any".to_string())
                        } else {
                            (raw_src.clone(), false, raw_src.clone())
                        };
                        let desc = format!(
                            "Grant #{}: {} -> {}{}{}",
                            g_idx + 1,
                            raw_src,
                            dst_norm,
                            dst_port.as_deref().map(|p| format!(":{p}")).unwrap_or_default(),
                            app_suffix
                        );
                        rules.push(FilterRule {
                            id: format!("ts-grant-{}-{}-{}-{}", g_idx + 1, si + 1, di + 1, pi + 1),
                            order,
                            enabled: true,
                            floating,
                            automatic: false,
                            quick: true,
                            action: RuleAction::Pass,
                            interface,
                            direction: Direction::In,
                            ip_family: IpFamily::Inet46,
                            protocol: proto.clone(),
                            src: src_field,
                            src_not: false,
                            src_port: None,
                            dst: dst_norm.clone(),
                            dst_not: false,
                            dst_port,
                            gateway: None,
                            log: false,
                            description: desc,
                            stats: None,
                        });
                    }
                }
            }
        }
    }

    // Build interfaces from registered zones
    let mut interfaces: Vec<Interface> = Vec::with_capacity(zone_order.len());
    for z in zone_order {
        let (ip_address, cidr) = if let Some((ip_o, cidr_o)) =
            host_cidr_map.get(&z.to_ascii_lowercase())
        {
            (ip_o.clone(), cidr_o.clone())
        } else if let Ok(ip) = z.parse::<IpAddr>() {
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            (Some(ip.to_string()), Some(format!("{ip}/{prefix}")))
        } else if let Ok(net) = z.parse::<IpNet>() {
            let single = if (net.addr().is_ipv4() && net.prefix_len() == 32)
                || (net.addr().is_ipv6() && net.prefix_len() == 128)
            {
                Some(net.addr().to_string())
            } else {
                None
            };
            (single, Some(net.to_string()))
        } else {
            (None, None)
        };

        interfaces.push(Interface {
            id: z.clone(),
            name: z,
            device: "tailscale".to_string(),
            enabled: true,
            cidr,
            ip_address,
            vlan_tag: None,
            status: Some("policy".to_string()),
        });
    }

    let hosts = HostDirectory::from_records(raw_hosts).records;
    let hostname = derive_tailscale_hostname(filename, client_name);

    Ok(FirewallSnapshot {
        platform: Platform::Tailscale,
        source: format!("tailscale:{filename}"),
        hostname,
        captured_at: captured_at.to_string(),
        interfaces,
        aliases,
        nat_rules: Vec::new(),
        rules,
        active_states: None,
        state_limit: None,
        hosts,
    })
}
