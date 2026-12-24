use crate::hosts::{HostDirectory, HostRecord, HostSource, split_host_and_domain, validate_host_record};
use crate::model::*;
use crate::parse_xml::ParseError;
use ipnet::IpNet;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Default, Clone)]
struct EdgeNode {
    /// Child blocks keyed by name -> Vec<(optional_arg, EdgeNode)>
    children: Vec<(String, Option<String>, EdgeNode)>,
    /// Leaf statements keyed by name -> Vec<values>
    leaves: Vec<(String, Vec<String>)>,
}

impl EdgeNode {
    fn child(&self, key: &str) -> Option<&EdgeNode> {
        self.children
            .iter()
            .find(|(k, _, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, _, n)| n)
    }

    fn children_named<'a>(&'a self, key: &'a str) -> Vec<(Option<&'a str>, &'a EdgeNode)> {
        self.children
            .iter()
            .filter(|(k, _, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, arg, n)| (arg.as_deref(), n))
            .collect()
    }

    fn leaf_first(&self, key: &str) -> Option<&str> {
        self.leaves
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .and_then(|(_, vals)| vals.first().map(String::as_str))
    }

    fn leaf_values(&self, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (k, vals) in &self.leaves {
            if k.eq_ignore_ascii_case(key) {
                if vals.is_empty() {
                    out.push(String::new());
                } else {
                    out.push(vals.join(" "));
                }
            }
        }
        out
    }

    fn has_leaf(&self, key: &str) -> bool {
        self.leaves.iter().any(|(k, _)| k.eq_ignore_ascii_case(key))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LBrace,
    RBrace,
    Newline,
    Word(String),
}

fn tokenize_edgeos(input: &str) -> Result<Vec<Tok>, ParseError> {
    let clean = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut tokens = Vec::new();
    let mut chars = clean.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' => continue,
            '\n' => tokens.push(Tok::Newline),
            '{' => tokens.push(Tok::LBrace),
            '}' => tokens.push(Tok::RBrace),
            '#' => {
                for ch in chars.by_ref() {
                    if ch == '\n' {
                        tokens.push(Tok::Newline);
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut closed = false;
                while let Some(ch) = chars.next() {
                    if ch == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        closed = true;
                        break;
                    }
                    if ch == '\n' {
                        tokens.push(Tok::Newline);
                    }
                }
                if !closed {
                    return Err(ParseError::InvalidFormat {
                        format: "EdgeOS/VyOS config.boot",
                        detail: "Unterminated '/*' block comment".to_string(),
                    });
                }
            }
            '"' => {
                let mut s = String::new();
                let mut esc = false;
                let mut closed = false;
                for ch in chars.by_ref() {
                    if esc {
                        s.push(ch);
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else if ch == '"' {
                        closed = true;
                        break;
                    } else {
                        s.push(ch);
                    }
                }
                if !closed {
                    return Err(ParseError::InvalidFormat {
                        format: "EdgeOS/VyOS config.boot",
                        detail: "Unterminated quoted string".to_string(),
                    });
                }
                tokens.push(Tok::Word(s));
            }
            other => {
                let mut w = String::new();
                w.push(other);
                while let Some(&next) = chars.peek() {
                    if next.is_whitespace() || matches!(next, '{' | '}' | '#' | '"') {
                        break;
                    }
                    if next == '/' {
                        let mut clone = chars.clone();
                        clone.next();
                        if clone.peek() == Some(&'*') {
                            break;
                        }
                    }
                    w.push(next);
                    chars.next();
                }
                tokens.push(Tok::Word(w));
            }
        }
    }
    Ok(tokens)
}

const MAX_EDGEOS_DEPTH: usize = 64;

fn parse_block(
    tokens: &[Tok],
    pos: &mut usize,
    expect_rbrace: bool,
    depth: usize,
) -> Result<EdgeNode, ParseError> {
    if depth >= MAX_EDGEOS_DEPTH {
        return Err(ParseError::InvalidFormat {
            format: "EdgeOS/VyOS config.boot",
            detail: format!("Configuration block nesting exceeds maximum depth ({MAX_EDGEOS_DEPTH})"),
        });
    }
    let mut node = EdgeNode::default();
    let mut line_words: Vec<String> = Vec::new();

    while *pos < tokens.len() {
        match &tokens[*pos] {
            Tok::Newline => {
                *pos += 1;
                if !line_words.is_empty() {
                    let key = line_words.remove(0);
                    node.leaves.push((key, std::mem::take(&mut line_words)));
                }
            }
            Tok::Word(w) => {
                line_words.push(w.clone());
                *pos += 1;
            }
            Tok::LBrace => {
                *pos += 1;
                let child = parse_block(tokens, pos, true, depth + 1)?;
                if !line_words.is_empty() {
                    let key = line_words.remove(0);
                    let arg = if line_words.is_empty() {
                        None
                    } else {
                        Some(line_words.join(" "))
                    };
                    line_words.clear();
                    node.children.push((key, arg, child));
                }
            }
            Tok::RBrace => {
                *pos += 1;
                if !line_words.is_empty() {
                    let key = line_words.remove(0);
                    node.leaves.push((key, std::mem::take(&mut line_words)));
                }
                if expect_rbrace {
                    return Ok(node);
                }
                return Err(ParseError::InvalidFormat {
                    format: "EdgeOS/VyOS config.boot",
                    detail: "Unexpected closing '}'".to_string(),
                });
            }
        }
    }

    if !line_words.is_empty() {
        let key = line_words.remove(0);
        node.leaves.push((key, line_words));
    }

    if expect_rbrace {
        return Err(ParseError::InvalidFormat {
            format: "EdgeOS/VyOS config.boot",
            detail: "Unclosed '{' block".to_string(),
        });
    }

    Ok(node)
}

fn strip_neg(raw: &str) -> (String, bool) {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix('!') {
        (rest.trim().to_string(), true)
    } else {
        (t.to_string(), false)
    }
}

fn map_edgeos_action(raw: &str) -> RuleAction {
    match raw.trim().to_ascii_lowercase().as_str() {
        "accept" | "allow" | "pass" => RuleAction::Pass,
        "reject" => RuleAction::Reject,
        _ => RuleAction::Block,
    }
}

fn map_edgeos_proto(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "all" | "any" | "*" => "any".to_string(),
        "tcp_udp" | "tcp+udp" => "tcp/udp".to_string(),
        other => other.to_string(),
    }
}

#[derive(Debug, Clone)]
struct RulesetBinding {
    interface: String,
    direction: Direction,
    target_dst_override: Option<String>,
    label_prefix: String,
}

fn extract_edgeos_endpoint(ep: Option<&EdgeNode>) -> (Option<String>, bool, Option<String>) {
    let Some(n) = ep else {
        return (None, false, None);
    };
    let mut addr: Option<(String, bool)> = None;
    if let Some(a) = n.leaf_first("address") {
        addr = Some(strip_neg(a));
    } else if let Some(grp) = n.child("group") {
        if let Some(ag) = grp.leaf_first("address-group") {
            addr = Some(strip_neg(ag));
        } else if let Some(ng) = grp.leaf_first("network-group") {
            addr = Some(strip_neg(ng));
        }
    }

    let port = n
        .leaf_first("port")
        .map(str::to_string)
        .or_else(|| n.child("group").and_then(|g| g.leaf_first("port-group")).map(str::to_string));

    match addr {
        Some((a, neg)) => (Some(a), neg, port),
        None => (None, false, port),
    }
}

fn is_pure_established_edgeos(rule_node: &EdgeNode) -> bool {
    let Some(st) = rule_node.child("state") else {
        return false;
    };
    let est = st.leaf_first("established").is_some_and(|v| v.eq_ignore_ascii_case("enable"));
    let rel = st.leaf_first("related").is_some_and(|v| v.eq_ignore_ascii_case("enable"));
    let new_on = st.leaf_first("new").is_some_and(|v| v.eq_ignore_ascii_case("enable"));
    let inv_on = st.leaf_first("invalid").is_some_and(|v| v.eq_ignore_ascii_case("enable"));
    (est || rel) && !new_on && !inv_on
}

fn is_pure_invalid_edgeos(rule_node: &EdgeNode) -> bool {
    let Some(st) = rule_node.child("state") else {
        return false;
    };
    let inv_on = st.leaf_first("invalid").is_some_and(|v| v.eq_ignore_ascii_case("enable"));
    let new_on = st.leaf_first("new").is_some_and(|v| v.eq_ignore_ascii_case("enable"));
    let est = st.leaf_first("established").is_some_and(|v| v.eq_ignore_ascii_case("enable"));
    let rel = st.leaf_first("related").is_some_and(|v| v.eq_ignore_ascii_case("enable"));
    inv_on && !new_on && !est && !rel
}

pub fn parse_edgeos_config(
    input: &str,
    filename: &str,
    client_name: &str,
    captured_at: &str,
) -> Result<FirewallSnapshot, ParseError> {
    let tokens = tokenize_edgeos(input)?;
    let mut pos = 0usize;
    let root = parse_block(&tokens, &mut pos, false, 0)?;

    let hostname = root
        .child("system")
        .and_then(|s| s.leaf_first("host-name"))
        .map(str::to_string)
        .or_else(|| {
            let c = client_name.trim();
            if !c.is_empty() { Some(c.to_string()) } else { None }
        })
        .unwrap_or_else(|| "edgerouter".to_string());

    // 1. Parse Interfaces and interface-attached firewall ruleset bindings
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut ruleset_bindings: HashMap<String, Vec<RulesetBinding>> = HashMap::new();
    let mut iface_to_zone: HashMap<String, String> = HashMap::new();

    if let Some(ifaces_node) = root.child("interfaces") {
        for (kind, arg, inode) in &ifaces_node.children {
            if kind.eq_ignore_ascii_case("loopback") {
                continue;
            }
            let Some(dev_name) = arg.as_deref() else {
                continue;
            };
            push_edgeos_interface(
                dev_name,
                dev_name,
                None,
                inode,
                &mut interfaces,
                &mut ruleset_bindings,
            );

            // Handle VLAN sub-interfaces (`vif <id>`)
            for (vlan_arg, vnode) in inode.children_named("vif") {
                if let Some(vid_str) = vlan_arg
                    && let Ok(vid) = vid_str.parse::<u16>()
                {
                    let vif_id = format!("{dev_name}.{vid}");
                    push_edgeos_interface(
                        &vif_id,
                        &vif_id,
                        Some(vid),
                        vnode,
                        &mut interfaces,
                        &mut ruleset_bindings,
                    );
                }
            }
        }
    }

    // 2. Parse zone-policy (overrides/augments bindings cleanly for ZBF EdgeOS/VyOS)
    if let Some(zp) = root.child("zone-policy") {
        for (zname_opt, znode) in zp.children_named("zone") {
            let Some(dst_zone) = zname_opt else {
                continue;
            };
            let dst_id = dst_zone.to_ascii_lowercase();
            let member_ifaces = znode.leaf_values("interface");
            for mif in &member_ifaces {
                iface_to_zone.insert(mif.to_ascii_lowercase(), dst_id.clone());
            }
            let is_local_zone = znode.has_leaf("local-zone");

            // Ensure zone exists as an interface if it doesn't map 1:1 to a named interface
            if !is_local_zone && !interfaces.iter().any(|i| i.id.eq_ignore_ascii_case(&dst_id)) {
                // Find CIDR if single member interface has one
                let first_if = member_ifaces.first().and_then(|mif| {
                    interfaces
                        .iter()
                        .find(|i| i.id.eq_ignore_ascii_case(mif))
                        .cloned()
                });
                interfaces.push(Interface {
                    id: dst_id.clone(),
                    name: dst_zone.to_string(),
                    device: member_ifaces.join(","),
                    enabled: true,
                    cidr: first_if.as_ref().and_then(|i| i.cidr.clone()),
                    ip_address: first_if.as_ref().and_then(|i| i.ip_address.clone()),
                    vlan_tag: first_if.as_ref().and_then(|i| i.vlan_tag),
                    status: Some("up".to_string()),
                });
            }

            for (from_opt, from_node) in znode.children_named("from") {
                let Some(src_zone) = from_opt else {
                    continue;
                };
                let src_id = src_zone.to_ascii_lowercase();
                if let Some(fw) = from_node.child("firewall") {
                    for key in ["name", "ipv6-name"] {
                        if let Some(rs) = fw.leaf_first(key) {
                            let target_dst = if is_local_zone {
                                Some("(self)".to_string())
                            } else if dst_id == "wan" || dst_id == "external" {
                                Some("any".to_string())
                            } else {
                                Some(dst_id.clone())
                            };
                            ruleset_bindings
                                .entry(rs.to_ascii_lowercase())
                                .or_default()
                                .push(RulesetBinding {
                                    interface: src_id.clone(),
                                    direction: Direction::In,
                                    target_dst_override: target_dst,
                                    label_prefix: format!("{src_zone}->{dst_zone}"),
                                });
                        }
                    }
                }
            }
        }
    }

    // 3. Parse firewall groups -> Aliases
    let mut aliases: HashMap<String, Alias> = HashMap::new();
    if let Some(group_node) = root.child("firewall").and_then(|f| f.child("group")) {
        for (kind, alias_type, leaf_key) in [
            ("address-group", "host", "address"),
            ("network-group", "network", "network"),
            ("port-group", "port", "port"),
        ] {
            for (name_opt, gnode) in group_node.children_named(kind) {
                let Some(name) = name_opt else {
                    continue;
                };
                let values = gnode.leaf_values(leaf_key);
                let description = gnode
                    .leaf_first("description")
                    .unwrap_or("")
                    .to_string();
                aliases.insert(
                    name.to_string(),
                    Alias {
                        name: name.to_string(),
                        alias_type: alias_type.to_string(),
                        values,
                        description,
                        enabled: true,
                    },
                );
            }
        }
    }

    // 4. Parse firewall rulesets (`name` and `ipv6-name`)
    let mut rules: Vec<FilterRule> = Vec::new();
    if let Some(fw_node) = root.child("firewall") {
        for (rs_kind, family) in [("name", IpFamily::Inet), ("ipv6-name", IpFamily::Inet6)] {
            for (rs_name_opt, rs_node) in fw_node.children_named(rs_kind) {
                let Some(rs_name) = rs_name_opt else {
                    continue;
                };
                let bindings = ruleset_bindings
                    .get(&rs_name.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| {
                        // Infer interface from ruleset name (e.g. WAN_IN, LAN_IN, IOT_IN)
                        let upper = rs_name.to_ascii_uppercase();
                        let inferred_iface = if upper.starts_with("WAN") {
                            interfaces
                                .iter()
                                .find(|i| {
                                    i.id.eq_ignore_ascii_case("wan")
                                        || i.name.to_ascii_lowercase().contains("wan")
                                })
                                .map(|i| i.id.clone())
                                .unwrap_or_else(|| "wan".to_string())
                        } else {
                            "floating".to_string()
                        };
                        let inferred_dir = if upper.ends_with("_OUT") {
                            Direction::Out
                        } else {
                            Direction::In
                        };
                        let dst_ov = if upper.ends_with("_LOCAL") {
                            Some("(self)".to_string())
                        } else {
                            None
                        };
                        vec![RulesetBinding {
                            interface: inferred_iface,
                            direction: inferred_dir,
                            target_dst_override: dst_ov,
                            label_prefix: rs_name.to_string(),
                        }]
                    });

                // Sort rules numerically by rule number (`u32`)
                let mut numbered_rules: BTreeMap<u32, &EdgeNode> = BTreeMap::new();
                for (num_opt, rnode) in rs_node.children_named("rule") {
                    if let Some(num_s) = num_opt
                        && let Ok(n) = num_s.parse::<u32>()
                    {
                        numbered_rules.insert(n, rnode);
                    }
                }

                let default_action = rs_node.leaf_first("default-action").unwrap_or("drop");

                for (b_idx, binding) in bindings.iter().enumerate() {
                    let floating = binding.interface.eq_ignore_ascii_case("floating");
                    for (&rnum, rnode) in &numbered_rules {
                        let enabled = !rnode.has_leaf("disable");
                        let action = map_edgeos_action(rnode.leaf_first("action").unwrap_or("drop"));
                        let protocol = map_edgeos_proto(rnode.leaf_first("protocol").unwrap_or("all"));
                        let log = rnode
                            .leaf_first("log")
                            .is_some_and(|v| v.eq_ignore_ascii_case("enable"));
                        let (src_opt, src_not, src_port) = extract_edgeos_endpoint(rnode.child("source"));
                        let (dst_opt, dst_not, dst_port) = extract_edgeos_endpoint(rnode.child("destination"));

                        let src = src_opt.unwrap_or_else(|| "any".to_string());
                        let dst = dst_opt
                            .or_else(|| binding.target_dst_override.clone())
                            .unwrap_or_else(|| "any".to_string());

                        let automatic = (action == RuleAction::Pass
                            && is_pure_established_edgeos(rnode))
                            || (matches!(action, RuleAction::Block | RuleAction::Reject)
                                && is_pure_invalid_edgeos(rnode));
                        let raw_desc = rnode.leaf_first("description").unwrap_or("");
                        let description = if raw_desc.is_empty() {
                            format!("{} rule {}", binding.label_prefix, rnum)
                        } else {
                            format!("[{}] {}", binding.label_prefix, raw_desc)
                        };

                        let id = if bindings.len() == 1 {
                            format!("edge-{rs_name}-{rnum}")
                        } else {
                            format!("edge-{rs_name}-{b_idx}-{rnum}")
                        };

                        let order = rules.len() + 1;
                        rules.push(FilterRule {
                            id,
                            order,
                            enabled,
                            floating,
                            automatic,
                            quick: true,
                            action,
                            interface: binding.interface.clone(),
                            direction: binding.direction.clone(),
                            ip_family: family.clone(),
                            protocol,
                            src,
                            src_not,
                            src_port,
                            dst,
                            dst_not,
                            dst_port,
                            gateway: None,
                            log,
                            description,
                            stats: None,
                        });
                    }

                    // If ruleset default-action is accept, emit explicit trailing Pass rule
                    if default_action.eq_ignore_ascii_case("accept") {
                        let order = rules.len() + 1;
                        rules.push(FilterRule {
                            id: format!("edge-{rs_name}-{b_idx}-default"),
                            order,
                            enabled: true,
                            floating,
                            automatic: false,
                            quick: true,
                            action: RuleAction::Pass,
                            interface: binding.interface.clone(),
                            direction: binding.direction.clone(),
                            ip_family: family.clone(),
                            protocol: "any".to_string(),
                            src: "any".to_string(),
                            src_not: false,
                            src_port: None,
                            dst: binding
                                .target_dst_override
                                .clone()
                                .unwrap_or_else(|| "any".to_string()),
                            dst_not: false,
                            dst_port: None,
                            gateway: None,
                            log: false,
                            description: format!("[{}] default-action accept", binding.label_prefix),
                            stats: None,
                        });
                    }
                }
            }
        }
    }

    // 5. Parse Destination NAT (`service nat rule <N>` where `type destination` ONLY)
    let mut nat_rules: Vec<NatRule> = Vec::new();
    if let Some(nat_node) = root.child("service").and_then(|s| s.child("nat")) {
        let mut numbered_nat: BTreeMap<u32, &EdgeNode> = BTreeMap::new();
        for (num_opt, rnode) in nat_node.children_named("rule") {
            if let Some(num_s) = num_opt
                && let Ok(n) = num_s.parse::<u32>()
            {
                numbered_nat.insert(n, rnode);
            }
        }
        for (rnum, rnode) in numbered_nat {
            let nat_type = rnode.leaf_first("type").unwrap_or("");
            if !nat_type.eq_ignore_ascii_case("destination") {
                continue;
            }
            let Some(inside) = rnode.child("inside-address") else {
                continue;
            };
            let Some(target) = inside.leaf_first("address").map(str::to_string) else {
                continue;
            };
            let local_port = inside.leaf_first("port").map(str::to_string);
            let raw_in_if = rnode.leaf_first("inbound-interface").unwrap_or("wan");
            let interface = iface_to_zone
                .get(&raw_in_if.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| raw_in_if.to_string());
            let protocol = map_edgeos_proto(rnode.leaf_first("protocol").unwrap_or("tcp"));
            let (src_opt, _, _) = extract_edgeos_endpoint(rnode.child("source"));
            let (dst_opt, _, dst_port) = extract_edgeos_endpoint(rnode.child("destination"));
            let description = rnode.leaf_first("description").unwrap_or("").to_string();
            let enabled = !rnode.has_leaf("disable");

            nat_rules.push(NatRule {
                id: format!("edge-nat-{rnum}"),
                interface,
                protocol,
                src: src_opt.unwrap_or_else(|| "any".to_string()),
                dst: dst_opt.unwrap_or_else(|| "any".to_string()),
                dst_port,
                target,
                local_port,
                description,
                enabled,
            });
        }
    }

    // 6. Parse DHCP static-mappings -> HostDirectory
    let mut raw_hosts: Vec<HostRecord> = Vec::new();
    if let Some(dhcp) = root.child("service").and_then(|s| s.child("dhcp-server")) {
        for (_, net_node) in dhcp.children_named("shared-network-name") {
            for (_, sub_node) in net_node.children_named("subnet") {
                let domain = sub_node
                    .leaf_first("domain-name")
                    .unwrap_or("")
                    .to_string();
                for (map_name_opt, mnode) in sub_node.children_named("static-mapping") {
                    let Some(map_name) = map_name_opt else {
                        continue;
                    };
                    let Some(ip) = mnode.leaf_first("ip-address") else {
                        continue;
                    };
                    let (h, inferred_d) = split_host_and_domain(map_name);
                    let final_dom = if inferred_d.is_empty() {
                        domain.clone()
                    } else {
                        inferred_d
                    };
                    let mac = mnode.leaf_first("mac-address").map(str::to_string);
                    if let Ok(rec) = validate_host_record(HostRecord {
                        ip: ip.to_string(),
                        hostname: h,
                        domain: final_dom,
                        source: HostSource::ConfigDhcp,
                        mac,
                        notes: "EdgeOS DHCP static-mapping".to_string(),
                    }) {
                        raw_hosts.push(rec);
                    }
                }
            }
        }
    }

    let hosts = HostDirectory::from_records(raw_hosts).records;

    Ok(FirewallSnapshot {
        platform: Platform::EdgeOs,
        source: format!("edgeos:{filename}"),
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

fn push_edgeos_interface(
    id: &str,
    device: &str,
    vlan_tag: Option<u16>,
    node: &EdgeNode,
    interfaces: &mut Vec<Interface>,
    bindings: &mut HashMap<String, Vec<RulesetBinding>>,
) {
    let enabled = !node.has_leaf("disable");
    let name = node
        .leaf_first("description")
        .filter(|s| !s.is_empty())
        .unwrap_or(id)
        .to_string();

    let mut ip_address: Option<String> = None;
    let mut cidr: Option<String> = None;
    for addr in node.leaf_values("address") {
        let t = addr.trim();
        if let Ok(net) = t.parse::<IpNet>() {
            ip_address = Some(net.addr().to_string());
            cidr = Some(net.trunc().to_string());
            break;
        }
    }

    interfaces.push(Interface {
        id: id.to_string(),
        name: name.clone(),
        device: device.to_string(),
        enabled,
        cidr,
        ip_address,
        vlan_tag,
        status: Some(if enabled { "up" } else { "disabled" }.to_string()),
    });

    if let Some(fw) = node.child("firewall") {
        for (dir_key, direction, dst_ov) in [
            ("in", Direction::In, None),
            ("local", Direction::In, Some("(self)".to_string())),
            ("out", Direction::Out, None),
        ] {
            if let Some(dnode) = fw.child(dir_key) {
                for key in ["name", "ipv6-name"] {
                    if let Some(rs) = dnode.leaf_first(key) {
                        bindings
                            .entry(rs.to_ascii_lowercase())
                            .or_default()
                            .push(RulesetBinding {
                                interface: id.to_string(),
                                direction: direction.clone(),
                                target_dst_override: dst_ov.clone(),
                                label_prefix: format!("{id}:{dir_key}"),
                            });
                    }
                }
            }
        }
    }
}
