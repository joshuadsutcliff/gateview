use crate::hosts::{HostDirectory, HostRecord, HostSource, split_host_and_domain, validate_host_record};
use crate::model::*;
use crate::parse_xml::ParseError;
use ipnet::IpNet;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

fn derive_linux_hostname(filename: &str, client_name: &str, fallback: &str) -> String {
    let c = client_name.trim();
    if !c.is_empty() {
        return c.to_string();
    }
    let stem = filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename)
        .split('.')
        .next()
        .unwrap_or("")
        .trim();
    if !stem.is_empty() && !stem.eq_ignore_ascii_case("uploaded-config") {
        stem.to_string()
    } else {
        fallback.to_string()
    }
}

fn ensure_host_iface(ifaces: &mut Vec<Interface>, id: &str, name: &str, device: &str) {
    if !ifaces.iter().any(|i| i.id.eq_ignore_ascii_case(id)) {
        ifaces.push(Interface {
            id: id.to_string(),
            name: name.to_string(),
            device: device.to_string(),
            enabled: true,
            cidr: None,
            ip_address: None,
            vlan_tag: None,
            status: Some("up".to_string()),
        });
    }
}

// ============================================================================
// 1. Proxmox VE Firewall (/etc/pve/firewall/*.fw)
// ============================================================================

fn resolve_proxmox_macro(macro_name: &str) -> Option<(&'static str, Option<&'static str>)> {
    match macro_name.trim().to_ascii_lowercase().as_str() {
        "ssh" => Some(("tcp", Some("22"))),
        "http" => Some(("tcp", Some("80"))),
        "https" => Some(("tcp", Some("443"))),
        "ping" => Some(("icmp", None)),
        "dns" => Some(("tcp/udp", Some("53"))),
        "ntp" => Some(("udp", Some("123"))),
        "smtp" => Some(("tcp", Some("25"))),
        "imap" => Some(("tcp", Some("143"))),
        "imaps" => Some(("tcp", Some("993"))),
        "smb" => Some(("tcp", Some("445"))),
        "rdp" => Some(("tcp", Some("3389"))),
        "syslog" => Some(("tcp/udp", Some("514"))),
        "snmp" => Some(("udp", Some("161"))),
        "mysql" => Some(("tcp", Some("3306"))),
        "postgresql" => Some(("tcp", Some("5432"))),
        "proxmox" | "pve" => Some(("tcp", Some("8006"))),
        "spice" => Some(("tcp", Some("3128"))),
        "vnc" => Some(("tcp", Some("5900:5999"))),
        "bgp" => Some(("tcp", Some("179"))),
        "dhcpv6" => Some(("udp", Some("546:547"))),
        _ => None,
    }
}

fn parse_pve_rule_line(
    raw_line: &str,
    rule_id: String,
    order: usize,
    ifaces: &mut Vec<Interface>,
) -> Option<FilterRule> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let (enabled, after_pipe) = if let Some(rest) = trimmed.strip_prefix('|') {
        (false, rest.trim())
    } else {
        (true, trimmed)
    };

    let (body, comment) = match after_pipe.split_once('#') {
        Some((b, c)) => (b.trim(), c.trim().to_string()),
        None => (after_pipe, String::new()),
    };
    let tokens: Vec<&str> = body.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }

    let dir_tok = tokens[0].to_ascii_uppercase();
    if dir_tok == "GROUP" {
        let gname = tokens[1];
        let mut iface = "host_in".to_string();
        let mut i = 2usize;
        while i < tokens.len() {
            if tokens[i] == "-i" && i + 1 < tokens.len() {
                iface = tokens[i + 1].to_string();
                ensure_host_iface(ifaces, &iface, &iface, &iface);
                i += 2;
            } else {
                i += 1;
            }
        }
        return Some(FilterRule {
            id: rule_id,
            order,
            enabled,
            floating: false,
            automatic: false,
            quick: true,
            action: RuleAction::Match,
            interface: iface,
            direction: Direction::In,
            ip_family: IpFamily::Inet46,
            protocol: "any".to_string(),
            src: "any".to_string(),
            src_not: false,
            src_port: None,
            dst: "local".to_string(),
            dst_not: false,
            dst_port: None,
            gateway: None,
            log: false,
            description: if comment.is_empty() {
                format!("Security group: {gname}")
            } else {
                format!("Security group: {gname} ({comment})")
            },
            stats: None,
        });
    }

    let direction = match dir_tok.as_str() {
        "IN" => Direction::In,
        "OUT" => Direction::Out,
        "FORWARD" => Direction::In,
        _ => return None,
    };

    // Parse action or Macro(ACTION) e.g. `SSH(ACCEPT)`
    let act_tok = tokens[1];
    let (action_str, macro_opt) = if let Some(lp) = act_tok.find('(')
        && act_tok.ends_with(')')
    {
        let m = &act_tok[..lp];
        let a = &act_tok[lp + 1..act_tok.len() - 1];
        (a, Some(m))
    } else {
        (act_tok, None)
    };

    let action = match action_str.to_ascii_uppercase().as_str() {
        "ACCEPT" | "ALLOW" => RuleAction::Pass,
        "REJECT" => RuleAction::Reject,
        _ => RuleAction::Block,
    };

    let mut protocol = "any".to_string();
    let mut dst_port: Option<String> = None;
    let mut src_port: Option<String> = None;
    let mut macro_note = String::new();

    if let Some(m) = macro_opt {
        if let Some((mp, mport)) = resolve_proxmox_macro(m) {
            protocol = mp.to_string();
            dst_port = mport.map(str::to_string);
        } else {
            macro_note = format!("[macro:{m}]");
        }
    }

    let mut src: Option<String> = None;
    let mut dst: Option<String> = None;
    let mut iface_opt: Option<String> = None;
    let mut log = false;

    let mut i = 2usize;
    while i < tokens.len() {
        match tokens[i] {
            "-i" if i + 1 < tokens.len() => {
                let ifn = tokens[i + 1].to_string();
                ensure_host_iface(ifaces, &ifn, &ifn, &ifn);
                iface_opt = Some(ifn);
                i += 2;
            }
            "-source" if i + 1 < tokens.len() => {
                src = Some(tokens[i + 1].to_string());
                i += 2;
            }
            "-dest" if i + 1 < tokens.len() => {
                dst = Some(tokens[i + 1].to_string());
                i += 2;
            }
            "-p" | "-proto" if i + 1 < tokens.len() => {
                protocol = tokens[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "-dport" if i + 1 < tokens.len() => {
                dst_port = Some(tokens[i + 1].to_string());
                i += 2;
            }
            "-sport" if i + 1 < tokens.len() => {
                src_port = Some(tokens[i + 1].to_string());
                i += 2;
            }
            "-log" if i + 1 < tokens.len() => {
                log = !tokens[i + 1].eq_ignore_ascii_case("nolog");
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    let (interface, final_src, final_dst) = match direction {
        Direction::In => {
            let iface = iface_opt.unwrap_or_else(|| "host_in".to_string());
            (
                iface,
                src.unwrap_or_else(|| "any".to_string()),
                dst.unwrap_or_else(|| "local".to_string()),
            )
        }
        Direction::Out => {
            let iface = iface_opt.unwrap_or_else(|| "local".to_string());
            (
                iface,
                src.unwrap_or_else(|| "local".to_string()),
                dst.unwrap_or_else(|| "any".to_string()),
            )
        }
        Direction::Any => (
            iface_opt.unwrap_or_else(|| "host_in".to_string()),
            src.unwrap_or_else(|| "any".to_string()),
            dst.unwrap_or_else(|| "any".to_string()),
        ),
    };

    let description = match (comment.is_empty(), macro_note.is_empty()) {
        (false, true) => comment,
        (true, false) => macro_note,
        (false, false) => format!("{comment} {macro_note}"),
        (true, true) => {
            if let Some(m) = macro_opt {
                format!("PVE {dir_tok} {m}({action_str})")
            } else {
                format!("PVE {dir_tok} {action_str}")
            }
        }
    };

    Some(FilterRule {
        id: rule_id,
        order,
        enabled,
        floating: false,
        automatic: false,
        quick: true,
        action,
        interface,
        direction,
        ip_family: IpFamily::Inet46,
        protocol,
        src: final_src,
        src_not: false,
        src_port,
        dst: final_dst,
        dst_not: false,
        dst_port,
        gateway: None,
        log,
        description,
        stats: None,
    })
}

pub fn parse_proxmox_fw(
    input: &str,
    filename: &str,
    client_name: &str,
    captured_at: &str,
) -> Result<FirewallSnapshot, ParseError> {
    let clean = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut interfaces: Vec<Interface> = Vec::new();
    ensure_host_iface(&mut interfaces, "host_in", "Inbound (Host)", "host");
    ensure_host_iface(&mut interfaces, "local", "This Host", "lo");

    let mut aliases: HashMap<String, Alias> = HashMap::new();
    let mut raw_hosts: Vec<HostRecord> = Vec::new();
    let mut ipsets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    let mut raw_rule_lines: Vec<String> = Vec::new();
    let mut policy_in = "DROP".to_string();
    let mut policy_out = "ACCEPT".to_string();

    #[derive(Clone)]
    enum Section {
        None,
        Options,
        Aliases,
        Ipset(String),
        Group(String),
        Rules,
    }

    let mut sec = Section::None;
    for raw_line in clean.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line[1..line.len() - 1].trim();
            let header_upper = header.to_ascii_uppercase();
            if header_upper == "OPTIONS" {
                sec = Section::Options;
            } else if header_upper == "ALIASES" {
                sec = Section::Aliases;
            } else if header_upper == "RULES" {
                sec = Section::Rules;
            } else if header.as_bytes().get(..6).is_some_and(|p| p.eq_ignore_ascii_case(b"IPSET ")) && header.len() > 6 {
                let name = header[6..].split('#').next().unwrap_or("").trim().to_string();
                ipsets.entry(name.clone()).or_default();
                sec = Section::Ipset(name);
            } else if header.as_bytes().get(..6).is_some_and(|p| p.eq_ignore_ascii_case(b"GROUP ")) && header.len() > 6 {
                let name = header[6..].split('#').next().unwrap_or("").trim().to_string();
                groups.entry(name.clone()).or_default();
                sec = Section::Group(name);
            } else {
                sec = Section::None;
            }
            continue;
        }

        match &sec {
            Section::Options => {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.split('#').next().unwrap_or("").trim().to_ascii_uppercase();
                    if key == "policy_in" {
                        policy_in = val;
                    } else if key == "policy_out" {
                        policy_out = val;
                    }
                }
            }
            Section::Aliases => {
                let (body, comment) = match line.split_once('#') {
                    Some((b, c)) => (b.trim(), c.trim().to_string()),
                    None => (line, String::new()),
                };
                let mut parts = body.split_whitespace();
                if let (Some(name), Some(addr)) = (parts.next(), parts.next()) {
                    let is_ip = addr.parse::<IpAddr>().is_ok()
                        || addr.strip_suffix("/32").and_then(|s| s.parse::<IpAddr>().ok()).is_some()
                        || addr.strip_suffix("/128").and_then(|s| s.parse::<IpAddr>().ok()).is_some();
                    aliases.insert(
                        name.to_string(),
                        Alias {
                            name: name.to_string(),
                            alias_type: if is_ip { "host" } else { "network" }.to_string(),
                            values: vec![addr.to_string()],
                            description: if comment.is_empty() {
                                "Proxmox VE alias".to_string()
                            } else {
                                comment.clone()
                            },
                            enabled: true,
                        },
                    );
                    if is_ip {
                        let (h, d) = split_host_and_domain(name);
                        if let Ok(rec) = validate_host_record(HostRecord {
                            ip: addr.to_string(),
                            hostname: h,
                            domain: d,
                            source: HostSource::ConfigDhcp,
                            mac: None,
                            notes: if comment.is_empty() {
                                "Proxmox VE alias".to_string()
                            } else {
                                comment
                            },
                        }) {
                            raw_hosts.push(rec);
                        }
                    }
                }
            }
            Section::Ipset(name) => {
                let entry = line.split('#').next().unwrap_or("").trim();
                let entry = entry.trim_start_matches('!').trim();
                if !entry.is_empty() {
                    ipsets.entry(name.clone()).or_default().push(entry.to_string());
                }
            }
            Section::Group(name) => {
                groups.entry(name.clone()).or_default().push(line.to_string());
            }
            Section::Rules => {
                raw_rule_lines.push(line.to_string());
            }
            Section::None => {}
        }
    }

    for (name, values) in ipsets {
        let plus_name = format!("+{name}");
        aliases.insert(
            plus_name.clone(),
            Alias {
                name: plus_name,
                alias_type: "network".to_string(),
                values: values.clone(),
                description: format!("Proxmox VE IPSet {name}"),
                enabled: true,
            },
        );
        if !aliases.contains_key(&name) {
            aliases.insert(
                name.clone(),
                Alias {
                    name: name.clone(),
                    alias_type: "network".to_string(),
                    values,
                    description: format!("Proxmox VE IPSet {name}"),
                    enabled: true,
                },
            );
        }
    }

    let mut rules: Vec<FilterRule> = Vec::new();
    for (idx, line) in raw_rule_lines.iter().enumerate() {
        // Check if this is a GROUP expansion for a locally defined [GROUP ...]
        let trimmed = line.trim().trim_start_matches('|').trim();
        let toks: Vec<&str> = trimmed.split_whitespace().collect();
        if toks.len() >= 2
            && toks[0].eq_ignore_ascii_case("GROUP")
            && let Some(group_lines) = groups.get(toks[1])
            && !group_lines.is_empty()
        {
            let group_disabled = line.trim().starts_with('|');
            for (gi, gl) in group_lines.iter().enumerate() {
                let eff = if group_disabled && !gl.trim().starts_with('|') {
                    format!("|{gl}")
                } else {
                    gl.clone()
                };
                if let Some(mut r) = parse_pve_rule_line(
                    &eff,
                    format!("pve-grp-{}-{}-{}", toks[1], idx + 1, gi + 1),
                    rules.len() + 1,
                    &mut interfaces,
                ) {
                    r.description = format!("[GROUP {}] {}", toks[1], r.description);
                    rules.push(r);
                }
            }
            continue;
        }
        if let Some(r) = parse_pve_rule_line(
            line,
            format!("pve-rule-{}", idx + 1),
            rules.len() + 1,
            &mut interfaces,
        ) {
            rules.push(r);
        }
    }

    // Trailing explicit default policies when ACCEPT
    if policy_in == "ACCEPT" {
        let order = rules.len() + 1;
        rules.push(FilterRule {
            id: "pve-default-in".to_string(),
            order,
            enabled: true,
            floating: false,
            automatic: false,
            quick: true,
            action: RuleAction::Pass,
            interface: "host_in".to_string(),
            direction: Direction::In,
            ip_family: IpFamily::Inet46,
            protocol: "any".to_string(),
            src: "any".to_string(),
            src_not: false,
            src_port: None,
            dst: "local".to_string(),
            dst_not: false,
            dst_port: None,
            gateway: None,
            log: false,
            description: "Proxmox [OPTIONS] policy_in: ACCEPT".to_string(),
            stats: None,
        });
    }
    if policy_out == "ACCEPT" {
        let order = rules.len() + 1;
        rules.push(FilterRule {
            id: "pve-default-out".to_string(),
            order,
            enabled: true,
            floating: false,
            automatic: false,
            quick: true,
            action: RuleAction::Pass,
            interface: "local".to_string(),
            direction: Direction::Out,
            ip_family: IpFamily::Inet46,
            protocol: "any".to_string(),
            src: "local".to_string(),
            src_not: false,
            src_port: None,
            dst: "any".to_string(),
            dst_not: false,
            dst_port: None,
            gateway: None,
            log: false,
            description: "Proxmox [OPTIONS] policy_out: ACCEPT".to_string(),
            stats: None,
        });
    }

    let hosts = HostDirectory::from_records(raw_hosts).records;
    let hostname = derive_linux_hostname(filename, client_name, "proxmox-host");

    Ok(FirewallSnapshot {
        platform: Platform::Proxmox,
        source: format!("proxmox:{filename}"),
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

// ============================================================================
// 2. Linux nftables (`nft list ruleset`)
// ============================================================================

fn extract_nft_comment(line: &str) -> (String, String) {
    // Strip inline `# ...` outside quotes first
    let mut without_hash = String::with_capacity(line.len());
    let mut in_q = false;
    for c in line.chars() {
        if c == '"' {
            in_q = !in_q;
            without_hash.push(c);
        } else if c == '#' && !in_q {
            break;
        } else {
            without_hash.push(c);
        }
    }
    if let Some(idx) = without_hash.find("comment \"") {
        let after = &without_hash[idx + 9..];
        if let Some(end) = after.find('"') {
            let comment = after[..end].to_string();
            let before = without_hash[..idx].trim().to_string();
            return (before, comment);
        }
    }
    (without_hash.trim().to_string(), String::new())
}

fn tokenize_nft_rule(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() || c == ';' {
            chars.next();
            continue;
        }
        if c == '"' {
            chars.next();
            let mut q = String::new();
            for ch in chars.by_ref() {
                if ch == '"' {
                    break;
                }
                q.push(ch);
            }
            tokens.push(q);
            continue;
        }
        if c == '{' {
            chars.next();
            let mut set_buf = String::new();
            let mut depth = 1usize;
            for ch in chars.by_ref() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                set_buf.push(ch);
            }
            let items: Vec<String> = set_buf
                .split(',')
                .map(|x| x.trim().trim_matches('"').to_string())
                .filter(|x| !x.is_empty())
                .collect();
            tokens.push(items.join(","));
            continue;
        }
        let mut w = String::new();
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() || matches!(ch, ';' | '{' | '}' | '"') {
                break;
            }
            w.push(ch);
            chars.next();
        }
        if !w.is_empty() {
            tokens.push(w);
        }
    }
    tokens
}

pub fn parse_nftables(
    input: &str,
    filename: &str,
    client_name: &str,
    captured_at: &str,
) -> Result<FirewallSnapshot, ParseError> {
    let clean = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut interfaces: Vec<Interface> = Vec::new();
    ensure_host_iface(&mut interfaces, "host_in", "Inbound (Host)", "host");
    ensure_host_iface(&mut interfaces, "local", "This Host", "lo");

    let mut aliases: HashMap<String, Alias> = HashMap::new();
    let mut rules: Vec<FilterRule> = Vec::new();
    let mut nat_rules: Vec<NatRule> = Vec::new();

    let mut current_family = IpFamily::Inet46;
    let mut current_table = String::new();
    let mut in_table = false;
    let mut current_set: Option<(String, String, Vec<String>)> = None; // (name, type, elements)
    let mut in_set_elements = false;

    struct ChainCtx {
        name: String,
        hook: String,
        chain_type: String,
        policy: Option<String>,
    }
    let mut current_chain: Option<ChainCtx> = None;
    let mut brace_depth: i32 = 0;

    for raw_line in clean.lines() {
        let (body, comment) = extract_nft_comment(raw_line);
        let trimmed = body.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Track closing braces for set / chain / table
        if trimmed == "}" {
            brace_depth = (brace_depth - 1).max(0);
            if in_set_elements {
                in_set_elements = false;
            } else if let Some((sname, stype, elems)) = current_set.take() {
                let alias_type = if stype.contains("port") || stype.contains("service") {
                    "port"
                } else {
                    "network"
                };
                aliases.insert(
                    format!("@{sname}"),
                    Alias {
                        name: format!("@{sname}"),
                        alias_type: alias_type.to_string(),
                        values: elems.clone(),
                        description: format!("nftables set {sname}"),
                        enabled: true,
                    },
                );
                if !aliases.contains_key(&sname) {
                    aliases.insert(
                        sname.clone(),
                        Alias {
                            name: sname.clone(),
                            alias_type: alias_type.to_string(),
                            values: elems,
                            description: format!("nftables set {sname}"),
                            enabled: true,
                        },
                    );
                }
            } else if let Some(ch) = current_chain.take() {
                if ch.chain_type == "filter"
                    && ch.policy.as_deref().is_some_and(|p| p.eq_ignore_ascii_case("accept"))
                {
                    let (direction, interface, src, dst) = match ch.hook.as_str() {
                        "output" => (
                            Direction::Out,
                            "local".to_string(),
                            "local".to_string(),
                            "any".to_string(),
                        ),
                        "forward" => (
                            Direction::In,
                            "host_in".to_string(),
                            "any".to_string(),
                            "any".to_string(),
                        ),
                        _ => (
                            Direction::In,
                            "host_in".to_string(),
                            "any".to_string(),
                            "local".to_string(),
                        ),
                    };
                    let order = rules.len() + 1;
                    let tbl_slug = if current_table.is_empty() {
                        "tbl"
                    } else {
                        current_table.as_str()
                    };
                    rules.push(FilterRule {
                        id: format!("nft-policy-{}-{}", tbl_slug, ch.name),
                        order,
                        enabled: true,
                        floating: false,
                        automatic: false,
                        quick: true,
                        action: RuleAction::Pass,
                        interface,
                        direction,
                        ip_family: current_family.clone(),
                        protocol: "any".to_string(),
                        src,
                        src_not: false,
                        src_port: None,
                        dst,
                        dst_not: false,
                        dst_port: None,
                        gateway: None,
                        log: false,
                        description: format!("nft chain '{}' default policy accept", ch.name),
                        stats: None,
                    });
                }
            } else if brace_depth == 0 {
                in_table = false;
            }
            continue;
        }

        // Inside multi-line set elements
        if in_set_elements {
            if let Some((_, _, ref mut elems)) = current_set {
                let inner = trimmed.trim_end_matches('}').trim();
                for item in inner.split(',') {
                    let clean_item = item.trim().trim_matches('"');
                    if !clean_item.is_empty() {
                        elems.push(clean_item.to_string());
                    }
                }
            }
            if trimmed.contains('}') {
                in_set_elements = false;
                brace_depth = (brace_depth - 1).max(0);
            }
            continue;
        }

        // Table header: `table inet filter {`
        if trimmed.starts_with("table ") && trimmed.ends_with('{') {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                current_family = match parts[1] {
                    "ip" => IpFamily::Inet,
                    "ip6" => IpFamily::Inet6,
                    _ => IpFamily::Inet46,
                };
                current_table = parts[2].trim_end_matches('{').to_string();
                in_table = true;
                brace_depth += 1;
            }
            continue;
        }

        if !in_table {
            continue;
        }

        // Set header: `set trusted_nets {`
        if current_chain.is_none() && trimmed.starts_with("set ") && trimmed.ends_with('{') {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                current_set = Some((parts[1].to_string(), String::new(), Vec::new()));
                brace_depth += 1;
            }
            continue;
        }

        if let Some((_, ref mut stype, ref mut elems)) = current_set {
            if let Some(rest) = trimmed.strip_prefix("type ") {
                *stype = rest.trim().to_string();
            } else if let Some(rest) = trimmed.strip_prefix("elements")
                && let Some(eq_rest) = rest.trim().strip_prefix('=')
            {
                let after_eq = eq_rest.trim().trim_end_matches(';').trim();
                if let Some(inside) = after_eq.strip_prefix('{') {
                    if let Some(body_part) = inside.strip_suffix('}') {
                        for item in body_part.split(',') {
                            let ci = item.trim().trim_matches('"');
                            if !ci.is_empty() {
                                elems.push(ci.to_string());
                            }
                        }
                    } else {
                        for item in inside.split(',') {
                            let ci = item.trim().trim_matches('"');
                            if !ci.is_empty() {
                                elems.push(ci.to_string());
                            }
                        }
                        in_set_elements = true;
                        brace_depth += 1;
                    }
                }
            }
            continue;
        }

        // Chain header: `chain input {`
        if current_chain.is_none() && trimmed.starts_with("chain ") && trimmed.ends_with('{') {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                let cname = parts[1].to_string();
                let default_hook = cname.to_ascii_lowercase();
                current_chain = Some(ChainCtx {
                    name: cname,
                    hook: default_hook,
                    chain_type: "filter".to_string(),
                    policy: None,
                });
                brace_depth += 1;
            }
            continue;
        }

        // Inside a chain
        if let Some(ref mut ch) = current_chain {
            if trimmed.starts_with("type ") && trimmed.contains(" hook ") {
                let toks: Vec<&str> = trimmed
                    .split(|c: char| c.is_whitespace() || c == ';')
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut i = 0;
                while i + 1 < toks.len() {
                    match toks[i] {
                        "type" => ch.chain_type = toks[i + 1].to_ascii_lowercase(),
                        "hook" => ch.hook = toks[i + 1].to_ascii_lowercase(),
                        "policy" => ch.policy = Some(toks[i + 1].to_ascii_lowercase()),
                        _ => {}
                    }
                    i += 1;
                }
                continue;
            }

            let toks = tokenize_nft_rule(trimmed);
            if toks.is_empty() {
                continue;
            }

            let mut iif: Option<String> = None;
            let mut oif: Option<String> = None;
            let mut is_loopback = false;
            let mut src: Option<String> = None;
            let mut src_not = false;
            let mut dst: Option<String> = None;
            let mut dst_not = false;
            let mut proto = "any".to_string();
            let mut dst_port: Option<String> = None;
            let mut src_port: Option<String> = None;
            let mut action: Option<RuleAction> = None;
            let mut log = false;
            let mut is_established_only = false;
            let mut is_invalid_only = false;
            let mut dnat_target: Option<(String, Option<String>)> = None;
            let mut ip_fam = current_family.clone();
            let mut unsupported_predicates: Vec<String> = Vec::new();

            let mut idx = 0usize;
            while idx < toks.len() {
                let t = toks[idx].as_str();
                match t {
                    "iifname" | "iif" if idx + 1 < toks.len() => {
                        let val = toks[idx + 1].clone();
                        if val != "!=" {
                            if val == "lo" {
                                is_loopback = true;
                            } else {
                                ensure_host_iface(&mut interfaces, &val, &val, &val);
                                iif = Some(val);
                            }
                            idx += 2;
                        } else {
                            let target = toks.get(idx + 2).cloned().unwrap_or_default();
                            unsupported_predicates.push(format!("{t} != {target}"));
                            idx += 3;
                        }
                    }
                    "oifname" | "oif" if idx + 1 < toks.len() => {
                        let val = toks[idx + 1].clone();
                        if val != "!=" {
                            if val == "lo" {
                                is_loopback = true;
                            } else {
                                ensure_host_iface(&mut interfaces, &val, &val, &val);
                                oif = Some(val);
                            }
                            idx += 2;
                        } else {
                            let target = toks.get(idx + 2).cloned().unwrap_or_default();
                            unsupported_predicates.push(format!("{t} != {target}"));
                            idx += 3;
                        }
                    }
                    "ip" | "ip6" if idx + 2 < toks.len() => {
                        ip_fam = if t == "ip" { IpFamily::Inet } else { IpFamily::Inet6 };
                        let field = toks[idx + 1].as_str();
                        let (neg, val_idx) = if toks.get(idx + 2).map(String::as_str) == Some("!=") {
                            (true, idx + 3)
                        } else {
                            (false, idx + 2)
                        };
                        if val_idx < toks.len() {
                            match field {
                                "saddr" => {
                                    src = Some(toks[val_idx].clone());
                                    src_not = neg;
                                }
                                "daddr" => {
                                    dst = Some(toks[val_idx].clone());
                                    dst_not = neg;
                                }
                                "protocol" => {
                                    if neg {
                                        unsupported_predicates.push(format!("{t} protocol != {}", toks[val_idx]));
                                    } else {
                                        proto = toks[val_idx].to_ascii_lowercase();
                                    }
                                }
                                _ => {
                                    unsupported_predicates.push(format!("{t} {field}"));
                                }
                            }
                            idx = val_idx + 1;
                        } else {
                            unsupported_predicates.push(t.to_string());
                            idx += 1;
                        }
                    }
                    "meta" if idx + 2 < toks.len() && toks[idx + 1] == "l4proto" => {
                        if toks[idx + 2] == "!=" {
                            let target = toks.get(idx + 3).cloned().unwrap_or_default();
                            unsupported_predicates.push(format!("meta l4proto != {target}"));
                            idx += 4;
                        } else {
                            let raw_p = toks[idx + 2].to_ascii_lowercase();
                            proto = if raw_p == "tcp,udp" || raw_p == "udp,tcp" {
                                "tcp/udp".to_string()
                            } else {
                                raw_p
                            };
                            idx += 3;
                        }
                    }
                    "tcp" | "udp" | "sctp" if idx + 2 < toks.len() => {
                        proto = t.to_string();
                        let field = toks[idx + 1].as_str();
                        if field == "dport" {
                            if toks[idx + 2] == "!=" {
                                let target = toks.get(idx + 3).cloned().unwrap_or_default();
                                unsupported_predicates.push(format!("{t} dport != {target}"));
                                idx += 4;
                            } else {
                                dst_port = Some(toks[idx + 2].clone());
                                idx += 3;
                            }
                        } else if field == "sport" {
                            if toks[idx + 2] == "!=" {
                                let target = toks.get(idx + 3).cloned().unwrap_or_default();
                                unsupported_predicates.push(format!("{t} sport != {target}"));
                                idx += 4;
                            } else {
                                src_port = Some(toks[idx + 2].clone());
                                idx += 3;
                            }
                        } else {
                            unsupported_predicates.push(format!("{t} {field}"));
                            idx += 1;
                        }
                    }
                    "icmp" | "icmpv6" => {
                        proto = t.to_string();
                        if toks.get(idx + 1).map(String::as_str) == Some("type") && idx + 2 < toks.len() {
                            let icmp_type = &toks[idx + 2];
                            unsupported_predicates.push(format!("{t} type {icmp_type}"));
                            idx += 3;
                        } else {
                            idx += 1;
                        }
                    }
                    "ct" if idx + 2 < toks.len() && toks[idx + 1] == "state" => {
                        if toks[idx + 2] == "!=" {
                            let target = toks.get(idx + 3).cloned().unwrap_or_default();
                            unsupported_predicates.push(format!("ct state != {target}"));
                            idx += 4;
                        } else {
                            let states: Vec<String> = toks[idx + 2]
                                .split(',')
                                .map(|x| x.trim().to_ascii_lowercase())
                                .collect();
                            if !states.is_empty()
                                && states
                                    .iter()
                                    .all(|s| matches!(s.as_str(), "established" | "related"))
                            {
                                is_established_only = true;
                            } else if states.len() == 1 && states[0] == "invalid" {
                                is_invalid_only = true;
                            } else {
                                unsupported_predicates.push(format!("ct state {}", toks[idx + 2]));
                            }
                            idx += 3;
                        }
                    }
                    "counter" => {
                        idx += 1;
                        if toks.get(idx).map(String::as_str) == Some("packets") && idx + 1 < toks.len() {
                            idx += 2;
                        }
                        if toks.get(idx).map(String::as_str) == Some("bytes") && idx + 1 < toks.len() {
                            idx += 2;
                        }
                    }
                    "log" => {
                        log = true;
                        idx += 1;
                    }
                    "accept" => {
                        action = Some(RuleAction::Pass);
                        idx += 1;
                    }
                    "drop" => {
                        action = Some(RuleAction::Block);
                        idx += 1;
                    }
                    "reject" => {
                        action = Some(RuleAction::Reject);
                        idx += 1;
                    }
                    "dnat" if idx + 2 < toks.len() && toks[idx + 1] == "to" => {
                        let dest_str = &toks[idx + 2];
                        if let Some((ip_p, port_p)) = dest_str.rsplit_once(':')
                            && ip_p.parse::<IpAddr>().is_ok()
                        {
                            dnat_target = Some((ip_p.to_string(), Some(port_p.to_string())));
                        } else {
                            dnat_target = Some((dest_str.clone(), None));
                        }
                        idx += 3;
                    }
                    other => {
                        unsupported_predicates.push(other.to_string());
                        idx += 1;
                    }
                }
            }

            // Emit NatRule for `dnat to` in nat prerouting chains
            if ch.chain_type == "nat"
                && let Some((target, local_port)) = dnat_target
            {
                let has_unsupported = !unsupported_predicates.is_empty();
                let nat_desc = if has_unsupported {
                    format!(
                        "[UNMODELED PREDICATE - disabled: {}] {}",
                        unsupported_predicates.join(", "),
                        comment
                    )
                } else {
                    comment
                };
                nat_rules.push(NatRule {
                    id: format!("nft-nat-{}", nat_rules.len() + 1),
                    interface: iif.unwrap_or_else(|| "host_in".to_string()),
                    protocol: if proto == "any" { "tcp".to_string() } else { proto },
                    src: src.unwrap_or_else(|| "any".to_string()),
                    dst: dst.unwrap_or_else(|| "any".to_string()),
                    dst_port,
                    target,
                    local_port,
                    description: nat_desc,
                    enabled: !has_unsupported,
                });
                continue;
            }

            let Some(act) = action else {
                continue;
            };

            let (direction, interface, final_src, final_dst) = if is_loopback {
                (
                    if ch.hook == "output" {
                        Direction::Out
                    } else {
                        Direction::In
                    },
                    "lo".to_string(),
                    src.unwrap_or_else(|| "127.0.0.0/8".to_string()),
                    dst.unwrap_or_else(|| "127.0.0.0/8".to_string()),
                )
            } else {
                match ch.hook.as_str() {
                    "output" => (
                        Direction::Out,
                        oif.unwrap_or_else(|| "local".to_string()),
                        src.unwrap_or_else(|| "local".to_string()),
                        dst.unwrap_or_else(|| "any".to_string()),
                    ),
                    "forward" => (
                        Direction::In,
                        iif.unwrap_or_else(|| "host_in".to_string()),
                        src.unwrap_or_else(|| "any".to_string()),
                        dst.or(oif).unwrap_or_else(|| "any".to_string()),
                    ),
                    _ => (
                        Direction::In,
                        iif.unwrap_or_else(|| "host_in".to_string()),
                        src.unwrap_or_else(|| "any".to_string()),
                        dst.unwrap_or_else(|| "local".to_string()),
                    ),
                }
            };

            let automatic = is_loopback
                || (is_established_only && act == RuleAction::Pass)
                || (is_invalid_only && matches!(act, RuleAction::Block | RuleAction::Reject));
            let order = rules.len() + 1;
            let has_unsupported = !unsupported_predicates.is_empty();
            let base_description = if comment.is_empty() {
                format!("nft {} ({})", ch.name, trimmed)
            } else {
                comment
            };
            let description = if has_unsupported {
                format!(
                    "[UNMODELED PREDICATE - disabled: {}] {}",
                    unsupported_predicates.join(", "),
                    base_description
                )
            } else {
                base_description
            };
            rules.push(FilterRule {
                id: format!("nft-{}-{}", ch.name, order),
                order,
                enabled: !has_unsupported,
                floating: false,
                automatic: automatic && !has_unsupported,
                quick: true,
                action: act,
                interface,
                direction,
                ip_family: ip_fam,
                protocol: proto,
                src: final_src,
                src_not,
                src_port,
                dst: final_dst,
                dst_not,
                dst_port,
                gateway: None,
                log,
                description,
                stats: None,
            });
        }
    }

    let hostname = derive_linux_hostname(filename, client_name, "linux-nftables");

    Ok(FirewallSnapshot {
        platform: Platform::Nftables,
        source: format!("nftables:{filename}"),
        hostname,
        captured_at: captured_at.to_string(),
        interfaces,
        aliases,
        nat_rules,
        rules,
        active_states: None,
        state_limit: None,
        hosts: Vec::new(),
    })
}

// ============================================================================
// 3. Linux UFW (`ufw status numbered` / `ufw status verbose` / `user.rules`)
// ============================================================================

fn parse_ufw_port_proto(tok: &str) -> (String, Option<String>) {
    let clean = tok.trim();
    if clean.eq_ignore_ascii_case("anywhere") || clean.eq_ignore_ascii_case("any") {
        return ("any".to_string(), None);
    }
    if let Some((port, proto)) = clean.split_once('/') {
        let p = proto.trim().to_ascii_lowercase();
        let port_s = port.trim();
        let port_opt = if port_s.is_empty() || port_s.eq_ignore_ascii_case("any") {
            None
        } else {
            Some(port_s.to_string())
        };
        return (p, port_opt);
    }
    // Check named service or numeric port without proto
    if clean.chars().all(|c| c.is_ascii_digit() || c == ':' || c == ',') {
        return ("tcp/udp".to_string(), Some(clean.to_string()));
    }
    if let Some((mp, mport)) = resolve_proxmox_macro(clean) {
        return (mp.to_string(), mport.map(str::to_string));
    }
    ("any".to_string(), Some(clean.to_string()))
}

pub fn parse_ufw(
    input: &str,
    filename: &str,
    client_name: &str,
    captured_at: &str,
) -> Result<FirewallSnapshot, ParseError> {
    let clean = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut interfaces: Vec<Interface> = Vec::new();
    ensure_host_iface(&mut interfaces, "host_in", "Inbound (Host)", "host");
    ensure_host_iface(&mut interfaces, "local", "This Host", "lo");

    let mut rules: Vec<FilterRule> = Vec::new();
    let mut default_in_allow = false;
    let mut default_out_allow = false;
    let mut saw_user_rules_tuple = false;

    for raw_line in clean.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        // Format A: `/etc/ufw/user.rules` tuple lines:
        // `### tuple ### allow tcp 22 0.0.0.0/0 any 10.0.10.0/24 in`
        if let Some(rest) = line.strip_prefix("### tuple ###") {
            saw_user_rules_tuple = true;
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 7 {
                let (action, rate_note) = match parts[0].to_ascii_lowercase().as_str() {
                    "allow" => (RuleAction::Pass, ""),
                    "limit" => (RuleAction::Pass, " [rate-limited]"),
                    "reject" => (RuleAction::Reject, ""),
                    _ => (RuleAction::Block, ""),
                };
                let proto = parts[1].to_ascii_lowercase();
                let dst_port = if parts[2] == "any" {
                    None
                } else {
                    Some(parts[2].to_string())
                };
                let dst_raw = parts[3];
                let src_port = if parts[4] == "any" {
                    None
                } else {
                    Some(parts[4].to_string())
                };
                let src_raw = parts[5];
                let dir_tok = parts[6].to_ascii_lowercase();
                let direction = if dir_tok.starts_with("out") {
                    Direction::Out
                } else {
                    Direction::In
                };
                let iface_override = parts.get(7).copied().filter(|s| !s.starts_with('#'));
                if let Some(ifn) = iface_override {
                    ensure_host_iface(&mut interfaces, ifn, ifn, ifn);
                }

                let is_v6 = dst_raw.contains(':') || src_raw.contains(':');
                let ip_family = if is_v6 { IpFamily::Inet6 } else { IpFamily::Inet };
                let normalize_addr = |a: &str| {
                    if a == "0.0.0.0/0" || a == "::/0" || a == "any" {
                        "any".to_string()
                    } else {
                        a.to_string()
                    }
                };
                let (interface, src, dst) = match direction {
                    Direction::Out => (
                        iface_override.unwrap_or("local").to_string(),
                        {
                            let s = normalize_addr(src_raw);
                            if s == "any" { "local".to_string() } else { s }
                        },
                        normalize_addr(dst_raw),
                    ),
                    _ => (
                        iface_override.unwrap_or("host_in").to_string(),
                        normalize_addr(src_raw),
                        {
                            let d = normalize_addr(dst_raw);
                            if d == "any" { "local".to_string() } else { d }
                        },
                    ),
                };

                let order = rules.len() + 1;
                rules.push(FilterRule {
                    id: format!("ufw-tuple-{order}"),
                    order,
                    enabled: true,
                    floating: false,
                    automatic: false,
                    quick: true,
                    action,
                    interface,
                    direction,
                    ip_family,
                    protocol: proto,
                    src,
                    src_not: false,
                    src_port,
                    dst,
                    dst_not: false,
                    dst_port,
                    gateway: None,
                    log: false,
                    description: format!("UFW user.rules #{order}{rate_note}"),
                    stats: None,
                });
            }
            continue;
        }

        if saw_user_rules_tuple {
            continue;
        }

        // Format B: `ufw status verbose` / `ufw status numbered`
        if let Some(def_rest) = line.strip_prefix("Default:") {
            let low = def_rest.to_ascii_lowercase();
            if low.contains("allow (incoming)") {
                default_in_allow = true;
            }
            if low.contains("allow (outgoing)") {
                default_out_allow = true;
            }
            continue;
        }
        if line.starts_with("Status:")
            || line.starts_with("Logging:")
            || line.starts_with("New profiles:")
            || line.starts_with("To ")
            || line.starts_with("--")
        {
            continue;
        }

        // Strip leading `[ 1]` number prefix if present
        let after_num = if line.starts_with('[')
            && let Some(rb) = line.find(']')
        {
            line[rb + 1..].trim()
        } else {
            line
        };

        let (body, comment) = match after_num.split_once('#') {
            Some((b, c)) => (b.trim(), c.trim().to_string()),
            None => (after_num, String::new()),
        };

        // Locate action keyword (`ALLOW IN`, `ALLOW OUT`, `DENY IN`, `REJECT IN`, `LIMIT IN`, `ALLOW`, `DENY`, etc.)
        let action_markers = [
            ("ALLOW IN", RuleAction::Pass, Direction::In, false),
            ("ALLOW OUT", RuleAction::Pass, Direction::Out, false),
            ("ALLOW FWD", RuleAction::Pass, Direction::In, false),
            ("DENY IN", RuleAction::Block, Direction::In, false),
            ("DENY OUT", RuleAction::Block, Direction::Out, false),
            ("REJECT IN", RuleAction::Reject, Direction::In, false),
            ("REJECT OUT", RuleAction::Reject, Direction::Out, false),
            ("LIMIT IN", RuleAction::Pass, Direction::In, true),
            ("LIMIT OUT", RuleAction::Pass, Direction::Out, true),
            ("ALLOW", RuleAction::Pass, Direction::In, false),
            ("DENY", RuleAction::Block, Direction::In, false),
            ("REJECT", RuleAction::Reject, Direction::In, false),
            ("LIMIT", RuleAction::Pass, Direction::In, true),
        ];

        let mut matched_marker = None;
        for (marker, act, dir, rate_lim) in &action_markers {
            if let Some(pos) = body.find(marker) {
                let before_ok = pos == 0
                    || body[..pos]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_whitespace);
                let after_idx = pos + marker.len();
                let after_ok = after_idx == body.len()
                    || body[after_idx..]
                        .chars()
                        .next()
                        .is_some_and(char::is_whitespace);
                if before_ok && after_ok {
                    matched_marker = Some((pos, after_idx, act.clone(), dir.clone(), *rate_lim));
                    break;
                }
            }
        }
        let Some((m_start, m_end, action, direction, rate_limited)) = matched_marker else {
            continue;
        };

        let to_raw = body[..m_start].trim();
        let from_raw = body[m_end..].trim();
        let is_v6 = to_raw.contains("(v6)") || from_raw.contains("(v6)");
        let ip_family = if is_v6 { IpFamily::Inet6 } else { IpFamily::Inet };

        let strip_v6 = |s: &str| s.replace("(v6)", "").trim().to_string();
        let to_clean = strip_v6(to_raw);
        let from_clean = strip_v6(from_raw);

        // Extract optional `on <iface>` from either side
        let mut iface_override: Option<String> = None;
        let strip_on_iface = |s: &str, out_if: &mut Option<String>, ifaces: &mut Vec<Interface>| -> String {
            let toks: Vec<&str> = s.split_whitespace().collect();
            let mut kept = Vec::new();
            let mut i = 0;
            while i < toks.len() {
                if toks[i].eq_ignore_ascii_case("on") && i + 1 < toks.len() {
                    let ifn = toks[i + 1].to_string();
                    ensure_host_iface(ifaces, &ifn, &ifn, &ifn);
                    *out_if = Some(ifn);
                    i += 2;
                } else {
                    kept.push(toks[i]);
                    i += 1;
                }
            }
            kept.join(" ")
        };

        let to_spec = strip_on_iface(&to_clean, &mut iface_override, &mut interfaces);
        let from_spec = strip_on_iface(&from_clean, &mut iface_override, &mut interfaces);

        // Parse `to_spec`: could be `22/tcp`, `10.0.10.5 443/tcp`, `Anywhere`, `80,443/tcp`, `OpenSSH`
        let to_toks: Vec<&str> = to_spec.split_whitespace().collect();
        let (to_addr_opt, proto, dst_port) = if to_toks.len() >= 2
            && (to_toks[0].parse::<IpAddr>().is_ok() || to_toks[0].parse::<IpNet>().is_ok())
        {
            let (p, dp) = parse_ufw_port_proto(to_toks[1]);
            (Some(to_toks[0].to_string()), p, dp)
        } else if to_toks.len() == 1
            && (to_toks[0].parse::<IpAddr>().is_ok() || to_toks[0].parse::<IpNet>().is_ok())
        {
            (Some(to_toks[0].to_string()), "any".to_string(), None)
        } else {
            let (p, dp) = parse_ufw_port_proto(&to_spec);
            (None, p, dp)
        };

        let from_norm = if from_spec.is_empty() || from_spec.eq_ignore_ascii_case("anywhere") {
            "any".to_string()
        } else {
            from_spec.split_whitespace().next().unwrap_or("any").to_string()
        };

        let (interface, src, dst) = match direction {
            Direction::Out => (
                iface_override.unwrap_or_else(|| "local".to_string()),
                if from_norm == "any" { "local".to_string() } else { from_norm },
                to_addr_opt.unwrap_or_else(|| "any".to_string()),
            ),
            _ => (
                iface_override.unwrap_or_else(|| "host_in".to_string()),
                from_norm,
                to_addr_opt.unwrap_or_else(|| "local".to_string()),
            ),
        };

        let rate_tag = if rate_limited { " [rate-limited]" } else { "" };
        let description = if comment.is_empty() {
            format!("UFW {to_spec}{rate_tag}")
        } else {
            format!("{comment}{rate_tag}")
        };

        let order = rules.len() + 1;
        rules.push(FilterRule {
            id: format!("ufw-rule-{order}"),
            order,
            enabled: true,
            floating: false,
            automatic: false,
            quick: true,
            action,
            interface,
            direction,
            ip_family,
            protocol: proto,
            src,
            src_not: false,
            src_port: None,
            dst,
            dst_not: false,
            dst_port,
            gateway: None,
            log: false,
            description,
            stats: None,
        });
    }

    if default_in_allow {
        let order = rules.len() + 1;
        rules.push(FilterRule {
            id: "ufw-default-in".to_string(),
            order,
            enabled: true,
            floating: false,
            automatic: false,
            quick: true,
            action: RuleAction::Pass,
            interface: "host_in".to_string(),
            direction: Direction::In,
            ip_family: IpFamily::Inet46,
            protocol: "any".to_string(),
            src: "any".to_string(),
            src_not: false,
            src_port: None,
            dst: "local".to_string(),
            dst_not: false,
            dst_port: None,
            gateway: None,
            log: false,
            description: "UFW default allow (incoming)".to_string(),
            stats: None,
        });
    }
    if default_out_allow {
        let order = rules.len() + 1;
        rules.push(FilterRule {
            id: "ufw-default-out".to_string(),
            order,
            enabled: true,
            floating: false,
            automatic: false,
            quick: true,
            action: RuleAction::Pass,
            interface: "local".to_string(),
            direction: Direction::Out,
            ip_family: IpFamily::Inet46,
            protocol: "any".to_string(),
            src: "local".to_string(),
            src_not: false,
            src_port: None,
            dst: "any".to_string(),
            dst_not: false,
            dst_port: None,
            gateway: None,
            log: false,
            description: "UFW default allow (outgoing)".to_string(),
            stats: None,
        });
    }

    let hostname = derive_linux_hostname(filename, client_name, "linux-ufw");

    Ok(FirewallSnapshot {
        platform: Platform::Nftables,
        source: format!("ufw:{filename}"),
        hostname,
        captured_at: captured_at.to_string(),
        interfaces,
        aliases: HashMap::new(),
        nat_rules: Vec::new(),
        rules,
        active_states: None,
        state_limit: None,
        hosts: Vec::new(),
    })
}

/// Detect whether a text payload looks like UFW status or UFW user.rules.
pub(crate) fn looks_like_ufw(input: &str) -> bool {
    let mut has_status_header = false;
    let mut has_action_line = false;
    for raw in input.lines().take(120) {
        let l = raw.trim();
        if l.starts_with("### tuple ###") || l.contains("-A ufw-user-input") || l.contains("-A ufw-user-output") {
            return true;
        }
        if l.starts_with("Status: active") || l.starts_with("Status: inactive") {
            has_status_header = true;
        }
        if l.starts_with("Default:") && (l.contains("(incoming)") || l.contains("(outgoing)")) {
            return true;
        }
        if l.contains("ALLOW IN")
            || l.contains("DENY IN")
            || l.contains("REJECT IN")
            || l.contains("LIMIT IN")
            || l.contains("ALLOW OUT")
            || l.contains("DENY OUT")
        {
            has_action_line = true;
        }
    }
    has_status_header || has_action_line
}

/// Detect whether a text payload looks like Linux `nftables` (`nft list ruleset`).
pub(crate) fn looks_like_nftables(input: &str) -> bool {
    let mut saw_table = false;
    let mut saw_chain_or_flush = false;
    for raw in input.lines().take(120) {
        let l = raw.trim();
        if l.starts_with("#!/usr/sbin/nft") || l.starts_with("#!/sbin/nft") || l == "flush ruleset" {
            saw_chain_or_flush = true;
        }
        for fam in ["inet", "ip", "ip6", "bridge", "netdev", "arp"] {
            let prefix = format!("table {fam} ");
            if l.starts_with(&prefix) && l.contains('{') {
                saw_table = true;
            }
            let add_prefix = format!("add table {fam} ");
            if l.starts_with(&add_prefix) {
                saw_table = true;
            }
        }
        if l.starts_with("chain ") && l.contains('{') {
            saw_chain_or_flush = true;
        }
        if l.starts_with("type filter hook ") || l.starts_with("type nat hook ") {
            return true;
        }
    }
    saw_table && saw_chain_or_flush
}

/// Detect whether a text payload looks like a Proxmox VE `.fw` INI file.
pub(crate) fn looks_like_proxmox_fw(input: &str) -> bool {
    let mut hits: HashSet<&'static str> = HashSet::new();
    for raw in input.lines().take(200) {
        let l = raw.trim();
        let u = l.to_ascii_uppercase();
        if u == "[RULES]" {
            hits.insert("rules");
        } else if u == "[OPTIONS]" {
            hits.insert("options");
        } else if u == "[ALIASES]" {
            hits.insert("aliases");
        } else if u.starts_with("[IPSET ") && u.ends_with(']') {
            hits.insert("ipset");
        } else if u.starts_with("[GROUP ") && u.ends_with(']') {
            hits.insert("group");
        }
    }
    !hits.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxmox_multibyte_utf8_section_header_never_panics() {
        let input = "[RULES]\n[aaaaaé]\nIN ACCEPT -p tcp -dport 22\n";
        let snap = parse_proxmox_fw(input, "utf8.fw", "", "2026-12-24")
            .expect("multibyte section header must not panic");
        assert_eq!(snap.platform, Platform::Proxmox);
    }

    #[test]
    fn nftables_negated_interface_or_unknown_predicate_disables_rule_instead_of_widening() {
        let input = r#"
table inet filter {
    chain input {
        type filter hook input priority 0; policy accept;
        iifname != "eth0" drop comment "Exclude eth0"
        meta mark 0x1 accept comment "Mark-gated allow"
        tcp dport != 22 drop comment "Negated port"
        ip saddr 10.0.0.0/24 tcp dport 443 accept comment "Safe modeled rule"
    }
}
"#;
        let snap = parse_nftables(input, "neg.nft", "", "2026-12-24").unwrap();
        assert!(snap.rules.len() >= 4, "expected 4 explicit rules (+ optional chain policy), got {}", snap.rules.len());
        assert!(!snap.rules[0].enabled, "iifname != must not widen to active drop");
        assert!(snap.rules[0].description.contains("UNMODELED PREDICATE"));
        assert!(!snap.rules[1].enabled, "meta mark must not widen to active accept");
        assert!(!snap.rules[2].enabled, "dport != must not widen to active drop");
        assert!(snap.rules[3].enabled, "fully modeled rule stays enabled");
    }
}
