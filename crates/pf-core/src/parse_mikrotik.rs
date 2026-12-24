use crate::hosts::{HostDirectory, HostRecord, HostSource, split_host_and_domain, validate_host_record};
use crate::model::*;
use crate::parse_xml::ParseError;
use ipnet::IpNet;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Join RouterOS backslash line continuations (outside double quotes) into logical lines.
fn join_rsc_lines(input: &str) -> Vec<String> {
    let clean = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut lines: Vec<String> = Vec::new();
    let mut buf = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for raw_line in clean.lines() {
        let trimmed_end = raw_line.trim_end_matches('\r');
        // Check if this line is a full-line comment while not continuing an existing command
        if buf.is_empty() && trimmed_end.trim_start().starts_with('#') {
            continue;
        }
        // Track quote state across this physical line to know whether a trailing `\` is a continuation
        let mut line_in_quotes = in_quotes;
        let mut line_escaped = escaped;
        let chars: Vec<char> = trimmed_end.chars().collect();
        for &c in &chars {
            if line_in_quotes {
                if line_escaped {
                    line_escaped = false;
                } else if c == '\\' {
                    line_escaped = true;
                } else if c == '"' {
                    line_in_quotes = false;
                }
            } else if c == '"' {
                line_in_quotes = true;
            }
        }

        let trimmed_ws_end = trimmed_end.trim_end();
        let is_continuation = !line_in_quotes && trimmed_ws_end.ends_with('\\');
        if is_continuation {
            let without_bs = &trimmed_ws_end[..trimmed_ws_end.len() - 1];
            if !buf.is_empty() && !buf.ends_with(' ') && !without_bs.starts_with(' ') {
                buf.push(' ');
            }
            buf.push_str(without_bs.trim_start());
            in_quotes = line_in_quotes;
            escaped = line_escaped;
        } else {
            if !buf.is_empty() {
                if !buf.ends_with(' ') && !trimmed_end.starts_with(' ') {
                    buf.push(' ');
                }
                buf.push_str(trimmed_end.trim_start());
                lines.push(std::mem::take(&mut buf));
            } else {
                let t = trimmed_end.trim();
                if !t.is_empty() {
                    lines.push(t.to_string());
                }
            }
            in_quotes = false;
            escaped = false;
        }
    }

    if !buf.trim().is_empty() {
        lines.push(buf.trim().to_string());
    }
    lines
}

/// Tokenize a single RouterOS command into `key=value` pairs (respecting double quotes & escapes)
/// plus the leading verb (`add`, `set`, etc.).
fn parse_rsc_attrs(cmd: &str) -> (String, HashMap<String, String>) {
    let mut verb = String::new();
    let mut attrs = HashMap::new();
    let mut chars = cmd.chars().peekable();

    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '#' {
            break; // unquoted inline comment
        }

        // Read key or bare token until whitespace or '='
        let mut token = String::new();
        let mut is_kv = false;
        while let Some(&ch) = chars.peek() {
            if ch == '=' {
                chars.next();
                is_kv = true;
                break;
            }
            if ch.is_whitespace() {
                break;
            }
            if ch == '"' {
                chars.next();
                token.push_str(&read_quoted(&mut chars));
                break;
            }
            token.push(ch);
            chars.next();
        }

        if is_kv {
            let val = if chars.peek() == Some(&'"') {
                chars.next();
                read_quoted(&mut chars)
            } else {
                let mut v = String::new();
                while let Some(&ch) = chars.peek() {
                    if ch.is_whitespace() {
                        break;
                    }
                    if ch == '"' {
                        chars.next();
                        v.push_str(&read_quoted(&mut chars));
                    } else {
                        v.push(ch);
                        chars.next();
                    }
                }
                v
            };
            attrs.insert(token.to_ascii_lowercase(), val);
        } else if verb.is_empty() {
            verb = token.to_ascii_lowercase();
        } else if let Some(bare) = token.strip_prefix('!') {
            attrs.insert(bare.to_ascii_lowercase(), "no".to_string());
        } else {
            attrs.insert(token.to_ascii_lowercase(), "yes".to_string());
        }
    }

    (verb, attrs)
}

fn read_quoted(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut out = String::new();
    let mut esc = false;
    for ch in chars.by_ref() {
        if esc {
            match ch {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '"' {
            break;
        } else {
            out.push(ch);
        }
    }
    out
}

fn strip_neg(raw: &str) -> (String, bool) {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix('!') {
        (rest.trim().to_string(), true)
    } else {
        (t.to_string(), false)
    }
}

fn is_yes(val: Option<&String>) -> bool {
    val.is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "yes" | "true" | "1"))
}

fn is_pure_established_state(conn_state: Option<&String>) -> bool {
    let Some(raw) = conn_state.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return false;
    };
    let tokens: Vec<String> = raw
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    !tokens.is_empty()
        && tokens
            .iter()
            .all(|t| matches!(t.as_str(), "established" | "related" | "untracked"))
}

fn is_pure_invalid_state(conn_state: Option<&String>) -> bool {
    conn_state
        .map(|s| s.trim().eq_ignore_ascii_case("invalid"))
        .unwrap_or(false)
}

fn map_mikrotik_action(raw: &str) -> (RuleAction, Option<&'static str>) {
    match raw.trim().to_ascii_lowercase().as_str() {
        "accept" => (RuleAction::Pass, None),
        "drop" | "tarpit" => (RuleAction::Block, None),
        "reject" => (RuleAction::Reject, None),
        "fasttrack-connection" => (RuleAction::Match, Some("fasttrack-connection")),
        "passthrough" => (RuleAction::Match, Some("passthrough")),
        "log" => (RuleAction::Match, Some("log")),
        "jump" => (RuleAction::Match, Some("jump")),
        "return" => (RuleAction::Match, Some("return")),
        "add-src-to-address-list" => (RuleAction::Match, Some("add-src-to-address-list")),
        "add-dst-to-address-list" => (RuleAction::Match, Some("add-dst-to-address-list")),
        _ => (RuleAction::Match, Some("other")),
    }
}

pub fn parse_mikrotik_rsc(
    input: &str,
    filename: &str,
    client_name: &str,
    captured_at: &str,
) -> Result<FirewallSnapshot, ParseError> {
    let lines = join_rsc_lines(input);
    if lines.is_empty() {
        return Err(ParseError::InvalidFormat {
            format: "MikroTik RouterOS",
            detail: "Empty .rsc configuration".to_string(),
        });
    }

    let mut current_section = String::new();
    let mut hostname: Option<String> = None;

    // Interface tracking
    let mut iface_order: Vec<String> = Vec::new();
    let mut iface_vlan: HashMap<String, (u16, String)> = HashMap::new(); // name -> (vlan_id, parent)
    let mut iface_addr: HashMap<String, (String, String)> = HashMap::new(); // iface -> (ip, cidr)
    let mut iface_lists: HashMap<String, Vec<String>> = HashMap::new(); // list_lower -> [iface_names]
    let mut wan_ifaces: HashSet<String> = HashSet::new();

    // Address lists -> aliases
    let mut addr_lists: BTreeMap<String, Vec<String>> = BTreeMap::new();

    // Raw rule and NAT records collected in file order
    let mut raw_filter_rules: Vec<(IpFamily, HashMap<String, String>)> = Vec::new();
    let mut raw_nat_rules: Vec<HashMap<String, String>> = Vec::new();
    let mut raw_hosts: Vec<HostRecord> = Vec::new();

    let register_iface = |iface_order: &mut Vec<String>, name: &str| {
        let t = name.trim();
        if t.is_empty() || t.starts_with('!') || t.eq_ignore_ascii_case("all") {
            return;
        }
        if !iface_order.iter().any(|x| x.eq_ignore_ascii_case(t)) {
            iface_order.push(t.to_string());
        }
    };

    for line in &lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let (section, rest) = if trimmed.starts_with('/') {
            // Check if this line is a pure section header or an inline `/path add ...` command
            let mut parts = trimmed.split_whitespace();
            let mut path_tokens: Vec<&str> = Vec::new();
            let mut cmd_start: Option<&str> = None;
            for tok in parts.by_ref() {
                if matches!(tok, "add" | "set" | "remove" | "enable" | "disable" | "print") {
                    cmd_start = Some(tok);
                    break;
                }
                path_tokens.push(tok);
            }
            let sec = path_tokens.join(" ").to_ascii_lowercase();
            current_section = sec.clone();
            if let Some(verb) = cmd_start {
                let tail: Vec<&str> = std::iter::once(verb).chain(parts).collect();
                (sec, Some(tail.join(" ")))
            } else {
                (sec, None)
            }
        } else {
            (current_section.clone(), Some(trimmed.to_string()))
        };

        let Some(cmd_body) = rest else {
            continue;
        };
        let (verb, attrs) = parse_rsc_attrs(&cmd_body);
        if verb != "add" && verb != "set" {
            continue;
        }

        match section.as_str() {
            "/system identity" => {
                if let Some(name) = attrs.get("name").filter(|s| !s.is_empty()) {
                    hostname = Some(name.clone());
                }
            }
            "/interface vlan" => {
                if let Some(name) = attrs.get("name").filter(|s| !s.is_empty()) {
                    register_iface(&mut iface_order, name);
                    let vlan_id = attrs
                        .get("vlan-id")
                        .and_then(|v| v.parse::<u16>().ok())
                        .unwrap_or(0);
                    let parent = attrs
                        .get("interface")
                        .cloned()
                        .unwrap_or_else(|| name.clone());
                    if vlan_id > 0 {
                        iface_vlan.insert(name.to_ascii_lowercase(), (vlan_id, parent));
                    }
                }
            }
            "/interface bridge" | "/interface wireguard" | "/interface ethernet" => {
                if let Some(name) = attrs.get("name").filter(|s| !s.is_empty()) {
                    register_iface(&mut iface_order, name);
                }
            }
            "/interface list member" => {
                if is_yes(attrs.get("disabled")) {
                    continue;
                }
                if let (Some(list), Some(iface)) = (attrs.get("list"), attrs.get("interface")) {
                    let list_l = list.to_ascii_lowercase();
                    register_iface(&mut iface_order, iface);
                    iface_lists
                        .entry(list_l.clone())
                        .or_default()
                        .push(iface.clone());
                    if list_l == "wan" || list_l.starts_with("wan") || list_l == "external" {
                        wan_ifaces.insert(iface.to_ascii_lowercase());
                    }
                }
            }
            "/ip address" => {
                if is_yes(attrs.get("disabled")) {
                    continue;
                }
                if let (Some(addr), Some(iface)) = (attrs.get("address"), attrs.get("interface")) {
                    register_iface(&mut iface_order, iface);
                    if let Ok(net) = addr.trim().parse::<IpNet>() {
                        iface_addr.insert(
                            iface.to_ascii_lowercase(),
                            (net.addr().to_string(), net.trunc().to_string()),
                        );
                    }
                }
            }
            "/ipv6 address" => {
                if is_yes(attrs.get("disabled")) {
                    continue;
                }
                if let (Some(addr), Some(iface)) = (attrs.get("address"), attrs.get("interface")) {
                    register_iface(&mut iface_order, iface);
                    if let Ok(net) = addr.trim().parse::<IpNet>() {
                        // Preserve existing IPv4 address if already present on dual-stack interfaces.
                        iface_addr
                            .entry(iface.to_ascii_lowercase())
                            .or_insert_with(|| (net.addr().to_string(), net.trunc().to_string()));
                    }
                }
            }
            "/ip firewall address-list" | "/ipv6 firewall address-list" => {
                if is_yes(attrs.get("disabled")) {
                    continue;
                }
                if let (Some(list), Some(addr)) = (attrs.get("list"), attrs.get("address")) {
                    addr_lists
                        .entry(list.clone())
                        .or_default()
                        .push(addr.trim().to_string());
                }
            }
            "/ip firewall filter" => {
                raw_filter_rules.push((IpFamily::Inet, attrs));
            }
            "/ipv6 firewall filter" => {
                raw_filter_rules.push((IpFamily::Inet6, attrs));
            }
            "/ip firewall nat" => {
                raw_nat_rules.push(attrs);
            }
            "/ip dhcp-server lease" => {
                if is_yes(attrs.get("disabled")) {
                    continue;
                }
                if let Some(ip) = attrs.get("address") {
                    let raw_host = attrs
                        .get("host-name")
                        .or_else(|| attrs.get("comment"))
                        .map(String::as_str)
                        .unwrap_or("");
                    if !raw_host.is_empty() {
                        // Take first whitespace-free token if comment has spaces
                        let clean_name = raw_host
                            .split_whitespace()
                            .next()
                            .unwrap_or(raw_host);
                        let (h, d) = split_host_and_domain(clean_name);
                        if let Ok(rec) = validate_host_record(HostRecord {
                            ip: ip.clone(),
                            hostname: h,
                            domain: d,
                            source: HostSource::ConfigDhcp,
                            mac: attrs.get("mac-address").cloned(),
                            notes: attrs
                                .get("comment")
                                .cloned()
                                .unwrap_or_else(|| "MikroTik DHCP lease".to_string()),
                        }) {
                            raw_hosts.push(rec);
                        }
                    }
                }
            }
            "/ip dns static" => {
                if is_yes(attrs.get("disabled")) {
                    continue;
                }
                if let (Some(ip), Some(name)) = (attrs.get("address"), attrs.get("name")) {
                    let (h, d) = split_host_and_domain(name);
                    if let Ok(rec) = validate_host_record(HostRecord {
                        ip: ip.clone(),
                        hostname: h,
                        domain: d,
                        source: HostSource::ConfigDhcp,
                        mac: None,
                        notes: attrs
                            .get("comment")
                            .cloned()
                            .unwrap_or_else(|| "MikroTik static DNS".to_string()),
                    }) {
                        raw_hosts.push(rec);
                    }
                }
            }
            _ => {}
        }
    }

    // Build aliases from address-lists
    let mut aliases: HashMap<String, Alias> = HashMap::new();
    for (name, values) in addr_lists {
        aliases.insert(
            name.clone(),
            Alias {
                name,
                alias_type: "network".to_string(),
                values,
                description: "MikroTik address-list".to_string(),
                enabled: true,
            },
        );
    }

    // Resolve interface list or interface spec into canonical interface string + negation note.
    // For negated interface specs (e.g. `in-interface-list=!LAN`), compute the complement over
    // known interfaces so `!LAN` binds to concrete non-LAN interfaces (e.g. `ether1`) instead of
    // widening into an unconditional floating rule that blocks LAN too!
    let resolve_iface_spec = |iface_val: Option<&String>,
                              list_val: Option<&String>,
                              iface_lists: &HashMap<String, Vec<String>>,
                              known_ifaces: &[String]|
     -> (Option<String>, Option<String>, bool) {
        if let Some(raw_if) = iface_val {
            let (clean, neg) = strip_neg(raw_if);
            if neg {
                let comp: Vec<String> = known_ifaces
                    .iter()
                    .filter(|i| !i.eq_ignore_ascii_case(&clean))
                    .cloned()
                    .collect();
                if !comp.is_empty() {
                    return (
                        Some(comp.join(",")),
                        Some(format!("not-in-interface:{clean}")),
                        false,
                    );
                }
                return (None, Some(format!("unexpanded-not-in-interface:{clean}")), true);
            }
            return (Some(clean), None, false);
        }
        if let Some(raw_list) = list_val {
            let (clean, neg) = strip_neg(raw_list);
            if neg {
                let excluded: HashSet<String> = iface_lists
                    .get(&clean.to_ascii_lowercase())
                    .map(|ms| ms.iter().map(|m| m.to_ascii_lowercase()).collect())
                    .unwrap_or_default();
                let comp: Vec<String> = known_ifaces
                    .iter()
                    .filter(|i| {
                        let low = i.to_ascii_lowercase();
                        !excluded.contains(&low) && !low.starts_with("bridge")
                    })
                    .cloned()
                    .collect();
                if !excluded.is_empty() && !comp.is_empty() {
                    return (
                        Some(comp.join(",")),
                        Some(format!("not-in-interface-list:{clean}")),
                        false,
                    );
                }
                return (
                    None,
                    Some(format!("unexpanded-not-in-interface-list:{clean}")),
                    true,
                );
            }
            if let Some(members) = iface_lists.get(&clean.to_ascii_lowercase())
                && !members.is_empty()
            {
                return (Some(members.join(",")), None, false);
            }
            return (Some(clean), None, false);
        }
        (None, None, false)
    };

    // Build FilterRules
    let mut rules: Vec<FilterRule> = Vec::new();
    for (idx, (ip_family, attrs)) in raw_filter_rules.into_iter().enumerate() {
        let chain = attrs
            .get("chain")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "forward".to_string());
        let raw_action = attrs
            .get("action")
            .map(String::as_str)
            .unwrap_or("accept");
        let (mut action, action_note) = map_mikrotik_action(raw_action);
        let enabled = !is_yes(attrs.get("disabled"));
        let log = is_yes(attrs.get("log"));

        let (in_if, in_neg_note, in_unexpanded_neg) = resolve_iface_spec(
            attrs.get("in-interface"),
            attrs.get("in-interface-list"),
            &iface_lists,
            &iface_order,
        );
        let (out_if, out_neg_note, _) = resolve_iface_spec(
            attrs.get("out-interface"),
            attrs.get("out-interface-list"),
            &iface_lists,
            &iface_order,
        );

        // Never allow an unexpanded negated in-interface to turn into an unconditional global block
        if in_unexpanded_neg {
            action = RuleAction::Match;
        }

        if let Some(ref s) = in_if {
            for p in s.split(',') {
                register_iface(&mut iface_order, p);
            }
        }
        if let Some(ref s) = out_if {
            for p in s.split(',') {
                register_iface(&mut iface_order, p);
            }
        }

        let direction = if chain == "output" {
            Direction::Out
        } else {
            Direction::In
        };

        let (interface, floating) = match in_if {
            Some(ref s) if !s.is_empty() => (s.clone(), s.contains(',')),
            _ => ("floating".to_string(), true),
        };

        let (src, src_not) = if let Some(sa) = attrs.get("src-address") {
            strip_neg(sa)
        } else if let Some(sal) = attrs.get("src-address-list") {
            strip_neg(sal)
        } else {
            ("any".to_string(), false)
        };

        let (dst, dst_not) = if let Some(da) = attrs.get("dst-address") {
            strip_neg(da)
        } else if let Some(dal) = attrs.get("dst-address-list") {
            strip_neg(dal)
        } else if chain == "input" {
            ("(self)".to_string(), false)
        } else if let Some(ref oif) = out_if {
            // If out-interface is a WAN interface, treat dst as any (Internet egress)
            let targets_wan = oif
                .split(',')
                .all(|p| wan_ifaces.contains(&p.trim().to_ascii_lowercase()));
            if targets_wan {
                ("any".to_string(), false)
            } else {
                (oif.clone(), false)
            }
        } else {
            ("any".to_string(), false)
        };

        let protocol = attrs
            .get("protocol")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "any".to_string());
        let src_port = attrs.get("src-port").cloned().filter(|s| !s.is_empty());
        let dst_port = attrs
            .get("dst-port")
            .or_else(|| attrs.get("port"))
            .cloned()
            .filter(|s| !s.is_empty());

        let pure_est = is_pure_established_state(attrs.get("connection-state"))
            && matches!(action, RuleAction::Pass | RuleAction::Match);
        let pure_inv = is_pure_invalid_state(attrs.get("connection-state"))
            && matches!(action, RuleAction::Block | RuleAction::Reject);
        let automatic = pure_est || pure_inv;

        let mut desc_parts: Vec<String> = Vec::new();
        if let Some(c) = attrs.get("comment").filter(|s| !s.is_empty()) {
            desc_parts.push(c.clone());
        } else {
            desc_parts.push(format!("chain={chain}"));
        }
        if let Some(note) = action_note {
            if let Some(jt) = attrs.get("jump-target") {
                desc_parts.push(format!("[{note} -> {jt}]"));
            } else {
                desc_parts.push(format!("[{note}]"));
            }
        }
        if let Some(cs) = attrs.get("connection-state").filter(|s| !s.is_empty()) {
            desc_parts.push(format!("[state:{cs}]"));
        }
        if let Some(n) = in_neg_note {
            desc_parts.push(format!("[{n}]"));
        }
        if let Some(n) = out_neg_note {
            desc_parts.push(format!("[{n}]"));
        }

        let order = rules.len() + 1;
        rules.push(FilterRule {
            id: format!("mt-filter-{}", idx + 1),
            order,
            enabled,
            floating,
            automatic,
            quick: true,
            action,
            interface,
            direction,
            ip_family,
            protocol,
            src,
            src_not,
            src_port,
            dst,
            dst_not,
            dst_port,
            gateway: None,
            log,
            description: desc_parts.join(" "),
            stats: None,
        });
    }

    // Build NatRules (strictly dstnat + dst-nat only; never masquerade or srcnat)
    let mut nat_rules: Vec<NatRule> = Vec::new();
    for (idx, attrs) in raw_nat_rules.into_iter().enumerate() {
        let chain = attrs
            .get("chain")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let action = attrs
            .get("action")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if chain != "dstnat" || action != "dst-nat" {
            continue;
        }
        let Some(target) = attrs.get("to-addresses").filter(|s| !s.is_empty()).cloned() else {
            continue;
        };
        let (in_if, _, _) = resolve_iface_spec(
            attrs.get("in-interface"),
            attrs.get("in-interface-list"),
            &iface_lists,
            &iface_order,
        );
        let interface = in_if.unwrap_or_else(|| {
            wan_ifaces
                .iter()
                .next()
                .cloned()
                .unwrap_or_else(|| "wan".to_string())
        });
        let protocol = attrs
            .get("protocol")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "tcp".to_string());
        let src = attrs
            .get("src-address")
            .or_else(|| attrs.get("src-address-list"))
            .cloned()
            .unwrap_or_else(|| "any".to_string());
        let dst = attrs
            .get("dst-address")
            .cloned()
            .unwrap_or_else(|| "any".to_string());
        let dst_port = attrs.get("dst-port").cloned().filter(|s| !s.is_empty());
        let local_port = attrs.get("to-ports").cloned().filter(|s| !s.is_empty());
        let description = attrs.get("comment").cloned().unwrap_or_default();
        let enabled = !is_yes(attrs.get("disabled"));

        nat_rules.push(NatRule {
            id: format!("mt-nat-{}", idx + 1),
            interface,
            protocol,
            src,
            dst,
            dst_port,
            target,
            local_port,
            description,
            enabled,
        });
    }

    // Build Interfaces
    let mut interfaces: Vec<Interface> = Vec::with_capacity(iface_order.len());
    for id in iface_order {
        let low = id.to_ascii_lowercase();
        let (ip_address, cidr) = iface_addr
            .get(&low)
            .map(|(ip, c)| (Some(ip.clone()), Some(c.clone())))
            .unwrap_or((None, None));
        let (vlan_tag, device) = iface_vlan
            .get(&low)
            .map(|(vid, parent)| (Some(*vid), format!("{parent}.{vid}")))
            .unwrap_or((None, id.clone()));
        let is_wan = wan_ifaces.contains(&low) || low == "wan";
        let name = if is_wan && !low.contains("wan") {
            format!("{id} (WAN)")
        } else {
            id.clone()
        };
        interfaces.push(Interface {
            id,
            name,
            device,
            enabled: true,
            cidr,
            ip_address,
            vlan_tag,
            status: Some("up".to_string()),
        });
    }

    let hosts = HostDirectory::from_records(raw_hosts).records;
    let final_hostname = hostname
        .or_else(|| {
            let c = client_name.trim();
            if !c.is_empty() { Some(c.to_string()) } else { None }
        })
        .unwrap_or_else(|| "mikrotik-router".to_string());

    Ok(FirewallSnapshot {
        platform: Platform::MikroTik,
        source: format!("mikrotik:{filename}"),
        hostname: final_hostname,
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
