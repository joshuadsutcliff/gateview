use crate::model::*;
use quick_xml::Reader;
use quick_xml::events::Event;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("XML parse error: {0}")]
    Xml(String),
    #[error("Unsupported or empty firewall config XML")]
    UnsupportedRoot,
    #[error("{format} parse error: {detail}")]
    InvalidFormat { format: &'static str, detail: String },
    #[error("Unsupported or unrecognized firewall config format: {0}")]
    UnsupportedFormat(String),
}

#[derive(Debug, Default, Clone)]
struct XmlNode {
    name: String,
    attrs: HashMap<String, String>,
    text: String,
    children: Vec<XmlNode>,
}

impl XmlNode {
    fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children.iter().find(|c| c.name == name)
    }

    fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a XmlNode> {
        self.children.iter().filter(move |c| c.name == name)
    }

    fn child_text(&self, name: &str) -> Option<String> {
        self.child(name)
            .map(|c| c.text.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn has_child(&self, name: &str) -> bool {
        self.child(name).is_some()
    }
}

const MAX_XML_DEPTH: usize = 128;

fn parse_dom(xml: &str) -> Result<XmlNode, ParseError> {
    let clean = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let mut reader = Reader::from_str(clean);
    reader.config_mut().trim_text(false);
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root: Option<XmlNode> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err(ParseError::Xml(format!(
                        "XML nesting exceeds maximum depth ({MAX_XML_DEPTH})"
                    )));
                }
                if stack.is_empty() && root.is_some() {
                    return Err(ParseError::Xml(
                        "Multiple top-level XML root elements".to_string(),
                    ));
                }
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let mut attrs = HashMap::new();
                for a in e.attributes().flatten() {
                    let k = String::from_utf8_lossy(a.key.as_ref()).to_string();
                    let v = String::from_utf8_lossy(a.value.as_ref()).to_string();
                    attrs.insert(k, v);
                }
                stack.push(XmlNode {
                    name,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            Ok(Event::Empty(e)) => {
                if stack.is_empty() && root.is_some() {
                    return Err(ParseError::Xml(
                        "Multiple top-level XML root elements".to_string(),
                    ));
                }
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let mut attrs = HashMap::new();
                for a in e.attributes().flatten() {
                    let k = String::from_utf8_lossy(a.key.as_ref()).to_string();
                    let v = String::from_utf8_lossy(a.value.as_ref()).to_string();
                    attrs.insert(k, v);
                }
                let node = XmlNode {
                    name,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    root = Some(node);
                }
            }
            Ok(Event::Text(e)) => {
                if let Some(top) = stack.last_mut() {
                    let t = e.unescape().map_err(|err| ParseError::Xml(err.to_string()))?;
                    top.text.push_str(&t);
                }
            }
            Ok(Event::CData(e)) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&String::from_utf8_lossy(e.as_ref()));
                }
            }
            Ok(Event::End(e)) => {
                let end_name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let Some(node) = stack.pop() else {
                    return Err(ParseError::Xml(format!(
                        "Unexpected closing XML tag </{end_name}>"
                    )));
                };
                if node.name != end_name {
                    return Err(ParseError::Xml(format!(
                        "Mismatched closing XML tag </{end_name}> (expected </{}>)",
                        node.name
                    )));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    root = Some(node);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(ParseError::Xml(e.to_string())),
            _ => {}
        }
    }

    if let Some(unclosed) = stack.last() {
        return Err(ParseError::Xml(format!(
            "Unexpected EOF: unclosed XML element <{}>",
            unclosed.name
        )));
    }

    root.ok_or(ParseError::UnsupportedRoot)
}

pub fn parse_config_xml(xml: &str, source_label: &str, captured_at: &str) -> Result<FirewallSnapshot, ParseError> {
    let root = parse_dom(xml)?;
    let platform = match root.name.to_lowercase().as_str() {
        "opnsense" => Platform::OpnSense,
        "pfsense" => Platform::PfSense,
        _ => return Err(ParseError::UnsupportedRoot),
    };

    let hostname = root
        .child("system")
        .and_then(|s| s.child_text("hostname"))
        .unwrap_or_else(|| "firewall".to_string());
    let system_domain = root
        .child("system")
        .and_then(|s| s.child_text("domain"))
        .unwrap_or_default();

    // Parse VLAN map: vlanif -> tag
    let mut vlan_tags: HashMap<String, u16> = HashMap::new();
    if let Some(vlans) = root.child("vlans") {
        for v in vlans.children_named("vlan") {
            if let (Some(vif), Some(tag_s)) = (v.child_text("vlanif"), v.child_text("tag")) {
                if let Ok(tag) = tag_s.parse::<u16>() {
                    vlan_tags.insert(vif, tag);
                }
            }
        }
    }

    // Parse Interfaces
    let mut interfaces = Vec::new();
    if let Some(ifaces) = root.child("interfaces") {
        for child in &ifaces.children {
            let id = child.name.clone();
            let device = child.child_text("if").unwrap_or_else(|| id.clone());
            let name = child
                .child_text("descr")
                .unwrap_or_else(|| id.to_uppercase());
            let enabled = child.has_child("enable")
                && child.child_text("enable").as_deref() != Some("0");
            let ipaddr = child.child_text("ipaddr");
            let subnet = child.child_text("subnet");
            let (ip_address, cidr) = match (ipaddr.as_deref(), subnet.as_deref()) {
                (Some(ip), Some(prefix)) if ip.parse::<std::net::IpAddr>().is_ok() => {
                    (Some(ip.to_string()), Some(format!("{ip}/{prefix}")))
                }
                (Some(ip), None) => match ip.parse::<std::net::IpAddr>() {
                    Ok(parsed) => {
                        let def_prefix = if parsed.is_ipv6() { 128 } else { 32 };
                        (Some(ip.to_string()), Some(format!("{ip}/{def_prefix}")))
                    }
                    Err(_) => (None, None),
                },
                _ => (None, None),
            };
            let vlan_tag = vlan_tags.get(&device).copied();
            interfaces.push(Interface {
                id,
                name,
                device,
                enabled,
                cidr,
                ip_address,
                vlan_tag,
                status: Some(if enabled { "up".into() } else { "disabled".into() }),
            });
        }
    }

    // Parse Aliases (pfSense <aliases><alias> and OPNsense <OPNsense><Firewall><Alias><aliases><alias>)
    let mut aliases: HashMap<String, Alias> = HashMap::new();
    if let Some(alias_sec) = root.child("aliases") {
        for a in alias_sec.children_named("alias") {
            if let Some(name) = a.child_text("name") {
                let raw = a
                    .child_text("address")
                    .or_else(|| a.child_text("content"))
                    .unwrap_or_default();
                let values = raw
                    .split(|c: char| c.is_whitespace() || c == ',' || c == '\n')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                aliases.insert(
                    name.clone(),
                    Alias {
                        name,
                        alias_type: a.child_text("type").unwrap_or_else(|| "host".into()),
                        values,
                        description: a.child_text("descr").or_else(|| a.child_text("description")).unwrap_or_default(),
                        enabled: true,
                    },
                );
            }
        }
    }
    if let Some(mvc_aliases) = root
        .child("OPNsense")
        .and_then(|o| o.child("Firewall"))
        .and_then(|f| f.child("Alias"))
        .and_then(|a| a.child("aliases"))
    {
        for a in mvc_aliases.children_named("alias") {
            if let Some(name) = a.child_text("name") {
                let raw = a.child_text("content").unwrap_or_default();
                let values = raw
                    .split(|c: char| c == '\n' || c == ',' || c == '\r')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let enabled = a.child_text("enabled").as_deref() != Some("0");
                aliases.insert(
                    name.clone(),
                    Alias {
                        name,
                        alias_type: a.child_text("type").unwrap_or_else(|| "host".into()),
                        values,
                        description: a.child_text("description").unwrap_or_default(),
                        enabled,
                    },
                );
            }
        }
    }

    // Parse NAT port-forward rules
    let mut nat_rules = Vec::new();
    if let Some(nat) = root.child("nat") {
        for (idx, r) in nat.children_named("rule").enumerate() {
            let (src, _) = extract_endpoint(r.child("source"));
            let (dst, dst_port) = extract_endpoint(r.child("destination"));
            nat_rules.push(NatRule {
                id: format!("nat-{}", idx + 1),
                interface: r.child_text("interface").unwrap_or_else(|| "wan".into()),
                protocol: r.child_text("protocol").unwrap_or_else(|| "tcp".into()),
                src,
                dst,
                dst_port,
                target: r.child_text("target").unwrap_or_default(),
                local_port: r.child_text("local-port"),
                description: r.child_text("descr").unwrap_or_default(),
                enabled: !r.has_child("disabled"),
            });
        }
    }

    // Parse legacy <filter><rule>
    let mut rules = Vec::new();
    if let Some(filter) = root.child("filter") {
        for r in filter.children_named("rule") {
            let order = rules.len() + 1;
            let id = r
                .attrs
                .get("uuid")
                .cloned()
                .or_else(|| r.child_text("tracker"))
                .unwrap_or_else(|| format!("rule-{order}"));
            let enabled = !r.has_child("disabled");
            let floating = r.has_child("floating")
                && r.child_text("floating").as_deref() != Some("0");
            let quick = if floating {
                r.child_text("quick").as_deref().map(|v| v != "0" && v != "no").unwrap_or(false)
            } else {
                true
            };
            let action = parse_action(r.child_text("type").as_deref().unwrap_or("pass"));
            let interface = r.child_text("interface").unwrap_or_else(|| "floating".into());
            let direction = parse_direction(r.child_text("direction").as_deref().unwrap_or("in"));
            let ip_family = parse_ip_family(r.child_text("ipprotocol").as_deref().unwrap_or("inet"));
            let protocol = r.child_text("protocol").unwrap_or_else(|| "any".into()).to_lowercase();
            let (src, src_port) = extract_endpoint(r.child("source"));
            let src_not = r.child("source").map(|s| s.has_child("not")).unwrap_or(false);
            let (dst, dst_port) = extract_endpoint(r.child("destination"));
            let dst_not = r.child("destination").map(|d| d.has_child("not")).unwrap_or(false);
            let gateway = r.child_text("gateway");
            let log = r.has_child("log");
            let description = r.child_text("descr").unwrap_or_default();

            rules.push(FilterRule {
                id,
                order,
                enabled,
                floating,
                automatic: false,
                quick,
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
                gateway,
                log,
                description,
                stats: None,
            });
        }
    }

    // Parse OPNsense MVC <OPNsense><Firewall><Filter><rules><rule>
    if let Some(mvc_rules) = root
        .child("OPNsense")
        .and_then(|o| o.child("Firewall"))
        .and_then(|f| f.child("Filter"))
        .and_then(|fl| fl.child("rules"))
    {
        for r in mvc_rules.children_named("rule") {
            let order = rules.len() + 1;
            let id = r
                .attrs
                .get("uuid")
                .cloned()
                .unwrap_or_else(|| format!("mvc-rule-{order}"));
            let enabled = r.child_text("enabled").as_deref() != Some("0");
            let interface = r.child_text("interface").unwrap_or_else(|| "floating".into());
            let floating = interface.is_empty() || interface.contains(',') || interface == "floating";
            let quick = r.child_text("quick").as_deref() != Some("0");
            let action = parse_action(r.child_text("action").as_deref().unwrap_or("pass"));
            let direction = parse_direction(r.child_text("direction").as_deref().unwrap_or("in"));
            let ip_family = parse_ip_family(r.child_text("ipprotocol").as_deref().unwrap_or("inet"));
            let protocol = r.child_text("protocol").unwrap_or_else(|| "any".into()).to_lowercase();
            let src = r.child_text("source_net").unwrap_or_else(|| "any".into());
            let src_not = r.child_text("source_not").as_deref() == Some("1");
            let src_port = r.child_text("source_port");
            let dst = r.child_text("destination_net").unwrap_or_else(|| "any".into());
            let dst_not = r.child_text("destination_not").as_deref() == Some("1");
            let dst_port = r.child_text("destination_port");
            let gateway = r.child_text("gateway");
            let log = r.child_text("log").as_deref() == Some("1");
            let description = r.child_text("description").unwrap_or_default();

            rules.push(FilterRule {
                id,
                order,
                enabled,
                floating,
                automatic: false,
                quick,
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
                gateway,
                log,
                description,
                stats: None,
            });
        }
    }

    // Parse static DHCP mappings (<dhcpd>/*/staticmap) and Unbound host overrides (<unbound>/hosts + OPNsense MVC unboundplus)
    let mut raw_hosts: Vec<crate::hosts::HostRecord> = Vec::new();
    if let Some(dhcpd) = root.child("dhcpd") {
        for iface_node in &dhcpd.children {
            let iface_domain = iface_node
                .child_text("domain")
                .unwrap_or_else(|| system_domain.clone());
            for sm in iface_node.children_named("staticmap") {
                let Some(ip) = sm.child_text("ipaddr") else {
                    continue;
                };
                let Some(host) = sm.child_text("hostname") else {
                    continue;
                };
                let domain = sm.child_text("domain").unwrap_or_else(|| iface_domain.clone());
                let mac = sm.child_text("mac");
                let notes = sm.child_text("descr").unwrap_or_default();
                if let Ok(rec) = crate::hosts::validate_host_record(crate::hosts::HostRecord {
                    ip,
                    hostname: host,
                    domain,
                    source: crate::hosts::HostSource::XmlDhcp,
                    mac,
                    notes,
                }) {
                    raw_hosts.push(rec);
                }
            }
        }
    }
    if let Some(unbound) = root.child("unbound") {
        for h in unbound.children_named("hosts") {
            let Some(ip) = h.child_text("ip") else {
                continue;
            };
            let Some(host) = h.child_text("host") else {
                continue;
            };
            let domain = h.child_text("domain").unwrap_or_else(|| system_domain.clone());
            let notes = h.child_text("descr").unwrap_or_default();
            if let Ok(rec) = crate::hosts::validate_host_record(crate::hosts::HostRecord {
                ip,
                hostname: host,
                domain,
                source: crate::hosts::HostSource::XmlUnbound,
                mac: None,
                notes,
            }) {
                raw_hosts.push(rec);
            }
        }
    }
    if let Some(mvc_unbound_hosts) = root
        .child("OPNsense")
        .and_then(|o| o.child("unboundplus"))
        .and_then(|u| u.child("hosts"))
    {
        for h in mvc_unbound_hosts.children_named("host") {
            if h.child_text("enabled").as_deref() == Some("0") {
                continue;
            }
            if let Some(rr) = h.child_text("rr")
                && !rr.eq_ignore_ascii_case("A")
                && !rr.eq_ignore_ascii_case("AAAA")
            {
                continue;
            }
            let Some(ip) = h.child_text("server").or_else(|| h.child_text("ip")) else {
                continue;
            };
            let Some(host) = h.child_text("hostname").or_else(|| h.child_text("host")) else {
                continue;
            };
            let domain = h.child_text("domain").unwrap_or_else(|| system_domain.clone());
            let notes = h
                .child_text("description")
                .or_else(|| h.child_text("descr"))
                .unwrap_or_default();
            if let Ok(rec) = crate::hosts::validate_host_record(crate::hosts::HostRecord {
                ip,
                hostname: host,
                domain,
                source: crate::hosts::HostSource::XmlUnbound,
                mac: None,
                notes,
            }) {
                raw_hosts.push(rec);
            }
        }
    }
    let hosts = crate::hosts::HostDirectory::from_records(raw_hosts).records;

    Ok(FirewallSnapshot {
        platform,
        source: source_label.to_string(),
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

fn extract_endpoint(node: Option<&XmlNode>) -> (String, Option<String>) {
    let Some(n) = node else {
        return ("any".to_string(), None);
    };
    let port = n.child_text("port");
    if n.has_child("any") {
        return ("any".to_string(), port);
    }
    if let Some(addr) = n.child_text("address") {
        return (addr, port);
    }
    if let Some(net) = n.child_text("network") {
        return (net, port);
    }
    ("any".to_string(), port)
}

pub fn parse_action(s: &str) -> RuleAction {
    match s.trim().to_lowercase().as_str() {
        "pass" | "allow" => RuleAction::Pass,
        "reject" => RuleAction::Reject,
        "match" => RuleAction::Match,
        _ => RuleAction::Block,
    }
}

pub fn parse_direction(s: &str) -> Direction {
    match s.trim().to_lowercase().as_str() {
        "out" => Direction::Out,
        "any" | "" => Direction::Any,
        _ => Direction::In,
    }
}

pub fn parse_ip_family(s: &str) -> IpFamily {
    match s.trim().to_lowercase().as_str() {
        "inet6" | "ipv6" => IpFamily::Inet6,
        "inet46" | "ipv4+ipv6" => IpFamily::Inet46,
        _ => IpFamily::Inet,
    }
}
