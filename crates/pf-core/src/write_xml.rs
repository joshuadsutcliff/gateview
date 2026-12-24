use crate::model::{Direction, FilterRule, FirewallSnapshot, IpFamily, RuleAction};
use crate::parse_xml::parse_config_xml;
pub use crate::sanitize_xml::{
    SanitizeXmlError, sanitize_config_xml_for_gitops, try_sanitize_config_xml_for_gitops,
};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WriteXmlError {
    #[error("XML parse error: {0}")]
    Xml(String),
    #[error("Unsupported or missing firewall root element")]
    UnsupportedRoot,
    #[error("XML patching is not supported for read-only platform '{0}' (only OPNsense and pfSense config.xml snapshots support XML write-back)")]
    UnsupportedPlatform(String),
    #[error("Patched XML failed round-trip validation: {0}")]
    ValidationFailed(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct XmlPatchSummary {
    pub rules_before: usize,
    pub rules_after: usize,
    pub enabled: usize,
    pub disabled: usize,
    pub modified: usize,
    pub reordered: bool,
    pub removed: usize,
    pub added: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct XmlPatchResult {
    pub xml: String,
    pub summary: XmlPatchSummary,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct ExtractedRule {
    id: String,
    raw: String,
}

#[derive(Debug, Clone)]
struct SectionSpan {
    /// Byte offset of the full `<filter>`/`<rules>` start tag (used when expanding self-closing tags).
    tag_start: usize,
    /// Byte offset immediately after `<filter>` or `<rules>` start tag (or end of self-closing tag).
    inner_start: usize,
    /// Byte offset of `</filter>` or `</rules>` end tag (equals `inner_start` if self-closing).
    inner_end: usize,
    /// True if the original section was a self-closing tag (`<filter/>` or `<rules/>`).
    self_closing: bool,
    tag_name: String,
    rules: Vec<ExtractedRule>,
    other_children: Vec<String>,
}

/// Escape XML text content safely.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub(crate) fn action_to_str(action: &RuleAction) -> &'static str {
    match action {
        RuleAction::Pass => "pass",
        RuleAction::Block => "block",
        RuleAction::Reject => "reject",
        RuleAction::Match => "match",
    }
}

pub(crate) fn direction_to_str(dir: &Direction) -> &'static str {
    match dir {
        Direction::In => "in",
        Direction::Out => "out",
        Direction::Any => "any",
    }
}

pub(crate) fn ip_family_to_str(fam: &IpFamily) -> &'static str {
    match fam {
        IpFamily::Inet => "inet",
        IpFamily::Inet6 => "inet6",
        IpFamily::Inet46 => "inet46",
    }
}

/// Locate exact byte spans of `<filter>` (legacy) and `<OPNsense><Firewall><Filter><rules>` (MVC),
/// along with each raw `<rule>...</rule>` element and any non-rule sibling elements (e.g. `<separator>`).
fn scan_sections(xml: &str) -> Result<(Option<SectionSpan>, Option<SectionSpan>), WriteXmlError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut path: Vec<String> = Vec::new();
    let mut legacy_span: Option<SectionSpan> = None;
    let mut mvc_span: Option<SectionSpan> = None;

    // Track active section scanning
    let mut in_legacy = false;
    let mut in_mvc = false;
    let mut legacy_tag_start = 0usize;
    let mut legacy_inner_start = 0usize;
    let mut mvc_tag_start = 0usize;
    let mut mvc_inner_start = 0usize;
    let mut legacy_rules: Vec<ExtractedRule> = Vec::new();
    let mut legacy_other: Vec<String> = Vec::new();
    let mut mvc_rules: Vec<ExtractedRule> = Vec::new();
    let mut mvc_other: Vec<String> = Vec::new();

    // Child capture inside <filter> or <rules>
    let mut child_depth: usize = 0;
    let mut child_start_byte: usize = 0;
    let mut child_name = String::new();
    let mut child_uuid: Option<String> = None;
    let mut child_tracker: Option<String> = None;
    let mut reading_tracker = false;
    let mut legacy_order: usize = 0;
    let mut mvc_order: usize = 0;

    let mut has_valid_root = false;

    loop {
        let ev_start = reader.buffer_position() as usize;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let ev_end = reader.buffer_position() as usize;

                if path.is_empty() {
                    let lower = name.to_lowercase();
                    if lower == "opnsense" || lower == "pfsense" {
                        has_valid_root = true;
                    }
                }

                if in_legacy || in_mvc {
                    if child_depth == 0 {
                        child_start_byte = ev_start;
                        child_name = name.clone();
                        child_uuid = e.attributes().flatten().find_map(|a| {
                            if a.key.as_ref() == b"uuid" {
                                Some(String::from_utf8_lossy(a.value.as_ref()).to_string())
                            } else {
                                None
                            }
                        });
                        child_tracker = None;
                    } else if child_depth == 1 && child_name == "rule" && name == "tracker" {
                        reading_tracker = true;
                    }
                    child_depth += 1;
                }

                path.push(name);

                // Check if we just entered <opnsense|pfsense><filter>
                if path.len() == 2 && path[1] == "filter" && legacy_span.is_none() {
                    in_legacy = true;
                    legacy_tag_start = ev_start;
                    legacy_inner_start = ev_end;
                    child_depth = 0;
                }
                // Check if we just entered <opnsense><OPNsense><Firewall><Filter><rules>
                if path.len() == 5
                    && path[1] == "OPNsense"
                    && path[2] == "Firewall"
                    && path[3] == "Filter"
                    && path[4] == "rules"
                    && mvc_span.is_none()
                {
                    in_mvc = true;
                    mvc_tag_start = ev_start;
                    mvc_inner_start = ev_end;
                    child_depth = 0;
                }
            }
            Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let ev_end = reader.buffer_position() as usize;
                if path.is_empty() {
                    let lower = name.to_lowercase();
                    if lower == "opnsense" || lower == "pfsense" {
                        has_valid_root = true;
                    }
                } else if !in_legacy && !in_mvc {
                    // Self-closing <filter/> at depth 1
                    if path.len() == 1 && name == "filter" && legacy_span.is_none() {
                        legacy_span = Some(SectionSpan {
                            tag_start: ev_start,
                            inner_start: ev_end,
                            inner_end: ev_end,
                            self_closing: true,
                            tag_name: "filter".to_string(),
                            rules: Vec::new(),
                            other_children: Vec::new(),
                        });
                    }
                    // Self-closing <OPNsense><Firewall><Filter><rules/>
                    if path.len() == 4
                        && path[1] == "OPNsense"
                        && path[2] == "Firewall"
                        && path[3] == "Filter"
                        && name == "rules"
                        && mvc_span.is_none()
                    {
                        mvc_span = Some(SectionSpan {
                            tag_start: ev_start,
                            inner_start: ev_end,
                            inner_end: ev_end,
                            self_closing: true,
                            tag_name: "rules".to_string(),
                            rules: Vec::new(),
                            other_children: Vec::new(),
                        });
                    }
                } else if child_depth == 0 {
                    let raw = xml[ev_start..ev_end].to_string();
                    if name != "rule" {
                        if in_legacy {
                            legacy_other.push(raw);
                        } else {
                            mvc_other.push(raw);
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                if reading_tracker
                    && let Ok(t) = e.unescape()
                {
                    let trimmed = t.trim();
                    if !trimmed.is_empty() {
                        child_tracker = Some(trimmed.to_string());
                    }
                }
            }
            Ok(Event::End(_)) => {
                let ev_end = reader.buffer_position() as usize;
                if in_legacy || in_mvc {
                    if child_depth == 0 {
                        // Closing </filter> or </rules>
                        if in_legacy {
                            legacy_span = Some(SectionSpan {
                                tag_start: legacy_tag_start,
                                inner_start: legacy_inner_start,
                                inner_end: ev_start,
                                self_closing: false,
                                tag_name: "filter".to_string(),
                                rules: std::mem::take(&mut legacy_rules),
                                other_children: std::mem::take(&mut legacy_other),
                            });
                            in_legacy = false;
                        } else {
                            mvc_span = Some(SectionSpan {
                                tag_start: mvc_tag_start,
                                inner_start: mvc_inner_start,
                                inner_end: ev_start,
                                self_closing: false,
                                tag_name: "rules".to_string(),
                                rules: std::mem::take(&mut mvc_rules),
                                other_children: std::mem::take(&mut mvc_other),
                            });
                            in_mvc = false;
                        }
                    } else {
                        if reading_tracker && child_depth == 2 {
                            reading_tracker = false;
                        }
                        child_depth -= 1;
                        if child_depth == 0 {
                            let raw = xml[child_start_byte..ev_end].to_string();
                            if child_name == "rule" {
                                if in_legacy {
                                    legacy_order += 1;
                                    let id = child_uuid
                                        .take()
                                        .or_else(|| child_tracker.take())
                                        .unwrap_or_else(|| format!("rule-{legacy_order}"));
                                    legacy_rules.push(ExtractedRule { id, raw });
                                } else {
                                    mvc_order += 1;
                                    let order = legacy_order + mvc_order;
                                    let id = child_uuid
                                        .take()
                                        .unwrap_or_else(|| format!("mvc-rule-{order}"));
                                    mvc_rules.push(ExtractedRule { id, raw });
                                }
                            } else if in_legacy {
                                legacy_other.push(raw);
                            } else {
                                mvc_other.push(raw);
                            }
                        }
                    }
                }
                path.pop();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(WriteXmlError::Xml(e.to_string())),
            _ => {}
        }
    }

    if !has_valid_root {
        return Err(WriteXmlError::UnsupportedRoot);
    }

    Ok((legacy_span, mvc_span))
}

/// Find byte spans `(start, end)` of all direct children (depth 1) named `target_tag`
/// inside a single `<rule>...</rule>` XML fragment. Immune to nested tags inside
/// `<source>`, `<destination>`, `<created>`, or `<updated>`.
fn find_direct_child_spans(rule_xml: &str, target_tag: &str) -> Vec<(usize, usize)> {
    let mut reader = Reader::from_str(rule_xml);
    reader.config_mut().trim_text(false);

    let mut depth: usize = 0;
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut active_start: Option<usize> = None;

    loop {
        let ev_start = reader.buffer_position() as usize;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if depth == 1 && e.name().as_ref() == target_tag.as_bytes() {
                    active_start = Some(ev_start);
                }
                depth += 1;
            }
            Ok(Event::Empty(e)) => {
                let ev_end = reader.buffer_position() as usize;
                if depth == 1 && e.name().as_ref() == target_tag.as_bytes() {
                    spans.push((ev_start, ev_end));
                }
            }
            Ok(Event::End(_)) => {
                let ev_end = reader.buffer_position() as usize;
                depth = depth.saturating_sub(1);
                if depth == 1
                    && let Some(s) = active_start.take()
                {
                    spans.push((s, ev_end));
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    spans
}

/// Expand a direct-child byte span to remove its full line if only whitespace precedes it on the line.
fn trim_span_with_line(xml: &str, start: usize, end: usize) -> (usize, usize) {
    let line_start = xml[..start].rfind('\n').map(|i| i + 1).unwrap_or(start);
    let only_ws_before = xml[line_start..start]
        .chars()
        .all(|c| c == ' ' || c == '\t');
    if only_ws_before {
        let mut adj_end = end;
        if xml[adj_end..].starts_with("\r\n") {
            adj_end += 2;
        } else if xml[adj_end..].starts_with('\n') {
            adj_end += 1;
        }
        (line_start, adj_end)
    } else {
        (start, end)
    }
}

/// Replace an existing direct child element with `replacement_elem` (without leading indent/trailing newline),
/// or insert `indent + replacement_elem + "\n"` before `</rule>` if absent.
fn replace_or_insert_direct_child(
    rule_xml: &str,
    tag: &str,
    replacement_elem: &str,
    indent: &str,
) -> String {
    let spans = find_direct_child_spans(rule_xml, tag);
    if let Some(&(first_start, first_end)) = spans.first() {
        let mut out = rule_xml.to_string();
        // Remove any duplicate occurrences after the first in reverse order
        for &(s, e) in spans.iter().skip(1).rev() {
            let (rs, re) = trim_span_with_line(&out, s, e);
            out.replace_range(rs..re, "");
        }
        out.replace_range(first_start..first_end, replacement_elem);
        out
    } else {
        insert_before_close_rule(rule_xml, &format!("{indent}{replacement_elem}\n"))
    }
}

/// Replace or insert a direct child tag's text value inside a single `<rule>...</rule>` XML fragment.
fn set_or_insert_child_text(rule_xml: &str, tag: &str, new_val: &str, indent: &str) -> String {
    let escaped = xml_escape(new_val);
    let elem = format!("<{tag}>{escaped}</{tag}>");
    replace_or_insert_direct_child(rule_xml, tag, &elem, indent)
}

/// Remove all direct child elements named `tag` inside `<rule>...</rule>`.
fn remove_child_tag(rule_xml: &str, tag: &str) -> String {
    let spans = find_direct_child_spans(rule_xml, tag);
    if spans.is_empty() {
        return rule_xml.to_string();
    }
    let mut out = rule_xml.to_string();
    for (s, e) in spans.into_iter().rev() {
        let (rs, re) = trim_span_with_line(&out, s, e);
        out.replace_range(rs..re, "");
    }
    out
}

/// Set or remove a presence-flag direct child tag (`<disabled/>`, `<log/>`) inside a legacy `<rule>...</rule>`.
fn set_presence_tag(rule_xml: &str, tag: &str, present: bool, indent: &str) -> String {
    let has_tag = !find_direct_child_spans(rule_xml, tag).is_empty();
    if present && has_tag {
        return rule_xml.to_string();
    }
    if !present && !has_tag {
        return rule_xml.to_string();
    }
    if present {
        insert_before_close_rule(rule_xml, &format!("{indent}<{tag}/>\n"))
    } else {
        remove_child_tag(rule_xml, tag)
    }
}

fn insert_before_close_rule(rule_xml: &str, snippet: &str) -> String {
    if let Some(pos) = rule_xml.rfind("</rule>") {
        let line_start = rule_xml[..pos].rfind('\n').map(|i| i + 1).unwrap_or(pos);
        let insert_at = if rule_xml[line_start..pos]
            .chars()
            .all(|c| c == ' ' || c == '\t')
        {
            line_start
        } else {
            pos
        };
        let mut out = String::with_capacity(rule_xml.len() + snippet.len());
        out.push_str(&rule_xml[..insert_at]);
        out.push_str(snippet);
        out.push_str(&rule_xml[insert_at..]);
        out
    } else {
        rule_xml.to_string()
    }
}

/// Build the set of lowercase tokens that represent OPNsense/pfSense interface networks
/// (as opposed to IP addresses, CIDRs, or user aliases).
fn build_network_tokens(snap: &FirewallSnapshot) -> HashSet<String> {
    let mut set = HashSet::new();
    for base in ["lan", "wan", "lo0", "wireguard", "openvpn", "(self)"] {
        set.insert(base.to_string());
        if base != "(self)" {
            set.insert(format!("{base}ip"));
        }
    }
    for iface in &snap.interfaces {
        let id = iface.id.trim().to_ascii_lowercase();
        if !id.is_empty() {
            set.insert(id.clone());
            set.insert(format!("{id}ip"));
        }
    }
    set
}

fn is_network_token(addr: &str, network_tokens: &HashSet<String>) -> bool {
    let lower = addr.trim().to_ascii_lowercase();
    if network_tokens.contains(&lower) {
        return true;
    }
    // Also recognize opt<digits> and opt<digits>ip
    if let Some(rest) = lower.strip_prefix("opt") {
        let digits = rest.strip_suffix("ip").unwrap_or(rest);
        if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    false
}

/// Format a `<source>...</source>` or `<destination>...</destination>` element (without leading indent or trailing newline).
fn format_endpoint_elem(
    tag: &str,
    addr: &str,
    negated: bool,
    port: Option<&str>,
    network_tokens: &HashSet<String>,
    indent: &str,
) -> String {
    let inner_indent = format!("{indent}  ");
    let mut s = format!("<{tag}>\n");
    if negated {
        s.push_str(&format!("{inner_indent}<not/>\n"));
    }
    let trimmed = addr.trim();
    if trimmed.eq_ignore_ascii_case("any") || trimmed.is_empty() {
        s.push_str(&format!("{inner_indent}<any/>\n"));
    } else if is_network_token(trimmed, network_tokens) {
        s.push_str(&format!(
            "{inner_indent}<network>{}</network>\n",
            xml_escape(trimmed)
        ));
    } else {
        s.push_str(&format!(
            "{inner_indent}<address>{}</address>\n",
            xml_escape(trimmed)
        ));
    }
    if let Some(p) = port.map(str::trim).filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("any")) {
        s.push_str(&format!("{inner_indent}<port>{}</port>\n", xml_escape(p)));
    }
    s.push_str(&format!("{indent}</{tag}>"));
    s
}

/// Returns `true` if any editable semantic field differs between `orig` and `edited` (excluding `enabled` and `order`).
fn rule_fields_modified(orig: &FilterRule, edited: &FilterRule) -> bool {
    orig.action != edited.action
        || orig.floating != edited.floating
        || orig.quick != edited.quick
        || orig.direction != edited.direction
        || !orig.interface.eq_ignore_ascii_case(&edited.interface)
        || orig.ip_family != edited.ip_family
        || !orig.protocol.eq_ignore_ascii_case(&edited.protocol)
        || orig.src != edited.src
        || orig.src_not != edited.src_not
        || orig.src_port != edited.src_port
        || orig.dst != edited.dst
        || orig.dst_not != edited.dst_not
        || orig.dst_port != edited.dst_port
        || orig.gateway != edited.gateway
        || orig.log != edited.log
        || orig.description != edited.description
}

/// Patch a legacy `<filter><rule>` XML fragment with all edited rule fields while preserving
/// untouched sibling tags (`<tracker>`, `<created>`, `<updated>`, `<statetype>`, etc.).
fn patch_legacy_rule(
    raw: &str,
    orig: Option<&FilterRule>,
    edited: &FilterRule,
    network_tokens: &HashSet<String>,
) -> String {
    let mut patched = raw.to_string();
    let indent = "      ";

    if orig.map(|o| o.enabled != edited.enabled).unwrap_or(true) {
        patched = set_presence_tag(&patched, "disabled", !edited.enabled, indent);
    }
    if orig.map(|o| o.action != edited.action).unwrap_or(true) {
        patched = set_or_insert_child_text(&patched, "type", action_to_str(&edited.action), indent);
    }
    if orig.map(|o| o.floating != edited.floating).unwrap_or(true) {
        if edited.floating {
            patched = set_or_insert_child_text(&patched, "floating", "yes", indent);
        } else {
            patched = remove_child_tag(&patched, "floating");
        }
    }
    if orig
        .map(|o| o.quick != edited.quick || o.floating != edited.floating)
        .unwrap_or(true)
    {
        if edited.floating {
            patched = set_or_insert_child_text(
                &patched,
                "quick",
                if edited.quick { "1" } else { "0" },
                indent,
            );
        } else {
            patched = remove_child_tag(&patched, "quick");
        }
    }
    if orig
        .map(|o| o.direction != edited.direction)
        .unwrap_or(true)
    {
        patched = set_or_insert_child_text(
            &patched,
            "direction",
            direction_to_str(&edited.direction),
            indent,
        );
    }
    if orig
        .map(|o| !o.interface.eq_ignore_ascii_case(&edited.interface) || o.floating != edited.floating)
        .unwrap_or(true)
    {
        if edited.floating
            && (edited.interface.trim().is_empty()
                || edited.interface.trim().eq_ignore_ascii_case("floating"))
        {
            patched = remove_child_tag(&patched, "interface");
        } else {
            patched = set_or_insert_child_text(&patched, "interface", &edited.interface, indent);
        }
    }
    if orig
        .map(|o| o.ip_family != edited.ip_family)
        .unwrap_or(true)
    {
        patched = set_or_insert_child_text(
            &patched,
            "ipprotocol",
            ip_family_to_str(&edited.ip_family),
            indent,
        );
    }
    if orig
        .map(|o| !o.protocol.eq_ignore_ascii_case(&edited.protocol))
        .unwrap_or(true)
    {
        let proto = edited.protocol.trim().to_ascii_lowercase();
        if proto.is_empty() || proto == "any" {
            patched = remove_child_tag(&patched, "protocol");
        } else {
            patched = set_or_insert_child_text(&patched, "protocol", &proto, indent);
        }
    }
    if orig
        .map(|o| o.src != edited.src || o.src_not != edited.src_not || o.src_port != edited.src_port)
        .unwrap_or(true)
    {
        let elem = format_endpoint_elem(
            "source",
            &edited.src,
            edited.src_not,
            edited.src_port.as_deref(),
            network_tokens,
            indent,
        );
        patched = replace_or_insert_direct_child(&patched, "source", &elem, indent);
    }
    if orig
        .map(|o| o.dst != edited.dst || o.dst_not != edited.dst_not || o.dst_port != edited.dst_port)
        .unwrap_or(true)
    {
        let elem = format_endpoint_elem(
            "destination",
            &edited.dst,
            edited.dst_not,
            edited.dst_port.as_deref(),
            network_tokens,
            indent,
        );
        patched = replace_or_insert_direct_child(&patched, "destination", &elem, indent);
    }
    if orig.map(|o| o.gateway != edited.gateway).unwrap_or(true) {
        if let Some(gw) = edited.gateway.as_deref().map(str::trim).filter(|g| !g.is_empty()) {
            patched = set_or_insert_child_text(&patched, "gateway", gw, indent);
        } else {
            patched = remove_child_tag(&patched, "gateway");
        }
    }
    if orig.map(|o| o.log != edited.log).unwrap_or(true) {
        patched = set_presence_tag(&patched, "log", edited.log, indent);
    }
    if orig
        .map(|o| o.description != edited.description)
        .unwrap_or(true)
    {
        patched = set_or_insert_child_text(&patched, "descr", &edited.description, indent);
    }
    patched
}

/// Normalize interface value for OPNsense MVC XML: `"floating"` maps back to empty `<interface></interface>`.
fn mvc_interface_value(rule: &FilterRule) -> &str {
    let trimmed = rule.interface.trim();
    if rule.floating && (trimmed.is_empty() || trimmed.eq_ignore_ascii_case("floating")) {
        ""
    } else {
        trimmed
    }
}

/// Patch an OPNsense MVC `<OPNsense><Firewall><Filter><rules><rule>` XML fragment.
fn patch_mvc_rule(raw: &str, orig: Option<&FilterRule>, edited: &FilterRule) -> String {
    let mut patched = raw.to_string();
    let indent = "            ";

    if orig.map(|o| o.enabled != edited.enabled).unwrap_or(true) {
        patched = set_or_insert_child_text(
            &patched,
            "enabled",
            if edited.enabled { "1" } else { "0" },
            indent,
        );
    }
    if orig.map(|o| o.action != edited.action).unwrap_or(true) {
        patched =
            set_or_insert_child_text(&patched, "action", action_to_str(&edited.action), indent);
    }
    if orig.map(|o| o.quick != edited.quick).unwrap_or(true) {
        patched = set_or_insert_child_text(
            &patched,
            "quick",
            if edited.quick { "1" } else { "0" },
            indent,
        );
    }
    if orig
        .map(|o| {
            !o.interface.eq_ignore_ascii_case(&edited.interface) || o.floating != edited.floating
        })
        .unwrap_or(true)
    {
        let iface_val = mvc_interface_value(edited);
        patched = set_or_insert_child_text(&patched, "interface", iface_val, indent);
    }
    if orig
        .map(|o| o.direction != edited.direction)
        .unwrap_or(true)
    {
        patched = set_or_insert_child_text(
            &patched,
            "direction",
            direction_to_str(&edited.direction),
            indent,
        );
    }
    if orig
        .map(|o| o.ip_family != edited.ip_family)
        .unwrap_or(true)
    {
        patched = set_or_insert_child_text(
            &patched,
            "ipprotocol",
            ip_family_to_str(&edited.ip_family),
            indent,
        );
    }
    if orig
        .map(|o| !o.protocol.eq_ignore_ascii_case(&edited.protocol))
        .unwrap_or(true)
    {
        let proto = edited.protocol.trim();
        let val = if proto.is_empty() || proto.eq_ignore_ascii_case("any") {
            "any".to_string()
        } else {
            proto.to_ascii_uppercase()
        };
        patched = set_or_insert_child_text(&patched, "protocol", &val, indent);
    }
    if orig.map(|o| o.src != edited.src).unwrap_or(true) {
        let src = if edited.src.trim().is_empty() {
            "any"
        } else {
            edited.src.trim()
        };
        patched = set_or_insert_child_text(&patched, "source_net", src, indent);
    }
    if orig.map(|o| o.src_not != edited.src_not).unwrap_or(true) {
        patched = set_or_insert_child_text(
            &patched,
            "source_not",
            if edited.src_not { "1" } else { "0" },
            indent,
        );
    }
    if orig.map(|o| o.src_port != edited.src_port).unwrap_or(true) {
        let val = edited
            .src_port
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any"))
            .unwrap_or("");
        patched = set_or_insert_child_text(&patched, "source_port", val, indent);
    }
    if orig.map(|o| o.dst != edited.dst).unwrap_or(true) {
        let dst = if edited.dst.trim().is_empty() {
            "any"
        } else {
            edited.dst.trim()
        };
        patched = set_or_insert_child_text(&patched, "destination_net", dst, indent);
    }
    if orig.map(|o| o.dst_not != edited.dst_not).unwrap_or(true) {
        patched = set_or_insert_child_text(
            &patched,
            "destination_not",
            if edited.dst_not { "1" } else { "0" },
            indent,
        );
    }
    if orig.map(|o| o.dst_port != edited.dst_port).unwrap_or(true) {
        let val = edited
            .dst_port
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any"))
            .unwrap_or("");
        patched = set_or_insert_child_text(&patched, "destination_port", val, indent);
    }
    if orig.map(|o| o.gateway != edited.gateway).unwrap_or(true) {
        let val = edited
            .gateway
            .as_deref()
            .map(str::trim)
            .unwrap_or("");
        patched = set_or_insert_child_text(&patched, "gateway", val, indent);
    }
    if orig.map(|o| o.log != edited.log).unwrap_or(true) {
        patched = set_or_insert_child_text(
            &patched,
            "log",
            if edited.log { "1" } else { "0" },
            indent,
        );
    }
    if orig
        .map(|o| o.description != edited.description)
        .unwrap_or(true)
    {
        patched = set_or_insert_child_text(&patched, "description", &edited.description, indent);
    }
    patched
}

/// Serialize a newly created rule into OPNsense/pfSense legacy `<rule>` XML.
fn serialize_new_legacy_rule(rule: &FilterRule, network_tokens: &HashSet<String>) -> String {
    let indent = "      ";
    let mut s = String::new();
    s.push_str("<rule>\n");
    s.push_str(&format!(
        "{indent}<type>{}</type>\n",
        action_to_str(&rule.action)
    ));
    if rule.floating {
        s.push_str(&format!("{indent}<floating>yes</floating>\n"));
        s.push_str(&format!(
            "{indent}<quick>{}</quick>\n",
            if rule.quick { "1" } else { "0" }
        ));
    }
    s.push_str(&format!(
        "{indent}<direction>{}</direction>\n",
        direction_to_str(&rule.direction)
    ));
    if !(rule.floating
        && (rule.interface.trim().is_empty()
            || rule.interface.trim().eq_ignore_ascii_case("floating")))
    {
        s.push_str(&format!(
            "{indent}<interface>{}</interface>\n",
            xml_escape(&rule.interface)
        ));
    }
    s.push_str(&format!(
        "{indent}<ipprotocol>{}</ipprotocol>\n",
        ip_family_to_str(&rule.ip_family)
    ));
    let proto = rule.protocol.trim().to_ascii_lowercase();
    if !proto.is_empty() && proto != "any" {
        s.push_str(&format!("{indent}<protocol>{}</protocol>\n", xml_escape(&proto)));
    }
    s.push_str(indent);
    s.push_str(&format_endpoint_elem(
        "source",
        &rule.src,
        rule.src_not,
        rule.src_port.as_deref(),
        network_tokens,
        indent,
    ));
    s.push('\n');
    s.push_str(indent);
    s.push_str(&format_endpoint_elem(
        "destination",
        &rule.dst,
        rule.dst_not,
        rule.dst_port.as_deref(),
        network_tokens,
        indent,
    ));
    s.push('\n');
    if let Some(gw) = rule.gateway.as_deref().map(str::trim).filter(|g| !g.is_empty()) {
        s.push_str(&format!("{indent}<gateway>{}</gateway>\n", xml_escape(gw)));
    }
    if rule.log {
        s.push_str(&format!("{indent}<log/>\n"));
    }
    if !rule.enabled {
        s.push_str(&format!("{indent}<disabled/>\n"));
    }
    s.push_str(&format!(
        "{indent}<descr>{}</descr>\n",
        xml_escape(&rule.description)
    ));
    s.push_str("    </rule>");
    s
}

/// Deterministic pseudo-UUID v4 formatter for newly created MVC XML rules when no UUID is already present.
fn format_mvc_rule_uuid(rule: &FilterRule, seq: usize) -> String {
    if crate::push_plan::is_valid_opnsense_uuid(&rule.id) {
        return rule.id.clone();
    }
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for b in rule
        .id
        .as_bytes()
        .iter()
        .chain(rule.description.as_bytes().iter())
        .chain(rule.interface.as_bytes().iter())
        .chain(&seq.to_le_bytes())
    {
        h1 ^= *b as u64;
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 ^= (*b as u64).rotate_left(3);
        h2 = h2.wrapping_mul(0x100000001b3);
    }
    let a = (h1 >> 32) as u32;
    let b = ((h1 >> 16) & 0xffff) as u16;
    let c = ((h1 & 0x0fff) as u16) | 0x4000;
    let d = (((h2 >> 48) & 0x3fff) as u16) | 0x8000;
    let e = h2 & 0x0000_ffff_ffff_ffff;
    format!("{a:08x}-{b:04x}-{c:04x}-{d:04x}-{e:012x}")
}

/// Serialize a newly created rule into OPNsense MVC `<rule uuid="...">` XML.
fn serialize_new_mvc_rule(rule: &FilterRule, seq: usize) -> String {
    let indent = "            ";
    let uuid = format_mvc_rule_uuid(rule, seq);
    let proto = rule.protocol.trim();
    let proto_val = if proto.is_empty() || proto.eq_ignore_ascii_case("any") {
        "any".to_string()
    } else {
        proto.to_ascii_uppercase()
    };
    let src = if rule.src.trim().is_empty() {
        "any"
    } else {
        rule.src.trim()
    };
    let dst = if rule.dst.trim().is_empty() {
        "any"
    } else {
        rule.dst.trim()
    };
    let src_port = rule
        .src_port
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any"))
        .unwrap_or("");
    let dst_port = rule
        .dst_port
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any"))
        .unwrap_or("");
    let gateway = rule.gateway.as_deref().map(str::trim).unwrap_or("");

    let mut s = format!("<rule uuid=\"{}\">\n", xml_escape(&uuid));
    s.push_str(&format!(
        "{indent}<enabled>{}</enabled>\n",
        if rule.enabled { "1" } else { "0" }
    ));
    s.push_str(&format!(
        "{indent}<action>{}</action>\n",
        action_to_str(&rule.action)
    ));
    s.push_str(&format!(
        "{indent}<quick>{}</quick>\n",
        if rule.quick { "1" } else { "0" }
    ));
    s.push_str(&format!(
        "{indent}<interface>{}</interface>\n",
        xml_escape(mvc_interface_value(rule))
    ));
    s.push_str(&format!(
        "{indent}<direction>{}</direction>\n",
        direction_to_str(&rule.direction)
    ));
    s.push_str(&format!(
        "{indent}<ipprotocol>{}</ipprotocol>\n",
        ip_family_to_str(&rule.ip_family)
    ));
    s.push_str(&format!(
        "{indent}<protocol>{}</protocol>\n",
        xml_escape(&proto_val)
    ));
    s.push_str(&format!(
        "{indent}<source_net>{}</source_net>\n",
        xml_escape(src)
    ));
    s.push_str(&format!(
        "{indent}<source_not>{}</source_not>\n",
        if rule.src_not { "1" } else { "0" }
    ));
    s.push_str(&format!(
        "{indent}<source_port>{}</source_port>\n",
        xml_escape(src_port)
    ));
    s.push_str(&format!(
        "{indent}<destination_net>{}</destination_net>\n",
        xml_escape(dst)
    ));
    s.push_str(&format!(
        "{indent}<destination_not>{}</destination_not>\n",
        if rule.dst_not { "1" } else { "0" }
    ));
    s.push_str(&format!(
        "{indent}<destination_port>{}</destination_port>\n",
        xml_escape(dst_port)
    ));
    s.push_str(&format!(
        "{indent}<gateway>{}</gateway>\n",
        xml_escape(gateway)
    ));
    s.push_str(&format!(
        "{indent}<log>{}</log>\n",
        if rule.log { "1" } else { "0" }
    ));
    s.push_str(&format!(
        "{indent}<description>{}</description>\n",
        xml_escape(&rule.description)
    ));
    s.push_str("          </rule>");
    s
}

/// Detect any reference to an undefined Gateview proposed consolidation alias (`GV_*`) across
/// `src`, `dst`, `src_port`, or `dst_port`. Uses UTF-8 safe `.get(..3)` slicing.
pub(crate) fn find_undefined_proposed_alias<'a>(
    rule: &'a FilterRule,
    snap: &FirewallSnapshot,
) -> Option<&'a str> {
    let candidates = [
        Some(rule.src.as_str()),
        Some(rule.dst.as_str()),
        rule.src_port.as_deref(),
        rule.dst_port.as_deref(),
    ];
    for tok in candidates.into_iter().flatten() {
        let t = tok.trim();
        if t.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("gv_")) {
            let defined = snap
                .aliases
                .iter()
                .any(|(k, a)| a.enabled && k.eq_ignore_ascii_case(t));
            if !defined {
                return Some(t);
            }
        }
    }
    None
}

/// Shared anti-lockout safety check used by both `patch_config_xml` and `build_live_push_plan`.
pub fn check_anti_lockout(
    base: &FirewallSnapshot,
    after: &FirewallSnapshot,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let rule_allows_iface = |r: &FilterRule, iface_id: &str| {
        r.enabled
            && !r.automatic
            && r.action == RuleAction::Pass
            && (r.interface.eq_ignore_ascii_case(iface_id)
                || (r.floating
                    && (r.interface.eq_ignore_ascii_case("floating")
                        || r.interface.is_empty()
                        || r.interface
                            .split(',')
                            .any(|x| x.trim().eq_ignore_ascii_case(iface_id)))))
    };

    let has_lan_iface = after
        .interfaces
        .iter()
        .any(|i| i.id.eq_ignore_ascii_case("lan") && i.enabled);
    if has_lan_iface {
        let has_lan_pass = after.rules.iter().any(|r| rule_allows_iface(r, "lan"));
        if !has_lan_pass {
            warnings.push(
                "Anti-lockout warning: no enabled Pass rule remains on LAN. Applying this config may block WebGUI and SSH access unless OPNsense/pfSense anti-lockout is enabled."
                    .to_string(),
            );
        }
    }

    // Check dedicated management interfaces (e.g. MGMT / MANAGEMENT / ADMIN) that previously had Pass rules
    for iface in after.interfaces.iter().filter(|i| i.enabled) {
        if iface.id.eq_ignore_ascii_case("lan") {
            continue;
        }
        let id_l = iface.id.to_ascii_lowercase();
        let name_l = iface.name.to_ascii_lowercase();
        let is_mgmt = id_l.contains("mgmt")
            || name_l.contains("mgmt")
            || name_l.contains("management")
            || name_l == "admin";
        if is_mgmt {
            let had_pass = base.rules.iter().any(|r| rule_allows_iface(r, &iface.id));
            let has_pass = after.rules.iter().any(|r| rule_allows_iface(r, &iface.id));
            if had_pass && !has_pass {
                warnings.push(format!(
                    "Anti-lockout warning: all enabled Pass rules on management interface '{}' ({}) were removed or disabled.",
                    iface.name, iface.id
                ));
            }
        }
    }

    let user_rules_after: Vec<&FilterRule> = after.rules.iter().filter(|r| !r.automatic).collect();
    if !user_rules_after.is_empty() && user_rules_after.iter().all(|r| !r.enabled)
        || (user_rules_after.is_empty() && base.rules.iter().any(|r| !r.automatic && r.enabled))
    {
        warnings.push(
            "Anti-lockout warning: all user firewall rules in the proposed config are disabled or removed."
                .to_string(),
        );
    }

    warnings
}

/// Guarded snapshot-aware XML patch helper that explicitly rejects non-XML/read-only platforms
/// before attempting XML mutation.
pub fn patch_snapshot_xml(
    snapshot: &FirewallSnapshot,
    original_xml: Option<&str>,
    edited_rules: &[FilterRule],
) -> Result<XmlPatchResult, WriteXmlError> {
    if !snapshot.platform.supports_xml_patch() {
        return Err(WriteXmlError::UnsupportedPlatform(
            snapshot.platform.display_name().to_string(),
        ));
    }
    let raw = original_xml
        .filter(|s| !s.trim().is_empty())
        .ok_or(WriteXmlError::UnsupportedRoot)?;
    patch_config_xml(raw, edited_rules)
}

/// Losslessly patch an OPNsense or pfSense `config.xml` with edited and newly created `FilterRule`s.
///
/// Preserves every section outside `<filter>` and `<OPNsense><Firewall><Filter><rules>` byte-for-byte,
/// validates the result via `parse_config_xml`, and runs anti-lockout safety checks.
pub fn patch_config_xml(
    original_xml: &str,
    edited_rules: &[FilterRule],
) -> Result<XmlPatchResult, WriteXmlError> {
    let trimmed = original_xml.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('<') {
        return Err(WriteXmlError::UnsupportedPlatform(
            "non-XML / read-only config".to_string(),
        ));
    }
    let orig_snap = parse_config_xml(original_xml, "original", "2026-01-01T00:00:00Z")
        .map_err(|e| WriteXmlError::Xml(e.to_string()))?;
    let orig_by_id: HashMap<&str, &FilterRule> =
        orig_snap.rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let network_tokens = build_network_tokens(&orig_snap);

    let (legacy_span, mvc_span) = scan_sections(original_xml)?;

    let mut legacy_map: HashMap<String, ExtractedRule> = HashMap::new();
    let mut mvc_map: HashMap<String, ExtractedRule> = HashMap::new();
    if let Some(ref ls) = legacy_span {
        for r in &ls.rules {
            legacy_map.insert(r.id.clone(), r.clone());
        }
    }
    if let Some(ref ms) = mvc_span {
        for r in &ms.rules {
            mvc_map.insert(r.id.clone(), r.clone());
        }
    }

    let mut new_legacy_blocks: Vec<String> = Vec::new();
    let mut new_mvc_blocks: Vec<String> = Vec::new();

    let mut enabled_cnt = 0usize;
    let mut disabled_cnt = 0usize;
    let mut modified_cnt = 0usize;
    let mut added_cnt = 0usize;

    let mut kept_ids_in_order: Vec<&str> = Vec::new();

    for (idx, r) in edited_rules.iter().enumerate() {
        if r.automatic {
            continue;
        }
        // Guard against silently writing undefined Gateview proposed consolidation aliases (GV_*)
        // that do not exist in the target config.xml.
        if let Some(missing_alias) = find_undefined_proposed_alias(r, &orig_snap) {
            return Err(WriteXmlError::ValidationFailed(format!(
                "Rule '{}' modifies match criteria using proposed consolidation alias '{}' which is not defined in this config.xml. Create the alias on the firewall before applying consolidated rules.",
                r.id, missing_alias
            )));
        }

        let orig = orig_by_id.get(r.id.as_str()).copied();
        if let Some(o) = orig {
            kept_ids_in_order.push(r.id.as_str());
            if !o.enabled && r.enabled {
                enabled_cnt += 1;
            } else if o.enabled && !r.enabled {
                disabled_cnt += 1;
            }
            if rule_fields_modified(o, r) {
                modified_cnt += 1;
            }
        } else {
            added_cnt += 1;
        }

        if let Some(er) = legacy_map.get(&r.id) {
            new_legacy_blocks.push(patch_legacy_rule(&er.raw, orig, r, &network_tokens));
        } else if let Some(er) = mvc_map.get(&r.id) {
            new_mvc_blocks.push(patch_mvc_rule(&er.raw, orig, r));
        } else if legacy_span.is_some() {
            new_legacy_blocks.push(serialize_new_legacy_rule(r, &network_tokens));
        } else if mvc_span.is_some() {
            new_mvc_blocks.push(serialize_new_mvc_rule(r, idx + 1));
        } else {
            return Err(WriteXmlError::ValidationFailed(
                "config.xml contains neither a <filter> section nor an <OPNsense><Firewall><Filter><rules> section to insert new rules into."
                    .to_string(),
            ));
        }
    }

    let orig_kept_order: Vec<&str> = orig_snap
        .rules
        .iter()
        .filter(|r| !r.automatic && kept_ids_in_order.contains(&r.id.as_str()))
        .map(|r| r.id.as_str())
        .collect();
    let reordered = orig_kept_order != kept_ids_in_order;
    let removed_cnt = orig_snap
        .rules
        .iter()
        .filter(|r| !r.automatic && !kept_ids_in_order.contains(&r.id.as_str()))
        .count();

    // Collect section replacements sorted in reverse byte offset so earlier offsets stay valid.
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    if let Some(ref ls) = legacy_span {
        let mut inner = String::from("\n");
        for block in &new_legacy_blocks {
            inner.push_str("    ");
            inner.push_str(block);
            inner.push('\n');
        }
        for other in &ls.other_children {
            inner.push_str("    ");
            inner.push_str(other);
            inner.push('\n');
        }
        inner.push_str("  ");
        if ls.self_closing {
            let full = format!("<{}>{}</{}>", ls.tag_name, inner, ls.tag_name);
            replacements.push((ls.tag_start, ls.inner_end, full));
        } else {
            replacements.push((ls.inner_start, ls.inner_end, inner));
        }
    }
    if let Some(ref ms) = mvc_span {
        let mut inner = String::from("\n");
        for block in &new_mvc_blocks {
            inner.push_str("          ");
            inner.push_str(block);
            inner.push('\n');
        }
        for other in &ms.other_children {
            inner.push_str("          ");
            inner.push_str(other);
            inner.push('\n');
        }
        inner.push_str("        ");
        if ms.self_closing {
            let full = format!("<{}>{}</{}>", ms.tag_name, inner, ms.tag_name);
            replacements.push((ms.tag_start, ms.inner_end, full));
        } else {
            replacements.push((ms.inner_start, ms.inner_end, inner));
        }
    }

    let mut patched_xml = original_xml.to_string();
    replacements.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (start, end, body) in replacements {
        patched_xml.replace_range(start..end, &body);
    }

    // Round-trip validation: ensure patched XML parses cleanly.
    let validated = parse_config_xml(&patched_xml, "patched", "2026-01-01T00:00:00Z")
        .map_err(|e| WriteXmlError::ValidationFailed(e.to_string()))?;

    let warnings = check_anti_lockout(&orig_snap, &validated);

    Ok(XmlPatchResult {
        xml: patched_xml,
        summary: XmlPatchSummary {
            rules_before: orig_snap.rules.len(),
            rules_after: validated.rules.len(),
            enabled: enabled_cnt,
            disabled: disabled_cnt,
            modified: modified_cnt,
            reordered,
            removed: removed_cnt,
            added: added_cnt,
        },
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patches_disable_reorder_and_preserves_other_sections() {
        let xml = include_str!("../../../fixtures/opnsense-sample.xml");
        let snap = parse_config_xml(xml, "test", "2026-12-10T00:00:00Z").unwrap();
        let mut edited = snap.rules.clone();

        // Disable rule 2 and swap rules 0 and 1
        edited[1].enabled = false;
        edited.swap(0, 1);

        let res = patch_config_xml(xml, &edited).unwrap();
        assert_eq!(res.summary.disabled, 1);
        assert!(res.summary.reordered);
        assert_eq!(res.summary.removed, 0);
        assert!(res.xml.contains("<hostname>gateview-lab</hostname>"));
        assert!(res.xml.contains("<name>RFC1918</name>"));
        assert!(res.xml.contains("<target>192.168.20.10</target>"));

        let reparsed = parse_config_xml(&res.xml, "reparsed", "2026-12-10T00:00:00Z").unwrap();
        assert_eq!(reparsed.rules.len(), snap.rules.len());
        assert!(!reparsed.rules[0].enabled);
        assert_eq!(reparsed.rules[0].description, snap.rules[1].description);
        assert_eq!(reparsed.rules[1].description, snap.rules[0].description);
    }

    #[test]
    fn triggers_anti_lockout_warning_when_lan_pass_disabled() {
        let xml = include_str!("../../../fixtures/opnsense-sample.xml");
        let snap = parse_config_xml(xml, "test", "2026-12-10T00:00:00Z").unwrap();
        let mut edited = snap.rules.clone();
        for r in &mut edited {
            if r.interface == "lan" {
                r.enabled = false;
            }
        }
        let res = patch_config_xml(xml, &edited).unwrap();
        assert!(
            res.warnings.iter().any(|w| w.contains("Anti-lockout warning")),
            "expected anti-lockout warning, got: {:?}",
            res.warnings
        );
    }

    #[test]
    fn prunes_removed_rules_cleanly() {
        let xml = include_str!("../../../fixtures/pfsense-sample.xml");
        let snap = parse_config_xml(xml, "test", "2026-12-10T00:00:00Z").unwrap();
        let edited = snap.rules[..snap.rules.len() - 1].to_vec();
        let res = patch_config_xml(xml, &edited).unwrap();
        assert_eq!(res.summary.removed, 1);
        assert_eq!(res.summary.rules_after, snap.rules.len() - 1);
    }

    #[test]
    fn patches_full_field_edits_and_newly_authored_legacy_rules_round_trip() {
        let xml = include_str!("../../../fixtures/opnsense-sample.xml");
        let snap = parse_config_xml(xml, "test", "2026-12-24T00:00:00Z").unwrap();
        let mut edited = snap.rules.clone();

        // Edit match criteria on existing rule 2 (src, src_not, dst, dst_not, dst_port, protocol, log, description)
        edited[1].action = RuleAction::Reject;
        edited[1].protocol = "udp".to_string();
        edited[1].src = "192.168.10.50".to_string();
        edited[1].src_not = true;
        edited[1].src_port = Some("1024:65535".to_string());
        edited[1].dst = "192.168.20.11".to_string();
        edited[1].dst_not = false;
        edited[1].dst_port = Some("5353".to_string());
        edited[1].log = true;
        edited[1].description = "Edited DNS & mDNS — UTF-8 ✓".to_string();

        // Insert a newly created rule at top
        edited.insert(
            0,
            FilterRule {
                id: "new-rule-1".into(),
                order: 1,
                enabled: true,
                floating: true,
                automatic: false,
                quick: true,
                action: RuleAction::Block,
                interface: "opt2".into(),
                direction: Direction::In,
                ip_family: IpFamily::Inet46,
                protocol: "tcp".into(),
                src: "opt2".into(),
                src_not: false,
                src_port: None,
                dst: "MyVoip".into(),
                dst_not: false,
                dst_port: Some("5060".into()),
                gateway: Some("WAN_GW".into()),
                log: true,
                description: "Block IoT to VoIP alias".into(),
                stats: None,
            },
        );

        let res = patch_config_xml(xml, &edited).expect("full edit + create must patch cleanly");
        assert_eq!(res.summary.added, 1);
        assert_eq!(res.summary.modified, 1);
        assert_eq!(res.summary.rules_after, snap.rules.len() + 1);
        // Untouched sections preserved verbatim
        assert!(res.xml.contains("<hostname>gateview-lab</hostname>"));
        assert!(res.xml.contains("<name>WebPorts</name>"));
        assert!(res.xml.contains("<target>192.168.20.10</target>"));
        // Verify alias ending in "ip" ("MyVoip") is classified as <address>, NOT <network>
        assert!(res.xml.contains("<address>MyVoip</address>"));
        assert!(!res.xml.contains("<network>MyVoip</network>"));

        let reparsed = parse_config_xml(&res.xml, "reparsed", "2026-12-24T00:00:00Z").unwrap();
        assert_eq!(reparsed.rules.len(), snap.rules.len() + 1);
        let new_r = &reparsed.rules[0];
        assert_eq!(new_r.action, RuleAction::Block);
        assert!(new_r.floating);
        assert!(new_r.quick);
        assert_eq!(new_r.ip_family, IpFamily::Inet46);
        assert_eq!(new_r.dst, "MyVoip");
        assert_eq!(new_r.dst_port.as_deref(), Some("5060"));
        assert_eq!(new_r.gateway.as_deref(), Some("WAN_GW"));
        assert!(new_r.log);

        let mod_r = &reparsed.rules[2];
        assert_eq!(mod_r.action, RuleAction::Reject);
        assert_eq!(mod_r.protocol, "udp");
        assert_eq!(mod_r.src, "192.168.10.50");
        assert!(mod_r.src_not);
        assert_eq!(mod_r.src_port.as_deref(), Some("1024:65535"));
        assert_eq!(mod_r.dst, "192.168.20.11");
        assert_eq!(mod_r.dst_port.as_deref(), Some("5353"));
        assert!(mod_r.log);
        assert_eq!(mod_r.description, "Edited DNS & mDNS — UTF-8 ✓");
    }

    #[test]
    fn patches_mvc_rules_and_expands_self_closing_rules_section() {
        let mvc_xml = r#"<?xml version="1.0"?>
<opnsense>
  <system><hostname>mvc-fw</hostname></system>
  <interfaces>
    <lan><if>em0</if><descr>LAN</descr><enable>1</enable><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan>
  </interfaces>
  <OPNsense>
    <Firewall>
      <Filter>
        <rules>
          <rule uuid="14c59bec-d449-4e93-a089-a3de39db026e">
            <enabled>1</enabled>
            <action>pass</action>
            <quick>1</quick>
            <interface>lan</interface>
            <direction>in</direction>
            <ipprotocol>inet</ipprotocol>
            <protocol>TCP</protocol>
            <source_net>lan</source_net>
            <source_not>0</source_not>
            <source_port></source_port>
            <destination_net>any</destination_net>
            <destination_not>0</destination_not>
            <destination_port>443</destination_port>
            <gateway></gateway>
            <log>0</log>
            <description>Allow HTTPS</description>
          </rule>
        </rules>
      </Filter>
    </Firewall>
  </OPNsense>
</opnsense>"#;

        let snap = parse_config_xml(mvc_xml, "mvc", "2026-12-24T00:00:00Z").unwrap();
        let mut edited = snap.rules.clone();
        edited[0].dst_port = Some("8443".into());
        edited[0].log = true;
        edited.push(FilterRule {
            id: "new-mvc-float".into(),
            order: 2,
            enabled: true,
            floating: true,
            automatic: false,
            quick: true,
            action: RuleAction::Block,
            interface: "floating".into(),
            direction: Direction::In,
            ip_family: IpFamily::Inet,
            protocol: "any".into(),
            src: "198.51.100.0/24".into(),
            src_not: false,
            src_port: None,
            dst: "any".into(),
            dst_not: false,
            dst_port: None,
            gateway: None,
            log: true,
            description: "Floating block".into(),
            stats: None,
        });

        let res = patch_config_xml(mvc_xml, &edited).expect("mvc patch succeeds");
        assert_eq!(res.summary.modified, 1);
        assert_eq!(res.summary.added, 1);
        assert!(res.xml.contains("<interface></interface>"));
        assert!(!res.xml.contains("<interface>floating</interface>"));

        let reparsed = parse_config_xml(&res.xml, "reparsed", "2026-12-24T00:00:00Z").unwrap();
        assert_eq!(reparsed.rules.len(), 2);
        assert_eq!(reparsed.rules[0].dst_port.as_deref(), Some("8443"));
        assert!(reparsed.rules[0].log);
        assert!(reparsed.rules[1].floating);
        assert_eq!(reparsed.rules[1].interface, "floating");
    }

    #[test]
    fn expands_self_closing_filter_and_clears_optional_fields() {
        let empty_xml = r#"<?xml version="1.0"?>
<opnsense>
  <system><hostname>empty-fw</hostname></system>
  <interfaces>
    <lan><if>em0</if><descr>LAN</descr><enable>1</enable><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan>
  </interfaces>
  <filter/>
</opnsense>"#;

        let new_rule = FilterRule {
            id: "draft-1".into(),
            order: 1,
            enabled: true,
            floating: false,
            automatic: false,
            quick: true,
            action: RuleAction::Pass,
            interface: "lan".into(),
            direction: Direction::In,
            ip_family: IpFamily::Inet,
            protocol: "tcp".into(),
            src: "lan".into(),
            src_not: false,
            src_port: Some("1024:65535".into()),
            dst: "any".into(),
            dst_not: false,
            dst_port: Some("443".into()),
            gateway: Some("WAN_GW".into()),
            log: true,
            description: "LAN HTTPS".into(),
            stats: None,
        };
        let res1 = patch_config_xml(empty_xml, &[new_rule]).expect("expand <filter/>");
        let reparsed1 = parse_config_xml(&res1.xml, "p1", "2026-12-24").unwrap();
        assert_eq!(reparsed1.rules.len(), 1);
        assert_eq!(reparsed1.rules[0].gateway.as_deref(), Some("WAN_GW"));

        // Now clear gateway, ports, log, and revert protocol to any
        let mut cleared = reparsed1.rules.clone();
        cleared[0].protocol = "any".into();
        cleared[0].src_port = None;
        cleared[0].dst_port = None;
        cleared[0].gateway = None;
        cleared[0].log = false;

        let res2 = patch_config_xml(&res1.xml, &cleared).expect("clear optional fields");
        assert!(!res2.xml.contains("<gateway>"));
        assert!(!res2.xml.contains("<protocol>"));
        assert!(!res2.xml.contains("<port>"));
        assert!(!res2.xml.contains("<log"));
        let reparsed2 = parse_config_xml(&res2.xml, "p2", "2026-12-24").unwrap();
        assert_eq!(reparsed2.rules[0].protocol, "any");
        assert_eq!(reparsed2.rules[0].src_port, None);
        assert_eq!(reparsed2.rules[0].dst_port, None);
        assert_eq!(reparsed2.rules[0].gateway, None);
        assert!(!reparsed2.rules[0].log);
    }

    #[test]
    fn multibyte_utf8_in_rule_fields_never_panics_on_proposed_alias_check() {
        let xml = include_str!("../../../fixtures/opnsense-sample.xml");
        let snap = parse_config_xml(xml, "test", "2026-12-24").unwrap();
        let mut edited = snap.rules.clone();
        // Multi-byte UTF-8 where byte index 3 falls inside a 4-byte emoji or 2-byte chars
        edited[0].src = "🚀host".into();
        edited[0].dst = "éé-target".into();
        edited[0].dst_port = Some("€€".into());
        let res = patch_config_xml(xml, &edited).expect("UTF-8 tokens must not panic");
        assert!(res.xml.contains("🚀host"));
        assert!(res.xml.contains("éé-target"));
    }
}
