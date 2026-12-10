use crate::model::{Direction, FilterRule, IpFamily, RuleAction};
use crate::parse_xml::parse_config_xml;
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::Serialize;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WriteXmlError {
    #[error("XML parse error: {0}")]
    Xml(String),
    #[error("Unsupported or missing firewall root element")]
    UnsupportedRoot,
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
    /// Byte offset immediately after `<filter>` or `<rules>` start tag.
    inner_start: usize,
    /// Byte offset of `</filter>` or `</rules>` end tag.
    inner_end: usize,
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

fn action_to_str(action: &RuleAction) -> &'static str {
    match action {
        RuleAction::Pass => "pass",
        RuleAction::Block => "block",
        RuleAction::Reject => "reject",
        RuleAction::Match => "match",
    }
}

fn direction_to_str(dir: &Direction) -> &'static str {
    match dir {
        Direction::In => "in",
        Direction::Out => "out",
        Direction::Any => "any",
    }
}

fn ip_family_to_str(fam: &IpFamily) -> &'static str {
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
    let mut legacy_inner_start = 0usize;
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
                    mvc_inner_start = ev_end;
                    child_depth = 0;
                }
            }
            Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let ev_end = reader.buffer_position() as usize;
                if (in_legacy || in_mvc) && child_depth == 0 {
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
                if reading_tracker {
                    if let Ok(t) = e.unescape() {
                        let trimmed = t.trim();
                        if !trimmed.is_empty() {
                            child_tracker = Some(trimmed.to_string());
                        }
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
                                inner_start: legacy_inner_start,
                                inner_end: ev_start,
                                rules: std::mem::take(&mut legacy_rules),
                                other_children: std::mem::take(&mut legacy_other),
                            });
                            in_legacy = false;
                        } else {
                            mvc_span = Some(SectionSpan {
                                inner_start: mvc_inner_start,
                                inner_end: ev_start,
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

/// Replace or insert a direct child tag's text value inside a single `<rule>...</rule>` XML fragment.
fn set_or_insert_child_text(rule_xml: &str, tag: &str, new_val: &str, indent: &str) -> String {
    let escaped = xml_escape(new_val);
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let empty_self = format!("<{tag}/>");
    let empty_spaced = format!("<{tag} />");

    if let (Some(s), Some(e)) = (rule_xml.find(&open), rule_xml.find(&close)) {
        if s < e {
            let mut out = String::with_capacity(rule_xml.len() + escaped.len());
            out.push_str(&rule_xml[..s + open.len()]);
            out.push_str(&escaped);
            out.push_str(&rule_xml[e..]);
            return out;
        }
    }
    if let Some(pos) = rule_xml.find(&empty_self) {
        let mut out = String::with_capacity(rule_xml.len() + escaped.len() + tag.len() + 4);
        out.push_str(&rule_xml[..pos]);
        out.push_str(&format!("<{tag}>{escaped}</{tag}>"));
        out.push_str(&rule_xml[pos + empty_self.len()..]);
        return out;
    }
    if let Some(pos) = rule_xml.find(&empty_spaced) {
        let mut out = String::with_capacity(rule_xml.len() + escaped.len() + tag.len() + 4);
        out.push_str(&rule_xml[..pos]);
        out.push_str(&format!("<{tag}>{escaped}</{tag}>"));
        out.push_str(&rule_xml[pos + empty_spaced.len()..]);
        return out;
    }

    insert_before_close_rule(rule_xml, &format!("{indent}<{tag}>{escaped}</{tag}>\n"))
}

/// Set or remove a presence-flag tag (`<disabled/>`, `<log/>`) inside a legacy `<rule>...</rule>`.
fn set_presence_tag(rule_xml: &str, tag: &str, present: bool, indent: &str) -> String {
    let has_tag = has_child_tag(rule_xml, tag);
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

fn has_child_tag(rule_xml: &str, tag: &str) -> bool {
    rule_xml.contains(&format!("<{tag}/>"))
        || rule_xml.contains(&format!("<{tag} />"))
        || rule_xml.contains(&format!("<{tag}>"))
}

fn remove_child_tag(rule_xml: &str, tag: &str) -> String {
    let mut out = rule_xml.to_string();
    for pat in [format!("<{tag}/>"), format!("<{tag} />")] {
        while let Some(pos) = out.find(&pat) {
            let line_start = out[..pos].rfind('\n').map(|i| i + 1).unwrap_or(pos);
            let only_ws_before = out[line_start..pos].chars().all(|c| c == ' ' || c == '\t');
            let mut end = pos + pat.len();
            if only_ws_before {
                if out[end..].starts_with("\r\n") {
                    end += 2;
                } else if out[end..].starts_with('\n') {
                    end += 1;
                }
                out.replace_range(line_start..end, "");
            } else {
                out.replace_range(pos..end, "");
            }
        }
    }
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    while let (Some(s), Some(e)) = (out.find(&open), out.find(&close)) {
        if s >= e {
            break;
        }
        let line_start = out[..s].rfind('\n').map(|i| i + 1).unwrap_or(s);
        let only_ws_before = out[line_start..s].chars().all(|c| c == ' ' || c == '\t');
        let mut end = e + close.len();
        if only_ws_before {
            if out[end..].starts_with("\r\n") {
                end += 2;
            } else if out[end..].starts_with('\n') {
                end += 1;
            }
            out.replace_range(line_start..end, "");
        } else {
            out.replace_range(s..end, "");
        }
    }
    out
}

fn insert_before_close_rule(rule_xml: &str, snippet: &str) -> String {
    if let Some(pos) = rule_xml.rfind("</rule>") {
        // Back up to the start of the closing tag's indentation if preceded by spaces on the same line
        let line_start = rule_xml[..pos].rfind('\n').map(|i| i + 1).unwrap_or(pos);
        let insert_at = if rule_xml[line_start..pos].chars().all(|c| c == ' ' || c == '\t') {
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

/// Patch a legacy `<filter><rule>` XML fragment with edited rule fields.
fn patch_legacy_rule(raw: &str, orig: Option<&FilterRule>, edited: &FilterRule) -> String {
    let mut patched = raw.to_string();
    let indent = "      ";

    if orig.map(|o| o.enabled != edited.enabled).unwrap_or(true) {
        patched = set_presence_tag(&patched, "disabled", !edited.enabled, indent);
    }
    if orig.map(|o| o.action != edited.action).unwrap_or(false) {
        patched = set_or_insert_child_text(&patched, "type", action_to_str(&edited.action), indent);
    }
    if orig.map(|o| o.description != edited.description).unwrap_or(false) {
        patched = set_or_insert_child_text(&patched, "descr", &edited.description, indent);
    }
    if orig.map(|o| o.log != edited.log).unwrap_or(false) {
        patched = set_presence_tag(&patched, "log", edited.log, indent);
    }
    patched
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
    if orig.map(|o| o.action != edited.action).unwrap_or(false) {
        patched = set_or_insert_child_text(&patched, "action", action_to_str(&edited.action), indent);
    }
    if orig.map(|o| o.description != edited.description).unwrap_or(false) {
        patched = set_or_insert_child_text(&patched, "description", &edited.description, indent);
    }
    if orig.map(|o| o.log != edited.log).unwrap_or(false) {
        patched = set_or_insert_child_text(
            &patched,
            "log",
            if edited.log { "1" } else { "0" },
            indent,
        );
    }
    patched
}

/// Serialize a newly created rule into OPNsense/pfSense legacy `<rule>` XML.
fn serialize_new_legacy_rule(rule: &FilterRule) -> String {
    let mut s = String::new();
    s.push_str("<rule>\n");
    s.push_str(&format!("      <type>{}</type>\n", action_to_str(&rule.action)));
    if rule.floating {
        s.push_str("      <floating>yes</floating>\n");
        s.push_str(&format!("      <quick>{}</quick>\n", if rule.quick { "1" } else { "0" }));
    }
    s.push_str(&format!("      <direction>{}</direction>\n", direction_to_str(&rule.direction)));
    s.push_str(&format!("      <interface>{}</interface>\n", xml_escape(&rule.interface)));
    s.push_str(&format!("      <ipprotocol>{}</ipprotocol>\n", ip_family_to_str(&rule.ip_family)));
    if !rule.protocol.eq_ignore_ascii_case("any") {
        s.push_str(&format!("      <protocol>{}</protocol>\n", xml_escape(&rule.protocol)));
    }
    s.push_str(&format_endpoint("source", &rule.src, rule.src_not, rule.src_port.as_deref()));
    s.push_str(&format_endpoint("destination", &rule.dst, rule.dst_not, rule.dst_port.as_deref()));
    if let Some(gw) = rule.gateway.as_deref().filter(|g| !g.is_empty()) {
        s.push_str(&format!("      <gateway>{}</gateway>\n", xml_escape(gw)));
    }
    if rule.log {
        s.push_str("      <log/>\n");
    }
    if !rule.enabled {
        s.push_str("      <disabled/>\n");
    }
    s.push_str(&format!("      <descr>{}</descr>\n", xml_escape(&rule.description)));
    s.push_str("    </rule>");
    s
}

fn format_endpoint(tag: &str, addr: &str, negated: bool, port: Option<&str>) -> String {
    let mut s = format!("      <{tag}>\n");
    if negated {
        s.push_str("        <not/>\n");
    }
    if addr.eq_ignore_ascii_case("any") || addr.is_empty() {
        s.push_str("        <any/>\n");
    } else if addr.ends_with("ip") || matches!(addr, "lan" | "wan") || addr.starts_with("opt") {
        s.push_str(&format!("        <network>{}</network>\n", xml_escape(addr)));
    } else {
        s.push_str(&format!("        <address>{}</address>\n", xml_escape(addr)));
    }
    if let Some(p) = port.filter(|p| !p.is_empty()) {
        s.push_str(&format!("        <port>{}</port>\n", xml_escape(p)));
    }
    s.push_str(&format!("      </{tag}>\n"));
    s
}

/// Losslessly patch an OPNsense or pfSense `config.xml` with edited `FilterRule`s.
///
/// Preserves every section outside `<filter>` and `<OPNsense><Firewall><Filter><rules>` verbatim,
/// validates the result via `parse_config_xml`, and runs anti-lockout safety checks.
pub fn patch_config_xml(
    original_xml: &str,
    edited_rules: &[FilterRule],
) -> Result<XmlPatchResult, WriteXmlError> {
    let orig_snap = parse_config_xml(original_xml, "original", "2026-01-01T00:00:00Z")
        .map_err(|e| WriteXmlError::Xml(e.to_string()))?;
    let orig_by_id: HashMap<&str, &FilterRule> =
        orig_snap.rules.iter().map(|r| (r.id.as_str(), r)).collect();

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

    for r in edited_rules {
        if r.automatic {
            continue;
        }
        let orig = orig_by_id.get(r.id.as_str()).copied();
        if let Some(o) = orig {
            kept_ids_in_order.push(r.id.as_str());
            if !o.enabled && r.enabled {
                enabled_cnt += 1;
            } else if o.enabled && !r.enabled {
                disabled_cnt += 1;
            }
            if o.action != r.action || o.description != r.description || o.log != r.log {
                modified_cnt += 1;
            }
        } else {
            added_cnt += 1;
        }

        if let Some(er) = legacy_map.get(&r.id) {
            new_legacy_blocks.push(patch_legacy_rule(&er.raw, orig, r));
        } else if let Some(er) = mvc_map.get(&r.id) {
            new_mvc_blocks.push(patch_mvc_rule(&er.raw, orig, r));
        } else {
            new_legacy_blocks.push(serialize_new_legacy_rule(r));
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
        replacements.push((ls.inner_start, ls.inner_end, inner));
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
        replacements.push((ms.inner_start, ms.inner_end, inner));
    }

    let mut patched_xml = original_xml.to_string();
    replacements.sort_by(|a, b| b.0.cmp(&a.0));
    for (start, end, body) in replacements {
        patched_xml.replace_range(start..end, &body);
    }

    // Round-trip validation: ensure patched XML parses cleanly.
    let validated = parse_config_xml(&patched_xml, "patched", "2026-01-01T00:00:00Z")
        .map_err(|e| WriteXmlError::ValidationFailed(e.to_string()))?;

    // Anti-lockout safety checks.
    let mut warnings = Vec::new();
    let has_lan_iface = validated.interfaces.iter().any(|i| i.id == "lan" && i.enabled);
    if has_lan_iface {
        let has_lan_pass = validated.rules.iter().any(|r| {
            r.enabled
                && r.action == RuleAction::Pass
                && (r.interface == "lan"
                    || (r.floating
                        && (r.interface == "floating"
                            || r.interface.split(',').any(|x| x.trim() == "lan"))))
        });
        if !has_lan_pass {
            warnings.push(
                "Anti-lockout warning: no enabled Pass rule remains on LAN. Restoring this config may block WebGUI and SSH access unless OPNsense/pfSense anti-lockout is enabled."
                    .to_string(),
            );
        }
    }
    if validated.rules.iter().all(|r| !r.enabled) {
        warnings.push(
            "All firewall rules in the patched config are disabled or removed.".to_string(),
        );
    }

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
}
