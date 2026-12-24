use crate::model::FirewallSnapshot;
use crate::parse_edgeos::parse_edgeos_config;
use crate::parse_linux::{
    looks_like_nftables, looks_like_proxmox_fw, looks_like_ufw, parse_nftables, parse_proxmox_fw,
    parse_ufw,
};
use crate::parse_mikrotik::parse_mikrotik_rsc;
use crate::parse_tailscale::{parse_tailscale_policy, sanitize_hujson};
use crate::parse_unifi::parse_unifi_json;
use crate::parse_xml::{ParseError, parse_config_xml};
use serde_json::Value;

/// Return the first non-whitespace character after skipping leading `//` and `/* ... */` comments.
/// Used to distinguish EdgeOS `config.boot` files with leading `/* ... */` headers from HuJSON.
fn first_token_after_c_comments(s: &str) -> Option<char> {
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '/' {
            let mut look = chars.clone();
            look.next();
            if look.peek() == Some(&'/') {
                chars.next();
                chars.next();
                for ch in chars.by_ref() {
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            if look.peek() == Some(&'*') {
                chars.next();
                chars.next();
                while let Some(ch) = chars.next() {
                    if ch == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        break;
                    }
                }
                continue;
            }
        }
        return Some(c);
    }
    None
}

fn looks_like_mikrotik_rsc(input: &str) -> bool {
    for raw in input.lines().take(500) {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let low = l.to_ascii_lowercase();
        if low.starts_with("/ip firewall ")
            || low.starts_with("/ipv6 firewall ")
            || low.starts_with("/interface vlan")
            || low.starts_with("/interface list")
            || low.starts_with("/interface bridge")
            || low.starts_with("/interface ethernet")
            || low.starts_with("/interface wireguard")
            || low.starts_with("/ip address")
            || low.starts_with("/ipv6 address")
            || low.starts_with("/ip dhcp-server")
            || low.starts_with("/system identity")
        {
            return true;
        }
    }
    false
}

fn looks_like_edgeos_boot(input: &str) -> bool {
    let mut block_hits = 0usize;
    for raw in input.lines().take(200) {
        // Unindented top-level EdgeOS / VyOS config.boot section openers
        if raw.starts_with(' ') || raw.starts_with('\t') {
            continue;
        }
        let l = raw.trim();
        if l.starts_with("firewall {")
            || l.starts_with("interfaces {")
            || l.starts_with("zone-policy {")
            || l.starts_with("service {")
            || l.starts_with("system {")
        {
            block_hits += 1;
        }
    }
    block_hits >= 1
}

fn is_unifi_json_obj(obj: &serde_json::Map<String, Value>) -> bool {
    obj.contains_key("firewall_policies")
        || obj.contains_key("firewall_zones")
        || obj.contains_key("zone_policies")
        || obj.contains_key("zone_matrix")
        || obj.contains_key("firewallrule")
        || obj.contains_key("firewallgroup")
        || obj.contains_key("networkconf")
        || obj.contains_key("port_forwards")
        || obj.contains_key("portforward")
        || (obj.contains_key("zones") && (obj.contains_key("policies") || obj.contains_key("networks")))
}

fn is_tailscale_policy_obj(obj: &serde_json::Map<String, Value>) -> bool {
    if obj.contains_key("acls")
        || obj.contains_key("grants")
        || obj.contains_key("tagOwners")
        || obj.contains_key("autoApprovers")
        || obj.contains_key("nodeAttrs")
        || obj.contains_key("ssh")
    {
        return true;
    }
    if let Some(groups) = obj.get("groups").and_then(Value::as_object)
        && groups.keys().any(|k| k.starts_with("group:"))
    {
        return true;
    }
    false
}

/// Deterministically auto-detect firewall config format from content + filename hints
/// and dispatch to the matching pure-Rust parser module.
pub fn parse_firewall_config(
    input: &str,
    filename: &str,
    client_name: &str,
    captured_at: &str,
) -> Result<FirewallSnapshot, ParseError> {
    let clean = input.strip_prefix('\u{feff}').unwrap_or(input);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return Err(ParseError::UnsupportedFormat(
            "Empty firewall configuration input".to_string(),
        ));
    }

    let safe_filename = if filename.trim().is_empty() {
        "uploaded-config"
    } else {
        filename.trim()
    };

    // 1. XML (OPNsense / pfSense) — never fall through on malformed XML
    if trimmed.starts_with('<') {
        return parse_config_xml(clean, &format!("xml:{safe_filename}"), captured_at);
    }

    // 2. Proxmox VE Firewall (/etc/pve/firewall/*.fw) — checked before JSON/HuJSON because
    //    comment-free `.fw` files begin directly with `[OPTIONS]` or `[RULES]`.
    if looks_like_proxmox_fw(clean) {
        return parse_proxmox_fw(clean, safe_filename, client_name, captured_at);
    }

    // 3. JSON / HuJSON (UniFi Zone-Based Firewall vs Tailscale policy.hujson)
    let first_after_comments = first_token_after_c_comments(trimmed);
    if matches!(first_after_comments, Some('{')) {
        let lower_fname = safe_filename.to_ascii_lowercase();
        let is_hujson_hint = lower_fname.ends_with(".hujson") || lower_fname.contains("tailscale");

        // Try strict JSON first so syntax errors in UniFi JSON stay sharp;
        // fall back to HuJSON sanitization when comments/trailing commas are present.
        let (parsed_val, json_for_unifi, used_hujson) = match serde_json::from_str::<Value>(trimmed) {
            Ok(v) => (v, clean.to_string(), false),
            Err(strict_err) => {
                let sanitized = sanitize_hujson(clean)?;
                let v = serde_json::from_str::<Value>(&sanitized).map_err(|_| {
                    ParseError::InvalidFormat {
                        format: if is_hujson_hint { "Tailscale HuJSON" } else { "JSON/HuJSON" },
                        detail: strict_err.to_string(),
                    }
                })?;
                (v, sanitized, true)
            }
        };

        let Some(obj) = parsed_val.as_object() else {
            return Err(ParseError::UnsupportedFormat(
                "JSON firewall config must be a top-level object (UniFi ZBF JSON or Tailscale policy.hujson)".to_string(),
            ));
        };

        // Guard against common non-firewall JSON payloads uploaded to the wrong endpoint
        if obj.contains_key("Peer") || obj.get("Self").and_then(|s| s.get("TailscaleIPs")).is_some()
        {
            return Err(ParseError::UnsupportedFormat(
                "Detected 'tailscale status --json' host inventory (not a policy.hujson ACL). Import it via Host Directory (/api/hosts/import) instead.".to_string(),
            ));
        }
        if obj.contains_key("nftables") {
            return Err(ParseError::UnsupportedFormat(
                "Detected 'nft -j list ruleset' JSON; upload standard text 'nft list ruleset' output instead.".to_string(),
            ));
        }

        if is_unifi_json_obj(obj) && !is_tailscale_policy_obj(obj) {
            return parse_unifi_json(&json_for_unifi, safe_filename, client_name, captured_at);
        }
        if is_tailscale_policy_obj(obj) || (used_hujson && is_hujson_hint) {
            return parse_tailscale_policy(clean, safe_filename, client_name, captured_at);
        }
        if is_unifi_json_obj(obj) {
            return parse_unifi_json(&json_for_unifi, safe_filename, client_name, captured_at);
        }

        return Err(ParseError::UnsupportedFormat(
            "Unrecognized JSON/HuJSON firewall schema (expected UniFi Zone-Based Firewall JSON or Tailscale policy.hujson)".to_string(),
        ));
    }

    // 4. MikroTik RouterOS .rsc export
    if looks_like_mikrotik_rsc(clean) {
        return parse_mikrotik_rsc(clean, safe_filename, client_name, captured_at);
    }

    // 5. Linux nftables (`nft list ruleset`) — checked before EdgeOS because both use `{ }`
    if looks_like_nftables(clean) {
        return parse_nftables(clean, safe_filename, client_name, captured_at);
    }

    // 6. EdgeRouter / VyOS `config.boot`
    if looks_like_edgeos_boot(clean) {
        return parse_edgeos_config(clean, safe_filename, client_name, captured_at);
    }

    // 7. Linux UFW (`ufw status numbered` or `user.rules`)
    if looks_like_ufw(clean) {
        return parse_ufw(clean, safe_filename, client_name, captured_at);
    }

    Err(ParseError::UnsupportedFormat(
        "Supported formats: OPNsense/pfSense config.xml, UniFi ZBF JSON, MikroTik .rsc, EdgeRouter/VyOS config.boot, Proxmox VE .fw, Linux nftables/UFW, and Tailscale policy.hujson".to_string(),
    ))
}
