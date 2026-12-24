use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use thiserror::Error;

const REDACTED_MARKER: &str = "[REDACTED]";
const MALFORMED_FALLBACK_COMMENT: &str = "<!-- Gateview Git-Ops sanitizer refused malformed XML -->\n";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SanitizeXmlError {
    #[error("XML parse error: {0}")]
    Xml(String),
    #[error("Refused XML containing DOCTYPE/ENTITY declaration")]
    DocTypeForbidden,
    #[error("Refused empty or non-XML input")]
    EmptyInput,
    #[error("Refused truncated XML with unclosed element(s)")]
    UnclosedElement,
}

/// Normalizes an XML tag or attribute local name: strips optional namespace prefix,
/// lowercases ASCII letters, and strips `-` and `_` separators so variants such as
/// `pre-shared-key`, `pre_shared_key`, and `presharedkey` match uniformly.
fn normalize_xml_name(raw: &[u8]) -> String {
    let local = match raw.iter().rposition(|&b| b == b':') {
        Some(idx) => &raw[idx + 1..],
        None => raw,
    };
    let mut out = String::with_capacity(local.len());
    for &b in local {
        if b == b'-' || b == b'_' {
            continue;
        }
        out.push((b as char).to_ascii_lowercase());
    }
    out
}

fn is_sensitive_name(raw: &[u8]) -> bool {
    let norm = normalize_xml_name(raw);
    matches!(
        norm.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "shadow"
            | "bcrypthash"
            | "md5hash"
            | "nthash"
            | "sha512hash"
            | "argon2hash"
            | "pbkdf2hash"
            | "passwordhash"
            | "prv"
            | "caprv"
            | "privkey"
            | "privatekey"
            | "wgprivkey"
            | "certkey"
            | "cryptokey"
            | "key"
            | "secret"
            | "secretkey"
            | "sharedkey"
            | "apikeys"
            | "apikey"
            | "apisecret"
            | "dnsapikey"
            | "psk"
            | "presharedkey"
            | "ipsecpsk"
            | "wgpsk"
            | "bindpw"
            | "ldapbindpw"
            | "authpass"
            | "privpass"
            | "authpassphrase"
            | "privpassphrase"
            | "passphrase"
            | "community"
            | "snmpcommunity"
            | "rocommunity"
            | "rwcommunity"
            | "trapcommunity"
            | "otpseed"
            | "totpsecret"
            | "tls"
            | "tlskey"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "bearertoken"
            | "authtoken"
            | "clientsecret"
            | "webhooksecret"
            | "radiussecret"
            | "nassecret"
            | "ddnspassword"
            | "smtppassword"
            | "mailpassword"
            | "proxypass"
            | "dbpassword"
            | "md5key"
            | "authkey"
            | "tsigkey"
            | "ddnskey"
            | "xauthpass"
            | "eappassword"
            | "authorizedkeys"
            | "tlsauth"
            | "tlscrypt"
            | "tlscryptv2"
            | "sharedsecret"
            | "statickey"
            | "bindpassword"
            | "userkey"
            | "bottoken"
            | "apitoken"
            | "cfapitoken"
            | "ddnssecret"
            | "oauthsecret"
            | "webhookurl"
            | "cryptkey"
            | "enckey"
            | "encryptionkey"
            | "sshprivkey"
            | "sshprivatekey"
            | "cookie"
            | "cookies"
            | "session"
            | "sessionid"
            | "phpsessid"
            | "csrf"
            | "csrftoken"
            | "credentials"
            | "credential"
            | "priv"
            | "pass"
            | "pw"
            | "authpw"
            | "bindpass"
            | "smtppass"
            | "ldappass"
            | "wpapsk"
            | "vpnpsk"
            | "peerpsk"
            | "ipseckey"
            | "cakey"
            | "clientkey"
            | "serverkey"
            | "sshkey"
            | "rsakey"
            | "eckey"
            | "keydata"
            | "privdata"
            | "passcode"
            | "recoverycode"
            | "backuppassword"
            | "pin"
            | "bearer"
            | "jwt"
            | "ntlm"
            | "lmhash"
            | "passsha512"
            | "hash"
    ) || matches_sensitive_suffix(&norm)
}

fn matches_sensitive_suffix(norm: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "apikey",
        "apisecret",
        "privatekey",
        "privkey",
        "presharedkey",
        "token",
        "cookie",
        "cookies",
        "community",
        "bindpw",
        "credential",
        "credentials",
        "webhookurl",
        "bcrypthash",
        "md5hash",
        "sha512hash",
        "argon2hash",
        "pbkdf2hash",
        "passwordhash",
        "nthash",
        "lmhash",
    ];
    SUFFIXES.iter().any(|s| norm.ends_with(s))
}

fn contains_pem_private_key(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    upper.contains("-----BEGIN ")
        && (upper.contains("PRIVATE KEY") || upper.contains("OPENVPN STATIC KEY"))
}

fn xml_text_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn redact_pem_private_keys(raw: &str) -> String {
    if !contains_pem_private_key(raw) {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut remaining = raw;
    while let Some(begin_rel) = find_ascii_case_insensitive(remaining, "-----BEGIN ") {
        let after_begin = &remaining[begin_rel..];
        let header_end_rel = after_begin.find("-----").and_then(|first_end| {
            // Skip opening "-----" (len 5) and find closing "-----" of header line
            after_begin[first_end + 5..]
                .find("-----")
                .map(|tail| first_end + 5 + tail + 5)
        });
        let Some(hdr_end) = header_end_rel else {
            // Unterminated BEGIN line containing sensitive key header -> fail-closed redact rest
            out.push_str(&remaining[..begin_rel]);
            out.push_str(REDACTED_MARKER);
            return out;
        };
        let header = &after_begin[..hdr_end];
        let hdr_upper = header.to_ascii_uppercase();
        if hdr_upper.contains("PRIVATE KEY") || hdr_upper.contains("OPENVPN STATIC KEY") {
            out.push_str(&remaining[..begin_rel]);
            out.push_str(REDACTED_MARKER);
            let after_header = &after_begin[hdr_end..];
            if let Some(end_rel) = find_ascii_case_insensitive(after_header, "-----END ") {
                let tail = &after_header[end_rel + 9..];
                if let Some(end_close) = tail.find("-----") {
                    remaining = &tail[end_close + 5..];
                    continue;
                }
            }
            // Unterminated private key block -> redact remainder fail-closed
            return out;
        } else {
            out.push_str(&remaining[..begin_rel + hdr_end]);
            remaining = &after_begin[hdr_end..];
        }
    }
    out.push_str(remaining);
    out
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    h.windows(n.len())
        .position(|w| w.eq_ignore_ascii_case(n))
}

fn xml_attr_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Rebuilds a start or empty tag if any attribute is sensitive or holds a PEM private key;
/// otherwise returns `None` so caller can preserve the exact original bytes verbatim.
fn rebuild_tag_if_attrs_sensitive(
    e: &BytesStart<'_>,
    is_empty: bool,
) -> Result<Option<String>, SanitizeXmlError> {
    let mut needs_rebuild = false;
    let mut attrs: Vec<(String, String)> = Vec::new();
    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| SanitizeXmlError::Xml(err.to_string()))?;
        let key_bytes = attr.key.as_ref();
        let key_str = String::from_utf8_lossy(key_bytes).to_string();
        let val_str = attr
            .unescape_value()
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(attr.value.as_ref()).to_string());
        if is_sensitive_name(key_bytes) || contains_pem_private_key(&val_str) {
            needs_rebuild = true;
            attrs.push((key_str, REDACTED_MARKER.to_string()));
        } else {
            attrs.push((key_str, val_str));
        }
    }
    if !needs_rebuild {
        return Ok(None);
    }
    let name_q = e.name();
    let tag_name = String::from_utf8_lossy(name_q.as_ref());
    let mut rebuilt = String::new();
    rebuilt.push('<');
    rebuilt.push_str(&tag_name);
    for (k, v) in attrs {
        rebuilt.push(' ');
        rebuilt.push_str(&k);
        rebuilt.push_str("=\"");
        rebuilt.push_str(&xml_attr_escape(&v));
        rebuilt.push('"');
    }
    if is_empty {
        rebuilt.push_str("/>");
    } else {
        rebuilt.push('>');
    }
    Ok(Some(rebuilt))
}

/// Strict, fail-closed XML sanitizer for Git-Ops backups.
/// Redacts sensitive credential/key elements, sensitive attributes, PEM private keys,
/// and strips XML comments while preserving firewall rules, aliases, VLANs, interfaces, and NAT.
pub fn try_sanitize_config_xml_for_gitops(xml: &str) -> Result<String, SanitizeXmlError> {
    if xml.trim().is_empty() {
        return Err(SanitizeXmlError::EmptyInput);
    }

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut out = String::with_capacity(xml.len());
    let mut open_depth: usize = 0;
    let mut redact_depth: usize = 0;
    let mut saw_element = false;
    // Buffer contiguous text/CDATA runs across stripped comments so comment-split or
    // character-reference-encoded PEM private keys cannot bypass redaction.
    let mut pending_raw = String::new();
    let mut pending_unescaped = String::new();

    let flush_pending = |out: &mut String, raw: &mut String, unesc: &mut String| {
        if raw.is_empty() {
            return;
        }
        if contains_pem_private_key(unesc) {
            let redacted = redact_pem_private_keys(unesc);
            out.push_str(&xml_text_escape(&redacted));
        } else {
            out.push_str(raw);
        }
        raw.clear();
        unesc.clear();
    };

    loop {
        let ev_start = reader.buffer_position() as usize;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                flush_pending(&mut out, &mut pending_raw, &mut pending_unescaped);
                let ev_end = reader.buffer_position() as usize;
                saw_element = true;
                open_depth += 1;
                if redact_depth > 0 {
                    redact_depth += 1;
                } else if is_sensitive_name(e.name().as_ref()) {
                    match rebuild_tag_if_attrs_sensitive(&e, false)? {
                        Some(rebuilt) => out.push_str(&rebuilt),
                        None => out.push_str(&xml[ev_start..ev_end]),
                    }
                    out.push_str(REDACTED_MARKER);
                    redact_depth = 1;
                } else {
                    match rebuild_tag_if_attrs_sensitive(&e, false)? {
                        Some(rebuilt) => out.push_str(&rebuilt),
                        None => out.push_str(&xml[ev_start..ev_end]),
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                flush_pending(&mut out, &mut pending_raw, &mut pending_unescaped);
                let ev_end = reader.buffer_position() as usize;
                saw_element = true;
                if redact_depth == 0 {
                    match rebuild_tag_if_attrs_sensitive(&e, true)? {
                        Some(rebuilt) => out.push_str(&rebuilt),
                        None => out.push_str(&xml[ev_start..ev_end]),
                    }
                }
            }
            Ok(Event::End(_)) => {
                flush_pending(&mut out, &mut pending_raw, &mut pending_unescaped);
                let ev_end = reader.buffer_position() as usize;
                if open_depth == 0 {
                    return Err(SanitizeXmlError::Xml("Unexpected closing tag".to_string()));
                }
                open_depth -= 1;
                if redact_depth > 0 {
                    redact_depth -= 1;
                    if redact_depth == 0 {
                        out.push_str(&xml[ev_start..ev_end]);
                    }
                } else {
                    out.push_str(&xml[ev_start..ev_end]);
                }
            }
            Ok(Event::Text(e)) => {
                let ev_end = reader.buffer_position() as usize;
                if redact_depth == 0 {
                    let raw = &xml[ev_start..ev_end];
                    let unesc = e
                        .unescape()
                        .map_err(|err| SanitizeXmlError::Xml(err.to_string()))?;
                    pending_raw.push_str(raw);
                    pending_unescaped.push_str(&unesc);
                }
            }
            Ok(Event::CData(e)) => {
                let ev_end = reader.buffer_position() as usize;
                if redact_depth == 0 {
                    let raw = &xml[ev_start..ev_end];
                    let inner = String::from_utf8_lossy(e.as_ref());
                    pending_raw.push_str(raw);
                    pending_unescaped.push_str(&inner);
                }
            }
            Ok(Event::Comment(_)) => {
                // Strip XML comments unconditionally without flushing pending_text so
                // comment-split PEM blocks coalesce and get caught by flush_pending.
            }
            Ok(Event::Decl(_)) => {
                flush_pending(&mut out, &mut pending_raw, &mut pending_unescaped);
                let ev_end = reader.buffer_position() as usize;
                if redact_depth == 0 {
                    out.push_str(&xml[ev_start..ev_end]);
                }
            }
            Ok(Event::PI(_)) => {
                // Strip processing instructions unconditionally because vendor PIs can embed credentials.
                flush_pending(&mut out, &mut pending_raw, &mut pending_unescaped);
            }
            Ok(Event::DocType(_)) => {
                return Err(SanitizeXmlError::DocTypeForbidden);
            }
            Ok(Event::Eof) => {
                flush_pending(&mut out, &mut pending_raw, &mut pending_unescaped);
                break;
            }
            Err(e) => return Err(SanitizeXmlError::Xml(e.to_string())),
        }
    }

    if !saw_element {
        return Err(SanitizeXmlError::EmptyInput);
    }
    if open_depth != 0 || redact_depth != 0 {
        return Err(SanitizeXmlError::UnclosedElement);
    }

    Ok(out)
}

/// Pure-Rust XML secret sanitizer for Git-Ops commits.
/// Strips or redacts sensitive elements and fails closed (never returns unsanitized XML)
/// if the input is malformed.
pub fn sanitize_config_xml_for_gitops(xml: &str) -> String {
    match try_sanitize_config_xml_for_gitops(xml) {
        Ok(sanitized) => sanitized,
        Err(_) => MALFORMED_FALLBACK_COMMENT.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_xml::parse_config_xml;

    #[test]
    fn redacts_all_sensitive_elements_nested_apikeys_attrs_pem_and_comments_while_preserving_rules() {
        let xml = r#"<?xml version="1.0"?>
<opnsense>
  <system>
    <hostname>fw-prod</hostname>
    <domain>lab.local</domain>
    <!-- old root pw: COMMENT_SECRET_LEAK_001 -->
    <user>
      <name>root</name>
      <password>SUPER_PLAIN_PW_001</password>
      <bcrypt-hash>$2y$10$SECRETBCRYPTHASHVALUE001</bcrypt-hash>
      <md5-hash>$1$SECRETMD5HASH001</md5-hash>
      <otp_seed>OTPSEEDSECRET001</otp_seed>
      <apikeys>
        <item>
          <key>OPNSENSE_API_KEY_001</key>
          <secret>OPNSENSE_API_SECRET_001</secret>
        </item>
      </apikeys>
    </user>
  </system>
  <cert>
    <crt>PUBLIC_CERT_DATA_KEEP_ME</crt>
    <prv>PRIVATE_CERT_KEY_001</prv>
  </cert>
  <OPNsense>
    <wireguard>
      <server>
        <privatekey>WG_PRIVATE_KEY_BASE64_001=</privatekey>
        <presharedkey>WG_PRESHARED_KEY_BASE64_001=</presharedkey>
      </server>
    </wireguard>
    <ipsec>
      <phase1 psk="ATTR_PSK_SECRET_001">
        <pre-shared-key>IPSEC_PSK_SECRET_001</pre-shared-key>
        <psk>IPSEC_SHORT_PSK_001</psk>
      </phase1>
      <emptyTag password="EMPTY_ATTR_SECRET_001"/>
    </ipsec>
    <ldap>
      <bindpw>LDAP_BIND_PW_001</bindpw>
      <auth_pass>RADIUS_AUTH_PASS_001</auth_pass>
    </ldap>
    <snmpd>
      <community>SNMP_COMMUNITY_001</community>
    </snmpd>
    <customNote>
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEASECRETPEMBODY001
-----END RSA PRIVATE KEY-----
    </customNote>
  </OPNsense>
  <interfaces>
    <wan><if>igb0</if><descr>WAN</descr><ipaddr>dhcp</ipaddr></wan>
    <lan><if>igb1</if><descr>LAN</descr><ipaddr>10.0.1.1</ipaddr><subnet>24</subnet></lan>
  </interfaces>
  <vlans>
    <vlan><if>igb1</if><tag>20</tag><descr>SERVERS</descr></vlan>
  </vlans>
  <aliases>
    <alias><name>WebServers</name><type>host</type><address>10.0.20.10</address></alias>
  </aliases>
  <nat>
    <rule><interface>wan</interface><protocol>tcp</protocol><destination><port>443</port></destination><target>10.0.20.10</target><local-port>443</local-port><descr>HTTPS</descr></rule>
  </nat>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan</interface>
      <ipprotocol>inet</ipprotocol>
      <protocol>tcp</protocol>
      <source><network>lan</network></source>
      <destination><any/></destination>
      <descr>Allow LAN outbound</descr>
    </rule>
  </filter>
</opnsense>"#;

        let sanitized = try_sanitize_config_xml_for_gitops(xml).expect("valid xml must sanitize");

        for secret in [
            "COMMENT_SECRET_LEAK_001",
            "SUPER_PLAIN_PW_001",
            "SECRETBCRYPTHASHVALUE001",
            "SECRETMD5HASH001",
            "OTPSEEDSECRET001",
            "OPNSENSE_API_KEY_001",
            "OPNSENSE_API_SECRET_001",
            "PRIVATE_CERT_KEY_001",
            "WG_PRIVATE_KEY_BASE64_001=",
            "WG_PRESHARED_KEY_BASE64_001=",
            "ATTR_PSK_SECRET_001",
            "IPSEC_PSK_SECRET_001",
            "IPSEC_SHORT_PSK_001",
            "EMPTY_ATTR_SECRET_001",
            "LDAP_BIND_PW_001",
            "RADIUS_AUTH_PASS_001",
            "SNMP_COMMUNITY_001",
            "MIIEowIBAAKCAQEASECRETPEMBODY001",
        ] {
            assert!(
                !sanitized.contains(secret),
                "Sanitized XML leaked secret '{secret}'!\n{sanitized}"
            );
        }

        // Public cert, firewall rules, aliases, VLANs, interfaces, and NAT must survive cleanly
        assert!(sanitized.contains("PUBLIC_CERT_DATA_KEEP_ME"));
        assert!(sanitized.contains("<password>[REDACTED]</password>"));
        assert!(sanitized.contains("<bcrypt-hash>[REDACTED]</bcrypt-hash>"));
        assert!(sanitized.contains("<apikeys>[REDACTED]</apikeys>"));
        assert!(sanitized.contains("<privatekey>[REDACTED]</privatekey>"));
        assert!(sanitized.contains("psk=\"[REDACTED]\""));
        assert!(sanitized.contains("password=\"[REDACTED]\""));
        assert!(sanitized.contains("<tag>20</tag>"));
        assert!(sanitized.contains("WebServers"));
        assert!(sanitized.contains("Allow LAN outbound"));

        // Sanitized XML must remain valid and parse back identically for policy evaluation
        let parsed = parse_config_xml(&sanitized, "gitops-test", "2026-12-24T00:00:00Z")
            .expect("sanitized XML must remain parseable");
        assert_eq!(parsed.hostname, "fw-prod");
        assert_eq!(parsed.interfaces.len(), 2);
        assert!(parsed.aliases.contains_key("WebServers"));
        assert_eq!(parsed.rules.len(), 1);
        assert_eq!(parsed.nat_rules.len(), 1);
    }

    #[test]
    fn fails_closed_on_malformed_truncated_or_doctype_xml() {
        let truncated = "<opnsense><password>LEAK_ME_TRUNCATED</password><filter>";
        assert!(try_sanitize_config_xml_for_gitops(truncated).is_err());
        let fallback = sanitize_config_xml_for_gitops(truncated);
        assert!(!fallback.contains("LEAK_ME_TRUNCATED"));
        assert!(fallback.contains("refused malformed XML"));

        let doctype = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY x \"LEAK\">]><opnsense><password>SECRET</password></opnsense>";
        assert_eq!(
            try_sanitize_config_xml_for_gitops(doctype),
            Err(SanitizeXmlError::DocTypeForbidden)
        );
        let fallback_dt = sanitize_config_xml_for_gitops(doctype);
        assert!(!fallback_dt.contains("SECRET"));
        assert!(!fallback_dt.contains("LEAK"));
    }

    #[test]
    fn redacts_entity_encoded_comment_split_cdata_split_and_openvpn_static_keys() {
        let xml = r#"<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw-evasion</hostname></system>
  <customNote1>&#45;&#45;&#45;&#45;&#45;BEGIN RSA PRIVATE KEY-----
ENTITY_ENCODED_PEM_BODY_001
-----END RSA PRIVATE KEY-----</customNote1>
  <customNote2>-----BEGIN <!---->RSA PRIVATE KEY-----
COMMENT_SPLIT_PEM_BODY_002
-----END <!---->RSA PRIVATE KEY-----</customNote2>
  <customNote3><![CDATA[-----BEGIN ]]>RSA PRIVATE KEY-----
CDATA_SPLIT_PEM_BODY_003
-----END RSA PRIVATE KEY-----</customNote3>
  <customNote4>-----BEGIN OpenVPN Static key V1-----
OPENVPN_STATIC_KEY_BODY_004
-----END OpenVPN Static key V1-----</customNote4>
</opnsense>"#;
        let sanitized = try_sanitize_config_xml_for_gitops(xml).expect("valid xml sanitizes");
        for secret in [
            "ENTITY_ENCODED_PEM_BODY_001",
            "COMMENT_SPLIT_PEM_BODY_002",
            "CDATA_SPLIT_PEM_BODY_003",
            "OPENVPN_STATIC_KEY_BODY_004",
        ] {
            assert!(
                !sanitized.contains(secret),
                "Sanitizer leaked '{secret}'!\n{sanitized}"
            );
        }
        assert!(sanitized.contains("<customNote1>[REDACTED]</customNote1>"));
        assert!(sanitized.contains("<customNote2>[REDACTED]</customNote2>"));
        assert!(sanitized.contains("<customNote3>[REDACTED]</customNote3>"));
        assert!(sanitized.contains("<customNote4>[REDACTED]</customNote4>"));
    }

    #[test]
    fn redacts_cookies_suffix_variants_and_strips_processing_instructions() {
        let xml = r#"<?xml version="1.0"?>
<?vendor-auth token="PI_SECRET_001"?>
<opnsense>
  <system>
    <hostname>fw-pi</hostname>
    <cookie>SESSION_COOKIE_002</cookie>
    <cookies><item>COOKIE_JAR_003</item></cookies>
    <custom_password>CUSTOM_PW_004</custom_password>
    <cloudflare_api_token>CF_TOK_005</cloudflare_api_token>
  </system>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan</interface>
      <descr>Keep benign rule</descr>
    </rule>
  </filter>
</opnsense>"#;
        let sanitized = try_sanitize_config_xml_for_gitops(xml).expect("valid xml sanitizes");
        for secret in [
            "PI_SECRET_001",
            "SESSION_COOKIE_002",
            "COOKIE_JAR_003",
            "CUSTOM_PW_004",
            "CF_TOK_005",
        ] {
            assert!(
                !sanitized.contains(secret),
                "Sanitizer leaked '{secret}'!\n{sanitized}"
            );
        }
        assert!(sanitized.contains("<?xml version=\"1.0\"?>"));
        assert!(!sanitized.contains("<?vendor-auth"));
        assert!(sanitized.contains("<cookie>[REDACTED]</cookie>"));
        assert!(sanitized.contains("<custom_password>[REDACTED]</custom_password>"));
        assert!(sanitized.contains("<cloudflare_api_token>[REDACTED]</cloudflare_api_token>"));
        assert!(sanitized.contains("Keep benign rule"));
    }
}
