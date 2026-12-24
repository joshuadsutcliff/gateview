use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

pub const MAX_HOST_IMPORT_BATCH: usize = 5_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSource {
    XmlDhcp,
    ConfigDhcp,
    XmlUnbound,
    OpnsenseApi,
    ImportJson,
}

impl HostSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::XmlDhcp => "xml_dhcp",
            Self::ConfigDhcp => "config_dhcp",
            Self::XmlUnbound => "xml_unbound",
            Self::OpnsenseApi => "opnsense_api",
            Self::ImportJson => "import_json",
        }
    }

    pub fn from_str_strict(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "xml_dhcp" => Ok(Self::XmlDhcp),
            "config_dhcp" => Ok(Self::ConfigDhcp),
            "xml_unbound" => Ok(Self::XmlUnbound),
            "opnsense_api" => Ok(Self::OpnsenseApi),
            "import_json" => Ok(Self::ImportJson),
            other => Err(format!(
                "Invalid host source '{other}': expected xml_dhcp, config_dhcp, xml_unbound, opnsense_api, or import_json"
            )),
        }
    }

    pub fn priority(&self) -> u8 {
        match self {
            Self::XmlDhcp | Self::ConfigDhcp => 1,
            Self::XmlUnbound => 2,
            Self::OpnsenseApi => 3,
            Self::ImportJson => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRecord {
    pub ip: String,
    pub hostname: String,
    #[serde(default)]
    pub domain: String,
    pub source: HostSource,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub notes: String,
}

impl HostRecord {
    pub fn display_name(&self) -> String {
        let host = self.hostname.trim();
        let dom = self.domain.trim().trim_start_matches('.');
        if dom.is_empty() || host.contains('.') {
            host.to_string()
        } else {
            format!("{host}.{dom}")
        }
    }
}

/// Safe public view of a resolved host for MCP responses (omits free-text `notes` to prevent secret leakage).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicHostRef {
    pub ip: String,
    pub hostname: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    pub source: HostSource,
}

impl From<&HostRecord> for PublicHostRef {
    fn from(r: &HostRecord) -> Self {
        Self {
            ip: r.ip.clone(),
            hostname: r.hostname.clone(),
            domain: r.domain.clone(),
            source: r.source.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostDirectory {
    pub records: Vec<HostRecord>,
    #[serde(skip)]
    by_ip: HashMap<String, usize>,
}

impl HostDirectory {
    pub fn from_records(records: Vec<HostRecord>) -> Self {
        let mut merged: BTreeMap<String, HostRecord> = BTreeMap::new();
        for rec in records {
            let Some(norm_ip) = normalize_ip(&rec.ip) else {
                continue;
            };
            let clean_host = sanitize_hostname(&rec.hostname);
            if clean_host.is_empty() {
                continue;
            }
            let incoming = HostRecord {
                ip: norm_ip.clone(),
                hostname: clean_host,
                domain: rec.domain.trim().trim_matches('.').to_string(),
                source: rec.source,
                mac: rec
                    .mac
                    .map(|m| m.trim().to_ascii_lowercase())
                    .filter(|m| !m.is_empty()),
                notes: rec.notes.trim().to_string(),
            };
            match merged.get_mut(&norm_ip) {
                None => {
                    merged.insert(norm_ip, incoming);
                }
                Some(existing) => {
                    if incoming.source.priority() >= existing.source.priority() {
                        let preserved_mac = incoming.mac.or_else(|| existing.mac.clone());
                        let preserved_domain = if incoming.domain.is_empty() {
                            existing.domain.clone()
                        } else {
                            incoming.domain
                        };
                        let preserved_notes = if incoming.notes.is_empty() {
                            existing.notes.clone()
                        } else {
                            incoming.notes
                        };
                        *existing = HostRecord {
                            ip: norm_ip,
                            hostname: incoming.hostname,
                            domain: preserved_domain,
                            source: incoming.source,
                            mac: preserved_mac,
                            notes: preserved_notes,
                        };
                    } else if existing.mac.is_none() && incoming.mac.is_some() {
                        existing.mac = incoming.mac;
                    }
                }
            }
        }
        let records: Vec<HostRecord> = merged.into_values().collect();
        let by_ip = records
            .iter()
            .enumerate()
            .map(|(i, r)| (r.ip.clone(), i))
            .collect();
        Self { records, by_ip }
    }

    pub fn merge(snapshot_hosts: &[HostRecord], db_hosts: &[HostRecord]) -> Self {
        let mut all = Vec::with_capacity(snapshot_hosts.len() + db_hosts.len());
        all.extend(snapshot_hosts.iter().cloned());
        all.extend(db_hosts.iter().cloned());
        Self::from_records(all)
    }

    pub fn lookup(&self, raw_ip: &str) -> Option<&HostRecord> {
        let norm = normalize_ip(raw_ip)?;
        if let Some(&idx) = self.by_ip.get(&norm) {
            return self.records.get(idx);
        }
        self.records.iter().find(|r| r.ip == norm)
    }

    pub fn lookup_display(&self, raw_ip: &str) -> Option<String> {
        self.lookup(raw_ip).map(HostRecord::display_name)
    }

    pub fn lookup_public(&self, raw_ip: &str) -> Option<PublicHostRef> {
        self.lookup(raw_ip).map(PublicHostRef::from)
    }

    pub fn resolve_in_cidrs(&self, cidrs: &[String]) -> Vec<PublicHostRef> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for c in cidrs {
            let trimmed = c.trim();
            // Match single-host CIDRs (/32 or /128) or plain IPs first
            let single_ip = trimmed
                .strip_suffix("/32")
                .or_else(|| trimmed.strip_suffix("/128"))
                .unwrap_or(trimmed);
            if let Some(rec) = self.lookup(single_ip)
                && seen.insert(rec.ip.clone())
            {
                out.push(PublicHostRef::from(rec));
            }
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }
}

pub fn normalize_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_suffix("/32")
        .or_else(|| trimmed.strip_suffix("/128"))
        .unwrap_or(trimmed);
    stripped.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

pub fn sanitize_hostname(raw: &str) -> String {
    let cleaned = raw.trim().trim_end_matches('.');
    if cleaned.is_empty() || cleaned.len() > 253 {
        return String::new();
    }
    if cleaned.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return String::new();
    }
    cleaned.to_string()
}

/// Validates a single imported or manually created `HostRecord`.
pub fn validate_host_record(mut rec: HostRecord) -> Result<HostRecord, String> {
    let norm = normalize_ip(&rec.ip)
        .ok_or_else(|| format!("Invalid IP address '{}'", rec.ip.trim()))?;
    let host = sanitize_hostname(&rec.hostname);
    if host.is_empty() {
        return Err(format!("Invalid or empty hostname for IP '{norm}'"));
    }
    rec.ip = norm;
    rec.hostname = host;
    rec.domain = rec.domain.trim().trim_matches('.').to_string();
    if rec.domain.len() > 253 {
        return Err("Domain exceeds maximum length of 253 characters".to_string());
    }
    rec.mac = rec
        .mac
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| !m.is_empty());
    rec.notes = rec.notes.trim().chars().take(500).collect();
    Ok(rec)
}

#[derive(Debug, Clone)]
pub struct HostImportParseResult {
    pub format: &'static str,
    pub replace: bool,
    pub records: Vec<HostRecord>,
}

/// Parses multiple JSON formats for `POST /api/hosts/import`:
/// 1. Simple JSON array of host records: `[{"ip": "10.0.10.2", "hostname": "pihole", ...}]`
/// 2. Wrapped object: `{"hosts": [...], "mode": "merge"|"replace"}`
/// 3. Tailscale `tailscale status --json`: `{"Self": {...}, "Peer": {...}}`
/// 4. Pi-hole / DHCP export JSON: `{"leases": [...]}` or `{"dhcp_leases": [...]}` or `{"data": [...]}`
/// 5. Flat IP -> hostname map: `{"10.0.10.2": "pihole.lab", ...}`
pub fn parse_hosts_import_json(raw: &str) -> Result<HostImportParseResult, String> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("Malformed JSON payload: {e}"))?;

    if let Some(arr) = val.as_array() {
        let recs = parse_record_array(arr, HostSource::ImportJson)?;
        return Ok(HostImportParseResult {
            format: "simple_json",
            replace: false,
            records: recs,
        });
    }

    let Some(obj) = val.as_object() else {
        return Err("Host import payload must be a JSON array or object".to_string());
    };

    let replace = obj
        .get("mode")
        .and_then(Value::as_str)
        .is_some_and(|m| m.eq_ignore_ascii_case("replace"))
        || obj.get("replace").and_then(Value::as_bool).unwrap_or(false);

    // Format 2: {"hosts": [...]}
    if let Some(hosts_arr) = obj.get("hosts").and_then(Value::as_array) {
        let recs = parse_record_array(hosts_arr, HostSource::ImportJson)?;
        return Ok(HostImportParseResult {
            format: "hosts_bundle",
            replace,
            records: recs,
        });
    }

    // Format 3: Tailscale `status --json` (has "Peer" object or "Self" object with "TailscaleIPs")
    if obj.contains_key("Peer") || obj.get("Self").and_then(|s| s.get("TailscaleIPs")).is_some() {
        let recs = parse_tailscale_status(obj)?;
        return Ok(HostImportParseResult {
            format: "tailscale_status",
            replace,
            records: recs,
        });
    }

    // Format 4: Pi-hole / DHCP leases export
    if let Some(leases) = obj
        .get("leases")
        .or_else(|| obj.get("dhcp_leases"))
        .or_else(|| obj.get("rows"))
        .or_else(|| obj.get("data"))
        .and_then(Value::as_array)
    {
        let recs = parse_pihole_or_dhcp_array(leases)?;
        return Ok(HostImportParseResult {
            format: "dhcp_pihole",
            replace,
            records: recs,
        });
    }

    // Format 5: Flat IP -> hostname map {"10.0.10.2": "pihole.lab"}
    let mut recs = Vec::new();
    for (k, v) in obj {
        if k == "mode" || k == "replace" {
            continue;
        }
        let Some(ip_norm) = normalize_ip(k) else {
            return Err(format!(
                "Unrecognized host import JSON structure (invalid IP key '{k}')"
            ));
        };
        let Some(host_str) = v.as_str() else {
            return Err(format!("Expected hostname string for IP '{k}'"));
        };
        let (hostname, domain) = split_host_and_domain(host_str);
        recs.push(validate_host_record(HostRecord {
            ip: ip_norm,
            hostname,
            domain,
            source: HostSource::ImportJson,
            mac: None,
            notes: String::new(),
        })?);
        if recs.len() > MAX_HOST_IMPORT_BATCH {
            return Err(format!(
                "Host import exceeds maximum batch size of {MAX_HOST_IMPORT_BATCH}"
            ));
        }
    }

    if recs.is_empty() {
        return Err("No valid host records found in import payload".to_string());
    }

    Ok(HostImportParseResult {
        format: "ip_map",
        replace,
        records: recs,
    })
}

fn parse_record_array(arr: &[Value], default_source: HostSource) -> Result<Vec<HostRecord>, String> {
    if arr.len() > MAX_HOST_IMPORT_BATCH {
        return Err(format!(
            "Host import exceeds maximum batch size of {MAX_HOST_IMPORT_BATCH}"
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(o) = item.as_object() else {
            return Err(format!("Entry #{}: expected JSON object", idx + 1));
        };
        let ip = first_str(o, &["ip", "ipaddr", "address", "server"])
            .ok_or_else(|| format!("Entry #{}: missing 'ip' field", idx + 1))?;
        let raw_host = first_str(o, &["hostname", "host", "name", "dns_name"])
            .ok_or_else(|| format!("Entry #{}: missing 'hostname' field", idx + 1))?;
        let explicit_domain = first_str(o, &["domain"]).unwrap_or_default();
        let (hostname, inferred_domain) = if explicit_domain.is_empty() {
            split_host_and_domain(&raw_host)
        } else {
            (raw_host, explicit_domain)
        };
        let source = match first_str(o, &["source"]) {
            Some(s) => HostSource::from_str_strict(&s)
                .map_err(|e| format!("Entry #{}: {e}", idx + 1))?,
            None => default_source.clone(),
        };
        let mac = first_str(o, &["mac", "hwaddr", "mac_address"]);
        let notes = first_str(o, &["notes", "descr", "description", "comment"]).unwrap_or_default();
        out.push(
            validate_host_record(HostRecord {
                ip,
                hostname,
                domain: inferred_domain,
                source,
                mac,
                notes,
            })
            .map_err(|e| format!("Entry #{}: {e}", idx + 1))?,
        );
    }
    if out.is_empty() {
        return Err("No host records provided".to_string());
    }
    Ok(out)
}

fn parse_pihole_or_dhcp_array(arr: &[Value]) -> Result<Vec<HostRecord>, String> {
    if arr.len() > MAX_HOST_IMPORT_BATCH {
        return Err(format!(
            "Host import exceeds maximum batch size of {MAX_HOST_IMPORT_BATCH}"
        ));
    }
    let mut out = Vec::new();
    for item in arr {
        if let Some(o) = item.as_object() {
            let Some(ip) = first_str(o, &["ip", "ipaddr", "address", "client_ip"]) else {
                continue;
            };
            let Some(raw_host) = first_str(o, &["hostname", "name", "host", "client_name"]) else {
                continue;
            };
            if raw_host == "*" || raw_host == "?" {
                continue;
            }
            let explicit_domain = first_str(o, &["domain"]).unwrap_or_default();
            let (hostname, domain) = if explicit_domain.is_empty() {
                split_host_and_domain(&raw_host)
            } else {
                (raw_host, explicit_domain)
            };
            let mac = first_str(o, &["hwaddr", "mac", "mac_address"]);
            let notes = first_str(o, &["notes", "descr", "description", "clientid", "comment"])
                .unwrap_or_default();
            if let Ok(rec) = validate_host_record(HostRecord {
                ip,
                hostname,
                domain,
                source: HostSource::ImportJson,
                mac,
                notes,
            }) {
                out.push(rec);
            }
        } else if let Some(tuple) = item.as_array() {
            // Pi-hole custom DNS / DHCP table row formats:
            // [ip, hostname] or [expiry, mac, ip, hostname, ...]
            let (ip_opt, host_opt, mac_opt) = if tuple.len() >= 4 {
                (
                    tuple.get(2).and_then(Value::as_str),
                    tuple.get(3).and_then(Value::as_str),
                    tuple.get(1).and_then(Value::as_str),
                )
            } else if tuple.len() >= 2 {
                let first = tuple.first().and_then(Value::as_str);
                let second = tuple.get(1).and_then(Value::as_str);
                if first.and_then(normalize_ip).is_some() {
                    (first, second, None)
                } else {
                    (second, first, None)
                }
            } else {
                (None, None, None)
            };
            if let (Some(ip), Some(raw_host)) = (ip_opt, host_opt) {
                if raw_host == "*" || raw_host == "?" {
                    continue;
                }
                let (hostname, domain) = split_host_and_domain(raw_host);
                if let Ok(rec) = validate_host_record(HostRecord {
                    ip: ip.to_string(),
                    hostname,
                    domain,
                    source: HostSource::ImportJson,
                    mac: mac_opt.map(str::to_string),
                    notes: String::new(),
                }) {
                    out.push(rec);
                }
            }
        }
    }
    if out.is_empty() {
        return Err("No valid host entries found in Pi-hole/DHCP export".to_string());
    }
    Ok(out)
}

fn extract_tailscale_peer(peer: &Value, out: &mut Vec<HostRecord>) {
    let Some(po) = peer.as_object() else {
        return;
    };
    let dns_name = first_str(po, &["DNSName"]).unwrap_or_default();
    let host_name = first_str(po, &["HostName"]).unwrap_or_default();
    let raw_name = if !dns_name.is_empty() {
        dns_name
    } else {
        host_name
    };
    if raw_name.is_empty() {
        return;
    }
    let (hostname, domain) = split_host_and_domain(&raw_name);
    let os = first_str(po, &["OS"]).unwrap_or_default();
    let notes = if os.is_empty() {
        "Tailscale peer".to_string()
    } else {
        format!("Tailscale ({os})")
    };
    if let Some(ips) = po.get("TailscaleIPs").and_then(Value::as_array) {
        for ip_val in ips {
            if let Some(ip_str) = ip_val.as_str()
                && let Ok(rec) = validate_host_record(HostRecord {
                    ip: ip_str.to_string(),
                    hostname: hostname.clone(),
                    domain: domain.clone(),
                    source: HostSource::ImportJson,
                    mac: None,
                    notes: notes.clone(),
                })
            {
                out.push(rec);
            }
        }
    }
}

fn parse_tailscale_status(obj: &serde_json::Map<String, Value>) -> Result<Vec<HostRecord>, String> {
    let mut out = Vec::new();
    if let Some(self_node) = obj.get("Self") {
        extract_tailscale_peer(self_node, &mut out);
    }
    if let Some(peers) = obj.get("Peer").and_then(Value::as_object) {
        for peer in peers.values() {
            extract_tailscale_peer(peer, &mut out);
            if out.len() > MAX_HOST_IMPORT_BATCH {
                return Err(format!(
                    "Tailscale peer import exceeds maximum batch size of {MAX_HOST_IMPORT_BATCH}"
                ));
            }
        }
    }
    if out.is_empty() {
        return Err("No valid Tailscale peers with TailscaleIPs found".to_string());
    }
    Ok(out)
}

pub fn split_host_and_domain(raw: &str) -> (String, String) {
    let clean = raw.trim().trim_end_matches('.');
    if let Some((h, d)) = clean.split_once('.') {
        (h.to_string(), d.to_string())
    } else {
        (clean.to_string(), String::new())
    }
}

fn first_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = obj
            .get(*k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}
