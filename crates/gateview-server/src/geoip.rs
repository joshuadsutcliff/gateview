use maxminddb::geoip2;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoPoint {
    pub code: String,
    pub name: String,
    pub continent: String,
    pub lat: f64,
    pub lon: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MmdbStatus {
    pub loaded: bool,
    pub path: Option<String>,
    pub expected_path: String,
    pub env_var: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficEvent {
    pub timestamp: String,
    pub action: String,
    pub direction: String,
    pub interface: String,
    pub protocol: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: String,
    pub rule_label: String,
    pub country_code: String,
    pub country_name: String,
    pub continent: String,
    pub lat: f64,
    pub lon: f64,
    pub asn: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountryFlow {
    pub code: String,
    pub name: String,
    pub continent: String,
    pub lat: f64,
    pub lon: f64,
    pub pass_count: usize,
    pub block_count: usize,
    pub sample_ips: Vec<String>,
    pub sample_ports: Vec<String>,
    pub sample_asns: Vec<String>,
}

pub const COUNTRIES: &[(&str, &str, &str, f64, f64)] = &[
    ("US", "United States", "North America", 39.8, -98.5),
    ("CA", "Canada", "North America", 56.1, -106.3),
    ("MX", "Mexico", "North America", 23.6, -102.5),
    ("BR", "Brazil", "South America", -14.2, -51.9),
    ("AR", "Argentina", "South America", -38.4, -63.6),
    ("CL", "Chile", "South America", -35.7, -71.5),
    ("CO", "Colombia", "South America", 4.6, -74.1),
    ("GB", "United Kingdom", "Europe", 55.3, -3.4),
    ("IE", "Ireland", "Europe", 53.1, -8.2),
    ("DE", "Germany", "Europe", 51.1, 10.4),
    ("FR", "France", "Europe", 46.2, 2.2),
    ("NL", "Netherlands", "Europe", 52.1, 5.3),
    ("CH", "Switzerland", "Europe", 46.8, 8.2),
    ("ES", "Spain", "Europe", 40.5, -3.7),
    ("IT", "Italy", "Europe", 41.9, 12.6),
    ("SE", "Sweden", "Europe", 60.1, 18.6),
    ("NO", "Norway", "Europe", 60.5, 8.5),
    ("FI", "Finland", "Europe", 61.9, 25.7),
    ("PL", "Poland", "Europe", 51.9, 19.1),
    ("RO", "Romania", "Europe", 45.9, 24.9),
    ("UA", "Ukraine", "Europe", 48.3, 31.1),
    ("RU", "Russia", "Europe", 61.5, 105.3),
    ("TR", "Turkey", "Europe", 38.9, 35.2),
    ("CN", "China", "Asia", 35.8, 104.1),
    ("HK", "Hong Kong", "Asia", 22.3, 114.2),
    ("TW", "Taiwan", "Asia", 23.7, 121.0),
    ("JP", "Japan", "Asia", 36.2, 138.2),
    ("KR", "South Korea", "Asia", 35.9, 127.7),
    ("IN", "India", "Asia", 20.6, 78.9),
    ("SG", "Singapore", "Asia", 1.35, 103.8),
    ("VN", "Vietnam", "Asia", 14.0, 108.3),
    ("ID", "Indonesia", "Asia", -0.8, 113.9),
    ("IR", "Iran", "Asia", 32.4, 53.7),
    ("KP", "North Korea", "Asia", 40.3, 127.5),
    ("AE", "UAE", "Asia", 23.4, 53.8),
    ("IL", "Israel", "Asia", 31.0, 34.8),
    ("AU", "Australia", "Oceania", -25.2, 133.7),
    ("NZ", "New Zealand", "Oceania", -40.9, 174.9),
    ("ZA", "South Africa", "Africa", -30.5, 22.9),
    ("NG", "Nigeria", "Africa", 9.1, 8.7),
    ("EG", "Egypt", "Africa", 26.8, 30.8),
    ("KE", "Kenya", "Africa", -0.02, 37.9),
];

pub fn country_by_code(code: &str) -> Option<GeoPoint> {
    COUNTRIES
        .iter()
        .find(|c| c.0.eq_ignore_ascii_case(code))
        .map(|c| GeoPoint {
            code: c.0.to_string(),
            name: c.1.to_string(),
            continent: c.2.to_string(),
            lat: c.3,
            lon: c.4,
        })
}

pub fn local_geo_point(label: &str) -> GeoPoint {
    GeoPoint {
        code: "LOCAL".into(),
        name: label.into(),
        continent: "Local".into(),
        lat: 39.7,
        lon: -104.9,
    }
}

pub fn unknown_geo_point() -> GeoPoint {
    GeoPoint {
        code: "UNKNOWN".into(),
        name: "Unknown (No GeoIP MMDB)".into(),
        continent: "Unknown".into(),
        lat: 0.0,
        lon: 0.0,
    }
}

pub fn default_mmdb_path() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join(".config")
        .join("gateview")
        .join("GeoLite2-Country.mmdb")
}

pub struct GeoIpResolver {
    reader: Option<maxminddb::Reader<Vec<u8>>>,
    status: MmdbStatus,
}

impl GeoIpResolver {
    pub fn load_default() -> Self {
        let env_path = std::env::var("GATEVIEW_GEOIP_MMDB")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let expected = default_mmdb_path();
        let expected_display = "~/.config/gateview/GeoLite2-Country.mmdb".to_string();

        let candidates: Vec<PathBuf> = if let Some(p) = env_path {
            vec![PathBuf::from(p), expected]
        } else {
            vec![expected]
        };

        for candidate in candidates {
            if candidate.is_file() {
                if let Ok(reader) = maxminddb::Reader::open_readfile(&candidate) {
                    let display_path = sanitize_path_for_ui(&candidate);
                    return Self {
                        reader: Some(reader),
                        status: MmdbStatus {
                            loaded: true,
                            path: Some(display_path),
                            expected_path: expected_display,
                            env_var: "GATEVIEW_GEOIP_MMDB".to_string(),
                        },
                    };
                }
            }
        }

        Self {
            reader: None,
            status: MmdbStatus {
                loaded: false,
                path: None,
                expected_path: expected_display,
                env_var: "GATEVIEW_GEOIP_MMDB".to_string(),
            },
        }
    }

    #[cfg(test)]
    pub fn from_reader_opt(reader: Option<maxminddb::Reader<Vec<u8>>>, loaded_path: Option<String>) -> Self {
        let loaded = reader.is_some();
        Self {
            reader,
            status: MmdbStatus {
                loaded,
                path: loaded_path,
                expected_path: "~/.config/gateview/GeoLite2-Country.mmdb".to_string(),
                env_var: "GATEVIEW_GEOIP_MMDB".to_string(),
            },
        }
    }

    pub fn status(&self) -> &MmdbStatus {
        &self.status
    }

    pub fn lookup_ip(&self, ip_str: &str) -> GeoPoint {
        lookup_ip_with_reader(ip_str, self.reader.as_ref())
    }
}

fn sanitize_path_for_ui(path: &Path) -> String {
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        let home_path = PathBuf::from(&home);
        if let Ok(rel) = path.strip_prefix(&home_path) {
            return format!("~/{}", rel.display());
        }
    }
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "GeoLite2-Country.mmdb".to_string())
}

fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

pub fn lookup_ip_with_reader(
    ip_str: &str,
    reader: Option<&maxminddb::Reader<Vec<u8>>>,
) -> GeoPoint {
    let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
        return unknown_geo_point();
    };
    if is_local_ip(ip) {
        return local_geo_point("Private / LAN");
    }

    if let Some(mmdb) = reader {
        if let Ok(record) = mmdb.lookup::<geoip2::Country>(ip) {
            let iso = record
                .country
                .as_ref()
                .and_then(|c| c.iso_code)
                .or_else(|| record.registered_country.as_ref().and_then(|c| c.iso_code));
            if let Some(code) = iso {
                if let Some(known) = country_by_code(code) {
                    return known;
                }
                let name = record
                    .country
                    .as_ref()
                    .and_then(|c| c.names.as_ref())
                    .and_then(|m| m.get("en").copied())
                    .unwrap_or(code);
                let continent = record
                    .continent
                    .as_ref()
                    .and_then(|c| c.names.as_ref())
                    .and_then(|m| m.get("en").copied())
                    .unwrap_or("Other");
                return GeoPoint {
                    code: code.to_uppercase(),
                    name: name.to_string(),
                    continent: continent.to_string(),
                    lat: 0.0,
                    lon: 0.0,
                };
            }
        }
    }

    unknown_geo_point()
}

/// Synthetic demo dataset using exclusively RFC 5737 TEST-NET ranges (192.0.2.0/24,
/// 198.51.100.0/24, 203.0.113.0/24) and RFC 6996 private ASNs. Never contains personal
/// LAN IPs or real-world third-party addresses.
pub fn generate_demo_traffic(now_iso: &str) -> Vec<TrafficEvent> {
    // (action, dir, iface, proto, src, dst, port, label, country_code, synthetic_asn)
    let samples: &[(&str, &str, &str, &str, &str, &str, &str, &str, &str, &str)] = &[
        ("block", "in", "wan", "tcp", "192.0.2.14", "198.51.100.1", "22", "Default deny (SSH scan)", "RU", "AS64512 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.18", "198.51.100.1", "3389", "Default deny (RDP probe)", "RU", "AS64512 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.21", "198.51.100.1", "5900", "Default deny (VNC probe)", "RU", "AS64513 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.42", "198.51.100.1", "22", "Default deny (SSH brute)", "CN", "AS64514 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.45", "198.51.100.1", "445", "Default deny (SMB scan)", "CN", "AS64514 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.49", "198.51.100.1", "23", "Default deny (Telnet probe)", "CN", "AS64515 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.61", "198.51.100.1", "23", "Default deny (Telnet probe)", "KP", "AS64516 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.62", "198.51.100.1", "22", "Default deny (SSH scan)", "KP", "AS64516 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.88", "198.51.100.1", "8080", "Default deny (HTTP proxy scan)", "BR", "AS64517 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.94", "198.51.100.1", "22", "Default deny (SSH scan)", "VN", "AS64518 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.108", "198.51.100.1", "443", "Default deny (TLS scanner)", "NL", "AS64519 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.115", "198.51.100.1", "80", "Default deny (HTTP scan)", "IN", "AS64520 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.129", "198.51.100.1", "443", "Default deny (TLS probe)", "ZA", "AS64521 TEST-NET-1"),
        ("block", "in", "wan", "tcp", "192.0.2.141", "198.51.100.1", "22", "Default deny (SSH scan)", "DE", "AS64522 TEST-NET-1"),
        ("pass", "in", "wan", "tcp", "203.0.113.10", "10.0.20.10", "443", "WAN: allow HTTPS to ReverseProxy (NAT)", "US", "AS64523 TEST-NET-3"),
        ("pass", "in", "wan", "udp", "203.0.113.14", "10.0.0.1", "51820", "WAN: allow WireGuard handshakes", "US", "AS64523 TEST-NET-3"),
        ("pass", "out", "lan", "tcp", "10.0.0.25", "203.0.113.20", "443", "LAN: default allow LAN to any", "US", "AS64524 TEST-NET-3"),
        ("pass", "in", "wan", "tcp", "203.0.113.31", "10.0.30.21", "32400", "WAN: allow remote media stream", "GB", "AS64525 TEST-NET-3"),
        ("pass", "out", "lan", "tcp", "10.0.0.15", "203.0.113.42", "443", "LAN: default allow LAN to any", "DE", "AS64522 TEST-NET-1"),
        ("pass", "out", "opt2", "tcp", "10.0.20.22", "203.0.113.55", "443", "SERVERS: allow outbound internet", "JP", "AS64526 TEST-NET-3"),
        ("pass", "out", "opt2", "tcp", "10.0.20.10", "203.0.113.68", "443", "SERVERS: allow outbound internet", "AU", "AS64527 TEST-NET-3"),
        ("pass", "out", "opt3", "tcp", "10.0.30.21", "203.0.113.79", "443", "MEDIA: allow metadata HTTPS", "SG", "AS64528 TEST-NET-3"),
        ("pass", "in", "wan", "tcp", "203.0.113.91", "10.0.20.20", "25565", "WAN: allow game server inbound", "CA", "AS64529 TEST-NET-3"),
    ];

    samples
        .iter()
        .map(|(act, dir, iface, proto, src, dst, port, label, cc, asn)| {
            let geo = country_by_code(cc).unwrap_or_else(unknown_geo_point);
            TrafficEvent {
                timestamp: now_iso.to_string(),
                action: (*act).to_string(),
                direction: (*dir).to_string(),
                interface: (*iface).to_string(),
                protocol: (*proto).to_string(),
                src_ip: (*src).to_string(),
                dst_ip: (*dst).to_string(),
                dst_port: (*port).to_string(),
                rule_label: (*label).to_string(),
                country_code: geo.code,
                country_name: geo.name,
                continent: geo.continent,
                lat: geo.lat,
                lon: geo.lon,
                asn: (*asn).to_string(),
            }
        })
        .collect()
}

pub fn aggregate_by_country(events: &[TrafficEvent]) -> Vec<CountryFlow> {
    struct Accum {
        flow: CountryFlow,
        port_counts: HashMap<String, usize>,
    }

    let mut map: HashMap<String, Accum> = HashMap::new();
    for ev in events {
        if ev.country_code == "LOCAL" || ev.country_code == "UNKNOWN" {
            continue;
        }
        let acc = map.entry(ev.country_code.clone()).or_insert_with(|| Accum {
            flow: CountryFlow {
                code: ev.country_code.clone(),
                name: ev.country_name.clone(),
                continent: ev.continent.clone(),
                lat: ev.lat,
                lon: ev.lon,
                pass_count: 0,
                block_count: 0,
                sample_ips: Vec::new(),
                sample_ports: Vec::new(),
                sample_asns: Vec::new(),
            },
            port_counts: HashMap::new(),
        });
        if ev.action == "pass" {
            acc.flow.pass_count += 1;
        } else {
            acc.flow.block_count += 1;
        }
        let ext_ip = if ev.direction == "out" {
            &ev.dst_ip
        } else {
            &ev.src_ip
        };
        if acc.flow.sample_ips.len() < 4 && !acc.flow.sample_ips.contains(ext_ip) {
            acc.flow.sample_ips.push(ext_ip.clone());
        }
        if !ev.asn.is_empty()
            && acc.flow.sample_asns.len() < 3
            && !acc.flow.sample_asns.contains(&ev.asn)
        {
            acc.flow.sample_asns.push(ev.asn.clone());
        }
        if !ev.dst_port.is_empty() {
            *acc.port_counts.entry(ev.dst_port.clone()).or_insert(0) += 1;
        }
    }

    let mut out: Vec<CountryFlow> = map
        .into_values()
        .map(|mut acc| {
            let mut ports: Vec<(String, usize)> = acc.port_counts.into_iter().collect();
            ports.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            acc.flow.sample_ports = ports.into_iter().take(5).map(|(p, _)| p).collect();
            acc.flow
        })
        .collect();
    out.sort_by(|a, b| {
        b.block_count
            .cmp(&a.block_count)
            .then_with(|| (b.block_count + b.pass_count).cmp(&(a.block_count + a.pass_count)))
            .then_with(|| a.code.cmp(&b.code))
    });
    out
}

pub fn count_unknown_events(events: &[TrafficEvent]) -> usize {
    events.iter().filter(|e| e.country_code == "UNKNOWN").count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn is_rfc5737(ip_str: &str) -> bool {
        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
            return false;
        };
        let o = ip.octets();
        (o[0] == 192 && o[1] == 0 && o[2] == 2)
            || (o[0] == 198 && o[1] == 51 && o[2] == 100)
            || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    }

    #[test]
    fn geoip_without_mmdb_returns_local_or_unknown_never_guesses() {
        let resolver = GeoIpResolver::from_reader_opt(None, None);
        assert!(!resolver.status().loaded);
        assert_eq!(resolver.lookup_ip("10.0.0.25").code, "LOCAL");
        assert_eq!(resolver.lookup_ip("192.168.1.1").code, "LOCAL");
        assert_eq!(resolver.lookup_ip("100.64.0.1").code, "LOCAL");
        assert_eq!(resolver.lookup_ip("127.0.0.1").code, "LOCAL");
        assert_eq!(resolver.lookup_ip("fe80::1").code, "LOCAL");
        assert_eq!(resolver.lookup_ip("fd00::1").code, "LOCAL");

        // Public IPs MUST honestly resolve to UNKNOWN when no MMDB is installed
        assert_eq!(resolver.lookup_ip("8.8.8.8").code, "UNKNOWN");
        assert_eq!(resolver.lookup_ip("1.1.1.1").code, "UNKNOWN");
        assert_eq!(resolver.lookup_ip("198.51.100.42").code, "UNKNOWN");
        assert_eq!(resolver.lookup_ip("not-an-ip").code, "UNKNOWN");
    }

    #[test]
    fn demo_traffic_uses_rfc5737_and_aggregates_cleanly() {
        let evs = generate_demo_traffic("2026-12-10T00:00:00Z");
        assert!(evs.len() >= 20);
        for ev in &evs {
            let ext = if ev.direction == "out" {
                &ev.dst_ip
            } else {
                &ev.src_ip
            };
            assert!(
                is_rfc5737(ext),
                "External demo IP {ext} must be RFC 5737 TEST-NET"
            );
        }
        let flows = aggregate_by_country(&evs);
        assert!(flows.iter().any(|f| f.code == "RU" && f.block_count >= 3));
        assert!(flows.iter().any(|f| f.code == "CN" && f.block_count >= 3));
        assert!(flows.iter().any(|f| f.code == "KP" && f.block_count >= 2));
        assert!(flows.iter().any(|f| f.code == "US" && f.pass_count >= 3));
        assert_eq!(count_unknown_events(&evs), 0);
    }
}
