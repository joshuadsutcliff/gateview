use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoPoint {
    pub code: String,
    pub name: String,
    pub continent: String,
    pub lat: f64,
    pub lon: f64,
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
}

pub const COUNTRIES: &[(&str, &str, &str, f64, f64)] = &[
    ("US", "United States", "North America", 39.8, -98.5),
    ("CA", "Canada", "North America", 56.1, -106.3),
    ("MX", "Mexico", "North America", 23.6, -102.5),
    ("BR", "Brazil", "South America", -14.2, -51.9),
    ("AR", "Argentina", "South America", -38.4, -63.6),
    ("GB", "United Kingdom", "Europe", 55.3, -3.4),
    ("DE", "Germany", "Europe", 51.1, 10.4),
    ("FR", "France", "Europe", 46.2, 2.2),
    ("NL", "Netherlands", "Europe", 52.1, 5.3),
    ("SE", "Sweden", "Europe", 60.1, 18.6),
    ("PL", "Poland", "Europe", 51.9, 19.1),
    ("UA", "Ukraine", "Europe", 48.3, 31.1),
    ("RU", "Russia", "Europe", 61.5, 105.3),
    ("TR", "Turkey", "Europe", 38.9, 35.2),
    ("CN", "China", "Asia", 35.8, 104.1),
    ("JP", "Japan", "Asia", 36.2, 138.2),
    ("KR", "South Korea", "Asia", 35.9, 127.7),
    ("IN", "India", "Asia", 20.6, 78.9),
    ("SG", "Singapore", "Asia", 1.35, 103.8),
    ("VN", "Vietnam", "Asia", 14.0, 108.3),
    ("IR", "Iran", "Asia", 32.4, 53.7),
    ("KP", "North Korea", "Asia", 40.3, 127.5),
    ("AE", "UAE", "Asia", 23.4, 53.8),
    ("AU", "Australia", "Oceania", -25.2, 133.7),
    ("NZ", "New Zealand", "Oceania", -40.9, 174.9),
    ("ZA", "South Africa", "Africa", -30.5, 22.9),
    ("NG", "Nigeria", "Africa", 9.1, 8.7),
    ("EG", "Egypt", "Africa", 26.8, 30.8),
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

pub fn lookup_ip(ip_str: &str) -> GeoPoint {
    let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() else {
        return GeoPoint {
            code: "LOCAL".into(),
            name: "Local / IPv6".into(),
            continent: "Local".into(),
            lat: 39.7,
            lon: -104.9,
        };
    };
    let o = ip.octets();
    if ip.is_private() || ip.is_loopback() || ip.is_link_local() || o[0] == 100 && (o[1] >= 64 && o[1] <= 127) {
        return GeoPoint {
            code: "LOCAL".into(),
            name: "Private / LAN".into(),
            continent: "Local".into(),
            lat: 39.7,
            lon: -104.9,
        };
    }

    // Well-known public ranges + regional RIR first-octet mapping (offline-first).
    // More specific prefixes precede broader regional ranges so every arm is reachable.
    let code = match (o[0], o[1]) {
        (24, _) | (70, _) => "CA",
        (1, 1) | (8, 8) | (8, 4) | (9, 9) | (3, _) | (13, _) | (23, _) | (34, _) | (35, _) | (44, _) | (52, _) | (54, _) | (64..=76, _) | (96..=99, _) | (104, _) | (142, _) | (172, _) | (198, _) | (208, _) => "US",
        (187, _) | (189, _) => "MX",
        (177, _) | (179, _) | (186, _) | (200, _) | (201, _) => "BR",
        (181, _) | (190, _) => "AR",
        (2, _) | (51, _) | (80..=82, _) | (86, _) => "GB",
        (5, _) | (46, _) | (78, _) | (84, _) | (85, _) | (87, _) | (88, _) | (138, _) | (176, _) => "DE",
        (37, _) | (79, _) | (89, _) | (90, _) | (92, _) => "FR",
        (31, _) | (45, 80..=99) | (77, _) | (94, _) | (145, _) | (185, _) => "NL",
        (83, _) | (91, _) | (193, _) => "PL",
        (95, _) | (178, _) | (188, _) | (194, _) | (195, _) | (212, _) | (213, _) => "RU",
        (112, _) | (175, 45) => "KP",
        (121, _) | (211, _) => "KR",
        (103, 0..=99) | (117, _) | (157, _) => "IN",
        (103, 100..=199) | (165, _) => "SG",
        (113, _) | (171, _) => "VN",
        (1, 120..=160) | (101, 160..=199) | (203, _) => "AU",
        (1, 0..=99) | (14, _) | (27, _) | (36, _) | (39, _) | (42, _) | (49, _) | (58..=61, _) | (101, _) | (106, _) | (110..=125, _) | (180, _) | (182, _) | (183, _) | (218..=223, _) => "CN",
        (126, _) | (133, _) | (150, _) | (153, _) | (210, _) => "JP",
        (41, _) | (102, _) | (105, _) | (154, _) | (196, _) | (197, _) => "ZA",
        _ => COUNTRIES[(o[0] as usize + o[1] as usize) % COUNTRIES.len()].0,
    };

    country_by_code(code).unwrap_or_else(|| country_by_code("US").unwrap())
}

pub fn generate_demo_traffic(now_iso: &str) -> Vec<TrafficEvent> {
    let samples: &[(&str, &str, &str, &str, &str, &str, &str, &str)] = &[
        ("block", "in", "wan", "tcp", "185.220.101.42", "198.51.100.10", "22", "Default deny (SSH scan)"),
        ("block", "in", "wan", "tcp", "95.161.221.14", "198.51.100.10", "3389", "Default deny (RDP probe)"),
        ("block", "in", "wan", "tcp", "218.92.0.107", "198.51.100.10", "22", "Default deny (SSH brute)"),
        ("block", "in", "wan", "tcp", "118.25.6.39", "198.51.100.10", "445", "Default deny (SMB scan)"),
        ("block", "in", "wan", "tcp", "175.45.176.8", "198.51.100.10", "23", "Default deny (Telnet probe)"),
        ("block", "in", "wan", "tcp", "177.54.148.21", "198.51.100.10", "8080", "Default deny (HTTP proxy scan)"),
        ("block", "in", "wan", "tcp", "113.161.72.90", "198.51.100.10", "22", "Default deny (SSH scan)"),
        ("block", "in", "wan", "tcp", "194.26.135.88", "198.51.100.10", "5900", "Default deny (VNC probe)"),
        ("block", "in", "wan", "tcp", "41.79.22.15", "198.51.100.10", "443", "Default deny (TLS probe)"),
        ("pass", "in", "wan", "tcp", "34.120.54.10", "10.0.20.10", "443", "WAN: allow HTTPS to ReverseProxy (NAT)"),
        ("pass", "in", "wan", "udp", "52.94.236.248", "10.0.0.1", "51820", "WAN: allow WireGuard handshakes"),
        ("pass", "in", "wan", "tcp", "82.132.248.19", "10.0.30.21", "32400", "WAN: allow Plex remote stream"),
        ("pass", "out", "lan", "tcp", "10.0.0.25", "142.250.190.78", "443", "LAN: default allow LAN to any"),
        ("pass", "out", "lan", "tcp", "10.0.0.15", "138.201.81.199", "443", "LAN: default allow LAN to any"),
        ("pass", "out", "opt2", "tcp", "10.0.20.22", "133.242.18.44", "443", "SERVERS: allow outbound internet"),
        ("pass", "out", "opt2", "tcp", "10.0.20.10", "203.0.113.45", "443", "SERVERS: allow outbound internet"),
        ("pass", "out", "opt3", "tcp", "10.0.30.21", "165.22.54.12", "443", "MEDIA: allow metadata scraper HTTPS"),
        ("pass", "in", "wan", "tcp", "24.114.88.20", "10.0.20.236", "25565", "WAN: allow game server inbound"),
        ("block", "in", "wan", "tcp", "46.161.27.99", "198.51.100.10", "22", "Default deny (SSH scan)"),
        ("block", "in", "wan", "tcp", "103.42.90.11", "198.51.100.10", "80", "Default deny (HTTP scan)"),
    ];

    samples
        .iter()
        .map(|(act, dir, iface, proto, src, dst, port, label)| {
            let public_ip = if *dir == "out" { dst } else { src };
            let geo = lookup_ip(public_ip);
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
            }
        })
        .collect()
}

pub fn aggregate_by_country(events: &[TrafficEvent]) -> Vec<CountryFlow> {
    use std::collections::HashMap;
    let mut map: HashMap<String, CountryFlow> = HashMap::new();
    for ev in events {
        if ev.country_code == "LOCAL" {
            continue;
        }
        let entry = map.entry(ev.country_code.clone()).or_insert_with(|| CountryFlow {
            code: ev.country_code.clone(),
            name: ev.country_name.clone(),
            continent: ev.continent.clone(),
            lat: ev.lat,
            lon: ev.lon,
            pass_count: 0,
            block_count: 0,
            sample_ips: Vec::new(),
            sample_ports: Vec::new(),
        });
        if ev.action == "pass" {
            entry.pass_count += 1;
        } else {
            entry.block_count += 1;
        }
        let ext_ip = if ev.direction == "out" { &ev.dst_ip } else { &ev.src_ip };
        if entry.sample_ips.len() < 4 && !entry.sample_ips.contains(ext_ip) {
            entry.sample_ips.push(ext_ip.clone());
        }
        if !ev.dst_port.is_empty() && entry.sample_ports.len() < 5 && !entry.sample_ports.contains(&ev.dst_port) {
            entry.sample_ports.push(ev.dst_port.clone());
        }
    }
    let mut out: Vec<CountryFlow> = map.into_values().collect();
    out.sort_by(|a, b| (b.block_count + b.pass_count).cmp(&(a.block_count + a.pass_count)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geoip_resolves_private_and_public_ips() {
        assert_eq!(lookup_ip("10.0.0.25").code, "LOCAL");
        assert_eq!(lookup_ip("192.168.1.1").code, "LOCAL");
        assert_eq!(lookup_ip("8.8.8.8").code, "US");
        assert_eq!(lookup_ip("218.92.0.107").code, "CN");
        assert_eq!(lookup_ip("95.161.221.14").code, "RU");
        assert_eq!(lookup_ip("175.45.176.8").code, "KP");
    }

    #[test]
    fn demo_traffic_aggregates_countries() {
        let evs = generate_demo_traffic("2026-12-05T00:00:00Z");
        assert!(evs.len() >= 15);
        let flows = aggregate_by_country(&evs);
        assert!(flows.iter().any(|f| f.code == "RU" && f.block_count > 0));
        assert!(flows.iter().any(|f| f.code == "CN" && f.block_count > 0));
        assert!(flows.iter().any(|f| f.code == "US" && f.pass_count > 0));
    }
}
