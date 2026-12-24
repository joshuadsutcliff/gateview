//! Gateview pf-core: Multi-vendor firewall config parser, evaluator, and auditor.

pub mod activity;
pub mod assertions;
pub mod audit;
pub mod compliance;
pub mod consolidate;
pub mod diff;
pub mod eval;
pub mod exposure;
pub mod hosts;
pub mod matrix;
pub mod model;
pub mod parse_api;
pub mod parse_config;
pub mod parse_edgeos;
pub mod parse_linux;
pub mod parse_mikrotik;
pub mod parse_tailscale;
pub mod parse_unifi;
pub mod parse_xml;
pub mod push_plan;
pub mod resolve;
pub mod sanitize_xml;
pub mod write_xml;

pub use parse_config::parse_firewall_config;
pub use sanitize_xml::{
    SanitizeXmlError, sanitize_config_xml_for_gitops, try_sanitize_config_xml_for_gitops,
};

#[cfg(test)]
mod tests {
    use super::*;
    use model::*;
    use std::collections::HashMap;

    fn sample_complex() -> FirewallSnapshot {
        let xml = include_str!("../../../fixtures/homelab-complex-test.xml");
        parse_xml::parse_config_xml(xml, "complex", "2026-12-05T00:00:00Z").unwrap()
    }

    #[test]
    fn t01_parses_opnsense_fixture_and_detects_shadowed_rule() {
        let xml = include_str!("../../../fixtures/opnsense-sample.xml");
        let snap = parse_xml::parse_config_xml(xml, "fixture", "2026-12-05T00:00:00Z").unwrap();
        assert_eq!(snap.platform, Platform::OpnSense);
        assert_eq!(snap.hostname, "gateview-lab");
        assert_eq!(snap.interfaces.len(), 4);
        assert_eq!(snap.aliases.len(), 3);
        let report = audit::audit_snapshot(&snap);
        assert!(report.findings.iter().any(|f| f.code == "SHADOWED_RULE"));
    }

    #[test]
    fn t02_parses_pfsense_fixture() {
        let xml = include_str!("../../../fixtures/pfsense-sample.xml");
        let snap = parse_xml::parse_config_xml(xml, "fixture", "2026-12-05T00:00:00Z").unwrap();
        assert_eq!(snap.platform, Platform::PfSense);
        assert!(snap.aliases.contains_key("AdminHosts"));
        let sim = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "lan".into(),
                src_ip: "192.168.1.10".into(),
                dst_ip: "1.1.1.1".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim.decision, RuleAction::Pass);
    }

    #[test]
    fn t03_floating_quick_block_shadows_interface_pass_in_audit() {
        let snap = sample_complex();
        let report = audit::audit_snapshot(&snap);
        let mqtt_shadow = report
            .findings
            .iter()
            .find(|f| f.code == "SHADOWED_RULE" && f.rule_id == "i1000001-0000-0000-0000-000000000001");
        assert!(
            mqtt_shadow.is_some(),
            "Floating RFC1918 block must flag IOT MQTT pass rule as shadowed; got: {:?}",
            report.findings
        );
        assert_eq!(mqtt_shadow.unwrap().severity, Severity::High);
    }

    #[test]
    fn t04_matrix_respects_floating_quick_block_on_iot_to_servers() {
        let snap = sample_complex();
        let mat = matrix::build_zone_matrix(&snap);
        let cell = mat
            .cells
            .iter()
            .find(|c| c.src_zone == "opt4" && c.dst_zone == "opt2")
            .unwrap();
        assert_eq!(
            cell.status,
            MatrixStatus::Blocked,
            "IOT -> SERVERS must be Blocked by Floating RFC1918 quick rule, got {:?}",
            cell
        );
        assert_eq!(cell.pass_rules, 0);
    }

    #[test]
    fn t05_matrix_allows_dns_before_floating_block_on_iot_to_mgmt() {
        let snap = sample_complex();
        let mat = matrix::build_zone_matrix(&snap);
        let cell = mat
            .cells
            .iter()
            .find(|c| c.src_zone == "opt4" && c.dst_zone == "opt1")
            .unwrap();
        assert_eq!(cell.status, MatrixStatus::AllowPartial);
        assert!(cell.ports.iter().any(|p| p.contains("53")));
        assert!(!cell.ports.iter().any(|p| p.contains("443")));
    }

    #[test]
    fn t06_matrix_allows_iot_to_public_internet_443() {
        let snap = sample_complex();
        let mat = matrix::build_zone_matrix(&snap);
        let cell = mat
            .cells
            .iter()
            .find(|c| c.src_zone == "opt4" && c.dst_zone == "any")
            .unwrap();
        assert_eq!(cell.status, MatrixStatus::AllowPartial);
        assert!(cell.ports.iter().any(|p| p.contains("443")));
    }

    #[test]
    fn t07_cidr_subset_shadowing_detected() {
        let snap = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "test".into(),
            hostname: "fw".into(),
            captured_at: "2026-12-05".into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            active_states: None,
            state_limit: None,
            hosts: vec![],
            rules: vec![
                FilterRule {
                    id: "r1".into(), order: 1, enabled: true, floating: false, automatic: false,
                    quick: true, action: RuleAction::Block, interface: "lan".into(),
                    direction: Direction::In, ip_family: IpFamily::Inet, protocol: "any".into(),
                    src: "10.0.0.0/8".into(), src_not: false, src_port: None,
                    dst: "192.168.0.0/16".into(), dst_not: false, dst_port: None,
                    gateway: None, log: false, description: "Block 10/8 to 192.168/16".into(), stats: None,
                },
                FilterRule {
                    id: "r2".into(), order: 2, enabled: true, floating: false, automatic: false,
                    quick: true, action: RuleAction::Pass, interface: "lan".into(),
                    direction: Direction::In, ip_family: IpFamily::Inet, protocol: "tcp".into(),
                    src: "10.20.30.40".into(), src_not: false, src_port: None,
                    dst: "192.168.10.5".into(), dst_not: false, dst_port: Some("443".into()),
                    gateway: None, log: false, description: "Narrow host pass".into(), stats: None,
                },
            ],
        };
        let rep = audit::audit_snapshot(&snap);
        assert!(rep.findings.iter().any(|f| f.code == "SHADOWED_RULE" && f.rule_id == "r2"));
    }

    #[test]
    fn t08_port_range_subset_shadowing_detected() {
        let snap = sample_complex();
        assert!(resolve::ports_subset_of(Some("8040"), Some("8000:8080"), &snap));
        assert!(!resolve::ports_subset_of(Some("8090"), Some("8000:8080"), &snap));
        assert!(resolve::ports_subset_of(Some("443"), Some("WebPorts"), &snap));
    }

    #[test]
    fn t09_nested_alias_resolution_and_cycle_guard() {
        let mut snap = sample_complex();
        assert!(resolve::ip_matches_spec("10.0.10.2".parse().unwrap(), "AllInfraHosts", false, &snap));
        assert!(resolve::ip_matches_spec("10.0.30.21".parse().unwrap(), "AllInfraHosts", false, &snap));
        // Insert circular alias
        snap.aliases.insert("CycleA".into(), Alias { name: "CycleA".into(), alias_type: "host".into(), values: vec!["CycleB".into()], description: "".into(), enabled: true });
        snap.aliases.insert("CycleB".into(), Alias { name: "CycleB".into(), alias_type: "host".into(), values: vec!["CycleA".into()], description: "".into(), enabled: true });
        assert!(!resolve::ip_matches_spec("1.2.3.4".parse().unwrap(), "CycleA", false, &snap));
    }

    #[test]
    fn t10_nat_port_forward_rewrite_during_simulation() {
        let mut snap = sample_complex();
        // Give WAN an IP so wanip resolves
        snap.interfaces[0].ip_address = Some("203.0.113.10".into());
        snap.interfaces[0].cidr = Some("203.0.113.10/24".into());
        let sim = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "wan".into(),
                src_ip: "8.8.8.8".into(),
                dst_ip: "203.0.113.10".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                src_port: Some(50000),
            },
        )
        .unwrap();
        assert_eq!(sim.decision, RuleAction::Pass);
        assert_eq!(sim.nat_match.unwrap().rewritten_dst, "10.0.20.10");
    }

    #[test]
    fn t11_unresolved_external_alias_emits_audit_and_trace_warning() {
        let snap = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "test".into(),
            hostname: "fw".into(),
            captured_at: "2026-12-05".into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            active_states: None,
            state_limit: None,
            hosts: vec![],
            rules: vec![FilterRule {
                id: "geo1".into(), order: 1, enabled: true, floating: false, automatic: false,
                quick: true, action: RuleAction::Block, interface: "wan".into(),
                direction: Direction::In, ip_family: IpFamily::Inet, protocol: "tcp".into(),
                src: "GeoIP_BlockedCountries".into(), src_not: false, src_port: None,
                dst: "any".into(), dst_not: false, dst_port: Some("443".into()),
                gateway: None, log: false, description: "GeoIP block".into(), stats: None,
            }],
        };
        let rep = audit::audit_snapshot(&snap);
        assert!(rep.findings.iter().any(|f| f.code == "UNRESOLVED_ALIAS"));
        let sim = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "wan".into(),
                src_ip: "1.2.3.4".into(),
                dst_ip: "198.51.100.10".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                src_port: None,
            },
        )
        .unwrap();
        assert!(sim.trace[0].reason.contains("unresolved external/GeoIP alias"));
    }

    #[test]
    fn t12_wan_allow_any_flagged_critical() {
        let snap = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "test".into(),
            hostname: "fw".into(),
            captured_at: "2026-12-05".into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            active_states: None,
            state_limit: None,
            hosts: vec![],
            rules: vec![FilterRule {
                id: "w1".into(), order: 1, enabled: true, floating: false, automatic: false,
                quick: true, action: RuleAction::Pass, interface: "wan".into(),
                direction: Direction::In, ip_family: IpFamily::Inet, protocol: "any".into(),
                src: "any".into(), src_not: false, src_port: None,
                dst: "any".into(), dst_not: false, dst_port: None,
                gateway: None, log: false, description: "Oops".into(), stats: None,
            }],
        };
        let rep = audit::audit_snapshot(&snap);
        assert!(rep.findings.iter().any(|f| f.code == "WAN_ALLOW_ANY" && f.severity == Severity::Critical));
    }

    #[test]
    fn t13_zero_hit_live_rule_flagged() {
        let snap = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "test".into(),
            hostname: "fw".into(),
            captured_at: "2026-12-05".into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            active_states: None,
            state_limit: None,
            hosts: vec![],
            rules: vec![FilterRule {
                id: "z1".into(), order: 1, enabled: true, floating: false, automatic: false,
                quick: true, action: RuleAction::Pass, interface: "lan".into(),
                direction: Direction::In, ip_family: IpFamily::Inet, protocol: "tcp".into(),
                src: "10.0.0.5".into(), src_not: false, src_port: None,
                dst: "10.0.0.6".into(), dst_not: false, dst_port: Some("8080".into()),
                gateway: None, log: false, description: "Dead rule".into(),
                stats: Some(RuleStats { evaluations: 500, packets: 0, bytes: 0, states: 0 }),
            }],
        };
        let rep = audit::audit_snapshot(&snap);
        assert!(rep.findings.iter().any(|f| f.code == "ZERO_HIT_RULE"));
    }

    #[test]
    fn t14_parses_opnsense_26_api_json_with_stats_and_auto_rules() {
        let rules_json = serde_json::json!({
            "rows": [
                {"uuid": "02f4bab031b57d1e30553ce08e0ec131", "enabled": "1", "prio_group": "", "action": "block", "quick": "", "interface": "", "direction": "in", "ipprotocol": "inet", "protocol": "any", "source_net": "any", "destination_net": "any", "description": "Default deny"},
                {"uuid": "14c59bec-d449-4e93-a089-a3de39db026e", "enabled": "1", "prio_group": "400000", "action": "pass", "quick": "1", "interface": "wan", "direction": "in", "ipprotocol": "inet", "protocol": "any", "source_net": "wan", "destination_net": "wan", "description": "Allow WAN mgmt"}
            ]
        });
        let aliases_json = serde_json::json!({"rows": [{"name": "Web", "type": "port", "content": "80\n443", "enabled": "1", "description": "Web"}]});
        let stats_json = serde_json::json!({"stats": {"14c59becd4494e93a089a3de39db026e": {"evaluations": 42, "packets": 19, "bytes": 4096, "states": 2}}});
        let ifaces_json = serde_json::json!([{"identifier": "wan", "device": "em1", "description": "WAN", "addr4": "198.51.100.10/24", "status": "up", "enabled": true}]);
        let states_json = serde_json::json!({"current": "34", "limit": "200500"});

        let snap = parse_api::parse_opnsense_api("198.51.100.10", "2026-12-05", &rules_json, &aliases_json, Some(&stats_json), Some(&ifaces_json), Some(&states_json));
        assert_eq!(snap.rules.len(), 2);
        assert!(snap.rules[0].automatic);
        assert!(!snap.rules[1].automatic);
        assert_eq!(snap.rules[1].stats.as_ref().unwrap().packets, 19);
        assert_eq!(snap.active_states, Some(34));
    }

    #[test]
    fn t15_snapshot_diff_detects_added_removed_modified() {
        let old = sample_complex();
        let mut new = old.clone();
        new.rules.remove(0);
        new.rules[0].action = RuleAction::Pass;
        new.rules.push(FilterRule {
            id: "brand-new".into(), order: 99, enabled: true, floating: false, automatic: false,
            quick: true, action: RuleAction::Pass, interface: "lan".into(),
            direction: Direction::In, ip_family: IpFamily::Inet, protocol: "tcp".into(),
            src: "lan".into(), src_not: false, src_port: None,
            dst: "any".into(), dst_not: false, dst_port: Some("9000".into()),
            gateway: None, log: false, description: "New rule".into(), stats: None,
        });
        let d = diff::diff_snapshots(&old, &new);
        assert_eq!(d.removed_rules.len(), 1);
        assert_eq!(d.added_rules.len(), 1);
        assert_eq!(d.modified_rules.len(), 1);
    }

    #[test]
    fn t16_implicit_default_deny_when_no_rule_matches() {
        let snap = sample_complex();
        let sim = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "wan".into(),
                src_ip: "1.2.3.4".into(),
                dst_ip: "10.0.10.7".into(),
                protocol: "tcp".into(),
                dst_port: Some(22),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim.decision, RuleAction::Block);
        assert!(sim.implicit_default);
    }

    #[test]
    fn t17_cyber_insurance_flags_wan_rdp_and_unlogged_blocks() {
        let mut snap = sample_complex();
        snap.rules.push(FilterRule {
            id: "wan-rdp".into(), order: 99, enabled: true, floating: false, automatic: false,
            quick: true, action: RuleAction::Pass, interface: "wan".into(),
            direction: Direction::In, ip_family: IpFamily::Inet, protocol: "tcp".into(),
            src: "any".into(), src_not: false, src_port: None,
            dst: "10.0.20.236".into(), dst_not: false, dst_port: Some("3389".into()),
            gateway: None, log: false, description: "Exposed RDP".into(), stats: None,
        });
        let rep = audit::audit_snapshot_with_profile(&snap, &ComplianceProfile::CyberInsurance, &[], "2026-12-05");
        assert!(rep.findings.iter().any(|f| f.code == "CI_WAN_HIGH_RISK_PORT" && f.severity == Severity::Critical));
        assert!(rep.findings.iter().any(|f| f.code == "CI_BLOCK_NO_LOG"));
    }

    #[test]
    fn t18_cis_flags_unlogged_blocks() {
        let snap = sample_complex();
        let rep = audit::audit_snapshot_with_profile(&snap, &ComplianceProfile::Cis, &[], "2026-12-05");
        assert!(rep.findings.iter().any(|f| f.code == "CIS_BLOCK_NO_LOG"));
    }

    #[test]
    fn t19_pci_dss_flags_unrestricted_egress_and_wan_logging() {
        let snap = sample_complex();
        let rep = audit::audit_snapshot_with_profile(&snap, &ComplianceProfile::PciDss, &[], "2026-12-05");
        assert!(rep.findings.iter().any(|f| f.code == "PCI_UNRESTRICTED_EGRESS"));
        assert!(rep.findings.iter().any(|f| f.code == "PCI_WAN_NO_LOG"));
    }

    #[test]
    fn t20_risk_acceptance_active_vs_expired() {
        let snap = sample_complex();
        let base = audit::audit_snapshot_with_profile(&snap, &ComplianceProfile::Standard, &[], "2026-12-05");
        let active_acc = vec![RiskAcceptance {
            id: 1,
            hostname: "sigma-core-fw".into(),
            rule_id: "l1000001-0000-0000-0000-000000000005".into(),
            finding_code: "SHADOWED_RULE".into(),
            reason: "Planned cleanup Q1".into(),
            accepted_by: "josh".into(),
            expires_at: Some("2027-03-01".into()),
            created_at: "2026-12-05".into(),
        }];
        let with_active = audit::audit_snapshot_with_profile(&snap, &ComplianceProfile::Standard, &active_acc, "2026-12-05");
        assert_eq!(with_active.accepted_count, 1);
        assert!(with_active.score > base.score);

        let expired_acc = vec![RiskAcceptance {
            expires_at: Some("2026-11-01".into()),
            ..active_acc[0].clone()
        }];
        let with_expired = audit::audit_snapshot_with_profile(&snap, &ComplianceProfile::Standard, &expired_acc, "2026-12-05");
        assert_eq!(with_expired.accepted_count, 0);
        assert_eq!(with_expired.score, base.score);
    }

    #[test]
    fn t21_assertions_evaluate_pass_fail_skipped_and_zone_name_resolution() {
        use assertions::*;
        let snap = sample_complex();
        let suite = vec![
            PolicyAssertion {
                id: "a1".into(),
                name: "IoT to Servers blocked by floating RFC1918".into(),
                src_zone: "IOT".into(), // interface name instead of id "opt4"
                src_ip: "10.0.40.50".into(),
                dst_ip: "10.0.20.10".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                expected_action: ExpectedAction::Block,
                enabled: true,
                notes: "".into(),
            },
            PolicyAssertion {
                id: "a2".into(),
                name: "IoT DNS to MGMT passes".into(),
                src_zone: "opt4".into(),
                src_ip: "10.0.40.50".into(),
                dst_ip: "10.0.10.2".into(),
                protocol: "udp".into(),
                dst_port: Some(53),
                expected_action: ExpectedAction::Pass,
                enabled: true,
                notes: "".into(),
            },
            PolicyAssertion {
                id: "a3".into(),
                name: "Disabled assertion is skipped".into(),
                src_zone: "opt4".into(),
                src_ip: "10.0.40.50".into(),
                dst_ip: "10.0.20.10".into(),
                protocol: "tcp".into(),
                dst_port: Some(22),
                expected_action: ExpectedAction::Pass,
                enabled: false,
                notes: "paused".into(),
            },
            PolicyAssertion {
                id: "a4".into(),
                name: "Typoed zone must fail rather than falsely passing Block".into(),
                src_zone: "IOT-TYPO".into(),
                src_ip: "10.0.40.50".into(),
                dst_ip: "10.0.20.10".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                expected_action: ExpectedAction::Block,
                enabled: true,
                notes: "".into(),
            },
        ];

        let report = evaluate_assertions(&snap, &suite);
        assert_eq!(report.total, 4);
        assert_eq!(report.passed, 2);
        assert_eq!(report.failed, 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(report.results[0].status, AssertionStatus::Pass);
        assert_eq!(report.results[1].status, AssertionStatus::Pass);
        assert_eq!(report.results[2].status, AssertionStatus::Skipped);
        assert_eq!(report.results[3].status, AssertionStatus::Fail);
        assert!(
            report.results[3]
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Unknown source zone")
        );
    }

    #[test]
    fn t22_assertions_protocol_any_probes_concrete_protocols() {
        use assertions::*;
        let snap = sample_complex();
        // IoT -> 10.0.10.2 port 53 allows tcp/udp DNS, so protocol="any" with dst_port=53 passes for Pass
        let pass_any = PolicyAssertion {
            id: "any-dns".into(),
            name: "IoT DNS any proto passes".into(),
            src_zone: "opt4".into(),
            src_ip: "10.0.40.50".into(),
            dst_ip: "10.0.10.2".into(),
            protocol: "any".into(),
            dst_port: Some(53),
            expected_action: ExpectedAction::Pass,
            enabled: true,
            notes: "".into(),
        };
        // IoT -> 10.0.20.10 any proto without port must be blocked across tcp, udp, icmp
        let block_any = PolicyAssertion {
            id: "any-block".into(),
            name: "IoT to Servers blocked across all protocols".into(),
            src_zone: "opt4".into(),
            src_ip: "10.0.40.50".into(),
            dst_ip: "10.0.20.10".into(),
            protocol: "any".into(),
            dst_port: None,
            expected_action: ExpectedAction::Block,
            enabled: true,
            notes: "".into(),
        };
        // IoT -> 1.1.1.1 port 443 passes TCP 443, but UDP 443 is blocked -> protocol="any" expecting Pass must FAIL on udp
        let partial_any = PolicyAssertion {
            id: "any-partial".into(),
            name: "IoT to internet 443 any fails on UDP".into(),
            src_zone: "opt4".into(),
            src_ip: "10.0.40.50".into(),
            dst_ip: "1.1.1.1".into(),
            protocol: "any".into(),
            dst_port: Some(443),
            expected_action: ExpectedAction::Pass,
            enabled: true,
            notes: "".into(),
        };

        let rep = evaluate_assertions(&snap, &[pass_any, block_any, partial_any]);
        assert_eq!(rep.results[0].status, AssertionStatus::Pass);
        assert_eq!(rep.results[1].status, AssertionStatus::Pass);
        assert_eq!(rep.results[2].status, AssertionStatus::Fail);
        assert!(rep.results[2].trace_summary.contains("udp"));
    }

    #[test]
    fn t23_assertions_json_import_export_and_strict_validation() {
        use assertions::*;
        let initial = vec![PolicyAssertion {
            id: "asrt-1".into(),
            name: "Block IoT lateral".into(),
            src_zone: "opt4".into(),
            src_ip: "10.0.40.10".into(),
            dst_ip: "10.0.20.10".into(),
            protocol: "tcp".into(),
            dst_port: Some(443),
            expected_action: ExpectedAction::Block,
            enabled: true,
            notes: "Segmentation policy".into(),
        }];

        let exported = export_assertions_json(&initial).unwrap();
        assert!(exported.contains(ASSERTIONS_SCHEMA_V1));
        let roundtrip = import_assertions_json(&exported).unwrap();
        assert_eq!(roundtrip, initial);

        // Reject malformed inputs cleanly
        assert!(import_assertions_json("not json").is_err());
        assert!(import_assertions_json(r#"{"schema":"wrong.v1","assertions":[]}"#).is_err());
        assert!(import_assertions_json("[]").is_err());
        // Unknown field rejected
        assert!(import_assertions_json(r#"[{"name":"x","src_zone":"lan","src_ip":"10.0.0.1","dst_ip":"1.1.1.1","protocol":"tcp","expected_action":"pass","extra":1}]"#).is_err());
        // Port on ICMP rejected
        assert!(import_assertions_json(r#"[{"name":"x","src_zone":"lan","src_ip":"10.0.0.1","dst_ip":"1.1.1.1","protocol":"icmp","dst_port":80,"expected_action":"pass"}]"#).is_err());
        // Port 0 rejected
        assert!(import_assertions_json(r#"[{"name":"x","src_zone":"lan","src_ip":"10.0.0.1","dst_ip":"1.1.1.1","protocol":"tcp","dst_port":0,"expected_action":"pass"}]"#).is_err());
        // Mixed IPv4/IPv6 family rejected
        assert!(import_assertions_json(r#"[{"name":"x","src_zone":"lan","src_ip":"10.0.0.1","dst_ip":"2001:db8::1","protocol":"tcp","dst_port":443,"expected_action":"pass"}]"#).is_err());
        // Duplicate ID rejected
        assert!(import_assertions_json(r#"[{"id":"dup","name":"a","src_zone":"lan","src_ip":"10.0.0.1","dst_ip":"1.1.1.1","protocol":"tcp","expected_action":"pass"},{"id":"dup","name":"b","src_zone":"lan","src_ip":"10.0.0.2","dst_ip":"1.1.1.1","protocol":"tcp","expected_action":"block"}]"#).is_err());
        // URL-reserved / unsafe IDs rejected
        assert!(import_assertions_json(r#"[{"id":"bad/id","name":"a","src_zone":"lan","src_ip":"10.0.0.1","dst_ip":"1.1.1.1","protocol":"tcp","expected_action":"pass"}]"#).is_err());
        assert!(import_assertions_json(r#"[{"id":"..","name":"a","src_zone":"lan","src_ip":"10.0.0.1","dst_ip":"1.1.1.1","protocol":"tcp","expected_action":"pass"}]"#).is_err());
    }

    #[test]
    fn t24_match_rule_is_non_terminal_and_explain_rule_detects_shadowing() {
        let mut snap = sample_complex();
        // Prepend a non-terminal Match rule on opt4
        snap.rules.insert(
            0,
            FilterRule {
                id: "match-tag".into(),
                order: 0,
                enabled: true,
                floating: true,
                automatic: false,
                quick: true,
                action: RuleAction::Match,
                interface: "opt4".into(),
                direction: Direction::In,
                ip_family: IpFamily::Inet,
                protocol: "any".into(),
                src: "any".into(),
                src_not: false,
                src_port: None,
                dst: "any".into(),
                dst_not: false,
                dst_port: None,
                gateway: None,
                log: false,
                description: "QoS match".into(),
                stats: None,
            },
        );
        let sim = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "opt4".into(),
                src_ip: "10.0.40.50".into(),
                dst_ip: "10.0.10.2".into(),
                protocol: "udp".into(),
                dst_port: Some(53),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim.decision, RuleAction::Pass);
        assert!(sim.trace[0].matched);
        assert!(sim.trace[0].reason.contains("non-terminal"));

        // Non-terminal quick Match rule must NOT shadow subsequent rules in audit or explain_rule
        let match_audit = audit::audit_snapshot(&snap);
        assert!(
            !match_audit
                .findings
                .iter()
                .any(|f| f.shadowed_by.as_deref() == Some("match-tag")),
            "Match rule must not shadow subsequent rules"
        );
        let match_exp = audit::explain_rule(
            &snap,
            Some("match-tag"),
            None,
            &ComplianceProfile::Standard,
            &[],
            "2026-12-05",
        )
        .unwrap();
        assert!(match_exp.shadows_rules.is_empty());

        // Explain shadowed MQTT rule on complex fixture
        let clean = sample_complex();
        let exp = audit::explain_rule(
            &clean,
            Some("i1000001-0000-0000-0000-000000000001"),
            None,
            &ComplianceProfile::Standard,
            &[],
            "2026-12-05",
        )
        .unwrap();
        assert!(exp.is_shadowed);
        assert!(exp.shadowed_by.is_some());
        assert!(exp.findings.iter().any(|f| f.code == "SHADOWED_RULE"));
    }

    #[test]
    fn t25_xml_extracts_dhcp_staticmaps_and_unbound_host_overrides() {
        let xml = r#"<?xml version="1.0"?>
<opnsense>
  <system>
    <hostname>edge-fw</hostname>
    <domain>corp.local</domain>
  </system>
  <interfaces>
    <lan><if>em0</if><descr>LAN</descr><enable>1</enable><ipaddr>10.0.10.1</ipaddr><subnet>24</subnet></lan>
  </interfaces>
  <dhcpd>
    <lan>
      <staticmap>
        <mac>aa:bb:cc:dd:ee:01</mac>
        <ipaddr>10.0.10.20</ipaddr>
        <hostname>nas01</hostname>
        <descr>Primary NAS</descr>
      </staticmap>
      <staticmap>
        <mac>aa:bb:cc:dd:ee:02</mac>
        <ipaddr>10.0.10.53</ipaddr>
        <hostname>dns-dhcp</hostname>
        <descr>From DHCP</descr>
      </staticmap>
    </lan>
  </dhcpd>
  <unbound>
    <hosts>
      <host>pihole</host>
      <domain>lab.internal</domain>
      <ip>10.0.10.53</ip>
      <descr>Unbound override wins</descr>
    </hosts>
  </unbound>
  <OPNsense>
    <unboundplus>
      <hosts>
        <host>
          <enabled>1</enabled>
          <hostname>grafana</hostname>
          <domain>corp.local</domain>
          <rr>A</rr>
          <server>10.0.10.80</server>
          <description>Metrics UI</description>
        </host>
        <host>
          <enabled>0</enabled>
          <hostname>disabled-host</hostname>
          <domain>corp.local</domain>
          <rr>A</rr>
          <server>10.0.10.99</server>
        </host>
      </hosts>
    </unboundplus>
  </OPNsense>
  <filter/>
</opnsense>"#;

        let snap = parse_xml::parse_config_xml(xml, "xml:hosts-test.xml", "2026-12-24T00:00:00Z").unwrap();
        let dir = hosts::HostDirectory::from_records(snap.hosts.clone());
        assert_eq!(dir.len(), 3);

        let nas = dir.lookup("10.0.10.20").expect("DHCP staticmap");
        assert_eq!(nas.hostname, "nas01");
        assert_eq!(nas.domain, "corp.local");
        assert_eq!(nas.source, hosts::HostSource::XmlDhcp);
        assert_eq!(nas.mac.as_deref(), Some("aa:bb:cc:dd:ee:01"));

        // Unbound override wins over DHCP staticmap on same IP while preserving MAC
        let dns = dir.lookup("10.0.10.53").expect("Unbound override");
        assert_eq!(dns.hostname, "pihole");
        assert_eq!(dns.domain, "lab.internal");
        assert_eq!(dns.source, hosts::HostSource::XmlUnbound);
        assert_eq!(dns.mac.as_deref(), Some("aa:bb:cc:dd:ee:02"));

        // MVC unboundplus enabled host parsed, disabled host skipped
        let graf = dir.lookup("10.0.10.80").expect("MVC unbound host");
        assert_eq!(graf.display_name(), "grafana.corp.local");
        assert!(dir.lookup("10.0.10.99").is_none());
    }

    #[test]
    fn t26_host_import_supports_simple_pihole_and_tailscale_json() {
        // 1. Simple JSON array
        let simple = r#"[{"ip":"10.0.20.10","hostname":"proxy.lab.local","notes":"Edge reverse proxy"}]"#;
        let r1 = hosts::parse_hosts_import_json(simple).unwrap();
        assert_eq!(r1.format, "simple_json");
        assert_eq!(r1.records.len(), 1);
        assert_eq!(r1.records[0].hostname, "proxy");
        assert_eq!(r1.records[0].domain, "lab.local");

        // 2. Pi-hole / DHCP export
        let pihole = r#"{"leases":[{"ip":"10.0.30.21","hostname":"plex","hwaddr":"11:22:33:44:55:66"}]}"#;
        let r2 = hosts::parse_hosts_import_json(pihole).unwrap();
        assert_eq!(r2.format, "dhcp_pihole");
        assert_eq!(r2.records.len(), 1);
        assert_eq!(r2.records[0].mac.as_deref(), Some("11:22:33:44:55:66"));

        // 3. Tailscale status --json
        let ts = r#"{
            "Self": {"HostName":"sigmamini","DNSName":"sigmamini.tail123.ts.net.","TailscaleIPs":["100.64.0.10"],"OS":"macOS"},
            "Peer": {
                "nodekey:abc": {"HostName":"homewatch","DNSName":"homewatch.tail123.ts.net.","TailscaleIPs":["100.64.0.20","fd7a:115c:a1e0::20"],"OS":"linux"}
            }
        }"#;
        let r3 = hosts::parse_hosts_import_json(ts).unwrap();
        assert_eq!(r3.format, "tailscale_status");
        assert_eq!(r3.records.len(), 3);
        let dir = hosts::HostDirectory::from_records(r3.records);
        assert_eq!(dir.lookup("100.64.0.10").unwrap().hostname, "sigmamini");
        assert_eq!(dir.lookup("100.64.0.20").unwrap().domain, "tail123.ts.net");
        assert_eq!(dir.lookup("fd7a:115c:a1e0::20").unwrap().hostname, "homewatch");
    }

    #[test]
    fn t27_dead_rule_decay_is_honest_and_respects_resets_and_positional_ids() {
        use activity::*;

        let mk_rule = |id: &str, stats: Option<RuleStats>| FilterRule {
            id: id.into(),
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
            src: "10.0.0.0/24".into(),
            src_not: false,
            src_port: None,
            dst: "10.0.20.10".into(),
            dst_not: false,
            dst_port: Some("443".into()),
            gateway: None,
            log: true,
            description: "Test".into(),
            stats,
        };
        let mk_snap = |ts: &str, rules: Vec<FilterRule>| FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "api".into(),
            hostname: "fw-a".into(),
            captured_at: ts.into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            rules,
            active_states: None,
            state_limit: None,
            hosts: vec![],
        };

        let uuid_dead = "11111111-1111-1111-1111-111111111111";
        let uuid_reset = "22222222-2222-2222-2222-222222222222";
        let uuid_nostats = "33333333-3333-3333-3333-333333333333";
        let uuid_active = "44444444-4444-4444-4444-444444444444";
        let pos_id = "rule-1";

        let s_90d = mk_snap(
            "2026-09-20T00:00:00Z",
            vec![
                mk_rule(uuid_dead, Some(RuleStats { evaluations: 100, packets: 0, bytes: 0, states: 0 })),
                mk_rule(uuid_reset, Some(RuleStats { evaluations: 900, packets: 0, bytes: 0, states: 0 })),
                mk_rule(pos_id, Some(RuleStats { evaluations: 100, packets: 0, bytes: 0, states: 0 })),
            ],
        );
        // Interleaved XML snapshot without stats should NOT break uuid_dead's streak
        let s_mid_xml = mk_snap(
            "2026-11-01T00:00:00Z",
            vec![
                mk_rule(uuid_dead, None),
                mk_rule(uuid_reset, None),
                mk_rule(pos_id, None),
            ],
        );
        let s_now = mk_snap(
            "2026-12-24T00:00:00Z",
            vec![
                mk_rule(uuid_dead, Some(RuleStats { evaluations: 850, packets: 0, bytes: 0, states: 0 })),
                mk_rule(uuid_reset, Some(RuleStats { evaluations: 200, packets: 0, bytes: 0, states: 0 })), // counter reset!
                mk_rule(uuid_nostats, None),
                mk_rule(uuid_active, Some(RuleStats { evaluations: 1000, packets: 420, bytes: 90000, states: 3 })),
                mk_rule(pos_id, Some(RuleStats { evaluations: 500, packets: 0, bytes: 0, states: 0 })),
            ],
        );

        let map = compute_rule_activity_map(&s_now, &[s_90d, s_mid_xml]);
        let dead = &map[uuid_dead];
        assert_eq!(dead.status, RuleActivityStatus::ZeroHit);
        assert!(dead.decay_days.unwrap() >= 90);
        assert_eq!(dead.stat_snapshots_checked, 2);
        assert_eq!(dead.skipped_statless_count, 1);

        // Counter reset must break streak -> decay_days None, reset_detected true
        let reset = &map[uuid_reset];
        assert_eq!(reset.status, RuleActivityStatus::ZeroHit);
        assert!(reset.reset_detected);
        assert_eq!(reset.decay_days, None);

        // Absent stats -> Unknown, never fabricated decay
        assert_eq!(map[uuid_nostats].status, RuleActivityStatus::Unknown);
        assert_eq!(map[uuid_nostats].decay_days, None);

        // Active traffic -> Active
        assert_eq!(map[uuid_active].status, RuleActivityStatus::Active);

        // Positional fallback ID -> refused multi-day decay attribution
        assert_eq!(map[pos_id].status, RuleActivityStatus::ZeroHit);
        assert_eq!(map[pos_id].decay_days, None);
    }

    #[test]
    fn t28_consolidation_merges_safely_and_refuses_unsafe_intervening_blocks() {
        use consolidate::*;

        let base_rule = |id: &str, order: usize, action: RuleAction, src: &str, dst: &str, port: Option<&str>| FilterRule {
            id: id.into(),
            order,
            enabled: true,
            floating: false,
            automatic: false,
            quick: true,
            action,
            interface: "lan".into(),
            direction: Direction::In,
            ip_family: IpFamily::Inet,
            protocol: "tcp".into(),
            src: src.into(),
            src_not: false,
            src_port: None,
            dst: dst.into(),
            dst_not: false,
            dst_port: port.map(str::to_string),
            gateway: None,
            log: true,
            description: format!("Rule {id}"),
            stats: None,
        };

        // Case 1: Consecutive port-only rules -> safely consolidated
        let snap_safe = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "test".into(),
            hostname: "fw".into(),
            captured_at: "2026-12-24".into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            active_states: None,
            state_limit: None,
            hosts: vec![],
            rules: vec![
                base_rule("p1", 1, RuleAction::Pass, "10.0.10.0/24", "10.0.20.10", Some("80")),
                base_rule("p2", 2, RuleAction::Pass, "10.0.10.0/24", "10.0.20.10", Some("443")),
                // Disjoint block rule (different dst) between p2 and p3 -> still safe to hoist p3!
                base_rule("blk-other", 3, RuleAction::Block, "10.0.10.0/24", "10.0.99.99", Some("8080")),
                base_rule("p3", 4, RuleAction::Pass, "10.0.10.0/24", "10.0.20.10", Some("8443")),
            ],
        };
        let cands = find_consolidation_candidates(&snap_safe);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].kind, ConsolidationKind::PortMerge);
        assert_eq!(cands[0].rule_ids, vec!["p1", "p2", "p3"]);
        assert_eq!(cands[0].proposed_alias.values, vec!["443", "80", "8443"]);

        // Case 2: Intervening conflicting block rule overlapping p2 -> MUST REFUSE merging p2 with p1!
        let snap_unsafe = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "test".into(),
            hostname: "fw".into(),
            captured_at: "2026-12-24".into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            active_states: None,
            state_limit: None,
            hosts: vec![],
            rules: vec![
                base_rule("p1", 1, RuleAction::Pass, "10.0.10.0/24", "10.0.20.10", Some("80")),
                // Intervening block for 10.0.10.50 -> 10.0.20.10:443 overlaps p2!
                base_rule("blk-conflict", 2, RuleAction::Block, "10.0.10.50", "10.0.20.10", Some("443")),
                base_rule("p2", 3, RuleAction::Pass, "10.0.10.0/24", "10.0.20.10", Some("443")),
            ],
        };
        let unsafe_cands = find_consolidation_candidates(&snap_unsafe);
        assert!(
            unsafe_cands.is_empty(),
            "Must refuse merging across conflicting block rule, got: {:?}",
            unsafe_cands
        );

        // Case 3: Intervening unresolved GeoIP block rule -> MUST REFUSE (cannot prove disjointness)
        let snap_geo = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "test".into(),
            hostname: "fw".into(),
            captured_at: "2026-12-24".into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            active_states: None,
            state_limit: None,
            hosts: vec![],
            rules: vec![
                base_rule("p1", 1, RuleAction::Pass, "10.0.10.0/24", "10.0.20.10", Some("80")),
                base_rule("blk-geo", 2, RuleAction::Block, "GeoIP_Blocked", "10.0.20.10", None),
                base_rule("p2", 3, RuleAction::Pass, "10.0.10.0/24", "10.0.20.10", Some("443")),
            ],
        };
        assert!(find_consolidation_candidates(&snap_geo).is_empty());

        // Case 4: Non-consecutive !quick rules -> MUST REFUSE
        let mut r_nq1 = base_rule("nq1", 1, RuleAction::Pass, "10.0.10.0/24", "10.0.20.10", Some("80"));
        let mut r_nq2 = base_rule("nq2", 2, RuleAction::Pass, "10.0.10.0/24", "10.0.99.99", Some("9000"));
        let mut r_nq3 = base_rule("nq3", 3, RuleAction::Pass, "10.0.10.0/24", "10.0.20.10", Some("443"));
        r_nq1.quick = false;
        r_nq2.quick = false;
        r_nq3.quick = false;
        let snap_nq = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "test".into(),
            hostname: "fw".into(),
            captured_at: "2026-12-24".into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            active_states: None,
            state_limit: None,
            hosts: vec![],
            rules: vec![r_nq1, r_nq2, r_nq3],
        };
        assert!(find_consolidation_candidates(&snap_nq).is_empty());
    }

    #[test]
    fn t29_exposure_board_correlates_nat_self_ip_geoip_and_risk_tiers() {
        use exposure::*;

        let mut snap = sample_complex();
        // Add an exposed WAN RDP rule + a GeoIP block rule ahead of one path
        snap.rules.push(FilterRule {
            id: "wan-rdp-exposed".into(),
            order: 99,
            enabled: true,
            floating: false,
            automatic: false,
            quick: true,
            action: RuleAction::Pass,
            interface: "wan".into(),
            direction: Direction::In,
            ip_family: IpFamily::Inet,
            protocol: "tcp".into(),
            src: "any".into(),
            src_not: false,
            src_port: None,
            dst: "10.0.20.236".into(),
            dst_not: false,
            dst_port: Some("3389".into()),
            gateway: None,
            log: false,
            description: "Exposed RDP".into(),
            stats: None,
        });

        let dir = hosts::HostDirectory::from_records(vec![
            hosts::HostRecord {
                ip: "10.0.20.10".into(),
                hostname: "reverse-proxy".into(),
                domain: "sigmalabs.internal".into(),
                source: hosts::HostSource::XmlDhcp,
                mac: None,
                notes: "SECRET_SHOULD_NOT_APPEAR".into(),
            },
            hosts::HostRecord {
                ip: "10.0.20.236".into(),
                hostname: "win-jump".into(),
                domain: "sigmalabs.internal".into(),
                source: hosts::HostSource::ImportJson,
                mac: None,
                notes: "".into(),
            },
        ]);

        let board = build_exposure_board(&snap, &dir);
        assert!(board.external_interfaces.iter().any(|i| i == "wan"));
        assert!(board.summary.critical >= 1);

        // WireGuard NAT targeting 10.0.0.1 (firewall LAN IP) must correlate with wanip pass rule
        let wg = board
            .paths
            .iter()
            .find(|p| p.external_port == "51820")
            .expect("WireGuard NAT path");
        assert!(wg.filter_permitted, "WireGuard self-IP NAT must correlate with wanip pass rule");

        // ReverseProxy NAT must carry resolved hostname (and PublicHostRef never exposes notes)
        let proxy = board
            .paths
            .iter()
            .find(|p| p.target == "10.0.20.10")
            .expect("ReverseProxy NAT path");
        assert!(proxy.filter_permitted);
        assert_eq!(proxy.target_hosts[0].hostname, "reverse-proxy");

        // Exposed RDP must be Critical
        let rdp = board
            .paths
            .iter()
            .find(|p| p.rule_id.as_deref() == Some("wan-rdp-exposed"))
            .expect("Exposed RDP rule");
        assert_eq!(rdp.risk_tier, ExposureRiskTier::Critical);
        assert!(rdp.high_risk_ports.iter().any(|hp| hp.port == 3389));
        assert_eq!(rdp.target_hosts[0].hostname, "win-jump");

        // Disabled WAN SSH rule in homelab-complex-test.xml must NOT be listed
        assert!(!board.paths.iter().any(|p| p.rule_id.as_deref() == Some("w1000001-0000-0000-0000-000000000005")));

        // Verify unlinked NAT on opnsense-sample.xml is marked filter_permitted = false
        let sample_xml = include_str!("../../../fixtures/opnsense-sample.xml");
        let sample = parse_xml::parse_config_xml(sample_xml, "fixture", "2026-12-24").unwrap();
        let sample_board = build_exposure_board(&sample, &hosts::HostDirectory::default());
        assert_eq!(sample_board.summary.unpermitted_nat_count, 1);
    }

    #[test]
    fn t30_write_xml_refuses_silent_drop_of_unpatched_consolidation_edits() {
        let xml = include_str!("../../../fixtures/opnsense-sample.xml");
        let snap = parse_xml::parse_config_xml(xml, "test", "2026-12-24").unwrap();
        let mut edited = snap.rules.clone();
        edited[0].dst_port = Some("GV_Ports_LAN_1".to_string());
        let err = write_xml::patch_config_xml(xml, &edited).unwrap_err();
        assert!(
            err.to_string().contains("modifies match criteria"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn t31_exposure_board_goldfish_regressions() {
        use exposure::*;

        let mut aliases = HashMap::new();
        aliases.insert(
            "RFC1918".into(),
            Alias {
                name: "RFC1918".into(),
                alias_type: "network".into(),
                values: vec!["10.0.0.0/8".into(), "172.16.0.0/12".into(), "192.168.0.0/16".into()],
                description: "Private".into(),
                enabled: true,
            },
        );
        aliases.insert(
            "GeoIP_AllowedCountries".into(),
            Alias {
                name: "GeoIP_AllowedCountries".into(),
                alias_type: "geoip".into(),
                values: vec!["US".into()],
                description: "Disabled GeoIP".into(),
                enabled: false,
            },
        );
        aliases.insert(
            "DisabledBlockSrc".into(),
            Alias {
                name: "DisabledBlockSrc".into(),
                alias_type: "host".into(),
                values: vec!["0.0.0.0/0".into()],
                description: "Disabled block alias".into(),
                enabled: false,
            },
        );

        let snap = FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "test".into(),
            hostname: "edge".into(),
            captured_at: "2026-12-24".into(),
            interfaces: vec![Interface {
                id: "wan".into(),
                name: "WAN".into(),
                device: "em0".into(),
                enabled: true,
                cidr: Some("203.0.113.10/24".into()),
                ip_address: Some("203.0.113.10".into()),
                vlan_tag: None,
                status: Some("up".into()),
            }],
            aliases,
            nat_rules: vec![
                NatRule {
                    id: "nat-443".into(),
                    interface: "wan".into(),
                    protocol: "tcp".into(),
                    src: "any".into(),
                    dst: "wanip".into(),
                    dst_port: Some("443".into()),
                    target: "10.0.20.10".into(),
                    local_port: Some("443".into()),
                    description: "HTTPS forward".into(),
                    enabled: true,
                },
                NatRule {
                    id: "nat-v4-only".into(),
                    interface: "wan".into(),
                    protocol: "tcp".into(),
                    src: "any".into(),
                    dst: "wanip".into(),
                    dst_port: Some("8443".into()),
                    target: "10.0.20.99".into(),
                    local_port: Some("8443".into()),
                    description: "IPv4 NAT with only inet6 rule".into(),
                    enabled: true,
                },
            ],
            rules: vec![
                // Disabled Geo-IP allowlist must NOT claim protection or downgrade SSH
                FilterRule {
                    id: "blk-disabled-geo".into(), order: 1, enabled: true, floating: false, automatic: false,
                    quick: true, action: RuleAction::Block, interface: "wan".into(),
                    direction: Direction::In, ip_family: IpFamily::Inet, protocol: "any".into(),
                    src: "GeoIP_AllowedCountries".into(), src_not: true, src_port: None,
                    dst: "any".into(), dst_not: false, dst_port: None,
                    gateway: None, log: true, description: "Disabled GeoIP".into(), stats: None,
                },
                // Disabled block-rule alias must NOT shadow active SSH rule
                FilterRule {
                    id: "blk-disabled-alias".into(), order: 2, enabled: true, floating: false, automatic: false,
                    quick: true, action: RuleAction::Block, interface: "wan".into(),
                    direction: Direction::In, ip_family: IpFamily::Inet, protocol: "any".into(),
                    src: "DisabledBlockSrc".into(), src_not: false, src_port: None,
                    dst: "any".into(), dst_not: false, dst_port: None,
                    gateway: None, log: true, description: "Disabled alias block".into(), stats: None,
                },
                // Negated !RFC1918 source on WAN SSH -> unrestricted public Internet -> Critical!
                FilterRule {
                    id: "wan-ssh-not-rfc1918".into(), order: 3, enabled: true, floating: false, automatic: false,
                    quick: true, action: RuleAction::Pass, interface: "wan".into(),
                    direction: Direction::In, ip_family: IpFamily::Inet, protocol: "tcp".into(),
                    src: "RFC1918".into(), src_not: true, src_port: None,
                    dst: "10.0.20.5".into(), dst_not: false, dst_port: Some("22".into()),
                    gateway: None, log: true, description: "SSH from !RFC1918".into(), stats: None,
                },
                // IPv6-only pass rule must NOT permit IPv4 NAT nat-v4-only
                FilterRule {
                    id: "wan-v6-8443".into(), order: 4, enabled: true, floating: false, automatic: false,
                    quick: true, action: RuleAction::Pass, interface: "wan".into(),
                    direction: Direction::In, ip_family: IpFamily::Inet6, protocol: "tcp".into(),
                    src: "any".into(), src_not: false, src_port: None,
                    dst: "any".into(), dst_not: false, dst_port: Some("8443".into()),
                    gateway: None, log: true, description: "IPv6 8443".into(), stats: None,
                },
                // Broad WAN Pass any -> any must NOT be suppressed by narrow nat-443!
                FilterRule {
                    id: "wan-pass-any".into(), order: 5, enabled: true, floating: false, automatic: false,
                    quick: true, action: RuleAction::Pass, interface: "wan".into(),
                    direction: Direction::In, ip_family: IpFamily::Inet, protocol: "any".into(),
                    src: "any".into(), src_not: false, src_port: None,
                    dst: "any".into(), dst_not: false, dst_port: None,
                    gateway: None, log: false, description: "Broad WAN any".into(), stats: None,
                },
            ],
            active_states: None,
            state_limit: None,
            hosts: vec![],
        };

        let board = build_exposure_board(&snap, &hosts::HostDirectory::default());

        // 1. !RFC1918 SSH rule must be active, unrestricted, NOT Geo-IP protected, NOT shadowed, Critical
        let ssh = board
            .paths
            .iter()
            .find(|p| p.rule_id.as_deref() == Some("wan-ssh-not-rfc1918"))
            .expect("SSH rule present");
        assert!(ssh.filter_permitted, "disabled block alias must not shadow SSH");
        assert!(!ssh.source_restricted, "!RFC1918 matches public Internet");
        assert!(!ssh.geoip_protected, "disabled GeoIP alias must not claim protection");
        assert_eq!(ssh.risk_tier, ExposureRiskTier::Critical);

        // 2. Broad WAN pass-any rule must NOT be hidden by narrow nat-443
        let broad = board
            .paths
            .iter()
            .find(|p| p.id == "rule:wan-pass-any")
            .expect("Broad WAN pass-any must remain visible as WanFilter");
        assert_eq!(broad.risk_tier, ExposureRiskTier::Critical);

        // 3. IPv4 NAT nat-v4-only must NOT match inet6-only rule wan-v6-8443
        let v4_nat = board
            .paths
            .iter()
            .find(|p| p.id == "nat:nat-v4-only")
            .expect("nat-v4-only present");
        assert!(
            v4_nat.rule_id.as_deref() != Some("wan-v6-8443"),
            "inet6 pass rule must not match IPv4 NAT"
        );
    }

    #[test]
    fn t32_auto_detect_and_parse_unifi_zbf_fixture() {
        let raw = include_str!("../../../fixtures/unifi-zbf-sample.json");
        let snap = parse_firewall_config(raw, "unifi-zbf-sample.json", "", "2026-12-24T00:00:00Z")
            .expect("UniFi ZBF fixture should parse");
        assert_eq!(snap.platform, Platform::UniFi);
        assert_eq!(snap.hostname, "unifi-campus-udm");
        assert!(snap.interfaces.iter().any(|i| i.id == "external"));
        assert!(snap.interfaces.iter().any(|i| i.id == "internal"));
        assert!(snap.interfaces.iter().any(|i| i.id == "iot"));
        assert!(snap.aliases.contains_key("WebPorts"));
        assert!(snap.aliases.contains_key("InternalDNS"));
        // Multi-VLAN Internal zone registers zone_network alias containing both VLAN subnets
        assert!(snap.aliases.contains_key("internal"));
        assert_eq!(snap.nat_rules.len(), 1);
        assert_eq!(snap.hosts.len(), 3);
        assert!(snap.rules.iter().any(|r| r.automatic));
        assert!(snap.rules.iter().any(|r| !r.enabled));

        // Packet simulation: IoT DNS passes, IoT to App Servers blocked, External 443 to DMZ passes
        let sim_dns = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "iot".into(),
                src_ip: "10.10.40.25".into(),
                dst_ip: "10.10.20.53".into(),
                protocol: "udp".into(),
                dst_port: Some(53),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_dns.decision, RuleAction::Pass);

        let sim_lat = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "iot".into(),
                src_ip: "10.10.40.25".into(),
                dst_ip: "10.10.20.99".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_lat.decision, RuleAction::Block);

        // Matrix, topology, exposure board, assertions, consolidation, audit all work cleanly
        let mat = matrix::build_zone_matrix(&snap);
        let graph = matrix::build_topology_graph(&snap, &mat);
        assert!(!graph.nodes.is_empty());
        assert!(!graph.edges.is_empty());

        let host_dir = hosts::HostDirectory::from_records(snap.hosts.clone());
        let board = exposure::build_exposure_board(&snap, &host_dir);
        assert!(board.external_interfaces.contains(&"external".to_string()));
        assert!(board.paths.iter().any(|p| p.filter_permitted && p.external_port == "443"));
        assert!(
            board
                .paths
                .iter()
                .any(|p| p.target_hosts.iter().any(|h| h.hostname == "proxy01"))
        );

        let audit_rep = audit::audit_snapshot_with_profile(
            &snap,
            &ComplianceProfile::Standard,
            &[],
            "2026-12-24",
        );
        assert!(!audit_rep.findings.iter().any(|f| f.code == "WAN_ALLOW_ANY"));
        let _ = consolidate::find_consolidation_candidates(&snap);
    }

    #[test]
    fn t33_auto_detect_and_parse_mikrotik_rsc_fixture() {
        let raw = include_str!("../../../fixtures/mikrotik-sample.rsc");
        let snap = parse_firewall_config(raw, "mikrotik-sample.rsc", "", "2026-12-24T00:00:00Z")
            .expect("MikroTik .rsc fixture should parse");
        assert_eq!(snap.platform, Platform::MikroTik);
        assert_eq!(snap.hostname, "mikrotik-branch-gw");
        assert!(snap.interfaces.iter().any(|i| i.id == "ether1" && i.name.contains("WAN")));
        assert!(snap.interfaces.iter().any(|i| i.id == "vlan40-iot" && i.vlan_tag == Some(40)));
        // Disabled address-list entry 198.51.100.99 must be excluded
        let admins = snap.aliases.get("AdminHosts").expect("AdminHosts alias");
        assert_eq!(admins.values.len(), 2);
        assert!(!admins.values.iter().any(|v| v.contains("198.51.100.99")));
        // Comment containing `#` inside quotes must stay intact
        assert!(
            snap.rules
                .iter()
                .any(|r| r.description.contains("Block IoT to RFC1918 # isolate"))
        );
        // Only dst-nat enters nat_rules (masquerade excluded)
        assert_eq!(snap.nat_rules.len(), 1);
        assert_eq!(snap.nat_rules[0].target, "10.20.20.10");
        assert_eq!(snap.hosts.len(), 3);
        // Pure established,related rules marked automatic so they don't trigger BROAD_ALLOW_ANY
        assert!(snap.rules.iter().filter(|r| r.automatic).count() >= 2);

        let sim_iot_block = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "vlan40-iot".into(),
                src_ip: "10.20.40.25".into(),
                dst_ip: "10.20.20.10".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_iot_block.decision, RuleAction::Block);

        let sim_wan_https = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "ether1".into(),
                src_ip: "198.51.100.5".into(),
                dst_ip: "203.0.113.10".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_wan_https.decision, RuleAction::Pass);
        assert_eq!(sim_wan_https.nat_match.unwrap().rewritten_dst, "10.20.20.10");

        let mat = matrix::build_zone_matrix(&snap);
        let graph = matrix::build_topology_graph(&snap, &mat);
        assert!(!graph.edges.is_empty());

        let host_dir = hosts::HostDirectory::from_records(snap.hosts.clone());
        let board = exposure::build_exposure_board(&snap, &host_dir);
        assert!(board.external_interfaces.contains(&"ether1".to_string()));
        assert!(board.paths.iter().any(|p| p.filter_permitted && p.target == "10.20.20.10"));

        let audit_rep = audit::audit_snapshot(&snap);
        assert!(!audit_rep.findings.iter().any(|f| f.code == "WAN_ALLOW_ANY"));
    }

    #[test]
    fn t34_auto_detect_and_parse_edgeos_config_boot_fixture_and_zone_policy() {
        let raw = include_str!("../../../fixtures/edgerouter-sample.boot");
        let snap = parse_firewall_config(raw, "edgerouter-sample.boot", "", "2026-12-24T00:00:00Z")
            .expect("EdgeRouter config.boot fixture should parse even with leading /* comment */");
        assert_eq!(snap.platform, Platform::EdgeOs);
        assert_eq!(snap.hostname, "edgerouter-hq");
        assert!(snap.interfaces.iter().any(|i| i.id == "eth0" && i.name == "WAN"));
        assert!(snap.interfaces.iter().any(|i| i.id == "eth1.40" && i.vlan_tag == Some(40)));
        assert!(snap.aliases.contains_key("ADMIN_HOSTS"));
        assert!(snap.aliases.contains_key("RFC1918"));
        assert!(snap.aliases.contains_key("WEB_PORTS"));
        // Destination NAT only (masquerade rule 5000 excluded)
        assert_eq!(snap.nat_rules.len(), 1);
        assert_eq!(snap.nat_rules[0].target, "10.30.30.20");
        // DHCP static mappings extracted
        assert_eq!(snap.hosts.len(), 3);
        // Numeric sort: rule 5 before rule 10 before rule 20 before rule 100 in IOT_IN
        let iot_rules: Vec<&FilterRule> = snap
            .rules
            .iter()
            .filter(|r| r.interface == "eth1.40")
            .collect();
        let iot_ids: Vec<&str> = iot_rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            iot_ids,
            vec![
                "edge-IOT_IN-5",
                "edge-IOT_IN-10",
                "edge-IOT_IN-20",
                "edge-IOT_IN-100"
            ]
        );
        // tcp_udp normalized to tcp/udp
        assert_eq!(iot_rules[1].protocol, "tcp/udp");
        // LAN_IN has default-action accept -> trailing explicit Pass rule present
        assert!(snap.rules.iter().any(|r| r.id.contains("LAN_IN") && r.id.ends_with("-default")));

        // Simulation: IoT DNS passes, IoT to DMZ blocked, IoT to Internet 443 passes
        let sim_iot_web = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "eth1.40".into(),
                src_ip: "10.30.40.25".into(),
                dst_ip: "1.1.1.1".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_iot_web.decision, RuleAction::Pass);

        // Inline zone-policy config test
        let zp_cfg = r#"
interfaces {
    ethernet eth0 { address 192.0.2.5/24; description "WAN" }
    ethernet eth1 { address 10.70.10.1/24; description "LAN" }
}
firewall {
    name LAN_TO_WAN {
        default-action drop
        rule 10 { action accept; protocol tcp; destination { port 443 } }
    }
}
zone-policy {
    zone WAN {
        interface eth0
        from LAN { firewall { name LAN_TO_WAN } }
    }
    zone LAN {
        interface eth1
    }
}
"#;
        let zp_snap = parse_firewall_config(zp_cfg, "vyos.boot", "vyos-zbf", "2026-12-24T00:00:00Z").unwrap();
        assert_eq!(zp_snap.platform, Platform::EdgeOs);
        assert!(zp_snap.rules.iter().any(|r| r.interface == "lan" && r.dst == "any"));
    }

    #[test]
    fn t35_auto_detect_and_parse_proxmox_fw_and_host_exposure_honesty() {
        let raw = include_str!("../../../fixtures/proxmox-sample.fw");
        let snap = parse_firewall_config(raw, "proxmox-sample.fw", "", "2026-12-24T00:00:00Z")
            .expect("Proxmox .fw fixture should parse");
        assert_eq!(snap.platform, Platform::Proxmox);
        assert!(snap.aliases.contains_key("+management_nets"));
        assert!(snap.aliases.contains_key("+blocklist"));
        assert!(snap.aliases.contains_key("mgmt_jump"));
        assert!(snap.hosts.iter().any(|h| h.hostname == "mgmt_jump" && h.ip == "10.40.10.15"));
        // Disabled `|IN` rule preserved as enabled=false
        assert!(snap.rules.iter().any(|r| !r.enabled && r.description.contains("Disabled legacy IoT SSH")));
        // Security group `web_admin` expanded into HTTPS (443) and PVE (8006)
        assert!(snap.rules.iter().any(|r| r.dst_port.as_deref() == Some("8006")));
        // policy_out: ACCEPT emitted as trailing Direction::Out Pass rule
        assert!(snap.rules.iter().any(|r| r.id == "pve-default-out" && r.direction == Direction::Out));

        // Inbound simulation: blocklist dropped, mgmt_jump SSH allowed
        let sim_drop = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "host_in".into(),
                src_ip: "198.51.100.77".into(),
                dst_ip: "10.40.10.1".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_drop.decision, RuleAction::Block);

        let sim_ssh = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "host_in".into(),
                src_ip: "10.40.10.15".into(),
                dst_ip: "10.40.10.1".into(),
                protocol: "tcp".into(),
                dst_port: Some(22),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_ssh.decision, RuleAction::Pass);

        // Outbound simulation works on host firewall (`local` zone) — verify both explicit DROP and explicit ACCEPT!
        let sim_out_block = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "local".into(),
                src_ip: "10.40.10.1".into(),
                dst_ip: "10.40.40.50".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_out_block.decision, RuleAction::Block);
        assert!(!sim_out_block.implicit_default, "Must match explicit OUT DROP rule");

        let sim_out_allow = eval::simulate_packet(
            &snap,
            &PacketQuery {
                ingress_interface: "local".into(),
                src_ip: "10.40.10.1".into(),
                dst_ip: "10.40.20.40".into(),
                protocol: "tcp".into(),
                dst_port: Some(8007),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_out_allow.decision, RuleAction::Pass);
        assert!(!sim_out_allow.implicit_default);

        // Zero false UNRESOLVED_ALIAS findings for host 'local' endpoint
        let std_rep = audit::audit_snapshot(&snap);
        assert!(
            !std_rep.findings.iter().any(|f| f.code == "UNRESOLVED_ALIAS"),
            "Proxmox fixture must not have UNRESOLVED_ALIAS: {:?}",
            std_rep.findings
        );

        // Regression: comment-free Proxmox `.fw` starting directly with `[OPTIONS]` must NOT misroute to JSON
        let no_comment_fw = "[OPTIONS]\nenable: 1\npolicy_in: DROP\n[RULES]\nIN SSH(ACCEPT) -source 10.40.10.0/24\n";
        let snap_nc = parse_firewall_config(no_comment_fw, "node.fw", "pve02", "2026-12-24").unwrap();
        assert_eq!(snap_nc.platform, Platform::Proxmox);
        assert!(snap_nc.rules.iter().any(|r| r.dst_port.as_deref() == Some("22") && r.action == RuleAction::Pass));

        // Exposure board MUST NOT fabricate WAN interfaces or NAT data on host firewalls
        let board = exposure::build_exposure_board(&snap, &hosts::HostDirectory::default());
        assert!(board.external_interfaces.is_empty());
        assert!(board.paths.is_empty());
        assert!(!board.summary.nat_data_available);

        // Matrix and topology render both inbound and outbound edges cleanly
        let mat = matrix::build_zone_matrix(&snap);
        let graph = matrix::build_topology_graph(&snap, &mat);
        assert!(graph.edges.iter().any(|e| e.source == "local" && e.target == "any"));

        // No bogus WAN findings across all compliance profiles
        for prof in [
            ComplianceProfile::Standard,
            ComplianceProfile::CyberInsurance,
            ComplianceProfile::Cis,
            ComplianceProfile::PciDss,
        ] {
            let rep = audit::audit_snapshot_with_profile(&snap, &prof, &[], "2026-12-24");
            assert!(
                !rep.findings.iter().any(|f| f.code.contains("WAN")),
                "Host firewall must not fabricate WAN findings under {:?}: {:?}",
                prof,
                rep.findings
            );
        }
    }

    #[test]
    fn t36_auto_detect_and_parse_nftables_and_ufw_samples() {
        let nft_raw = include_str!("../../../fixtures/nftables-sample.nft");
        let nft_snap = parse_firewall_config(nft_raw, "nftables-sample.nft", "", "2026-12-24T00:00:00Z")
            .expect("nftables fixture should parse");
        assert_eq!(nft_snap.platform, Platform::Nftables);
        assert!(nft_snap.aliases.contains_key("@trusted_mgmt"));
        assert!(nft_snap.rules.iter().any(|r| r.automatic));
        assert!(nft_snap.rules.iter().any(|r| r.id == "nft-policy-filter-output"));
        // Goldfish #1 regression: loopback rule must NOT shadow host_in input chain!
        let sim_ssh_ok = eval::simulate_packet(
            &nft_snap,
            &PacketQuery {
                ingress_interface: "host_in".into(),
                src_ip: "10.60.10.20".into(),
                dst_ip: "10.60.10.1".into(),
                protocol: "tcp".into(),
                dst_port: Some(22),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_ssh_ok.decision, RuleAction::Pass);

        let sim_ssh_drop = eval::simulate_packet(
            &nft_snap,
            &PacketQuery {
                ingress_interface: "host_in".into(),
                src_ip: "198.51.100.55".into(),
                dst_ip: "10.60.10.1".into(),
                protocol: "tcp".into(),
                dst_port: Some(22),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(
            sim_ssh_drop.decision,
            RuleAction::Block,
            "Untrusted SSH must be dropped, not allowed by loopback rule"
        );
        let nft_audit = audit::audit_snapshot(&nft_snap);
        assert!(
            !nft_audit.findings.iter().any(|f| f.code == "SHADOWED_RULE"),
            "Loopback rule must not shadow nftables input rules: {:?}",
            nft_audit.findings
        );
        let nft_board = exposure::build_exposure_board(&nft_snap, &hosts::HostDirectory::default());
        assert!(nft_board.external_interfaces.is_empty());
        assert!(nft_board.paths.is_empty());

        // UFW status numbered sample (including v6 + LIMIT IN + OUT)
        let ufw_status = r#"Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     LIMIT IN    10.60.10.0/24              # SSH rate-limited
[ 2] 443/tcp                    ALLOW IN    Anywhere                   # Public HTTPS
[ 3] 5432/tcp                   DENY IN     Anywhere                   # Block Postgres
[ 4] 443/tcp (v6)               ALLOW IN    Anywhere (v6)              # IPv6 HTTPS
"#;
        let ufw_snap = parse_firewall_config(ufw_status, "ufw.txt", "app-node01", "2026-12-24T00:00:00Z")
            .expect("UFW status should parse");
        assert_eq!(ufw_snap.platform, Platform::Nftables);
        assert!(ufw_snap.source.starts_with("ufw:"));
        assert_eq!(ufw_snap.hostname, "app-node01");
        assert!(ufw_snap.rules.iter().any(|r| r.description.contains("[rate-limited]") && r.action == RuleAction::Pass));
        assert!(ufw_snap.rules.iter().any(|r| r.ip_family == IpFamily::Inet6));
        assert!(ufw_snap.rules.iter().any(|r| r.id == "ufw-default-out"));

        // UFW user.rules tuple sample
        let ufw_user_rules = r#"*filter
### tuple ### allow tcp 22 0.0.0.0/0 any 10.60.10.0/24 in
-A ufw-user-input -p tcp --dport 22 -s 10.60.10.0/24 -j ACCEPT
### tuple ### deny tcp 3306 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 3306 -j DROP
"#;
        let ufw_rules_snap =
            parse_firewall_config(ufw_user_rules, "user.rules", "db-node", "2026-12-24T00:00:00Z")
                .expect("UFW user.rules should parse");
        assert_eq!(ufw_rules_snap.platform, Platform::Nftables);
        assert_eq!(ufw_rules_snap.rules.len(), 2);
    }

    #[test]
    fn t37_tailscale_hujson_sanitizer_edge_cases_and_policy_fixture() {
        use parse_tailscale::sanitize_hujson;

        // Valid HuJSON constructs
        let ok1 = sanitize_hujson("{\n  \"url\": \"https://example.com//path/*notcomment*/\",\n  \"esc\": \"foo\\\\\",\n  \"arr\": [1, 2, /* c */ ],\n  \"utf8\": \"café — 日本語\",\n}").unwrap();
        let v1: serde_json::Value = serde_json::from_str(&ok1).expect("Sanitized HuJSON must parse");
        assert_eq!(v1["url"], "https://example.com//path/*notcomment*/");
        assert_eq!(v1["esc"], "foo\\");
        assert_eq!(v1["utf8"], "café — 日本語");

        // Invalid constructs MUST be rejected (either by sanitizer or by serde_json)
        assert!(sanitize_hujson("{\"a\": \"unterminated").is_err());
        assert!(sanitize_hujson("{\"a\": 1 /* unterminated").is_err());
        for bad in ["[,]", "{,}", "[1,,]", "{\"a\":1,,}", "1,"] {
            let cleaned = sanitize_hujson(bad).unwrap();
            assert!(
                serde_json::from_str::<serde_json::Value>(&cleaned).is_err(),
                "Invalid HuJSON '{bad}' must NOT become valid JSON (got '{cleaned}')"
            );
        }

        // Full Tailscale fixture
        let raw = include_str!("../../../fixtures/tailscale-policy-sample.hujson");
        let snap = parse_firewall_config(
            raw,
            "tailscale-policy-sample.hujson",
            "acme-tailnet",
            "2026-12-24T00:00:00Z",
        )
        .expect("Tailscale policy fixture should parse");
        assert_eq!(snap.platform, Platform::Tailscale);
        assert_eq!(snap.hostname, "acme-tailnet");
        assert_eq!(snap.hosts.len(), 2); // bastion01, prod-db01
        assert!(snap.aliases.contains_key("group:sre"));
        assert!(snap.aliases.contains_key("tag:prod"));
        // tagOwners must NOT pollute alias values
        assert!(snap.aliases["tag:prod"].values.is_empty());
        // Grant app capability preserved in description
        assert!(
            snap.rules
                .iter()
                .any(|r| r.description.contains("example.com/cap/audit"))
        );

        let mat = matrix::build_zone_matrix(&snap);
        let graph = matrix::build_topology_graph(&snap, &mat);
        assert!(graph.nodes.iter().any(|n| n.id == "group:sre" && n.kind == "vpn"));
        assert!(graph.edges.iter().any(|e| e.source == "group:sre" && e.target == "tag:prod"));

        // No bogus UNRESOLVED_ALIAS or WAN findings on Tailscale identity selectors
        let rep = audit::audit_snapshot(&snap);
        assert!(
            !rep.findings.iter().any(|f| f.code == "UNRESOLVED_ALIAS"),
            "Tailscale identity selectors must not trigger UNRESOLVED_ALIAS: {:?}",
            rep.findings
        );
        assert!(!rep.findings.iter().any(|f| f.code == "WAN_ALLOW_ANY"));

        // Exposure board must stay empty on Tailscale
        let board = exposure::build_exposure_board(&snap, &hosts::HostDirectory::default());
        assert!(board.external_interfaces.is_empty());
        assert!(board.paths.is_empty());
        assert!(!board.summary.nat_data_available);

        // Overly broad `* -> *:*` ACL MUST still trigger BROAD_ALLOW_ANY
        let wide_ts = r#"{ "acls": [{ "action": "accept", "src": ["*"], "dst": ["*:*"] }] }"#;
        let wide_snap = parse_firewall_config(wide_ts, "policy.hujson", "", "2026-12-24").unwrap();
        let wide_rep = audit::audit_snapshot(&wide_snap);
        assert!(wide_rep.findings.iter().any(|f| f.code == "BROAD_ALLOW_ANY"));
        assert!(!wide_rep.findings.iter().any(|f| f.code == "WAN_ALLOW_ANY"));
    }

    #[test]
    fn t38_auto_detect_guardrails_and_capability_honesty() {
        // Tailscale status --json rejected with guidance to Host Directory
        let ts_status = r#"{"Self":{"HostName":"h1","TailscaleIPs":["100.64.0.1"]},"Peer":{}}"#;
        let err = parse_firewall_config(ts_status, "status.json", "", "2026-12-24")
            .unwrap_err()
            .to_string();
        assert!(err.contains("/api/hosts/import"), "got: {err}");

        // nft -j rejected cleanly
        let nft_json = r#"{"nftables":[{"metainfo":{"version":"1.0.9"}}]}"#;
        let err2 = parse_firewall_config(nft_json, "nft.json", "", "2026-12-24")
            .unwrap_err()
            .to_string();
        assert!(err2.contains("nft list ruleset"), "got: {err2}");

        // Empty and malformed XML fail honestly
        assert!(parse_firewall_config("   ", "empty.txt", "", "2026-12-24").is_err());
        assert!(parse_firewall_config("<opnsense><broken", "bad.xml", "", "2026-12-24").is_err());

        // Capability honesty: patch_config_xml & patch_snapshot_xml reject non-XML platforms
        let unifi_raw = include_str!("../../../fixtures/unifi-zbf-sample.json");
        let unifi_snap =
            parse_firewall_config(unifi_raw, "unifi-zbf-sample.json", "", "2026-12-24").unwrap();
        assert!(matches!(
            write_xml::patch_config_xml(unifi_raw, &unifi_snap.rules),
            Err(write_xml::WriteXmlError::UnsupportedPlatform(_))
        ));
        assert!(matches!(
            write_xml::patch_snapshot_xml(&unifi_snap, Some(unifi_raw), &unifi_snap.rules),
            Err(write_xml::WriteXmlError::UnsupportedPlatform(_))
        ));

        // build_live_push_plan reports honest dynamic platform name (never hardcoded "pfSense")
        let ts_raw = include_str!("../../../fixtures/tailscale-policy-sample.hujson");
        let ts_snap =
            parse_firewall_config(ts_raw, "tailscale-policy-sample.hujson", "", "2026-12-24")
                .unwrap();
        let mut edited = ts_snap.rules.clone();
        edited[0].enabled = false;
        let plan = push_plan::build_live_push_plan(&ts_snap, &edited, &[]);
        assert!(plan.operations.is_empty());
        assert!(plan.safety_gate.blocked_by_safety_gate);
        assert!(
            plan.unsupported_legacy_rules
                .iter()
                .all(|u| u.reason.contains("Tailscale") && !u.reason.contains("pfSense")),
            "Push plan refusal must cite Tailscale, not pfSense: {:?}",
            plan.unsupported_legacy_rules
        );
        assert!(plan.opnsense_api_preview.contains("Tailscale"));
    }

    #[test]
    fn t39_goldfish_blocking_regressions_fixed() {
        // Goldfish #2: EdgeOS deeply nested braces must return Err instead of stack-overflowing
        let mut deep_edge = String::from("firewall {\n");
        for _ in 0..80 {
            deep_edge.push_str("a {\n");
        }
        for _ in 0..81 {
            deep_edge.push_str("}\n");
        }
        let deep_err = parse_firewall_config(&deep_edge, "deep.boot", "", "2026-12-24")
            .unwrap_err()
            .to_string();
        assert!(
            deep_err.contains("maximum depth"),
            "Deep EdgeOS config must fail with depth error, got: {deep_err}"
        );

        // Goldfish #3: Tailscale Cartesian ACL expansion must cap cleanly instead of OOM
        let srcs: Vec<String> = (0..200).map(|i| format!("\"tag:s{i}\"")).collect();
        let dsts: Vec<String> = (0..200).map(|i| format!("\"tag:d{i}:443\"")).collect();
        let huge_ts = format!(
            "{{\"acls\":[{{\"action\":\"accept\",\"src\":[{}],\"dst\":[{}]}}]}}",
            srcs.join(","),
            dsts.join(",")
        );
        let huge_err = parse_firewall_config(&huge_ts, "huge.hujson", "", "2026-12-24")
            .unwrap_err()
            .to_string();
        assert!(
            huge_err.contains("maximum limit"),
            "Cartesian Tailscale ACL explosion must fail cleanly, got: {huge_err}"
        );

        // Goldfish #4: MikroTik sequential rule order (no floating-first hoisting) & `!LAN` complement
        let mt_seq = r#"
/interface list member
add interface=ether1 list=WAN
add interface=vlan10 list=LAN
add interface=vlan40 list=LAN
/ip address
add address=203.0.113.1/24 interface=ether1
add address=10.10.10.1/24 interface=vlan10
add address=10.10.40.1/24 interface=vlan40
/ip firewall filter
add action=accept chain=input comment="Allow LAN SSH" in-interface=vlan10 protocol=tcp dst-port=22
add action=drop chain=input comment="defconf: drop all not coming from LAN" in-interface-list=!LAN
add action=accept chain=forward comment="Allow vlan40 DNS" in-interface=vlan40 dst-address=10.10.10.53 protocol=udp dst-port=53
add action=drop chain=forward comment="Trailing catch-all drop"
"#;
        let mt_snap = parse_firewall_config(mt_seq, "defconf.rsc", "", "2026-12-24").unwrap();
        // Earlier vlan40 DNS pass must NOT be shadowed by trailing catch-all drop
        let sim_dns = eval::simulate_packet(
            &mt_snap,
            &PacketQuery {
                ingress_interface: "vlan40".into(),
                src_ip: "10.10.40.20".into(),
                dst_ip: "10.10.10.53".into(),
                protocol: "udp".into(),
                dst_port: Some(53),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_dns.decision, RuleAction::Pass);

        // `in-interface-list=!LAN` blocks ether1 (WAN) while allowing vlan10 (LAN) SSH
        let sim_lan_ssh = eval::simulate_packet(
            &mt_snap,
            &PacketQuery {
                ingress_interface: "vlan10".into(),
                src_ip: "10.10.10.50".into(),
                dst_ip: "10.10.10.1".into(),
                protocol: "tcp".into(),
                dst_port: Some(22),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_lan_ssh.decision, RuleAction::Pass);

        let sim_wan_ssh = eval::simulate_packet(
            &mt_snap,
            &PacketQuery {
                ingress_interface: "ether1".into(),
                src_ip: "198.51.100.5".into(),
                dst_ip: "203.0.113.1".into(),
                protocol: "tcp".into(),
                dst_port: Some(22),
                src_port: None,
            },
        )
        .unwrap();
        assert_eq!(sim_wan_ssh.decision, RuleAction::Block);
        assert!(!sim_wan_ssh.implicit_default, "!LAN drop must explicitly match ether1");

        // Goldfish #5: Multi-byte UTF-8 in RiskAcceptance.expires_at must NEVER panic
        let snap = sample_complex();
        let utf8_acc = vec![RiskAcceptance {
            id: 99,
            hostname: snap.hostname.clone(),
            rule_id: "l1000001-0000-0000-0000-000000000005".into(),
            finding_code: "SHADOWED_RULE".into(),
            reason: "UTF-8 boundary test".into(),
            accepted_by: "tester".into(),
            expires_at: Some("2026-12-🔥🔥🔥".into()),
            created_at: "2026-12-24".into(),
        }];
        let _ = audit::audit_snapshot_with_profile(
            &snap,
            &ComplianceProfile::Standard,
            &utf8_acc,
            "2026-12-24",
        );
    }

    #[test]
    fn t40_messy_day1_config_fuzzing_all_8_formats() {
        let exercise_downstream = |snap: &FirewallSnapshot| {
            let _ = audit::audit_snapshot(snap);
            let mat = matrix::build_zone_matrix(snap);
            let _ = matrix::build_topology_graph(snap, &mat);
            let hdir = hosts::HostDirectory::from_records(snap.hosts.clone());
            let _ = exposure::build_exposure_board(snap, &hdir);
            let _ = consolidate::find_consolidation_candidates(snap);
            let _ = assertions::evaluate_assertions(snap, &[]);
        };

        // 1. All 8 formats with UTF-8 BOM + Windows CRLF line endings must parse & evaluate cleanly
        let bom_crlf_cases: &[(&str, &str, Platform)] = &[
            ("opnsense.xml", include_str!("../../../fixtures/opnsense-sample.xml"), Platform::OpnSense),
            ("pfsense.xml", include_str!("../../../fixtures/pfsense-sample.xml"), Platform::PfSense),
            ("unifi.json", include_str!("../../../fixtures/unifi-zbf-sample.json"), Platform::UniFi),
            ("mikrotik.rsc", include_str!("../../../fixtures/mikrotik-sample.rsc"), Platform::MikroTik),
            ("edgerouter.boot", include_str!("../../../fixtures/edgerouter-sample.boot"), Platform::EdgeOs),
            ("proxmox.fw", include_str!("../../../fixtures/proxmox-sample.fw"), Platform::Proxmox),
            ("nftables.nft", include_str!("../../../fixtures/nftables-sample.nft"), Platform::Nftables),
            ("tailscale.hujson", include_str!("../../../fixtures/tailscale-policy-sample.hujson"), Platform::Tailscale),
        ];
        for (fname, raw, expected_plat) in bom_crlf_cases {
            let crlf = format!("\u{feff}{}", raw.replace("\r\n", "\n").replace('\n', "\r\n"));
            let snap = parse_firewall_config(&crlf, fname, "Day1User", "2026-12-24T00:00:00Z")
                .unwrap_or_else(|e| panic!("BOM+CRLF failed for {fname}: {e}"));
            assert_eq!(snap.platform, *expected_plat, "platform mismatch for {fname}");
            exercise_downstream(&snap);
        }

        // 2. Direct parse_config_xml with BOM + IPv6 interface/rules + huge 40-VLAN / 400-rule XML
        let mut huge_xml = String::from("\u{feff}<?xml version=\"1.0\"?>\r\n<opnsense>\r\n<system><hostname>mega-homelab</hostname></system>\r\n<interfaces>\r\n");
        huge_xml.push_str("<wan><if>igb0</if><enable/><descr>WAN</descr><ipaddr>2001:db8:ffff::1</ipaddr></wan>\r\n");
        for v in 1..=40u16 {
            huge_xml.push_str(&format!(
                "<opt{v}><if>vlan{v}</if><enable/><descr>VLAN_{v}</descr><ipaddr>10.10.{v}.1</ipaddr><subnet>24</subnet></opt{v}>\r\n"
            ));
        }
        huge_xml.push_str("</interfaces>\r\n<filter>\r\n");
        for i in 1..=400usize {
            let v = (i % 40) + 1;
            let fam = if i % 3 == 0 { "inet6" } else { "inet" };
            let dst = if i % 3 == 0 { "2001:db8:10::/48" } else { "10.10.1.0/24" };
            huge_xml.push_str(&format!(
                "<rule><type>pass</type><interface>opt{v}</interface><ipprotocol>{fam}</ipprotocol><protocol>tcp</protocol><source><network>opt{v}</network></source><destination><address>{dst}</address><port>443</port></destination><descr>Rule {i}</descr></rule>\r\n"
            ));
        }
        huge_xml.push_str("</filter>\r\n</opnsense>\r\n");
        let huge_snap = parse_xml::parse_config_xml(&huge_xml, "xml:mega.xml", "2026-12-24T00:00:00Z")
            .expect("Huge multi-VLAN IPv6 XML must parse");
        assert_eq!(huge_snap.interfaces.len(), 41);
        assert_eq!(huge_snap.rules.len(), 400);
        // IPv6 address without <subnet> must default to /128, not /32!
        assert_eq!(
            huge_snap.interfaces[0].cidr.as_deref(),
            Some("2001:db8:ffff::1/128")
        );
        exercise_downstream(&huge_snap);

        // 3. IPv6 + partial exports across UniFi, MikroTik, EdgeOS, Proxmox, nftables, UFW, Tailscale
        let partial_cases: &[(&str, &str, Platform)] = &[
            (
                "unifi-partial.json",
                r#"{"firewall_policies":[{"name":"Allow IPv6 Web","action":"ALLOW","ip_version":"ipv6","protocol":"tcp","source":{"zone":"lan","ips":["2001:db8:1::/64"]},"destination":{"zone":"external","port":443}}]}"#,
                Platform::UniFi,
            ),
            (
                "mikrotik-partial.rsc",
                "/system identity\r\nset name=rb5009-v6\r\n/ipv6 address\r\nadd address=2001:db8:2::1/64 interface=vlan10\r\n/ipv6 firewall filter\r\nadd chain=forward action=accept in-interface=vlan10 protocol=tcp dst-port=443\r\n",
                Platform::MikroTik,
            ),
            (
                "edgeos-partial.boot",
                "firewall {\r\n  ipv6-name WAN6_IN {\r\n    default-action drop\r\n    rule 10 {\r\n      action accept\r\n      protocol tcp\r\n      destination { port 443 }\r\n    }\r\n  }\r\n}\r\n",
                Platform::EdgeOs,
            ),
            (
                "proxmox-partial.fw",
                "[OPTIONS]\r\nenable: 1\r\n[RULES]\r\nIN ACCEPT -source 2001:db8::/32 -p tcp -dport 8006\r\n",
                Platform::Proxmox,
            ),
            (
                "nft-partial.nft",
                "table ip6 filter {\r\n  chain input {\r\n    type filter hook input priority 0; policy drop;\r\n    ip6 saddr 2001:db8::/32 tcp dport 22 accept\r\n  }\r\n}\r\n",
                Platform::Nftables,
            ),
            (
                "ufw-tabs-v6.txt",
                "Status: active\r\nTo\tAction\tFrom\r\n--\t------\t----\r\n443/tcp (v6)\tALLOW IN\t2001:db8::/32\r\n",
                Platform::Nftables,
            ),
            (
                "tailscale-partial.hujson",
                "// Partial ACL missing :port on tag selector + IPv6 host\r\n{\"hosts\":{\"v6srv\":\"fd7a:115c:a1e0::1\"},\"acls\":[{\"action\":\"accept\",\"src\":[\"group:ops\"],\"dst\":[\"tag:servers\",\"[fd7a:115c:a1e0::1]:443\"]}]}\r\n",
                Platform::Tailscale,
            ),
        ];
        for (fname, raw, expected_plat) in partial_cases {
            let snap = parse_firewall_config(raw, fname, "", "2026-12-24T00:00:00Z")
                .unwrap_or_else(|e| panic!("Partial/IPv6 case {fname} failed: {e}"));
            assert_eq!(snap.platform, *expected_plat, "case={fname}");
            exercise_downstream(&snap);
            if *fname == "tailscale-partial.hujson" {
                assert!(
                    snap.rules.iter().any(|r| r.dst == "tag:servers" && r.dst_port.is_none()),
                    "Bare tag:servers must not mis-split into target='tag' port='servers'"
                );
            }
        }

        // 4. Empty, corrupt, truncated, mismatched, and deeply nested XML / JSON / EdgeOS must fail cleanly (zero panics)
        let mut deep_xml = String::new();
        for _ in 0..160 {
            deep_xml.push_str("<a>");
        }
        for _ in 0..160 {
            deep_xml.push_str("</a>");
        }
        let corrupt_inputs: &[(&str, &str)] = &[
            ("empty.xml", ""),
            ("bom-only.txt", "\u{feff}   \r\n\t "),
            ("truncated.xml", "<opnsense><filter><rule><type>pass</type>"),
            ("mismatched.xml", "<opnsense><filter></wrong></opnsense>"),
            ("multiroot.xml", "<opnsense/><pfsense/>"),
            ("deep.xml", &deep_xml),
            ("wrongroot.xml", "<html><body>Not a firewall</body></html>"),
            ("truncated.json", "{\"firewall_policies\": [{\"name\": \"cut"),
            ("array.json", "[1, 2, 3]"),
            ("unknown.json", "{\"foo\":\"bar\"}"),
            ("truncated.hujson", "{\"acls\": [ /* unterminated"),
            ("unclosed.boot", "firewall {\n  name WAN_IN {\n    rule 10 { action accept\n"),
            ("garbage.txt", "hello world\nnot a firewall config at all\n\u{1f525}"),
        ];
        for (fname, raw) in corrupt_inputs {
            let err = parse_firewall_config(raw, fname, "", "2026-12-24T00:00:00Z")
                .expect_err(&format!("Corrupt input {fname} must fail cleanly"));
            assert!(!err.to_string().is_empty(), "Error for {fname} must be user-facing");
        }
    }

    #[test]
    fn t41_dead_rule_decay_30_60_90_days_reboots_and_sparse_snapshots() {
        let mk_snap = |ts: &str, evals: u64, packets: u64| FirewallSnapshot {
            platform: Platform::OpnSense,
            source: "opnsense-api:10.0.0.1".into(),
            hostname: "edge-fw".into(),
            captured_at: ts.into(),
            interfaces: vec![],
            aliases: HashMap::new(),
            nat_rules: vec![],
            rules: vec![FilterRule {
                id: "11111111-2222-3333-4444-555555555555".into(),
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
                src: "10.0.10.0/24".into(),
                src_not: false,
                src_port: None,
                dst: "10.0.20.10".into(),
                dst_not: false,
                dst_port: Some("8443".into()),
                gateway: None,
                log: false,
                description: "Legacy app".into(),
                stats: Some(RuleStats {
                    evaluations: evals,
                    packets,
                    bytes: packets * 64,
                    states: 0,
                }),
            }],
            active_states: None,
            state_limit: None,
            hosts: vec![],
        };

        // 1. Continuous 90-day zero-hit streak across sparse daily/monthly snapshots
        let hist_90 = vec![
            mk_snap("2026-01-01T00:00:00Z", 100, 0),
            mk_snap("2026-01-31T00:00:00Z", 5_000, 0),
            mk_snap("2026-03-02T00:00:00Z", 12_000, 0),
            mk_snap("2026-04-01T00:00:00Z", 20_000, 0),
        ];
        let act_30 = activity::compute_rule_activity(&hist_90[1], &hist_90[..2]);
        assert_eq!(act_30[0].decay_days, Some(30));
        assert!(!act_30[0].reset_detected);

        let act_60 = activity::compute_rule_activity(&hist_90[2], &hist_90[..3]);
        assert_eq!(act_60[0].decay_days, Some(60));

        let act_90 = activity::compute_rule_activity(&hist_90[3], &hist_90);
        assert_eq!(act_90[0].decay_days, Some(90));
        assert_eq!(act_90[0].first_zero_at.as_deref(), Some("2026-01-01T00:00:00Z"));

        // 2. OPNsense reboot on day 60 resets pf evaluations counter -> decay honestly restarts at day 60 (30d, not 90d!)
        let hist_reboot = vec![
            mk_snap("2026-01-01T00:00:00Z", 100, 0),
            mk_snap("2026-02-28T00:00:00Z", 15_000, 0),
            mk_snap("2026-03-02T00:00:00Z", 50, 0), // reboot happened between Feb 28 and Mar 2
            mk_snap("2026-04-01T00:00:00Z", 4_000, 0),
        ];
        let act_reboot = activity::compute_rule_activity(&hist_reboot[3], &hist_reboot);
        assert_eq!(act_reboot[0].decay_days, Some(30));
        assert!(act_reboot[0].reset_detected);
        assert_eq!(act_reboot[0].first_zero_at.as_deref(), Some("2026-03-02T00:00:00Z"));
    }
}
