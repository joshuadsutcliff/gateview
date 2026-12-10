//! Gateview pf-core: OPNsense and pfSense firewall config parser, evaluator, and auditor.

pub mod audit;
pub mod compliance;
pub mod diff;
pub mod eval;
pub mod matrix;
pub mod model;
pub mod parse_api;
pub mod parse_xml;
pub mod resolve;
pub mod write_xml;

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
}
