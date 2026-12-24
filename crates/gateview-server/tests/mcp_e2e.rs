use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gateview-mcp-e2e-{}-{}-{label}",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_mcp_session(args: &[&str], requests: &[Value]) -> (Vec<Value>, String) {
    let bin = env!("CARGO_BIN_EXE_gateview-server");
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gateview-server --mcp");

    {
        let stdin = child.stdin.as_mut().expect("stdin pipe");
        for req in requests {
            writeln!(stdin, "{}", serde_json::to_string(req).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().expect("wait mcp process");
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "MCP process exited with {:?}; stderr:\n{stderr}",
        output.status
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    let mut responses = Vec::new();
    for line in stdout.lines() {
        assert!(
            !line.trim().is_empty(),
            "stdout must not contain blank lines"
        );
        let parsed: Value = serde_json::from_str(line).unwrap_or_else(|e| {
            panic!("stdout contained non-JSON-RPC line ({e}): {line}");
        });
        assert_eq!(parsed["jsonrpc"], "2.0");
        responses.push(parsed);
    }
    (responses, stderr)
}

fn tool_payload(resp: &Value) -> Value {
    assert_eq!(resp["result"]["isError"], false, "unexpected tool error: {resp}");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool content[0].text string");
    serde_json::from_str(text).expect("tool text must be valid JSON")
}

#[test]
fn mcp_stdio_lifecycle_all_9_tools_readonly_and_secret_redaction() {
    let dir = temp_dir("full");
    let db_path = dir.join("gateview.db");

    // Seed a SQLite v2 database with 2 snapshots, 1 risk acceptance, 1 policy assertion,
    // AND sensitive decoy secrets in targets (key_file), alert_settings (webhook_url),
    // and raw_xml (<password>...</password>) to verify ZERO secret leakage!
    let complex_xml = include_str!("../../../fixtures/homelab-complex-test.xml");
    let sample_xml = include_str!("../../../fixtures/opnsense-sample.xml");
    let snap_a = pf_core::parse_xml::parse_config_xml(
        complex_xml,
        "xml:homelab-complex-test.xml",
        "2026-12-23T00:00:00Z",
    )
    .unwrap();
    let mut snap_b = snap_a.clone();
    // Mutate one non-DNS rule's enabled flag in snap_b so diff_snapshots reports a concrete functional change
    let target_rule = snap_b
        .rules
        .iter_mut()
        .find(|r| r.id == "l1000001-0000-0000-0000-000000000005")
        .unwrap();
    target_rule.dst_port = Some("2222".to_string());

    let decoy_key_path = "/Users/fake/.config/gateview/SUPER_SECRET_KEY_FILE.txt";
    let decoy_webhook = "https://hooks.slack.com/services/T000/B000/SUPER_SECRET_WEBHOOK_TOKEN";
    let decoy_xml_pw = "SUPER_SECRET_XML_PASSWORD_9999";
    let poisoned_raw_xml = format!(
        "{sample_xml}\n<!-- {decoy_xml_pw} -->"
    );

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
             CREATE TABLE snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_name TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL,
                platform TEXT NOT NULL,
                source TEXT NOT NULL,
                captured_at TEXT NOT NULL,
                rule_count INTEGER NOT NULL,
                iface_count INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                raw_xml TEXT
             );
             CREATE TABLE targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_name TEXT NOT NULL,
                site_name TEXT NOT NULL DEFAULT '',
                url TEXT NOT NULL,
                key_file TEXT NOT NULL,
                insecure_tls INTEGER NOT NULL DEFAULT 0,
                poll_interval_mins INTEGER NOT NULL DEFAULT 0,
                tags TEXT NOT NULL DEFAULT '',
                last_sync_at TEXT,
                last_snapshot_id INTEGER,
                last_score INTEGER,
                last_findings INTEGER,
                drift_status TEXT NOT NULL DEFAULT 'never',
                drift_summary TEXT NOT NULL DEFAULT '',
                last_error TEXT
             );
             CREATE TABLE risk_acceptances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hostname TEXT NOT NULL DEFAULT '',
                rule_id TEXT NOT NULL,
                finding_code TEXT NOT NULL,
                reason TEXT NOT NULL,
                accepted_by TEXT NOT NULL DEFAULT 'admin',
                expires_at TEXT,
                created_at TEXT NOT NULL
             );
             CREATE TABLE alert_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                webhook_url TEXT NOT NULL DEFAULT '',
                webhook_type TEXT NOT NULL DEFAULT 'ntfy',
                alert_on_drift INTEGER NOT NULL DEFAULT 1,
                alert_on_high_finding INTEGER NOT NULL DEFAULT 1,
                enabled INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE policy_assertions (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                src_zone TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                dst_port INTEGER,
                expected_action TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
             );
             INSERT INTO schema_migrations VALUES (1, 'initial_schema_v1', '2026-12-22T00:00:00Z');
             INSERT INTO schema_migrations VALUES (2, 'policy_assertions_v2', '2026-12-24T00:00:00Z');
             PRAGMA user_version = 2;",
        )
        .unwrap();

        conn.execute(
            "INSERT INTO snapshots (client_name, hostname, platform, source, captured_at, rule_count, iface_count, payload_json, raw_xml)
             VALUES ('Lab', ?1, 'opnsense', 'xml:a.xml', '2026-12-23T00:00:00Z', ?2, ?3, ?4, ?5)",
            params![
                snap_a.hostname,
                snap_a.rules.len() as i64,
                snap_a.interfaces.len() as i64,
                serde_json::to_string(&snap_a).unwrap(),
                poisoned_raw_xml
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO snapshots (client_name, hostname, platform, source, captured_at, rule_count, iface_count, payload_json, raw_xml)
             VALUES ('Lab', ?1, 'opnsense', 'xml:b.xml', '2026-12-24T00:00:00Z', ?2, ?3, ?4, ?5)",
            params![
                snap_b.hostname,
                snap_b.rules.len() as i64,
                snap_b.interfaces.len() as i64,
                serde_json::to_string(&snap_b).unwrap(),
                poisoned_raw_xml
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO targets (client_name, site_name, url, key_file) VALUES ('SecretClient', 'HQ', 'https://192.0.2.1', ?1)",
            params![decoy_key_path],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO alert_settings (id, webhook_url, webhook_type, enabled) VALUES (1, ?1, 'slack', 1)",
            params![decoy_webhook],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO risk_acceptances (hostname, rule_id, finding_code, reason, accepted_by, expires_at, created_at)
             VALUES ('sigma-core-fw', 'l1000001-0000-0000-0000-000000000005', 'SHADOWED_RULE', 'Tracked in ticket', 'josh', '2028-01-01', '2026-12-24T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO policy_assertions (id, name, src_zone, src_ip, dst_ip, protocol, dst_port, expected_action, enabled, notes, created_at, updated_at)
             VALUES ('saved-dns', 'IoT DNS allowed', 'opt4', '10.0.40.50', '10.0.10.2', 'udp', 53, 'pass', 1, 'Core DNS', '2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z')",
            [],
        )
        .unwrap();
    }

    let db_bytes_before = std::fs::read(&db_path).unwrap();
    let dns_rule_id = snap_b
        .rules
        .iter()
        .find(|r| r.description.to_lowercase().contains("dns") && r.floating)
        .unwrap()
        .id
        .clone();

    let requests = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": "ping-1", "method": "ping"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_snapshot_summary", "arguments": {"profile": "standard"}}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_zone_matrix", "arguments": {"src_zone": "IOT", "dst_zone": "SERVERS"}}}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "trace_packet", "arguments": {"ingress_interface": "IOT", "src_ip": "10.0.40.50", "dst_ip": "10.0.10.2", "protocol": "udp", "dst_port": 53}}}),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "list_findings", "arguments": {"profile": "standard"}}}),
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "diff_snapshots", "arguments": {"snapshot_a_id": 1, "snapshot_b_id": 2}}}),
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "run_whatif", "arguments": {"profile": "standard", "operations": [{"op": "disable", "rule_id": dns_rule_id}]}}}),
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "explain_rule", "arguments": {"rule_id": "i1000001-0000-0000-0000-000000000001"}}}),
        json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "run_assertions", "arguments": {"include_saved": true, "assertions": [{"name": "Ad-hoc IoT block", "src_zone": "opt4", "src_ip": "10.0.40.50", "dst_ip": "10.0.20.10", "protocol": "tcp", "dst_port": 443, "expected_action": "block"}]}}}),
        json!({"jsonrpc": "2.0", "id": 11, "method": "unknown/method"}),
    ];

    let db_arg = db_path.to_string_lossy().to_string();
    let (resps, stderr) = run_mcp_session(&["--mcp", "--db", &db_arg], &requests);

    // Notification produced NO response: 13 inputs - 1 notification = 12 responses
    assert_eq!(resps.len(), 12);
    assert!(stderr.contains("gateview --mcp ready"));

    // Verify ZERO decoy secrets appear anywhere in stdout or stderr
    let all_out = format!("{:?}\n{stderr}", resps);
    assert!(!all_out.contains(decoy_key_path));
    assert!(!all_out.contains("SUPER_SECRET_KEY_FILE"));
    assert!(!all_out.contains(decoy_webhook));
    assert!(!all_out.contains("SUPER_SECRET_WEBHOOK_TOKEN"));
    assert!(!all_out.contains(decoy_xml_pw));

    // Verify DB file is byte-for-byte unchanged (strict read-only guarantee)
    let db_bytes_after = std::fs::read(&db_path).unwrap();
    assert_eq!(db_bytes_before, db_bytes_after, "MCP server must never mutate SQLite");

    // 1. initialize
    assert_eq!(resps[0]["id"], 1);
    assert_eq!(resps[0]["result"]["serverInfo"]["name"], "gateview");
    // 2. ping preserves string id
    assert_eq!(resps[1]["id"], "ping-1");
    // 3. tools/list has all 9 tools (including get_exposure_board)
    let tools = resps[2]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 9);
    assert!(tools.iter().any(|t| t["name"] == "get_exposure_board"));
    // 4. get_snapshot_summary
    let summary = tool_payload(&resps[3]);
    assert_eq!(summary["hostname"], "sigma-core-fw");
    assert_eq!(summary["counts"]["assertions_passed"], 1);
    assert_eq!(summary["recent_snapshots"].as_array().unwrap().len(), 2);
    // 5. get_zone_matrix
    let mat = tool_payload(&resps[4]);
    assert_eq!(mat["returned_cells"], 1);
    assert_eq!(mat["cells"][0]["status"], "blocked");
    // 6. trace_packet
    let trace = tool_payload(&resps[5]);
    assert_eq!(trace["decision"], "pass");
    // 7. list_findings (active risk acceptance applied)
    let findings = tool_payload(&resps[6]);
    assert_eq!(findings["accepted_count"], 1);
    // 8. diff_snapshots
    let diff = tool_payload(&resps[7]);
    assert_eq!(diff["diff"]["modified_rules"].as_array().unwrap().len(), 1);
    // 9. run_whatif (disabling floating DNS pass regresses saved-dns PASS -> FAIL)
    let whatif = tool_payload(&resps[8]);
    assert_eq!(whatif["assertions_before"]["passed"], 1);
    assert_eq!(whatif["assertions_after"]["failed"], 1);
    assert_eq!(whatif["assertion_regressions"].as_array().unwrap().len(), 1);
    // 10. explain_rule
    let explained = tool_payload(&resps[9]);
    assert_eq!(explained["is_shadowed"], true);
    // 11. run_assertions (saved + ad-hoc both pass)
    let asrts = tool_payload(&resps[10]);
    assert_eq!(asrts["total"], 2);
    assert_eq!(asrts["passed"], 2);
    // 12. unknown method -> -32601
    assert_eq!(resps[11]["error"]["code"], -32601);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_snapshot_xml_flag_works_without_db_and_hides_local_path() {
    let dir = temp_dir("xml-only");
    let xml_path = dir.join("custom-firewall.xml");
    let complex_xml = include_str!("../../../fixtures/homelab-complex-test.xml");
    std::fs::write(&xml_path, complex_xml).unwrap();

    // Point GATEVIEW_DATA_DIR to an empty non-existent dir so no DB exists
    let missing_data_dir = dir.join("no-such-db-dir");
    let bin = env!("CARGO_BIN_EXE_gateview-server");
    let mut child = Command::new(bin)
        .env("GATEVIEW_DATA_DIR", &missing_data_dir)
        .args(["--mcp", "--snapshot-xml", xml_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn --mcp --snapshot-xml");

    {
        let stdin = child.stdin.as_mut().unwrap();
        let reqs = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_snapshot_summary", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "diff_snapshots", "arguments": {"snapshot_a_id": 1, "snapshot_b_id": 2}}}),
        ];
        for r in &reqs {
            writeln!(stdin, "{}", serde_json::to_string(r).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    // Must NOT create GATEVIEW_DATA_DIR or gateview.db!
    assert!(!missing_data_dir.exists(), "--mcp must never create data directories");

    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);

    let summary = tool_payload(&lines[0]);
    assert_eq!(summary["hostname"], "sigma-core-fw");
    assert_eq!(summary["source"], "xml:custom-firewall.xml");
    assert!(
        !summary["source"]
            .as_str()
            .unwrap()
            .contains(&dir.to_string_lossy().to_string()),
        "source label must not leak full local directory path"
    );
    // diff_snapshots gracefully returns isError=true when no DB exists
    assert_eq!(lines[1]["result"]["isError"], true);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_exposure_board_and_hostname_enrichment_readonly_and_redacts_host_notes() {
    let dir = temp_dir("exposure-hosts");
    let db_path = dir.join("gateview.db");

    let complex_xml = include_str!("../../../fixtures/homelab-complex-test.xml");
    let snap = pf_core::parse_xml::parse_config_xml(
        complex_xml,
        "xml:homelab-complex-test.xml",
        "2026-12-24T00:00:00Z",
    )
    .unwrap();
    let decoy_host_note = "SUPER_SECRET_HOST_NOTE_7777";

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
             CREATE TABLE snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_name TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL,
                platform TEXT NOT NULL,
                source TEXT NOT NULL,
                captured_at TEXT NOT NULL,
                rule_count INTEGER NOT NULL,
                iface_count INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                raw_xml TEXT
             );
             CREATE TABLE host_directory (
                ip TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                domain TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'import_json',
                mac TEXT,
                notes TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
             );
             INSERT INTO schema_migrations VALUES (1, 'initial_schema_v1', '2026-12-22T00:00:00Z');
             INSERT INTO schema_migrations VALUES (2, 'policy_assertions_v2', '2026-12-24T00:00:00Z');
             INSERT INTO schema_migrations VALUES (3, 'host_directory_v3', '2026-12-24T00:00:00Z');
             PRAGMA user_version = 3;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO snapshots (client_name, hostname, platform, source, captured_at, rule_count, iface_count, payload_json, raw_xml)
             VALUES ('Lab', ?1, 'opnsense', 'xml:homelab.xml', '2026-12-24T00:00:00Z', ?2, ?3, ?4, NULL)",
            params![
                snap.hostname,
                snap.rules.len() as i64,
                snap.interfaces.len() as i64,
                serde_json::to_string(&snap).unwrap()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO host_directory (ip, hostname, domain, source, mac, notes, updated_at)
             VALUES ('10.0.20.10', 'reverse-proxy', 'sigmalabs.internal', 'import_json', NULL, ?1, '2026-12-24T00:00:00Z'),
                    ('10.0.10.2', 'pihole-01', 'sigmalabs.internal', 'import_json', NULL, ?1, '2026-12-24T00:00:00Z')",
            params![decoy_host_note],
        )
        .unwrap();
    }

    let db_bytes_before = std::fs::read(&db_path).unwrap();
    let requests = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_exposure_board", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "trace_packet", "arguments": {"ingress_interface": "IOT", "src_ip": "10.0.40.50", "dst_ip": "10.0.10.2", "protocol": "udp", "dst_port": 53}}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "explain_rule", "arguments": {"rule_id": "w1000001-0000-0000-0000-000000000001"}}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_exposure_board", "arguments": {"risk_tier": "bogus"}}}),
    ];
    let db_arg = db_path.to_string_lossy().to_string();
    let (resps, stderr) = run_mcp_session(&["--mcp", "--db", &db_arg], &requests);
    assert_eq!(resps.len(), 4);

    // Strictly read-only DB + zero leakage of host notes
    assert_eq!(db_bytes_before, std::fs::read(&db_path).unwrap());
    let all_out = format!("{:?}\n{stderr}", resps);
    assert!(!all_out.contains(decoy_host_note), "host_directory.notes must not leak via MCP");

    let board = tool_payload(&resps[0]);
    assert!(board["summary"]["active_paths"].as_u64().unwrap() >= 4);
    let proxy_path = board["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["target"] == "10.0.20.10")
        .expect("ReverseProxy path in exposure board");
    assert_eq!(proxy_path["target_hosts"][0]["hostname"], "reverse-proxy");

    let trace = tool_payload(&resps[1]);
    assert_eq!(trace["decision"], "pass");
    assert_eq!(trace["dst_host"]["hostname"], "pihole-01");

    let exp = tool_payload(&resps[2]);
    assert_eq!(exp["resolved_dst_hosts"][0]["hostname"], "reverse-proxy");

    // Invalid risk_tier returns JSON-RPC -32602
    assert_eq!(resps[3]["error"]["code"], -32602);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_remains_strictly_readonly_with_zero_live_push_or_mutation_tools() {
    let requests = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "push_apply", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "push_confirm", "arguments": {}}}),
    ];
    let (resps, _stderr) = run_mcp_session(&["--mcp"], &requests);
    assert_eq!(resps.len(), 3);

    let tools = resps[0]["result"]["tools"]
        .as_array()
        .expect("tools/list array");
    for tool in tools {
        let name = tool["name"].as_str().unwrap_or("");
        assert!(
            !name.contains("push")
                && !name.contains("apply")
                && !name.contains("write")
                && !name.contains("delete")
                && !name.contains("mutate")
                && !name.contains("rollback"),
            "MCP must remain strictly read-only; unexpected tool '{name}'"
        );
    }

    // Attempting to invoke any push tool returns JSON-RPC -32602 Unknown tool
    assert_eq!(resps[1]["error"]["code"], -32602);
    assert_eq!(resps[2]["error"]["code"], -32602);
}

#[test]
fn mcp_snapshot_config_supports_all_new_vendors_readonly() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixtures_dir = manifest_dir.join("../../fixtures");
    let cases: &[(&str, &str, bool)] = &[
        ("unifi-zbf-sample.json", "unifi", true),
        ("mikrotik-sample.rsc", "mikrotik", true),
        ("edgerouter-sample.boot", "edgeos", true),
        ("proxmox-sample.fw", "proxmox", false),
        ("nftables-sample.nft", "nftables", false),
        ("tailscale-policy-sample.hujson", "tailscale", false),
    ];

    for (fname, expected_platform, has_external_wan) in cases {
        let cfg_path = fixtures_dir.join(fname);
        let cfg_arg = cfg_path.to_string_lossy().to_string();
        let requests = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_snapshot_summary", "arguments": {"profile": "standard"}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_zone_matrix", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_exposure_board", "arguments": {}}}),
        ];
        let (resps, _stderr) = run_mcp_session(&["--mcp", "--snapshot-config", &cfg_arg], &requests);
        assert_eq!(resps.len(), 3, "Failed MCP session for {fname}");

        let summary = tool_payload(&resps[0]);
        assert_eq!(summary["platform"], *expected_platform, "fixture={fname}");
        assert!(
            !summary["source"].as_str().unwrap_or("").contains("fixtures/"),
            "MCP source must hide local filesystem path for {fname}: {}",
            summary["source"]
        );

        let matrix = tool_payload(&resps[1]);
        assert!(matrix["zones"].as_array().unwrap().len() >= 2, "fixture={fname}");

        let exposure = tool_payload(&resps[2]);
        if *has_external_wan {
            assert!(
                !exposure["external_interfaces"].as_array().unwrap().is_empty(),
                "Router fixture {fname} should detect external interface"
            );
        } else {
            assert!(
                exposure["external_interfaces"].as_array().unwrap().is_empty(),
                "Host/overlay fixture {fname} must not fabricate WAN interfaces"
            );
            assert_eq!(exposure["summary"]["total_paths"], 0, "fixture={fname}");
        }
    }
}

#[test]
fn mcp_ignores_non_loopback_http_bind_and_exposes_no_gitops_or_auth_mutations() {
    let bin = env!("CARGO_BIN_EXE_gateview-server");
    let mut child = Command::new(bin)
        .args(["--mcp"])
        .env("GATEVIEW_BIND", "0.0.0.0:8787")
        .env_remove("GATEVIEW_AUTH_TOKEN")
        .env_remove("GATEVIEW_TRUST_PROXY_USER_HEADER")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gateview-server --mcp with non-loopback GATEVIEW_BIND");

    let requests = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "gitops_commit", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "gitops_push", "arguments": {}}}),
    ];
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        for r in &requests {
            writeln!(stdin, "{}", serde_json::to_string(r).unwrap()).unwrap();
        }
    }
    let output = child.wait_with_output().expect("wait mcp");
    assert!(
        output.status.success(),
        "--mcp must NOT require GATEVIEW_AUTH_TOKEN even when GATEVIEW_BIND=0.0.0.0:8787; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let resps: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(resps.len(), 3);
    let tools = resps[0]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 9);
    for t in tools {
        let name = t["name"].as_str().unwrap().to_lowercase();
        assert!(
            !name.contains("gitops")
                && !name.contains("auth")
                && !name.contains("commit")
                && !name.contains("push")
                && !name.contains("login"),
            "MCP must remain strictly read-only; unexpected tool '{name}'"
        );
    }
    assert_eq!(resps[1]["error"]["code"], -32602);
    assert_eq!(resps[2]["error"]["code"], -32602);
}
