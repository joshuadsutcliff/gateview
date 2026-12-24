use crate::db::{SnapshotDb, SnapshotSummary};
use crate::{SAMPLE_XML, compute_whatif};
use chrono::Utc;
use pf_core::assertions::{
    AssertionReport, PolicyAssertion, PolicyAssertionInput, evaluate_assertions,
    resolve_ingress_zone, validate_assertion_input,
};
use pf_core::audit::{audit_snapshot_with_profile, explain_rule};
use pf_core::diff::diff_snapshots;
use pf_core::eval::simulate_packet;
use pf_core::exposure::{ExposureRiskTier, build_exposure_board};
use pf_core::hosts::{HostDirectory, HostRecord};
use pf_core::matrix::build_zone_matrix;
use pf_core::model::{ComplianceProfile, FirewallSnapshot, PacketQuery, RiskAcceptance, Severity};
use pf_core::parse_config::parse_firewall_config;
use pf_core::parse_xml::parse_config_xml;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const MAX_XML_BYTES: u64 = 32 * 1024 * 1024;
const MAX_RPC_LINE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];

#[derive(Debug, Clone, Default)]
pub struct McpOptions {
    pub snapshot_xml: Option<PathBuf>,
    pub snapshot_config: Option<PathBuf>,
    pub db_path: Option<PathBuf>,
}

impl McpOptions {
    pub fn snapshot_override(&self) -> Option<(&Path, &'static str)> {
        if let Some(ref p) = self.snapshot_config {
            Some((p.as_path(), "--snapshot-config"))
        } else if let Some(ref p) = self.snapshot_xml {
            Some((p.as_path(), "--snapshot-xml"))
        } else {
            None
        }
    }
}

pub struct McpServer {
    db: Option<SnapshotDb>,
    active_id: Option<i64>,
    active: FirewallSnapshot,
}

impl McpServer {
    pub fn from_options(opts: &McpOptions) -> Result<Self, String> {
        let db = if let Some(ref db_path) = opts.db_path {
            if !db_path.exists() {
                return Err(format!(
                    "SQLite database not found at --db path: {}",
                    db_path.display()
                ));
            }
            SnapshotDb::open_read_only_at(db_path)?
        } else if opts.snapshot_override().is_some() {
            // Standalone --snapshot-config / --snapshot-xml mode stays completely isolated from any local DB unless --db is explicitly provided.
            None
        } else {
            SnapshotDb::open_read_only_default_if_exists()?
        };

        let (active_id, active) = if let Some((cfg_path, flag_name)) = opts.snapshot_override() {
            let snap = load_snapshot_config_file(cfg_path, flag_name)?;
            (None, snap)
        } else if let Some(ref ro_db) = db {
            let snaps = ro_db.list()?;
            if let Some(latest) = snaps.first() {
                if let Some(snap) = ro_db.get(latest.id)? {
                    (Some(latest.id), snap)
                } else {
                    (None, parse_embedded_sample()?)
                }
            } else {
                (None, parse_embedded_sample()?)
            }
        } else {
            (None, parse_embedded_sample()?)
        };

        Ok(Self {
            db,
            active_id,
            active,
        })
    }

    fn load_acceptances(&self) -> Vec<RiskAcceptance> {
        self.db
            .as_ref()
            .and_then(|d| d.list_acceptances().ok())
            .unwrap_or_default()
    }

    fn load_saved_assertions(&self) -> Vec<PolicyAssertion> {
        self.db
            .as_ref()
            .and_then(|d| d.list_assertions().ok())
            .unwrap_or_default()
    }

    fn load_recent_snapshots(&self) -> Vec<SnapshotSummary> {
        self.db
            .as_ref()
            .and_then(|d| d.list().ok())
            .map(|mut v| {
                v.truncate(20);
                v
            })
            .unwrap_or_default()
    }

    fn load_merged_hosts(&self) -> HostDirectory {
        let db_hosts: Vec<HostRecord> = self
            .db
            .as_ref()
            .and_then(|d| d.list_hosts().ok())
            .unwrap_or_default();
        HostDirectory::merge(&self.active.hosts, &db_hosts)
    }

    pub fn handle_message(&self, line: &str) -> Option<Value> {
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return Some(rpc_error(
                    Value::Null,
                    -32700,
                    &format!("Parse error: {e}"),
                ));
            }
        };

        let Some(obj) = req.as_object() else {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: expected JSON object",
            ));
        };

        let id_opt = obj.get("id").cloned();
        let is_notification = id_opt.is_none();

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return if is_notification {
                None
            } else {
                Some(rpc_error(
                    id_opt.unwrap_or(Value::Null),
                    -32600,
                    "Invalid Request: jsonrpc must be '2.0'",
                ))
            };
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return if is_notification {
                None
            } else {
                Some(rpc_error(
                    id_opt.unwrap_or(Value::Null),
                    -32600,
                    "Invalid Request: missing method",
                ))
            };
        };

        // Standard JSON-RPC notifications (messages omitting `id`) emit no response.
        if is_notification {
            return None;
        }

        let id = id_opt.unwrap_or(Value::Null);
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_PROTOCOL_VERSION);
                let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
                    requested
                } else {
                    DEFAULT_PROTOCOL_VERSION
                };
                Some(rpc_result(
                    id,
                    json!({
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "gateview",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                ))
            }
            "ping" => Some(rpc_result(id, json!({}))),
            "tools/list" => Some(rpc_result(id, json!({ "tools": tool_definitions() }))),
            "tools/call" => Some(self.handle_tool_call(id, params)),
            other => Some(rpc_error(
                id,
                -32601,
                &format!("Method not found: {other}"),
            )),
        }
    }

    fn handle_tool_call(&self, id: Value, params: Value) -> Value {
        let Some(obj) = params.as_object() else {
            return rpc_error(id, -32602, "Invalid params: expected object");
        };
        let Some(tool_name) = obj.get("name").and_then(Value::as_str) else {
            return rpc_error(id, -32602, "Invalid params: missing tool name");
        };
        let args = match obj.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v) if v.is_object() => v.clone(),
            Some(_) => return rpc_error(id, -32602, "Invalid params: arguments must be an object"),
        };

        let outcome: Result<Value, ToolError> = match tool_name {
            "get_snapshot_summary" => self.tool_get_snapshot_summary(args),
            "get_zone_matrix" => self.tool_get_zone_matrix(args),
            "trace_packet" => self.tool_trace_packet(args),
            "list_findings" => self.tool_list_findings(args),
            "diff_snapshots" => self.tool_diff_snapshots(args),
            "run_whatif" => self.tool_run_whatif(args),
            "explain_rule" => self.tool_explain_rule(args),
            "run_assertions" => self.tool_run_assertions(args),
            "get_exposure_board" => self.tool_get_exposure_board(args),
            other => return rpc_error(id, -32602, &format!("Unknown tool: {other}")),
        };

        match outcome {
            Ok(payload) => {
                let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
                rpc_result(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    }),
                )
            }
            Err(ToolError::InvalidParams(msg)) => rpc_error(id, -32602, &msg),
            Err(ToolError::Domain(msg)) => rpc_result(
                id,
                json!({
                    "content": [{ "type": "text", "text": msg }],
                    "isError": true
                }),
            ),
        }
    }

    fn tool_get_snapshot_summary(&self, args: Value) -> Result<Value, ToolError> {
        let p: SummaryArgs = parse_args(args)?;
        let profile = parse_profile_strict(p.profile.as_deref())?;
        let now_date = Utc::now().format("%Y-%m-%d").to_string();
        let acceptances = self.load_acceptances();
        let audit = audit_snapshot_with_profile(&self.active, &profile, &acceptances, &now_date);
        let assertions = self.load_saved_assertions();
        let assertion_report = evaluate_assertions(&self.active, &assertions);
        let recent_snapshots = self.load_recent_snapshots();

        let findings_open = audit.findings.iter().filter(|f| !f.accepted).count();
        Ok(json!({
            "snapshot_id": self.active_id,
            "hostname": self.active.hostname,
            "platform": self.active.platform,
            "source": self.active.source,
            "captured_at": self.active.captured_at,
            "compliance_profile": audit.profile,
            "compliance_score": audit.score,
            "counts": {
                "total_rules": audit.total_rules,
                "enabled_rules": audit.enabled_rules,
                "automatic_rules": audit.automatic_rules,
                "interfaces": self.active.interfaces.len(),
                "aliases": self.active.aliases.len(),
                "nat_rules": self.active.nat_rules.len(),
                "findings_total": audit.findings.len(),
                "findings_open": findings_open,
                "findings_accepted": audit.accepted_count,
                "assertions_total": assertion_report.total,
                "assertions_passed": assertion_report.passed,
                "assertions_failed": assertion_report.failed,
                "assertions_skipped": assertion_report.skipped,
            },
            "recent_snapshots": recent_snapshots
        }))
    }

    fn tool_get_zone_matrix(&self, args: Value) -> Result<Value, ToolError> {
        let p: MatrixArgs = parse_args(args)?;
        let matrix = build_zone_matrix(&self.active);

        let src_filter = p
            .src_zone
            .as_deref()
            .map(|z| resolve_zone_filter(&self.active, z));
        let dst_filter = p
            .dst_zone
            .as_deref()
            .map(|z| resolve_zone_filter(&self.active, z));
        let status_filter = match p.status.as_deref() {
            None => None,
            Some(s) => {
                let norm = s.trim().to_ascii_lowercase();
                match norm.as_str() {
                    "allowall" | "allowpartial" | "blocked" | "implicitdeny" => Some(norm),
                    other => {
                        return Err(ToolError::InvalidParams(format!(
                            "Invalid status '{other}': must be allowall, allowpartial, blocked, or implicitdeny"
                        )));
                    }
                }
            }
        };

        let cells: Vec<_> = matrix
            .cells
            .into_iter()
            .filter(|c| {
                if let Some(ref sf) = src_filter
                    && !c.src_zone.eq_ignore_ascii_case(sf)
                {
                    return false;
                }
                if let Some(ref df) = dst_filter
                    && !c.dst_zone.eq_ignore_ascii_case(df)
                {
                    return false;
                }
                if let Some(ref st) = status_filter {
                    let cell_st = format!("{:?}", c.status).to_ascii_lowercase();
                    if &cell_st != st {
                        return false;
                    }
                }
                true
            })
            .collect();

        Ok(json!({
            "zones": matrix.zones,
            "returned_cells": cells.len(),
            "cells": cells
        }))
    }

    fn tool_trace_packet(&self, args: Value) -> Result<Value, ToolError> {
        let p: TracePacketArgs = parse_args(args)?;
        let proto = p.protocol.trim().to_ascii_lowercase();
        if !matches!(proto.as_str(), "tcp" | "udp" | "icmp") {
            return Err(ToolError::InvalidParams(format!(
                "Invalid protocol '{proto}': must be tcp, udp, or icmp"
            )));
        }
        let src_ip: IpAddr = p
            .src_ip
            .trim()
            .parse()
            .map_err(|_| ToolError::Domain(format!("Invalid src_ip '{}'", p.src_ip)))?;
        let dst_ip: IpAddr = p
            .dst_ip
            .trim()
            .parse()
            .map_err(|_| ToolError::Domain(format!("Invalid dst_ip '{}'", p.dst_ip)))?;
        if src_ip.is_ipv4() != dst_ip.is_ipv4() {
            return Err(ToolError::Domain(
                "Address family mismatch between src_ip and dst_ip".to_string(),
            ));
        }
        if let Some(port) = p.dst_port {
            if port == 0 {
                return Err(ToolError::InvalidParams(
                    "dst_port must be between 1 and 65535".to_string(),
                ));
            }
            if proto == "icmp" {
                return Err(ToolError::InvalidParams(
                    "dst_port is not valid for icmp protocol".to_string(),
                ));
            }
        }
        if let Some(port) = p.src_port {
            if port == 0 {
                return Err(ToolError::InvalidParams(
                    "src_port must be between 1 and 65535".to_string(),
                ));
            }
            if proto == "icmp" {
                return Err(ToolError::InvalidParams(
                    "src_port is not valid for icmp protocol".to_string(),
                ));
            }
        }

        let ingress = resolve_ingress_zone(&self.active, &p.ingress_interface)
            .map_err(ToolError::Domain)?;
        let query = PacketQuery {
            ingress_interface: ingress,
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            protocol: proto,
            dst_port: p.dst_port,
            src_port: p.src_port,
        };
        let sim = simulate_packet(&self.active, &query).map_err(ToolError::Domain)?;
        let mut out = serde_json::to_value(&sim).map_err(|e| ToolError::Domain(e.to_string()))?;
        let host_dir = self.load_merged_hosts();
        if let Some(obj) = out.as_object_mut() {
            if let Some(h) = host_dir.lookup_public(&query.src_ip) {
                obj.insert(
                    "src_host".to_string(),
                    serde_json::to_value(h).unwrap_or(Value::Null),
                );
            }
            if let Some(h) = host_dir.lookup_public(&query.dst_ip) {
                obj.insert(
                    "dst_host".to_string(),
                    serde_json::to_value(h).unwrap_or(Value::Null),
                );
            }
            if let Some(ref nm) = sim.nat_match
                && let Some(h) = host_dir.lookup_public(&nm.rewritten_dst)
            {
                obj.insert(
                    "rewritten_dst_host".to_string(),
                    serde_json::to_value(h).unwrap_or(Value::Null),
                );
            }
        }
        Ok(out)
    }

    fn tool_list_findings(&self, args: Value) -> Result<Value, ToolError> {
        let p: ListFindingsArgs = parse_args(args)?;
        let profile = parse_profile_strict(p.profile.as_deref())?;
        let severity_filter = match p.severity.as_deref() {
            None => None,
            Some(s) => match s.trim().to_ascii_lowercase().as_str() {
                "critical" => Some(Severity::Critical),
                "high" => Some(Severity::High),
                "medium" => Some(Severity::Medium),
                "low" => Some(Severity::Low),
                "info" => Some(Severity::Info),
                other => {
                    return Err(ToolError::InvalidParams(format!(
                        "Invalid severity '{other}': must be critical, high, medium, low, or info"
                    )));
                }
            },
        };
        let include_accepted = p.include_accepted.unwrap_or(true);
        let now_date = Utc::now().format("%Y-%m-%d").to_string();
        let acceptances = self.load_acceptances();
        let report = audit_snapshot_with_profile(&self.active, &profile, &acceptances, &now_date);

        let total_findings = report.findings.len();
        let findings: Vec<_> = report
            .findings
            .into_iter()
            .filter(|f| {
                if !include_accepted && f.accepted {
                    return false;
                }
                if let Some(ref sev) = severity_filter
                    && &f.severity != sev
                {
                    return false;
                }
                true
            })
            .collect();

        Ok(json!({
            "profile": report.profile,
            "score": report.score,
            "total_findings": total_findings,
            "accepted_count": report.accepted_count,
            "returned_count": findings.len(),
            "findings": findings
        }))
    }

    fn tool_diff_snapshots(&self, args: Value) -> Result<Value, ToolError> {
        let p: DiffSnapshotsArgs = parse_args(args)?;
        let Some(ref ro_db) = self.db else {
            return Err(ToolError::Domain(
                "No Gateview SQLite database found; diff_snapshots requires saved snapshots."
                    .to_string(),
            ));
        };
        let old = ro_db
            .get(p.snapshot_a_id)
            .map_err(ToolError::Domain)?
            .ok_or_else(|| {
                ToolError::Domain(format!("Snapshot {} not found", p.snapshot_a_id))
            })?;
        let new = ro_db
            .get(p.snapshot_b_id)
            .map_err(ToolError::Domain)?
            .ok_or_else(|| {
                ToolError::Domain(format!("Snapshot {} not found", p.snapshot_b_id))
            })?;
        let diff = diff_snapshots(&old, &new);
        Ok(json!({
            "snapshot_a_id": p.snapshot_a_id,
            "snapshot_b_id": p.snapshot_b_id,
            "diff": diff
        }))
    }

    fn tool_run_whatif(&self, args: Value) -> Result<Value, ToolError> {
        let p: RunWhatIfArgs = parse_args(args)?;
        if p.operations.is_empty() {
            return Err(ToolError::InvalidParams(
                "operations must contain at least one rule mutation".to_string(),
            ));
        }
        if p.operations.len() > 200 {
            return Err(ToolError::InvalidParams(
                "operations exceeds maximum of 200 mutations".to_string(),
            ));
        }
        let profile = parse_profile_strict(p.profile.as_deref())?;
        let mut working_rules = self.active.rules.clone();

        for (idx, op) in p.operations.iter().enumerate() {
            let kind = op.op.trim().to_ascii_lowercase();
            let pos = working_rules
                .iter()
                .position(|r| r.id == op.rule_id)
                .ok_or_else(|| {
                    ToolError::Domain(format!(
                        "Operation #{}: rule_id '{}' not found",
                        idx + 1,
                        op.rule_id
                    ))
                })?;

            match kind.as_str() {
                "toggle" => working_rules[pos].enabled = !working_rules[pos].enabled,
                "enable" => working_rules[pos].enabled = true,
                "disable" => working_rules[pos].enabled = false,
                "delete" => {
                    working_rules.remove(pos);
                }
                "reorder" => {
                    let target_order = op.new_order.ok_or_else(|| {
                        ToolError::InvalidParams(format!(
                            "Operation #{}: 'reorder' requires new_order (1-based)",
                            idx + 1
                        ))
                    })?;
                    if target_order == 0 || target_order > working_rules.len() {
                        return Err(ToolError::Domain(format!(
                            "Operation #{}: new_order {} out of range 1..={}",
                            idx + 1,
                            target_order,
                            working_rules.len()
                        )));
                    }
                    let rule = working_rules.remove(pos);
                    working_rules.insert(target_order - 1, rule);
                }
                other => {
                    return Err(ToolError::InvalidParams(format!(
                        "Operation #{}: invalid op '{other}' (expected toggle, enable, disable, delete, or reorder)",
                        idx + 1
                    )));
                }
            }
            for (i, r) in working_rules.iter_mut().enumerate() {
                r.order = i + 1;
            }
        }

        let assertions = if let Some(ad_hoc) = p.assertions {
            validate_adhoc_assertions(ad_hoc, &[])?
        } else {
            self.load_saved_assertions()
        };

        let acceptances = self.load_acceptances();
        let now_date = Utc::now().format("%Y-%m-%d").to_string();
        let res = compute_whatif(
            &self.active,
            working_rules,
            &std::collections::HashMap::new(),
            &profile,
            &acceptances,
            &assertions,
            &now_date,
        );
        serde_json::to_value(res).map_err(|e| ToolError::Domain(e.to_string()))
    }

    fn tool_explain_rule(&self, args: Value) -> Result<Value, ToolError> {
        let p: ExplainRuleArgs = parse_args(args)?;
        if p.rule_id.as_deref().map(str::trim).unwrap_or("").is_empty() && p.order.is_none() {
            return Err(ToolError::InvalidParams(
                "Provide at least one of rule_id or order".to_string(),
            ));
        }
        let profile = parse_profile_strict(p.profile.as_deref())?;
        let acceptances = self.load_acceptances();
        let now_date = Utc::now().format("%Y-%m-%d").to_string();
        let exp = explain_rule(
            &self.active,
            p.rule_id.as_deref(),
            p.order,
            &profile,
            &acceptances,
            &now_date,
        )
        .map_err(ToolError::Domain)?;
        let mut out = serde_json::to_value(&exp).map_err(|e| ToolError::Domain(e.to_string()))?;
        let host_dir = self.load_merged_hosts();
        if let Some(obj) = out.as_object_mut() {
            let src_hosts = host_dir.resolve_in_cidrs(&exp.resolved_src.cidrs);
            if !src_hosts.is_empty() {
                obj.insert(
                    "resolved_src_hosts".to_string(),
                    serde_json::to_value(src_hosts).unwrap_or(Value::Null),
                );
            }
            let dst_hosts = host_dir.resolve_in_cidrs(&exp.resolved_dst.cidrs);
            if !dst_hosts.is_empty() {
                obj.insert(
                    "resolved_dst_hosts".to_string(),
                    serde_json::to_value(dst_hosts).unwrap_or(Value::Null),
                );
            }
        }
        Ok(out)
    }

    fn tool_get_exposure_board(&self, args: Value) -> Result<Value, ToolError> {
        let p: ExposureBoardArgs = parse_args(args)?;
        let tier_filter = match p.risk_tier.as_deref() {
            None => None,
            Some(raw) => Some(ExposureRiskTier::from_str_strict(raw).map_err(ToolError::InvalidParams)?),
        };
        let include_unpermitted_nat = p.include_unpermitted_nat.unwrap_or(true);
        let host_dir = self.load_merged_hosts();
        let mut board = build_exposure_board(&self.active, &host_dir);
        let nat_avail = board.summary.nat_data_available;
        board.paths.retain(|path| {
            if !include_unpermitted_nat && !path.filter_permitted {
                return false;
            }
            if let Some(ref tf) = tier_filter
                && &path.risk_tier != tf
            {
                return false;
            }
            true
        });
        board.summary = pf_core::exposure::recompute_exposure_summary(&board.paths, nat_avail);
        serde_json::to_value(board).map_err(|e| ToolError::Domain(e.to_string()))
    }

    fn tool_run_assertions(&self, args: Value) -> Result<Value, ToolError> {
        let p: RunAssertionsArgs = parse_args(args)?;
        let include_saved = p.include_saved.unwrap_or(p.assertions.is_none());
        let mut list = Vec::new();
        if include_saved {
            list.extend(self.load_saved_assertions());
        }
        if let Some(ad_hoc) = p.assertions {
            list.extend(validate_adhoc_assertions(ad_hoc, &list)?);
        }
        let report: AssertionReport = evaluate_assertions(&self.active, &list);
        serde_json::to_value(report).map_err(|e| ToolError::Domain(e.to_string()))
    }
}

pub fn run_mcp_stdio(opts: McpOptions) -> Result<(), String> {
    let server = McpServer::from_options(&opts)?;
    eprintln!(
        "gateview --mcp ready (read-only stdio; host={}, rules={})",
        server.active.hostname,
        server.active.rules.len()
    );
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve_mcp_io(&server, stdin.lock(), stdout.lock())
}

pub fn serve_mcp_io<R: BufRead, W: Write>(
    server: &McpServer,
    mut reader: R,
    mut writer: W,
) -> Result<(), String> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let mut total_read = 0usize;
        let mut oversized = false;
        loop {
            let chunk = reader
                .fill_buf()
                .map_err(|e| format!("MCP stdin read error: {e}"))?;
            if chunk.is_empty() {
                break;
            }
            if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
                let take_len = nl_pos + 1;
                if total_read + take_len <= MAX_RPC_LINE_BYTES {
                    buf.extend_from_slice(&chunk[..take_len]);
                } else {
                    oversized = true;
                }
                total_read += take_len;
                reader.consume(take_len);
                break;
            } else {
                let len = chunk.len();
                if total_read + len <= MAX_RPC_LINE_BYTES {
                    buf.extend_from_slice(chunk);
                } else {
                    oversized = true;
                }
                total_read += len;
                reader.consume(len);
            }
        }

        if total_read == 0 {
            break; // Clean EOF
        }

        if oversized {
            let err = rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: JSON-RPC message exceeds maximum line size",
            );
            write_json_line(&mut writer, &err)?;
            continue;
        }

        let line = match std::str::from_utf8(&buf) {
            Ok(s) => s.trim(),
            Err(_) => {
                let err = rpc_error(Value::Null, -32700, "Parse error: invalid UTF-8");
                write_json_line(&mut writer, &err)?;
                continue;
            }
        };

        if line.is_empty() {
            continue;
        }

        if let Some(resp) = server.handle_message(line) {
            write_json_line(&mut writer, &resp)?;
        }
    }
    Ok(())
}

fn write_json_line<W: Write>(writer: &mut W, val: &Value) -> Result<(), String> {
    let serialized =
        serde_json::to_string(val).map_err(|e| format!("MCP JSON serialize error: {e}"))?;
    writeln!(writer, "{serialized}").map_err(|e| format!("MCP stdout write error: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("MCP stdout flush error: {e}"))?;
    Ok(())
}

fn load_snapshot_config_file(path: &Path, flag_name: &str) -> Result<FirewallSnapshot, String> {
    use std::io::Read;

    let file = std::fs::File::open(path)
        .map_err(|e| format!("Failed opening {flag_name} {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed reading metadata for {flag_name} {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{flag_name} path is not a regular file: {}",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_XML_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading {flag_name} {}: {e}", path.display()))?;
    if (buf.len() as u64) > MAX_XML_BYTES {
        return Err(format!(
            "{flag_name} exceeds maximum allowed size of {} bytes",
            MAX_XML_BYTES
        ));
    }
    let raw = String::from_utf8(buf)
        .map_err(|_| format!("{flag_name} must be valid UTF-8"))?;
    let basename = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("config");
    parse_firewall_config(&raw, basename, "", &Utc::now().to_rfc3339())
        .map_err(|e| format!("Failed parsing {flag_name}: {e}"))
}

fn parse_embedded_sample() -> Result<FirewallSnapshot, String> {
    parse_config_xml(
        SAMPLE_XML,
        "fixture:opnsense-sample.xml",
        &Utc::now().to_rfc3339(),
    )
    .map_err(|e| format!("Embedded sample fixture invalid: {e}"))
}

fn resolve_zone_filter(snap: &FirewallSnapshot, raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("any") {
        return "any".to_string();
    }
    if let Some(iface) = snap
        .interfaces
        .iter()
        .find(|i| i.id.eq_ignore_ascii_case(trimmed) || i.name.eq_ignore_ascii_case(trimmed))
    {
        return iface.id.to_lowercase();
    }
    trimmed.to_lowercase()
}

fn validate_adhoc_assertions(
    inputs: Vec<PolicyAssertionInput>,
    existing: &[PolicyAssertion],
) -> Result<Vec<PolicyAssertion>, ToolError> {
    if inputs.len() > pf_core::assertions::MAX_ASSERTIONS_BATCH {
        return Err(ToolError::InvalidParams(format!(
            "Too many assertions: maximum is {}",
            pf_core::assertions::MAX_ASSERTIONS_BATCH
        )));
    }
    let mut seen: std::collections::HashSet<String> =
        existing.iter().map(|a| a.id.clone()).collect();
    let mut out = Vec::with_capacity(inputs.len());
    let mut seq = 1usize;
    for (idx, item) in inputs.into_iter().enumerate() {
        let fb = loop {
            let candidate = format!("adhoc-{seq}");
            seq += 1;
            if !seen.contains(&candidate) {
                break candidate;
            }
        };
        let v = validate_assertion_input(item, Some(&fb))
            .map_err(|e| ToolError::InvalidParams(format!("Assertion #{}: {e}", idx + 1)))?;
        if !seen.insert(v.id.clone()) {
            return Err(ToolError::InvalidParams(format!(
                "Duplicate assertion id '{}' in request",
                v.id
            )));
        }
        out.push(v);
    }
    Ok(out)
}

fn parse_profile_strict(raw: Option<&str>) -> Result<ComplianceProfile, ToolError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(ComplianceProfile::Standard),
        Some(s) => match s.to_ascii_lowercase().as_str() {
            "standard" => Ok(ComplianceProfile::Standard),
            "cyber_insurance" | "cyber-insurance" => Ok(ComplianceProfile::CyberInsurance),
            "cis" => Ok(ComplianceProfile::Cis),
            "pci_dss" | "pci-dss" => Ok(ComplianceProfile::PciDss),
            other => Err(ToolError::InvalidParams(format!(
                "Invalid profile '{other}': must be standard, cyber_insurance, cis, or pci_dss"
            ))),
        },
    }
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, ToolError> {
    serde_json::from_value(args).map_err(|e| ToolError::InvalidParams(format!("Invalid params: {e}")))
}

enum ToolError {
    InvalidParams(String),
    Domain(String),
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SummaryArgs {
    #[serde(default)]
    profile: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MatrixArgs {
    #[serde(default)]
    src_zone: Option<String>,
    #[serde(default)]
    dst_zone: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TracePacketArgs {
    ingress_interface: String,
    src_ip: String,
    dst_ip: String,
    protocol: String,
    #[serde(default)]
    dst_port: Option<u16>,
    #[serde(default)]
    src_port: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFindingsArgs {
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    include_accepted: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffSnapshotsArgs {
    snapshot_a_id: i64,
    snapshot_b_id: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WhatIfOperation {
    op: String,
    rule_id: String,
    #[serde(default)]
    new_order: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunWhatIfArgs {
    operations: Vec<WhatIfOperation>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    assertions: Option<Vec<PolicyAssertionInput>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainRuleArgs {
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    order: Option<usize>,
    #[serde(default)]
    profile: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunAssertionsArgs {
    #[serde(default)]
    assertions: Option<Vec<PolicyAssertionInput>>,
    #[serde(default)]
    include_saved: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposureBoardArgs {
    #[serde(default)]
    risk_tier: Option<String>,
    #[serde(default)]
    include_unpermitted_nat: Option<bool>,
}

fn assertion_input_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "src_zone", "src_ip", "dst_ip", "protocol", "expected_action"],
        "properties": {
            "id": { "type": "string", "maxLength": 128 },
            "name": { "type": "string", "minLength": 1, "maxLength": 200 },
            "src_zone": { "type": "string", "minLength": 1, "maxLength": 64 },
            "src_ip": { "type": "string" },
            "dst_ip": { "type": "string" },
            "protocol": { "type": "string", "enum": ["tcp", "udp", "icmp", "any"] },
            "dst_port": { "type": ["integer", "null"], "minimum": 1, "maximum": 65535 },
            "expected_action": { "type": "string", "enum": ["pass", "block"] },
            "enabled": { "type": "boolean" },
            "notes": { "type": "string", "maxLength": 1000 }
        }
    })
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "get_snapshot_summary",
            "description": "Return active firewall snapshot metadata, compliance score, rule/interface/assertion counts, and recent saved snapshots (read-only).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "profile": {
                        "type": "string",
                        "enum": ["standard", "cyber_insurance", "cis", "pci_dss"]
                    }
                }
            }
        }),
        json!({
            "name": "get_zone_matrix",
            "description": "Return the full or filtered source -> destination zone reachability matrix for the active snapshot.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "src_zone": { "type": "string" },
                    "dst_zone": { "type": "string" },
                    "status": {
                        "type": "string",
                        "enum": ["allowall", "allowpartial", "blocked", "implicitdeny"]
                    }
                }
            }
        }),
        json!({
            "name": "trace_packet",
            "description": "Simulate a packet through FreeBSD pf NAT/RDR, floating rules, and interface rules and return the winning rule trace.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["ingress_interface", "src_ip", "dst_ip", "protocol"],
                "properties": {
                    "ingress_interface": { "type": "string", "minLength": 1 },
                    "src_ip": { "type": "string" },
                    "dst_ip": { "type": "string" },
                    "protocol": { "type": "string", "enum": ["tcp", "udp", "icmp"] },
                    "dst_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "src_port": { "type": "integer", "minimum": 1, "maximum": 65535 }
                }
            }
        }),
        json!({
            "name": "list_findings",
            "description": "List compliance and hygiene findings for the active snapshot with active risk acceptances applied.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "profile": {
                        "type": "string",
                        "enum": ["standard", "cyber_insurance", "cis", "pci_dss"]
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"]
                    },
                    "include_accepted": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "diff_snapshots",
            "description": "Compare two saved firewall snapshots by ID and return added, removed, and modified rules and aliases.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["snapshot_a_id", "snapshot_b_id"],
                "properties": {
                    "snapshot_a_id": { "type": "integer" },
                    "snapshot_b_id": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "run_whatif",
            "description": "Simulate in-memory rule toggle, enable, disable, delete, or reorder operations and return score, matrix, finding, and policy assertion deltas (zero persistence).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["operations"],
                "properties": {
                    "profile": {
                        "type": "string",
                        "enum": ["standard", "cyber_insurance", "cis", "pci_dss"]
                    },
                    "operations": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 200,
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["op", "rule_id"],
                            "properties": {
                                "op": { "type": "string", "enum": ["toggle", "enable", "disable", "delete", "reorder"] },
                                "rule_id": { "type": "string", "minLength": 1 },
                                "new_order": { "type": "integer", "minimum": 1 }
                            }
                        }
                    },
                    "assertions": {
                        "type": "array",
                        "maxItems": 500,
                        "items": assertion_input_schema()
                    }
                }
            }
        }),
        json!({
            "name": "explain_rule",
            "description": "Explain a single firewall rule by rule_id or 1-based order, including expanded source/destination aliases, ports, shadow status, and matching audit findings.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "rule_id": { "type": "string" },
                    "order": { "type": "integer", "minimum": 1 },
                    "profile": {
                        "type": "string",
                        "enum": ["standard", "cyber_insurance", "cis", "pci_dss"]
                    }
                }
            }
        }),
        json!({
            "name": "run_assertions",
            "description": "Evaluate saved and/or ad-hoc PolicyAssertion tests against the active firewall snapshot.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "include_saved": { "type": "boolean" },
                    "assertions": {
                        "type": "array",
                        "maxItems": 500,
                        "items": assertion_input_schema()
                    }
                }
            }
        }),
        json!({
            "name": "get_exposure_board",
            "description": "Summarize every externally reachable path from WAN/external interfaces (inbound NAT/RDR port forwards and WAN filter pass rules) with resolved hostnames, high-risk port classification, logging status, Geo-IP guard status, and risk tiers (read-only).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "risk_tier": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low"]
                    },
                    "include_unpermitted_nat": { "type": "boolean" }
                }
            }
        }),
    ]
}
