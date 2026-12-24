use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    OpnSense,
    PfSense,
    UniFi,
    MikroTik,
    EdgeOs,
    Proxmox,
    Nftables,
    Tailscale,
}

impl Platform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OpnSense => "opnsense",
            Self::PfSense => "pfsense",
            Self::UniFi => "unifi",
            Self::MikroTik => "mikrotik",
            Self::EdgeOs => "edgeos",
            Self::Proxmox => "proxmox",
            Self::Nftables => "nftables",
            Self::Tailscale => "tailscale",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::OpnSense => "OPNsense",
            Self::PfSense => "pfSense",
            Self::UniFi => "UniFi",
            Self::MikroTik => "MikroTik",
            Self::EdgeOs => "EdgeOS / VyOS",
            Self::Proxmox => "Proxmox VE",
            Self::Nftables => "Linux nftables / UFW",
            Self::Tailscale => "Tailscale",
        }
    }

    pub fn supports_xml_patch(&self) -> bool {
        matches!(self, Self::OpnSense | Self::PfSense)
    }

    pub fn supports_live_push(&self) -> bool {
        matches!(self, Self::OpnSense)
    }

    pub fn is_host_firewall(&self) -> bool {
        matches!(self, Self::Proxmox | Self::Nftables)
    }

    pub fn has_perimeter_wan(&self) -> bool {
        matches!(
            self,
            Self::OpnSense | Self::PfSense | Self::UniFi | Self::MikroTik | Self::EdgeOs
        )
    }

    /// Only FreeBSD pf platforms (OPNsense / pfSense) hoist floating rules ahead of interface rules.
    /// All other vendors evaluate rules strictly in sequential order.
    pub fn uses_floating_first(&self) -> bool {
        matches!(self, Self::OpnSense | Self::PfSense)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Pass,
    Block,
    Reject,
    Match,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    In,
    Out,
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpFamily {
    Inet,
    Inet6,
    Inet46,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Interface {
    pub id: String,
    pub name: String,
    pub device: String,
    pub enabled: bool,
    pub cidr: Option<String>,
    pub ip_address: Option<String>,
    pub vlan_tag: Option<u16>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alias {
    pub name: String,
    pub alias_type: String,
    pub values: Vec<String>,
    pub description: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleStats {
    pub evaluations: u64,
    pub packets: u64,
    pub bytes: u64,
    pub states: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterRule {
    pub id: String,
    pub order: usize,
    pub enabled: bool,
    pub floating: bool,
    pub automatic: bool,
    pub quick: bool,
    pub action: RuleAction,
    pub interface: String,
    pub direction: Direction,
    pub ip_family: IpFamily,
    pub protocol: String,
    pub src: String,
    pub src_not: bool,
    pub src_port: Option<String>,
    pub dst: String,
    pub dst_not: bool,
    pub dst_port: Option<String>,
    pub gateway: Option<String>,
    pub log: bool,
    pub description: String,
    pub stats: Option<RuleStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatRule {
    pub id: String,
    pub interface: String,
    pub protocol: String,
    pub src: String,
    pub dst: String,
    pub dst_port: Option<String>,
    pub target: String,
    pub local_port: Option<String>,
    pub description: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallSnapshot {
    pub platform: Platform,
    pub source: String,
    pub hostname: String,
    pub captured_at: String,
    pub interfaces: Vec<Interface>,
    pub aliases: HashMap<String, Alias>,
    pub nat_rules: Vec<NatRule>,
    pub rules: Vec<FilterRule>,
    pub active_states: Option<u64>,
    pub state_limit: Option<u64>,
    #[serde(default)]
    pub hosts: Vec<crate::hosts::HostRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketQuery {
    pub ingress_interface: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub protocol: String,
    pub dst_port: Option<u16>,
    pub src_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceStep {
    pub rule_id: String,
    pub order: usize,
    pub interface: String,
    pub floating: bool,
    pub action: RuleAction,
    pub description: String,
    pub matched: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatMatch {
    pub rule_id: String,
    pub description: String,
    pub rewritten_dst: String,
    pub rewritten_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationResult {
    pub decision: RuleAction,
    pub implicit_default: bool,
    pub matched_rule_id: Option<String>,
    pub matched_description: String,
    pub nat_match: Option<NatMatch>,
    pub trace: Vec<TraceStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceProfile {
    Standard,
    CyberInsurance,
    Cis,
    PciDss,
}

impl ComplianceProfile {
    pub fn from_str_opt(s: Option<&str>) -> Self {
        match s.unwrap_or("standard").trim().to_lowercase().as_str() {
            "cyber_insurance" | "cyber-insurance" => Self::CyberInsurance,
            "cis" => Self::Cis,
            "pci_dss" | "pci-dss" | "pci" => Self::PciDss,
            _ => Self::Standard,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::CyberInsurance => "cyber_insurance",
            Self::Cis => "cis",
            Self::PciDss => "pci_dss",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskAcceptance {
    pub id: i64,
    pub hostname: String,
    pub rule_id: String,
    pub finding_code: String,
    pub reason: String,
    pub accepted_by: String,
    pub expires_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub code: String,
    pub severity: Severity,
    pub rule_id: String,
    pub interface: String,
    pub title: String,
    pub detail: String,
    pub shadowed_by: Option<String>,
    #[serde(default)]
    pub accepted: bool,
    #[serde(default)]
    pub acceptance_id: Option<i64>,
    #[serde(default)]
    pub acceptance_reason: Option<String>,
    #[serde(default)]
    pub acceptance_expires: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub profile: String,
    pub score: u8,
    pub total_rules: usize,
    pub enabled_rules: usize,
    pub automatic_rules: usize,
    pub accepted_count: usize,
    pub findings: Vec<AuditFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatrixStatus {
    AllowAll,
    AllowPartial,
    Blocked,
    ImplicitDeny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixCell {
    pub src_zone: String,
    pub dst_zone: String,
    pub status: MatrixStatus,
    pub pass_rules: usize,
    pub block_rules: usize,
    pub ports: Vec<String>,
    pub packets: u64,
    #[serde(default)]
    pub backing_rule_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZoneMatrix {
    pub zones: Vec<String>,
    pub cells: Vec<MatrixCell>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub device: String,
    pub cidr: Option<String>,
    pub kind: String,
    pub rule_count: usize,
    pub packets: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub action: RuleAction,
    pub ports: Vec<String>,
    pub rule_count: usize,
    pub packets: u64,
    pub bytes: u64,
    #[serde(default)]
    pub has_stats: bool,
    #[serde(default)]
    pub active_rules: usize,
    #[serde(default)]
    pub zero_hit_rules: usize,
    #[serde(default)]
    pub max_decay_days: Option<u32>,
    #[serde(default)]
    pub all_zero_hit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleChange {
    pub rule_id: String,
    pub interface: String,
    pub description: String,
    pub changes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub added_rules: Vec<FilterRule>,
    pub removed_rules: Vec<FilterRule>,
    pub modified_rules: Vec<RuleChange>,
    pub added_aliases: Vec<String>,
    pub removed_aliases: Vec<String>,
}
