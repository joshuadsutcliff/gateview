use pf_core::model::{FirewallSnapshot, RiskAcceptance};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotSummary {
    pub id: i64,
    pub client_name: String,
    pub hostname: String,
    pub platform: String,
    pub source: String,
    pub captured_at: String,
    pub rule_count: usize,
    pub iface_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetTarget {
    pub id: i64,
    pub client_name: String,
    pub site_name: String,
    pub url: String,
    pub key_file: String,
    pub insecure_tls: bool,
    pub poll_interval_mins: i64,
    pub tags: String,
    pub last_sync_at: Option<String>,
    pub last_snapshot_id: Option<i64>,
    pub last_score: Option<i64>,
    pub last_findings: Option<i64>,
    pub drift_status: String,
    pub drift_summary: String,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertSettings {
    pub webhook_url: String,
    pub webhook_type: String,
    pub alert_on_drift: bool,
    pub alert_on_high_finding: bool,
    pub enabled: bool,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            webhook_url: String::new(),
            webhook_type: "ntfy".to_string(),
            alert_on_drift: true,
            alert_on_high_finding: true,
            enabled: false,
        }
    }
}

pub struct SnapshotDb {
    conn: Connection,
}

impl SnapshotDb {
    pub fn open_default() -> Result<Self, String> {
        let dir = if let Ok(custom) = std::env::var("GATEVIEW_DATA_DIR") {
            PathBuf::from(custom)
        } else {
            let home = std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().to_string());
            PathBuf::from(home).join(".local").join("share").join("gateview")
        };
        std::fs::create_dir_all(&dir).map_err(|e| format!("Failed creating db dir: {e}"))?;
        let db_path = dir.join("gateview.db");
        let conn = Connection::open(&db_path).map_err(|e| format!("SQLite open failed: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_name TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL,
                platform TEXT NOT NULL,
                source TEXT NOT NULL,
                captured_at TEXT NOT NULL,
                rule_count INTEGER NOT NULL,
                iface_count INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS targets (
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
            CREATE TABLE IF NOT EXISTS risk_acceptances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hostname TEXT NOT NULL DEFAULT '',
                rule_id TEXT NOT NULL,
                finding_code TEXT NOT NULL,
                reason TEXT NOT NULL,
                accepted_by TEXT NOT NULL DEFAULT 'admin',
                expires_at TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS alert_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                webhook_url TEXT NOT NULL DEFAULT '',
                webhook_type TEXT NOT NULL DEFAULT 'ntfy',
                alert_on_drift INTEGER NOT NULL DEFAULT 1,
                alert_on_high_finding INTEGER NOT NULL DEFAULT 1,
                enabled INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS geoip_blocklist (
                country_code TEXT PRIMARY KEY
            );",
        )
        .map_err(|e| format!("SQLite init failed: {e}"))?;
        let _ = conn.execute(
            "ALTER TABLE snapshots ADD COLUMN client_name TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE snapshots ADD COLUMN raw_xml TEXT",
            [],
        );
        Ok(Self { conn })
    }

    pub fn insert(&self, snap: &FirewallSnapshot, client_name: &str) -> Result<i64, String> {
        self.insert_with_xml(snap, client_name, None)
    }

    pub fn insert_with_xml(
        &self,
        snap: &FirewallSnapshot,
        client_name: &str,
        raw_xml: Option<&str>,
    ) -> Result<i64, String> {
        let json = serde_json::to_string(snap).map_err(|e| e.to_string())?;
        let platform = format!("{:?}", snap.platform).to_lowercase();
        self.conn
            .execute(
                "INSERT INTO snapshots (client_name, hostname, platform, source, captured_at, rule_count, iface_count, payload_json, raw_xml)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    client_name.trim(),
                    snap.hostname,
                    platform,
                    snap.source,
                    snap.captured_at,
                    snap.rules.len() as i64,
                    snap.interfaces.len() as i64,
                    json,
                    raw_xml
                ],
            )
            .map_err(|e| format!("SQLite insert failed: {e}"))?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_raw_xml(&self, id: i64) -> Result<Option<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT raw_xml FROM snapshots WHERE id = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![id]).map_err(|e| e.to_string())?;
        if let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let xml: Option<String> = row.get(0).map_err(|e| e.to_string())?;
            Ok(xml.filter(|s| !s.trim().is_empty()))
        } else {
            Ok(None)
        }
    }

    pub fn list(&self) -> Result<Vec<SnapshotSummary>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, client_name, hostname, platform, source, captured_at, rule_count, iface_count
                 FROM snapshots ORDER BY id DESC LIMIT 200",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok(SnapshotSummary {
                    id: row.get(0)?,
                    client_name: row.get(1)?,
                    hostname: row.get(2)?,
                    platform: row.get(3)?,
                    source: row.get(4)?,
                    captured_at: row.get(5)?,
                    rule_count: row.get::<_, i64>(6)? as usize,
                    iface_count: row.get::<_, i64>(7)? as usize,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn get(&self, id: i64) -> Result<Option<FirewallSnapshot>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM snapshots WHERE id = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![id]).map_err(|e| e.to_string())?;
        if let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let json: String = row.get(0).map_err(|e| e.to_string())?;
            let snap: FirewallSnapshot = serde_json::from_str(&json).map_err(|e| e.to_string())?;
            Ok(Some(snap))
        } else {
            Ok(None)
        }
    }

    pub fn delete(&self, id: i64) -> Result<bool, String> {
        let affected = self
            .conn
            .execute("DELETE FROM snapshots WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(affected > 0)
    }

    // ---- Fleet Targets ----
    pub fn list_targets(&self) -> Result<Vec<FleetTarget>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, client_name, site_name, url, key_file, insecure_tls, poll_interval_mins,
                        tags, last_sync_at, last_snapshot_id, last_score, last_findings,
                        drift_status, drift_summary, last_error
                 FROM targets ORDER BY client_name ASC, id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok(FleetTarget {
                    id: row.get(0)?,
                    client_name: row.get(1)?,
                    site_name: row.get(2)?,
                    url: row.get(3)?,
                    key_file: row.get(4)?,
                    insecure_tls: row.get::<_, i64>(5)? != 0,
                    poll_interval_mins: row.get(6)?,
                    tags: row.get(7)?,
                    last_sync_at: row.get(8)?,
                    last_snapshot_id: row.get(9)?,
                    last_score: row.get(10)?,
                    last_findings: row.get(11)?,
                    drift_status: row.get(12)?,
                    drift_summary: row.get(13)?,
                    last_error: row.get(14)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn get_target(&self, id: i64) -> Result<Option<FleetTarget>, String> {
        Ok(self.list_targets()?.into_iter().find(|t| t.id == id))
    }

    pub fn insert_target(
        &self,
        client_name: &str,
        site_name: &str,
        url: &str,
        key_file: &str,
        insecure_tls: bool,
        poll_interval_mins: i64,
        tags: &str,
    ) -> Result<i64, String> {
        self.conn
            .execute(
                "INSERT INTO targets (client_name, site_name, url, key_file, insecure_tls, poll_interval_mins, tags)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    client_name.trim(),
                    site_name.trim(),
                    url.trim(),
                    key_file.trim(),
                    if insecure_tls { 1 } else { 0 },
                    poll_interval_mins.max(0),
                    tags.trim()
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn delete_target(&self, id: i64) -> Result<bool, String> {
        let affected = self
            .conn
            .execute("DELETE FROM targets WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(affected > 0)
    }

    pub fn update_target_sync(
        &self,
        id: i64,
        synced_at: &str,
        snapshot_id: i64,
        score: u8,
        findings: usize,
        drift_status: &str,
        drift_summary: &str,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE targets SET last_sync_at=?1, last_snapshot_id=?2, last_score=?3,
                        last_findings=?4, drift_status=?5, drift_summary=?6, last_error=NULL
                 WHERE id=?7",
                params![
                    synced_at,
                    snapshot_id,
                    score as i64,
                    findings as i64,
                    drift_status,
                    drift_summary,
                    id
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn update_target_error(&self, id: i64, synced_at: &str, err: &str) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE targets SET last_sync_at=?1, drift_status='error', last_error=?2 WHERE id=?3",
                params![synced_at, err, id],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- Risk Acceptances ----
    pub fn list_acceptances(&self) -> Result<Vec<RiskAcceptance>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, hostname, rule_id, finding_code, reason, accepted_by, expires_at, created_at
                 FROM risk_acceptances ORDER BY id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok(RiskAcceptance {
                    id: row.get(0)?,
                    hostname: row.get(1)?,
                    rule_id: row.get(2)?,
                    finding_code: row.get(3)?,
                    reason: row.get(4)?,
                    accepted_by: row.get(5)?,
                    expires_at: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn insert_acceptance(
        &self,
        hostname: &str,
        rule_id: &str,
        finding_code: &str,
        reason: &str,
        accepted_by: &str,
        expires_at: Option<&str>,
        created_at: &str,
    ) -> Result<i64, String> {
        let exp = expires_at.map(|s| s.trim()).filter(|s| !s.is_empty());
        self.conn
            .execute(
                "INSERT INTO risk_acceptances (hostname, rule_id, finding_code, reason, accepted_by, expires_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![hostname.trim(), rule_id.trim(), finding_code.trim(), reason.trim(), accepted_by.trim(), exp, created_at],
            )
            .map_err(|e| e.to_string())?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn delete_acceptance(&self, id: i64) -> Result<bool, String> {
        let affected = self
            .conn
            .execute("DELETE FROM risk_acceptances WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(affected > 0)
    }

    // ---- Alert Webhook Settings ----
    pub fn get_alert_settings(&self) -> Result<AlertSettings, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT webhook_url, webhook_type, alert_on_drift, alert_on_high_finding, enabled FROM alert_settings WHERE id = 1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        if let Some(row) = rows.next().map_err(|e| e.to_string())? {
            Ok(AlertSettings {
                webhook_url: row.get(0).map_err(|e| e.to_string())?,
                webhook_type: row.get(1).map_err(|e| e.to_string())?,
                alert_on_drift: row.get::<_, i64>(2).map_err(|e| e.to_string())? != 0,
                alert_on_high_finding: row.get::<_, i64>(3).map_err(|e| e.to_string())? != 0,
                enabled: row.get::<_, i64>(4).map_err(|e| e.to_string())? != 0,
            })
        } else {
            Ok(AlertSettings::default())
        }
    }

    pub fn save_alert_settings(&self, cfg: &AlertSettings) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO alert_settings (id, webhook_url, webhook_type, alert_on_drift, alert_on_high_finding, enabled)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                   webhook_url=excluded.webhook_url,
                   webhook_type=excluded.webhook_type,
                   alert_on_drift=excluded.alert_on_drift,
                   alert_on_high_finding=excluded.alert_on_high_finding,
                   enabled=excluded.enabled",
                params![
                    cfg.webhook_url.trim(),
                    cfg.webhook_type.trim(),
                    if cfg.alert_on_drift { 1 } else { 0 },
                    if cfg.alert_on_high_finding { 1 } else { 0 },
                    if cfg.enabled { 1 } else { 0 }
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- Geo-IP Blocklist ----
    pub fn get_geoip_blocklist(&self) -> Result<Vec<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT country_code FROM geoip_blocklist ORDER BY country_code ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn set_geoip_blocklist(&self, codes: &[String]) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM geoip_blocklist", [])
            .map_err(|e| e.to_string())?;
        for c in codes {
            let clean = c.trim().to_uppercase();
            if clean.len() == 2 {
                let _ = self.conn.execute(
                    "INSERT OR IGNORE INTO geoip_blocklist (country_code) VALUES (?1)",
                    params![clean],
                );
            }
        }
        Ok(())
    }
}
