use chrono::Utc;
use pf_core::model::{FirewallSnapshot, RiskAcceptance};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const TARGET_SCHEMA_VERSION: i64 = 1;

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
        Self::open_at(&db_path)
    }

    pub fn open_at(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating db dir {}: {e}", parent.display()))?;
        }
        let mut conn = Connection::open(db_path)
            .map_err(|e| format!("SQLite open failed ({}): {e}", db_path.display()))?;
        init_and_migrate(&mut conn, Some(db_path))?;
        Ok(Self { conn })
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, String> {
        let mut conn = Connection::open_in_memory()
            .map_err(|e| format!("SQLite in-memory open failed: {e}"))?;
        init_and_migrate(&mut conn, None)?;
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

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| format!("Failed inspecting schema for {table}: {e}"))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| format!("Failed reading schema rows for {table}: {e}"))?;
    let mut cols = HashSet::new();
    for row in rows {
        cols.insert(row.map_err(|e| format!("Failed decoding column name: {e}"))?);
    }
    Ok(cols)
}

fn has_user_tables(conn: &Connection) -> Result<bool, String> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| format!("Failed checking existing tables: {e}"))?;
    Ok(count > 0)
}

fn init_and_migrate(conn: &mut Connection, db_path: Option<&Path>) -> Result<(), String> {
    let current_version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|e| format!("Failed reading PRAGMA user_version: {e}"))?;

    if current_version > TARGET_SCHEMA_VERSION {
        return Err(format!(
            "Database schema version {current_version} is newer than supported version {TARGET_SCHEMA_VERSION}"
        ));
    }

    let existing_tables = has_user_tables(conn)?;
    if existing_tables
        && current_version < TARGET_SCHEMA_VERSION
        && let Some(path) = db_path
    {
        let non_empty_file = std::fs::metadata(path)
            .map(|m| m.len() > 0)
            .unwrap_or(false);
        if non_empty_file {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("gateview.db");
            let backup_path = path.with_file_name(format!("{file_name}.v{current_version}.bak"));
            let backup_ready = std::fs::metadata(&backup_path)
                .map(|m| m.is_file() && m.len() > 0)
                .unwrap_or(false);
            if !backup_ready {
                let tmp_path =
                    path.with_file_name(format!("{file_name}.v{current_version}.bak.tmp"));
                match std::fs::remove_file(&tmp_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!(
                            "Failed removing stale SQLite backup temp file: {e}"
                        ));
                    }
                }
                let tmp_str = tmp_path
                    .to_str()
                    .ok_or_else(|| "Backup temp path is not valid UTF-8".to_string())?;
                if let Err(e) = conn.execute("VACUUM INTO ?1", params![tmp_str]) {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(format!("Pre-upgrade SQLite backup failed: {e}"));
                }
                if let Err(e) = std::fs::rename(&tmp_path, &backup_path) {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(format!("Failed finalizing SQLite backup file: {e}"));
                }
            }
        }
    }

    if current_version < 1 {
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed starting schema migration v1: {e}"))?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snapshots (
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
        .map_err(|e| format!("SQLite migration v1 DDL failed: {e}"))?;

        let snap_cols = table_columns(&tx, "snapshots")?;
        if !snap_cols.contains("client_name") {
            tx.execute(
                "ALTER TABLE snapshots ADD COLUMN client_name TEXT NOT NULL DEFAULT ''",
                [],
            )
            .map_err(|e| format!("Failed adding snapshots.client_name column: {e}"))?;
        }
        if !snap_cols.contains("raw_xml") {
            tx.execute("ALTER TABLE snapshots ADD COLUMN raw_xml TEXT", [])
                .map_err(|e| format!("Failed adding snapshots.raw_xml column: {e}"))?;
        }

        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            params![1_i64, "initial_schema_v1", now],
        )
        .map_err(|e| format!("Failed recording schema migration v1: {e}"))?;
        tx.execute_batch("PRAGMA user_version = 1;")
            .map_err(|e| format!("Failed updating PRAGMA user_version to 1: {e}"))?;
        tx.commit()
            .map_err(|e| format!("Failed committing schema migration v1: {e}"))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_core::model::Platform;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(label: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "gateview-db-test-{}-{}-{label}",
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_snapshot() -> FirewallSnapshot {
        FirewallSnapshot {
            platform: Platform::OpnSense,
            hostname: "fw-test.local".to_string(),
            source: "unit-test".to_string(),
            captured_at: "2026-12-22T00:00:00Z".to_string(),
            interfaces: vec![],
            aliases: HashMap::new(),
            rules: vec![],
            nat_rules: vec![],
            active_states: None,
            state_limit: None,
        }
    }

    #[test]
    fn fresh_db_initializes_schema_without_backup() {
        let dir = temp_test_dir("fresh");
        let db_path = dir.join("gateview.db");
        let db = SnapshotDb::open_at(&db_path).expect("open fresh db");

        let bak_path = dir.join("gateview.db.v0.bak");
        assert!(!bak_path.exists(), "fresh DB must not create a backup file");

        let user_ver: i64 = db
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_ver, TARGET_SCHEMA_VERSION);

        let mig_count: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mig_count, 1);

        let cols = table_columns(&db.conn, "snapshots").unwrap();
        assert!(cols.contains("client_name"));
        assert!(cols.contains("raw_xml"));

        let id = db
            .insert_with_xml(&sample_snapshot(), "Acme", Some("<opnsense/>"))
            .unwrap();
        assert_eq!(db.get_raw_xml(id).unwrap().as_deref(), Some("<opnsense/>"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn in_memory_db_works_without_backup() {
        let db = SnapshotDb::open_in_memory().expect("open in-memory db");
        let id = db.insert(&sample_snapshot(), "Lab").unwrap();
        let list = db.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, id);
        assert_eq!(list[0].client_name, "Lab");
    }

    #[test]
    fn legacy_v0_db_creates_backup_upgrades_and_reopens_idempotently() {
        let dir = temp_test_dir("legacy");
        let db_path = dir.join("gateview.db");

        // Build legacy v0 database missing client_name and raw_xml columns.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hostname TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    source TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    rule_count INTEGER NOT NULL,
                    iface_count INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                PRAGMA user_version = 0;",
            )
            .unwrap();
            let json = serde_json::to_string(&sample_snapshot()).unwrap();
            conn.execute(
                "INSERT INTO snapshots (hostname, platform, source, captured_at, rule_count, iface_count, payload_json)
                 VALUES ('legacy-fw', 'opnsense', 'legacy', '2026-01-01T00:00:00Z', 0, 0, ?1)",
                params![json],
            )
            .unwrap();
        }

        let upgraded = SnapshotDb::open_at(&db_path).expect("upgrade legacy v0 db");
        let bak_path = dir.join("gateview.db.v0.bak");
        assert!(bak_path.exists(), "legacy upgrade must create v0 backup");
        assert!(std::fs::metadata(&bak_path).unwrap().len() > 0);

        // Verify backup is a valid SQLite DB containing the pre-upgrade row.
        {
            let bak_conn = Connection::open(&bak_path).unwrap();
            let bak_cols = table_columns(&bak_conn, "snapshots").unwrap();
            assert!(!bak_cols.contains("raw_xml"));
            let cnt: i64 = bak_conn
                .query_row("SELECT COUNT(*) FROM snapshots", [], |r| r.get(0))
                .unwrap();
            assert_eq!(cnt, 1);
        }

        let user_ver: i64 = upgraded
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_ver, TARGET_SCHEMA_VERSION);

        let list = upgraded.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].hostname, "legacy-fw");
        assert_eq!(list[0].client_name, "");
        assert_eq!(upgraded.get_raw_xml(list[0].id).unwrap(), None);

        let id2 = upgraded
            .insert_with_xml(&sample_snapshot(), "PostUpgrade", Some("<pfsense/>"))
            .unwrap();
        assert_eq!(
            upgraded.get_raw_xml(id2).unwrap().as_deref(),
            Some("<pfsense/>")
        );
        drop(upgraded);

        // Idempotent reopen must NOT create a v1 backup or duplicate migration rows.
        let reopened = SnapshotDb::open_at(&db_path).expect("reopen upgraded db");
        assert!(!dir.join("gateview.db.v1.bak").exists());
        let mig_count: i64 = reopened
            .conn
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mig_count, 1);
        assert_eq!(reopened.list().unwrap().len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_v0_backup_replaces_empty_bak_and_stale_tmp() {
        let dir = temp_test_dir("stale-tmp");
        let db_path = dir.join("gateview.db");

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hostname TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    source TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    rule_count INTEGER NOT NULL,
                    iface_count INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                PRAGMA user_version = 0;",
            )
            .unwrap();
        }

        let bak_path = dir.join("gateview.db.v0.bak");
        let tmp_path = dir.join("gateview.db.v0.bak.tmp");
        std::fs::write(&bak_path, b"").unwrap();
        std::fs::write(&tmp_path, b"stale partial vacuum").unwrap();

        let _upgraded = SnapshotDb::open_at(&db_path).expect("upgrade replaces 0-byte bak and stale tmp");
        assert!(!tmp_path.exists(), "tmp backup file must be renamed away");
        assert!(std::fs::metadata(&bak_path).unwrap().len() > 0, "0-byte bak must be replaced");
        let bak_conn = Connection::open(&bak_path).unwrap();
        assert!(has_user_tables(&bak_conn).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_v0_backup_skips_non_empty_bak_and_cleans_tmp_on_rename_failure() {
        let dir = temp_test_dir("bak-existing");
        let db_path = dir.join("gateview.db");
        let create_v0 = |p: &Path| {
            let conn = Connection::open(p).unwrap();
            conn.execute_batch(
                "CREATE TABLE snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hostname TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    source TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    rule_count INTEGER NOT NULL,
                    iface_count INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                PRAGMA user_version = 0;",
            )
            .unwrap();
        };

        create_v0(&db_path);
        let bak_path = dir.join("gateview.db.v0.bak");
        let sentinel = b"existing-non-empty-backup";
        std::fs::write(&bak_path, sentinel).unwrap();
        let _upgraded = SnapshotDb::open_at(&db_path).expect("upgrade skips existing non-empty bak");
        assert_eq!(std::fs::read(&bak_path).unwrap(), sentinel);

        let dir_err = temp_test_dir("bak-dir");
        let db_path_err = dir_err.join("gateview.db");
        create_v0(&db_path_err);
        let bak_dir = dir_err.join("gateview.db.v0.bak");
        std::fs::create_dir(&bak_dir).unwrap();
        let err = SnapshotDb::open_at(&db_path_err).err().expect("directory at .bak must fail rename");
        assert!(err.contains("Failed finalizing SQLite backup file"), "unexpected err: {err}");
        assert!(
            !dir_err.join("gateview.db.v0.bak.tmp").exists(),
            "temp backup file must be removed when rename fails"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir_err);
    }
}
