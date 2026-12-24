use chrono::{DateTime, Utc};
use pf_core::assertions::{ExpectedAction, PolicyAssertion};
use pf_core::hosts::{HostRecord, HostSource, normalize_ip, validate_host_record};
use pf_core::model::{FirewallSnapshot, RiskAcceptance};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

const TARGET_SCHEMA_VERSION: i64 = 5;
pub const DEFAULT_MAX_SNAPSHOTS_PER_HOST: usize = 180;
pub const DEFAULT_MAX_PUSH_AUDIT_ROWS: usize = 1000;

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitOpsSettings {
    pub enabled: bool,
    pub repo_subdir: String,
    pub author_name: String,
    pub author_email: String,
    pub branch: String,
    pub auto_commit_on_drift: bool,
    pub auto_push: bool,
    pub last_commit_sha: Option<String>,
    pub last_commit_at: Option<String>,
    pub last_error: Option<String>,
}

impl Default for GitOpsSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            repo_subdir: String::new(),
            author_name: "Gateview Git-Ops".to_string(),
            author_email: "gateview@localhost".to_string(),
            branch: "main".to_string(),
            auto_commit_on_drift: true,
            auto_push: false,
            last_commit_sha: None,
            last_commit_at: None,
            last_error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushAuditEntry {
    pub id: i64,
    pub timestamp: String,
    pub target_id: Option<i64>,
    pub target_url: String,
    pub mode: String,
    pub ops_summary_json: String,
    pub assertion_summary: String,
    pub rollback_revision: Option<String>,
    pub expires_at: Option<String>,
    pub base_snapshot_id: Option<i64>,
    pub detail: String,
    pub updated_at: String,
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
    /// Returns the default SQLite path without creating any directories.
    pub fn default_db_path() -> PathBuf {
        let dir = if let Ok(custom) = std::env::var("GATEVIEW_DATA_DIR") {
            PathBuf::from(custom)
        } else {
            let home = std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().to_string());
            PathBuf::from(home).join(".local").join("share").join("gateview")
        };
        dir.join("gateview.db")
    }

    pub fn open_default() -> Result<Self, String> {
        let db_path = Self::default_db_path();
        Self::open_at(&db_path)
    }

    pub fn open_read_only_default_if_exists() -> Result<Option<Self>, String> {
        let db_path = Self::default_db_path();
        Self::open_read_only_at(&db_path)
    }

    /// Opens an existing SQLite database strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`).
    /// Returns `Ok(None)` when the file does not exist and never creates files, directories, or migrations.
    pub fn open_read_only_at(db_path: &Path) -> Result<Option<Self>, String> {
        if !db_path.exists() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("SQLite read-only open failed ({}): {e}", db_path.display()))?;
        conn.busy_timeout(Duration::from_millis(2500))
            .map_err(|e| format!("Failed setting SQLite busy_timeout: {e}"))?;
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|e| format!("Failed enabling SQLite query_only mode: {e}"))?;
        Ok(Some(Self { conn }))
    }

    pub fn open_at(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating db dir {}: {e}", parent.display()))?;
        }
        let mut conn = Connection::open(db_path)
            .map_err(|e| format!("SQLite open failed ({}): {e}", db_path.display()))?;
        let _ = conn.busy_timeout(Duration::from_millis(5000));
        init_and_migrate(&mut conn, Some(db_path))?;
        Ok(Self { conn })
    }

    fn table_exists(&self, table_name: &str) -> Result<bool, String> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1 LIMIT 1",
                params![table_name],
                |row| row.get(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
            .map_err(|e| format!("Failed checking table {table_name}: {e}"))?;
        Ok(found.is_some())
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

    pub fn get_snapshot_client_name(&self, id: i64) -> Result<Option<String>, String> {
        if !self.table_exists("snapshots")? {
            return Ok(None);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT client_name FROM snapshots WHERE id = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![id]).map_err(|e| e.to_string())?;
        if let Some(row) = rows.next().map_err(|e| e.to_string())? {
            Ok(Some(row.get::<_, String>(0).map_err(|e| e.to_string())?))
        } else {
            Ok(None)
        }
    }

    pub fn update_snapshot_in_place(&self, id: i64, snap: &FirewallSnapshot) -> Result<bool, String> {
        let json = serde_json::to_string(snap).map_err(|e| e.to_string())?;
        let platform = format!("{:?}", snap.platform).to_lowercase();
        let affected = self
            .conn
            .execute(
                "UPDATE snapshots
                 SET hostname = ?1, platform = ?2, source = ?3, captured_at = ?4,
                     rule_count = ?5, iface_count = ?6, payload_json = ?7
                 WHERE id = ?8",
                params![
                    snap.hostname,
                    platform,
                    snap.source,
                    snap.captured_at,
                    snap.rules.len() as i64,
                    snap.interfaces.len() as i64,
                    json,
                    id
                ],
            )
            .map_err(|e| format!("SQLite snapshot in-place update failed: {e}"))?;
        Ok(affected > 0)
    }

    /// Returns true if `id` is the newest snapshot row (by `captured_at DESC, id DESC`) for `hostname`.
    pub fn is_latest_snapshot_for_host(&self, hostname: &str, id: i64) -> Result<bool, String> {
        if !self.table_exists("snapshots")? {
            return Ok(false);
        }
        let latest: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM snapshots
                 WHERE LOWER(hostname) = LOWER(?1)
                 ORDER BY captured_at DESC, id DESC
                 LIMIT 1",
                params![hostname.trim()],
                |row| row.get(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
            .map_err(|e| e.to_string())?;
        Ok(latest == Some(id))
    }

    /// Returns true if there is at least one earlier stat-bearing OPNsense API snapshot for `hostname`
    /// distinct from `exclude_id`, ensuring in-place coalescing never erases the baseline anchor.
    pub fn has_earlier_stat_api_snapshot_for_host(
        &self,
        hostname: &str,
        exclude_id: i64,
    ) -> Result<bool, String> {
        if !self.table_exists("snapshots")? {
            return Ok(false);
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT payload_json FROM snapshots
                 WHERE LOWER(hostname) = LOWER(?1)
                   AND id != ?2
                   AND raw_xml IS NULL
                   AND source LIKE 'opnsense-api:%'
                 ORDER BY captured_at DESC, id DESC
                 LIMIT 5",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![hostname.trim(), exclude_id], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        for r in rows {
            if let Ok(json) = r
                && let Ok(snap) = serde_json::from_str::<FirewallSnapshot>(&json)
                && snap.rules.iter().any(|rule| rule.stats.is_some())
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Raw JSON string variant of `list_snapshots_for_host` so callers can deserialize outside the DB mutex.
    pub fn list_snapshot_jsons_for_host(
        &self,
        hostname: &str,
        limit: usize,
    ) -> Result<Vec<String>, String> {
        if !self.table_exists("snapshots")? {
            return Ok(Vec::new());
        }
        let lim = limit.clamp(1, 500) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT payload_json FROM snapshots
                 WHERE LOWER(hostname) = LOWER(?1)
                 ORDER BY captured_at DESC, id DESC
                 LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![hostname.trim(), lim], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for json in rows.flatten() {
            out.push(json);
        }
        Ok(out)
    }

    /// Bounded retention for scheduled API snapshots (`raw_xml IS NULL AND source LIKE 'opnsense-api:%'`).
    /// Keeps the newest `max_per_host` auto-polled snapshots per host and NEVER deletes `active_id`,
    /// manual XML uploads, or any snapshot referenced by `targets.last_snapshot_id`.
    pub fn prune_old_auto_snapshots(
        &self,
        max_per_host: usize,
        active_id: i64,
    ) -> Result<usize, String> {
        if !self.table_exists("snapshots")? {
            return Ok(0);
        }
        let cap = max_per_host.max(10);
        let mut protected: HashSet<i64> = HashSet::new();
        if active_id > 0 {
            protected.insert(active_id);
        }
        if self.table_exists("targets")? {
            let mut tstmt = self
                .conn
                .prepare("SELECT last_snapshot_id FROM targets WHERE last_snapshot_id IS NOT NULL")
                .map_err(|e| e.to_string())?;
            let trows = tstmt
                .query_map([], |row| row.get::<_, i64>(0))
                .map_err(|e| e.to_string())?;
            for r in trows.flatten() {
                protected.insert(r);
            }
        }

        let mut hosts_stmt = self
            .conn
            .prepare(
                "SELECT DISTINCT LOWER(hostname) FROM snapshots
                 WHERE raw_xml IS NULL AND source LIKE 'opnsense-api:%'",
            )
            .map_err(|e| e.to_string())?;
        let hosts: Vec<String> = hosts_stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();

        let mut deleted_total = 0usize;
        for host in hosts {
            let mut id_stmt = self
                .conn
                .prepare(
                    "SELECT id FROM snapshots
                     WHERE LOWER(hostname) = ?1
                       AND raw_xml IS NULL
                       AND source LIKE 'opnsense-api:%'
                     ORDER BY captured_at DESC, id DESC",
                )
                .map_err(|e| e.to_string())?;
            let ids: Vec<i64> = id_stmt
                .query_map(params![host], |row| row.get::<_, i64>(0))
                .map_err(|e| e.to_string())?
                .filter_map(Result::ok)
                .collect();
            if ids.len() <= cap {
                continue;
            }
            for &old_id in &ids[cap..] {
                if protected.contains(&old_id) {
                    continue;
                }
                let n = self
                    .conn
                    .execute("DELETE FROM snapshots WHERE id = ?1", params![old_id])
                    .map_err(|e| e.to_string())?;
                deleted_total += n;
            }
        }
        Ok(deleted_total)
    }

    /// Caps terminal `push_audit_log` rows to `max_rows` newest entries while never deleting
    /// active `pending` or `applied` audit rows.
    pub fn prune_old_push_audit_rows(&self, max_rows: usize) -> Result<usize, String> {
        if !self.table_exists("push_audit_log")? {
            return Ok(0);
        }
        let cap = max_rows.max(50) as i64;
        let deleted = self
            .conn
            .execute(
                "DELETE FROM push_audit_log
                 WHERE mode NOT IN ('pending', 'applied')
                   AND id NOT IN (
                       SELECT id FROM push_audit_log ORDER BY id DESC LIMIT ?1
                   )",
                params![cap],
            )
            .map_err(|e| format!("Failed pruning push_audit_log: {e}"))?;
        Ok(deleted)
    }

    /// Reconciles `applied` push_audit_log rows whose RFC3339 `expires_at` is past `now - grace_secs`
    /// and that are not actively confirming in memory. Parses timestamps in Rust to avoid SQLite
    /// ASCII ordering mismatches between `+00:00` and `Z`.
    pub fn reconcile_expired_applied_pushes(
        &self,
        active_confirming_ids: &HashSet<i64>,
        grace_secs: i64,
    ) -> Result<usize, String> {
        if !self.table_exists("push_audit_log")? {
            return Ok(0);
        }
        let now = Utc::now();
        let cutoff = now - chrono::Duration::seconds(grace_secs.max(0));
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, rollback_revision, expires_at FROM push_audit_log
                 WHERE mode = 'applied' AND expires_at IS NOT NULL",
            )
            .map_err(|e| format!("Failed querying expired applied pushes: {e}"))?;
        let candidates: Vec<(i64, Option<String>, String)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();

        let mut updated = 0usize;
        let now_iso = now.to_rfc3339();
        for (id, rev, exp_str) in candidates {
            if active_confirming_ids.contains(&id) {
                continue;
            }
            let Ok(exp_dt) = DateTime::parse_from_rfc3339(exp_str.trim()) else {
                continue;
            };
            if exp_dt.with_timezone(&Utc) <= cutoff {
                let n = self
                    .conn
                    .execute(
                        "UPDATE push_audit_log
                         SET mode = 'expired_unverified',
                             detail = 'Confirmation window expired without confirmation; remote rollback was not independently verified. Re-sync firewall to confirm state.',
                             updated_at = ?1
                         WHERE id = ?2 AND mode = 'applied'",
                        params![now_iso, id],
                    )
                    .map_err(|e| format!("Failed reconciling expired push #{id}: {e}"))?;
                let _ = rev;
                updated += n;
            }
        }
        // Also reconcile stale `pending` rows older than 10 minutes (e.g. detached worker panic
        // after client abort) so they cannot linger indefinitely across weeks of uptime.
        let pending_cutoff = now - chrono::Duration::seconds(600);
        let mut p_stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp FROM push_audit_log WHERE mode = 'pending'",
            )
            .map_err(|e| format!("Failed querying stale pending pushes: {e}"))?;
        let pending_candidates: Vec<(i64, String)> = p_stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|e| e.to_string())?
            .filter_map(Result::ok)
            .collect();
        for (id, created_str) in pending_candidates {
            if active_confirming_ids.contains(&id) {
                continue;
            }
            let Ok(created_dt) = DateTime::parse_from_rfc3339(created_str.trim()) else {
                continue;
            };
            if created_dt.with_timezone(&Utc) <= pending_cutoff {
                let n = self
                    .conn
                    .execute(
                        "UPDATE push_audit_log
                         SET mode = 'outcome_unknown',
                             detail = 'Stale pending push exceeded 10-minute grace window without completing. Re-sync firewall to confirm state.',
                             updated_at = ?1
                         WHERE id = ?2 AND mode = 'pending'",
                        params![now_iso, id],
                    )
                    .map_err(|e| format!("Failed reconciling stale pending push #{id}: {e}"))?;
                updated += n;
            }
        }
        Ok(updated)
    }

    /// Runs lightweight SQLite planner optimization and checkpoints WAL cleanly if WAL mode is active.
    pub fn run_maintenance(&self) {
        let _ = self.conn.execute_batch("PRAGMA optimize;");
        let mode: Option<String> = self
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .ok();
        if mode
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("wal"))
        {
            let _ = self
                .conn
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }

    pub fn list(&self) -> Result<Vec<SnapshotSummary>, String> {
        if !self.table_exists("snapshots")? {
            return Ok(Vec::new());
        }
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
        if !self.table_exists("snapshots")? {
            return Ok(None);
        }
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

    /// Loads historical snapshots for a specific firewall hostname ordered newest-first by
    /// `captured_at` (with `id` tie-breaker). Dedicated query avoids `list()`'s global LIMIT 200.
    #[allow(dead_code)]
    pub fn list_snapshots_for_host(
        &self,
        hostname: &str,
        limit: usize,
    ) -> Result<Vec<FirewallSnapshot>, String> {
        if !self.table_exists("snapshots")? {
            return Ok(Vec::new());
        }
        let lim = limit.clamp(1, 500) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT payload_json FROM snapshots
                 WHERE LOWER(hostname) = LOWER(?1)
                 ORDER BY captured_at DESC, id DESC
                 LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![hostname.trim(), lim], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            if let Ok(json) = r
                && let Ok(snap) = serde_json::from_str::<FirewallSnapshot>(&json)
            {
                out.push(snap);
            }
        }
        Ok(out)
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
        if !self.table_exists("risk_acceptances")? {
            return Ok(Vec::new());
        }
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

    // ---- Policy Assertions (Intent Tests) ----
    pub fn list_assertions(&self) -> Result<Vec<PolicyAssertion>, String> {
        if !self.table_exists("policy_assertions")? {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, src_zone, src_ip, dst_ip, protocol, dst_port, expected_action, enabled, notes
                 FROM policy_assertions ORDER BY created_at ASC, id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let action_str: String = row.get(7)?;
                let port_opt: Option<i64> = row.get(6)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    port_opt,
                    action_str,
                    row.get::<_, i64>(8)? != 0,
                    row.get::<_, String>(9)?,
                ))
            })
            .map_err(|e| e.to_string())?;

        let mut out = Vec::new();
        for r in rows {
            let (id, name, src_zone, src_ip, dst_ip, protocol, port_opt, action_str, enabled, notes) =
                r.map_err(|e| e.to_string())?;
            let expected_action = ExpectedAction::from_str_strict(&action_str)?;
            let dst_port = match port_opt {
                Some(p) if (1..=65535).contains(&p) => Some(p as u16),
                Some(other) => return Err(format!("Corrupt dst_port {other} in assertion '{id}'")),
                None => None,
            };
            out.push(PolicyAssertion {
                id,
                name,
                src_zone,
                src_ip,
                dst_ip,
                protocol,
                dst_port,
                expected_action,
                enabled,
                notes,
            });
        }
        Ok(out)
    }

    pub fn get_assertion(&self, id: &str) -> Result<Option<PolicyAssertion>, String> {
        if !self.table_exists("policy_assertions")? {
            return Ok(None);
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, src_zone, src_ip, dst_ip, protocol, dst_port, expected_action, enabled, notes
                 FROM policy_assertions WHERE id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![id]).map_err(|e| e.to_string())?;
        if let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let action_str: String = row.get(7).map_err(|e| e.to_string())?;
            let expected_action = ExpectedAction::from_str_strict(&action_str)?;
            let port_opt: Option<i64> = row.get(6).map_err(|e| e.to_string())?;
            let dst_port = match port_opt {
                Some(p) if (1..=65535).contains(&p) => Some(p as u16),
                Some(other) => return Err(format!("Corrupt dst_port {other} in assertion '{id}'")),
                None => None,
            };
            Ok(Some(PolicyAssertion {
                id: row.get(0).map_err(|e| e.to_string())?,
                name: row.get(1).map_err(|e| e.to_string())?,
                src_zone: row.get(2).map_err(|e| e.to_string())?,
                src_ip: row.get(3).map_err(|e| e.to_string())?,
                dst_ip: row.get(4).map_err(|e| e.to_string())?,
                protocol: row.get(5).map_err(|e| e.to_string())?,
                dst_port,
                expected_action,
                enabled: row.get::<_, i64>(8).map_err(|e| e.to_string())? != 0,
                notes: row.get(9).map_err(|e| e.to_string())?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn insert_assertion(&self, a: &PolicyAssertion) -> Result<PolicyAssertion, String> {
        let now = Utc::now().to_rfc3339();
        self.conn
            .execute(
                "INSERT INTO policy_assertions
                 (id, name, src_zone, src_ip, dst_ip, protocol, dst_port, expected_action, enabled, notes, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    a.id,
                    a.name,
                    a.src_zone,
                    a.src_ip,
                    a.dst_ip,
                    a.protocol,
                    a.dst_port.map(i64::from),
                    a.expected_action.as_str(),
                    if a.enabled { 1 } else { 0 },
                    a.notes,
                    now,
                    now
                ],
            )
            .map_err(|e| format!("Failed inserting policy assertion: {e}"))?;
        Ok(a.clone())
    }

    pub fn update_assertion(&self, id: &str, a: &PolicyAssertion) -> Result<Option<PolicyAssertion>, String> {
        let now = Utc::now().to_rfc3339();
        let affected = self
            .conn
            .execute(
                "UPDATE policy_assertions
                 SET name=?1, src_zone=?2, src_ip=?3, dst_ip=?4, protocol=?5, dst_port=?6,
                     expected_action=?7, enabled=?8, notes=?9, updated_at=?10
                 WHERE id=?11",
                params![
                    a.name,
                    a.src_zone,
                    a.src_ip,
                    a.dst_ip,
                    a.protocol,
                    a.dst_port.map(i64::from),
                    a.expected_action.as_str(),
                    if a.enabled { 1 } else { 0 },
                    a.notes,
                    now,
                    id
                ],
            )
            .map_err(|e| format!("Failed updating policy assertion: {e}"))?;
        if affected == 0 {
            return Ok(None);
        }
        let mut updated = a.clone();
        updated.id = id.to_string();
        Ok(Some(updated))
    }

    pub fn delete_assertion(&self, id: &str) -> Result<bool, String> {
        let affected = self
            .conn
            .execute("DELETE FROM policy_assertions WHERE id = ?1", params![id])
            .map_err(|e| format!("Failed deleting policy assertion: {e}"))?;
        Ok(affected > 0)
    }

    pub fn import_assertions(
        &mut self,
        items: &[PolicyAssertion],
        replace: bool,
    ) -> Result<usize, String> {
        let now = Utc::now().to_rfc3339();
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("Failed starting assertion import transaction: {e}"))?;
        if replace {
            tx.execute("DELETE FROM policy_assertions", [])
                .map_err(|e| format!("Failed clearing existing assertions: {e}"))?;
        }
        for a in items {
            tx.execute(
                "INSERT INTO policy_assertions
                 (id, name, src_zone, src_ip, dst_ip, protocol, dst_port, expected_action, enabled, notes, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(id) DO UPDATE SET
                   name=excluded.name,
                   src_zone=excluded.src_zone,
                   src_ip=excluded.src_ip,
                   dst_ip=excluded.dst_ip,
                   protocol=excluded.protocol,
                   dst_port=excluded.dst_port,
                   expected_action=excluded.expected_action,
                   enabled=excluded.enabled,
                   notes=excluded.notes,
                   updated_at=excluded.updated_at",
                params![
                    a.id,
                    a.name,
                    a.src_zone,
                    a.src_ip,
                    a.dst_ip,
                    a.protocol,
                    a.dst_port.map(i64::from),
                    a.expected_action.as_str(),
                    if a.enabled { 1 } else { 0 },
                    a.notes,
                    now,
                    now
                ],
            )
            .map_err(|e| format!("Failed importing assertion '{}': {e}", a.id))?;
        }
        tx.commit()
            .map_err(|e| format!("Failed committing assertion import: {e}"))?;
        Ok(items.len())
    }

    // ---- Host Directory (v3) ----
    pub fn list_hosts(&self) -> Result<Vec<HostRecord>, String> {
        if !self.table_exists("host_directory")? {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT ip, hostname, domain, source, mac, notes
                 FROM host_directory
                 ORDER BY ip ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(|e| e.to_string())?;

        let mut out = Vec::new();
        for r in rows {
            let (ip, hostname, domain, source_str, mac, notes) = r.map_err(|e| e.to_string())?;
            let source = HostSource::from_str_strict(&source_str).unwrap_or(HostSource::ImportJson);
            out.push(HostRecord {
                ip,
                hostname,
                domain,
                source,
                mac,
                notes,
            });
        }
        Ok(out)
    }

    pub fn upsert_hosts(&mut self, records: &[HostRecord], replace: bool) -> Result<usize, String> {
        let now = Utc::now().to_rfc3339();
        let mut validated = Vec::with_capacity(records.len());
        for rec in records {
            validated.push(validate_host_record(rec.clone())?);
        }
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("Failed starting host directory transaction: {e}"))?;
        if replace {
            tx.execute("DELETE FROM host_directory", [])
                .map_err(|e| format!("Failed clearing host_directory: {e}"))?;
        }
        for rec in &validated {
            tx.execute(
                "INSERT INTO host_directory (ip, hostname, domain, source, mac, notes, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(ip) DO UPDATE SET
                   hostname=excluded.hostname,
                   domain=excluded.domain,
                   source=excluded.source,
                   mac=COALESCE(excluded.mac, host_directory.mac),
                   notes=excluded.notes,
                   updated_at=excluded.updated_at",
                params![
                    rec.ip,
                    rec.hostname,
                    rec.domain,
                    rec.source.as_str(),
                    rec.mac,
                    rec.notes,
                    now
                ],
            )
            .map_err(|e| format!("Failed upserting host '{}': {e}", rec.ip))?;
        }
        tx.commit()
            .map_err(|e| format!("Failed committing host directory transaction: {e}"))?;
        Ok(validated.len())
    }

    pub fn delete_host(&self, ip: &str) -> Result<bool, String> {
        let norm = normalize_ip(ip).ok_or_else(|| format!("Invalid IP address '{ip}'"))?;
        let affected = self
            .conn
            .execute("DELETE FROM host_directory WHERE ip = ?1", params![norm])
            .map_err(|e| format!("Failed deleting host '{norm}': {e}"))?;
        Ok(affected > 0)
    }

    // ---- Push Audit Log (v4) ----
    #[allow(clippy::too_many_arguments)]
    pub fn insert_push_audit(
        &self,
        target_id: Option<i64>,
        target_url: &str,
        mode: &str,
        ops_summary_json: &str,
        assertion_summary: &str,
        rollback_revision: Option<&str>,
        expires_at: Option<&str>,
        base_snapshot_id: Option<i64>,
        detail: &str,
    ) -> Result<i64, String> {
        let now = Utc::now().to_rfc3339();
        self.conn
            .execute(
                "INSERT INTO push_audit_log
                 (timestamp, target_id, target_url, mode, ops_summary_json, assertion_summary,
                  rollback_revision, expires_at, base_snapshot_id, detail, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    now,
                    target_id,
                    target_url.trim(),
                    mode.trim(),
                    ops_summary_json,
                    assertion_summary.trim(),
                    rollback_revision.map(str::trim).filter(|s| !s.is_empty()),
                    expires_at.map(str::trim).filter(|s| !s.is_empty()),
                    base_snapshot_id,
                    detail.trim(),
                    now
                ],
            )
            .map_err(|e| format!("Failed inserting push_audit_log row: {e}"))?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn update_push_audit_status(
        &self,
        id: i64,
        mode: &str,
        rollback_revision: Option<&str>,
        expires_at: Option<&str>,
        detail: &str,
    ) -> Result<bool, String> {
        let now = Utc::now().to_rfc3339();
        let affected = self
            .conn
            .execute(
                "UPDATE push_audit_log
                 SET mode = ?1,
                     rollback_revision = COALESCE(?2, rollback_revision),
                     expires_at = COALESCE(?3, expires_at),
                     detail = ?4,
                     updated_at = ?5
                 WHERE id = ?6",
                params![
                    mode.trim(),
                    rollback_revision.map(str::trim).filter(|s| !s.is_empty()),
                    expires_at.map(str::trim).filter(|s| !s.is_empty()),
                    detail.trim(),
                    now,
                    id
                ],
            )
            .map_err(|e| format!("Failed updating push_audit_log #{id}: {e}"))?;
        Ok(affected > 0)
    }

    pub fn list_push_audit(&self, limit: usize) -> Result<Vec<PushAuditEntry>, String> {
        if !self.table_exists("push_audit_log")? {
            return Ok(Vec::new());
        }
        let lim = limit.clamp(1, 500) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp, target_id, target_url, mode, ops_summary_json,
                        assertion_summary, rollback_revision, expires_at, base_snapshot_id,
                        detail, updated_at
                 FROM push_audit_log
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("Failed preparing push_audit_log query: {e}"))?;
        let rows = stmt
            .query_map(params![lim], |row| {
                Ok(PushAuditEntry {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    target_id: row.get(2)?,
                    target_url: row.get(3)?,
                    mode: row.get(4)?,
                    ops_summary_json: row.get(5)?,
                    assertion_summary: row.get(6)?,
                    rollback_revision: row.get(7)?,
                    expires_at: row.get(8)?,
                    base_snapshot_id: row.get(9)?,
                    detail: row.get(10)?,
                    updated_at: row.get(11)?,
                })
            })
            .map_err(|e| format!("Failed querying push_audit_log: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Reconciles any unconfirmed `pending` or `applied` push rows left behind by a prior server process.
    pub fn reconcile_stale_pending_pushes(&self) -> Result<usize, String> {
        if !self.table_exists("push_audit_log")? {
            return Ok(0);
        }
        let now = Utc::now().to_rfc3339();
        let affected = self
            .conn
            .execute(
                "UPDATE push_audit_log
                 SET mode = 'outcome_unknown',
                     detail = CASE
                         WHEN detail = '' THEN 'Unconfirmed push window interrupted by server restart; remote firewall state was not verified.'
                         ELSE detail || ' [Interrupted by server restart; remote state unverified]'
                     END,
                     updated_at = ?1
                 WHERE mode IN ('pending', 'applied')",
                params![now],
            )
            .map_err(|e| format!("Failed reconciling stale push_audit_log rows: {e}"))?;
        Ok(affected)
    }

    // ---- Git-Ops Drift Backup Settings (v5) ----
    pub fn get_gitops_settings(&self) -> Result<GitOpsSettings, String> {
        if !self.table_exists("gitops_settings")? {
            return Ok(GitOpsSettings::default());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT enabled, repo_subdir, author_name, author_email, branch,
                        auto_commit_on_drift, auto_push, last_commit_sha, last_commit_at, last_error
                 FROM gitops_settings
                 WHERE id = 1",
            )
            .map_err(|e| format!("Failed preparing gitops_settings query: {e}"))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| format!("Failed querying gitops_settings: {e}"))?;
        if let Some(row) = rows.next().map_err(|e| e.to_string())? {
            Ok(GitOpsSettings {
                enabled: row.get::<_, i64>(0).map_err(|e| e.to_string())? != 0,
                repo_subdir: row.get(1).map_err(|e| e.to_string())?,
                author_name: row.get(2).map_err(|e| e.to_string())?,
                author_email: row.get(3).map_err(|e| e.to_string())?,
                branch: row.get(4).map_err(|e| e.to_string())?,
                auto_commit_on_drift: row.get::<_, i64>(5).map_err(|e| e.to_string())? != 0,
                auto_push: row.get::<_, i64>(6).map_err(|e| e.to_string())? != 0,
                last_commit_sha: row.get(7).map_err(|e| e.to_string())?,
                last_commit_at: row.get(8).map_err(|e| e.to_string())?,
                last_error: row.get(9).map_err(|e| e.to_string())?,
            })
        } else {
            Ok(GitOpsSettings::default())
        }
    }

    /// Saves user-editable Git-Ops settings while preserving server-managed status fields
    /// (`last_commit_sha`, `last_commit_at`, `last_error`).
    pub fn save_gitops_settings(&self, cfg: &GitOpsSettings) -> Result<GitOpsSettings, String> {
        self.conn
            .execute(
                "INSERT INTO gitops_settings
                 (id, enabled, repo_subdir, author_name, author_email, branch, auto_commit_on_drift, auto_push)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                   enabled=excluded.enabled,
                   repo_subdir=excluded.repo_subdir,
                   author_name=excluded.author_name,
                   author_email=excluded.author_email,
                   branch=excluded.branch,
                   auto_commit_on_drift=excluded.auto_commit_on_drift,
                   auto_push=excluded.auto_push",
                params![
                    if cfg.enabled { 1 } else { 0 },
                    cfg.repo_subdir.trim(),
                    cfg.author_name.trim(),
                    cfg.author_email.trim(),
                    cfg.branch.trim(),
                    if cfg.auto_commit_on_drift { 1 } else { 0 },
                    if cfg.auto_push { 1 } else { 0 },
                ],
            )
            .map_err(|e| format!("Failed saving gitops_settings: {e}"))?;
        self.get_gitops_settings()
    }

    pub fn update_gitops_run_result(
        &self,
        last_commit_sha: Option<&str>,
        last_commit_at: Option<&str>,
        last_error: Option<&str>,
    ) -> Result<GitOpsSettings, String> {
        let current = self.get_gitops_settings()?;
        self.conn
            .execute(
                "INSERT INTO gitops_settings
                 (id, enabled, repo_subdir, author_name, author_email, branch,
                  auto_commit_on_drift, auto_push, last_commit_sha, last_commit_at, last_error)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(id) DO UPDATE SET
                   last_commit_sha=COALESCE(excluded.last_commit_sha, gitops_settings.last_commit_sha),
                   last_commit_at=COALESCE(excluded.last_commit_at, gitops_settings.last_commit_at),
                   last_error=excluded.last_error",
                params![
                    if current.enabled { 1 } else { 0 },
                    current.repo_subdir,
                    current.author_name,
                    current.author_email,
                    current.branch,
                    if current.auto_commit_on_drift { 1 } else { 0 },
                    if current.auto_push { 1 } else { 0 },
                    last_commit_sha.map(str::trim).filter(|s| !s.is_empty()),
                    last_commit_at.map(str::trim).filter(|s| !s.is_empty()),
                    last_error.map(str::trim).filter(|s| !s.is_empty()),
                ],
            )
            .map_err(|e| format!("Failed updating gitops run status: {e}"))?;
        self.get_gitops_settings()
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
            let backup_ready = match std::fs::symlink_metadata(&backup_path) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(format!(
                        "Security block: refusing symlink at SQLite backup path '{}'",
                        backup_path.display()
                    ));
                }
                Ok(m) => m.is_file() && m.len() > 0,
                Err(_) => false,
            };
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
            } else {
                // Existing non-empty regular file: preserve it untouched, but if it is not a
                // valid SQLite database (header magic mismatch), write a fresh unique backup so
                // migration never proceeds without a verified SQLite backup.
                let mut hdr = [0u8; 16];
                let is_sqlite = std::fs::File::open(&backup_path)
                    .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut hdr))
                    .is_ok()
                    && &hdr == b"SQLite format 3\0";
                if !is_sqlite {
                    let ts = Utc::now().format("%Y%m%d%H%M%S%3f");
                    let alt_bak = path.with_file_name(format!("{file_name}.v{current_version}.bak.{ts}"));
                    let alt_tmp = path.with_file_name(format!("{file_name}.v{current_version}.bak.{ts}.tmp"));
                    let alt_str = alt_tmp
                        .to_str()
                        .ok_or_else(|| "Backup temp path is not valid UTF-8".to_string())?;
                    if let Err(e) = conn.execute("VACUUM INTO ?1", params![alt_str]) {
                        let _ = std::fs::remove_file(&alt_tmp);
                        return Err(format!("Pre-upgrade SQLite backup failed: {e}"));
                    }
                    if let Err(e) = std::fs::rename(&alt_tmp, &alt_bak) {
                        let _ = std::fs::remove_file(&alt_tmp);
                        return Err(format!("Failed finalizing SQLite backup file: {e}"));
                    }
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

    if current_version < 2 {
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed starting schema migration v2: {e}"))?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS policy_assertions (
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
            );",
        )
        .map_err(|e| format!("SQLite migration v2 DDL failed: {e}"))?;

        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            params![2_i64, "policy_assertions_v2", now],
        )
        .map_err(|e| format!("Failed recording schema migration v2: {e}"))?;
        tx.execute_batch("PRAGMA user_version = 2;")
            .map_err(|e| format!("Failed updating PRAGMA user_version to 2: {e}"))?;
        tx.commit()
            .map_err(|e| format!("Failed committing schema migration v2: {e}"))?;
    }

    if current_version < 3 {
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed starting schema migration v3: {e}"))?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS host_directory (
                ip TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                domain TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'import_json',
                mac TEXT,
                notes TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );",
        )
        .map_err(|e| format!("SQLite migration v3 DDL failed: {e}"))?;

        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            params![3_i64, "host_directory_v3", now],
        )
        .map_err(|e| format!("Failed recording schema migration v3: {e}"))?;
        tx.execute_batch("PRAGMA user_version = 3;")
            .map_err(|e| format!("Failed updating PRAGMA user_version to 3: {e}"))?;
        tx.commit()
            .map_err(|e| format!("Failed committing schema migration v3: {e}"))?;
    }

    if current_version < 4 {
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed starting schema migration v4: {e}"))?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS push_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                target_id INTEGER,
                target_url TEXT NOT NULL,
                mode TEXT NOT NULL,
                ops_summary_json TEXT NOT NULL,
                assertion_summary TEXT NOT NULL DEFAULT '',
                rollback_revision TEXT,
                expires_at TEXT,
                base_snapshot_id INTEGER,
                detail TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );",
        )
        .map_err(|e| format!("SQLite migration v4 DDL failed: {e}"))?;

        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            params![4_i64, "push_audit_log_v4", now],
        )
        .map_err(|e| format!("Failed recording schema migration v4: {e}"))?;
        tx.execute_batch("PRAGMA user_version = 4;")
            .map_err(|e| format!("Failed updating PRAGMA user_version to 4: {e}"))?;
        tx.commit()
            .map_err(|e| format!("Failed committing schema migration v4: {e}"))?;
    }

    if current_version < 5 {
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed starting schema migration v5: {e}"))?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS gitops_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                enabled INTEGER NOT NULL DEFAULT 0,
                repo_subdir TEXT NOT NULL DEFAULT '',
                author_name TEXT NOT NULL DEFAULT 'Gateview Git-Ops',
                author_email TEXT NOT NULL DEFAULT 'gateview@localhost',
                branch TEXT NOT NULL DEFAULT 'main',
                auto_commit_on_drift INTEGER NOT NULL DEFAULT 1,
                auto_push INTEGER NOT NULL DEFAULT 0,
                last_commit_sha TEXT,
                last_commit_at TEXT,
                last_error TEXT
            );",
        )
        .map_err(|e| format!("SQLite migration v5 DDL failed: {e}"))?;

        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
            params![5_i64, "gitops_settings_v5", now],
        )
        .map_err(|e| format!("Failed recording schema migration v5: {e}"))?;
        tx.execute_batch("PRAGMA user_version = 5;")
            .map_err(|e| format!("Failed updating PRAGMA user_version to 5: {e}"))?;
        tx.commit()
            .map_err(|e| format!("Failed committing schema migration v5: {e}"))?;
    }

    // Idempotent expression index matching `list_snapshots_for_host` (`WHERE LOWER(hostname) = LOWER(?1)`).
    // Safe on every read-write open without bumping TARGET_SCHEMA_VERSION past 5.
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_snapshots_host_captured
         ON snapshots (LOWER(hostname), captured_at DESC, id DESC);",
    )
    .map_err(|e| format!("Failed ensuring SQLite snapshot host index: {e}"))?;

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
            hosts: vec![],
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
        assert_eq!(mig_count, TARGET_SCHEMA_VERSION);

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

        // Idempotent reopen must NOT create a v1/v2/v3 backup or duplicate migration rows.
        let reopened = SnapshotDb::open_at(&db_path).expect("reopen upgraded db");
        assert!(!dir.join("gateview.db.v1.bak").exists());
        assert!(!dir.join("gateview.db.v2.bak").exists());
        assert!(!dir.join("gateview.db.v3.bak").exists());
        let mig_count: i64 = reopened
            .conn
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mig_count, TARGET_SCHEMA_VERSION);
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
        // Non-SQLite sentinel must also trigger a fresh verified alternate backup!
        let alt_exists = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.starts_with("gateview.db.v0.bak.") && !n.ends_with(".tmp")
            });
        assert!(alt_exists, "must create alternate SQLite backup when .bak is not SQLite");

        #[cfg(unix)]
        {
            let dir_sym = temp_test_dir("bak-symlink");
            let db_path_sym = dir_sym.join("gateview.db");
            let target_sym = dir_sym.join("outside-file");
            create_v0(&db_path_sym);
            std::fs::write(&target_sym, b"victim").unwrap();
            std::os::unix::fs::symlink(&target_sym, dir_sym.join("gateview.db.v0.bak")).unwrap();
            let sym_err = SnapshotDb::open_at(&db_path_sym)
                .err()
                .expect("symlink at .bak must fail closed");
            assert!(sym_err.contains("symlink"), "unexpected err: {sym_err}");
            let _ = std::fs::remove_dir_all(&dir_sym);
        }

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

    #[test]
    fn v050_v1_db_creates_v1_backup_and_migrates_to_v2_preserving_data() {
        let dir = temp_test_dir("v1-to-v2");
        let db_path = dir.join("gateview.db");

        // Build a realistic v0.5.0 (schema v1) database without policy_assertions.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                );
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
                CREATE TABLE geoip_blocklist (country_code TEXT PRIMARY KEY);
                INSERT INTO schema_migrations (version, name, applied_at)
                VALUES (1, 'initial_schema_v1', '2026-12-22T00:00:00Z');
                PRAGMA user_version = 1;",
            )
            .unwrap();
            let json = serde_json::to_string(&sample_snapshot()).unwrap();
            conn.execute(
                "INSERT INTO snapshots (client_name, hostname, platform, source, captured_at, rule_count, iface_count, payload_json, raw_xml)
                 VALUES ('Vanguard', 'vanguard-fw', 'opnsense', 'xml:vanguard.xml', '2026-12-22T00:00:00Z', 0, 0, ?1, '<opnsense/>')",
                params![json],
            )
            .unwrap();
        }

        // First verify read-only open against v1 DB does NOT migrate or fail on missing policy_assertions.
        {
            let ro = SnapshotDb::open_read_only_at(&db_path)
                .expect("read-only open v1")
                .expect("file exists");
            assert_eq!(ro.list().unwrap().len(), 1);
            assert!(ro.list_assertions().unwrap().is_empty());
            assert!(!dir.join("gateview.db.v1.bak").exists());
            let ver: i64 = ro
                .conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(ver, 1);
        }

        // Now open read-write to upgrade v1 -> v2.
        let mut upgraded = SnapshotDb::open_at(&db_path).expect("upgrade v1 -> v2");
        let bak_path = dir.join("gateview.db.v1.bak");
        assert!(bak_path.exists(), "v1 -> v2 upgrade must create gateview.db.v1.bak");
        assert!(std::fs::metadata(&bak_path).unwrap().len() > 0);

        let user_ver: i64 = upgraded
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_ver, TARGET_SCHEMA_VERSION);

        let snaps = upgraded.list().unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].hostname, "vanguard-fw");

        // CRUD & transactional import on policy_assertions.
        let a1 = PolicyAssertion {
            id: "asrt-001".into(),
            name: "Block IoT lateral".into(),
            src_zone: "opt4".into(),
            src_ip: "10.0.40.50".into(),
            dst_ip: "10.0.20.10".into(),
            protocol: "tcp".into(),
            dst_port: Some(443),
            expected_action: ExpectedAction::Block,
            enabled: true,
            notes: "Segmentation".into(),
        };
        upgraded.insert_assertion(&a1).unwrap();
        assert_eq!(upgraded.get_assertion("asrt-001").unwrap(), Some(a1.clone()));

        let mut a1_edit = a1.clone();
        a1_edit.enabled = false;
        a1_edit.notes = "Paused".into();
        upgraded.update_assertion("asrt-001", &a1_edit).unwrap();
        assert!(!upgraded.get_assertion("asrt-001").unwrap().unwrap().enabled);

        let imported = vec![
            PolicyAssertion {
                id: "asrt-002".into(),
                name: "Allow DNS".into(),
                src_zone: "opt4".into(),
                src_ip: "10.0.40.50".into(),
                dst_ip: "10.0.10.2".into(),
                protocol: "udp".into(),
                dst_port: Some(53),
                expected_action: ExpectedAction::Pass,
                enabled: true,
                notes: "".into(),
            },
        ];
        upgraded.import_assertions(&imported, false).unwrap();
        assert_eq!(upgraded.list_assertions().unwrap().len(), 2);

        upgraded.import_assertions(&imported, true).unwrap();
        assert_eq!(upgraded.list_assertions().unwrap().len(), 1);
        assert!(upgraded.delete_assertion("asrt-002").unwrap());
        assert!(upgraded.list_assertions().unwrap().is_empty());

        // Read-only open must reject mutations at the SQLite level.
        drop(upgraded);
        let ro2 = SnapshotDb::open_read_only_at(&db_path)
            .expect("reopen read-only v2")
            .expect("exists");
        assert!(ro2.insert_assertion(&a1).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_db_creates_v2_backup_and_migrates_to_v3_preserving_data_and_host_crud() {
        let dir = temp_test_dir("v2-to-v3");
        let db_path = dir.join("gateview.db");

        // Build a v0.6.0 (schema v2) database with snapshot + policy_assertions, without host_directory.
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
                INSERT INTO policy_assertions VALUES ('asrt-keep', 'Keep me', 'opt4', '10.0.40.50', '10.0.10.2', 'udp', 53, 'pass', 1, '', '2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z');
                PRAGMA user_version = 2;",
            )
            .unwrap();
            let json = serde_json::to_string(&sample_snapshot()).unwrap();
            conn.execute(
                "INSERT INTO snapshots (client_name, hostname, platform, source, captured_at, rule_count, iface_count, payload_json, raw_xml)
                 VALUES ('Lab', 'fw-v2', 'opnsense', 'xml:v2.xml', '2026-12-24T00:00:00Z', 0, 0, ?1, '<opnsense/>')",
                params![json],
            )
            .unwrap();
        }

        // Read-only open on v2 DB must NOT migrate or create .v2.bak, and list_hosts() returns empty cleanly.
        {
            let ro = SnapshotDb::open_read_only_at(&db_path)
                .expect("read-only open v2")
                .expect("exists");
            assert!(ro.list_hosts().unwrap().is_empty());
            assert!(!dir.join("gateview.db.v2.bak").exists());
            let ver: i64 = ro
                .conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(ver, 2);
        }

        // Read-write open upgrades v2 -> v3 and creates atomic .v2.bak backup.
        let mut upgraded = SnapshotDb::open_at(&db_path).expect("upgrade v2 -> v3");
        let bak_path = dir.join("gateview.db.v2.bak");
        assert!(bak_path.exists(), "v2 -> v3 upgrade must create gateview.db.v2.bak");
        assert!(std::fs::metadata(&bak_path).unwrap().len() > 0);

        let user_ver: i64 = upgraded
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_ver, TARGET_SCHEMA_VERSION);
        let mig_name: String = upgraded
            .conn
            .query_row(
                "SELECT name FROM schema_migrations WHERE version = 3",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(mig_name, "host_directory_v3");

        // Preserved snapshots and assertions
        assert_eq!(upgraded.list().unwrap().len(), 1);
        assert_eq!(upgraded.list_assertions().unwrap().len(), 1);

        // Host directory CRUD + IPv6 canonicalization
        let recs = vec![
            HostRecord {
                ip: "10.0.20.10".into(),
                hostname: "proxy".into(),
                domain: "lab.local".into(),
                source: HostSource::ImportJson,
                mac: Some("aa:bb:cc:dd:ee:ff".into()),
                notes: "Ingress".into(),
            },
            HostRecord {
                ip: "2001:0db8::0001".into(),
                hostname: "v6host".into(),
                domain: "".into(),
                source: HostSource::ImportJson,
                mac: None,
                notes: "".into(),
            },
        ];
        assert_eq!(upgraded.upsert_hosts(&recs, false).unwrap(), 2);
        let listed = upgraded.list_hosts().unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|h| h.ip == "2001:db8::1"));
        assert!(upgraded.delete_host("2001:0db8::1").unwrap());
        assert_eq!(upgraded.list_hosts().unwrap().len(), 1);

        // Read-only open on v3 rejects mutations
        drop(upgraded);
        let ro3 = SnapshotDb::open_read_only_at(&db_path)
            .expect("reopen read-only v3")
            .expect("exists");
        assert_eq!(ro3.list_hosts().unwrap().len(), 1);
        assert!(ro3.delete_host("10.0.20.10").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v3_db_creates_v3_backup_and_migrates_to_v4_preserving_data_and_push_audit_crud() {
        let dir = temp_test_dir("v3-to-v4");
        let db_path = dir.join("gateview.db");

        // Build a Milestone 2 (schema v3) database without push_audit_log.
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
                INSERT INTO host_directory VALUES ('10.0.20.10', 'proxy', 'lab.local', 'import_json', NULL, '', '2026-12-24T00:00:00Z');
                PRAGMA user_version = 3;",
            )
            .unwrap();
            let json = serde_json::to_string(&sample_snapshot()).unwrap();
            conn.execute(
                "INSERT INTO snapshots (client_name, hostname, platform, source, captured_at, rule_count, iface_count, payload_json, raw_xml)
                 VALUES ('Lab', 'fw-v3', 'opnsense', 'xml:v3.xml', '2026-12-24T00:00:00Z', 0, 0, ?1, '<opnsense/>')",
                params![json],
            )
            .unwrap();
        }

        // Read-only open on v3 DB must NOT migrate or create .v3.bak, and list_push_audit() returns empty cleanly.
        {
            let ro = SnapshotDb::open_read_only_at(&db_path)
                .expect("read-only open v3")
                .expect("exists");
            assert!(ro.list_push_audit(50).unwrap().is_empty());
            assert!(!dir.join("gateview.db.v3.bak").exists());
        }

        // Read-write open upgrades v3 -> v4 and creates atomic gateview.db.v3.bak.
        let upgraded = SnapshotDb::open_at(&db_path).expect("upgrade v3 -> v4");
        let bak_path = dir.join("gateview.db.v3.bak");
        assert!(bak_path.exists(), "v3 -> v4 upgrade must create gateview.db.v3.bak");
        assert!(std::fs::metadata(&bak_path).unwrap().len() > 0);

        let user_ver: i64 = upgraded
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_ver, TARGET_SCHEMA_VERSION);
        let mig_name: String = upgraded
            .conn
            .query_row(
                "SELECT name FROM schema_migrations WHERE version = 4",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(mig_name, "push_audit_log_v4");

        // Preserved snapshots and host_directory rows
        assert_eq!(upgraded.list().unwrap().len(), 1);
        assert_eq!(upgraded.list_hosts().unwrap().len(), 1);

        // Push audit log CRUD + stale pending reconciliation
        let row_id = upgraded
            .insert_push_audit(
                Some(1),
                "https://10.0.0.1",
                "applied",
                "{\"add\":1,\"update\":0,\"toggle\":1,\"delete\":0}",
                "2/2 PASS",
                Some("1700000123"),
                Some("2026-12-24T12:01:00Z"),
                Some(1),
                "Staged apply waiting confirm",
            )
            .unwrap();
        let listed = upgraded.list_push_audit(20).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, row_id);
        assert_eq!(listed[0].mode, "applied");
        assert_eq!(listed[0].rollback_revision.as_deref(), Some("1700000123"));

        assert!(
            upgraded
                .update_push_audit_status(row_id, "confirmed", None, None, "Confirmed by operator")
                .unwrap()
        );
        let after = upgraded.list_push_audit(20).unwrap();
        assert_eq!(after[0].mode, "confirmed");

        // Insert an unconfirmed pending row and verify startup reconciliation marks it rolled_back
        let stale_id = upgraded
            .insert_push_audit(
                Some(1),
                "https://10.0.0.1",
                "applied",
                "{}",
                "0/0",
                Some("1700000999"),
                None,
                Some(1),
                "",
            )
            .unwrap();
        assert_eq!(upgraded.reconcile_stale_pending_pushes().unwrap(), 1);
        let rows = upgraded.list_push_audit(20).unwrap();
        let reconciled = rows.iter().find(|r| r.id == stale_id).unwrap();
        assert_eq!(reconciled.mode, "outcome_unknown");

        // Read-only open on v4/v5 rejects mutations
        drop(upgraded);
        let ro4 = SnapshotDb::open_read_only_at(&db_path)
            .expect("reopen read-only v4")
            .expect("exists");
        assert_eq!(ro4.list_push_audit(20).unwrap().len(), 2);
        assert!(
            ro4.insert_push_audit(None, "https://x", "dry_run", "{}", "", None, None, None, "")
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v4_db_creates_v4_backup_and_migrates_to_v5_preserving_data_and_gitops_crud() {
        let dir = temp_test_dir("v4-to-v5");
        let db_path = dir.join("gateview.db");

        // Build a schema v4 database without gitops_settings.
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
                CREATE TABLE push_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    target_id INTEGER,
                    target_url TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    ops_summary_json TEXT NOT NULL,
                    assertion_summary TEXT NOT NULL DEFAULT '',
                    rollback_revision TEXT,
                    expires_at TEXT,
                    base_snapshot_id INTEGER,
                    detail TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );
                INSERT INTO schema_migrations VALUES (1, 'initial_schema_v1', '2026-12-22T00:00:00Z');
                INSERT INTO schema_migrations VALUES (2, 'policy_assertions_v2', '2026-12-24T00:00:00Z');
                INSERT INTO schema_migrations VALUES (3, 'host_directory_v3', '2026-12-24T00:00:00Z');
                INSERT INTO schema_migrations VALUES (4, 'push_audit_log_v4', '2026-12-24T00:00:00Z');
                PRAGMA user_version = 4;",
            )
            .unwrap();
            let json = serde_json::to_string(&sample_snapshot()).unwrap();
            conn.execute(
                "INSERT INTO snapshots (client_name, hostname, platform, source, captured_at, rule_count, iface_count, payload_json, raw_xml)
                 VALUES ('Lab', 'fw-v4', 'opnsense', 'xml:v4.xml', '2026-12-24T00:00:00Z', 0, 0, ?1, '<opnsense/>')",
                params![json],
            )
            .unwrap();
        }

        // Read-only open on v4 DB must NOT migrate or create .v4.bak, and get_gitops_settings() returns defaults cleanly.
        {
            let ro = SnapshotDb::open_read_only_at(&db_path)
                .expect("read-only open v4")
                .expect("exists");
            let def = ro.get_gitops_settings().unwrap();
            assert!(!def.enabled);
            assert!(def.auto_commit_on_drift);
            assert!(!def.auto_push);
            assert!(!dir.join("gateview.db.v4.bak").exists());
        }

        // Read-write open upgrades v4 -> v5 and creates atomic gateview.db.v4.bak.
        let upgraded = SnapshotDb::open_at(&db_path).expect("upgrade v4 -> v5");
        let bak_path = dir.join("gateview.db.v4.bak");
        assert!(bak_path.exists(), "v4 -> v5 upgrade must create gateview.db.v4.bak");
        assert!(std::fs::metadata(&bak_path).unwrap().len() > 0);

        let user_ver: i64 = upgraded
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_ver, TARGET_SCHEMA_VERSION);
        let mig_name: String = upgraded
            .conn
            .query_row(
                "SELECT name FROM schema_migrations WHERE version = 5",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(mig_name, "gitops_settings_v5");
        assert_eq!(upgraded.list().unwrap().len(), 1);

        // Save config, record run result, verify subsequent config save preserves run status
        let saved = upgraded
            .save_gitops_settings(&GitOpsSettings {
                enabled: true,
                repo_subdir: "homelab".to_string(),
                author_name: "Ops Bot".to_string(),
                author_email: "ops@example.com".to_string(),
                branch: "drift".to_string(),
                auto_commit_on_drift: true,
                auto_push: false,
                last_commit_sha: Some("forged-sha".to_string()),
                last_commit_at: Some("forged-at".to_string()),
                last_error: Some("forged-err".to_string()),
            })
            .unwrap();
        assert!(saved.enabled);
        assert_eq!(saved.repo_subdir, "homelab");
        assert_eq!(saved.last_commit_sha, None);

        let after_run = upgraded
            .update_gitops_run_result(
                Some("0123456789abcdef0123456789abcdef01234567"),
                Some("2026-12-24T12:30:00Z"),
                None,
            )
            .unwrap();
        assert_eq!(
            after_run.last_commit_sha.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(after_run.last_error, None);

        let saved_again = upgraded
            .save_gitops_settings(&GitOpsSettings {
                auto_push: true,
                ..after_run.clone()
            })
            .unwrap();
        assert!(saved_again.auto_push);
        assert_eq!(
            saved_again.last_commit_sha.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );

        // Read-only open on v5 rejects mutations
        drop(upgraded);
        let ro5 = SnapshotDb::open_read_only_at(&db_path)
            .expect("reopen read-only v5")
            .expect("exists");
        assert!(ro5.get_gitops_settings().unwrap().enabled);
        assert!(ro5.save_gitops_settings(&GitOpsSettings::default()).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_v050_schema_v1_full_upgrade_v1_to_v5_with_v050_json_and_zero_data_loss() {
        let dir = temp_test_dir("real-v050");
        let db_path = dir.join("gateview.db");

        // Exact v0.5.0 payload_json format (NO `hosts` field!) and all 6 v0.5.0 tables populated.
        let v050_payload_json = r#"{
            "platform": "opnsense",
            "hostname": "prod-fw01.lab",
            "source": "xml:config-v050.xml",
            "captured_at": "2026-12-22T18:00:00Z",
            "interfaces": [
                {"id":"wan","name":"WAN","device":"igb0","enabled":true,"cidr":"198.51.100.1/24","ip_address":"198.51.100.1","vlan_tag":null,"status":"up"},
                {"id":"lan","name":"LAN","device":"igb1","enabled":true,"cidr":"10.10.10.1/24","ip_address":"10.10.10.1","vlan_tag":null,"status":"up"}
            ],
            "aliases": {},
            "nat_rules": [],
            "rules": [
                {"id":"rule-1","order":1,"enabled":true,"floating":false,"automatic":false,"quick":true,"action":"pass","interface":"lan","direction":"in","ip_family":"inet","protocol":"any","src":"lan","src_not":false,"src_port":null,"dst":"any","dst_not":false,"dst_port":null,"gateway":null,"log":false,"description":"LAN out","stats":null}
            ],
            "active_states": 42,
            "state_limit": 100000
        }"#;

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
                CREATE TABLE geoip_blocklist (country_code TEXT PRIMARY KEY);
                INSERT INTO schema_migrations VALUES (1, 'initial_schema_v1', '2026-12-22T18:00:00Z');
                INSERT INTO targets (client_name, site_name, url, key_file, insecure_tls, poll_interval_mins, tags, last_sync_at, last_snapshot_id, last_score, last_findings, drift_status, drift_summary)
                VALUES ('Homelab', 'Edge', 'https://10.10.10.1', '~/.config/gateview/opn.txt', 1, 60, 'opnsense', '2026-12-22T18:00:00Z', 1, 92, 1, 'clean', 'Baseline');
                INSERT INTO risk_acceptances (hostname, rule_id, finding_code, reason, accepted_by, expires_at, created_at)
                VALUES ('prod-fw01.lab', 'rule-1', 'BROAD_ALLOW_ANY', 'Intentional LAN egress', 'josh', '2028-01-01', '2026-12-22T18:00:00Z');
                INSERT INTO alert_settings (id, webhook_url, webhook_type, alert_on_drift, alert_on_high_finding, enabled)
                VALUES (1, 'https://ntfy.sh/test-topic', 'ntfy', 1, 1, 1);
                INSERT INTO geoip_blocklist VALUES ('RU'), ('KP');
                PRAGMA user_version = 1;",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO snapshots (client_name, hostname, platform, source, captured_at, rule_count, iface_count, payload_json, raw_xml)
                 VALUES ('Homelab', 'prod-fw01.lab', 'opnsense', 'xml:config-v050.xml', '2026-12-22T18:00:00Z', 1, 2, ?1, '<opnsense/>')",
                params![v050_payload_json],
            )
            .unwrap();
        }

        let upgraded = SnapshotDb::open_at(&db_path).expect("v0.5.0 -> v0.9.0 upgrade");
        let bak_path = dir.join("gateview.db.v1.bak");
        assert!(bak_path.exists(), "must create atomic gateview.db.v1.bak");
        assert!(std::fs::metadata(&bak_path).unwrap().len() > 0);
        assert!(!dir.join("gateview.db.v1.bak.tmp").exists());

        let ver: i64 = upgraded
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 5);
        let migs: Vec<i64> = upgraded
            .conn
            .prepare("SELECT version FROM schema_migrations ORDER BY version ASC")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(migs, vec![1, 2, 3, 4, 5]);

        // Zero data loss across all pre-existing v0.5.0 tables + v0.5.0 JSON deserializes cleanly
        let snaps = upgraded.list().unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].hostname, "prod-fw01.lab");
        let loaded_snap = upgraded.get(snaps[0].id).unwrap().expect("v0.5.0 snapshot deserializes");
        assert_eq!(loaded_snap.rules.len(), 1);
        assert!(loaded_snap.hosts.is_empty(), "missing hosts field defaults to empty vec");
        assert_eq!(upgraded.get_raw_xml(snaps[0].id).unwrap().as_deref(), Some("<opnsense/>"));
        assert_eq!(upgraded.list_targets().unwrap().len(), 1);
        assert_eq!(upgraded.list_acceptances().unwrap().len(), 1);
        assert!(upgraded.get_alert_settings().unwrap().enabled);
        assert_eq!(upgraded.get_geoip_blocklist().unwrap(), vec!["KP", "RU"]);

        // All new v2..v5 tables are ready and operational
        assert!(upgraded.list_assertions().unwrap().is_empty());
        assert!(upgraded.list_hosts().unwrap().is_empty());
        assert!(upgraded.list_push_audit(10).unwrap().is_empty());
        assert!(!upgraded.get_gitops_settings().unwrap().enabled);

        // Expression index exists
        let has_idx: i64 = upgraded
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_snapshots_host_captured'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_idx, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_retention_preserves_active_targets_manual_xml_and_caps_push_audit() {
        let db = SnapshotDb::open_in_memory().unwrap();
        // Insert 1 manual XML snapshot (must never be pruned)
        let mut xml_snap = sample_snapshot();
        xml_snap.source = "xml:manual.xml".into();
        xml_snap.captured_at = "2026-01-01T00:00:00Z".into();
        let manual_id = db.insert_with_xml(&xml_snap, "Lab", Some("<opnsense/>")).unwrap();

        // Insert 25 auto-polled API snapshots
        let mut api_ids = Vec::new();
        for day in 1..=25u32 {
            let mut s = sample_snapshot();
            s.source = "opnsense-api:10.0.0.1".into();
            s.captured_at = format!("2026-02-{day:02}T00:00:00Z");
            api_ids.push(db.insert(&s, "Lab").unwrap());
        }
        // Protect oldest API snapshot via target.last_snapshot_id and second-oldest via active_id
        let tid = db
            .insert_target("Lab", "HQ", "https://10.0.0.1", "/tmp/k", false, 60, "")
            .unwrap();
        db.update_target_sync(tid, "2026-02-01T00:00:00Z", api_ids[0], 90, 0, "clean", "")
            .unwrap();
        let active_id = api_ids[1];

        // Cap at 10 per host -> should delete 25 - 10 - 2 protected = 13 rows
        let pruned = db.prune_old_auto_snapshots(10, active_id).unwrap();
        assert_eq!(pruned, 13);
        assert!(db.get(manual_id).unwrap().is_some(), "manual XML upload must survive retention");
        assert!(db.get(api_ids[0]).unwrap().is_some(), "target.last_snapshot_id must survive retention");
        assert!(db.get(active_id).unwrap().is_some(), "active_id must survive retention");
        assert!(db.get(api_ids[24]).unwrap().is_some(), "newest API snapshot must survive retention");
        assert!(db.get(api_ids[2]).unwrap().is_none(), "unprotected old API snapshot should be pruned");

        // Push audit log cap preserves active `applied` row while pruning oldest terminal rows
        let active_audit = db
            .insert_push_audit(Some(tid), "https://10.0.0.1", "applied", "{}", "0/0", Some("rb-live"), Some("2099-01-01T00:00:00Z"), Some(active_id), "live")
            .unwrap();
        for i in 0..70 {
            db.insert_push_audit(Some(tid), "https://10.0.0.1", "dry_run", "{}", "0/0", None, None, Some(active_id), &format!("dry-{i}"))
                .unwrap();
        }
        let pruned_audit = db.prune_old_push_audit_rows(50).unwrap();
        assert_eq!(pruned_audit, 20);
        let remaining = db.list_push_audit(100).unwrap();
        assert!(remaining.iter().any(|r| r.id == active_audit && r.mode == "applied"));

        // Reconcile expired applied pushes with mixed RFC3339 offsets (+00:00 and Z)
        let exp_z = db
            .insert_push_audit(Some(tid), "https://10.0.0.1", "applied", "{}", "0/0", Some("rb-z"), Some("2025-01-01T00:00:00Z"), None, "old Z")
            .unwrap();
        let exp_off = db
            .insert_push_audit(Some(tid), "https://10.0.0.1", "applied", "{}", "0/0", Some("rb-off"), Some("2025-01-01T00:00:00+00:00"), None, "old +00:00")
            .unwrap();
        let confirming = db
            .insert_push_audit(Some(tid), "https://10.0.0.1", "applied", "{}", "0/0", Some("rb-conf"), Some("2025-01-01T00:00:00Z"), None, "confirming")
            .unwrap();
        let mut active_confirming = HashSet::new();
        active_confirming.insert(confirming);
        let reconciled = db.reconcile_expired_applied_pushes(&active_confirming, 60).unwrap();
        assert_eq!(reconciled, 2);
        let after = db.list_push_audit(100).unwrap();
        assert_eq!(after.iter().find(|r| r.id == exp_z).unwrap().mode, "expired_unverified");
        assert_eq!(after.iter().find(|r| r.id == exp_off).unwrap().mode, "expired_unverified");
        assert_eq!(after.iter().find(|r| r.id == confirming).unwrap().mode, "applied");
        assert_eq!(after.iter().find(|r| r.id == active_audit).unwrap().mode, "applied");
    }
}
