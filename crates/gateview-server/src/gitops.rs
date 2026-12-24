use crate::auth::random_bytes;
use crate::db::{GitOpsSettings, SnapshotDb};
use chrono::Utc;
use pf_core::assertions::{AssertionReport, PolicyAssertion, evaluate_assertions};
use pf_core::audit::audit_snapshot_with_profile;
use pf_core::exposure::{ExposureBoard, build_exposure_board};
use pf_core::hosts::{HostDirectory, HostRecord};
use pf_core::model::{ComplianceProfile, FirewallSnapshot, RiskAcceptance, Severity};
use pf_core::sanitize_xml::try_sanitize_config_xml_for_gitops;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const GIT_LOCAL_TIMEOUT_SECS: u64 = 30;
const GIT_PUSH_TIMEOUT_SECS: u64 = 45;
const STALE_GIT_LOCK_AGE_SECS: u64 = 600; // 10 minutes
const STALE_TEMP_INDEX_AGE_SECS: u64 = 3600; // 1 hour

#[derive(Debug, Clone, Serialize)]
pub struct GitOpsRunResult {
    pub committed: bool,
    pub commit_sha: Option<String>,
    pub commit_at: Option<String>,
    pub pushed: bool,
    pub files_written: Vec<String>,
    pub target_dir: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct GitOpsSnapshotInput {
    pub client_name: String,
    pub snapshot: FirewallSnapshot,
    pub raw_xml: Option<String>,
    pub acceptances: Vec<RiskAcceptance>,
    pub assertions: Vec<PolicyAssertion>,
    pub db_hosts: Vec<HostRecord>,
    pub reason: String,
}

pub fn default_gitops_base_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("GATEVIEW_GITOPS_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let db_path = SnapshotDb::default_db_path();
    db_path
        .parent()
        .map(|p| p.join("gitops"))
        .unwrap_or_else(|| PathBuf::from("gitops"))
}

pub fn validate_author_name(name: &str) -> Result<String, String> {
    let t = name.trim();
    if t.is_empty() || t.len() > 128 {
        return Err("author_name must be 1-128 characters".to_string());
    }
    if t.starts_with('-')
        || t.bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'<' || b == b'>')
    {
        return Err("author_name contains disallowed characters".to_string());
    }
    Ok(t.to_string())
}

pub fn validate_author_email(email: &str) -> Result<String, String> {
    let t = email.trim();
    if t.is_empty() || t.len() > 128 {
        return Err("author_email must be 1-128 characters".to_string());
    }
    if t.starts_with('-')
        || t.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || b == b'<' || b == b'>'
        })
    {
        return Err("author_email contains disallowed characters".to_string());
    }
    Ok(t.to_string())
}

pub fn validate_branch_name(branch: &str) -> Result<String, String> {
    let t = branch.trim();
    if t.is_empty() || t.len() > 128 {
        return Err("branch must be 1-128 characters".to_string());
    }
    if t.starts_with('-')
        || t.starts_with('/')
        || t.ends_with('/')
        || t.starts_with('.')
        || t.ends_with('.')
        || t.ends_with(".lock")
        || t.contains("..")
        || t.contains("//")
        || t.contains("@{")
        || t == "@"
    {
        return Err(format!("Invalid Git branch name '{t}'"));
    }
    if t.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
    }) {
        return Err(format!("Git branch name '{t}' contains disallowed characters"));
    }
    for seg in t.split('/') {
        if seg.is_empty() || seg.starts_with('.') || seg.ends_with(".lock") {
            return Err(format!("Invalid Git branch segment in '{t}'"));
        }
    }
    Ok(t.to_string())
}

pub fn validate_repo_subdir(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() > 256 {
        return Err("repo_subdir exceeds 256 characters".to_string());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b':') {
        return Err("repo_subdir contains forbidden path characters".to_string());
    }
    if trimmed.starts_with('/') {
        return Err("Security block: repo_subdir must be a relative path (no leading '/')".to_string());
    }
    for raw_seg in trimmed.split('/') {
        if raw_seg.is_empty() || raw_seg == "." || raw_seg == ".." || raw_seg == ".git" {
            return Err(format!("Security block: forbidden repo_subdir segment '{raw_seg}'"));
        }
    }
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| "repo_subdir contains non-UTF-8 segment".to_string())?;
                if s.is_empty() || s == "." || s == ".." || s == ".git" {
                    return Err(format!("Security block: forbidden repo_subdir segment '{s}'"));
                }
                parts.push(s.to_string());
            }
            Component::ParentDir => {
                return Err("Security block: repo_subdir must not contain '..'".to_string());
            }
            Component::CurDir => {
                return Err("Security block: repo_subdir must not contain '.'".to_string());
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err("Security block: repo_subdir must be relative".to_string());
            }
        }
    }
    Ok(parts)
}

/// Validates and resolves `repo_subdir` strictly inside `base_root`, blocking `..`,
/// absolute paths, and symlink escapes at every path component.
pub fn resolve_confined_repo_dir(
    base_root: &Path,
    repo_subdir: &str,
    create_if_missing: bool,
) -> Result<PathBuf, String> {
    let parts = validate_repo_subdir(repo_subdir)?;

    match std::fs::symlink_metadata(base_root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("Security block: Git-Ops base directory must not be a symlink".to_string());
            }
            if !meta.is_dir() {
                return Err("Git-Ops base path exists and is not a directory".to_string());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if create_if_missing {
                std::fs::create_dir_all(base_root)
                    .map_err(|ce| format!("Failed creating Git-Ops base dir: {ce}"))?;
            } else {
                let mut synthetic = base_root.to_path_buf();
                for p in &parts {
                    synthetic.push(p);
                }
                return Ok(synthetic);
            }
        }
        Err(e) => return Err(format!("Failed inspecting Git-Ops base dir: {e}")),
    }

    let canonical_base = std::fs::canonicalize(base_root)
        .map_err(|e| format!("Failed canonicalizing Git-Ops base dir: {e}"))?;

    let mut cur = canonical_base.clone();
    for seg in &parts {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Security block: symlink escape rejected at '{}'",
                        seg
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "Git-Ops repo_subdir component '{}' is not a directory",
                        seg
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if create_if_missing {
                    std::fs::create_dir(&cur)
                        .map_err(|ce| format!("Failed creating Git-Ops dir '{}': {ce}", seg))?;
                } else {
                    continue;
                }
            }
            Err(e) => return Err(format!("Failed inspecting Git-Ops subdir '{}': {e}", seg)),
        }
    }

    if create_if_missing || cur.exists() {
        let canonical_target = std::fs::canonicalize(&cur)
            .map_err(|e| format!("Failed canonicalizing Git-Ops repo dir: {e}"))?;
        if !canonical_target.starts_with(&canonical_base) {
            return Err("Security block: Git-Ops repository escapes confined root".to_string());
        }
        let dot_git = canonical_target.join(".git");
        match std::fs::symlink_metadata(&dot_git) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(
                        "Security block: .git inside Git-Ops repo must be a real directory (not a symlink or gitdir file)"
                            .to_string(),
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Failed inspecting .git inside Git-Ops repo: {e}")),
        }
        Ok(canonical_target)
    } else {
        Ok(cur)
    }
}

pub fn validate_gitops_settings(cfg: &GitOpsSettings, base_root: &Path) -> Result<GitOpsSettings, String> {
    let author_name = validate_author_name(&cfg.author_name)?;
    let author_email = validate_author_email(&cfg.author_email)?;
    let branch = validate_branch_name(&cfg.branch)?;
    let _ = resolve_confined_repo_dir(base_root, &cfg.repo_subdir, false)?;
    Ok(GitOpsSettings {
        enabled: cfg.enabled,
        repo_subdir: cfg.repo_subdir.trim().to_string(),
        author_name,
        author_email,
        branch,
        auto_commit_on_drift: cfg.auto_commit_on_drift,
        auto_push: cfg.auto_push,
        last_commit_sha: cfg.last_commit_sha.clone(),
        last_commit_at: cfg.last_commit_at.clone(),
        last_error: cfg.last_error.clone(),
    })
}

pub fn sanitize_slug(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-' {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let cleaned = out.trim_matches(|c| c == '.' || c == '-');
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || cleaned == ".git" {
        fallback.to_string()
    } else {
        cleaned.chars().take(64).collect()
    }
}

fn ensure_confined_subdir(parent: &Path, seg: &str, canonical_root: &Path) -> Result<PathBuf, String> {
    let child = parent.join(seg);
    match std::fs::symlink_metadata(&child) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("Security block: symlink rejected at '{seg}'"));
            }
            if !meta.is_dir() {
                return Err(format!("Artifact path '{seg}' exists and is not a directory"));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(&child)
                .map_err(|ce| format!("Failed creating artifact dir '{seg}': {ce}"))?;
        }
        Err(e) => return Err(format!("Failed inspecting artifact dir '{seg}': {e}")),
    }
    let canon = std::fs::canonicalize(&child)
        .map_err(|e| format!("Failed canonicalizing artifact dir '{seg}': {e}"))?;
    if !canon.starts_with(canonical_root) {
        return Err("Security block: artifact directory escapes confined repository".to_string());
    }
    Ok(canon)
}

fn verify_dir_confined(dir: &Path, canonical_root: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("Failed inspecting artifact dir: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("Security block: symlink rejected at artifact directory".to_string());
    }
    let canon = std::fs::canonicalize(dir)
        .map_err(|e| format!("Failed canonicalizing artifact dir: {e}"))?;
    if !canon.starts_with(canonical_root) {
        return Err("Security block: artifact directory escapes confined repository".to_string());
    }
    Ok(())
}

/// Atomically writes `content` to `dir/filename` using a unique `create_new` sibling temp file
/// + rename so a pre-planted symlink at `dir/filename` can never be followed or overwritten.
fn write_file_atomic_no_symlink(
    canonical_root: &Path,
    dir: &Path,
    filename: &str,
    content: &[u8],
) -> Result<(), String> {
    if filename.contains('/') || filename.contains('\\') || filename == "." || filename == ".." {
        return Err(format!("Invalid artifact filename '{filename}'"));
    }
    verify_dir_confined(dir, canonical_root)?;
    let dest = dir.join(filename);
    if let Ok(meta) = std::fs::symlink_metadata(&dest)
        && meta.file_type().is_symlink()
    {
        return Err(format!("Security block: refusing to overwrite symlink '{filename}'"));
    }

    let rand = random_bytes::<8>().unwrap_or([0x5a; 8]);
    let suffix: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".{filename}.{suffix}.tmp"));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("Failed creating temp artifact '{filename}': {e}"))?;
    if let Err(e) = f.write_all(content).and_then(|_| f.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed writing temp artifact '{filename}': {e}"));
    }
    drop(f);
    if let Err(e) = verify_dir_confined(dir, canonical_root) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(meta) = std::fs::symlink_metadata(&dest)
        && meta.file_type().is_symlink()
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Security block: refusing to overwrite symlink '{filename}'"));
    }
    if let Err(e) = std::fs::rename(&tmp, &dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed finalizing artifact '{filename}': {e}"));
    }
    Ok(())
}

struct TempIndexGuard(PathBuf);
impl Drop for TempIndexGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Checks known Git lock files inside `canonical_repo/.git` before mutating the repository.
/// - Refuses symlinks (security block).
/// - Refuses fresh lock files (< `stale_age`) with a clear actionable error so an active
///   external `git` process is never clobbered.
/// - Recovers stale regular lock files (>= `stale_age`) left behind by OOM/power-loss crashes.
fn check_and_recover_git_locks(
    canonical_repo: &Path,
    branch: &str,
    stale_age: Duration,
) -> Result<(), String> {
    let dot_git = canonical_repo.join(".git");
    if !dot_git.exists() {
        return Ok(());
    }
    let branch_lock_rel = format!("refs/heads/{branch}.lock");
    let candidates = [
        "index.lock",
        "HEAD.lock",
        "config.lock",
        "packed-refs.lock",
        branch_lock_rel.as_str(),
    ];
    let now = SystemTime::now();
    for rel in candidates {
        let lock_path = dot_git.join(rel);
        let meta = match std::fs::symlink_metadata(&lock_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "Failed inspecting Git lock file '.git/{rel}': {e}"
                ));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Security block: refusing symlink at Git lock path '.git/{rel}'"
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "Git lock path '.git/{rel}' exists and is not a regular file"
            ));
        }
        let age = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .unwrap_or(Duration::ZERO);
        if age >= stale_age {
            std::fs::remove_file(&lock_path).map_err(|e| {
                format!("Failed removing stale Git lock file '.git/{rel}': {e}")
            })?;
        } else {
            return Err(format!(
                "Git repository lock '.git/{rel}' is currently active (age {}s). Wait for any external git operation to finish, or remove the stale lock if no git process is running.",
                age.as_secs()
            ));
        }
    }
    Ok(())
}

/// Best-effort cleanup of orphaned `.tmp` artifact files in `host_dir` and orphaned
/// `gateview-gitops-idx-*` temp index files in `temp_dir` left behind after SIGKILL/OOM.
fn cleanup_stale_gitops_temps(host_dir: &Path, stale_age: Duration) {
    let now = SystemTime::now();
    if let Ok(entries) = std::fs::read_dir(host_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if !(s.starts_with('.') && s.ends_with(".tmp")) {
                continue;
            }
            let path = entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.is_file()
                && meta
                    .modified()
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .is_some_and(|age| age >= stale_age)
            {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    let idx_age = Duration::from_secs(STALE_TEMP_INDEX_AGE_SECS);
    if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if !s.starts_with("gateview-gitops-idx-") {
                continue;
            }
            let path = entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.is_file()
                && meta
                    .modified()
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .is_some_and(|age| age >= idx_age)
            {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

fn redact_brief_text(raw: &str) -> String {
    let upper = raw.to_ascii_uppercase();
    if upper.contains("-----BEGIN ") && (upper.contains("PRIVATE KEY") || upper.contains("OPENSSH PRIVATE KEY") || upper.contains("OPENVPN STATIC KEY")) {
        return "[REDACTED PEM BLOCK]".to_string();
    }
    redact_url_credentials(raw)
}

fn redact_url_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rem = text;
    while let Some(scheme_pos) = rem.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rem[..after_scheme]);
        rem = &rem[after_scheme..];
        // Find end of authority (whitespace, '/', '?', '#')
        let auth_end = rem
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '\'' | '"'))
            .unwrap_or(rem.len());
        let authority = &rem[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rem = &rem[auth_end..];
    }
    out.push_str(rem);
    out
}

fn run_git(
    repo_dir: &Path,
    canonical_repo_str: &str,
    args: &[&str],
    author_name: &str,
    author_email: &str,
    stdin_payload: Option<&str>,
) -> Result<String, String> {
    run_git_with_index(repo_dir, canonical_repo_str, args, author_name, author_email, stdin_payload, None)
}

fn run_git_with_index(
    repo_dir: &Path,
    canonical_repo_str: &str,
    args: &[&str],
    author_name: &str,
    author_email: &str,
    stdin_payload: Option<&str>,
    index_file: Option<&Path>,
) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_dir)
        .env_remove("GATEVIEW_AUTH_TOKEN")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", author_name)
        .env("GIT_AUTHOR_EMAIL", author_email)
        .env("GIT_COMMITTER_NAME", author_name)
        .env("GIT_COMMITTER_EMAIL", author_email)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.symlinks=false",
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "credential.helper=",
            "-c",
            "protocol.file.allow=never",
            "-c",
            &format!("safe.directory={canonical_repo_str}"),
        ])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(idx_path) = index_file {
        cmd.env("GIT_INDEX_FILE", idx_path);
    }

    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed launching git binary: {e}"))?;

    // Drain stdout and stderr concurrently on dedicated threads via bounded mpsc channels
    // to prevent 64 KB pipe deadlocks AND guarantee timeout returns promptly even if a
    // grandchild helper (ssh / git-remote-https) inherited a pipe FD.
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let (tx_out, rx_out) = std::sync::mpsc::channel();
    let (tx_err, rx_err) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = tx_out.send(buf);
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = tx_err.send(buf);
    });

    if let Some(input) = stdin_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("Failed writing commit message to git stdin: {e}"))?;
    }

    let timeout_secs = if args.first().copied() == Some("push") {
        GIT_PUSH_TIMEOUT_SECS
    } else {
        GIT_LOCAL_TIMEOUT_SECS
    };
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = rx_out.recv_timeout(Duration::from_millis(250));
                    let _ = rx_err.recv_timeout(Duration::from_millis(250));
                    return Err(format!(
                        "git {} timed out after {timeout_secs}s and was terminated",
                        args.first().copied().unwrap_or("")
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = rx_out.recv_timeout(Duration::from_millis(250));
                let _ = rx_err.recv_timeout(Duration::from_millis(250));
                return Err(format!("Failed waiting on git command: {e}"));
            }
        }
    };

    let stdout_bytes = rx_out
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default();
    let stderr_bytes = rx_err
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default();

    if !status.success() {
        let stderr = redact_url_credentials(&String::from_utf8_lossy(&stderr_bytes));
        let stdout = redact_url_credentials(&String::from_utf8_lossy(&stdout_bytes));
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        return Err(format!(
            "git {} failed (status {:?}): {detail}",
            args.first().copied().unwrap_or(""),
            status.code()
        ));
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).trim().to_string())
}

fn eval_date_for_snapshot(snap: &FirewallSnapshot) -> String {
    let raw = snap.captured_at.trim();
    if raw.len() >= 10 {
        let prefix = &raw[..10];
        let b = prefix.as_bytes();
        if b[4] == b'-'
            && b[7] == b'-'
            && b[0..4].iter().all(u8::is_ascii_digit)
            && b[5..7].iter().all(u8::is_ascii_digit)
            && b[8..10].iter().all(u8::is_ascii_digit)
        {
            return prefix.to_string();
        }
    }
    Utc::now().format("%Y-%m-%d").to_string()
}

fn severity_rank(s: &Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

fn render_audit_brief_md(
    client_name: &str,
    snap: &FirewallSnapshot,
    audit: &pf_core::model::AuditReport,
    assertions: &AssertionReport,
    exposure: &ExposureBoard,
) -> String {
    let mut md = String::new();
    md.push_str(&format!("# Gateview Git-Ops Audit Brief: {}\n\n", snap.hostname));
    md.push_str(&format!("- **Client:** {}\n", client_name.trim()));
    md.push_str(&format!("- **Platform:** {:?}\n", snap.platform));
    md.push_str(&format!("- **Source:** `{}`\n", redact_brief_text(&snap.source)));
    md.push_str(&format!("- **Captured:** `{}`\n", snap.captured_at));
    md.push_str(&format!(
        "- **Security Score:** {}/100 ({} accepted risks)\n",
        audit.score, audit.accepted_count
    ));
    md.push_str(&format!(
        "- **Rules:** {} total ({} enabled, {} automatic)\n\n",
        audit.total_rules, audit.enabled_rules, audit.automatic_rules
    ));

    // Policy Assertions summary
    md.push_str("## Policy Assertions\n\n");
    md.push_str(&format!(
        "- **Total:** {} | **Passed:** {} | **Failed:** {} | **Skipped:** {}\n\n",
        assertions.total, assertions.passed, assertions.failed, assertions.skipped
    ));
    let mut failed_assertions: Vec<_> = assertions
        .results
        .iter()
        .filter(|r| matches!(r.status, pf_core::assertions::AssertionStatus::Fail))
        .collect();
    failed_assertions.sort_by(|a, b| a.assertion_id.cmp(&b.assertion_id));
    if !failed_assertions.is_empty() {
        for r in failed_assertions {
            md.push_str(&format!(
                "- **FAIL** `{}` ({}): {}\n",
                r.assertion_id, r.name, r.trace_summary
            ));
        }
        md.push('\n');
    }

    // External Exposure summary
    md.push_str("## External Exposure Summary\n\n");
    md.push_str(&format!(
        "- **Exposed Services:** {} total ({} active | Critical: {}, High: {}, Medium: {}, Low: {})\n\n",
        exposure.summary.total_paths,
        exposure.summary.active_paths,
        exposure.summary.critical,
        exposure.summary.high,
        exposure.summary.medium,
        exposure.summary.low
    ));
    if !exposure.paths.is_empty() {
        let mut sorted_exp = exposure.paths.clone();
        sorted_exp.sort_by(|a, b| {
            a.risk_tier
                .cmp(&b.risk_tier)
                .then_with(|| a.external_port.cmp(&b.external_port))
                .then_with(|| a.protocol.cmp(&b.protocol))
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.id.cmp(&b.id))
        });
        md.push_str("| Risk | Proto | Ext Port | Internal Target | Source | Rule |\n|---|---|---|---|---|---|\n");
        for item in sorted_exp.iter().take(50) {
            md.push_str(&format!(
                "| {:?} | {} | {} | {} | {} | `{}` |\n",
                item.risk_tier,
                item.protocol,
                item.external_port,
                item.target,
                item.source,
                item.rule_id.as_deref().unwrap_or("-")
            ));
        }
        md.push('\n');
    }

    // Findings summary (sorted deterministically)
    md.push_str("## Audit Findings\n\n");
    if audit.findings.is_empty() {
        md.push_str("No audit findings.\n");
    } else {
        let mut findings = audit.findings.clone();
        findings.sort_by(|a, b| {
            severity_rank(&a.severity)
                .cmp(&severity_rank(&b.severity))
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.interface.cmp(&b.interface))
        });
        for f in findings {
            let acc = if f.accepted { " [ACCEPTED]" } else { "" };
            md.push_str(&format!(
                "- **[{:?}]{} {}** (`{}` on `{}`): {}\n",
                f.severity, acc, f.title, f.code, f.interface, f.detail
            ));
        }
    }

    md
}

#[derive(Serialize)]
struct SnapshotGitOpsSummary {
    schema: &'static str,
    client_name: String,
    hostname: String,
    platform: String,
    source: String,
    captured_at: String,
    security_score: u8,
    counts: SnapshotGitOpsCounts,
    zones: Vec<ZoneSummaryRow>,
    aliases: BTreeMap<String, AliasSummaryRow>,
    assertions: AssertionSummaryCounts,
    exposure: ExposureSummaryCounts,
    findings_by_severity: BTreeMap<String, usize>,
}

#[derive(Serialize)]
struct SnapshotGitOpsCounts {
    total_rules: usize,
    enabled_rules: usize,
    disabled_rules: usize,
    automatic_rules: usize,
    nat_rules: usize,
    interfaces: usize,
    aliases: usize,
    findings: usize,
    accepted_findings: usize,
}

#[derive(Serialize)]
struct ZoneSummaryRow {
    id: String,
    name: String,
    device: String,
    cidr: Option<String>,
}

#[derive(Serialize)]
struct AliasSummaryRow {
    alias_type: String,
    entry_count: usize,
}

#[derive(Serialize)]
struct AssertionSummaryCounts {
    total: usize,
    passed: usize,
    failed: usize,
    skipped: usize,
}

#[derive(Serialize)]
struct ExposureSummaryCounts {
    total: usize,
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
}

fn render_snapshot_summary_json(
    client_name: &str,
    snap: &FirewallSnapshot,
    audit: &pf_core::model::AuditReport,
    assertions: &AssertionReport,
    exposure: &ExposureBoard,
) -> Result<String, String> {
    let mut zones: Vec<ZoneSummaryRow> = snap
        .interfaces
        .iter()
        .map(|i| ZoneSummaryRow {
            id: i.id.clone(),
            name: i.name.clone(),
            device: i.device.clone(),
            cidr: i.cidr.clone(),
        })
        .collect();
    zones.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.name.cmp(&b.name)));

    let mut aliases = BTreeMap::new();
    for (k, v) in &snap.aliases {
        aliases.insert(
            k.clone(),
            AliasSummaryRow {
                alias_type: v.alias_type.clone(),
                entry_count: v.values.len(),
            },
        );
    }

    let mut findings_by_severity = BTreeMap::new();
    for sev in ["critical", "high", "medium", "low", "info"] {
        findings_by_severity.insert(sev.to_string(), 0usize);
    }
    for f in &audit.findings {
        if f.accepted {
            continue;
        }
        let key = format!("{:?}", f.severity).to_lowercase();
        *findings_by_severity.entry(key).or_insert(0) += 1;
    }

    let disabled_rules = snap.rules.iter().filter(|r| !r.enabled).count();
    let payload = SnapshotGitOpsSummary {
        schema: "gateview.gitops.summary.v1",
        client_name: client_name.trim().to_string(),
        hostname: snap.hostname.clone(),
        platform: format!("{:?}", snap.platform).to_lowercase(),
        source: snap.source.clone(),
        captured_at: snap.captured_at.clone(),
        security_score: audit.score,
        counts: SnapshotGitOpsCounts {
            total_rules: audit.total_rules,
            enabled_rules: audit.enabled_rules,
            disabled_rules,
            automatic_rules: audit.automatic_rules,
            nat_rules: snap.nat_rules.len(),
            interfaces: snap.interfaces.len(),
            aliases: snap.aliases.len(),
            findings: audit.findings.len(),
            accepted_findings: audit.accepted_count,
        },
        zones,
        aliases,
        assertions: AssertionSummaryCounts {
            total: assertions.total,
            passed: assertions.passed,
            failed: assertions.failed,
            skipped: assertions.skipped,
        },
        exposure: ExposureSummaryCounts {
            total: exposure.summary.total_paths,
            critical: exposure.summary.critical,
            high: exposure.summary.high,
            medium: exposure.summary.medium,
            low: exposure.summary.low,
        },
        findings_by_severity,
    };

    let mut json = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("Failed serializing snapshot-summary.json: {e}"))?;
    json.push('\n');
    Ok(json)
}

pub fn execute_gitops_backup(
    base_root: &Path,
    settings: &GitOpsSettings,
    input: &GitOpsSnapshotInput,
) -> Result<GitOpsRunResult, String> {
    let valid_cfg = validate_gitops_settings(settings, base_root)?;
    let repo_dir = resolve_confined_repo_dir(base_root, &valid_cfg.repo_subdir, true)?;
    let canonical_repo_str = repo_dir
        .to_str()
        .ok_or_else(|| "Git-Ops repository path is not valid UTF-8".to_string())?
        .to_string();

    // Initialize local Git repository if .git does not exist yet
    let dot_git = repo_dir.join(".git");
    if !dot_git.exists() {
        let init_res = run_git(
            &repo_dir,
            &canonical_repo_str,
            &["init", "-b", &valid_cfg.branch],
            &valid_cfg.author_name,
            &valid_cfg.author_email,
            None,
        );
        if init_res.is_err() {
            run_git(
                &repo_dir,
                &canonical_repo_str,
                &["init"],
                &valid_cfg.author_name,
                &valid_cfg.author_email,
                None,
            )?;
            let _ = run_git(
                &repo_dir,
                &canonical_repo_str,
                &["symbolic-ref", "HEAD", &format!("refs/heads/{}", valid_cfg.branch)],
                &valid_cfg.author_name,
                &valid_cfg.author_email,
                None,
            );
        }
    }

    let client_slug = sanitize_slug(&input.client_name, "default");
    let host_slug = sanitize_slug(&input.snapshot.hostname, "firewall");

    let client_dir = ensure_confined_subdir(&repo_dir, &client_slug, &repo_dir)?;
    let host_dir = ensure_confined_subdir(&client_dir, &host_slug, &repo_dir)?;

    let stale_age = Duration::from_secs(STALE_GIT_LOCK_AGE_SECS);
    check_and_recover_git_locks(&repo_dir, &valid_cfg.branch, stale_age)?;
    cleanup_stale_gitops_temps(&host_dir, stale_age);

    let eval_date = eval_date_for_snapshot(&input.snapshot);
    let audit = audit_snapshot_with_profile(
        &input.snapshot,
        &ComplianceProfile::Standard,
        &input.acceptances,
        &eval_date,
    );
    let assertion_report = evaluate_assertions(&input.snapshot, &input.assertions);
    let merged_hosts = HostDirectory::merge(&input.snapshot.hosts, &input.db_hosts);
    let exposure = build_exposure_board(&input.snapshot, &merged_hosts);

    let mut rel_files: Vec<String> = Vec::new();

    if input.snapshot.platform.supports_xml_patch()
        && let Some(ref raw_xml) = input.raw_xml
        && !raw_xml.trim().is_empty()
    {
        let sanitized_xml = try_sanitize_config_xml_for_gitops(raw_xml)
            .map_err(|e| format!("Refused Git-Ops XML export (fail-closed sanitizer): {e}"))?;
        write_file_atomic_no_symlink(&repo_dir, &host_dir, "config-sanitized.xml", sanitized_xml.as_bytes())?;
        rel_files.push(format!("{client_slug}/{host_slug}/config-sanitized.xml"));
    }

    let brief_md = render_audit_brief_md(
        &input.client_name,
        &input.snapshot,
        &audit,
        &assertion_report,
        &exposure,
    );
    write_file_atomic_no_symlink(&repo_dir, &host_dir, "audit-brief.md", brief_md.as_bytes())?;
    rel_files.push(format!("{client_slug}/{host_slug}/audit-brief.md"));

    let summary_json = render_snapshot_summary_json(
        &input.client_name,
        &input.snapshot,
        &audit,
        &assertion_report,
        &exposure,
    )?;
    write_file_atomic_no_symlink(&repo_dir, &host_dir, "snapshot-summary.json", summary_json.as_bytes())?;
    rel_files.push(format!("{client_slug}/{host_slug}/snapshot-summary.json"));

    // Use a dedicated temporary GIT_INDEX_FILE initialized from HEAD so unrelated
    // pre-staged files in the user's real .git/index can NEVER leak into a backup commit.
    let idx_rand = random_bytes::<8>().unwrap_or([0x7c; 8]);
    let idx_hex: String = idx_rand.iter().map(|b| format!("{b:02x}")).collect();
    let temp_index_path = std::env::temp_dir().join(format!("gateview-gitops-idx-{idx_hex}"));
    let _idx_guard = TempIndexGuard(temp_index_path.clone());
    let has_head = run_git(
        &repo_dir,
        &canonical_repo_str,
        &["rev-parse", "--verify", "HEAD"],
        &valid_cfg.author_name,
        &valid_cfg.author_email,
        None,
    )
    .is_ok();
    if has_head {
        run_git_with_index(
            &repo_dir,
            &canonical_repo_str,
            &["read-tree", "HEAD"],
            &valid_cfg.author_name,
            &valid_cfg.author_email,
            None,
            Some(&temp_index_path),
        )?;
    }

    let mut add_args: Vec<&str> = vec!["add", "--"];
    for f in &rel_files {
        add_args.push(f.as_str());
    }
    run_git_with_index(
        &repo_dir,
        &canonical_repo_str,
        &add_args,
        &valid_cfg.author_name,
        &valid_cfg.author_email,
        None,
        Some(&temp_index_path),
    )?;

    let has_changes = if has_head {
        let diff_out = run_git_with_index(
            &repo_dir,
            &canonical_repo_str,
            &["diff", "--cached", "--name-only", "HEAD"],
            &valid_cfg.author_name,
            &valid_cfg.author_email,
            None,
            Some(&temp_index_path),
        )?;
        !diff_out.trim().is_empty()
    } else {
        let ls_out = run_git_with_index(
            &repo_dir,
            &canonical_repo_str,
            &["ls-files", "--cached"],
            &valid_cfg.author_name,
            &valid_cfg.author_email,
            None,
            Some(&temp_index_path),
        )?;
        !ls_out.trim().is_empty()
    };

    if !has_changes {
        let existing_sha = run_git(
            &repo_dir,
            &canonical_repo_str,
            &["rev-parse", "HEAD"],
            &valid_cfg.author_name,
            &valid_cfg.author_email,
            None,
        )
        .ok();
        return Ok(GitOpsRunResult {
            committed: false,
            commit_sha: existing_sha,
            commit_at: None,
            pushed: false,
            files_written: rel_files,
            target_dir: format!("{client_slug}/{host_slug}"),
            message: "No tracked changes detected; skipped commit.".to_string(),
        });
    }

    let clean_reason: String = input
        .reason
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(160)
        .collect();
    let reason_part = if clean_reason.is_empty() {
        format!("snapshot backup (score {}/100)", audit.score)
    } else {
        clean_reason
    };
    let commit_msg = format!(
        "drift({client_slug}/{host_slug}): {reason_part}\n\nCaptured: {}\nScore: {}/100 | Findings: {} | Assertions: {}/{} passed | Exposed: {}\n",
        input.snapshot.captured_at,
        audit.score,
        audit.findings.len(),
        assertion_report.passed,
        assertion_report.total,
        exposure.summary.total_paths
    );

    run_git_with_index(
        &repo_dir,
        &canonical_repo_str,
        &["commit", "-F", "-"],
        &valid_cfg.author_name,
        &valid_cfg.author_email,
        Some(&commit_msg),
        Some(&temp_index_path),
    )?;

    let sha = run_git(
        &repo_dir,
        &canonical_repo_str,
        &["rev-parse", "HEAD"],
        &valid_cfg.author_name,
        &valid_cfg.author_email,
        None,
    )?;
    let commit_at = Utc::now().to_rfc3339();

    let mut pushed = false;
    if valid_cfg.auto_push {
        let has_origin = run_git(
            &repo_dir,
            &canonical_repo_str,
            &["remote", "get-url", "origin"],
            &valid_cfg.author_name,
            &valid_cfg.author_email,
            None,
        )
        .is_ok_and(|u| !u.is_empty());
        if has_origin {
            let refspec = format!("HEAD:refs/heads/{}", valid_cfg.branch);
            run_git(
                &repo_dir,
                &canonical_repo_str,
                &["push", "origin", &refspec],
                &valid_cfg.author_name,
                &valid_cfg.author_email,
                None,
            )?;
            pushed = true;
        }
    }

    Ok(GitOpsRunResult {
        committed: true,
        commit_sha: Some(sha),
        commit_at: Some(commit_at),
        pushed,
        files_written: rel_files,
        target_dir: format!("{client_slug}/{host_slug}"),
        message: if pushed {
            "Sanitized drift snapshot committed and pushed to origin.".to_string()
        } else {
            "Sanitized drift snapshot committed locally.".to_string()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pf_core::parse_xml::parse_config_xml;
    use std::sync::atomic::{AtomicU64, Ordering};

    static GITOPS_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_gitops_dir(label: &str) -> PathBuf {
        let n = GITOPS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "gateview-gitops-test-{}-{}-{label}",
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn path_confinement_blocks_traversal_absolute_and_symlinks() {
        let base = temp_gitops_dir("confine");
        let outside = temp_gitops_dir("outside");

        assert!(resolve_confined_repo_dir(&base, "../escape", true).is_err());
        assert!(resolve_confined_repo_dir(&base, "a/../../escape", true).is_err());
        assert!(resolve_confined_repo_dir(&base, "/etc/passwd", true).is_err());
        assert!(resolve_confined_repo_dir(&base, "C:\\Windows", true).is_err());
        assert!(resolve_confined_repo_dir(&base, ".git", true).is_err());
        assert!(resolve_confined_repo_dir(&base, "sub/./bad", true).is_err());

        // Safe relative subdir works
        let ok = resolve_confined_repo_dir(&base, "client-a/prod", true).unwrap();
        assert!(ok.starts_with(std::fs::canonicalize(&base).unwrap()));

        // Symlink escape inside base_root must be rejected
        #[cfg(unix)]
        {
            let link_path = base.join("escape-link");
            std::os::unix::fs::symlink(&outside, &link_path).unwrap();
            let err = resolve_confined_repo_dir(&base, "escape-link", true)
                .expect_err("symlink subdir must be rejected");
            assert!(err.contains("symlink"), "unexpected err: {err}");
        }

        // Pre-planted regular .git file pointing outside via `gitdir:` must be rejected
        let gitdir_repo = base.join("gitdir-escape");
        std::fs::create_dir_all(&gitdir_repo).unwrap();
        std::fs::write(
            gitdir_repo.join(".git"),
            format!("gitdir: {}\n", outside.display()),
        )
        .unwrap();
        let gitdir_err = resolve_confined_repo_dir(&base, "gitdir-escape", true)
            .expect_err("regular .git file with gitdir: must be rejected");
        assert!(gitdir_err.contains(".git"), "unexpected err: {gitdir_err}");

        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn branch_and_author_validation_blocks_flag_injection() {
        assert!(validate_branch_name("main").is_ok());
        assert!(validate_branch_name("ops/drift-backups").is_ok());
        assert!(validate_branch_name("--upload-pack=sh").is_err());
        assert!(validate_branch_name("main..dev").is_err());
        assert!(validate_branch_name("bad.lock").is_err());
        assert!(validate_branch_name("a b").is_err());

        assert!(validate_author_name("-evil").is_err());
        assert!(validate_author_name("Bad\nName").is_err());
        assert!(validate_author_email("bad email@host").is_err());
    }

    #[test]
    fn local_git_init_commit_sanitization_and_idempotent_noop() {
        let base = temp_gitops_dir("commit-flow");
        let xml = r#"<?xml version="1.0"?>
<opnsense>
  <system>
    <hostname>fw-gitops</hostname>
    <user>
      <name>root</name>
      <password>GITOPS_TEST_PLAIN_PW</password>
      <bcrypt-hash>$2y$10$GITOPS_TEST_BCRYPT</bcrypt-hash>
      <apikeys><item><key>GITOPS_API_KEY</key><secret>GITOPS_API_SECRET</secret></item></apikeys>
    </user>
  </system>
  <OPNsense>
    <wireguard><server><privatekey>GITOPS_WG_PRIV</privatekey></server></wireguard>
  </OPNsense>
  <interfaces>
    <wan><if>igb0</if><descr>WAN</descr><ipaddr>dhcp</ipaddr></wan>
    <lan><if>igb1</if><descr>LAN</descr><ipaddr>10.0.1.1</ipaddr><subnet>24</subnet></lan>
  </interfaces>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan</interface>
      <ipprotocol>inet</ipprotocol>
      <protocol>tcp</protocol>
      <source><network>lan</network></source>
      <destination><any/></destination>
      <descr>LAN out</descr>
    </rule>
  </filter>
</opnsense>"#;
        let snap = parse_config_xml(xml, "xml:fw-gitops.xml", "2026-12-24T10:00:00Z").unwrap();
        let cfg = GitOpsSettings {
            enabled: true,
            repo_subdir: "fleet-repo".to_string(),
            author_name: "Gateview Bot".to_string(),
            author_email: "bot@gateview.local".to_string(),
            branch: "main".to_string(),
            auto_commit_on_drift: true,
            auto_push: false,
            last_commit_sha: None,
            last_commit_at: None,
            last_error: None,
        };
        let input = GitOpsSnapshotInput {
            client_name: "Acme Corp".to_string(),
            snapshot: snap,
            raw_xml: Some(xml.to_string()),
            acceptances: vec![],
            assertions: vec![],
            db_hosts: vec![],
            reason: "+1 rule changed".to_string(),
        };

        // 1. First run initializes git repo and commits all 3 sanitized artifacts
        let res1 = execute_gitops_backup(&base, &cfg, &input).expect("first gitops run");
        assert!(res1.committed);
        assert!(!res1.pushed);
        let sha1 = res1.commit_sha.clone().expect("commit sha");
        assert_eq!(sha1.len(), 40);
        assert_eq!(res1.files_written.len(), 3);

        let sanitized_path = base
            .join("fleet-repo")
            .join("acme-corp")
            .join("fw-gitops")
            .join("config-sanitized.xml");
        let written_xml = std::fs::read_to_string(&sanitized_path).unwrap();
        for secret in [
            "GITOPS_TEST_PLAIN_PW",
            "GITOPS_TEST_BCRYPT",
            "GITOPS_API_KEY",
            "GITOPS_API_SECRET",
            "GITOPS_WG_PRIV",
        ] {
            assert!(!written_xml.contains(secret), "leaked secret {secret}");
        }
        assert!(written_xml.contains("LAN out"));

        let brief_path = base
            .join("fleet-repo")
            .join("acme-corp")
            .join("fw-gitops")
            .join("audit-brief.md");
        let brief = std::fs::read_to_string(&brief_path).unwrap();
        assert!(brief.contains("## Policy Assertions"));
        assert!(brief.contains("## External Exposure Summary"));

        let summary_path = base
            .join("fleet-repo")
            .join("acme-corp")
            .join("fw-gitops")
            .join("snapshot-summary.json");
        let summary: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&summary_path).unwrap()).unwrap();
        assert_eq!(summary["hostname"], "fw-gitops");
        assert_eq!(summary["counts"]["total_rules"], 1);

        // 2. Second run with unchanged snapshot MUST be an idempotent no-op (same HEAD SHA, committed=false)
        let res2 = execute_gitops_backup(&base, &cfg, &input).expect("second idempotent run");
        assert!(!res2.committed, "unchanged snapshot must not create duplicate commit");
        assert_eq!(res2.commit_sha.as_deref(), Some(sha1.as_str()));

        // Verify git log has exactly 1 commit
        let log_out = Command::new("git")
            .current_dir(base.join("fleet-repo"))
            .args(["rev-list", "--count", "HEAD"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&log_out.stdout).trim(), "1");

        // 3. Stage an unrelated sensitive file in the real .git/index; Git-Ops MUST NOT commit it!
        let repo = base.join("fleet-repo");
        std::fs::write(repo.join("unrelated-secret.txt"), "RAW_UNRELATED_CREDENTIAL\n").unwrap();
        assert!(
            Command::new("git")
                .current_dir(&repo)
                .args(["add", "unrelated-secret.txt"])
                .status()
                .unwrap()
                .success()
        );
        let mut input_v2 = input.clone();
        input_v2.reason = "post-unrelated-stage".to_string();
        input_v2.snapshot.hostname = "fw-gitops".to_string();
        // Force a real change inside audit-brief.md via captured_at bump
        input_v2.snapshot.captured_at = "2026-12-24T01:00:00Z".to_string();
        let res3 = execute_gitops_backup(&base, &cfg, &input_v2).expect("third gitops run");
        assert!(res3.committed);
        let committed_files = Command::new("git")
            .current_dir(&repo)
            .args(["show", "--name-only", "--pretty=", "HEAD"])
            .output()
            .unwrap();
        let committed_str = String::from_utf8_lossy(&committed_files.stdout);
        assert!(
            !committed_str.contains("unrelated-secret.txt"),
            "Git-Ops leaked pre-staged file into commit:\n{committed_str}"
        );
        // Real .git/index still retains the user's staged unrelated file untouched
        let staged_after = Command::new("git")
            .current_dir(&repo)
            .args(["diff", "--cached", "--name-only"])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&staged_after.stdout).contains("unrelated-secret.txt"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn non_xml_vendor_gitops_commits_two_artifacts_and_handles_git_locks_safely() {
        let base = temp_gitops_dir("nonxml-locks");
        let ts_raw = include_str!("../../../fixtures/tailscale-policy-sample.hujson");
        let snap = pf_core::parse_config::parse_firewall_config(
            ts_raw,
            "tailscale-policy-sample.hujson",
            "BranchNet",
            "2026-12-24T12:00:00Z",
        )
        .unwrap();
        let cfg = GitOpsSettings {
            enabled: true,
            repo_subdir: "multi-vendor".to_string(),
            author_name: "Gateview Bot".to_string(),
            author_email: "bot@gateview.local".to_string(),
            branch: "main".to_string(),
            auto_commit_on_drift: true,
            auto_push: false,
            last_commit_sha: None,
            last_commit_at: None,
            last_error: None,
        };
        let input = GitOpsSnapshotInput {
            client_name: "BranchNet".to_string(),
            snapshot: snap,
            // Even if stray raw_xml were supplied, non-XML platform must never write config-sanitized.xml
            raw_xml: Some("<not-used/>".to_string()),
            acceptances: vec![],
            assertions: vec![],
            db_hosts: vec![],
            reason: "tailscale baseline".to_string(),
        };

        let res1 = execute_gitops_backup(&base, &cfg, &input).expect("non-XML vendor backup");
        assert!(res1.committed);
        assert_eq!(res1.files_written.len(), 2);
        assert!(res1.files_written.iter().all(|f| !f.ends_with("config-sanitized.xml")));

        let host_dir = base.join("multi-vendor").join("branchnet").join("branchnet");
        assert!(!host_dir.join("config-sanitized.xml").exists());
        assert!(host_dir.join("audit-brief.md").exists());
        assert!(host_dir.join("snapshot-summary.json").exists());

        // Second identical run is an idempotent no-op
        let res2 = execute_gitops_backup(&base, &cfg, &input).expect("idempotent vendor backup");
        assert!(!res2.committed);

        // Fresh .git/HEAD.lock must be refused with an actionable error (not clobbered!)
        let head_lock = base.join("multi-vendor").join(".git").join("HEAD.lock");
        std::fs::write(&head_lock, b"active-lock").unwrap();
        let err = execute_gitops_backup(&base, &cfg, &input)
            .expect_err("fresh git lock must return actionable error");
        assert!(err.contains("HEAD.lock"), "got: {err}");
        assert!(head_lock.exists(), "fresh lock must not be deleted");

        // Stale regular lock (age >= 0s threshold in unit helper) recovers cleanly
        check_and_recover_git_locks(&base.join("multi-vendor"), "main", Duration::ZERO)
            .expect("stale lock recovery");
        assert!(!head_lock.exists(), "stale lock should be cleaned up");

        // Symlink at .git/HEAD.lock must ALWAYS fail closed (never follow/unlink target)
        #[cfg(unix)]
        {
            let outside_target = base.join("victim.txt");
            std::fs::write(&outside_target, b"keep-me").unwrap();
            std::os::unix::fs::symlink(&outside_target, &head_lock).unwrap();
            let sym_err = check_and_recover_git_locks(&base.join("multi-vendor"), "main", Duration::ZERO)
                .expect_err("symlink lock must fail closed");
            assert!(sym_err.contains("symlink"), "got: {sym_err}");
            assert!(outside_target.exists());
            let _ = std::fs::remove_file(&head_lock);
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
