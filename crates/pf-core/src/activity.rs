use crate::model::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleActivityStatus {
    Active,
    LowHit,
    ZeroHit,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleActivity {
    pub rule_id: String,
    pub status: RuleActivityStatus,
    pub packets: Option<u64>,
    pub bytes: Option<u64>,
    pub evaluations: Option<u64>,
    /// Sustained days with zero matched packets across >=2 stat-bearing historical snapshots.
    /// `None` whenever live stats are absent, insufficient history exists, or rule has hits.
    pub decay_days: Option<u32>,
    pub first_zero_at: Option<String>,
    pub stat_snapshots_checked: usize,
    pub skipped_statless_count: usize,
    pub reset_detected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RuleSignature {
    action: RuleAction,
    interface: String,
    direction: Direction,
    ip_family: IpFamily,
    protocol: String,
    src: String,
    src_not: bool,
    src_port: Option<String>,
    dst: String,
    dst_not: bool,
    dst_port: Option<String>,
    floating: bool,
    quick: bool,
    gateway: Option<String>,
}

impl RuleSignature {
    fn from_rule(r: &FilterRule) -> Self {
        Self {
            action: r.action.clone(),
            interface: r.interface.trim().to_ascii_lowercase(),
            direction: r.direction.clone(),
            ip_family: r.ip_family.clone(),
            protocol: r.protocol.trim().to_ascii_lowercase(),
            src: r.src.trim().to_ascii_lowercase(),
            src_not: r.src_not,
            src_port: r.src_port.as_deref().map(|s| s.trim().to_ascii_lowercase()),
            dst: r.dst.trim().to_ascii_lowercase(),
            dst_not: r.dst_not,
            dst_port: r.dst_port.as_deref().map(|s| s.trim().to_ascii_lowercase()),
            floating: r.floating,
            quick: r.quick,
            gateway: r.gateway.as_deref().map(|s| s.trim().to_ascii_lowercase()),
        }
    }
}

/// Returns true if the rule ID is a positional fallback (`rule-N`, `mvc-rule-N`, `api-rule-N`)
/// that shifts when rules are inserted/deleted and is therefore unsafe for cross-snapshot decay attribution.
fn is_positional_rule_id(id: &str) -> bool {
    for prefix in ["rule-", "mvc-rule-", "api-rule-"] {
        if let Some(rest) = id.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

/// Computes honest `RuleActivity` for every rule in `current`, optionally using historical snapshots
/// for the same firewall host (`history` may be in any order; this function sorts newest-to-oldest).
///
/// Guarantees:
/// - Never fabricates `decay_days` when live stats are absent (`stats: None` -> `Unknown`).
/// - Disabled rules emit `Unknown` with `decay_days: None` so they are not conflated with active dead rules.
/// - Requires `>= 2` stat-bearing snapshots with continuous `packets == 0` and identical match signature
///   to emit `decay_days: Some(days)`.
/// - Breaks the zero-hit streak on counter reset (`older.evaluations > newer.evaluations` or
///   `older.bytes > newer.bytes`), rule deletion/disablement, match-signature drift, or `packets > 0`.
/// - Refuses cross-snapshot decay attribution for positional fallback IDs (`rule-N`, `mvc-rule-N`, `api-rule-N`).
pub fn compute_rule_activity(
    current: &FirewallSnapshot,
    history: &[FirewallSnapshot],
) -> Vec<RuleActivity> {
    let current_secs = parse_iso8601_to_epoch_secs(&current.captured_at);

    // Filter to same hostname (case-insensitive) and earlier-or-equal timestamps, sorted newest first.
    let mut past: Vec<(i64, &FirewallSnapshot)> = history
        .iter()
        .filter(|h| h.hostname.eq_ignore_ascii_case(&current.hostname))
        .filter_map(|h| {
            let ts = parse_iso8601_to_epoch_secs(&h.captured_at)?;
            if let Some(cur_ts) = current_secs
                && ts > cur_ts
            {
                return None;
            }
            Some((ts, h))
        })
        .collect();
    past.sort_by_key(|a| std::cmp::Reverse(a.0));

    // Pre-index historical rules by rule_id per snapshot
    let past_indexed: Vec<(i64, &str, HashMap<&str, &FilterRule>)> = past
        .into_iter()
        .map(|(ts, snap)| {
            let map: HashMap<&str, &FilterRule> =
                snap.rules.iter().map(|r| (r.id.as_str(), r)).collect();
            (ts, snap.captured_at.as_str(), map)
        })
        .collect();

    current
        .rules
        .iter()
        .map(|rule| evaluate_single_rule_activity(rule, current_secs, &current.captured_at, &past_indexed))
        .collect()
}

pub fn compute_rule_activity_map(
    current: &FirewallSnapshot,
    history: &[FirewallSnapshot],
) -> HashMap<String, RuleActivity> {
    compute_rule_activity(current, history)
        .into_iter()
        .map(|a| (a.rule_id.clone(), a))
        .collect()
}

fn evaluate_single_rule_activity(
    rule: &FilterRule,
    current_secs: Option<i64>,
    current_ts_str: &str,
    past_indexed: &[(i64, &str, HashMap<&str, &FilterRule>)],
) -> RuleActivity {
    if !rule.enabled {
        return RuleActivity {
            rule_id: rule.id.clone(),
            status: RuleActivityStatus::Unknown,
            packets: rule.stats.as_ref().map(|s| s.packets),
            bytes: rule.stats.as_ref().map(|s| s.bytes),
            evaluations: rule.stats.as_ref().map(|s| s.evaluations),
            decay_days: None,
            first_zero_at: None,
            stat_snapshots_checked: 0,
            skipped_statless_count: 0,
            reset_detected: false,
        };
    }

    let Some(st) = &rule.stats else {
        return RuleActivity {
            rule_id: rule.id.clone(),
            status: RuleActivityStatus::Unknown,
            packets: None,
            bytes: None,
            evaluations: None,
            decay_days: None,
            first_zero_at: None,
            stat_snapshots_checked: 0,
            skipped_statless_count: 0,
            reset_detected: false,
        };
    };

    if st.packets > 0 {
        let status = if st.packets <= 10 || (st.packets < 50 && st.evaluations > 1000) {
            RuleActivityStatus::LowHit
        } else {
            RuleActivityStatus::Active
        };
        return RuleActivity {
            rule_id: rule.id.clone(),
            status,
            packets: Some(st.packets),
            bytes: Some(st.bytes),
            evaluations: Some(st.evaluations),
            decay_days: None,
            first_zero_at: None,
            stat_snapshots_checked: 1,
            skipped_statless_count: 0,
            reset_detected: false,
        };
    }

    // Current snapshot has live stats with 0 matched packets.
    let mut stat_snapshots_checked = 1usize;
    let mut skipped_statless_count = 0usize;
    let mut reset_detected = false;
    let mut oldest_zero_secs: Option<i64> = current_secs;
    let mut oldest_zero_str: Option<String> = Some(current_ts_str.to_string());

    if !is_positional_rule_id(&rule.id)
        && let Some(cur_ts) = current_secs
    {
        let cur_sig = RuleSignature::from_rule(rule);
        let mut newer_evals = st.evaluations;
        let mut newer_bytes = st.bytes;

        for &(hist_ts, hist_ts_str, ref map) in past_indexed {
            // Skip duplicate timestamp equal to current snapshot itself (regardless of Z vs +00:00 format)
            if hist_ts == cur_ts {
                continue;
            }
            let Some(hist_rule) = map.get(rule.id.as_str()) else {
                break; // Rule did not exist in this earlier snapshot
            };
            if !hist_rule.enabled || RuleSignature::from_rule(hist_rule) != cur_sig {
                break; // Rule was disabled or materially changed
            }
            let Some(hst) = &hist_rule.stats else {
                // Interleaved stat-less XML upload with identical enabled rule signature
                skipped_statless_count += 1;
                continue;
            };
            if hst.packets > 0 {
                break; // Rule had traffic here
            }
            if hst.evaluations > newer_evals || hst.bytes > newer_bytes {
                // Counter reset (pf reload / reboot) occurred between hist and newer snapshot
                reset_detected = true;
                break;
            }
            newer_evals = hst.evaluations;
            newer_bytes = hst.bytes;
            stat_snapshots_checked += 1;
            oldest_zero_secs = Some(hist_ts);
            oldest_zero_str = Some(hist_ts_str.to_string());
        }
    }

    let decay_days = match (current_secs, oldest_zero_secs) {
        (Some(cur), Some(old)) if stat_snapshots_checked >= 2 && cur > old => {
            let secs = cur - old;
            Some((secs / 86_400) as u32)
        }
        _ => None,
    };

    RuleActivity {
        rule_id: rule.id.clone(),
        status: RuleActivityStatus::ZeroHit,
        packets: Some(0),
        bytes: Some(st.bytes),
        evaluations: Some(st.evaluations),
        decay_days,
        first_zero_at: if stat_snapshots_checked >= 2 {
            oldest_zero_str
        } else {
            None
        },
        stat_snapshots_checked,
        skipped_statless_count,
        reset_detected,
    }
}

/// Pure-Rust ISO-8601 / RFC3339 timestamp parser (`YYYY-MM-DD[T| HH:MM:SS[.fff][Z|+HH:MM|-HH:MM]]`)
/// returning Unix epoch seconds. Zero external dependencies.
pub fn parse_iso8601_to_epoch_secs(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    if trimmed.len() < 10 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i64 = trimmed[0..4].parse().ok()?;
    let month: u32 = trimmed[5..7].parse().ok()?;
    let day: u32 = trimmed[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let mut secs = days * 86_400;

    if trimmed.len() >= 19 && (bytes[10] == b'T' || bytes[10] == b't' || bytes[10] == b' ') {
        let hour: i64 = trimmed[11..13].parse().ok()?;
        let min: i64 = trimmed[14..16].parse().ok()?;
        let sec: i64 = trimmed[17..19].parse().ok()?;
        if !(0..24).contains(&hour) || !(0..60).contains(&min) || !(0..61).contains(&sec) {
            return None;
        }
        secs += hour * 3600 + min * 60 + sec;

        // Optional fractional seconds + timezone offset
        let rest = &trimmed[19..];
        let tz_part = if let Some(after_dot) = rest.strip_prefix('.') {
            let digits_end = after_dot
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(after_dot.len());
            &after_dot[digits_end..]
        } else {
            rest
        };

        if let Some(off) = tz_part.strip_prefix('+').or_else(|| tz_part.strip_prefix('-')) {
            let sign: i64 = if tz_part.starts_with('+') { 1 } else { -1 };
            let (oh_s, om_s) = if off.len() >= 5 && off.as_bytes()[2] == b':' {
                (&off[0..2], &off[3..5])
            } else if off.len() >= 4 {
                (&off[0..2], &off[2..4])
            } else {
                return Some(secs);
            };
            if let (Ok(oh), Ok(om)) = (oh_s.parse::<i64>(), om_s.parse::<i64>()) {
                secs -= sign * (oh * 3600 + om * 60);
            }
        }
    }

    Some(secs)
}

/// Howard Hinnant's civil-to-days algorithm (days relative to 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(m);
    let d = u64::from(d);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}
