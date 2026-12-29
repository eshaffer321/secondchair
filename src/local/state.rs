//! Local CLI quota state, reservations, and locked file store.
//!
//! State is stored at `$XDG_STATE_HOME/secondchair/local-state.json` (fallback
//! `$HOME/.local/state/secondchair/local-state.json`; Windows
//! `%LOCALAPPDATA%\secondchair\local-state.json`) and keyed by stable
//! [`BucketId`] so renaming a repository provider cannot bypass caps.
//!
//! All mutating operations use a three-step unlocked-execution protocol:
//! 1. Acquire the sidecar `<path>.lock` via Rust 1.89 [`std::fs::File::lock`]
//!    inside [`tokio::task::spawn_blocking`], load, prune/sweep orphans,
//!    reserve the first ready bucket, atomically persist, and unlock.
//! 2. Execute the local reviewer subprocess **without** holding the file lock.
//! 3. Re-acquire the sidecar lock, load, settle by reservation ID (no-op if
//!    already settled or cleared), atomically persist, and unlock.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use tempfile::Builder as TempFileBuilder;

use crate::clock::{Clock, SystemClock};
use crate::config::{LocalProfileConfig, is_non_empty_absolute, is_valid_state_file_name};
use crate::env::EnvLookup;
use crate::error::StateError;
use crate::quota::{
    MonthlyQuotaStatus, ONE_HOUR, QuotaLimits, RollingWindowStatus, SEVEN_DAYS,
    check_monthly_quota, check_rolling_window, is_valid_monthly_window_start,
    prune_rolling_timestamps, refund_monthly_credits, remove_one_timestamp, sync_monthly_window,
    truncate_seconds,
};
use crate::types::{BucketId, CooldownKind, LimitScope};

/// Supported `schema_version` for [`LocalState`].
pub const LOCAL_STATE_SCHEMA_VERSION: u32 = 1;

/// Application-owned subdirectory name under the platform state root.
pub const LOCAL_STATE_DIR_NAME: &str = "secondchair";

/// Default filename for the local CLI state store.
pub const LOCAL_STATE_FILENAME: &str = "local-state.json";

const MAX_OPEN_RETRIES: usize = 8;

static RESERVATION_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Resolves the default platform path for [`LocalState`].
///
/// Every candidate base directory must be non-empty and absolute (`~` is not
/// expanded) so a relative environment variable (such as `HOME=.`) can never
/// point local state inside a repository checkout. Returns `None` (fail closed)
/// when no valid directory is configured.
///
/// - Unix: `$XDG_STATE_HOME/secondchair/local-state.json`, falling back to
///   `$HOME/.local/state/secondchair/local-state.json`.
/// - Windows: `%LOCALAPPDATA%\secondchair\local-state.json`.
#[must_use]
pub fn default_local_state_path(env: &dyn EnvLookup) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        env.get("LOCALAPPDATA")
            .filter(|dir| is_non_empty_absolute(dir))
            .map(|dir| {
                PathBuf::from(dir)
                    .join(LOCAL_STATE_DIR_NAME)
                    .join(LOCAL_STATE_FILENAME)
            })
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env.get("XDG_STATE_HOME")
            && is_non_empty_absolute(&xdg)
        {
            return Some(
                PathBuf::from(xdg)
                    .join(LOCAL_STATE_DIR_NAME)
                    .join(LOCAL_STATE_FILENAME),
            );
        }
        env.get("HOME")
            .filter(|home| is_non_empty_absolute(home))
            .map(|home| {
                PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join(LOCAL_STATE_DIR_NAME)
                    .join(LOCAL_STATE_FILENAME)
            })
    }
}

/// Returns the sidecar lock file path (`<state_path>.lock`) without lossy
/// UTF-8 conversion or replacing an existing file extension.
#[must_use]
pub fn lock_path_for(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Generates a unique reservation identifier combining a UTC timestamp
/// (nanosecond precision), optional OS PID, and a process-local monotonic
/// counter.
#[must_use]
pub fn next_reservation_id(now: DateTime<Utc>, pid: Option<u32>) -> String {
    let seq = RESERVATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let secs = now.timestamp();
    let nanos = now.timestamp_subsec_nanos();
    let pid_part = pid.unwrap_or(0);
    format!("res-{secs}.{nanos:09}-p{pid_part}-c{seq}")
}

/// Persistent local CLI quota and cooldown state (`local-state.json`).
///
/// Deserialization routes through a private raw schema with validation. Prefer
/// [`LocalState::from_json_bytes`] and [`FileLocalStore::load`] over calling
/// `serde_json::from_slice` directly so errors are sanitized and never retain
/// raw JSON contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawLocalState")]
pub struct LocalState {
    pub schema_version: u32,
    pub updated_at: DateTime<Utc>,
    pub buckets: BTreeMap<BucketId, LocalBucketState>,
    pub active_reservations: BTreeMap<String, LocalReservation>,
}

/// Allowlisted static cooldown reason persisted in [`LocalBucketState`].
///
/// Using a closed enum prevents arbitrary subprocess output or printable
/// secrets from ever being persisted to `local-state.json` or formatted in
/// `Debug` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CooldownReason {
    RateLimited,
    FairUseLimited,
    BillingCycleExhausted,
    PaidCreditsConfirmationRequired,
    QuotaFloorReached,
    Timeout,
}

impl From<LimitScope> for CooldownReason {
    fn from(scope: LimitScope) -> Self {
        match scope {
            LimitScope::RollingWindow => Self::RateLimited,
            LimitScope::FairUse => Self::FairUseLimited,
            LimitScope::BillingCycle => Self::BillingCycleExhausted,
        }
    }
}

/// Per-bucket rolling counters, monthly counter, and cooldown state.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalBucketState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_kind: Option<CooldownKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_reason: Option<CooldownReason>,
    #[serde(default)]
    pub dispatch_timestamps: Vec<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_window_start: Option<DateTime<Utc>>,
    #[serde(default)]
    pub monthly_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_dispatched_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_succeeded_at: Option<DateTime<Utc>>,
}

/// An in-flight local quota reservation held while a subprocess executes unlocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalReservation {
    pub id: String,
    pub bucket: BucketId,
    pub created_at: DateTime<Utc>,
    pub credits: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_start: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Whole-second UTC timestamp (`created_at + timeout * 2`) after which this
    /// reservation is considered orphaned even when swept by a caller using a
    /// shorter timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// A single candidate bucket evaluated during [`LocalState::reserve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketCandidate {
    pub bucket: BucketId,
    pub limits: QuotaLimits,
    /// Optional OS PID recorded on the reservation for dead-process orphan sweeps.
    pub pid: Option<u32>,
    /// Optional execution timeout for this candidate; when `Some`, the created
    /// reservation persists `expires_at = created_at + timeout * 2` instead of
    /// using the caller's fallback `max_timeout`.
    pub timeout: Option<Duration>,
}

impl BucketCandidate {
    /// Creates a candidate recording the current process PID.
    #[must_use]
    pub fn new(bucket: BucketId, limits: QuotaLimits) -> Self {
        Self {
            bucket,
            limits,
            pid: Some(std::process::id()),
            timeout: None,
        }
    }

    /// Creates a candidate derived from a trusted [`LocalProfileConfig`].
    #[must_use]
    pub fn from_profile(profile: &LocalProfileConfig) -> Self {
        Self::new(
            profile.bucket().clone(),
            QuotaLimits {
                hourly_cap: profile.hourly_cap(),
                rolling_7d_cap: profile.rolling_7d_cap(),
                monthly_cap: profile.monthly_cap(),
                reset_day: profile.reset_day(),
                credits_per_dispatch: profile.credits_per_dispatch(),
            },
        )
        .with_timeout(Duration::from_secs(profile.timeout_seconds()))
    }

    /// Overrides the PID stored on the resulting [`LocalReservation`].
    #[must_use]
    pub const fn with_pid(mut self, pid: Option<u32>) -> Self {
        self.pid = pid;
        self
    }

    /// Overrides the execution timeout used to compute the resulting
    /// reservation's persisted `expires_at` deadline.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

/// Reason a candidate bucket could not be reserved at the evaluated timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "skip_reason", rename_all = "snake_case")]
pub enum SkipReason {
    Cooldown {
        kind: CooldownKind,
        until: DateTime<Utc>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<CooldownReason>,
    },
    HourlyCapExceeded {
        count: usize,
        cap: NonZeroU32,
        #[serde(skip_serializing_if = "Option::is_none")]
        ready_at: Option<DateTime<Utc>>,
    },
    Rolling7dCapExceeded {
        count: usize,
        cap: NonZeroU32,
        #[serde(skip_serializing_if = "Option::is_none")]
        ready_at: Option<DateTime<Utc>>,
    },
    MonthlyCapExceeded {
        used: u32,
        cap: NonZeroU32,
        #[serde(skip_serializing_if = "Option::is_none")]
        ready_at: Option<DateTime<Utc>>,
    },
}

/// Result of attempting to reserve the first ready candidate bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReserveOutcome {
    /// Index into the caller's `candidates` slice and the created reservation,
    /// if a candidate was ready.
    pub reserved: Option<(usize, LocalReservation)>,
    /// Candidates skipped before reserving (or all candidates if none were ready).
    pub skipped: Vec<(usize, BucketId, SkipReason)>,
    /// Orphan reservations swept and conservatively settled prior to selection.
    pub swept_orphans: Vec<LocalReservation>,
}

/// Cooldown parameters recorded on a bucket when releasing a rate-limited reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CooldownSpec {
    pub until: DateTime<Utc>,
    pub kind: CooldownKind,
    pub reason: Option<CooldownReason>,
}

/// Action applied when settling an active [`LocalReservation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReservationSettlement {
    /// Keep the debited rolling timestamp and monthly credits (e.g., completed
    /// review or severity gate failure).
    Keep {
        /// Whether to record `last_succeeded_at` on the bucket.
        succeeded: bool,
    },
    /// Release the debited rolling timestamp and refund same-window monthly
    /// credits (e.g., `reused`, `review_skipped`, transient/config failure,
    /// or `RateLimited`).
    Release {
        /// Optional cooldown applied to the bucket when releasing (e.g., rate limit).
        cooldown: Option<CooldownSpec>,
    },
}

/// Options controlling [`LocalState::reset`] and [`FileLocalStore::reset`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResetOptions {
    /// Limit reset to a single bucket when `Some`; otherwise reset all buckets.
    pub bucket: Option<BucketId>,
    /// Also remove active reservations matching the bucket filter (keeping debit).
    pub clear_reservations: bool,
}

/// Summary of mutations applied by [`LocalState::reset`] / [`FileLocalStore::reset`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResetSummary {
    pub cleared_cooldowns: BTreeSet<BucketId>,
    pub cleared_reservations: Vec<LocalReservation>,
}

impl ResetSummary {
    /// Returns `true` if at least one cooldown or active reservation was cleared.
    #[must_use]
    pub fn changed(&self) -> bool {
        !self.cleared_cooldowns.is_empty() || !self.cleared_reservations.is_empty()
    }
}

impl LocalState {
    /// Constructs an empty schema v1 state stamped at `now` (whole seconds).
    #[must_use]
    pub fn empty(now: DateTime<Utc>) -> Self {
        Self {
            schema_version: LOCAL_STATE_SCHEMA_VERSION,
            updated_at: truncate_seconds(now),
            buckets: BTreeMap::new(),
            active_reservations: BTreeMap::new(),
        }
    }

    /// Parses and validates [`LocalState`] from JSON bytes with sanitized errors.
    ///
    /// Peeks `schema_version` before applying strict field checks so newer
    /// schema versions report [`StateError::UnsupportedSchemaVersion`] instead
    /// of failing on newly introduced fields.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, StateError> {
        let peek: SchemaVersionPeek =
            serde_json::from_slice(bytes).map_err(|err| StateError::from_json_error(None, &err))?;
        if peek.schema_version != LOCAL_STATE_SCHEMA_VERSION {
            return Err(StateError::UnsupportedSchemaVersion(peek.schema_version));
        }
        let raw: RawLocalState =
            serde_json::from_slice(bytes).map_err(|err| StateError::from_json_error(None, &err))?;
        Self::try_from(raw)
    }

    /// Serializes [`LocalState`] as deterministic compact JSON with sanitized errors.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, StateError> {
        serde_json::to_vec(self).map_err(|err| StateError::from_json_encode_error(None, &err))
    }

    /// Prunes expired rolling timestamps (`<= now - 7d`) and expired cooldowns
    /// (`cooldown_until <= now`), returning `true` if any field changed.
    pub fn prune_expired(&mut self, now: DateTime<Utc>) -> bool {
        let now_sec = truncate_seconds(now);
        let mut changed = false;
        for bucket in self.buckets.values_mut() {
            if prune_rolling_timestamps(&mut bucket.dispatch_timestamps, now_sec, SEVEN_DAYS) > 0 {
                changed = true;
            }
            if bucket
                .cooldown_until
                .is_some_and(|until| truncate_seconds(until) <= now_sec)
            {
                bucket.cooldown_until = None;
                bucket.cooldown_kind = None;
                bucket.cooldown_reason = None;
                changed = true;
            }
        }
        changed
    }

    /// Counts active reservations that would be swept as orphaned (past
    /// `expires_at` / `max_timeout * 2`, or confirmed dead PID on Unix) without
    /// mutating state.
    #[must_use]
    pub(crate) fn count_stale_reservations(
        &self,
        now: DateTime<Utc>,
        max_timeout: Duration,
    ) -> usize {
        let now_sec = truncate_seconds(now);
        let fallback_orphan_ttl = max_timeout
            .checked_mul(2)
            .and_then(|d| TimeDelta::from_std(d).ok());
        self.active_reservations
            .values()
            .filter(|res| is_reservation_orphan(res, now_sec, fallback_orphan_ttl))
            .count()
    }

    /// Sweeps orphaned active reservations that are past their persisted
    /// `expires_at` (`now > expires_at`) — falling back to
    /// `now - created_at > max_timeout * 2` when `expires_at` is absent — or,
    /// on Unix, whose recorded PID is confirmed dead (`kill(pid, 0) == ESRCH`).
    ///
    /// Persisting `expires_at` per reservation ensures a caller with a shorter
    /// `max_timeout` never prematurely sweeps a longer-running live reservation.
    /// Swept reservations are settled conservatively: the reservation entry is
    /// removed while its debited timestamp and monthly credits are retained.
    pub fn sweep_orphan_reservations(
        &mut self,
        now: DateTime<Utc>,
        max_timeout: Duration,
    ) -> Vec<LocalReservation> {
        let now_sec = truncate_seconds(now);
        let fallback_orphan_ttl = max_timeout
            .checked_mul(2)
            .and_then(|d| TimeDelta::from_std(d).ok());

        let orphan_ids: Vec<String> = self
            .active_reservations
            .iter()
            .filter(|&(_, res)| is_reservation_orphan(res, now_sec, fallback_orphan_ttl))
            .map(|(id, _)| id.clone())
            .collect();

        let mut swept = Vec::with_capacity(orphan_ids.len());
        for id in orphan_ids {
            if let Some(res) = self.active_reservations.remove(&id) {
                swept.push(res);
            }
        }
        swept
    }

    /// Checks whether `bucket` is eligible to reserve under `limits` at `now`
    /// without mutating state.
    pub fn check_bucket_readiness(
        &self,
        bucket: &BucketId,
        limits: &QuotaLimits,
        now: DateTime<Utc>,
    ) -> Result<(), SkipReason> {
        let now_sec = truncate_seconds(now);
        let state = self.buckets.get(bucket);

        if let Some(entry) = state
            && let Some(until) = entry.cooldown_until
            && truncate_seconds(until) > now_sec
        {
            return Err(SkipReason::Cooldown {
                kind: entry.cooldown_kind.unwrap_or(CooldownKind::RateLimit),
                until: truncate_seconds(until),
                reason: entry.cooldown_reason,
            });
        }

        let timestamps: &[DateTime<Utc>] = state
            .map(|entry| entry.dispatch_timestamps.as_slice())
            .unwrap_or(&[]);

        if let Some(cap) = limits.hourly_cap
            && let RollingWindowStatus::Exhausted {
                count,
                cap,
                ready_at,
            } = check_rolling_window(timestamps, now_sec, ONE_HOUR, cap)
        {
            return Err(SkipReason::HourlyCapExceeded {
                count,
                cap,
                ready_at,
            });
        }

        if let Some(cap) = limits.rolling_7d_cap
            && let RollingWindowStatus::Exhausted {
                count,
                cap,
                ready_at,
            } = check_rolling_window(timestamps, now_sec, SEVEN_DAYS, cap)
        {
            return Err(SkipReason::Rolling7dCapExceeded {
                count,
                cap,
                ready_at,
            });
        }

        let (monthly_window_start, monthly_count) = state
            .map(|entry| (entry.monthly_window_start, entry.monthly_count))
            .unwrap_or((None, 0));

        if let MonthlyQuotaStatus::Exhausted {
            used,
            cap,
            ready_at,
        } = check_monthly_quota(
            monthly_window_start,
            monthly_count,
            now_sec,
            limits.monthly_cap,
            limits.reset_day,
            limits.credits_per_dispatch.get(),
        ) {
            return Err(SkipReason::MonthlyCapExceeded {
                used,
                cap,
                ready_at,
            });
        }

        Ok(())
    }

    /// Prunes expired records, sweeps orphan reservations, and reserves the
    /// first ready candidate bucket, debiting its counters immediately.
    ///
    /// Returns `(outcome, changed)` where `changed` indicates whether the state
    /// was mutated and should be persisted.
    pub fn reserve(
        &mut self,
        candidates: &[BucketCandidate],
        now: DateTime<Utc>,
        max_timeout: Duration,
    ) -> (ReserveOutcome, bool) {
        let now_sec = truncate_seconds(now);
        let pruned = self.prune_expired(now_sec);
        let swept_orphans = self.sweep_orphan_reservations(now_sec, max_timeout);
        let mut changed = pruned || !swept_orphans.is_empty();
        let mut skipped = Vec::new();
        let mut reserved = None;

        for (idx, candidate) in candidates.iter().enumerate() {
            if let Err(reason) =
                self.check_bucket_readiness(&candidate.bucket, &candidate.limits, now_sec)
            {
                skipped.push((idx, candidate.bucket.clone(), reason));
                continue;
            }

            let entry = self.buckets.entry(candidate.bucket.clone()).or_default();
            let (window_start, credits) = if let Some(cap) = candidate.limits.monthly_cap {
                let debit = candidate.limits.credits_per_dispatch.get();
                let Some((start, _end)) = sync_monthly_window(
                    &mut entry.monthly_window_start,
                    &mut entry.monthly_count,
                    now_sec,
                    Some(cap),
                    candidate.limits.reset_day,
                ) else {
                    skipped.push((
                        idx,
                        candidate.bucket.clone(),
                        SkipReason::MonthlyCapExceeded {
                            used: entry.monthly_count,
                            cap,
                            ready_at: None,
                        },
                    ));
                    continue;
                };
                let Some(new_count) = entry.monthly_count.checked_add(debit) else {
                    skipped.push((
                        idx,
                        candidate.bucket.clone(),
                        SkipReason::MonthlyCapExceeded {
                            used: entry.monthly_count,
                            cap,
                            ready_at: None,
                        },
                    ));
                    continue;
                };
                entry.monthly_count = new_count;
                (Some(start), debit)
            } else {
                (None, 0)
            };

            entry.dispatch_timestamps.push(now_sec);
            entry.last_dispatched_at = Some(now_sec);

            let mut id = next_reservation_id(now, candidate.pid);
            while self.active_reservations.contains_key(&id) {
                id = next_reservation_id(now, candidate.pid);
            }

            let effective_timeout = candidate.timeout.unwrap_or(max_timeout);
            let expires_at = Some(compute_reservation_expiry(now_sec, effective_timeout));

            let reservation = LocalReservation {
                id: id.clone(),
                bucket: candidate.bucket.clone(),
                created_at: now_sec,
                credits,
                window_start,
                pid: candidate.pid,
                expires_at,
            };
            self.active_reservations.insert(id, reservation.clone());
            reserved = Some((idx, reservation));
            changed = true;
            break;
        }

        if changed {
            self.updated_at = now_sec;
        }

        (
            ReserveOutcome {
                reserved,
                skipped,
                swept_orphans,
            },
            changed,
        )
    }

    /// Settles an active reservation by `reservation_id`.
    ///
    /// Returns `true` if the reservation was present and settled, or `false`
    /// (strict no-op) if it was already settled, removed by [`Self::reset`], or
    /// swept as an orphan.
    pub fn settle(
        &mut self,
        reservation_id: &str,
        settlement: &ReservationSettlement,
        now: DateTime<Utc>,
    ) -> bool {
        let Some(reservation) = self.active_reservations.remove(reservation_id) else {
            return false;
        };
        let now_sec = truncate_seconds(now);

        match settlement {
            ReservationSettlement::Keep { succeeded } => {
                if *succeeded && let Some(entry) = self.buckets.get_mut(&reservation.bucket) {
                    entry.last_succeeded_at = Some(now_sec);
                }
            }
            ReservationSettlement::Release { cooldown } => {
                if let Some(entry) = self.buckets.get_mut(&reservation.bucket) {
                    remove_one_timestamp(&mut entry.dispatch_timestamps, reservation.created_at);
                    let mut settled = false;
                    refund_monthly_credits(
                        entry.monthly_window_start,
                        &mut entry.monthly_count,
                        reservation.window_start,
                        reservation.credits,
                        &mut settled,
                    );
                }
                if let Some(spec) = cooldown {
                    let until = truncate_seconds(spec.until);
                    if until > now_sec {
                        let entry = self.buckets.entry(reservation.bucket).or_default();
                        let should_update = entry
                            .cooldown_until
                            .is_none_or(|existing| until >= truncate_seconds(existing));
                        if should_update {
                            entry.cooldown_until = Some(until);
                            entry.cooldown_kind = Some(spec.kind);
                            entry.cooldown_reason = spec.reason;
                        }
                    }
                }
            }
        }

        self.updated_at = now_sec;
        true
    }

    /// Clears cooldowns (and optionally active reservations, keeping debits)
    /// matching `options`.
    pub fn reset(&mut self, options: &ResetOptions, now: DateTime<Utc>) -> ResetSummary {
        let mut summary = ResetSummary::default();

        match &options.bucket {
            Some(target) => {
                if let Some(entry) = self.buckets.get_mut(target)
                    && clear_bucket_cooldown(entry)
                {
                    summary.cleared_cooldowns.insert(target.clone());
                }
            }
            None => {
                for (bucket_id, entry) in &mut self.buckets {
                    if clear_bucket_cooldown(entry) {
                        summary.cleared_cooldowns.insert(bucket_id.clone());
                    }
                }
            }
        }

        if options.clear_reservations {
            let matching_ids: Vec<String> = self
                .active_reservations
                .iter()
                .filter_map(|(id, res)| {
                    if options.bucket.as_ref().is_none_or(|b| *b == res.bucket) {
                        Some(id.clone())
                    } else {
                        None
                    }
                })
                .collect();
            for id in matching_ids {
                if let Some(res) = self.active_reservations.remove(&id) {
                    summary.cleared_reservations.push(res);
                }
            }
        }

        if summary.changed() {
            self.updated_at = truncate_seconds(now);
        }
        summary
    }
}

/// File-backed store for [`LocalState`] with sidecar locking and atomic writes.
#[derive(Clone)]
pub struct FileLocalStore {
    path: PathBuf,
    lock_path: PathBuf,
    clock: Arc<dyn Clock>,
    cancelled: Arc<AtomicBool>,
}

impl fmt::Debug for FileLocalStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileLocalStore")
            .field("path", &self.path)
            .field("lock_path", &self.lock_path)
            .finish_non_exhaustive()
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn cancelled_error() -> StateError {
    StateError::BlockingTask {
        reason: "blocking state operation was cancelled",
    }
}

fn is_cancelled(store_flag: &AtomicBool, op_flag: &AtomicBool) -> bool {
    store_flag.load(Ordering::Acquire) || op_flag.load(Ordering::Acquire)
}

impl FileLocalStore {
    /// Creates a store targeting `path` backed by [`SystemClock`].
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::with_clock(path, Arc::new(SystemClock))
    }

    /// Creates a store targeting `path` with an injected [`Clock`].
    ///
    /// The clock is read *after* acquiring the exclusive file lock so
    /// timestamps remain accurate even after waiting on contention.
    #[must_use]
    pub fn with_clock(path: impl Into<PathBuf>, clock: Arc<dyn Clock>) -> Self {
        let path = path.into();
        let lock_path = lock_path_for(&path);
        Self {
            path,
            lock_path,
            clock,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Attaches a shared cancellation flag observed before, during, and
    /// immediately after acquiring the exclusive lock so an interrupted caller
    /// never mutates state after waking from lock contention.
    #[must_use]
    pub fn with_cancel_flag(mut self, cancelled: Arc<AtomicBool>) -> Self {
        self.cancelled = cancelled;
        self
    }

    /// Returns the path to the JSON state file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the path to the sidecar lock file (`<path>.lock`).
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Returns the current UTC timestamp from this store's injected [`Clock`].
    #[must_use]
    pub fn now(&self) -> DateTime<Utc> {
        self.clock.now()
    }

    /// Returns a cloned handle to this store's injected [`Clock`].
    #[must_use]
    pub fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    /// Loads [`LocalState`] without modifying the filesystem (read-only).
    ///
    /// Returns an empty state if the file does not exist (without creating any
    /// directory, state file, or lock file). Because writes use atomic rename,
    /// unlocked reads observe either the complete previous or complete next
    /// state. Refuses symlinks and returns sanitized errors on corrupt JSON.
    pub async fn load(&self) -> Result<LocalState, StateError> {
        self.load_with_exists().await.map(|(state, _)| state)
    }

    /// Loads [`LocalState`] read-only and reports whether the state file
    /// existed during the same blocking read (avoiding a separate metadata
    /// check / TOCTOU race).
    pub(crate) async fn load_with_exists(&self) -> Result<(LocalState, bool), StateError> {
        let path = self.path.clone();
        let clock = Arc::clone(&self.clock);
        let cancelled = Arc::clone(&self.cancelled);
        tokio::task::spawn_blocking(move || {
            if cancelled.load(Ordering::Acquire) {
                return Err(cancelled_error());
            }
            validate_state_path(&path)?;
            match read_state_file(&path)? {
                Some(state) => Ok((state, true)),
                None => Ok((LocalState::empty(clock.now()), false)),
            }
        })
        .await
        .map_err(|err| StateError::from_join_error(&err))?
    }

    /// Non-blocking, strictly read-only contention check against `<state>.lock`.
    ///
    /// Never creates parent directories or a missing `.lock` file, refuses
    /// symlinked or non-regular lock paths, and immediately unlocks after a
    /// successful `File::try_lock()` probe.
    pub(crate) async fn probe_lock_contention(&self) -> Result<LockProbeOutcome, StateError> {
        let path = self.path.clone();
        let lock_path = self.lock_path.clone();
        let cancelled = Arc::clone(&self.cancelled);
        tokio::task::spawn_blocking(move || {
            if cancelled.load(Ordering::Acquire) {
                return Err(cancelled_error());
            }
            let _ = validate_state_path(&path)?;
            probe_lock_file_nonblocking(&lock_path)
        })
        .await
        .map_err(|err| StateError::from_join_error(&err))?
    }

    /// Step 1 of the unlocked-execution lifecycle: acquires the exclusive
    /// sidecar lock, loads state, sweeps orphans, reserves the first ready
    /// candidate, atomically persists if changed, and releases the lock.
    pub async fn reserve(
        &self,
        candidates: Vec<BucketCandidate>,
        max_timeout: Duration,
    ) -> Result<ReserveOutcome, StateError> {
        self.with_exclusive_lock(move |state, now| {
            let (outcome, changed) = state.reserve(&candidates, now, max_timeout);
            (outcome, changed)
        })
        .await
    }

    /// Step 3 of the unlocked-execution lifecycle: acquires the exclusive
    /// sidecar lock, loads state, settles `reservation_id` (no-op if already
    /// settled or cleared), atomically persists if changed, and releases the
    /// lock.
    pub async fn settle(
        &self,
        reservation_id: String,
        settlement: ReservationSettlement,
    ) -> Result<bool, StateError> {
        self.with_exclusive_lock(move |state, now| {
            let applied = state.settle(&reservation_id, &settlement, now);
            (applied, applied)
        })
        .await
    }

    /// Acquires the exclusive sidecar lock, clears matching cooldowns (and
    /// optionally active reservations), atomically persists if changed, and
    /// releases the lock.
    pub async fn reset(&self, options: ResetOptions) -> Result<ResetSummary, StateError> {
        self.with_exclusive_lock(move |state, now| {
            let summary = state.reset(&options, now);
            let changed = summary.changed();
            (summary, changed)
        })
        .await
    }

    async fn with_exclusive_lock<T, F>(&self, f: F) -> Result<T, StateError>
    where
        T: Send + 'static,
        F: FnOnce(&mut LocalState, DateTime<Utc>) -> (T, bool) + Send + 'static,
    {
        let path = self.path.clone();
        let lock_path = self.lock_path.clone();
        let clock = Arc::clone(&self.clock);
        let store_cancelled = Arc::clone(&self.cancelled);
        let op_cancelled = Arc::new(AtomicBool::new(false));
        let op_cancelled_worker = Arc::clone(&op_cancelled);
        let _cancel_guard = CancelOnDrop(op_cancelled);
        tokio::task::spawn_blocking(move || {
            if is_cancelled(&store_cancelled, &op_cancelled_worker) {
                return Err(cancelled_error());
            }
            let parent = validate_state_path(&path)?;
            // Reject a symlinked or non-regular state file (and symlinked lock
            // file) before creating parent dirs or sidecar `.lock` files.
            reject_if_symlink_or_non_file(&path)?;
            reject_if_symlink(&lock_path)?;
            ensure_parent_dir(parent)?;

            let lock_file = open_lock_file(&lock_path)?;
            lock_exclusive(
                &lock_file,
                &lock_path,
                &store_cancelled,
                &op_cancelled_worker,
            )?;

            let result = if is_cancelled(&store_cancelled, &op_cancelled_worker) {
                Err(cancelled_error())
            } else {
                (|| {
                    let existed = read_state_file(&path)?;
                    let now = clock.now();
                    let mut state = existed.unwrap_or_else(|| LocalState::empty(now));
                    let (output, changed) = f(&mut state, now);
                    if changed {
                        write_state_atomic(&path, parent, &state)?;
                    }
                    Ok(output)
                })()
            };

            let _ = lock_file.unlock();
            result
        })
        .await
        .map_err(|err| StateError::from_join_error(&err))?
    }
}

// --- Private raw deserialization schemas ---

#[derive(Deserialize)]
struct SchemaVersionPeek {
    schema_version: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLocalState {
    schema_version: u32,
    updated_at: DateTime<Utc>,
    buckets: BTreeMap<BucketId, LocalBucketState>,
    active_reservations: BTreeMap<String, LocalReservation>,
}

impl TryFrom<RawLocalState> for LocalState {
    type Error = StateError;

    fn try_from(raw: RawLocalState) -> Result<Self, Self::Error> {
        if raw.schema_version != LOCAL_STATE_SCHEMA_VERSION {
            return Err(StateError::UnsupportedSchemaVersion(raw.schema_version));
        }
        let invalid = |message: &'static str| StateError::Serialize {
            path: None,
            line: None,
            column: None,
            message,
        };
        for bucket in raw.buckets.values() {
            if bucket.monthly_window_start.is_none() && bucket.monthly_count > 0 {
                return Err(invalid(
                    "monthly_count must be zero when monthly_window_start is unset",
                ));
            }
            if let Some(ws) = bucket.monthly_window_start
                && !is_valid_monthly_window_start(ws)
            {
                return Err(invalid(
                    "monthly_window_start must be 00:00:00Z on day 1..=28",
                ));
            }
            if bucket.cooldown_until.is_none()
                && (bucket.cooldown_kind.is_some() || bucket.cooldown_reason.is_some())
            {
                return Err(invalid("cooldown metadata requires cooldown_until"));
            }
        }
        for (key, res) in &raw.active_reservations {
            if key.is_empty() {
                return Err(invalid("reservation ID must not be empty"));
            }
            if key != &res.id {
                return Err(invalid(
                    "active reservation map key does not match reservation id",
                ));
            }
            if res.window_start.is_none() && res.credits > 0 {
                return Err(invalid(
                    "reservation credits must be zero when window_start is unset",
                ));
            }
            if let Some(ws) = res.window_start
                && !is_valid_monthly_window_start(ws)
            {
                return Err(invalid(
                    "reservation window_start must be 00:00:00Z on day 1..=28",
                ));
            }
            if let Some(exp) = res.expires_at
                && exp < res.created_at
            {
                return Err(invalid(
                    "reservation expires_at must not precede created_at",
                ));
            }
        }
        Ok(Self {
            schema_version: raw.schema_version,
            updated_at: raw.updated_at,
            buckets: raw.buckets,
            active_reservations: raw.active_reservations,
        })
    }
}

// --- Filesystem, locking, and OS helpers ---

/// Outcome of a read-only, non-blocking sidecar lock probe (`secondchair doctor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockProbeOutcome {
    NotCreated,
    Available,
    Contended,
    /// The existing lock file could only be opened read-only and the OS/mount
    /// (e.g., read-only NFS) rejected exclusive `try_lock()` on a read-only fd.
    Unavailable,
}

fn is_reservation_orphan(
    res: &LocalReservation,
    now_sec: DateTime<Utc>,
    fallback_orphan_ttl: Option<TimeDelta>,
) -> bool {
    let expired = match res.expires_at {
        Some(expires_at) => now_sec > truncate_seconds(expires_at),
        None => fallback_orphan_ttl.is_some_and(|ttl| {
            now_sec.signed_duration_since(truncate_seconds(res.created_at)) > ttl
        }),
    };
    let dead_pid = res.pid.is_some_and(is_pid_confirmed_dead);
    expired || dead_pid
}

fn probe_lock_file_nonblocking(lock_path: &Path) -> Result<LockProbeOutcome, StateError> {
    for _ in 0..MAX_OPEN_RETRIES {
        match fs::symlink_metadata(lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StateError::SymlinkRefused {
                        path: lock_path.to_path_buf(),
                    });
                }
                if !meta.file_type().is_file() {
                    return Err(StateError::Lock {
                        path: lock_path.to_path_buf(),
                        source: io::Error::new(
                            ErrorKind::InvalidInput,
                            "lock path is not a regular file",
                        ),
                    });
                }
                // Open existing lock file read+write (without create/truncate)
                // so exclusive `flock` works on Linux NFS mounts, falling back
                // to read-only only if the file or mount denies write access.
                let (opened, readonly_fallback) =
                    match OpenOptions::new().read(true).write(true).open(lock_path) {
                        Ok(file) => (Ok(file), false),
                        Err(err)
                            if matches!(
                                err.kind(),
                                ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                            ) =>
                        {
                            (File::open(lock_path), true)
                        }
                        Err(err) => (Err(err), false),
                    };
                match opened {
                    Ok(file) => match verify_opened_regular_file(&file, lock_path)? {
                        IdentityCheck::Match => match file.try_lock() {
                            Ok(()) => {
                                let _ = file.unlock();
                                return Ok(LockProbeOutcome::Available);
                            }
                            Err(std::fs::TryLockError::WouldBlock) => {
                                return Ok(LockProbeOutcome::Contended);
                            }
                            Err(std::fs::TryLockError::Error(_)) if readonly_fallback => {
                                // On read-only NFS mounts, exclusive `flock` on a read-only
                                // descriptor fails with EBADF/EACCES rather than reporting
                                // contention; surface this as unavailable instead of failing.
                                return Ok(LockProbeOutcome::Unavailable);
                            }
                            Err(std::fs::TryLockError::Error(source)) => {
                                return Err(StateError::Lock {
                                    path: lock_path.to_path_buf(),
                                    source,
                                });
                            }
                        },
                        IdentityCheck::Replaced => continue,
                    },
                    Err(err) if err.kind() == ErrorKind::NotFound => continue,
                    Err(source) => {
                        return Err(StateError::Lock {
                            path: lock_path.to_path_buf(),
                            source,
                        });
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok(LockProbeOutcome::NotCreated);
            }
            Err(source) => {
                return Err(StateError::Lock {
                    path: lock_path.to_path_buf(),
                    source,
                });
            }
        }
    }

    Err(StateError::Lock {
        path: lock_path.to_path_buf(),
        source: io::Error::other("lock file changed concurrently during probe"),
    })
}

fn validate_state_path(path: &Path) -> Result<&Path, StateError> {
    if !is_valid_state_file_name(path) {
        return Err(StateError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(ErrorKind::InvalidInput, "state path must name a file"),
        });
    }
    Ok(match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    })
}

fn reject_if_symlink_or_non_file(path: &Path) -> Result<(), StateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(StateError::SymlinkRefused {
            path: path.to_path_buf(),
        }),
        Ok(meta) if !meta.file_type().is_file() => Err(StateError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(ErrorKind::InvalidInput, "state path is not a regular file"),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StateError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn reject_if_symlink(path: &Path) -> Result<(), StateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(StateError::SymlinkRefused {
            path: path.to_path_buf(),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StateError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn ensure_parent_dir(parent: &Path) -> Result<(), StateError> {
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                #[cfg(unix)]
                if is_app_owned_state_dir(parent, &meta) {
                    ensure_dir_mode_0700(parent)?;
                }
                Ok(())
            } else if meta.file_type().is_symlink() && parent.is_dir() {
                // Never chmod through a symlinked parent directory.
                Ok(())
            } else {
                Err(StateError::Io {
                    path: parent.to_path_buf(),
                    source: io::Error::new(
                        ErrorKind::AlreadyExists,
                        "state parent path exists and is not a directory",
                    ),
                })
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(parent).map_err(|source| StateError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
            #[cfg(unix)]
            ensure_dir_mode_0700(parent)?;
            Ok(())
        }
        Err(source) => Err(StateError::Io {
            path: parent.to_path_buf(),
            source,
        }),
    }
}

/// Returns `true` when `parent` is a pre-existing, real (non-symlink),
/// non-sticky directory named `secondchair` owned by the current effective UID.
///
/// Only application-owned state directories have pre-existing permissions
/// tightened to `0700`; shared custom directories (such as `/tmp`, `$HOME`, or
/// caller-chosen directories) are left untouched.
#[cfg(unix)]
fn is_app_owned_state_dir(parent: &Path, meta: &fs::Metadata) -> bool {
    use std::ffi::OsStr;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let mode = meta.permissions().mode();
    meta.file_type().is_dir()
        && !meta.file_type().is_symlink()
        && parent.file_name() == Some(OsStr::new(LOCAL_STATE_DIR_NAME))
        && (mode & 0o1000) == 0
        && meta.uid() == rustix::process::geteuid().as_raw()
}

#[cfg(unix)]
fn ensure_dir_mode_0700(parent: &Path) -> Result<(), StateError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let lstat = fs::symlink_metadata(parent).map_err(|source| StateError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    if !lstat.file_type().is_dir() {
        return Err(StateError::SymlinkRefused {
            path: parent.to_path_buf(),
        });
    }
    if lstat.permissions().mode() & 0o777 == 0o700 {
        return Ok(());
    }
    let dir = File::open(parent).map_err(|source| StateError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    let fstat = dir.metadata().map_err(|source| StateError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    if !fstat.file_type().is_dir() || lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
        return Err(StateError::SymlinkRefused {
            path: parent.to_path_buf(),
        });
    }
    if fstat.permissions().mode() & 0o777 != 0o700 {
        dir.set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|source| StateError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityCheck {
    Match,
    Replaced,
}

fn verify_opened_regular_file(file: &File, path: &Path) -> Result<IdentityCheck, StateError> {
    let lstat = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(IdentityCheck::Replaced),
        Err(source) => {
            return Err(StateError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if lstat.file_type().is_symlink() {
        return Err(StateError::SymlinkRefused {
            path: path.to_path_buf(),
        });
    }
    let fstat = file.metadata().map_err(|source| StateError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !fstat.file_type().is_file() {
        return Err(StateError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(ErrorKind::InvalidInput, "state path is not a regular file"),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
            return Ok(IdentityCheck::Replaced);
        }
    }
    Ok(IdentityCheck::Match)
}

fn open_lock_file(lock_path: &Path) -> Result<File, StateError> {
    for _ in 0..MAX_OPEN_RETRIES {
        match fs::symlink_metadata(lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StateError::SymlinkRefused {
                        path: lock_path.to_path_buf(),
                    });
                }
                if !meta.file_type().is_file() {
                    return Err(StateError::Lock {
                        path: lock_path.to_path_buf(),
                        source: io::Error::new(
                            ErrorKind::InvalidInput,
                            "lock path is not a regular file",
                        ),
                    });
                }
                match OpenOptions::new().read(true).write(true).open(lock_path) {
                    Ok(file) => match verify_opened_regular_file(&file, lock_path)? {
                        IdentityCheck::Match => {
                            ensure_file_mode_0600(&file, lock_path)?;
                            return Ok(file);
                        }
                        IdentityCheck::Replaced => continue,
                    },
                    Err(err) if err.kind() == ErrorKind::NotFound => continue,
                    Err(source) => {
                        return Err(StateError::Lock {
                            path: lock_path.to_path_buf(),
                            source,
                        });
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let mut opts = OpenOptions::new();
                // `create_new` uses O_CREAT | O_EXCL so dangling symlinks are never followed.
                opts.read(true).write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                match opts.open(lock_path) {
                    Ok(file) => {
                        ensure_file_mode_0600(&file, lock_path)?;
                        return Ok(file);
                    }
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                    Err(source) => {
                        return Err(StateError::Lock {
                            path: lock_path.to_path_buf(),
                            source,
                        });
                    }
                }
            }
            Err(source) => {
                return Err(StateError::Lock {
                    path: lock_path.to_path_buf(),
                    source,
                });
            }
        }
    }

    Err(StateError::Lock {
        path: lock_path.to_path_buf(),
        source: io::Error::other("lock file changed concurrently during open"),
    })
}

fn lock_exclusive(
    file: &File,
    lock_path: &Path,
    store_cancelled: &AtomicBool,
    op_cancelled: &AtomicBool,
) -> Result<(), StateError> {
    loop {
        if is_cancelled(store_cancelled, op_cancelled) {
            return Err(cancelled_error());
        }
        match file.lock() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == ErrorKind::Interrupted => {
                if is_cancelled(store_cancelled, op_cancelled) {
                    return Err(cancelled_error());
                }
            }
            Err(source) => {
                return Err(StateError::Lock {
                    path: lock_path.to_path_buf(),
                    source,
                });
            }
        }
    }
}

fn read_state_file(path: &Path) -> Result<Option<LocalState>, StateError> {
    for _ in 0..MAX_OPEN_RETRIES {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StateError::SymlinkRefused {
                        path: path.to_path_buf(),
                    });
                }
                if !meta.file_type().is_file() {
                    return Err(StateError::Io {
                        path: path.to_path_buf(),
                        source: io::Error::new(
                            ErrorKind::InvalidInput,
                            "state path is not a regular file",
                        ),
                    });
                }
                match File::open(path) {
                    Ok(mut file) => match verify_opened_regular_file(&file, path)? {
                        IdentityCheck::Match => {
                            let mut bytes = Vec::new();
                            file.read_to_end(&mut bytes)
                                .map_err(|source| StateError::Io {
                                    path: path.to_path_buf(),
                                    source,
                                })?;
                            let state = LocalState::from_json_bytes(&bytes)
                                .map_err(|err| err.with_path_if_none(path))?;
                            return Ok(Some(state));
                        }
                        IdentityCheck::Replaced => continue,
                    },
                    Err(err) if err.kind() == ErrorKind::NotFound => continue,
                    Err(source) => {
                        return Err(StateError::Io {
                            path: path.to_path_buf(),
                            source,
                        });
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(StateError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    }

    Err(StateError::Io {
        path: path.to_path_buf(),
        source: io::Error::other("state file changed concurrently during read"),
    })
}

fn write_state_atomic(path: &Path, parent: &Path, state: &LocalState) -> Result<(), StateError> {
    let bytes = state
        .to_json_bytes()
        .map_err(|err| err.with_path_if_none(path))?;

    let mut tmp = TempFileBuilder::new()
        .prefix(".secondchair-state.")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|source| StateError::Io {
            path: parent.to_path_buf(),
            source,
        })?;

    ensure_file_mode_0600(tmp.as_file(), tmp.path())?;
    tmp.write_all(&bytes).map_err(|source| StateError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    tmp.as_file().sync_all().map_err(|source| StateError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    // Refuse to replace a symlink inserted while the state was being serialized.
    reject_if_symlink(path)?;

    tmp.persist(path).map_err(|err| StateError::Io {
        path: path.to_path_buf(),
        source: err.error,
    })?;

    crate::fs_guard::sync_parent_dir(parent);

    Ok(())
}

#[cfg(unix)]
fn ensure_file_mode_0600(file: &File, path: &Path) -> Result<(), StateError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file
        .metadata()
        .map_err(|source| StateError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .permissions()
        .mode()
        & 0o777;
    if mode != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| StateError::Io {
                path: path.to_path_buf(),
                source,
            })?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_file_mode_0600(_file: &File, _path: &Path) -> Result<(), StateError> {
    Ok(())
}

#[cfg(unix)]
fn is_pid_confirmed_dead(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    if raw <= 0 {
        return false;
    }
    let Some(pid) = rustix::process::Pid::from_raw(raw) else {
        return false;
    };
    matches!(
        rustix::process::test_kill_process(pid),
        Err(rustix::io::Errno::SRCH)
    )
}

#[cfg(not(unix))]
fn is_pid_confirmed_dead(_pid: u32) -> bool {
    false
}

fn compute_reservation_expiry(created_at: DateTime<Utc>, timeout: Duration) -> DateTime<Utc> {
    let Some(doubled) = timeout.checked_mul(2) else {
        return truncate_seconds(DateTime::<Utc>::MAX_UTC);
    };
    let rounded_secs = if doubled.subsec_nanos() > 0 {
        doubled.as_secs().checked_add(1)
    } else {
        Some(doubled.as_secs())
    };
    rounded_secs
        .and_then(|s| i64::try_from(s).ok())
        .and_then(TimeDelta::try_seconds)
        .and_then(|ttl| created_at.checked_add_signed(ttl))
        .map(truncate_seconds)
        .unwrap_or_else(|| truncate_seconds(DateTime::<Utc>::MAX_UTC))
}

fn clear_bucket_cooldown(entry: &mut LocalBucketState) -> bool {
    let had_cooldown = entry.cooldown_until.is_some()
        || entry.cooldown_kind.is_some()
        || entry.cooldown_reason.is_some();
    entry.cooldown_until = None;
    entry.cooldown_kind = None;
    entry.cooldown_reason = None;
    had_cooldown
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use chrono::TimeZone;
    use tempfile::tempdir;

    use super::*;
    use crate::clock::test_support::FixedClock;
    use crate::env::test_support::MapEnv;
    use crate::types::ResetDay;

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
    }

    fn nz(v: u32) -> NonZeroU32 {
        NonZeroU32::new(v).unwrap()
    }

    fn bucket(name: &str) -> BucketId {
        BucketId::try_from(name).unwrap()
    }

    fn assert_error_chain_redacts(err: &dyn std::error::Error, sentinel: &str, context: &str) {
        assert!(
            !err.to_string().contains(sentinel),
            "Display leaked sentinel in {context}: {err}"
        );
        assert!(
            !format!("{err:?}").contains(sentinel),
            "Debug leaked sentinel in {context}: {err:?}"
        );
        let mut current = err.source();
        while let Some(src) = current {
            assert!(
                !src.to_string().contains(sentinel),
                "source Display leaked sentinel in {context}: {src}"
            );
            assert!(
                !format!("{src:?}").contains(sentinel),
                "source Debug leaked sentinel in {context}: {src:?}"
            );
            current = src.source();
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn default_local_state_path_requires_absolute_base_env_vars() {
        let env =
            MapEnv::from_pairs([("XDG_STATE_HOME", "/custom/state"), ("HOME", "/home/alice")]);
        assert_eq!(
            default_local_state_path(&env),
            Some(PathBuf::from("/custom/state/secondchair/local-state.json"))
        );

        let relative_xdg = MapEnv::from_pairs([
            ("XDG_STATE_HOME", "relative/state"),
            ("HOME", "/home/alice"),
        ]);
        assert_eq!(
            default_local_state_path(&relative_xdg),
            Some(PathBuf::from(
                "/home/alice/.local/state/secondchair/local-state.json"
            ))
        );

        let tilde_xdg =
            MapEnv::from_pairs([("XDG_STATE_HOME", "~/state"), ("HOME", "/home/alice")]);
        assert_eq!(
            default_local_state_path(&tilde_xdg),
            Some(PathBuf::from(
                "/home/alice/.local/state/secondchair/local-state.json"
            ))
        );

        for bad_home in ["", ".", "./home", "~/home", "relative/home"] {
            let env = MapEnv::from_pairs([("HOME", bad_home)]);
            assert_eq!(
                default_local_state_path(&env),
                None,
                "expected None for HOME={bad_home:?}"
            );
        }

        let both_relative = MapEnv::from_pairs([("XDG_STATE_HOME", "."), ("HOME", "./h")]);
        assert_eq!(default_local_state_path(&both_relative), None);

        assert_eq!(default_local_state_path(&MapEnv::default()), None);
    }

    #[cfg(windows)]
    #[test]
    fn default_local_state_path_requires_absolute_localappdata() {
        for bad in ["", ".", "relative", "C:relative", "\\drive-relative"] {
            let env = MapEnv::from_pairs([("LOCALAPPDATA", bad)]);
            assert_eq!(
                default_local_state_path(&env),
                None,
                "expected None for LOCALAPPDATA={bad:?}"
            );
        }
        let env = MapEnv::from_pairs([("LOCALAPPDATA", "C:\\Users\\alice\\AppData\\Local")]);
        assert_eq!(
            default_local_state_path(&env),
            Some(PathBuf::from(
                "C:\\Users\\alice\\AppData\\Local\\secondchair\\local-state.json"
            ))
        );
    }

    #[test]
    fn lock_path_appends_lock_suffix_without_replacing_extension() {
        assert_eq!(
            lock_path_for(Path::new("/var/state/local-state.json")),
            PathBuf::from("/var/state/local-state.json.lock")
        );
        assert_eq!(
            lock_path_for(Path::new("/var/state/state")),
            PathBuf::from("/var/state/state.lock")
        );
    }

    #[test]
    fn reservation_ids_are_unique_even_at_identical_timestamp_and_pid() {
        let now = utc(2026, 12, 17, 12, 0, 0);
        let ids: BTreeSet<String> = (0..100)
            .map(|_| next_reservation_id(now, Some(42)))
            .collect();
        assert_eq!(ids.len(), 100);
        for id in &ids {
            assert!(id.contains("p42"));
            assert!(id.contains("-c"));
        }
    }

    #[test]
    fn serialization_is_deterministic_and_uses_sorted_keys() {
        let now = utc(2026, 12, 17, 12, 0, 0);
        let mut s1 = LocalState::empty(now);
        s1.buckets
            .insert(bucket("zebra"), LocalBucketState::default());
        s1.buckets
            .insert(bucket("alpha"), LocalBucketState::default());

        let mut s2 = LocalState::empty(now);
        s2.buckets
            .insert(bucket("alpha"), LocalBucketState::default());
        s2.buckets
            .insert(bucket("zebra"), LocalBucketState::default());

        let j1 = String::from_utf8(s1.to_json_bytes().unwrap()).unwrap();
        let j2 = String::from_utf8(s2.to_json_bytes().unwrap()).unwrap();
        assert_eq!(j1, j2);
        assert!(j1.find("\"alpha\"").unwrap() < j1.find("\"zebra\"").unwrap());

        let parsed = LocalState::from_json_bytes(j1.as_bytes()).unwrap();
        assert_eq!(parsed, s1);
    }

    #[test]
    fn from_json_bytes_sanitizes_errors_and_detects_unsupported_schema_version() {
        let sentinel = "sk-Json-Sentinel-Do-Not-Leak-777";
        let cases = [
            format!("{{\"schema_version\": 1, \"broken\": \"{sentinel}"),
            format!("{{\"schema_version\": 1, \"{sentinel}\": true}}"),
            format!(
                "{{\"schema_version\": 1, \"updated_at\": \"2026-12-17T00:00:00Z\", \"buckets\": {{\"{sentinel}\": {{}}}}, \"active_reservations\": {{}}}}"
            ),
            format!(
                "{{\"schema_version\": 1, \"updated_at\": \"{sentinel}\", \"buckets\": {{}}, \"active_reservations\": {{}}}}"
            ),
            format!(
                "{{\"schema_version\": 1, \"updated_at\": \"2026-12-17T00:00:00Z\", \"buckets\": {{}}, \"active_reservations\": {{\"{sentinel}\": {{\"id\": \"other\", \"bucket\": \"b\", \"created_at\": \"2026-12-17T00:00:00Z\", \"credits\": 0}}}}}}"
            ),
            format!(
                "{{\"schema_version\": 1, \"updated_at\": \"2026-12-17T00:00:00Z\", \"buckets\": {{\"b\": {{\"cooldown_until\": \"2026-12-17T01:00:00Z\", \"cooldown_reason\": \"{sentinel}\"}}}}, \"active_reservations\": {{}}}}"
            ),
            r#"{"schema_version": 1, "updated_at": "2026-12-17T00:00:00Z", "buckets": {"b": {"monthly_count": 3}}, "active_reservations": {}}"#.to_owned(),
            r#"{"schema_version": 1, "updated_at": "2026-12-17T00:00:00Z", "buckets": {"b": {"monthly_window_start": "2026-12-29T00:00:00Z", "monthly_count": 1}}, "active_reservations": {}}"#.to_owned(),
            r#"{"schema_version": 1, "updated_at": "2026-12-17T00:00:00Z", "buckets": {"b": {"monthly_window_start": "2026-12-01T12:00:00Z", "monthly_count": 1}}, "active_reservations": {}}"#.to_owned(),
            r#"{"schema_version": 1, "updated_at": "2026-12-17T00:00:00Z", "buckets": {"b": {"cooldown_reason": "rate_limited"}}, "active_reservations": {}}"#.to_owned(),
            r#"{"schema_version": 1, "updated_at": "2026-12-17T00:00:00Z", "buckets": {}, "active_reservations": {"r1": {"id": "r1", "bucket": "b", "created_at": "2026-12-17T00:00:00Z", "credits": 2}}}"#.to_owned(),
            r#"{"schema_version": 1, "updated_at": "2026-12-17T00:00:00Z", "buckets": {}, "active_reservations": {"r1": {"id": "r1", "bucket": "b", "created_at": "2026-12-17T00:00:00Z", "credits": 0, "expires_at": "2026-12-16T23:59:59Z"}}}"#.to_owned(),
            String::new(),
            "{}".to_owned(),
            "not json".to_owned(),
        ];

        for raw in cases {
            let err = LocalState::from_json_bytes(raw.as_bytes()).unwrap_err();
            assert_eq!(err.exit_code(), 1, "raw={raw}");
            assert!(matches!(err, StateError::Serialize { .. }), "err={err:?}");
            assert!(err.source().is_none());
            assert_error_chain_redacts(&err, sentinel, &raw);
        }

        // Future schema version with unknown fields still returns UnsupportedSchemaVersion(2).
        let v2 = r#"{"schema_version": 2, "future_field": [1, 2, 3]}"#;
        let err = LocalState::from_json_bytes(v2.as_bytes()).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(matches!(err, StateError::UnsupportedSchemaVersion(2)));

        // Direct serde_json deserialization also cannot bypass TryFrom validation.
        assert!(serde_json::from_str::<LocalState>(v2).is_err());

        // Legacy reservation without `expires_at` still deserializes and uses fallback sweep TTL.
        let legacy = br#"{"schema_version":1,"updated_at":"2026-12-17T00:00:00Z","buckets":{},"active_reservations":{"r1":{"id":"r1","bucket":"b","created_at":"2026-12-17T00:00:00Z","credits":0}}}"#;
        let mut legacy_state = LocalState::from_json_bytes(legacy).unwrap();
        assert_eq!(legacy_state.active_reservations["r1"].expires_at, None);
        assert!(
            legacy_state
                .sweep_orphan_reservations(utc(2026, 12, 17, 0, 2, 0), Duration::from_secs(60))
                .is_empty()
        );
        assert_eq!(
            legacy_state
                .sweep_orphan_reservations(utc(2026, 12, 17, 0, 2, 1), Duration::from_secs(60))
                .len(),
            1
        );

        // CooldownReason variants serialize to fixed snake_case wire strings and map from LimitScope.
        assert_eq!(
            CooldownReason::from(LimitScope::RollingWindow),
            CooldownReason::RateLimited
        );
        assert_eq!(
            CooldownReason::from(LimitScope::FairUse),
            CooldownReason::FairUseLimited
        );
        assert_eq!(
            CooldownReason::from(LimitScope::BillingCycle),
            CooldownReason::BillingCycleExhausted
        );
        for (reason, wire) in [
            (CooldownReason::RateLimited, "\"rate_limited\""),
            (CooldownReason::FairUseLimited, "\"fair_use_limited\""),
            (
                CooldownReason::BillingCycleExhausted,
                "\"billing_cycle_exhausted\"",
            ),
            (
                CooldownReason::PaidCreditsConfirmationRequired,
                "\"paid_credits_confirmation_required\"",
            ),
            (CooldownReason::QuotaFloorReached, "\"quota_floor_reached\""),
            (CooldownReason::Timeout, "\"timeout\""),
        ] {
            let encoded = serde_json::to_string(&reason).unwrap();
            assert_eq!(encoded, wire);
            let decoded: CooldownReason = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, reason);
        }
    }

    #[test]
    fn orphan_sweep_handles_timeout_boundary_and_retains_debit() {
        let t0 = utc(2026, 12, 17, 12, 0, 0);
        let max_timeout = Duration::from_secs(60); // orphan threshold = 120s
        let mut state = LocalState::empty(t0);
        let cand = BucketCandidate::new(
            bucket("cr"),
            QuotaLimits {
                hourly_cap: Some(nz(2)),
                monthly_cap: Some(nz(10)),
                reset_day: ResetDay::new(1).unwrap(),
                credits_per_dispatch: nz(3),
                ..QuotaLimits::default()
            },
        )
        .with_pid(None);

        let (outcome, changed) = state.reserve(&[cand], t0, max_timeout);
        assert!(changed);
        let (_, res) = outcome.reserved.unwrap();
        assert_eq!(state.buckets["cr"].dispatch_timestamps, vec![t0]);
        assert_eq!(state.buckets["cr"].monthly_count, 3);

        // Exact boundary (120s): NOT expired yet (`>` is strict).
        let swept = state.sweep_orphan_reservations(t0 + TimeDelta::seconds(120), max_timeout);
        assert!(swept.is_empty());
        assert!(state.active_reservations.contains_key(&res.id));

        // 121s: expired -> removed, debit retained conservatively.
        let swept = state.sweep_orphan_reservations(t0 + TimeDelta::seconds(121), max_timeout);
        assert_eq!(swept.len(), 1);
        assert_eq!(swept[0].id, res.id);
        assert!(state.active_reservations.is_empty());
        assert_eq!(state.buckets["cr"].dispatch_timestamps, vec![t0]);
        assert_eq!(state.buckets["cr"].monthly_count, 3);

        // Late settle after orphan sweep is a strict no-op (does not refund).
        let settled = state.settle(
            &res.id,
            &ReservationSettlement::Release { cooldown: None },
            t0 + TimeDelta::seconds(130),
        );
        assert!(!settled);
        assert_eq!(state.buckets["cr"].dispatch_timestamps, vec![t0]);
        assert_eq!(state.buckets["cr"].monthly_count, 3);
    }

    #[test]
    fn settle_keep_release_cooldown_double_settle_and_cross_window_refund() {
        let dec17 = utc(2026, 12, 17, 12, 0, 0);
        let jan02 = utc(2027, 1, 2, 12, 0, 0);
        let max_timeout = Duration::from_secs(300);
        let limits = QuotaLimits {
            hourly_cap: Some(nz(5)),
            monthly_cap: Some(nz(10)),
            reset_day: ResetDay::new(1).unwrap(),
            credits_per_dispatch: nz(2),
            ..QuotaLimits::default()
        };

        let mut state = LocalState::empty(dec17);
        let cand = BucketCandidate::new(bucket("b"), limits).with_pid(None);

        // Reserve r1 and keep with succeeded = true.
        let (out1, _) = state.reserve(std::slice::from_ref(&cand), dec17, max_timeout);
        let r1 = out1.reserved.unwrap().1;
        assert_eq!(state.buckets["b"].monthly_count, 2);
        assert!(state.settle(
            &r1.id,
            &ReservationSettlement::Keep { succeeded: true },
            dec17 + TimeDelta::seconds(5)
        ));
        assert_eq!(state.buckets["b"].monthly_count, 2);
        assert_eq!(state.buckets["b"].dispatch_timestamps.len(), 1);
        assert_eq!(
            state.buckets["b"].last_succeeded_at,
            Some(dec17 + TimeDelta::seconds(5))
        );

        // Double settle is a no-op (even if release is passed the second time).
        assert!(!state.settle(
            &r1.id,
            &ReservationSettlement::Release { cooldown: None },
            dec17 + TimeDelta::seconds(6)
        ));
        assert_eq!(state.buckets["b"].monthly_count, 2);
        assert_eq!(state.buckets["b"].dispatch_timestamps.len(), 1);

        // Reserve r2 in same second and release (reused / review_skipped / failure).
        let (out2, _) = state.reserve(std::slice::from_ref(&cand), dec17, max_timeout);
        let r2 = out2.reserved.unwrap().1;
        assert_eq!(state.buckets["b"].monthly_count, 4);
        assert_eq!(state.buckets["b"].dispatch_timestamps.len(), 2);
        assert!(state.settle(
            &r2.id,
            &ReservationSettlement::Release {
                cooldown: Some(CooldownSpec {
                    until: dec17 + TimeDelta::minutes(30),
                    kind: CooldownKind::RateLimit,
                    reason: Some(CooldownReason::RateLimited),
                }),
            },
            dec17 + TimeDelta::seconds(10)
        ));
        // Only r2's timestamp and credits were removed.
        assert_eq!(state.buckets["b"].monthly_count, 2);
        assert_eq!(state.buckets["b"].dispatch_timestamps.len(), 1);
        assert_eq!(
            state.buckets["b"].cooldown_until,
            Some(dec17 + TimeDelta::minutes(30))
        );
        assert_eq!(
            state.buckets["b"].cooldown_reason,
            Some(CooldownReason::RateLimited)
        );

        // Cooldown blocks reserve until exact cooldown_until, then clears.
        let (blocked, _) = state.reserve(
            std::slice::from_ref(&cand),
            dec17 + TimeDelta::minutes(29),
            max_timeout,
        );
        assert!(blocked.reserved.is_none());
        assert!(matches!(blocked.skipped[0].2, SkipReason::Cooldown { .. }));

        // Cross-window refund: reserve r3 in Dec, roll over to Jan with r4, then refund r3.
        let (out3, _) = state.reserve(
            std::slice::from_ref(&cand),
            dec17 + TimeDelta::minutes(30),
            max_timeout,
        );
        let r3 = out3.reserved.unwrap().1;
        assert_eq!(r3.window_start, Some(utc(2026, 12, 1, 0, 0, 0)));

        // Advance stored window to Jan with count = 1 while r3 is still active.
        let entry = state.buckets.get_mut("b").unwrap();
        entry.monthly_window_start = Some(utc(2027, 1, 1, 0, 0, 0));
        entry.monthly_count = 1;
        assert!(state.settle(
            &r3.id,
            &ReservationSettlement::Release { cooldown: None },
            jan02
        ));
        // New window's count is untouched (no cross-window refund or underflow).
        assert_eq!(state.buckets["b"].monthly_count, 1);
        assert!(!state.active_reservations.contains_key(&r3.id));

        // Cross-window refund when the new window starts at 0 also never underflows.
        let mut s_zero = LocalState::empty(dec17);
        let rz = s_zero
            .reserve(std::slice::from_ref(&cand), dec17, max_timeout)
            .0
            .reserved
            .unwrap()
            .1;
        let entry_z = s_zero.buckets.get_mut("b").unwrap();
        entry_z.monthly_window_start = Some(utc(2027, 1, 1, 0, 0, 0));
        entry_z.monthly_count = 0;
        assert!(s_zero.settle(
            &rz.id,
            &ReservationSettlement::Release { cooldown: None },
            jan02
        ));
        assert_eq!(s_zero.buckets["b"].monthly_count, 0);
    }

    #[test]
    fn reset_clears_cooldowns_and_optionally_reservations_scoped_by_bucket() {
        let now = utc(2026, 12, 17, 12, 0, 0);
        let mut state = LocalState::empty(now);
        let ca = BucketCandidate::new(bucket("a"), QuotaLimits::default()).with_pid(None);
        let cb = BucketCandidate::new(bucket("b"), QuotaLimits::default()).with_pid(None);
        let ra = state
            .reserve(&[ca], now, Duration::from_secs(60))
            .0
            .reserved
            .unwrap()
            .1;
        let rb = state
            .reserve(&[cb], now, Duration::from_secs(60))
            .0
            .reserved
            .unwrap()
            .1;

        for name in ["a", "b"] {
            let e = state.buckets.get_mut(name).unwrap();
            e.cooldown_until = Some(now + TimeDelta::minutes(10));
            e.cooldown_kind = Some(CooldownKind::RateLimit);
            e.cooldown_reason = Some(CooldownReason::RateLimited);
        }

        // Scoped reset of `a` without clearing reservations.
        let s1 = state.reset(
            &ResetOptions {
                bucket: Some(bucket("a")),
                clear_reservations: false,
            },
            now,
        );
        assert_eq!(s1.cleared_cooldowns, BTreeSet::from([bucket("a")]));
        assert!(s1.cleared_reservations.is_empty());
        assert!(state.buckets["a"].cooldown_until.is_none());
        assert!(state.buckets["b"].cooldown_until.is_some());
        assert!(state.active_reservations.contains_key(&ra.id));
        assert!(state.active_reservations.contains_key(&rb.id));

        // Scoped reset of `a` WITH clearing reservations removes only `ra`, keeps debit.
        let s2 = state.reset(
            &ResetOptions {
                bucket: Some(bucket("a")),
                clear_reservations: true,
            },
            now,
        );
        assert!(s2.cleared_cooldowns.is_empty());
        assert_eq!(s2.cleared_reservations.len(), 1);
        assert_eq!(s2.cleared_reservations[0].id, ra.id);
        assert!(!state.active_reservations.contains_key(&ra.id));
        assert!(state.active_reservations.contains_key(&rb.id));
        assert_eq!(state.buckets["a"].dispatch_timestamps.len(), 1);

        // Global reset clears remaining `b` cooldown and reservation.
        let s3 = state.reset(
            &ResetOptions {
                bucket: None,
                clear_reservations: true,
            },
            now,
        );
        assert_eq!(s3.cleared_cooldowns, BTreeSet::from([bucket("b")]));
        assert_eq!(s3.cleared_reservations.len(), 1);
        assert!(state.active_reservations.is_empty());
    }

    #[tokio::test]
    async fn file_store_load_is_readonly_and_does_not_create_missing_files() {
        let dir = tempdir().unwrap();
        let nested = dir.path().join("secondchair").join("local-state.json");
        let clock = Arc::new(FixedClock::new(utc(2026, 12, 17, 12, 0, 0)));
        let store = FileLocalStore::with_clock(&nested, clock);

        let loaded = store.load().await.unwrap();
        assert!(loaded.buckets.is_empty());
        assert!(loaded.active_reservations.is_empty());
        assert!(!nested.exists());
        assert!(!store.lock_path().exists());
        assert!(!nested.parent().unwrap().exists());
    }

    #[tokio::test]
    async fn file_store_never_overwrites_corrupt_json_and_redacts_secrets() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("local-state.json");
        let sentinel = "sk-corrupt-file-secret-12345";
        let corrupt = format!("{{\"schema_version\": 1, \"garbage\": \"{sentinel}").into_bytes();
        fs::write(&state_path, &corrupt).unwrap();

        let clock = Arc::new(FixedClock::new(utc(2026, 12, 17, 12, 0, 0)));
        let store = FileLocalStore::with_clock(&state_path, clock);

        let err_load = store.load().await.unwrap_err();
        assert_error_chain_redacts(&err_load, sentinel, "load");

        let cand = BucketCandidate::new(bucket("b"), QuotaLimits::default());
        let err_reserve = store
            .reserve(vec![cand], Duration::from_secs(60))
            .await
            .unwrap_err();
        assert_error_chain_redacts(&err_reserve, sentinel, "reserve");

        let err_settle = store
            .settle(
                "res-1".to_owned(),
                ReservationSettlement::Keep { succeeded: true },
            )
            .await
            .unwrap_err();
        assert_error_chain_redacts(&err_settle, sentinel, "settle");

        let err_reset = store
            .reset(ResetOptions {
                bucket: None,
                clear_reservations: true,
            })
            .await
            .unwrap_err();
        assert_error_chain_redacts(&err_reset, sentinel, "reset");

        // Corrupt file must remain byte-for-byte identical.
        assert_eq!(fs::read(&state_path).unwrap(), corrupt);

        // Semantically corrupt state (nonzero monthly_count without window_start)
        // is also rejected and never silently overwritten.
        let semantic_path = dir.path().join("semantic-corrupt.json");
        let semantic_corrupt = br#"{"schema_version":1,"updated_at":"2026-12-17T00:00:00Z","buckets":{"b":{"monthly_count":3}},"active_reservations":{}}"#;
        fs::write(&semantic_path, semantic_corrupt).unwrap();
        let semantic_store = FileLocalStore::with_clock(
            &semantic_path,
            Arc::new(FixedClock::new(utc(2026, 12, 17, 12, 0, 0))),
        );
        let capped = BucketCandidate::new(
            bucket("b"),
            QuotaLimits {
                monthly_cap: Some(nz(10)),
                ..QuotaLimits::default()
            },
        );
        assert!(matches!(
            semantic_store
                .reserve(vec![capped], Duration::from_secs(60))
                .await
                .unwrap_err(),
            StateError::Serialize { .. }
        ));
        assert_eq!(fs::read(&semantic_path).unwrap(), semantic_corrupt);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_store_sets_0700_parent_and_0600_state_and_lock_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let parent = dir.path().join("secondchair");
        let state_path = parent.join("local-state.json");
        let clock = Arc::new(FixedClock::new(utc(2026, 12, 17, 12, 0, 0)));
        let store = FileLocalStore::with_clock(&state_path, clock);

        let cand = BucketCandidate::new(bucket("b"), QuotaLimits::default());
        let outcome = store
            .reserve(vec![cand], Duration::from_secs(60))
            .await
            .unwrap();
        assert!(outcome.reserved.is_some());

        let parent_mode = fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
        let state_mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
        let lock_mode = fs::metadata(store.lock_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(parent_mode, 0o700, "parent mode was {parent_mode:o}");
        assert_eq!(state_mode, 0o600, "state mode was {state_mode:o}");
        assert_eq!(lock_mode, 0o600, "lock mode was {lock_mode:o}");

        // Pre-existing overly broad lock file permissions are tightened back to 0600.
        fs::set_permissions(store.lock_path(), fs::Permissions::from_mode(0o644)).unwrap();
        let (_, res) = outcome.reserved.unwrap();
        assert!(
            store
                .settle(res.id, ReservationSettlement::Keep { succeeded: true })
                .await
                .unwrap()
        );
        let tightened_mode = fs::metadata(store.lock_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(tightened_mode, 0o600, "lock mode was {tightened_mode:o}");

        // Pre-existing 0755 application-owned `secondchair/` directory is tightened to 0700.
        let app_dir = dir.path().join("preexisting").join("secondchair");
        fs::create_dir_all(&app_dir).unwrap();
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let app_store = FileLocalStore::with_clock(
            app_dir.join("local-state.json"),
            Arc::new(FixedClock::new(utc(2026, 12, 17, 12, 0, 0))),
        );
        assert!(
            app_store
                .reserve(
                    vec![BucketCandidate::new(bucket("b"), QuotaLimits::default())],
                    Duration::from_secs(60),
                )
                .await
                .unwrap()
                .reserved
                .is_some()
        );
        let app_mode = fs::metadata(&app_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(app_mode, 0o700, "app dir mode was {app_mode:o}");

        // Pre-existing 0755 shared/custom directory (not named `secondchair`) is NOT altered.
        let shared_dir = dir.path().join("shared-custom");
        fs::create_dir(&shared_dir).unwrap();
        fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let shared_store = FileLocalStore::with_clock(
            shared_dir.join("local-state.json"),
            Arc::new(FixedClock::new(utc(2026, 12, 17, 12, 0, 0))),
        );
        assert!(
            shared_store
                .reserve(
                    vec![BucketCandidate::new(bucket("b"), QuotaLimits::default())],
                    Duration::from_secs(60),
                )
                .await
                .unwrap()
                .reserved
                .is_some()
        );
        let shared_mode = fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(shared_mode, 0o755, "shared dir mode was {shared_mode:o}");

        // A symlink named `secondchair` pointing to a 0755 directory is never chmodded through.
        let symlink_parent = dir.path().join("link-wrap").join("secondchair");
        fs::create_dir(symlink_parent.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&shared_dir, &symlink_parent).unwrap();
        let link_store = FileLocalStore::with_clock(
            symlink_parent.join("other-state.json"),
            Arc::new(FixedClock::new(utc(2026, 12, 17, 12, 0, 0))),
        );
        assert!(
            link_store
                .reserve(
                    vec![BucketCandidate::new(bucket("b"), QuotaLimits::default())],
                    Duration::from_secs(60),
                )
                .await
                .unwrap()
                .reserved
                .is_some()
        );
        let shared_after_link = fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(shared_after_link, 0o755);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_store_refuses_symlinks_for_state_and_lock_files() {
        use std::os::unix::fs::symlink;

        let outside = tempdir().unwrap();
        let target = outside.path().join("victim.json");
        let sentinel = "sk-victim-target-secret-999";
        let victim_bytes = format!("original {sentinel}").into_bytes();
        fs::write(&target, &victim_bytes).unwrap();

        let dir = tempdir().unwrap();
        let clock = Arc::new(FixedClock::new(utc(2026, 12, 17, 12, 0, 0)));

        // Symlinked state file (pointing to existing file).
        let state_link = dir.path().join("state-link.json");
        symlink(&target, &state_link).unwrap();
        let store = FileLocalStore::with_clock(&state_link, clock.clone());
        let err = store.load().await.unwrap_err();
        assert!(matches!(err, StateError::SymlinkRefused { .. }));
        assert_error_chain_redacts(&err, sentinel, "state symlink load");
        let err = store
            .reserve(
                vec![BucketCandidate::new(bucket("b"), QuotaLimits::default())],
                Duration::from_secs(60),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StateError::SymlinkRefused { .. }));
        assert!(matches!(
            store
                .settle(
                    "res-1".to_owned(),
                    ReservationSettlement::Keep { succeeded: true },
                )
                .await
                .unwrap_err(),
            StateError::SymlinkRefused { .. }
        ));
        assert!(matches!(
            store.reset(ResetOptions::default()).await.unwrap_err(),
            StateError::SymlinkRefused { .. }
        ));
        assert_eq!(fs::read(&target).unwrap(), victim_bytes);
        assert!(!store.lock_path().exists());

        // Dangling symlinked state file.
        let dangling_state = dir.path().join("dangling.json");
        let dangling_target = outside.path().join("never-created.json");
        symlink(&dangling_target, &dangling_state).unwrap();
        let store_dangling = FileLocalStore::with_clock(&dangling_state, clock.clone());
        assert!(matches!(
            store_dangling.load().await.unwrap_err(),
            StateError::SymlinkRefused { .. }
        ));
        assert!(matches!(
            store_dangling
                .reserve(
                    vec![BucketCandidate::new(bucket("b"), QuotaLimits::default())],
                    Duration::from_secs(60),
                )
                .await
                .unwrap_err(),
            StateError::SymlinkRefused { .. }
        ));
        assert!(!dangling_target.exists());

        // Symlinked lock file (both existing and dangling).
        let state_ok = dir.path().join("real-state.json");
        let lock_link = lock_path_for(&state_ok);
        symlink(&target, &lock_link).unwrap();
        let store_lock = FileLocalStore::with_clock(&state_ok, clock.clone());
        assert!(matches!(
            store_lock
                .reserve(
                    vec![BucketCandidate::new(bucket("b"), QuotaLimits::default())],
                    Duration::from_secs(60),
                )
                .await
                .unwrap_err(),
            StateError::SymlinkRefused { .. }
        ));
        assert_eq!(fs::read(&target).unwrap(), victim_bytes);
        assert!(!state_ok.exists());

        let state_ok2 = dir.path().join("real-state-2.json");
        let dangling_lock = lock_path_for(&state_ok2);
        let dangling_lock_target = outside.path().join("never-created.lock");
        symlink(&dangling_lock_target, &dangling_lock).unwrap();
        let store_lock2 = FileLocalStore::with_clock(&state_ok2, clock);
        assert!(matches!(
            store_lock2
                .reserve(
                    vec![BucketCandidate::new(bucket("b"), QuotaLimits::default())],
                    Duration::from_secs(60),
                )
                .await
                .unwrap_err(),
            StateError::SymlinkRefused { .. }
        ));
        assert!(!dangling_lock_target.exists());
    }

    #[test]
    fn shorter_timeout_caller_does_not_sweep_longer_reservation_and_alternating_reset_day_cannot_bypass_cap()
     {
        let t0 = utc(2026, 12, 20, 12, 0, 0);
        let mut state = LocalState::empty(t0);
        let long_cand = BucketCandidate::new(
            bucket("shared"),
            QuotaLimits {
                monthly_cap: Some(nz(1)),
                reset_day: ResetDay::new(1).unwrap(),
                ..QuotaLimits::default()
            },
        )
        .with_pid(None)
        .with_timeout(Duration::from_secs(900));

        let (out1, _) = state.reserve(
            std::slice::from_ref(&long_cand),
            t0,
            Duration::from_secs(900),
        );
        let r_long = out1.reserved.unwrap().1;
        assert_eq!(r_long.expires_at, Some(t0 + TimeDelta::seconds(1800)));

        // Alternating reset_day (1 vs 15) on a shared bucket cannot reset monthly_count.
        let alt_cand = BucketCandidate::new(
            bucket("shared"),
            QuotaLimits {
                monthly_cap: Some(nz(1)),
                reset_day: ResetDay::new(15).unwrap(),
                ..QuotaLimits::default()
            },
        )
        .with_pid(None)
        .with_timeout(Duration::from_secs(60));
        for step in 0..4 {
            let candidate = if step % 2 == 0 { &alt_cand } else { &long_cand };
            let (out, _) = state.reserve(
                std::slice::from_ref(candidate),
                t0 + TimeDelta::seconds(121 + step),
                Duration::from_secs(60),
            );
            assert!(out.reserved.is_none(), "step {step} bypassed monthly cap");
            assert!(
                out.swept_orphans.is_empty(),
                "60s caller swept live 900s reservation at step {step}"
            );
        }

        // The 900s reservation is still active and can still be refunded at t0 + 1800s.
        assert!(state.settle(
            &r_long.id,
            &ReservationSettlement::Release { cooldown: None },
            t0 + TimeDelta::seconds(1800),
        ));
        assert_eq!(state.buckets["shared"].monthly_count, 0);
        assert!(state.buckets["shared"].dispatch_timestamps.is_empty());

        // A 60s reservation created now IS swept at +121s even by a 900s caller.
        let (out_short, _) = state.reserve(
            &[alt_cand],
            t0 + TimeDelta::seconds(1800),
            Duration::from_secs(60),
        );
        let r_short = out_short.reserved.unwrap().1;
        let swept = state.sweep_orphan_reservations(
            t0 + TimeDelta::seconds(1800 + 121),
            Duration::from_secs(900),
        );
        assert_eq!(swept.len(), 1);
        assert_eq!(swept[0].id, r_short.id);
    }

    #[cfg(unix)]
    #[test]
    fn pid_liveness_guards_zero_overflow_and_current_process() {
        assert!(!is_pid_confirmed_dead(0));
        assert!(!is_pid_confirmed_dead(u32::MAX));
        assert!(!is_pid_confirmed_dead(std::process::id()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_flag_prevents_state_mutation_after_lock_contention() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("local-state.json");
        let lock_path = lock_path_for(&state_path);
        let now = utc(2026, 12, 17, 12, 0, 0);

        // Hold an exclusive lock on the sidecar lock file before calling `reserve`.
        let holder = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        holder.lock().unwrap();

        let cancelled = Arc::new(AtomicBool::new(false));
        let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)))
            .with_cancel_flag(Arc::clone(&cancelled));
        let candidate =
            BucketCandidate::new(BucketId::try_from("b1").unwrap(), QuotaLimits::default());
        let reserve_task = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .reserve(vec![candidate], Duration::from_secs(60))
                    .await
            }
        });

        // Give the blocking thread a moment to enter `flock`, flip cancel, then release.
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancelled.store(true, Ordering::Release);
        holder.unlock().unwrap();

        let err = reserve_task.await.unwrap().unwrap_err();
        assert!(matches!(err, StateError::BlockingTask { .. }));
        assert!(
            !state_path.exists(),
            "cancelled reserve must not write state file after unlock"
        );

        // Pre-populate a state with an active cooldown, hold lock, cancel `reset`, then unlock.
        let mut initial = LocalState::empty(now);
        initial.buckets.insert(
            BucketId::try_from("b1").unwrap(),
            LocalBucketState {
                cooldown_until: Some(now + TimeDelta::minutes(30)),
                cooldown_kind: Some(CooldownKind::RateLimit),
                cooldown_reason: Some(CooldownReason::RateLimited),
                ..Default::default()
            },
        );
        fs::write(&state_path, initial.to_json_bytes().unwrap()).unwrap();

        holder.lock().unwrap();
        cancelled.store(false, Ordering::Release);
        let reset_task = tokio::spawn({
            let store = store.clone();
            async move { store.reset(ResetOptions::default()).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancelled.store(true, Ordering::Release);
        holder.unlock().unwrap();

        let err = reset_task.await.unwrap().unwrap_err();
        assert!(matches!(err, StateError::BlockingTask { .. }));
        let after = LocalState::from_json_bytes(&fs::read(&state_path).unwrap()).unwrap();
        assert!(
            after.buckets["b1"].cooldown_until.is_some(),
            "cancelled reset must not clear cooldown after unlock"
        );
    }

    #[tokio::test]
    async fn existing_directory_state_path_fails_without_creating_lock_file() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("as-dir");
        fs::create_dir(&state_dir).unwrap();
        let store = FileLocalStore::new(&state_dir);
        let err = store.reset(ResetOptions::default()).await.unwrap_err();
        assert!(matches!(err, StateError::Io { .. }));
        assert!(!store.lock_path().exists());
    }
}
