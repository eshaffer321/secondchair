//! Deterministic 4-step compaction for [`PrState`] within GitHub Actions'
//! `48 KB` single-variable limit.
//!
//! See `docs/design/03-state-concurrency-and-security.md` §4.
//!
//! **Invariants:**
//! - Compaction **never** deletes any entry in `pending_dispatches`, nor any
//!   `attempt_ledger` entry referenced by an active `pending_dispatches` entry.
//! - Compaction is **strongly exception-safe**: if step 4 returns
//!   [`StateError::BudgetExceeded`], the caller's [`PrState`] is left untouched.
//! - All tie-breakers are deterministic (no hash-map iteration order).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;

use crate::error::StateError;
use crate::pr::state::{AttemptLedgerEntry, PrState, ledger_key};
use crate::quota::{
    ONE_HOUR, QuotaLimits, SEVEN_DAYS, is_in_rolling_window, prune_rolling_timestamps,
    sync_monthly_window, truncate_seconds,
};
use crate::types::{CommitSha, PrNumber, ProviderName};

/// Default soft state budget (`44_000` bytes), safely below GitHub's `48 KB` limit.
pub const DEFAULT_MAX_BYTES: usize = 44_000;

/// Minimum allowed `state.max_bytes` configuration value (`8_192` bytes).
pub const MIN_MAX_BYTES: usize = 8_192;

/// Maximum allowed `state.max_bytes` configuration value (`48_000` bytes).
pub const MAX_MAX_BYTES: usize = 48_000;

/// Default headroom reserved when persisting a new `Submitting` receipt so
/// subsequent settlement writes cannot overflow `max_bytes`.
pub const DEFAULT_RESERVE_HEADROOM_BYTES: usize = 2_048;

/// Early budget-warning threshold in integer basis points (`80.00%` of
/// `submitting_limit_bytes`).
pub const BUDGET_WARN_BPS: u32 = 8_000;

/// Critical budget-warning threshold in integer basis points (`95.00%` of
/// `submitting_limit_bytes`).
pub const BUDGET_CRITICAL_BPS: u32 = 9_500;

/// Default retention horizon for unreferenced `attempt_ledger` entries.
pub const DEFAULT_LEDGER_TTL_DAYS: u32 = 30;

/// Default upper bound on `attempt_ledger` entries.
pub const DEFAULT_MAX_LEDGER_ENTRIES: usize = 200;

/// Retention window for non-zero `monthly_count` on orphan providers absent
/// from configuration.
const ORPHAN_MONTHLY_RETENTION_DAYS: i64 = 31;

/// Configuration governing [`compact_pr_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionConfig {
    pub max_bytes: usize,
    pub reserve_headroom_bytes: usize,
    pub ledger_ttl_days: u32,
    pub max_ledger_entries: usize,
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            reserve_headroom_bytes: DEFAULT_RESERVE_HEADROOM_BYTES,
            ledger_ttl_days: DEFAULT_LEDGER_TTL_DAYS,
            max_ledger_entries: DEFAULT_MAX_LEDGER_ENTRIES,
        }
    }
}

impl CompactionConfig {
    /// Returns the effective byte limit for `mode`.
    #[must_use]
    pub const fn effective_limit(&self, mode: CompactionMode) -> usize {
        match mode {
            CompactionMode::Standard => self.max_bytes,
            CompactionMode::ReserveSubmitting => {
                self.max_bytes.saturating_sub(self.reserve_headroom_bytes)
            }
        }
    }
}

/// Budget selection mode for [`compact_pr_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactionMode {
    /// Normal save (`Pending`, settlement, adoption, eviction, reset): `limit = max_bytes`.
    Standard,
    /// Saving a new `Submitting` receipt: `limit = max_bytes - reserve_headroom_bytes`.
    ReserveSubmitting,
}

/// Counts of entries pruned or trimmed by [`compact_pr_state`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CompactionReport {
    pub pruned_timestamps_7d: usize,
    pub cleared_cooldowns: usize,
    pub cleared_exhausted: usize,
    pub cleared_author_cooldowns: usize,
    pub pruned_cleared_watermarks: usize,
    pub rolled_monthly_windows: usize,
    pub dropped_orphan_providers: usize,
    pub trimmed_timestamps_over_1h: usize,
    pub dropped_ledger_ttl: usize,
    pub dropped_ledger_cap: usize,
    pub dropped_ledger_budget: usize,
    pub serialized_bytes: usize,
}

/// Runs the deterministic 4-step compaction ladder on `state` at `now`.
///
/// 1. **Routine prune (always):** removes `dispatch_timestamps <= now - 7d`,
///    clears expired `cooldown_until` / `exhausted_until` / `author_cooldowns`,
///    prunes `cleared_before_attempt` entries absent from `attempt_ledger`,
///    advances elapsed `monthly_window_start` for configured providers with
///    `monthly_cap.is_some()`, and drops idle orphan providers.
/// 2. **Trim `> 1h` timestamps (only if `compact_len > limit`):** trims oldest
///    `> 1h` timestamps first from providers with `rolling_7d_cap == None`,
///    then trims only redundant `> 1h` timestamps from capped providers while
///    preserving at least the `rolling_7d_cap` newest within 7 days plus all
///    timestamps inside the rolling 1-hour window.
/// 3. **Ledger TTL & size cap:** drops unreferenced `attempt_ledger` entries
///    older than `now - ledger_ttl_days`, then drops oldest unreferenced
///    entries while `attempt_ledger.len() > max_ledger_entries` or
///    `compact_len > limit`, dropping older SHAs for a PR before its newest
///    completed entry to preserve derived stickiness. Also removes any newly
///    stale `cleared_before_attempt` watermarks for dropped ledger entries.
/// 4. **Hard fail:** returns [`StateError::BudgetExceeded`] (with `max_bytes`
///    equal to the effective `limit`) without mutating `state` if still over
///    budget.
pub fn compact_pr_state(
    state: &mut PrState,
    configured_providers: &BTreeMap<ProviderName, QuotaLimits>,
    config: &CompactionConfig,
    mode: CompactionMode,
    now: DateTime<Utc>,
) -> Result<CompactionReport, StateError> {
    compact_pr_state_preserving(
        state,
        configured_providers,
        config,
        mode,
        now,
        &BTreeSet::new(),
    )
}

/// Variant of [`compact_pr_state`] that additionally protects `protected_keys`
/// (for example, `attempt_ledger` entries whose `cleared_before_attempt`
/// watermarks were just established by `reset --clear-pending`) from TTL,
/// `max_ledger_entries`, and byte-budget eviction.
///
/// If preserving those entries pushes compact JSON above `limit`, returns
/// [`StateError::BudgetExceeded`] without mutating `state`.
pub(crate) fn compact_pr_state_preserving(
    state: &mut PrState,
    configured_providers: &BTreeMap<ProviderName, QuotaLimits>,
    config: &CompactionConfig,
    mode: CompactionMode,
    now: DateTime<Utc>,
    protected_keys: &BTreeSet<(PrNumber, CommitSha)>,
) -> Result<CompactionReport, StateError> {
    let now_sec = truncate_seconds(now);
    let limit = config.effective_limit(mode);
    let mut candidate = state.clone();
    let mut report = CompactionReport::default();

    // Step 1: Routine prune (always).
    step1_routine_prune(&mut candidate, configured_providers, now_sec, &mut report);

    // Step 2: Trim unenforced > 1h timestamps first (only if compact_len > limit).
    let initial_bytes = encoded_len(&candidate)?;
    if initial_bytes > limit {
        step2_trim_timestamps_over_1h(
            &mut candidate,
            configured_providers,
            now_sec,
            limit,
            initial_bytes,
            &mut report,
        );
        // Re-check orphan providers in case trimming removed their last timestamp,
        // keeping compaction strictly idempotent and reclaiming space before step 3.
        if report.trimmed_timestamps_over_1h > 0 {
            drop_idle_orphan_providers(&mut candidate, configured_providers, now_sec, &mut report);
        }
    }

    // Step 3: Ledger TTL & size cap (and byte budget if still > limit).
    step3_prune_ledger(
        &mut candidate,
        configured_providers,
        config,
        now_sec,
        limit,
        protected_keys,
        &mut report,
    )?;

    // Step 4: Hard fail if still > limit.
    let current_bytes = encoded_len(&candidate)?;
    if current_bytes > limit {
        return Err(StateError::BudgetExceeded {
            bytes: current_bytes,
            max_bytes: limit,
        });
    }

    report.serialized_bytes = current_bytes;
    *state = candidate;
    Ok(report)
}

fn step1_routine_prune(
    state: &mut PrState,
    configured_providers: &BTreeMap<ProviderName, QuotaLimits>,
    now_sec: DateTime<Utc>,
    report: &mut CompactionReport,
) {
    let ledger_keys: BTreeSet<String> = state
        .attempt_ledger
        .iter()
        .map(|entry| ledger_key(entry.pr_number, &entry.sha))
        .collect();

    for (name, provider) in &mut state.providers {
        report.pruned_timestamps_7d +=
            prune_rolling_timestamps(&mut provider.dispatch_timestamps, now_sec, SEVEN_DAYS);

        if provider
            .cooldown_until
            .is_some_and(|until| truncate_seconds(until) <= now_sec)
        {
            provider.cooldown_until = None;
            provider.cooldown_kind = None;
            provider.cooldown_reason = None;
            report.cleared_cooldowns += 1;
        }

        if provider
            .exhausted_until
            .is_some_and(|until| truncate_seconds(until) <= now_sec)
        {
            provider.exhausted_until = None;
            provider.exhausted_reason = None;
            report.cleared_exhausted += 1;
        }

        let authors_before = provider.author_cooldowns.len();
        provider
            .author_cooldowns
            .retain(|_, ac| truncate_seconds(ac.cooldown_until) > now_sec);
        report.cleared_author_cooldowns += authors_before - provider.author_cooldowns.len();

        let watermarks_before = provider.cleared_before_attempt.len();
        provider
            .cleared_before_attempt
            .retain(|key, _| ledger_keys.contains(key));
        report.pruned_cleared_watermarks +=
            watermarks_before - provider.cleared_before_attempt.len();

        if let Some(limits) = configured_providers.get(name) {
            if limits.monthly_cap.is_some() {
                if provider.monthly_window_start.is_some() {
                    let prev_start = provider.monthly_window_start;
                    sync_monthly_window(
                        &mut provider.monthly_window_start,
                        &mut provider.monthly_count,
                        now_sec,
                        limits.monthly_cap,
                        limits.reset_day,
                    );
                    if provider.monthly_window_start != prev_start {
                        report.rolled_monthly_windows += 1;
                    }
                }
            } else if provider.monthly_window_start.is_some() || provider.monthly_count > 0 {
                // PR provider state is keyed 1-to-1 by ProviderName (never shared);
                // clear stale monthly accounting when monthly_cap is removed (03 §4).
                provider.monthly_window_start = None;
                provider.monthly_count = 0;
                report.rolled_monthly_windows += 1;
            }
        }
    }

    drop_idle_orphan_providers(state, configured_providers, now_sec, report);
}

fn drop_idle_orphan_providers(
    state: &mut PrState,
    configured_providers: &BTreeMap<ProviderName, QuotaLimits>,
    now_sec: DateTime<Utc>,
    report: &mut CompactionReport,
) {
    let pending_providers: BTreeSet<ProviderName> = state
        .pending_dispatches
        .values()
        .map(|receipt| receipt.provider.clone())
        .collect();
    let monthly_cutoff = now_sec.checked_sub_signed(TimeDelta::days(ORPHAN_MONTHLY_RETENTION_DAYS));

    let providers_before = state.providers.len();
    state.providers.retain(|name, provider| {
        if configured_providers.contains_key(name) {
            return true;
        }
        let has_active_breaker = provider.cooldown_until.is_some()
            || provider.exhausted_until.is_some()
            || !provider.author_cooldowns.is_empty();
        let has_pending = pending_providers.contains(name);
        let has_timestamps = !provider.dispatch_timestamps.is_empty();
        let has_watermarks = !provider.cleared_before_attempt.is_empty();
        let has_unexpired_monthly = provider.monthly_count > 0
            && match (provider.monthly_window_start, monthly_cutoff) {
                (Some(ws), Some(cutoff)) => truncate_seconds(ws) > cutoff,
                (Some(_), None) => true,
                (None, _) => false,
            };
        has_active_breaker
            || has_pending
            || has_timestamps
            || has_watermarks
            || has_unexpired_monthly
    });
    report.dropped_orphan_providers += providers_before - state.providers.len();
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TrimmableTimestamp {
    ts: DateTime<Utc>,
    provider: ProviderName,
    index: usize,
    json_len: usize,
}

fn step2_trim_timestamps_over_1h(
    state: &mut PrState,
    configured_providers: &BTreeMap<ProviderName, QuotaLimits>,
    now_sec: DateTime<Utc>,
    limit: usize,
    mut current_bytes: usize,
    report: &mut CompactionReport,
) {
    let mut uncapped: Vec<TrimmableTimestamp> = Vec::new();
    let mut capped_excess: Vec<TrimmableTimestamp> = Vec::new();
    let mut remaining_counts: BTreeMap<ProviderName, usize> = BTreeMap::new();

    for (name, provider) in &state.providers {
        remaining_counts.insert(name.clone(), provider.dispatch_timestamps.len());
        let rolling_7d_cap = configured_providers
            .get(name)
            .and_then(|limits| limits.rolling_7d_cap);

        let mut protected: BTreeSet<usize> = BTreeSet::new();
        for (idx, &ts) in provider.dispatch_timestamps.iter().enumerate() {
            if is_in_rolling_window(ts, now_sec, ONE_HOUR) {
                protected.insert(idx);
            }
        }
        if let Some(cap) = rolling_7d_cap {
            // Protect one matching timestamp for each active unsettled (refundable)
            // pending receipt so a later refund cannot undercount consumed quota,
            // then preserve the `cap` newest *non-pending* (irrevocably consumed)
            // timestamps within 7 days.
            let mut pending_indices: BTreeSet<usize> = BTreeSet::new();
            for receipt in state.pending_dispatches.values() {
                if &receipt.provider == name && !receipt.reservation_settled {
                    let target = truncate_seconds(receipt.dispatched_at);
                    if let Some(idx) = provider
                        .dispatch_timestamps
                        .iter()
                        .enumerate()
                        .rev()
                        .find_map(|(idx, &ts)| {
                            (!pending_indices.contains(&idx) && truncate_seconds(ts) == target)
                                .then_some(idx)
                        })
                    {
                        pending_indices.insert(idx);
                        protected.insert(idx);
                    }
                }
            }
            let keep = usize::try_from(cap.get()).unwrap_or(usize::MAX);
            let mut consumed_by_newest: Vec<(DateTime<Utc>, usize)> = provider
                .dispatch_timestamps
                .iter()
                .enumerate()
                .filter(|(idx, _)| !pending_indices.contains(idx))
                .map(|(idx, &ts)| (truncate_seconds(ts), idx))
                .collect();
            consumed_by_newest.sort_by(|a, b| b.cmp(a));
            for (_, idx) in consumed_by_newest.into_iter().take(keep) {
                protected.insert(idx);
            }
        }

        let target = if rolling_7d_cap.is_none() {
            &mut uncapped
        } else {
            &mut capped_excess
        };

        for (idx, &ts) in provider.dispatch_timestamps.iter().enumerate() {
            if !protected.contains(&idx) {
                target.push(TrimmableTimestamp {
                    ts: truncate_seconds(ts),
                    provider: name.clone(),
                    index: idx,
                    json_len: json_encoded_len(&ts),
                });
            }
        }
    }

    uncapped.sort();
    capped_excess.sort();

    let mut to_remove: BTreeMap<ProviderName, BTreeSet<usize>> = BTreeMap::new();
    for item in uncapped.into_iter().chain(capped_excess) {
        if current_bytes <= limit {
            break;
        }
        if let Some(rem) = remaining_counts.get_mut(&item.provider) {
            let delta = item.json_len + usize::from(*rem > 1);
            *rem -= 1;
            current_bytes = current_bytes.saturating_sub(delta);
            to_remove
                .entry(item.provider)
                .or_default()
                .insert(item.index);
            report.trimmed_timestamps_over_1h += 1;
        }
    }

    for (name, indices) in to_remove {
        if let Some(provider) = state.providers.get_mut(&name) {
            let mut idx = 0usize;
            provider.dispatch_timestamps.retain(|_| {
                let keep = !indices.contains(&idx);
                idx += 1;
                keep
            });
        }
    }
}

fn step3_prune_ledger(
    state: &mut PrState,
    configured_providers: &BTreeMap<ProviderName, QuotaLimits>,
    config: &CompactionConfig,
    now_sec: DateTime<Utc>,
    limit: usize,
    protected_keys: &BTreeSet<(PrNumber, CommitSha)>,
    report: &mut CompactionReport,
) -> Result<(), StateError> {
    let mut referenced_for_ttl: BTreeSet<(PrNumber, CommitSha)> = state
        .pending_dispatches
        .values()
        .map(|receipt| (receipt.pr_number, receipt.sha.clone()))
        .collect();
    referenced_for_ttl.extend(protected_keys.iter().cloned());

    // 3a: TTL expiry (never dropping entries referenced by active pending_dispatches
    // or explicitly protected reset keys).
    let ttl_days = i64::from(config.ledger_ttl_days);
    if let Some(cutoff) = now_sec.checked_sub_signed(TimeDelta::days(ttl_days)) {
        let mut dropped_keys: Vec<String> = Vec::new();
        state.attempt_ledger.retain(|entry| {
            let is_ref = referenced_for_ttl.contains(&(entry.pr_number, entry.sha.clone()));
            let keep = is_ref || truncate_seconds(entry.updated_at) >= cutoff;
            if !keep {
                dropped_keys.push(ledger_key(entry.pr_number, &entry.sha));
            }
            keep
        });
        report.dropped_ledger_ttl += dropped_keys.len();
        let watermarks_before = report.pruned_cleared_watermarks;
        prune_watermarks_for_keys(state, &dropped_keys, report);
        // Re-check orphan providers immediately if TTL dropped a provider's final
        // watermark, preserving single-pass idempotence and freeing its bytes before 3b/4.
        if report.pruned_cleared_watermarks > watermarks_before {
            drop_idle_orphan_providers(state, configured_providers, now_sec, report);
        }
    }

    // 3b: Size cap & byte budget. Keep non-expired entries that back any provider's
    // `cleared_before_attempt` watermark protected across subsequent saves as well,
    // so tight `max_ledger_entries` or budget pressure cannot silently drop an active
    // recovery watermark (expiring cleanly only once TTL elapses in 3a).
    let watermark_keys: BTreeSet<String> = state
        .providers
        .values()
        .flat_map(|provider| provider.cleared_before_attempt.keys().cloned())
        .collect();
    let mut referenced = referenced_for_ttl;
    for entry in &state.attempt_ledger {
        if watermark_keys.contains(&ledger_key(entry.pr_number, &entry.sha)) {
            referenced.insert((entry.pr_number, entry.sha.clone()));
        }
    }

    // Evict oldest unreferenced entries globally
    // (`updated_at` ascending), breaking same-timestamp ties by dropping
    // non-newest-completed entries before a PR's newest completed entry so
    // older SHAs for a PR are dropped before its sticky completed entry (03 §4).
    let newest_completed = newest_completed_per_pr(&state.attempt_ledger);
    let candidates =
        sorted_ledger_eviction_candidates(&state.attempt_ledger, &referenced, &newest_completed);

    let mut drop_indices: BTreeSet<usize> = BTreeSet::new();
    let mut dropped_keys: Vec<String> = Vec::new();
    let mut remaining_ledger = state.attempt_ledger.len();

    let mut cursor = 0usize;
    while remaining_ledger > config.max_ledger_entries && cursor < candidates.len() {
        let (_, _, pr, ref sha, idx) = candidates[cursor];
        drop_indices.insert(idx);
        dropped_keys.push(ledger_key(pr, sha));
        remaining_ledger -= 1;
        report.dropped_ledger_cap += 1;
        cursor += 1;
    }

    if !drop_indices.is_empty() {
        remove_ledger_indices(state, &drop_indices);
        prune_watermarks_for_keys(state, &dropped_keys, report);
        drop_indices.clear();
        dropped_keys.clear();
    }

    let mut current_bytes = encoded_len(state)?;
    if current_bytes > limit && cursor < candidates.len() {
        // Re-index remaining candidates so indices stay exact after cap removal.
        // Watermark-bearing ledger entries are already inserted into `referenced`
        // above before eviction candidates are built, so no candidate in
        // `remaining_candidates` carries a `cleared_before_attempt` watermark.
        let remaining_candidates = sorted_ledger_eviction_candidates(
            &state.attempt_ledger,
            &referenced,
            &newest_completed,
        );

        let mut remaining_entries = state.attempt_ledger.len();

        for (_, _, pr, sha, idx) in remaining_candidates {
            if current_bytes <= limit {
                break;
            }
            let entry_len = json_encoded_len(&state.attempt_ledger[idx]);
            let delta = entry_len + usize::from(remaining_entries > 1);
            let key = ledger_key(pr, &sha);
            remaining_entries -= 1;
            current_bytes = current_bytes.saturating_sub(delta);
            drop_indices.insert(idx);
            dropped_keys.push(key);
            report.dropped_ledger_budget += 1;
        }

        if !drop_indices.is_empty() {
            remove_ledger_indices(state, &drop_indices);
            prune_watermarks_for_keys(state, &dropped_keys, report);
        }
    }

    Ok(())
}

fn sorted_ledger_eviction_candidates(
    ledger: &[AttemptLedgerEntry],
    referenced: &BTreeSet<(PrNumber, CommitSha)>,
    newest_completed: &BTreeMap<PrNumber, CommitSha>,
) -> Vec<(DateTime<Utc>, bool, PrNumber, CommitSha, usize)> {
    let mut candidates: Vec<(DateTime<Utc>, bool, PrNumber, CommitSha, usize)> = ledger
        .iter()
        .enumerate()
        .filter(|(_, entry)| !referenced.contains(&(entry.pr_number, entry.sha.clone())))
        .map(|(idx, entry)| {
            let is_newest = newest_completed
                .get(&entry.pr_number)
                .is_some_and(|sha| sha == &entry.sha);
            (
                truncate_seconds(entry.updated_at),
                is_newest,
                entry.pr_number,
                entry.sha.clone(),
                idx,
            )
        })
        .collect();
    candidates.sort();
    candidates
}

fn newest_completed_per_pr(ledger: &[AttemptLedgerEntry]) -> BTreeMap<PrNumber, CommitSha> {
    let mut best: BTreeMap<PrNumber, (DateTime<Utc>, CommitSha)> = BTreeMap::new();
    for entry in ledger {
        if entry.completed_provider.is_none() {
            continue;
        }
        let candidate = (truncate_seconds(entry.updated_at), entry.sha.clone());
        match best.get(&entry.pr_number) {
            Some(existing) if *existing >= candidate => {}
            _ => {
                best.insert(entry.pr_number, candidate);
            }
        }
    }
    best.into_iter().map(|(pr, (_, sha))| (pr, sha)).collect()
}

fn remove_ledger_indices(state: &mut PrState, indices: &BTreeSet<usize>) {
    let mut idx = 0usize;
    state.attempt_ledger.retain(|_| {
        let keep = !indices.contains(&idx);
        idx += 1;
        keep
    });
}

fn prune_watermarks_for_keys(state: &mut PrState, keys: &[String], report: &mut CompactionReport) {
    if keys.is_empty() {
        return;
    }
    for provider in state.providers.values_mut() {
        for key in keys {
            if provider.cleared_before_attempt.remove(key).is_some() {
                report.pruned_cleared_watermarks += 1;
            }
        }
    }
}

/// Severity tier for remote `PrState` byte-budget warnings against
/// `submitting_limit_bytes = max_bytes.saturating_sub(reserve_headroom_bytes)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetWarningLevel {
    /// Below `80.00%` of `submitting_limit_bytes` (or state not yet created).
    None,
    /// At or above `80.00%` and below `95.00%` of `submitting_limit_bytes`.
    Warning,
    /// At or above `95.00%` of `submitting_limit_bytes` (including `> 100%`).
    Critical,
}

/// Highest step of the 4-step [`PrState`] compaction ladder triggered by a
/// read-only dry-run under [`CompactionMode::ReserveSubmitting`] (`03 §4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionTier {
    /// No compaction work needed; state already fits within `submitting_limit_bytes`.
    None,
    /// Step 1 (and routine TTL/cap maintenance): expired timestamps/breakers/watermarks,
    /// rolled monthly windows, idle orphan providers, or routine ledger TTL/cap expiry
    /// without byte-budget pressure.
    RoutinePrune,
    /// Step 2 (byte pressure): trims disposable `> 1h` timestamps to fit within
    /// `submitting_limit_bytes` while preserving non-expired ledger entries.
    TrimTimestamps,
    /// Step 3 (byte pressure): evicts unreferenced `attempt_ledger` entries to fit
    /// within `submitting_limit_bytes`.
    EvictLedger,
    /// Step 4 (hard fail): state exceeds `submitting_limit_bytes` even after full
    /// compaction and would return [`StateError::BudgetExceeded`] on next `Submitting`.
    BudgetExceeded,
}

impl CompactionTier {
    /// Returns the canonical snake_case label for this compaction tier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::RoutinePrune => "routine_prune",
            Self::TrimTimestamps => "trim_timestamps",
            Self::EvictLedger => "evict_ledger",
            Self::BudgetExceeded => "budget_exceeded",
        }
    }
}

/// Outcome of a read-only [`dry_run_compaction_tier`] evaluation on a cloned [`PrState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionDryRun {
    pub tier: CompactionTier,
    pub compacted_bytes: Option<usize>,
}

/// Computes `used_bytes / limit_bytes` in integer basis points (`10_000` = `100.00%`)
/// using exact `u128` arithmetic (no floating point, preserving `Eq`).
///
/// Returns `0` when `used_bytes == 0`, and `u32::MAX` when `used_bytes > 0`
/// and `limit_bytes == 0`.
#[must_use]
pub fn usage_basis_points(used_bytes: usize, limit_bytes: usize) -> u32 {
    if used_bytes == 0 {
        return 0;
    }
    if limit_bytes == 0 {
        return u32::MAX;
    }
    let bps = (used_bytes as u128).saturating_mul(10_000) / (limit_bytes as u128);
    u32::try_from(bps.min(u128::from(u32::MAX))).unwrap_or(u32::MAX)
}

/// Classifies remote state byte utilization against
/// `submitting_limit_bytes = max_bytes.saturating_sub(reserve_headroom_bytes)`.
#[must_use]
pub fn classify_budget_warning(
    state_exists: bool,
    state_bytes: usize,
    max_bytes: usize,
    reserve_headroom_bytes: usize,
) -> BudgetWarningLevel {
    if !state_exists || state_bytes == 0 {
        return BudgetWarningLevel::None;
    }
    let submitting_limit = max_bytes.saturating_sub(reserve_headroom_bytes);
    if submitting_limit == 0 {
        return BudgetWarningLevel::Critical;
    }
    let bps = usage_basis_points(state_bytes, submitting_limit);
    if bps >= BUDGET_CRITICAL_BPS {
        BudgetWarningLevel::Critical
    } else if bps >= BUDGET_WARN_BPS {
        BudgetWarningLevel::Warning
    } else {
        BudgetWarningLevel::None
    }
}

/// Shared budget-warning formatter used by `status --repo`, `dispatch`, and
/// `reconcile` (`>= 80%` and `>= 95%` of `max_bytes - reserve_headroom_bytes`).
///
/// Never embeds raw PR author logins or secrets.
#[must_use]
pub fn state_budget_warning(
    variable_name: &str,
    state_exists: bool,
    state_bytes: usize,
    max_bytes: usize,
    reserve_headroom_bytes: usize,
) -> Option<String> {
    let level =
        classify_budget_warning(state_exists, state_bytes, max_bytes, reserve_headroom_bytes);
    if level == BudgetWarningLevel::None {
        return None;
    }
    let submitting_limit = max_bytes.saturating_sub(reserve_headroom_bytes);
    if submitting_limit == 0 {
        return Some(format!(
            "remote state `{variable_name}` ({state_bytes} B) exceeds the 0-byte Submitting limit (max_bytes={max_bytes}, reserve={reserve_headroom_bytes} B) — approaching BudgetExceeded; consider lowering `state.ledger_ttl_days` or `state.max_ledger_entries`"
        ));
    }
    let bps = usage_basis_points(state_bytes, submitting_limit);
    let pct_whole = bps / 100;
    let pct_frac = bps % 100;
    match level {
        BudgetWarningLevel::None => None,
        BudgetWarningLevel::Warning => Some(format!(
            "remote state `{variable_name}` is at {pct_whole}.{pct_frac:02}% of the {submitting_limit}-byte Submitting limit ({state_bytes}/{submitting_limit} B; max_bytes={max_bytes}, reserve={reserve_headroom_bytes} B); compaction will trim old timestamps and ledger entries as needed"
        )),
        BudgetWarningLevel::Critical => Some(format!(
            "remote state `{variable_name}` is at {pct_whole}.{pct_frac:02}% of the {submitting_limit}-byte Submitting limit ({state_bytes}/{submitting_limit} B; max_bytes={max_bytes}, reserve={reserve_headroom_bytes} B) — approaching BudgetExceeded; consider lowering `state.ledger_ttl_days` or `state.max_ledger_entries`"
        )),
    }
}

/// Evaluates [`CompactionTier`] without mutating `state` by running
/// [`compact_pr_state`] on a read-only clone in
/// [`CompactionMode::ReserveSubmitting`].
#[must_use]
pub fn dry_run_compaction_tier(
    state: &PrState,
    configured_providers: &BTreeMap<ProviderName, QuotaLimits>,
    config: &CompactionConfig,
    now: DateTime<Utc>,
) -> CompactionDryRun {
    let mut preview = state.clone();
    match compact_pr_state(
        &mut preview,
        configured_providers,
        config,
        CompactionMode::ReserveSubmitting,
        now,
    ) {
        Ok(report) => {
            let tier = if report.dropped_ledger_budget > 0 {
                CompactionTier::EvictLedger
            } else if report.trimmed_timestamps_over_1h > 0 {
                CompactionTier::TrimTimestamps
            } else if report.pruned_timestamps_7d > 0
                || report.cleared_cooldowns > 0
                || report.cleared_exhausted > 0
                || report.cleared_author_cooldowns > 0
                || report.pruned_cleared_watermarks > 0
                || report.rolled_monthly_windows > 0
                || report.dropped_orphan_providers > 0
                || report.dropped_ledger_ttl > 0
                || report.dropped_ledger_cap > 0
            {
                CompactionTier::RoutinePrune
            } else {
                CompactionTier::None
            };
            CompactionDryRun {
                tier,
                compacted_bytes: Some(report.serialized_bytes),
            }
        }
        Err(StateError::BudgetExceeded { .. }) => CompactionDryRun {
            tier: CompactionTier::BudgetExceeded,
            compacted_bytes: None,
        },
        Err(_) => CompactionDryRun {
            tier: CompactionTier::None,
            compacted_bytes: None,
        },
    }
}

fn encoded_len(state: &PrState) -> Result<usize, StateError> {
    state.to_json_bytes().map(|bytes| bytes.len())
}

fn json_encoded_len<T: serde::Serialize>(value: &T) -> usize {
    serde_json::to_vec(value).map_or(0, |bytes| bytes.len())
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;

    use super::*;
    use crate::pr::state::{
        AttemptLedgerEntry, PendingReceipt, PrProviderState, format_attempt_id,
    };
    use crate::types::{AttemptStatus, ProviderKind, TriggerMode};

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
    }

    fn sha_n(n: usize) -> CommitSha {
        format!("{n:040x}").parse().unwrap()
    }

    #[test]
    fn budget_warning_thresholds_match_exact_80_and_95_percent_of_41952() {
        let max_bytes = DEFAULT_MAX_BYTES;
        let reserve = DEFAULT_RESERVE_HEADROOM_BYTES;
        let limit = max_bytes - reserve;
        assert_eq!(limit, 41_952);

        // Missing state never warns.
        assert_eq!(
            classify_budget_warning(false, 41_952, max_bytes, reserve),
            BudgetWarningLevel::None
        );
        assert!(
            state_budget_warning("SECONDCHAIR_STATE", false, 41_952, max_bytes, reserve).is_none()
        );

        // 79.99% (33,561 B) -> None; 80.00% (33,562 B) -> Warning.
        assert_eq!(usage_basis_points(33_561, limit), 7_999);
        assert_eq!(
            classify_budget_warning(true, 33_561, max_bytes, reserve),
            BudgetWarningLevel::None
        );
        assert!(
            state_budget_warning("SECONDCHAIR_STATE", true, 33_561, max_bytes, reserve).is_none()
        );

        assert_eq!(usage_basis_points(33_562, limit), 8_000);
        assert_eq!(
            classify_budget_warning(true, 33_562, max_bytes, reserve),
            BudgetWarningLevel::Warning
        );
        let warn_msg =
            state_budget_warning("SECONDCHAIR_STATE", true, 33_562, max_bytes, reserve).unwrap();
        assert!(warn_msg.contains("80.00%"));
        assert!(warn_msg.contains("33562/41952 B"));

        // 94.99% (39,854 B) -> Warning; 95.00% (39,855 B) -> Critical.
        assert_eq!(usage_basis_points(39_854, limit), 9_499);
        assert_eq!(
            classify_budget_warning(true, 39_854, max_bytes, reserve),
            BudgetWarningLevel::Warning
        );
        assert_eq!(usage_basis_points(39_855, limit), 9_500);
        assert_eq!(
            classify_budget_warning(true, 39_855, max_bytes, reserve),
            BudgetWarningLevel::Critical
        );
        let crit_msg =
            state_budget_warning("SECONDCHAIR_STATE", true, 39_855, max_bytes, reserve).unwrap();
        assert!(crit_msg.contains("95.00%"));
        assert!(crit_msg.contains("BudgetExceeded"));

        // M0.6 raw 43,562 B (> 100% of submitting limit) -> Critical (103.83%).
        assert_eq!(usage_basis_points(43_562, limit), 10_383);
        let m06_msg =
            state_budget_warning("SECONDCHAIR_STATE", true, 43_562, max_bytes, reserve).unwrap();
        assert!(m06_msg.contains("103.83%"));

        // Degenerate zero submitting limit with non-zero bytes fails closed cleanly.
        assert_eq!(
            classify_budget_warning(true, 100, 1_000, 1_000),
            BudgetWarningLevel::Critical
        );
        let zero_msg = state_budget_warning("SECONDCHAIR_STATE", true, 100, 1_000, 1_000).unwrap();
        assert!(zero_msg.contains("0-byte Submitting limit"));
    }

    #[test]
    fn dry_run_compaction_tier_covers_all_five_tiers_without_mutating_source() {
        let now = utc(2026, 12, 17, 12, 0, 0);
        let cr = ProviderName::try_from("coderabbit").unwrap();
        let cfg_map = BTreeMap::from([(cr.clone(), QuotaLimits::default())]);
        let small_cfg = CompactionConfig {
            max_bytes: 1_500,
            reserve_headroom_bytes: 200,
            ledger_ttl_days: 30,
            max_ledger_entries: 200,
        };

        // 1. Clean state -> None.
        let clean = PrState::empty_for_repo(1, now);
        let res = dry_run_compaction_tier(&clean, &cfg_map, &small_cfg, now);
        assert_eq!(res.tier, CompactionTier::None);
        assert_eq!(
            res.compacted_bytes,
            Some(clean.to_json_bytes().unwrap().len())
        );

        // 2. Expired timestamp (> 7d) with plenty of headroom -> RoutinePrune.
        let mut routine = PrState::empty_for_repo(1, now);
        routine.providers.insert(
            cr.clone(),
            PrProviderState {
                dispatch_timestamps: vec![now - TimeDelta::days(8)],
                ..PrProviderState::default()
            },
        );
        let routine_before = routine.to_json_bytes().unwrap();
        let res = dry_run_compaction_tier(&routine, &cfg_map, &small_cfg, now);
        assert_eq!(res.tier, CompactionTier::RoutinePrune);
        assert_eq!(routine.to_json_bytes().unwrap(), routine_before);

        // 3. Over submitting limit (1,300 B) due to > 1h uncapped timestamps -> TrimTimestamps.
        let mut trim = PrState::empty_for_repo(1, now);
        let mut p = PrProviderState::default();
        for i in 0..60i64 {
            p.dispatch_timestamps
                .push(now - TimeDelta::hours(2) - TimeDelta::seconds(i));
        }
        trim.providers.insert(cr.clone(), p);
        let trim_before = trim.to_json_bytes().unwrap();
        assert!(trim_before.len() > small_cfg.effective_limit(CompactionMode::ReserveSubmitting));
        let res = dry_run_compaction_tier(&trim, &cfg_map, &small_cfg, now);
        assert_eq!(res.tier, CompactionTier::TrimTimestamps);
        assert!(res.compacted_bytes.unwrap() <= 1_300);
        assert_eq!(trim.to_json_bytes().unwrap(), trim_before);

        // 4. Over submitting limit due to unreferenced ledger entries -> EvictLedger.
        let mut evict = PrState::empty_for_repo(1, now);
        for i in 1..=10usize {
            evict.attempt_ledger.push(AttemptLedgerEntry {
                pr_number: PrNumber::try_from(i as u64).unwrap(),
                sha: sha_n(i),
                last_attempt: 1,
                attempted_providers: vec![cr.clone()],
                completed_provider: Some(cr.clone()),
                terminal_state: None,
                exhausted_notified: false,
                updated_at: now - TimeDelta::minutes(i as i64),
            });
        }
        let evict_before = evict.to_json_bytes().unwrap();
        assert!(evict_before.len() > 1_300);
        let res = dry_run_compaction_tier(&evict, &cfg_map, &small_cfg, now);
        assert_eq!(res.tier, CompactionTier::EvictLedger);
        assert!(res.compacted_bytes.unwrap() <= 1_300);
        assert_eq!(evict.to_json_bytes().unwrap(), evict_before);

        // 5. Over submitting limit due to un-evictable pending receipts -> BudgetExceeded.
        let mut over = PrState::empty_for_repo(1, now);
        for i in 1..=6usize {
            let pr_num = PrNumber::try_from(i as u64).unwrap();
            let sha = sha_n(i);
            over.attempt_ledger.push(AttemptLedgerEntry {
                pr_number: pr_num,
                sha: sha.clone(),
                last_attempt: 1,
                attempted_providers: vec![cr.clone()],
                completed_provider: None,
                terminal_state: None,
                exhausted_notified: false,
                updated_at: now - TimeDelta::minutes(i as i64),
            });
            over.pending_dispatches.insert(
                pr_num,
                PendingReceipt {
                    attempt_id: format_attempt_id(pr_num, &sha, 1),
                    pr_number: pr_num,
                    sha,
                    provider: cr.clone(),
                    provider_kind: ProviderKind::CodeRabbit,
                    trigger_mode: TriggerMode::Comment,
                    attempt: 1,
                    status: AttemptStatus::Pending,
                    pr_author: "octocat".to_owned(),
                    dispatched_at: now - TimeDelta::minutes(i as i64),
                    first_in_progress_at: None,
                    trigger_comment_id: Some(100 + i as u64),
                    baseline_check_run_id: None,
                    baseline_status_id: None,
                    baseline_review_id: None,
                    remote_review_id: None,
                    charged_window_start: None,
                    charged_credits: 0,
                    reservation_settled: false,
                },
            );
        }
        let over_before = over.to_json_bytes().unwrap();
        let res = dry_run_compaction_tier(&over, &cfg_map, &small_cfg, now);
        assert_eq!(res.tier, CompactionTier::BudgetExceeded);
        assert_eq!(res.compacted_bytes, None);
        assert_eq!(over.to_json_bytes().unwrap(), over_before);
    }
}
