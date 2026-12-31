//! Shared UTC-only quota window math with checked arithmetic.
//!
//! Used by local CLI state (`src/local/state.rs`) in M1A and reused by remote
//! PR routing state (`src/pr/`) in M1B. All timestamps are evaluated in UTC
//! using whole-second truncation (`nanosecond = 0`) so stored RFC 3339 strings
//! remain compact and rolling boundaries match `checked_add_signed`.

use std::num::NonZeroU32;
use std::time::Duration;

use chrono::{DateTime, Datelike, NaiveDate, TimeDelta, Timelike, Utc};

use crate::types::{LimitScope, MAX_COOLDOWN_MINUTES, ResetDay};

/// Duration of the rolling 1-hour quota window (`3_600` seconds).
pub const ONE_HOUR: TimeDelta = TimeDelta::hours(1);

/// Duration of the rolling 24-hour analytics window (`86_400` seconds).
pub const TWENTY_FOUR_HOURS: TimeDelta = TimeDelta::hours(24);

/// Duration of the rolling 7-day quota window (`604_800` seconds).
pub const SEVEN_DAYS: TimeDelta = TimeDelta::days(7);

/// Upper bound on `retry_after` for rolling-window and fair-use limits (24 hours).
pub const MAX_ROLLING_RETRY_AFTER_SECONDS: u64 = MAX_COOLDOWN_MINUTES * 60;

/// Upper bound on `retry_after` for billing-cycle limits (31 days).
pub const MAX_BILLING_RETRY_AFTER_SECONDS: u64 = 31 * 24 * 60 * 60;

/// Rounds `delay` up to whole seconds (saturating at `u64::MAX`).
#[must_use]
pub const fn ceil_duration_seconds(delay: Duration) -> u64 {
    delay
        .as_secs()
        .saturating_add(if delay.subsec_nanos() > 0 { 1 } else { 0 })
}

/// Rounds `delay` up to whole seconds and clamps it to the maximum allowed for
/// `scope` (`24 h` for rolling/fair-use, `31 d` for billing-cycle).
#[must_use]
pub fn clamped_retry_after_seconds(delay: Duration, scope: LimitScope) -> u64 {
    let max_secs = match scope {
        LimitScope::BillingCycle => MAX_BILLING_RETRY_AFTER_SECONDS,
        LimitScope::RollingWindow | LimitScope::FairUse => MAX_ROLLING_RETRY_AFTER_SECONDS,
    };
    ceil_duration_seconds(delay).min(max_secs)
}

/// Computes the whole-second UTC expiration timestamp for a rate-limit or
/// billing-cycle cooldown given `retry_after`, `scope`, `reset_day`, and a
/// fallback cooldown in minutes (`1..=1440`).
///
/// Returns `None` only if computing the target timestamp overflows `DateTime<Utc>`.
#[must_use]
pub fn compute_rate_limit_until(
    now: DateTime<Utc>,
    scope: LimitScope,
    retry_after: Option<Duration>,
    reset_day: ResetDay,
    cooldown_minutes_fallback: u64,
) -> Option<DateTime<Utc>> {
    let now_sec = truncate_seconds(now);
    let max_minutes = i64::try_from(MAX_COOLDOWN_MINUTES).unwrap_or(1_440);
    let fallback_minutes = i64::try_from(cooldown_minutes_fallback)
        .unwrap_or(max_minutes)
        .clamp(1, max_minutes);
    let fallback_until = now_sec.checked_add_signed(TimeDelta::minutes(fallback_minutes));

    let until = if let Some(delay) = retry_after
        && !delay.is_zero()
    {
        let rounded_secs = clamped_retry_after_seconds(delay, scope);
        i64::try_from(rounded_secs)
            .ok()
            .and_then(TimeDelta::try_seconds)
            .and_then(|delta| now_sec.checked_add_signed(delta))
            .or(fallback_until)
    } else if scope == LimitScope::BillingCycle {
        monthly_window_bounds(now_sec, reset_day)
            .map(|(_, end)| end)
            .or(fallback_until)
    } else {
        fallback_until
    }?;

    Some(truncate_seconds(until))
}

/// Shared quota limit configuration for a local bucket or PR provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLimits {
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
}

impl Default for QuotaLimits {
    fn default() -> Self {
        Self {
            hourly_cap: None,
            rolling_7d_cap: None,
            monthly_cap: None,
            reset_day: ResetDay::default(),
            credits_per_dispatch: NonZeroU32::MIN,
        }
    }
}

/// Evaluation of a single rolling UTC dispatch window against a `NonZeroU32` cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollingWindowStatus {
    /// Strictly fewer than `cap` dispatches fall in `(now - window, +inf)`.
    Available { count: usize, cap: NonZeroU32 },
    /// At least `cap` dispatches fall in `(now - window, +inf)`.
    Exhausted {
        count: usize,
        cap: NonZeroU32,
        /// Earliest whole-second UTC timestamp at which `count` drops below `cap`,
        /// or `None` if adding `window` would overflow `DateTime<Utc>`.
        ready_at: Option<DateTime<Utc>>,
    },
}

impl RollingWindowStatus {
    /// Returns the earliest timestamp when the window becomes available again,
    /// if currently exhausted and representable in `DateTime<Utc>`.
    #[must_use]
    pub const fn ready_at(self) -> Option<DateTime<Utc>> {
        match self {
            Self::Available { .. } => None,
            Self::Exhausted { ready_at, .. } => ready_at,
        }
    }
}

/// Evaluation of a monthly UTC billing-cycle quota against a `NonZeroU32` cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonthlyQuotaStatus {
    /// No monthly cap is configured (`monthly_cap == None`).
    Uncapped,
    /// Adding `credits` fits within `cap` for `[window_start, ready_at)`.
    Available {
        used: u32,
        cap: NonZeroU32,
        window_start: DateTime<Utc>,
        ready_at: DateTime<Utc>,
    },
    /// Adding `credits` exceeds `cap`, overflows `u32::MAX`, or the billing
    /// window itself cannot be represented in `DateTime<Utc>`.
    Exhausted {
        used: u32,
        cap: NonZeroU32,
        /// Start of the next billing cycle (`end` of `[start, end)`), or `None`
        /// if the window bounds overflow `DateTime<Utc>`.
        ready_at: Option<DateTime<Utc>>,
    },
}

/// Truncates a UTC timestamp down to whole seconds (`nanosecond = 0`).
#[must_use]
pub fn truncate_seconds(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_nanosecond(0)
        .expect("setting nanosecond component to 0 is always valid")
}

/// Returns `true` if `ts` falls strictly after `now - window` when both are
/// truncated to whole seconds (`ts > now - window`).
///
/// If subtracting `window` from `now` underflows `DateTime::<Utc>::MIN_UTC`,
/// every timestamp is conservatively treated as inside the window.
#[must_use]
pub fn is_in_rolling_window(ts: DateTime<Utc>, now: DateTime<Utc>, window: TimeDelta) -> bool {
    let ts_sec = truncate_seconds(ts);
    let now_sec = truncate_seconds(now);
    match now_sec.checked_sub_signed(window) {
        Some(cutoff) => ts_sec > cutoff,
        None => true,
    }
}

/// Counts timestamps falling strictly after `now - window` (whole-second UTC).
#[must_use]
pub fn count_in_rolling_window(
    timestamps: &[DateTime<Utc>],
    now: DateTime<Utc>,
    window: TimeDelta,
) -> usize {
    timestamps
        .iter()
        .filter(|&&ts| is_in_rolling_window(ts, now, window))
        .count()
}

/// Counts retained timestamps at or after `now - window` (whole-second UTC,
/// inclusive `ts >= now - window`).
///
/// If subtracting `window` from `now` underflows `DateTime::<Utc>::MIN_UTC`,
/// every timestamp is conservatively counted as inside the window.
#[must_use]
pub fn count_retained_in_window(
    timestamps: &[DateTime<Utc>],
    now: DateTime<Utc>,
    window: TimeDelta,
) -> usize {
    let now_sec = truncate_seconds(now);
    let cutoff = now_sec.checked_sub_signed(window);
    timestamps
        .iter()
        .filter(|&&ts| {
            let ts_sec = truncate_seconds(ts);
            cutoff.is_none_or(|c| ts_sec >= c)
        })
        .count()
}

/// Returns the non-negative whole-second elapsed age from `ts` to `now`
/// (clamping future timestamps to `0` under backward clock skew).
#[must_use]
pub fn age_seconds(ts: DateTime<Utc>, now: DateTime<Utc>) -> u64 {
    let delta = truncate_seconds(now).signed_duration_since(truncate_seconds(ts));
    u64::try_from(delta.num_seconds().max(0)).unwrap_or(u64::MAX)
}

/// Returns the positive whole-second countdown from `now` until `target`, or
/// `None` when `target <= now` (after whole-second truncation).
#[must_use]
pub fn seconds_until(target: DateTime<Utc>, now: DateTime<Utc>) -> Option<u64> {
    let delta = truncate_seconds(target).signed_duration_since(truncate_seconds(now));
    let secs = delta.num_seconds();
    (secs > 0).then(|| u64::try_from(secs).ok()).flatten()
}

/// Inputs for computing the earliest whole-second UTC timestamp at which all
/// provider-wide (or bucket-wide) constraints clear.
///
/// Per-author `author_cooldowns` are intentionally excluded by type so
/// single-author rate limits never block provider-wide `next_slot_at`
/// (`ADR-009`).
#[derive(Debug, Clone, Copy)]
pub struct NextSlotInput<'a> {
    pub now: DateTime<Utc>,
    pub cooldown_until: Option<DateTime<Utc>>,
    pub exhausted_until: Option<DateTime<Utc>>,
    pub dispatch_timestamps: &'a [DateTime<Utc>],
    pub monthly_window_start: Option<DateTime<Utc>>,
    pub monthly_count: u32,
    pub limits: Option<QuotaLimits>,
}

/// Result of evaluating when a provider or local bucket next has an open
/// provider-wide dispatch slot (`ADR-009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextSlotStatus {
    /// Ready to dispatch immediately at `now`.
    ReadyNow,
    /// Blocked until the latest active constraint clears at this UTC timestamp.
    BlockedUntil(DateTime<Utc>),
    /// Blocked with no representable future opening (for example,
    /// `credits_per_dispatch > monthly_cap` or `DateTime<Utc>` overflow).
    BlockedIndefinitely,
}

impl NextSlotStatus {
    /// Returns the next slot timestamp when blocked until a finite time.
    #[must_use]
    pub const fn ready_at(self) -> Option<DateTime<Utc>> {
        match self {
            Self::BlockedUntil(ts) => Some(ts),
            Self::ReadyNow | Self::BlockedIndefinitely => None,
        }
    }

    /// Returns `true` when blocked with no representable future slot.
    #[must_use]
    pub const fn is_blocked_indefinitely(self) -> bool {
        matches!(self, Self::BlockedIndefinitely)
    }
}

/// Evaluates when ALL currently blocking provider-wide constraints
/// (`cooldown_until`, `exhausted_until`, `hourly_cap`, `rolling_7d_cap`, and
/// `monthly_cap`) will have cleared.
///
/// Distinguishes [`NextSlotStatus::ReadyNow`] from
/// [`NextSlotStatus::BlockedIndefinitely`] (e.g. `credits_per_dispatch >
/// monthly_cap` or `DateTime<Utc>` overflow) so callers never misreport an
/// unschedulable provider/bucket as ready immediately.
#[must_use]
pub fn compute_next_slot(input: &NextSlotInput<'_>) -> NextSlotStatus {
    let now_sec = truncate_seconds(input.now);
    let mut latest_blocker: Option<DateTime<Utc>> = None;

    let mut observe = |ready_at: DateTime<Utc>| {
        let ready_sec = truncate_seconds(ready_at);
        if ready_sec > now_sec {
            latest_blocker = Some(match latest_blocker {
                Some(existing) => existing.max(ready_sec),
                None => ready_sec,
            });
        }
    };

    if let Some(until) = input.cooldown_until {
        observe(until);
    }
    if let Some(until) = input.exhausted_until {
        observe(until);
    }

    if let Some(limits) = input.limits {
        if let Some(cap) = limits.hourly_cap
            && let RollingWindowStatus::Exhausted { ready_at, .. } =
                check_rolling_window(input.dispatch_timestamps, now_sec, ONE_HOUR, cap)
        {
            match ready_at {
                Some(ts) => observe(ts),
                None => return NextSlotStatus::BlockedIndefinitely,
            }
        }
        if let Some(cap) = limits.rolling_7d_cap
            && let RollingWindowStatus::Exhausted { ready_at, .. } =
                check_rolling_window(input.dispatch_timestamps, now_sec, SEVEN_DAYS, cap)
        {
            match ready_at {
                Some(ts) => observe(ts),
                None => return NextSlotStatus::BlockedIndefinitely,
            }
        }
        if let Some(cap) = limits.monthly_cap
            && limits.credits_per_dispatch.get() > cap.get()
        {
            return NextSlotStatus::BlockedIndefinitely;
        }
        if let MonthlyQuotaStatus::Exhausted { ready_at, .. } = check_monthly_quota(
            input.monthly_window_start,
            input.monthly_count,
            now_sec,
            limits.monthly_cap,
            limits.reset_day,
            limits.credits_per_dispatch.get(),
        ) {
            match ready_at {
                Some(ts) => observe(ts),
                None => return NextSlotStatus::BlockedIndefinitely,
            }
        }
    }

    match latest_blocker {
        Some(ts) => NextSlotStatus::BlockedUntil(ts),
        None => NextSlotStatus::ReadyNow,
    }
}

/// Convenience wrapper over [`compute_next_slot`] returning the finite next-slot
/// UTC timestamp when blocked until a representable time.
#[must_use]
pub fn compute_next_slot_at(input: &NextSlotInput<'_>) -> Option<DateTime<Utc>> {
    compute_next_slot(input).ready_at()
}

/// Retains only timestamps strictly after `now - window` (whole-second UTC),
/// returning the number of removed entries.
pub fn prune_rolling_timestamps(
    timestamps: &mut Vec<DateTime<Utc>>,
    now: DateTime<Utc>,
    window: TimeDelta,
) -> usize {
    let before = timestamps.len();
    timestamps.retain(|&ts| is_in_rolling_window(ts, now, window));
    before - timestamps.len()
}

/// Removes a single entry from `timestamps` whose whole-second UTC value
/// matches `target`, returning `true` if one entry was removed.
///
/// Searches from the back so recent reservations are removed quickly and
/// identical same-second dispatches are never removed all at once.
pub fn remove_one_timestamp(timestamps: &mut Vec<DateTime<Utc>>, target: DateTime<Utc>) -> bool {
    let target_sec = truncate_seconds(target);
    if let Some(pos) = timestamps
        .iter()
        .rposition(|&ts| truncate_seconds(ts) == target_sec)
    {
        timestamps.remove(pos);
        true
    } else {
        false
    }
}

/// Evaluates whether `timestamps` has remaining capacity under `cap` within
/// the rolling `window` ending at `now` (`ts > now - window`).
///
/// Does not require `timestamps` to be sorted. Because `cap` is [`NonZeroU32`],
/// `cap >= 1` is enforced at the type level and `len - cap` cannot underflow
/// once `count >= cap`.
#[must_use]
pub fn check_rolling_window(
    timestamps: &[DateTime<Utc>],
    now: DateTime<Utc>,
    window: TimeDelta,
    cap: NonZeroU32,
) -> RollingWindowStatus {
    let now_sec = truncate_seconds(now);
    let cutoff = now_sec.checked_sub_signed(window);
    let mut active: Vec<DateTime<Utc>> = timestamps
        .iter()
        .map(|&ts| truncate_seconds(ts))
        .filter(|&ts| cutoff.is_none_or(|c| ts > c))
        .collect();

    let count = active.len();
    let cap_usize = usize::try_from(cap.get()).unwrap_or(usize::MAX);
    if count < cap_usize {
        return RollingWindowStatus::Available { count, cap };
    }

    // `count >= cap_usize >= 1`, so `idx < count` without underflow.
    let idx = count - cap_usize;
    let (_, &mut ts_k, _) = active.select_nth_unstable(idx);
    let ready_at = ts_k.checked_add_signed(window);
    RollingWindowStatus::Exhausted {
        count,
        cap,
        ready_at,
    }
}

/// Returns the half-open UTC monthly billing window `[start, end)` containing
/// `now`, aligned to `00:00:00Z` on `reset_day` (`1..=28`).
///
/// Returns `None` only if computing the adjacent year or date would overflow
/// `chrono::NaiveDate` / `DateTime<Utc>`.
#[must_use]
pub fn monthly_window_bounds(
    now: DateTime<Utc>,
    reset_day: ResetDay,
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let date = now.date_naive();
    let year = date.year();
    let month = date.month();
    let day = u32::from(reset_day.get());

    let (start_date, end_date) = if date.day() >= day {
        let start = NaiveDate::from_ymd_opt(year, month, day)?;
        let (end_year, end_month) = if month == 12 {
            (year.checked_add(1)?, 1)
        } else {
            (year, month + 1)
        };
        let end = NaiveDate::from_ymd_opt(end_year, end_month, day)?;
        (start, end)
    } else {
        let (start_year, start_month) = if month == 1 {
            (year.checked_sub(1)?, 12)
        } else {
            (year, month - 1)
        };
        let start = NaiveDate::from_ymd_opt(start_year, start_month, day)?;
        let end = NaiveDate::from_ymd_opt(year, month, day)?;
        (start, end)
    };

    let start = start_date.and_hms_opt(0, 0, 0)?.and_utc();
    let end = end_date.and_hms_opt(0, 0, 0)?.and_utc();
    Some((start, end))
}

/// Returns `true` if adding `credits` to `monthly_count` exceeds `cap` or
/// overflows `u32::MAX`.
#[must_use]
pub fn would_exceed_monthly_cap(monthly_count: u32, credits: u32, cap: NonZeroU32) -> bool {
    monthly_count
        .checked_add(credits)
        .is_none_or(|sum| sum > cap.get())
}

/// Returns `true` if `ts` is aligned to `00:00:00Z` (nanosecond 0) on day
/// `1..=28`, matching the output domain of [`monthly_window_bounds`].
#[must_use]
pub fn is_valid_monthly_window_start(ts: DateTime<Utc>) -> bool {
    ts.hour() == 0
        && ts.minute() == 0
        && ts.second() == 0
        && ts.nanosecond() == 0
        && (1..=28).contains(&ts.day())
}

/// Resolves the active monthly billing window `(start, end, used)` at `now`.
///
/// An existing stored window stays active until its own `[stored_start, stored_end)`
/// boundary has elapsed (`now < stored_end`) so alternating `reset_day` values
/// (e.g., separate config files sharing a state file) or backward clock skew
/// can never reset `monthly_count` early.
fn active_monthly_window(
    monthly_window_start: Option<DateTime<Utc>>,
    monthly_count: u32,
    now: DateTime<Utc>,
    reset_day: ResetDay,
) -> Option<(DateTime<Utc>, DateTime<Utc>, u32)> {
    if let Some(stored) = monthly_window_start {
        if is_valid_monthly_window_start(stored) {
            let stored_day = u8::try_from(stored.day())
                .ok()
                .and_then(|d| ResetDay::new(d).ok())?;
            let (stored_start, stored_end) = monthly_window_bounds(stored, stored_day)?;
            if now < stored_end {
                return Some((stored_start, stored_end, monthly_count));
            }
        } else {
            let (start, end) = monthly_window_bounds(now, reset_day)?;
            if stored >= start {
                return Some((stored, end, monthly_count));
            }
        }
    }
    let (start, end) = monthly_window_bounds(now, reset_day)?;
    Some((start, end, 0))
}

/// Returns the active monthly count for `now` and `reset_day`, retaining
/// `monthly_count` until the stored window's own end boundary elapses.
///
/// If computing window bounds overflows `DateTime<Utc>`, conservatively returns
/// `monthly_count`.
#[must_use]
pub fn effective_monthly_count(
    monthly_window_start: Option<DateTime<Utc>>,
    monthly_count: u32,
    now: DateTime<Utc>,
    reset_day: ResetDay,
) -> u32 {
    active_monthly_window(monthly_window_start, monthly_count, now, reset_day)
        .map_or(monthly_count, |(_, _, count)| count)
}

/// Returns `(effective_monthly_count, display_window_start)` at `now`,
/// clearing `display_window_start` once a valid stored window's own end
/// boundary has elapsed (`now >= stored_end`).
#[must_use]
pub fn effective_monthly_display(
    stored_start: Option<DateTime<Utc>>,
    stored_count: u32,
    now: DateTime<Utc>,
    reset_day: ResetDay,
) -> (u32, Option<DateTime<Utc>>) {
    let Some(ws) = stored_start else {
        return (0, None);
    };
    if is_valid_monthly_window_start(ws)
        && let Ok(day) = u8::try_from(ws.day())
        && let Ok(stored_day) = ResetDay::new(day)
        && let Some((_, stored_end)) = monthly_window_bounds(ws, stored_day)
        && now >= stored_end
    {
        return (0, None);
    }
    let count = effective_monthly_count(Some(ws), stored_count, now, reset_day);
    (count, Some(ws))
}

/// Evaluates whether `credits` may be reserved against the optional monthly cap
/// at `now` without mutating state.
#[must_use]
pub fn check_monthly_quota(
    monthly_window_start: Option<DateTime<Utc>>,
    monthly_count: u32,
    now: DateTime<Utc>,
    monthly_cap: Option<NonZeroU32>,
    reset_day: ResetDay,
    credits: u32,
) -> MonthlyQuotaStatus {
    let Some(cap) = monthly_cap else {
        return MonthlyQuotaStatus::Uncapped;
    };
    let Some((start, end, used)) =
        active_monthly_window(monthly_window_start, monthly_count, now, reset_day)
    else {
        return MonthlyQuotaStatus::Exhausted {
            used: monthly_count,
            cap,
            ready_at: None,
        };
    };
    if would_exceed_monthly_cap(used, credits, cap) {
        MonthlyQuotaStatus::Exhausted {
            used,
            cap,
            ready_at: Some(end),
        }
    } else {
        MonthlyQuotaStatus::Available {
            used,
            cap,
            window_start: start,
            ready_at: end,
        }
    }
}

/// Advances `(monthly_window_start, monthly_count)` to the billing window
/// containing `now` when `monthly_cap` is `Some`.
///
/// Keeps an existing stored window intact until `now >= stored_end` so
/// mismatched `reset_day` values or backward clock skew cannot reset
/// `monthly_count` early. When `monthly_cap` is `None`, neither field is
/// modified (keeping fresh buckets at `None`/`0` without wiping a shared
/// bucket's capped counter) and `None` is returned. Returns `None` if window
/// bounds overflow `DateTime<Utc>`.
pub fn sync_monthly_window(
    monthly_window_start: &mut Option<DateTime<Utc>>,
    monthly_count: &mut u32,
    now: DateTime<Utc>,
    monthly_cap: Option<NonZeroU32>,
    reset_day: ResetDay,
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    monthly_cap?;
    let (start, end, count) =
        active_monthly_window(*monthly_window_start, *monthly_count, now, reset_day)?;
    if *monthly_window_start != Some(start) {
        *monthly_window_start = Some(start);
        *monthly_count = count;
    }
    Some((start, end))
}

/// Idempotently settles a previously reserved monthly credit debit.
///
/// Returns `true` if this call transitioned `reservation_settled` from `false`
/// to `true`, or `false` if already settled (no-op). When `actual_credits` is
/// `Some(actual)`, `monthly_count` is adjusted via
/// `monthly_count.saturating_sub(charged_credits).saturating_add(actual)` only
/// if `charged_window_start` is `Some` and equals `monthly_window_start`.
pub fn settle_monthly_credits(
    monthly_window_start: Option<DateTime<Utc>>,
    monthly_count: &mut u32,
    charged_window_start: Option<DateTime<Utc>>,
    charged_credits: u32,
    actual_credits: Option<u32>,
    reservation_settled: &mut bool,
) -> bool {
    if *reservation_settled {
        return false;
    }
    if let Some(actual) = actual_credits
        && charged_window_start.is_some()
        && monthly_window_start == charged_window_start
    {
        *monthly_count = monthly_count
            .saturating_sub(charged_credits)
            .saturating_add(actual);
    }
    *reservation_settled = true;
    true
}

/// Idempotently refunds a previously reserved monthly credit debit in the same
/// billing window.
///
/// Equivalent to [`settle_monthly_credits`] with `actual_credits = Some(0)`. A
/// cross-window refund leaves the new window's count untouched and never
/// underflows.
pub fn refund_monthly_credits(
    monthly_window_start: Option<DateTime<Utc>>,
    monthly_count: &mut u32,
    charged_window_start: Option<DateTime<Utc>>,
    charged_credits: u32,
    reservation_settled: &mut bool,
) -> bool {
    settle_monthly_credits(
        monthly_window_start,
        monthly_count,
        charged_window_start,
        charged_credits,
        Some(0),
        reservation_settled,
    )
}

/// Parses an RFC 9110 §5.6.7 `HTTP-date` in GMT/UTC.
#[must_use]
pub fn parse_http_date(value: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let trimmed = value.trim();
    parse_imf_fixdate(trimmed)
        .or_else(|| parse_rfc850_date(trimmed, now))
        .or_else(|| parse_asctime_date(trimmed))
}

fn parse_imf_fixdate(s: &str) -> Option<DateTime<Utc>> {
    // Example: "Sun, 06 Nov 1994 08:49:37 GMT"
    let mut parts = s.split(' ');
    let day_name = parts.next()?.strip_suffix(',')?;
    if !is_short_weekday(day_name) {
        return None;
    }
    let day = parse_exact_u32(parts.next()?, 2)?;
    let month = parse_month(parts.next()?)?;
    let year = i32::try_from(parse_exact_u32(parts.next()?, 4)?).ok()?;
    let (hour, min, sec) = parse_hms(parts.next()?)?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    build_utc(year, month, day, hour, min, sec)
}

fn parse_rfc850_date(s: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    // Example: "Sunday, 06-Nov-94 08:49:37 GMT"
    let mut parts = s.split(' ');
    let day_name = parts.next()?.strip_suffix(',')?;
    if !is_long_weekday(day_name) {
        return None;
    }
    let date_part = parts.next()?;
    let mut dmy = date_part.split('-');
    let day = parse_exact_u32(dmy.next()?, 2)?;
    let month = parse_month(dmy.next()?)?;
    let yy = i32::try_from(parse_exact_u32(dmy.next()?, 2)?).ok()?;
    if dmy.next().is_some() {
        return None;
    }
    let (hour, min, sec) = parse_hms(parts.next()?)?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    let year = expand_two_digit_year(yy, now.year())?;
    build_utc(year, month, day, hour, min, sec)
}

fn parse_asctime_date(s: &str) -> Option<DateTime<Utc>> {
    // Example: "Sun Nov  6 08:49:37 1994"
    let mut parts = s.split_ascii_whitespace();
    let day_name = parts.next()?;
    if !is_short_weekday(day_name) {
        return None;
    }
    let month = parse_month(parts.next()?)?;
    let day_str = parts.next()?;
    if !(1..=2).contains(&day_str.len()) || !day_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let day = day_str.parse::<u32>().ok()?;
    let (hour, min, sec) = parse_hms(parts.next()?)?;
    let year = i32::try_from(parse_exact_u32(parts.next()?, 4)?).ok()?;
    if parts.next().is_some() {
        return None;
    }
    build_utc(year, month, day, hour, min, sec)
}

fn expand_two_digit_year(yy: i32, now_year: i32) -> Option<i32> {
    let century = now_year.div_euclid(100).checked_mul(100)?;
    let mut year = century.checked_add(yy)?;
    if let Some(future_limit) = now_year.checked_add(50)
        && year > future_limit
    {
        year = year.checked_sub(100)?;
    } else if let Some(past_limit) = now_year.checked_sub(50)
        && year <= past_limit
    {
        year = year.checked_add(100)?;
    }
    Some(year)
}

fn parse_hms(s: &str) -> Option<(u32, u32, u32)> {
    let mut parts = s.split(':');
    let hour = parse_exact_u32(parts.next()?, 2)?;
    let min = parse_exact_u32(parts.next()?, 2)?;
    let sec = parse_exact_u32(parts.next()?, 2)?;
    if parts.next().is_some() {
        return None;
    }
    Some((hour, min, sec))
}

fn build_utc(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<DateTime<Utc>> {
    NaiveDate::from_ymd_opt(year, month, day)?
        .and_hms_opt(hour, min, sec)
        .map(|dt| dt.and_utc())
}

fn parse_exact_u32(s: &str, len: usize) -> Option<u32> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn is_short_weekday(s: &str) -> bool {
    matches!(s, "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun")
}

fn is_long_weekday(s: &str) -> bool {
    matches!(
        s,
        "Monday" | "Tuesday" | "Wednesday" | "Thursday" | "Friday" | "Saturday" | "Sunday"
    )
}

fn parse_month(s: &str) -> Option<u32> {
    match s {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
    }

    fn nz(v: u32) -> NonZeroU32 {
        NonZeroU32::new(v).unwrap()
    }

    #[test]
    fn rolling_window_exact_boundary_and_subsecond_truncation() {
        let t0 = utc(2026, 12, 17, 12, 0, 0)
            .with_nanosecond(900_000_000)
            .unwrap();
        let now_one_sec_before = utc(2026, 12, 17, 12, 59, 59)
            .with_nanosecond(100_000_000)
            .unwrap();
        let now_exact = utc(2026, 12, 17, 13, 0, 0);
        let now_one_sec_after = utc(2026, 12, 17, 13, 0, 1);

        // `ts > now - window` after whole-second truncation:
        // 12:00:00 > 11:59:59 -> active.
        assert!(is_in_rolling_window(t0, now_one_sec_before, ONE_HOUR));
        // 12:00:00 > 12:00:00 -> false (expired at exact boundary).
        assert!(!is_in_rolling_window(t0, now_exact, ONE_HOUR));
        assert!(!is_in_rolling_window(t0, now_one_sec_after, ONE_HOUR));

        let status = check_rolling_window(&[t0], now_one_sec_before, ONE_HOUR, nz(1));
        assert_eq!(
            status,
            RollingWindowStatus::Exhausted {
                count: 1,
                cap: nz(1),
                ready_at: Some(utc(2026, 12, 17, 13, 0, 0)),
            }
        );

        let status_at_boundary = check_rolling_window(&[t0], now_exact, ONE_HOUR, nz(1));
        assert_eq!(
            status_at_boundary,
            RollingWindowStatus::Available {
                count: 0,
                cap: nz(1),
            }
        );
    }

    #[test]
    fn rolling_window_unsorted_over_cap_and_7d_window() {
        let now = utc(2026, 12, 17, 12, 0, 0);
        let old = now - ONE_HOUR; // exact boundary -> excluded
        let t1 = utc(2026, 12, 17, 11, 10, 0);
        let t2 = utc(2026, 12, 17, 11, 20, 0);
        let t3 = utc(2026, 12, 17, 11, 30, 0);
        let t4 = utc(2026, 12, 17, 11, 40, 0);
        // Unsorted, 4 active timestamps with cap 3 -> ready when t2 expires.
        let timestamps = vec![t4, old, t2, t1, t3];
        assert_eq!(count_in_rolling_window(&timestamps, now, ONE_HOUR), 4);
        assert_eq!(
            check_rolling_window(&timestamps, now, ONE_HOUR, nz(3)),
            RollingWindowStatus::Exhausted {
                count: 4,
                cap: nz(3),
                ready_at: Some(utc(2026, 12, 17, 12, 20, 0)),
            }
        );
        assert_eq!(
            check_rolling_window(&timestamps, now, ONE_HOUR, nz(5)),
            RollingWindowStatus::Available {
                count: 4,
                cap: nz(5),
            }
        );

        // 7-day boundary: exact 7d ago excluded, 7d - 1s included.
        let seven_exact = now - SEVEN_DAYS;
        let seven_inside = seven_exact + TimeDelta::seconds(1);
        let mut ts_7d = vec![seven_exact, seven_inside];
        assert_eq!(prune_rolling_timestamps(&mut ts_7d, now, SEVEN_DAYS), 1);
        assert_eq!(ts_7d, vec![seven_inside]);
    }

    #[test]
    fn rolling_window_extreme_timestamps_never_panic() {
        let near_max = truncate_seconds(DateTime::<Utc>::MAX_UTC);
        let status = check_rolling_window(&[near_max], near_max, ONE_HOUR, nz(1));
        assert_eq!(
            status,
            RollingWindowStatus::Exhausted {
                count: 1,
                cap: nz(1),
                ready_at: None,
            }
        );

        let min = DateTime::<Utc>::MIN_UTC;
        assert!(is_in_rolling_window(min, min, SEVEN_DAYS));
        assert_eq!(count_in_rolling_window(&[min], min, SEVEN_DAYS), 1);
    }

    #[test]
    fn remove_one_timestamp_removes_only_single_same_second_entry() {
        let t1 = utc(2026, 12, 17, 12, 0, 0);
        let t2 = utc(2026, 12, 17, 12, 0, 5);
        let mut list = vec![t1, t2, t1];
        assert!(remove_one_timestamp(&mut list, t1));
        assert_eq!(list, vec![t1, t2]);
        assert!(remove_one_timestamp(&mut list, t1));
        assert_eq!(list, vec![t2]);
        assert!(!remove_one_timestamp(&mut list, t1));
        assert_eq!(list, vec![t2]);
    }

    #[test]
    fn monthly_window_bounds_across_leap_non_leap_feb_and_year_boundaries() {
        let day1 = ResetDay::new(1).unwrap();
        let day28 = ResetDay::new(28).unwrap();

        // ResetDay(1) across non-leap Feb 2025.
        assert_eq!(
            monthly_window_bounds(utc(2025, 2, 1, 0, 0, 0), day1),
            Some((utc(2025, 2, 1, 0, 0, 0), utc(2025, 3, 1, 0, 0, 0)))
        );
        assert_eq!(
            monthly_window_bounds(utc(2025, 2, 28, 23, 59, 59), day1),
            Some((utc(2025, 2, 1, 0, 0, 0), utc(2025, 3, 1, 0, 0, 0)))
        );
        // ResetDay(1) across leap Feb 2024.
        assert_eq!(
            monthly_window_bounds(utc(2024, 2, 29, 12, 34, 56), day1),
            Some((utc(2024, 2, 1, 0, 0, 0), utc(2024, 3, 1, 0, 0, 0)))
        );
        assert_eq!(
            monthly_window_bounds(utc(2024, 3, 1, 0, 0, 0), day1),
            Some((utc(2024, 3, 1, 0, 0, 0), utc(2024, 4, 1, 0, 0, 0)))
        );
        // ResetDay(1) across Dec -> Jan.
        assert_eq!(
            monthly_window_bounds(utc(2026, 12, 31, 23, 59, 59), day1),
            Some((utc(2026, 12, 1, 0, 0, 0), utc(2027, 1, 1, 0, 0, 0)))
        );

        // ResetDay(28) across leap Feb 2024.
        assert_eq!(
            monthly_window_bounds(utc(2024, 2, 27, 23, 59, 59), day28),
            Some((utc(2024, 1, 28, 0, 0, 0), utc(2024, 2, 28, 0, 0, 0)))
        );
        assert_eq!(
            monthly_window_bounds(utc(2024, 2, 28, 0, 0, 0), day28),
            Some((utc(2024, 2, 28, 0, 0, 0), utc(2024, 3, 28, 0, 0, 0)))
        );
        assert_eq!(
            monthly_window_bounds(utc(2024, 2, 29, 23, 59, 59), day28),
            Some((utc(2024, 2, 28, 0, 0, 0), utc(2024, 3, 28, 0, 0, 0)))
        );

        // ResetDay(28) across non-leap Feb 2025.
        assert_eq!(
            monthly_window_bounds(utc(2025, 2, 28, 23, 59, 59), day28),
            Some((utc(2025, 2, 28, 0, 0, 0), utc(2025, 3, 28, 0, 0, 0)))
        );
        assert_eq!(
            monthly_window_bounds(utc(2025, 3, 1, 0, 0, 0), day28),
            Some((utc(2025, 2, 28, 0, 0, 0), utc(2025, 3, 28, 0, 0, 0)))
        );

        // ResetDay(28) across Jan / Dec year rollover.
        assert_eq!(
            monthly_window_bounds(utc(2026, 1, 15, 0, 0, 0), day28),
            Some((utc(2025, 12, 28, 0, 0, 0), utc(2026, 1, 28, 0, 0, 0)))
        );
        assert_eq!(
            monthly_window_bounds(utc(2026, 12, 28, 0, 0, 0), day28),
            Some((utc(2026, 12, 28, 0, 0, 0), utc(2027, 1, 28, 0, 0, 0)))
        );

        // Extreme chrono bounds return None without panicking.
        assert_eq!(monthly_window_bounds(DateTime::<Utc>::MAX_UTC, day1), None);
        assert_eq!(monthly_window_bounds(DateTime::<Utc>::MIN_UTC, day28), None);
    }

    #[test]
    fn monthly_credit_check_handles_u32_max_overflow_and_uncapped() {
        assert!(would_exceed_monthly_cap(u32::MAX, 1, nz(u32::MAX)));
        assert!(would_exceed_monthly_cap(u32::MAX - 2, 3, nz(u32::MAX)));
        assert!(!would_exceed_monthly_cap(u32::MAX - 2, 2, nz(u32::MAX)));
        assert!(!would_exceed_monthly_cap(u32::MAX, 0, nz(u32::MAX)));

        let now = utc(2026, 12, 17, 12, 0, 0);
        let day1 = ResetDay::new(1).unwrap();
        let dec = utc(2026, 12, 1, 0, 0, 0);
        let jan = utc(2027, 1, 1, 0, 0, 0);

        assert_eq!(
            check_monthly_quota(Some(dec), u32::MAX, now, None, day1, 100),
            MonthlyQuotaStatus::Uncapped
        );
        assert_eq!(
            check_monthly_quota(Some(dec), u32::MAX, now, Some(nz(u32::MAX)), day1, 1),
            MonthlyQuotaStatus::Exhausted {
                used: u32::MAX,
                cap: nz(u32::MAX),
                ready_at: Some(jan),
            }
        );

        // Previous window's count does not block the new window.
        let nov = utc(2026, 11, 1, 0, 0, 0);
        assert_eq!(
            check_monthly_quota(Some(nov), 100, now, Some(nz(10)), day1, 10),
            MonthlyQuotaStatus::Available {
                used: 0,
                cap: nz(10),
                window_start: dec,
                ready_at: jan,
            }
        );

        // sync_monthly_window leaves uncapped buckets untouched (including shared buckets).
        let mut ws = Some(dec);
        let mut count = 7;
        assert_eq!(
            sync_monthly_window(&mut ws, &mut count, now, None, day1),
            None
        );
        assert_eq!(ws, Some(dec));
        assert_eq!(count, 7);

        // Advancing into January resets count to 0.
        assert_eq!(
            sync_monthly_window(&mut ws, &mut count, jan, Some(nz(10)), day1),
            Some((jan, utc(2027, 2, 1, 0, 0, 0)))
        );
        assert_eq!(ws, Some(jan));
        assert_eq!(count, 0);

        // Alternating reset_day within an active window never resets monthly_count.
        let day15 = ResetDay::new(15).unwrap();
        let dec20 = utc(2026, 12, 20, 0, 0, 0);
        let mut ws = Some(dec);
        let mut count = 1;
        assert_eq!(
            check_monthly_quota(ws, count, dec20, Some(nz(1)), day15, 1),
            MonthlyQuotaStatus::Exhausted {
                used: 1,
                cap: nz(1),
                ready_at: Some(jan),
            }
        );
        assert_eq!(
            sync_monthly_window(&mut ws, &mut count, dec20, Some(nz(1)), day15),
            Some((dec, jan))
        );
        assert_eq!(ws, Some(dec));
        assert_eq!(count, 1);

        // Backward clock skew also preserves the active window's count.
        let nov15 = utc(2026, 11, 15, 0, 0, 0);
        assert_eq!(effective_monthly_count(ws, count, nov15, day1), 1);
    }

    #[test]
    fn settle_and_refund_are_idempotent_same_window_and_saturating() {
        let dec = utc(2026, 12, 1, 0, 0, 0);
        let jan = utc(2027, 1, 1, 0, 0, 0);

        // Same-window adjustment (charged 2, actual 5) -> +3, second call is a no-op.
        let mut count = 10;
        let mut settled = false;
        assert!(settle_monthly_credits(
            Some(dec),
            &mut count,
            Some(dec),
            2,
            Some(5),
            &mut settled
        ));
        assert_eq!(count, 13);
        assert!(settled);
        assert!(!settle_monthly_credits(
            Some(dec),
            &mut count,
            Some(dec),
            2,
            Some(5),
            &mut settled
        ));
        assert_eq!(count, 13);

        // Same-window refund, then duplicate refund no-op.
        let mut settled = false;
        assert!(refund_monthly_credits(
            Some(dec),
            &mut count,
            Some(dec),
            4,
            &mut settled
        ));
        assert_eq!(count, 9);
        assert!(!refund_monthly_credits(
            Some(dec),
            &mut count,
            Some(dec),
            4,
            &mut settled
        ));
        assert_eq!(count, 9);

        // Same-window refund never underflows even if charged > count.
        let mut count = 2;
        let mut settled = false;
        assert!(refund_monthly_credits(
            Some(dec),
            &mut count,
            Some(dec),
            10,
            &mut settled
        ));
        assert_eq!(count, 0);

        // Cross-window refund leaves new window untouched and marks settled.
        let mut count = 3;
        let mut settled = false;
        assert!(refund_monthly_credits(
            Some(jan),
            &mut count,
            Some(dec),
            5,
            &mut settled
        ));
        assert_eq!(count, 3);
        assert!(settled);

        // Uncapped reservation (None) does not add credits even when monthly_window_start is None.
        let mut count = 0;
        let mut settled = false;
        assert!(settle_monthly_credits(
            None,
            &mut count,
            None,
            0,
            Some(5),
            &mut settled
        ));
        assert_eq!(count, 0);
        assert!(settled);

        // Actual credits saturates at u32::MAX.
        let mut count = 10;
        let mut settled = false;
        assert!(settle_monthly_credits(
            Some(dec),
            &mut count,
            Some(dec),
            1,
            Some(u32::MAX),
            &mut settled
        ));
        assert_eq!(count, u32::MAX);
    }

    #[test]
    fn count_retained_in_window_uses_inclusive_boundary_and_handles_underflow() {
        let now = utc(2026, 12, 17, 12, 0, 0)
            .with_nanosecond(750_000_000)
            .unwrap();
        let timestamps = vec![
            now - TimeDelta::minutes(10),
            utc(2026, 12, 17, 11, 0, 0), // exact 1h boundary -> included
            utc(2026, 12, 17, 10, 59, 59), // 1s past 1h -> excluded from 1h, in 24h
            utc(2026, 12, 16, 12, 0, 0), // exact 24h boundary -> included in 24h
            utc(2026, 12, 16, 11, 59, 59), // 1s past 24h -> excluded from 24h, in 7d
            utc(2026, 12, 10, 12, 0, 0), // exact 7d boundary -> included in 7d
            utc(2026, 12, 10, 11, 59, 59), // 1s past 7d -> excluded from 7d
        ];

        assert_eq!(count_retained_in_window(&timestamps, now, ONE_HOUR), 2);
        assert_eq!(
            count_retained_in_window(&timestamps, now, TWENTY_FOUR_HOURS),
            4
        );
        assert_eq!(count_retained_in_window(&timestamps, now, SEVEN_DAYS), 6);

        let min = DateTime::<Utc>::MIN_UTC;
        assert_eq!(count_retained_in_window(&[min], min, SEVEN_DAYS), 1);
    }

    #[test]
    fn age_and_countdown_helpers_truncate_and_clamp_clock_skew() {
        let now = utc(2026, 12, 17, 12, 0, 30);
        assert_eq!(age_seconds(utc(2026, 12, 17, 11, 55, 0), now), 330);
        assert_eq!(age_seconds(now, now), 0);
        assert_eq!(age_seconds(utc(2026, 12, 17, 12, 5, 0), now), 0);

        assert_eq!(seconds_until(utc(2026, 12, 17, 12, 10, 30), now), Some(600));
        assert_eq!(seconds_until(now, now), None);
        assert_eq!(seconds_until(utc(2026, 12, 17, 11, 59, 59), now), None);
    }

    #[test]
    fn compute_next_slot_at_picks_latest_blocking_constraint() {
        let now = utc(2026, 12, 17, 12, 0, 0);
        let dec = utc(2026, 12, 1, 0, 0, 0);
        let jan = utc(2027, 1, 1, 0, 0, 0);

        // Ready now -> None (expired cooldowns ignored).
        assert_eq!(
            compute_next_slot_at(&NextSlotInput {
                now,
                cooldown_until: Some(now),
                exhausted_until: Some(now - TimeDelta::seconds(1)),
                dispatch_timestamps: &[now - TimeDelta::minutes(10)],
                monthly_window_start: Some(dec),
                monthly_count: 1,
                limits: Some(QuotaLimits {
                    hourly_cap: Some(nz(2)),
                    rolling_7d_cap: Some(nz(10)),
                    monthly_cap: Some(nz(20)),
                    reset_day: ResetDay::default(),
                    credits_per_dispatch: nz(1),
                }),
            }),
            None
        );

        // Cooldown (+20m) vs hourly (+45m) -> hourly wins (+45m).
        let t_recent_1 = now - TimeDelta::minutes(15); // expires at +45m
        let t_recent_2 = now - TimeDelta::minutes(5); // expires at +55m
        assert_eq!(
            compute_next_slot_at(&NextSlotInput {
                now,
                cooldown_until: Some(now + TimeDelta::minutes(20)),
                exhausted_until: None,
                dispatch_timestamps: &[t_recent_1, t_recent_2],
                monthly_window_start: Some(dec),
                monthly_count: 2,
                limits: Some(QuotaLimits {
                    hourly_cap: Some(nz(2)),
                    rolling_7d_cap: Some(nz(10)),
                    monthly_cap: Some(nz(20)),
                    reset_day: ResetDay::default(),
                    credits_per_dispatch: nz(1),
                }),
            }),
            Some(now + TimeDelta::minutes(45))
        );

        // Rolling 7d (+3d) beats cooldown (+20m) and hourly (+45m).
        let t_old = now - TimeDelta::days(4); // expires at +3d
        assert_eq!(
            compute_next_slot_at(&NextSlotInput {
                now,
                cooldown_until: Some(now + TimeDelta::minutes(20)),
                exhausted_until: None,
                dispatch_timestamps: &[t_old, t_recent_1, t_recent_2],
                monthly_window_start: Some(dec),
                monthly_count: 3,
                limits: Some(QuotaLimits {
                    hourly_cap: Some(nz(2)),
                    rolling_7d_cap: Some(nz(3)),
                    monthly_cap: Some(nz(20)),
                    reset_day: ResetDay::default(),
                    credits_per_dispatch: nz(1),
                }),
            }),
            Some(now + TimeDelta::days(3))
        );

        // Monthly cap (Jan 1) beats rolling 7d (+3d).
        assert_eq!(
            compute_next_slot_at(&NextSlotInput {
                now,
                cooldown_until: Some(now + TimeDelta::minutes(20)),
                exhausted_until: None,
                dispatch_timestamps: &[t_old, t_recent_1, t_recent_2],
                monthly_window_start: Some(dec),
                monthly_count: 20,
                limits: Some(QuotaLimits {
                    hourly_cap: Some(nz(2)),
                    rolling_7d_cap: Some(nz(3)),
                    monthly_cap: Some(nz(20)),
                    reset_day: ResetDay::default(),
                    credits_per_dispatch: nz(1),
                }),
            }),
            Some(jan)
        );

        // Exhausted_until beyond monthly reset wins.
        let later = jan + TimeDelta::days(5);
        assert_eq!(
            compute_next_slot_at(&NextSlotInput {
                now,
                cooldown_until: Some(now + TimeDelta::minutes(20)),
                exhausted_until: Some(later),
                dispatch_timestamps: &[],
                monthly_window_start: Some(dec),
                monthly_count: 20,
                limits: Some(QuotaLimits {
                    monthly_cap: Some(nz(20)),
                    reset_day: ResetDay::default(),
                    credits_per_dispatch: nz(1),
                    ..QuotaLimits::default()
                }),
            }),
            Some(later)
        );

        // Unsatisfiable credits_per_dispatch > monthly_cap reports BlockedIndefinitely
        // (never ReadyNow), and compute_next_slot_at returns None.
        let impossible = NextSlotInput {
            now,
            cooldown_until: None,
            exhausted_until: None,
            dispatch_timestamps: &[],
            monthly_window_start: Some(dec),
            monthly_count: 0,
            limits: Some(QuotaLimits {
                monthly_cap: Some(nz(5)),
                reset_day: ResetDay::default(),
                credits_per_dispatch: nz(10),
                ..QuotaLimits::default()
            }),
        };
        assert_eq!(
            compute_next_slot(&impossible),
            NextSlotStatus::BlockedIndefinitely
        );
        assert_eq!(compute_next_slot_at(&impossible), None);
    }
}
