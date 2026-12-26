//! Parsing and clamping for HTTP `Retry-After` and `X-RateLimit-Reset` headers.
//!
//! All arithmetic is checked or clamped with zero panics on extreme values,
//! malformed headers, or non-ASCII bytes.

use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use reqwest::header::{HeaderMap, RETRY_AFTER};

pub use crate::quota::parse_http_date;
use crate::quota::{MAX_BILLING_RETRY_AFTER_SECONDS, truncate_seconds};

/// Maximum number of automatic retries for retryable GitHub requests (`01 §5`).
pub const MAX_RETRIES: usize = 2;

/// Backoff delays applied after each retryable `500|502|503|504` response (`01 §5`).
pub const RETRY_BACKOFFS: [Duration; MAX_RETRIES] =
    [Duration::from_millis(250), Duration::from_millis(750)];

/// Maximum `Retry-After` delay eligible for automatic in-process retry (`01 §5`).
pub const MAX_AUTO_RETRY_AFTER: Duration = Duration::from_secs(15);

/// Upper clamp for parsed `Retry-After` / `X-RateLimit-Reset` delays (31 days).
pub const MAX_RETRY_AFTER_SECONDS: u64 = MAX_BILLING_RETRY_AFTER_SECONDS;

/// Parsed and clamped `Retry-After` header relative to a reference UTC timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryAfter {
    /// Delay from `now` clamped to `0..=MAX_RETRY_AFTER_SECONDS`.
    pub delay: Duration,
    /// Whole-second UTC expiration timestamp (`now + delay`, clamped to `DateTime::<Utc>::MAX_UTC`).
    pub reset_at: DateTime<Utc>,
}

/// Rate-limit metadata extracted from a GitHub HTTP `403` or `429` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitInfo {
    /// Best-effort whole-second UTC reset timestamp (`Retry-After` preferred over
    /// `X-RateLimit-Reset`).
    pub reset_at: Option<DateTime<Utc>>,
    /// Delay parsed strictly from `Retry-After`, when present and valid.
    pub retry_after_delay: Option<Duration>,
    /// Delay to sleep when `Retry-After` is present and `<= 15s`.
    pub auto_retry_delay: Option<Duration>,
}

/// Parses an HTTP `Retry-After` header value as either RFC 9110 `delay-seconds`
/// or an RFC 9110 `HTTP-date` (IMF-fixdate, obsolete RFC 850, or `asctime()`).
///
/// Positive delays are clamped to [`MAX_RETRY_AFTER_SECONDS`]. HTTP-dates in
/// the past yield `delay = Duration::ZERO` and `reset_at = truncate_seconds(now)`.
#[must_use]
pub fn parse_retry_after(value: &str, now: DateTime<Utc>) -> Option<RetryAfter> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }

    let now_sec = truncate_seconds(now);

    if let Some(raw_secs) = parse_ascii_digits_saturating(trimmed) {
        let clamped = raw_secs.min(MAX_RETRY_AFTER_SECONDS);
        let reset_at = add_clamped_seconds(now_sec, clamped);
        return Some(RetryAfter {
            delay: Duration::from_secs(clamped),
            reset_at,
        });
    }

    let target = truncate_seconds(parse_http_date(trimmed, now_sec)?);
    let diff = target.signed_duration_since(now_sec).num_seconds();
    let clamped = if diff <= 0 {
        0
    } else {
        u64::try_from(diff)
            .unwrap_or(MAX_RETRY_AFTER_SECONDS)
            .min(MAX_RETRY_AFTER_SECONDS)
    };
    let reset_at = add_clamped_seconds(now_sec, clamped);
    Some(RetryAfter {
        delay: Duration::from_secs(clamped),
        reset_at,
    })
}

/// Parses GitHub's `X-RateLimit-Reset` header (non-negative Unix epoch seconds).
///
/// Future timestamps more than [`MAX_RETRY_AFTER_SECONDS`] ahead of `now` (or
/// overflowing `i64` / `DateTime<Utc>`) are clamped to `now + MAX_RETRY_AFTER_SECONDS`.
#[must_use]
pub fn parse_rate_limit_reset(value: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let trimmed = value.trim();
    let secs = parse_ascii_digits_saturating(trimmed)?;
    let now_sec = truncate_seconds(now);
    let max_reset = add_clamped_seconds(now_sec, MAX_RETRY_AFTER_SECONDS);
    let parsed = i64::try_from(secs)
        .ok()
        .and_then(|s| DateTime::from_timestamp(s, 0));
    match parsed {
        Some(ts) => Some(ts.min(max_reset)),
        None => Some(max_reset),
    }
}

/// Parses `X-RateLimit-Remaining` as a non-negative ASCII integer.
#[must_use]
pub fn parse_rate_limit_remaining(value: &str) -> Option<u64> {
    parse_ascii_digits_saturating(value.trim())
}

/// Extracts rate-limit information from a `403` or `429` response's headers.
///
/// Returns `None` for non-`403`/`429` responses and for `403` responses that
/// carry neither a valid `Retry-After` header nor `X-RateLimit-Remaining: 0`
/// (those remain permission errors, i.e. [`crate::error::GitHubError::Forbidden`]).
#[must_use]
pub fn extract_rate_limit_info(
    headers: &HeaderMap,
    status: u16,
    now: DateTime<Utc>,
) -> Option<RateLimitInfo> {
    if status != 403 && status != 429 {
        return None;
    }

    let retry_after = headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| parse_retry_after(s, now));
    let remaining_zero = headers
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_rate_limit_remaining)
        == Some(0);

    if status == 403 && retry_after.is_none() && !remaining_zero {
        return None;
    }

    let reset_header = headers
        .get("x-ratelimit-reset")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| parse_rate_limit_reset(s, now));

    let retry_after_delay = retry_after.map(|r| r.delay);
    let reset_at = retry_after.map(|r| r.reset_at).or(reset_header);
    let auto_retry_delay = retry_after_delay.filter(|&d| d <= MAX_AUTO_RETRY_AFTER);

    Some(RateLimitInfo {
        reset_at,
        retry_after_delay,
        auto_retry_delay,
    })
}

fn parse_ascii_digits_saturating(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut acc = 0u64;
    for b in s.bytes() {
        let digit = u64::from(b - b'0');
        acc = acc.saturating_mul(10).saturating_add(digit);
    }
    Some(acc)
}

fn add_clamped_seconds(now_sec: DateTime<Utc>, seconds: u64) -> DateTime<Utc> {
    let max_utc = truncate_seconds(DateTime::<Utc>::MAX_UTC);
    i64::try_from(seconds)
        .ok()
        .and_then(TimeDelta::try_seconds)
        .and_then(|delta| now_sec.checked_add_signed(delta))
        .map(truncate_seconds)
        .unwrap_or(max_utc)
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone as _, Timelike as _};

    use super::*;

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
    }

    #[test]
    fn retry_after_parses_delta_seconds_and_clamps_overflow() {
        let now = utc(2026, 12, 18, 12, 0, 0)
            .with_nanosecond(750_000_000)
            .unwrap();

        let zero = parse_retry_after("0", now).unwrap();
        assert_eq!(zero.delay, Duration::ZERO);
        assert_eq!(zero.reset_at, utc(2026, 12, 18, 12, 0, 0));

        let fifteen = parse_retry_after(" 15 ", now).unwrap();
        assert_eq!(fifteen.delay, Duration::from_secs(15));
        assert_eq!(fifteen.reset_at, utc(2026, 12, 18, 12, 0, 15));

        let huge = parse_retry_after("999999999999999999999999999999999", now).unwrap();
        assert_eq!(huge.delay, Duration::from_secs(MAX_RETRY_AFTER_SECONDS));
        assert_eq!(
            huge.reset_at,
            utc(2026, 12, 18, 12, 0, 0) + TimeDelta::days(31)
        );

        for bad in ["", "   ", "-5", "+5", "1.5", "10s", "abc", "5 6"] {
            assert_eq!(parse_retry_after(bad, now), None, "input={bad:?}");
        }
    }

    #[test]
    fn retry_after_parses_rfc9110_http_dates_and_handles_past_and_future() {
        let now = utc(2026, 12, 18, 12, 0, 0);

        // IMF-fixdate 12 seconds ahead.
        let imf = parse_retry_after("Fri, 18 Dec 2026 12:00:12 GMT", now).unwrap();
        assert_eq!(imf.delay, Duration::from_secs(12));
        assert_eq!(imf.reset_at, utc(2026, 12, 18, 12, 0, 12));

        // RFC 850 obsolete format.
        let rfc850 = parse_retry_after("Friday, 18-Dec-26 12:01:00 GMT", now).unwrap();
        assert_eq!(rfc850.delay, Duration::from_secs(60));
        assert_eq!(rfc850.reset_at, utc(2026, 12, 18, 12, 1, 0));

        // ANSI C asctime format.
        let asctime = parse_retry_after("Fri Dec  6 12:00:00 2026", now).unwrap();
        assert_eq!(asctime.delay, Duration::ZERO);
        assert_eq!(asctime.reset_at, now);

        let asctime_future = parse_retry_after("Fri Dec 18 12:00:05 2026", now).unwrap();
        assert_eq!(asctime_future.delay, Duration::from_secs(5));

        // Far future clamps to 31 days.
        let far = parse_retry_after("Fri, 31 Dec 9999 23:59:59 GMT", now).unwrap();
        assert_eq!(far.delay, Duration::from_secs(MAX_RETRY_AFTER_SECONDS));

        // Invalid dates rejected cleanly.
        for bad in [
            "Fri, 31 Feb 2026 12:00:00 GMT",
            "Fri, 18 Dec 2026 12:00:00 UTC",
            "Foo, 18 Dec 2026 12:00:00 GMT",
            "Fri, 18 Dec 2026 25:00:00 GMT",
            "Fri, 18 Foo 2026 12:00:00 GMT",
            "Friday, 18-Dec-2026 12:00:00 GMT",
        ] {
            assert_eq!(parse_retry_after(bad, now), None, "input={bad:?}");
        }
    }

    #[test]
    fn rate_limit_reset_parses_epoch_and_clamps_without_panic() {
        let now = utc(2026, 12, 18, 12, 0, 0);
        let target = now + TimeDelta::minutes(10);
        assert_eq!(
            parse_rate_limit_reset(&target.timestamp().to_string(), now),
            Some(target)
        );

        let past = utc(2020, 1, 1, 0, 0, 0);
        assert_eq!(
            parse_rate_limit_reset(&past.timestamp().to_string(), now),
            Some(past)
        );

        let huge = parse_rate_limit_reset("99999999999999999999999999", now).unwrap();
        assert_eq!(huge, now + TimeDelta::days(31));

        // Extreme `now = MAX_UTC` never panics.
        let near_max = DateTime::<Utc>::MAX_UTC;
        assert_eq!(
            parse_retry_after("60", near_max).unwrap().reset_at,
            truncate_seconds(near_max)
        );
        assert_eq!(
            parse_rate_limit_reset("99999999999999999999999999", near_max),
            Some(truncate_seconds(near_max))
        );

        assert_eq!(parse_rate_limit_reset("-1", now), None);
        assert_eq!(parse_rate_limit_reset("not-a-ts", now), None);
    }
}
