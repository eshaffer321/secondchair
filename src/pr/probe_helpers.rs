//! Pure signal filtering, cross-source precedence, and anchored template helpers
//! shared by remote PR adapters (`04 §1.2`).
//!
//! Performs zero I/O. Rate-limit matchers inspect **only** check-run
//! `name`/`output_title`, the **first non-empty line** of an issue comment, or
//! commit-status `description` — never `output_summary` or arbitrary comment
//! bodies — so bot-echoed code or PR text cannot spoof cooldowns.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::duration::parse_human_duration;
use crate::github::{GhActor, GhCheckRun, GhCommitStatus, GhIssueComment, GhPullReview};
use crate::pr::state::PendingReceipt;
use crate::pr::{AttemptDisposition, ProbeVerdict};
use crate::quota::truncate_seconds;

/// Truncates a UTC timestamp down to whole seconds (`nanosecond = 0`), matching
/// GitHub REST ISO 8601 timestamp granularity.
#[must_use]
pub fn floor_second(ts: DateTime<Utc>) -> DateTime<Utc> {
    truncate_seconds(ts)
}

/// Returns `true` if `actor` is a GitHub `Bot` whose login matches `bot_login`
/// (ASCII case-insensitive).
#[must_use]
pub fn is_bot_actor(actor: Option<&GhActor>, bot_login: &str) -> bool {
    !bot_login.is_empty()
        && actor.is_some_and(|a| a.user_type == "Bot" && a.login.eq_ignore_ascii_case(bot_login))
}

/// Returns `true` if `run` originates from `app_slug` and has name `check_name`
/// (both ASCII case-insensitive).
#[must_use]
pub fn is_matching_check_run_source(run: &GhCheckRun, app_slug: &str, check_name: &str) -> bool {
    !app_slug.is_empty()
        && !check_name.is_empty()
        && run
            .app
            .as_ref()
            .is_some_and(|a| a.slug.eq_ignore_ascii_case(app_slug))
        && run.name.eq_ignore_ascii_case(check_name)
}

/// Returns `true` if `status` was created by bot `bot_login` (ASCII
/// case-insensitive) with exact `context == status_context`.
#[must_use]
pub fn is_matching_commit_status_source(
    status: &GhCommitStatus,
    bot_login: &str,
    status_context: &str,
) -> bool {
    !status_context.is_empty()
        && is_bot_actor(status.creator.as_ref(), bot_login)
        && status.context == status_context
}

/// Returns `true` when `comment` passes authenticity, whole-second temporal, and
/// trigger-comment exclusion filters for `receipt` (`04 §1.2`).
#[must_use]
pub fn matches_issue_comment(
    comment: &GhIssueComment,
    receipt: &PendingReceipt,
    bot_login: &str,
) -> bool {
    if !is_bot_actor(comment.user.as_ref(), bot_login) {
        return false;
    }
    if floor_second(comment.created_at) < floor_second(receipt.dispatched_at) {
        return false;
    }
    if receipt.trigger_comment_id == Some(comment.id) {
        return false;
    }
    true
}

/// Returns the whole-second signal timestamp for `comment` (`floor(created_at)`).
#[must_use]
pub fn comment_signal_timestamp(comment: &GhIssueComment) -> DateTime<Utc> {
    floor_second(comment.created_at)
}

/// Returns `true` when `review` passes authenticity, `submitted_at`, exact
/// `commit_id == Some(receipt.sha)` (missing `commit_id` is rejected), and
/// `baseline_review_id` (`id > bid`) filters for `receipt` (`04 §1.2`).
#[must_use]
pub fn matches_pull_review(
    review: &GhPullReview,
    receipt: &PendingReceipt,
    bot_login: &str,
) -> bool {
    if !is_bot_actor(review.user.as_ref(), bot_login) {
        return false;
    }
    let Some(submitted_at) = review.submitted_at else {
        return false;
    };
    if floor_second(submitted_at) < floor_second(receipt.dispatched_at) {
        return false;
    }
    if review.commit_id.as_ref() != Some(&receipt.sha) {
        return false;
    }
    if let Some(bid) = receipt.baseline_review_id
        && review.id <= bid
    {
        return false;
    }
    true
}

/// Returns the whole-second signal timestamp for `review` (`floor(submitted_at)`).
#[must_use]
pub fn review_signal_timestamp(review: &GhPullReview) -> Option<DateTime<Utc>> {
    review.submitted_at.map(floor_second)
}

/// Returns `true` when `run` passes authenticity, `head_sha`, temporal, and
/// `baseline_check_run_id` filters for `receipt` (`04 §1.2`).
///
/// When `baseline_check_run_id == Some(bid)`, `bid` acts as an upper-bound
/// watermark covering all preexisting check runs (`id <= bid`, because `bid` is
/// captured as the maximum observed ID prior to re-dispatch — guaranteeing
/// every preexisting same-second run is excluded even without assuming GitHub
/// IDs are strictly monotonic, which remains unverified pending M0 in `05 §3`).
/// A run with `id <= bid` is still accepted if it was legitimately updated or
/// restarted strictly after dispatch (`floor(completed_at) > floor(dispatched_at)`,
/// or `floor(started_at) > floor(dispatched_at)` when still incomplete).
#[must_use]
pub fn matches_check_run(
    run: &GhCheckRun,
    receipt: &PendingReceipt,
    app_slug: &str,
    check_name: &str,
) -> bool {
    if !is_matching_check_run_source(run, app_slug, check_name) {
        return false;
    }
    if run.head_sha != receipt.sha {
        return false;
    }
    let dispatched = floor_second(receipt.dispatched_at);
    match run.completed_at {
        Some(completed) => {
            let completed_sec = floor_second(completed);
            if completed_sec < dispatched {
                return false;
            }
            if let Some(bid) = receipt.baseline_check_run_id
                && run.id <= bid
                && completed_sec <= dispatched
            {
                return false;
            }
            true
        }
        None => {
            if let Some(started) = run.started_at
                && floor_second(started) < dispatched
            {
                return false;
            }
            if let Some(bid) = receipt.baseline_check_run_id
                && run.id <= bid
                && run.started_at.is_none_or(|s| floor_second(s) <= dispatched)
            {
                return false;
            }
            true
        }
    }
}

/// Returns the whole-second signal timestamp for `run`
/// (`completed_at.or(started_at)`).
#[must_use]
pub fn check_run_signal_timestamp(run: &GhCheckRun) -> Option<DateTime<Utc>> {
    run.completed_at.or(run.started_at).map(floor_second)
}

/// Returns `true` when `status` passes authenticity, `sha`, temporal, and
/// `baseline_status_id` filters for `receipt` (`04 §1.2`).
///
/// When `baseline_status_id == Some(bid)`, any preexisting status (`id <= bid`,
/// captured as the maximum observed ID prior to re-dispatch; full ID
/// monotonicity remains unverified pending M0 in `05 §3`) is accepted only if
/// `floor(updated_at) > floor(dispatched_at)`.
#[must_use]
pub fn matches_commit_status(
    status: &GhCommitStatus,
    receipt: &PendingReceipt,
    bot_login: &str,
    status_context: &str,
) -> bool {
    if !is_matching_commit_status_source(status, bot_login, status_context) {
        return false;
    }
    if status.sha != receipt.sha {
        return false;
    }
    let dispatched = floor_second(receipt.dispatched_at);
    let updated = floor_second(status.updated_at);
    if updated < dispatched {
        return false;
    }
    if let Some(bid) = receipt.baseline_status_id
        && status.id <= bid
        && updated <= dispatched
    {
        return false;
    }
    true
}

/// Returns the whole-second signal timestamp for `status` (`floor(updated_at)`).
#[must_use]
pub fn commit_status_signal_timestamp(status: &GhCommitStatus) -> DateTime<Utc> {
    floor_second(status.updated_at)
}

/// GitHub endpoint that produced a probe signal.
///
/// GitHub issues numeric entity IDs from independent sequences per endpoint, so
/// numeric `id` is compared **only** within the same endpoint (`04 §1.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignalSource {
    IssueComment,
    PullReview,
    CheckRun,
    CommitStatus,
}

impl SignalSource {
    const fn index(self) -> usize {
        match self {
            Self::IssueComment => 0,
            Self::PullReview => 1,
            Self::CheckRun => 2,
            Self::CommitStatus => 3,
        }
    }
}

/// Candidate probe verdict paired with its originating endpoint, numeric entity
/// ID, and whole-second signal timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedSignal {
    pub source: SignalSource,
    pub id: u64,
    /// Whole-second UTC signal timestamp (`None` only for queued check runs
    /// lacking both `completed_at` and `started_at`).
    pub timestamp: Option<DateTime<Utc>>,
    pub verdict: ProbeVerdict,
}

/// Returns the precedence rank of `verdict` (`0` = highest priority) per `04 §1.2`:
/// `QuotaDenied` → `Succeeded` → `NoOp` → `Ineligible` → `TransientFailure` →
/// `ConfigError` → `Uncertain` → `InProgress` (with `Waiting` last).
#[must_use]
pub const fn disposition_rank(verdict: &ProbeVerdict) -> u8 {
    match verdict {
        ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied { .. }) => 0,
        ProbeVerdict::Resolved(AttemptDisposition::Succeeded { .. }) => 1,
        ProbeVerdict::Resolved(AttemptDisposition::NoOp { .. }) => 2,
        ProbeVerdict::Resolved(AttemptDisposition::Ineligible { .. }) => 3,
        ProbeVerdict::Resolved(AttemptDisposition::TransientFailure { .. }) => 4,
        ProbeVerdict::Resolved(AttemptDisposition::ConfigError { .. }) => 5,
        ProbeVerdict::Resolved(AttemptDisposition::Uncertain { .. }) => 6,
        ProbeVerdict::InProgress { .. } => 7,
        ProbeVerdict::Waiting => 8,
    }
}

/// Compares two signals from the **same** endpoint at the same whole second,
/// placing the newest (highest numeric `id`) first.
///
/// If two entries unexpectedly share the exact same `id`, breaks the tie by
/// [`disposition_rank`] ascending.
#[must_use]
pub fn compare_same_source_tie(a: &RankedSignal, b: &RankedSignal) -> Ordering {
    b.id.cmp(&a.id)
        .then_with(|| disposition_rank(&a.verdict).cmp(&disposition_rank(&b.verdict)))
}

/// Compares per-endpoint winning signals at the same whole second across
/// different endpoints, placing the higher-precedence disposition first.
///
/// Numeric `id` is intentionally never inspected across different endpoints;
/// ties on both timestamp and [`disposition_rank`] are broken deterministically
/// by [`SignalSource`].
#[must_use]
pub fn compare_cross_source_winners(a: &RankedSignal, b: &RankedSignal) -> Ordering {
    disposition_rank(&a.verdict)
        .cmp(&disposition_rank(&b.verdict))
        .then_with(|| a.source.cmp(&b.source))
}

/// Sorts `signals` in place using two-phase resolution (`04 §1.2`) so the
/// winning signal is at index `0` without ever introducing non-transitive
/// pairwise cycles or comparing numeric IDs across endpoints:
///
/// 1. Group signals by `(floor_second(timestamp), source)` and resolve each
///    same-endpoint, same-second bucket by descending numeric `id` first
///    ([`compare_same_source_tie`]), selecting the bucket's newest signal as its
///    representative winner.
/// 2. Order buckets by whole-second `timestamp` descending (`Some(newer)`
///    before `Some(older)` before `None`), then break exact-second ties across
///    different endpoints by each bucket winner's [`disposition_rank`] ascending
///    (and [`SignalSource`] ascending for determinism; never numeric `id`).
pub fn sort_signals(signals: &mut [RankedSignal]) {
    if signals.len() <= 1 {
        return;
    }

    let mut groups: BTreeMap<(Option<DateTime<Utc>>, SignalSource), Vec<RankedSignal>> =
        BTreeMap::new();
    for sig in signals.iter() {
        let key = (sig.timestamp.map(floor_second), sig.source);
        groups.entry(key).or_default().push(sig.clone());
    }

    let mut buckets: Vec<(Option<DateTime<Utc>>, Vec<RankedSignal>)> = groups
        .into_iter()
        .map(|((ts, _source), mut items)| {
            items.sort_by(compare_same_source_tie);
            (ts, items)
        })
        .collect();

    buckets.sort_by(|(a_ts, a_items), (b_ts, b_items)| {
        b_ts.cmp(a_ts)
            .then_with(|| compare_cross_source_winners(&a_items[0], &b_items[0]))
    });

    let mut out = 0usize;
    for (_, items) in buckets {
        for item in items {
            signals[out] = item;
            out += 1;
        }
    }
}

/// Selects the highest-priority [`ProbeVerdict`] from `signals`, or
/// [`ProbeVerdict::Waiting`] when empty.
///
/// Always agrees with `sort_signals` followed by taking index `0`: resolves the
/// newest (highest `id`) signal per endpoint at the maximum whole-second
/// timestamp, then picks the winning endpoint by [`disposition_rank`] (and
/// [`SignalSource`] for determinism).
#[must_use]
pub fn select_winning_verdict(signals: &[RankedSignal]) -> ProbeVerdict {
    let mut best_ts: Option<Option<DateTime<Utc>>> = None;
    let mut best_per_source: [Option<&RankedSignal>; 4] = [None; 4];

    for sig in signals {
        let ts = sig.timestamp.map(floor_second);
        match best_ts {
            None => {
                best_ts = Some(ts);
            }
            Some(current) => match ts.cmp(&current) {
                Ordering::Less => continue,
                Ordering::Equal => {}
                Ordering::Greater => {
                    best_ts = Some(ts);
                    best_per_source = [None; 4];
                }
            },
        }
        let slot = &mut best_per_source[sig.source.index()];
        if slot.is_none_or(|prev| compare_same_source_tie(sig, prev) == Ordering::Less) {
            *slot = Some(sig);
        }
    }

    best_per_source
        .into_iter()
        .flatten()
        .min_by(|a, b| compare_cross_source_winners(a, b))
        .map_or(ProbeVerdict::Waiting, |sig| sig.verdict.clone())
}

// --- Anchored template matching (prompt-injection defense) ---

/// Returns the first non-empty line of `text` (trimmed of leading/trailing
/// whitespace), or `None` if `text` is empty or whitespace-only.
#[must_use]
pub fn first_non_empty_line(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|line| !line.is_empty())
}

/// Returns `true` when trimmed `text` equals trimmed `expected` (ASCII
/// case-insensitive). Empty `expected` never matches.
#[must_use]
pub fn matches_anchored_exact(text: &str, expected: &str) -> bool {
    let pat = expected.trim();
    !pat.is_empty() && text.trim().eq_ignore_ascii_case(pat)
}

/// Returns `true` when trimmed `text` starts with trimmed `prefix` (ASCII
/// case-insensitive).
///
/// If `prefix` ends with an ASCII alphanumeric byte and `text` continues past
/// `prefix`, the following byte must not be ASCII alphanumeric (so
/// `"rate limit"` matches `"rate limit:"` and `"rate limit reached"` but not
/// `"rate limitation"`). Empty `prefix` never matches.
#[must_use]
pub fn matches_anchored_prefix(text: &str, prefix: &str) -> bool {
    let trimmed = text.trim();
    let pat = prefix.trim();
    if pat.is_empty() {
        return false;
    }
    let Some(head) = trimmed.get(..pat.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(pat) {
        return false;
    }
    if pat.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
        && let Some(&next) = trimmed.as_bytes().get(pat.len())
        && next.is_ascii_alphanumeric()
    {
        return false;
    }
    true
}

/// Returns `true` when trimmed `text` matches any entry in `prefixes` via
/// [`matches_anchored_prefix`].
#[must_use]
pub fn matches_any_anchored_prefix(text: &str, prefixes: &[&str]) -> bool {
    prefixes
        .iter()
        .any(|prefix| matches_anchored_prefix(text, prefix))
}

/// Inspects **only** `run.name` and `run.output_title` (never `output_summary`)
/// against anchored `prefixes`, returning the first matching string.
#[must_use]
pub fn check_run_matched_header<'a>(run: &'a GhCheckRun, prefixes: &[&str]) -> Option<&'a str> {
    if matches_any_anchored_prefix(&run.name, prefixes) {
        return Some(run.name.trim());
    }
    if let Some(ref title) = run.output_title
        && matches_any_anchored_prefix(title, prefixes)
    {
        return Some(title.trim());
    }
    None
}

/// Returns `true` if `run.name` or `run.output_title` matches any anchored
/// prefix in `prefixes`. Never inspects `run.output_summary`.
#[must_use]
pub fn check_run_header_matches_any(run: &GhCheckRun, prefixes: &[&str]) -> bool {
    check_run_matched_header(run, prefixes).is_some()
}

/// Inspects **only** the first non-empty line of `comment.body` against anchored
/// `prefixes`, returning that line when it matches.
#[must_use]
pub fn issue_comment_matched_first_line<'a>(
    comment: &'a GhIssueComment,
    prefixes: &[&str],
) -> Option<&'a str> {
    let line = first_non_empty_line(&comment.body)?;
    matches_any_anchored_prefix(line, prefixes).then_some(line)
}

/// Returns `true` if the first non-empty line of `comment.body` matches any
/// anchored prefix in `prefixes`. Never inspects later lines.
#[must_use]
pub fn issue_comment_first_line_matches_any(comment: &GhIssueComment, prefixes: &[&str]) -> bool {
    issue_comment_matched_first_line(comment, prefixes).is_some()
}

/// Inspects **only** `status.description` against anchored `prefixes`, returning
/// the trimmed description when it matches.
#[must_use]
pub fn commit_status_matched_description<'a>(
    status: &'a GhCommitStatus,
    prefixes: &[&str],
) -> Option<&'a str> {
    let desc = status.description.as_deref()?.trim();
    matches_any_anchored_prefix(desc, prefixes).then_some(desc)
}

/// Returns `true` if `status.description` matches any anchored prefix in
/// `prefixes`.
#[must_use]
pub fn commit_status_description_matches_any(status: &GhCommitStatus, prefixes: &[&str]) -> bool {
    commit_status_matched_description(status, prefixes).is_some()
}

/// Parses a clamped `retry_after` duration from the first non-empty line of
/// `comment.body`, **only** when that line matches an anchored template in
/// `prefixes` (`04 §1.2`–`§1.3`).
#[must_use]
pub fn parse_retry_after_from_comment(
    comment: &GhIssueComment,
    prefixes: &[&str],
) -> Option<Duration> {
    let line = issue_comment_matched_first_line(comment, prefixes)?;
    parse_human_duration(line)
}

/// Parses a clamped `retry_after` duration from `run.name` or
/// `run.output_title` (never `output_summary`), **only** when it matches an
/// anchored template in `prefixes`.
#[must_use]
pub fn parse_retry_after_from_check_run(run: &GhCheckRun, prefixes: &[&str]) -> Option<Duration> {
    let header = check_run_matched_header(run, prefixes)?;
    parse_human_duration(header)
}

/// Parses a clamped `retry_after` duration from `status.description`, **only**
/// when it matches an anchored template in `prefixes`.
#[must_use]
pub fn parse_retry_after_from_commit_status(
    status: &GhCommitStatus,
    prefixes: &[&str],
) -> Option<Duration> {
    let desc = commit_status_matched_description(status, prefixes)?;
    parse_human_duration(desc)
}
