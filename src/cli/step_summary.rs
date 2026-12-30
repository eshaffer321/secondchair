//! Pure-Rust GitHub Actions step-summary (`GITHUB_STEP_SUMMARY`) Markdown renderer
//! and fail-open verified appender.
//!
//! Renders four compact, escaped Markdown sections from a [`RemoteStatusReport`]
//! and the command's execution outcome, omitting raw PR author logins and
//! secrets. Writes occur only when `GITHUB_ACTIONS=true`, and any validation or
//! I/O error emits a sanitized `tracing::warn!` without altering CLI exit codes
//! or `--json` output.

use std::fmt::Write as _;
use std::path::Path;

use tracing::warn;

use crate::cli::output::{
    ASCII_GAUGE_WIDTH, RemoteResetReport, RemoteStatusReport, fmt_age_cell, fmt_bps_pct,
    fmt_compact_duration, fmt_next_slot_cell, fmt_ratio, fmt_remote_breaker,
    fmt_remote_budget_line, fmt_ts, format_pr_skip_reason, format_sanitized_disposition,
    render_ascii_byte_gauge,
};
use crate::env::EnvLookup;
use crate::fs_guard::{FsGuardError, append_verified_file};
use crate::pr::compact::BudgetWarningLevel;
use crate::pr::github_var::is_github_actions;
use crate::pr::{
    DispatchReport, ReconcileBatchReport, ReconcileOutcome, ReconcileSettlement, SkippedProvider,
};
use crate::types::{AttemptStatus, ProviderKind, ProviderName};

/// Environment variable pointing to the GitHub Actions job summary Markdown file.
pub const GITHUB_STEP_SUMMARY_ENV: &str = "GITHUB_STEP_SUMMARY";

/// Execution outcome appended as the fourth section of the step summary.
#[derive(Debug, Clone, Copy)]
pub enum StepSummaryOutcome<'a> {
    Dispatch {
        report: &'a DispatchReport,
        fail_on_exhausted: bool,
        dry_run: bool,
    },
    Reconcile {
        outcome: &'a ReconcileOutcome,
        dry_run: bool,
    },
    ReconcileBatch {
        report: &'a ReconcileBatchReport,
        dry_run: bool,
    },
    Reset(&'a RemoteResetReport),
    Status,
}

impl StepSummaryOutcome<'_> {
    const fn command_label(self) -> &'static str {
        match self {
            Self::Dispatch { .. } => "dispatch",
            Self::Reconcile { .. } | Self::ReconcileBatch { .. } => "reconcile",
            Self::Reset(_) => "reset",
            Self::Status => "status",
        }
    }

    const fn is_dry_run(self) -> bool {
        match self {
            Self::Dispatch {
                report, dry_run, ..
            } => {
                dry_run
                    || matches!(
                        report,
                        DispatchReport::DryRunSelected { .. }
                            | DispatchReport::DryRunAllExhausted { .. }
                    )
            }
            Self::Reconcile { dry_run, .. } | Self::ReconcileBatch { dry_run, .. } => dry_run,
            Self::Reset(_) | Self::Status => false,
        }
    }
}

/// Sanitizes dynamic text for safe embedding inside GitHub-Flavored Markdown
/// tables and inline summaries.
///
/// Collapses `\r`, `\n`, `\r\n`, and `\t` to a single space, strips all other
/// ASCII control characters (`< 0x20` and `0x7F`), and escapes `&`, `<`, `>`,
/// `\`, `|`, and `` ` `` so table structure cannot break and raw HTML cannot be
/// injected.
#[must_use]
pub fn escape_markdown_cell(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_was_cr = false;
    for ch in input.chars() {
        match ch {
            '\r' => {
                out.push(' ');
                prev_was_cr = true;
            }
            '\n' => {
                if !prev_was_cr {
                    out.push(' ');
                }
                prev_was_cr = false;
            }
            '\t' => {
                out.push(' ');
                prev_was_cr = false;
            }
            c if c.is_ascii_control() => {
                prev_was_cr = false;
            }
            '&' => {
                out.push_str("&amp;");
                prev_was_cr = false;
            }
            '<' => {
                out.push_str("&lt;");
                prev_was_cr = false;
            }
            '>' => {
                out.push_str("&gt;");
                prev_was_cr = false;
            }
            '\\' => {
                out.push_str("\\\\");
                prev_was_cr = false;
            }
            '|' => {
                out.push_str("\\|");
                prev_was_cr = false;
            }
            '`' => {
                out.push_str("\\`");
                prev_was_cr = false;
            }
            other => {
                out.push(other);
                prev_was_cr = false;
            }
        }
    }
    out
}

/// Renders a concise four-section Markdown report from `report` and `outcome`.
// WHY: Reusing `RemoteStatusReport` populated via `pub(crate)` `*_with_state`
// wrappers and lazy `build_remote_status_report(..., Vec::new())` guarantees
// exact parity with `status --repo` wire-byte accounting, budget warnings,
// compaction tier, next-slot ETA, and overdue-pending logic with zero extra API
// calls, clones, or locks. Storing `PrState` behind a `Mutex` in
// `GithubActionsVarStore` or threading it through `CommandExecution` /
// `render_outcome` was rejected as unnecessary locking and signature churn.
#[must_use]
pub fn render_step_summary(report: &RemoteStatusReport, outcome: StepSummaryOutcome<'_>) -> String {
    let mut out = String::new();
    let dry_run = outcome.is_dry_run();
    let dry_run_badge = if dry_run { " [dry-run]" } else { "" };

    let _ = writeln!(
        out,
        "### secondchair {} — {}{dry_run_badge}",
        outcome.command_label(),
        escape_markdown_cell(report.repo.as_str())
    );
    out.push('\n');

    write_budget_section(&mut out, report, dry_run);
    out.push('\n');
    write_providers_section(&mut out, report);
    out.push('\n');
    write_pending_section(&mut out, report);
    out.push('\n');
    write_outcome_section(&mut out, outcome);
    out.push('\n');

    out
}

/// Appends the rendered step summary to `GITHUB_STEP_SUMMARY` when running in
/// GitHub Actions (`GITHUB_ACTIONS=true`), failing open with sanitized warnings.
pub fn write_step_summary_if_ci(
    env: &dyn EnvLookup,
    report: &RemoteStatusReport,
    outcome: StepSummaryOutcome<'_>,
) {
    if !is_github_actions(env) {
        return;
    }
    let Some(raw_path) = env.get(GITHUB_STEP_SUMMARY_ENV) else {
        warn!(
            reason = "missing_or_empty_path",
            "skipping step summary: GITHUB_STEP_SUMMARY is unset or empty"
        );
        return;
    };
    if raw_path.is_empty() {
        warn!(
            reason = "missing_or_empty_path",
            "skipping step summary: GITHUB_STEP_SUMMARY is unset or empty"
        );
        return;
    }
    if raw_path.contains(['\0', '\r', '\n']) {
        warn!(
            reason = "invalid_path_characters",
            "skipping step summary: GITHUB_STEP_SUMMARY contains invalid control characters"
        );
        return;
    }
    let path = Path::new(&raw_path);
    if !path.is_absolute() {
        warn!(
            reason = "relative_path",
            "skipping step summary: GITHUB_STEP_SUMMARY must be an absolute path"
        );
        return;
    }

    let markdown = render_step_summary(report, outcome);
    if let Err(err) = append_verified_file(path, markdown.as_bytes()) {
        warn_fs_guard_error(&err);
    }
}

fn warn_fs_guard_error(err: &FsGuardError) {
    match err {
        FsGuardError::SymlinkRefused { .. } => {
            warn!(
                reason = "symlink_refused",
                "skipping step summary: refusing to follow symlink target"
            );
        }
        FsGuardError::NotRegularFile { .. } => {
            warn!(
                reason = "not_regular_file",
                "skipping step summary: target is not a regular file"
            );
        }
        FsGuardError::NotDirectory { .. } => {
            warn!(
                reason = "parent_not_directory",
                "skipping step summary: target parent is not a directory"
            );
        }
        FsGuardError::TooLarge { .. } => {
            warn!(
                reason = "too_large",
                "skipping step summary: target exceeded size limit"
            );
        }
        FsGuardError::NotFound { .. } => {
            warn!(
                reason = "not_found",
                "skipping step summary: target path or parent directory does not exist"
            );
        }
        FsGuardError::Io { source, .. } => {
            warn!(
                reason = "io_error",
                io_kind = ?source.kind(),
                "skipping step summary: failed to append Markdown report"
            );
        }
    }
}

const fn budget_warning_label(level: BudgetWarningLevel) -> &'static str {
    match level {
        BudgetWarningLevel::None => "none",
        BudgetWarningLevel::Warning => "warning",
        BudgetWarningLevel::Critical => "critical",
    }
}

fn write_budget_section(out: &mut String, report: &RemoteStatusReport, dry_run: bool) {
    out.push_str("#### State Budget\n\n");
    let revision_text = match report.updated_at {
        Some(updated_at) => format!(
            "rev {} (updated {})",
            report.revision,
            escape_markdown_cell(&fmt_ts(updated_at))
        ),
        None => "not yet created".to_owned(),
    };
    let gauge = render_ascii_byte_gauge(
        report.state_bytes,
        report.submitting_limit_bytes,
        ASCII_GAUGE_WIDTH,
    );
    let projected = match report.projected_compacted_bytes {
        Some(bytes) => format!(" (projected {bytes} B)"),
        None => String::new(),
    };
    let dry_run_line = if dry_run { " · mode: dry-run" } else { "" };

    let usage_text = if report.submitting_limit_bytes == 0 && report.state_bytes > 0 {
        format!("over 0 B submitting limit ({} B used)", report.state_bytes)
    } else {
        fmt_bps_pct(report.submitting_usage_bps)
    };

    let _ = writeln!(
        out,
        "- Variable: `{}` · {revision_text}{dry_run_line}",
        escape_markdown_cell(&report.variable_name)
    );
    let _ = writeln!(
        out,
        "- Size: `{gauge}` {} / {} B (submitting limit {} B, {} · warning: `{}`)",
        report.state_bytes,
        report.max_bytes,
        report.submitting_limit_bytes,
        escape_markdown_cell(&usage_text),
        budget_warning_label(report.budget_warning_level)
    );
    let _ = writeln!(
        out,
        "- Compaction tier: `{}`{projected}",
        escape_markdown_cell(report.compaction_tier.as_str())
    );
    let _ = writeln!(
        out,
        "- {}",
        escape_markdown_cell(&fmt_remote_budget_line(report))
    );
}

fn write_providers_section(out: &mut String, report: &RemoteStatusReport) {
    out.push_str("#### Providers\n\n");
    if report.providers.is_empty() {
        out.push_str("No PR providers configured.\n");
        return;
    }

    out.push_str(
        "| Provider | Kind | Enabled | 1h | 7d | Monthly | Timeouts | Next slot | Last dispatch | Last ok | Breaker |\n",
    );
    out.push_str(
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n",
    );
    for entry in &report.providers {
        let provider = escape_markdown_cell(entry.provider.as_str());
        let kind = escape_markdown_cell(entry.kind.map_or("-", ProviderKind::as_str));
        let enabled = match entry.enabled {
            Some(true) => "yes",
            Some(false) => "no",
            None => "-",
        };
        let hourly = escape_markdown_cell(&fmt_ratio(entry.hourly_count, entry.hourly_cap));
        let rolling_7d =
            escape_markdown_cell(&fmt_ratio(entry.rolling_7d_count, entry.rolling_7d_cap));
        let monthly =
            escape_markdown_cell(&fmt_ratio(entry.monthly_count as usize, entry.monthly_cap));
        let timeouts = format!(
            "{}/{}",
            entry.consecutive_timeouts, entry.timeout_breaker_threshold
        );
        let next_slot = escape_markdown_cell(&fmt_next_slot_cell(
            entry.enabled == Some(false),
            entry.next_slot_blocked_indefinitely,
            entry.next_slot_at,
            entry.next_slot_in_seconds,
        ));
        let last_dispatch = escape_markdown_cell(&fmt_age_cell(entry.last_dispatched_age_seconds));
        let last_ok = escape_markdown_cell(&fmt_age_cell(entry.last_succeeded_age_seconds));
        // `fmt_remote_breaker` intentionally emits only author-cooldown counts/expiries.
        let breaker = escape_markdown_cell(&fmt_remote_breaker(entry));

        let _ = writeln!(
            out,
            "| {provider} | {kind} | {enabled} | {hourly} | {rolling_7d} | {monthly} | {timeouts} | {next_slot} | {last_dispatch} | {last_ok} | {breaker} |"
        );
    }
}

const fn attempt_status_label(status: AttemptStatus) -> &'static str {
    match status {
        AttemptStatus::Submitting => "Submitting",
        AttemptStatus::Pending => "Pending",
        AttemptStatus::Unconfirmed => "Unconfirmed",
    }
}

fn write_pending_section(out: &mut String, report: &RemoteStatusReport) {
    out.push_str("#### Active Pending Receipts\n\n");
    if report.pending_dispatches.is_empty() {
        out.push_str("No active pending receipts.\n");
        return;
    }

    out.push_str("| PR | SHA | Provider | Status | Attempt | Age | Overdue |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for pending in &report.pending_dispatches {
        let receipt = &pending.receipt;
        let age = match pending.in_progress_age_seconds {
            Some(in_prog) => format!(
                "{} (in progress {})",
                fmt_compact_duration(pending.age_seconds),
                fmt_compact_duration(in_prog)
            ),
            None => fmt_compact_duration(pending.age_seconds),
        };
        let overdue = if pending.overdue {
            format!(
                "OVERDUE (>= {})",
                fmt_compact_duration(pending.timeout_seconds)
            )
        } else {
            "no".to_owned()
        };
        // Intentionally omits `receipt.pr_author`.
        let _ = writeln!(
            out,
            "| #{} | {} | {} | {} | {} | {} | {} |",
            receipt.pr_number,
            escape_markdown_cell(receipt.sha.short()),
            escape_markdown_cell(receipt.provider.as_str()),
            attempt_status_label(receipt.status),
            receipt.attempt,
            escape_markdown_cell(&age),
            escape_markdown_cell(&overdue)
        );
    }
}

fn write_outcome_section(out: &mut String, outcome: StepSummaryOutcome<'_>) {
    out.push_str("#### Execution & Cascade Trace\n\n");
    match outcome {
        StepSummaryOutcome::Dispatch {
            report,
            fail_on_exhausted,
            ..
        } => {
            write_dispatch_trace(out, report, "", fail_on_exhausted);
        }
        StepSummaryOutcome::Reconcile { outcome, dry_run } => {
            if dry_run {
                out.push_str("- Dry-run reconcile (no remote writes or triggers).\n");
            }
            write_reconcile_trace(out, outcome);
        }
        StepSummaryOutcome::ReconcileBatch { report, dry_run } => {
            if dry_run {
                out.push_str("- Dry-run reconcile batch (no remote writes or triggers).\n");
            }
            if report.results.is_empty() && report.errors.is_empty() {
                out.push_str("- No matching pending dispatches.\n");
            }
            for item in &report.results {
                write_reconcile_trace(out, item);
            }
            for err in &report.errors {
                let provider = err.provider.as_ref().map_or_else(String::new, |p| {
                    format!(" ({})", escape_markdown_cell(p.as_str()))
                });
                let _ = writeln!(
                    out,
                    "- Error PR #{}{provider}: {}",
                    err.pr_number,
                    escape_markdown_cell(&err.message)
                );
            }
        }
        StepSummaryOutcome::Reset(report) => {
            let scope = report.provider.as_ref().map_or_else(
                || "all providers".to_owned(),
                |p| format!("provider {}", escape_markdown_cell(p.as_str())),
            );
            if !report.changed {
                let _ = writeln!(
                    out,
                    "- No breakers or pending receipts cleared ({scope}, clear_pending={}).",
                    report.clear_pending
                );
            } else {
                let breakers = if report.cleared_breakers.is_empty() {
                    "none".to_owned()
                } else {
                    report
                        .cleared_breakers
                        .iter()
                        .map(|p: &ProviderName| escape_markdown_cell(p.as_str()))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                // Intentionally emits only the count of cleared pending receipts (no `pr_author`).
                let _ = writeln!(
                    out,
                    "- Reset complete ({scope}, clear_pending={}): cleared breakers [{breakers}], cleared {} pending receipt(s).",
                    report.clear_pending,
                    report.cleared_pending.len()
                );
            }
        }
        StepSummaryOutcome::Status => {
            out.push_str("- Read-only status snapshot.\n");
        }
    }
}

fn write_dispatch_trace(
    out: &mut String,
    report: &DispatchReport,
    prefix: &str,
    fail_on_exhausted: bool,
) {
    match report {
        DispatchReport::Skipped { pr_number, reason } => {
            let _ = writeln!(
                out,
                "- {prefix}Skipped PR #{pr_number}: {}",
                escape_markdown_cell(reason)
            );
        }
        DispatchReport::AlreadyPending { receipt } => {
            let _ = writeln!(
                out,
                "- {prefix}Already pending PR #{} ({}): {} ({}, attempt {})",
                receipt.pr_number,
                escape_markdown_cell(receipt.sha.short()),
                escape_markdown_cell(receipt.provider.as_str()),
                attempt_status_label(receipt.status),
                receipt.attempt
            );
        }
        DispatchReport::AlreadyCompleted {
            pr_number,
            sha,
            provider,
        } => {
            let _ = writeln!(
                out,
                "- {prefix}Already completed PR #{pr_number} ({}): {}",
                escape_markdown_cell(sha.short()),
                escape_markdown_cell(provider.as_str())
            );
        }
        DispatchReport::Dispatched {
            receipt,
            superseded,
            skipped,
        } => {
            let extra = if superseded.is_some() {
                " (superseded previous SHA)"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "- {prefix}Dispatched PR #{} ({}) to {} (attempt {}{extra})",
                receipt.pr_number,
                escape_markdown_cell(receipt.sha.short()),
                escape_markdown_cell(receipt.provider.as_str()),
                receipt.attempt
            );
            write_skipped_markdown(out, skipped);
        }
        DispatchReport::Unconfirmed {
            receipt,
            reason,
            skipped,
        } => {
            let _ = writeln!(
                out,
                "- {prefix}Unconfirmed PR #{} ({}) to {} (attempt {}): {}",
                receipt.pr_number,
                escape_markdown_cell(receipt.sha.short()),
                escape_markdown_cell(receipt.provider.as_str()),
                receipt.attempt,
                escape_markdown_cell(reason)
            );
            write_skipped_markdown(out, skipped);
        }
        DispatchReport::AllExhausted {
            pr_number,
            sha,
            notified,
            skipped,
        } => {
            let exit_note = if fail_on_exhausted {
                ", exit_code=6"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "- {prefix}All providers exhausted for PR #{pr_number} ({}, notified={notified}{exit_note})",
                escape_markdown_cell(sha.short())
            );
            write_skipped_markdown(out, skipped);
        }
        DispatchReport::DryRunSelected {
            provider,
            attempt,
            would_supersede,
            skipped,
        } => {
            let _ = writeln!(
                out,
                "- {prefix}Dry-run selected {} (attempt {attempt}, would_supersede={would_supersede})",
                escape_markdown_cell(provider.as_str())
            );
            write_skipped_markdown(out, skipped);
        }
        DispatchReport::DryRunAllExhausted { skipped } => {
            let exit_note = if fail_on_exhausted {
                " (exit_code=6)"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "- {prefix}Dry-run: all configured providers exhausted{exit_note}"
            );
            write_skipped_markdown(out, skipped);
        }
    }
}

fn write_reconcile_trace(out: &mut String, outcome: &ReconcileOutcome) {
    match &outcome.settlement {
        ReconcileSettlement::NoPending => {
            out.push_str("- No pending dispatch.\n");
        }
        ReconcileSettlement::Waiting {
            pr_number,
            sha,
            provider,
            elapsed_seconds,
        } => {
            let _ = writeln!(
                out,
                "- PR #{pr_number} ({}): waiting on {} ({})",
                escape_markdown_cell(sha.short()),
                escape_markdown_cell(provider.as_str()),
                escape_markdown_cell(&fmt_compact_duration(*elapsed_seconds))
            );
        }
        ReconcileSettlement::InProgress {
            pr_number,
            sha,
            provider,
            evidence,
        } => {
            let _ = writeln!(
                out,
                "- PR #{pr_number} ({}): in progress on {} ({})",
                escape_markdown_cell(sha.short()),
                escape_markdown_cell(provider.as_str()),
                escape_markdown_cell(evidence)
            );
        }
        ReconcileSettlement::DeferredPollIncomplete {
            pr_number,
            sha,
            provider,
            reason,
        } => {
            let _ = writeln!(
                out,
                "- PR #{pr_number} ({}): deferred {} ({})",
                escape_markdown_cell(sha.short()),
                escape_markdown_cell(provider.as_str()),
                escape_markdown_cell(reason)
            );
        }
        ReconcileSettlement::Adopted { receipt } => {
            let _ = writeln!(
                out,
                "- PR #{} ({}): adopted marker for {} (attempt {})",
                receipt.pr_number,
                escape_markdown_cell(receipt.sha.short()),
                escape_markdown_cell(receipt.provider.as_str()),
                receipt.attempt
            );
        }
        ReconcileSettlement::Evicted {
            pr_number,
            sha,
            provider,
            reason,
        } => {
            let _ = writeln!(
                out,
                "- PR #{pr_number} ({}): evicted {} ({})",
                escape_markdown_cell(sha.short()),
                escape_markdown_cell(provider.as_str()),
                escape_markdown_cell(reason)
            );
        }
        ReconcileSettlement::Resolved {
            pr_number,
            sha,
            provider,
            disposition,
        } => {
            let _ = writeln!(
                out,
                "- PR #{pr_number} ({}): resolved {} ({})",
                escape_markdown_cell(sha.short()),
                escape_markdown_cell(provider.as_str()),
                escape_markdown_cell(&format_sanitized_disposition(disposition))
            );
        }
        ReconcileSettlement::TimedOut {
            pr_number,
            sha,
            provider,
            breaker_tripped,
        } => {
            let _ = writeln!(
                out,
                "- PR #{pr_number} ({}): timed out {} (breaker_tripped={breaker_tripped})",
                escape_markdown_cell(sha.short()),
                escape_markdown_cell(provider.as_str())
            );
        }
    }
    if let Some(cascade) = &outcome.cascade {
        write_dispatch_trace(out, cascade, "cascade -> ", false);
    }
}

fn write_skipped_markdown(out: &mut String, skipped: &[SkippedProvider]) {
    for entry in skipped {
        let _ = writeln!(
            out,
            "  - skipped {}: {}",
            escape_markdown_cell(entry.provider.as_str()),
            escape_markdown_cell(&format_pr_skip_reason(&entry.reason))
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io;
    use std::sync::{Arc, Mutex};

    use chrono::{DateTime, TimeDelta, TimeZone, Utc};
    use tempfile::tempdir;

    use super::*;
    use crate::cli::output::{RemotePendingDispatchEntry, RemoteProviderStatusEntry};
    use crate::env::test_support::MapEnv;
    use crate::pr::compact::CompactionTier;
    use crate::pr::state::{
        AuthorCooldown, PR_STATE_SCHEMA_VERSION, PendingReceipt, format_attempt_id,
    };
    use crate::pr::{AttemptDisposition, PrSkipReason, ReconcileItemError};
    use crate::types::{CommitSha, CooldownKind, LimitScope, PrNumber, RepoSlug, TriggerMode};

    const SECRET_AUTHOR_A: &str = "secret_author_alice";
    const SECRET_AUTHOR_B: &str = "secret_author_bob";
    const SECRET_PENDING_AUTHOR: &str = "secret_pending_charlie";
    const TOKEN_SENTINEL: &str = "ghp_super_secret_token_XYZ";

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
    }

    fn sha(ch: char) -> CommitSha {
        ch.to_string().repeat(40).parse().unwrap()
    }

    fn sample_receipt(pr: u64, provider: &str, status: AttemptStatus) -> PendingReceipt {
        let p = ProviderName::try_from(provider).unwrap();
        let pr_number = PrNumber::try_from(pr).unwrap();
        let s = sha('a');
        PendingReceipt {
            attempt_id: format_attempt_id(pr_number, &s, 1),
            pr_number,
            sha: s,
            provider: p,
            provider_kind: ProviderKind::CodeRabbit,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status,
            pr_author: SECRET_PENDING_AUTHOR.to_owned(),
            dispatched_at: utc(2026, 12, 30, 12, 0, 0),
            first_in_progress_at: None,
            trigger_comment_id: None,
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        }
    }

    fn sample_report() -> RemoteStatusReport {
        let now = utc(2026, 12, 30, 12, 5, 0);
        let cr = ProviderName::try_from("coderabbit").unwrap();
        let gr = ProviderName::try_from("greptile").unwrap();
        let author_cooldowns = BTreeMap::from([
            (
                SECRET_AUTHOR_A.to_owned(),
                AuthorCooldown {
                    cooldown_until: now + TimeDelta::minutes(15),
                    reason: "rate_limited".to_owned(),
                },
            ),
            (
                SECRET_AUTHOR_B.to_owned(),
                AuthorCooldown {
                    cooldown_until: now + TimeDelta::minutes(30),
                    reason: "rate_limited".to_owned(),
                },
            ),
        ]);
        RemoteStatusReport {
            backend: "github_actions_var",
            repo: "acme/widgets".parse::<RepoSlug>().unwrap(),
            variable_name: "SECONDCHAIR_STATE".to_owned(),
            state_exists: true,
            schema_version: PR_STATE_SCHEMA_VERSION,
            repository_id: Some(42),
            revision: 12,
            updated_at: Some(now),
            state_bytes: 34_000,
            max_bytes: 44_000,
            reserve_headroom_bytes: 2_048,
            submitting_limit_bytes: 41_952,
            submitting_usage_bps: 8_104,
            max_usage_bps: 7_727,
            budget_warning_level: BudgetWarningLevel::Warning,
            compaction_tier: CompactionTier::TrimTimestamps,
            projected_compacted_bytes: Some(20_000),
            providers: vec![
                RemoteProviderStatusEntry {
                    provider: cr,
                    kind: Some(ProviderKind::CodeRabbit),
                    enabled: Some(true),
                    configured: true,
                    hourly_count: 2,
                    hourly_cap: Some(4),
                    rolling_7d_count: 10,
                    rolling_7d_cap: Some(50),
                    monthly_count: 20,
                    monthly_cap: Some(100),
                    monthly_window_start: None,
                    reset_day: None,
                    consecutive_timeouts: 1,
                    timeout_breaker_threshold: 3,
                    cooldown_until: None,
                    cooldown_kind: None,
                    cooldown_reason: None,
                    exhausted_until: None,
                    exhausted_reason: None,
                    author_cooldowns,
                    author_cooldown_expires_in_seconds: Some(1_800),
                    next_slot_at: Some(now + TimeDelta::minutes(20)),
                    next_slot_in_seconds: Some(1_200),
                    next_slot_blocked_indefinitely: false,
                    last_dispatched_at: Some(now - TimeDelta::minutes(5)),
                    last_succeeded_at: Some(now - TimeDelta::minutes(10)),
                    last_dispatched_age_seconds: Some(300),
                    last_succeeded_age_seconds: Some(600),
                },
                RemoteProviderStatusEntry {
                    provider: gr,
                    kind: Some(ProviderKind::Greptile),
                    enabled: Some(false),
                    configured: true,
                    hourly_count: 0,
                    hourly_cap: None,
                    rolling_7d_count: 0,
                    rolling_7d_cap: None,
                    monthly_count: 0,
                    monthly_cap: None,
                    monthly_window_start: None,
                    reset_day: None,
                    consecutive_timeouts: 0,
                    timeout_breaker_threshold: 3,
                    cooldown_until: None,
                    cooldown_kind: None,
                    cooldown_reason: None,
                    exhausted_until: None,
                    exhausted_reason: None,
                    author_cooldowns: BTreeMap::new(),
                    author_cooldown_expires_in_seconds: None,
                    next_slot_at: None,
                    next_slot_in_seconds: None,
                    next_slot_blocked_indefinitely: false,
                    last_dispatched_at: None,
                    last_succeeded_at: None,
                    last_dispatched_age_seconds: None,
                    last_succeeded_age_seconds: None,
                },
            ],
            pending_dispatches: vec![RemotePendingDispatchEntry {
                receipt: sample_receipt(7, "coderabbit", AttemptStatus::Pending),
                age_seconds: 1_900,
                in_progress_age_seconds: Some(120),
                timeout_seconds: 1_800,
                overdue: true,
            }],
            findings: Vec::new(),
        }
    }

    #[test]
    fn escape_markdown_cell_escapes_html_table_and_strips_controls() {
        let raw = "a|b`c<script>alert(1)</script>&d\\e\r\nf\ng\th\x00\x07\x1f\x7fi";
        assert_eq!(
            escape_markdown_cell(raw),
            "a\\|b\\`c&lt;script&gt;alert(1)&lt;/script&gt;&amp;d\\\\e f g hi"
        );
    }

    #[test]
    fn render_step_summary_includes_four_sections_and_omits_all_author_logins() {
        let report = sample_report();
        let receipt = sample_receipt(7, "greptile", AttemptStatus::Pending);
        let dispatch = DispatchReport::Dispatched {
            receipt,
            superseded: None,
            skipped: vec![SkippedProvider {
                provider: ProviderName::try_from("coderabbit").unwrap(),
                reason: PrSkipReason::Cooldown {
                    cooldown_kind: CooldownKind::RateLimit,
                    until: utc(2026, 12, 30, 12, 30, 0),
                    reason: Some("rate|limited <script>".to_owned()),
                },
            }],
        };

        let md = render_step_summary(
            &report,
            StepSummaryOutcome::Dispatch {
                report: &dispatch,
                fail_on_exhausted: false,
                dry_run: false,
            },
        );

        assert!(md.contains("#### State Budget"));
        assert!(md.contains("SECONDCHAIR_STATE"));
        assert!(md.contains("rev 12"));
        assert!(md.contains("34000 / 44000 B"));
        assert!(md.contains("submitting limit 41952 B"));
        assert!(md.contains("warning: `warning`"));
        assert!(md.contains("trim_timestamps"));
        assert!(md.contains("projected 20000 B"));

        assert!(md.contains("#### Providers"));
        assert!(md.contains("2 author cooldown(s)"));
        assert!(md.contains("in 20m"));

        assert!(md.contains("#### Active Pending Receipts"));
        assert!(md.contains("OVERDUE (&gt;= 30m)"));
        assert!(md.contains("in progress 2m"));

        assert!(md.contains("#### Execution & Cascade Trace"));
        assert!(md.contains("Dispatched PR #7"));
        assert!(md.contains("skipped coderabbit"));
        assert!(md.contains("rate\\|limited &lt;script&gt;"));

        // Zero raw PR author logins anywhere in the rendered summary.
        assert!(!md.contains(SECRET_AUTHOR_A));
        assert!(!md.contains(SECRET_AUTHOR_B));
        assert!(!md.contains(SECRET_PENDING_AUTHOR));
    }

    #[test]
    fn render_step_summary_handles_dry_run_backward_skew_zero_age_reconcile_and_reset() {
        let mut report = sample_report();
        report.state_exists = false;
        report.updated_at = None;
        report.pending_dispatches[0].age_seconds = 0;
        report.pending_dispatches[0].in_progress_age_seconds = None;
        report.pending_dispatches[0].overdue = false;

        let dry = DispatchReport::DryRunSelected {
            provider: ProviderName::try_from("greptile").unwrap(),
            attempt: 2,
            would_supersede: true,
            skipped: vec![SkippedProvider {
                provider: ProviderName::try_from("coderabbit").unwrap(),
                reason: PrSkipReason::Rejected {
                    disposition: AttemptDisposition::QuotaDenied {
                        retry_after: None,
                        scope: LimitScope::RollingWindow,
                        reason: format!("leaked {TOKEN_SENTINEL}"),
                    },
                },
            }],
        };
        let dry_md = render_step_summary(
            &report,
            StepSummaryOutcome::Dispatch {
                report: &dry,
                fail_on_exhausted: false,
                dry_run: true,
            },
        );
        assert!(dry_md.contains("[dry-run]"));
        assert!(dry_md.contains("not yet created"));
        assert!(dry_md.contains("| 0s | no |"));
        assert!(!dry_md.contains(TOKEN_SENTINEL));

        // Early-return `AlreadyPending` with `dry_run: true` still emits the dry-run badge.
        let pending_early = DispatchReport::AlreadyPending {
            receipt: sample_receipt(7, "coderabbit", AttemptStatus::Pending),
        };
        let early_dry_md = render_step_summary(
            &report,
            StepSummaryOutcome::Dispatch {
                report: &pending_early,
                fail_on_exhausted: false,
                dry_run: true,
            },
        );
        assert!(early_dry_md.contains("[dry-run]"));
        assert!(early_dry_md.contains("mode: dry-run"));

        // Degenerate zero submitting limit with non-zero bytes avoids `42949672.95%`.
        let mut zero_limit = sample_report();
        zero_limit.submitting_limit_bytes = 0;
        zero_limit.submitting_usage_bps = u32::MAX;
        let zero_md = render_step_summary(&zero_limit, StepSummaryOutcome::Status);
        assert!(zero_md.contains("over 0 B submitting limit"));
        assert!(!zero_md.contains("42949672.95%"));

        let batch = ReconcileBatchReport {
            results: vec![ReconcileOutcome {
                settlement: ReconcileSettlement::Resolved {
                    pr_number: PrNumber::try_from(7).unwrap(),
                    sha: sha('a'),
                    provider: ProviderName::try_from("coderabbit").unwrap(),
                    disposition: AttemptDisposition::TransientFailure {
                        reason: format!("raw {TOKEN_SENTINEL}"),
                    },
                },
                cascade: Some(DispatchReport::AllExhausted {
                    pr_number: PrNumber::try_from(7).unwrap(),
                    sha: sha('a'),
                    notified: true,
                    skipped: vec![SkippedProvider {
                        provider: ProviderName::try_from("greptile").unwrap(),
                        reason: PrSkipReason::Disabled,
                    }],
                }),
            }],
            errors: vec![ReconcileItemError {
                pr_number: PrNumber::try_from(9).unwrap(),
                provider: Some(ProviderName::try_from("cubic").unwrap()),
                message: "timeout <bad> | pipe".to_owned(),
            }],
        };
        let batch_md = render_step_summary(
            &report,
            StepSummaryOutcome::ReconcileBatch {
                report: &batch,
                dry_run: true,
            },
        );
        assert!(batch_md.contains("[dry-run]"));
        assert!(batch_md.contains("cascade -> All providers exhausted"));
        assert!(batch_md.contains("skipped greptile: disabled"));
        assert!(batch_md.contains("timeout &lt;bad&gt; \\| pipe"));
        assert!(!batch_md.contains(TOKEN_SENTINEL));

        let reset = RemoteResetReport {
            backend: "github_actions_var",
            repo: "acme/widgets".parse().unwrap(),
            variable_name: "SECONDCHAIR_STATE".to_owned(),
            provider: None,
            clear_pending: true,
            changed: true,
            cleared_breakers: BTreeSet::from([ProviderName::try_from("coderabbit").unwrap()]),
            cleared_pending: vec![sample_receipt(7, "coderabbit", AttemptStatus::Pending)],
        };
        let reset_md = render_step_summary(&report, StepSummaryOutcome::Reset(&reset));
        assert!(reset_md.contains("cleared breakers [coderabbit]"));
        assert!(reset_md.contains("cleared 1 pending receipt(s)"));
        assert!(!reset_md.contains(SECRET_PENDING_AUTHOR));
    }

    #[derive(Clone, Default)]
    struct CaptureBuf(Arc<Mutex<Vec<u8>>>);

    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureBuf {
        type Writer = CaptureWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureWriter(Arc::clone(&self.0))
        }
    }

    #[test]
    fn write_step_summary_if_ci_is_fail_open_and_redacts_paths() {
        let dir = tempdir().unwrap();
        let report = sample_report();
        let summary = dir.path().join("summary.md");
        let buf = CaptureBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("secondchair=warn"))
            .with_ansi(false)
            .with_writer(buf.clone())
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            // Outside CI: no file written.
            let outside_ci = MapEnv::from_pairs([
                ("GITHUB_ACTIONS", "false"),
                ("GITHUB_STEP_SUMMARY", summary.to_str().unwrap()),
            ]);
            write_step_summary_if_ci(&outside_ci, &report, StepSummaryOutcome::Status);
            assert!(!summary.exists());

            // Invalid paths inside CI: fail open without echoing path sentinel.
            for bad in [
                "",
                "relative/summary.md",
                "/tmp/secret_path_sentinel\nfoo",
                "/tmp/secret_path_sentinel\rfoo",
                "/tmp/secret_path_sentinel\0foo",
            ] {
                let env =
                    MapEnv::from_pairs([("GITHUB_ACTIONS", "true"), ("GITHUB_STEP_SUMMARY", bad)]);
                write_step_summary_if_ci(&env, &report, StepSummaryOutcome::Status);
            }

            // Directory target: refused without failing.
            let dir_target = dir.path().join("a_dir");
            fs::create_dir(&dir_target).unwrap();
            let dir_env = MapEnv::from_pairs([
                ("GITHUB_ACTIONS", "true"),
                ("GITHUB_STEP_SUMMARY", dir_target.to_str().unwrap()),
            ]);
            write_step_summary_if_ci(&dir_env, &report, StepSummaryOutcome::Status);

            // Symlink target: refused without writing to victim.
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let victim = dir.path().join("victim_secret_sentinel.md");
                fs::write(&victim, b"untouched").unwrap();
                let link = dir.path().join("link_secret_sentinel.md");
                symlink(&victim, &link).unwrap();
                let link_env = MapEnv::from_pairs([
                    ("GITHUB_ACTIONS", "true"),
                    ("GITHUB_STEP_SUMMARY", link.to_str().unwrap()),
                ]);
                write_step_summary_if_ci(&link_env, &report, StepSummaryOutcome::Status);
                assert_eq!(fs::read(&victim).unwrap(), b"untouched");
            }

            // Valid path: creates and appends cleanly.
            let ok_env = MapEnv::from_pairs([
                ("GITHUB_ACTIONS", "true"),
                ("GITHUB_STEP_SUMMARY", summary.to_str().unwrap()),
            ]);
            write_step_summary_if_ci(&ok_env, &report, StepSummaryOutcome::Status);
            write_step_summary_if_ci(&ok_env, &report, StepSummaryOutcome::Status);
            let content = fs::read_to_string(&summary).unwrap();
            assert_eq!(content.matches("### secondchair status").count(), 2);
        });

        let logged = String::from_utf8_lossy(&buf.0.lock().unwrap()).into_owned();
        assert!(logged.contains("skipping step summary"));
        assert!(!logged.contains("secret_path_sentinel"));
        assert!(!logged.contains("victim_secret_sentinel"));
        assert!(!logged.contains("link_secret_sentinel"));
        assert!(!logged.contains(dir.path().to_str().unwrap()));
    }
}
