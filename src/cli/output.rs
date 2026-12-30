//! Uniform `--json` envelope and human-readable CLI output formatters.
//!
//! When `--json` is active, `stdout` emits strictly a single JSON object of the
//! form `{ schema_version, command, ok, timestamp, data, warnings, error }`
//! (with `schema_version = 1`), and all `tracing` diagnostics remain on
//! `stderr`. None of the report structs or formatters include raw environment
//! values, `argv`, `api_key_env`, or `env_passthrough` names.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;

use crate::cli::init::WORKFLOW_RELATIVE_PATH;
use crate::cli::workflow::{WORKFLOW_TEMPLATE_VERSION, WorkflowLintFinding, WorkflowTriggerMode};
use crate::compiler::{SyncCheckReport, SyncDryRunReport, SyncReport};
use crate::config::detect::AutoReviewFinding;
use crate::error::exit_code;
use crate::local::state::{CooldownReason, LocalReservation, SkipReason};
use crate::local::{LocalAttemptOutcome, LocalAttemptRecord, LocalRunReport, LocalSkippedProfile};
use crate::pr::compact::{BudgetWarningLevel, CompactionTier};
use crate::pr::state::{AuthorCooldown, PendingReceipt};
use crate::pr::{
    AttemptDisposition, DispatchReport, PrSkipReason, ReconcileBatchReport, ReconcileOutcome,
    ReconcileSettlement, SkippedProvider,
};
use crate::quota::truncate_seconds;
use crate::types::{
    BucketId, CooldownKind, LimitScope, ProviderKind, ProviderName, RepoSlug, ResetDay,
};

/// Current `schema_version` emitted in `--json` output envelopes.
pub const JSON_OUTPUT_SCHEMA_VERSION: u32 = 1;

/// Fixed cell width of the human-readable ASCII byte-budget gauge (`[####----]`).
pub const ASCII_GAUGE_WIDTH: usize = 20;

/// Structured error payload embedded in [`JsonEnvelope::error`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsonError {
    pub code: &'static str,
    pub exit_code: u8,
    pub message: String,
}

/// Uniform `--json` output envelope written as a single JSON object on `stdout`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsonEnvelope<T: Serialize> {
    pub schema_version: u32,
    pub command: &'static str,
    pub ok: bool,
    pub timestamp: DateTime<Utc>,
    pub data: Option<T>,
    pub warnings: Vec<String>,
    pub error: Option<JsonError>,
}

impl<T: Serialize> JsonEnvelope<T> {
    /// Builds an envelope carrying a typed command payload `data`.
    #[must_use]
    pub fn with_data(
        command: &'static str,
        timestamp: DateTime<Utc>,
        data: T,
        warnings: Vec<String>,
        error: Option<JsonError>,
    ) -> Self {
        Self {
            schema_version: JSON_OUTPUT_SCHEMA_VERSION,
            command,
            ok: error.is_none(),
            timestamp: truncate_seconds(timestamp),
            data: Some(data),
            warnings,
            error,
        }
    }
}

impl JsonEnvelope<()> {
    /// Builds a failure envelope with `data: null` and `ok: false`.
    #[must_use]
    pub fn error(
        command: &'static str,
        timestamp: DateTime<Utc>,
        warnings: Vec<String>,
        error: JsonError,
    ) -> Self {
        Self {
            schema_version: JSON_OUTPUT_SCHEMA_VERSION,
            command,
            ok: false,
            timestamp: truncate_seconds(timestamp),
            data: None,
            warnings,
            error: Some(error),
        }
    }
}

/// Per-bucket quota, cooldown, and active-reservation summary for `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BucketStatusEntry {
    pub bucket: BucketId,
    pub profiles: Vec<ProviderName>,
    pub configured: bool,
    pub hourly_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hourly_cap: Option<u32>,
    pub rolling_7d_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolling_7d_cap: Option<u32>,
    pub monthly_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_cap: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_window_start: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_day: Option<ResetDay>,
    pub active_reservations: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_until: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_kind: Option<CooldownKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_reason: Option<CooldownReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_dispatched_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_succeeded_at: Option<DateTime<Utc>>,
    pub retained_runs_1h: usize,
    pub retained_runs_24h: usize,
    pub retained_runs_7d: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_slot_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_slot_in_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub next_slot_blocked_indefinitely: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_dispatched_age_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_succeeded_age_seconds: Option<u64>,
}

/// Structured payload emitted by local `secondchair status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusReport {
    pub backend: &'static str,
    pub state_file: String,
    pub state_exists: bool,
    pub schema_version: u32,
    pub updated_at: Option<DateTime<Utc>>,
    pub default_order: Vec<ProviderName>,
    pub buckets: Vec<BucketStatusEntry>,
    pub active_reservations: Vec<LocalReservation>,
}

/// Structured payload emitted by local `secondchair reset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResetReport {
    pub backend: &'static str,
    pub state_file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket: Option<BucketId>,
    pub clear_reservations: bool,
    pub changed: bool,
    pub cleared_cooldowns: BTreeSet<BucketId>,
    pub cleared_reservations: Vec<LocalReservation>,
}

/// Per-provider quota, breaker, and timeout summary for remote `status --repo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteProviderStatusEntry {
    pub provider: ProviderName,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<ProviderKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    pub configured: bool,
    pub hourly_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hourly_cap: Option<u32>,
    pub rolling_7d_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolling_7d_cap: Option<u32>,
    pub monthly_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_cap: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_window_start: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_day: Option<ResetDay>,
    pub consecutive_timeouts: u32,
    pub timeout_breaker_threshold: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_until: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_kind: Option<CooldownKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exhausted_until: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exhausted_reason: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub author_cooldowns: BTreeMap<String, AuthorCooldown>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author_cooldown_expires_in_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_slot_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_slot_in_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub next_slot_blocked_indefinitely: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_dispatched_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_succeeded_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_dispatched_age_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_succeeded_age_seconds: Option<u64>,
}

/// Annotated pending dispatch receipt emitted in [`RemoteStatusReport`].
///
/// Flattens [`PendingReceipt`] verbatim so existing `schema_version = 1` JSON
/// consumers remain compatible without modifying the persisted `PrState` schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemotePendingDispatchEntry {
    #[serde(flatten)]
    pub receipt: PendingReceipt,
    pub age_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_progress_age_seconds: Option<u64>,
    pub timeout_seconds: u64,
    pub overdue: bool,
}

/// Structured payload emitted by remote `secondchair status --repo <owner/repo>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteStatusReport {
    pub backend: &'static str,
    pub repo: RepoSlug,
    pub variable_name: String,
    pub state_exists: bool,
    pub schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<u64>,
    pub revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    pub state_bytes: usize,
    pub max_bytes: usize,
    pub reserve_headroom_bytes: usize,
    pub submitting_limit_bytes: usize,
    pub submitting_usage_bps: u32,
    pub max_usage_bps: u32,
    pub budget_warning_level: BudgetWarningLevel,
    pub compaction_tier: CompactionTier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projected_compacted_bytes: Option<usize>,
    pub providers: Vec<RemoteProviderStatusEntry>,
    pub pending_dispatches: Vec<RemotePendingDispatchEntry>,
    pub findings: Vec<AutoReviewFinding>,
}

/// Structured payload emitted by remote `secondchair reset --repo <owner/repo>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteResetReport {
    pub backend: &'static str,
    pub repo: RepoSlug,
    pub variable_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderName>,
    pub clear_pending: bool,
    pub changed: bool,
    pub cleared_breakers: BTreeSet<ProviderName>,
    pub cleared_pending: Vec<PendingReceipt>,
}

/// Execution mode recorded on [`InitReport`] (`schema_version = 1` additive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InitMode {
    Init,
    UpgradeWorkflow,
    CheckWorkflow,
}

/// Structured payload emitted by `secondchair init`.
///
/// Intentionally omits `api_key_env` names and raw file contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InitReport {
    pub repo_root: String,
    pub config_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_path: Option<String>,
    pub files_written: Vec<String>,
    pub overwrote: bool,
    pub state_variable_name: String,
    pub enabled_providers: Vec<ProviderName>,
    pub findings: Vec<AutoReviewFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<InitMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_template_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_trigger_mode: Option<WorkflowTriggerMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_backup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_diff: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflow_lint: Vec<WorkflowLintFinding>,
}

/// Returns the [`JsonError`] describing a failing [`DispatchReport`] when
/// `fail_on_exhausted` is enabled, or `None` for exit-`0` outcomes.
#[must_use]
pub fn dispatch_report_error(
    report: &DispatchReport,
    fail_on_exhausted: bool,
) -> Option<JsonError> {
    if fail_on_exhausted
        && matches!(
            report,
            DispatchReport::AllExhausted { .. } | DispatchReport::DryRunAllExhausted { .. }
        )
    {
        Some(JsonError {
            code: "all_exhausted",
            exit_code: exit_code::ALL_EXHAUSTED,
            message: "all configured PR providers are in cooldown or exhausted".to_owned(),
        })
    } else {
        None
    }
}

/// Returns the [`JsonError`] describing partial failures in a
/// [`ReconcileBatchReport`], or `None` when every PR reconciled cleanly.
#[must_use]
pub fn reconcile_batch_error(report: &ReconcileBatchReport) -> Option<JsonError> {
    if report.errors.is_empty() {
        None
    } else {
        Some(JsonError {
            code: "reconcile_partial_failure",
            exit_code: exit_code::RUNTIME,
            message: format!("{} pending PR(s) failed to reconcile", report.errors.len()),
        })
    }
}

/// Returns the [`JsonError`] describing a non-zero [`LocalRunReport`], or
/// `None` for exit-`0` outcomes.
#[must_use]
pub fn run_report_error(report: &LocalRunReport) -> Option<JsonError> {
    match report {
        LocalRunReport::Completed { .. } | LocalRunReport::DryRunSelected { .. } => None,
        LocalRunReport::GateFailed {
            profile,
            exit_code: code,
            ..
        } => Some(JsonError {
            code: "gate_failed",
            exit_code: exit_code::USAGE_OR_VALIDATION,
            message: format!("profile `{profile}` triggered severity gate (exit code {code})"),
        }),
        LocalRunReport::AllExhausted { skipped, attempts } => {
            let message = if skipped.is_empty() && attempts.is_empty() {
                "no local profiles configured in [local].profiles or default_order"
            } else {
                "all configured local profiles are in cooldown or exhausted"
            };
            Some(JsonError {
                code: "all_exhausted",
                exit_code: exit_code::ALL_EXHAUSTED,
                message: message.to_owned(),
            })
        }
        LocalRunReport::DryRunAllExhausted { skipped } => {
            let message = if skipped.is_empty() {
                "no local profiles configured in [local].profiles or default_order"
            } else {
                "all configured local profiles are in cooldown or exhausted"
            };
            Some(JsonError {
                code: "all_exhausted",
                exit_code: exit_code::ALL_EXHAUSTED,
                message: message.to_owned(),
            })
        }
        LocalRunReport::AllFailed { .. } => Some(JsonError {
            code: "all_providers_failed",
            exit_code: exit_code::ALL_PROVIDERS_FAILED,
            message: "all attempted local profiles failed".to_owned(),
        }),
    }
}

/// Writes `envelope` as a single compact JSON line to `writer`.
///
/// Serialization errors are mapped to a static message so no runtime values can
/// leak through error formatting.
pub fn write_json_envelope<T: Serialize, W: Write>(
    writer: &mut W,
    envelope: &JsonEnvelope<T>,
) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, envelope)
        .map_err(|_| io::Error::other("failed to serialize JSON output"))?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// Renders a [`LocalRunReport`] for human consumption.
///
/// Review subprocess output is preserved verbatim on `stdout` (and child
/// `stderr` on `stderr`) so `secondchair run` stays composable in pipes, while
/// `secondchair`'s own summary and diagnostics are written to `stderr`.
pub fn write_human_run<WO: Write, WE: Write>(
    out: &mut WO,
    err: &mut WE,
    report: &LocalRunReport,
    warnings: &[String],
    quiet: bool,
) -> io::Result<()> {
    if !quiet {
        write_human_warnings(err, warnings)?;
    }

    match report {
        LocalRunReport::Completed {
            profile,
            bucket,
            duration_ms,
            reused,
            review_skipped,
            stdout,
            stderr,
            ..
        } => {
            write_child_streams(out, err, stdout, stderr)?;
            if !quiet {
                let note = if *review_skipped {
                    "; review skipped, quota released"
                } else if *reused {
                    "; reused checkpoint, quota released"
                } else {
                    ""
                };
                writeln!(
                    err,
                    "secondchair: completed profile `{profile}` (bucket `{bucket}`, {duration_ms}ms{note})"
                )?;
                err.flush()?;
            }
        }
        LocalRunReport::GateFailed {
            profile,
            bucket,
            exit_code: code,
            duration_ms,
            stdout,
            stderr,
            ..
        } => {
            write_child_streams(out, err, stdout, stderr)?;
            writeln!(
                err,
                "error: profile `{profile}` (bucket `{bucket}`) triggered severity gate (exit code {code}, {duration_ms}ms)"
            )?;
            err.flush()?;
        }
        LocalRunReport::DryRunSelected {
            profile,
            bucket,
            skipped,
        } => {
            writeln!(
                out,
                "dry-run: would run profile `{profile}` (bucket `{bucket}`)"
            )?;
            write_skipped_lines(out, skipped)?;
            out.flush()?;
        }
        LocalRunReport::DryRunAllExhausted { skipped } => {
            if let Some(json_err) = run_report_error(report) {
                writeln!(err, "error: {}", json_err.message)?;
            }
            write_skipped_lines(err, skipped)?;
            err.flush()?;
        }
        LocalRunReport::AllExhausted { skipped, attempts }
        | LocalRunReport::AllFailed { skipped, attempts } => {
            if let Some(json_err) = run_report_error(report) {
                writeln!(err, "error: {}", json_err.message)?;
            }
            write_skipped_lines(err, skipped)?;
            write_attempt_lines(err, attempts)?;
            err.flush()?;
        }
    }

    Ok(())
}

/// Renders a [`StatusReport`] as a readable human table on `out`.
pub fn write_human_status<W: Write>(out: &mut W, report: &StatusReport) -> io::Result<()> {
    match report.updated_at {
        Some(updated_at) => writeln!(
            out,
            "Local state: {} (updated {})",
            report.state_file,
            fmt_ts(updated_at)
        )?,
        None => writeln!(out, "Local state: {} (not yet created)", report.state_file)?,
    }

    if !report.default_order.is_empty() {
        let joined = report
            .default_order
            .iter()
            .map(ProviderName::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(out, "Default order: {joined}")?;
    }

    if report.buckets.is_empty() {
        writeln!(out, "No local quota buckets found.")?;
    } else {
        let headers = [
            "BUCKET",
            "PROFILES",
            "1H",
            "7D",
            "MONTHLY",
            "RUNS (1H/24H/7D)",
            "ACTIVE",
            "NEXT SLOT",
            "LAST DISPATCH",
            "LAST OK",
            "COOLDOWN",
        ];
        let mut rows: Vec<[String; 11]> = Vec::with_capacity(report.buckets.len());
        for entry in &report.buckets {
            let profiles = if entry.profiles.is_empty() {
                "-".to_owned()
            } else {
                entry
                    .profiles
                    .iter()
                    .map(ProviderName::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            rows.push([
                entry.bucket.as_str().to_owned(),
                profiles,
                fmt_ratio(entry.hourly_count, entry.hourly_cap),
                fmt_ratio(entry.rolling_7d_count, entry.rolling_7d_cap),
                fmt_ratio(entry.monthly_count as usize, entry.monthly_cap),
                format!(
                    "{}/{}/{}",
                    entry.retained_runs_1h, entry.retained_runs_24h, entry.retained_runs_7d
                ),
                entry.active_reservations.to_string(),
                fmt_next_slot_cell(
                    false,
                    entry.next_slot_blocked_indefinitely,
                    entry.next_slot_at,
                    entry.next_slot_in_seconds,
                ),
                fmt_age_cell(entry.last_dispatched_age_seconds),
                fmt_age_cell(entry.last_succeeded_age_seconds),
                fmt_cooldown(entry),
            ]);
        }

        let mut widths = headers.map(str::len);
        for row in &rows {
            for (idx, cell) in row.iter().enumerate() {
                widths[idx] = widths[idx].max(cell.len());
            }
        }

        writeln!(out)?;
        write_table_row(out, &headers, &widths)?;
        for row in &rows {
            let refs = [
                row[0].as_str(),
                row[1].as_str(),
                row[2].as_str(),
                row[3].as_str(),
                row[4].as_str(),
                row[5].as_str(),
                row[6].as_str(),
                row[7].as_str(),
                row[8].as_str(),
                row[9].as_str(),
                row[10].as_str(),
            ];
            write_table_row(out, &refs, &widths)?;
        }
    }

    if !report.active_reservations.is_empty() {
        writeln!(out)?;
        writeln!(out, "Active reservations:")?;
        for res in &report.active_reservations {
            write!(
                out,
                "  {}  bucket={}  created={}  credits={}",
                res.id,
                res.bucket,
                fmt_ts(res.created_at),
                res.credits
            )?;
            if let Some(pid) = res.pid {
                write!(out, "  pid={pid}")?;
            }
            if let Some(expires_at) = res.expires_at {
                write!(out, "  expires={}", fmt_ts(expires_at))?;
            }
            writeln!(out)?;
        }
    }

    out.flush()
}

/// Renders a [`ResetReport`] as a concise human summary on `out`.
pub fn write_human_reset<W: Write>(out: &mut W, report: &ResetReport) -> io::Result<()> {
    if !report.changed {
        match &report.bucket {
            Some(bucket) => writeln!(
                out,
                "No cooldowns or reservations cleared for bucket `{bucket}` ({}).",
                report.state_file
            )?,
            None => writeln!(
                out,
                "No cooldowns or reservations cleared ({}).",
                report.state_file
            )?,
        }
        return out.flush();
    }

    if !report.cleared_cooldowns.is_empty() {
        let buckets = report
            .cleared_cooldowns
            .iter()
            .map(BucketId::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(out, "Cleared cooldowns for buckets: {buckets}")?;
    }
    if !report.cleared_reservations.is_empty() {
        writeln!(
            out,
            "Cleared {} active reservation(s) (existing debits retained).",
            report.cleared_reservations.len()
        )?;
    }
    out.flush()
}

/// Renders a [`RemoteStatusReport`] as a readable human table on `out`.
pub fn write_human_remote_status<W: Write>(
    out: &mut W,
    report: &RemoteStatusReport,
) -> io::Result<()> {
    match report.updated_at {
        Some(updated_at) => writeln!(
            out,
            "Remote state: {} ({}, rev {}, {}/{} bytes, updated {})",
            report.repo,
            report.variable_name,
            report.revision,
            report.state_bytes,
            report.max_bytes,
            fmt_ts(updated_at)
        )?,
        None => writeln!(
            out,
            "Remote state: {} ({}, not yet created, max {} bytes)",
            report.repo, report.variable_name, report.max_bytes
        )?,
    }

    writeln!(out, "{}", fmt_remote_budget_line(report))?;

    if report.providers.is_empty() {
        writeln!(out, "No PR providers found.")?;
    } else {
        let headers = [
            "PROVIDER",
            "KIND",
            "1H",
            "7D",
            "MONTHLY",
            "TIMEOUTS",
            "NEXT SLOT",
            "LAST DISPATCH",
            "LAST OK",
            "BREAKER",
        ];
        let mut rows: Vec<[String; 10]> = Vec::with_capacity(report.providers.len());
        for entry in &report.providers {
            let kind = match (entry.kind, entry.enabled) {
                (Some(k), Some(false)) => format!("{} (off)", k.as_str()),
                (Some(k), _) => k.as_str().to_owned(),
                (None, _) => "-".to_owned(),
            };
            rows.push([
                entry.provider.as_str().to_owned(),
                kind,
                fmt_ratio(entry.hourly_count, entry.hourly_cap),
                fmt_ratio(entry.rolling_7d_count, entry.rolling_7d_cap),
                fmt_ratio(entry.monthly_count as usize, entry.monthly_cap),
                format!(
                    "{}/{}",
                    entry.consecutive_timeouts, entry.timeout_breaker_threshold
                ),
                fmt_next_slot_cell(
                    entry.enabled == Some(false),
                    entry.next_slot_blocked_indefinitely,
                    entry.next_slot_at,
                    entry.next_slot_in_seconds,
                ),
                fmt_age_cell(entry.last_dispatched_age_seconds),
                fmt_age_cell(entry.last_succeeded_age_seconds),
                fmt_remote_breaker(entry),
            ]);
        }

        let mut widths = headers.map(str::len);
        for row in &rows {
            for (idx, cell) in row.iter().enumerate() {
                widths[idx] = widths[idx].max(cell.len());
            }
        }

        writeln!(out)?;
        write_table_row(out, &headers, &widths)?;
        for row in &rows {
            let refs = [
                row[0].as_str(),
                row[1].as_str(),
                row[2].as_str(),
                row[3].as_str(),
                row[4].as_str(),
                row[5].as_str(),
                row[6].as_str(),
                row[7].as_str(),
                row[8].as_str(),
                row[9].as_str(),
            ];
            write_table_row(out, &refs, &widths)?;
        }
    }

    if !report.pending_dispatches.is_empty() {
        writeln!(out)?;
        writeln!(out, "Pending dispatches:")?;
        for pending in &report.pending_dispatches {
            let receipt = &pending.receipt;
            write!(
                out,
                "  PR #{}  {}  provider={}  status={:?}  attempt={}  dispatched={}  age={}",
                receipt.pr_number,
                receipt.sha.short(),
                receipt.provider,
                receipt.status,
                receipt.attempt,
                fmt_ts(receipt.dispatched_at),
                fmt_compact_duration(pending.age_seconds)
            )?;
            if let Some(in_prog_age) = pending.in_progress_age_seconds {
                write!(out, "  in_progress={}", fmt_compact_duration(in_prog_age))?;
            }
            if pending.overdue {
                write!(
                    out,
                    "  OVERDUE (>= {})",
                    fmt_compact_duration(pending.timeout_seconds)
                )?;
            }
            writeln!(out)?;
        }
    }

    out.flush()
}

/// Renders a [`RemoteResetReport`] as a concise human summary on `out`.
pub fn write_human_remote_reset<W: Write>(
    out: &mut W,
    report: &RemoteResetReport,
) -> io::Result<()> {
    if !report.changed {
        match &report.provider {
            Some(provider) => writeln!(
                out,
                "No breakers or pending receipts cleared for provider `{provider}` ({} {}).",
                report.repo, report.variable_name
            )?,
            None => writeln!(
                out,
                "No breakers or pending receipts cleared ({} {}).",
                report.repo, report.variable_name
            )?,
        }
        return out.flush();
    }

    if !report.cleared_breakers.is_empty() {
        let providers = report
            .cleared_breakers
            .iter()
            .map(ProviderName::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(out, "Cleared breakers for providers: {providers}")?;
    }
    if !report.cleared_pending.is_empty() {
        writeln!(
            out,
            "Cleared {} pending receipt(s) and advanced `cleared_before_attempt` (existing debits retained).",
            report.cleared_pending.len()
        )?;
    }
    out.flush()
}

/// Renders a [`DispatchReport`] for human consumption.
pub fn write_human_dispatch<WO: Write, WE: Write>(
    out: &mut WO,
    err: &mut WE,
    report: &DispatchReport,
    fail_on_exhausted: bool,
) -> io::Result<()> {
    if let Some(json_err) = dispatch_report_error(report, fail_on_exhausted) {
        writeln!(err, "error: {}", json_err.message)?;
        match report {
            DispatchReport::AllExhausted { skipped, .. }
            | DispatchReport::DryRunAllExhausted { skipped } => {
                write_skipped_providers(err, skipped)?;
            }
            _ => {}
        }
        err.flush()?;
        return Ok(());
    }

    match report {
        DispatchReport::Skipped { pr_number, reason } => {
            writeln!(out, "skipped PR #{pr_number}: {reason}")?;
        }
        DispatchReport::AlreadyPending { receipt } => {
            writeln!(
                out,
                "already pending PR #{} ({}): provider `{}` ({:?}, attempt {})",
                receipt.pr_number,
                receipt.sha.short(),
                receipt.provider,
                receipt.status,
                receipt.attempt
            )?;
        }
        DispatchReport::AlreadyCompleted {
            pr_number,
            sha,
            provider,
        } => {
            writeln!(
                out,
                "already completed PR #{pr_number} ({}): provider `{provider}`",
                sha.short()
            )?;
        }
        DispatchReport::Dispatched {
            receipt,
            superseded,
            ..
        } => {
            let extra = if superseded.is_some() {
                " (superseded previous SHA)"
            } else {
                ""
            };
            writeln!(
                out,
                "dispatched PR #{} ({}) to `{}` (attempt {}{extra})",
                receipt.pr_number,
                receipt.sha.short(),
                receipt.provider,
                receipt.attempt
            )?;
        }
        DispatchReport::Unconfirmed {
            receipt, reason, ..
        } => {
            writeln!(
                out,
                "unconfirmed PR #{} ({}) to `{}` (attempt {}): {reason}",
                receipt.pr_number,
                receipt.sha.short(),
                receipt.provider,
                receipt.attempt
            )?;
        }
        DispatchReport::AllExhausted {
            pr_number,
            sha,
            notified,
            skipped,
        } => {
            writeln!(
                out,
                "all providers exhausted for PR #{pr_number} ({}; notified={notified})",
                sha.short()
            )?;
            write_skipped_providers(out, skipped)?;
        }
        DispatchReport::DryRunSelected {
            provider,
            attempt,
            would_supersede,
            ..
        } => {
            writeln!(
                out,
                "dry-run: would dispatch to `{provider}` (attempt {attempt}, would_supersede={would_supersede})"
            )?;
        }
        DispatchReport::DryRunAllExhausted { skipped } => {
            writeln!(out, "dry-run: all configured PR providers are exhausted")?;
            write_skipped_providers(out, skipped)?;
        }
    }
    out.flush()
}

/// Renders a single [`ReconcileOutcome`] for human consumption.
pub fn write_human_reconcile<W: Write>(out: &mut W, outcome: &ReconcileOutcome) -> io::Result<()> {
    write_reconcile_outcome_line(out, outcome)?;
    out.flush()
}

/// Renders a [`ReconcileBatchReport`] for human consumption (errors to `err`).
pub fn write_human_reconcile_batch<WO: Write, WE: Write>(
    out: &mut WO,
    err: &mut WE,
    report: &ReconcileBatchReport,
) -> io::Result<()> {
    if report.results.is_empty() && report.errors.is_empty() {
        writeln!(out, "no matching pending dispatches")?;
    }
    for outcome in &report.results {
        write_reconcile_outcome_line(out, outcome)?;
    }
    out.flush()?;
    for item in &report.errors {
        match &item.provider {
            Some(provider) => writeln!(
                err,
                "error: PR #{} ({provider}): {}",
                item.pr_number, item.message
            )?,
            None => writeln!(err, "error: PR #{}: {}", item.pr_number, item.message)?,
        }
    }
    err.flush()
}

/// Renders an [`InitReport`] as a concise human summary on `out`.
pub fn write_human_init<W: Write>(out: &mut W, report: &InitReport) -> io::Result<()> {
    let template_ver = report
        .workflow_template_version
        .unwrap_or(WORKFLOW_TEMPLATE_VERSION);
    match report.mode {
        Some(InitMode::CheckWorkflow) => {
            writeln!(
                out,
                "workflow check: ok ({WORKFLOW_RELATIVE_PATH} is up to date, template v{template_ver})"
            )?;
            return out.flush();
        }
        Some(InitMode::UpgradeWorkflow) => {
            if report.dry_run == Some(true) {
                if let Some(ref diff) = report.workflow_diff
                    && !diff.is_empty()
                {
                    out.write_all(diff.as_bytes())?;
                    if !diff.ends_with('\n') {
                        out.write_all(b"\n")?;
                    }
                } else {
                    writeln!(out, "workflow upgrade dry-run: no changes")?;
                }
                return out.flush();
            }
            if report.files_written.is_empty() {
                writeln!(
                    out,
                    "Workflow {WORKFLOW_RELATIVE_PATH} is already up to date (template v{template_ver})."
                )?;
                return out.flush();
            }
            let verb = if report.overwrote {
                "Upgraded"
            } else {
                "Created"
            };
            writeln!(
                out,
                "{verb} secondchair workflow (template v{template_ver}) in {}:",
                report.repo_root
            )?;
            for file in &report.files_written {
                writeln!(out, "  {file}")?;
            }
            if let Some(ref backup) = report.workflow_backup {
                writeln!(out, "  backup: {backup}")?;
            }
            return out.flush();
        }
        None | Some(InitMode::Init) => {}
    }

    let verb = if report.overwrote {
        "Updated"
    } else {
        "Created"
    };
    writeln!(out, "{verb} secondchair files in {}:", report.repo_root)?;
    for file in &report.files_written {
        writeln!(out, "  {file}")?;
    }
    out.flush()
}

/// Renders a [`SyncReport`] as a concise human summary on `out`.
pub fn write_human_sync<W: Write>(out: &mut W, report: &SyncReport) -> io::Result<()> {
    if !report.enabled {
        writeln!(out, "sync disabled")?;
        return out.flush();
    }
    if report.written.is_empty() && report.pruned.is_empty() {
        if report.unchanged.is_empty() {
            writeln!(out, "No enabled vendor config targets to sync.")?;
        } else {
            writeln!(
                out,
                "All {} compiled vendor config(s) are up to date.",
                report.unchanged.len()
            )?;
        }
        return out.flush();
    }
    for path in &report.written {
        writeln!(out, "wrote {path}")?;
    }
    for path in &report.backups {
        writeln!(out, "backup {path}")?;
    }
    for path in &report.pruned {
        writeln!(out, "pruned {path}")?;
    }
    for path in &report.unchanged {
        writeln!(out, "unchanged {path}")?;
    }
    out.flush()
}

/// Renders a [`SyncDryRunReport`] on `out` as unified diffs (or a single status
/// line when disabled or no files would change).
pub fn write_human_sync_dry_run<W: Write>(
    out: &mut W,
    report: &SyncDryRunReport,
) -> io::Result<()> {
    if !report.enabled {
        writeln!(out, "sync disabled")?;
        return out.flush();
    }
    let mut emitted_any = false;
    for entry in &report.diffs {
        if !entry.diff.is_empty() {
            out.write_all(entry.diff.as_bytes())?;
            if !entry.diff.ends_with('\n') {
                out.write_all(b"\n")?;
            }
            emitted_any = true;
        }
    }
    if !emitted_any {
        writeln!(out, "sync dry-run: no changes")?;
    }
    out.flush()
}

/// Renders a passing [`SyncCheckReport`] on `out`.
pub fn write_human_sync_check<W: Write>(out: &mut W, report: &SyncCheckReport) -> io::Result<()> {
    if !report.enabled {
        writeln!(out, "sync disabled")?;
    } else if report.obsolete_kept.is_empty() {
        writeln!(
            out,
            "sync check: ok (all compiled vendor configs are up to date)"
        )?;
    } else {
        writeln!(
            out,
            "sync check: ok (all compiled vendor configs are up to date; {} obsolete managed target(s) kept)",
            report.obsolete_kept.len()
        )?;
        for path in &report.obsolete_kept {
            writeln!(out, "  obsolete kept: {path}")?;
        }
    }
    out.flush()
}

fn write_reconcile_outcome_line<W: Write>(
    out: &mut W,
    outcome: &ReconcileOutcome,
) -> io::Result<()> {
    match &outcome.settlement {
        ReconcileSettlement::NoPending => writeln!(out, "no pending dispatch")?,
        ReconcileSettlement::Waiting {
            pr_number,
            sha,
            provider,
            elapsed_seconds,
        } => writeln!(
            out,
            "PR #{pr_number} ({}): waiting on `{provider}` ({elapsed_seconds}s)",
            sha.short()
        )?,
        ReconcileSettlement::InProgress {
            pr_number,
            sha,
            provider,
            evidence,
        } => writeln!(
            out,
            "PR #{pr_number} ({}): in progress on `{provider}` ({evidence})",
            sha.short()
        )?,
        ReconcileSettlement::DeferredPollIncomplete {
            pr_number,
            sha,
            provider,
            reason,
        } => writeln!(
            out,
            "PR #{pr_number} ({}): deferred `{provider}` ({reason})",
            sha.short()
        )?,
        ReconcileSettlement::Adopted { receipt } => writeln!(
            out,
            "PR #{} ({}): adopted marker for `{}` (attempt {})",
            receipt.pr_number,
            receipt.sha.short(),
            receipt.provider,
            receipt.attempt
        )?,
        ReconcileSettlement::Evicted {
            pr_number,
            sha,
            provider,
            reason,
        } => writeln!(
            out,
            "PR #{pr_number} ({}): evicted `{provider}` ({reason})",
            sha.short()
        )?,
        ReconcileSettlement::Resolved {
            pr_number,
            sha,
            provider,
            disposition,
        } => writeln!(
            out,
            "PR #{pr_number} ({}): resolved `{provider}` ({})",
            sha.short(),
            disposition_label(disposition)
        )?,
        ReconcileSettlement::TimedOut {
            pr_number,
            sha,
            provider,
            breaker_tripped,
        } => writeln!(
            out,
            "PR #{pr_number} ({}): timed out `{provider}` (breaker_tripped={breaker_tripped})",
            sha.short()
        )?,
    }
    if let Some(cascade) = &outcome.cascade {
        match cascade {
            DispatchReport::Dispatched { receipt, .. } => writeln!(
                out,
                "  cascade -> dispatched to `{}` (attempt {})",
                receipt.provider, receipt.attempt
            )?,
            DispatchReport::Unconfirmed { receipt, .. } => writeln!(
                out,
                "  cascade -> unconfirmed on `{}` (attempt {})",
                receipt.provider, receipt.attempt
            )?,
            DispatchReport::AllExhausted {
                notified, skipped, ..
            } => {
                writeln!(out, "  cascade -> all exhausted (notified={notified})")?;
                write_skipped_providers(out, skipped)?;
            }
            DispatchReport::DryRunSelected { provider, .. } => {
                writeln!(out, "  cascade -> dry-run selected `{provider}`")?;
            }
            DispatchReport::DryRunAllExhausted { skipped } => {
                writeln!(out, "  cascade -> dry-run all exhausted")?;
                write_skipped_providers(out, skipped)?;
            }
            DispatchReport::Skipped { reason, .. } => {
                writeln!(out, "  cascade -> skipped ({reason})")?;
            }
            DispatchReport::AlreadyPending { receipt } => {
                writeln!(
                    out,
                    "  cascade -> already pending on `{}`",
                    receipt.provider
                )?;
            }
            DispatchReport::AlreadyCompleted { provider, .. } => {
                writeln!(out, "  cascade -> already completed on `{provider}`")?;
            }
        }
    }
    Ok(())
}

fn fmt_remote_breaker(entry: &RemoteProviderStatusEntry) -> String {
    if let Some(until) = entry.exhausted_until {
        return match &entry.exhausted_reason {
            Some(reason) => format!("exhausted until {} ({reason})", fmt_ts(until)),
            None => format!("exhausted until {}", fmt_ts(until)),
        };
    }
    if let Some(until) = entry.cooldown_until {
        let kind = entry.cooldown_kind.map_or("rate_limit", cooldown_kind_str);
        return match &entry.cooldown_reason {
            Some(reason) => format!("{kind} until {} ({reason})", fmt_ts(until)),
            None => format!("{kind} until {}", fmt_ts(until)),
        };
    }
    if !entry.author_cooldowns.is_empty() {
        return match entry.author_cooldown_expires_in_seconds {
            Some(secs) => format!(
                "{} author cooldown(s) (expires in {})",
                entry.author_cooldowns.len(),
                fmt_compact_duration(secs)
            ),
            None => format!("{} author cooldown(s)", entry.author_cooldowns.len()),
        };
    }
    "ready".to_owned()
}

/// Renders a fixed-width pure-ASCII byte gauge (`[####----]`) using exact
/// integer arithmetic (zero floating point).
#[must_use]
pub fn render_ascii_byte_gauge(used_bytes: usize, limit_bytes: usize, width: usize) -> String {
    let filled = if width == 0 || used_bytes == 0 {
        0
    } else if limit_bytes == 0 {
        width
    } else {
        let scaled = (used_bytes as u128).saturating_mul(width as u128) / (limit_bytes as u128);
        usize::try_from(scaled.min(width as u128)).unwrap_or(width)
    };
    let mut bar = String::with_capacity(width + 2);
    bar.push('[');
    for _ in 0..filled {
        bar.push('#');
    }
    for _ in filled..width {
        bar.push('-');
    }
    bar.push(']');
    bar
}

/// Formats integer basis points (`10_000` = `100.00%`) as a fixed-precision
/// decimal percentage without floating-point arithmetic.
#[must_use]
pub fn fmt_bps_pct(bps: u32) -> String {
    format!("{}.{:02}%", bps / 100, bps % 100)
}

/// Formats a whole-second duration compactly using up to two units
/// (`45s`, `5m`, `12m30s`, `2h15m`, `3d4h`).
#[must_use]
pub fn fmt_compact_duration(seconds: u64) -> String {
    if seconds < 60 {
        return format!("{seconds}s");
    }
    if seconds < 3_600 {
        let mins = seconds / 60;
        let secs = seconds % 60;
        return if secs == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m{secs}s")
        };
    }
    if seconds < 86_400 {
        let hours = seconds / 3_600;
        let mins = (seconds % 3_600) / 60;
        return if mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h{mins}m")
        };
    }
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    if hours == 0 {
        format!("{days}d")
    } else {
        format!("{days}d{hours}h")
    }
}

fn fmt_remote_budget_line(report: &RemoteStatusReport) -> String {
    let gauge = render_ascii_byte_gauge(
        report.state_bytes,
        report.submitting_limit_bytes,
        ASCII_GAUGE_WIDTH,
    );
    let usage = if report.submitting_limit_bytes == 0 && report.state_bytes > 0 {
        format!("over 0 B submitting limit ({} B used)", report.state_bytes)
    } else {
        format!(
            "{} ({}/{} B submitting limit)",
            fmt_bps_pct(report.submitting_usage_bps),
            report.state_bytes,
            report.submitting_limit_bytes
        )
    };
    let compaction = match report.compaction_tier {
        CompactionTier::None => "none".to_owned(),
        CompactionTier::BudgetExceeded => "budget_exceeded (exceeds submitting limit)".to_owned(),
        tier => match report.projected_compacted_bytes {
            Some(bytes) => format!("{} (would compact to {bytes} B)", tier.as_str()),
            None => tier.as_str().to_owned(),
        },
    };
    format!(
        "Budget: {gauge} {usage} (max {} B, reserve {} B) · compaction: {compaction}",
        report.max_bytes, report.reserve_headroom_bytes
    )
}

fn fmt_age_cell(age_secs: Option<u64>) -> String {
    age_secs.map_or_else(
        || "-".to_owned(),
        |secs| format!("{} ago", fmt_compact_duration(secs)),
    )
}

fn fmt_next_slot_cell(
    disabled: bool,
    blocked_indefinitely: bool,
    next_slot_at: Option<DateTime<Utc>>,
    next_slot_in_seconds: Option<u64>,
) -> String {
    if disabled {
        return "-".to_owned();
    }
    if blocked_indefinitely {
        return "blocked".to_owned();
    }
    match (next_slot_at, next_slot_in_seconds) {
        (Some(at), Some(secs)) => format!("in {} ({})", fmt_compact_duration(secs), fmt_ts(at)),
        (Some(at), None) => fmt_ts(at),
        (None, _) => "now".to_owned(),
    }
}

const fn disposition_label(disposition: &AttemptDisposition) -> &'static str {
    match disposition {
        AttemptDisposition::Succeeded { .. } => "succeeded",
        AttemptDisposition::NoOp { .. } => "no_op",
        AttemptDisposition::Ineligible { .. } => "ineligible",
        AttemptDisposition::TransientFailure { .. } => "transient_failure",
        AttemptDisposition::ConfigError { .. } => "config_error",
        AttemptDisposition::QuotaDenied { .. } => "quota_denied",
        AttemptDisposition::Uncertain { .. } => "uncertain",
    }
}

fn write_skipped_providers<W: Write>(out: &mut W, skipped: &[SkippedProvider]) -> io::Result<()> {
    for entry in skipped {
        writeln!(
            out,
            "  - {}: {}",
            entry.provider,
            format_pr_skip_reason(&entry.reason)
        )?;
    }
    Ok(())
}

fn format_pr_skip_reason(reason: &PrSkipReason) -> String {
    match reason {
        PrSkipReason::Disabled => "disabled".to_owned(),
        PrSkipReason::AlreadyAttempted => "already attempted".to_owned(),
        PrSkipReason::Cooldown {
            until,
            reason: Some(detail),
            ..
        } => format!(
            "cooldown until {} ({detail})",
            until.to_rfc3339_opts(SecondsFormat::Secs, true)
        ),
        PrSkipReason::Cooldown {
            until,
            reason: None,
            ..
        } => format!(
            "cooldown until {}",
            until.to_rfc3339_opts(SecondsFormat::Secs, true)
        ),
        PrSkipReason::AuthorCooldown { until, reason } => format!(
            "author cooldown until {} ({reason})",
            until.to_rfc3339_opts(SecondsFormat::Secs, true)
        ),
        PrSkipReason::BillingCycleExhausted {
            until,
            reason: Some(detail),
        } => format!(
            "billing cycle exhausted until {} ({detail})",
            until.to_rfc3339_opts(SecondsFormat::Secs, true)
        ),
        PrSkipReason::BillingCycleExhausted {
            until,
            reason: None,
        } => format!(
            "billing cycle exhausted until {}",
            until.to_rfc3339_opts(SecondsFormat::Secs, true)
        ),
        PrSkipReason::HourlyCapExceeded { count, cap, .. } => {
            format!("hourly cap exceeded ({count}/{cap})")
        }
        PrSkipReason::Rolling7dCapExceeded { count, cap, .. } => {
            format!("7d cap exceeded ({count}/{cap})")
        }
        PrSkipReason::MonthlyCapExceeded { used, cap, .. } => {
            format!("monthly cap exceeded ({used}/{cap})")
        }
        PrSkipReason::Rejected { disposition } => {
            let sanitized = disposition.sanitized();
            let label = disposition_label(&sanitized);
            match sanitized {
                AttemptDisposition::Succeeded { .. } => label.to_owned(),
                AttemptDisposition::NoOp { reason }
                | AttemptDisposition::Ineligible { reason }
                | AttemptDisposition::TransientFailure { reason }
                | AttemptDisposition::ConfigError { reason, .. }
                | AttemptDisposition::QuotaDenied { reason, .. }
                | AttemptDisposition::Uncertain { reason } => format!("{label} ({reason})"),
            }
        }
    }
}

/// Writes a human-readable error message and any warnings to `err`.
pub fn write_human_error<W: Write>(
    err: &mut W,
    message: &str,
    warnings: &[String],
    quiet: bool,
) -> io::Result<()> {
    if !quiet {
        write_human_warnings(err, warnings)?;
    }
    writeln!(err, "error: {message}")?;
    err.flush()
}

fn write_human_warnings<W: Write>(err: &mut W, warnings: &[String]) -> io::Result<()> {
    for warning in warnings {
        writeln!(err, "warning: {warning}")?;
    }
    Ok(())
}

fn write_child_streams<WO: Write, WE: Write>(
    out: &mut WO,
    err: &mut WE,
    stdout: &str,
    stderr: &str,
) -> io::Result<()> {
    if !stdout.is_empty() {
        out.write_all(stdout.as_bytes())?;
        out.flush()?;
    }
    if !stderr.is_empty() {
        err.write_all(stderr.as_bytes())?;
        if !stderr.ends_with('\n') {
            err.write_all(b"\n")?;
        }
    }
    Ok(())
}

fn write_skipped_lines<W: Write>(w: &mut W, skipped: &[LocalSkippedProfile]) -> io::Result<()> {
    for item in skipped {
        writeln!(
            w,
            "  skipped `{}` (bucket `{}`): {}",
            item.profile,
            item.bucket,
            format_skip_reason(&item.reason)
        )?;
    }
    Ok(())
}

fn write_attempt_lines<W: Write>(w: &mut W, attempts: &[LocalAttemptRecord]) -> io::Result<()> {
    for item in attempts {
        writeln!(
            w,
            "  attempted `{}` (bucket `{}`): {}",
            item.profile,
            item.bucket,
            format_attempt_outcome(&item.outcome)
        )?;
        if let LocalAttemptOutcome::FailedTransient {
            partial_stdout,
            partial_stdout_truncated,
            stderr,
            stderr_truncated,
            ..
        } = &item.outcome
        {
            write_diagnostic_block(w, "stderr", stderr.as_deref(), *stderr_truncated)?;
            write_diagnostic_block(
                w,
                "partial_stdout",
                partial_stdout.as_deref(),
                *partial_stdout_truncated,
            )?;
        }
    }
    Ok(())
}

fn write_diagnostic_block<W: Write>(
    w: &mut W,
    label: &str,
    content: Option<&str>,
    truncated: bool,
) -> io::Result<()> {
    match (content, truncated) {
        (Some(text), false) => {
            writeln!(w, "    {label}:")?;
            for line in text.lines() {
                writeln!(w, "      {line}")?;
            }
        }
        (Some(text), true) => {
            writeln!(w, "    {label} (truncated):")?;
            for line in text.lines() {
                writeln!(w, "      {line}")?;
            }
        }
        (None, true) => {
            writeln!(w, "    {label} (truncated): (empty after sanitization)")?;
        }
        (None, false) => {}
    }
    Ok(())
}

fn format_skip_reason(reason: &SkipReason) -> String {
    match reason {
        SkipReason::Cooldown {
            kind,
            until,
            reason,
        } => match reason {
            Some(r) => format!(
                "{} cooldown until {} ({})",
                cooldown_kind_str(*kind),
                fmt_ts(*until),
                cooldown_reason_str(*r)
            ),
            None => format!(
                "{} cooldown until {}",
                cooldown_kind_str(*kind),
                fmt_ts(*until)
            ),
        },
        SkipReason::HourlyCapExceeded {
            count,
            cap,
            ready_at,
        } => format_cap_exceeded("hourly", *count, cap.get(), *ready_at),
        SkipReason::Rolling7dCapExceeded {
            count,
            cap,
            ready_at,
        } => format_cap_exceeded("7d", *count, cap.get(), *ready_at),
        SkipReason::MonthlyCapExceeded {
            used,
            cap,
            ready_at,
        } => format_cap_exceeded("monthly", *used as usize, cap.get(), *ready_at),
    }
}

fn format_cap_exceeded(
    label: &str,
    used: usize,
    cap: u32,
    ready_at: Option<DateTime<Utc>>,
) -> String {
    match ready_at {
        Some(ts) => format!(
            "{label} cap reached ({used}/{cap}, ready at {})",
            fmt_ts(ts)
        ),
        None => format!("{label} cap reached ({used}/{cap})"),
    }
}

fn format_attempt_outcome(outcome: &LocalAttemptOutcome) -> String {
    match outcome {
        LocalAttemptOutcome::Completed {
            exit_code: code,
            duration_ms,
            ..
        } => format!("completed (exit code {code}, {duration_ms}ms)"),
        LocalAttemptOutcome::GateFailed {
            exit_code: code,
            duration_ms,
        } => format!("severity gate failed (exit code {code}, {duration_ms}ms)"),
        LocalAttemptOutcome::RateLimited {
            scope,
            cooldown_until,
            reason,
            ..
        } => match cooldown_until {
            Some(until) => format!(
                "rate limited ({}; {reason}; cooldown until {})",
                limit_scope_str(*scope),
                fmt_ts(*until)
            ),
            None => format!("rate limited ({}; {reason})", limit_scope_str(*scope)),
        },
        LocalAttemptOutcome::FailedTransient { reason, .. } => {
            format!("transient failure: {reason}")
        }
        LocalAttemptOutcome::FailedConfig { reason } => format!("configuration failure: {reason}"),
    }
}

fn fmt_ratio(count: usize, cap: Option<u32>) -> String {
    match cap {
        Some(limit) => format!("{count}/{limit}"),
        None => format!("{count}/-"),
    }
}

fn fmt_cooldown(entry: &BucketStatusEntry) -> String {
    match entry.cooldown_until {
        Some(until) => {
            let kind = entry.cooldown_kind.map_or("rate_limit", cooldown_kind_str);
            match entry.cooldown_reason {
                Some(reason) => format!(
                    "{kind} until {} ({})",
                    fmt_ts(until),
                    cooldown_reason_str(reason)
                ),
                None => format!("{kind} until {}", fmt_ts(until)),
            }
        }
        None => "ready".to_owned(),
    }
}

fn write_table_row<W: Write, const N: usize>(
    out: &mut W,
    cells: &[&str; N],
    widths: &[usize; N],
) -> io::Result<()> {
    for (idx, (&cell, &width)) in cells.iter().zip(widths.iter()).enumerate() {
        if idx + 1 == cells.len() {
            writeln!(out, "{cell}")?;
        } else {
            write!(out, "{cell:<width$}  ")?;
        }
    }
    Ok(())
}

fn fmt_ts(ts: DateTime<Utc>) -> String {
    truncate_seconds(ts).to_rfc3339_opts(SecondsFormat::Secs, true)
}

const fn cooldown_kind_str(kind: CooldownKind) -> &'static str {
    match kind {
        CooldownKind::RateLimit => "rate_limit",
        CooldownKind::Timeout => "timeout",
    }
}

const fn cooldown_reason_str(reason: CooldownReason) -> &'static str {
    match reason {
        CooldownReason::RateLimited => "rate_limited",
        CooldownReason::FairUseLimited => "fair_use_limited",
        CooldownReason::BillingCycleExhausted => "billing_cycle_exhausted",
        CooldownReason::PaidCreditsConfirmationRequired => "paid_credits_confirmation_required",
        CooldownReason::QuotaFloorReached => "quota_floor_reached",
        CooldownReason::Timeout => "timeout",
    }
}

const fn limit_scope_str(scope: LimitScope) -> &'static str {
    match scope {
        LimitScope::RollingWindow => "rolling_window",
        LimitScope::FairUse => "fair_use",
        LimitScope::BillingCycle => "billing_cycle",
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::Value;

    use super::*;

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
    }

    #[test]
    fn json_envelope_always_includes_all_seven_fields() {
        let now = utc(2026, 12, 17, 15, 30, 45);
        let env = JsonEnvelope::error(
            "run",
            now,
            vec!["heads up".to_owned()],
            JsonError {
                code: "validation_error",
                exit_code: 2,
                message: "bad flag".to_owned(),
            },
        );
        let mut buf = Vec::new();
        write_json_envelope(&mut buf, &env).unwrap();
        let line = String::from_utf8(buf).unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(line.lines().count(), 1);

        let parsed: Value = serde_json::from_str(&line).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj.len(), 7);
        assert_eq!(obj["schema_version"], 1);
        assert_eq!(obj["command"], "run");
        assert_eq!(obj["ok"], false);
        assert_eq!(obj["timestamp"], "2026-12-17T15:30:45Z");
        assert!(obj["data"].is_null());
        assert_eq!(obj["warnings"], serde_json::json!(["heads up"]));
        assert_eq!(obj["error"]["code"], "validation_error");
        assert_eq!(obj["error"]["exit_code"], 2);
        assert_eq!(obj["error"]["message"], "bad flag");
    }

    #[test]
    fn human_status_and_reset_render_cleanly() {
        let now = utc(2026, 12, 17, 16, 0, 0);
        let report = StatusReport {
            backend: "file",
            state_file: "/tmp/local-state.json".to_owned(),
            state_exists: true,
            schema_version: 1,
            updated_at: Some(now),
            default_order: vec![ProviderName::try_from("claude").unwrap()],
            buckets: vec![BucketStatusEntry {
                bucket: BucketId::try_from("claude-personal").unwrap(),
                profiles: vec![ProviderName::try_from("claude").unwrap()],
                configured: true,
                hourly_count: 1,
                hourly_cap: Some(3),
                rolling_7d_count: 4,
                rolling_7d_cap: None,
                monthly_count: 10,
                monthly_cap: Some(50),
                monthly_window_start: Some(utc(2026, 12, 1, 0, 0, 0)),
                reset_day: Some(ResetDay::default()),
                active_reservations: 0,
                cooldown_until: None,
                cooldown_kind: None,
                cooldown_reason: None,
                last_dispatched_at: Some(now),
                last_succeeded_at: Some(now),
                retained_runs_1h: 1,
                retained_runs_24h: 2,
                retained_runs_7d: 4,
                next_slot_at: None,
                next_slot_in_seconds: None,
                next_slot_blocked_indefinitely: false,
                last_dispatched_age_seconds: Some(0),
                last_succeeded_age_seconds: Some(0),
            }],
            active_reservations: Vec::new(),
        };
        let mut out = Vec::new();
        write_human_status(&mut out, &report).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Local state: /tmp/local-state.json (updated 2026-12-17T16:00:00Z)"));
        assert!(text.contains("claude-personal"));
        assert!(text.contains("1/3"));
        assert!(text.contains("4/-"));
        assert!(text.contains("10/50"));
        assert!(text.contains("1/2/4"));
        assert!(text.contains("0s ago"));
        assert!(text.contains("now"));
        assert!(text.contains("ready"));

        let reset = ResetReport {
            backend: "file",
            state_file: "/tmp/local-state.json".to_owned(),
            bucket: None,
            clear_reservations: false,
            changed: false,
            cleared_cooldowns: BTreeSet::new(),
            cleared_reservations: Vec::new(),
        };
        let mut reset_out = Vec::new();
        write_human_reset(&mut reset_out, &reset).unwrap();
        let reset_text = String::from_utf8(reset_out).unwrap();
        assert!(reset_text.contains("No cooldowns or reservations cleared"));
    }

    #[test]
    fn human_run_renders_failed_attempt_snippets_only_on_all_failed_or_exhausted() {
        let failed_attempt = LocalAttemptRecord {
            profile: ProviderName::try_from("primary").unwrap(),
            bucket: BucketId::try_from("primary").unwrap(),
            outcome: LocalAttemptOutcome::FailedTransient {
                reason: "command exited with status 1".to_owned(),
                has_partial_stdout: true,
                partial_stdout: Some("partial-line-1\npartial-line-2".to_owned()),
                partial_stdout_truncated: true,
                stderr: Some("stderr-line-1\nstderr-line-2".to_owned()),
                stderr_truncated: false,
            },
            diff_filter: None,
            diff_warnings: Vec::new(),
        };
        let empty_trunc_attempt = LocalAttemptRecord {
            profile: ProviderName::try_from("secondary").unwrap(),
            bucket: BucketId::try_from("secondary").unwrap(),
            outcome: LocalAttemptOutcome::FailedTransient {
                reason: "command exited with status 1".to_owned(),
                has_partial_stdout: false,
                partial_stdout: None,
                partial_stdout_truncated: false,
                stderr: None,
                stderr_truncated: true,
            },
            diff_filter: None,
            diff_warnings: Vec::new(),
        };

        let all_failed = LocalRunReport::AllFailed {
            skipped: Vec::new(),
            attempts: vec![failed_attempt.clone(), empty_trunc_attempt],
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        write_human_run(&mut out, &mut err, &all_failed, &[], false).unwrap();
        assert!(out.is_empty());
        let err_text = String::from_utf8(err).unwrap();
        assert!(err_text.contains("    stderr:\n      stderr-line-1\n      stderr-line-2\n"));
        assert!(err_text.contains(
            "    partial_stdout (truncated):\n      partial-line-1\n      partial-line-2\n"
        ));
        assert!(err_text.contains("    stderr (truncated): (empty after sanitization)\n"));

        let completed = LocalRunReport::Completed {
            profile: ProviderName::try_from("fallback").unwrap(),
            bucket: BucketId::try_from("fallback").unwrap(),
            exit_code: 0,
            duration_ms: 12,
            reused: false,
            review_skipped: false,
            stdout: "winner-output\n".to_owned(),
            stderr: String::new(),
            skipped: Vec::new(),
            attempts: vec![failed_attempt],
        };
        let mut c_out = Vec::new();
        let mut c_err = Vec::new();
        write_human_run(&mut c_out, &mut c_err, &completed, &[], false).unwrap();
        assert_eq!(String::from_utf8(c_out).unwrap(), "winner-output\n");
        let c_err_text = String::from_utf8(c_err).unwrap();
        assert!(!c_err_text.contains("stderr-line-1"));
        assert!(!c_err_text.contains("partial-line-1"));
    }

    #[test]
    fn human_dispatch_exhausted_prints_per_provider_reasons() {
        let skipped = vec![
            SkippedProvider {
                provider: ProviderName::try_from("coderabbit").unwrap(),
                reason: PrSkipReason::Rejected {
                    disposition: AttemptDisposition::ConfigError {
                        reason: "auth_rejected".to_owned(),
                        billing_inactive: false,
                    },
                },
            },
            SkippedProvider {
                provider: ProviderName::try_from("greptile").unwrap(),
                reason: PrSkipReason::Rejected {
                    disposition: AttemptDisposition::TransientFailure {
                        reason: "transient_failure".to_owned(),
                    },
                },
            },
        ];
        let report = DispatchReport::AllExhausted {
            pr_number: crate::types::PrNumber::try_from(15u64).unwrap(),
            sha: crate::types::CommitSha::try_from("44c2d653c56129964b2946a01bc93efabf05f659")
                .unwrap(),
            notified: false,
            skipped: skipped.clone(),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        write_human_dispatch(&mut out, &mut err, &report, false).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "all providers exhausted for PR #15 (44c2d653; notified=false)\n  - coderabbit: config_error (auth_rejected)\n  - greptile: transient_failure (transient_failure)\n"
        );

        let dry = DispatchReport::DryRunAllExhausted {
            skipped: skipped.clone(),
        };
        let mut dry_out = Vec::new();
        let mut dry_err = Vec::new();
        write_human_dispatch(&mut dry_out, &mut dry_err, &dry, false).unwrap();
        assert!(
            String::from_utf8(dry_out)
                .unwrap()
                .contains("  - coderabbit: config_error (auth_rejected)\n")
        );

        let mut fail_out = Vec::new();
        let mut fail_err = Vec::new();
        write_human_dispatch(&mut fail_out, &mut fail_err, &report, true).unwrap();
        assert!(fail_out.is_empty());
        let fail_err_text = String::from_utf8(fail_err).unwrap();
        assert!(fail_err_text.starts_with("error: "));
        assert!(fail_err_text.contains("  - coderabbit: config_error (auth_rejected)\n"));
        assert!(fail_err_text.contains("  - greptile: transient_failure (transient_failure)\n"));

        let mut dry_fail_out = Vec::new();
        let mut dry_fail_err = Vec::new();
        write_human_dispatch(&mut dry_fail_out, &mut dry_fail_err, &dry, true).unwrap();
        assert!(dry_fail_out.is_empty());
        let dry_fail_err_text = String::from_utf8(dry_fail_err).unwrap();
        assert!(dry_fail_err_text.starts_with("error: "));
        assert!(
            dry_fail_err_text.contains("  - greptile: transient_failure (transient_failure)\n")
        );
    }

    #[test]
    fn ascii_byte_gauge_and_compact_duration_formatting_cover_boundaries() {
        assert_eq!(
            render_ascii_byte_gauge(0, 41_952, 20),
            "[--------------------]"
        );
        assert_eq!(
            render_ascii_byte_gauge(500, 41_952, 20),
            "[--------------------]"
        );
        assert_eq!(
            render_ascii_byte_gauge(20_976, 41_952, 20),
            "[##########----------]"
        );
        assert_eq!(
            render_ascii_byte_gauge(33_562, 41_952, 20),
            "[################----]"
        );
        assert_eq!(
            render_ascii_byte_gauge(39_855, 41_952, 20),
            "[###################-]"
        );
        assert_eq!(
            render_ascii_byte_gauge(41_952, 41_952, 20),
            "[####################]"
        );
        assert_eq!(
            render_ascii_byte_gauge(43_562, 41_952, 20),
            "[####################]"
        );
        assert_eq!(
            render_ascii_byte_gauge(100, 0, 20),
            "[####################]"
        );
        assert_eq!(render_ascii_byte_gauge(100, 41_952, 0), "[]");

        assert_eq!(fmt_bps_pct(0), "0.00%");
        assert_eq!(fmt_bps_pct(7_999), "79.99%");
        assert_eq!(fmt_bps_pct(8_000), "80.00%");
        assert_eq!(fmt_bps_pct(9_500), "95.00%");
        assert_eq!(fmt_bps_pct(10_383), "103.83%");

        assert_eq!(fmt_compact_duration(0), "0s");
        assert_eq!(fmt_compact_duration(59), "59s");
        assert_eq!(fmt_compact_duration(60), "1m");
        assert_eq!(fmt_compact_duration(90), "1m30s");
        assert_eq!(fmt_compact_duration(3_600), "1h");
        assert_eq!(fmt_compact_duration(3_660), "1h1m");
        assert_eq!(fmt_compact_duration(86_400), "1d");
        assert_eq!(fmt_compact_duration(90_000), "1d1h");

        assert_eq!(fmt_next_slot_cell(true, true, None, None), "-");
        assert_eq!(fmt_next_slot_cell(false, true, None, None), "blocked");
        assert_eq!(fmt_next_slot_cell(false, false, None, None), "now");
    }

    #[test]
    fn human_remote_status_renders_gauge_compaction_timeouts_next_slot_ages_and_overdue() {
        use crate::pr::state::format_attempt_id;
        use crate::types::{AttemptStatus, CommitSha, PrNumber, TriggerMode};

        let now = utc(2026, 12, 18, 12, 0, 0);
        let pr_12 = PrNumber::try_from(12u64).unwrap();
        let sha_a: CommitSha = "0123456789abcdef0123456789abcdef01234567".parse().unwrap();
        let pr_14 = PrNumber::try_from(14u64).unwrap();
        let sha_b: CommitSha = "fedcba9876543210fedcba9876543210fedcba98".parse().unwrap();

        let report = RemoteStatusReport {
            backend: "github_actions_var",
            repo: RepoSlug::try_from("acme/repo").unwrap(),
            variable_name: "SECONDCHAIR_STATE".to_owned(),
            state_exists: true,
            schema_version: 1,
            repository_id: Some(99),
            revision: 42,
            updated_at: Some(now),
            state_bytes: 43_562,
            max_bytes: 44_000,
            reserve_headroom_bytes: 2_048,
            submitting_limit_bytes: 41_952,
            submitting_usage_bps: 10_383,
            max_usage_bps: 9_900,
            budget_warning_level: BudgetWarningLevel::Critical,
            compaction_tier: CompactionTier::TrimTimestamps,
            projected_compacted_bytes: Some(41_940),
            providers: vec![
                RemoteProviderStatusEntry {
                    provider: ProviderName::try_from("coderabbit").unwrap(),
                    kind: Some(ProviderKind::CodeRabbit),
                    enabled: Some(true),
                    configured: true,
                    hourly_count: 2,
                    hourly_cap: Some(5),
                    rolling_7d_count: 10,
                    rolling_7d_cap: None,
                    monthly_count: 0,
                    monthly_cap: None,
                    monthly_window_start: None,
                    reset_day: None,
                    consecutive_timeouts: 2,
                    timeout_breaker_threshold: 3,
                    cooldown_until: None,
                    cooldown_kind: None,
                    cooldown_reason: None,
                    exhausted_until: None,
                    exhausted_reason: None,
                    author_cooldowns: BTreeMap::from([(
                        "secret-author-login".to_owned(),
                        AuthorCooldown {
                            cooldown_until: utc(2026, 12, 18, 12, 15, 0),
                            reason: "rate_limited".to_owned(),
                        },
                    )]),
                    author_cooldown_expires_in_seconds: Some(900),
                    next_slot_at: None,
                    next_slot_in_seconds: None,
                    next_slot_blocked_indefinitely: false,
                    last_dispatched_at: Some(utc(2026, 12, 18, 11, 50, 0)),
                    last_succeeded_at: Some(utc(2026, 12, 18, 11, 0, 0)),
                    last_dispatched_age_seconds: Some(600),
                    last_succeeded_age_seconds: Some(3_600),
                },
                RemoteProviderStatusEntry {
                    provider: ProviderName::try_from("greptile").unwrap(),
                    kind: Some(ProviderKind::Greptile),
                    enabled: Some(false),
                    configured: true,
                    hourly_count: 0,
                    hourly_cap: None,
                    rolling_7d_count: 0,
                    rolling_7d_cap: None,
                    monthly_count: 10,
                    monthly_cap: Some(10),
                    monthly_window_start: Some(utc(2026, 12, 1, 0, 0, 0)),
                    reset_day: Some(ResetDay::default()),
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
            pending_dispatches: vec![
                RemotePendingDispatchEntry {
                    receipt: PendingReceipt {
                        attempt_id: format_attempt_id(pr_12, &sha_a, 1),
                        pr_number: pr_12,
                        sha: sha_a,
                        provider: ProviderName::try_from("coderabbit").unwrap(),
                        provider_kind: ProviderKind::CodeRabbit,
                        trigger_mode: TriggerMode::Comment,
                        attempt: 1,
                        status: AttemptStatus::Pending,
                        pr_author: "octocat".to_owned(),
                        dispatched_at: utc(2026, 12, 18, 11, 50, 0),
                        first_in_progress_at: None,
                        trigger_comment_id: Some(501),
                        baseline_check_run_id: None,
                        baseline_status_id: None,
                        baseline_review_id: None,
                        remote_review_id: None,
                        charged_window_start: None,
                        charged_credits: 0,
                        reservation_settled: false,
                    },
                    age_seconds: 600,
                    in_progress_age_seconds: None,
                    timeout_seconds: 300,
                    overdue: true,
                },
                RemotePendingDispatchEntry {
                    receipt: PendingReceipt {
                        attempt_id: format_attempt_id(pr_14, &sha_b, 1),
                        pr_number: pr_14,
                        sha: sha_b,
                        provider: ProviderName::try_from("coderabbit").unwrap(),
                        provider_kind: ProviderKind::CodeRabbit,
                        trigger_mode: TriggerMode::Comment,
                        attempt: 1,
                        status: AttemptStatus::Pending,
                        pr_author: "octocat".to_owned(),
                        dispatched_at: utc(2026, 12, 18, 11, 58, 0),
                        first_in_progress_at: Some(utc(2026, 12, 18, 11, 59, 0)),
                        trigger_comment_id: Some(502),
                        baseline_check_run_id: None,
                        baseline_status_id: None,
                        baseline_review_id: None,
                        remote_review_id: None,
                        charged_window_start: None,
                        charged_credits: 0,
                        reservation_settled: false,
                    },
                    age_seconds: 120,
                    in_progress_age_seconds: Some(60),
                    timeout_seconds: 900,
                    overdue: false,
                },
            ],
            findings: Vec::new(),
        };

        let mut out = Vec::new();
        write_human_remote_status(&mut out, &report).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(
            "Budget: [####################] 103.83% (43562/41952 B submitting limit) (max 44000 B, reserve 2048 B) · compaction: trim_timestamps (would compact to 41940 B)"
        ));
        assert!(text.contains("2/3"));
        assert!(text.contains("10m ago"));
        assert!(text.contains("1h ago"));
        assert!(text.contains("1 author cooldown(s) (expires in 15m)"));
        assert!(!text.contains("secret-author-login"));
        assert!(text.contains("age=10m  OVERDUE (>= 5m)"));
        assert!(text.contains("age=2m  in_progress=1m\n"));
    }

    #[test]
    fn status_reports_preserve_v1_json_backward_compatibility() {
        use serde::Deserialize;

        use crate::pr::state::format_attempt_id;
        use crate::types::{AttemptStatus, CommitSha, PrNumber, TriggerMode};

        #[derive(Deserialize)]
        struct LegacyLocalStatus {
            backend: String,
            state_file: String,
            state_exists: bool,
            schema_version: u32,
            updated_at: Option<DateTime<Utc>>,
            default_order: Vec<String>,
            buckets: Vec<LegacyBucket>,
            active_reservations: Vec<Value>,
        }
        #[derive(Deserialize)]
        struct LegacyBucket {
            bucket: String,
            profiles: Vec<String>,
            configured: bool,
            hourly_count: usize,
            hourly_cap: Option<u32>,
            rolling_7d_count: usize,
            monthly_count: u32,
            active_reservations: usize,
            last_dispatched_at: Option<DateTime<Utc>>,
            last_succeeded_at: Option<DateTime<Utc>>,
        }

        #[derive(Deserialize)]
        struct LegacyRemoteStatus {
            backend: String,
            repo: String,
            variable_name: String,
            state_exists: bool,
            schema_version: u32,
            revision: u64,
            state_bytes: usize,
            max_bytes: usize,
            providers: Vec<LegacyRemoteProvider>,
            pending_dispatches: Vec<LegacyPending>,
            findings: Vec<Value>,
        }
        #[derive(Deserialize)]
        struct LegacyRemoteProvider {
            provider: String,
            configured: bool,
            hourly_count: usize,
            rolling_7d_count: usize,
            monthly_count: u32,
            consecutive_timeouts: u32,
            last_dispatched_at: Option<DateTime<Utc>>,
            last_succeeded_at: Option<DateTime<Utc>>,
        }
        #[derive(Deserialize)]
        struct LegacyPending {
            attempt_id: String,
            pr_number: u64,
            sha: String,
            provider: String,
            attempt: u32,
            status: String,
            dispatched_at: DateTime<Utc>,
        }

        let now = utc(2026, 12, 18, 12, 0, 0);
        let local_report = StatusReport {
            backend: "file",
            state_file: "/tmp/local-state.json".to_owned(),
            state_exists: true,
            schema_version: 1,
            updated_at: Some(now),
            default_order: vec![ProviderName::try_from("cr").unwrap()],
            buckets: vec![BucketStatusEntry {
                bucket: BucketId::try_from("b-cr").unwrap(),
                profiles: vec![ProviderName::try_from("cr").unwrap()],
                configured: true,
                hourly_count: 1,
                hourly_cap: Some(3),
                rolling_7d_count: 2,
                rolling_7d_cap: None,
                monthly_count: 0,
                monthly_cap: None,
                monthly_window_start: None,
                reset_day: None,
                active_reservations: 0,
                cooldown_until: None,
                cooldown_kind: None,
                cooldown_reason: None,
                last_dispatched_at: Some(now),
                last_succeeded_at: Some(now),
                retained_runs_1h: 1,
                retained_runs_24h: 2,
                retained_runs_7d: 2,
                next_slot_at: None,
                next_slot_in_seconds: None,
                next_slot_blocked_indefinitely: false,
                last_dispatched_age_seconds: Some(0),
                last_succeeded_age_seconds: Some(0),
            }],
            active_reservations: Vec::new(),
        };
        let local_json = serde_json::to_string(&local_report).unwrap();
        let legacy_local: LegacyLocalStatus = serde_json::from_str(&local_json).unwrap();
        assert_eq!(legacy_local.backend, "file");
        assert_eq!(legacy_local.schema_version, 1);
        assert_eq!(legacy_local.state_file, "/tmp/local-state.json");
        assert!(legacy_local.state_exists);
        assert_eq!(legacy_local.updated_at, Some(now));
        assert_eq!(legacy_local.default_order, vec!["cr"]);
        assert!(legacy_local.active_reservations.is_empty());
        assert_eq!(legacy_local.buckets[0].bucket, "b-cr");
        assert_eq!(legacy_local.buckets[0].profiles, vec!["cr"]);
        assert!(legacy_local.buckets[0].configured);
        assert_eq!(legacy_local.buckets[0].hourly_count, 1);
        assert_eq!(legacy_local.buckets[0].hourly_cap, Some(3));
        assert_eq!(legacy_local.buckets[0].rolling_7d_count, 2);
        assert_eq!(legacy_local.buckets[0].monthly_count, 0);
        assert_eq!(legacy_local.buckets[0].active_reservations, 0);
        assert_eq!(legacy_local.buckets[0].last_dispatched_at, Some(now));
        assert_eq!(legacy_local.buckets[0].last_succeeded_at, Some(now));

        let pr_1 = PrNumber::try_from(1u64).unwrap();
        let sha: CommitSha = "0123456789abcdef0123456789abcdef01234567".parse().unwrap();
        let remote_report = RemoteStatusReport {
            backend: "github_actions_var",
            repo: RepoSlug::try_from("acme/repo").unwrap(),
            variable_name: "SECONDCHAIR_STATE".to_owned(),
            state_exists: true,
            schema_version: 1,
            repository_id: Some(7),
            revision: 3,
            updated_at: Some(now),
            state_bytes: 1_000,
            max_bytes: 44_000,
            reserve_headroom_bytes: 2_048,
            submitting_limit_bytes: 41_952,
            submitting_usage_bps: 238,
            max_usage_bps: 227,
            budget_warning_level: BudgetWarningLevel::None,
            compaction_tier: CompactionTier::None,
            projected_compacted_bytes: Some(1_000),
            providers: vec![RemoteProviderStatusEntry {
                provider: ProviderName::try_from("coderabbit").unwrap(),
                kind: Some(ProviderKind::CodeRabbit),
                enabled: Some(true),
                configured: true,
                hourly_count: 1,
                hourly_cap: Some(5),
                rolling_7d_count: 2,
                rolling_7d_cap: None,
                monthly_count: 0,
                monthly_cap: None,
                monthly_window_start: None,
                reset_day: None,
                consecutive_timeouts: 1,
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
                last_dispatched_at: Some(now),
                last_succeeded_at: None,
                last_dispatched_age_seconds: Some(0),
                last_succeeded_age_seconds: None,
            }],
            pending_dispatches: vec![RemotePendingDispatchEntry {
                receipt: PendingReceipt {
                    attempt_id: format_attempt_id(pr_1, &sha, 1),
                    pr_number: pr_1,
                    sha: sha.clone(),
                    provider: ProviderName::try_from("coderabbit").unwrap(),
                    provider_kind: ProviderKind::CodeRabbit,
                    trigger_mode: TriggerMode::Comment,
                    attempt: 1,
                    status: AttemptStatus::Pending,
                    pr_author: "octocat".to_owned(),
                    dispatched_at: now,
                    first_in_progress_at: None,
                    trigger_comment_id: Some(9),
                    baseline_check_run_id: None,
                    baseline_status_id: None,
                    baseline_review_id: None,
                    remote_review_id: None,
                    charged_window_start: None,
                    charged_credits: 0,
                    reservation_settled: false,
                },
                age_seconds: 0,
                in_progress_age_seconds: None,
                timeout_seconds: 300,
                overdue: false,
            }],
            findings: Vec::new(),
        };
        let remote_json = serde_json::to_string(&remote_report).unwrap();
        let legacy_remote: LegacyRemoteStatus = serde_json::from_str(&remote_json).unwrap();
        assert_eq!(legacy_remote.backend, "github_actions_var");
        assert_eq!(legacy_remote.repo, "acme/repo");
        assert_eq!(legacy_remote.variable_name, "SECONDCHAIR_STATE");
        assert!(legacy_remote.state_exists);
        assert_eq!(legacy_remote.schema_version, 1);
        assert_eq!(legacy_remote.revision, 3);
        assert_eq!(legacy_remote.state_bytes, 1_000);
        assert_eq!(legacy_remote.max_bytes, 44_000);
        assert!(legacy_remote.findings.is_empty());
        assert_eq!(legacy_remote.providers[0].provider, "coderabbit");
        assert!(legacy_remote.providers[0].configured);
        assert_eq!(legacy_remote.providers[0].hourly_count, 1);
        assert_eq!(legacy_remote.providers[0].rolling_7d_count, 2);
        assert_eq!(legacy_remote.providers[0].monthly_count, 0);
        assert_eq!(legacy_remote.providers[0].consecutive_timeouts, 1);
        assert_eq!(legacy_remote.providers[0].last_dispatched_at, Some(now));
        assert_eq!(legacy_remote.providers[0].last_succeeded_at, None);
        assert_eq!(legacy_remote.pending_dispatches[0].pr_number, 1);
        assert_eq!(
            legacy_remote.pending_dispatches[0].attempt_id,
            format_attempt_id(pr_1, &sha, 1)
        );
        assert_eq!(legacy_remote.pending_dispatches[0].sha, sha.as_str());
        assert_eq!(legacy_remote.pending_dispatches[0].provider, "coderabbit");
        assert_eq!(legacy_remote.pending_dispatches[0].attempt, 1);
        assert_eq!(legacy_remote.pending_dispatches[0].status, "pending");
        assert_eq!(legacy_remote.pending_dispatches[0].dispatched_at, now);

        // Verify additive fields are present alongside legacy fields on the flattened element.
        let raw_val: Value = serde_json::from_str(&remote_json).unwrap();
        assert_eq!(raw_val["pending_dispatches"][0]["age_seconds"], 0);
        assert_eq!(raw_val["pending_dispatches"][0]["timeout_seconds"], 300);
        assert_eq!(raw_val["pending_dispatches"][0]["overdue"], false);
        assert_eq!(raw_val["reserve_headroom_bytes"], 2_048);
        assert_eq!(raw_val["submitting_limit_bytes"], 41_952);
        assert_eq!(raw_val["compaction_tier"], "none");
    }
}
