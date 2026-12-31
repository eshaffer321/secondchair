//! Strictly read-only full-chain failover simulation for `secondchair run --explain`.
//!
//! Evaluates every profile in the resolved (and `--profile` / `--exclude`
//! filtered) local chain independently against a single read-only, pruned
//! [`LocalState`] snapshot without writing state, creating directories or
//! lockfiles, spawning reviewer CLIs, calling `agy --no-server usage --json`,
//! or running `git diff`.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::config::detect::CODERABBIT_CONFIG_PATH;
use crate::config::{AgyUsageCheckMode, LocalProfileConfig};
use crate::error::{StateError, exit_code};
use crate::local::coderabbit_cli::has_flag_before_double_dash;
use crate::local::instructions::{InlineInstructionsOmitReason, InlineInstructionsPlan};
use crate::local::state::{BucketCandidate, FileLocalStore, LocalState, SkipReason};
use crate::quota::{
    NextSlotInput, ONE_HOUR, SEVEN_DAYS, compute_next_slot, count_in_rolling_window,
    effective_monthly_display, seconds_until, truncate_seconds,
};
use crate::types::{BucketId, ProviderKind, ProviderName};

/// Closed, sanitized effect of `--fresh` on an individual local profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshEffect {
    /// `--fresh` was not passed on this invocation.
    NotRequested,
    /// `--fresh` will be appended to `coderabbit-cli` arguments.
    Applied,
    /// `coderabbit-cli` profile `argv` already includes `--fresh` before `--`.
    AlreadyInArgv,
    /// Adapter is natively fresh on every invocation (`agy-cli`, `cubic-cli`).
    NativelyFresh,
    /// Adapter ignores `--fresh` (`greptile-cli`, `command`).
    Ignored,
}

impl FreshEffect {
    /// Returns the concise human-readable token for table rendering.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequested => "-",
            Self::Applied => "applied",
            Self::AlreadyInArgv => "already_in_argv",
            Self::NativelyFresh => "natively_fresh",
            Self::Ignored => "ignored",
        }
    }
}

/// Closed, sanitized reason why `--instructions` would be omitted for a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionsOmitReason {
    /// Only `.coderabbit.yaml` was passed; CodeRabbit config is excluded for this adapter.
    #[serde(rename = "only_coderabbit_config")]
    OnlyCodeRabbitConfig,
    /// Combined instruction text was empty after trimming BOM and whitespace.
    Empty,
    /// Combined instruction text exceeded the adapter's inline read or length budget.
    TooLong,
    /// Combined instruction text contained disallowed control characters.
    ControlChars,
    /// One or more instruction files were not valid UTF-8.
    InvalidUtf8,
    /// One or more instruction files could not be read as a regular file.
    Unreadable,
}

impl InstructionsOmitReason {
    /// Returns the stable machine-readable snake_case reason label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OnlyCodeRabbitConfig => "only_coderabbit_config",
            Self::Empty => "empty",
            Self::TooLong => "too_long",
            Self::ControlChars => "control_chars",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::Unreadable => "unreadable",
        }
    }
}

impl From<&InlineInstructionsOmitReason> for InstructionsOmitReason {
    fn from(reason: &InlineInstructionsOmitReason) -> Self {
        match reason {
            InlineInstructionsOmitReason::OnlyCodeRabbitConfig => Self::OnlyCodeRabbitConfig,
            InlineInstructionsOmitReason::Empty => Self::Empty,
            InlineInstructionsOmitReason::TooLong { .. } => Self::TooLong,
            InlineInstructionsOmitReason::ControlChars => Self::ControlChars,
            InlineInstructionsOmitReason::InvalidUtf8 => Self::InvalidUtf8,
            InlineInstructionsOmitReason::Unreadable => Self::Unreadable,
        }
    }
}

/// Closed, sanitized effect of `--instructions` on an individual local profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum InstructionsEffect {
    /// `--instructions` was not passed on this invocation.
    NotRequested,
    /// Validated instruction files will be forwarded to this adapter.
    Applied {
        /// `true` for `coderabbit-cli` when regular `.coderabbit.yaml` is
        /// prepended ahead of other supplied instruction files.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        prepends_coderabbit_yaml: bool,
    },
    /// Adapter skips forwarding instructions for a static, sanitized reason.
    Omitted { reason: InstructionsOmitReason },
    /// Adapter does not support `--instructions` (`command`).
    Ignored,
}

/// Per-profile simulation record emitted inside [`RunExplainReport`].
///
/// Intentionally omits `argv`, `binary`, resolved paths, `api_key_env`,
/// `env_passthrough`, `rate_limit_patterns`, `prompt`, and instruction file
/// bodies (`AGENTS.md` §8, ADR-014).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunExplainProfileEntry {
    pub profile: ProviderName,
    pub kind: ProviderKind,
    pub bucket: BucketId,
    pub ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<SkipReason>,
    pub credits_per_dispatch: u32,
    pub hourly_used: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hourly_cap: Option<u32>,
    pub rolling_7d_used: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolling_7d_cap: Option<u32>,
    pub monthly_used: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_cap: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_slot_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_slot_in_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub next_slot_blocked_indefinitely: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_check_mode: Option<AgyUsageCheckMode>,
    pub usage_check_skipped: bool,
    pub fresh_effect: FreshEffect,
    pub instructions_effect: InstructionsEffect,
}

/// Structured full-chain simulation report emitted by `secondchair run --explain`.
// WHY: Emit a dedicated `CommandReport::RunExplain` computed strictly from
// config and read-only `LocalState` without invoking `doctor` PATH/API-key
// probes, `agy usage --json`, or `git diff`. This keeps simulation
// instantaneous, zero-mutation, compatible with existing `schema_version = 1`
// `--dry-run` consumers, and free of drift against `doctor` and `v0.6.0`
// `diff_filter.rs`. Duplicating `doctor` checks or running raw `git diff` byte
// counts was rejected because it splits workstation diagnostics across commands
// and misreports diffs containing `[review].ignore` or omitted
// minified/oversized files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunExplainReport {
    pub action: &'static str,
    pub state_exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    pub selected: Option<ProviderName>,
    pub profiles: Vec<RunExplainProfileEntry>,
}

impl RunExplainReport {
    /// Returns exit code `0` when at least one profile is ready, or `6`
    /// (`ALL_EXHAUSTED`) when no profile can be selected.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        if self.selected.is_some() {
            exit_code::SUCCESS
        } else {
            exit_code::ALL_EXHAUSTED
        }
    }
}

/// Read-only runtime flag inputs evaluated across every profile during
/// [`explain_local`] / [`evaluate_local_explain`].
#[derive(Debug, Clone, Copy)]
pub struct ExplainContext<'a> {
    pub fresh: bool,
    pub instructions: &'a [String],
    pub prepend_coderabbit_yaml: bool,
    pub greptile_instructions: Option<&'a InlineInstructionsPlan>,
    pub cubic_instructions: Option<&'a InlineInstructionsPlan>,
}

/// Loads [`LocalState`] read-only, prunes expired rolling timestamps and
/// cooldowns in memory, and simulates the entire filtered profile chain.
pub async fn explain_local(
    profiles: &[(&ProviderName, &LocalProfileConfig)],
    store: &FileLocalStore,
    ctx: &ExplainContext<'_>,
) -> Result<RunExplainReport, StateError> {
    let (mut state, state_exists) = store.load_with_exists().await?;
    let now = truncate_seconds(store.now());
    state.prune_expired(now);
    Ok(evaluate_local_explain(
        profiles,
        &state,
        state_exists,
        now,
        ctx,
    ))
}

/// Pure, deterministic evaluation of every profile in `profiles` against the
/// same read-only `state` snapshot at `now` (never mutating or deducting
/// simulated quota between profiles).
#[must_use]
pub fn evaluate_local_explain(
    profiles: &[(&ProviderName, &LocalProfileConfig)],
    state: &LocalState,
    state_exists: bool,
    now: DateTime<Utc>,
    ctx: &ExplainContext<'_>,
) -> RunExplainReport {
    let now_sec = truncate_seconds(now);
    let mut seen: BTreeSet<&ProviderName> = BTreeSet::new();
    let mut selected: Option<ProviderName> = None;
    let mut entries = Vec::with_capacity(profiles.len());

    for &(profile_id, profile) in profiles {
        if !seen.insert(profile_id) {
            continue;
        }

        let candidate = BucketCandidate::from_profile(profile);
        let skip_reason = state
            .check_bucket_readiness(&candidate.bucket, &candidate.limits, now_sec)
            .err();
        let ready = skip_reason.is_none();
        if ready && selected.is_none() {
            selected = Some(profile_id.clone());
        }

        let bucket_state = state.buckets.get(&candidate.bucket);
        let timestamps = bucket_state.map_or(&[][..], |b| b.dispatch_timestamps.as_slice());
        let hourly_used = count_in_rolling_window(timestamps, now_sec, ONE_HOUR);
        let rolling_7d_used = count_in_rolling_window(timestamps, now_sec, SEVEN_DAYS);
        let (raw_monthly_window_start, raw_monthly_count) = bucket_state
            .map(|b| (b.monthly_window_start, b.monthly_count))
            .unwrap_or((None, 0));
        let (monthly_used, _) = effective_monthly_display(
            raw_monthly_window_start,
            raw_monthly_count,
            now_sec,
            candidate.limits.reset_day,
        );

        let active_cooldown_until = bucket_state
            .and_then(|b| b.cooldown_until)
            .map(truncate_seconds)
            .filter(|&until| until > now_sec);

        let next_slot_status = compute_next_slot(&NextSlotInput {
            now: now_sec,
            cooldown_until: active_cooldown_until,
            exhausted_until: None,
            dispatch_timestamps: timestamps,
            monthly_window_start: raw_monthly_window_start,
            monthly_count: raw_monthly_count,
            limits: Some(candidate.limits),
        });
        let next_slot_at = next_slot_status.ready_at();
        let next_slot_in_seconds = next_slot_at.and_then(|at| seconds_until(at, now_sec));
        let next_slot_blocked_indefinitely = next_slot_status.is_blocked_indefinitely();

        let (usage_check_mode, usage_check_skipped) = match profile {
            LocalProfileConfig::AgyCli(cfg) => (
                Some(cfg.usage_check),
                cfg.usage_check == AgyUsageCheckMode::Required,
            ),
            LocalProfileConfig::CodeRabbitCli(_)
            | LocalProfileConfig::GreptileCli(_)
            | LocalProfileConfig::CubicCli(_)
            | LocalProfileConfig::Command(_) => (None, false),
        };

        let fresh_effect = compute_fresh_effect(profile, ctx.fresh);
        let instructions_effect = compute_instructions_effect(profile, ctx);

        entries.push(RunExplainProfileEntry {
            profile: profile_id.clone(),
            kind: profile.kind(),
            bucket: candidate.bucket,
            ready,
            skip_reason,
            credits_per_dispatch: candidate.limits.credits_per_dispatch.get(),
            hourly_used,
            hourly_cap: candidate.limits.hourly_cap.map(NonZeroU32::get),
            rolling_7d_used,
            rolling_7d_cap: candidate.limits.rolling_7d_cap.map(NonZeroU32::get),
            monthly_used,
            monthly_cap: candidate.limits.monthly_cap.map(NonZeroU32::get),
            next_slot_at,
            next_slot_in_seconds,
            next_slot_blocked_indefinitely,
            usage_check_mode,
            usage_check_skipped,
            fresh_effect,
            instructions_effect,
        });
    }

    RunExplainReport {
        action: "explain",
        state_exists,
        updated_at: state_exists.then_some(truncate_seconds(state.updated_at)),
        selected,
        profiles: entries,
    }
}

fn compute_fresh_effect(profile: &LocalProfileConfig, fresh: bool) -> FreshEffect {
    if !fresh {
        return FreshEffect::NotRequested;
    }
    match profile {
        LocalProfileConfig::CodeRabbitCli(cfg) => {
            if has_flag_before_double_dash(&cfg.argv, "--fresh") {
                FreshEffect::AlreadyInArgv
            } else {
                FreshEffect::Applied
            }
        }
        LocalProfileConfig::AgyCli(_) | LocalProfileConfig::CubicCli(_) => {
            FreshEffect::NativelyFresh
        }
        LocalProfileConfig::GreptileCli(_) | LocalProfileConfig::Command(_) => FreshEffect::Ignored,
    }
}

fn compute_instructions_effect(
    profile: &LocalProfileConfig,
    ctx: &ExplainContext<'_>,
) -> InstructionsEffect {
    if ctx.instructions.is_empty() {
        return InstructionsEffect::NotRequested;
    }
    match profile {
        LocalProfileConfig::CodeRabbitCli(_) => InstructionsEffect::Applied {
            // Mirrors `coderabbit_cli::build_extra_args`: `.coderabbit.yaml` is
            // prepended ahead of any other supplied instruction files.
            prepends_coderabbit_yaml: ctx.prepend_coderabbit_yaml
                && ctx
                    .instructions
                    .iter()
                    .any(|p| p.as_str() != CODERABBIT_CONFIG_PATH),
        },
        LocalProfileConfig::GreptileCli(_) => inline_plan_to_effect(ctx.greptile_instructions),
        LocalProfileConfig::CubicCli(_) => inline_plan_to_effect(ctx.cubic_instructions),
        LocalProfileConfig::AgyCli(_) => {
            let has_non_coderabbit = ctx
                .instructions
                .iter()
                .any(|p| !p.eq_ignore_ascii_case(CODERABBIT_CONFIG_PATH));
            if has_non_coderabbit {
                InstructionsEffect::Applied {
                    prepends_coderabbit_yaml: false,
                }
            } else {
                InstructionsEffect::Omitted {
                    reason: InstructionsOmitReason::OnlyCodeRabbitConfig,
                }
            }
        }
        LocalProfileConfig::Command(_) => InstructionsEffect::Ignored,
    }
}

fn inline_plan_to_effect(plan: Option<&InlineInstructionsPlan>) -> InstructionsEffect {
    match plan {
        Some(InlineInstructionsPlan::Forward(_)) => InstructionsEffect::Applied {
            prepends_coderabbit_yaml: false,
        },
        Some(InlineInstructionsPlan::Omitted(reason)) => InstructionsEffect::Omitted {
            reason: InstructionsOmitReason::from(reason),
        },
        None => InstructionsEffect::NotRequested,
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeDelta, TimeZone};

    use super::*;
    use crate::config::UserConfig;
    use crate::local::state::{CooldownReason, LocalBucketState};
    use crate::types::CooldownKind;

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
    }

    fn empty_ctx() -> ExplainContext<'static> {
        ExplainContext {
            fresh: false,
            instructions: &[],
            prepend_coderabbit_yaml: false,
            greptile_instructions: None,
            cubic_instructions: None,
        }
    }

    #[test]
    fn shared_bucket_differing_credits_and_indefinite_block_without_deduction() {
        let cfg = UserConfig::from_toml_str(
            r#"
schema_version = 1
default_order = ["cheap", "expensive", "impossible"]

[profiles.cheap]
kind = "command"
bucket = "shared"
monthly_cap = 5
reset_day = 1
credits_per_dispatch = 1
argv = ["echo", "cheap"]

[profiles.expensive]
kind = "command"
bucket = "shared"
monthly_cap = 5
reset_day = 1
credits_per_dispatch = 3
argv = ["echo", "expensive"]

[profiles.impossible]
kind = "command"
bucket = "shared"
monthly_cap = 5
reset_day = 1
credits_per_dispatch = 6
argv = ["echo", "impossible"]
"#,
        )
        .unwrap();

        let now = utc(2026, 12, 15, 12, 0, 0);
        let mut state = LocalState::empty(now);
        state.buckets.insert(
            BucketId::try_from("shared").unwrap(),
            LocalBucketState {
                monthly_window_start: Some(utc(2026, 12, 1, 0, 0, 0)),
                monthly_count: 3,
                ..Default::default()
            },
        );

        let ordered: Vec<(&ProviderName, &LocalProfileConfig)> = cfg
            .default_order
            .iter()
            .map(|id| (id, &cfg.profiles[id]))
            .collect();
        let report = evaluate_local_explain(&ordered, &state, true, now, &empty_ctx());

        assert_eq!(report.exit_code(), exit_code::SUCCESS);
        assert_eq!(
            report.selected.as_ref().map(ProviderName::as_str),
            Some("cheap")
        );
        assert_eq!(report.profiles.len(), 3);

        // `cheap`: 3 + 1 <= 5 -> ready, and does NOT deduct quota for later profiles.
        let cheap = &report.profiles[0];
        assert!(cheap.ready);
        assert!(cheap.skip_reason.is_none());
        assert_eq!(cheap.credits_per_dispatch, 1);
        assert_eq!(cheap.monthly_used, 3);
        assert_eq!(cheap.monthly_cap, Some(5));
        assert_eq!(cheap.next_slot_at, None);
        assert!(!cheap.next_slot_blocked_indefinitely);

        // `expensive`: evaluated against the same `used = 3` snapshot -> 3 + 3 > 5 -> MonthlyCapExceeded.
        let expensive = &report.profiles[1];
        assert!(!expensive.ready);
        assert_eq!(expensive.credits_per_dispatch, 3);
        assert_eq!(expensive.monthly_used, 3);
        assert_eq!(expensive.monthly_cap, Some(5));
        assert!(matches!(
            expensive.skip_reason,
            Some(SkipReason::MonthlyCapExceeded { used: 3, cap, .. }) if cap.get() == 5
        ));
        assert_eq!(expensive.next_slot_at, Some(utc(2027, 1, 1, 0, 0, 0)));
        assert!(expensive.next_slot_in_seconds.is_some());
        assert!(!expensive.next_slot_blocked_indefinitely);

        // `impossible`: credits_per_dispatch (6) > monthly_cap (5) -> blocked indefinitely.
        let impossible = &report.profiles[2];
        assert!(!impossible.ready);
        assert_eq!(impossible.credits_per_dispatch, 6);
        assert_eq!(impossible.monthly_used, 3);
        assert_eq!(impossible.next_slot_at, None);
        assert_eq!(impossible.next_slot_in_seconds, None);
        assert!(impossible.next_slot_blocked_indefinitely);
    }

    #[test]
    fn short_cooldown_masking_longer_monthly_cap_surfaces_longer_next_slot() {
        let cfg = UserConfig::from_toml_str(
            r#"
schema_version = 1
default_order = ["masked"]

[profiles.masked]
kind = "command"
bucket = "masked"
monthly_cap = 5
reset_day = 1
argv = ["echo", "masked"]
"#,
        )
        .unwrap();

        let now = utc(2026, 12, 15, 12, 0, 0);
        let cooldown_until = now + TimeDelta::minutes(5);
        let month_end = utc(2027, 1, 1, 0, 0, 0);
        let mut state = LocalState::empty(now);
        state.buckets.insert(
            BucketId::try_from("masked").unwrap(),
            LocalBucketState {
                cooldown_until: Some(cooldown_until),
                cooldown_kind: Some(CooldownKind::RateLimit),
                cooldown_reason: Some(CooldownReason::RateLimited),
                monthly_window_start: Some(utc(2026, 12, 1, 0, 0, 0)),
                monthly_count: 5,
                ..Default::default()
            },
        );

        let ordered: Vec<(&ProviderName, &LocalProfileConfig)> = cfg
            .default_order
            .iter()
            .map(|id| (id, &cfg.profiles[id]))
            .collect();
        let report = evaluate_local_explain(&ordered, &state, true, now, &empty_ctx());

        assert_eq!(report.exit_code(), exit_code::ALL_EXHAUSTED);
        assert!(report.selected.is_none());
        let entry = &report.profiles[0];
        assert!(!entry.ready);
        // `check_bucket_readiness` short-circuits on Cooldown...
        assert!(matches!(
            entry.skip_reason,
            Some(SkipReason::Cooldown { until, .. }) if until == cooldown_until
        ));
        // ...while `compute_next_slot` takes the max across all active blockers (the longer monthly cap).
        assert_eq!(entry.next_slot_at, Some(month_end));
        assert_eq!(entry.next_slot_in_seconds, seconds_until(month_end, now));
        assert!(!entry.next_slot_blocked_indefinitely);
    }

    #[test]
    fn all_five_adapters_report_expected_fresh_instructions_and_usage_check_effects() {
        let cfg = UserConfig::from_toml_str(
            r#"
schema_version = 1
default_order = ["cr-plain", "cr-fresh", "gr", "cub", "agy-req", "agy-off", "cmd"]

[profiles.cr-plain]
kind = "coderabbit-cli"
bucket = "cr"
argv = ["coderabbit", "review", "--agent", "--base", "{base}"]

[profiles.cr-fresh]
kind = "coderabbit-cli"
bucket = "cr"
argv = ["coderabbit", "review", "--agent", "--fresh", "--base", "{base}"]

[profiles.gr]
kind = "greptile-cli"
bucket = "gr"

[profiles.cub]
kind = "cubic-cli"
bucket = "cub"

[profiles.agy-req]
kind = "agy-cli"
bucket = "agy-3p"
model = "claude-sonnet-5-5-high"
usage_check = "required"

[profiles.agy-off]
kind = "agy-cli"
bucket = "agy-gem"
model = "gemini-3-pro"
usage_check = "off"

[profiles.cmd]
kind = "command"
bucket = "cmd"
argv = ["echo", "hi"]
"#,
        )
        .unwrap();

        let now = utc(2026, 12, 15, 12, 0, 0);
        let state = LocalState::empty(now);
        let ordered: Vec<(&ProviderName, &LocalProfileConfig)> = cfg
            .default_order
            .iter()
            .map(|id| (id, &cfg.profiles[id]))
            .collect();

        let instructions = vec!["GUIDE.md".to_owned()];
        let gr_plan = InlineInstructionsPlan::Omitted(InlineInstructionsOmitReason::TooLong {
            measured: Some(2_500),
        });
        let cub_plan = InlineInstructionsPlan::Forward("safe guide".to_owned());
        let ctx = ExplainContext {
            fresh: true,
            instructions: &instructions,
            prepend_coderabbit_yaml: true,
            greptile_instructions: Some(&gr_plan),
            cubic_instructions: Some(&cub_plan),
        };

        let report = evaluate_local_explain(&ordered, &state, false, now, &ctx);
        assert_eq!(report.profiles.len(), 7);

        let by_id = |name: &str| {
            report
                .profiles
                .iter()
                .find(|p| p.profile.as_str() == name)
                .unwrap()
        };

        assert_eq!(by_id("cr-plain").fresh_effect, FreshEffect::Applied);
        assert_eq!(
            by_id("cr-plain").instructions_effect,
            InstructionsEffect::Applied {
                prepends_coderabbit_yaml: true
            }
        );
        assert_eq!(by_id("cr-plain").usage_check_mode, None);
        assert!(!by_id("cr-plain").usage_check_skipped);

        assert_eq!(by_id("cr-fresh").fresh_effect, FreshEffect::AlreadyInArgv);
        assert_eq!(by_id("gr").fresh_effect, FreshEffect::Ignored);
        assert_eq!(
            by_id("gr").instructions_effect,
            InstructionsEffect::Omitted {
                reason: InstructionsOmitReason::TooLong
            }
        );

        assert_eq!(by_id("cub").fresh_effect, FreshEffect::NativelyFresh);
        assert_eq!(
            by_id("cub").instructions_effect,
            InstructionsEffect::Applied {
                prepends_coderabbit_yaml: false
            }
        );

        assert_eq!(by_id("agy-req").fresh_effect, FreshEffect::NativelyFresh);
        assert_eq!(
            by_id("agy-req").instructions_effect,
            InstructionsEffect::Applied {
                prepends_coderabbit_yaml: false
            }
        );
        assert_eq!(
            by_id("agy-req").usage_check_mode,
            Some(AgyUsageCheckMode::Required)
        );
        assert!(by_id("agy-req").usage_check_skipped);

        assert_eq!(
            by_id("agy-off").usage_check_mode,
            Some(AgyUsageCheckMode::Off)
        );
        assert!(!by_id("agy-off").usage_check_skipped);

        assert_eq!(by_id("cmd").fresh_effect, FreshEffect::Ignored);
        assert_eq!(
            by_id("cmd").instructions_effect,
            InstructionsEffect::Ignored
        );

        // Only `.coderabbit.yaml` supplied: `coderabbit-cli` applies without extra prepend,
        // `agy-cli` reports `Omitted(OnlyCodeRabbitConfig)`, `greptile`/`cubic` follow their plan.
        let yaml_only = vec![CODERABBIT_CONFIG_PATH.to_owned()];
        let omit_cr_yaml =
            InlineInstructionsPlan::Omitted(InlineInstructionsOmitReason::OnlyCodeRabbitConfig);
        let yaml_ctx = ExplainContext {
            fresh: false,
            instructions: &yaml_only,
            prepend_coderabbit_yaml: true,
            greptile_instructions: Some(&omit_cr_yaml),
            cubic_instructions: Some(&omit_cr_yaml),
        };
        let yaml_report = evaluate_local_explain(&ordered, &state, false, now, &yaml_ctx);
        let yaml_by_id = |name: &str| {
            yaml_report
                .profiles
                .iter()
                .find(|p| p.profile.as_str() == name)
                .unwrap()
        };
        assert_eq!(
            yaml_by_id("cr-plain").instructions_effect,
            InstructionsEffect::Applied {
                prepends_coderabbit_yaml: false
            }
        );
        assert_eq!(
            yaml_by_id("gr").instructions_effect,
            InstructionsEffect::Omitted {
                reason: InstructionsOmitReason::OnlyCodeRabbitConfig
            }
        );
        assert_eq!(
            yaml_by_id("cub").instructions_effect,
            InstructionsEffect::Omitted {
                reason: InstructionsOmitReason::OnlyCodeRabbitConfig
            }
        );
        assert_eq!(
            yaml_by_id("agy-req").instructions_effect,
            InstructionsEffect::Omitted {
                reason: InstructionsOmitReason::OnlyCodeRabbitConfig
            }
        );
        assert_eq!(
            yaml_by_id("cmd").instructions_effect,
            InstructionsEffect::Ignored
        );
        let serialized = serde_json::to_string(&yaml_report).unwrap();
        assert!(serialized.contains("\"only_coderabbit_config\""));
    }
}
