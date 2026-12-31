//! Command-line definitions, compatibility guards, and local/remote execution.
//!
//! Exposes local commands (`run`, `status`, `reset`), remote PR routing
//! commands (`status --repo`, `dispatch`, `reconcile`, `reset --repo`),
//! `init`, `sync`, and `doctor` per `docs/design/04-adapters-cli-and-actions.md`
//! (§4), enforcing the command/backend/CI matrix (`03 §1`).

pub mod doctor;
pub mod init;
pub mod output;
pub mod step_summary;
pub mod workflow;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use chrono::{DateTime, Utc};
use clap::{ArgAction, ArgGroup, Args, Parser, Subcommand, ValueEnum};
use thiserror::Error;
use tracing::debug;

use crate::cli::doctor::{
    DoctorArgs, DoctorReport, doctor_report_error, execute_doctor, write_human_doctor,
};
use crate::cli::init::{InitArgs, check_config_not_sync_target, run_init_with_context};
use crate::cli::output::{
    BucketStatusEntry, InitReport, JsonEnvelope, JsonError, JsonRemediation,
    RemotePendingDispatchEntry, RemoteProviderStatusEntry, RemoteResetReport, RemoteStatusReport,
    ResetReport, StatusReport, dispatch_report_error, reconcile_batch_error,
    run_explain_report_error, run_report_error, write_human_dispatch, write_human_error,
    write_human_init, write_human_reconcile, write_human_reconcile_batch, write_human_remote_reset,
    write_human_remote_status, write_human_reset, write_human_run, write_human_run_explain,
    write_human_status, write_human_sync, write_human_sync_check, write_human_sync_dry_run,
    write_json_envelope,
};
use crate::cli::step_summary::{StepSummaryOutcome, write_step_summary_if_ci};
use crate::clock::Clock;
use crate::compiler::lockfile::{
    TargetFileState, canonicalize_repo_root, inspect_rel_path_readonly,
    read_rel_file_readonly_bounded, validate_relative_target_path,
};
use crate::compiler::{
    SyncApplyOptions, SyncCheckReport, SyncDryRunReport, SyncReport, apply_sync, check_sync,
    diff_sync, plan_sync,
};
use crate::config::detect::{
    CODERABBIT_CONFIG_PATH, detect_native_auto_review_for_config, warning_messages,
};
use crate::config::{
    REPO_CONFIG_FILENAME, RepoConfig, RepoProviderConfig, UserConfig, default_user_config_path,
    filter_local_profiles, is_valid_state_file_name, resolve_local_profiles,
};
use crate::env::EnvLookup;
use crate::error::{
    ConfigError, EngineError, GitHubError, RemoteWriteTarget, StateError, SyncError,
    ValidationError, exit_code,
};
use crate::github::client::{
    GitHubClientConfig, GitHubReadHttpClient, GitHubWriteHttpClient, ValidatedGitHubClientConfig,
    build_default_http_client,
};
use crate::local::agy_cli::MAX_INSTRUCTIONS_BYTES;
use crate::local::coderabbit_cli::{has_config_flag, strip_heartbeat_lines};
use crate::local::cubic_cli::{
    CUBIC_INSTRUCTIONS_SPEC, has_prompt_flag, is_stream_json_argv, load_cubic_instructions,
    strip_progress_lines,
};
use crate::local::explain::{
    ExplainContext, FreshEffect, InstructionsEffect, RunExplainReport, explain_local,
};
use crate::local::greptile_cli::{
    GREPTILE_INSTRUCTIONS_SPEC, has_instructions_flag, load_greptile_instructions,
};
use crate::local::instructions::{InlineInstructionsLoadError, InlineInstructionsPlan};
use crate::local::state::{
    FileLocalStore, LOCAL_STATE_SCHEMA_VERSION, LocalState, ResetOptions, default_local_state_path,
};
use crate::local::subprocess::{GIT_QUERY_TIMEOUT, run_git_query};
use crate::local::{LocalRunOptions, LocalRunReport, LocalRuntime, run_local};
use crate::pr::compact::{
    CompactionConfig, CompactionMode, CompactionTier, classify_budget_warning,
    dry_run_compaction_tier, state_budget_warning, usage_basis_points,
};
use crate::pr::dispatch::{DispatchOptions, dispatch_pr_with_state};
use crate::pr::github_var::{
    DEFAULT_STATE_VARIABLE_NAME, GithubActionsVarStore, is_github_actions,
    require_ci_for_remote_write,
};
use crate::pr::reconcile::{
    ReconcileOptions, reconcile_all_pending_with_state, reconcile_pr_with_state,
    reconcile_sha_with_state,
};
use crate::pr::state::{AuthorCooldown, PR_STATE_SCHEMA_VERSION, PrState};
use crate::pr::transitions::{PrResetOptions, RoutingPolicy, TransitionContext, reset_providers};
use crate::pr::{DispatchReport, PrRuntime, ReconcileBatchReport, ReconcileOutcome};
use crate::quota::{
    NextSlotInput, NextSlotStatus, ONE_HOUR, QuotaLimits, SEVEN_DAYS, TWENTY_FOUR_HOURS,
    age_seconds, compute_next_slot, count_in_rolling_window, count_retained_in_window,
    effective_monthly_display, seconds_until, truncate_seconds,
};
use crate::types::{
    AttemptStatus, BucketId, CommitSha, PrNumber, ProviderKind, ProviderName, RepoSlug, ResetDay,
};

const FILE_BACKEND_NAME: &str = "file";
const GITHUB_VAR_BACKEND_NAME: &str = "github_actions_var";
pub(crate) const GITHUB_READ_TOKEN_ENV: &str = "GITHUB_TOKEN";
pub(crate) const GITHUB_WRITE_TOKEN_ENV: &str = "SECONDCHAIR_GITHUB_TOKEN";

const EXIT_CODES_HELP: &str = "\
Exit codes:
  0    Success (including no-op, AlreadyCompleted, Unconfirmed, Waiting, sync --check / init --check-workflow clean, doctor clean/warnings-only, CI dispatch AllExhausted by default)
  1    Runtime, I/O, state conflict, BudgetExceeded, or doctor check failure
  2    Usage/validation error, unsupported backend, remote write outside CI, or local coderabbit-cli --gate failure
  3    Overwrite, symlink, unmanaged workflow, or unsafe fork-checkout refusal (run/init/sync)
  4    Drift detected (sync --check or init --check-workflow)
  5    Authentication or missing token error
  6    All profiles/providers exhausted (run, or dispatch --fail-on-exhausted)
  7    All attempted providers failed (run; FailedTransient or FailedConfig)
  130  Interrupted by SIGINT
  143  Terminated by SIGTERM";

/// Stateful, quota-aware failover router for local and GitHub AI code reviewers.
#[derive(Debug, Parser)]
#[command(
    name = "secondchair",
    version,
    about = "Stateful, quota-aware failover router for local and GitHub AI code reviewers",
    arg_required_else_help = true,
    after_long_help = EXIT_CODES_HELP
)]
pub struct Cli {
    /// Path to repository configuration (defaults to `<repo-root>/.secondchair.toml`).
    #[arg(long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,

    /// Path to trusted user configuration (defaults to XDG/HOME/APPDATA config.toml).
    #[arg(long, value_name = "PATH", global = true)]
    pub user_config: Option<PathBuf>,

    /// Override local state file path (defaults to user config `state_file` or XDG/HOME/LOCALAPPDATA).
    #[arg(long, value_name = "PATH", global = true)]
    pub state_file: Option<PathBuf>,

    /// State backend selection (`auto`, `file`, or `github_actions_var`).
    #[arg(long, value_enum, default_value_t = StateBackendArg::Auto, value_name = "BACKEND", global = true)]
    pub state_backend: StateBackendArg,

    /// Emit a single uniform JSON envelope on stdout (all logs remain on stderr).
    #[arg(long, global = true)]
    pub json: bool,

    /// Increase diagnostic logging verbosity on stderr (`-v` debug, `-vv` trace).
    #[arg(short = 'v', long, action = ArgAction::Count, global = true, conflicts_with = "quiet")]
    pub verbose: u8,

    /// Suppress informational output and non-error diagnostics on stderr.
    #[arg(short = 'q', long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Commands,
}

impl Cli {
    /// Parses process arguments and enforces cross-subcommand global flag
    /// conflicts (such as `-v` before a subcommand paired with `-q` after it).
    pub fn try_parse_checked() -> Result<Self, clap::Error> {
        Self::try_parse_from_checked(std::env::args_os())
    }

    /// Parses arguments from `itr` and enforces cross-subcommand global flag
    /// conflicts.
    pub fn try_parse_from_checked<I, T>(itr: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let cli = Self::try_parse_from(itr)?;
        if cli.verbose > 0 && cli.quiet {
            return Err(<Self as clap::CommandFactory>::command().error(
                clap::error::ErrorKind::ArgumentConflict,
                "the argument '--verbose...' cannot be used with '--quiet'",
            ));
        }
        Ok(cli)
    }
}

/// Supported values for `--state-backend`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StateBackendArg {
    #[default]
    #[value(name = "auto")]
    Auto,
    #[value(name = "file")]
    File,
    #[value(name = "github_actions_var")]
    GithubActionsVar,
}

impl StateBackendArg {
    /// Returns the canonical CLI string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::File => "file",
            Self::GithubActionsVar => "github_actions_var",
        }
    }
}

/// Top-level CLI subcommands (`04 §4`).
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run a local review cascade across configured user profiles.
    Run(RunArgs),
    /// Inspect local quota buckets or remote PR routing state (`--repo`).
    Status(StatusArgs),
    /// Clear local cooldowns or remote PR breakers (`--repo`, CI-only).
    Reset(ResetArgs),
    /// Dispatch a remote PR review (CI-only unless `--dry-run`).
    Dispatch(DispatchArgs),
    /// Reconcile pending remote PR reviews (CI-only unless `--dry-run`).
    Reconcile(ReconcileArgs),
    /// Write starter `.secondchair.toml` and `.github/workflows/secondchair.yml` (and run `sync` when enabled).
    Init(InitArgs),
    /// Compile `.secondchair.toml` into native vendor config files and update `.secondchair/sync.lock`.
    Sync(SyncArgs),
    /// Run read-only local, repository, and opt-in remote (`--repo`) health checks.
    Doctor(DoctorArgs),
}

impl Commands {
    /// Returns the canonical subcommand name emitted in `--json` envelopes.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Run(_) => "run",
            Self::Status(_) => "status",
            Self::Reset(_) => "reset",
            Self::Dispatch(_) => "dispatch",
            Self::Reconcile(_) => "reconcile",
            Self::Init(_) => "init",
            Self::Sync(_) => "sync",
            Self::Doctor(_) => "doctor",
        }
    }
}

/// Arguments for `secondchair status`.
#[derive(Debug, Default, Args)]
pub struct StatusArgs {
    /// Target GitHub repository (`owner/repo`) for read-only remote PR state.
    #[arg(long, value_name = "OWNER/REPO")]
    pub repo: Option<RepoSlug>,

    /// Append a sanitized Markdown summary to `GITHUB_STEP_SUMMARY` when running in GitHub Actions.
    #[arg(long, requires = "repo")]
    pub step_summary: bool,
}

/// Arguments for `secondchair run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Base branch or commit reference (defaults to `origin/HEAD`, then `main`, then `master`).
    #[arg(long, value_name = "BRANCH")]
    pub base: Option<String>,

    /// Evaluate profile readiness without writing state or spawning subprocesses.
    #[arg(long)]
    pub dry_run: bool,

    /// Simulate the entire effective failover chain read-only (implies `--dry-run`).
    #[arg(long)]
    pub explain: bool,

    /// Mark run as fresh for `coderabbit-cli` profiles (deduplicated if already in `argv`;
    /// `agy-cli` and `cubic-cli` are natively fresh on every invocation).
    #[arg(long)]
    pub fresh: bool,

    /// Repo-relative instruction file forwarded to `coderabbit-cli` (via `-c`),
    /// `greptile-cli` (as inline `--instructions=<TEXT>`, repeatable),
    /// `cubic-cli` (as inline `--prompt=<TEXT>`, repeatable), and
    /// `agy-cli` (injected into the review prompt).
    ///
    /// For `coderabbit-cli`, prepends `.coderabbit.yaml` first when present as a regular file.
    /// For `greptile-cli`, `.coderabbit.yaml` is excluded and combined contents exceeding
    /// 2,000 UTF-16 code units (or failing content checks) are omitted with a warning.
    /// For `cubic-cli`, `.coderabbit.yaml` is excluded and combined contents exceeding
    /// 24 KiB UTF-8 (or failing content checks) are omitted with a warning.
    /// Inline `--instructions=<TEXT>` / `--prompt=<TEXT>` arguments are visible to local
    /// process inspection (`ps` / `/proc/<pid>/cmdline`); never pass secret-bearing files.
    /// For `agy-cli`, `.coderabbit.yaml` is excluded and combined contents must be valid
    /// UTF-8 within 256 KiB.
    /// Never accepts `-c`/`--config` aliases (which collide with global `--config <PATH>`).
    #[arg(
        long = "instructions",
        value_name = "PATH",
        action = ArgAction::Append,
        num_args = 1
    )]
    pub instructions: Vec<String>,

    /// Restrict this run to the named profile IDs from the resolved local chain
    /// (repeatable; preserves resolved priority order and never pulls excluded `user.profiles`).
    #[arg(
        long = "profile",
        value_name = "ID",
        action = ArgAction::Append,
        num_args = 1
    )]
    pub profile: Vec<ProviderName>,

    /// Exclude the named profile IDs from the resolved local chain for this run
    /// (repeatable; errors with exit code `2` if unknown, overlapping, or all excluded).
    #[arg(
        long = "exclude",
        value_name = "ID",
        action = ArgAction::Append,
        num_args = 1
    )]
    pub exclude: Vec<ProviderName>,

    /// Include raw child `stderr` in `--json` output on successful runs when `stdout` is non-empty.
    #[arg(long)]
    pub include_stderr: bool,

    /// Preserve raw `coderabbit-cli` `"type": "heartbeat"` and `cubic-cli`
    /// `stream-json` progress (`item.started`, `item.completed`,
    /// `review.heartbeat`, `heartbeat`) NDJSON frames in `--json` `data.stdout`
    /// on successful runs.
    #[arg(long)]
    pub raw_stdout: bool,
}

/// Arguments for `secondchair reset`.
#[derive(Debug, Args)]
pub struct ResetArgs {
    /// Restrict reset to a single local quota bucket ID.
    #[arg(long, value_name = "ID", conflicts_with_all = ["repo", "provider", "clear_pending", "step_summary"])]
    pub bucket: Option<BucketId>,

    /// Also remove matching active reservations (retaining existing debits).
    #[arg(long, conflicts_with_all = ["repo", "provider", "clear_pending", "step_summary"])]
    pub clear_reservations: bool,

    /// Target GitHub repository (`owner/repo`) for remote PR state reset (CI-only).
    #[arg(long, value_name = "OWNER/REPO")]
    pub repo: Option<RepoSlug>,

    /// Restrict remote reset to a single PR provider name.
    #[arg(long, value_name = "NAME", requires = "repo")]
    pub provider: Option<ProviderName>,

    /// Also clear matching active remote pending receipts and advance `cleared_before_attempt`.
    #[arg(long, requires = "repo")]
    pub clear_pending: bool,

    /// Append a sanitized Markdown summary to `GITHUB_STEP_SUMMARY` when running in GitHub Actions.
    #[arg(long, requires = "repo")]
    pub step_summary: bool,
}

/// Arguments for `secondchair dispatch`.
#[derive(Debug, Args)]
pub struct DispatchArgs {
    /// Target GitHub repository (`owner/repo`).
    #[arg(long, value_name = "OWNER/REPO")]
    pub repo: RepoSlug,

    /// Target pull request number.
    #[arg(long, value_name = "NUMBER")]
    pub pr: PrNumber,

    /// GitHub webhook event action (omit for manual retry).
    #[arg(long, value_name = "ACTION")]
    pub event_action: Option<String>,

    /// Evaluate routing decisions without posting comments or mutating remote state.
    #[arg(long)]
    pub dry_run: bool,

    /// Exit with code `6` when all configured providers are exhausted.
    #[arg(long)]
    pub fail_on_exhausted: bool,

    /// Append a sanitized Markdown summary to `GITHUB_STEP_SUMMARY` when running in GitHub Actions.
    #[arg(long)]
    pub step_summary: bool,
}

/// Arguments for `secondchair reconcile`.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("reconcile_target")
        .required(true)
        .args(["pr", "sha", "all_pending"])
))]
pub struct ReconcileArgs {
    /// Target GitHub repository (`owner/repo`).
    #[arg(long, value_name = "OWNER/REPO")]
    pub repo: RepoSlug,

    /// Reconcile a single pull request number.
    #[arg(long, value_name = "NUMBER")]
    pub pr: Option<PrNumber>,

    /// Reconcile pending receipts matching a commit SHA.
    #[arg(long, value_name = "SHA")]
    pub sha: Option<CommitSha>,

    /// Reconcile all active pending pull requests.
    #[arg(long)]
    pub all_pending: bool,

    /// Evaluate pending receipts without posting comments or mutating remote state.
    #[arg(long)]
    pub dry_run: bool,

    /// Append a sanitized Markdown summary to `GITHUB_STEP_SUMMARY` when running in GitHub Actions.
    #[arg(long)]
    pub step_summary: bool,
}

/// Arguments for `secondchair sync`.
#[derive(Debug, Default, Args)]
pub struct SyncArgs {
    /// Verify compiled vendor configs match `.secondchair.toml` and `.secondchair/sync.lock` without writing.
    #[arg(long, conflicts_with_all = ["dry_run", "force", "backup", "prune"])]
    pub check: bool,

    /// Emit unified diffs of planned changes without writing files or creating directories.
    #[arg(long, conflicts_with = "check")]
    pub dry_run: bool,

    /// Overwrite unmanaged or hand-edited regular vendor config files (never follows symlinks).
    #[arg(long, conflicts_with = "check")]
    pub force: bool,

    /// With `--force`, back up overwritten regular files to `<path>.bak.<unix>` before replacing.
    #[arg(long, requires = "force", conflicts_with = "check")]
    pub backup: bool,

    /// Delete obsolete managed vendor config files whose digests still match `.secondchair/sync.lock`.
    #[arg(long, conflicts_with = "check")]
    pub prune: bool,

    /// With `--check`, exit with code `4` if obsolete managed targets remain in `.secondchair/sync.lock`.
    #[arg(long, requires = "check", conflicts_with_all = ["dry_run", "force", "backup", "prune"])]
    pub fail_on_obsolete: bool,
}

/// Sanitized error returned by [`execute`].
#[derive(Debug, Error)]
pub enum CliError {
    #[error(transparent)]
    Validation(#[from] ValidationError),

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    State(#[from] StateError),

    #[error(transparent)]
    Engine(#[from] EngineError),

    #[error(transparent)]
    Sync(#[from] SyncError),

    #[error("missing or empty required GitHub token environment variable `{env_var}`")]
    MissingAuthToken { env_var: &'static str },

    #[error("refusing to overwrite existing path (pass `--force` to replace): {}", path.display())]
    OverwriteRefused { path: PathBuf },

    #[error("refusing to traverse or overwrite symlink path: {}", path.display())]
    SymlinkRefused { path: PathBuf },

    #[error(
        "refusing to manage customized or unparseable workflow {}: {reason}",
        path.display()
    )]
    UnmanagedWorkflow { path: PathBuf, reason: &'static str },

    #[error("{message}")]
    UnsafeWorkflow { path: PathBuf, message: String },

    #[error(
        "workflow drift detected in {}: {reason} (run `secondchair init --upgrade-workflow --dry-run` to preview or `--upgrade-workflow` to apply)",
        path.display()
    )]
    WorkflowDrift { path: PathBuf, reason: &'static str },

    #[error("failed to write initialized file {}: {source}", path.display())]
    InitIo {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error(
        "failed to {stage} ({cause}) AND failed to restore {} ({rollback_error}); {}",
        path.display(),
        backup_path
            .as_ref()
            .map_or_else(
                || "backup file could not be retained".to_owned(),
                |p| format!("original backup retained at {}", p.display())
            )
    )]
    InitRollbackFailed {
        stage: &'static str,
        path: PathBuf,
        cause: String,
        #[source]
        rollback_error: io::Error,
        backup_path: Option<PathBuf>,
    },

    #[error(
        "failed to {stage} ({cause}) after creating {}; inspect or remove it manually before retrying `secondchair init`",
        created_path.display()
    )]
    InitPartialFailure {
        stage: &'static str,
        created_path: PathBuf,
        cause: String,
    },
}

impl CliError {
    /// Returns the numeric CLI exit code for this error.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Validation(err) => err.exit_code(),
            Self::Config(err) => err.exit_code(),
            Self::State(err) => err.exit_code(),
            Self::Engine(err) => err.exit_code(),
            Self::Sync(err) => err.exit_code(),
            Self::MissingAuthToken { .. } => exit_code::AUTH,
            Self::OverwriteRefused { .. }
            | Self::SymlinkRefused { .. }
            | Self::UnmanagedWorkflow { .. }
            | Self::UnsafeWorkflow { .. } => exit_code::OVERWRITE_OR_SYMLINK,
            Self::WorkflowDrift { .. } => exit_code::SYNC_DRIFT,
            Self::InitIo { .. }
            | Self::InitRollbackFailed { .. }
            | Self::InitPartialFailure { .. } => exit_code::RUNTIME,
        }
    }

    /// Returns a stable machine-readable error code for `--json` output.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "validation_error",
            Self::Config(_) => "config_error",
            Self::State(err) => match err.exit_code() {
                exit_code::AUTH => "auth_error",
                _ => "state_error",
            },
            Self::Engine(err) => match err {
                EngineError::Config(ConfigError::Validation(_)) => "validation_error",
                EngineError::Config(_) => "config_error",
                EngineError::State(s) if s.exit_code() == exit_code::AUTH => "auth_error",
                EngineError::State(_) => "state_error",
                EngineError::GitHub(g) if g.is_auth() => "auth_error",
                EngineError::GitHub(_) => "github_error",
                EngineError::AllExhausted => "all_exhausted",
                EngineError::AllProvidersFailed => "all_providers_failed",
                EngineError::AuthFailed => "auth_error",
                EngineError::AttemptLimitExceeded { .. } => "runtime_error",
            },
            Self::Sync(err) => match err {
                SyncError::Validation(_) => "validation_error",
                SyncError::OverwriteRefused { .. } => "overwrite_refused",
                SyncError::SymlinkRefused { .. } => "symlink_refused",
                SyncError::DriftDetected { .. } => "drift_detected",
                SyncError::Io { .. } => "io_error",
                SyncError::Render { .. } => "render_error",
                SyncError::Lockfile { .. } => "lockfile_error",
            },
            Self::MissingAuthToken { .. } => "auth_error",
            Self::OverwriteRefused { .. } => "overwrite_refused",
            Self::SymlinkRefused { .. } => "symlink_refused",
            Self::UnmanagedWorkflow { .. } => "unmanaged_workflow",
            Self::UnsafeWorkflow { .. } => "unsafe_workflow",
            Self::WorkflowDrift { .. } => "workflow_drift",
            Self::InitIo { .. }
            | Self::InitRollbackFailed { .. }
            | Self::InitPartialFailure { .. } => "io_error",
        }
    }

    /// Converts this error into a [`JsonError`] payload with no repository
    /// context.
    #[must_use]
    pub fn to_json_error(&self) -> JsonError {
        self.to_json_error_with_repo(None)
    }

    /// Converts this error into a [`JsonError`] payload, attaching
    /// repo-scoped remediation commands when `repo` is known.
    #[must_use]
    pub fn to_json_error_with_repo(&self, repo: Option<&RepoSlug>) -> JsonError {
        let meta = match self {
            Self::Validation(err) => validation_error_meta(err),
            Self::Config(err) => config_error_meta(err),
            Self::State(err) => state_error_meta(err, repo),
            Self::Engine(err) => engine_error_meta(err, repo),
            Self::Sync(err) => sync_error_meta(err),
            Self::WorkflowDrift { .. } => ErrorMeta {
                retryable: Some(false),
                retry_at: None,
                remediation: Some(JsonRemediation::preview_workflow_upgrade()),
            },
            Self::MissingAuthToken { .. }
            | Self::OverwriteRefused { .. }
            | Self::SymlinkRefused { .. }
            | Self::UnmanagedWorkflow { .. }
            | Self::UnsafeWorkflow { .. } => ErrorMeta::permanent(),
            Self::InitIo { .. }
            | Self::InitRollbackFailed { .. }
            | Self::InitPartialFailure { .. } => ErrorMeta::unknown(),
        };
        JsonError::new(self.code(), self.exit_code(), self.to_string())
            .with_retryable(meta.retryable)
            .with_retry_at(meta.retry_at)
            .with_remediation(meta.remediation)
    }
}

struct ErrorMeta {
    retryable: Option<bool>,
    retry_at: Option<DateTime<Utc>>,
    remediation: Option<JsonRemediation>,
}

impl ErrorMeta {
    const fn permanent() -> Self {
        Self {
            retryable: Some(false),
            retry_at: None,
            remediation: None,
        }
    }

    const fn retryable_now() -> Self {
        Self {
            retryable: Some(true),
            retry_at: None,
            remediation: None,
        }
    }

    const fn unknown() -> Self {
        Self {
            retryable: None,
            retry_at: None,
            remediation: None,
        }
    }
}

fn validation_error_meta(err: &ValidationError) -> ErrorMeta {
    match err {
        ValidationError::RemoteWriteRequiresCi { target } => match target {
            RemoteWriteTarget::Dispatch { .. } => ErrorMeta {
                retryable: Some(false),
                retry_at: None,
                remediation: Some(JsonRemediation::run_workflow_dispatch(
                    "run this dispatch through GitHub Actions workflow_dispatch",
                    target.workflow_command(),
                )),
            },
            RemoteWriteTarget::Reconcile { pr, sha, .. } => {
                let hint = match (pr, sha) {
                    (Some(n), _) => format!(
                        "run reconcile-all through GitHub Actions workflow_dispatch (note: reconciles all pending PRs, not only PR #{n})"
                    ),
                    (None, Some(s)) => format!(
                        "run reconcile-all through GitHub Actions workflow_dispatch (note: reconciles all pending PRs, not only commit {})",
                        s.short()
                    ),
                    (None, None) => {
                        "run reconcile-all through GitHub Actions workflow_dispatch".to_owned()
                    }
                };
                ErrorMeta {
                    retryable: Some(false),
                    retry_at: None,
                    remediation: Some(JsonRemediation::run_workflow_dispatch(
                        hint,
                        target.workflow_command(),
                    )),
                }
            }
            RemoteWriteTarget::Reset { .. } => ErrorMeta::permanent(),
        },
        ValidationError::InvalidRepoSlug(_)
        | ValidationError::InvalidSha(_)
        | ValidationError::InvalidPrNumber(_)
        | ValidationError::InvalidProviderName(_)
        | ValidationError::InvalidBucketId(_)
        | ValidationError::InvalidResetDay(_)
        | ValidationError::UnsupportedSchemaVersion { .. }
        | ValidationError::ZeroCap { .. }
        | ValidationError::CapTooLarge { .. }
        | ValidationError::InvalidCooldownRange { .. }
        | ValidationError::InvalidTimeoutRange { .. }
        | ValidationError::InvalidMaxStdinBytes { .. }
        | ValidationError::EmptyArgv { .. }
        | ValidationError::InvalidArgv { .. }
        | ValidationError::ShellCommandForbidden { .. }
        | ValidationError::InvalidEnvVarName { .. }
        | ValidationError::ZeroRateLimitExitCode { .. }
        | ValidationError::EmptyRateLimitPattern { .. }
        | ValidationError::InvalidAgyBinary { .. }
        | ValidationError::InvalidAgyModel { .. }
        | ValidationError::InvalidAgyPrompt { .. }
        | ValidationError::InvalidAgyAllowPermission { .. }
        | ValidationError::UninferredAgyQuotaGroup { .. }
        | ValidationError::InvalidMinRemainingFraction { .. }
        | ValidationError::InvalidStateFilePath
        | ValidationError::UnknownProfile { .. }
        | ValidationError::DuplicateProfileInOrder { .. }
        | ValidationError::IncompatibleBucketQuota { .. }
        | ValidationError::UnsupportedBackendForCommand { .. }
        | ValidationError::RunDisallowedInCi
        | ValidationError::InvalidVariableName
        | ValidationError::InvalidGithubApiBaseUrl { .. }
        | ValidationError::InvalidGithubApiVersion
        | ValidationError::InvalidMaxGithubPages { .. }
        | ValidationError::InvalidClientTimeout { .. }
        | ValidationError::EmptyPathFlag { .. }
        | ValidationError::InvalidStateFileFlag
        | ValidationError::UnresolvableUserConfigPath
        | ValidationError::UnresolvableStateFilePath
        | ValidationError::UnresolvableBaseRef
        | ValidationError::InvalidBaseRef
        | ValidationError::InvalidInstructionsPath { .. }
        | ValidationError::NoCodeRabbitCliProfile
        | ValidationError::NoInstructionsCapableProfile
        | ValidationError::CodeRabbitProfileConfigConflict { .. }
        | ValidationError::GreptileProfileInstructionsConflict { .. }
        | ValidationError::CubicProfilePromptConflict { .. }
        | ValidationError::UnknownProfileFilter { .. }
        | ValidationError::ConflictingProfileFilter { .. }
        | ValidationError::EmptyFilteredProfiles
        | ValidationError::ConflictingVerbosityFlags
        | ValidationError::DuplicateProviderName { .. }
        | ValidationError::ProviderAdapterMismatch { .. }
        | ValidationError::LocalProviderNotAllowedInPrEngine { .. }
        | ValidationError::InvalidProviderField { .. }
        | ValidationError::InvalidTimeoutBreakerThreshold { .. }
        | ValidationError::InvalidStateMaxBytes { .. }
        | ValidationError::InvalidReserveHeadroomBytes { .. }
        | ValidationError::NoProvidersConfigured
        | ValidationError::StoreRepositoryMismatch { .. }
        | ValidationError::InvalidStateRetention { .. }
        | ValidationError::UntrustedApiOrigin { .. }
        | ValidationError::UntrustedApiKeyEnv { .. }
        | ValidationError::ForbiddenRemoteApiKeyEnv { .. }
        | ValidationError::InitConfigWithNoWorkflow
        | ValidationError::InitConfigConflictsWithWorkflow
        | ValidationError::ConfigConflictsWithSyncTarget
        | ValidationError::InvalidActionRepo
        | ValidationError::InvalidActionRef
        | ValidationError::ToneInstructionsTooLong { .. }
        | ValidationError::UnsupportedCodeRabbitSchemaVersion { .. }
        | ValidationError::InvalidReviewRuleId { .. }
        | ValidationError::DuplicateReviewRuleId { .. }
        | ValidationError::InvalidOverride { .. } => ErrorMeta::permanent(),
    }
}

fn config_error_meta(err: &ConfigError) -> ErrorMeta {
    match err {
        ConfigError::Validation(v) => validation_error_meta(v),
        ConfigError::NotFound { .. }
        | ConfigError::SymlinkRefused { .. }
        | ConfigError::TomlParse { .. } => ErrorMeta::permanent(),
        ConfigError::Io { .. } => ErrorMeta::unknown(),
    }
}

fn github_error_meta(err: &GitHubError) -> ErrorMeta {
    match err {
        GitHubError::RateLimited { reset_at } => {
            let retry_at = reset_at.map(truncate_seconds);
            ErrorMeta {
                retryable: Some(true),
                retry_at,
                remediation: Some(JsonRemediation::wait_until_retry_api(retry_at)),
            }
        }
        GitHubError::Transport { is_retryable, .. } => {
            if *is_retryable {
                ErrorMeta::retryable_now()
            } else {
                ErrorMeta::permanent()
            }
        }
        GitHubError::HttpStatus { status } if *status >= 500 || *status == 429 => {
            ErrorMeta::retryable_now()
        }
        GitHubError::HttpStatus { .. }
        | GitHubError::Unauthorized
        | GitHubError::Forbidden { .. }
        | GitHubError::NotFound
        | GitHubError::CrossHostRedirect => ErrorMeta::permanent(),
    }
}

fn state_error_meta(err: &StateError, repo: Option<&RepoSlug>) -> ErrorMeta {
    match err {
        StateError::Conflict => ErrorMeta::retryable_now(),
        StateError::BudgetExceeded { .. } => ErrorMeta {
            retryable: Some(false),
            retry_at: None,
            remediation: repo.map(JsonRemediation::check_status),
        },
        StateError::SymlinkRefused { .. }
        | StateError::Serialize { .. }
        | StateError::UnsupportedSchemaVersion(_)
        | StateError::RepositoryMismatch { .. } => ErrorMeta::permanent(),
        StateError::Io { .. } | StateError::Lock { .. } | StateError::BlockingTask { .. } => {
            ErrorMeta::unknown()
        }
        StateError::GitHub(g) => github_error_meta(g),
    }
}

fn sync_error_meta(err: &SyncError) -> ErrorMeta {
    match err {
        SyncError::Validation(v) => validation_error_meta(v),
        SyncError::DriftDetected { .. } => ErrorMeta {
            retryable: Some(false),
            retry_at: None,
            remediation: Some(JsonRemediation::preview_sync()),
        },
        SyncError::OverwriteRefused { .. }
        | SyncError::SymlinkRefused { .. }
        | SyncError::Render { .. }
        | SyncError::Lockfile { .. } => ErrorMeta::permanent(),
        SyncError::Io { .. } => ErrorMeta::unknown(),
    }
}

fn engine_error_meta(err: &EngineError, repo: Option<&RepoSlug>) -> ErrorMeta {
    match err {
        EngineError::Config(c) => config_error_meta(c),
        EngineError::State(s) => state_error_meta(s, repo),
        EngineError::GitHub(g) => github_error_meta(g),
        EngineError::AllExhausted | EngineError::AllProvidersFailed => ErrorMeta::retryable_now(),
        EngineError::AuthFailed | EngineError::AttemptLimitExceeded { .. } => {
            ErrorMeta::permanent()
        }
    }
}

fn command_repo(command: &Commands) -> Option<&RepoSlug> {
    match command {
        Commands::Status(args) => args.repo.as_ref(),
        Commands::Reset(args) => args.repo.as_ref(),
        Commands::Dispatch(args) => Some(&args.repo),
        Commands::Reconcile(args) => Some(&args.repo),
        Commands::Doctor(args) => args.repo.as_ref(),
        Commands::Run(_) | Commands::Init(_) | Commands::Sync(_) => None,
    }
}

/// Structured result produced by executing a parsed CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandReport {
    Run(Box<LocalRunReport>),
    RunExplain(Box<RunExplainReport>),
    Status(StatusReport),
    RemoteStatus(Box<RemoteStatusReport>),
    Reset(ResetReport),
    RemoteReset(Box<RemoteResetReport>),
    Dispatch {
        report: Box<DispatchReport>,
        fail_on_exhausted: bool,
    },
    Reconcile(Box<ReconcileOutcome>),
    ReconcileBatch(ReconcileBatchReport),
    Init(Box<InitReport>),
    Sync(SyncReport),
    SyncDryRun(SyncDryRunReport),
    SyncCheck(SyncCheckReport),
    Doctor(Box<DoctorReport>),
}

/// Output bundle returned by [`execute`] before rendering to `stdout`/`stderr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandExecution {
    pub command: &'static str,
    pub report: CommandReport,
    pub warnings: Vec<String>,
}

impl CommandExecution {
    /// Returns the numeric exit code for this completed command.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match &self.report {
            CommandReport::Run(report) => report.exit_code(),
            CommandReport::RunExplain(report) => report.exit_code(),
            CommandReport::Dispatch {
                report,
                fail_on_exhausted,
            } => dispatch_report_error(report, *fail_on_exhausted, None)
                .map_or(exit_code::SUCCESS, |err| err.exit_code),
            CommandReport::ReconcileBatch(report) => {
                reconcile_batch_error(report, None).map_or(exit_code::SUCCESS, |err| err.exit_code)
            }
            CommandReport::Doctor(report) => {
                doctor_report_error(report).map_or(exit_code::SUCCESS, |err| err.exit_code)
            }
            CommandReport::Status(_)
            | CommandReport::RemoteStatus(_)
            | CommandReport::Reset(_)
            | CommandReport::RemoteReset(_)
            | CommandReport::Reconcile(_)
            | CommandReport::Init(_)
            | CommandReport::Sync(_)
            | CommandReport::SyncDryRun(_)
            | CommandReport::SyncCheck(_) => exit_code::SUCCESS,
        }
    }
}

/// Renders either a [`CommandExecution`] or a [`CliError`] in `--json` or
/// human-readable mode, returning the resulting process exit code.
pub fn render_outcome<WO: Write, WE: Write>(
    cli: &Cli,
    timestamp: DateTime<Utc>,
    outcome: Result<CommandExecution, CliError>,
    out: &mut WO,
    err: &mut WE,
) -> io::Result<u8> {
    match outcome {
        Ok(exec) => {
            let code = exec.exit_code();
            if cli.json {
                match exec.report {
                    CommandReport::Run(report) => {
                        let mut json_err = run_report_error(&report);
                        if let Some(err) = json_err.as_mut() {
                            err.omit_remediation_command_if_custom_context(
                                cli.config.is_some(),
                                cli.user_config.is_some(),
                                cli.state_file.is_some(),
                            );
                        }
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            *report,
                            exec.warnings,
                            json_err,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::RunExplain(report) => {
                        let mut json_err = run_explain_report_error(&report);
                        if let Some(err) = json_err.as_mut() {
                            err.omit_remediation_command_if_custom_context(
                                cli.config.is_some(),
                                cli.user_config.is_some(),
                                cli.state_file.is_some(),
                            );
                        }
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            *report,
                            exec.warnings,
                            json_err,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::Status(report) => {
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            report,
                            exec.warnings,
                            None,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::RemoteStatus(report) => {
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            *report,
                            exec.warnings,
                            None,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::Reset(report) => {
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            report,
                            exec.warnings,
                            None,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::RemoteReset(report) => {
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            *report,
                            exec.warnings,
                            None,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::Dispatch {
                        report,
                        fail_on_exhausted,
                    } => {
                        let mut json_err = dispatch_report_error(
                            &report,
                            fail_on_exhausted,
                            command_repo(&cli.command),
                        );
                        if let Some(err) = json_err.as_mut() {
                            err.omit_remediation_command_if_custom_context(
                                cli.config.is_some(),
                                cli.user_config.is_some(),
                                cli.state_file.is_some(),
                            );
                        }
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            *report,
                            exec.warnings,
                            json_err,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::Reconcile(outcome) => {
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            *outcome,
                            exec.warnings,
                            None,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::ReconcileBatch(report) => {
                        let mut json_err =
                            reconcile_batch_error(&report, command_repo(&cli.command));
                        if let Some(err) = json_err.as_mut() {
                            err.omit_remediation_command_if_custom_context(
                                cli.config.is_some(),
                                cli.user_config.is_some(),
                                cli.state_file.is_some(),
                            );
                        }
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            report,
                            exec.warnings,
                            json_err,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::Init(report) => {
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            *report,
                            exec.warnings,
                            None,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::Sync(report) => {
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            report,
                            exec.warnings,
                            None,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::SyncDryRun(report) => {
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            report,
                            exec.warnings,
                            None,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::SyncCheck(report) => {
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            report,
                            exec.warnings,
                            None,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                    CommandReport::Doctor(report) => {
                        let json_err = doctor_report_error(&report);
                        let envelope = JsonEnvelope::with_data(
                            exec.command,
                            timestamp,
                            *report,
                            exec.warnings,
                            json_err,
                        );
                        write_json_envelope(out, &envelope)?;
                    }
                }
            } else {
                match exec.report {
                    CommandReport::Run(report) => {
                        write_human_run(out, err, &report, &exec.warnings, cli.quiet)?;
                    }
                    CommandReport::RunExplain(report) => {
                        write_human_run_explain(out, err, &report, &exec.warnings, cli.quiet)?;
                    }
                    CommandReport::Status(report) => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_status(out, &report)?;
                    }
                    CommandReport::RemoteStatus(report) => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_remote_status(out, &report)?;
                    }
                    CommandReport::Reset(report) => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_reset(out, &report)?;
                    }
                    CommandReport::RemoteReset(report) => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_remote_reset(out, &report)?;
                    }
                    CommandReport::Dispatch {
                        report,
                        fail_on_exhausted,
                    } => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_dispatch(out, err, &report, fail_on_exhausted)?;
                    }
                    CommandReport::Reconcile(outcome) => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_reconcile(out, &outcome)?;
                    }
                    CommandReport::ReconcileBatch(report) => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_reconcile_batch(out, err, &report)?;
                    }
                    CommandReport::Init(report) => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_init(out, &report)?;
                    }
                    CommandReport::Sync(report) => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_sync(out, &report)?;
                    }
                    CommandReport::SyncDryRun(report) => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_sync_dry_run(out, &report)?;
                    }
                    CommandReport::SyncCheck(report) => {
                        emit_human_warnings(err, &exec.warnings, cli.quiet)?;
                        write_human_sync_check(out, &report)?;
                    }
                    CommandReport::Doctor(report) => {
                        write_human_doctor(out, &report, cli.quiet)?;
                    }
                }
            }
            Ok(code)
        }
        Err(cli_err) => {
            let code = cli_err.exit_code();
            if cli.json {
                let mut json_err = cli_err.to_json_error_with_repo(command_repo(&cli.command));
                json_err.omit_remediation_command_if_custom_context(
                    cli.config.is_some(),
                    cli.user_config.is_some(),
                    cli.state_file.is_some(),
                );
                let envelope =
                    JsonEnvelope::error(cli.command.name(), timestamp, Vec::new(), json_err);
                write_json_envelope(out, &envelope)?;
            } else {
                write_human_error(err, &cli_err.to_string(), &[], cli.quiet)?;
            }
            Ok(code)
        }
    }
}

fn emit_human_warnings<W: Write>(err: &mut W, warnings: &[String], quiet: bool) -> io::Result<()> {
    if !quiet {
        for warning in warnings {
            writeln!(err, "warning: {warning}")?;
        }
        if !warnings.is_empty() {
            err.flush()?;
        }
    }
    Ok(())
}

/// Scans raw process arguments before `--` to detect `--json` and an inferred
/// subcommand name when `clap` fails to parse usage.
///
/// Mirrors `clap`'s rules for this CLI: operates on raw `OsStr` bytes (so
/// non-UTF-8 arguments never corrupt scanning), stops immediately at `--`,
/// never skips a hyphen-prefixed token as a flag value (no flag enables
/// `allow_hyphen_values`), scopes `--base`, `--instructions`, `--profile`, and
/// `--exclude` to `run` and `--bucket` to `reset`, and latches the first
/// non-flag token as the subcommand slot.
#[must_use]
pub fn infer_json_and_command<I>(args: I) -> (bool, &'static str)
where
    I: IntoIterator<Item = OsString>,
{
    let mut json = false;
    let mut command: Option<&'static str> = None;
    let mut seen_subcommand = false;
    let mut skip_next = false;

    for raw in args.into_iter().skip(1) {
        let bytes = raw.as_os_str().as_encoded_bytes();
        if bytes == b"--" {
            break;
        }
        if skip_next {
            skip_next = false;
            if !bytes.starts_with(b"-") {
                continue;
            }
        }
        if bytes == b"--json" {
            json = true;
            continue;
        }
        let takes_value = matches!(
            bytes,
            b"--config" | b"--user-config" | b"--state-file" | b"--state-backend"
        ) || (matches!(
            bytes,
            b"--base" | b"--instructions" | b"--profile" | b"--exclude"
        ) && command == Some("run"))
            || (bytes == b"--repo" && command == Some("status"))
            || (matches!(bytes, b"--bucket" | b"--repo" | b"--provider")
                && command == Some("reset"))
            || (matches!(bytes, b"--repo" | b"--pr" | b"--event-action")
                && command == Some("dispatch"))
            || (matches!(bytes, b"--repo" | b"--pr" | b"--sha") && command == Some("reconcile"))
            || (matches!(bytes, b"--action-repo" | b"--action-ref") && command == Some("init"))
            || (matches!(bytes, b"--repo" | b"--pr") && command == Some("doctor"));
        if takes_value {
            skip_next = true;
            continue;
        }
        if !bytes.starts_with(b"-") && !seen_subcommand {
            seen_subcommand = true;
            command = match bytes {
                b"run" => Some("run"),
                b"status" => Some("status"),
                b"reset" => Some("reset"),
                b"dispatch" => Some("dispatch"),
                b"reconcile" => Some("reconcile"),
                b"init" => Some("init"),
                b"sync" => Some("sync"),
                b"doctor" => Some("doctor"),
                _ => None,
            };
        }
    }

    (json, command.unwrap_or("secondchair"))
}

/// Enforces the `docs/design/03-state-concurrency-and-security.md` (§1)
/// command/backend compatibility matrix and exclusive-CI-writer guard.
pub fn check_backend_and_ci(
    command: &Commands,
    backend: StateBackendArg,
    env: &dyn EnvLookup,
) -> Result<(), ValidationError> {
    let in_ci = is_github_actions(env);
    match command {
        Commands::Run(_) => {
            if in_ci {
                return Err(ValidationError::RunDisallowedInCi);
            }
            if backend == StateBackendArg::GithubActionsVar {
                return Err(ValidationError::UnsupportedBackendForCommand {
                    command: "run",
                    backend: backend.as_str(),
                    detail: "`run` requires local file state (`auto` or `file`); local subprocesses cannot use GitHub Actions variables",
                });
            }
        }
        Commands::Status(args) if args.repo.is_none() => {
            if backend == StateBackendArg::GithubActionsVar {
                return Err(ValidationError::UnsupportedBackendForCommand {
                    command: "status",
                    backend: backend.as_str(),
                    detail: "local `status` requires file state (`auto` or `file`); pass `--repo <owner/repo>` for remote PR state",
                });
            }
        }
        Commands::Status(_) => {
            if backend == StateBackendArg::File {
                return Err(ValidationError::UnsupportedBackendForCommand {
                    command: "status",
                    backend: backend.as_str(),
                    detail: "remote `status --repo` requires GitHub Actions variable state (`auto` or `github_actions_var`)",
                });
            }
        }
        Commands::Init(_) | Commands::Sync(_) => {}
        Commands::Doctor(args) if args.repo.is_none() => {
            if backend == StateBackendArg::GithubActionsVar {
                return Err(ValidationError::UnsupportedBackendForCommand {
                    command: "doctor",
                    backend: backend.as_str(),
                    detail: "local `doctor` requires file state (`auto` or `file`); pass `--repo <owner/repo>` to include remote GitHub Actions variable checks",
                });
            }
        }
        Commands::Doctor(_) => {
            if backend == StateBackendArg::File {
                return Err(ValidationError::UnsupportedBackendForCommand {
                    command: "doctor",
                    backend: backend.as_str(),
                    detail: "`doctor --repo` checks GitHub Actions variable state (`auto` or `github_actions_var`)",
                });
            }
        }
        Commands::Reset(args) if args.repo.is_none() => {
            if backend == StateBackendArg::GithubActionsVar {
                return Err(ValidationError::UnsupportedBackendForCommand {
                    command: "reset",
                    backend: backend.as_str(),
                    detail: "local `reset` requires file state (`auto` or `file`); pass `--repo <owner/repo>` for remote PR state",
                });
            }
        }
        Commands::Reset(args) => {
            if let Some(ref repo) = args.repo {
                require_ci_for_remote_write(
                    &RemoteWriteTarget::Reset {
                        repo: repo.clone(),
                        provider: args.provider.clone(),
                        clear_pending: args.clear_pending,
                    },
                    false,
                    env,
                )?;
            }
            if backend == StateBackendArg::File {
                return Err(ValidationError::UnsupportedBackendForCommand {
                    command: "reset",
                    backend: backend.as_str(),
                    detail: "remote `reset --repo` requires GitHub Actions variable state (`auto` or `github_actions_var`)",
                });
            }
        }
        Commands::Dispatch(args) => {
            require_ci_for_remote_write(
                &RemoteWriteTarget::Dispatch {
                    repo: args.repo.clone(),
                    pr: args.pr,
                },
                args.dry_run,
                env,
            )?;
            if backend == StateBackendArg::File {
                return Err(ValidationError::UnsupportedBackendForCommand {
                    command: "dispatch",
                    backend: backend.as_str(),
                    detail: "`dispatch` requires GitHub Actions variable state (`auto` or `github_actions_var`)",
                });
            }
        }
        Commands::Reconcile(args) => {
            require_ci_for_remote_write(
                &RemoteWriteTarget::Reconcile {
                    repo: args.repo.clone(),
                    pr: args.pr,
                    sha: args.sha.clone(),
                },
                args.dry_run,
                env,
            )?;
            if backend == StateBackendArg::File {
                return Err(ValidationError::UnsupportedBackendForCommand {
                    command: "reconcile",
                    backend: backend.as_str(),
                    detail: "`reconcile` requires GitHub Actions variable state (`auto` or `github_actions_var`)",
                });
            }
        }
    }
    Ok(())
}

pub(crate) struct ResolvedPathFlags {
    pub(crate) config: Option<PathBuf>,
    pub(crate) user_config: Option<PathBuf>,
    pub(crate) state_file: Option<PathBuf>,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug, Default, Clone)]
pub struct TestEndpointOverrides {
    pub github_api_base_url: Option<String>,
    pub greptile_api_base_url: Option<String>,
}

/// Executes a parsed [`Cli`] command using injected working directory,
/// environment lookup, and UTC clock.
pub async fn execute(
    cli: &Cli,
    cwd: &Path,
    env: Arc<dyn EnvLookup>,
    clock: Arc<dyn Clock>,
) -> Result<CommandExecution, CliError> {
    execute_cancellable(cli, cwd, env, clock, Arc::new(AtomicBool::new(false))).await
}

/// Test-only entrypoint redirecting GitHub and Greptile HTTP requests to local
/// `http://` loopback `wiremock` servers while keeping production `https://`
/// enforcement intact.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub async fn execute_with_test_urls(
    cli: &Cli,
    cwd: &Path,
    env: Arc<dyn EnvLookup>,
    clock: Arc<dyn Clock>,
    overrides: TestEndpointOverrides,
) -> Result<CommandExecution, CliError> {
    execute_inner(
        cli,
        cwd,
        env,
        clock,
        Arc::new(AtomicBool::new(false)),
        Some(&overrides),
    )
    .await
}

/// Executes a parsed [`Cli`] command while observing `cancelled` across
/// blocking `FileLocalStore` lock acquisitions so an interrupted caller cannot
/// mutate state after waking from lock contention.
pub async fn execute_cancellable(
    cli: &Cli,
    cwd: &Path,
    env: Arc<dyn EnvLookup>,
    clock: Arc<dyn Clock>,
    cancelled: Arc<AtomicBool>,
) -> Result<CommandExecution, CliError> {
    execute_inner(
        cli,
        cwd,
        env,
        clock,
        cancelled,
        #[cfg(any(test, feature = "test-support"))]
        None,
    )
    .await
}

async fn execute_inner(
    cli: &Cli,
    cwd: &Path,
    env: Arc<dyn EnvLookup>,
    clock: Arc<dyn Clock>,
    cancelled: Arc<AtomicBool>,
    #[cfg(any(test, feature = "test-support"))] overrides: Option<&TestEndpointOverrides>,
) -> Result<CommandExecution, CliError> {
    if cli.verbose > 0 && cli.quiet {
        return Err(ValidationError::ConflictingVerbosityFlags.into());
    }
    check_backend_and_ci(&cli.command, cli.state_backend, env.as_ref())?;

    let config = cli
        .config
        .as_deref()
        .map(|path| {
            validate_non_empty_path(path, "--config")?;
            Ok::<PathBuf, ValidationError>(resolve_against_cwd(cwd, path))
        })
        .transpose()?;
    let user_config = cli
        .user_config
        .as_deref()
        .map(|path| {
            validate_non_empty_path(path, "--user-config")?;
            Ok::<PathBuf, ValidationError>(resolve_against_cwd(cwd, path))
        })
        .transpose()?;
    let state_file = cli
        .state_file
        .as_deref()
        .map(|path| {
            validate_state_file_flag(path)?;
            Ok::<PathBuf, ValidationError>(resolve_against_cwd(cwd, path))
        })
        .transpose()?;
    let paths = ResolvedPathFlags {
        config,
        user_config,
        state_file,
    };

    match &cli.command {
        Commands::Run(args) => {
            execute_run(&paths, args, cli.json, cwd, env, clock, cancelled).await
        }
        Commands::Status(args) => match &args.repo {
            None => execute_status(&paths, env.as_ref(), clock, cancelled).await,
            Some(repo) => {
                execute_remote_status(
                    &paths,
                    repo,
                    args.step_summary,
                    cwd,
                    env.as_ref(),
                    clock,
                    #[cfg(any(test, feature = "test-support"))]
                    overrides,
                )
                .await
            }
        },
        Commands::Reset(args) => match &args.repo {
            None => execute_reset(&paths, args, env.as_ref(), clock, cancelled).await,
            Some(repo) => {
                execute_remote_reset(
                    &paths,
                    repo,
                    args,
                    cwd,
                    env.as_ref(),
                    clock,
                    #[cfg(any(test, feature = "test-support"))]
                    overrides,
                )
                .await
            }
        },
        Commands::Dispatch(args) => {
            execute_dispatch(
                &paths,
                args,
                cwd,
                env,
                clock,
                #[cfg(any(test, feature = "test-support"))]
                overrides,
            )
            .await
        }
        Commands::Reconcile(args) => {
            execute_reconcile(
                &paths,
                args,
                cwd,
                env,
                clock,
                #[cfg(any(test, feature = "test-support"))]
                overrides,
            )
            .await
        }
        Commands::Init(args) => execute_init(&paths, args, cwd, env.as_ref(), clock.as_ref()).await,
        Commands::Sync(args) => execute_sync(&paths, args, cwd, env.as_ref(), clock.as_ref()).await,
        Commands::Doctor(args) => {
            execute_doctor(
                &paths,
                args,
                cwd,
                env,
                clock,
                cancelled,
                #[cfg(any(test, feature = "test-support"))]
                overrides,
            )
            .await
        }
    }
}

async fn execute_run(
    paths: &ResolvedPathFlags,
    args: &RunArgs,
    json: bool,
    cwd: &Path,
    env: Arc<dyn EnvLookup>,
    clock: Arc<dyn Clock>,
    cancelled: Arc<AtomicBool>,
) -> Result<CommandExecution, CliError> {
    if let Some(ref base) = args.base
        && !is_valid_base_ref(base)
    {
        return Err(ValidationError::InvalidBaseRef.into());
    }

    let user_cfg_path = match &paths.user_config {
        Some(path) => path.clone(),
        None => default_user_config_path(env.as_ref())
            .ok_or(ValidationError::UnresolvableUserConfigPath)?,
    };
    debug!(path = %user_cfg_path.display(), "loading user config");
    let user_cfg = UserConfig::load(&user_cfg_path)?;

    let worktree_root = resolve_worktree_root(cwd, env.as_ref()).await;
    debug!(worktree_root = %worktree_root.display(), "resolved worktree root");

    let repo_cfg = match &paths.config {
        Some(path) => {
            debug!(path = %path.display(), "loading explicit repository config");
            Some(RepoConfig::load(path)?)
        }
        None => {
            let default_path = worktree_root.join(REPO_CONFIG_FILENAME);
            match RepoConfig::load(&default_path) {
                Ok(cfg) => {
                    debug!(path = %default_path.display(), "loaded repository config");
                    Some(cfg)
                }
                Err(ConfigError::NotFound { .. }) => {
                    debug!(path = %default_path.display(), "no repository config found; using user default_order");
                    None
                }
                Err(err) => return Err(err.into()),
            }
        }
    };

    let profiles = resolve_local_profiles(&user_cfg, repo_cfg.as_ref())?;
    // WHY: Narrow the resolved chain before checking `--fresh`, `--instructions`,
    // inline/config flag conflicts, and `.coderabbit.yaml` so excluded profiles
    // neither trigger false conflicts nor alter validation of remaining adapters.
    let profiles = filter_local_profiles(profiles, &args.profile, &args.exclude)?;
    let has_runtime_flags = args.fresh || !args.instructions.is_empty();
    let profile_kinds: BTreeMap<ProviderName, ProviderKind> = if has_runtime_flags {
        profiles
            .iter()
            .map(|(id, profile)| ((*id).clone(), profile.kind()))
            .collect()
    } else {
        BTreeMap::new()
    };
    let has_coderabbit_cli = profile_kinds
        .values()
        .any(|&kind| kind == ProviderKind::CodeRabbitCli);
    let has_greptile_cli = profile_kinds
        .values()
        .any(|&kind| kind == ProviderKind::GreptileCli);
    let has_agy_cli = profile_kinds
        .values()
        .any(|&kind| kind == ProviderKind::AgyCli);
    let has_cubic_cli = profile_kinds
        .values()
        .any(|&kind| kind == ProviderKind::CubicCli);
    if has_runtime_flags {
        if args.fresh && !has_coderabbit_cli && !has_agy_cli && !has_cubic_cli {
            return Err(ValidationError::NoCodeRabbitCliProfile.into());
        }
        if !args.instructions.is_empty()
            && !has_coderabbit_cli
            && !has_greptile_cli
            && !has_agy_cli
            && !has_cubic_cli
        {
            return Err(ValidationError::NoInstructionsCapableProfile.into());
        }
        if !args.instructions.is_empty() {
            for (profile_id, profile) in &profiles {
                if profile.kind() == ProviderKind::CodeRabbitCli
                    && profile.argv().is_some_and(has_config_flag)
                {
                    return Err(ValidationError::CodeRabbitProfileConfigConflict {
                        profile: (*profile_id).clone(),
                    }
                    .into());
                }
                if profile.kind() == ProviderKind::GreptileCli
                    && profile.argv().is_some_and(has_instructions_flag)
                {
                    return Err(ValidationError::GreptileProfileInstructionsConflict {
                        profile: (*profile_id).clone(),
                    }
                    .into());
                }
                if profile.kind() == ProviderKind::CubicCli
                    && profile.argv().is_some_and(has_prompt_flag)
                {
                    return Err(ValidationError::CubicProfilePromptConflict {
                        profile: (*profile_id).clone(),
                    }
                    .into());
                }
            }
        }
    }
    let validated_instructions = validate_instruction_paths(
        &worktree_root,
        &args.instructions,
        has_coderabbit_cli,
        has_agy_cli,
    )?;
    let greptile_instructions = if !validated_instructions.user_paths.is_empty() && has_greptile_cli
    {
        load_greptile_instructions(&worktree_root, &validated_instructions.user_paths).map_err(
            |InlineInstructionsLoadError::SymlinkRefused { path }| CliError::SymlinkRefused {
                path: path.into(),
            },
        )?
    } else {
        None
    };
    let cubic_instructions = if !validated_instructions.user_paths.is_empty() && has_cubic_cli {
        load_cubic_instructions(&worktree_root, &validated_instructions.user_paths).map_err(
            |InlineInstructionsLoadError::SymlinkRefused { path }| CliError::SymlinkRefused {
                path: path.into(),
            },
        )?
    } else {
        None
    };
    let state_path = resolve_state_file_path(
        paths.state_file.as_deref(),
        user_cfg.state_file.as_deref(),
        env.as_ref(),
    )?;

    let base_ref = match &args.base {
        Some(base) => base.clone(),
        None => resolve_default_base_ref(&worktree_root, env.as_ref()).await?,
    };

    let mut warnings = Vec::new();
    if profiles.is_empty() {
        warnings.push(
            "no local profiles configured in [local].profiles or user config default_order"
                .to_owned(),
        );
    }

    let store = FileLocalStore::with_clock(state_path.clone(), clock).with_cancel_flag(cancelled);

    if args.explain {
        debug!(
            base_ref = %base_ref,
            profile_count = profiles.len(),
            fresh = args.fresh,
            instructions_count = validated_instructions.user_paths.len(),
            "starting read-only local cascade explain"
        );
        let report = explain_local(
            &profiles,
            &store,
            &ExplainContext {
                fresh: args.fresh,
                instructions: &validated_instructions.user_paths,
                prepend_coderabbit_yaml: validated_instructions.prepend_coderabbit_yaml,
                greptile_instructions: greptile_instructions.as_ref(),
                cubic_instructions: cubic_instructions.as_ref(),
            },
        )
        .await?;
        if has_runtime_flags {
            warnings.extend(collect_explain_runtime_flag_warnings(
                &report,
                greptile_instructions.as_ref(),
                cubic_instructions.as_ref(),
            ));
        }
        return Ok(CommandExecution {
            command: "run",
            report: CommandReport::RunExplain(Box::new(report)),
            warnings,
        });
    }

    let head_sha = resolve_head_sha(&worktree_root, env.as_ref()).await;
    debug!(
        base_ref = %base_ref,
        state_file = %state_path.display(),
        profile_count = profiles.len(),
        dry_run = args.dry_run,
        fresh = args.fresh,
        instructions_count = validated_instructions.user_paths.len(),
        "starting local run"
    );

    let review_ignore = repo_cfg
        .as_ref()
        .map(|cfg| cfg.review.ignore.clone())
        .unwrap_or_default();
    let rt = LocalRuntime {
        worktree_root,
        base_ref,
        head_sha,
        repo: None,
        env,
        fresh: args.fresh,
        instructions: validated_instructions.user_paths,
        prepend_coderabbit_yaml: validated_instructions.prepend_coderabbit_yaml,
        greptile_instructions: greptile_instructions.clone(),
        cubic_instructions: cubic_instructions.clone(),
        review_ignore,
    };
    let mut report = run_local(
        &profiles,
        &store,
        &rt,
        LocalRunOptions {
            dry_run: args.dry_run,
        },
    )
    .await?;

    // Strip `coderabbit-cli` liveness heartbeat frames and `cubic-cli`
    // `stream-json` progress frames from `--json` output on successful runs
    // before checking whether `stdout` is non-empty for `--include-stderr`,
    // unless `--raw-stdout` opts back in. Check `profiles` directly because
    // `profile_kinds` is only populated when `--fresh` or `--instructions` is
    // passed.
    if json
        && !args.raw_stdout
        && let LocalRunReport::Completed {
            profile, stdout, ..
        } = &mut report
        && let Some((_, cfg)) = profiles.iter().find(|(id, _)| *id == profile)
    {
        match cfg.kind() {
            ProviderKind::CodeRabbitCli => *stdout = strip_heartbeat_lines(stdout),
            ProviderKind::CubicCli if cfg.argv().is_some_and(is_stream_json_argv) => {
                *stdout = strip_progress_lines(stdout);
            }
            _ => {}
        }
    }

    // Keep calling agents' context windows clean: omit verbose child `stderr`
    // traces (e.g. Codex tool-call logs) in `--json` mode when a successful run
    // already produced review output on `stdout`, unless opted back in.
    if json
        && !args.include_stderr
        && let LocalRunReport::Completed { stdout, stderr, .. } = &mut report
        && !stdout.trim().is_empty()
    {
        stderr.clear();
    }

    if has_runtime_flags {
        warnings.extend(collect_runtime_flag_warnings(
            &report,
            &profile_kinds,
            args.fresh,
            !args.instructions.is_empty(),
            greptile_instructions.as_ref(),
            cubic_instructions.as_ref(),
        ));
    }

    for warning in report.diff_warnings() {
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }

    Ok(CommandExecution {
        command: "run",
        report: CommandReport::Run(Box::new(report)),
        warnings,
    })
}

struct ValidatedInstructions {
    user_paths: Vec<String>,
    prepend_coderabbit_yaml: bool,
}

fn validate_instruction_paths(
    worktree_root: &Path,
    raw_instructions: &[String],
    inspect_coderabbit_yaml: bool,
    validate_for_agy: bool,
) -> Result<ValidatedInstructions, CliError> {
    if raw_instructions.is_empty() {
        return Ok(ValidatedInstructions {
            user_paths: Vec::new(),
            prepend_coderabbit_yaml: false,
        });
    }
    for raw in raw_instructions {
        if raw.starts_with('-') {
            return Err(ValidationError::InvalidInstructionsPath {
                reason: "instruction path must not start with `-`",
            }
            .into());
        }
        if let Err(reason) = validate_relative_target_path(raw) {
            return Err(ValidationError::InvalidInstructionsPath { reason }.into());
        }
    }

    let canonical_root = canonicalize_repo_root(worktree_root).map_err(CliError::Sync)?;
    let mut seen = BTreeSet::new();
    let mut user_paths = Vec::new();
    let mut prepend_coderabbit_yaml = false;

    if inspect_coderabbit_yaml {
        match inspect_rel_path_readonly(worktree_root, &canonical_root, CODERABBIT_CONFIG_PATH) {
            Ok(TargetFileState::ExistingFile(_)) => {
                prepend_coderabbit_yaml = true;
            }
            Ok(TargetFileState::Missing(_)) => {}
            Err(SyncError::SymlinkRefused { path }) => {
                return Err(CliError::SymlinkRefused { path });
            }
            Err(SyncError::OverwriteRefused { .. }) => {
                return Err(ValidationError::InvalidInstructionsPath {
                    reason: "`.coderabbit.yaml` must be a regular file",
                }
                .into());
            }
            Err(err) => return Err(CliError::Sync(err)),
        }
    }

    let mut remaining_agy_budget = MAX_INSTRUCTIONS_BYTES;

    for raw in raw_instructions {
        if seen.contains(raw) {
            continue;
        }
        let canonical_path = match inspect_rel_path_readonly(worktree_root, &canonical_root, raw) {
            Ok(TargetFileState::ExistingFile(path)) => path,
            Ok(TargetFileState::Missing(_)) => {
                return Err(ValidationError::InvalidInstructionsPath {
                    reason: "instruction file does not exist",
                }
                .into());
            }
            Err(SyncError::SymlinkRefused { path }) => {
                return Err(CliError::SymlinkRefused { path });
            }
            Err(SyncError::OverwriteRefused { .. }) => {
                return Err(ValidationError::InvalidInstructionsPath {
                    reason: "instruction path must refer to a regular file",
                }
                .into());
            }
            Err(err) => return Err(CliError::Sync(err)),
        };
        let canonical_rel = canonical_relative_posix(&canonical_root, &canonical_path)
            .unwrap_or_else(|| raw.clone());
        if seen.insert(canonical_rel.clone()) {
            seen.insert(raw.clone());
            // `agy-cli` excludes `.coderabbit.yaml` (matching `greptile-cli`), while
            // `coderabbit-cli` retains it in `user_paths` so `-c .coderabbit.yaml`
            // is still emitted when passed explicitly.
            if validate_for_agy && !canonical_rel.eq_ignore_ascii_case(CODERABBIT_CONFIG_PATH) {
                let bytes = read_rel_file_readonly_bounded(
                    worktree_root,
                    &canonical_root,
                    &canonical_rel,
                    remaining_agy_budget as u64,
                )
                .map_err(|err| match err {
                    SyncError::SymlinkRefused { path } => CliError::SymlinkRefused { path },
                    SyncError::OverwriteRefused { .. } => {
                        ValidationError::InvalidInstructionsPath {
                            reason: "instruction path must refer to a regular file",
                        }
                        .into()
                    }
                    SyncError::Io { ref source, .. }
                        if source.kind() == io::ErrorKind::InvalidData =>
                    {
                        ValidationError::InvalidInstructionsPath {
                            reason: "instruction files exceed maximum cumulative size (256 KiB)",
                        }
                        .into()
                    }
                    other => CliError::Sync(other),
                })?
                .ok_or(ValidationError::InvalidInstructionsPath {
                    reason: "instruction file does not exist",
                })?;
                remaining_agy_budget = remaining_agy_budget.saturating_sub(bytes.len());
                if std::str::from_utf8(&bytes).is_err() {
                    return Err(ValidationError::InvalidInstructionsPath {
                        reason: "instruction file must be valid UTF-8",
                    }
                    .into());
                }
            }
            user_paths.push(canonical_rel);
        }
    }

    Ok(ValidatedInstructions {
        user_paths,
        prepend_coderabbit_yaml,
    })
}

fn canonical_relative_posix(canonical_root: &Path, canonical_path: &Path) -> Option<String> {
    let rel = canonical_path.strip_prefix(canonical_root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => parts.push(seg.to_str()?),
            _ => return None,
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn profiles_used_in_report<'a>(
    report: &'a LocalRunReport,
    profile_kinds: &BTreeMap<ProviderName, ProviderKind>,
    predicate: impl Fn(Option<ProviderKind>) -> bool,
) -> Vec<&'a ProviderName> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut push_if_match = |profile: &'a ProviderName| {
        if predicate(profile_kinds.get(profile).copied()) && seen.insert(profile) {
            out.push(profile);
        }
    };

    match report {
        LocalRunReport::Completed {
            profile, attempts, ..
        }
        | LocalRunReport::GateFailed {
            profile, attempts, ..
        } => {
            for attempt in attempts {
                push_if_match(&attempt.profile);
            }
            push_if_match(profile);
        }
        LocalRunReport::DryRunSelected { profile, .. } => {
            push_if_match(profile);
        }
        LocalRunReport::AllExhausted { attempts, .. }
        | LocalRunReport::AllFailed { attempts, .. } => {
            for attempt in attempts {
                push_if_match(&attempt.profile);
            }
        }
        LocalRunReport::DryRunAllExhausted { .. } => {}
    }
    out
}

#[cfg(test)]
fn fallback_profiles_for_report<'a>(
    report: &'a LocalRunReport,
    profile_kinds: &BTreeMap<ProviderName, ProviderKind>,
) -> Vec<&'a ProviderName> {
    profiles_used_in_report(report, profile_kinds, |kind| {
        kind != Some(ProviderKind::CodeRabbitCli)
    })
}

fn format_profile_list(profiles: &[&ProviderName]) -> (&'static str, String) {
    let joined = profiles
        .iter()
        .map(|profile| format!("`{profile}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let noun = if profiles.len() == 1 {
        "profile"
    } else {
        "profiles"
    };
    (noun, joined)
}

fn format_fallback_runtime_flags_warning(
    profiles: &[&ProviderName],
    fresh: bool,
    has_instructions: bool,
) -> Option<String> {
    if profiles.is_empty() || (!fresh && !has_instructions) {
        return None;
    }
    let flags = match (fresh, has_instructions) {
        (true, true) => "`--fresh` and `--instructions`",
        (true, false) => "`--fresh`",
        (false, true) => "`--instructions`",
        (false, false) => unreachable!(),
    };
    let (noun, joined) = format_profile_list(profiles);
    Some(format!(
        "fell back to non-`coderabbit-cli` {noun} {joined}; ignored {flags}"
    ))
}

fn collect_runtime_flag_warnings(
    report: &LocalRunReport,
    profile_kinds: &BTreeMap<ProviderName, ProviderKind>,
    fresh: bool,
    has_instructions: bool,
    greptile_instructions: Option<&InlineInstructionsPlan>,
    cubic_instructions: Option<&InlineInstructionsPlan>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let fresh_ignored = if fresh {
        profiles_used_in_report(report, profile_kinds, |kind| {
            !matches!(
                kind,
                Some(ProviderKind::CodeRabbitCli | ProviderKind::AgyCli | ProviderKind::CubicCli)
            )
        })
    } else {
        Vec::new()
    };
    let instructions_ignored = if has_instructions {
        profiles_used_in_report(report, profile_kinds, |kind| {
            !matches!(
                kind,
                Some(
                    ProviderKind::CodeRabbitCli
                        | ProviderKind::GreptileCli
                        | ProviderKind::AgyCli
                        | ProviderKind::CubicCli
                )
            )
        })
    } else {
        Vec::new()
    };

    if !fresh_ignored.is_empty() && fresh_ignored == instructions_ignored {
        if let Some(warning) = format_fallback_runtime_flags_warning(&fresh_ignored, true, true) {
            warnings.push(warning);
        }
    } else {
        if let Some(warning) = format_fallback_runtime_flags_warning(&fresh_ignored, true, false) {
            warnings.push(warning);
        }
        if !instructions_ignored.is_empty() {
            let (noun, joined) = format_profile_list(&instructions_ignored);
            warnings.push(format!(
                "fell back to {noun} {joined} without `--instructions` support; ignored `--instructions`"
            ));
        }
    }

    if let Some(InlineInstructionsPlan::Omitted(reason)) = greptile_instructions {
        let greptile_used = profiles_used_in_report(report, profile_kinds, |kind| {
            kind == Some(ProviderKind::GreptileCli)
        });
        if !greptile_used.is_empty() {
            let (noun, joined) = format_profile_list(&greptile_used);
            warnings.push(format!(
                "omitted `--instructions` for `greptile-cli` {noun} {joined}: {}; Greptile will still apply repo `.greptile/` config",
                reason.describe(GREPTILE_INSTRUCTIONS_SPEC)
            ));
        }
    }

    if let Some(InlineInstructionsPlan::Omitted(reason)) = cubic_instructions {
        let cubic_used = profiles_used_in_report(report, profile_kinds, |kind| {
            kind == Some(ProviderKind::CubicCli)
        });
        if !cubic_used.is_empty() {
            let (noun, joined) = format_profile_list(&cubic_used);
            warnings.push(format!(
                "omitted `--instructions` for `cubic-cli` {noun} {joined}: {}; cubic will still apply repo `cubic.yaml` and cloud context",
                reason.describe(CUBIC_INSTRUCTIONS_SPEC)
            ));
        }
    }

    warnings
}

fn collect_explain_runtime_flag_warnings(
    report: &RunExplainReport,
    greptile_instructions: Option<&InlineInstructionsPlan>,
    cubic_instructions: Option<&InlineInstructionsPlan>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let fresh_ignored: Vec<&ProviderName> = report
        .profiles
        .iter()
        .filter(|entry| entry.fresh_effect == FreshEffect::Ignored)
        .map(|entry| &entry.profile)
        .collect();
    let instructions_ignored: Vec<&ProviderName> = report
        .profiles
        .iter()
        .filter(|entry| entry.instructions_effect == InstructionsEffect::Ignored)
        .map(|entry| &entry.profile)
        .collect();

    if !fresh_ignored.is_empty() && fresh_ignored == instructions_ignored {
        let (noun, joined) = format_profile_list(&fresh_ignored);
        let verb = if fresh_ignored.len() == 1 {
            "ignores"
        } else {
            "ignore"
        };
        warnings.push(format!(
            "{noun} {joined} {verb} `--fresh` and `--instructions`"
        ));
    } else {
        if !fresh_ignored.is_empty() {
            let (noun, joined) = format_profile_list(&fresh_ignored);
            let verb = if fresh_ignored.len() == 1 {
                "ignores"
            } else {
                "ignore"
            };
            warnings.push(format!("{noun} {joined} {verb} `--fresh`"));
        }
        if !instructions_ignored.is_empty() {
            let (noun, joined) = format_profile_list(&instructions_ignored);
            let verb = if instructions_ignored.len() == 1 {
                "ignores"
            } else {
                "ignore"
            };
            warnings.push(format!("{noun} {joined} {verb} `--instructions`"));
        }
    }

    if let Some(InlineInstructionsPlan::Omitted(reason)) = greptile_instructions {
        let greptile_profiles: Vec<&ProviderName> = report
            .profiles
            .iter()
            .filter(|entry| entry.kind == ProviderKind::GreptileCli)
            .map(|entry| &entry.profile)
            .collect();
        if !greptile_profiles.is_empty() {
            let (noun, joined) = format_profile_list(&greptile_profiles);
            warnings.push(format!(
                "omitted `--instructions` for `greptile-cli` {noun} {joined}: {}; Greptile will still apply repo `.greptile/` config",
                reason.describe(GREPTILE_INSTRUCTIONS_SPEC)
            ));
        }
    }

    if let Some(InlineInstructionsPlan::Omitted(reason)) = cubic_instructions {
        let cubic_profiles: Vec<&ProviderName> = report
            .profiles
            .iter()
            .filter(|entry| entry.kind == ProviderKind::CubicCli)
            .map(|entry| &entry.profile)
            .collect();
        if !cubic_profiles.is_empty() {
            let (noun, joined) = format_profile_list(&cubic_profiles);
            warnings.push(format!(
                "omitted `--instructions` for `cubic-cli` {noun} {joined}: {}; cubic will still apply repo `cubic.yaml` and cloud context",
                reason.describe(CUBIC_INSTRUCTIONS_SPEC)
            ));
        }
    }

    warnings
}

async fn execute_status(
    paths: &ResolvedPathFlags,
    env: &dyn EnvLookup,
    clock: Arc<dyn Clock>,
    cancelled: Arc<AtomicBool>,
) -> Result<CommandExecution, CliError> {
    let warnings = validate_explicit_repo_config(paths.config.as_deref(), "status")?;
    let user_cfg = load_optional_user_config(paths.user_config.as_deref(), env)?;
    let state_path = resolve_state_file_path(
        paths.state_file.as_deref(),
        user_cfg.as_ref().and_then(|cfg| cfg.state_file.as_deref()),
        env,
    )?;

    let store = FileLocalStore::with_clock(state_path.clone(), Arc::clone(&clock))
        .with_cancel_flag(cancelled);
    let (state, state_exists) = store.load_with_exists().await?;
    let now = truncate_seconds(clock.now());

    let report = build_status_report(&state_path, state_exists, &state, user_cfg.as_ref(), now);
    Ok(CommandExecution {
        command: "status",
        report: CommandReport::Status(report),
        warnings,
    })
}

async fn execute_reset(
    paths: &ResolvedPathFlags,
    args: &ResetArgs,
    env: &dyn EnvLookup,
    clock: Arc<dyn Clock>,
    cancelled: Arc<AtomicBool>,
) -> Result<CommandExecution, CliError> {
    let warnings = validate_explicit_repo_config(paths.config.as_deref(), "reset")?;
    let user_cfg = if paths.user_config.is_some() || paths.state_file.is_none() {
        load_optional_user_config(paths.user_config.as_deref(), env)?
    } else {
        None
    };
    let state_path = resolve_state_file_path(
        paths.state_file.as_deref(),
        user_cfg.as_ref().and_then(|cfg| cfg.state_file.as_deref()),
        env,
    )?;

    let store = FileLocalStore::with_clock(state_path.clone(), clock).with_cancel_flag(cancelled);
    let summary = store
        .reset(ResetOptions {
            bucket: args.bucket.clone(),
            clear_reservations: args.clear_reservations,
        })
        .await?;

    let report = ResetReport {
        backend: FILE_BACKEND_NAME,
        state_file: state_path.display().to_string(),
        bucket: args.bucket.clone(),
        clear_reservations: args.clear_reservations,
        changed: summary.changed(),
        cleared_cooldowns: summary.cleared_cooldowns,
        cleared_reservations: summary.cleared_reservations,
    };
    Ok(CommandExecution {
        command: "reset",
        report: CommandReport::Reset(report),
        warnings,
    })
}

async fn execute_init(
    paths: &ResolvedPathFlags,
    args: &InitArgs,
    cwd: &Path,
    env: &dyn EnvLookup,
    clock: &dyn Clock,
) -> Result<CommandExecution, CliError> {
    let repo_root = resolve_worktree_root(cwd, env).await;
    let (report, warnings) = run_init_with_context(
        &repo_root,
        paths.config.as_deref(),
        Some((paths.user_config.as_deref(), env)),
        args,
        clock,
    )?;
    Ok(CommandExecution {
        command: "init",
        report: CommandReport::Init(Box::new(report)),
        warnings,
    })
}

async fn execute_sync(
    paths: &ResolvedPathFlags,
    args: &SyncArgs,
    cwd: &Path,
    env: &dyn EnvLookup,
    clock: &dyn Clock,
) -> Result<CommandExecution, CliError> {
    let repo_root = resolve_worktree_root(cwd, env).await;
    let repo_cfg = load_required_repo_config(paths.config.as_deref(), &repo_root)?;
    let user_cfg = if repo_cfg.sync.enabled || paths.user_config.is_some() {
        load_optional_user_config(paths.user_config.as_deref(), env)?
    } else {
        None
    };
    let local_profiles = if repo_cfg.sync.enabled {
        match user_cfg.as_ref() {
            Some(user) => resolve_local_profiles(user, Some(&repo_cfg))?,
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let plan = plan_sync(&repo_root, &repo_cfg, &local_profiles)?;
    let options = SyncApplyOptions {
        force: args.force,
        backup: args.backup,
        prune: args.prune,
    };

    if args.check {
        let report = check_sync(&repo_root, &plan, &repo_cfg.sync, args.fail_on_obsolete)?;
        let warnings = report.warnings.clone();
        return Ok(CommandExecution {
            command: "sync",
            report: CommandReport::SyncCheck(report),
            warnings,
        });
    }
    if args.dry_run {
        let report = diff_sync(&repo_root, &plan, &repo_cfg.sync, options)?;
        let warnings = report.warnings.clone();
        return Ok(CommandExecution {
            command: "sync",
            report: CommandReport::SyncDryRun(report),
            warnings,
        });
    }

    if plan.enabled
        && let Some(explicit) = paths.config.as_deref()
    {
        let canonical_root =
            std::fs::canonicalize(&repo_root).unwrap_or_else(|_| repo_root.clone());
        check_config_not_sync_target(explicit, &repo_root, &canonical_root, &plan)?;
    }
    let report = apply_sync(&repo_root, &plan, &repo_cfg.sync, options, clock)?;
    let warnings = report.warnings.clone();
    Ok(CommandExecution {
        command: "sync",
        report: CommandReport::Sync(report),
        warnings,
    })
}

async fn execute_remote_status(
    paths: &ResolvedPathFlags,
    repo: &RepoSlug,
    step_summary: bool,
    cwd: &Path,
    env: &dyn EnvLookup,
    clock: Arc<dyn Clock>,
    #[cfg(any(test, feature = "test-support"))] overrides: Option<&TestEndpointOverrides>,
) -> Result<CommandExecution, CliError> {
    let mut warnings = remote_local_flag_warnings(paths, "status");
    let worktree_root = resolve_worktree_root(cwd, env).await;
    let repo_cfg = load_optional_repo_config(paths.config.as_deref(), &worktree_root)?;
    validate_remote_trust_if_configured(repo_cfg.as_ref(), paths.user_config.as_deref(), env)?;
    let variable_name = repo_cfg.as_ref().map_or(DEFAULT_STATE_VARIABLE_NAME, |c| {
        c.state.variable_name.as_str()
    });
    let compaction = repo_cfg
        .as_ref()
        .map_or_else(CompactionConfig::default, |c| {
            c.state.to_compaction_config()
        });
    let gh_cfg = build_remote_github_config(
        repo_cfg.as_ref(),
        Arc::clone(&clock),
        #[cfg(any(test, feature = "test-support"))]
        overrides,
    )?;

    let write_token = read_github_token(env, GITHUB_WRITE_TOKEN_ENV)?;
    let github_write =
        Arc::new(GitHubWriteHttpClient::new(&gh_cfg, &write_token).map_err(EngineError::from)?);
    let store = GithubActionsVarStore::with_clock(
        github_write,
        repo.clone(),
        variable_name,
        Arc::clone(&clock),
    )?;
    let state = store.load().await.map_err(EngineError::from)?;
    let state_exists = store.exists();
    let loaded_state_bytes = store.last_state_bytes();
    let now = truncate_seconds(clock.now());

    let findings = detect_native_auto_review_for_config(&worktree_root, repo_cfg.as_ref());
    warnings.extend(warning_messages(&findings));

    let report = build_remote_status_report(
        repo,
        variable_name,
        &compaction,
        state_exists,
        loaded_state_bytes,
        &state,
        repo_cfg.as_ref(),
        findings,
        now,
    );
    if let Some(budget_warning) = state_budget_warning(
        variable_name,
        state_exists,
        report.state_bytes,
        compaction.max_bytes,
        compaction.reserve_headroom_bytes,
    ) {
        warnings.push(budget_warning);
    }
    if step_summary && is_github_actions(env) {
        write_step_summary_if_ci(env, &report, StepSummaryOutcome::Status);
    }
    Ok(CommandExecution {
        command: "status",
        report: CommandReport::RemoteStatus(Box::new(report)),
        warnings,
    })
}

async fn execute_dispatch(
    paths: &ResolvedPathFlags,
    args: &DispatchArgs,
    cwd: &Path,
    env: Arc<dyn EnvLookup>,
    clock: Arc<dyn Clock>,
    #[cfg(any(test, feature = "test-support"))] overrides: Option<&TestEndpointOverrides>,
) -> Result<CommandExecution, CliError> {
    let mut warnings = remote_local_flag_warnings(paths, "dispatch");
    let worktree_root = resolve_worktree_root(cwd, env.as_ref()).await;
    let repo_cfg = load_required_repo_config(paths.config.as_deref(), &worktree_root)?;
    validate_remote_trust_if_configured(
        Some(&repo_cfg),
        paths.user_config.as_deref(),
        env.as_ref(),
    )?;
    if repo_cfg.providers.is_empty() {
        return Err(ValidationError::NoProvidersConfigured.into());
    }

    let gh_cfg = build_remote_github_config(
        Some(&repo_cfg),
        Arc::clone(&clock),
        #[cfg(any(test, feature = "test-support"))]
        overrides,
    )?;
    let engine_cfg = build_remote_engine_config(
        &repo_cfg,
        Arc::clone(&clock),
        #[cfg(any(test, feature = "test-support"))]
        overrides,
    )?;
    let (store, rt) = build_remote_runtime_and_store(
        &args.repo,
        &repo_cfg.state.variable_name,
        &gh_cfg,
        Arc::clone(&env),
        Arc::clone(&clock),
    )?;

    let (report, final_state) = dispatch_pr_with_state(
        &args.repo,
        args.pr,
        &engine_cfg,
        &store,
        &rt,
        clock.as_ref(),
        DispatchOptions {
            event_action: args.event_action.as_deref(),
            dry_run: args.dry_run,
        },
    )
    .await?;

    if let Some(budget_warning) = state_budget_warning(
        &repo_cfg.state.variable_name,
        store.exists(),
        store.last_state_bytes(),
        repo_cfg.state.max_bytes,
        repo_cfg.state.reserve_headroom_bytes,
    ) {
        warnings.push(budget_warning);
    }

    if args.step_summary && is_github_actions(env.as_ref()) {
        let compaction = repo_cfg.state.to_compaction_config();
        let summary_report = build_remote_status_report(
            &args.repo,
            &repo_cfg.state.variable_name,
            &compaction,
            store.exists(),
            store.last_state_bytes(),
            &final_state,
            Some(&repo_cfg),
            Vec::new(),
            truncate_seconds(clock.now()),
        );
        write_step_summary_if_ci(
            env.as_ref(),
            &summary_report,
            StepSummaryOutcome::Dispatch {
                report: &report,
                fail_on_exhausted: args.fail_on_exhausted,
                dry_run: args.dry_run,
            },
        );
    }

    Ok(CommandExecution {
        command: "dispatch",
        report: CommandReport::Dispatch {
            report: Box::new(report),
            fail_on_exhausted: args.fail_on_exhausted,
        },
        warnings,
    })
}

async fn execute_reconcile(
    paths: &ResolvedPathFlags,
    args: &ReconcileArgs,
    cwd: &Path,
    env: Arc<dyn EnvLookup>,
    clock: Arc<dyn Clock>,
    #[cfg(any(test, feature = "test-support"))] overrides: Option<&TestEndpointOverrides>,
) -> Result<CommandExecution, CliError> {
    let mut warnings = remote_local_flag_warnings(paths, "reconcile");
    let worktree_root = resolve_worktree_root(cwd, env.as_ref()).await;
    let repo_cfg = load_required_repo_config(paths.config.as_deref(), &worktree_root)?;
    validate_remote_trust_if_configured(
        Some(&repo_cfg),
        paths.user_config.as_deref(),
        env.as_ref(),
    )?;

    let gh_cfg = build_remote_github_config(
        Some(&repo_cfg),
        Arc::clone(&clock),
        #[cfg(any(test, feature = "test-support"))]
        overrides,
    )?;
    let engine_cfg = build_remote_engine_config(
        &repo_cfg,
        Arc::clone(&clock),
        #[cfg(any(test, feature = "test-support"))]
        overrides,
    )?;
    let (store, rt) = build_remote_runtime_and_store(
        &args.repo,
        &repo_cfg.state.variable_name,
        &gh_cfg,
        Arc::clone(&env),
        Arc::clone(&clock),
    )?;
    let options = ReconcileOptions {
        dry_run: args.dry_run,
    };

    let (report, final_state) = if let Some(pr_number) = args.pr {
        let (outcome, state) = reconcile_pr_with_state(
            &args.repo,
            pr_number,
            &engine_cfg,
            &store,
            &rt,
            clock.as_ref(),
            options,
        )
        .await?;
        (CommandReport::Reconcile(Box::new(outcome)), state)
    } else if let Some(ref sha) = args.sha {
        let (batch, state) = reconcile_sha_with_state(
            &args.repo,
            sha,
            &engine_cfg,
            &store,
            &rt,
            clock.as_ref(),
            options,
        )
        .await?;
        (CommandReport::ReconcileBatch(batch), state)
    } else {
        let (batch, state) = reconcile_all_pending_with_state(
            &args.repo,
            &engine_cfg,
            &store,
            &rt,
            clock.as_ref(),
            options,
        )
        .await?;
        (CommandReport::ReconcileBatch(batch), state)
    };

    if let Some(budget_warning) = state_budget_warning(
        &repo_cfg.state.variable_name,
        store.exists(),
        store.last_state_bytes(),
        repo_cfg.state.max_bytes,
        repo_cfg.state.reserve_headroom_bytes,
    ) {
        warnings.push(budget_warning);
    }

    if args.step_summary && is_github_actions(env.as_ref()) {
        let compaction = repo_cfg.state.to_compaction_config();
        let summary_report = build_remote_status_report(
            &args.repo,
            &repo_cfg.state.variable_name,
            &compaction,
            store.exists(),
            store.last_state_bytes(),
            &final_state,
            Some(&repo_cfg),
            Vec::new(),
            truncate_seconds(clock.now()),
        );
        let outcome = match &report {
            CommandReport::Reconcile(outcome) => StepSummaryOutcome::Reconcile {
                outcome,
                dry_run: args.dry_run,
            },
            CommandReport::ReconcileBatch(batch) => StepSummaryOutcome::ReconcileBatch {
                report: batch,
                dry_run: args.dry_run,
            },
            _ => unreachable!("execute_reconcile only produces Reconcile or ReconcileBatch"),
        };
        write_step_summary_if_ci(env.as_ref(), &summary_report, outcome);
    }

    Ok(CommandExecution {
        command: "reconcile",
        report,
        warnings,
    })
}

async fn execute_remote_reset(
    paths: &ResolvedPathFlags,
    repo: &RepoSlug,
    args: &ResetArgs,
    cwd: &Path,
    env: &dyn EnvLookup,
    clock: Arc<dyn Clock>,
    #[cfg(any(test, feature = "test-support"))] overrides: Option<&TestEndpointOverrides>,
) -> Result<CommandExecution, CliError> {
    let warnings = remote_local_flag_warnings(paths, "reset");
    let worktree_root = resolve_worktree_root(cwd, env).await;
    let repo_cfg = load_optional_repo_config(paths.config.as_deref(), &worktree_root)?;
    validate_remote_trust_if_configured(repo_cfg.as_ref(), paths.user_config.as_deref(), env)?;
    let variable_name = repo_cfg.as_ref().map_or(DEFAULT_STATE_VARIABLE_NAME, |c| {
        c.state.variable_name.as_str()
    });
    let gh_cfg = build_remote_github_config(
        repo_cfg.as_ref(),
        Arc::clone(&clock),
        #[cfg(any(test, feature = "test-support"))]
        overrides,
    )?;

    let write_token = read_github_token(env, GITHUB_WRITE_TOKEN_ENV)?;
    let github_write =
        Arc::new(GitHubWriteHttpClient::new(&gh_cfg, &write_token).map_err(EngineError::from)?);
    let store = GithubActionsVarStore::with_clock(
        github_write,
        repo.clone(),
        variable_name,
        Arc::clone(&clock),
    )?;
    let state = store.load().await.map_err(EngineError::from)?;

    let configured_providers: BTreeMap<ProviderName, QuotaLimits> = repo_cfg
        .as_ref()
        .map(RepoConfig::quota_limits_map)
        .unwrap_or_default();
    let routing = repo_cfg
        .as_ref()
        .map_or_else(RoutingPolicy::default, |c| c.routing.to_routing_policy());
    let compaction = repo_cfg
        .as_ref()
        .map_or_else(CompactionConfig::default, |c| {
            c.state.to_compaction_config()
        });
    let tctx = TransitionContext {
        configured_providers: &configured_providers,
        routing: &routing,
        compaction: &compaction,
        now: clock.now(),
        dry_run: false,
    };
    let update = reset_providers(
        &state,
        &PrResetOptions {
            provider: args.provider.clone(),
            clear_pending: args.clear_pending,
        },
        &tctx,
    )
    .map_err(EngineError::from)?;

    if let Some(ref next) = update.next_state {
        store.save(next).await.map_err(EngineError::from)?;
    }

    let report = RemoteResetReport {
        backend: GITHUB_VAR_BACKEND_NAME,
        repo: repo.clone(),
        variable_name: variable_name.to_owned(),
        provider: args.provider.clone(),
        clear_pending: args.clear_pending,
        changed: update.outcome.changed(),
        cleared_breakers: update.outcome.cleared_breakers,
        cleared_pending: update.outcome.cleared_pending,
    };
    if args.step_summary && is_github_actions(env) {
        let final_state = update.next_state.as_ref().unwrap_or(&state);
        let summary_report = build_remote_status_report(
            repo,
            variable_name,
            &compaction,
            store.exists(),
            store.last_state_bytes(),
            final_state,
            repo_cfg.as_ref(),
            Vec::new(),
            truncate_seconds(clock.now()),
        );
        write_step_summary_if_ci(env, &summary_report, StepSummaryOutcome::Reset(&report));
    }
    Ok(CommandExecution {
        command: "reset",
        report: CommandReport::RemoteReset(Box::new(report)),
        warnings,
    })
}

fn remote_local_flag_warnings(paths: &ResolvedPathFlags, command: &'static str) -> Vec<String> {
    let mut warnings = Vec::new();
    if paths.state_file.is_some() {
        warnings.push(format!(
            "`--state-file` does not apply to remote `{command}`; remote state is stored in a GitHub Actions variable"
        ));
    }
    warnings
}

fn validate_remote_trust_if_configured(
    repo_cfg: Option<&RepoConfig>,
    explicit_user_config: Option<&Path>,
    env: &dyn EnvLookup,
) -> Result<(), CliError> {
    let needs_approval = repo_cfg.is_some_and(RepoConfig::requires_remote_trust_approval);
    if !needs_approval && explicit_user_config.is_none() {
        return Ok(());
    }
    let user_cfg = load_optional_user_config(explicit_user_config, env)?;
    if let Some(cfg) = repo_cfg {
        cfg.validate_remote_trust(user_cfg.as_ref())?;
    }
    Ok(())
}

fn load_required_repo_config(
    explicit: Option<&Path>,
    worktree_root: &Path,
) -> Result<RepoConfig, ConfigError> {
    match explicit {
        Some(path) => {
            debug!(path = %path.display(), "loading explicit repository config");
            RepoConfig::load(path)
        }
        None => {
            let default_path = worktree_root.join(REPO_CONFIG_FILENAME);
            debug!(path = %default_path.display(), "loading repository config");
            RepoConfig::load(&default_path)
        }
    }
}

fn load_optional_repo_config(
    explicit: Option<&Path>,
    worktree_root: &Path,
) -> Result<Option<RepoConfig>, ConfigError> {
    match explicit {
        Some(path) => {
            debug!(path = %path.display(), "loading explicit repository config");
            RepoConfig::load(path).map(Some)
        }
        None => {
            let default_path = worktree_root.join(REPO_CONFIG_FILENAME);
            match RepoConfig::load(&default_path) {
                Ok(cfg) => {
                    debug!(path = %default_path.display(), "loaded repository config");
                    Ok(Some(cfg))
                }
                Err(ConfigError::NotFound { .. }) => {
                    debug!(path = %default_path.display(), "no repository config found; using defaults");
                    Ok(None)
                }
                Err(err) => Err(err),
            }
        }
    }
}

pub(crate) fn build_remote_github_config(
    repo_cfg: Option<&RepoConfig>,
    clock: Arc<dyn Clock>,
    #[cfg(any(test, feature = "test-support"))] overrides: Option<&TestEndpointOverrides>,
) -> Result<ValidatedGitHubClientConfig, ValidationError> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ov) = overrides
        && ov.github_api_base_url.is_some()
    {
        return match repo_cfg {
            Some(cfg) => cfg.build_github_client_config_with_loopback_for_tests(
                ov.github_api_base_url.as_deref(),
                clock,
            ),
            None => GitHubClientConfig::with_insecure_loopback_url_for_tests(
                ov.github_api_base_url.as_deref().unwrap_or_default(),
            )
            .clock(clock)
            .validate(),
        };
    }

    match repo_cfg {
        Some(cfg) => cfg.build_github_client_config(clock),
        None => GitHubClientConfig::default().clock(clock).validate(),
    }
}

fn build_remote_engine_config(
    repo_cfg: &RepoConfig,
    clock: Arc<dyn Clock>,
    #[cfg(any(test, feature = "test-support"))] overrides: Option<&TestEndpointOverrides>,
) -> Result<crate::pr::PrEngineConfig, ValidationError> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ov) = overrides
        && ov.greptile_api_base_url.is_some()
    {
        return repo_cfg.build_pr_engine_config_with_loopback_for_tests(
            ov.greptile_api_base_url.as_deref(),
            clock,
        );
    }

    repo_cfg.build_pr_engine_config(clock)
}

fn build_remote_runtime_and_store(
    repo: &RepoSlug,
    variable_name: &str,
    gh_cfg: &ValidatedGitHubClientConfig,
    env: Arc<dyn EnvLookup>,
    clock: Arc<dyn Clock>,
) -> Result<(GithubActionsVarStore, PrRuntime), CliError> {
    let read_token = read_github_token(env.as_ref(), GITHUB_READ_TOKEN_ENV)?;
    let write_token = read_github_token(env.as_ref(), GITHUB_WRITE_TOKEN_ENV)?;
    let github_read =
        Arc::new(GitHubReadHttpClient::new(gh_cfg, &read_token).map_err(EngineError::from)?);
    let github_write =
        Arc::new(GitHubWriteHttpClient::new(gh_cfg, &write_token).map_err(EngineError::from)?);
    let http = build_default_http_client().map_err(EngineError::from)?;
    let store = GithubActionsVarStore::with_clock(
        Arc::clone(&github_write) as Arc<dyn crate::github::GitHubWriteClient>,
        repo.clone(),
        variable_name,
        clock,
    )?;
    let rt = PrRuntime {
        github_read,
        github_write,
        http,
        env,
    };
    Ok((store, rt))
}

pub(crate) fn read_github_token(
    env: &dyn EnvLookup,
    var_name: &'static str,
) -> Result<String, CliError> {
    let Some(value) = env.get(var_name) else {
        return Err(CliError::MissingAuthToken { env_var: var_name });
    };
    if value.trim().is_empty() {
        return Err(CliError::MissingAuthToken { env_var: var_name });
    }
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b >= 0x7F) {
        return Err(CliError::Engine(EngineError::GitHub(
            GitHubError::Unauthorized,
        )));
    }
    Ok(value)
}

#[allow(clippy::too_many_arguments)]
fn build_remote_status_report(
    repo: &RepoSlug,
    variable_name: &str,
    compaction: &CompactionConfig,
    state_exists: bool,
    loaded_state_bytes: usize,
    state: &PrState,
    repo_cfg: Option<&RepoConfig>,
    findings: Vec<crate::config::detect::AutoReviewFinding>,
    now: DateTime<Utc>,
) -> RemoteStatusReport {
    let routing_policy =
        repo_cfg.map_or_else(RoutingPolicy::default, |c| c.routing.to_routing_policy());
    let mut configured: BTreeMap<ProviderName, &RepoProviderConfig> = BTreeMap::new();
    let mut provider_timeouts: BTreeMap<ProviderName, Option<u64>> = BTreeMap::new();
    let mut all_providers: BTreeSet<ProviderName> = state.providers.keys().cloned().collect();
    let mut ordered_providers: Vec<ProviderName> = Vec::new();

    if let Some(cfg) = repo_cfg {
        for p in &cfg.providers {
            let name = p.name().clone();
            if all_providers.insert(name.clone()) || !configured.contains_key(&name) {
                ordered_providers.push(name.clone());
            }
            provider_timeouts.insert(name.clone(), p.timeout_seconds());
            configured.insert(name, p);
        }
    }
    for name in all_providers {
        if !configured.contains_key(&name) {
            ordered_providers.push(name);
        }
    }

    let mut providers = Vec::with_capacity(ordered_providers.len());
    for name in ordered_providers {
        let cfg_entry = configured.remove(&name);
        let state_entry = state.providers.get(&name);
        let limits = cfg_entry.map(RepoProviderConfig::quota_limits);
        let reset_day = limits.map_or_else(ResetDay::default, |l| l.reset_day);
        let enabled = cfg_entry.map(RepoProviderConfig::enabled);

        let (
            hourly_count,
            rolling_7d_count,
            monthly_count,
            monthly_window_start,
            raw_monthly_window_start,
            raw_monthly_count,
            consecutive_timeouts,
            cooldown_until,
            cooldown_kind,
            cooldown_reason,
            exhausted_until,
            exhausted_reason,
            author_cooldowns,
            last_dispatched_at,
            last_succeeded_at,
        ) = match state_entry {
            Some(p) => {
                let h = count_in_rolling_window(&p.dispatch_timestamps, now, ONE_HOUR);
                let d7 = count_in_rolling_window(&p.dispatch_timestamps, now, SEVEN_DAYS);
                let (m_count, m_start) = effective_monthly_display(
                    p.monthly_window_start,
                    p.monthly_count,
                    now,
                    reset_day,
                );
                let (cd_until, cd_kind, cd_reason) = p
                    .cooldown_until
                    .filter(|&u| truncate_seconds(u) > now)
                    .map_or((None, None, None), |u| {
                        (
                            Some(truncate_seconds(u)),
                            p.cooldown_kind,
                            p.cooldown_reason.clone(),
                        )
                    });
                let (ex_until, ex_reason) = p
                    .exhausted_until
                    .filter(|&u| truncate_seconds(u) > now)
                    .map_or((None, None), |u| {
                        (Some(truncate_seconds(u)), p.exhausted_reason.clone())
                    });
                let active_authors: BTreeMap<String, AuthorCooldown> = p
                    .author_cooldowns
                    .iter()
                    .filter(|(_, ac)| truncate_seconds(ac.cooldown_until) > now)
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                (
                    h,
                    d7,
                    m_count,
                    m_start,
                    p.monthly_window_start,
                    p.monthly_count,
                    p.consecutive_timeouts,
                    cd_until,
                    cd_kind,
                    cd_reason,
                    ex_until,
                    ex_reason,
                    active_authors,
                    p.last_dispatched_at,
                    p.last_succeeded_at,
                )
            }
            None => (
                0,
                0,
                0,
                None,
                None,
                0,
                0,
                None,
                None,
                None,
                None,
                None,
                BTreeMap::new(),
                None,
                None,
            ),
        };

        let author_cooldown_expires_in_seconds = author_cooldowns
            .values()
            .filter_map(|ac| seconds_until(ac.cooldown_until, now))
            .max();

        // Provider-wide `next_slot_at` intentionally excludes `author_cooldowns`
        // (ADR-009) and is `ReadyNow` (`None`) for explicitly disabled providers
        // (rendered as `-` in human output).
        let next_slot_status = if enabled == Some(false) {
            NextSlotStatus::ReadyNow
        } else {
            let timestamps = state_entry.map_or(&[][..], |p| p.dispatch_timestamps.as_slice());
            compute_next_slot(&NextSlotInput {
                now,
                cooldown_until,
                exhausted_until,
                dispatch_timestamps: timestamps,
                monthly_window_start: raw_monthly_window_start,
                monthly_count: raw_monthly_count,
                limits,
            })
        };
        let next_slot_at = next_slot_status.ready_at();
        let next_slot_in_seconds = next_slot_at.and_then(|at| seconds_until(at, now));
        let next_slot_blocked_indefinitely = next_slot_status.is_blocked_indefinitely();
        let last_dispatched_age_seconds = last_dispatched_at.map(|ts| age_seconds(ts, now));
        let last_succeeded_age_seconds = last_succeeded_at.map(|ts| age_seconds(ts, now));

        providers.push(RemoteProviderStatusEntry {
            provider: name,
            kind: cfg_entry.map(RepoProviderConfig::kind),
            enabled,
            configured: cfg_entry.is_some(),
            hourly_count,
            hourly_cap: limits.and_then(|l| l.hourly_cap).map(NonZeroU32::get),
            rolling_7d_count,
            rolling_7d_cap: limits.and_then(|l| l.rolling_7d_cap).map(NonZeroU32::get),
            monthly_count,
            monthly_cap: limits.and_then(|l| l.monthly_cap).map(NonZeroU32::get),
            monthly_window_start,
            reset_day: limits.and_then(|l| l.monthly_cap.map(|_| l.reset_day)),
            consecutive_timeouts,
            timeout_breaker_threshold: routing_policy.timeout_breaker_threshold,
            cooldown_until,
            cooldown_kind,
            cooldown_reason,
            exhausted_until,
            exhausted_reason,
            author_cooldowns,
            author_cooldown_expires_in_seconds,
            next_slot_at,
            next_slot_in_seconds,
            next_slot_blocked_indefinitely,
            last_dispatched_at,
            last_succeeded_at,
            last_dispatched_age_seconds,
            last_succeeded_age_seconds,
        });
    }

    // Use the exact loaded Actions variable payload length so `status --repo`,
    // `dispatch`, `reconcile`, and `doctor` agree even if remote JSON contains
    // non-compact whitespace.
    let state_bytes = if state_exists { loaded_state_bytes } else { 0 };
    let max_bytes = compaction.max_bytes;
    let reserve_headroom_bytes = compaction.reserve_headroom_bytes;
    let submitting_limit_bytes = compaction.effective_limit(CompactionMode::ReserveSubmitting);
    let submitting_usage_bps = if state_exists {
        usage_basis_points(state_bytes, submitting_limit_bytes)
    } else {
        0
    };
    let max_usage_bps = if state_exists {
        usage_basis_points(state_bytes, max_bytes)
    } else {
        0
    };
    let budget_warning_level =
        classify_budget_warning(state_exists, state_bytes, max_bytes, reserve_headroom_bytes);
    let (compaction_tier, projected_compacted_bytes) = if state_exists {
        // When `.secondchair.toml` is absent, treat existing `state.providers`
        // keys as configured so dry-run compaction does not falsely classify
        // idle providers as orphans (`RoutinePrune`).
        let configured_limits: BTreeMap<ProviderName, QuotaLimits> = match repo_cfg {
            Some(cfg) => cfg.quota_limits_map(),
            None => state
                .providers
                .keys()
                .cloned()
                .map(|name| (name, QuotaLimits::default()))
                .collect(),
        };
        let dry = dry_run_compaction_tier(state, &configured_limits, compaction, now);
        (dry.tier, dry.compacted_bytes)
    } else {
        (CompactionTier::None, None)
    };

    let pending_dispatches = state
        .pending_dispatches
        .values()
        .map(|receipt| {
            let provider_timeout = provider_timeouts
                .get(&receipt.provider)
                .copied()
                .flatten()
                .unwrap_or(routing_policy.timeout_seconds);
            let age = age_seconds(receipt.dispatched_at, now);
            let in_progress_age = receipt
                .first_in_progress_at
                .map(|fip| age_seconds(fip, now));
            let (timeout_seconds, overdue) = match (receipt.status, in_progress_age) {
                (AttemptStatus::Pending, Some(ip_age)) => (
                    routing_policy.hard_timeout_seconds,
                    ip_age >= routing_policy.hard_timeout_seconds,
                ),
                _ => (provider_timeout, age >= provider_timeout),
            };
            RemotePendingDispatchEntry {
                receipt: receipt.clone(),
                age_seconds: age,
                in_progress_age_seconds: in_progress_age,
                timeout_seconds,
                overdue,
            }
        })
        .collect();

    RemoteStatusReport {
        backend: GITHUB_VAR_BACKEND_NAME,
        repo: repo.clone(),
        variable_name: variable_name.to_owned(),
        state_exists,
        schema_version: if state_exists {
            state.schema_version
        } else {
            PR_STATE_SCHEMA_VERSION
        },
        repository_id: state_exists.then_some(state.repository_id),
        revision: if state_exists { state.revision } else { 0 },
        updated_at: state_exists.then_some(truncate_seconds(state.updated_at)),
        state_bytes,
        max_bytes,
        reserve_headroom_bytes,
        submitting_limit_bytes,
        submitting_usage_bps,
        max_usage_bps,
        budget_warning_level,
        compaction_tier,
        projected_compacted_bytes,
        providers,
        pending_dispatches,
        findings,
    }
}

/// Validates an explicitly supplied `--config` on local `status`/`reset` so
/// missing, symlinked, or malformed files (or a user config passed by mistake)
/// fail closed with exit `2`, while warning that repository config does not
/// select local state.
fn validate_explicit_repo_config(
    explicit: Option<&Path>,
    command: &'static str,
) -> Result<Vec<String>, ConfigError> {
    let Some(path) = explicit else {
        return Ok(Vec::new());
    };
    let _ = RepoConfig::load(path)?;
    Ok(vec![format!(
        "`--config` does not select local state for `{command}`; use `--user-config` or `--state-file` instead"
    )])
}

pub(crate) fn load_optional_user_config(
    explicit: Option<&Path>,
    env: &dyn EnvLookup,
) -> Result<Option<UserConfig>, ConfigError> {
    match explicit {
        Some(path) => UserConfig::load(path).map(Some),
        None => {
            let Some(path) = default_user_config_path(env) else {
                return Ok(None);
            };
            match UserConfig::load(&path) {
                Ok(cfg) => Ok(Some(cfg)),
                Err(ConfigError::NotFound { .. }) => Ok(None),
                Err(err) => Err(err),
            }
        }
    }
}

pub(crate) fn resolve_state_file_path(
    cli_override: Option<&Path>,
    user_cfg_override: Option<&Path>,
    env: &dyn EnvLookup,
) -> Result<PathBuf, ValidationError> {
    if let Some(path) = cli_override {
        return validate_state_file_flag(path);
    }
    if let Some(path) = user_cfg_override {
        if !path.is_absolute() || !is_valid_state_file_name(path) {
            return Err(ValidationError::InvalidStateFilePath);
        }
        return Ok(path.to_path_buf());
    }
    default_local_state_path(env).ok_or(ValidationError::UnresolvableStateFilePath)
}

fn resolve_against_cwd(cwd: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

fn validate_non_empty_path(path: &Path, flag: &'static str) -> Result<(), ValidationError> {
    if path.as_os_str().is_empty() {
        Err(ValidationError::EmptyPathFlag { flag })
    } else {
        Ok(())
    }
}

fn validate_state_file_flag(path: &Path) -> Result<PathBuf, ValidationError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let starts_with_tilde =
        bytes == b"~" || bytes.starts_with(b"~/") || (cfg!(windows) && bytes.starts_with(b"~\\"));
    if starts_with_tilde || !is_valid_state_file_name(path) {
        Err(ValidationError::InvalidStateFileFlag)
    } else {
        Ok(path.to_path_buf())
    }
}

fn is_valid_base_ref(value: &str) -> bool {
    !value.trim().is_empty()
        && !value.starts_with('-')
        && !value.bytes().any(|b| matches!(b, b'\0' | b'\n' | b'\r'))
}

async fn resolve_worktree_root(cwd: &Path, env: &dyn EnvLookup) -> PathBuf {
    if let Some(top) = run_git_query(
        cwd,
        env,
        &["rev-parse", "--show-toplevel"],
        GIT_QUERY_TIMEOUT,
    )
    .await
        && !top.is_empty()
        && !top.bytes().any(|b| matches!(b, b'\0' | b'\n' | b'\r'))
    {
        let candidate = PathBuf::from(top);
        if candidate.is_dir() {
            return candidate;
        }
    }
    cwd.to_path_buf()
}

/// Resolves the default `--base` reference in `worktree_root` via
/// `origin/HEAD` → `main` → `master`, failing with
/// [`ValidationError::UnresolvableBaseRef`] (exit `2`) if none resolve to a
/// commit.
pub async fn resolve_default_base_ref(
    worktree_root: &Path,
    env: &dyn EnvLookup,
) -> Result<String, ValidationError> {
    if git_ref_is_commit(worktree_root, env, "refs/remotes/origin/HEAD").await {
        if let Some(symref) = run_git_query(
            worktree_root,
            env,
            &[
                "symbolic-ref",
                "--quiet",
                "--short",
                "refs/remotes/origin/HEAD",
            ],
            GIT_QUERY_TIMEOUT,
        )
        .await
            && is_valid_base_ref(&symref)
        {
            return Ok(symref);
        }
        return Ok("origin/HEAD".to_owned());
    }

    if git_ref_is_commit(worktree_root, env, "refs/heads/main").await {
        return Ok("main".to_owned());
    }

    if git_ref_is_commit(worktree_root, env, "refs/heads/master").await {
        return Ok("master".to_owned());
    }

    Err(ValidationError::UnresolvableBaseRef)
}

async fn resolve_head_sha(worktree_root: &Path, env: &dyn EnvLookup) -> Option<CommitSha> {
    let raw = run_git_query(
        worktree_root,
        env,
        &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
        GIT_QUERY_TIMEOUT,
    )
    .await?;
    CommitSha::try_from(raw.to_ascii_lowercase()).ok()
}

async fn git_ref_is_commit(worktree_root: &Path, env: &dyn EnvLookup, git_ref: &str) -> bool {
    if !is_valid_base_ref(git_ref) {
        return false;
    }
    let spec = format!("{git_ref}^{{commit}}");
    run_git_query(
        worktree_root,
        env,
        &["rev-parse", "--verify", "--quiet", &spec],
        GIT_QUERY_TIMEOUT,
    )
    .await
    .is_some_and(|out| !out.is_empty())
}

#[derive(Default)]
struct ConfiguredBucketMeta {
    profiles: Vec<ProviderName>,
    hourly_cap: Option<NonZeroU32>,
    rolling_7d_cap: Option<NonZeroU32>,
    monthly_cap: Option<NonZeroU32>,
    reset_day: Option<ResetDay>,
    min_credits_per_dispatch: Option<NonZeroU32>,
}

fn build_status_report(
    state_path: &Path,
    state_exists: bool,
    state: &LocalState,
    user_cfg: Option<&UserConfig>,
    now: DateTime<Utc>,
) -> StatusReport {
    let mut configured: BTreeMap<BucketId, ConfiguredBucketMeta> = BTreeMap::new();
    let mut all_buckets: BTreeSet<BucketId> = state.buckets.keys().cloned().collect();

    if let Some(cfg) = user_cfg {
        for (profile_id, profile) in &cfg.profiles {
            let bucket_id = profile.bucket().clone();
            all_buckets.insert(bucket_id.clone());
            let meta = configured.entry(bucket_id).or_default();
            meta.profiles.push(profile_id.clone());
            meta.hourly_cap = profile.hourly_cap();
            meta.rolling_7d_cap = profile.rolling_7d_cap();
            meta.monthly_cap = profile.monthly_cap();
            meta.reset_day = Some(profile.reset_day());
            let credits = profile.credits_per_dispatch();
            meta.min_credits_per_dispatch = Some(match meta.min_credits_per_dispatch {
                Some(existing) => existing.min(credits),
                None => credits,
            });
        }
    }

    let mut active_by_bucket: BTreeMap<BucketId, usize> = BTreeMap::new();
    for res in state.active_reservations.values() {
        all_buckets.insert(res.bucket.clone());
        *active_by_bucket.entry(res.bucket.clone()).or_insert(0) += 1;
    }

    let mut buckets = Vec::with_capacity(all_buckets.len());
    for bucket_id in all_buckets {
        let meta = configured.remove(&bucket_id);
        let entry = state.buckets.get(&bucket_id);
        let reset_day = meta.as_ref().and_then(|m| m.reset_day).unwrap_or_default();

        let (
            hourly_count,
            rolling_7d_count,
            retained_runs_1h,
            retained_runs_24h,
            retained_runs_7d,
            monthly_count,
            monthly_window_start,
            raw_monthly_window_start,
            raw_monthly_count,
            cooldown_until,
            cooldown_kind,
            cooldown_reason,
            last_dispatched_at,
            last_succeeded_at,
        ) = match entry {
            Some(b) => {
                let h = count_in_rolling_window(&b.dispatch_timestamps, now, ONE_HOUR);
                let d7 = count_in_rolling_window(&b.dispatch_timestamps, now, SEVEN_DAYS);
                let r1h = count_retained_in_window(&b.dispatch_timestamps, now, ONE_HOUR);
                let r24h = count_retained_in_window(&b.dispatch_timestamps, now, TWENTY_FOUR_HOURS);
                let r7d = count_retained_in_window(&b.dispatch_timestamps, now, SEVEN_DAYS);
                let (m_count, m_start) = effective_monthly_display(
                    b.monthly_window_start,
                    b.monthly_count,
                    now,
                    reset_day,
                );
                let (cd_until, cd_kind, cd_reason) = b
                    .cooldown_until
                    .filter(|&u| truncate_seconds(u) > now)
                    .map_or((None, None, None), |u| {
                        (
                            Some(truncate_seconds(u)),
                            b.cooldown_kind,
                            b.cooldown_reason,
                        )
                    });
                (
                    h,
                    d7,
                    r1h,
                    r24h,
                    r7d,
                    m_count,
                    m_start,
                    b.monthly_window_start,
                    b.monthly_count,
                    cd_until,
                    cd_kind,
                    cd_reason,
                    b.last_dispatched_at,
                    b.last_succeeded_at,
                )
            }
            None => (
                0, 0, 0, 0, 0, 0, None, None, 0, None, None, None, None, None,
            ),
        };

        let active_reservations = active_by_bucket.get(&bucket_id).copied().unwrap_or(0);
        let is_configured = meta.is_some();
        let limits = meta.as_ref().map(|m| QuotaLimits {
            hourly_cap: m.hourly_cap,
            rolling_7d_cap: m.rolling_7d_cap,
            monthly_cap: m.monthly_cap,
            reset_day: m.reset_day.unwrap_or_default(),
            credits_per_dispatch: m.min_credits_per_dispatch.unwrap_or(NonZeroU32::MIN),
        });
        let timestamps = entry.map_or(&[][..], |b| b.dispatch_timestamps.as_slice());
        let next_slot_status = compute_next_slot(&NextSlotInput {
            now,
            cooldown_until,
            exhausted_until: None,
            dispatch_timestamps: timestamps,
            monthly_window_start: raw_monthly_window_start,
            monthly_count: raw_monthly_count,
            limits,
        });
        let next_slot_at = next_slot_status.ready_at();
        let next_slot_in_seconds = next_slot_at.and_then(|at| seconds_until(at, now));
        let next_slot_blocked_indefinitely = next_slot_status.is_blocked_indefinitely();
        let last_dispatched_age_seconds = last_dispatched_at.map(|ts| age_seconds(ts, now));
        let last_succeeded_age_seconds = last_succeeded_at.map(|ts| age_seconds(ts, now));

        let (profiles, hourly_cap, rolling_7d_cap, monthly_cap, reported_reset_day) = match meta {
            Some(m) => (
                m.profiles,
                m.hourly_cap.map(NonZeroU32::get),
                m.rolling_7d_cap.map(NonZeroU32::get),
                m.monthly_cap.map(NonZeroU32::get),
                m.monthly_cap.and(m.reset_day),
            ),
            None => (Vec::new(), None, None, None, None),
        };

        buckets.push(BucketStatusEntry {
            bucket: bucket_id,
            profiles,
            configured: is_configured,
            hourly_count,
            hourly_cap,
            rolling_7d_count,
            rolling_7d_cap,
            monthly_count,
            monthly_cap,
            monthly_window_start,
            reset_day: reported_reset_day,
            active_reservations,
            cooldown_until,
            cooldown_kind,
            cooldown_reason,
            last_dispatched_at,
            last_succeeded_at,
            retained_runs_1h,
            retained_runs_24h,
            retained_runs_7d,
            next_slot_at,
            next_slot_in_seconds,
            next_slot_blocked_indefinitely,
            last_dispatched_age_seconds,
            last_succeeded_age_seconds,
        });
    }

    let default_order = user_cfg
        .map(|cfg| cfg.default_order.clone())
        .unwrap_or_default();

    StatusReport {
        backend: FILE_BACKEND_NAME,
        state_file: state_path.display().to_string(),
        state_exists,
        schema_version: if state_exists {
            state.schema_version
        } else {
            LOCAL_STATE_SCHEMA_VERSION
        },
        updated_at: state_exists.then_some(truncate_seconds(state.updated_at)),
        default_order,
        buckets,
        active_reservations: state.active_reservations.values().cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;
    use crate::env::test_support::MapEnv;

    #[test]
    fn clap_command_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn global_flags_work_before_and_after_subcommand() {
        let before = Cli::try_parse_from([
            "secondchair",
            "--json",
            "-vv",
            "--state-backend",
            "github_actions_var",
            "--config",
            "repo.toml",
            "--user-config",
            "user.toml",
            "--state-file",
            "/tmp/state.json",
            "run",
            "--base",
            "develop",
            "--dry-run",
        ])
        .unwrap();
        assert!(before.json);
        assert_eq!(before.verbose, 2);
        assert!(!before.quiet);
        assert_eq!(before.state_backend, StateBackendArg::GithubActionsVar);
        assert_eq!(before.config.as_deref(), Some(Path::new("repo.toml")));
        assert_eq!(before.user_config.as_deref(), Some(Path::new("user.toml")));
        assert_eq!(
            before.state_file.as_deref(),
            Some(Path::new("/tmp/state.json"))
        );

        let after = Cli::try_parse_from([
            "secondchair",
            "run",
            "--dry-run",
            "--json",
            "-q",
            "--state-backend",
            "file",
        ])
        .unwrap();
        assert!(after.json);
        assert!(after.quiet);
        assert_eq!(after.verbose, 0);
        assert_eq!(after.state_backend, StateBackendArg::File);

        assert!(Cli::try_parse_from_checked(["secondchair", "-v", "run", "-q"]).is_err());
        assert!(Cli::try_parse_from_checked(["secondchair", "-q", "run", "-v"]).is_err());
        assert!(Cli::try_parse_from_checked(["secondchair", "-v", "-q", "run"]).is_err());
        assert!(Cli::try_parse_from_checked(["secondchair", "run", "-v", "-q"]).is_err());
        assert!(Cli::try_parse_from_checked(["secondchair"]).is_err());
        assert!(Cli::try_parse_from_checked(["secondchair", "dispatch"]).is_err());
        assert!(Cli::try_parse_from_checked(["secondchair", "status", "--repo", "a/b"]).is_ok());
        assert!(
            Cli::try_parse_from_checked([
                "secondchair",
                "status",
                "--repo",
                "a/b",
                "--step-summary"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from_checked(["secondchair", "status", "--step-summary"]).is_err());
        assert!(Cli::try_parse_from_checked(["secondchair", "reset", "--step-summary"]).is_err());
        assert!(
            Cli::try_parse_from_checked([
                "secondchair",
                "reset",
                "--bucket",
                "foo",
                "--step-summary"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from_checked([
                "secondchair",
                "reset",
                "--clear-reservations",
                "--step-summary"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from_checked([
                "secondchair",
                "reset",
                "--repo",
                "a/b",
                "--step-summary"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from_checked([
                "secondchair",
                "dispatch",
                "--repo",
                "a/b",
                "--pr",
                "1",
                "--step-summary"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from_checked([
                "secondchair",
                "reconcile",
                "--repo",
                "a/b",
                "--all-pending",
                "--step-summary"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from_checked(["secondchair", "init", "--force"]).is_ok());
        assert!(Cli::try_parse_from_checked(["secondchair", "reset", "--bucket", "none"]).is_err());

        let run_flags = Cli::try_parse_from_checked([
            "secondchair",
            "--config",
            "repo.toml",
            "run",
            "--fresh",
            "--instructions",
            ".coderabbit/instructions/a.md",
            "--instructions",
            ".coderabbit/instructions/b.md",
        ])
        .unwrap();
        assert_eq!(run_flags.config.as_deref(), Some(Path::new("repo.toml")));
        match run_flags.command {
            Commands::Run(run) => {
                assert!(run.fresh);
                assert_eq!(
                    run.instructions,
                    vec![
                        ".coderabbit/instructions/a.md",
                        ".coderabbit/instructions/b.md"
                    ]
                );
            }
            other => panic!("expected run command, got {other:?}"),
        }
        // `run` must not alias `-c` (collides with global `--config`).
        assert!(Cli::try_parse_from_checked(["secondchair", "run", "-c", "a.md"]).is_err());
        // Space-separated hyphen value is rejected by clap; `=` bypass reaches validation.
        assert!(
            Cli::try_parse_from_checked(["secondchair", "run", "--instructions", "-flag"]).is_err()
        );
        let eq_hyphen =
            Cli::try_parse_from_checked(["secondchair", "run", "--instructions=-flag"]).unwrap();
        match eq_hyphen.command {
            Commands::Run(run) => assert_eq!(run.instructions, vec!["-flag"]),
            other => panic!("expected run command, got {other:?}"),
        }

        let filter_flags = Cli::try_parse_from_checked([
            "secondchair",
            "run",
            "--explain",
            "--dry-run",
            "--profile",
            "first",
            "--profile",
            "second",
            "--exclude",
            "third",
        ])
        .unwrap();
        match filter_flags.command {
            Commands::Run(run) => {
                assert!(run.explain);
                assert!(run.dry_run);
                assert_eq!(
                    run.profile
                        .iter()
                        .map(ProviderName::as_str)
                        .collect::<Vec<_>>(),
                    vec!["first", "second"]
                );
                assert_eq!(
                    run.exclude
                        .iter()
                        .map(ProviderName::as_str)
                        .collect::<Vec<_>>(),
                    vec!["third"]
                );
            }
            other => panic!("expected run command, got {other:?}"),
        }
        let explain_only =
            Cli::try_parse_from_checked(["secondchair", "run", "--explain"]).unwrap();
        match explain_only.command {
            Commands::Run(run) => {
                assert!(run.explain);
                assert!(!run.dry_run);
            }
            other => panic!("expected run command, got {other:?}"),
        }
        assert!(Cli::try_parse_from_checked(["secondchair", "run", "--profile", "none"]).is_err());
        assert!(Cli::try_parse_from_checked(["secondchair", "run", "--exclude", "none"]).is_err());
    }

    #[test]
    fn infer_json_and_command_matches_clap_for_values_double_dash_and_subcommands() {
        let to_os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--json", "run", "--bogus"])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "run", "--explain", "--json"])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&[
                "secondchair",
                "run",
                "--explain",
                "status",
                "--json"
            ])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "status", "--json", "--bogus"])),
            (true, "status")
        );
        assert_eq!(
            infer_json_and_command(to_os(&[
                "secondchair",
                "dispatch",
                "--repo",
                "a/b",
                "--pr",
                "1",
                "--step-summary",
                "--json"
            ])),
            (true, "dispatch")
        );
        // Hyphen-prefixed tokens are never consumed as flag values by `clap`.
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "run", "--base", "--json"])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "run", "--instructions", "--json"])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&[
                "secondchair",
                "run",
                "--instructions",
                "a.md",
                "--json"
            ])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&[
                "secondchair",
                "run",
                "--instructions=-flag",
                "--json"
            ])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--instructions", "run", "status"])),
            (false, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&[
                "secondchair",
                "status",
                "--instructions",
                "run",
                "--json"
            ])),
            (true, "status")
        );
        assert_eq!(
            infer_json_and_command(to_os(&[
                "secondchair",
                "run",
                "--instructions",
                "--",
                "--json"
            ])),
            (false, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&[
                "secondchair",
                "run",
                "--profile",
                "foo",
                "--bogus",
                "--json"
            ])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "run", "--exclude", "run", "--json"])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "run", "--profile", "--json"])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "run", "--exclude", "--", "--json"])),
            (false, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--profile", "run", "status"])),
            (false, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--config", "--json", "status"])),
            (true, "status")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--base", "--json", "run"])),
            (true, "run")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--config", "run", "reset"])),
            (false, "reset")
        );
        // `--` always terminates scanning, even directly after a value-taking flag.
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--", "--json", "run"])),
            (false, "secondchair")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--config", "--", "--json"])),
            (false, "secondchair")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--config", "--", "run", "--json"])),
            (false, "secondchair")
        );
        // Recognized remote subcommands still report their own name on usage errors.
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "dispatch", "run", "--json"])),
            (true, "dispatch")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--json", "reconcile", "--bogus"])),
            (true, "reconcile")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "status", "--repo", "a/b", "--json"])),
            (true, "status")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "init", "--json", "--bogus"])),
            (true, "init")
        );
        assert_eq!(
            infer_json_and_command(to_os(&[
                "secondchair",
                "init",
                "--action-repo",
                "owner/repo",
                "--action-ref",
                "v0.2.3",
                "--upgrade-workflow",
                "--dry-run",
                "--json"
            ])),
            (true, "init")
        );
        assert_eq!(
            infer_json_and_command(to_os(&[
                "secondchair",
                "init",
                "--check-workflow",
                "--json",
                "--bogus"
            ])),
            (true, "init")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "init", "--action-repo", "--json"])),
            (true, "init")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "sync", "--json", "--bogus"])),
            (true, "sync")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "sync", "run", "--json"])),
            (true, "sync")
        );
        // Unrecognized first positional latches the subcommand slot.
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "unknown-cmd", "run", "--json"])),
            (true, "secondchair")
        );
        assert_eq!(
            infer_json_and_command(to_os(&["secondchair", "--json", "unknown-cmd", "status"])),
            (true, "secondchair")
        );
        // Non-UTF-8 first positional also latches the subcommand slot on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            assert_eq!(
                infer_json_and_command(vec![
                    OsString::from("secondchair"),
                    OsString::from_vec(vec![0xff]),
                    OsString::from("--json"),
                    OsString::from("run"),
                ]),
                (true, "secondchair")
            );
        }
    }

    #[test]
    fn fallback_profiles_for_report_collects_all_non_coderabbit_attempts_in_order() {
        use crate::local::{LocalAttemptOutcome, LocalAttemptRecord};

        let cr = ProviderName::try_from("cr").unwrap();
        let cr_backup = ProviderName::try_from("cr-backup").unwrap();
        let cmd = ProviderName::try_from("cmd").unwrap();
        let cmd_backup = ProviderName::try_from("cmd-backup").unwrap();
        let b_cr = BucketId::try_from("cr").unwrap();
        let b_cr_backup = BucketId::try_from("cr-backup").unwrap();
        let b_cmd = BucketId::try_from("cmd").unwrap();
        let b_cmd_backup = BucketId::try_from("cmd-backup").unwrap();

        let kinds = BTreeMap::from([
            (cr.clone(), ProviderKind::CodeRabbitCli),
            (cr_backup.clone(), ProviderKind::CodeRabbitCli),
            (cmd.clone(), ProviderKind::Command),
            (cmd_backup.clone(), ProviderKind::Command),
        ]);
        let failed_cmd_attempt = LocalAttemptRecord {
            profile: cmd.clone(),
            bucket: b_cmd.clone(),
            outcome: LocalAttemptOutcome::FailedTransient {
                reason: "boom".to_owned(),
                has_partial_stdout: false,
                partial_stdout: None,
                partial_stdout_truncated: false,
                stderr: None,
                stderr_truncated: false,
            },
            diff_filter: None,
            diff_warnings: Vec::new(),
        };
        let failed_cmd_backup_attempt = LocalAttemptRecord {
            profile: cmd_backup.clone(),
            bucket: b_cmd_backup.clone(),
            outcome: LocalAttemptOutcome::FailedTransient {
                reason: "boom2".to_owned(),
                has_partial_stdout: false,
                partial_stdout: None,
                partial_stdout_truncated: false,
                stderr: None,
                stderr_truncated: false,
            },
            diff_filter: None,
            diff_warnings: Vec::new(),
        };
        let ok_backup_attempt = LocalAttemptRecord {
            profile: cr_backup.clone(),
            bucket: b_cr_backup.clone(),
            outcome: LocalAttemptOutcome::Completed {
                exit_code: 0,
                duration_ms: 5,
                reused: false,
                review_skipped: false,
            },
            diff_filter: None,
            diff_warnings: Vec::new(),
        };
        let ok_cmd_backup_attempt = LocalAttemptRecord {
            profile: cmd_backup.clone(),
            bucket: b_cmd_backup.clone(),
            outcome: LocalAttemptOutcome::Completed {
                exit_code: 0,
                duration_ms: 10,
                reused: false,
                review_skipped: false,
            },
            diff_filter: None,
            diff_warnings: Vec::new(),
        };

        // Earlier non-CR attempt before a CR backup succeeds still surfaces.
        let completed_after_cmd = LocalRunReport::Completed {
            profile: cr_backup.clone(),
            bucket: b_cr_backup.clone(),
            exit_code: 0,
            duration_ms: 5,
            reused: false,
            review_skipped: false,
            stdout: String::new(),
            stderr: String::new(),
            skipped: vec![],
            attempts: vec![failed_cmd_attempt.clone(), ok_backup_attempt],
        };
        assert_eq!(
            fallback_profiles_for_report(&completed_after_cmd, &kinds),
            vec![&cmd]
        );

        // Multi-hop fallback across two non-CR profiles preserves both in order without duplicates.
        let completed_after_two_fallbacks = LocalRunReport::Completed {
            profile: cmd_backup.clone(),
            bucket: b_cmd_backup.clone(),
            exit_code: 0,
            duration_ms: 10,
            reused: false,
            review_skipped: false,
            stdout: String::new(),
            stderr: String::new(),
            skipped: vec![],
            attempts: vec![failed_cmd_attempt.clone(), ok_cmd_backup_attempt],
        };
        assert_eq!(
            fallback_profiles_for_report(&completed_after_two_fallbacks, &kinds),
            vec![&cmd, &cmd_backup]
        );

        let gate_failed_after_cmd = LocalRunReport::GateFailed {
            profile: cr_backup.clone(),
            bucket: b_cr_backup,
            exit_code: 2,
            duration_ms: 5,
            stdout: String::new(),
            stderr: String::new(),
            skipped: vec![],
            attempts: vec![failed_cmd_attempt.clone()],
        };
        assert_eq!(
            fallback_profiles_for_report(&gate_failed_after_cmd, &kinds),
            vec![&cmd]
        );

        // Synthetic report where winning non-CR profile isn't listed in `attempts` still appends it.
        let gate_failed_missing_attempt = LocalRunReport::GateFailed {
            profile: cmd_backup.clone(),
            bucket: b_cmd_backup,
            exit_code: 2,
            duration_ms: 5,
            stdout: String::new(),
            stderr: String::new(),
            skipped: vec![],
            attempts: vec![failed_cmd_attempt.clone()],
        };
        assert_eq!(
            fallback_profiles_for_report(&gate_failed_missing_attempt, &kinds),
            vec![&cmd, &cmd_backup]
        );

        let all_failed = LocalRunReport::AllFailed {
            skipped: vec![],
            attempts: vec![failed_cmd_attempt, failed_cmd_backup_attempt],
        };
        assert_eq!(
            fallback_profiles_for_report(&all_failed, &kinds),
            vec![&cmd, &cmd_backup]
        );

        let dry_run_cmd = LocalRunReport::DryRunSelected {
            profile: cmd.clone(),
            bucket: b_cmd,
            skipped: vec![],
        };
        assert_eq!(
            fallback_profiles_for_report(&dry_run_cmd, &kinds),
            vec![&cmd]
        );

        let dry_run_cr = LocalRunReport::DryRunSelected {
            profile: cr.clone(),
            bucket: b_cr.clone(),
            skipped: vec![],
        };
        assert!(fallback_profiles_for_report(&dry_run_cr, &kinds).is_empty());

        let cr_only = LocalRunReport::Completed {
            profile: cr.clone(),
            bucket: b_cr.clone(),
            exit_code: 0,
            duration_ms: 5,
            reused: false,
            review_skipped: false,
            stdout: String::new(),
            stderr: String::new(),
            skipped: vec![],
            attempts: vec![LocalAttemptRecord {
                profile: cr,
                bucket: b_cr,
                outcome: LocalAttemptOutcome::Completed {
                    exit_code: 0,
                    duration_ms: 5,
                    reused: false,
                    review_skipped: false,
                },
                diff_filter: None,
                diff_warnings: Vec::new(),
            }],
        };
        assert!(fallback_profiles_for_report(&cr_only, &kinds).is_empty());

        let agy = ProviderName::try_from("agy-claude").unwrap();
        let b_agy = BucketId::try_from("agy-3p").unwrap();
        let mut kinds_with_agy = kinds.clone();
        kinds_with_agy.insert(agy.clone(), ProviderKind::AgyCli);
        let dry_run_agy = LocalRunReport::DryRunSelected {
            profile: agy,
            bucket: b_agy,
            skipped: vec![],
        };
        assert!(
            collect_runtime_flag_warnings(&dry_run_agy, &kinds_with_agy, true, true, None, None)
                .is_empty()
        );

        let cubic = ProviderName::try_from("cubic-cli").unwrap();
        let b_cubic = BucketId::try_from("cubic-cli").unwrap();
        let mut kinds_with_cubic = kinds.clone();
        kinds_with_cubic.insert(cubic.clone(), ProviderKind::CubicCli);
        let dry_run_cubic = LocalRunReport::DryRunSelected {
            profile: cubic,
            bucket: b_cubic,
            skipped: vec![],
        };
        assert!(
            collect_runtime_flag_warnings(
                &dry_run_cubic,
                &kinds_with_cubic,
                true,
                true,
                None,
                None
            )
            .is_empty()
        );

        // Warning formatter: singular vs plural and flag combinations.
        assert_eq!(
            format_fallback_runtime_flags_warning(&[], true, false),
            None
        );
        assert_eq!(
            format_fallback_runtime_flags_warning(&[&cmd], false, false),
            None
        );
        assert_eq!(
            format_fallback_runtime_flags_warning(&[&cmd], true, false).as_deref(),
            Some("fell back to non-`coderabbit-cli` profile `cmd`; ignored `--fresh`")
        );
        assert_eq!(
            format_fallback_runtime_flags_warning(&[&cmd, &cmd_backup], true, false).as_deref(),
            Some(
                "fell back to non-`coderabbit-cli` profiles `cmd`, `cmd-backup`; ignored `--fresh`"
            )
        );
        assert_eq!(
            format_fallback_runtime_flags_warning(&[&cmd, &cmd_backup], true, true).as_deref(),
            Some(
                "fell back to non-`coderabbit-cli` profiles `cmd`, `cmd-backup`; ignored `--fresh` and `--instructions`"
            )
        );
    }

    #[test]
    fn backend_and_ci_matrix_is_enforced() {
        let local_env = MapEnv::default();
        let ci_env = MapEnv::from_pairs([("GITHUB_ACTIONS", "true")]);
        let run_cmd = Commands::Run(RunArgs {
            base: None,
            dry_run: false,
            explain: false,
            fresh: false,
            instructions: Vec::new(),
            profile: Vec::new(),
            exclude: Vec::new(),
            include_stderr: false,
            raw_stdout: false,
        });
        let status_cmd = Commands::Status(StatusArgs {
            repo: None,
            step_summary: false,
        });
        let repo: RepoSlug = "acme/secondchair".parse().unwrap();
        let remote_status_cmd = Commands::Status(StatusArgs {
            repo: Some(repo.clone()),
            step_summary: false,
        });
        let init_cmd = Commands::Init(InitArgs::default());
        let reset_cmd = Commands::Reset(ResetArgs {
            bucket: None,
            clear_reservations: false,
            repo: None,
            provider: None,
            clear_pending: false,
            step_summary: false,
        });
        let pr = PrNumber::try_from(42).unwrap();
        let remote_reset = Commands::Reset(ResetArgs {
            bucket: None,
            clear_reservations: false,
            repo: Some(repo.clone()),
            provider: None,
            clear_pending: false,
            step_summary: false,
        });
        let dispatch_write = Commands::Dispatch(DispatchArgs {
            repo: repo.clone(),
            pr,
            event_action: None,
            dry_run: false,
            fail_on_exhausted: false,
            step_summary: false,
        });
        let dispatch_dry = Commands::Dispatch(DispatchArgs {
            repo: repo.clone(),
            pr,
            event_action: None,
            dry_run: true,
            fail_on_exhausted: false,
            step_summary: false,
        });
        let reconcile_write = Commands::Reconcile(ReconcileArgs {
            repo: repo.clone(),
            pr: Some(pr),
            sha: None,
            all_pending: false,
            dry_run: false,
            step_summary: false,
        });
        let reconcile_dry = Commands::Reconcile(ReconcileArgs {
            repo,
            pr: None,
            sha: None,
            all_pending: true,
            dry_run: true,
            step_summary: false,
        });

        assert!(check_backend_and_ci(&run_cmd, StateBackendArg::Auto, &local_env).is_ok());
        assert!(check_backend_and_ci(&run_cmd, StateBackendArg::File, &local_env).is_ok());
        assert_eq!(
            check_backend_and_ci(&run_cmd, StateBackendArg::GithubActionsVar, &local_env)
                .unwrap_err()
                .exit_code(),
            2
        );
        assert!(matches!(
            check_backend_and_ci(&run_cmd, StateBackendArg::Auto, &ci_env),
            Err(ValidationError::RunDisallowedInCi)
        ));

        // Local status and reset work in CI with auto/file, but reject github_actions_var.
        assert!(check_backend_and_ci(&status_cmd, StateBackendArg::Auto, &ci_env).is_ok());
        assert!(check_backend_and_ci(&status_cmd, StateBackendArg::File, &ci_env).is_ok());
        assert!(matches!(
            check_backend_and_ci(&status_cmd, StateBackendArg::GithubActionsVar, &local_env),
            Err(ValidationError::UnsupportedBackendForCommand {
                command: "status",
                backend: "github_actions_var",
                ..
            })
        ));
        assert!(check_backend_and_ci(&reset_cmd, StateBackendArg::Auto, &ci_env).is_ok());
        assert!(matches!(
            check_backend_and_ci(&reset_cmd, StateBackendArg::GithubActionsVar, &ci_env),
            Err(ValidationError::UnsupportedBackendForCommand {
                command: "reset",
                backend: "github_actions_var",
                ..
            })
        ));
        // Remote status is read-only both locally and in CI, and rejects file backend.
        assert!(
            check_backend_and_ci(&remote_status_cmd, StateBackendArg::Auto, &local_env).is_ok()
        );
        assert!(
            check_backend_and_ci(
                &remote_status_cmd,
                StateBackendArg::GithubActionsVar,
                &local_env
            )
            .is_ok()
        );
        assert!(check_backend_and_ci(&remote_status_cmd, StateBackendArg::Auto, &ci_env).is_ok());
        assert!(matches!(
            check_backend_and_ci(&remote_status_cmd, StateBackendArg::File, &local_env),
            Err(ValidationError::UnsupportedBackendForCommand {
                command: "status",
                backend: "file",
                ..
            })
        ));
        assert!(check_backend_and_ci(&init_cmd, StateBackendArg::Auto, &local_env).is_ok());
        assert!(check_backend_and_ci(&init_cmd, StateBackendArg::Auto, &ci_env).is_ok());
        let sync_cmd = Commands::Sync(SyncArgs::default());
        for backend in [
            StateBackendArg::Auto,
            StateBackendArg::File,
            StateBackendArg::GithubActionsVar,
        ] {
            assert!(check_backend_and_ci(&sync_cmd, backend, &local_env).is_ok());
            assert!(check_backend_and_ci(&sync_cmd, backend, &ci_env).is_ok());
        }

        // Remote writes outside CI fail with RemoteWriteRequiresCi (exit 2).
        for (cmd, expected) in [
            (&dispatch_write, "dispatch"),
            (&reconcile_write, "reconcile"),
            (&remote_reset, "reset"),
        ] {
            let err = check_backend_and_ci(cmd, StateBackendArg::Auto, &local_env).unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert!(
                matches!(err, ValidationError::RemoteWriteRequiresCi { ref target } if target.command() == expected),
                "unexpected error for {expected}: {err:?}"
            );
            // Allowed inside CI with auto / github_actions_var, rejected with file.
            assert!(check_backend_and_ci(cmd, StateBackendArg::Auto, &ci_env).is_ok());
            assert!(check_backend_and_ci(cmd, StateBackendArg::GithubActionsVar, &ci_env).is_ok());
            assert!(matches!(
                check_backend_and_ci(cmd, StateBackendArg::File, &ci_env),
                Err(ValidationError::UnsupportedBackendForCommand {
                    backend: "file",
                    ..
                })
            ));
        }

        // `--dry-run` on dispatch/reconcile is permitted outside CI.
        for cmd in [&dispatch_dry, &reconcile_dry] {
            assert!(check_backend_and_ci(cmd, StateBackendArg::Auto, &local_env).is_ok());
            assert!(
                check_backend_and_ci(cmd, StateBackendArg::GithubActionsVar, &local_env).is_ok()
            );
            assert!(matches!(
                check_backend_and_ci(cmd, StateBackendArg::File, &local_env),
                Err(ValidationError::UnsupportedBackendForCommand {
                    backend: "file",
                    ..
                })
            ));
        }
    }

    #[test]
    fn base_ref_and_state_file_validators_reject_invalid_inputs() {
        assert!(is_valid_base_ref("main"));
        assert!(is_valid_base_ref("origin/release/1.0"));
        assert!(!is_valid_base_ref(""));
        assert!(!is_valid_base_ref("   "));
        assert!(!is_valid_base_ref("-main"));
        assert!(!is_valid_base_ref("--output=/tmp/x"));
        assert!(!is_valid_base_ref("main\0"));
        assert!(!is_valid_base_ref("main\nother"));

        assert!(validate_state_file_flag(Path::new("/tmp/state.json")).is_ok());
        assert!(validate_state_file_flag(Path::new("local-state.json")).is_ok());
        assert!(validate_state_file_flag(Path::new("/tmp/.hidden")).is_ok());
        for bad in [
            "",
            "/",
            ".",
            "..",
            "/tmp/dir/",
            "dir/",
            "/tmp/.",
            "/tmp/..",
            "~",
            "~/state.json",
        ] {
            assert!(
                validate_state_file_flag(Path::new(bad)).is_err(),
                "expected rejection for --state-file={bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn execute_resolves_relative_path_flags_against_injected_cwd() {
        use std::fs;
        use tempfile::tempdir;

        use crate::clock::test_support::FixedClock;

        let dir = tempdir().unwrap();
        let sub = dir.path().join("workspace");
        fs::create_dir(&sub).unwrap();
        fs::write(
            sub.join("user.toml"),
            "schema_version = 1\ndefault_order = []\n",
        )
        .unwrap();
        fs::write(sub.join("repo.toml"), "schema_version = 1\n").unwrap();

        let cli = Cli::try_parse_from_checked([
            "secondchair",
            "--config",
            "repo.toml",
            "--user-config",
            "user.toml",
            "--state-file",
            "state.json",
            "status",
        ])
        .unwrap();

        let exec = execute(
            &cli,
            &sub,
            Arc::new(MapEnv::default()),
            Arc::new(FixedClock::new(Utc::now())),
        )
        .await
        .unwrap();
        assert_eq!(exec.warnings.len(), 1);
        match exec.report {
            CommandReport::Status(report) => {
                assert_eq!(
                    report.state_file,
                    sub.join("state.json").display().to_string()
                );
                assert!(!report.state_exists);
            }
            other => panic!("expected Status report, got {other:?}"),
        }
    }

    fn assert_safe_remediation_command(err: &JsonError) {
        let Some(cmd) = err.remediation.as_ref().and_then(|r| r.command.as_deref()) else {
            return;
        };
        for forbidden in ["reset", "--force", "--prune", "--backup"] {
            assert!(
                !cmd.contains(forbidden),
                "forbidden token `{forbidden}` in remediation command `{cmd}` for error `{}`",
                err.code
            );
        }
        if cmd.contains("--upgrade-workflow") {
            assert!(
                cmd.contains("--dry-run"),
                "`--upgrade-workflow` must include `--dry-run`: `{cmd}`"
            );
        }
        if cmd.contains("secondchair sync") {
            assert!(
                cmd.contains("--dry-run") || cmd.contains("--check"),
                "`secondchair sync` remediation must be read-only: `{cmd}`"
            );
        }
        assert!(
            !cmd.contains("doctor") || err.code != "doctor_failed",
            "doctor_failed must never emit doctor self-loop: `{cmd}`"
        );
    }

    #[test]
    fn cli_error_to_json_error_delegates_metadata_and_enforces_safety_and_redaction() {
        use chrono::TimeZone;

        use crate::cli::output::RemediationAction;

        let repo = RepoSlug::try_from("acme/repo").unwrap();
        let pr = PrNumber::try_from(42u64).unwrap();
        let reset_ts = Utc.with_ymd_and_hms(2026, 12, 18, 13, 0, 0).unwrap();
        let sentinel = "sk-secret-sentinel-json-meta-999";

        // GitHub RateLimited via StateError and EngineError.
        let rl_state = CliError::State(StateError::GitHub(GitHubError::RateLimited {
            reset_at: Some(reset_ts + chrono::TimeDelta::milliseconds(400)),
        }))
        .to_json_error();
        assert_eq!(rl_state.retryable, Some(true));
        assert_eq!(rl_state.retry_at, Some(reset_ts));
        assert_eq!(
            rl_state.remediation.as_ref().map(|r| r.action),
            Some(RemediationAction::WaitUntilRetry)
        );
        assert!(rl_state.remediation.as_ref().unwrap().command.is_none());

        let rl_engine = CliError::Engine(EngineError::GitHub(GitHubError::RateLimited {
            reset_at: Some(reset_ts),
        }))
        .to_json_error();
        assert_eq!(rl_engine.retryable, Some(true));
        assert_eq!(rl_engine.retry_at, Some(reset_ts));

        // HTTP status & transport classifications.
        for (gh, expected) in [
            (GitHubError::HttpStatus { status: 503 }, Some(true)),
            (GitHubError::HttpStatus { status: 429 }, Some(true)),
            (
                GitHubError::Transport {
                    reason: "request timed out",
                    is_connect: false,
                    is_timeout: true,
                    is_retryable: true,
                },
                Some(true),
            ),
            (
                GitHubError::Transport {
                    reason: "failed to build HTTP request",
                    is_connect: true,
                    is_timeout: false,
                    is_retryable: false,
                },
                Some(false),
            ),
            (
                GitHubError::Transport {
                    reason: "GitHub API response body exceeded size limit",
                    is_connect: false,
                    is_timeout: false,
                    is_retryable: false,
                },
                Some(false),
            ),
            (
                GitHubError::Transport {
                    reason: "reworded permanent contract error",
                    is_connect: false,
                    is_timeout: false,
                    is_retryable: false,
                },
                Some(false),
            ),
            (
                GitHubError::Transport {
                    reason: "failed to build HTTP request",
                    is_connect: false,
                    is_timeout: false,
                    is_retryable: true,
                },
                Some(true),
            ),
            (GitHubError::Unauthorized, Some(false)),
            (
                GitHubError::Forbidden {
                    hint: "missing permission",
                },
                Some(false),
            ),
            (GitHubError::NotFound, Some(false)),
            (GitHubError::HttpStatus { status: 422 }, Some(false)),
            (GitHubError::CrossHostRedirect, Some(false)),
        ] {
            let je = CliError::Engine(EngineError::GitHub(gh)).to_json_error();
            assert_eq!(je.retryable, expected);
            assert_safe_remediation_command(&je);
        }

        // RemoteWriteRequiresCi: dispatch/reconcile emit workflow_command; reset omits remediation.
        let dispatch_ci = CliError::Validation(ValidationError::RemoteWriteRequiresCi {
            target: RemoteWriteTarget::Dispatch {
                repo: repo.clone(),
                pr,
            },
        })
        .to_json_error();
        assert_eq!(dispatch_ci.retryable, Some(false));
        assert_eq!(
            dispatch_ci
                .remediation
                .as_ref()
                .and_then(|r| r.command.as_deref()),
            Some("gh workflow run secondchair.yml -R acme/repo -f mode=dispatch -f pr=42")
        );
        assert_safe_remediation_command(&dispatch_ci);

        let reconcile_ci = CliError::Validation(ValidationError::RemoteWriteRequiresCi {
            target: RemoteWriteTarget::Reconcile {
                repo: repo.clone(),
                pr: Some(pr),
                sha: None,
            },
        })
        .to_json_error();
        assert_eq!(
            reconcile_ci
                .remediation
                .as_ref()
                .and_then(|r| r.command.as_deref()),
            Some("gh workflow run secondchair.yml -R acme/repo -f mode=reconcile-all")
        );
        assert!(
            reconcile_ci
                .remediation
                .as_ref()
                .unwrap()
                .hint
                .contains("all pending PRs, not only PR #42")
        );
        assert_safe_remediation_command(&reconcile_ci);

        let reset_ci = CliError::Validation(ValidationError::RemoteWriteRequiresCi {
            target: RemoteWriteTarget::Reset {
                repo: repo.clone(),
                provider: Some(ProviderName::try_from("coderabbit").unwrap()),
                clear_pending: true,
            },
        })
        .to_json_error();
        assert_eq!(reset_ci.retryable, Some(false));
        assert!(reset_ci.remediation.is_none());

        // WorkflowDrift & SyncError::DriftDetected emit read-only preview commands.
        let wf_drift = CliError::WorkflowDrift {
            path: PathBuf::from(".github/workflows/secondchair.yml"),
            reason: "outdated template",
        }
        .to_json_error();
        assert_eq!(wf_drift.retryable, Some(false));
        assert_eq!(
            wf_drift
                .remediation
                .as_ref()
                .and_then(|r| r.command.as_deref()),
            Some("secondchair init --upgrade-workflow --dry-run --json")
        );
        assert_safe_remediation_command(&wf_drift);

        let sync_drift = CliError::Sync(SyncError::DriftDetected {
            paths: vec![PathBuf::from(".coderabbit.yaml")],
        })
        .to_json_error();
        assert_eq!(sync_drift.retryable, Some(false));
        assert_eq!(
            sync_drift
                .remediation
                .as_ref()
                .and_then(|r| r.command.as_deref()),
            Some("secondchair sync --dry-run --json")
        );
        assert_safe_remediation_command(&sync_drift);

        // StateError variants.
        let conflict = CliError::State(StateError::Conflict).to_json_error();
        assert_eq!(conflict.retryable, Some(true));
        let budget = CliError::State(StateError::BudgetExceeded {
            bytes: 45_000,
            max_bytes: 44_000,
        })
        .to_json_error_with_repo(Some(&repo));
        assert_eq!(budget.retryable, Some(false));
        assert_eq!(
            budget
                .remediation
                .as_ref()
                .and_then(|r| r.command.as_deref()),
            Some("secondchair status --repo acme/repo --json")
        );
        assert_safe_remediation_command(&budget);
        assert!(
            CliError::State(StateError::BudgetExceeded {
                bytes: 45_000,
                max_bytes: 44_000,
            })
            .to_json_error()
            .remediation
            .is_none()
        );
        let serialize = CliError::State(StateError::Serialize {
            path: None,
            line: None,
            column: None,
            message: "invalid JSON syntax",
        })
        .to_json_error();
        assert_eq!(serialize.retryable, Some(false));

        // Safety sweep & redaction across representative remaining variants.
        let sweep = [
            CliError::Validation(ValidationError::InvalidEnvVarName {
                field: "profiles.claude.api_key_env".to_owned(),
            }),
            CliError::Validation(ValidationError::UnknownProfileFilter {
                flag: "--profile",
                profile: ProviderName::try_from("missing").unwrap(),
            }),
            CliError::Validation(ValidationError::ConflictingProfileFilter {
                profile: ProviderName::try_from("claude").unwrap(),
            }),
            CliError::Validation(ValidationError::EmptyFilteredProfiles),
            CliError::Config(ConfigError::NotFound {
                path: PathBuf::from(format!("/tmp/{sentinel}")),
            }),
            CliError::Config(ConfigError::Io {
                path: PathBuf::from(format!("https://example.invalid/{sentinel}")),
                source: io::Error::other("io"),
            }),
            CliError::Engine(EngineError::AllExhausted),
            CliError::Engine(EngineError::AllProvidersFailed),
            CliError::Engine(EngineError::AuthFailed),
            CliError::Engine(EngineError::AttemptLimitExceeded {
                pr_number: pr,
                attempt: 10,
                max: 9,
            }),
            CliError::Sync(SyncError::OverwriteRefused {
                path: PathBuf::from(".coderabbit.yaml"),
            }),
            CliError::Sync(SyncError::Io {
                path: PathBuf::from(".coderabbit.yaml"),
                source: io::Error::other("io"),
            }),
            CliError::MissingAuthToken {
                env_var: "GITHUB_TOKEN",
            },
            CliError::UnmanagedWorkflow {
                path: PathBuf::from(".github/workflows/secondchair.yml"),
                reason: "custom job",
            },
            CliError::UnsafeWorkflow {
                path: PathBuf::from(".github/workflows/secondchair.yml"),
                message: format!("https://evil.example/{sentinel}"),
            },
            CliError::InitIo {
                path: PathBuf::from(".secondchair.toml"),
                source: io::Error::other("io"),
            },
        ];
        for err in &sweep {
            let je = err.to_json_error_with_repo(Some(&repo));
            assert_safe_remediation_command(&je);
            if let Some(rem) = &je.remediation {
                let hay = format!("{} {:?}", rem.hint, rem.command);
                assert!(!hay.contains(sentinel), "secret leaked in {hay}");
                assert!(!hay.contains("https://"), "URL leaked in {hay}");
                assert!(!hay.contains("api_key_env"), "api_key_env leaked in {hay}");
                assert!(
                    !hay.contains("env_passthrough"),
                    "env_passthrough leaked in {hay}"
                );
            }
        }
    }
}
