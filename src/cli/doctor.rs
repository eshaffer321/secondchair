//! Strictly read-only `secondchair doctor` health check (`04 §4`).
//!
//! Runs local, repository, and opt-in remote (`--repo <owner/repo> [--pr <N>]`)
//! diagnostics without ever creating files, creating directories, modifying
//! permissions, or issuing mutating GitHub API requests (`ADR-005`):
//! - **Local:** trusted `UserConfig` presence/parse/permissions (`0644` warning
//!   vs `0600`, symlinked dotfile user config allowed), profile executables on
//!   `PATH` (`stat`-only; optional trusted `--version` probe under `env_clear()`
//!   and a `5s` timeout, skipped via `--skip-versions`), boolean
//!   `api_key_env_set` presence, local state symlink/parse/health check, and
//!   non-blocking `File::try_lock()` contention check.
//! - **Repository:** `.secondchair.toml` validity via hardened
//!   `RepoConfig::load`, read-only `sync --check` (including obsolete lockfile
//!   entries), read-only `detect.rs` native auto-review findings (CodeRabbit,
//!   Greptile, cubic, Sourcery), and shared linear workflow scanner checks
//!   (template version, stale action version pin vs current binary, unpinned
//!   tags, and Non-Goal #8 fork-safety lint).
//! - **Opt-in remote (`--repo`):** strictly `GET`-only GitHub REST probes for
//!   `Pull requests: read`, `Checks: read` (actionable `403` hints), PAT vs
//!   GitHub App identity (`GET /user`), `SECONDCHAIR_STATE` reachability/schema
//!   validity, and byte-budget utilization tier.
//!
//! Never emits secret values, environment variable values, or unredacted
//! `api_key_env` / `argv` / `binary` strings (`AGENTS.md` §8).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use clap::Args;
use serde::Serialize;

#[cfg(any(test, feature = "test-support"))]
use crate::cli::TestEndpointOverrides;
use crate::cli::init::{
    DEFAULT_ACTION_REF, DEFAULT_ACTION_REPO, MAX_INIT_SNAPSHOT_BYTES, WORKFLOW_RELATIVE_PATH,
    WorkflowRenderOptions, render_workflow_with_options,
};
use crate::cli::output::JsonError;
use crate::cli::workflow::{
    DEFAULT_CHECKOUT_ACTION, LEGACY_PLACEHOLDER_ACTION_REPO, ScannedUses, ScannedWorkflow,
    WORKFLOW_TEMPLATE_VERSION, WorkflowLintFinding, WorkflowLintSeverity, WorkflowTriggerMode,
    extract_semver_tag_from_comment, is_checkout_action, is_safe_checkout_ref, is_valid_action_ref,
    lint_workflow_and_config, lint_workflow_fork_checkout, parse_semver_tag,
    resolve_preserved_action_uses, resolve_preserved_checkout_uses, scan_workflow,
    validate_managed_workflow,
};
use crate::cli::{
    CliError, CommandExecution, CommandReport, GITHUB_READ_TOKEN_ENV, GITHUB_WRITE_TOKEN_ENV,
    ResolvedPathFlags, build_remote_github_config, read_github_token, resolve_state_file_path,
};
use crate::clock::Clock;
use crate::compiler::{check_sync, plan_sync};
use crate::config::detect::{
    AutoReviewFinding, AutoReviewFindingKind, detect_native_auto_review_for_config,
    warning_messages,
};
use crate::config::validate::is_forbidden_shell;
use crate::config::{
    DEFAULT_COMMAND_TIMEOUT_SECONDS, LocalProfileConfig, REPO_CONFIG_FILENAME, RepoConfig,
    RepoProviderConfig, StdinMode, UserConfig, default_user_config_path, resolve_local_profiles,
};
use crate::env::EnvLookup;
use crate::error::{ConfigError, GitHubError, StateError, SyncError, exit_code};
use crate::fs_guard::{self, FsGuardError};
use crate::github::client::{GitHubReadHttpClient, GitHubWriteHttpClient};
use crate::github::{GitHubReadClient as _, GitHubWriteClient as _};
use crate::local::state::{FileLocalStore, LockProbeOutcome};
use crate::local::subprocess::{SubprocessOutcome, SubprocessSpec, run_subprocess};
use crate::local::{
    LocalRuntime, collect_redaction_needles, redact_and_tail_bounded, strip_terminal_and_control,
};
use crate::pr::compact::{DEFAULT_MAX_BYTES, DEFAULT_RESERVE_HEADROOM_BYTES};
use crate::pr::github_var::DEFAULT_STATE_VARIABLE_NAME;
use crate::pr::state::PrState;
use crate::quota::truncate_seconds;
use crate::types::{BucketId, PrNumber, ProviderKind, ProviderName, RepoSlug};

/// Hard timeout enforced on every trusted local `--version` probe (`ADR-006`).
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum UTF-8 bytes retained for a sanitized single-line `--version` probe.
const MAX_VERSION_LINE_BYTES: usize = 120;

/// Arguments for `secondchair doctor`.
#[derive(Debug, Default, Args)]
pub struct DoctorArgs {
    /// Target GitHub repository (`owner/repo`) for opt-in read-only remote API & state checks.
    #[arg(long, value_name = "OWNER/REPO")]
    pub repo: Option<RepoSlug>,

    /// Optional pull request number to probe read-only PR and Checks API scopes (requires `--repo`).
    #[arg(long, value_name = "NUMBER", requires = "repo")]
    pub pr: Option<PrNumber>,

    /// Skip spawning trusted `--version` probes on configured local profile executables.
    #[arg(long)]
    pub skip_versions: bool,
}

/// Outcome severity for an individual [`DoctorCheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

/// Diagnostic group owning a [`DoctorCheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorSection {
    Local,
    Repo,
    Remote,
}

/// Single deterministic, secret-free diagnostic check item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    pub id: &'static str,
    pub section: DoctorSection,
    pub status: DoctorStatus,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Aggregate check counts across a [`DoctorReport`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DoctorSummary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub skip: usize,
}

/// Outcome of the optional trusted `--version` probe for a local profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionProbeStatus {
    Ok,
    Skipped,
    Failed,
    TimedOut,
    NotRun,
}

/// Outcome of the non-blocking `File::try_lock()` probe on `<state>.lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LockContentionStatus {
    Available,
    Contended,
    NotCreated,
    Unavailable,
    SymlinkRefused,
    Error,
}

/// Trusted user config diagnostic details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorUserConfigReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub exists: bool,
    pub valid: bool,
    pub is_symlink: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions_octal: Option<String>,
    pub permissions_warning: bool,
}

/// Per-profile executable and credential-presence diagnostic summary.
///
/// Intentionally omits `argv`, `binary`, executable paths, `api_key_env` names,
/// and all environment values (`AGENTS.md` §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorProfileReport {
    pub profile: ProviderName,
    pub kind: ProviderKind,
    pub bucket: BucketId,
    pub active: bool,
    pub executable_found: bool,
    pub version_probe: VersionProbeStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub api_key_env_configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_env_set: Option<bool>,
}

/// Local quota state file and sidecar lock health details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorLocalStateReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub exists: bool,
    pub valid: bool,
    pub symlink_refused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u32>,
    pub bucket_count: usize,
    pub active_reservations: usize,
    pub stale_reservations: usize,
    pub active_cooldowns: usize,
    pub lock_status: LockContentionStatus,
}

/// Local workstation section of [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorLocalSection {
    pub user_config: DoctorUserConfigReport,
    pub profiles: Vec<DoctorProfileReport>,
    pub local_state: DoctorLocalStateReport,
}

/// Read-only `sync --check` classification inside [`DoctorRepoSection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorSyncStatus {
    Clean,
    CleanWithObsolete,
    Disabled,
    Drift,
    Refused,
    Error,
    Skipped,
}

/// Unified config sync status details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorSyncReport {
    pub status: DoctorSyncStatus,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drifted_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obsolete_kept: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// `.github/workflows/secondchair.yml` template, pin, and fork-safety details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorWorkflowReport {
    pub path: String,
    pub exists: bool,
    pub parsed: bool,
    pub managed: bool,
    pub symlink_refused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_version: Option<u32>,
    pub current_template_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger_mode: Option<WorkflowTriggerMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_ref: Option<String>,
    pub action_pinned_to_sha: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_annotated_version: Option<String>,
    pub action_pin_stale: bool,
    pub expected_version_tag: &'static str,
    pub checkout_pinned_to_sha: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lint: Vec<WorkflowLintFinding>,
}

/// Repository section of [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorRepoSection {
    pub repo_root: String,
    pub config_path: String,
    pub config_exists: bool,
    pub config_valid: bool,
    pub config_symlink_refused: bool,
    pub sync: DoctorSyncReport,
    pub native_auto_review_findings: Vec<AutoReviewFinding>,
    pub workflow: DoctorWorkflowReport,
}

/// Byte-budget utilization tier for remote `SECONDCHAIR_STATE` (`03 §4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StateBudgetTier {
    Empty,
    Healthy,
    Elevated,
    NearLimit,
    OverBudget,
}

/// Status of an individual read-only GitHub token or endpoint probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorTokenProbe {
    pub present: bool,
    pub status: DoctorStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Reachability, schema, and byte-budget details for `SECONDCHAIR_STATE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorRemoteStateReport {
    pub variable_name: String,
    pub reachable: bool,
    pub exists: bool,
    pub schema_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<u64>,
    pub state_bytes: usize,
    pub max_bytes: usize,
    pub reserve_limit_bytes: usize,
    pub utilization_pct: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_tier: Option<StateBudgetTier>,
    pub pending_dispatches: usize,
    pub ledger_entries: usize,
}

/// Opt-in remote GitHub section of [`DoctorReport`] (`--repo <owner/repo>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorRemoteSection {
    pub repo: RepoSlug,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr: Option<PrNumber>,
    pub read_token_present: bool,
    pub write_token_present: bool,
    pub pr_read_probe: DoctorTokenProbe,
    pub checks_read_probe: DoctorTokenProbe,
    pub write_identity_probe: DoctorTokenProbe,
    pub state: DoctorRemoteStateReport,
}

/// Structured payload emitted by `secondchair doctor` (`schema_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub version: &'static str,
    pub skip_versions: bool,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheck>,
    pub local: DoctorLocalSection,
    pub repo: DoctorRepoSection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<DoctorRemoteSection>,
}

/// Returns the [`JsonError`] describing a failing [`DoctorReport`] (when at
/// least one check has status [`DoctorStatus::Fail`]), or `None` when clean or
/// warning-only.
#[must_use]
pub fn doctor_report_error(report: &DoctorReport) -> Option<JsonError> {
    if report.summary.fail == 0 {
        None
    } else {
        Some(JsonError {
            code: "doctor_failed",
            exit_code: exit_code::RUNTIME,
            message: format!("{} doctor check(s) failed", report.summary.fail),
        })
    }
}

/// Classifies `SECONDCHAIR_STATE` byte-budget utilization against `max_bytes`
/// and `reserve_limit_bytes` (`max_bytes - reserve_headroom_bytes`) using exact
/// integer arithmetic.
#[must_use]
pub fn classify_state_budget_tier(
    exists: bool,
    state_bytes: usize,
    max_bytes: usize,
    reserve_limit_bytes: usize,
) -> StateBudgetTier {
    if !exists {
        return StateBudgetTier::Empty;
    }
    if state_bytes > max_bytes || max_bytes == 0 {
        return StateBudgetTier::OverBudget;
    }
    let bytes128 = u128::try_from(state_bytes).unwrap_or(u128::MAX);
    let max128 = u128::try_from(max_bytes).unwrap_or(u128::MAX);
    if state_bytes > reserve_limit_bytes
        || bytes128.saturating_mul(100) >= max128.saturating_mul(85)
    {
        StateBudgetTier::NearLimit
    } else if bytes128.saturating_mul(100) >= max128.saturating_mul(70) {
        StateBudgetTier::Elevated
    } else {
        StateBudgetTier::Healthy
    }
}

fn compute_utilization_pct(state_bytes: usize, max_bytes: usize) -> u16 {
    if max_bytes == 0 {
        return if state_bytes == 0 { 0 } else { 100 };
    }
    let pct = u128::try_from(state_bytes)
        .unwrap_or(u128::MAX)
        .saturating_mul(100)
        / u128::try_from(max_bytes).unwrap_or(1);
    u16::try_from(pct.min(u128::from(u16::MAX))).unwrap_or(u16::MAX)
}

/// Executes `secondchair doctor` strictly read-only.
pub(crate) async fn execute_doctor(
    paths: &ResolvedPathFlags,
    args: &DoctorArgs,
    cwd: &Path,
    env: Arc<dyn EnvLookup>,
    clock: Arc<dyn Clock>,
    cancelled: Arc<AtomicBool>,
    #[cfg(any(test, feature = "test-support"))] overrides: Option<&TestEndpointOverrides>,
) -> Result<CommandExecution, CliError> {
    // Locate repository root purely in Rust without spawning `git` so
    // `--skip-versions` guarantees zero subprocesses.
    let repo_root = find_worktree_root_no_spawn(cwd);
    let now = truncate_seconds(clock.now());

    let mut checks: Vec<DoctorCheck> = Vec::new();
    let mut seen_warnings: BTreeSet<String> = BTreeSet::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut push_warning = |msg: String| {
        if seen_warnings.insert(msg.clone()) {
            warnings.push(msg);
        }
    };

    // --- 1a. Load repo config early (read-only) so local profile resolution
    // and secret redaction needles know about both configs. ---
    let (repo_config_path, explicit_repo_config) = match &paths.config {
        Some(path) => (path.clone(), true),
        None => (repo_root.join(REPO_CONFIG_FILENAME), false),
    };
    let (repo_cfg, repo_cfg_exists, repo_cfg_valid, repo_cfg_symlink_refused, repo_cfg_check) =
        inspect_repo_config(&repo_config_path, explicit_repo_config);

    // --- 1b. Trusted UserConfig check (symlinks allowed; 0644 warns vs 0600) ---
    let (user_cfg, user_cfg_report, user_cfg_check) =
        inspect_user_config(paths.user_config.as_deref(), env.as_ref());
    let user_cfg_failed = user_cfg_check.status == DoctorStatus::Fail;
    if user_cfg_check.status == DoctorStatus::Warn {
        push_warning(user_cfg_check.message.clone());
    }
    checks.push(user_cfg_check);

    // --- 1c. Local profiles (PATH stat-only, optional --version, api_key_env_set) ---
    let global_redaction_needles =
        collect_global_redaction_needles(user_cfg.as_ref(), repo_cfg.as_ref(), env.as_ref());
    let (profile_reports, profile_checks) = inspect_local_profiles(
        user_cfg.as_ref(),
        repo_cfg.as_ref(),
        &repo_root,
        cwd,
        Arc::clone(&env),
        args.skip_versions,
        &global_redaction_needles,
    )
    .await;
    for check in profile_checks {
        if check.status == DoctorStatus::Warn {
            push_warning(check.message.clone());
        }
        checks.push(check);
    }

    // --- 1d. Local state file & non-blocking File::try_lock() contention ---
    let (local_state_report, state_checks) = inspect_local_state(
        paths.state_file.as_deref(),
        user_cfg.as_ref(),
        env.as_ref(),
        Arc::clone(&clock),
        cancelled,
        now,
    )
    .await;
    for check in state_checks {
        if check.status == DoctorStatus::Warn {
            push_warning(check.message.clone());
        }
        checks.push(check);
    }

    let local_section = DoctorLocalSection {
        user_config: user_cfg_report,
        profiles: profile_reports,
        local_state: local_state_report,
    };

    // --- 2. Repository checks ---
    let repo_cfg_failed = repo_cfg_check.status == DoctorStatus::Fail;
    if repo_cfg_check.status == DoctorStatus::Warn {
        push_warning(repo_cfg_check.message.clone());
    }
    checks.push(repo_cfg_check);

    // Check `[local].profiles` against loaded `UserConfig` when both are valid.
    let mut resolved_local_profiles: Vec<(&ProviderName, &LocalProfileConfig)> = Vec::new();
    let mut local_profiles_failed = false;
    if let (Some(user), Some(repo)) = (user_cfg.as_ref(), repo_cfg.as_ref()) {
        match resolve_local_profiles(user, Some(repo)) {
            Ok(resolved) => resolved_local_profiles = resolved,
            Err(err) => {
                local_profiles_failed = true;
                checks.push(DoctorCheck {
                    id: "repo.local_profiles",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Fail,
                    message: err.to_string(),
                    hint: Some(
                        "align `[local].profiles` in `.secondchair.toml` with profiles defined in your user config"
                            .to_owned(),
                    ),
                });
            }
        }
    }

    // Check remote origin/credential trust approval when non-default endpoints are configured.
    let mut remote_trust_ok = true;
    if let Some(repo) = repo_cfg.as_ref()
        && repo.requires_remote_trust_approval()
    {
        match repo.validate_remote_trust(user_cfg.as_ref()) {
            Ok(()) => {
                checks.push(DoctorCheck {
                    id: "repo.remote_trust",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Pass,
                    message: "custom remote API origins are approved in trusted user config"
                        .to_owned(),
                    hint: None,
                });
            }
            Err(err) => {
                remote_trust_ok = false;
                checks.push(DoctorCheck {
                    id: "repo.remote_trust",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Fail,
                    message: err.to_string(),
                    hint: Some(
                        "approve custom HTTPS origins in trusted user config (`allowed_github_api_origins` / `allowed_greptile_endpoints`)"
                            .to_owned(),
                    ),
                });
            }
        }
    }

    // 2b. Read-only `sync --check` (including obsolete lockfile entries).
    // Skip when UserConfig or `[local].profiles` failed so `plan_sync` does not
    // run with an artificially empty local-profile set and emit false `obsolete_kept`
    // or `sync --prune` warnings.
    let (sync_report, sync_check, sync_warnings) = inspect_repo_sync(
        &repo_root,
        repo_cfg.as_ref(),
        &resolved_local_profiles,
        user_cfg_failed || local_profiles_failed,
    );
    for w in sync_warnings {
        push_warning(w);
    }
    if sync_check.status == DoctorStatus::Warn {
        push_warning(sync_check.message.clone());
    }
    checks.push(sync_check);

    // 2c. Read-only native auto-review detector (CodeRabbit, Greptile, cubic, Sourcery).
    let native_findings = detect_native_auto_review_for_config(&repo_root, repo_cfg.as_ref());
    for msg in warning_messages(&native_findings) {
        push_warning(msg);
    }
    checks.push(build_native_auto_review_check(&native_findings));

    // 2d. Workflow template / pin / fork-safety lint.
    let (workflow_report, workflow_checks, workflow_warnings) =
        inspect_workflow(&repo_root, repo_cfg.as_ref());
    for w in workflow_warnings {
        push_warning(w);
    }
    for check in workflow_checks {
        // `repo.workflow_pins` already emits its individual pin warnings via
        // `workflow_warnings`; skip duplicating the concatenated `"; "` summary.
        if check.status == DoctorStatus::Warn && check.id != "repo.workflow_pins" {
            push_warning(check.message.clone());
        }
        checks.push(check);
    }

    let repo_section = DoctorRepoSection {
        repo_root: repo_root.display().to_string(),
        config_path: repo_config_path.display().to_string(),
        config_exists: repo_cfg_exists,
        config_valid: repo_cfg_valid,
        config_symlink_refused: repo_cfg_symlink_refused,
        sync: sync_report,
        native_auto_review_findings: native_findings,
        workflow: workflow_report,
    };

    // --- 3. Opt-in read-only remote GitHub checks (`--repo <owner/repo> [--pr <N>]`) ---
    // Fail closed when repository config failed to load (corrupt, symlinked, or
    // missing explicit `--config`) so tokens for a custom GitHub Enterprise origin
    // are never sent to default `https://api.github.com`.
    let remote_skip_reason = if repo_cfg_failed {
        Some(
            "skipped remote GitHub probes because repository config failed to load (refusing to fall back to default API origin)",
        )
    } else if !remote_trust_ok {
        Some(
            "skipped remote GitHub probes because custom API origin is not approved in user config",
        )
    } else {
        None
    };
    let remote_section = if let Some(ref repo_slug) = args.repo {
        let (remote, remote_checks) = inspect_remote(
            repo_slug,
            args.pr,
            repo_cfg.as_ref(),
            remote_skip_reason,
            env.as_ref(),
            clock,
            #[cfg(any(test, feature = "test-support"))]
            overrides,
        )
        .await;
        for check in remote_checks {
            if check.status == DoctorStatus::Warn {
                push_warning(check.message.clone());
            }
            checks.push(check);
        }
        Some(remote)
    } else {
        None
    };

    let mut summary = DoctorSummary::default();
    for check in &checks {
        match check.status {
            DoctorStatus::Pass => summary.pass += 1,
            DoctorStatus::Warn => summary.warn += 1,
            DoctorStatus::Fail => summary.fail += 1,
            DoctorStatus::Skip => summary.skip += 1,
        }
    }

    let report = DoctorReport {
        version: env!("CARGO_PKG_VERSION"),
        skip_versions: args.skip_versions,
        summary,
        checks,
        local: local_section,
        repo: repo_section,
        remote: remote_section,
    };

    Ok(CommandExecution {
        command: "doctor",
        report: CommandReport::Doctor(Box::new(report)),
        warnings,
    })
}

/// Locates the enclosing git worktree root by scanning ancestors for `.git`
/// without spawning `git`, so `--skip-versions` spawns zero subprocesses.
///
/// Falls back to `cwd` if `cwd` is inside `.git/` itself or outside any git
/// worktree.
fn find_worktree_root_no_spawn(cwd: &Path) -> PathBuf {
    let mut inside_dot_git = false;
    for comp in cwd.components() {
        if matches!(comp, Component::Normal(seg) if seg == ".git") {
            inside_dot_git = true;
            break;
        }
    }
    if inside_dot_git {
        return cwd.to_path_buf();
    }
    for ancestor in cwd.ancestors() {
        let dot_git = ancestor.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git)
            && (meta.file_type().is_dir() || meta.file_type().is_file())
        {
            return ancestor.to_path_buf();
        }
    }
    cwd.to_path_buf()
}

fn inspect_user_config(
    explicit_path: Option<&Path>,
    env: &dyn EnvLookup,
) -> (Option<UserConfig>, DoctorUserConfigReport, DoctorCheck) {
    let (path, explicit) = match explicit_path {
        Some(p) => (Some(p.to_path_buf()), true),
        None => (default_user_config_path(env), false),
    };
    let Some(path) = path else {
        let report = DoctorUserConfigReport {
            path: None,
            exists: false,
            valid: false,
            is_symlink: false,
            permissions_octal: None,
            permissions_warning: false,
        };
        let check = DoctorCheck {
            id: "local.user_config",
            section: DoctorSection::Local,
            status: DoctorStatus::Warn,
            message: "cannot determine default user config path (set an absolute XDG_CONFIG_HOME or HOME, or pass --user-config)".to_owned(),
            hint: None,
        };
        return (None, report, check);
    };

    let path_display = path.display().to_string();
    let lstat = fs::symlink_metadata(&path);
    let is_symlink = lstat
        .as_ref()
        .is_ok_and(|meta| meta.file_type().is_symlink());

    match UserConfig::load(&path) {
        Ok(cfg) => {
            // Inspect target file permissions (following symlinks so dotfile
            // symlinks check the real target file mode, not the 0777 link).
            let (permissions_octal, permissions_warning) = inspect_private_file_permissions(&path);
            let report = DoctorUserConfigReport {
                path: Some(path_display.clone()),
                exists: true,
                valid: true,
                is_symlink,
                permissions_octal: permissions_octal.clone(),
                permissions_warning,
            };
            let symlink_note = if is_symlink { " (symlinked)" } else { "" };
            let check = if permissions_warning {
                let mode = permissions_octal.as_deref().unwrap_or("broad");
                DoctorCheck {
                    id: "local.user_config",
                    section: DoctorSection::Local,
                    status: DoctorStatus::Warn,
                    message: format!(
                        "user config `{path_display}`{symlink_note} has permissions `{mode}` (group/other accessible); tighten to `0600`"
                    ),
                    hint: Some(format!("chmod 600 {path_display}")),
                }
            } else {
                let mode_suffix = permissions_octal
                    .as_deref()
                    .map_or_else(String::new, |m| format!(" (mode {m})"));
                DoctorCheck {
                    id: "local.user_config",
                    section: DoctorSection::Local,
                    status: DoctorStatus::Pass,
                    message: format!(
                        "user config `{path_display}`{symlink_note} is valid{mode_suffix}"
                    ),
                    hint: None,
                }
            };
            (Some(cfg), report, check)
        }
        Err(ConfigError::NotFound { .. }) => {
            let report = DoctorUserConfigReport {
                path: Some(path_display.clone()),
                exists: false,
                valid: false,
                is_symlink,
                permissions_octal: None,
                permissions_warning: false,
            };
            let check = if is_symlink {
                DoctorCheck {
                    id: "local.user_config",
                    section: DoctorSection::Local,
                    status: DoctorStatus::Fail,
                    message: format!(
                        "user config `{path_display}` is a broken symlink (target not found)"
                    ),
                    hint: Some("fix the symlink target or pass `--user-config <path>`".to_owned()),
                }
            } else if explicit {
                DoctorCheck {
                    id: "local.user_config",
                    section: DoctorSection::Local,
                    status: DoctorStatus::Fail,
                    message: format!("explicit user config `{path_display}` not found"),
                    hint: None,
                }
            } else {
                DoctorCheck {
                    id: "local.user_config",
                    section: DoctorSection::Local,
                    status: DoctorStatus::Warn,
                    message: format!(
                        "user config `{path_display}` not found (local `secondchair run` requires trusted user profiles)"
                    ),
                    hint: Some(
                        "create `~/.config/secondchair/config.toml` with mode `0600`".to_owned(),
                    ),
                }
            };
            (None, report, check)
        }
        Err(err) => {
            let report = DoctorUserConfigReport {
                path: Some(path_display),
                exists: true,
                valid: false,
                is_symlink,
                permissions_octal: None,
                permissions_warning: false,
            };
            let check = DoctorCheck {
                id: "local.user_config",
                section: DoctorSection::Local,
                status: DoctorStatus::Fail,
                message: err.to_string(),
                hint: None,
            };
            (None, report, check)
        }
    }
}

/// Checks Unix file mode (following symlinks) against strict `0600`/`0400`
/// (no group/other bits `0o077`). Returns `(None, false)` on non-Unix.
fn inspect_private_file_permissions(path: &Path) -> (Option<String>, bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let Ok(meta) = fs::metadata(path) else {
            return (None, false);
        };
        let mode = meta.permissions().mode() & 0o777;
        (Some(format!("{mode:04o}")), (mode & 0o077) != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        (None, false)
    }
}

/// Checks Unix file mode without following symlinks (`symlink_metadata`) for
/// non-symlink files such as `local-state.json`.
fn inspect_non_symlink_permissions(path: &Path) -> (Option<String>, bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let Ok(meta) = fs::symlink_metadata(path) else {
            return (None, false);
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return (None, false);
        }
        let mode = meta.permissions().mode() & 0o777;
        (Some(format!("{mode:04o}")), (mode & 0o077) != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        (None, false)
    }
}

fn collect_global_redaction_needles(
    user_cfg: Option<&UserConfig>,
    repo_cfg: Option<&RepoConfig>,
    env: &dyn EnvLookup,
) -> Vec<String> {
    let mut needles = BTreeSet::new();
    if let Some(user) = user_cfg {
        for profile in user.profiles.values() {
            for needle in collect_redaction_needles(profile, env) {
                needles.insert(needle);
            }
        }
        for ep in &user.allowed_greptile_endpoints {
            if let Some(val) = env.get(&ep.api_key_env) {
                let cleaned = strip_terminal_and_control(&val);
                if !cleaned.is_empty() {
                    needles.insert(cleaned);
                }
            }
        }
    }
    if let Some(repo) = repo_cfg {
        for provider in &repo.providers {
            if let RepoProviderConfig::Greptile(g) = provider
                && let Some(val) = env.get(&g.api_key_env)
            {
                let cleaned = strip_terminal_and_control(&val);
                if !cleaned.is_empty() {
                    needles.insert(cleaned);
                }
            }
        }
    }
    for token_var in [GITHUB_READ_TOKEN_ENV, GITHUB_WRITE_TOKEN_ENV] {
        if let Some(val) = env.get(token_var) {
            let cleaned = strip_terminal_and_control(&val);
            if !cleaned.is_empty() {
                needles.insert(cleaned);
            }
        }
    }
    let mut sorted: Vec<String> = needles.into_iter().collect();
    sorted.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    sorted
}

#[derive(Debug)]
enum ExecLookup {
    Found(PathBuf),
    NotExecutable,
    NotFound,
    ForbiddenShell,
    Empty,
}

/// Pure `stat`-only executable resolution against `cwd` and injected `PATH`.
/// Never spawns a process and never reads `std::env::var_os`.
fn resolve_executable_on_path(program: &str, cwd: &Path, env: &dyn EnvLookup) -> ExecLookup {
    if program.trim().is_empty() || program.contains('\0') {
        return ExecLookup::Empty;
    }
    if is_forbidden_shell(program) {
        return ExecLookup::ForbiddenShell;
    }

    let has_separator = program.contains('/') || (cfg!(windows) && program.contains('\\'));
    if has_separator {
        let candidate = {
            let p = Path::new(program);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                cwd.join(p)
            }
        };
        return classify_exec_candidate(&candidate);
    }

    let Some(path_env) = env.get("PATH") else {
        return ExecLookup::NotFound;
    };
    let mut saw_non_executable = false;

    #[cfg(windows)]
    let exts: Vec<String> = {
        let has_ext = Path::new(program).extension().is_some();
        if has_ext {
            vec![String::new()]
        } else {
            let pathext = env
                .get("PATHEXT")
                .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_owned());
            let mut list = vec![String::new()];
            for ext in pathext.split(';') {
                let trimmed = ext.trim();
                if !trimmed.is_empty() {
                    list.push(trimmed.to_owned());
                }
            }
            list
        }
    };

    for dir in std::env::split_paths(&path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let resolved_dir = if dir.is_absolute() {
            dir
        } else {
            cwd.join(&dir)
        };
        #[cfg(windows)]
        {
            for ext in &exts {
                let candidate = resolved_dir.join(format!("{program}{ext}"));
                match classify_exec_candidate(&candidate) {
                    ExecLookup::Found(found) => return ExecLookup::Found(found),
                    ExecLookup::NotExecutable => saw_non_executable = true,
                    _ => {}
                }
            }
        }
        #[cfg(not(windows))]
        {
            let candidate = resolved_dir.join(program);
            match classify_exec_candidate(&candidate) {
                ExecLookup::Found(found) => return ExecLookup::Found(found),
                ExecLookup::NotExecutable => saw_non_executable = true,
                _ => {}
            }
        }
    }

    if saw_non_executable {
        ExecLookup::NotExecutable
    } else {
        ExecLookup::NotFound
    }
}

fn classify_exec_candidate(candidate: &Path) -> ExecLookup {
    let Ok(meta) = fs::metadata(candidate) else {
        return ExecLookup::NotFound;
    };
    if !meta.is_file() {
        return ExecLookup::NotFound;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if (meta.permissions().mode() & 0o111) == 0 {
            return ExecLookup::NotExecutable;
        }
    }
    ExecLookup::Found(candidate.to_path_buf())
}

async fn inspect_local_profiles(
    user_cfg: Option<&UserConfig>,
    repo_cfg: Option<&RepoConfig>,
    worktree_root: &Path,
    cwd: &Path,
    env: Arc<dyn EnvLookup>,
    skip_versions: bool,
    redaction_needles: &[String],
) -> (Vec<DoctorProfileReport>, Vec<DoctorCheck>) {
    let Some(user) = user_cfg else {
        return (Vec::new(), Vec::new());
    };
    if user.profiles.is_empty() {
        return (
            Vec::new(),
            vec![DoctorCheck {
                id: "local.profiles",
                section: DoctorSection::Local,
                status: DoctorStatus::Warn,
                message: "no local profiles defined in user config".to_owned(),
                hint: Some(
                    "add `[profiles.<name>]` entries to your trusted user config".to_owned(),
                ),
            }],
        );
    }

    let active_set: BTreeSet<&ProviderName> =
        if let Some(repo_profiles) = repo_cfg.and_then(|r| r.local.profiles.as_ref()) {
            repo_profiles.iter().collect()
        } else if !user.default_order.is_empty() {
            user.default_order.iter().collect()
        } else {
            user.profiles.keys().collect()
        };

    let rt = LocalRuntime {
        worktree_root: worktree_root.to_path_buf(),
        base_ref: "HEAD".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::clone(&env),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };

    let mut reports = Vec::with_capacity(user.profiles.len());
    let mut checks = Vec::with_capacity(user.profiles.len());

    for (profile_id, profile) in &user.profiles {
        let active = active_set.contains(profile_id);
        let kind = profile.kind();
        let bucket = profile.bucket().clone();

        let api_key_env_configured = profile.api_key_env().is_some();
        let api_key_env_set = profile.api_key_env().map(|env_name| {
            env.get(env_name)
                .is_some_and(|v| !v.trim().is_empty() && !v.contains('\0'))
        });

        let lookup = match profile.program() {
            Some(program) => resolve_executable_on_path(program, cwd, env.as_ref()),
            None => ExecLookup::Empty,
        };
        let executable_found = matches!(lookup, ExecLookup::Found(_));

        let (version_probe, version) = if skip_versions {
            (VersionProbeStatus::Skipped, None)
        } else if let ExecLookup::Found(ref resolved_path) = lookup {
            probe_executable_version(resolved_path, &rt, redaction_needles).await
        } else {
            (VersionProbeStatus::NotRun, None)
        };

        let missing_key = api_key_env_set == Some(false);
        let severity_for_missing = if active {
            DoctorStatus::Fail
        } else {
            DoctorStatus::Warn
        };

        let (status, message, hint) = match &lookup {
            ExecLookup::Empty => (
                severity_for_missing,
                format!("profile `{profile_id}` ({kind:?}) has an empty configured executable"),
                None,
            ),
            ExecLookup::ForbiddenShell => (
                DoctorStatus::Fail,
                format!("profile `{profile_id}` uses a forbidden shell executable"),
                None,
            ),
            ExecLookup::NotFound => {
                let extra = if missing_key {
                    " and configured `api_key_env` is unset"
                } else {
                    ""
                };
                (
                    severity_for_missing,
                    format!(
                        "profile `{profile_id}` ({}) executable not found on PATH{extra}",
                        kind_label(kind)
                    ),
                    Some("install the CLI or ensure its directory is on `PATH`".to_owned()),
                )
            }
            ExecLookup::NotExecutable => {
                let extra = if missing_key {
                    " and configured `api_key_env` is unset"
                } else {
                    ""
                };
                (
                    severity_for_missing,
                    format!(
                        "profile `{profile_id}` ({}) binary exists but is not executable{extra}",
                        kind_label(kind)
                    ),
                    Some("grant execute permissions (`chmod +x`) on the configured binary".to_owned()),
                )
            }
            ExecLookup::Found(_) if missing_key => (
                severity_for_missing,
                format!(
                    "profile `{profile_id}` ({}) executable found, but configured `api_key_env` is unset or empty",
                    kind_label(kind)
                ),
                Some(
                    "export the profile's configured API key environment variable in your shell"
                        .to_owned(),
                ),
            ),
            ExecLookup::Found(_) => match version_probe {
                VersionProbeStatus::Ok => {
                    let ver_note = version
                        .as_deref()
                        .map_or_else(String::new, |v| format!(" ({v})"));
                    (
                        DoctorStatus::Pass,
                        format!(
                            "profile `{profile_id}` ({}) ready{ver_note}",
                            kind_label(kind)
                        ),
                        None,
                    )
                }
                VersionProbeStatus::Skipped => (
                    DoctorStatus::Pass,
                    format!(
                        "profile `{profile_id}` ({}) executable found (`--version` skipped)",
                        kind_label(kind)
                    ),
                    None,
                ),
                VersionProbeStatus::Failed => (
                    DoctorStatus::Warn,
                    format!(
                        "profile `{profile_id}` ({}) executable found, but `--version` probe exited non-zero",
                        kind_label(kind)
                    ),
                    Some(
                        "verify the CLI runs locally or pass `--skip-versions` if it does not support `--version`"
                            .to_owned(),
                    ),
                ),
                VersionProbeStatus::TimedOut => (
                    DoctorStatus::Warn,
                    format!(
                        "profile `{profile_id}` ({}) executable found, but `--version` probe timed out after 5s",
                        kind_label(kind)
                    ),
                    Some("verify the CLI responds promptly or pass `--skip-versions`".to_owned()),
                ),
                VersionProbeStatus::NotRun => (
                    DoctorStatus::Pass,
                    format!("profile `{profile_id}` ({}) executable found", kind_label(kind)),
                    None,
                ),
            },
        };

        reports.push(DoctorProfileReport {
            profile: profile_id.clone(),
            kind,
            bucket,
            active,
            executable_found,
            version_probe,
            version,
            api_key_env_configured,
            api_key_env_set,
        });
        checks.push(DoctorCheck {
            id: "local.profile",
            section: DoctorSection::Local,
            status,
            message,
            hint,
        });
    }

    (reports, checks)
}

async fn probe_executable_version(
    resolved_path: &Path,
    rt: &LocalRuntime,
    redaction_needles: &[String],
) -> (VersionProbeStatus, Option<String>) {
    let Some(program_str) = resolved_path.to_str() else {
        return (VersionProbeStatus::Failed, None);
    };
    let argv = [program_str.to_owned(), "--version".to_owned()];
    // Pass base environment allowlist only (`env_passthrough: &[]`,
    // `api_key_env: None`) so credentials are never exposed to `--version`.
    let spec = SubprocessSpec {
        argv: &argv,
        extra_args: &[],
        stdin_mode: StdinMode::None,
        max_stdin_bytes: 1,
        env_passthrough: &[],
        api_key_env: None,
    };

    match run_subprocess(&spec, rt, VERSION_PROBE_TIMEOUT).await {
        SubprocessOutcome::Exited {
            exit_code: Some(0),
            stdout,
            stderr,
            ..
        } => {
            let line = extract_sanitized_version_line(&stdout, redaction_needles)
                .or_else(|| extract_sanitized_version_line(&stderr, redaction_needles));
            (VersionProbeStatus::Ok, line)
        }
        SubprocessOutcome::TimedOut { .. } => (VersionProbeStatus::TimedOut, None),
        SubprocessOutcome::Exited { .. }
        | SubprocessOutcome::ConfigError { .. }
        | SubprocessOutcome::IoError { .. } => (VersionProbeStatus::Failed, None),
    }
}

fn extract_sanitized_version_line(raw: &str, needles: &[String]) -> Option<String> {
    // Strip ANSI/control/bidi characters and redact the COMPLETE output BEFORE
    // splitting lines so multiline secrets cannot evade matching via truncation.
    let cleaned = strip_terminal_and_control(raw);
    let (redacted, _) = redact_and_tail_bounded(&cleaned, needles, usize::MAX);
    let first_line = redacted
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    if first_line.len() <= MAX_VERSION_LINE_BYTES {
        return Some(first_line.to_owned());
    }
    let mut end = MAX_VERSION_LINE_BYTES;
    while end > 0 && !first_line.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}...", &first_line[..end]))
}

async fn inspect_local_state(
    cli_state_file: Option<&Path>,
    user_cfg: Option<&UserConfig>,
    env: &dyn EnvLookup,
    clock: Arc<dyn Clock>,
    cancelled: Arc<AtomicBool>,
    now: chrono::DateTime<chrono::Utc>,
) -> (DoctorLocalStateReport, Vec<DoctorCheck>) {
    let state_path = match resolve_state_file_path(
        cli_state_file,
        user_cfg.and_then(|c| c.state_file.as_deref()),
        env,
    ) {
        Ok(p) => p,
        Err(err) => {
            let report = DoctorLocalStateReport {
                path: None,
                exists: false,
                valid: false,
                symlink_refused: false,
                schema_version: None,
                bucket_count: 0,
                active_reservations: 0,
                stale_reservations: 0,
                active_cooldowns: 0,
                lock_status: LockContentionStatus::Error,
            };
            let check = DoctorCheck {
                id: "local.state_file",
                section: DoctorSection::Local,
                status: DoctorStatus::Fail,
                message: err.to_string(),
                hint: None,
            };
            return (report, vec![check]);
        }
    };

    let path_display = state_path.display().to_string();
    let max_timeout = user_cfg
        .and_then(|cfg| {
            cfg.profiles
                .values()
                .map(LocalProfileConfig::timeout_seconds)
                .max()
        })
        .map_or_else(
            || Duration::from_secs(DEFAULT_COMMAND_TIMEOUT_SECONDS),
            Duration::from_secs,
        );

    let store = FileLocalStore::with_clock(state_path.clone(), clock).with_cancel_flag(cancelled);
    let mut checks = Vec::with_capacity(2);

    let (
        exists,
        valid,
        symlink_refused,
        schema_version,
        bucket_count,
        active_reservations,
        stale_reservations,
        active_cooldowns,
    ) = match store.load_with_exists().await {
        Ok((state, exists)) => {
            let buckets = state.buckets.len();
            let active_res = state.active_reservations.len();
            let stale_res = state.count_stale_reservations(now, max_timeout);
            let active_cd = state
                .buckets
                .values()
                .filter(|b| b.cooldown_until.is_some_and(|u| truncate_seconds(u) > now))
                .count();
            let (mode_octal, broad_perms) = if exists {
                inspect_non_symlink_permissions(&state_path)
            } else {
                (None, false)
            };

            let check = if !exists {
                DoctorCheck {
                    id: "local.state_file",
                    section: DoctorSection::Local,
                    status: DoctorStatus::Pass,
                    message: format!("local state `{path_display}` not yet created"),
                    hint: None,
                }
            } else if broad_perms && stale_res > 0 {
                let mode = mode_octal.as_deref().unwrap_or("broad");
                DoctorCheck {
                    id: "local.state_file",
                    section: DoctorSection::Local,
                    status: DoctorStatus::Warn,
                    message: format!(
                        "local state `{path_display}` has permissions `{mode}` (tighten to `0600`) and {stale_res} stale reservation(s) ({active_res} active, {buckets} bucket(s))"
                    ),
                    hint: Some(format!(
                        "run `chmod 600 {path_display}`; stale reservations sweep automatically on next `secondchair run`, or run `secondchair reset --clear-reservations`"
                    )),
                }
            } else if broad_perms {
                let mode = mode_octal.as_deref().unwrap_or("broad");
                DoctorCheck {
                    id: "local.state_file",
                    section: DoctorSection::Local,
                    status: DoctorStatus::Warn,
                    message: format!(
                        "local state `{path_display}` is valid, but has permissions `{mode}`; tighten to `0600`"
                    ),
                    hint: Some(format!("chmod 600 {path_display}")),
                }
            } else if stale_res > 0 {
                DoctorCheck {
                    id: "local.state_file",
                    section: DoctorSection::Local,
                    status: DoctorStatus::Warn,
                    message: format!(
                        "local state `{path_display}` has {stale_res} stale reservation(s) ({active_res} active, {buckets} bucket(s))"
                    ),
                    hint: Some(
                        "stale reservations sweep automatically on next `secondchair run`, or run `secondchair reset --clear-reservations`"
                            .to_owned(),
                    ),
                }
            } else {
                DoctorCheck {
                    id: "local.state_file",
                    section: DoctorSection::Local,
                    status: DoctorStatus::Pass,
                    message: format!(
                        "local state `{path_display}` is healthy ({buckets} bucket(s), {active_res} active reservation(s), {active_cd} active cooldown(s))"
                    ),
                    hint: None,
                }
            };
            checks.push(check);
            (
                exists,
                true,
                false,
                Some(state.schema_version),
                buckets,
                active_res,
                stale_res,
                active_cd,
            )
        }
        Err(StateError::SymlinkRefused { .. }) => {
            checks.push(DoctorCheck {
                id: "local.state_file",
                section: DoctorSection::Local,
                status: DoctorStatus::Fail,
                message: format!("refusing symlinked local state path `{path_display}`"),
                hint: Some(
                    "replace the symlink with a regular file (mode `0600`) or pass `--state-file`"
                        .to_owned(),
                ),
            });
            (true, false, true, None, 0, 0, 0, 0)
        }
        Err(err) => {
            checks.push(DoctorCheck {
                id: "local.state_file",
                section: DoctorSection::Local,
                status: DoctorStatus::Fail,
                message: err.to_string(),
                hint: Some(
                    "inspect or remove the corrupt state file before running `secondchair run`"
                        .to_owned(),
                ),
            });
            (true, false, false, None, 0, 0, 0, 0)
        }
    };

    let lock_status = match store.probe_lock_contention().await {
        Ok(LockProbeOutcome::NotCreated) => {
            checks.push(DoctorCheck {
                id: "local.state_lock",
                section: DoctorSection::Local,
                status: DoctorStatus::Pass,
                message: "local state lock file not yet created (no contention)".to_owned(),
                hint: None,
            });
            LockContentionStatus::NotCreated
        }
        Ok(LockProbeOutcome::Available) => {
            checks.push(DoctorCheck {
                id: "local.state_lock",
                section: DoctorSection::Local,
                status: DoctorStatus::Pass,
                message: "local state lock is available (non-blocking `try_lock` succeeded)"
                    .to_owned(),
                hint: None,
            });
            LockContentionStatus::Available
        }
        Ok(LockProbeOutcome::Contended) => {
            checks.push(DoctorCheck {
                id: "local.state_lock",
                section: DoctorSection::Local,
                status: DoctorStatus::Warn,
                message: format!(
                    "local state lock `{}` is currently held by another process",
                    store.lock_path().display()
                ),
                hint: Some(
                    "another `secondchair` command is updating local state; wait for it to finish"
                        .to_owned(),
                ),
            });
            LockContentionStatus::Contended
        }
        Ok(LockProbeOutcome::Unavailable) => {
            checks.push(DoctorCheck {
                id: "local.state_lock",
                section: DoctorSection::Local,
                status: DoctorStatus::Warn,
                message: format!(
                    "local state lock probe unavailable on read-only lock file or filesystem `{}`",
                    store.lock_path().display()
                ),
                hint: Some(
                    "ensure the state directory and `.lock` file are writable before running `secondchair run`"
                        .to_owned(),
                ),
            });
            LockContentionStatus::Unavailable
        }
        Err(StateError::SymlinkRefused { .. }) => {
            checks.push(DoctorCheck {
                id: "local.state_lock",
                section: DoctorSection::Local,
                status: DoctorStatus::Fail,
                message: format!(
                    "refusing symlinked local state lock path `{}`",
                    store.lock_path().display()
                ),
                hint: Some("remove the symlinked `.lock` file".to_owned()),
            });
            LockContentionStatus::SymlinkRefused
        }
        Err(err) => {
            checks.push(DoctorCheck {
                id: "local.state_lock",
                section: DoctorSection::Local,
                status: DoctorStatus::Fail,
                message: err.to_string(),
                hint: None,
            });
            LockContentionStatus::Error
        }
    };

    let report = DoctorLocalStateReport {
        path: Some(path_display),
        exists,
        valid,
        symlink_refused,
        schema_version,
        bucket_count,
        active_reservations,
        stale_reservations,
        active_cooldowns,
        lock_status,
    };
    (report, checks)
}

fn inspect_repo_config(
    config_path: &Path,
    explicit: bool,
) -> (Option<RepoConfig>, bool, bool, bool, DoctorCheck) {
    let display = config_path.display().to_string();
    match RepoConfig::load(config_path) {
        Ok(cfg) => {
            let enabled_pr = cfg.providers.iter().filter(|p| p.enabled()).count();
            let check = DoctorCheck {
                id: "repo.config",
                section: DoctorSection::Repo,
                status: DoctorStatus::Pass,
                message: format!(
                    "repository config `{display}` is valid ({enabled_pr} enabled PR provider(s), sync={})",
                    cfg.sync.enabled
                ),
                hint: None,
            };
            (Some(cfg), true, true, false, check)
        }
        Err(ConfigError::NotFound { .. }) => {
            let check = if explicit {
                DoctorCheck {
                    id: "repo.config",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Fail,
                    message: format!("explicit repository config `{display}` not found"),
                    hint: None,
                }
            } else {
                DoctorCheck {
                    id: "repo.config",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Skip,
                    message: format!("`{REPO_CONFIG_FILENAME}` not present (local-only mode)"),
                    hint: Some(
                        "run `secondchair init` to enable PR failover and config sync".to_owned(),
                    ),
                }
            };
            (None, false, false, false, check)
        }
        Err(ConfigError::SymlinkRefused { .. }) => {
            let check = DoctorCheck {
                id: "repo.config",
                section: DoctorSection::Repo,
                status: DoctorStatus::Fail,
                message: format!("refusing symlinked repository config `{display}`"),
                hint: Some(
                    "replace the symlink with a regular `.secondchair.toml` file".to_owned(),
                ),
            };
            (None, true, false, true, check)
        }
        Err(err) => {
            let check = DoctorCheck {
                id: "repo.config",
                section: DoctorSection::Repo,
                status: DoctorStatus::Fail,
                message: err.to_string(),
                hint: Some("fix `.secondchair.toml` syntax or schema errors".to_owned()),
            };
            (None, true, false, false, check)
        }
    }
}

fn inspect_repo_sync(
    repo_root: &Path,
    repo_cfg: Option<&RepoConfig>,
    local_profiles: &[(&ProviderName, &LocalProfileConfig)],
    local_profiles_unavailable: bool,
) -> (DoctorSyncReport, DoctorCheck, Vec<String>) {
    let Some(cfg) = repo_cfg else {
        return (
            DoctorSyncReport {
                status: DoctorSyncStatus::Skipped,
                enabled: false,
                drifted_paths: Vec::new(),
                obsolete_kept: Vec::new(),
                warnings: Vec::new(),
            },
            DoctorCheck {
                id: "repo.sync",
                section: DoctorSection::Repo,
                status: DoctorStatus::Skip,
                message: "skipped `sync --check` (no valid repository config)".to_owned(),
                hint: None,
            },
            Vec::new(),
        );
    };

    if !cfg.sync.enabled {
        return (
            DoctorSyncReport {
                status: DoctorSyncStatus::Disabled,
                enabled: false,
                drifted_paths: Vec::new(),
                obsolete_kept: Vec::new(),
                warnings: Vec::new(),
            },
            DoctorCheck {
                id: "repo.sync",
                section: DoctorSection::Repo,
                status: DoctorStatus::Pass,
                message: "unified config sync is disabled (`sync.enabled = false`)".to_owned(),
                hint: None,
            },
            Vec::new(),
        );
    }

    if local_profiles_unavailable {
        return (
            DoctorSyncReport {
                status: DoctorSyncStatus::Skipped,
                enabled: true,
                drifted_paths: Vec::new(),
                obsolete_kept: Vec::new(),
                warnings: Vec::new(),
            },
            DoctorCheck {
                id: "repo.sync",
                section: DoctorSection::Repo,
                status: DoctorStatus::Skip,
                message:
                    "skipped `sync --check` because user config or `[local].profiles` failed to resolve"
                        .to_owned(),
                hint: Some(
                    "fix user config or `[local].profiles` errors before checking compiled targets"
                        .to_owned(),
                ),
            },
            Vec::new(),
        );
    }

    let plan = match plan_sync(repo_root, cfg, local_profiles) {
        Ok(plan) => plan,
        Err(err) => {
            return (
                DoctorSyncReport {
                    status: DoctorSyncStatus::Error,
                    enabled: true,
                    drifted_paths: Vec::new(),
                    obsolete_kept: Vec::new(),
                    warnings: Vec::new(),
                },
                DoctorCheck {
                    id: "repo.sync",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Fail,
                    message: err.to_string(),
                    hint: None,
                },
                Vec::new(),
            );
        }
    };

    match check_sync(repo_root, &plan, &cfg.sync, false) {
        Ok(report) => {
            let sync_warnings = report.warnings.clone();
            if !report.obsolete_kept.is_empty() {
                let joined = report.obsolete_kept.join(", ");
                (
                    DoctorSyncReport {
                        status: DoctorSyncStatus::CleanWithObsolete,
                        enabled: true,
                        drifted_paths: Vec::new(),
                        obsolete_kept: report.obsolete_kept,
                        warnings: sync_warnings.clone(),
                    },
                    DoctorCheck {
                        id: "repo.sync",
                        section: DoctorSection::Repo,
                        status: DoctorStatus::Warn,
                        message: format!(
                            "compiled vendor configs are up to date, but obsolete managed lockfile entries remain: {joined}"
                        ),
                        hint: Some(
                            "run `secondchair sync --prune` to clean obsolete managed targets"
                                .to_owned(),
                        ),
                    },
                    sync_warnings,
                )
            } else if !sync_warnings.is_empty() {
                (
                    DoctorSyncReport {
                        status: DoctorSyncStatus::Clean,
                        enabled: true,
                        drifted_paths: Vec::new(),
                        obsolete_kept: Vec::new(),
                        warnings: sync_warnings.clone(),
                    },
                    DoctorCheck {
                        id: "repo.sync",
                        section: DoctorSection::Repo,
                        status: DoctorStatus::Warn,
                        message: format!(
                            "compiled vendor configs are up to date ({} compiler warning(s))",
                            sync_warnings.len()
                        ),
                        hint: None,
                    },
                    sync_warnings,
                )
            } else {
                (
                    DoctorSyncReport {
                        status: DoctorSyncStatus::Clean,
                        enabled: true,
                        drifted_paths: Vec::new(),
                        obsolete_kept: Vec::new(),
                        warnings: Vec::new(),
                    },
                    DoctorCheck {
                        id: "repo.sync",
                        section: DoctorSection::Repo,
                        status: DoctorStatus::Pass,
                        message: "compiled vendor configs match `.secondchair.toml` and `.secondchair/sync.lock`".to_owned(),
                        hint: None,
                    },
                    Vec::new(),
                )
            }
        }
        Err(SyncError::DriftDetected { paths }) => {
            let drifted_paths: Vec<String> =
                paths.iter().map(|p| p.display().to_string()).collect();
            let joined = drifted_paths.join(", ");
            (
                DoctorSyncReport {
                    status: DoctorSyncStatus::Drift,
                    enabled: true,
                    drifted_paths,
                    obsolete_kept: Vec::new(),
                    warnings: Vec::new(),
                },
                DoctorCheck {
                    id: "repo.sync",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Fail,
                    message: format!("vendor config sync drift detected: {joined}"),
                    hint: Some(
                        "run `secondchair sync --dry-run` to preview or `secondchair sync` to update"
                            .to_owned(),
                    ),
                },
                Vec::new(),
            )
        }
        Err(err @ (SyncError::SymlinkRefused { .. } | SyncError::OverwriteRefused { .. })) => (
            DoctorSyncReport {
                status: DoctorSyncStatus::Refused,
                enabled: true,
                drifted_paths: Vec::new(),
                obsolete_kept: Vec::new(),
                warnings: Vec::new(),
            },
            DoctorCheck {
                id: "repo.sync",
                section: DoctorSection::Repo,
                status: DoctorStatus::Fail,
                message: err.to_string(),
                hint: None,
            },
            Vec::new(),
        ),
        Err(err) => (
            DoctorSyncReport {
                status: DoctorSyncStatus::Error,
                enabled: true,
                drifted_paths: Vec::new(),
                obsolete_kept: Vec::new(),
                warnings: Vec::new(),
            },
            DoctorCheck {
                id: "repo.sync",
                section: DoctorSection::Repo,
                status: DoctorStatus::Fail,
                message: err.to_string(),
                hint: None,
            },
            Vec::new(),
        ),
    }
}

fn build_native_auto_review_check(findings: &[AutoReviewFinding]) -> DoctorCheck {
    if findings.is_empty() {
        return DoctorCheck {
            id: "repo.native_auto_review",
            section: DoctorSection::Repo,
            status: DoctorStatus::Pass,
            message: "no active native auto-review conflicts detected".to_owned(),
            hint: None,
        };
    }
    let has_symlink = findings
        .iter()
        .any(|f| f.kind == AutoReviewFindingKind::ConfigSymlinkRefused);
    let summary = findings
        .iter()
        .map(|f| f.path.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    if has_symlink {
        DoctorCheck {
            id: "repo.native_auto_review",
            section: DoctorSection::Repo,
            status: DoctorStatus::Fail,
            message: format!(
                "{} native auto-review finding(s) including symlink refusal ({summary})",
                findings.len()
            ),
            hint: Some(
                "replace symlinked vendor config files and verify native auto-review is disabled"
                    .to_owned(),
            ),
        }
    } else {
        DoctorCheck {
            id: "repo.native_auto_review",
            section: DoctorSection::Repo,
            status: DoctorStatus::Warn,
            message: format!(
                "{} native auto-review finding(s) detected ({summary})",
                findings.len()
            ),
            hint: Some(
                "disable native auto-review in vendor configs/dashboards or run `secondchair sync`"
                    .to_owned(),
            ),
        }
    }
}

enum WorkflowReadOutcome {
    Missing,
    Content(String),
    SymlinkRefused,
    Error(String),
}

fn read_workflow_readonly(repo_root: &Path) -> WorkflowReadOutcome {
    let Ok(canonical_root) = fs::canonicalize(repo_root) else {
        return WorkflowReadOutcome::Error(
            "failed to resolve canonical repository root".to_owned(),
        );
    };
    let github_dir = repo_root.join(".github");
    let workflows_dir = github_dir.join("workflows");
    let workflow_path = workflows_dir.join("secondchair.yml");
    let expected_canonical = canonical_root
        .join(".github")
        .join("workflows")
        .join("secondchair.yml");

    let gh_tracked =
        match fs_guard::preflight_dir(&github_dir, &canonical_root.join(".github"), false) {
            Ok(Some(t)) => t,
            Ok(None) => return WorkflowReadOutcome::Missing,
            Err(FsGuardError::SymlinkRefused { .. }) => return WorkflowReadOutcome::SymlinkRefused,
            Err(err) => return WorkflowReadOutcome::Error(err.to_string()),
        };
    let wf_tracked = match fs_guard::preflight_dir(
        &workflows_dir,
        &canonical_root.join(".github").join("workflows"),
        false,
    ) {
        Ok(Some(t)) => t,
        Ok(None) => return WorkflowReadOutcome::Missing,
        Err(FsGuardError::SymlinkRefused { .. }) => return WorkflowReadOutcome::SymlinkRefused,
        Err(err) => return WorkflowReadOutcome::Error(err.to_string()),
    };

    let meta = match fs::symlink_metadata(&workflow_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return WorkflowReadOutcome::Missing,
        Err(err) => {
            return WorkflowReadOutcome::Error(format!(
                "failed to inspect `{WORKFLOW_RELATIVE_PATH}` ({})",
                err.kind()
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return WorkflowReadOutcome::SymlinkRefused;
    }
    if !meta.file_type().is_file() {
        return WorkflowReadOutcome::Error(format!(
            "`{WORKFLOW_RELATIVE_PATH}` is not a regular file"
        ));
    }
    let Ok(canon) = fs::canonicalize(&workflow_path) else {
        return WorkflowReadOutcome::SymlinkRefused;
    };
    if fs_guard::verify_canonical_entry(&workflow_path, &meta, &canon, &expected_canonical, false)
        .is_err()
    {
        return WorkflowReadOutcome::SymlinkRefused;
    }

    if fs_guard::verify_tracked_dir(&gh_tracked).is_err()
        || fs_guard::verify_tracked_dir(&wf_tracked).is_err()
    {
        return WorkflowReadOutcome::SymlinkRefused;
    }
    let verified = match fs_guard::read_verified_bounded(&workflow_path, MAX_INIT_SNAPSHOT_BYTES) {
        Ok(v) => v,
        Err(FsGuardError::SymlinkRefused { .. }) => return WorkflowReadOutcome::SymlinkRefused,
        Err(FsGuardError::NotFound { .. }) => return WorkflowReadOutcome::Missing,
        Err(err) => return WorkflowReadOutcome::Error(err.to_string()),
    };
    if fs_guard::verify_tracked_dir(&gh_tracked).is_err()
        || fs_guard::verify_tracked_dir(&wf_tracked).is_err()
    {
        return WorkflowReadOutcome::SymlinkRefused;
    }

    match String::from_utf8(verified.bytes) {
        Ok(text) => WorkflowReadOutcome::Content(text),
        Err(_) => {
            WorkflowReadOutcome::Error(format!("`{WORKFLOW_RELATIVE_PATH}` is not valid UTF-8"))
        }
    }
}

fn find_workflow_action_and_checkout(
    scanned: &ScannedWorkflow,
) -> (Option<&ScannedUses>, Option<&ScannedUses>) {
    let mut checkout_uses = None;
    let mut action_uses = None;
    let mut fallback_action_uses = None;

    for job in &scanned.jobs {
        for step in &job.steps {
            let Some(ref uses) = step.uses else {
                continue;
            };
            if checkout_uses.is_none() && is_checkout_action(&uses.target) {
                checkout_uses = Some(uses);
            }
            if action_uses.is_none()
                && (step.with.contains_key("github-read-token")
                    || step.with.contains_key("github-write-token"))
            {
                action_uses = Some(uses);
            } else if fallback_action_uses.is_none()
                && (uses.target == DEFAULT_ACTION_REPO
                    || uses.target == LEGACY_PLACEHOLDER_ACTION_REPO
                    || uses.target.to_ascii_lowercase().ends_with("/secondchair"))
            {
                fallback_action_uses = Some(uses);
            }
        }
    }

    (checkout_uses, action_uses.or(fallback_action_uses))
}

fn inspect_workflow(
    repo_root: &Path,
    repo_cfg: Option<&RepoConfig>,
) -> (DoctorWorkflowReport, Vec<DoctorCheck>, Vec<String>) {
    let base_report = DoctorWorkflowReport {
        path: WORKFLOW_RELATIVE_PATH.to_owned(),
        exists: false,
        parsed: false,
        managed: false,
        symlink_refused: false,
        template_version: None,
        current_template_version: WORKFLOW_TEMPLATE_VERSION,
        trigger_mode: None,
        action_repo: None,
        action_ref: None,
        action_pinned_to_sha: false,
        action_annotated_version: None,
        action_pin_stale: false,
        expected_version_tag: DEFAULT_ACTION_REF,
        checkout_pinned_to_sha: false,
        lint: Vec::new(),
    };

    let content = match read_workflow_readonly(repo_root) {
        WorkflowReadOutcome::Missing => {
            let has_enabled_pr =
                repo_cfg.is_some_and(|c| c.providers.iter().any(RepoProviderConfig::enabled));
            let check = if has_enabled_pr {
                DoctorCheck {
                    id: "repo.workflow",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Warn,
                    message: format!(
                        "`{WORKFLOW_RELATIVE_PATH}` not found, but PR providers are enabled in `{REPO_CONFIG_FILENAME}`"
                    ),
                    hint: Some(
                        "run `secondchair init` to generate the PR routing workflow".to_owned(),
                    ),
                }
            } else {
                DoctorCheck {
                    id: "repo.workflow",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Skip,
                    message: format!("`{WORKFLOW_RELATIVE_PATH}` not present"),
                    hint: None,
                }
            };
            return (base_report, vec![check], Vec::new());
        }
        WorkflowReadOutcome::SymlinkRefused => {
            let mut report = base_report;
            report.exists = true;
            report.symlink_refused = true;
            let check = DoctorCheck {
                id: "repo.workflow",
                section: DoctorSection::Repo,
                status: DoctorStatus::Fail,
                message: format!(
                    "refusing symlinked workflow path `{WORKFLOW_RELATIVE_PATH}` (or `.github` / `.github/workflows` parent)"
                ),
                hint: Some(
                    "replace symlinked workflow paths with real directories and regular files"
                        .to_owned(),
                ),
            };
            return (report, vec![check], Vec::new());
        }
        WorkflowReadOutcome::Error(msg) => {
            let mut report = base_report;
            report.exists = true;
            let check = DoctorCheck {
                id: "repo.workflow",
                section: DoctorSection::Repo,
                status: DoctorStatus::Fail,
                message: msg,
                hint: None,
            };
            return (report, vec![check], Vec::new());
        }
        WorkflowReadOutcome::Content(text) => text,
    };

    let scanned = match scan_workflow(&content) {
        Ok(s) => s,
        Err(err) => {
            let mut report = base_report;
            report.exists = true;
            let check = DoctorCheck {
                id: "repo.workflow",
                section: DoctorSection::Repo,
                status: DoctorStatus::Fail,
                message: format!(
                    "failed to scan `{WORKFLOW_RELATIVE_PATH}`: {}",
                    err.reason()
                ),
                hint: None,
            };
            return (report, vec![check], Vec::new());
        }
    };

    let lint = match repo_cfg {
        Some(cfg) => lint_workflow_and_config(&scanned, cfg),
        None => lint_workflow_fork_checkout(&scanned).into_iter().collect(),
    };
    let mut warnings: Vec<String> = lint
        .iter()
        .filter(|f| f.severity == WorkflowLintSeverity::Warning)
        .map(|f| f.message.clone())
        .collect();
    let mut checks = Vec::with_capacity(3);

    // 1. Fork-safety lint check (Non-Goal #8 errors fail; mismatches warn).
    if let Some(err_finding) = lint
        .iter()
        .find(|f| f.severity == WorkflowLintSeverity::Error)
    {
        checks.push(DoctorCheck {
            id: "repo.workflow_lint",
            section: DoctorSection::Repo,
            status: DoctorStatus::Fail,
            message: err_finding.message.clone(),
            hint: Some(
                "pin `actions/checkout` to `ref: ${{ github.event.repository.default_branch }}` (never PR head)"
                    .to_owned(),
            ),
        });
    } else if !lint.is_empty() {
        checks.push(DoctorCheck {
            id: "repo.workflow_lint",
            section: DoctorSection::Repo,
            status: DoctorStatus::Warn,
            message: lint[0].message.clone(),
            hint: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "repo.workflow_lint",
            section: DoctorSection::Repo,
            status: DoctorStatus::Pass,
            message: format!("`{WORKFLOW_RELATIVE_PATH}` passed fork-safety lint"),
            hint: None,
        });
    }

    // 2. Template version & managed-anchor drift check.
    let (managed, trigger_mode, template_check) = match repo_cfg {
        Some(cfg) => match validate_managed_workflow(&scanned, cfg) {
            Ok(managed_state) => {
                let (checkout_ref, checkout_comment) =
                    resolve_preserved_checkout_uses(&managed_state.checkout_uses);
                let (action_repo, action_ref, action_comment) = resolve_preserved_action_uses(
                    &managed_state.action_uses,
                    None,
                    None,
                    DEFAULT_ACTION_REF,
                );
                let expected_yaml = render_workflow_with_options(
                    cfg,
                    &WorkflowRenderOptions {
                        action_repo: &action_repo,
                        action_ref: &action_ref,
                        action_comment: action_comment.as_deref(),
                        checkout_ref: &checkout_ref,
                        checkout_comment: checkout_comment.as_deref(),
                        trigger_mode: managed_state.trigger_mode,
                    },
                );
                let check = if scanned.template_version != Some(WORKFLOW_TEMPLATE_VERSION) {
                    let found_label = scanned
                        .template_version
                        .map_or_else(|| "v1 (legacy)".to_owned(), |v| format!("v{v}"));
                    DoctorCheck {
                        id: "repo.workflow_template",
                        section: DoctorSection::Repo,
                        status: DoctorStatus::Warn,
                        message: format!(
                            "`{WORKFLOW_RELATIVE_PATH}` uses template {found_label} (current is v{WORKFLOW_TEMPLATE_VERSION})"
                        ),
                        hint: Some(
                            "run `secondchair init --upgrade-workflow --dry-run` to preview upgrade"
                                .to_owned(),
                        ),
                    }
                } else if content != expected_yaml {
                    DoctorCheck {
                        id: "repo.workflow_template",
                        section: DoctorSection::Repo,
                        status: DoctorStatus::Warn,
                        message: format!(
                            "`{WORKFLOW_RELATIVE_PATH}` has drifted from `{REPO_CONFIG_FILENAME}` or template v{WORKFLOW_TEMPLATE_VERSION}"
                        ),
                        hint: Some(
                            "run `secondchair init --upgrade-workflow --dry-run` to preview changes"
                                .to_owned(),
                        ),
                    }
                } else {
                    DoctorCheck {
                        id: "repo.workflow_template",
                        section: DoctorSection::Repo,
                        status: DoctorStatus::Pass,
                        message: format!(
                            "`{WORKFLOW_RELATIVE_PATH}` matches managed template v{WORKFLOW_TEMPLATE_VERSION}"
                        ),
                        hint: None,
                    }
                };
                (true, Some(managed_state.trigger_mode), check)
            }
            Err(reason) => {
                let trigger_mode = infer_trigger_mode(&scanned);
                let check = DoctorCheck {
                    id: "repo.workflow_template",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Warn,
                    message: format!(
                        "`{WORKFLOW_RELATIVE_PATH}` has edits outside managed anchors: {reason}"
                    ),
                    hint: Some(
                        "`secondchair init --upgrade-workflow` will not overwrite customized workflows"
                            .to_owned(),
                    ),
                };
                (false, trigger_mode, check)
            }
        },
        None => {
            let trigger_mode = infer_trigger_mode(&scanned);
            let check = match scanned.template_version {
                Some(v) if v == WORKFLOW_TEMPLATE_VERSION => DoctorCheck {
                    id: "repo.workflow_template",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Pass,
                    message: format!(
                        "`{WORKFLOW_RELATIVE_PATH}` declares template v{WORKFLOW_TEMPLATE_VERSION}"
                    ),
                    hint: None,
                },
                Some(v) => DoctorCheck {
                    id: "repo.workflow_template",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Warn,
                    message: format!(
                        "`{WORKFLOW_RELATIVE_PATH}` declares template v{v} (current is v{WORKFLOW_TEMPLATE_VERSION})"
                    ),
                    hint: None,
                },
                None => DoctorCheck {
                    id: "repo.workflow_template",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Warn,
                    message: format!(
                        "`{WORKFLOW_RELATIVE_PATH}` is missing `# secondchair-workflow-template: v{WORKFLOW_TEMPLATE_VERSION}` header"
                    ),
                    hint: Some(
                        "run `secondchair init --upgrade-workflow --dry-run` once `.secondchair.toml` is valid"
                            .to_owned(),
                    ),
                },
            };
            (false, trigger_mode, check)
        }
    };
    checks.push(template_check);

    // 3. Action pin & stale version comparison against current binary version.
    let (checkout_uses, action_uses) = find_workflow_action_and_checkout(&scanned);
    let checkout_pinned_to_sha = checkout_uses.is_some_and(|u| u.is_full_sha);

    let (
        action_repo,
        action_ref,
        action_pinned_to_sha,
        action_annotated_version,
        action_pin_stale,
        pin_check,
    ) = match action_uses {
        Some(uses) => {
            let safe_repo = (RepoSlug::try_from(uses.target.as_str()).is_ok()
                || uses.target == LEGACY_PLACEHOLDER_ACTION_REPO)
                .then(|| uses.target.clone());
            let safe_ref = is_valid_action_ref(&uses.git_ref).then(|| uses.git_ref.clone());
            let annotated = uses
                .comment
                .as_deref()
                .and_then(extract_semver_tag_from_comment);
            let current_ver = parse_semver_tag(DEFAULT_ACTION_REF);

            let effective_ver = if uses.is_full_sha {
                annotated.clone()
            } else {
                parse_semver_tag(&uses.git_ref).or_else(|| annotated.clone())
            };

            let mut stale = false;
            let mut newer_than_binary = false;
            if let (Some(pinned_ver), Some(cur_ver)) = (&effective_ver, &current_ver) {
                if pinned_ver < cur_ver {
                    stale = true;
                } else if pinned_ver > cur_ver {
                    newer_than_binary = true;
                }
            }

            let mut pin_issues: Vec<String> = Vec::new();
            if uses.target == LEGACY_PLACEHOLDER_ACTION_REPO {
                pin_issues.push(format!(
                    "action uses legacy placeholder `{LEGACY_PLACEHOLDER_ACTION_REPO}`; update to `{DEFAULT_ACTION_REPO}`"
                ));
            }
            if safe_ref.is_none() {
                pin_issues.push(
                    "secondchair action ref is neither a SemVer tag (`vX.Y.Z`) nor a full 40/64-char commit SHA"
                        .to_owned(),
                );
            }
            if stale {
                let found_ver = effective_ver
                    .as_ref()
                    .map_or("older version", |v| v.raw.as_str());
                if uses.is_full_sha {
                    pin_issues.push(format!(
                        "workflow SHA pin comment `{found_ver}` is behind current binary `{DEFAULT_ACTION_REF}`"
                    ));
                } else {
                    pin_issues.push(format!(
                        "workflow pins `{found_ver}` which is behind current binary `{DEFAULT_ACTION_REF}`"
                    ));
                }
            } else if newer_than_binary {
                let found_ver = effective_ver
                    .as_ref()
                    .map_or("newer version", |v| v.raw.as_str());
                pin_issues.push(format!(
                    "workflow targets `{found_ver}`, which is newer than local binary `{DEFAULT_ACTION_REF}`"
                ));
            }

            if !uses.is_full_sha {
                if let (Some(repo_str), Some(ref_str)) = (&safe_repo, &safe_ref) {
                    pin_issues.push(format!(
                        "replace `{repo_str}@{ref_str}` in `{WORKFLOW_RELATIVE_PATH}` with a full commit SHA before enabling in production"
                    ));
                } else if safe_ref.is_some() {
                    pin_issues.push(format!(
                        "pin the `secondchair` action in `{WORKFLOW_RELATIVE_PATH}` to a full commit SHA before enabling in production"
                    ));
                }
            }
            if let Some(co) = checkout_uses
                && !co.is_full_sha
            {
                if is_safe_checkout_ref(&co.git_ref) {
                    pin_issues.push(format!(
                        "replace `{DEFAULT_CHECKOUT_ACTION}@{}` in `{WORKFLOW_RELATIVE_PATH}` with a full commit SHA before enabling in production",
                        co.git_ref
                    ));
                } else {
                    pin_issues.push(format!(
                        "pin `{DEFAULT_CHECKOUT_ACTION}` in `{WORKFLOW_RELATIVE_PATH}` to a full commit SHA before enabling in production"
                    ));
                }
            }

            let check = if pin_issues.is_empty() {
                let ver_suffix = annotated
                    .as_ref()
                    .map_or_else(String::new, |v| format!(" ({})", v.raw));
                let target_desc = if checkout_uses.is_some() {
                    format!("`{DEFAULT_CHECKOUT_ACTION}` and `secondchair`{ver_suffix}")
                } else {
                    format!("`secondchair`{ver_suffix}")
                };
                DoctorCheck {
                    id: "repo.workflow_pins",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Pass,
                    message: format!(
                        "`{WORKFLOW_RELATIVE_PATH}` pins {target_desc} to full commit SHAs"
                    ),
                    hint: None,
                }
            } else {
                for issue in &pin_issues {
                    warnings.push(issue.clone());
                }
                DoctorCheck {
                    id: "repo.workflow_pins",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Warn,
                    message: pin_issues.join("; "),
                    hint: Some(
                        "pin action references to full commit SHAs matching the target release"
                            .to_owned(),
                    ),
                }
            };

            (
                safe_repo,
                safe_ref,
                uses.is_full_sha,
                annotated.map(|v| v.raw),
                stale,
                check,
            )
        }
        None => {
            let msg = format!(
                "could not locate a `secondchair` action `uses:` step in `{WORKFLOW_RELATIVE_PATH}`"
            );
            warnings.push(msg.clone());
            (
                None,
                None,
                false,
                None,
                false,
                DoctorCheck {
                    id: "repo.workflow_pins",
                    section: DoctorSection::Repo,
                    status: DoctorStatus::Warn,
                    message: msg,
                    hint: None,
                },
            )
        }
    };
    checks.push(pin_check);

    let report = DoctorWorkflowReport {
        path: WORKFLOW_RELATIVE_PATH.to_owned(),
        exists: true,
        parsed: true,
        managed,
        symlink_refused: false,
        template_version: scanned.template_version,
        current_template_version: WORKFLOW_TEMPLATE_VERSION,
        trigger_mode,
        action_repo,
        action_ref,
        action_pinned_to_sha,
        action_annotated_version,
        action_pin_stale,
        expected_version_tag: DEFAULT_ACTION_REF,
        checkout_pinned_to_sha,
        lint,
    };
    (report, checks, warnings)
}

fn infer_trigger_mode(scanned: &ScannedWorkflow) -> Option<WorkflowTriggerMode> {
    match (
        scanned.on_events.contains("pull_request"),
        scanned.on_events.contains("pull_request_target"),
    ) {
        (true, false) => Some(WorkflowTriggerMode::PullRequest),
        (false, true) => Some(WorkflowTriggerMode::PullRequestTarget),
        _ => None,
    }
}

async fn inspect_remote(
    repo: &RepoSlug,
    pr: Option<PrNumber>,
    repo_cfg: Option<&RepoConfig>,
    remote_skip_reason: Option<&'static str>,
    env: &dyn EnvLookup,
    clock: Arc<dyn Clock>,
    #[cfg(any(test, feature = "test-support"))] overrides: Option<&TestEndpointOverrides>,
) -> (DoctorRemoteSection, Vec<DoctorCheck>) {
    let variable_name = repo_cfg
        .map_or(DEFAULT_STATE_VARIABLE_NAME, |c| {
            c.state.variable_name.as_str()
        })
        .to_owned();
    let max_bytes = repo_cfg.map_or(DEFAULT_MAX_BYTES, |c| c.state.max_bytes);
    let reserve_headroom_bytes = repo_cfg.map_or(DEFAULT_RESERVE_HEADROOM_BYTES, |c| {
        c.state.reserve_headroom_bytes
    });
    let reserve_limit_bytes = max_bytes.saturating_sub(reserve_headroom_bytes);

    let empty_state = DoctorRemoteStateReport {
        variable_name: variable_name.clone(),
        reachable: false,
        exists: false,
        schema_valid: false,
        schema_version: None,
        revision: None,
        repository_id: None,
        state_bytes: 0,
        max_bytes,
        reserve_limit_bytes,
        utilization_pct: 0,
        budget_tier: None,
        pending_dispatches: 0,
        ledger_entries: 0,
    };

    if let Some(reason) = remote_skip_reason {
        let skipped = DoctorTokenProbe {
            present: false,
            status: DoctorStatus::Skip,
            detail: Some(reason.to_owned()),
        };
        let section = DoctorRemoteSection {
            repo: repo.clone(),
            pr,
            read_token_present: false,
            write_token_present: false,
            pr_read_probe: skipped.clone(),
            checks_read_probe: skipped.clone(),
            write_identity_probe: skipped,
            state: empty_state,
        };
        return (
            section,
            vec![DoctorCheck {
                id: "remote.probes",
                section: DoctorSection::Remote,
                status: DoctorStatus::Skip,
                message: reason.to_owned(),
                hint: None,
            }],
        );
    }

    let gh_cfg = match build_remote_github_config(
        repo_cfg,
        clock,
        #[cfg(any(test, feature = "test-support"))]
        overrides,
    ) {
        Ok(cfg) => cfg.with_max_pages(1),
        Err(err) => {
            let skipped = DoctorTokenProbe {
                present: false,
                status: DoctorStatus::Skip,
                detail: Some("invalid GitHub client config".to_owned()),
            };
            let section = DoctorRemoteSection {
                repo: repo.clone(),
                pr,
                read_token_present: false,
                write_token_present: false,
                pr_read_probe: skipped.clone(),
                checks_read_probe: skipped.clone(),
                write_identity_probe: skipped,
                state: empty_state,
            };
            return (
                section,
                vec![DoctorCheck {
                    id: "remote.config",
                    section: DoctorSection::Remote,
                    status: DoctorStatus::Fail,
                    message: err.to_string(),
                    hint: None,
                }],
            );
        }
    };

    let mut checks = Vec::new();

    // --- 3a. GITHUB_TOKEN read-only PR & Checks API probes ---
    let mut read_token_present = false;
    let mut discovered_pr = None;
    let (pr_read_probe, checks_read_probe) = match read_github_token(env, GITHUB_READ_TOKEN_ENV) {
        Ok(read_token) => {
            read_token_present = true;
            match GitHubReadHttpClient::new(&gh_cfg, &read_token) {
                Ok(client) => {
                    let pr_probe = match pr {
                        Some(pr_num) => match client.get_pull_request(repo, pr_num).await {
                            Ok(info) => {
                                discovered_pr = Some(info);
                                let detail = format!(
                                    "PR read endpoint reachable on `{repo}` PR #{pr_num} (note: public repositories allow unauthenticated reads and do not prove explicit `Pull requests: read` token scope)"
                                );
                                checks.push(DoctorCheck {
                                    id: "remote.pr_read",
                                    section: DoctorSection::Remote,
                                    status: DoctorStatus::Pass,
                                    message: detail.clone(),
                                    hint: None,
                                });
                                DoctorTokenProbe {
                                    present: true,
                                    status: DoctorStatus::Pass,
                                    detail: Some(detail),
                                }
                            }
                            Err(err) => {
                                let (msg, hint) = format_pr_probe_error(repo, Some(pr_num), &err);
                                checks.push(DoctorCheck {
                                    id: "remote.pr_read",
                                    section: DoctorSection::Remote,
                                    status: DoctorStatus::Fail,
                                    message: msg.clone(),
                                    hint,
                                });
                                DoctorTokenProbe {
                                    present: true,
                                    status: DoctorStatus::Fail,
                                    detail: Some(msg),
                                }
                            }
                        },
                        None => match client.probe_latest_pull_request(repo).await {
                            Ok(Some(info)) => {
                                let pr_num = info.number;
                                discovered_pr = Some(info);
                                let detail = format!(
                                    "PR read endpoint reachable on `{repo}` (sampled PR #{pr_num}; note: public repositories allow unauthenticated reads and do not prove explicit `Pull requests: read` token scope)"
                                );
                                checks.push(DoctorCheck {
                                    id: "remote.pr_read",
                                    section: DoctorSection::Remote,
                                    status: DoctorStatus::Pass,
                                    message: detail.clone(),
                                    hint: None,
                                });
                                DoctorTokenProbe {
                                    present: true,
                                    status: DoctorStatus::Pass,
                                    detail: Some(detail),
                                }
                            }
                            Ok(None) => {
                                let detail = format!(
                                    "PR read endpoint reachable on `{repo}` (no pull requests found yet; note: public repositories allow unauthenticated reads and do not prove explicit `Pull requests: read` token scope)"
                                );
                                checks.push(DoctorCheck {
                                    id: "remote.pr_read",
                                    section: DoctorSection::Remote,
                                    status: DoctorStatus::Pass,
                                    message: detail.clone(),
                                    hint: None,
                                });
                                DoctorTokenProbe {
                                    present: true,
                                    status: DoctorStatus::Pass,
                                    detail: Some(detail),
                                }
                            }
                            Err(err) => {
                                let (msg, hint) = format_pr_probe_error(repo, None, &err);
                                checks.push(DoctorCheck {
                                    id: "remote.pr_read",
                                    section: DoctorSection::Remote,
                                    status: DoctorStatus::Fail,
                                    message: msg.clone(),
                                    hint,
                                });
                                DoctorTokenProbe {
                                    present: true,
                                    status: DoctorStatus::Fail,
                                    detail: Some(msg),
                                }
                            }
                        },
                    };

                    let checks_probe = if let Some(ref info) = discovered_pr {
                        match client.list_check_runs(repo, &info.head_sha, None).await {
                            Ok(_) => {
                                let detail = format!(
                                    "Checks API read endpoint reachable on `{repo}` PR #{} (note: public repositories allow read access without proving private `Checks: read` scope)",
                                    info.number
                                );
                                checks.push(DoctorCheck {
                                    id: "remote.checks_read",
                                    section: DoctorSection::Remote,
                                    status: DoctorStatus::Pass,
                                    message: detail.clone(),
                                    hint: None,
                                });
                                DoctorTokenProbe {
                                    present: true,
                                    status: DoctorStatus::Pass,
                                    detail: Some(detail),
                                }
                            }
                            Err(err) => {
                                let (msg, hint) =
                                    format_checks_probe_error(repo, info.number, &err);
                                checks.push(DoctorCheck {
                                    id: "remote.checks_read",
                                    section: DoctorSection::Remote,
                                    status: DoctorStatus::Fail,
                                    message: msg.clone(),
                                    hint,
                                });
                                DoctorTokenProbe {
                                    present: true,
                                    status: DoctorStatus::Fail,
                                    detail: Some(msg),
                                }
                            }
                        }
                    } else {
                        let detail =
                            "skipped `Checks: read` probe (no pull request commit SHA available)"
                                .to_owned();
                        checks.push(DoctorCheck {
                            id: "remote.checks_read",
                            section: DoctorSection::Remote,
                            status: DoctorStatus::Skip,
                            message: detail.clone(),
                            hint: Some(
                                "pass `--pr <number>` to probe `Checks: read` directly".to_owned(),
                            ),
                        });
                        DoctorTokenProbe {
                            present: true,
                            status: DoctorStatus::Skip,
                            detail: Some(detail),
                        }
                    };

                    (pr_probe, checks_probe)
                }
                Err(err) => {
                    let msg = format!("`{GITHUB_READ_TOKEN_ENV}` error: {err}");
                    checks.push(DoctorCheck {
                        id: "remote.read_token",
                        section: DoctorSection::Remote,
                        status: DoctorStatus::Fail,
                        message: msg.clone(),
                        hint: None,
                    });
                    let fail_probe = DoctorTokenProbe {
                        present: true,
                        status: DoctorStatus::Fail,
                        detail: Some(msg),
                    };
                    (
                        fail_probe,
                        DoctorTokenProbe {
                            present: true,
                            status: DoctorStatus::Skip,
                            detail: None,
                        },
                    )
                }
            }
        }
        Err(CliError::MissingAuthToken { .. }) => {
            let status = if pr.is_some() {
                DoctorStatus::Fail
            } else {
                DoctorStatus::Warn
            };
            let msg = if pr.is_some() {
                format!(
                    "missing or empty `{GITHUB_READ_TOKEN_ENV}`; required for `--pr` read-only PR and Checks API probes"
                )
            } else {
                format!(
                    "`{GITHUB_READ_TOKEN_ENV}` is not set; skipped read-only PR and Checks API scope probes"
                )
            };
            checks.push(DoctorCheck {
                id: "remote.read_token",
                section: DoctorSection::Remote,
                status,
                message: msg.clone(),
                hint: Some(
                    "export `GITHUB_TOKEN` (built-in Actions token or classic token with repo/checks read) to verify `Pull requests: read` and `Checks: read`"
                        .to_owned(),
                ),
            });
            (
                DoctorTokenProbe {
                    present: false,
                    status,
                    detail: Some(msg),
                },
                DoctorTokenProbe {
                    present: false,
                    status: DoctorStatus::Skip,
                    detail: None,
                },
            )
        }
        Err(err) => {
            read_token_present = true;
            let msg = format!("`{GITHUB_READ_TOKEN_ENV}` rejected: {err}");
            checks.push(DoctorCheck {
                id: "remote.read_token",
                section: DoctorSection::Remote,
                status: DoctorStatus::Fail,
                message: msg.clone(),
                hint: None,
            });
            (
                DoctorTokenProbe {
                    present: true,
                    status: DoctorStatus::Fail,
                    detail: Some(msg),
                },
                DoctorTokenProbe {
                    present: true,
                    status: DoctorStatus::Skip,
                    detail: None,
                },
            )
        }
    };

    // --- 3b. SECONDCHAIR_GITHUB_TOKEN read-only state & identity probes ---
    let mut write_token_present = false;
    let mut state_report = empty_state;
    let write_identity_probe = match read_github_token(env, GITHUB_WRITE_TOKEN_ENV) {
        Ok(write_token) => {
            write_token_present = true;
            match GitHubWriteHttpClient::new(&gh_cfg, &write_token) {
                Ok(client) => {
                    // Strictly read-only GET of `SECONDCHAIR_STATE`.
                    match client.get_actions_variable(repo, &variable_name).await {
                        Ok(var) => {
                            let state_bytes = var.value.len();
                            let utilization_pct = compute_utilization_pct(state_bytes, max_bytes);
                            let tier = classify_state_budget_tier(
                                true,
                                state_bytes,
                                max_bytes,
                                reserve_limit_bytes,
                            );
                            state_report.reachable = true;
                            state_report.exists = true;
                            state_report.state_bytes = state_bytes;
                            state_report.utilization_pct = utilization_pct;
                            state_report.budget_tier = Some(tier);

                            match PrState::from_json_str(&var.value) {
                                Ok(parsed) => {
                                    state_report.schema_valid = true;
                                    state_report.schema_version = Some(parsed.schema_version);
                                    state_report.revision = Some(parsed.revision);
                                    state_report.repository_id = Some(parsed.repository_id);
                                    state_report.pending_dispatches =
                                        parsed.pending_dispatches.len();
                                    state_report.ledger_entries = parsed.attempt_ledger.len();

                                    if let Some(ref pr_info) = discovered_pr
                                        && parsed.revision > 0
                                        && parsed.repository_id != pr_info.repo_id
                                    {
                                        checks.push(DoctorCheck {
                                            id: "remote.state_variable",
                                            section: DoctorSection::Remote,
                                            status: DoctorStatus::Fail,
                                            message: format!(
                                                "`{variable_name}` repository_id ({}) does not match `{repo}` ({})",
                                                parsed.repository_id, pr_info.repo_id
                                            ),
                                            hint: Some(
                                                "verify the variable was not copied from another repository"
                                                    .to_owned(),
                                            ),
                                        });
                                    } else {
                                        checks.push(DoctorCheck {
                                            id: "remote.state_variable",
                                            section: DoctorSection::Remote,
                                            status: DoctorStatus::Pass,
                                            message: format!(
                                                "`{variable_name}` is reachable and schema v{} valid (rev {}, {} pending, {} ledger)",
                                                parsed.schema_version,
                                                parsed.revision,
                                                parsed.pending_dispatches.len(),
                                                parsed.attempt_ledger.len(),
                                            ),
                                            hint: None,
                                        });
                                    }
                                }
                                Err(err) => {
                                    state_report.schema_valid = false;
                                    checks.push(DoctorCheck {
                                        id: "remote.state_variable",
                                        section: DoctorSection::Remote,
                                        status: DoctorStatus::Fail,
                                        message: format!(
                                            "`{variable_name}` is reachable ({state_bytes} bytes), but failed schema validation: {err}"
                                        ),
                                        hint: Some(
                                            "inspect the GitHub Actions repository variable for manual edits or corruption"
                                                .to_owned(),
                                        ),
                                    });
                                }
                            }

                            checks.push(build_budget_tier_check(
                                &variable_name,
                                tier,
                                state_bytes,
                                max_bytes,
                                reserve_limit_bytes,
                                utilization_pct,
                            ));
                        }
                        Err(GitHubError::NotFound) => {
                            // GitHub returns 404 both when the variable does not exist yet
                            // and when a token lacks access to a private repository or
                            // `Actions variables`. Verify collection access read-only before
                            // reporting the variable as absent and healthy.
                            match client.probe_actions_variables_access(repo).await {
                                Ok(()) => {
                                    state_report.reachable = true;
                                    state_report.exists = false;
                                    state_report.schema_valid = true;
                                    state_report.budget_tier = Some(StateBudgetTier::Empty);
                                    checks.push(DoctorCheck {
                                        id: "remote.state_variable",
                                        section: DoctorSection::Remote,
                                        status: DoctorStatus::Pass,
                                        message: format!(
                                            "`{variable_name}` does not exist yet on `{repo}` (`Actions variables` read access verified; created automatically on first CI write)"
                                        ),
                                        hint: None,
                                    });
                                    checks.push(build_budget_tier_check(
                                        &variable_name,
                                        StateBudgetTier::Empty,
                                        0,
                                        max_bytes,
                                        reserve_limit_bytes,
                                        0,
                                    ));
                                }
                                Err(GitHubError::NotFound) => {
                                    checks.push(DoctorCheck {
                                        id: "remote.state_variable",
                                        section: DoctorSection::Remote,
                                        status: DoctorStatus::Fail,
                                        message: format!(
                                            "HTTP 404 accessing Actions variables on `{repo}`: repository not found or `{GITHUB_WRITE_TOKEN_ENV}` lacks repository / `Actions variables` access"
                                        ),
                                        hint: Some(
                                            "verify `--repo` spelling and grant `Variables: read and write` on this repository to `SECONDCHAIR_GITHUB_TOKEN`"
                                                .to_owned(),
                                        ),
                                    });
                                }
                                Err(err) => {
                                    let (msg, hint) =
                                        format_state_var_error(&variable_name, repo, &err);
                                    checks.push(DoctorCheck {
                                        id: "remote.state_variable",
                                        section: DoctorSection::Remote,
                                        status: DoctorStatus::Fail,
                                        message: msg,
                                        hint,
                                    });
                                }
                            }
                        }
                        Err(err) => {
                            let (msg, hint) = format_state_var_error(&variable_name, repo, &err);
                            checks.push(DoctorCheck {
                                id: "remote.state_variable",
                                section: DoctorSection::Remote,
                                status: DoctorStatus::Fail,
                                message: msg,
                                hint,
                            });
                        }
                    }

                    // Strictly read-only `GET /user` to detect PAT vs GitHub App token.
                    let has_trusted_authors =
                        repo_cfg.is_some_and(|c| !c.routing.trusted_marker_authors.is_empty());
                    match client.get_authenticated_user().await {
                        Ok(user) if user.user_type == "User" && !user.login.trim().is_empty() => {
                            let detail = "authenticated PAT user identity verified via `GET /user`"
                                .to_owned();
                            checks.push(DoctorCheck {
                                id: "remote.write_identity",
                                section: DoctorSection::Remote,
                                status: DoctorStatus::Pass,
                                message: detail.clone(),
                                hint: None,
                            });
                            DoctorTokenProbe {
                                present: true,
                                status: DoctorStatus::Pass,
                                detail: Some(detail),
                            }
                        }
                        Ok(_) => {
                            let detail =
                                "authenticated identity is not a standard GitHub user; verify `routing.trusted_marker_authors`"
                                    .to_owned();
                            checks.push(DoctorCheck {
                                id: "remote.write_identity",
                                section: DoctorSection::Remote,
                                status: DoctorStatus::Warn,
                                message: detail.clone(),
                                hint: None,
                            });
                            DoctorTokenProbe {
                                present: true,
                                status: DoctorStatus::Warn,
                                detail: Some(detail),
                            }
                        }
                        Err(GitHubError::Forbidden { .. }) => {
                            if has_trusted_authors {
                                let detail = "`GET /user` returned HTTP 403 (expected for GitHub App tokens); `routing.trusted_marker_authors` is configured".to_owned();
                                checks.push(DoctorCheck {
                                    id: "remote.write_identity",
                                    section: DoctorSection::Remote,
                                    status: DoctorStatus::Pass,
                                    message: detail.clone(),
                                    hint: None,
                                });
                                DoctorTokenProbe {
                                    present: true,
                                    status: DoctorStatus::Pass,
                                    detail: Some(detail),
                                }
                            } else {
                                let detail = "`GET /user` returned HTTP 403 (typical for GitHub App installation tokens) and `routing.trusted_marker_authors` is empty".to_owned();
                                checks.push(DoctorCheck {
                                    id: "remote.write_identity",
                                    section: DoctorSection::Remote,
                                    status: DoctorStatus::Warn,
                                    message: detail.clone(),
                                    hint: Some(
                                        "set `routing.trusted_marker_authors = [\"<app>[bot]\"]` in `.secondchair.toml` so comment markers are trusted"
                                            .to_owned(),
                                    ),
                                });
                                DoctorTokenProbe {
                                    present: true,
                                    status: DoctorStatus::Warn,
                                    detail: Some(detail),
                                }
                            }
                        }
                        Err(GitHubError::Unauthorized) => {
                            let detail = format!(
                                "`{GITHUB_WRITE_TOKEN_ENV}` failed authentication (HTTP 401 Unauthorized)"
                            );
                            checks.push(DoctorCheck {
                                id: "remote.write_identity",
                                section: DoctorSection::Remote,
                                status: DoctorStatus::Fail,
                                message: detail.clone(),
                                hint: None,
                            });
                            DoctorTokenProbe {
                                present: true,
                                status: DoctorStatus::Fail,
                                detail: Some(detail),
                            }
                        }
                        Err(err) => {
                            let detail = format!("`GET /user` identity probe unavailable: {err}");
                            checks.push(DoctorCheck {
                                id: "remote.write_identity",
                                section: DoctorSection::Remote,
                                status: DoctorStatus::Warn,
                                message: detail.clone(),
                                hint: None,
                            });
                            DoctorTokenProbe {
                                present: true,
                                status: DoctorStatus::Warn,
                                detail: Some(detail),
                            }
                        }
                    }
                }
                Err(err) => {
                    let msg = format!("`{GITHUB_WRITE_TOKEN_ENV}` error: {err}");
                    checks.push(DoctorCheck {
                        id: "remote.write_token",
                        section: DoctorSection::Remote,
                        status: DoctorStatus::Fail,
                        message: msg.clone(),
                        hint: None,
                    });
                    DoctorTokenProbe {
                        present: true,
                        status: DoctorStatus::Fail,
                        detail: Some(msg),
                    }
                }
            }
        }
        Err(CliError::MissingAuthToken { .. }) => {
            let msg = format!(
                "missing or empty `{GITHUB_WRITE_TOKEN_ENV}`; required to read `{variable_name}` and verify write-token identity"
            );
            checks.push(DoctorCheck {
                id: "remote.write_token",
                section: DoctorSection::Remote,
                status: DoctorStatus::Fail,
                message: msg.clone(),
                hint: Some(
                    "export `SECONDCHAIR_GITHUB_TOKEN` (fine-grained PAT or GitHub App token with Variables, Issues, and Pull requests read/write)"
                        .to_owned(),
                ),
            });
            DoctorTokenProbe {
                present: false,
                status: DoctorStatus::Fail,
                detail: Some(msg),
            }
        }
        Err(err) => {
            write_token_present = true;
            let msg = format!("`{GITHUB_WRITE_TOKEN_ENV}` rejected: {err}");
            checks.push(DoctorCheck {
                id: "remote.write_token",
                section: DoctorSection::Remote,
                status: DoctorStatus::Fail,
                message: msg.clone(),
                hint: None,
            });
            DoctorTokenProbe {
                present: true,
                status: DoctorStatus::Fail,
                detail: Some(msg),
            }
        }
    };

    let section = DoctorRemoteSection {
        repo: repo.clone(),
        pr,
        read_token_present,
        write_token_present,
        pr_read_probe,
        checks_read_probe,
        write_identity_probe,
        state: state_report,
    };
    (section, checks)
}

fn format_pr_probe_error(
    repo: &RepoSlug,
    pr: Option<PrNumber>,
    err: &GitHubError,
) -> (String, Option<String>) {
    let target = match pr {
        Some(n) => format!("`{repo}` PR #{n}"),
        None => format!("`{repo}` pull requests"),
    };
    match err {
        GitHubError::Forbidden { hint } => (
            format!("HTTP 403 reading {target}: {hint}"),
            Some("grant `Pull requests: read` (and `Contents: read`) on `GITHUB_TOKEN`".to_owned()),
        ),
        GitHubError::Unauthorized => (
            format!("HTTP 401 reading {target}: `{GITHUB_READ_TOKEN_ENV}` authentication failed"),
            Some("check that `GITHUB_TOKEN` is valid and not expired".to_owned()),
        ),
        GitHubError::NotFound => (
            format!(
                "HTTP 404 reading {target}: resource not found or token lacks repository access"
            ),
            None,
        ),
        other => (format!("failed reading {target}: {other}"), None),
    }
}

fn format_checks_probe_error(
    repo: &RepoSlug,
    pr: PrNumber,
    err: &GitHubError,
) -> (String, Option<String>) {
    match err {
        GitHubError::Forbidden { hint } => (
            format!("HTTP 403 reading check runs for `{repo}` PR #{pr}: {hint}"),
            Some(
                "ensure the workflow grants `checks: read` to built-in `GITHUB_TOKEN` (fine-grained PATs cannot call the Checks API)"
                    .to_owned(),
            ),
        ),
        GitHubError::Unauthorized => (
            format!(
                "HTTP 401 reading check runs for `{repo}` PR #{pr}: `{GITHUB_READ_TOKEN_ENV}` authentication failed"
            ),
            None,
        ),
        other => (
            format!("failed reading check runs for `{repo}` PR #{pr}: {other}"),
            None,
        ),
    }
}

fn format_state_var_error(
    variable_name: &str,
    repo: &RepoSlug,
    err: &GitHubError,
) -> (String, Option<String>) {
    match err {
        GitHubError::Forbidden { hint } => (
            format!("HTTP 403 reading Actions variable `{variable_name}` on `{repo}`: {hint}"),
            Some(
                "grant `Variables: read and write` (plus `Issues: read and write` and `Pull requests: read and write`) to `SECONDCHAIR_GITHUB_TOKEN`"
                    .to_owned(),
            ),
        ),
        GitHubError::Unauthorized => (
            format!(
                "HTTP 401 reading Actions variable `{variable_name}` on `{repo}`: `{GITHUB_WRITE_TOKEN_ENV}` authentication failed"
            ),
            Some("check that `SECONDCHAIR_GITHUB_TOKEN` is valid and not expired".to_owned()),
        ),
        other => (
            format!("failed reading Actions variable `{variable_name}` on `{repo}`: {other}"),
            None,
        ),
    }
}

fn build_budget_tier_check(
    variable_name: &str,
    tier: StateBudgetTier,
    state_bytes: usize,
    max_bytes: usize,
    reserve_limit_bytes: usize,
    utilization_pct: u16,
) -> DoctorCheck {
    let (status, tier_label, hint) = match tier {
        StateBudgetTier::Empty => (DoctorStatus::Pass, "empty", None),
        StateBudgetTier::Healthy => (DoctorStatus::Pass, "healthy", None),
        StateBudgetTier::Elevated => (
            DoctorStatus::Warn,
            "elevated",
            Some(
                "state usage is above 70%; compaction will trim old timestamps and ledger entries as needed"
                    .to_owned(),
            ),
        ),
        StateBudgetTier::NearLimit => (
            DoctorStatus::Warn,
            "near_limit",
            Some(format!(
                "state usage is approaching the {reserve_limit_bytes}-byte reserve limit ({max_bytes}-byte max); consider lowering `state.ledger_ttl_days` or `state.max_ledger_entries`"
            )),
        ),
        StateBudgetTier::OverBudget => (
            DoctorStatus::Fail,
            "over_budget",
            Some(format!(
                "state size ({state_bytes} bytes) exceeds configured `state.max_bytes` ({max_bytes} bytes); inspect pending receipts or raise `state.max_bytes` (up to 48000)"
            )),
        ),
    };
    DoctorCheck {
        id: "remote.state_budget",
        section: DoctorSection::Remote,
        status,
        message: format!(
            "`{variable_name}` budget tier `{tier_label}`: {state_bytes}/{max_bytes} bytes ({utilization_pct}%, reserve limit {reserve_limit_bytes} bytes)"
        ),
        hint,
    }
}

const fn kind_label(kind: ProviderKind) -> &'static str {
    match kind {
        ProviderKind::CodeRabbit => "coderabbit",
        ProviderKind::CodeRabbitCli => "coderabbit-cli",
        ProviderKind::AgyCli => "agy-cli",
        ProviderKind::GreptileCli => "greptile-cli",
        ProviderKind::Greptile => "greptile",
        ProviderKind::Cubic => "cubic",
        ProviderKind::Sourcery => "sourcery",
        ProviderKind::Command => "command",
    }
}

const fn status_tag(status: DoctorStatus) -> &'static str {
    match status {
        DoctorStatus::Pass => "PASS",
        DoctorStatus::Warn => "WARN",
        DoctorStatus::Fail => "FAIL",
        DoctorStatus::Skip => "SKIP",
    }
}

/// Renders a [`DoctorReport`] as a structured, secret-free human report on `out`.
pub fn write_human_doctor<W: Write>(
    out: &mut W,
    report: &DoctorReport,
    quiet: bool,
) -> io::Result<()> {
    writeln!(out, "secondchair doctor (v{})", report.version)?;

    for (section, header) in [
        (DoctorSection::Local, "Local".to_owned()),
        (
            DoctorSection::Repo,
            format!("Repository ({})", report.repo.repo_root),
        ),
        (
            DoctorSection::Remote,
            report
                .remote
                .as_ref()
                .map_or_else(|| "Remote".to_owned(), |r| format!("Remote ({})", r.repo)),
        ),
    ] {
        let section_checks: Vec<&DoctorCheck> = report
            .checks
            .iter()
            .filter(|c| c.section == section)
            .collect();
        if section_checks.is_empty() {
            continue;
        }
        writeln!(out)?;
        writeln!(out, "{header}:")?;
        for check in section_checks {
            writeln!(
                out,
                "  [{}] {}: {}",
                status_tag(check.status),
                check.id,
                check.message
            )?;
            if !quiet && let Some(ref hint) = check.hint {
                writeln!(out, "         hint: {hint}")?;
            }
            if !quiet && check.id == "repo.sync" {
                for warning in &report.repo.sync.warnings {
                    writeln!(out, "         warning: {warning}")?;
                }
            }
            if !quiet && check.id == "repo.native_auto_review" {
                for finding in &report.repo.native_auto_review_findings {
                    writeln!(
                        out,
                        "         finding ({}): {}",
                        finding.path, finding.message
                    )?;
                }
            }
            if !quiet && check.id == "repo.workflow_lint" && report.repo.workflow.lint.len() > 1 {
                for finding in report.repo.workflow.lint.iter().skip(1) {
                    writeln!(out, "         lint: {}", finding.message)?;
                }
            }
        }
    }

    writeln!(out)?;
    writeln!(
        out,
        "Summary: {} passed, {} warning(s), {} failed, {} skipped",
        report.summary.pass, report.summary.warn, report.summary.fail, report.summary.skip
    )?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_tier_boundaries_match_integer_thresholds() {
        // Default 44_000 max, 41_952 reserve limit.
        assert_eq!(
            classify_state_budget_tier(false, 0, 44_000, 41_952),
            StateBudgetTier::Empty
        );
        assert_eq!(
            classify_state_budget_tier(true, 0, 44_000, 41_952),
            StateBudgetTier::Healthy
        );
        assert_eq!(
            classify_state_budget_tier(true, 30_799, 44_000, 41_952),
            StateBudgetTier::Healthy
        );
        assert_eq!(
            classify_state_budget_tier(true, 30_800, 44_000, 41_952),
            StateBudgetTier::Elevated
        );
        assert_eq!(
            classify_state_budget_tier(true, 37_399, 44_000, 41_952),
            StateBudgetTier::Elevated
        );
        assert_eq!(
            classify_state_budget_tier(true, 37_400, 44_000, 41_952),
            StateBudgetTier::NearLimit
        );
        assert_eq!(
            classify_state_budget_tier(true, 44_000, 44_000, 41_952),
            StateBudgetTier::NearLimit
        );
        assert_eq!(
            classify_state_budget_tier(true, 44_001, 44_000, 41_952),
            StateBudgetTier::OverBudget
        );
        // Custom high headroom: reserve_limit < 85% triggers NearLimit at reserve_limit + 1.
        assert_eq!(
            classify_state_budget_tier(true, 7_600, 10_000, 7_501),
            StateBudgetTier::NearLimit
        );
    }

    #[test]
    fn semver_tag_comparison_and_comment_extraction() {
        let v020 = parse_semver_tag("v0.2.0").unwrap();
        let v030_alpha1 = parse_semver_tag("v0.3.0-alpha.1").unwrap();
        let v030_alpha2 = parse_semver_tag("v0.3.0-alpha.2").unwrap();
        let v030_alpha10 = parse_semver_tag("v0.3.0-alpha.10").unwrap();
        let v030 = parse_semver_tag("v0.3.0").unwrap();
        assert!(v020 < v030_alpha1);
        assert!(v030_alpha1 < v030_alpha2);
        assert!(v030_alpha2 < v030_alpha10);
        assert!(v030_alpha10 < v030);

        assert_eq!(
            extract_semver_tag_from_comment("v0.2.0"),
            Some(v020.clone())
        );
        assert_eq!(
            extract_semver_tag_from_comment("pinned release (v0.2.0); updated"),
            Some(v020)
        );
        assert_eq!(
            extract_semver_tag_from_comment("pin to full commit SHA in production"),
            None
        );

        // `Eq` and `Ord` consistency (even with leading zeros and values > u64::MAX).
        let leading_zero = parse_semver_tag("v01.0.0-01").unwrap();
        let canonical = parse_semver_tag("v1.0.0-1").unwrap();
        assert_eq!(leading_zero.cmp(&canonical), std::cmp::Ordering::Equal);
        assert_eq!(leading_zero, canonical);

        let huge_a = parse_semver_tag("v99999999999999999999999999.0.0").unwrap();
        let huge_b = parse_semver_tag("v100000000000000000000000000.0.0").unwrap();
        assert!(huge_a < huge_b);
        assert!(is_valid_action_ref("v99999999999999999999999999.0.0"));
    }

    #[test]
    fn version_line_sanitization_strips_ansi_and_redacts_secrets() {
        let needles = vec![
            "super_secret_token_999".to_owned(),
            "multiline_part1\nmultiline_part2".to_owned(),
        ];
        let raw = "\n\x1b[32mtool 1.2.3 key=super_secret_token_999\x1b[0m\nsecond line\n";
        let sanitized = extract_sanitized_version_line(raw, &needles).unwrap();
        assert_eq!(sanitized, "tool 1.2.3 key=[REDACTED]");
        assert!(!sanitized.contains("super_secret_token_999"));

        // Multiline secret spanning line 1 -> line 2 must be redacted BEFORE splitting lines.
        let multiline_raw = "tool 1.2.3 multiline_part1\nmultiline_part2 suffix\n";
        let multiline_sanitized = extract_sanitized_version_line(multiline_raw, &needles).unwrap();
        assert_eq!(multiline_sanitized, "tool 1.2.3 [REDACTED] suffix");
        assert!(!multiline_sanitized.contains("multiline_part1"));
        assert!(!multiline_sanitized.contains("multiline_part2"));
    }
}
