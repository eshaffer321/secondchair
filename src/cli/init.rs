//! `secondchair init` starter config and GitHub Actions workflow generator (`04 §4–§5`).
//!
//! Writes `.secondchair.toml` and (unless `--no-workflow`)
//! `.github/workflows/secondchair.yml` under the repository root, or—when
//! `--config <path>` is supplied—preserves the selected validated repository
//! config and renders `.github/workflows/secondchair.yml` from it:
//! - Refuses to overwrite existing targets unless `--force` is passed (exit `3`)
//!   **before** writing any file or creating `.github/workflows`.
//! - Refuses symlinked targets and symlinked `.github` / `.github/workflows`
//!   parent directories (exit `3`), recording Unix `(dev, ino)` identities and
//!   verifying canonical containment under `repo_root` before staging and
//!   immediately before persisting. *(Because `Cargo.toml` forbids adding
//!   `rustix/fs` dirfd primitives in Slice 1B.5, pure-`std` checks narrow but
//!   cannot eliminate a concurrent kernel pathname race between the final check
//!   and `rename`.)*
//! - Stages, sets Unix mode `0o644` (propagating errors), and calls `sync_all()`
//!   on all output temp files **before** replacing either destination. When
//!   replacing both files with `--force`, keeps a synced temp backup of the
//!   previous `.secondchair.toml` so a second-persist failure restores it on
//!   best effort (or removes a newly created `.secondchair.toml` when `!force`).
//! - Renders `state.variable_name`, bot `login`/`app.slug` allowlists, and
//!   provider API-key secret `env:` mappings directly from the validated
//!   [`RepoConfig`].
//! - Runs `plan_sync` + `apply_sync` when `config.sync.enabled` is `true`
//!   (pre-flighting every target before touching `.secondchair.toml` or
//!   `.github/workflows/secondchair.yml`, staging vendor targets and
//!   `.secondchair/sync.lock` before replacing any file, forwarding `--force`,
//!   honoring `sync.backup_on_force`, and rolling back `.secondchair.toml` and
//!   `.github/workflows/secondchair.yml` on sync failure — surfacing
//!   `InitPartialFailure` with leftover paths if a mid-flight persist fails
//!   after a vendor file or backup was already written).
//! - Runs the read-only native auto-review detector (`src/config/detect.rs`)
//!   after `sync` and surfaces any remaining findings as deduplicated warnings.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use clap::Args;
use tempfile::NamedTempFile;

use crate::cli::output::InitReport;
use crate::cli::{CliError, load_optional_user_config};
use crate::clock::{Clock, SystemClock};
use crate::compiler::lockfile::{SYNC_LOCK_RELATIVE_PATH, preflight_apply_targets};
use crate::compiler::{SyncApplyOptions, SyncPlan, apply_sync_tracking, plan_sync};
use crate::config::detect::{detect_native_auto_review_for_config, warning_messages};
use crate::config::{REPO_CONFIG_FILENAME, RepoConfig, RepoProviderConfig, resolve_local_profiles};
use crate::env::EnvLookup;
use crate::error::{ConfigError, ValidationError};
use crate::types::RepoSlug;

/// Relative path to the generated GitHub Actions workflow.
pub const WORKFLOW_RELATIVE_PATH: &str = ".github/workflows/secondchair.yml";

/// Default GitHub repository referenced in generated `.github/workflows/secondchair.yml`.
pub const DEFAULT_ACTION_REPO: &str = "eshaffer321/secondchair";

/// Default Git tag referenced in generated `.github/workflows/secondchair.yml`,
/// coupled to the CLI crate version so generated workflows stay reproducible offline.
pub const DEFAULT_ACTION_REF: &str = concat!("v", env!("CARGO_PKG_VERSION"));

/// Warning reminding operators to pin action references to full commit SHAs.
#[must_use]
pub fn workflow_pin_warning(action_repo: &str, action_ref: &str) -> String {
    if is_commit_sha(action_ref) {
        "replace `actions/checkout@v6` in `.github/workflows/secondchair.yml` with a full commit SHA before enabling in production".to_owned()
    } else {
        format!(
            "replace `{action_repo}@{action_ref}` and `actions/checkout@v6` in `.github/workflows/secondchair.yml` with full commit SHAs before enabling in production"
        )
    }
}

/// Arguments for `secondchair init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Overwrite existing `.secondchair.toml` and workflow files.
    #[arg(long)]
    pub force: bool,

    /// Write `.secondchair.toml` only; skip `.github/workflows/secondchair.yml`.
    #[arg(long)]
    pub no_workflow: bool,

    /// GitHub repository (`owner/repo`) referenced by `uses:` in the generated workflow.
    #[arg(long, value_name = "OWNER/REPO")]
    pub action_repo: Option<String>,

    /// Git tag (`vX.Y.Z` with optional prerelease) or full commit SHA (40/64 hex chars)
    /// referenced by `uses:` in the generated workflow (defaults to `v<cli-version>`).
    #[arg(long, value_name = "REF")]
    pub action_ref: Option<String>,
}

fn is_commit_sha(raw: &str) -> bool {
    matches!(raw.len(), 40 | 64)
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Matches `action.yml`'s `sha_re` and `tag_re` contracts so `init` never emits
/// a ref that `action.yml` refuses at runtime.
fn is_valid_action_ref(raw: &str) -> bool {
    if is_commit_sha(raw) {
        return true;
    }
    let Some(rest) = raw.strip_prefix('v') else {
        return false;
    };
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some()
        || [major, minor, patch]
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    match pre {
        None => true,
        Some(prerelease) => prerelease.split('.').all(|ident| {
            !ident.is_empty()
                && ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }),
    }
}

fn resolve_action_target(args: &InitArgs) -> Result<(String, String), ValidationError> {
    let repo = match args.action_repo.as_deref() {
        Some(raw) => RepoSlug::try_from(raw)
            .map_err(|_| ValidationError::InvalidActionRepo)?
            .to_string(),
        None => DEFAULT_ACTION_REPO.to_owned(),
    };
    let ref_name = match args.action_ref.as_deref() {
        Some(raw) if is_valid_action_ref(raw) => raw.to_owned(),
        Some(_) => return Err(ValidationError::InvalidActionRef),
        None => DEFAULT_ACTION_REF.to_owned(),
    };
    Ok((repo, ref_name))
}

/// Starter v0.1 `.secondchair.toml` template matching `docs/design/02-config-and-compiler.md` §3.
///
/// `[local]` is commented out by default so `secondchair run` continues to fall
/// back to the developer's `default_order` until explicitly customized.
#[must_use]
pub fn render_starter_repo_config() -> &'static str {
    r#"schema_version = 1

# Optional: select a repo-specific subset/order of profile IDs defined in your
# trusted user config (~/.config/secondchair/config.toml).
# [local]
# profiles = ["coderabbit-cli", "claude"]

[state]
variable_name = "SECONDCHAIR_STATE"
max_bytes = 44000
reserve_headroom_bytes = 2048
ledger_ttl_days = 30
max_ledger_entries = 200

[routing]
sticky_pr_provider = true
timeout_seconds = 300
hard_timeout_seconds = 900
timeout_breaker_threshold = 3
timeout_cooldown_minutes = 30
comment_marker_idempotency = true
trusted_marker_authors = []
post_exhausted_comment = false
github_api_base_url = "https://api.github.com"
github_api_version = "2026-03-10"
max_github_pages = 5

[triggers.dispatch]
on_open = true
on_synchronize = true
on_reopened = false
on_ready_for_review = true
drafts = false
forks = false
ignore_authors = ["dependabot[bot]", "renovate[bot]"]
ignore_labels = ["secondchair-ignore", "no-ai-review"]
include_base_branches = []
ignore_base_branches = []

# Ordered PR providers (index 0 = highest priority).
# v0.1 ships one trigger mode per vendor: CodeRabbit = comment, Greptile = REST API.

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
breaker_scope = "provider+author"
cooldown_minutes_fallback = 60
# check_name = "CodeRabbit"

[[providers]]
name = "greptile"
kind = "greptile"
enabled = true
api_base_url = "https://api.greptile.com"
api_key_env = "GREPTILE_API_KEY"
post_comments = true
tier = "base"
monthly_cap = 50
credits_per_dispatch = 1
reset_day = 1
cooldown_minutes_fallback = 60
"#
}

/// Renders `.github/workflows/secondchair.yml` (`04 §5`) dynamically from
/// `config` (enabled providers' bot logins, app slugs, secret env mappings,
/// and `state.variable_name`).
///
/// Contains zero `${{ ... }}` expressions inside `run:` blocks (in fact, zero
/// `run:` blocks).
#[must_use]
pub fn render_workflow(config: &RepoConfig) -> String {
    render_workflow_with_action(config, DEFAULT_ACTION_REPO, DEFAULT_ACTION_REF)
}

/// Renders `.github/workflows/secondchair.yml` targeting an explicit
/// `action_repo@action_ref` (validated by callers before writing).
#[must_use]
pub fn render_workflow_with_action(
    config: &RepoConfig,
    action_repo: &str,
    action_ref: &str,
) -> String {
    let var_name = &config.state.variable_name;

    let mut bot_logins = BTreeSet::new();
    let mut app_slugs = BTreeSet::new();
    let mut secret_envs = BTreeSet::new();
    for provider in &config.providers {
        if !provider.enabled() {
            continue;
        }
        bot_logins.insert(provider.bot_login().to_owned());
        if let Some(app_slug) = provider.app_slug() {
            app_slugs.insert(app_slug.to_owned());
        }
        if let RepoProviderConfig::Greptile(g) = provider {
            secret_envs.insert(g.api_key_env.clone());
        }
    }

    let bot_logins_json = actions_single_quoted_json(&bot_logins);
    let app_slugs_json = actions_single_quoted_json(&app_slugs);

    let env_section = if secret_envs.is_empty() {
        String::new()
    } else {
        let mut section = String::from("        env:\n");
        for key in &secret_envs {
            section.push_str(&format!("          {key}: ${{{{ secrets.{key} }}}}\n"));
        }
        section
    };

    format!(
        r#"name: secondchair

on:
  # Default: `pull_request` works on private and public repos (GitHub blocked
  # `pull_request_target` by default on public repos effective Dec 2, 2026).
  # Assumes trusted repository writers (a same-repo writer can edit this file on a branch).
  # To route EXTERNAL FORK PRs on a public repo: switch to `pull_request_target:`,
  # add a GitHub Actions event policy allowing it, set `triggers.dispatch.forks = true`,
  # and remove the same-repo guard below (NEVER check out PR head!).
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  issue_comment:
    types: [created, edited]
  pull_request_review:
    types: [submitted]
  check_run:
    types: [completed]
  schedule:
    # Auto-disabled after 60 days of inactivity on public repos; may be delayed under load.
    - cron: "*/15 * * * *"
  workflow_dispatch:
    inputs:
      mode:
        type: choice
        options: [reconcile-all, dispatch, status, reset]
        default: reconcile-all
      pr:
        type: string
        required: false
      provider:
        type: string
        required: false
      clear_pending:
        type: boolean
        default: false

# Built-in GITHUB_TOKEN performs ALL reads (including Checks API, which fine-grained PATs cannot call).
permissions:
  contents: read
  checks: read
  statuses: read
  pull-requests: read
  issues: read

jobs:
  route:
    runs-on: ubuntu-latest
    # `vars.{var_name}` (rendered from `state.variable_name`) is used strictly as a
    # billing skip-gate on idle `schedule` ticks and `issue_comment` edits. Note: GitHub
    # omits variables from `vars` if combined org+repo variables exceed 256 KB; run
    # `workflow_dispatch` if needed.
    if: >-
      (github.event_name == 'pull_request' &&
        github.event.pull_request.head.repo.full_name == github.repository &&
        github.actor != 'dependabot[bot]') ||
      github.event_name == 'pull_request_target' ||
      (github.event_name == 'issue_comment' &&
        github.event.issue.pull_request != null &&
        github.event.comment.user.type == 'Bot' &&
        contains(fromJSON({bot_logins_json}), github.event.comment.user.login) &&
        (github.event.action == 'created' ||
          (github.event.action == 'edited' &&
            github.event.sender.type == 'Bot' &&
            github.event.sender.login == github.event.comment.user.login &&
            vars.{var_name} != '' &&
            !contains(vars.{var_name}, '"pending_dispatches":{{}}')))) ||
      (github.event_name == 'pull_request_review' &&
        github.event.pull_request.head.repo.full_name == github.repository &&
        github.event.review.user.type == 'Bot' &&
        contains(fromJSON({bot_logins_json}), github.event.review.user.login)) ||
      (github.event_name == 'check_run' &&
        contains(fromJSON({app_slugs_json}), github.event.check_run.app.slug)) ||
      (github.event_name == 'schedule' &&
        vars.{var_name} != '' &&
        !contains(vars.{var_name}, '"pending_dispatches":{{}}')) ||
      github.event_name == 'workflow_dispatch'

    concurrency:
      group: secondchair-state-${{{{ github.repository }}}}
      cancel-in-progress: false
      queue: max

    steps:
      - uses: actions/checkout@v6 # Node 24; pin to full commit SHA in production
        with:
          ref: ${{{{ github.event.repository.default_branch }}}}
          sparse-checkout: .secondchair.toml
          sparse-checkout-cone-mode: false
          persist-credentials: false

      - uses: {action_repo}@{action_ref} # pin to full commit SHA in production
        with:
          github-read-token: ${{{{ github.token }}}}
          github-write-token: ${{{{ secrets.SECONDCHAIR_GITHUB_TOKEN }}}}
          event-name: ${{{{ github.event_name }}}}
          event-action: ${{{{ github.event.action }}}}
          pr-number: ${{{{ github.event.pull_request.number || github.event.issue.number || github.event.check_run.pull_requests[0].number || inputs.pr }}}}
          commit-sha: ${{{{ github.event.check_run.head_sha || github.event.sha }}}}
          dispatch-mode: ${{{{ inputs.mode }}}}
          reset-provider: ${{{{ inputs.provider }}}}
          reset-clear-pending: ${{{{ inputs.clear_pending }}}}
{env_section}"#
    )
}

/// Encodes a deterministic set of strings as a single-quoted GitHub Actions
/// expression literal wrapping JSON (`'["..."]'`), escaping embedded single
/// quotes per Actions expression syntax (`''`).
fn actions_single_quoted_json(items: &BTreeSet<String>) -> String {
    let json = serde_json::to_string(items).expect("BTreeSet<String> JSON serialization succeeds");
    format!("'{}'", json.replace('\'', "''"))
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn file_id(meta: &fs::Metadata) -> FileId {
    FileId {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(not(unix))]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileId;

struct TrackedDir {
    path: PathBuf,
    expected_canonical: PathBuf,
    id: Option<FileId>,
    created: bool,
}

/// Runs `secondchair init` inside `repo_root` using the starter `.secondchair.toml`.
pub fn run_init(repo_root: &Path, args: &InitArgs) -> Result<(InitReport, Vec<String>), CliError> {
    run_init_with_config(repo_root, None, args)
}

struct CreatedDirsGuard {
    dirs: Vec<PathBuf>,
    committed: bool,
}

impl CreatedDirsGuard {
    fn new() -> Self {
        Self {
            dirs: Vec::new(),
            committed: false,
        }
    }

    fn push(&mut self, dir: PathBuf) {
        self.dirs.push(dir);
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for CreatedDirsGuard {
    fn drop(&mut self) {
        if !self.committed {
            cleanup_created_dirs(&self.dirs);
        }
    }
}

/// Runs `secondchair init` inside `repo_root`, optionally rendering the
/// workflow strictly from an existing validated `explicit_config` (without
/// overwriting that config file).
///
/// When `config.sync.enabled` is `true`, plans and applies compiled vendor
/// configs (forwarding `args.force` only, with `backup` governed by
/// `sync.backup_on_force` and `prune = false`) after pre-flighting every target
/// before touching disk.
pub fn run_init_with_config(
    repo_root: &Path,
    explicit_config: Option<&Path>,
    args: &InitArgs,
) -> Result<(InitReport, Vec<String>), CliError> {
    run_init_with_context(repo_root, explicit_config, None, args, &SystemClock)
}

/// Runs `secondchair init` with optional lazy trusted user-config loading (only
/// read after repo-config pre-flight when `config.sync.enabled` is `true` or an
/// explicit `--user-config` path was passed) and an injected [`Clock`] (used
/// for `backup_on_force` timestamps).
pub(crate) fn run_init_with_context(
    repo_root: &Path,
    explicit_config: Option<&Path>,
    user_cfg_source: Option<(Option<&Path>, &dyn EnvLookup)>,
    args: &InitArgs,
    clock: &dyn Clock,
) -> Result<(InitReport, Vec<String>), CliError> {
    run_init_inner(
        repo_root,
        explicit_config,
        user_cfg_source,
        args,
        clock,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_init_inner(
    repo_root: &Path,
    explicit_config: Option<&Path>,
    user_cfg_source: Option<(Option<&Path>, &dyn EnvLookup)>,
    args: &InitArgs,
    clock: &dyn Clock,
    #[cfg(test)] after_preflight_hook: Option<&dyn Fn()>,
    #[cfg(test)] before_workflow_persist_hook: Option<&dyn Fn()>,
    #[cfg(test)] before_sync_hook: Option<&dyn Fn()>,
) -> Result<(InitReport, Vec<String>), CliError> {
    if explicit_config.is_some() && args.no_workflow {
        return Err(ValidationError::InitConfigWithNoWorkflow.into());
    }
    let (action_repo, action_ref) = resolve_action_target(args)?;

    let canonical_root = fs::canonicalize(repo_root).map_err(|source| CliError::InitIo {
        path: repo_root.to_path_buf(),
        source,
    })?;
    let default_config_path = repo_root.join(REPO_CONFIG_FILENAME);
    let github_dir = repo_root.join(".github");
    let workflows_dir = github_dir.join("workflows");
    let workflow_path = workflows_dir.join("secondchair.yml");
    let expected_canonical_workflow = canonical_root
        .join(".github")
        .join("workflows")
        .join("secondchair.yml");

    // Pre-flight check every target path and parent directory before creating
    // any directory or writing any file.
    let (config, config_path, starter_toml, config_existed) = match explicit_config {
        Some(path) => {
            let loaded = RepoConfig::load(path).map_err(|err| match err {
                ConfigError::SymlinkRefused { path } => CliError::SymlinkRefused { path },
                other => CliError::Config(other),
            })?;
            if !args.no_workflow
                && explicit_config_matches_workflow(
                    path,
                    &workflow_path,
                    &expected_canonical_workflow,
                )
            {
                return Err(ValidationError::InitConfigConflictsWithWorkflow.into());
            }
            (loaded, path.to_path_buf(), None, false)
        }
        None => {
            let existed = preflight_target_file(&default_config_path, args.force)?;
            let starter = render_starter_repo_config();
            let parsed = RepoConfig::from_toml_str(starter)?;
            (parsed, default_config_path.clone(), Some(starter), existed)
        }
    };

    // Load optional trusted `UserConfig` only after flag/repo-config pre-flight
    // and only when `sync.enabled` is `true` or `--user-config` was explicitly
    // provided (matching `execute_sync`).
    let user_cfg = match user_cfg_source {
        Some((explicit_user, env)) if config.sync.enabled || explicit_user.is_some() => {
            load_optional_user_config(explicit_user, env)?
        }
        _ => None,
    };

    // Plan and pre-flight compiled vendor configs before creating any
    // directory or writing `.secondchair.toml` / workflow files.
    let sync_stage = if config.sync.enabled {
        let local_profiles = match user_cfg.as_ref() {
            Some(user) => resolve_local_profiles(user, Some(&config))?,
            None => Vec::new(),
        };
        let plan = plan_sync(repo_root, &config, &local_profiles)?;
        if let Some(explicit) = explicit_config {
            check_config_not_sync_target(explicit, repo_root, &canonical_root, &plan)?;
        }
        let sync_opts = SyncApplyOptions {
            force: args.force,
            backup: false,
            prune: false,
        };
        let preflight = preflight_apply_targets(
            repo_root,
            &plan.targets,
            sync_opts.with_repo_defaults(&config.sync),
        )?;
        Some((plan, sync_opts, preflight))
    } else {
        None
    };

    let mut tracked_dirs: Vec<TrackedDir> = Vec::new();
    let mut workflow_existed = false;
    if !args.no_workflow {
        let gh_id = preflight_dir(&github_dir, &canonical_root.join(".github"))?;
        let wf_id = preflight_dir(
            &workflows_dir,
            &canonical_root.join(".github").join("workflows"),
        )?;
        workflow_existed = preflight_target_file(&workflow_path, args.force)?;
        if let Some(id) = gh_id {
            tracked_dirs.push(TrackedDir {
                path: github_dir.clone(),
                expected_canonical: canonical_root.join(".github"),
                id: Some(id),
                created: false,
            });
        }
        if let Some(id) = wf_id {
            tracked_dirs.push(TrackedDir {
                path: workflows_dir.clone(),
                expected_canonical: canonical_root.join(".github").join("workflows"),
                id: Some(id),
                created: false,
            });
        }
    }

    #[cfg(test)]
    if let Some(hook) = after_preflight_hook {
        hook();
    }

    let workflow_yaml = (!args.no_workflow)
        .then(|| render_workflow_with_action(&config, &action_repo, &action_ref));
    let mut files_written = Vec::with_capacity(2);
    // Declared BEFORE staged temp files so Rust drops all staged files inside
    // `.github/workflows` before `CreatedDirsGuard::drop` removes empty dirs.
    let mut dir_guard = CreatedDirsGuard::new();

    // Ensure workflow directories exist and record their identities before staging.
    if workflow_yaml.is_some() {
        for (dir_path, rel) in [
            (&github_dir, Path::new(".github")),
            (&workflows_dir, Path::new(".github/workflows")),
        ] {
            let expected_canonical = canonical_root.join(rel);
            if let Some(existing) = tracked_dirs.iter().find(|d| d.path == *dir_path) {
                verify_tracked_dir(existing)?;
            } else {
                let (id, created) = ensure_dir_no_symlink(dir_path, &expected_canonical)?;
                if created {
                    dir_guard.push(dir_path.clone());
                }
                tracked_dirs.push(TrackedDir {
                    path: dir_path.clone(),
                    expected_canonical,
                    id,
                    created,
                });
            }
        }
    }

    // Stage, chmod 0o644, and sync all outputs BEFORE replacing any destination.
    let staged_config = match starter_toml {
        Some(text) => Some(stage_temp_file(
            &default_config_path,
            text.as_bytes(),
            0o644,
        )?),
        None => None,
    };

    let staged_workflow = match workflow_yaml {
        Some(ref yaml) => {
            for dir in &tracked_dirs {
                verify_tracked_dir(dir)?;
            }
            Some(stage_temp_file(&workflow_path, yaml.as_bytes(), 0o644)?)
        }
        None => None,
    };

    // Snapshot previous `.secondchair.toml` (and workflow when `sync` will also
    // run) when overwriting under `--force` so a later persist failure can roll
    // them back.
    let backup_config = if staged_config.is_some()
        && config_existed
        && (staged_workflow.is_some() || sync_stage.is_some())
    {
        Some(snapshot_existing_file(&default_config_path)?)
    } else {
        None
    };
    let backup_workflow = if staged_workflow.is_some() && workflow_existed && sync_stage.is_some() {
        for dir in &tracked_dirs {
            verify_tracked_dir(dir)?;
        }
        Some(snapshot_existing_file(&workflow_path)?)
    } else {
        None
    };

    // Persist `.secondchair.toml` (when generated).
    let mut created_config: Option<Option<FileId>> = None;
    if let Some(tmp) = staged_config {
        let persisted_id = persist_staged(&default_config_path, tmp, args.force, &[])?;
        if !config_existed {
            created_config = Some(persisted_id);
        }
        files_written.push(REPO_CONFIG_FILENAME.to_owned());
    }

    // Persist `.github/workflows/secondchair.yml` (rolling back config on failure).
    let mut created_workflow: Option<Option<FileId>> = None;
    if let Some(tmp) = staged_workflow {
        #[cfg(test)]
        if let Some(hook) = before_workflow_persist_hook {
            hook();
        }
        let workflow_id = match persist_staged(&workflow_path, tmp, args.force, &tracked_dirs) {
            Ok(id) => id,
            Err(err) => {
                if let Err(rb) =
                    rollback_init_file(&default_config_path, backup_config, created_config, &[])
                {
                    return Err(rb.into_cli_error("persist workflow", err.to_string()));
                }
                return Err(err);
            }
        };
        if !workflow_existed {
            created_workflow = Some(workflow_id);
        }
        files_written.push(WORKFLOW_RELATIVE_PATH.to_owned());
    }

    let mut sync_overwrote = false;
    let mut sync_warnings = Vec::new();
    let sync_report = if let Some((plan, sync_opts, preflight)) = sync_stage {
        #[cfg(test)]
        if let Some(hook) = before_sync_hook {
            hook();
        }
        let mut touched = Vec::new();
        match apply_sync_tracking(
            repo_root,
            &plan,
            &config.sync,
            sync_opts,
            clock,
            Some(&mut touched),
        ) {
            Ok(report) => {
                for path in &report.written {
                    if preflight.existing_targets.contains(path) {
                        sync_overwrote = true;
                    }
                    files_written.push(path.clone());
                }
                if preflight.lockfile_would_change {
                    files_written.push(SYNC_LOCK_RELATIVE_PATH.to_owned());
                }
                sync_warnings.clone_from(&report.warnings);
                Some(report)
            }
            Err(sync_err) => {
                let wf_rb = rollback_init_file(
                    &workflow_path,
                    backup_workflow,
                    created_workflow,
                    &tracked_dirs,
                );
                let cfg_rb =
                    rollback_init_file(&default_config_path, backup_config, created_config, &[]);
                let sync_partial = touched.first().map(|first| RollbackFailure::Partial {
                    path: repo_root.join(first),
                    detail: Some(format!(
                        "sync already wrote {} before failing; `{SYNC_LOCK_RELATIVE_PATH}` was not updated — review and re-run `secondchair init --force`",
                        touched.join(", ")
                    )),
                });
                return Err(combine_rollback_errors(
                    "sync vendor configs",
                    CliError::Sync(sync_err),
                    [wf_rb.err(), cfg_rb.err(), sync_partial]
                        .into_iter()
                        .flatten(),
                ));
            }
        }
    } else {
        None
    };

    dir_guard.commit();

    // Run native auto-review detection after `sync` so warnings reflect only
    // settings that remain active (e.g. `sync.enabled = false`, explicit
    // `triggers.vendor_native.auto_review = true`, or legacy `greptile.json`).
    let findings = detect_native_auto_review_for_config(repo_root, Some(&config));
    let mut seen_warnings = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut push_unique = |msg: String| {
        if seen_warnings.insert(msg.clone()) {
            warnings.push(msg);
        }
    };
    for msg in sync_warnings {
        push_unique(msg);
    }
    for msg in warning_messages(&findings) {
        push_unique(msg);
    }
    if !args.no_workflow {
        push_unique(workflow_pin_warning(&action_repo, &action_ref));
        if let Some(explicit) = explicit_config
            && fs::canonicalize(explicit).ok().as_ref()
                != Some(&canonical_root.join(REPO_CONFIG_FILENAME))
        {
            push_unique(
                "custom `--config` path differs from `.secondchair.toml`; update `sparse-checkout` in `.github/workflows/secondchair.yml` if needed"
                    .to_owned(),
            );
        }
    }

    let enabled_providers = config
        .providers
        .iter()
        .filter(|p| p.enabled())
        .map(|p| p.name().clone())
        .collect();

    let report = InitReport {
        repo_root: repo_root.display().to_string(),
        config_path: config_path.display().to_string(),
        workflow_path: (!args.no_workflow).then(|| workflow_path.display().to_string()),
        files_written,
        overwrote: config_existed || workflow_existed || sync_overwrote,
        state_variable_name: config.state.variable_name,
        enabled_providers,
        findings,
        sync: sync_report,
    };
    Ok((report, warnings))
}

/// Rejects an explicit `--config` path that resolves to any planned `sync`
/// output target or `.secondchair/sync.lock` so a write cannot clobber its own
/// source configuration.
pub(crate) fn check_config_not_sync_target(
    explicit: &Path,
    repo_root: &Path,
    canonical_root: &Path,
    plan: &SyncPlan,
) -> Result<(), ValidationError> {
    for rel in plan
        .targets
        .iter()
        .map(|t| t.relative_path.as_str())
        .chain(std::iter::once(SYNC_LOCK_RELATIVE_PATH))
    {
        if explicit_config_matches_workflow(
            explicit,
            &repo_root.join(rel),
            &canonical_root.join(rel),
        ) {
            return Err(ValidationError::ConfigConflictsWithSyncTarget);
        }
    }
    Ok(())
}

fn explicit_config_matches_workflow(
    explicit: &Path,
    workflow_path: &Path,
    expected_canonical_workflow: &Path,
) -> bool {
    if let Ok(explicit_canon) = fs::canonicalize(explicit) {
        if explicit_canon == expected_canonical_workflow {
            return true;
        }
        if let Ok(workflow_canon) = fs::canonicalize(workflow_path)
            && explicit_canon == workflow_canon
        {
            return true;
        }
    }
    #[cfg(unix)]
    if let (Ok(em), Ok(wm)) = (
        fs::symlink_metadata(explicit),
        fs::symlink_metadata(workflow_path),
    ) && file_id(&em) == file_id(&wm)
    {
        return true;
    }
    false
}

fn preflight_dir(path: &Path, expected_canonical: &Path) -> Result<Option<FileId>, CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::SymlinkRefused {
                    path: path.to_path_buf(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(CliError::OverwriteRefused {
                    path: path.to_path_buf(),
                });
            }
            let canonical = fs::canonicalize(path).map_err(|_| CliError::SymlinkRefused {
                path: path.to_path_buf(),
            })?;
            if canonical != expected_canonical {
                return Err(CliError::SymlinkRefused {
                    path: path.to_path_buf(),
                });
            }
            #[cfg(unix)]
            return Ok(Some(file_id(&meta)));
            #[cfg(not(unix))]
            return Ok(Some(FileId));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(source) => Err(CliError::InitIo {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn verify_tracked_dir(dir: &TrackedDir) -> Result<(), CliError> {
    let meta = fs::symlink_metadata(&dir.path).map_err(|_| CliError::SymlinkRefused {
        path: dir.path.clone(),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CliError::SymlinkRefused {
            path: dir.path.clone(),
        });
    }
    #[cfg(unix)]
    if let Some(expected_id) = dir.id
        && file_id(&meta) != expected_id
    {
        return Err(CliError::SymlinkRefused {
            path: dir.path.clone(),
        });
    }
    let canonical = fs::canonicalize(&dir.path).map_err(|_| CliError::SymlinkRefused {
        path: dir.path.clone(),
    })?;
    if canonical != dir.expected_canonical {
        return Err(CliError::SymlinkRefused {
            path: dir.path.clone(),
        });
    }
    let _ = dir.created;
    Ok(())
}

fn ensure_dir_no_symlink(
    path: &Path,
    expected_canonical: &Path,
) -> Result<(Option<FileId>, bool), CliError> {
    if let Some(id) = preflight_dir(path, expected_canonical)? {
        return Ok((Some(id), false));
    }
    let created = match fs::create_dir(path) {
        Ok(()) => true,
        Err(err) if err.kind() == ErrorKind::AlreadyExists => false,
        Err(source) => {
            return Err(CliError::InitIo {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let id = preflight_dir(path, expected_canonical)?;
    Ok((id, created))
}

fn cleanup_created_dirs(created_dirs: &[PathBuf]) {
    for dir in created_dirs.iter().rev() {
        let _ = fs::remove_dir(dir);
    }
}

/// Checks `path` with `symlink_metadata`, returning `Ok(true)` if an existing
/// regular file would be overwritten (only allowed when `force == true`).
fn preflight_target_file(path: &Path, force: bool) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(CliError::SymlinkRefused {
                    path: path.to_path_buf(),
                })
            } else if !meta.file_type().is_file() || !force {
                Err(CliError::OverwriteRefused {
                    path: path.to_path_buf(),
                })
            } else {
                Ok(true)
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(CliError::InitIo {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn stage_temp_file(
    path: &Path,
    contents: &[u8],
    _unix_mode: u32,
) -> Result<NamedTempFile, CliError> {
    let parent: PathBuf = path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

    let mut tmp = NamedTempFile::new_in(&parent).map_err(|source| CliError::InitIo {
        path: path.to_path_buf(),
        source,
    })?;
    tmp.write_all(contents).map_err(|source| CliError::InitIo {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(_unix_mode))
        .map_err(|source| CliError::InitIo {
            path: path.to_path_buf(),
            source,
        })?;
    tmp.as_file()
        .sync_all()
        .map_err(|source| CliError::InitIo {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(tmp)
}

fn snapshot_existing_file(path: &Path) -> Result<NamedTempFile, CliError> {
    let meta = fs::symlink_metadata(path).map_err(|source| CliError::InitIo {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CliError::SymlinkRefused {
            path: path.to_path_buf(),
        });
    }
    let bytes = fs::read(path).map_err(|source| CliError::InitIo {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    let mode = meta.mode() & 0o777;
    #[cfg(not(unix))]
    let mode = 0o644;
    stage_temp_file(path, &bytes, mode)
}

fn persist_staged(
    path: &Path,
    tmp: NamedTempFile,
    force: bool,
    tracked_dirs: &[TrackedDir],
) -> Result<Option<FileId>, CliError> {
    for dir in tracked_dirs {
        verify_tracked_dir(dir)?;
    }
    let _ = preflight_target_file(path, force)?;

    #[cfg(unix)]
    let tmp_id = tmp.as_file().metadata().ok().map(|m| file_id(&m));
    #[cfg(not(unix))]
    let tmp_id = None;

    if force {
        tmp.persist(path).map_err(|err| CliError::InitIo {
            path: path.to_path_buf(),
            source: err.error,
        })?;
    } else {
        tmp.persist_noclobber(path).map_err(|err| {
            let source = err.error;
            if source.kind() == ErrorKind::AlreadyExists {
                CliError::OverwriteRefused {
                    path: path.to_path_buf(),
                }
            } else {
                CliError::InitIo {
                    path: path.to_path_buf(),
                    source,
                }
            }
        })?;
    }

    if let Some(parent) = path.parent() {
        sync_parent_dir(parent);
    }
    Ok(tmp_id)
}

enum RollbackFailure {
    RestoreFailed {
        path: PathBuf,
        error: std::io::Error,
        backup_path: Option<PathBuf>,
    },
    Partial {
        path: PathBuf,
        detail: Option<String>,
    },
}

impl RollbackFailure {
    fn summary(&self) -> String {
        match self {
            Self::RestoreFailed {
                path,
                error,
                backup_path,
            } => {
                let bak = backup_path.as_ref().map_or_else(
                    || "backup could not be retained".to_owned(),
                    |p| format!("backup retained at {}", p.display()),
                );
                format!("failed to restore {} ({error}; {bak})", path.display())
            }
            Self::Partial { path, detail } => match detail {
                Some(d) => format!("left newly created {} ({d})", path.display()),
                None => format!("left newly created {}", path.display()),
            },
        }
    }

    fn into_cli_error(self, stage: &'static str, cause: String) -> CliError {
        match self {
            Self::RestoreFailed {
                path,
                error,
                backup_path,
            } => CliError::InitRollbackFailed {
                stage,
                path,
                cause,
                rollback_error: error,
                backup_path,
            },
            Self::Partial { path, detail } => CliError::InitPartialFailure {
                stage,
                created_path: path,
                cause: match detail {
                    Some(d) => format!("{cause}; {d}"),
                    None => cause,
                },
            },
        }
    }
}

fn retain_backup(mut bak: NamedTempFile) -> Option<PathBuf> {
    bak.disable_cleanup(true);
    Some(match bak.keep() {
        Ok((_, p)) => p,
        Err(keep_err) => keep_err.file.path().to_path_buf(),
    })
}

fn rollback_init_file(
    path: &Path,
    backup: Option<NamedTempFile>,
    created: Option<Option<FileId>>,
    tracked_dirs: &[TrackedDir],
) -> Result<(), RollbackFailure> {
    let dir_err = tracked_dirs
        .iter()
        .find_map(|dir| verify_tracked_dir(dir).err());
    if let Some(bak) = backup {
        if let Some(err) = dir_err {
            return Err(RollbackFailure::RestoreFailed {
                path: path.to_path_buf(),
                error: std::io::Error::other(err.to_string()),
                backup_path: retain_backup(bak),
            });
        }
        return match bak.persist(path) {
            Ok(_) => {
                if let Some(parent) = path.parent() {
                    sync_parent_dir(parent);
                }
                Ok(())
            }
            Err(persist_err) => Err(RollbackFailure::RestoreFailed {
                path: path.to_path_buf(),
                error: persist_err.error,
                backup_path: retain_backup(persist_err.file),
            }),
        };
    }
    let Some(created_id) = created else {
        return Ok(());
    };
    if let Some(err) = dir_err {
        return Err(RollbackFailure::Partial {
            path: path.to_path_buf(),
            detail: Some(format!("parent directory changed: {err}")),
        });
    }
    #[cfg(unix)]
    if let Some(id) = created_id {
        return match remove_file_if_id_matches(path, id) {
            Ok(RemovedOrMissing::Removed | RemovedOrMissing::Missing) => Ok(()),
            Ok(RemovedOrMissing::Replaced) => Err(RollbackFailure::Partial {
                path: path.to_path_buf(),
                detail: Some(
                    "created file appeared to be replaced and was left in place".to_owned(),
                ),
            }),
            Err(unlink_err) => Err(RollbackFailure::Partial {
                path: path.to_path_buf(),
                detail: Some(format!("failed to remove created file: {unlink_err}")),
            }),
        };
    }
    let _ = created_id;
    Err(RollbackFailure::Partial {
        path: path.to_path_buf(),
        detail: None,
    })
}

fn combine_rollback_errors(
    stage: &'static str,
    primary: CliError,
    failures: impl IntoIterator<Item = RollbackFailure>,
) -> CliError {
    let mut iter = failures.into_iter();
    let Some(first) = iter.next() else {
        return primary;
    };
    let mut cause = primary.to_string();
    for extra in iter {
        cause.push_str("; also ");
        cause.push_str(&extra.summary());
    }
    first.into_cli_error(stage, cause)
}

#[cfg(unix)]
enum RemovedOrMissing {
    Removed,
    Missing,
    Replaced,
}

#[cfg(unix)]
fn remove_file_if_id_matches(
    path: &Path,
    expected_id: FileId,
) -> std::io::Result<RemovedOrMissing> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(RemovedOrMissing::Missing),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || file_id(&meta) != expected_id
    {
        return Ok(RemovedOrMissing::Replaced);
    }
    fs::remove_file(path)?;
    Ok(RemovedOrMissing::Removed)
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn assert_no_run_step(yaml: &str) {
        for line in yaml.lines() {
            let trimmed = line.trim_start();
            let after_dash = trimmed.strip_prefix("- ").map_or(trimmed, str::trim_start);
            assert!(
                !after_dash.starts_with("run:") && !after_dash.starts_with("run "),
                "workflow must not contain a `run:` step: {line:?}"
            );
        }
    }

    #[test]
    fn starter_config_round_trips_and_workflow_matches_spec() {
        let starter = render_starter_repo_config();
        let cfg = RepoConfig::from_toml_str(starter).expect("starter config must validate");
        assert_eq!(cfg.state.variable_name, "SECONDCHAIR_STATE");
        assert_eq!(cfg.providers.len(), 2);

        let yaml = render_workflow(&cfg);
        assert!(yaml.contains("  issue_comment:\n    types: [created, edited]\n"));
        assert_eq!(yaml.matches("vars.SECONDCHAIR_STATE != ''").count(), 2);
        assert_eq!(
            yaml.matches("!contains(vars.SECONDCHAIR_STATE, '\"pending_dispatches\":{}')")
                .count(),
            2
        );
        assert!(yaml.contains("github.event.action == 'created'"));
        assert!(yaml.contains("github.event.action == 'edited'"));
        assert!(yaml.contains("github.event.sender.type == 'Bot'"));
        assert!(yaml.contains("github.event.sender.login == github.event.comment.user.login"));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"greptile-apps[bot]\"]'), github.event.comment.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"greptile-apps[bot]\"]'), github.event.review.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai\",\"greptile-apps\"]'), github.event.check_run.app.slug)"
        ));
        assert!(yaml.contains("github-read-token: ${{ github.token }}"));
        assert!(yaml.contains("github-write-token: ${{ secrets.SECONDCHAIR_GITHUB_TOKEN }}"));
        assert!(yaml.contains("queue: max"));
        assert!(yaml.contains("cancel-in-progress: false"));
        assert!(yaml.contains("actions/checkout@v6"));
        assert!(yaml.contains(&format!("uses: {DEFAULT_ACTION_REPO}@{DEFAULT_ACTION_REF}")));
        assert!(!yaml.contains("<owner>"));
        assert!(yaml.contains("sparse-checkout-cone-mode: false"));
        assert!(yaml.contains("persist-credentials: false"));
        assert!(yaml.contains("options: [reconcile-all, dispatch, status, reset]"));
        assert!(yaml.contains("GREPTILE_API_KEY: ${{ secrets.GREPTILE_API_KEY }}"));
        assert_no_run_step(&yaml);
    }

    #[test]
    fn workflow_renders_custom_variable_allowlist_and_omits_disabled_providers() {
        let toml = r#"
schema_version = 1

[state]
variable_name = "CUSTOM_SC_STATE"

[[providers]]
name = "cr"
kind = "coderabbit"
enabled = true
bot_login = "custom-bot's[bot]"
app_slug = "custom-app"

[[providers]]
name = "gr"
kind = "greptile"
enabled = false
api_key_env = "UNUSED_GREPTILE_KEY"
"#;
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let yaml = render_workflow(&cfg);
        assert_eq!(yaml.matches("vars.CUSTOM_SC_STATE != ''").count(), 2);
        assert_eq!(
            yaml.matches("!contains(vars.CUSTOM_SC_STATE, '\"pending_dispatches\":{}')")
                .count(),
            2
        );
        assert!(yaml.contains("fromJSON('[\"custom-bot''s[bot]\"]')"));
        assert!(yaml.contains("fromJSON('[\"custom-app\"]')"));
        assert!(!yaml.contains("UNUSED_GREPTILE_KEY"));
        assert!(!yaml.contains("        env:\n"));
        assert_no_run_step(&yaml);
    }

    #[test]
    fn workflow_includes_enabled_cubic_allowlists_and_omits_disabled_cubic() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("custom.secondchair.toml");
        let toml = r#"
schema_version = 1

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true

[[providers]]
name = "cubic"
kind = "cubic"
enabled = true

[[providers]]
name = "cubic-disabled"
kind = "cubic"
enabled = false
bot_login = "disabled-cubic[bot]"
app_slug = "disabled-cubic"
"#;
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let yaml = render_workflow(&cfg);
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"cubic-dev-ai[bot]\"]'), github.event.comment.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"cubic-dev-ai[bot]\"]'), github.event.review.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai\",\"cubic-dev-ai\"]'), github.event.check_run.app.slug)"
        ));
        assert!(!yaml.contains("disabled-cubic"));
        assert!(!yaml.contains("        env:\n"));
        assert_no_run_step(&yaml);

        // `run_init_with_config` preserves the custom config and renders cubic allowlists.
        fs::write(&cfg_path, toml).unwrap();
        let (report, _) = run_init_with_config(
            dir.path(),
            Some(&cfg_path),
            &InitArgs {
                force: false,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap();
        assert_eq!(
            report.files_written,
            vec![
                WORKFLOW_RELATIVE_PATH,
                ".coderabbit.yaml",
                "cubic.yaml",
                SYNC_LOCK_RELATIVE_PATH,
            ]
        );
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), toml);
        let written_wf = fs::read_to_string(dir.path().join(WORKFLOW_RELATIVE_PATH)).unwrap();
        assert!(written_wf.contains("cubic-dev-ai[bot]"));
        assert!(written_wf.contains("cubic-dev-ai"));
        assert!(!written_wf.contains("disabled-cubic"));

        // Starter `.secondchair.toml` stays focused on v0.1 (`coderabbit` + `greptile`).
        let starter_cfg = RepoConfig::from_toml_str(render_starter_repo_config()).unwrap();
        assert_eq!(starter_cfg.providers.len(), 2);
        assert!(
            starter_cfg
                .providers
                .iter()
                .all(|p| p.kind() != crate::types::ProviderKind::Cubic)
        );
    }

    #[test]
    fn workflow_includes_enabled_sourcery_bot_login_and_app_slug() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("custom.secondchair.toml");
        let toml = r#"
schema_version = 1

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = true

[[providers]]
name = "sourcery-disabled"
kind = "sourcery"
enabled = false
bot_login = "disabled-sourcery[bot]"
app_slug = "disabled-sourcery-app"
"#;
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let yaml = render_workflow(&cfg);
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"sourcery-ai[bot]\"]'), github.event.comment.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"sourcery-ai[bot]\"]'), github.event.review.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai\",\"sourcery-ai\"]'), github.event.check_run.app.slug)"
        ));
        assert!(!yaml.contains("disabled-sourcery"));
        assert!(!yaml.contains("disabled-sourcery-app"));
        assert!(!yaml.contains("        env:\n"));
        assert_no_run_step(&yaml);

        // Sourcery-only config renders `"sourcery-ai"` in the check_run app_slug allowlist.
        let sourcery_only = RepoConfig::from_toml_str(
            r#"
schema_version = 1

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = true
"#,
        )
        .unwrap();
        let only_yaml = render_workflow(&sourcery_only);
        assert!(only_yaml.contains(
            "contains(fromJSON('[\"sourcery-ai[bot]\"]'), github.event.comment.user.login)"
        ));
        assert!(only_yaml.contains(
            "contains(fromJSON('[\"sourcery-ai[bot]\"]'), github.event.review.user.login)"
        ));
        assert!(
            only_yaml.contains(
                "contains(fromJSON('[\"sourcery-ai\"]'), github.event.check_run.app.slug)"
            )
        );
        assert_no_run_step(&only_yaml);

        // `run_init_with_config` preserves the custom config and renders sourcery allowlists.
        fs::write(&cfg_path, toml).unwrap();
        let (report, _) = run_init_with_config(
            dir.path(),
            Some(&cfg_path),
            &InitArgs {
                force: false,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap();
        assert_eq!(
            report.files_written,
            vec![
                WORKFLOW_RELATIVE_PATH,
                ".coderabbit.yaml",
                ".sourcery.yaml",
                SYNC_LOCK_RELATIVE_PATH,
            ]
        );
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), toml);
        let written_wf = fs::read_to_string(dir.path().join(WORKFLOW_RELATIVE_PATH)).unwrap();
        assert!(written_wf.contains("sourcery-ai[bot]"));
        assert!(written_wf.contains(
            "contains(fromJSON('[\"coderabbitai\",\"sourcery-ai\"]'), github.event.check_run.app.slug)"
        ));
        assert!(!written_wf.contains("disabled-sourcery"));
        assert!(!written_wf.contains("disabled-sourcery-app"));

        // Starter `.secondchair.toml` stays focused on v0.1 (`coderabbit` + `greptile`).
        let starter_cfg = RepoConfig::from_toml_str(render_starter_repo_config()).unwrap();
        assert_eq!(starter_cfg.providers.len(), 2);
        assert!(
            starter_cfg
                .providers
                .iter()
                .all(|p| p.kind() != crate::types::ProviderKind::Sourcery)
        );
    }

    #[test]
    fn init_respects_no_workflow_force_modes_and_custom_config() {
        let dir = tempdir().unwrap();

        // Pre-existing workflow only -> refuses before writing `.secondchair.toml`.
        let wf_dir = dir.path().join(".github").join("workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        let wf_path = wf_dir.join("secondchair.yml");
        fs::write(&wf_path, "existing-workflow").unwrap();

        let err = run_init(
            dir.path(),
            &InitArgs {
                force: false,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!dir.path().join(REPO_CONFIG_FILENAME).exists());
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), "existing-workflow");

        // `--no-workflow` writes config only with mode 0644 on Unix.
        let (report, warnings) = run_init(
            dir.path(),
            &InitArgs {
                force: false,
                no_workflow: true,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap();
        assert_eq!(
            report.files_written,
            vec![
                REPO_CONFIG_FILENAME,
                ".coderabbit.yaml",
                ".greptile/config.json",
                SYNC_LOCK_RELATIVE_PATH,
            ]
        );
        assert!(report.workflow_path.is_none());
        assert!(!warnings.iter().any(|w| w.contains("actions/checkout@v6")));
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), "existing-workflow");

        // `--force` overwrites both atomically with mode 0644 on Unix.
        let (report, warnings) = run_init(
            dir.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap();
        assert!(report.overwrote);
        assert_eq!(
            report.files_written,
            vec![REPO_CONFIG_FILENAME, WORKFLOW_RELATIVE_PATH]
        );
        assert!(warnings.iter().any(|w| w.contains("actions/checkout@v6")));
        assert!(
            fs::read_to_string(&wf_path)
                .unwrap()
                .contains("name: secondchair")
        );
        #[cfg(unix)]
        for rel in [REPO_CONFIG_FILENAME, WORKFLOW_RELATIVE_PATH] {
            let mode = fs::metadata(dir.path().join(rel)).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o644, "expected 0644 on {rel}, got {mode:o}");
        }

        // Explicit `--config` preserves customized config and regenerates matching workflow.
        let cfg_path = dir.path().join(REPO_CONFIG_FILENAME);
        let custom_toml = r#"
schema_version = 1
[state]
variable_name = "MY_CUSTOM_STATE"
[[providers]]
name = "cr"
kind = "coderabbit"
bot_login = "my-cr[bot]"
app_slug = "my-cr"
"#;
        fs::write(&cfg_path, custom_toml).unwrap();
        let err = run_init_with_config(
            dir.path(),
            Some(&cfg_path),
            &InitArgs {
                force: true,
                no_workflow: true,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);

        let (custom_report, _) = run_init_with_config(
            dir.path(),
            Some(&cfg_path),
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap();
        assert_eq!(custom_report.files_written, vec![WORKFLOW_RELATIVE_PATH]);
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), custom_toml);
        let custom_wf = fs::read_to_string(&wf_path).unwrap();
        assert!(custom_wf.contains("vars.MY_CUSTOM_STATE"));
        assert!(custom_wf.contains("my-cr[bot]"));
        assert!(!custom_wf.contains("GREPTILE_API_KEY"));
    }

    #[cfg(unix)]
    #[test]
    fn init_refuses_symlinks_and_detects_post_preflight_parent_swap() {
        use std::os::unix::fs::symlink;

        let outside = tempdir().unwrap();
        let target = outside.path().join("victim.txt");
        fs::write(&target, "untouched").unwrap();

        // Symlinked `.secondchair.toml`.
        let repo1 = tempdir().unwrap();
        symlink(&target, repo1.path().join(REPO_CONFIG_FILENAME)).unwrap();
        let err = run_init(
            repo1.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
        assert!(!repo1.path().join(".github").exists());

        // Symlinked `.github` directory.
        let repo2 = tempdir().unwrap();
        let ext_gh = outside.path().join("gh");
        fs::create_dir(&ext_gh).unwrap();
        symlink(&ext_gh, repo2.path().join(".github")).unwrap();
        let err = run_init(
            repo2.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!repo2.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!ext_gh.join("workflows").exists());

        // Symlinked `.github/workflows` directory.
        let repo3 = tempdir().unwrap();
        fs::create_dir(repo3.path().join(".github")).unwrap();
        let ext_wf = outside.path().join("wf");
        fs::create_dir(&ext_wf).unwrap();
        symlink(&ext_wf, repo3.path().join(".github/workflows")).unwrap();
        let err = run_init(
            repo3.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!repo3.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!ext_wf.join("secondchair.yml").exists());

        // Symlinked `.github/workflows/secondchair.yml`.
        let repo4 = tempdir().unwrap();
        fs::create_dir_all(repo4.path().join(".github/workflows")).unwrap();
        symlink(&target, repo4.path().join(WORKFLOW_RELATIVE_PATH)).unwrap();
        let err = run_init(
            repo4.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!repo4.path().join(REPO_CONFIG_FILENAME).exists());
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");

        // Post-preflight substitution of `.github/workflows` with a symlink.
        let repo5 = tempdir().unwrap();
        let wf_dir = repo5.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        let ext_swap = outside.path().join("swap_target");
        fs::create_dir(&ext_swap).unwrap();
        let swap_hook = || {
            let _ = fs::remove_dir(&wf_dir);
            symlink(&ext_swap, &wf_dir).unwrap();
        };
        let err = run_init_inner(
            repo5.path(),
            None,
            None,
            &InitArgs {
                force: false,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
            &SystemClock,
            Some(&swap_hook),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!repo5.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!ext_swap.join("secondchair.yml").exists());

        // Explicit symlinked `--config` also returns exit 3 (`SymlinkRefused`).
        let repo6 = tempdir().unwrap();
        let real_cfg = outside.path().join("real.toml");
        fs::write(&real_cfg, render_starter_repo_config()).unwrap();
        let sym_cfg = repo6.path().join("custom.toml");
        symlink(&real_cfg, &sym_cfg).unwrap();
        let sym_err = run_init_with_config(
            repo6.path(),
            Some(&sym_cfg),
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap_err();
        assert_eq!(sym_err.exit_code(), 3);
        assert!(matches!(sym_err, CliError::SymlinkRefused { .. }));

        // Explicit `--config` pointing to `.github/workflows/secondchair.yml` fails before writing.
        let repo7 = tempdir().unwrap();
        let wf_target = repo7.path().join(WORKFLOW_RELATIVE_PATH);
        fs::create_dir_all(wf_target.parent().unwrap()).unwrap();
        let starter = render_starter_repo_config();
        fs::write(&wf_target, starter).unwrap();
        let conflict_err = run_init_with_config(
            repo7.path(),
            Some(&wf_target),
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap_err();
        assert_eq!(conflict_err.exit_code(), 2);
        assert!(matches!(
            conflict_err,
            CliError::Validation(ValidationError::InitConfigConflictsWithWorkflow)
        ));
        assert_eq!(fs::read_to_string(&wf_target).unwrap(), starter);
    }

    #[cfg(unix)]
    #[test]
    fn init_force_rolls_back_or_retains_backup_on_workflow_persist_failure() {
        if rustix::process::getuid().is_root() {
            return;
        }
        // 1. Workflow dir becomes unwritable right before workflow persist -> rollback restores original config.
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join(REPO_CONFIG_FILENAME);
        let wf_dir = dir.path().join(".github/workflows");
        let wf_path = wf_dir.join("secondchair.yml");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(&cfg_path, "original-config").unwrap();
        fs::write(&wf_path, "original-workflow").unwrap();
        let lock_wf = || {
            fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o555)).unwrap();
        };
        let err = run_init_inner(
            dir.path(),
            None,
            None,
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
            &SystemClock,
            None,
            Some(&lock_wf),
            None,
        )
        .unwrap_err();
        fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(err.exit_code(), 1);
        assert!(matches!(err, CliError::InitIo { .. }));
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), "original-config");
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), "original-workflow");

        // 2. Both workflow dir AND repo root become unwritable right before workflow persist ->
        //    rollback fails and retains backup file path on disk with original contents.
        let dir2 = tempdir().unwrap();
        let cfg_path2 = dir2.path().join(REPO_CONFIG_FILENAME);
        let wf_dir2 = dir2.path().join(".github/workflows");
        let wf_path2 = wf_dir2.join("secondchair.yml");
        fs::create_dir_all(&wf_dir2).unwrap();
        fs::write(&cfg_path2, "original-config-2").unwrap();
        fs::write(&wf_path2, "original-workflow-2").unwrap();
        let lock_both = || {
            fs::set_permissions(&wf_dir2, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(dir2.path(), fs::Permissions::from_mode(0o555)).unwrap();
        };
        let rb_err = run_init_inner(
            dir2.path(),
            None,
            None,
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
            &SystemClock,
            None,
            Some(&lock_both),
            None,
        )
        .unwrap_err();
        fs::set_permissions(dir2.path(), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&wf_dir2, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(rb_err.exit_code(), 1);
        let rb_err_msg = rb_err.to_string();
        let CliError::InitRollbackFailed {
            backup_path: Some(bak_path),
            ..
        } = rb_err
        else {
            panic!("expected InitRollbackFailed with backup_path, got {rb_err:?}");
        };
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), "original-config-2");
        assert!(
            rb_err_msg.contains(&bak_path.display().to_string()),
            "expected error message to include backup path: {rb_err_msg}"
        );
        let _ = fs::remove_file(&bak_path);

        // 3. Newly created `.secondchair.toml` (not overwriting) where workflow dir AND
        //    repo root become unwritable before workflow persist -> InitPartialFailure
        //    surfaces both the workflow error and the unlink error instead of hiding it.
        let dir3 = tempdir().unwrap();
        let cfg_path3 = dir3.path().join(REPO_CONFIG_FILENAME);
        let wf_dir3 = dir3.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir3).unwrap();
        let lock_dir3 = || {
            fs::set_permissions(&wf_dir3, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(dir3.path(), fs::Permissions::from_mode(0o555)).unwrap();
        };
        let partial_err = run_init_inner(
            dir3.path(),
            None,
            None,
            &InitArgs {
                force: false,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
            &SystemClock,
            None,
            Some(&lock_dir3),
            None,
        )
        .unwrap_err();
        fs::set_permissions(dir3.path(), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&wf_dir3, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(partial_err.exit_code(), 1);
        let partial_msg = partial_err.to_string();
        assert!(
            matches!(partial_err, CliError::InitPartialFailure { .. }),
            "expected InitPartialFailure, got {partial_err:?}"
        );
        assert!(
            partial_msg.contains("failed to remove created file"),
            "expected unlink error in message: {partial_msg}"
        );
        assert!(cfg_path3.exists());
    }

    #[cfg(unix)]
    #[test]
    fn init_force_leaves_original_config_untouched_when_workflow_dir_unwritable() {
        // Root bypasses directory write permission checks.
        if rustix::process::getuid().is_root() {
            return;
        }
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join(REPO_CONFIG_FILENAME);
        let wf_dir = dir.path().join(".github/workflows");
        let wf_path = wf_dir.join("secondchair.yml");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(&cfg_path, "original-config").unwrap();
        fs::write(&wf_path, "original-workflow").unwrap();
        fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let err = run_init(
            dir.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 1);
        fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), "original-config");
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), "original-workflow");
    }

    #[cfg(unix)]
    #[test]
    fn init_rolls_back_or_retains_backups_when_sync_fails_after_preflight() {
        if rustix::process::getuid().is_root() {
            return;
        }
        // 1. Fresh repo: concurrent unmanaged `.coderabbit.yaml` written right before `apply_sync`
        //    causes `init` to fail with exit 3 and remove newly created config & workflow.
        let fresh = tempdir().unwrap();
        let plant_vendor = || {
            fs::write(fresh.path().join(".coderabbit.yaml"), "raced\n").unwrap();
        };
        let err = run_init_inner(
            fresh.path(),
            None,
            None,
            &InitArgs {
                force: false,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
            &SystemClock,
            None,
            None,
            Some(&plant_vendor),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!fresh.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!fresh.path().join(WORKFLOW_RELATIVE_PATH).exists());
        assert!(!fresh.path().join(".github").exists());

        // 2. `--force` overwrite: `apply_sync` fails while parent dirs become unwritable ->
        //    returns `InitRollbackFailed` (exit 1) and retains the original backups on disk.
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join(REPO_CONFIG_FILENAME);
        let wf_dir = dir.path().join(".github/workflows");
        let wf_path = wf_dir.join("secondchair.yml");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(&cfg_path, "orig-cfg-sync").unwrap();
        fs::write(&wf_path, "orig-wf-sync").unwrap();
        let lock_before_sync = || {
            fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        };
        let rb_err = run_init_inner(
            dir.path(),
            None,
            None,
            &InitArgs {
                force: true,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
            &SystemClock,
            None,
            None,
            Some(&lock_before_sync),
        )
        .unwrap_err();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(rb_err.exit_code(), 1);
        let msg = rb_err.to_string();
        assert!(msg.contains("sync vendor configs"), "msg={msg}");
        let CliError::InitRollbackFailed {
            backup_path: Some(bak_path),
            ..
        } = rb_err
        else {
            panic!("expected InitRollbackFailed with backup_path, got {rb_err:?}");
        };
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), "orig-wf-sync");
        assert!(msg.contains("backup retained at"), "msg={msg}");

        // 3. Deterministic read-only `.secondchair/` fails while staging `sync.lock` in Phase 2
        //    before writing any vendor configs, and `init` rolls back config + workflow cleanly.
        let ro_lock = tempdir().unwrap();
        let sc_dir = ro_lock.path().join(".secondchair");
        fs::create_dir_all(&sc_dir).unwrap();
        fs::set_permissions(&sc_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_err = run_init(
            ro_lock.path(),
            &InitArgs {
                force: false,
                no_workflow: false,
                action_repo: None,
                action_ref: None,
            },
        )
        .unwrap_err();
        fs::set_permissions(&sc_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(ro_err, CliError::Sync(_)),
            "expected bare CliError::Sync when nothing was written, got {ro_err:?}"
        );
        assert_eq!(ro_err.exit_code(), 1);
        assert!(!ro_lock.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!ro_lock.path().join(".github").exists());
        assert!(!ro_lock.path().join(".coderabbit.yaml").exists());
        assert!(!ro_lock.path().join(".greptile").exists());
        assert!(!sc_dir.join("sync.lock").exists());

        // 4. Mid-flight sync leftovers surface `InitPartialFailure` (or append to rollback error).
        let partial = combine_rollback_errors(
            "sync vendor configs",
            CliError::InitIo {
                path: PathBuf::from(".greptile/config.json"),
                source: std::io::Error::other("boom"),
            },
            [RollbackFailure::Partial {
                path: PathBuf::from(".coderabbit.yaml"),
                detail: Some("sync already wrote .coderabbit.yaml before failing".to_owned()),
            }],
        );
        assert!(matches!(partial, CliError::InitPartialFailure { .. }));
        assert!(partial.to_string().contains(".coderabbit.yaml"));
    }

    #[test]
    fn init_action_repo_and_ref_overrides_and_validation() {
        let dir = tempdir().unwrap();
        let sha = "72b1f23136e9f946ca754eea7234e1887af67161";

        let (report, warnings) = run_init(
            dir.path(),
            &InitArgs {
                force: false,
                no_workflow: false,
                action_repo: Some("fork-owner/secondchair".to_owned()),
                action_ref: Some(sha.to_owned()),
            },
        )
        .unwrap();
        assert!(report.workflow_path.is_some());
        let written = fs::read_to_string(dir.path().join(WORKFLOW_RELATIVE_PATH)).unwrap();
        assert!(written.contains(&format!("uses: fork-owner/secondchair@{sha}")));
        assert!(!written.contains(DEFAULT_ACTION_REPO));
        assert!(warnings.iter().any(|w| w.contains("actions/checkout@v6")));
        assert!(!warnings.iter().any(|w| w.contains(sha)));

        let bad_dir = tempdir().unwrap();
        for bad_repo in ["onlyowner", "../evil/repo", "bad repo/name", "a/b/c"] {
            let err = run_init(
                bad_dir.path(),
                &InitArgs {
                    force: false,
                    no_workflow: false,
                    action_repo: Some(bad_repo.to_owned()),
                    action_ref: None,
                },
            )
            .unwrap_err();
            assert!(matches!(
                err,
                CliError::Validation(ValidationError::InvalidActionRepo)
            ));
            assert!(!err.to_string().contains(bad_repo));
        }
        for bad_ref in [
            "main",
            "v0.1",
            "v0.1.0\nrun: id",
            "v0.1.0..v0.2.0",
            "72B1F23136E9F946CA754EEA7234E1887AF67161",
            "v0.1.0-",
        ] {
            let err = run_init(
                bad_dir.path(),
                &InitArgs {
                    force: false,
                    no_workflow: false,
                    action_repo: None,
                    action_ref: Some(bad_ref.to_owned()),
                },
            )
            .unwrap_err();
            assert!(matches!(
                err,
                CliError::Validation(ValidationError::InvalidActionRef)
            ));
            assert!(!err.to_string().contains(bad_ref));
        }
        assert!(!bad_dir.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!bad_dir.path().join(".github").exists());
        assert!(is_valid_action_ref("v0.1.0-alpha.3"));
        assert!(is_valid_action_ref(sha));
    }
}
