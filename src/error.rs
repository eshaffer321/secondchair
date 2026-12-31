//! Domain error taxonomy and CLI exit-code mapping.

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::error::Category as JsonErrorCategory;
use thiserror::Error;

use crate::quota::truncate_seconds;
use crate::types::{BucketId, CommitSha, PrNumber, ProviderName, RepoSlug};

/// Documented CLI process exit codes (see `docs/design/04-adapters-cli-and-actions.md`).
pub mod exit_code {
    pub const SUCCESS: u8 = 0;
    pub const RUNTIME: u8 = 1;
    pub const USAGE_OR_VALIDATION: u8 = 2;
    pub const OVERWRITE_OR_SYMLINK: u8 = 3;
    pub const SYNC_DRIFT: u8 = 4;
    pub const AUTH: u8 = 5;
    pub const ALL_EXHAUSTED: u8 = 6;
    pub const ALL_PROVIDERS_FAILED: u8 = 7;
}

/// Validated remote-write invocation context formatted into
/// [`ValidationError::RemoteWriteRequiresCi`] so the suggested
/// `gh workflow run` command targets the exact repository and preserves scoped
/// inputs (`03 §1`, `04 §5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteWriteTarget {
    Dispatch {
        repo: RepoSlug,
        pr: PrNumber,
    },
    Reconcile {
        repo: RepoSlug,
        pr: Option<PrNumber>,
        sha: Option<CommitSha>,
    },
    Reset {
        repo: RepoSlug,
        provider: Option<ProviderName>,
        clear_pending: bool,
    },
}

impl RemoteWriteTarget {
    /// Returns the CLI subcommand name (`"dispatch"`, `"reconcile"`, or `"reset"`).
    #[must_use]
    pub const fn command(&self) -> &'static str {
        match self {
            Self::Dispatch { .. } => "dispatch",
            Self::Reconcile { .. } => "reconcile",
            Self::Reset { .. } => "reset",
        }
    }

    /// Formats the matching `gh workflow run secondchair.yml` command using the
    /// validated repository and `04 §5` workflow inputs.
    #[must_use]
    pub fn workflow_command(&self) -> String {
        match self {
            Self::Dispatch { repo, pr } => {
                format!("gh workflow run secondchair.yml -R {repo} -f mode=dispatch -f pr={pr}")
            }
            Self::Reconcile { repo, .. } => {
                format!("gh workflow run secondchair.yml -R {repo} -f mode=reconcile-all")
            }
            Self::Reset {
                repo,
                provider,
                clear_pending,
            } => {
                let mut cmd = format!("gh workflow run secondchair.yml -R {repo} -f mode=reset");
                if let Some(name) = provider {
                    cmd.push_str(&format!(" -f provider={name}"));
                }
                if *clear_pending {
                    cmd.push_str(" -f clear_pending=true");
                }
                cmd
            }
        }
    }

    fn extra_hint(&self) -> String {
        match self {
            Self::Dispatch { .. } => " (or pass `--dry-run` for a read-only preview)".to_owned(),
            Self::Reconcile { pr: Some(n), .. } => format!(
                " (note: `reconcile-all` reconciles all pending PRs, not only PR #{n}; or pass `--dry-run` for a read-only preview)"
            ),
            Self::Reconcile { sha: Some(s), .. } => format!(
                " (note: `reconcile-all` reconciles all pending PRs, not only commit {}; or pass `--dry-run` for a read-only preview)",
                s.short()
            ),
            Self::Reconcile { .. } => " (or pass `--dry-run` for a read-only preview)".to_owned(),
            Self::Reset { .. } => String::new(),
        }
    }
}

/// Input, identifier, or configuration validation errors (exit code `2`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error(
        "invalid repository slug {0:?}: expected `owner/name` with [A-Za-z0-9._-]+ (excluding `.` and `..`)"
    )]
    InvalidRepoSlug(String),

    #[error("invalid commit SHA {0:?}: expected 40 or 64 lowercase hex characters")]
    InvalidSha(String),

    #[error("invalid pull request number {0:?}: expected a positive integer")]
    InvalidPrNumber(String),

    #[error("invalid provider name {0:?}: expected `^[a-z0-9][a-z0-9_-]{{0,62}}$` and not `none`")]
    InvalidProviderName(String),

    #[error("invalid bucket ID {0:?}: expected `^[a-z0-9][a-z0-9_-]{{0,62}}$` and not `none`")]
    InvalidBucketId(String),

    #[error("invalid reset day {0:?}: expected an integer in 1..=28")]
    InvalidResetDay(String),

    #[error("unsupported schema_version {found}: expected {expected}")]
    UnsupportedSchemaVersion { found: u32, expected: u32 },

    #[error("invalid {field}: quota cap must be at least 1")]
    ZeroCap { field: String },

    #[error("invalid {field}: {value} exceeds maximum allowed cap {max}")]
    CapTooLarge { field: String, value: u32, max: u32 },

    #[error("invalid {field}: {value} minutes is outside allowed range {min}..={max}")]
    InvalidCooldownRange {
        field: String,
        value: u64,
        min: u64,
        max: u64,
    },

    #[error("invalid {field}: {value} seconds is outside allowed range {min}..={max}")]
    InvalidTimeoutRange {
        field: String,
        value: u64,
        min: u64,
        max: u64,
    },

    #[error(
        "invalid max_stdin_bytes for profile `{profile}`: {value} is outside allowed range {min}..={max}"
    )]
    InvalidMaxStdinBytes {
        profile: ProviderName,
        value: usize,
        min: usize,
        max: usize,
    },

    #[error("profile `{profile}` must specify a non-empty `argv` executable")]
    EmptyArgv { profile: ProviderName },

    #[error("profile `{profile}` has invalid `argv`: {reason}")]
    InvalidArgv {
        profile: ProviderName,
        reason: &'static str,
    },

    #[error("profile `{profile}` uses forbidden shell executable {command:?} in `argv[0]`")]
    ShellCommandForbidden {
        profile: ProviderName,
        command: String,
    },

    /// Intentionally omits the raw rejected value so an accidentally pasted
    /// secret is never echoed into error messages or logs.
    #[error(
        "invalid environment variable name in {field}: expected `^[A-Z_][A-Z0-9_]*$` (provide a variable name, not a secret value)"
    )]
    InvalidEnvVarName { field: String },

    #[error(
        "profile `{profile}` cannot include exit code 0 in `rate_limit_exit_codes` (exit 0 is always treated as completed)"
    )]
    ZeroRateLimitExitCode { profile: ProviderName },

    #[error(
        "profile `{profile}` cannot include an empty or whitespace-only entry in `rate_limit_patterns`"
    )]
    EmptyRateLimitPattern { profile: ProviderName },

    #[error("profile `{profile}` has invalid `binary`: {reason}")]
    InvalidAgyBinary {
        profile: ProviderName,
        reason: &'static str,
    },

    #[error("profile `{profile}` has invalid `model`: {reason}")]
    InvalidAgyModel {
        profile: ProviderName,
        reason: &'static str,
    },

    #[error("profile `{profile}` has invalid `prompt`: {reason}")]
    InvalidAgyPrompt {
        profile: ProviderName,
        reason: &'static str,
    },

    #[error("profile `{profile}` has invalid `allow_permissions`: {reason}")]
    InvalidAgyAllowPermission {
        profile: ProviderName,
        reason: &'static str,
    },

    #[error("profile `{profile}` has invalid `binary`: {reason}")]
    InvalidCodexBinary {
        profile: ProviderName,
        reason: &'static str,
    },

    #[error("profile `{profile}` has invalid `model`: {reason}")]
    InvalidCodexModel {
        profile: ProviderName,
        reason: &'static str,
    },

    #[error("profile `{profile}` has invalid `prompt`: {reason}")]
    InvalidCodexPrompt {
        profile: ProviderName,
        reason: &'static str,
    },

    #[error(
        "profile `{profile}` could not infer `quota_group` from `model` (expected `gemini-*`, `claude-*`, or `gpt-*`); set `quota_group = \"third_party\"` or `\"gemini\"` explicitly"
    )]
    UninferredAgyQuotaGroup { profile: ProviderName },

    #[error(
        "profile `{profile}` has invalid `min_remaining_fraction`: expected a finite number in `[0.0, 1.0)` that rounds below `1.0` at 0.01% precision"
    )]
    InvalidMinRemainingFraction { profile: ProviderName },

    #[error(
        "invalid `state_file`: path must be non-empty, absolute, and name a file (`~` is not expanded)"
    )]
    InvalidStateFilePath,

    #[error("unknown profile `{profile}` referenced in {location}")]
    UnknownProfile {
        profile: ProviderName,
        location: String,
    },

    #[error("duplicate profile `{profile}` referenced in {location}")]
    DuplicateProfileInOrder {
        profile: ProviderName,
        location: String,
    },

    #[error(
        "profiles `{first_profile}` and `{second_profile}` share bucket `{bucket}` with conflicting `{field}`"
    )]
    IncompatibleBucketQuota {
        bucket: BucketId,
        first_profile: ProviderName,
        second_profile: ProviderName,
        field: &'static str,
    },

    #[error("unsupported `--state-backend {backend}` for `{command}`: {detail}")]
    UnsupportedBackendForCommand {
        command: &'static str,
        backend: &'static str,
        detail: &'static str,
    },

    #[error(
        "`secondchair run` cannot execute inside GitHub Actions (GITHUB_ACTIONS=true); local review subprocesses are local-only in v1"
    )]
    RunDisallowedInCi,

    #[error(
        "`secondchair {}` cannot mutate remote state outside GitHub Actions (GITHUB_ACTIONS=true); invoke it via `{}`{}",
        target.command(),
        target.workflow_command(),
        target.extra_hint()
    )]
    RemoteWriteRequiresCi { target: RemoteWriteTarget },

    /// Intentionally omits the raw rejected value so an accidentally pasted
    /// secret or path payload is never echoed into error messages or logs.
    #[error(
        "invalid GitHub Actions variable name: expected `^[A-Z_][A-Z0-9_]*$` without the `GITHUB_` prefix"
    )]
    InvalidVariableName,

    /// Intentionally omits the raw URL so embedded credentials or query strings
    /// can never leak into error messages or logs.
    #[error("invalid GitHub API base URL: {reason}")]
    InvalidGithubApiBaseUrl { reason: &'static str },

    /// Intentionally omits the raw header value.
    #[error("invalid GitHub API version header value")]
    InvalidGithubApiVersion,

    #[error("invalid max_github_pages: {value} is outside allowed range {min}..={max}")]
    InvalidMaxGithubPages {
        value: usize,
        min: usize,
        max: usize,
    },

    #[error("invalid `{field}`: duration must be greater than zero")]
    InvalidClientTimeout { field: &'static str },

    #[error("invalid `{flag}`: path must not be empty")]
    EmptyPathFlag { flag: &'static str },

    #[error(
        "invalid `--state-file`: path must be non-empty, name a file, and not start with `~` (`~` is not expanded)"
    )]
    InvalidStateFileFlag,

    #[error(
        "cannot determine default user config path: set an absolute XDG_CONFIG_HOME or HOME (Windows: APPDATA), or pass --user-config"
    )]
    UnresolvableUserConfigPath,

    #[error(
        "cannot determine default local state path: set an absolute XDG_STATE_HOME or HOME (Windows: LOCALAPPDATA), configure state_file, or pass --state-file"
    )]
    UnresolvableStateFilePath,

    #[error(
        "cannot determine default base branch (checked origin/HEAD, main, master); pass --base <branch>"
    )]
    UnresolvableBaseRef,

    #[error(
        "invalid `--base` reference: must be non-empty, contain no NUL or newline bytes, and not start with `-`"
    )]
    InvalidBaseRef,

    /// Intentionally omits the raw rejected path so unexpected payloads or
    /// accidentally pasted secrets are never echoed into error messages or logs.
    #[error("invalid `--instructions` path: {reason}")]
    InvalidInstructionsPath { reason: &'static str },

    #[error(
        "`--fresh` requires at least one resolved `coderabbit-cli`, `agy-cli`, `codex-cli`, or `cubic-cli` profile"
    )]
    NoCodeRabbitCliProfile,

    #[error(
        "`--instructions` requires at least one resolved `coderabbit-cli`, `greptile-cli`, `agy-cli`, `codex-cli`, or `cubic-cli` profile"
    )]
    NoInstructionsCapableProfile,

    #[error(
        "`coderabbit-cli` profile `{profile}` already specifies `-c`/`--config` in `argv` and cannot be combined with `--instructions`"
    )]
    CodeRabbitProfileConfigConflict { profile: ProviderName },

    #[error(
        "`greptile-cli` profile `{profile}` already specifies `--instructions` in `argv` and cannot be combined with `--instructions`"
    )]
    GreptileProfileInstructionsConflict { profile: ProviderName },

    #[error(
        "`cubic-cli` profile `{profile}` already specifies `-p`/`--prompt` in `argv` and cannot be combined with `--instructions`"
    )]
    CubicProfilePromptConflict { profile: ProviderName },

    /// Intentionally does not disclose whether `profile` exists in `user.profiles`.
    #[error("invalid `{flag} {profile}`: profile is not in the resolved local profile chain")]
    UnknownProfileFilter {
        flag: &'static str,
        profile: ProviderName,
    },

    #[error(
        "conflicting profile filter: `{profile}` was passed to both `--profile` and `--exclude`"
    )]
    ConflictingProfileFilter { profile: ProviderName },

    #[error("profile filters excluded every resolved local profile")]
    EmptyFilteredProfiles,

    #[error("the argument `--verbose` cannot be used with `--quiet`")]
    ConflictingVerbosityFlags,

    #[error("duplicate PR provider `{provider}` in provider list")]
    DuplicateProviderName { provider: ProviderName },

    #[error("PR provider `{provider}` policy does not match adapter `{field}`")]
    ProviderAdapterMismatch {
        provider: ProviderName,
        field: &'static str,
    },

    #[error("provider `{provider}` uses a local provider kind and cannot run in the PR engine")]
    LocalProviderNotAllowedInPrEngine { provider: ProviderName },

    /// Intentionally omits the raw rejected value so unexpected secrets or
    /// control characters never leak into error messages or logs.
    #[error("invalid PR provider `{provider}` field `{field}`: {reason}")]
    InvalidProviderField {
        provider: ProviderName,
        field: &'static str,
        reason: &'static str,
    },

    #[error("invalid `timeout_breaker_threshold`: {value} must be at least 1")]
    InvalidTimeoutBreakerThreshold { value: u32 },

    #[error("invalid state `max_bytes`: {value} is outside allowed range {min}..={max}")]
    InvalidStateMaxBytes {
        value: usize,
        min: usize,
        max: usize,
    },

    #[error(
        "invalid state `reserve_headroom_bytes`: {value} must be strictly less than {max_exclusive} (`max_bytes / 4`)"
    )]
    InvalidReserveHeadroomBytes { value: usize, max_exclusive: usize },

    #[error("triggers.dispatch.min_diff_lines ({min}) must not exceed max_diff_lines ({max})")]
    InvalidDiffLineRange { min: u64, max: u64 },

    #[error("at least one PR provider must be configured for dispatch")]
    NoProvidersConfigured,

    #[error("state store targets repository `{actual}`, expected `{expected}`")]
    StoreRepositoryMismatch {
        expected: RepoSlug,
        actual: RepoSlug,
    },

    #[error("invalid state `{field}`: {value} must be at least 1")]
    InvalidStateRetention { field: &'static str, value: usize },

    /// Intentionally omits the raw URL so credentials or private endpoints cannot leak.
    #[error(
        "untrusted API origin in `{field}`; approve custom HTTPS origins in trusted user config (`allowed_github_api_origins` / `allowed_greptile_endpoints`)"
    )]
    UntrustedApiOrigin { field: &'static str },

    /// Intentionally omits the raw env-var name so accidentally pasted secrets cannot leak.
    #[error(
        "untrusted `api_key_env` pairing for PR provider `{provider}`; approve explicit `(origin, api_key_env)` entries in trusted user config (`allowed_greptile_endpoints`)"
    )]
    UntrustedApiKeyEnv { provider: ProviderName },

    /// Intentionally omits the raw env-var name so accidentally pasted secrets cannot leak.
    #[error(
        "forbidden `api_key_env` for PR provider `{provider}`: GitHub/Actions/runner credential variables cannot be used as remote vendor API keys"
    )]
    ForbiddenRemoteApiKeyEnv { provider: ProviderName },

    #[error("`--config` cannot be combined with `--no-workflow` on `init`")]
    InitConfigWithNoWorkflow,

    #[error(
        "`--config` path resolves to the workflow output `.github/workflows/secondchair.yml`; choose a different config path or pass `--no-workflow`"
    )]
    InitConfigConflictsWithWorkflow,

    #[error("`--config` path resolves to a `sync` output file; choose a different config path")]
    ConfigConflictsWithSyncTarget,

    /// Intentionally omits the raw `--action-repo` string so unexpected input cannot leak.
    #[error("invalid `--action-repo`: expected `owner/repo`")]
    InvalidActionRepo,

    /// Intentionally omits the raw `--action-ref` string so unexpected input cannot leak.
    #[error(
        "invalid `--action-ref`: expected a SemVer tag (`vX.Y.Z` with optional prerelease) or a 40/64-character lowercase hex commit SHA"
    )]
    InvalidActionRef,

    /// Intentionally omits the raw `tone_instructions` text so review content or
    /// accidentally embedded secrets are never echoed into error output or logs.
    #[error(
        "CodeRabbit `tone_instructions` length ({chars} characters) exceeds maximum of {max} characters"
    )]
    ToneInstructionsTooLong { chars: usize, max: usize },

    #[error("unsupported `sync.coderabbit_schema_version` {found}: expected {expected}")]
    UnsupportedCodeRabbitSchemaVersion { found: u32, expected: &'static str },

    /// Intentionally omits the raw rejected ID so unexpected content or secrets
    /// are never echoed into error messages or logs.
    #[error("invalid `review.rules[{index}].id`: expected `^[a-z0-9][a-z0-9-]{{0,62}}$`")]
    InvalidReviewRuleId { index: usize },

    #[error("duplicate review rule ID `{id}` in `review.rules`")]
    DuplicateReviewRuleId { id: String },

    /// Intentionally omits raw rejected override values or keys so secrets
    /// cannot leak into error messages or logs.
    #[error("invalid `[overrides.{vendor}]`: {reason}")]
    InvalidOverride {
        vendor: &'static str,
        reason: &'static str,
    },
}

impl ValidationError {
    /// Returns the numeric CLI exit code for this error (`2`).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        exit_code::USAGE_OR_VALIDATION
    }

    /// Returns the `std::process::ExitCode` for this error (`2`).
    pub fn process_exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code())
    }
}

/// Errors returned when loading, parsing, or validating configuration files (exit code `2`).
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("configuration file not found: {}", path.display())]
    NotFound { path: PathBuf },

    /// Returned when a semi-trusted repository configuration path is a symlink.
    ///
    /// Distinct from Milestone 3's `SyncError::SymlinkRefused` (exit code `3`);
    /// configuration loading failures uniformly exit with code `2`.
    #[error("refusing to load symlinked repository configuration: {}", path.display())]
    SymlinkRefused { path: PathBuf },

    #[error("failed to read configuration file {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Sanitized TOML parse error.
    ///
    /// Deliberately does **not** retain the underlying `toml::de::Error` (whose
    /// `Display` and `Debug` representations can embed source snippets, raw
    /// field values, or the entire TOML document) and restricts `message` to a
    /// `&'static str` so runtime input bytes can never leak into logs or
    /// error output.
    #[error(
        "failed to parse TOML configuration{}{}: {message}",
        display_path_suffix(path),
        display_location(*line, *column)
    )]
    TomlParse {
        path: Option<PathBuf>,
        line: Option<usize>,
        column: Option<usize>,
        message: &'static str,
    },

    #[error(transparent)]
    Validation(#[from] ValidationError),
}

impl ConfigError {
    /// Builds a sanitized [`ConfigError::TomlParse`] without retaining raw input.
    #[must_use]
    pub(crate) fn from_toml_error(
        path: Option<PathBuf>,
        input: &str,
        err: &toml::de::Error,
    ) -> Self {
        let (line, column) = err
            .span()
            .map(|span| byte_offset_to_line_col(input, span.start))
            .unzip();
        Self::TomlParse {
            path,
            line,
            column,
            message: sanitize_toml_error_message(err.message()),
        }
    }

    /// Returns the numeric CLI exit code for this error (`2`).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        exit_code::USAGE_OR_VALIDATION
    }

    /// Returns the `std::process::ExitCode` for this error (`2`).
    pub fn process_exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code())
    }
}

/// Sanitized errors returned by the GitHub REST client (`01 §6`).
///
/// Deliberately never retains raw `reqwest::Error` values (which can embed URLs,
/// query strings, or transport internals), authorization tokens, headers, or
/// response bodies in `Display`, `Debug`, or [`std::error::Error::source`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GitHubError {
    #[error("GitHub API authentication failed (HTTP 401 Unauthorized)")]
    Unauthorized,

    #[error("GitHub API access forbidden (HTTP 403 Forbidden): {hint}")]
    Forbidden { hint: &'static str },

    #[error("GitHub API resource not found (HTTP 404 Not Found)")]
    NotFound,

    #[error("GitHub API rate limit exceeded{}", display_reset_at(*reset_at))]
    RateLimited { reset_at: Option<DateTime<Utc>> },

    #[error("GitHub API returned unexpected HTTP status {status}")]
    HttpStatus { status: u16 },

    #[error("GitHub API transport error: {reason}")]
    Transport {
        reason: &'static str,
        /// `true` when the failure occurred strictly before sending request
        /// bytes over an established connection (e.g. connect/DNS/TLS or
        /// request builder error).
        is_connect: bool,
        /// `true` when the underlying request timed out.
        is_timeout: bool,
        /// `true` for transient network/timeout/body-stream errors; `false`
        /// for deterministic request-builder, URL/path, redirect-limit, header,
        /// size-limit, or response-contract errors.
        is_retryable: bool,
    },

    #[error("GitHub API attempted a redirect or pagination link to a different origin")]
    CrossHostRedirect,
}

impl GitHubError {
    /// Builds a sanitized [`GitHubError::Transport`] from a `reqwest::Error`
    /// without retaining the underlying error, URL, headers, or body.
    #[must_use]
    pub(crate) fn from_reqwest_error(err: &reqwest::Error) -> Self {
        let is_connect = err.is_connect() || err.is_builder();
        let is_timeout = err.is_timeout();
        let (reason, is_retryable) = if err.is_builder() {
            ("failed to build HTTP request", false)
        } else if err.is_timeout() && err.is_connect() {
            ("connection timed out", true)
        } else if err.is_timeout() {
            ("request timed out", true)
        } else if err.is_connect() {
            ("failed to connect to GitHub API", true)
        } else if err.is_redirect() {
            ("redirect rejected or exceeded limit", false)
        } else if err.is_body() {
            ("failed to read or write HTTP body", true)
        } else if err.is_decode() {
            ("failed to decode HTTP response body", false)
        } else if err.is_request() {
            ("HTTP request error", true)
        } else {
            ("unexpected HTTP transport error", true)
        };
        Self::Transport {
            reason,
            is_connect,
            is_timeout,
            is_retryable,
        }
    }

    /// Returns `true` for authentication or authorization failures (exit `5`).
    #[must_use]
    pub const fn is_auth(&self) -> bool {
        matches!(self, Self::Unauthorized | Self::Forbidden { .. })
    }

    /// Returns the numeric CLI exit code for this error (`5` for auth, `1` otherwise).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        if self.is_auth() {
            exit_code::AUTH
        } else {
            exit_code::RUNTIME
        }
    }

    /// Returns the `std::process::ExitCode` for this error.
    pub fn process_exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code())
    }
}

/// Errors returned when loading, locking, parsing, compacting, or persisting state
/// (exit code `1`, or `5` when wrapping a GitHub authentication error).
#[derive(Debug, Error)]
pub enum StateError {
    #[error("state file I/O error at {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to acquire state lock {}: {source}", path.display())]
    Lock {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Returned when the state file or its sidecar lock file is a symlink.
    ///
    /// Distinct from Milestone 3's `SyncError::SymlinkRefused` (exit code `3`);
    /// local state errors uniformly exit with code `1`.
    #[error("refusing to use symlinked state path: {}", path.display())]
    SymlinkRefused { path: PathBuf },

    /// Sanitized JSON serialization or deserialization error.
    ///
    /// Deliberately does **not** retain the underlying `serde_json::Error`
    /// (whose `Display` and `Debug` representations can embed raw keys or
    /// values from the file) and restricts `message` to a `&'static str` so
    /// runtime input bytes can never leak into logs or error output.
    #[error(
        "state JSON error{}{}: {message}",
        display_path_suffix(path),
        display_location(*line, *column)
    )]
    Serialize {
        path: Option<PathBuf>,
        line: Option<usize>,
        column: Option<usize>,
        message: &'static str,
    },

    #[error("remote state conflict: GitHub Actions variable already exists")]
    Conflict,

    #[error("unsupported state schema_version {0}: expected 1")]
    UnsupportedSchemaVersion(u32),

    #[error("state repository_id mismatch: expected {expected}, found {actual}")]
    RepositoryMismatch { expected: u64, actual: u64 },

    #[error("state exceeds size budget: {bytes} bytes (max {max_bytes} bytes)")]
    BudgetExceeded { bytes: usize, max_bytes: usize },

    /// Returned when a `spawn_blocking` state operation is cancelled or panics.
    ///
    /// Restricts `reason` to a `&'static str` so panic payloads cannot leak.
    #[error("background state task failed: {reason}")]
    BlockingTask { reason: &'static str },

    #[error(transparent)]
    GitHub(#[from] GitHubError),
}

impl StateError {
    /// Builds a sanitized [`StateError::Serialize`] from a `serde_json` decode error
    /// without retaining raw JSON input.
    #[must_use]
    pub(crate) fn from_json_error(path: Option<PathBuf>, err: &serde_json::Error) -> Self {
        let line = NonZeroUsize::new(err.line()).map(NonZeroUsize::get);
        let column = line.and_then(|_| NonZeroUsize::new(err.column()).map(NonZeroUsize::get));
        Self::Serialize {
            path,
            line,
            column,
            message: sanitize_json_error(err),
        }
    }

    /// Builds a sanitized [`StateError::Serialize`] from a `serde_json` encode error
    /// without retaining raw state values.
    #[must_use]
    pub(crate) fn from_json_encode_error(path: Option<PathBuf>, _err: &serde_json::Error) -> Self {
        Self::Serialize {
            path,
            line: None,
            column: None,
            message: "failed to serialize state as JSON",
        }
    }

    /// Builds a sanitized [`StateError::BlockingTask`] from a Tokio `JoinError`
    /// without retaining panic payloads.
    #[must_use]
    pub(crate) fn from_join_error(err: &tokio::task::JoinError) -> Self {
        Self::BlockingTask {
            reason: if err.is_cancelled() {
                "blocking state operation was cancelled"
            } else {
                "blocking state operation panicked"
            },
        }
    }

    /// Returns a copy of this error with `path` attached when currently unset.
    #[must_use]
    pub(crate) fn with_path_if_none(self, path: &std::path::Path) -> Self {
        match self {
            Self::Serialize {
                path: None,
                line,
                column,
                message,
            } => Self::Serialize {
                path: Some(path.to_path_buf()),
                line,
                column,
                message,
            },
            other => other,
        }
    }

    /// Returns the numeric CLI exit code for this error (`5` for GitHub auth
    /// errors, `1` otherwise).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::GitHub(err) => err.exit_code(),
            Self::Io { .. }
            | Self::Lock { .. }
            | Self::SymlinkRefused { .. }
            | Self::Serialize { .. }
            | Self::Conflict
            | Self::UnsupportedSchemaVersion(_)
            | Self::RepositoryMismatch { .. }
            | Self::BudgetExceeded { .. }
            | Self::BlockingTask { .. } => exit_code::RUNTIME,
        }
    }

    /// Returns the `std::process::ExitCode` for this error (`1`).
    pub fn process_exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code())
    }
}

/// Sanitized errors returned by the unified config compiler and
/// `.secondchair/sync.lock` safety layer (`01 §6`).
///
/// Deliberately never retains raw `serde_json::Error` values, user review
/// instructions, override values, or rendered target contents in `Display`,
/// `Debug`, or [`std::error::Error::source`].
#[derive(Debug, Error)]
pub enum SyncError {
    #[error(transparent)]
    Validation(#[from] ValidationError),

    #[error(
        "refusing to modify or remove unmanaged, modified, or non-regular path (pass `--force` only to overwrite existing regular targets): {}",
        path.display()
    )]
    OverwriteRefused { path: PathBuf },

    #[error("refusing to traverse or modify symlinked path: {}", path.display())]
    SymlinkRefused { path: PathBuf },

    #[error(
        "compiled config drift detected in {} file(s): {}",
        paths.len(),
        display_path_list(paths)
    )]
    DriftDetected { paths: Vec<PathBuf> },

    #[error("sync I/O error at {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Sanitized rendering or target-planning failure (never embeds raw content).
    #[error("failed to render sync target {}: {message}", path.display())]
    Render {
        path: PathBuf,
        message: &'static str,
    },

    /// Sanitized `.secondchair/sync.lock` parse, schema, or validation error.
    ///
    /// Restricts `message` to a `&'static str` and omits raw `serde_json::Error`
    /// so untrusted lockfile keys/values cannot leak into error output.
    #[error(
        "invalid sync lockfile{}{}: {message}",
        display_path_suffix(path),
        display_location(*line, *column)
    )]
    Lockfile {
        path: Option<PathBuf>,
        line: Option<usize>,
        column: Option<usize>,
        message: &'static str,
    },
}

impl SyncError {
    /// Builds a sanitized [`SyncError::Lockfile`] from a `serde_json` decode
    /// error without retaining raw JSON input.
    #[must_use]
    pub(crate) fn from_lockfile_json_error(path: Option<PathBuf>, err: &serde_json::Error) -> Self {
        let line = NonZeroUsize::new(err.line()).map(NonZeroUsize::get);
        let column = line.and_then(|_| NonZeroUsize::new(err.column()).map(NonZeroUsize::get));
        Self::Lockfile {
            path,
            line,
            column,
            message: sanitize_json_error(err),
        }
    }

    /// Builds a [`SyncError::Lockfile`] for a semantic lockfile validation error.
    #[must_use]
    pub(crate) fn lockfile(path: Option<PathBuf>, message: &'static str) -> Self {
        Self::Lockfile {
            path,
            line: None,
            column: None,
            message,
        }
    }

    /// Returns the numeric CLI exit code for this error (`01 §6`):
    /// - [`Self::Validation`] → `2`
    /// - [`Self::OverwriteRefused`] / [`Self::SymlinkRefused`] → `3`
    /// - [`Self::DriftDetected`] → `4`
    /// - [`Self::Io`] / [`Self::Render`] / [`Self::Lockfile`] → `1`
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Validation(err) => err.exit_code(),
            Self::OverwriteRefused { .. } | Self::SymlinkRefused { .. } => {
                exit_code::OVERWRITE_OR_SYMLINK
            }
            Self::DriftDetected { .. } => exit_code::SYNC_DRIFT,
            Self::Io { .. } | Self::Render { .. } | Self::Lockfile { .. } => exit_code::RUNTIME,
        }
    }

    /// Returns the `std::process::ExitCode` for this error.
    pub fn process_exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code())
    }
}

/// Sanitized top-level orchestration error taxonomy (`01 §6`).
///
/// Deliberately never retains raw tokens, headers, HTTP bodies, or
/// `reqwest::Error` values in `Display`, `Debug`, or [`std::error::Error::source`].
#[derive(Debug, Error)]
pub enum EngineError {
    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    State(#[from] StateError),

    #[error(transparent)]
    GitHub(#[from] GitHubError),

    #[error("all configured providers are currently in cooldown or exhausted")]
    AllExhausted,

    #[error("all configured providers failed transiently")]
    AllProvidersFailed,

    #[error("authentication or authorization failed")]
    AuthFailed,

    #[error(
        "attempt counter {attempt} for PR #{pr_number} exceeds maximum supported marker attempt {max}"
    )]
    AttemptLimitExceeded {
        pr_number: PrNumber,
        attempt: u32,
        max: u32,
    },
}

impl EngineError {
    /// Returns `true` when this error represents an authentication or
    /// authorization failure (exit code `5`).
    #[must_use]
    pub const fn is_auth(&self) -> bool {
        self.exit_code() == exit_code::AUTH
    }

    /// Returns the numeric CLI exit code for this error (`01 §6`):
    /// - [`Self::AllExhausted`] → `6`
    /// - [`Self::AllProvidersFailed`] → `7`
    /// - [`Self::AuthFailed`] → `5`
    /// - [`Self::AttemptLimitExceeded`] → `1`
    /// - Inner `Config` / `State` / `GitHub` errors delegate directly (keeping
    ///   GitHub auth errors at `5`).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Config(err) => err.exit_code(),
            Self::State(err) => err.exit_code(),
            Self::GitHub(err) => err.exit_code(),
            Self::AllExhausted => exit_code::ALL_EXHAUSTED,
            Self::AllProvidersFailed => exit_code::ALL_PROVIDERS_FAILED,
            Self::AuthFailed => exit_code::AUTH,
            Self::AttemptLimitExceeded { .. } => exit_code::RUNTIME,
        }
    }

    /// Returns the `std::process::ExitCode` for this error.
    pub fn process_exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code())
    }
}

impl From<ValidationError> for EngineError {
    fn from(err: ValidationError) -> Self {
        Self::Config(ConfigError::Validation(err))
    }
}

fn byte_offset_to_line_col(input: &str, offset: usize) -> (usize, usize) {
    let clamped = offset.min(input.len());
    let mut line = 1usize;
    let mut column = 1usize;
    for (idx, ch) in input.char_indices() {
        if idx >= clamped {
            break;
        }
        if ch == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (line, column)
}

fn sanitize_toml_error_message(msg: &str) -> &'static str {
    sanitize_serde_data_message(msg).unwrap_or("invalid TOML syntax or structure")
}

fn sanitize_json_error(err: &serde_json::Error) -> &'static str {
    match err.classify() {
        JsonErrorCategory::Eof => "unexpected end of JSON input",
        JsonErrorCategory::Syntax => "invalid JSON syntax",
        JsonErrorCategory::Io => "JSON I/O error",
        JsonErrorCategory::Data => {
            let rendered = err.to_string();
            sanitize_serde_data_message(&rendered).unwrap_or("invalid JSON structure or value")
        }
    }
}

fn sanitize_serde_data_message(msg: &str) -> Option<&'static str> {
    let msg = msg.strip_prefix("state JSON error: ").unwrap_or(msg);
    if msg.starts_with("missing field `schema_version`") {
        return Some("missing required field `schema_version`");
    }
    if msg.starts_with("missing field `kind`") {
        return Some("missing required field `kind`");
    }
    if msg.starts_with("missing field `bucket`") {
        return Some("missing required field `bucket`");
    }
    if msg.starts_with("missing field `argv`") {
        return Some("missing required field `argv`");
    }
    if msg.starts_with("missing field `updated_at`") {
        return Some("missing required field `updated_at`");
    }
    if msg.starts_with("missing field `buckets`") {
        return Some("missing required field `buckets`");
    }
    if msg.starts_with("missing field `active_reservations`") {
        return Some("missing required field `active_reservations`");
    }
    if msg.starts_with("missing field `id`") {
        return Some("missing required field `id`");
    }
    if msg.starts_with("missing field `created_at`") {
        return Some("missing required field `created_at`");
    }
    if msg.starts_with("missing field `credits`") {
        return Some("missing required field `credits`");
    }
    if msg.starts_with("missing field `repository_id`") {
        return Some("missing required field `repository_id`");
    }
    if msg.starts_with("missing field `revision`") {
        return Some("missing required field `revision`");
    }
    if msg.starts_with("missing field `providers`") {
        return Some("missing required field `providers`");
    }
    if msg.starts_with("missing field `pending_dispatches`") {
        return Some("missing required field `pending_dispatches`");
    }
    if msg.starts_with("missing field `attempt_ledger`") {
        return Some("missing required field `attempt_ledger`");
    }
    if msg.starts_with("missing field `files`") {
        return Some("missing required field `files`");
    }

    let mapped = if msg.starts_with("missing field ") {
        "missing required field"
    } else if msg.starts_with("unknown field ") {
        "unknown field"
    } else if msg.starts_with("unknown variant ") {
        "unknown variant"
    } else if msg.starts_with("duplicate field ") || msg.starts_with("duplicate key") {
        "duplicate field"
    } else if msg.starts_with("invalid type:") {
        "invalid value type"
    } else if msg.starts_with("invalid value:") {
        "invalid value"
    } else if msg.starts_with("invalid length") {
        "invalid length"
    } else if msg.starts_with("invalid provider name ") {
        "invalid provider name (expected `^[a-z0-9][a-z0-9_-]{0,62}$` and not `none`)"
    } else if msg.starts_with("invalid bucket ID ") {
        "invalid bucket ID (expected `^[a-z0-9][a-z0-9_-]{0,62}$` and not `none`)"
    } else if msg.starts_with("invalid reset day ") {
        "invalid reset day (expected an integer in 1..=28)"
    } else if msg.starts_with("invalid repository slug ") {
        "invalid repository slug"
    } else if msg.starts_with("invalid commit SHA ") {
        "invalid commit SHA"
    } else if msg.starts_with("invalid pull request number ") {
        "invalid pull request number"
    } else if msg.starts_with("reservation ID must not be empty") {
        "reservation ID must not be empty"
    } else if msg.starts_with("active reservation map key does not match") {
        "active reservation map key does not match reservation id"
    } else if msg.starts_with("monthly_count must be zero when monthly_window_start is unset") {
        "monthly_count must be zero when monthly_window_start is unset"
    } else if msg.starts_with("monthly_window_start must be 00:00:00Z on day 1..=28") {
        "monthly_window_start must be 00:00:00Z on day 1..=28"
    } else if msg.starts_with("cooldown metadata requires cooldown_until") {
        "cooldown metadata requires cooldown_until"
    } else if msg.starts_with("reservation credits must be zero when window_start is unset") {
        "reservation credits must be zero when window_start is unset"
    } else if msg.starts_with("reservation window_start must be 00:00:00Z on day 1..=28") {
        "reservation window_start must be 00:00:00Z on day 1..=28"
    } else if msg.starts_with("reservation expires_at must not precede created_at") {
        "reservation expires_at must not precede created_at"
    } else if msg.starts_with("unsupported state schema_version ") {
        "unsupported state schema_version"
    } else {
        sanitize_pr_state_validation_message(msg)?
    };
    Some(mapped)
}

fn sanitize_pr_state_validation_message(msg: &str) -> Option<&'static str> {
    let msg = msg.strip_prefix("state JSON error: ").unwrap_or(msg);
    const ALLOWED: &[&str] = &[
        "exhausted_reason requires exhausted_until",
        "stored reason must be an allowlisted static or vendor-enum phrase",
        "stored reason must be non-empty and at most 160 ASCII-printable characters",
        "PR author login must be non-empty, lowercase ASCII without whitespace, and at most 128 characters",
        "cleared_before_attempt key must be formatted as `<pr>:<sha>`",
        "cleared_before_attempt watermark must be at least 1",
        "pending dispatch map key does not match receipt pr_number",
        "pending receipt attempt must be at least 1",
        "pending receipt attempt_id does not match `pr<n>-<sha8>-a<attempt>`",
        "pending receipt charged_credits must be zero when charged_window_start is unset",
        "pending receipt charged_window_start must be 00:00:00Z on day 1..=28",
        "pending receipt remote_review_id must be non-empty ASCII without whitespace and at most 160 characters",
        "pending receipt provider_kind must be a remote PR provider kind",
        "pending receipt has no matching attempt_ledger entry",
        "pending receipt attempt exceeds attempt_ledger last_attempt",
        "pending receipt provider missing from attempt_ledger attempted_providers",
        "pending receipt cannot coexist with completed or terminal ledger entry",
        "duplicate (pr_number, sha) entry in attempt_ledger",
        "duplicate provider in attempt_ledger attempted_providers",
        "attempt_ledger cannot set both completed_provider and terminal_state",
        "attempt_ledger last_attempt must be at least 1 when providers were attempted, completed, or terminated",
        "reconcile policy provider does not match receipt provider",
        "trigger policy provider does not match receipt provider",
    ];
    ALLOWED
        .iter()
        .copied()
        .find(|&prefix| msg.starts_with(prefix))
}

fn display_reset_at(reset_at: Option<DateTime<Utc>>) -> String {
    match reset_at {
        Some(ts) => format!(
            " (resets at {})",
            truncate_seconds(ts).to_rfc3339_opts(SecondsFormat::Secs, true)
        ),
        None => String::new(),
    }
}

fn display_path_suffix(path: &Option<PathBuf>) -> String {
    match path {
        Some(p) => format!(" {}", p.display()),
        None => String::new(),
    }
}

fn display_path_list(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn display_location(line: Option<usize>, column: Option<usize>) -> String {
    match (line, column) {
        (Some(line), Some(column)) => format!(" (line {line}, column {column})"),
        (Some(line), None) => format!(" (line {line})"),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_and_config_errors_map_to_exit_code_2() {
        let profile = ProviderName::try_from("missing").unwrap();
        let validation = ValidationError::UnknownProfile {
            profile,
            location: ".secondchair.toml [local].profiles".to_owned(),
        };
        assert_eq!(validation.exit_code(), 2);

        let config_err = ConfigError::Validation(validation);
        assert_eq!(config_err.exit_code(), 2);

        let not_found = ConfigError::NotFound {
            path: PathBuf::from("/nonexistent/config.toml"),
        };
        assert_eq!(not_found.exit_code(), 2);

        let symlink = ConfigError::SymlinkRefused {
            path: PathBuf::from("/repo/.secondchair.toml"),
        };
        assert_eq!(symlink.exit_code(), 2);
    }

    #[test]
    fn state_errors_map_to_exit_code_1_and_sanitize_json_errors() {
        use std::error::Error as _;

        let sentinel = "sk-state-secret-sentinel-98765";
        let raw_err = serde_json::from_str::<serde::de::IgnoredAny>(&format!(
            "{{\"schema_version\": 1, \"bad\": \"{sentinel}"
        ))
        .unwrap_err();
        let err = StateError::from_json_error(Some(PathBuf::from("/tmp/state.json")), &raw_err);
        assert_eq!(err.exit_code(), 1);
        assert!(err.source().is_none());
        let rendered = format!("{err} | {err:?}");
        assert!(!rendered.contains(sentinel), "leaked sentinel: {rendered}");

        let variants: [StateError; 7] = [
            StateError::Io {
                path: PathBuf::from("/tmp/state.json"),
                source: std::io::Error::other("io"),
            },
            StateError::Lock {
                path: PathBuf::from("/tmp/state.json.lock"),
                source: std::io::Error::other("lock"),
            },
            StateError::SymlinkRefused {
                path: PathBuf::from("/tmp/state.json"),
            },
            StateError::UnsupportedSchemaVersion(99),
            StateError::RepositoryMismatch {
                expected: 123,
                actual: 456,
            },
            StateError::BudgetExceeded {
                bytes: 45_000,
                max_bytes: 44_000,
            },
            StateError::BlockingTask {
                reason: "blocking state operation panicked",
            },
        ];
        for variant in variants {
            assert_eq!(variant.exit_code(), 1);
        }
    }

    #[test]
    fn invalid_env_var_error_message_never_embeds_secret_value() {
        let err = ValidationError::InvalidEnvVarName {
            field: "profiles.claude.api_key_env".to_owned(),
        };
        let rendered = format!("{err} | {err:?}");
        assert!(rendered.contains("profiles.claude.api_key_env"));
        assert!(rendered.contains("^[A-Z_][A-Z0-9_]*$"));
    }

    #[test]
    fn byte_offset_to_line_col_handles_multiline_utf8_and_bounds() {
        let input = "a = 1\nb = \"é\"\nc = 3";
        assert_eq!(byte_offset_to_line_col(input, 0), (1, 1));
        assert_eq!(byte_offset_to_line_col(input, 6), (2, 1));
        // 'é' starts at byte 11 (2 bytes: 11, 12); column 6 is 'é'.
        assert_eq!(byte_offset_to_line_col(input, 11), (2, 6));
        assert_eq!(byte_offset_to_line_col(input, 12), (2, 7));
        assert_eq!(byte_offset_to_line_col(input, 13), (2, 7));
        assert_eq!(byte_offset_to_line_col(input, 15), (3, 1));
        assert_eq!(byte_offset_to_line_col(input, 999), (3, 6));
    }

    #[test]
    fn github_and_remote_state_errors_map_exit_codes_and_have_no_raw_source() {
        use std::error::Error as _;

        let auth_cases = [
            GitHubError::Unauthorized,
            GitHubError::Forbidden {
                hint: "missing permission",
            },
        ];
        for err in auth_cases {
            assert_eq!(err.exit_code(), exit_code::AUTH);
            assert!(err.is_auth());
            assert!(err.source().is_none());
            let wrapped = StateError::from(err);
            assert_eq!(wrapped.exit_code(), exit_code::AUTH);
            assert!(wrapped.source().is_none());
        }

        let runtime_cases = [
            GitHubError::NotFound,
            GitHubError::RateLimited { reset_at: None },
            GitHubError::HttpStatus { status: 502 },
            GitHubError::Transport {
                reason: "request timed out",
                is_connect: false,
                is_timeout: true,
                is_retryable: true,
            },
            GitHubError::CrossHostRedirect,
        ];
        for err in runtime_cases {
            assert_eq!(err.exit_code(), exit_code::RUNTIME);
            assert!(!err.is_auth());
            assert!(err.source().is_none());
            let wrapped = StateError::from(err);
            assert_eq!(wrapped.exit_code(), exit_code::RUNTIME);
            assert!(wrapped.source().is_none());
        }

        let build_err = reqwest::Client::new()
            .get("not a valid url")
            .build()
            .unwrap_err();
        assert_eq!(
            GitHubError::from_reqwest_error(&build_err),
            GitHubError::Transport {
                reason: "failed to build HTTP request",
                is_connect: true,
                is_timeout: false,
                is_retryable: false,
            }
        );

        assert_eq!(StateError::Conflict.exit_code(), exit_code::RUNTIME);

        let repo: RepoSlug = "acme/repo".parse().unwrap();
        let pr = PrNumber::try_from(42).unwrap();
        let guard = ValidationError::RemoteWriteRequiresCi {
            target: RemoteWriteTarget::Dispatch {
                repo: repo.clone(),
                pr,
            },
        };
        assert_eq!(guard.exit_code(), exit_code::USAGE_OR_VALIDATION);
        let msg = guard.to_string();
        assert!(msg.contains("GITHUB_ACTIONS=true"));
        assert!(
            msg.contains("gh workflow run secondchair.yml -R acme/repo -f mode=dispatch -f pr=42")
        );
        assert!(msg.contains("--dry-run"));

        let scoped_reset = ValidationError::RemoteWriteRequiresCi {
            target: RemoteWriteTarget::Reset {
                repo: repo.clone(),
                provider: Some(ProviderName::try_from("coderabbit").unwrap()),
                clear_pending: true,
            },
        };
        assert_eq!(scoped_reset.exit_code(), exit_code::USAGE_OR_VALIDATION);
        let reset_msg = scoped_reset.to_string();
        assert!(reset_msg.contains(
            "gh workflow run secondchair.yml -R acme/repo -f mode=reset -f provider=coderabbit -f clear_pending=true"
        ));
        assert!(!reset_msg.contains("--dry-run"));

        let scoped_reconcile = ValidationError::RemoteWriteRequiresCi {
            target: RemoteWriteTarget::Reconcile {
                repo,
                pr: Some(pr),
                sha: None,
            },
        };
        let rec_msg = scoped_reconcile.to_string();
        assert!(
            rec_msg.contains("gh workflow run secondchair.yml -R acme/repo -f mode=reconcile-all")
        );
        assert!(rec_msg.contains("PR #42"));
    }

    #[test]
    fn engine_error_exit_codes_and_delegation() {
        use std::error::Error as _;

        assert_eq!(EngineError::AllExhausted.exit_code(), 6);
        assert!(!EngineError::AllExhausted.is_auth());
        assert_eq!(EngineError::AllProvidersFailed.exit_code(), 7);
        assert_eq!(EngineError::AuthFailed.exit_code(), 5);
        assert!(EngineError::AuthFailed.is_auth());
        assert_eq!(
            EngineError::AttemptLimitExceeded {
                pr_number: PrNumber::try_from(1).unwrap(),
                attempt: 1_000_000,
                max: 999_999,
            }
            .exit_code(),
            1
        );

        let gh_auth = EngineError::from(GitHubError::Unauthorized);
        assert_eq!(gh_auth.exit_code(), 5);
        assert!(gh_auth.is_auth());
        assert!(gh_auth.source().is_none());

        let state_auth = EngineError::from(StateError::GitHub(GitHubError::Forbidden {
            hint: "missing permission",
        }));
        assert_eq!(state_auth.exit_code(), 5);
        assert!(state_auth.is_auth());
        assert!(state_auth.source().is_none());

        let state_runtime = EngineError::from(StateError::Conflict);
        assert_eq!(state_runtime.exit_code(), 1);
        assert!(!state_runtime.is_auth());

        let validation = EngineError::from(ValidationError::DuplicateProviderName {
            provider: ProviderName::try_from("coderabbit").unwrap(),
        });
        assert_eq!(validation.exit_code(), 2);
        assert!(!validation.is_auth());
    }
}
