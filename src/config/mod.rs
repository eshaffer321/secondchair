//! Two-file, TOML-only configuration schemas and trust boundary.
//!
//! Executable local profiles (`argv`, `stdin_mode`, `env_passthrough`,
//! `api_key_env`, `bucket`, and optional `state_file`) live exclusively in
//! [`UserConfig`]. Repository-scoped [`RepoConfig`] (`.secondchair.toml`) is
//! semi-trusted: under `[local]` it may only select approved profile IDs from
//! [`UserConfig`], and under `[state]`, `[routing]`, `[triggers.dispatch]`, and
//! `[[providers]]` it declares remote PR routing policy (`coderabbit`,
//! `greptile`, `cubic`, and `sourcery`).

pub mod detect;
pub mod validate;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::clock::{Clock, SystemClock};
use crate::compiler::VendorConfigKind;
use crate::env::EnvLookup;
use crate::error::{ConfigError, ValidationError};
use crate::fs_guard::{self, FsGuardError};
use crate::github::client::{
    DEFAULT_GITHUB_API_BASE_URL, DEFAULT_GITHUB_API_VERSION, DEFAULT_MAX_GITHUB_PAGES,
    GitHubClientConfig, ValidatedGitHubClientConfig, parse_base_url, redact_url_for_debug,
    same_origin,
};
use crate::pr::coderabbit::{
    CodeRabbitAdapter, CodeRabbitConfig, DEFAULT_CODERABBIT_APP_SLUG, DEFAULT_CODERABBIT_BOT_LOGIN,
    DEFAULT_CODERABBIT_CHECK_NAME, DEFAULT_CODERABBIT_MENTION_COMMAND,
};
use crate::pr::compact::{
    CompactionConfig, DEFAULT_LEDGER_TTL_DAYS, DEFAULT_MAX_BYTES, DEFAULT_MAX_LEDGER_ENTRIES,
    DEFAULT_RESERVE_HEADROOM_BYTES,
};
use crate::pr::cubic::{
    CubicAdapter, CubicConfig, DEFAULT_CUBIC_APP_SLUG, DEFAULT_CUBIC_BOT_LOGIN,
    DEFAULT_CUBIC_CHECK_NAME, DEFAULT_CUBIC_MENTION_COMMAND,
};
use crate::pr::github_var::DEFAULT_STATE_VARIABLE_NAME;
use crate::pr::greptile::{
    DEFAULT_GREPTILE_API_BASE_URL, DEFAULT_GREPTILE_API_KEY_ENV, DEFAULT_GREPTILE_APP_SLUG,
    DEFAULT_GREPTILE_BOT_LOGIN, GreptileAdapter, GreptileConfig, GreptileTier,
    is_forbidden_remote_api_key_env,
};
use crate::pr::sourcery::{
    DEFAULT_SOURCERY_APP_SLUG, DEFAULT_SOURCERY_BOT_LOGIN, DEFAULT_SOURCERY_CHECK_NAME,
    DEFAULT_SOURCERY_MENTION_COMMAND, SourceryAdapter, SourceryConfig,
};
use crate::pr::transitions::{
    DEFAULT_HARD_TIMEOUT_SECONDS, DEFAULT_TIMEOUT_BREAKER_THRESHOLD,
    DEFAULT_TIMEOUT_COOLDOWN_MINUTES, DEFAULT_TIMEOUT_SECONDS, ProviderPolicy, RoutingPolicy,
};
use crate::pr::{
    ConfiguredPrProvider, PrDispatchTriggerConfig, PrEngineConfig, PrEngineRoutingConfig,
};
use crate::quota::QuotaLimits;
use crate::types::{BreakerScope, BucketId, ProviderKind, ProviderName, ResetDay, TriggerMode};

/// Supported `schema_version` for both user and repository configuration files.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Default CodeRabbit `.coderabbit.yaml` schema version emitted by `sync` (`02 §3`).
pub const DEFAULT_CODERABBIT_SCHEMA_VERSION: u32 = 2;

/// Supported CodeRabbit `.coderabbit.yaml` schema versions emitted by `sync`.
pub const SUPPORTED_CODERABBIT_SCHEMA_VERSIONS: &[u32] = &[2, 3];

/// Human-readable label for [`SUPPORTED_CODERABBIT_SCHEMA_VERSIONS`].
pub const SUPPORTED_CODERABBIT_SCHEMA_VERSIONS_LABEL: &str = "2 or 3";

/// Default filename for repository-scoped configuration.
pub const REPO_CONFIG_FILENAME: &str = ".secondchair.toml";

/// Upper bound on repository configuration file size read by [`RepoConfig::load`] (1 MiB).
pub const MAX_REPO_CONFIG_BYTES: u64 = 1024 * 1024;

/// Default fallback cooldown duration in minutes when a vendor omits retry timing.
pub const DEFAULT_COOLDOWN_MINUTES_FALLBACK: u64 = 60;

/// Default timeout in seconds for `coderabbit-cli` profiles (15 minutes).
pub const DEFAULT_CODERABBIT_TIMEOUT_SECONDS: u64 = 900;

/// Default timeout in seconds for `greptile-cli` profiles (10 minutes).
pub const DEFAULT_GREPTILE_CLI_TIMEOUT_SECONDS: u64 = 600;

/// Default timeout in seconds for `cubic-cli` profiles (10 minutes).
pub const DEFAULT_CUBIC_CLI_TIMEOUT_SECONDS: u64 = 600;

/// Default timeout in seconds for generic `command` profiles (5 minutes).
pub const DEFAULT_COMMAND_TIMEOUT_SECONDS: u64 = 300;

/// Default executable for `agy-cli` profiles.
pub const DEFAULT_AGY_BINARY: &str = "agy";

/// Default timeout in seconds for `agy-cli` profiles (10 minutes).
pub const DEFAULT_AGY_TIMEOUT_SECONDS: u64 = 600;

/// Default executable for `codex-cli` profiles.
pub const DEFAULT_CODEX_BINARY: &str = "codex";

/// Default timeout in seconds for `codex-cli` profiles (10 minutes).
pub const DEFAULT_CODEX_TIMEOUT_SECONDS: u64 = 600;

/// Maximum allowed basis points (`0.01%` units) for `min_remaining_fraction` (`99.99%`).
pub const MAX_MIN_REMAINING_BPS: u16 = 9_999;

/// Default maximum byte size piped to child `stdin` in `git_diff` mode (2 MiB).
pub const DEFAULT_MAX_STDIN_BYTES: usize = 2 * 1024 * 1024;

/// Default `argv` for `coderabbit-cli` profiles when omitted.
pub const DEFAULT_CODERABBIT_ARGV: &[&str] =
    &["coderabbit", "review", "--agent", "--base", "{base}"];

/// Default `argv` for `greptile-cli` profiles when omitted.
pub const DEFAULT_GREPTILE_CLI_ARGV: &[&str] =
    &["greptile", "review", "--agent", "--target-branch", "{base}"];

/// Default `argv` for `cubic-cli` profiles when omitted.
pub const DEFAULT_CUBIC_CLI_ARGV: &[&str] = &[
    "cubic",
    "review",
    "--base",
    "{base}",
    "--output-format",
    "stream-json",
];

/// Resolves the default platform path for `UserConfig`.
///
/// Every candidate base directory must be non-empty and absolute so a relative
/// environment setting (such as `HOME=.`) can never resolve inside a repository
/// checkout. Returns `None` (fail closed) when no valid directory is set.
///
/// - Unix: `$XDG_CONFIG_HOME/secondchair/config.toml`, falling back to
///   `$HOME/.config/secondchair/config.toml`.
/// - Windows: `%APPDATA%\secondchair\config.toml`.
#[must_use]
pub fn default_user_config_path(env: &dyn EnvLookup) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        env.get("APPDATA")
            .filter(|dir| is_non_empty_absolute(dir))
            .map(|dir| PathBuf::from(dir).join("secondchair").join("config.toml"))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env.get("XDG_CONFIG_HOME")
            && is_non_empty_absolute(&xdg)
        {
            return Some(PathBuf::from(xdg).join("secondchair").join("config.toml"));
        }
        env.get("HOME")
            .filter(|home| is_non_empty_absolute(home))
            .map(|home| {
                PathBuf::from(home)
                    .join(".config")
                    .join("secondchair")
                    .join("config.toml")
            })
    }
}

pub(crate) fn is_non_empty_absolute(dir: &str) -> bool {
    !dir.is_empty() && Path::new(dir).is_absolute()
}

/// Returns `true` if `path` is non-empty, does not end with a raw path
/// separator (`/` on all platforms, plus `\` on Windows) or trailing `.`/`..`
/// segment, and has a final file-name component.
pub(crate) fn is_valid_state_file_name(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    let Some(&last) = bytes.last() else {
        return false;
    };
    let trailing_sep = last == b'/' || (cfg!(windows) && last == b'\\');
    if trailing_sep || path.file_name().is_none() {
        return false;
    }
    let trailing_dot = bytes == b"."
        || bytes == b".."
        || bytes.ends_with(b"/.")
        || bytes.ends_with(b"/..")
        || (cfg!(windows) && (bytes.ends_with(b"\\.") || bytes.ends_with(b"\\..")));
    !trailing_dot
}

/// Explicitly approved `(origin, api_key_env)` pairing for Greptile remote requests.
///
/// Pairing origin and environment-variable name together ensures a corporate
/// token approved for an internal endpoint cannot be redirected to the default
/// public Greptile origin (or vice versa).
#[derive(Clone, PartialEq, Eq)]
pub struct AllowedGreptileEndpoint {
    pub origin: String,
    pub api_key_env: String,
}

impl fmt::Debug for AllowedGreptileEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AllowedGreptileEndpoint")
            .field("origin", &redact_url_for_debug(&self.origin))
            .field("api_key_env", &Redacted)
            .finish()
    }
}

/// Trusted user-scoped configuration (`~/.config/secondchair/config.toml`).
///
/// Deserialization routes through a private raw schema and runs full validation
/// before returning a value. Prefer [`UserConfig::from_toml_str`] and
/// [`UserConfig::load`] over calling `toml::from_str` directly so parse errors
/// are sanitized and never retain raw TOML input.
///
/// [`fmt::Debug`] redacts custom origin and endpoint-credential allowlists so
/// private endpoints or accidentally pasted secrets are never formatted.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawUserConfig")]
pub struct UserConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub default_order: Vec<ProviderName>,
    #[serde(default)]
    pub state_file: Option<PathBuf>,
    #[serde(default)]
    pub profiles: BTreeMap<ProviderName, LocalProfileConfig>,
    /// Explicitly approved non-default HTTPS origins for `routing.github_api_base_url`.
    #[serde(default)]
    pub allowed_github_api_origins: Vec<String>,
    /// Explicitly approved non-default `(origin, api_key_env)` pairings for Greptile.
    #[serde(default)]
    pub allowed_greptile_endpoints: Vec<AllowedGreptileEndpoint>,
}

impl fmt::Debug for UserConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserConfig")
            .field("schema_version", &self.schema_version)
            .field("default_order", &self.default_order)
            .field("state_file", &self.state_file)
            .field("profiles", &self.profiles)
            .field(
                "allowed_github_api_origins",
                &RedactedList(self.allowed_github_api_origins.len()),
            )
            .field(
                "allowed_greptile_endpoints",
                &RedactedList(self.allowed_greptile_endpoints.len()),
            )
            .finish()
    }
}

impl UserConfig {
    /// Parses and validates a [`UserConfig`] from a TOML string with sanitized errors.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let raw: RawUserConfig =
            toml::from_str(input).map_err(|err| ConfigError::from_toml_error(None, input, &err))?;
        Ok(Self::try_from(raw)?)
    }

    /// Reads, parses, and validates a [`UserConfig`] from disk with sanitized errors.
    ///
    /// Symlinks are permitted because user configuration is trusted and commonly
    /// managed via dotfiles.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let raw_text = read_config_file(path)?;
        let raw: RawUserConfig = toml::from_str(&raw_text).map_err(|err| {
            ConfigError::from_toml_error(Some(path.to_path_buf()), &raw_text, &err)
        })?;
        Ok(Self::try_from(raw)?)
    }

    /// Validates all cross-field invariants on this configuration.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate::validate_user_config(self)
    }
}

/// Mode controlling what `secondchair` supplies on a local command's `stdin`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdinMode {
    #[default]
    None,
    GitDiff,
}

/// Quota pool in `agy usage --json` targeted by an `agy-cli` profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyQuotaGroup {
    /// Third-party partner models (Claude, GPT) tracked under `3p-*` buckets.
    ThirdParty,
    /// Native Gemini models tracked under `gemini-*` buckets.
    Gemini,
}

impl AgyQuotaGroup {
    /// Returns the stable machine bucket ID prefix emitted by `agy usage --json`.
    #[must_use]
    pub const fn bucket_id_prefix(self) -> &'static str {
        match self {
            Self::ThirdParty => "3p-",
            Self::Gemini => "gemini-",
        }
    }

    /// Infers the quota group from a recognized `agy` model slug prefix.
    ///
    /// Returns `None` for unrecognized prefixes so configuration fails closed
    /// unless `quota_group` is set explicitly.
    #[must_use]
    pub fn infer_from_model(model: &str) -> Option<Self> {
        let lower = model.to_ascii_lowercase();
        if lower.starts_with("gemini-") {
            Some(Self::Gemini)
        } else if lower.starts_with("claude-") || lower.starts_with("gpt-") {
            Some(Self::ThirdParty)
        } else {
            None
        }
    }
}

/// Preflight quota check behavior for `agy-cli` profiles.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyUsageCheckMode {
    /// Run `agy --no-server usage --json` before reviewing and fail closed if
    /// no buckets match `quota_group` (protects Free/Workspace PAYG accounts).
    #[default]
    Required,
    /// Skip `agy usage --json` preflight (for intentional PAYG setups relying
    /// on local caps and runtime 429 handling).
    Off,
}

/// Session-only tool permission policy passed to `agy --settings` for
/// `agy-cli` profiles.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgyToolPermissions {
    /// Enable the OS terminal sandbox (`proceed-in-sandbox`), hard-deny
    /// `write_file(*)`, and automatically mount the linked-worktree
    /// `.git` common dir read-only when applicable.
    #[default]
    Sandbox,
    /// Disable the OS terminal sandbox (`always-proceed`) while keeping
    /// `write_file(*)` denied. Note: shell redirections/commands are NOT
    /// blocked by `write_file(*)` deny when unsandboxed.
    Permissive,
    /// Enable `request-review` and hard-deny both `write_file(*)` and
    /// `command(*)` so only read-only file/search tools may execute.
    ReadOnly,
}

/// Trusted local executable profile tagged by `kind`.
///
/// Only `coderabbit-cli`, `agy-cli`, `codex-cli`, `greptile-cli`, `cubic-cli`,
/// and `command` are permitted here; remote PR provider kinds cannot be
/// configured as local subprocess profiles. `Debug` output delegates to the
/// redacted implementations on each variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalProfileConfig {
    CodeRabbitCli(CodeRabbitCliProfile),
    AgyCli(AgyCliProfile),
    CodexCli(CodexCliProfile),
    GreptileCli(GreptileCliProfile),
    CubicCli(CubicCliProfile),
    Command(CommandProfile),
}

impl LocalProfileConfig {
    /// Returns the corresponding [`ProviderKind`].
    #[must_use]
    pub const fn kind(&self) -> ProviderKind {
        match self {
            Self::CodeRabbitCli(_) => ProviderKind::CodeRabbitCli,
            Self::AgyCli(_) => ProviderKind::AgyCli,
            Self::CodexCli(_) => ProviderKind::CodexCli,
            Self::GreptileCli(_) => ProviderKind::GreptileCli,
            Self::CubicCli(_) => ProviderKind::CubicCli,
            Self::Command(_) => ProviderKind::Command,
        }
    }

    /// Returns the stable local quota bucket ID.
    #[must_use]
    pub fn bucket(&self) -> &BucketId {
        match self {
            Self::CodeRabbitCli(p) => &p.bucket,
            Self::AgyCli(p) => &p.bucket,
            Self::CodexCli(p) => &p.bucket,
            Self::GreptileCli(p) => &p.bucket,
            Self::CubicCli(p) => &p.bucket,
            Self::Command(p) => &p.bucket,
        }
    }

    /// Returns the configured executable name or path (`argv[0]` or `binary`).
    #[must_use]
    pub fn program(&self) -> Option<&str> {
        match self {
            Self::CodeRabbitCli(p) => p.argv.first().map(String::as_str),
            Self::AgyCli(p) => Some(p.binary.as_str()),
            Self::CodexCli(p) => Some(p.binary.as_str()),
            Self::GreptileCli(p) => p.argv.first().map(String::as_str),
            Self::CubicCli(p) => p.argv.first().map(String::as_str),
            Self::Command(p) => p.argv.first().map(String::as_str),
        }
    }

    /// Returns the full configured `argv` slice for `coderabbit-cli`,
    /// `greptile-cli`, `cubic-cli`, and `command` profiles, or `None` for
    /// profiles that construct invocations from structured fields (such as
    /// `agy-cli` and `codex-cli`).
    #[must_use]
    pub fn argv(&self) -> Option<&[String]> {
        match self {
            Self::CodeRabbitCli(p) => Some(&p.argv),
            Self::AgyCli(_) | Self::CodexCli(_) => None,
            Self::GreptileCli(p) => Some(&p.argv),
            Self::CubicCli(p) => Some(&p.argv),
            Self::Command(p) => Some(&p.argv),
        }
    }

    /// Returns the optional rolling 1-hour cap.
    #[must_use]
    pub const fn hourly_cap(&self) -> Option<NonZeroU32> {
        match self {
            Self::CodeRabbitCli(p) => p.hourly_cap,
            Self::AgyCli(p) => p.hourly_cap,
            Self::CodexCli(p) => p.hourly_cap,
            Self::GreptileCli(p) => p.hourly_cap,
            Self::CubicCli(p) => p.hourly_cap,
            Self::Command(p) => p.hourly_cap,
        }
    }

    /// Returns the optional rolling 7-day cap.
    #[must_use]
    pub const fn rolling_7d_cap(&self) -> Option<NonZeroU32> {
        match self {
            Self::CodeRabbitCli(p) => p.rolling_7d_cap,
            Self::AgyCli(p) => p.rolling_7d_cap,
            Self::CodexCli(p) => p.rolling_7d_cap,
            Self::GreptileCli(p) => p.rolling_7d_cap,
            Self::CubicCli(p) => p.rolling_7d_cap,
            Self::Command(p) => p.rolling_7d_cap,
        }
    }

    /// Returns the optional monthly billing-cycle cap.
    #[must_use]
    pub const fn monthly_cap(&self) -> Option<NonZeroU32> {
        match self {
            Self::CodeRabbitCli(p) => p.monthly_cap,
            Self::AgyCli(p) => p.monthly_cap,
            Self::CodexCli(p) => p.monthly_cap,
            Self::GreptileCli(p) => p.monthly_cap,
            Self::CubicCli(p) => p.monthly_cap,
            Self::Command(p) => p.monthly_cap,
        }
    }

    /// Returns the UTC day of month (`1..=28`) when monthly caps reset.
    #[must_use]
    pub const fn reset_day(&self) -> ResetDay {
        match self {
            Self::CodeRabbitCli(p) => p.reset_day,
            Self::AgyCli(p) => p.reset_day,
            Self::CodexCli(p) => p.reset_day,
            Self::GreptileCli(p) => p.reset_day,
            Self::CubicCli(p) => p.reset_day,
            Self::Command(p) => p.reset_day,
        }
    }

    /// Returns the non-zero credits reserved per dispatch.
    #[must_use]
    pub const fn credits_per_dispatch(&self) -> NonZeroU32 {
        match self {
            Self::CodeRabbitCli(p) => p.credits_per_dispatch,
            Self::AgyCli(p) => p.credits_per_dispatch,
            Self::CodexCli(p) => p.credits_per_dispatch,
            Self::GreptileCli(p) => p.credits_per_dispatch,
            Self::CubicCli(p) => p.credits_per_dispatch,
            Self::Command(p) => p.credits_per_dispatch,
        }
    }

    /// Returns the fallback cooldown duration in minutes.
    #[must_use]
    pub const fn cooldown_minutes_fallback(&self) -> u64 {
        match self {
            Self::CodeRabbitCli(p) => p.cooldown_minutes_fallback,
            Self::AgyCli(p) => p.cooldown_minutes_fallback,
            Self::CodexCli(p) => p.cooldown_minutes_fallback,
            Self::GreptileCli(p) => p.cooldown_minutes_fallback,
            Self::CubicCli(p) => p.cooldown_minutes_fallback,
            Self::Command(p) => p.cooldown_minutes_fallback,
        }
    }

    /// Returns the subprocess timeout in seconds.
    #[must_use]
    pub const fn timeout_seconds(&self) -> u64 {
        match self {
            Self::CodeRabbitCli(p) => p.timeout_seconds,
            Self::AgyCli(p) => p.timeout_seconds,
            Self::CodexCli(p) => p.timeout_seconds,
            Self::GreptileCli(p) => p.timeout_seconds,
            Self::CubicCli(p) => p.timeout_seconds,
            Self::Command(p) => p.timeout_seconds,
        }
    }

    /// Returns the optional environment variable name holding this profile's API key.
    #[must_use]
    pub fn api_key_env(&self) -> Option<&str> {
        match self {
            Self::CodeRabbitCli(p) => p.api_key_env.as_deref(),
            Self::AgyCli(p) => p.api_key_env.as_deref(),
            Self::CodexCli(p) => p.api_key_env.as_deref(),
            Self::GreptileCli(p) => p.api_key_env.as_deref(),
            Self::CubicCli(p) => p.api_key_env.as_deref(),
            Self::Command(p) => p.api_key_env.as_deref(),
        }
    }

    /// Returns the allowlisted extra environment variable names passed to the subprocess.
    #[must_use]
    pub fn env_passthrough(&self) -> &[String] {
        match self {
            Self::CodeRabbitCli(p) => &p.env_passthrough,
            Self::AgyCli(p) => &p.env_passthrough,
            Self::CodexCli(p) => &p.env_passthrough,
            Self::GreptileCli(p) => &p.env_passthrough,
            Self::CubicCli(p) => &p.env_passthrough,
            Self::Command(p) => &p.env_passthrough,
        }
    }
}

/// Configuration for a local `codex-cli` (OpenAI Codex CLI) profile.
///
/// [`fmt::Debug`] redacts `binary`, `prompt`, `api_key_env`, and
/// `env_passthrough` so local paths, custom prompts, or accidentally pasted
/// secrets are never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct CodexCliProfile {
    pub bucket: BucketId,
    pub binary: String,
    pub model: Option<String>,
    pub prompt: Option<String>,
    pub max_stdin_bytes: usize,
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
    pub cooldown_minutes_fallback: u64,
    pub timeout_seconds: u64,
    pub api_key_env: Option<String>,
    pub env_passthrough: Vec<String>,
}

impl fmt::Debug for CodexCliProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodexCliProfile")
            .field("bucket", &self.bucket)
            .field("binary", &Redacted)
            .field("model", &self.model)
            .field("prompt", &self.prompt.as_ref().map(|_| Redacted))
            .field("max_stdin_bytes", &self.max_stdin_bytes)
            .field("hourly_cap", &self.hourly_cap)
            .field("rolling_7d_cap", &self.rolling_7d_cap)
            .field("monthly_cap", &self.monthly_cap)
            .field("reset_day", &self.reset_day)
            .field("credits_per_dispatch", &self.credits_per_dispatch)
            .field("cooldown_minutes_fallback", &self.cooldown_minutes_fallback)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("api_key_env", &self.api_key_env.as_ref().map(|_| Redacted))
            .field("env_passthrough", &RedactedList(self.env_passthrough.len()))
            .finish()
    }
}

/// Configuration for a local `agy-cli` (Google Antigravity CLI) profile.
///
/// [`fmt::Debug`] redacts `binary`, `prompt`, `api_key_env`, and
/// `env_passthrough` so local paths, custom prompts, or accidentally pasted
/// secrets are never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct AgyCliProfile {
    pub bucket: BucketId,
    pub binary: String,
    pub model: String,
    pub quota_group: AgyQuotaGroup,
    /// Minimum remaining quota fraction stored in integer basis points
    /// (`0..=9_999`, i.e., `0.00%..=99.99%`) to preserve `Eq` and avoid `NaN`.
    pub min_remaining_bps: u16,
    pub usage_check: AgyUsageCheckMode,
    pub tool_permissions: AgyToolPermissions,
    pub allow_permissions: Vec<String>,
    pub prompt: Option<String>,
    pub max_stdin_bytes: usize,
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
    pub cooldown_minutes_fallback: u64,
    pub timeout_seconds: u64,
    pub api_key_env: Option<String>,
    pub env_passthrough: Vec<String>,
}

impl fmt::Debug for AgyCliProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgyCliProfile")
            .field("bucket", &self.bucket)
            .field("binary", &Redacted)
            .field("model", &self.model)
            .field("quota_group", &self.quota_group)
            .field("min_remaining_bps", &self.min_remaining_bps)
            .field("usage_check", &self.usage_check)
            .field("tool_permissions", &self.tool_permissions)
            .field(
                "allow_permissions",
                &RedactedList(self.allow_permissions.len()),
            )
            .field("prompt", &self.prompt.as_ref().map(|_| Redacted))
            .field("max_stdin_bytes", &self.max_stdin_bytes)
            .field("hourly_cap", &self.hourly_cap)
            .field("rolling_7d_cap", &self.rolling_7d_cap)
            .field("monthly_cap", &self.monthly_cap)
            .field("reset_day", &self.reset_day)
            .field("credits_per_dispatch", &self.credits_per_dispatch)
            .field("cooldown_minutes_fallback", &self.cooldown_minutes_fallback)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("api_key_env", &self.api_key_env.as_ref().map(|_| Redacted))
            .field("env_passthrough", &RedactedList(self.env_passthrough.len()))
            .finish()
    }
}

/// Configuration for a local `coderabbit-cli` profile.
///
/// [`fmt::Debug`] redacts `argv`, `api_key_env`, and `env_passthrough` so
/// inline credentials or accidentally pasted secrets are never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct CodeRabbitCliProfile {
    pub bucket: BucketId,
    pub argv: Vec<String>,
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
    pub cooldown_minutes_fallback: u64,
    pub timeout_seconds: u64,
    pub api_key_env: Option<String>,
    pub env_passthrough: Vec<String>,
}

impl fmt::Debug for CodeRabbitCliProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeRabbitCliProfile")
            .field("bucket", &self.bucket)
            .field("argv", &RedactedList(self.argv.len()))
            .field("hourly_cap", &self.hourly_cap)
            .field("rolling_7d_cap", &self.rolling_7d_cap)
            .field("monthly_cap", &self.monthly_cap)
            .field("reset_day", &self.reset_day)
            .field("credits_per_dispatch", &self.credits_per_dispatch)
            .field("cooldown_minutes_fallback", &self.cooldown_minutes_fallback)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("api_key_env", &self.api_key_env.as_ref().map(|_| Redacted))
            .field("env_passthrough", &RedactedList(self.env_passthrough.len()))
            .finish()
    }
}

/// Configuration for a local `greptile-cli` profile.
///
/// [`fmt::Debug`] redacts `argv`, `api_key_env`, and `env_passthrough` so
/// inline credentials or accidentally pasted secrets are never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct GreptileCliProfile {
    pub bucket: BucketId,
    pub argv: Vec<String>,
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
    pub cooldown_minutes_fallback: u64,
    pub timeout_seconds: u64,
    pub api_key_env: Option<String>,
    pub env_passthrough: Vec<String>,
}

impl fmt::Debug for GreptileCliProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GreptileCliProfile")
            .field("bucket", &self.bucket)
            .field("argv", &RedactedList(self.argv.len()))
            .field("hourly_cap", &self.hourly_cap)
            .field("rolling_7d_cap", &self.rolling_7d_cap)
            .field("monthly_cap", &self.monthly_cap)
            .field("reset_day", &self.reset_day)
            .field("credits_per_dispatch", &self.credits_per_dispatch)
            .field("cooldown_minutes_fallback", &self.cooldown_minutes_fallback)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("api_key_env", &self.api_key_env.as_ref().map(|_| Redacted))
            .field("env_passthrough", &RedactedList(self.env_passthrough.len()))
            .finish()
    }
}

/// Configuration for a local `cubic-cli` profile.
///
/// [`fmt::Debug`] redacts `argv`, `api_key_env`, and `env_passthrough` so
/// inline credentials or accidentally pasted secrets are never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct CubicCliProfile {
    pub bucket: BucketId,
    pub argv: Vec<String>,
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
    pub cooldown_minutes_fallback: u64,
    pub timeout_seconds: u64,
    pub api_key_env: Option<String>,
    pub env_passthrough: Vec<String>,
}

impl fmt::Debug for CubicCliProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CubicCliProfile")
            .field("bucket", &self.bucket)
            .field("argv", &RedactedList(self.argv.len()))
            .field("hourly_cap", &self.hourly_cap)
            .field("rolling_7d_cap", &self.rolling_7d_cap)
            .field("monthly_cap", &self.monthly_cap)
            .field("reset_day", &self.reset_day)
            .field("credits_per_dispatch", &self.credits_per_dispatch)
            .field("cooldown_minutes_fallback", &self.cooldown_minutes_fallback)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("api_key_env", &self.api_key_env.as_ref().map(|_| Redacted))
            .field("env_passthrough", &RedactedList(self.env_passthrough.len()))
            .finish()
    }
}

/// Configuration for a generic local `command` profile (e.g., `claude -p`).
///
/// [`fmt::Debug`] redacts `argv`, `api_key_env`, `env_passthrough`, and
/// `rate_limit_patterns` so inline credentials or accidentally pasted secrets
/// are never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandProfile {
    pub bucket: BucketId,
    pub argv: Vec<String>,
    pub stdin_mode: StdinMode,
    pub max_stdin_bytes: usize,
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
    pub cooldown_minutes_fallback: u64,
    pub timeout_seconds: u64,
    pub api_key_env: Option<String>,
    pub env_passthrough: Vec<String>,
    pub rate_limit_exit_codes: Vec<i32>,
    pub rate_limit_patterns: Vec<String>,
}

impl fmt::Debug for CommandProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandProfile")
            .field("bucket", &self.bucket)
            .field("argv", &RedactedList(self.argv.len()))
            .field("stdin_mode", &self.stdin_mode)
            .field("max_stdin_bytes", &self.max_stdin_bytes)
            .field("hourly_cap", &self.hourly_cap)
            .field("rolling_7d_cap", &self.rolling_7d_cap)
            .field("monthly_cap", &self.monthly_cap)
            .field("reset_day", &self.reset_day)
            .field("credits_per_dispatch", &self.credits_per_dispatch)
            .field("cooldown_minutes_fallback", &self.cooldown_minutes_fallback)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("api_key_env", &self.api_key_env.as_ref().map(|_| Redacted))
            .field("env_passthrough", &RedactedList(self.env_passthrough.len()))
            .field("rate_limit_exit_codes", &self.rate_limit_exit_codes)
            .field(
                "rate_limit_patterns",
                &RedactedList(self.rate_limit_patterns.len()),
            )
            .finish()
    }
}

struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

struct RedactedList(usize);

impl fmt::Debug for RedactedList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED; {} items]", self.0)
    }
}

struct RedactedMap(usize);

impl fmt::Debug for RedactedMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED; {} keys]", self.0)
    }
}

/// Semi-trusted repository configuration (`.secondchair.toml`).
///
/// Accepts `schema_version`, optional `[local]`, `[state]`, `[routing]`,
/// `[triggers.dispatch]`, `[[providers]]` (`coderabbit`, `greptile`, `cubic`,
/// and `sourcery`), and additive Milestone 3 compiler sections (`[review]`,
/// `[[review.rules]]`, `[triggers.vendor_native]`, `[sync]`, `[overrides]`).
/// Deserialization routes through a private raw schema with
/// `#[serde(deny_unknown_fields)]`, rejecting executable fields (`argv`,
/// `env_passthrough`, `state_file`, `profiles`), local provider kinds, and
/// positional arrays for config tables. Does not derive [`Serialize`] so
/// unredacted URLs, `api_key_env` names, and override values cannot be
/// serialized accidentally.
/// Prefer [`RepoConfig::from_toml_str`] and [`RepoConfig::load`] over calling
/// `toml::from_str` directly so parse errors are sanitized.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawRepoConfig")]
pub struct RepoConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub local: RepoLocalConfig,
    #[serde(default)]
    pub state: RepoStateConfig,
    #[serde(default)]
    pub routing: RepoRoutingConfig,
    #[serde(default)]
    pub triggers: RepoTriggersConfig,
    #[serde(default)]
    pub providers: Vec<RepoProviderConfig>,
    #[serde(default)]
    pub review: RepoReviewConfig,
    #[serde(default)]
    pub sync: RepoSyncConfig,
    #[serde(default)]
    pub overrides: RepoOverridesConfig,
}

impl RepoConfig {
    /// Parses and validates a [`RepoConfig`] from a TOML string with sanitized errors.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let raw: RawRepoConfig =
            toml::from_str(input).map_err(|err| ConfigError::from_toml_error(None, input, &err))?;
        Ok(Self::try_from(raw)?)
    }

    /// Reads, parses, and validates a [`RepoConfig`] from disk with sanitized errors.
    ///
    /// Refuses symlinks (including dangling symlinks and TOCTOU swaps) with
    /// [`ConfigError::SymlinkRefused`], rejects non-regular files (such as
    /// FIFOs and directories) without blocking, and caps reads at
    /// [`MAX_REPO_CONFIG_BYTES`] (1 MiB) before UTF-8/TOML parsing.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Self::load_inner(
            path.as_ref(),
            #[cfg(test)]
            None,
        )
    }

    fn load_inner(
        path: &Path,
        #[cfg(test)] before_open_hook: Option<&dyn Fn()>,
    ) -> Result<Self, ConfigError> {
        #[cfg(test)]
        let verified = match before_open_hook {
            Some(hook) => {
                fs_guard::read_verified_bounded_with_hook(path, MAX_REPO_CONFIG_BYTES, hook)
            }
            None => fs_guard::read_verified_bounded(path, MAX_REPO_CONFIG_BYTES),
        }
        .map_err(map_fs_guard_error)?;
        #[cfg(not(test))]
        let verified = fs_guard::read_verified_bounded(path, MAX_REPO_CONFIG_BYTES)
            .map_err(map_fs_guard_error)?;

        let raw_text = String::from_utf8(verified.bytes).map_err(|_| ConfigError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                ErrorKind::InvalidData,
                "repository configuration file is not valid UTF-8",
            ),
        })?;
        let raw: RawRepoConfig = toml::from_str(&raw_text).map_err(|err| {
            ConfigError::from_toml_error(Some(path.to_path_buf()), &raw_text, &err)
        })?;
        Ok(Self::try_from(raw)?)
    }

    /// Validates all invariants on this repository configuration.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate::validate_repo_config(self)
    }

    /// Builds a validated [`ValidatedGitHubClientConfig`] from `[routing]`
    /// (strictly requiring `https://`).
    pub fn build_github_client_config(
        &self,
        clock: Arc<dyn Clock>,
    ) -> Result<ValidatedGitHubClientConfig, ValidationError> {
        GitHubClientConfig::with_base_url(&self.routing.github_api_base_url)
            .api_version(&self.routing.github_api_version)
            .max_pages(self.routing.max_github_pages)
            .clock(clock)
            .validate()
    }

    /// Test-only helper allowing an explicit `http://` loopback override for
    /// GitHub API requests while keeping `https://` mandatory in production builds.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn build_github_client_config_with_loopback_for_tests(
        &self,
        base_url_override: Option<&str>,
        clock: Arc<dyn Clock>,
    ) -> Result<ValidatedGitHubClientConfig, ValidationError> {
        let cfg = match base_url_override {
            Some(url) => GitHubClientConfig::with_insecure_loopback_url_for_tests(url),
            None => GitHubClientConfig::with_base_url(&self.routing.github_api_base_url),
        };
        cfg.api_version(&self.routing.github_api_version)
            .max_pages(self.routing.max_github_pages)
            .clock(clock)
            .validate()
    }

    /// Builds a validated [`PrEngineConfig`] pairing each configured PR
    /// provider policy with its concrete adapter (`CodeRabbitAdapter`,
    /// `GreptileAdapter`, `CubicAdapter`, or `SourceryAdapter`).
    pub fn build_pr_engine_config(
        &self,
        clock: Arc<dyn Clock>,
    ) -> Result<PrEngineConfig, ValidationError> {
        self.build_pr_engine_config_inner(
            clock,
            #[cfg(any(test, feature = "test-support"))]
            None,
        )
    }

    /// Test-only helper allowing an explicit `http://` loopback override for
    /// Greptile API requests while keeping `https://` mandatory in production builds.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn build_pr_engine_config_with_loopback_for_tests(
        &self,
        greptile_base_url_override: Option<&str>,
        clock: Arc<dyn Clock>,
    ) -> Result<PrEngineConfig, ValidationError> {
        self.build_pr_engine_config_inner(clock, greptile_base_url_override)
    }

    fn build_pr_engine_config_inner(
        &self,
        clock: Arc<dyn Clock>,
        #[cfg(any(test, feature = "test-support"))] greptile_base_url_override: Option<&str>,
    ) -> Result<PrEngineConfig, ValidationError> {
        let mut providers = Vec::with_capacity(self.providers.len());
        for provider in &self.providers {
            let configured = provider.to_configured_provider(
                Arc::clone(&clock),
                #[cfg(any(test, feature = "test-support"))]
                greptile_base_url_override,
            )?;
            providers.push(configured);
        }
        PrEngineConfig::new(
            self.routing.to_engine_routing_config(),
            self.triggers.dispatch.clone(),
            self.state.to_compaction_config(),
            providers,
        )
    }

    /// Returns a map of configured PR provider names to their [`QuotaLimits`].
    #[must_use]
    pub fn quota_limits_map(&self) -> BTreeMap<ProviderName, QuotaLimits> {
        self.providers
            .iter()
            .map(|p| (p.name().clone(), p.quota_limits()))
            .collect()
    }

    /// Returns the deterministic set of enabled PR [`ProviderKind`]s.
    #[must_use]
    pub fn enabled_provider_kinds(&self) -> BTreeSet<ProviderKind> {
        self.providers
            .iter()
            .filter(|p| p.enabled())
            .map(RepoProviderConfig::kind)
            .collect()
    }

    /// Returns `true` when this repository config overrides any default remote
    /// API origin or Greptile `api_key_env` name and therefore requires
    /// explicit approval in trusted [`UserConfig`].
    #[must_use]
    pub fn requires_remote_trust_approval(&self) -> bool {
        let default_gh =
            parse_base_url(DEFAULT_GITHUB_API_BASE_URL).expect("default GitHub URL is valid");
        let gh_default = parse_base_url(&self.routing.github_api_base_url)
            .is_ok_and(|url| same_origin(&default_gh, &url));
        if !gh_default {
            return true;
        }
        let default_gr =
            parse_base_url(DEFAULT_GREPTILE_API_BASE_URL).expect("default Greptile URL is valid");
        for provider in &self.providers {
            if let RepoProviderConfig::Greptile(g) = provider {
                let gr_default =
                    parse_base_url(&g.api_base_url).is_ok_and(|url| same_origin(&default_gr, &url));
                if !gr_default || g.api_key_env != DEFAULT_GREPTILE_API_KEY_ENV {
                    return true;
                }
            }
        }
        false
    }

    /// Verifies that every remote API origin and vendor `api_key_env` in this
    /// semi-trusted repository config is either a canonical default or
    /// explicitly approved by trusted `user_cfg`.
    ///
    /// Must be called **before** reading credentials or constructing any
    /// authenticated HTTP client (`03 §6`, ADR-006).
    pub fn validate_remote_trust(
        &self,
        user_cfg: Option<&UserConfig>,
    ) -> Result<(), ValidationError> {
        let default_gh =
            parse_base_url(DEFAULT_GITHUB_API_BASE_URL).expect("default GitHub URL is valid");
        let gh_url = parse_base_url(&self.routing.github_api_base_url)?;
        if !same_origin(&default_gh, &gh_url) {
            let approved = user_cfg.is_some_and(|u| {
                u.allowed_github_api_origins
                    .iter()
                    .any(|allowed| parse_base_url(allowed).is_ok_and(|a| same_origin(&a, &gh_url)))
            });
            if !approved {
                return Err(ValidationError::UntrustedApiOrigin {
                    field: "routing.github_api_base_url",
                });
            }
        }

        let default_gr =
            parse_base_url(DEFAULT_GREPTILE_API_BASE_URL).expect("default Greptile URL is valid");
        for provider in &self.providers {
            if let RepoProviderConfig::Greptile(g) = provider {
                let gr_url = parse_base_url(&g.api_base_url).map_err(|err| match err {
                    ValidationError::InvalidGithubApiBaseUrl { reason } => {
                        ValidationError::InvalidProviderField {
                            provider: g.name.clone(),
                            field: "api_base_url",
                            reason,
                        }
                    }
                    other => other,
                })?;
                if is_forbidden_remote_api_key_env(&g.api_key_env) {
                    return Err(ValidationError::ForbiddenRemoteApiKeyEnv {
                        provider: g.name.clone(),
                    });
                }
                let is_default_origin = same_origin(&default_gr, &gr_url);
                let is_default_pair =
                    is_default_origin && g.api_key_env == DEFAULT_GREPTILE_API_KEY_ENV;
                if !is_default_pair {
                    let origin_approved = is_default_origin
                        || user_cfg.is_some_and(|u| {
                            u.allowed_greptile_endpoints.iter().any(|entry| {
                                parse_base_url(&entry.origin)
                                    .is_ok_and(|allowed| same_origin(&allowed, &gr_url))
                            })
                        });
                    if !origin_approved {
                        return Err(ValidationError::UntrustedApiOrigin {
                            field: "providers.greptile.api_base_url",
                        });
                    }
                    let pair_approved = user_cfg.is_some_and(|u| {
                        u.allowed_greptile_endpoints.iter().any(|entry| {
                            entry.api_key_env == g.api_key_env
                                && parse_base_url(&entry.origin)
                                    .is_ok_and(|allowed| same_origin(&allowed, &gr_url))
                        })
                    });
                    if !pair_approved {
                        return Err(ValidationError::UntrustedApiKeyEnv {
                            provider: g.name.clone(),
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

/// Optional `[local]` table inside `.secondchair.toml`.
///
/// May list approved profile IDs from [`UserConfig`] only; never executable
/// settings.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct RepoLocalConfig {
    /// When `Some`, overrides `UserConfig::default_order`. When `None`, falls
    /// back to `UserConfig::default_order`.
    #[serde(default)]
    pub profiles: Option<Vec<ProviderName>>,
}

/// Optional `[state]` table inside `.secondchair.toml` (`02 §3–§4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoStateConfig {
    pub variable_name: String,
    pub max_bytes: usize,
    pub reserve_headroom_bytes: usize,
    pub ledger_ttl_days: u32,
    pub max_ledger_entries: usize,
}

impl Default for RepoStateConfig {
    fn default() -> Self {
        Self {
            variable_name: DEFAULT_STATE_VARIABLE_NAME.to_owned(),
            max_bytes: DEFAULT_MAX_BYTES,
            reserve_headroom_bytes: DEFAULT_RESERVE_HEADROOM_BYTES,
            ledger_ttl_days: DEFAULT_LEDGER_TTL_DAYS,
            max_ledger_entries: DEFAULT_MAX_LEDGER_ENTRIES,
        }
    }
}

impl RepoStateConfig {
    /// Converts this section into a [`CompactionConfig`].
    #[must_use]
    pub const fn to_compaction_config(&self) -> CompactionConfig {
        CompactionConfig {
            max_bytes: self.max_bytes,
            reserve_headroom_bytes: self.reserve_headroom_bytes,
            ledger_ttl_days: self.ledger_ttl_days,
            max_ledger_entries: self.max_ledger_entries,
        }
    }
}

/// Optional `[routing]` table inside `.secondchair.toml` (`02 §3–§4`).
///
/// [`fmt::Debug`] redacts `github_api_base_url` via `redact_url_for_debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct RepoRoutingConfig {
    pub sticky_pr_provider: bool,
    pub timeout_seconds: u64,
    pub hard_timeout_seconds: u64,
    pub timeout_breaker_threshold: u32,
    pub timeout_cooldown_minutes: u64,
    pub comment_marker_idempotency: bool,
    pub trusted_marker_authors: Vec<String>,
    pub post_exhausted_comment: bool,
    pub github_api_base_url: String,
    pub github_api_version: String,
    pub max_github_pages: usize,
}

impl Default for RepoRoutingConfig {
    fn default() -> Self {
        Self {
            sticky_pr_provider: true,
            timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
            hard_timeout_seconds: DEFAULT_HARD_TIMEOUT_SECONDS,
            timeout_breaker_threshold: DEFAULT_TIMEOUT_BREAKER_THRESHOLD,
            timeout_cooldown_minutes: DEFAULT_TIMEOUT_COOLDOWN_MINUTES,
            comment_marker_idempotency: true,
            trusted_marker_authors: Vec::new(),
            post_exhausted_comment: false,
            github_api_base_url: DEFAULT_GITHUB_API_BASE_URL.to_owned(),
            github_api_version: DEFAULT_GITHUB_API_VERSION.to_owned(),
            max_github_pages: DEFAULT_MAX_GITHUB_PAGES,
        }
    }
}

impl fmt::Debug for RepoRoutingConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoRoutingConfig")
            .field("sticky_pr_provider", &self.sticky_pr_provider)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("hard_timeout_seconds", &self.hard_timeout_seconds)
            .field("timeout_breaker_threshold", &self.timeout_breaker_threshold)
            .field("timeout_cooldown_minutes", &self.timeout_cooldown_minutes)
            .field(
                "comment_marker_idempotency",
                &self.comment_marker_idempotency,
            )
            .field("trusted_marker_authors", &self.trusted_marker_authors)
            .field("post_exhausted_comment", &self.post_exhausted_comment)
            .field(
                "github_api_base_url",
                &redact_url_for_debug(&self.github_api_base_url),
            )
            .field("github_api_version", &self.github_api_version)
            .field("max_github_pages", &self.max_github_pages)
            .finish()
    }
}

impl RepoRoutingConfig {
    /// Returns the pure-transition [`RoutingPolicy`] derived from this table.
    #[must_use]
    pub const fn to_routing_policy(&self) -> RoutingPolicy {
        RoutingPolicy {
            sticky_pr_provider: self.sticky_pr_provider,
            timeout_seconds: self.timeout_seconds,
            hard_timeout_seconds: self.hard_timeout_seconds,
            timeout_breaker_threshold: self.timeout_breaker_threshold,
            timeout_cooldown_minutes: self.timeout_cooldown_minutes,
        }
    }

    /// Returns the [`PrEngineRoutingConfig`] derived from this table.
    #[must_use]
    pub fn to_engine_routing_config(&self) -> PrEngineRoutingConfig {
        PrEngineRoutingConfig {
            policy: self.to_routing_policy(),
            comment_marker_idempotency: self.comment_marker_idempotency,
            trusted_marker_authors: self.trusted_marker_authors.clone(),
            post_exhausted_comment: self.post_exhausted_comment,
        }
    }
}

/// Optional `[triggers]` table inside `.secondchair.toml` (`02 §3`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RepoTriggersConfig {
    pub dispatch: PrDispatchTriggerConfig,
    pub vendor_native: RepoVendorNativeTriggerConfig,
}

/// Optional `[triggers.vendor_native]` table compiled into vendor configs by
/// `sync` (`02 §3`, all flags default to `false`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RepoVendorNativeTriggerConfig {
    pub auto_review: bool,
    pub incremental: bool,
    pub drafts: bool,
    pub rebase: bool,
}

/// Desired review verbosity compiled into vendor-specific settings (`02 §3`).
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum ReviewVerbosity {
    Concise,
    #[default]
    Balanced,
    Thorough,
}

/// Severity level attached to a `[[review.rules]]` entry (`02 §3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSeverity {
    Low,
    Medium,
    High,
}

/// Optional `[review]` table inside `.secondchair.toml` (`02 §3`).
///
/// [`fmt::Debug`] redacts free-form review text and path-glob lists so
/// accidentally pasted secrets are never formatted.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct RepoReviewConfig {
    pub language: Option<String>,
    pub verbosity: ReviewVerbosity,
    pub ignore: Vec<String>,
    pub instructions: Option<String>,
    pub rules: Vec<ReviewRuleConfig>,
}

impl fmt::Debug for RepoReviewConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoReviewConfig")
            .field("language", &self.language.as_ref().map(|_| Redacted))
            .field("verbosity", &self.verbosity)
            .field("ignore", &RedactedList(self.ignore.len()))
            .field(
                "instructions",
                &self.instructions.as_ref().map(|_| Redacted),
            )
            .field("rules", &self.rules)
            .finish()
    }
}

/// Single `[[review.rules]]` entry inside `.secondchair.toml` (`02 §3`).
///
/// [`fmt::Debug`] redacts `name`, `instruction`, `paths`, and `exclude`.
#[derive(Clone, PartialEq, Eq)]
pub struct ReviewRuleConfig {
    pub id: Option<String>,
    pub name: String,
    pub instruction: String,
    pub paths: Vec<String>,
    pub exclude: Vec<String>,
    pub severity: RuleSeverity,
}

impl fmt::Debug for ReviewRuleConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReviewRuleConfig")
            .field("id", &self.id)
            .field("name", &Redacted)
            .field("instruction", &Redacted)
            .field("paths", &RedactedList(self.paths.len()))
            .field("exclude", &RedactedList(self.exclude.len()))
            .field("severity", &self.severity)
            .finish()
    }
}

/// Controls whether `secondchair sync` emits `REVIEW.md` for Claude (`02 §3`, `02 §6.1`).
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum ClaudeReviewMdMode {
    #[default]
    Auto,
    Always,
    Never,
}

/// Optional `[sync]` table inside `.secondchair.toml` (`02 §3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepoSyncConfig {
    pub enabled: bool,
    pub claude_review_md: ClaudeReviewMdMode,
    pub coderabbit_schema_version: u32,
    pub backup_on_force: bool,
}

impl Default for RepoSyncConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            claude_review_md: ClaudeReviewMdMode::Auto,
            coderabbit_schema_version: DEFAULT_CODERABBIT_SCHEMA_VERSION,
            backup_on_force: false,
        }
    }
}

/// Optional `[overrides.claude]` table (`02 §3–§4`).
///
/// `raw` is mutually exclusive with `prepend` and `append`. [`fmt::Debug`]
/// redacts all string fields.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct ClaudeOverrideConfig {
    pub prepend: Option<String>,
    pub append: Option<String>,
    pub raw: Option<String>,
}

impl fmt::Debug for ClaudeOverrideConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaudeOverrideConfig")
            .field("prepend", &self.prepend.as_ref().map(|_| Redacted))
            .field("append", &self.append.as_ref().map(|_| Redacted))
            .field("raw", &self.raw.as_ref().map(|_| Redacted))
            .finish()
    }
}

/// Optional `[overrides]` table inside `.secondchair.toml` (`02 §3–§4`).
///
/// Accepts strictly keys in [`VendorConfigKind`] (`coderabbit`, `greptile`,
/// `cubic`, `sourcery`, `claude`). Structured vendor tables are converted into
/// `BTreeMap`-backed `serde_json::Map` values (rejecting native TOML datetimes
/// and non-finite floats). [`fmt::Debug`] redacts table contents.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct RepoOverridesConfig {
    pub coderabbit: Option<serde_json::Map<String, serde_json::Value>>,
    pub greptile: Option<serde_json::Map<String, serde_json::Value>>,
    pub cubic: Option<serde_json::Map<String, serde_json::Value>>,
    pub sourcery: Option<serde_json::Map<String, serde_json::Value>>,
    pub claude: Option<ClaudeOverrideConfig>,
}

impl RepoOverridesConfig {
    /// Returns the structured override table for `vendor`, or `None` when unset
    /// (or for [`VendorConfigKind::Claude`], which uses [`Self::claude`]).
    #[must_use]
    pub fn table_for(
        &self,
        vendor: VendorConfigKind,
    ) -> Option<&serde_json::Map<String, serde_json::Value>> {
        match vendor {
            VendorConfigKind::CodeRabbit => self.coderabbit.as_ref(),
            VendorConfigKind::Greptile => self.greptile.as_ref(),
            VendorConfigKind::Cubic => self.cubic.as_ref(),
            VendorConfigKind::Sourcery => self.sourcery.as_ref(),
            VendorConfigKind::Claude => None,
        }
    }
}

impl fmt::Debug for RepoOverridesConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoOverridesConfig")
            .field(
                "coderabbit",
                &self.coderabbit.as_ref().map(|m| RedactedMap(m.len())),
            )
            .field(
                "greptile",
                &self.greptile.as_ref().map(|m| RedactedMap(m.len())),
            )
            .field("cubic", &self.cubic.as_ref().map(|m| RedactedMap(m.len())))
            .field(
                "sourcery",
                &self.sourcery.as_ref().map(|m| RedactedMap(m.len())),
            )
            .field("claude", &self.claude)
            .finish()
    }
}

/// Semi-trusted remote PR provider entry under `[[providers]]` (`02 §3–§4`).
///
/// Supports `coderabbit` (comment-only), `greptile` (REST API v1), `cubic`
/// (comment-only; provisional `M0.8` defaults/templates), and `sourcery`
/// (comment-only; provisional `M0.8` defaults/templates). Does not derive
/// [`Serialize`] so `api_key_env` and unredacted URLs are never serialized
/// accidentally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoProviderConfig {
    CodeRabbit(RepoCodeRabbitProviderConfig),
    Greptile(RepoGreptileProviderConfig),
    Cubic(RepoCubicProviderConfig),
    Sourcery(RepoSourceryProviderConfig),
}

impl RepoProviderConfig {
    /// Returns the provider's unique identifier.
    #[must_use]
    pub const fn name(&self) -> &ProviderName {
        match self {
            Self::CodeRabbit(p) => &p.name,
            Self::Greptile(p) => &p.name,
            Self::Cubic(p) => &p.name,
            Self::Sourcery(p) => &p.name,
        }
    }

    /// Returns the corresponding remote [`ProviderKind`].
    #[must_use]
    pub const fn kind(&self) -> ProviderKind {
        match self {
            Self::CodeRabbit(_) => ProviderKind::CodeRabbit,
            Self::Greptile(_) => ProviderKind::Greptile,
            Self::Cubic(_) => ProviderKind::Cubic,
            Self::Sourcery(_) => ProviderKind::Sourcery,
        }
    }

    /// Returns the provider's trigger mode.
    #[must_use]
    pub const fn trigger_mode(&self) -> TriggerMode {
        match self {
            Self::CodeRabbit(_) | Self::Cubic(_) | Self::Sourcery(_) => TriggerMode::Comment,
            Self::Greptile(_) => TriggerMode::Api,
        }
    }

    /// Returns whether this provider is enabled.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        match self {
            Self::CodeRabbit(p) => p.enabled,
            Self::Greptile(p) => p.enabled,
            Self::Cubic(p) => p.enabled,
            Self::Sourcery(p) => p.enabled,
        }
    }

    /// Returns the provider's rate-limit breaker scope.
    #[must_use]
    pub const fn breaker_scope(&self) -> BreakerScope {
        match self {
            Self::CodeRabbit(p) => p.breaker_scope,
            Self::Greptile(p) => p.breaker_scope,
            Self::Cubic(p) => p.breaker_scope,
            Self::Sourcery(p) => p.breaker_scope,
        }
    }

    /// Returns the fallback cooldown duration in minutes.
    #[must_use]
    pub const fn cooldown_minutes_fallback(&self) -> u64 {
        match self {
            Self::CodeRabbit(p) => p.cooldown_minutes_fallback,
            Self::Greptile(p) => p.cooldown_minutes_fallback,
            Self::Cubic(p) => p.cooldown_minutes_fallback,
            Self::Sourcery(p) => p.cooldown_minutes_fallback,
        }
    }

    /// Returns the optional per-provider timeout override in seconds.
    #[must_use]
    pub const fn timeout_seconds(&self) -> Option<u64> {
        match self {
            Self::CodeRabbit(p) => p.timeout_seconds,
            Self::Greptile(p) => p.timeout_seconds,
            Self::Cubic(p) => p.timeout_seconds,
            Self::Sourcery(p) => p.timeout_seconds,
        }
    }

    /// Returns the provider's configured [`QuotaLimits`].
    #[must_use]
    pub const fn quota_limits(&self) -> QuotaLimits {
        match self {
            Self::CodeRabbit(p) => QuotaLimits {
                hourly_cap: p.hourly_cap,
                rolling_7d_cap: p.rolling_7d_cap,
                monthly_cap: p.monthly_cap,
                reset_day: p.reset_day,
                credits_per_dispatch: p.credits_per_dispatch,
            },
            Self::Greptile(p) => QuotaLimits {
                hourly_cap: p.hourly_cap,
                rolling_7d_cap: p.rolling_7d_cap,
                monthly_cap: p.monthly_cap,
                reset_day: p.reset_day,
                credits_per_dispatch: p.credits_per_dispatch,
            },
            Self::Cubic(p) => QuotaLimits {
                hourly_cap: p.hourly_cap,
                rolling_7d_cap: p.rolling_7d_cap,
                monthly_cap: p.monthly_cap,
                reset_day: p.reset_day,
                credits_per_dispatch: p.credits_per_dispatch,
            },
            Self::Sourcery(p) => QuotaLimits {
                hourly_cap: p.hourly_cap,
                rolling_7d_cap: p.rolling_7d_cap,
                monthly_cap: p.monthly_cap,
                reset_day: p.reset_day,
                credits_per_dispatch: p.credits_per_dispatch,
            },
        }
    }

    /// Returns the GitHub bot login configured for this provider.
    #[must_use]
    pub fn bot_login(&self) -> &str {
        match self {
            Self::CodeRabbit(p) => &p.bot_login,
            Self::Greptile(p) => &p.bot_login,
            Self::Cubic(p) => &p.bot_login,
            Self::Sourcery(p) => &p.bot_login,
        }
    }

    /// Returns the GitHub App slug configured for this provider.
    #[must_use]
    pub fn app_slug(&self) -> Option<&str> {
        match self {
            Self::CodeRabbit(p) => Some(&p.app_slug),
            Self::Greptile(p) => Some(&p.app_slug),
            Self::Cubic(p) => Some(&p.app_slug),
            Self::Sourcery(p) => Some(&p.app_slug),
        }
    }

    /// Returns the API-key environment variable name (for `greptile` only).
    #[must_use]
    pub fn api_key_env(&self) -> Option<&str> {
        match self {
            Self::CodeRabbit(_) | Self::Cubic(_) | Self::Sourcery(_) => None,
            Self::Greptile(p) => Some(&p.api_key_env),
        }
    }

    /// Converts this entry into a [`ProviderPolicy`].
    #[must_use]
    pub fn to_policy(&self) -> ProviderPolicy {
        ProviderPolicy {
            name: self.name().clone(),
            kind: self.kind(),
            trigger_mode: self.trigger_mode(),
            enabled: self.enabled(),
            breaker_scope: self.breaker_scope(),
            cooldown_minutes_fallback: self.cooldown_minutes_fallback(),
            timeout_seconds: self.timeout_seconds(),
            limits: self.quota_limits(),
        }
    }

    fn to_configured_provider(
        &self,
        clock: Arc<dyn Clock>,
        #[cfg(any(test, feature = "test-support"))] greptile_base_url_override: Option<&str>,
    ) -> Result<ConfiguredPrProvider, ValidationError> {
        let policy = self.to_policy();
        match self {
            Self::CodeRabbit(p) => {
                let adapter = CodeRabbitAdapter::new(p.name.clone(), p.to_coderabbit_config())?;
                ConfiguredPrProvider::new(policy, Arc::new(adapter))
            }
            Self::Greptile(p) => {
                #[cfg(any(test, feature = "test-support"))]
                let cfg = match greptile_base_url_override {
                    Some(url) => p.to_greptile_config_with_loopback_for_tests(url),
                    None => p.to_greptile_config(),
                };
                #[cfg(not(any(test, feature = "test-support")))]
                let cfg = p.to_greptile_config();
                let adapter = GreptileAdapter::with_clock(p.name.clone(), cfg, clock)?;
                ConfiguredPrProvider::new(policy, Arc::new(adapter))
            }
            Self::Cubic(p) => {
                let adapter = CubicAdapter::new(p.name.clone(), p.to_cubic_config())?;
                ConfiguredPrProvider::new(policy, Arc::new(adapter))
            }
            Self::Sourcery(p) => {
                let adapter = SourceryAdapter::new(p.name.clone(), p.to_sourcery_config())?;
                ConfiguredPrProvider::new(policy, Arc::new(adapter))
            }
        }
    }
}

/// Configuration for a `kind = "coderabbit"` entry under `[[providers]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoCodeRabbitProviderConfig {
    pub name: ProviderName,
    pub enabled: bool,
    pub cooldown_minutes_fallback: u64,
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
    pub breaker_scope: BreakerScope,
    pub timeout_seconds: Option<u64>,
    pub mention_command: String,
    pub bot_login: String,
    pub app_slug: String,
    pub check_name: String,
}

impl RepoCodeRabbitProviderConfig {
    /// Converts provider-specific fields into [`CodeRabbitConfig`].
    #[must_use]
    pub fn to_coderabbit_config(&self) -> CodeRabbitConfig {
        CodeRabbitConfig {
            mention_command: self.mention_command.clone(),
            bot_login: self.bot_login.clone(),
            app_slug: self.app_slug.clone(),
            check_name: self.check_name.clone(),
        }
    }
}

/// Configuration for a `kind = "cubic"` entry under `[[providers]]` (`02 §3–§4`).
///
/// [`fmt::Debug`] redacts custom string fields (`mention_command`, `bot_login`,
/// `app_slug`, `check_name`) so accidentally pasted secrets are never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct RepoCubicProviderConfig {
    pub name: ProviderName,
    pub enabled: bool,
    pub cooldown_minutes_fallback: u64,
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
    pub breaker_scope: BreakerScope,
    pub timeout_seconds: Option<u64>,
    pub mention_command: String,
    pub bot_login: String,
    pub app_slug: String,
    pub check_name: String,
}

impl fmt::Debug for RepoCubicProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoCubicProviderConfig")
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("cooldown_minutes_fallback", &self.cooldown_minutes_fallback)
            .field("hourly_cap", &self.hourly_cap)
            .field("rolling_7d_cap", &self.rolling_7d_cap)
            .field("monthly_cap", &self.monthly_cap)
            .field("reset_day", &self.reset_day)
            .field("credits_per_dispatch", &self.credits_per_dispatch)
            .field("breaker_scope", &self.breaker_scope)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("mention_command", &Redacted)
            .field("bot_login", &Redacted)
            .field("app_slug", &Redacted)
            .field("check_name", &Redacted)
            .finish()
    }
}

impl RepoCubicProviderConfig {
    /// Converts provider-specific fields into [`CubicConfig`].
    #[must_use]
    pub fn to_cubic_config(&self) -> CubicConfig {
        CubicConfig {
            mention_command: self.mention_command.clone(),
            bot_login: self.bot_login.clone(),
            app_slug: self.app_slug.clone(),
            check_name: self.check_name.clone(),
        }
    }
}

/// Configuration for a `kind = "sourcery"` entry under `[[providers]]` (`02 §3–§4`).
///
/// [`fmt::Debug`] redacts custom string fields (`mention_command`, `bot_login`,
/// `app_slug`, and `check_name`) so accidentally pasted secrets are never
/// formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct RepoSourceryProviderConfig {
    pub name: ProviderName,
    pub enabled: bool,
    pub cooldown_minutes_fallback: u64,
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
    pub breaker_scope: BreakerScope,
    pub timeout_seconds: Option<u64>,
    pub mention_command: String,
    pub bot_login: String,
    pub app_slug: String,
    pub check_name: String,
}

impl fmt::Debug for RepoSourceryProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoSourceryProviderConfig")
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("cooldown_minutes_fallback", &self.cooldown_minutes_fallback)
            .field("hourly_cap", &self.hourly_cap)
            .field("rolling_7d_cap", &self.rolling_7d_cap)
            .field("monthly_cap", &self.monthly_cap)
            .field("reset_day", &self.reset_day)
            .field("credits_per_dispatch", &self.credits_per_dispatch)
            .field("breaker_scope", &self.breaker_scope)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("mention_command", &Redacted)
            .field("bot_login", &Redacted)
            .field("app_slug", &Redacted)
            .field("check_name", &Redacted)
            .finish()
    }
}

impl RepoSourceryProviderConfig {
    /// Converts provider-specific fields into [`SourceryConfig`].
    #[must_use]
    pub fn to_sourcery_config(&self) -> SourceryConfig {
        SourceryConfig {
            mention_command: self.mention_command.clone(),
            bot_login: self.bot_login.clone(),
            app_slug: self.app_slug.clone(),
            check_name: self.check_name.clone(),
        }
    }
}

/// Configuration for a `kind = "greptile"` entry under `[[providers]]`.
///
/// [`fmt::Debug`] redacts `api_base_url` via `redact_url_for_debug` and redacts
/// `api_key_env` so accidentally pasted secrets are never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct RepoGreptileProviderConfig {
    pub name: ProviderName,
    pub enabled: bool,
    pub cooldown_minutes_fallback: u64,
    pub hourly_cap: Option<NonZeroU32>,
    pub rolling_7d_cap: Option<NonZeroU32>,
    pub monthly_cap: Option<NonZeroU32>,
    pub reset_day: ResetDay,
    pub credits_per_dispatch: NonZeroU32,
    pub breaker_scope: BreakerScope,
    pub timeout_seconds: Option<u64>,
    pub api_base_url: String,
    pub api_key_env: String,
    pub repository_id: Option<String>,
    pub post_comments: bool,
    pub tier: Option<GreptileTier>,
    pub bot_login: String,
    pub app_slug: String,
}

impl fmt::Debug for RepoGreptileProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoGreptileProviderConfig")
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("cooldown_minutes_fallback", &self.cooldown_minutes_fallback)
            .field("hourly_cap", &self.hourly_cap)
            .field("rolling_7d_cap", &self.rolling_7d_cap)
            .field("monthly_cap", &self.monthly_cap)
            .field("reset_day", &self.reset_day)
            .field("credits_per_dispatch", &self.credits_per_dispatch)
            .field("breaker_scope", &self.breaker_scope)
            .field("timeout_seconds", &self.timeout_seconds)
            .field("api_base_url", &redact_url_for_debug(&self.api_base_url))
            .field("api_key_env", &Redacted)
            .field("repository_id", &self.repository_id)
            .field("post_comments", &self.post_comments)
            .field("tier", &self.tier)
            .field("bot_login", &self.bot_login)
            .field("app_slug", &self.app_slug)
            .finish()
    }
}

impl RepoGreptileProviderConfig {
    /// Converts provider-specific fields into [`GreptileConfig`] (strictly `https://`).
    #[must_use]
    pub fn to_greptile_config(&self) -> GreptileConfig {
        let mut cfg = GreptileConfig::with_api_base_url(&self.api_base_url);
        cfg.api_key_env.clone_from(&self.api_key_env);
        cfg.repository_id.clone_from(&self.repository_id);
        cfg.post_comments = self.post_comments;
        cfg.tier = self.tier;
        cfg.bot_login.clone_from(&self.bot_login);
        cfg.app_slug.clone_from(&self.app_slug);
        cfg
    }

    #[cfg(any(test, feature = "test-support"))]
    fn to_greptile_config_with_loopback_for_tests(
        &self,
        base_url_override: &str,
    ) -> GreptileConfig {
        let mut cfg = GreptileConfig::with_insecure_loopback_url_for_tests(base_url_override);
        cfg.api_key_env.clone_from(&self.api_key_env);
        cfg.repository_id.clone_from(&self.repository_id);
        cfg.post_comments = self.post_comments;
        cfg.tier = self.tier;
        cfg.bot_login.clone_from(&self.bot_login);
        cfg.app_slug.clone_from(&self.app_slug);
        cfg
    }
}

/// Validates both configurations and resolves the ordered list of local
/// profiles to execute for `run`.
///
/// Uses `repo.local.profiles` when present, otherwise `user.default_order`.
/// Rejects invalid configurations, duplicate IDs, and any profile ID absent
/// from `user.profiles` with [`ValidationError::UnknownProfile`] (exit code `2`).
pub fn resolve_local_profiles<'a>(
    user: &'a UserConfig,
    repo: Option<&'a RepoConfig>,
) -> Result<Vec<(&'a ProviderName, &'a LocalProfileConfig)>, ValidationError> {
    user.validate()?;
    if let Some(repo) = repo {
        repo.validate()?;
    }

    let (order, location) = match repo.and_then(|r| r.local.profiles.as_deref()) {
        Some(profiles) => (profiles, ".secondchair.toml [local].profiles"),
        None => (user.default_order.as_slice(), "user config default_order"),
    };

    let mut seen = BTreeSet::new();
    let mut resolved = Vec::with_capacity(order.len());
    for id in order {
        if !seen.insert(id) {
            return Err(ValidationError::DuplicateProfileInOrder {
                profile: id.clone(),
                location: location.to_owned(),
            });
        }
        let Some((key, profile)) = user.profiles.get_key_value(id) else {
            return Err(ValidationError::UnknownProfile {
                profile: id.clone(),
                location: location.to_owned(),
            });
        };
        resolved.push((key, profile));
    }
    Ok(resolved)
}

/// Filters an already-resolved local profile chain using repeatable CLI
/// `--profile` (`include`) and `--exclude` (`exclude`) selectors while
/// preserving resolved cascade order.
///
/// When both `include` and `exclude` are empty, returns `resolved` unchanged
/// (so an empty resolved chain with no filter flags keeps its exit-`6` path).
/// Otherwise deduplicates both slices with `BTreeSet` and enforces strict
/// subset membership, disjointness, and a non-empty result with exit code `2`.
pub fn filter_local_profiles<'a>(
    resolved: Vec<(&'a ProviderName, &'a LocalProfileConfig)>,
    include: &[ProviderName],
    exclude: &[ProviderName],
) -> Result<Vec<(&'a ProviderName, &'a LocalProfileConfig)>, ValidationError> {
    if include.is_empty() && exclude.is_empty() {
        return Ok(resolved);
    }

    let resolved_ids: BTreeSet<&ProviderName> = resolved.iter().map(|(id, _)| *id).collect();
    let include_set: BTreeSet<&ProviderName> = include.iter().collect();
    let exclude_set: BTreeSet<&ProviderName> = exclude.iter().collect();

    for id in &include_set {
        if !resolved_ids.contains(id) {
            return Err(ValidationError::UnknownProfileFilter {
                flag: "--profile",
                profile: (*id).clone(),
            });
        }
    }
    for id in &exclude_set {
        if !resolved_ids.contains(id) {
            return Err(ValidationError::UnknownProfileFilter {
                flag: "--exclude",
                profile: (*id).clone(),
            });
        }
    }
    if let Some(id) = include_set.intersection(&exclude_set).next() {
        return Err(ValidationError::ConflictingProfileFilter {
            profile: (**id).clone(),
        });
    }

    let filtered: Vec<_> = resolved
        .into_iter()
        .filter(|(id, _)| {
            (include_set.is_empty() || include_set.contains(id)) && !exclude_set.contains(id)
        })
        .collect();
    if filtered.is_empty() {
        return Err(ValidationError::EmptyFilteredProfiles);
    }
    Ok(filtered)
}

// --- Private raw deserialization schemas (validated via TryFrom) ---

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllowedGreptileEndpoint {
    origin: String,
    #[serde(default = "default_greptile_api_key_env")]
    api_key_env: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUserConfig {
    schema_version: u32,
    #[serde(default)]
    default_order: Vec<ProviderName>,
    #[serde(default)]
    state_file: Option<PathBuf>,
    #[serde(default)]
    profiles: BTreeMap<ProviderName, RawLocalProfileConfig>,
    #[serde(default)]
    allowed_github_api_origins: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_table_vec")]
    allowed_greptile_endpoints: Vec<RawAllowedGreptileEndpoint>,
}

#[derive(Deserialize)]
#[serde(tag = "kind")]
enum RawLocalProfileConfig {
    #[serde(rename = "coderabbit-cli")]
    CodeRabbitCli(RawCodeRabbitCliProfile),
    #[serde(rename = "agy-cli")]
    AgyCli(RawAgyCliProfile),
    #[serde(rename = "codex-cli")]
    CodexCli(RawCodexCliProfile),
    #[serde(rename = "greptile-cli")]
    GreptileCli(RawGreptileCliProfile),
    #[serde(rename = "cubic-cli")]
    CubicCli(RawCubicCliProfile),
    #[serde(rename = "command")]
    Command(RawCommandProfile),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCodexCliProfile {
    bucket: BucketId,
    #[serde(default = "default_codex_binary")]
    binary: String,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default = "default_max_stdin_bytes")]
    max_stdin_bytes: usize,
    #[serde(default)]
    hourly_cap: Option<u32>,
    #[serde(default)]
    rolling_7d_cap: Option<u32>,
    #[serde(default)]
    monthly_cap: Option<u32>,
    #[serde(default)]
    reset_day: ResetDay,
    #[serde(default = "default_raw_credits_per_dispatch")]
    credits_per_dispatch: u32,
    #[serde(default = "default_cooldown_minutes_fallback")]
    cooldown_minutes_fallback: u64,
    #[serde(default = "default_codex_timeout_seconds")]
    timeout_seconds: u64,
    #[serde(default)]
    api_key_env: Option<String>,
    #[serde(default)]
    env_passthrough: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAgyCliProfile {
    bucket: BucketId,
    #[serde(default = "default_agy_binary")]
    binary: String,
    model: String,
    #[serde(default)]
    quota_group: Option<AgyQuotaGroup>,
    #[serde(default)]
    min_remaining_fraction: f64,
    #[serde(default)]
    usage_check: AgyUsageCheckMode,
    #[serde(default)]
    tool_permissions: AgyToolPermissions,
    #[serde(default)]
    allow_permissions: Vec<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default = "default_max_stdin_bytes")]
    max_stdin_bytes: usize,
    #[serde(default)]
    hourly_cap: Option<u32>,
    #[serde(default)]
    rolling_7d_cap: Option<u32>,
    #[serde(default)]
    monthly_cap: Option<u32>,
    #[serde(default)]
    reset_day: ResetDay,
    #[serde(default = "default_raw_credits_per_dispatch")]
    credits_per_dispatch: u32,
    #[serde(default = "default_cooldown_minutes_fallback")]
    cooldown_minutes_fallback: u64,
    #[serde(default = "default_agy_timeout_seconds")]
    timeout_seconds: u64,
    #[serde(default)]
    api_key_env: Option<String>,
    #[serde(default)]
    env_passthrough: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCodeRabbitCliProfile {
    bucket: BucketId,
    #[serde(default = "default_coderabbit_argv")]
    argv: Vec<String>,
    #[serde(default)]
    hourly_cap: Option<u32>,
    #[serde(default)]
    rolling_7d_cap: Option<u32>,
    #[serde(default)]
    monthly_cap: Option<u32>,
    #[serde(default)]
    reset_day: ResetDay,
    #[serde(default = "default_raw_credits_per_dispatch")]
    credits_per_dispatch: u32,
    #[serde(default = "default_cooldown_minutes_fallback")]
    cooldown_minutes_fallback: u64,
    #[serde(default = "default_coderabbit_timeout_seconds")]
    timeout_seconds: u64,
    #[serde(default)]
    api_key_env: Option<String>,
    #[serde(default)]
    env_passthrough: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGreptileCliProfile {
    bucket: BucketId,
    #[serde(default = "default_greptile_cli_argv")]
    argv: Vec<String>,
    #[serde(default)]
    hourly_cap: Option<u32>,
    #[serde(default)]
    rolling_7d_cap: Option<u32>,
    #[serde(default)]
    monthly_cap: Option<u32>,
    #[serde(default)]
    reset_day: ResetDay,
    #[serde(default = "default_raw_credits_per_dispatch")]
    credits_per_dispatch: u32,
    #[serde(default = "default_cooldown_minutes_fallback")]
    cooldown_minutes_fallback: u64,
    #[serde(default = "default_greptile_cli_timeout_seconds")]
    timeout_seconds: u64,
    #[serde(default)]
    api_key_env: Option<String>,
    #[serde(default)]
    env_passthrough: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCubicCliProfile {
    bucket: BucketId,
    #[serde(default = "default_cubic_cli_argv")]
    argv: Vec<String>,
    #[serde(default)]
    hourly_cap: Option<u32>,
    #[serde(default)]
    rolling_7d_cap: Option<u32>,
    #[serde(default)]
    monthly_cap: Option<u32>,
    #[serde(default)]
    reset_day: ResetDay,
    #[serde(default = "default_raw_credits_per_dispatch")]
    credits_per_dispatch: u32,
    #[serde(default = "default_cooldown_minutes_fallback")]
    cooldown_minutes_fallback: u64,
    #[serde(default = "default_cubic_cli_timeout_seconds")]
    timeout_seconds: u64,
    #[serde(default)]
    api_key_env: Option<String>,
    #[serde(default)]
    env_passthrough: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCommandProfile {
    bucket: BucketId,
    argv: Vec<String>,
    #[serde(default)]
    stdin_mode: StdinMode,
    #[serde(default = "default_max_stdin_bytes")]
    max_stdin_bytes: usize,
    #[serde(default)]
    hourly_cap: Option<u32>,
    #[serde(default)]
    rolling_7d_cap: Option<u32>,
    #[serde(default)]
    monthly_cap: Option<u32>,
    #[serde(default)]
    reset_day: ResetDay,
    #[serde(default = "default_raw_credits_per_dispatch")]
    credits_per_dispatch: u32,
    #[serde(default = "default_cooldown_minutes_fallback")]
    cooldown_minutes_fallback: u64,
    #[serde(default = "default_command_timeout_seconds")]
    timeout_seconds: u64,
    #[serde(default)]
    api_key_env: Option<String>,
    #[serde(default)]
    env_passthrough: Vec<String>,
    #[serde(default)]
    rate_limit_exit_codes: Vec<i32>,
    #[serde(default)]
    rate_limit_patterns: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoConfig {
    schema_version: u32,
    #[serde(default, deserialize_with = "deserialize_table_only")]
    local: RawRepoLocalConfig,
    #[serde(default, deserialize_with = "deserialize_table_only")]
    state: RawRepoStateConfig,
    #[serde(default, deserialize_with = "deserialize_table_only")]
    routing: RawRepoRoutingConfig,
    #[serde(default, deserialize_with = "deserialize_table_only")]
    triggers: RawRepoTriggersConfig,
    #[serde(default, deserialize_with = "deserialize_table_vec")]
    providers: Vec<RawRepoProviderConfig>,
    #[serde(default, deserialize_with = "deserialize_table_only")]
    review: RawRepoReviewConfig,
    #[serde(default, deserialize_with = "deserialize_table_only")]
    sync: RawRepoSyncConfig,
    #[serde(default, deserialize_with = "deserialize_table_only")]
    overrides: RawRepoOverridesConfig,
}

/// Deserializes a TOML array strictly as table elements, rejecting Serde's
/// positional-sequence representation (e.g., `providers = [["coderabbit", "cr"]]`).
fn deserialize_table_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct TableOnlyItem<T>(T);

    impl<'de, T: Deserialize<'de>> Deserialize<'de> for TableOnlyItem<T> {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            deserialize_table_only(d).map(Self)
        }
    }

    Vec::<TableOnlyItem<T>>::deserialize(deserializer)
        .map(|items| items.into_iter().map(|item| item.0).collect())
}

/// Deserializes a TOML section strictly from a map/table, rejecting Serde's
/// default positional-sequence representation (e.g., `local = []` or
/// `routing = []`) and arrays of tables (`[[local]]`).
pub(crate) fn deserialize_table_only<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct TableOnlyVisitor<T>(std::marker::PhantomData<T>);

    impl<'de, T> Visitor<'de> for TableOnlyVisitor<T>
    where
        T: Deserialize<'de>,
    {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a TOML table")
        }

        fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(TableOnlyVisitor(std::marker::PhantomData))
}

/// Deserializes an optional TOML section strictly from a map/table when present.
fn deserialize_opt_table_only<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    deserialize_table_only(deserializer).map(Some)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoLocalConfig {
    #[serde(default)]
    profiles: Option<Vec<ProviderName>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoStateConfig {
    #[serde(default = "default_state_variable_name")]
    variable_name: String,
    #[serde(default = "default_state_max_bytes")]
    max_bytes: usize,
    #[serde(default = "default_reserve_headroom_bytes")]
    reserve_headroom_bytes: usize,
    #[serde(default = "default_ledger_ttl_days")]
    ledger_ttl_days: u32,
    #[serde(default = "default_max_ledger_entries")]
    max_ledger_entries: usize,
}

impl Default for RawRepoStateConfig {
    fn default() -> Self {
        let d = RepoStateConfig::default();
        Self {
            variable_name: d.variable_name,
            max_bytes: d.max_bytes,
            reserve_headroom_bytes: d.reserve_headroom_bytes,
            ledger_ttl_days: d.ledger_ttl_days,
            max_ledger_entries: d.max_ledger_entries,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoRoutingConfig {
    #[serde(default = "default_true")]
    sticky_pr_provider: bool,
    #[serde(default = "default_pr_timeout_seconds")]
    timeout_seconds: u64,
    #[serde(default = "default_hard_timeout_seconds")]
    hard_timeout_seconds: u64,
    #[serde(default = "default_timeout_breaker_threshold")]
    timeout_breaker_threshold: u32,
    #[serde(default = "default_timeout_cooldown_minutes")]
    timeout_cooldown_minutes: u64,
    #[serde(default = "default_true")]
    comment_marker_idempotency: bool,
    #[serde(default)]
    trusted_marker_authors: Vec<String>,
    #[serde(default)]
    post_exhausted_comment: bool,
    #[serde(default = "default_github_api_base_url")]
    github_api_base_url: String,
    #[serde(default = "default_github_api_version")]
    github_api_version: String,
    #[serde(default = "default_max_github_pages")]
    max_github_pages: usize,
}

impl Default for RawRepoRoutingConfig {
    fn default() -> Self {
        let d = RepoRoutingConfig::default();
        Self {
            sticky_pr_provider: d.sticky_pr_provider,
            timeout_seconds: d.timeout_seconds,
            hard_timeout_seconds: d.hard_timeout_seconds,
            timeout_breaker_threshold: d.timeout_breaker_threshold,
            timeout_cooldown_minutes: d.timeout_cooldown_minutes,
            comment_marker_idempotency: d.comment_marker_idempotency,
            trusted_marker_authors: d.trusted_marker_authors,
            post_exhausted_comment: d.post_exhausted_comment,
            github_api_base_url: d.github_api_base_url,
            github_api_version: d.github_api_version,
            max_github_pages: d.max_github_pages,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoTriggersConfig {
    #[serde(default, deserialize_with = "deserialize_table_only")]
    dispatch: RawRepoDispatchTriggerConfig,
    #[serde(default, deserialize_with = "deserialize_table_only")]
    vendor_native: RawRepoVendorNativeTriggerConfig,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoVendorNativeTriggerConfig {
    #[serde(default)]
    auto_review: bool,
    #[serde(default)]
    incremental: bool,
    #[serde(default)]
    drafts: bool,
    #[serde(default)]
    rebase: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoReviewConfig {
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    verbosity: ReviewVerbosity,
    #[serde(default)]
    ignore: Vec<String>,
    #[serde(default)]
    instructions: Option<String>,
    #[serde(default, deserialize_with = "deserialize_table_vec")]
    rules: Vec<RawReviewRuleConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReviewRuleConfig {
    #[serde(default)]
    id: Option<String>,
    name: String,
    instruction: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    severity: RuleSeverity,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoSyncConfig {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    claude_review_md: ClaudeReviewMdMode,
    #[serde(default = "default_coderabbit_schema_version")]
    coderabbit_schema_version: u32,
    #[serde(default)]
    backup_on_force: bool,
}

impl Default for RawRepoSyncConfig {
    fn default() -> Self {
        let d = RepoSyncConfig::default();
        Self {
            enabled: d.enabled,
            claude_review_md: d.claude_review_md,
            coderabbit_schema_version: d.coderabbit_schema_version,
            backup_on_force: d.backup_on_force,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClaudeOverrideConfig {
    #[serde(default)]
    prepend: Option<String>,
    #[serde(default)]
    append: Option<String>,
    #[serde(default)]
    raw: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoOverridesConfig {
    #[serde(default)]
    coderabbit: Option<toml::Value>,
    #[serde(default)]
    greptile: Option<toml::Value>,
    #[serde(default)]
    cubic: Option<toml::Value>,
    #[serde(default)]
    sourcery: Option<toml::Value>,
    #[serde(default, deserialize_with = "deserialize_opt_table_only")]
    claude: Option<RawClaudeOverrideConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoDispatchTriggerConfig {
    #[serde(default = "default_true")]
    on_open: bool,
    #[serde(default = "default_true")]
    on_synchronize: bool,
    #[serde(default)]
    on_reopened: bool,
    #[serde(default = "default_true")]
    on_ready_for_review: bool,
    #[serde(default)]
    drafts: bool,
    #[serde(default)]
    forks: bool,
    #[serde(default = "default_ignore_authors")]
    ignore_authors: Vec<String>,
    #[serde(default = "default_ignore_labels")]
    ignore_labels: Vec<String>,
    #[serde(default)]
    include_base_branches: Vec<String>,
    #[serde(default)]
    ignore_base_branches: Vec<String>,
    #[serde(default)]
    min_diff_lines: Option<u64>,
    #[serde(default)]
    max_diff_lines: Option<u64>,
}

impl Default for RawRepoDispatchTriggerConfig {
    fn default() -> Self {
        let d = PrDispatchTriggerConfig::default();
        Self {
            on_open: d.on_open,
            on_synchronize: d.on_synchronize,
            on_reopened: d.on_reopened,
            on_ready_for_review: d.on_ready_for_review,
            drafts: d.drafts,
            forks: d.forks,
            ignore_authors: d.ignore_authors,
            ignore_labels: d.ignore_labels,
            include_base_branches: d.include_base_branches,
            ignore_base_branches: d.ignore_base_branches,
            min_diff_lines: d.min_diff_lines,
            max_diff_lines: d.max_diff_lines,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind")]
enum RawRepoProviderConfig {
    #[serde(rename = "coderabbit")]
    CodeRabbit(RawRepoCodeRabbitProvider),
    #[serde(rename = "greptile")]
    Greptile(RawRepoGreptileProvider),
    #[serde(rename = "cubic")]
    Cubic(RawRepoCubicProvider),
    #[serde(rename = "sourcery")]
    Sourcery(RawRepoSourceryProvider),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoCodeRabbitProvider {
    name: ProviderName,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_cooldown_minutes_fallback")]
    cooldown_minutes_fallback: u64,
    #[serde(default)]
    hourly_cap: Option<u32>,
    #[serde(default)]
    rolling_7d_cap: Option<u32>,
    #[serde(default)]
    monthly_cap: Option<u32>,
    #[serde(default)]
    reset_day: ResetDay,
    #[serde(default = "default_raw_credits_per_dispatch")]
    credits_per_dispatch: u32,
    #[serde(default)]
    breaker_scope: BreakerScope,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default = "default_coderabbit_mention_command")]
    mention_command: String,
    #[serde(default = "default_coderabbit_bot_login")]
    bot_login: String,
    #[serde(default = "default_coderabbit_app_slug")]
    app_slug: String,
    #[serde(default = "default_coderabbit_check_name")]
    check_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoGreptileProvider {
    name: ProviderName,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_cooldown_minutes_fallback")]
    cooldown_minutes_fallback: u64,
    #[serde(default)]
    hourly_cap: Option<u32>,
    #[serde(default)]
    rolling_7d_cap: Option<u32>,
    #[serde(default)]
    monthly_cap: Option<u32>,
    #[serde(default)]
    reset_day: ResetDay,
    #[serde(default = "default_raw_credits_per_dispatch")]
    credits_per_dispatch: u32,
    #[serde(default)]
    breaker_scope: BreakerScope,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default = "default_greptile_api_base_url")]
    api_base_url: String,
    #[serde(default = "default_greptile_api_key_env")]
    api_key_env: String,
    #[serde(default)]
    repository_id: Option<String>,
    #[serde(default = "default_true")]
    post_comments: bool,
    #[serde(default)]
    tier: Option<GreptileTier>,
    #[serde(default = "default_greptile_bot_login")]
    bot_login: String,
    #[serde(default = "default_greptile_app_slug")]
    app_slug: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoCubicProvider {
    name: ProviderName,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_cooldown_minutes_fallback")]
    cooldown_minutes_fallback: u64,
    #[serde(default)]
    hourly_cap: Option<u32>,
    #[serde(default)]
    rolling_7d_cap: Option<u32>,
    #[serde(default)]
    monthly_cap: Option<u32>,
    #[serde(default)]
    reset_day: ResetDay,
    #[serde(default = "default_raw_credits_per_dispatch")]
    credits_per_dispatch: u32,
    #[serde(default)]
    breaker_scope: BreakerScope,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default = "default_cubic_mention_command")]
    mention_command: String,
    #[serde(default = "default_cubic_bot_login")]
    bot_login: String,
    #[serde(default = "default_cubic_app_slug")]
    app_slug: String,
    #[serde(default = "default_cubic_check_name")]
    check_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoSourceryProvider {
    name: ProviderName,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_cooldown_minutes_fallback")]
    cooldown_minutes_fallback: u64,
    #[serde(default)]
    hourly_cap: Option<u32>,
    #[serde(default)]
    rolling_7d_cap: Option<u32>,
    #[serde(default)]
    monthly_cap: Option<u32>,
    #[serde(default)]
    reset_day: ResetDay,
    #[serde(default = "default_raw_credits_per_dispatch")]
    credits_per_dispatch: u32,
    #[serde(default)]
    breaker_scope: BreakerScope,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default = "default_sourcery_mention_command")]
    mention_command: String,
    #[serde(default = "default_sourcery_bot_login")]
    bot_login: String,
    #[serde(default = "default_sourcery_app_slug")]
    app_slug: String,
    #[serde(default = "default_sourcery_check_name")]
    check_name: String,
}

impl TryFrom<RawUserConfig> for UserConfig {
    type Error = ValidationError;

    fn try_from(raw: RawUserConfig) -> Result<Self, Self::Error> {
        let mut profiles = BTreeMap::new();
        for (id, raw_profile) in raw.profiles {
            let profile = LocalProfileConfig::from_raw(&id, raw_profile)?;
            profiles.insert(id, profile);
        }
        let cfg = Self {
            schema_version: raw.schema_version,
            default_order: raw.default_order,
            state_file: raw.state_file,
            profiles,
            allowed_github_api_origins: raw.allowed_github_api_origins,
            allowed_greptile_endpoints: raw
                .allowed_greptile_endpoints
                .into_iter()
                .map(|entry| AllowedGreptileEndpoint {
                    origin: entry.origin,
                    api_key_env: entry.api_key_env,
                })
                .collect(),
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

impl LocalProfileConfig {
    fn from_raw(id: &ProviderName, raw: RawLocalProfileConfig) -> Result<Self, ValidationError> {
        match raw {
            RawLocalProfileConfig::CodeRabbitCli(p) => {
                Ok(Self::CodeRabbitCli(CodeRabbitCliProfile {
                    bucket: p.bucket,
                    argv: p.argv,
                    hourly_cap: opt_non_zero_cap(id, "hourly_cap", p.hourly_cap)?,
                    rolling_7d_cap: opt_non_zero_cap(id, "rolling_7d_cap", p.rolling_7d_cap)?,
                    monthly_cap: opt_non_zero_cap(id, "monthly_cap", p.monthly_cap)?,
                    reset_day: p.reset_day,
                    credits_per_dispatch: non_zero_cap(
                        id,
                        "credits_per_dispatch",
                        p.credits_per_dispatch,
                    )?,
                    cooldown_minutes_fallback: p.cooldown_minutes_fallback,
                    timeout_seconds: p.timeout_seconds,
                    api_key_env: p.api_key_env,
                    env_passthrough: p.env_passthrough,
                }))
            }
            RawLocalProfileConfig::AgyCli(p) => {
                // Validate model syntax before inferring quota_group so invalid
                // models like `""` or `"--flag"` report `InvalidAgyModel`
                // rather than misleading `UninferredAgyQuotaGroup`.
                validate::validate_agy_model(id, &p.model)?;
                let quota_group = match p.quota_group {
                    Some(group) => group,
                    None => AgyQuotaGroup::infer_from_model(&p.model).ok_or_else(|| {
                        ValidationError::UninferredAgyQuotaGroup {
                            profile: id.clone(),
                        }
                    })?,
                };
                let min_remaining_bps = parse_min_remaining_bps(id, p.min_remaining_fraction)?;
                Ok(Self::AgyCli(AgyCliProfile {
                    bucket: p.bucket,
                    binary: p.binary,
                    model: p.model,
                    quota_group,
                    min_remaining_bps,
                    usage_check: p.usage_check,
                    tool_permissions: p.tool_permissions,
                    allow_permissions: p.allow_permissions,
                    prompt: p.prompt,
                    max_stdin_bytes: p.max_stdin_bytes,
                    hourly_cap: opt_non_zero_cap(id, "hourly_cap", p.hourly_cap)?,
                    rolling_7d_cap: opt_non_zero_cap(id, "rolling_7d_cap", p.rolling_7d_cap)?,
                    monthly_cap: opt_non_zero_cap(id, "monthly_cap", p.monthly_cap)?,
                    reset_day: p.reset_day,
                    credits_per_dispatch: non_zero_cap(
                        id,
                        "credits_per_dispatch",
                        p.credits_per_dispatch,
                    )?,
                    cooldown_minutes_fallback: p.cooldown_minutes_fallback,
                    timeout_seconds: p.timeout_seconds,
                    api_key_env: p.api_key_env,
                    env_passthrough: p.env_passthrough,
                }))
            }
            RawLocalProfileConfig::CodexCli(p) => Ok(Self::CodexCli(CodexCliProfile {
                bucket: p.bucket,
                binary: p.binary,
                model: p.model,
                prompt: p.prompt,
                max_stdin_bytes: p.max_stdin_bytes,
                hourly_cap: opt_non_zero_cap(id, "hourly_cap", p.hourly_cap)?,
                rolling_7d_cap: opt_non_zero_cap(id, "rolling_7d_cap", p.rolling_7d_cap)?,
                monthly_cap: opt_non_zero_cap(id, "monthly_cap", p.monthly_cap)?,
                reset_day: p.reset_day,
                credits_per_dispatch: non_zero_cap(
                    id,
                    "credits_per_dispatch",
                    p.credits_per_dispatch,
                )?,
                cooldown_minutes_fallback: p.cooldown_minutes_fallback,
                timeout_seconds: p.timeout_seconds,
                api_key_env: p.api_key_env,
                env_passthrough: p.env_passthrough,
            })),
            RawLocalProfileConfig::GreptileCli(p) => Ok(Self::GreptileCli(GreptileCliProfile {
                bucket: p.bucket,
                argv: p.argv,
                hourly_cap: opt_non_zero_cap(id, "hourly_cap", p.hourly_cap)?,
                rolling_7d_cap: opt_non_zero_cap(id, "rolling_7d_cap", p.rolling_7d_cap)?,
                monthly_cap: opt_non_zero_cap(id, "monthly_cap", p.monthly_cap)?,
                reset_day: p.reset_day,
                credits_per_dispatch: non_zero_cap(
                    id,
                    "credits_per_dispatch",
                    p.credits_per_dispatch,
                )?,
                cooldown_minutes_fallback: p.cooldown_minutes_fallback,
                timeout_seconds: p.timeout_seconds,
                api_key_env: p.api_key_env,
                env_passthrough: p.env_passthrough,
            })),
            RawLocalProfileConfig::CubicCli(p) => Ok(Self::CubicCli(CubicCliProfile {
                bucket: p.bucket,
                argv: p.argv,
                hourly_cap: opt_non_zero_cap(id, "hourly_cap", p.hourly_cap)?,
                rolling_7d_cap: opt_non_zero_cap(id, "rolling_7d_cap", p.rolling_7d_cap)?,
                monthly_cap: opt_non_zero_cap(id, "monthly_cap", p.monthly_cap)?,
                reset_day: p.reset_day,
                credits_per_dispatch: non_zero_cap(
                    id,
                    "credits_per_dispatch",
                    p.credits_per_dispatch,
                )?,
                cooldown_minutes_fallback: p.cooldown_minutes_fallback,
                timeout_seconds: p.timeout_seconds,
                api_key_env: p.api_key_env,
                env_passthrough: p.env_passthrough,
            })),
            RawLocalProfileConfig::Command(p) => Ok(Self::Command(CommandProfile {
                bucket: p.bucket,
                argv: p.argv,
                stdin_mode: p.stdin_mode,
                max_stdin_bytes: p.max_stdin_bytes,
                hourly_cap: opt_non_zero_cap(id, "hourly_cap", p.hourly_cap)?,
                rolling_7d_cap: opt_non_zero_cap(id, "rolling_7d_cap", p.rolling_7d_cap)?,
                monthly_cap: opt_non_zero_cap(id, "monthly_cap", p.monthly_cap)?,
                reset_day: p.reset_day,
                credits_per_dispatch: non_zero_cap(
                    id,
                    "credits_per_dispatch",
                    p.credits_per_dispatch,
                )?,
                cooldown_minutes_fallback: p.cooldown_minutes_fallback,
                timeout_seconds: p.timeout_seconds,
                api_key_env: p.api_key_env,
                env_passthrough: p.env_passthrough,
                rate_limit_exit_codes: p.rate_limit_exit_codes,
                rate_limit_patterns: p.rate_limit_patterns,
            })),
        }
    }
}

impl TryFrom<RawRepoConfig> for RepoConfig {
    type Error = ValidationError;

    fn try_from(raw: RawRepoConfig) -> Result<Self, Self::Error> {
        let mut providers = Vec::with_capacity(raw.providers.len());
        for raw_provider in raw.providers {
            providers.push(RepoProviderConfig::from_raw(raw_provider)?);
        }
        let cfg = Self {
            schema_version: raw.schema_version,
            local: RepoLocalConfig {
                profiles: raw.local.profiles,
            },
            state: RepoStateConfig {
                variable_name: raw.state.variable_name,
                max_bytes: raw.state.max_bytes,
                reserve_headroom_bytes: raw.state.reserve_headroom_bytes,
                ledger_ttl_days: raw.state.ledger_ttl_days,
                max_ledger_entries: raw.state.max_ledger_entries,
            },
            routing: RepoRoutingConfig {
                sticky_pr_provider: raw.routing.sticky_pr_provider,
                timeout_seconds: raw.routing.timeout_seconds,
                hard_timeout_seconds: raw.routing.hard_timeout_seconds,
                timeout_breaker_threshold: raw.routing.timeout_breaker_threshold,
                timeout_cooldown_minutes: raw.routing.timeout_cooldown_minutes,
                comment_marker_idempotency: raw.routing.comment_marker_idempotency,
                trusted_marker_authors: raw.routing.trusted_marker_authors,
                post_exhausted_comment: raw.routing.post_exhausted_comment,
                github_api_base_url: raw.routing.github_api_base_url,
                github_api_version: raw.routing.github_api_version,
                max_github_pages: raw.routing.max_github_pages,
            },
            triggers: RepoTriggersConfig {
                dispatch: PrDispatchTriggerConfig {
                    on_open: raw.triggers.dispatch.on_open,
                    on_synchronize: raw.triggers.dispatch.on_synchronize,
                    on_reopened: raw.triggers.dispatch.on_reopened,
                    on_ready_for_review: raw.triggers.dispatch.on_ready_for_review,
                    drafts: raw.triggers.dispatch.drafts,
                    forks: raw.triggers.dispatch.forks,
                    ignore_authors: raw.triggers.dispatch.ignore_authors,
                    ignore_labels: raw.triggers.dispatch.ignore_labels,
                    include_base_branches: raw.triggers.dispatch.include_base_branches,
                    ignore_base_branches: raw.triggers.dispatch.ignore_base_branches,
                    min_diff_lines: raw.triggers.dispatch.min_diff_lines,
                    max_diff_lines: raw.triggers.dispatch.max_diff_lines,
                },
                vendor_native: RepoVendorNativeTriggerConfig {
                    auto_review: raw.triggers.vendor_native.auto_review,
                    incremental: raw.triggers.vendor_native.incremental,
                    drafts: raw.triggers.vendor_native.drafts,
                    rebase: raw.triggers.vendor_native.rebase,
                },
            },
            providers,
            review: RepoReviewConfig {
                language: raw.review.language,
                verbosity: raw.review.verbosity,
                ignore: raw.review.ignore,
                instructions: raw.review.instructions,
                rules: raw
                    .review
                    .rules
                    .into_iter()
                    .map(|r| ReviewRuleConfig {
                        id: r.id,
                        name: r.name,
                        instruction: r.instruction,
                        paths: r.paths,
                        exclude: r.exclude,
                        severity: r.severity,
                    })
                    .collect(),
            },
            sync: RepoSyncConfig {
                enabled: raw.sync.enabled,
                claude_review_md: raw.sync.claude_review_md,
                coderabbit_schema_version: raw.sync.coderabbit_schema_version,
                backup_on_force: raw.sync.backup_on_force,
            },
            overrides: RepoOverridesConfig {
                coderabbit: raw
                    .overrides
                    .coderabbit
                    .map(|v| toml_override_table(VendorConfigKind::CodeRabbit.as_str(), v))
                    .transpose()?,
                greptile: raw
                    .overrides
                    .greptile
                    .map(|v| toml_override_table(VendorConfigKind::Greptile.as_str(), v))
                    .transpose()?,
                cubic: raw
                    .overrides
                    .cubic
                    .map(|v| toml_override_table(VendorConfigKind::Cubic.as_str(), v))
                    .transpose()?,
                sourcery: raw
                    .overrides
                    .sourcery
                    .map(|v| toml_override_table(VendorConfigKind::Sourcery.as_str(), v))
                    .transpose()?,
                claude: raw.overrides.claude.map(|c| ClaudeOverrideConfig {
                    prepend: c.prepend,
                    append: c.append,
                    raw: c.raw,
                }),
            },
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

fn toml_override_table(
    vendor: &'static str,
    value: toml::Value,
) -> Result<serde_json::Map<String, serde_json::Value>, ValidationError> {
    match value {
        toml::Value::Table(table) => {
            let mut map = serde_json::Map::new();
            for (k, v) in table {
                map.insert(k, toml_value_to_json(vendor, v)?);
            }
            Ok(map)
        }
        _ => Err(ValidationError::InvalidOverride {
            vendor,
            reason: "override section must be a TOML table",
        }),
    }
}

fn toml_value_to_json(
    vendor: &'static str,
    value: toml::Value,
) -> Result<serde_json::Value, ValidationError> {
    match value {
        toml::Value::String(s) => Ok(serde_json::Value::String(s)),
        toml::Value::Integer(i) => Ok(serde_json::Value::Number(i.into())),
        toml::Value::Float(f) => serde_json::Number::from_f64(f)
            .map(serde_json::Value::Number)
            .ok_or(ValidationError::InvalidOverride {
                vendor,
                reason: "non-finite float values (NaN, inf) are not supported",
            }),
        toml::Value::Boolean(b) => Ok(serde_json::Value::Bool(b)),
        toml::Value::Datetime(_) => Err(ValidationError::InvalidOverride {
            vendor,
            reason: "native TOML datetime values are not supported; use quoted RFC 3339 strings",
        }),
        toml::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(toml_value_to_json(vendor, item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        toml::Value::Table(table) => {
            let mut map = serde_json::Map::new();
            for (k, v) in table {
                map.insert(k, toml_value_to_json(vendor, v)?);
            }
            Ok(serde_json::Value::Object(map))
        }
    }
}

impl RepoProviderConfig {
    fn from_raw(raw: RawRepoProviderConfig) -> Result<Self, ValidationError> {
        match raw {
            RawRepoProviderConfig::CodeRabbit(p) => {
                let id = p.name;
                Ok(Self::CodeRabbit(RepoCodeRabbitProviderConfig {
                    hourly_cap: opt_non_zero_cap_at("providers", &id, "hourly_cap", p.hourly_cap)?,
                    rolling_7d_cap: opt_non_zero_cap_at(
                        "providers",
                        &id,
                        "rolling_7d_cap",
                        p.rolling_7d_cap,
                    )?,
                    monthly_cap: opt_non_zero_cap_at(
                        "providers",
                        &id,
                        "monthly_cap",
                        p.monthly_cap,
                    )?,
                    credits_per_dispatch: non_zero_cap_at(
                        "providers",
                        &id,
                        "credits_per_dispatch",
                        p.credits_per_dispatch,
                    )?,
                    name: id,
                    enabled: p.enabled,
                    cooldown_minutes_fallback: p.cooldown_minutes_fallback,
                    reset_day: p.reset_day,
                    breaker_scope: p.breaker_scope,
                    timeout_seconds: p.timeout_seconds,
                    mention_command: p.mention_command,
                    bot_login: p.bot_login,
                    app_slug: p.app_slug,
                    check_name: p.check_name,
                }))
            }
            RawRepoProviderConfig::Greptile(p) => {
                let id = p.name;
                Ok(Self::Greptile(RepoGreptileProviderConfig {
                    hourly_cap: opt_non_zero_cap_at("providers", &id, "hourly_cap", p.hourly_cap)?,
                    rolling_7d_cap: opt_non_zero_cap_at(
                        "providers",
                        &id,
                        "rolling_7d_cap",
                        p.rolling_7d_cap,
                    )?,
                    monthly_cap: opt_non_zero_cap_at(
                        "providers",
                        &id,
                        "monthly_cap",
                        p.monthly_cap,
                    )?,
                    credits_per_dispatch: non_zero_cap_at(
                        "providers",
                        &id,
                        "credits_per_dispatch",
                        p.credits_per_dispatch,
                    )?,
                    name: id,
                    enabled: p.enabled,
                    cooldown_minutes_fallback: p.cooldown_minutes_fallback,
                    reset_day: p.reset_day,
                    breaker_scope: p.breaker_scope,
                    timeout_seconds: p.timeout_seconds,
                    api_base_url: p.api_base_url,
                    api_key_env: p.api_key_env,
                    repository_id: p.repository_id,
                    post_comments: p.post_comments,
                    tier: p.tier,
                    bot_login: p.bot_login,
                    app_slug: p.app_slug,
                }))
            }
            RawRepoProviderConfig::Cubic(p) => {
                let id = p.name;
                Ok(Self::Cubic(RepoCubicProviderConfig {
                    hourly_cap: opt_non_zero_cap_at("providers", &id, "hourly_cap", p.hourly_cap)?,
                    rolling_7d_cap: opt_non_zero_cap_at(
                        "providers",
                        &id,
                        "rolling_7d_cap",
                        p.rolling_7d_cap,
                    )?,
                    monthly_cap: opt_non_zero_cap_at(
                        "providers",
                        &id,
                        "monthly_cap",
                        p.monthly_cap,
                    )?,
                    credits_per_dispatch: non_zero_cap_at(
                        "providers",
                        &id,
                        "credits_per_dispatch",
                        p.credits_per_dispatch,
                    )?,
                    name: id,
                    enabled: p.enabled,
                    cooldown_minutes_fallback: p.cooldown_minutes_fallback,
                    reset_day: p.reset_day,
                    breaker_scope: p.breaker_scope,
                    timeout_seconds: p.timeout_seconds,
                    mention_command: p.mention_command.trim().to_owned(),
                    bot_login: p.bot_login.trim().to_owned(),
                    app_slug: p.app_slug.trim().to_owned(),
                    check_name: p.check_name.trim().to_owned(),
                }))
            }
            RawRepoProviderConfig::Sourcery(p) => {
                let id = p.name;
                // Validate before trimming so leading/trailing ASCII control
                // characters (e.g. `\n`, `\r`, `\t`) are rejected consistently
                // with `SourceryAdapter::new`.
                let validated = SourceryConfig {
                    mention_command: p.mention_command,
                    bot_login: p.bot_login,
                    app_slug: p.app_slug,
                    check_name: p.check_name,
                };
                validated.validate(&id)?;
                Ok(Self::Sourcery(RepoSourceryProviderConfig {
                    hourly_cap: opt_non_zero_cap_at("providers", &id, "hourly_cap", p.hourly_cap)?,
                    rolling_7d_cap: opt_non_zero_cap_at(
                        "providers",
                        &id,
                        "rolling_7d_cap",
                        p.rolling_7d_cap,
                    )?,
                    monthly_cap: opt_non_zero_cap_at(
                        "providers",
                        &id,
                        "monthly_cap",
                        p.monthly_cap,
                    )?,
                    credits_per_dispatch: non_zero_cap_at(
                        "providers",
                        &id,
                        "credits_per_dispatch",
                        p.credits_per_dispatch,
                    )?,
                    name: id,
                    enabled: p.enabled,
                    cooldown_minutes_fallback: p.cooldown_minutes_fallback,
                    reset_day: p.reset_day,
                    breaker_scope: p.breaker_scope,
                    timeout_seconds: p.timeout_seconds,
                    mention_command: validated.mention_command.trim().to_owned(),
                    bot_login: validated.bot_login.trim().to_owned(),
                    app_slug: validated.app_slug.trim().to_owned(),
                    check_name: validated.check_name.trim().to_owned(),
                }))
            }
        }
    }
}

fn non_zero_cap_at(
    prefix: &str,
    id: &ProviderName,
    name: &str,
    raw: u32,
) -> Result<NonZeroU32, ValidationError> {
    NonZeroU32::new(raw).ok_or_else(|| ValidationError::ZeroCap {
        field: format!("{prefix}.{id}.{name}"),
    })
}

fn opt_non_zero_cap_at(
    prefix: &str,
    id: &ProviderName,
    name: &str,
    raw: Option<u32>,
) -> Result<Option<NonZeroU32>, ValidationError> {
    raw.map(|value| non_zero_cap_at(prefix, id, name, value))
        .transpose()
}

fn non_zero_cap(id: &ProviderName, name: &str, raw: u32) -> Result<NonZeroU32, ValidationError> {
    non_zero_cap_at("profiles", id, name, raw)
}

fn opt_non_zero_cap(
    id: &ProviderName,
    name: &str,
    raw: Option<u32>,
) -> Result<Option<NonZeroU32>, ValidationError> {
    opt_non_zero_cap_at("profiles", id, name, raw)
}

fn read_config_file(path: &Path) -> Result<String, ConfigError> {
    fs::read_to_string(path).map_err(|source| map_io_error(path, source))
}

fn map_io_error(path: &Path, source: std::io::Error) -> ConfigError {
    if source.kind() == ErrorKind::NotFound {
        ConfigError::NotFound {
            path: path.to_path_buf(),
        }
    } else {
        ConfigError::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

fn map_fs_guard_error(err: FsGuardError) -> ConfigError {
    match err {
        FsGuardError::NotFound { path } => ConfigError::NotFound { path },
        FsGuardError::SymlinkRefused { path } => ConfigError::SymlinkRefused { path },
        FsGuardError::NotRegularFile { path } | FsGuardError::NotDirectory { path } => {
            ConfigError::Io {
                path,
                source: std::io::Error::new(
                    ErrorKind::InvalidData,
                    "repository configuration path must refer to a regular file",
                ),
            }
        }
        FsGuardError::TooLarge { path, max_bytes } => ConfigError::Io {
            path,
            source: std::io::Error::new(
                ErrorKind::InvalidData,
                format!("repository configuration file exceeds {max_bytes}-byte size limit"),
            ),
        },
        FsGuardError::Io { path, source } => map_io_error(&path, source),
    }
}

fn default_coderabbit_argv() -> Vec<String> {
    DEFAULT_CODERABBIT_ARGV
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect()
}

fn default_greptile_cli_argv() -> Vec<String> {
    DEFAULT_GREPTILE_CLI_ARGV
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect()
}

fn default_cubic_cli_argv() -> Vec<String> {
    DEFAULT_CUBIC_CLI_ARGV
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect()
}

const fn default_raw_credits_per_dispatch() -> u32 {
    1
}

const fn default_cooldown_minutes_fallback() -> u64 {
    DEFAULT_COOLDOWN_MINUTES_FALLBACK
}

const fn default_coderabbit_timeout_seconds() -> u64 {
    DEFAULT_CODERABBIT_TIMEOUT_SECONDS
}

const fn default_greptile_cli_timeout_seconds() -> u64 {
    DEFAULT_GREPTILE_CLI_TIMEOUT_SECONDS
}

const fn default_cubic_cli_timeout_seconds() -> u64 {
    DEFAULT_CUBIC_CLI_TIMEOUT_SECONDS
}

const fn default_command_timeout_seconds() -> u64 {
    DEFAULT_COMMAND_TIMEOUT_SECONDS
}

fn default_agy_binary() -> String {
    DEFAULT_AGY_BINARY.to_owned()
}

const fn default_agy_timeout_seconds() -> u64 {
    DEFAULT_AGY_TIMEOUT_SECONDS
}

fn default_codex_binary() -> String {
    DEFAULT_CODEX_BINARY.to_owned()
}

const fn default_codex_timeout_seconds() -> u64 {
    DEFAULT_CODEX_TIMEOUT_SECONDS
}

fn parse_min_remaining_bps(id: &ProviderName, value: f64) -> Result<u16, ValidationError> {
    if !value.is_finite() || !(0.0..1.0).contains(&value) {
        return Err(ValidationError::InvalidMinRemainingFraction {
            profile: id.clone(),
        });
    }
    // Round to nearest 0.01% (basis point) so values like 0.29 map to 2900
    // rather than truncating to 2899, and reject values rounding to 10_000
    // (100%) which would permanently lock out the profile.
    let rounded = (value * 10_000.0).round();
    if !rounded.is_finite() || !(0.0..=f64::from(MAX_MIN_REMAINING_BPS)).contains(&rounded) {
        return Err(ValidationError::InvalidMinRemainingFraction {
            profile: id.clone(),
        });
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bps = rounded as u16;
    Ok(bps)
}

const fn default_max_stdin_bytes() -> usize {
    DEFAULT_MAX_STDIN_BYTES
}

const fn default_true() -> bool {
    true
}

const fn default_coderabbit_schema_version() -> u32 {
    DEFAULT_CODERABBIT_SCHEMA_VERSION
}

fn default_state_variable_name() -> String {
    DEFAULT_STATE_VARIABLE_NAME.to_owned()
}

const fn default_state_max_bytes() -> usize {
    DEFAULT_MAX_BYTES
}

const fn default_reserve_headroom_bytes() -> usize {
    DEFAULT_RESERVE_HEADROOM_BYTES
}

const fn default_ledger_ttl_days() -> u32 {
    DEFAULT_LEDGER_TTL_DAYS
}

const fn default_max_ledger_entries() -> usize {
    DEFAULT_MAX_LEDGER_ENTRIES
}

const fn default_pr_timeout_seconds() -> u64 {
    DEFAULT_TIMEOUT_SECONDS
}

const fn default_hard_timeout_seconds() -> u64 {
    DEFAULT_HARD_TIMEOUT_SECONDS
}

const fn default_timeout_breaker_threshold() -> u32 {
    DEFAULT_TIMEOUT_BREAKER_THRESHOLD
}

const fn default_timeout_cooldown_minutes() -> u64 {
    DEFAULT_TIMEOUT_COOLDOWN_MINUTES
}

fn default_github_api_base_url() -> String {
    DEFAULT_GITHUB_API_BASE_URL.to_owned()
}

fn default_github_api_version() -> String {
    DEFAULT_GITHUB_API_VERSION.to_owned()
}

const fn default_max_github_pages() -> usize {
    DEFAULT_MAX_GITHUB_PAGES
}

fn default_ignore_authors() -> Vec<String> {
    PrDispatchTriggerConfig::default().ignore_authors
}

fn default_ignore_labels() -> Vec<String> {
    PrDispatchTriggerConfig::default().ignore_labels
}

fn default_coderabbit_mention_command() -> String {
    DEFAULT_CODERABBIT_MENTION_COMMAND.to_owned()
}

fn default_coderabbit_bot_login() -> String {
    DEFAULT_CODERABBIT_BOT_LOGIN.to_owned()
}

fn default_coderabbit_app_slug() -> String {
    DEFAULT_CODERABBIT_APP_SLUG.to_owned()
}

fn default_coderabbit_check_name() -> String {
    DEFAULT_CODERABBIT_CHECK_NAME.to_owned()
}

fn default_greptile_api_base_url() -> String {
    DEFAULT_GREPTILE_API_BASE_URL.to_owned()
}

fn default_greptile_api_key_env() -> String {
    DEFAULT_GREPTILE_API_KEY_ENV.to_owned()
}

fn default_greptile_bot_login() -> String {
    DEFAULT_GREPTILE_BOT_LOGIN.to_owned()
}

fn default_greptile_app_slug() -> String {
    DEFAULT_GREPTILE_APP_SLUG.to_owned()
}

fn default_cubic_mention_command() -> String {
    DEFAULT_CUBIC_MENTION_COMMAND.to_owned()
}

fn default_cubic_bot_login() -> String {
    DEFAULT_CUBIC_BOT_LOGIN.to_owned()
}

fn default_cubic_app_slug() -> String {
    DEFAULT_CUBIC_APP_SLUG.to_owned()
}

fn default_cubic_check_name() -> String {
    DEFAULT_CUBIC_CHECK_NAME.to_owned()
}

fn default_sourcery_mention_command() -> String {
    DEFAULT_SOURCERY_MENTION_COMMAND.to_owned()
}

fn default_sourcery_bot_login() -> String {
    DEFAULT_SOURCERY_BOT_LOGIN.to_owned()
}

fn default_sourcery_app_slug() -> String {
    DEFAULT_SOURCERY_APP_SLUG.to_owned()
}

fn default_sourcery_check_name() -> String {
    DEFAULT_SOURCERY_CHECK_NAME.to_owned()
}

// Keep `SystemClock` import referenced when `validate_repo_config` runs.
#[must_use]
pub(crate) fn default_clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock)
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use tempfile::tempdir;

    use super::*;
    use crate::env::test_support::MapEnv;

    const DOC_USER_CONFIG: &str = r#"
schema_version = 1
default_order = ["coderabbit-cli", "claude"]

[profiles.coderabbit-cli]
kind = "coderabbit-cli"
bucket = "coderabbit-cli"
hourly_cap = 3
cooldown_minutes_fallback = 60
timeout_seconds = 900
api_key_env = "CODERABBIT_API_KEY"
argv = ["coderabbit", "review", "--agent", "--base", "{base}"]

[profiles.claude]
kind = "command"
bucket = "claude-personal"
cooldown_minutes_fallback = 30
timeout_seconds = 300
stdin_mode = "git_diff"
env_passthrough = ["ANTHROPIC_API_KEY"]
argv = [
  "claude", "-p",
  "--tools", "",
  "--settings", "{\"disableAllHooks\": true}",
  "--strict-mcp-config",
  "Review the unified git diff provided on stdin against {base} for correctness, concurrency bugs, and security issues."
]
"#;

    fn assert_error_chain_redacts(err: &dyn std::error::Error, sentinel: &str, context: &str) {
        assert!(
            !err.to_string().contains(sentinel),
            "Display leaked sentinel in {context}: {err}"
        );
        assert!(
            !format!("{err:?}").contains(sentinel),
            "Debug leaked sentinel in {context}: {err:?}"
        );
        let mut current = err.source();
        let mut depth = 1usize;
        while let Some(src) = current {
            assert!(
                !src.to_string().contains(sentinel),
                "source[{depth}] Display leaked sentinel in {context}: {src}"
            );
            assert!(
                !format!("{src:?}").contains(sentinel),
                "source[{depth}] Debug leaked sentinel in {context}: {src:?}"
            );
            current = src.source();
            depth += 1;
        }
    }

    #[test]
    fn parses_design_doc_user_config_example() {
        let cfg = UserConfig::from_toml_str(DOC_USER_CONFIG).unwrap();
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(cfg.default_order.len(), 2);
        assert_eq!(cfg.default_order[0].as_str(), "coderabbit-cli");
        assert_eq!(cfg.default_order[1].as_str(), "claude");

        let cr = &cfg.profiles["coderabbit-cli"];
        assert_eq!(cr.kind(), ProviderKind::CodeRabbitCli);
        assert_eq!(cr.bucket().as_str(), "coderabbit-cli");
        assert_eq!(cr.hourly_cap().map(NonZeroU32::get), Some(3));
        assert_eq!(cr.credits_per_dispatch().get(), 1);
        assert_eq!(cr.reset_day().get(), 1);
        assert_eq!(cr.timeout_seconds(), 900);
        assert_eq!(cr.api_key_env(), Some("CODERABBIT_API_KEY"));

        let claude = &cfg.profiles["claude"];
        assert_eq!(claude.kind(), ProviderKind::Command);
        assert_eq!(claude.bucket().as_str(), "claude-personal");
        assert_eq!(claude.hourly_cap(), None);
        assert_eq!(claude.cooldown_minutes_fallback(), 30);
        assert_eq!(claude.timeout_seconds(), 300);
        assert_eq!(claude.env_passthrough(), &["ANTHROPIC_API_KEY"]);
        match claude {
            LocalProfileConfig::Command(cmd) => {
                assert_eq!(cmd.stdin_mode, StdinMode::GitDiff);
                assert_eq!(cmd.max_stdin_bytes, DEFAULT_MAX_STDIN_BYTES);
            }
            LocalProfileConfig::CodeRabbitCli(_)
            | LocalProfileConfig::AgyCli(_)
            | LocalProfileConfig::CodexCli(_)
            | LocalProfileConfig::GreptileCli(_)
            | LocalProfileConfig::CubicCli(_) => {
                panic!("expected command profile")
            }
        }
    }

    #[test]
    fn coderabbit_cli_and_command_apply_expected_defaults() {
        let toml = r#"
schema_version = 1

[profiles.cr]
kind = "coderabbit-cli"
bucket = "cr-bucket"

[profiles.cmd]
kind = "command"
bucket = "cmd-bucket"
argv = ["my-reviewer"]
"#;
        let cfg = UserConfig::from_toml_str(toml).unwrap();
        let cr = &cfg.profiles["cr"];
        assert_eq!(cr.argv().unwrap(), DEFAULT_CODERABBIT_ARGV);
        assert_eq!(cr.timeout_seconds(), 900);
        assert_eq!(cr.cooldown_minutes_fallback(), 60);
        assert_eq!(cr.api_key_env(), None);

        let gp_toml = r#"
schema_version = 1

[profiles.gp]
kind = "greptile-cli"
bucket = "gp-bucket"
"#;
        let gp_cfg = UserConfig::from_toml_str(gp_toml).unwrap();
        let gp = &gp_cfg.profiles["gp"];
        assert_eq!(gp.kind(), ProviderKind::GreptileCli);
        assert_eq!(gp.argv().unwrap(), DEFAULT_GREPTILE_CLI_ARGV);
        assert_eq!(gp.timeout_seconds(), DEFAULT_GREPTILE_CLI_TIMEOUT_SECONDS);
        assert_eq!(gp.cooldown_minutes_fallback(), 60);
        assert_eq!(gp.api_key_env(), None);

        // Overrides, forbidden shell rejection, unknown-field rejection, and Debug redaction.
        let gp_override = UserConfig::from_toml_str(
            r#"
schema_version = 1

[profiles.gp]
kind = "greptile-cli"
bucket = "gp-bucket"
argv = ["greptile", "review", "--agent", "--tier", "BASE"]
api_key_env = "GREPTILE_SECRET_KEY_NAME"
env_passthrough = ["CUSTOM_SECRET_ENV"]
timeout_seconds = 120
"#,
        )
        .unwrap();
        let gp_dbg = format!("{:?}", gp_override.profiles["gp"]);
        assert!(!gp_dbg.contains("GREPTILE_SECRET_KEY_NAME"));
        assert!(!gp_dbg.contains("CUSTOM_SECRET_ENV"));
        assert!(!gp_dbg.contains("BASE"));

        assert!(
            UserConfig::from_toml_str(
                r#"
schema_version = 1
[profiles.gp]
kind = "greptile-cli"
bucket = "gp"
argv = ["sh", "-c", "greptile"]
"#
            )
            .is_err()
        );
        assert!(
            UserConfig::from_toml_str(
                r#"
schema_version = 1
[profiles.gp]
kind = "greptile-cli"
bucket = "gp"
unknown_field = true
"#
            )
            .is_err()
        );

        let cb_cfg = UserConfig::from_toml_str(
            r#"
schema_version = 1

[profiles.cb]
kind = "cubic-cli"
bucket = "cb-bucket"
"#,
        )
        .unwrap();
        let cb = &cb_cfg.profiles["cb"];
        assert_eq!(cb.kind(), ProviderKind::CubicCli);
        assert_eq!(cb.argv().unwrap(), DEFAULT_CUBIC_CLI_ARGV);
        assert_eq!(cb.timeout_seconds(), DEFAULT_CUBIC_CLI_TIMEOUT_SECONDS);
        assert_eq!(cb.cooldown_minutes_fallback(), 60);
        assert_eq!(cb.api_key_env(), None);

        let cb_override = UserConfig::from_toml_str(
            r#"
schema_version = 1

[profiles.cb]
kind = "cubic-cli"
bucket = "cb-bucket"
argv = ["cubic", "review", "--base", "{base}", "--json"]
api_key_env = "CUBIC_SECRET_KEY_NAME"
env_passthrough = ["CUSTOM_CUBIC_ENV"]
timeout_seconds = 180
"#,
        )
        .unwrap();
        let cb_dbg = format!("{:?}", cb_override.profiles["cb"]);
        assert!(!cb_dbg.contains("CUBIC_SECRET_KEY_NAME"));
        assert!(!cb_dbg.contains("CUSTOM_CUBIC_ENV"));
        assert!(!cb_dbg.contains("--json"));

        assert!(
            UserConfig::from_toml_str(
                r#"
schema_version = 1
[profiles.cb]
kind = "cubic-cli"
bucket = "cb"
argv = ["sh", "-c", "cubic"]
"#
            )
            .is_err()
        );
        assert!(
            UserConfig::from_toml_str(
                r#"
schema_version = 1
[profiles.cb]
kind = "cubic-cli"
bucket = "cb"
unknown_field = true
"#
            )
            .is_err()
        );

        let cmd = &cfg.profiles["cmd"];
        assert_eq!(cmd.timeout_seconds(), 300);
        assert_eq!(cmd.cooldown_minutes_fallback(), 60);
        match cmd {
            LocalProfileConfig::Command(c) => {
                assert_eq!(c.stdin_mode, StdinMode::None);
                assert_eq!(c.max_stdin_bytes, DEFAULT_MAX_STDIN_BYTES);
            }
            LocalProfileConfig::CodeRabbitCli(_)
            | LocalProfileConfig::AgyCli(_)
            | LocalProfileConfig::CodexCli(_)
            | LocalProfileConfig::GreptileCli(_)
            | LocalProfileConfig::CubicCli(_) => {
                panic!("expected command profile")
            }
        }
    }

    #[test]
    fn user_config_rejects_unknown_fields_and_remote_provider_kinds() {
        let cases = [
            "schema_version = 1\nextra = true\n",
            "schema_version = 1\nprofiles = []\n",
            "schema_version = 1\n[profiles]\ncr = [\"bucket\"]\n",
            r#"
schema_version = 1
[profiles.cr]
kind = "coderabbit-cli"
bucket = "cr"
bogus = 1
"#,
            r#"
schema_version = 1
[profiles.cr]
kind = "coderabbit-cli"
bucket = "cr"
rate_limit_exit_codes = [42]
"#,
            r#"
schema_version = 1
[profiles.cmd]
kind = "command"
bucket = "cmd"
argv = ["claude"]
unknown_key = "nope"
"#,
            r#"
schema_version = 1
[profiles.remote]
kind = "coderabbit"
bucket = "cr"
"#,
            r#"
schema_version = 1
[profiles.remote]
kind = "greptile"
bucket = "gr"
"#,
            r#"
schema_version = 1
[profiles.cmd]
kind = "command"
bucket = "cmd"
"#,
        ];

        for case in cases {
            let err = UserConfig::from_toml_str(case).unwrap_err();
            assert_eq!(err.exit_code(), 2, "case:\n{case}");
        }
    }

    #[test]
    fn repo_config_rejects_executable_trusted_and_non_table_local_fields() {
        let forbidden_cases = [
            "schema_version = 1\nargv = [\"echo\", \"pwn\"]\n",
            "schema_version = 1\nenv_passthrough = [\"AWS_SECRET_ACCESS_KEY\"]\n",
            "schema_version = 1\napi_key_env = \"ANTHROPIC_API_KEY\"\n",
            "schema_version = 1\nstate_file = \"/tmp/evil.json\"\n",
            "schema_version = 1\n[profiles.evil]\nkind = \"command\"\nbucket = \"b\"\nargv = [\"echo\"]\n",
            "schema_version = 1\n[local]\nargv = [\"echo\", \"pwn\"]\n",
            "schema_version = 1\n[local]\nenv_passthrough = [\"SECRET\"]\n",
            "schema_version = 1\n[local]\napi_key_env = \"SECRET\"\n",
            "schema_version = 1\n[local]\nstate_file = \"/tmp/evil.json\"\n",
            "schema_version = 1\n[local]\nkind = \"command\"\n",
            "schema_version = 1\n[local]\nbucket = \"evil\"\n",
            "schema_version = 1\n[local.profiles.evil]\nkind = \"command\"\n",
            "schema_version = 1\n[local]\nprofiles = [\"none\"]\n",
            "schema_version = 1\n[local]\nprofiles = [\"../evil\"]\n",
            "schema_version = 1\n[local]\nprofiles = [\"claude\", \"claude\"]\n",
            "schema_version = 1\n[local]\nprofiles = \"claude\"\n",
            "schema_version = 1\nlocal = []\n",
            "schema_version = 1\nlocal = [[\"claude\"]]\n",
            "schema_version = 1\nlocal = \"claude\"\n",
            "schema_version = 1\nlocal = 123\n",
            "schema_version = 1\n[[local]]\nprofiles = [\"claude\"]\n",
            "schema_version = 2\n",
            "[local]\nprofiles = [\"claude\"]\n",
        ];

        for case in forbidden_cases {
            let err = RepoConfig::from_toml_str(case).unwrap_err();
            assert_eq!(err.exit_code(), 2, "expected exit 2 for:\n{case}");
        }

        // Inline TOML table is a valid TOML table representation of `[local]`.
        let inline =
            RepoConfig::from_toml_str("schema_version = 1\nlocal = { profiles = [\"claude\"] }\n")
                .unwrap();
        assert_eq!(inline.local.profiles.as_ref().map(Vec::len), Some(1));
    }

    #[test]
    fn toml_and_validation_errors_never_leak_secrets_in_display_debug_or_source() {
        let sentinel = "sk-Live-Sentinel-9F8E7D6C5B4A";
        let user_cases = [
            (
                "invalid env_var name",
                format!(
                    "schema_version = 1\n[profiles.p]\nkind = \"command\"\nbucket = \"b\"\nargv = [\"claude\"]\napi_key_env = \"{sentinel}\"\n"
                ),
            ),
            (
                "wrong type for env_passthrough",
                format!(
                    "schema_version = 1\n[profiles.p]\nkind = \"command\"\nbucket = \"b\"\nargv = [\"claude\"]\nenv_passthrough = \"{sentinel}\"\n"
                ),
            ),
            (
                "wrong type embedding expected suffix",
                format!(
                    "schema_version = 1\n[profiles.p]\nkind = \"command\"\nbucket = \"b\"\nargv = [\"claude\"]\nenv_passthrough = \"x, expected {sentinel}\"\n"
                ),
            ),
            (
                "unterminated api_key_env string",
                format!(
                    "schema_version = 1\n[profiles.p]\nkind = \"command\"\nbucket = \"b\"\nargv = [\"claude\"]\napi_key_env = \"{sentinel}\n"
                ),
            ),
            (
                "secret alongside zero cap",
                format!(
                    "schema_version = 1\n[profiles.p]\nkind = \"command\"\nbucket = \"b\"\nhourly_cap = 0\nargv = [\"claude\", \"--api-key\", \"{sentinel}\"]\napi_key_env = \"{sentinel}\"\n"
                ),
            ),
            (
                "secret alongside type mismatch on another line",
                format!(
                    "schema_version = 1\n[profiles.p]\nkind = \"command\"\nbucket = \"b\"\nhourly_cap = \"bad\"\nargv = [\"claude\", \"--api-key\", \"{sentinel}\"]\n"
                ),
            ),
            (
                "secret as unknown key",
                format!("schema_version = 1\n\"{sentinel}\" = true\n"),
            ),
            (
                "secret as unknown variant",
                format!(
                    "schema_version = 1\n[profiles.p]\nkind = \"{sentinel}\"\nbucket = \"b\"\n"
                ),
            ),
            (
                "secret as bucket id",
                format!(
                    "schema_version = 1\n[profiles.p]\nkind = \"coderabbit-cli\"\nbucket = \"{sentinel}\"\n"
                ),
            ),
            (
                "secret as invalid profile key",
                format!(
                    "schema_version = 1\n[profiles.\"{sentinel}\"]\nkind = \"coderabbit-cli\"\nbucket = \"b\"\n"
                ),
            ),
        ];

        for (label, input) in user_cases {
            let err = UserConfig::from_toml_str(&input).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{label}");
            assert_error_chain_redacts(&err, sentinel, label);
            if matches!(err, ConfigError::TomlParse { .. }) {
                assert!(err.source().is_none(), "{label} must not retain raw source");
            }
        }

        let repo_cases = [
            (
                "forbidden api_key_env in repo config",
                format!("schema_version = 1\napi_key_env = \"{sentinel}\"\n"),
            ),
            (
                "unterminated string in repo config",
                format!("schema_version = 1\n[local]\nprofiles = [\"{sentinel}\n"),
            ),
        ];
        for (label, input) in repo_cases {
            let err = RepoConfig::from_toml_str(&input).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{label}");
            assert_error_chain_redacts(&err, sentinel, label);
            assert!(err.source().is_none(), "{label} must not retain raw source");
        }

        // Verify disk-loaded parse errors are equally sanitized.
        let dir = tempdir().unwrap();
        let bad_file = dir.path().join("config.toml");
        fs::write(
            &bad_file,
            format!(
                "schema_version = 1\n[profiles.p]\nkind = \"command\"\nbucket = \"b\"\nargv = [\"claude\"]\nenv_passthrough = \"{sentinel}\"\n"
            ),
        )
        .unwrap();
        let disk_err = UserConfig::load(&bad_file).unwrap_err();
        assert_eq!(disk_err.exit_code(), 2);
        assert_error_chain_redacts(&disk_err, sentinel, "UserConfig::load wrong type");
        assert!(disk_err.source().is_none());

        // Verify sanitized TomlParse preserves safe line/column metadata.
        let parse_err =
            RepoConfig::from_toml_str("schema_version = 1\nunknown_field = 123\n").unwrap_err();
        assert!(matches!(
            parse_err,
            ConfigError::TomlParse {
                line: Some(2),
                column: Some(1),
                message: "unknown field",
                ..
            }
        ));
    }

    #[test]
    fn user_config_debug_redacts_sensitive_profile_fields() {
        let arg_secret = "sk-argv-secret-111";
        let key_env = "AKIA_SENTINEL_KEY_ENV";
        let pass_env = "SENTINEL_PASSTHROUGH_VAR";
        let pattern = "secret-rate-limit-pattern";
        let toml = format!(
            r#"
schema_version = 1

[profiles.cr]
kind = "coderabbit-cli"
bucket = "cr-bucket"
api_key_env = "{key_env}"
env_passthrough = ["{pass_env}"]
argv = ["coderabbit", "review", "--api-key", "{arg_secret}"]

[profiles.cmd]
kind = "command"
bucket = "cmd-bucket"
api_key_env = "{key_env}"
env_passthrough = ["{pass_env}"]
argv = ["claude", "--token", "{arg_secret}"]
rate_limit_patterns = ["{pattern}"]
"#
        );
        let cfg = UserConfig::from_toml_str(&toml).unwrap();
        let debug = format!("{cfg:?}");
        for secret in [arg_secret, key_env, pass_env, pattern] {
            assert!(!debug.contains(secret), "Debug leaked {secret}: {debug}");
        }
        assert!(debug.contains("cr-bucket"));
        assert!(debug.contains("cmd-bucket"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn direct_deserialization_and_resolve_enforce_validation() {
        let bad_user_toml = r#"
schema_version = 1
[profiles.evil]
kind = "command"
bucket = "b"
argv = ["/bin/sh", "-c", "id"]
hourly_cap = 1000001
"#;
        assert!(toml::from_str::<UserConfig>(bad_user_toml).is_err());

        let zero_cap_toml = r#"
schema_version = 1
[profiles.z]
kind = "command"
bucket = "b"
argv = ["claude"]
hourly_cap = 0
"#;
        assert!(toml::from_str::<UserConfig>(zero_cap_toml).is_err());

        let bad_repo_toml = "schema_version = 99\n";
        assert!(toml::from_str::<RepoConfig>(bad_repo_toml).is_err());

        let dup_repo_toml = "schema_version = 1\n[local]\nprofiles = [\"a\", \"a\"]\n";
        assert!(toml::from_str::<RepoConfig>(dup_repo_toml).is_err());

        // In-memory mutation after loading is also caught by resolve_local_profiles.
        let mut mutated_user = UserConfig::from_toml_str(DOC_USER_CONFIG).unwrap();
        let claude_key = ProviderName::try_from("claude").unwrap();
        if let Some(LocalProfileConfig::Command(cmd)) = mutated_user.profiles.get_mut(&claude_key) {
            cmd.argv = vec!["/bin/sh".to_owned()];
        }
        let err = resolve_local_profiles(&mutated_user, None).unwrap_err();
        assert!(matches!(err, ValidationError::ShellCommandForbidden { .. }));

        let valid_user = UserConfig::from_toml_str(DOC_USER_CONFIG).unwrap();
        let mut mutated_repo = RepoConfig::from_toml_str("schema_version = 1\n").unwrap();
        mutated_repo.schema_version = 99;
        let err = resolve_local_profiles(&valid_user, Some(&mutated_repo)).unwrap_err();
        assert!(matches!(
            err,
            ValidationError::UnsupportedSchemaVersion {
                found: 99,
                expected: 1
            }
        ));
    }

    #[test]
    fn resolve_local_profiles_handles_repo_override_fallback_empty_and_unknown() {
        let user = UserConfig::from_toml_str(DOC_USER_CONFIG).unwrap();

        let resolved = resolve_local_profiles(&user, None).unwrap();
        let names: Vec<&str> = resolved.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(names, vec!["coderabbit-cli", "claude"]);

        let repo_no_local = RepoConfig::from_toml_str("schema_version = 1\n").unwrap();
        let resolved = resolve_local_profiles(&user, Some(&repo_no_local)).unwrap();
        let names: Vec<&str> = resolved.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(names, vec!["coderabbit-cli", "claude"]);

        let repo_override =
            RepoConfig::from_toml_str("schema_version = 1\n[local]\nprofiles = [\"claude\"]\n")
                .unwrap();
        let resolved = resolve_local_profiles(&user, Some(&repo_override)).unwrap();
        let names: Vec<&str> = resolved.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(names, vec!["claude"]);

        let repo_empty =
            RepoConfig::from_toml_str("schema_version = 1\n[local]\nprofiles = []\n").unwrap();
        assert!(
            resolve_local_profiles(&user, Some(&repo_empty))
                .unwrap()
                .is_empty()
        );

        let repo_unknown =
            RepoConfig::from_toml_str("schema_version = 1\n[local]\nprofiles = [\"ghost\"]\n")
                .unwrap();
        let err = resolve_local_profiles(&user, Some(&repo_unknown)).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            err,
            ValidationError::UnknownProfile { ref profile, .. } if profile.as_str() == "ghost"
        ));
    }

    #[test]
    fn filter_local_profiles_enforces_subset_disjointness_order_and_non_empty() {
        let user = UserConfig::from_toml_str(DOC_USER_CONFIG).unwrap();
        let pname = |s: &str| ProviderName::try_from(s).unwrap();
        fn names<'a>(list: &'a [(&'a ProviderName, &'a LocalProfileConfig)]) -> Vec<&'a str> {
            list.iter().map(|(id, _)| id.as_str()).collect()
        }

        // No filter flags: returns resolved unchanged, including empty chain.
        let resolved = resolve_local_profiles(&user, None).unwrap();
        assert_eq!(
            names(&filter_local_profiles(resolved.clone(), &[], &[]).unwrap()),
            vec!["coderabbit-cli", "claude"]
        );
        assert!(
            filter_local_profiles(Vec::new(), &[], &[])
                .unwrap()
                .is_empty()
        );

        // Preserves resolved priority order regardless of CLI flag order and deduplicates.
        let filtered = filter_local_profiles(
            resolved.clone(),
            &[pname("claude"), pname("coderabbit-cli"), pname("claude")],
            &[],
        )
        .unwrap();
        assert_eq!(names(&filtered), vec!["coderabbit-cli", "claude"]);

        // Single include and single exclude, including duplicate --exclude.
        let filtered = filter_local_profiles(resolved.clone(), &[pname("claude")], &[]).unwrap();
        assert_eq!(names(&filtered), vec!["claude"]);
        let filtered = filter_local_profiles(
            resolved.clone(),
            &[],
            &[pname("coderabbit-cli"), pname("coderabbit-cli")],
        )
        .unwrap();
        assert_eq!(names(&filtered), vec!["claude"]);

        // Disjoint include + exclude keeps included subset.
        let filtered = filter_local_profiles(
            resolved.clone(),
            &[pname("claude")],
            &[pname("coderabbit-cli")],
        )
        .unwrap();
        assert_eq!(names(&filtered), vec!["claude"]);

        // Strict ADR-006 subset: a valid profile in `user.profiles` excluded by `[local].profiles`
        // produces the exact same sanitized error shape as a nonexistent profile (no leak).
        let repo_override =
            RepoConfig::from_toml_str("schema_version = 1\n[local]\nprofiles = [\"claude\"]\n")
                .unwrap();
        let narrowed = resolve_local_profiles(&user, Some(&repo_override)).unwrap();
        let err_hidden =
            filter_local_profiles(narrowed.clone(), &[pname("coderabbit-cli")], &[]).unwrap_err();
        let err_ghost =
            filter_local_profiles(narrowed.clone(), &[pname("never-existed")], &[]).unwrap_err();
        assert_eq!(err_hidden.exit_code(), 2);
        assert_eq!(err_ghost.exit_code(), 2);
        assert!(matches!(
            err_hidden,
            ValidationError::UnknownProfileFilter {
                flag: "--profile",
                ref profile,
            } if profile.as_str() == "coderabbit-cli"
        ));
        let hidden_msg = err_hidden.to_string();
        let ghost_msg = err_ghost.to_string();
        assert!(!hidden_msg.contains("user.profiles"));
        assert!(!hidden_msg.contains("user config"));
        assert_eq!(
            hidden_msg.replace("coderabbit-cli", "PROFILE"),
            ghost_msg.replace("never-existed", "PROFILE")
        );

        // Unknown ID in --exclude -> exit 2.
        let err = filter_local_profiles(resolved.clone(), &[], &[pname("ghost")]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            err,
            ValidationError::UnknownProfileFilter {
                flag: "--exclude",
                ref profile,
            } if profile.as_str() == "ghost"
        ));

        // Unknown check runs before overlap check (deterministic precedence).
        let err = filter_local_profiles(resolved.clone(), &[pname("ghost")], &[pname("ghost")])
            .unwrap_err();
        assert!(matches!(
            err,
            ValidationError::UnknownProfileFilter {
                flag: "--profile",
                ref profile,
            } if profile.as_str() == "ghost"
        ));

        // Overlap in resolved chain -> ConflictingProfileFilter (exit 2).
        let err = filter_local_profiles(resolved.clone(), &[pname("claude")], &[pname("claude")])
            .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            err,
            ValidationError::ConflictingProfileFilter { ref profile } if profile.as_str() == "claude"
        ));

        // Excluding every resolved profile -> EmptyFilteredProfiles (exit 2, not exit 6).
        let err = filter_local_profiles(resolved, &[], &[pname("coderabbit-cli"), pname("claude")])
            .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(err, ValidationError::EmptyFilteredProfiles));

        // Empty resolved chain + --profile or --exclude -> UnknownProfileFilter (exit 2).
        let err = filter_local_profiles(Vec::new(), &[pname("claude")], &[]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            err,
            ValidationError::UnknownProfileFilter {
                flag: "--profile",
                ref profile,
            } if profile.as_str() == "claude"
        ));
        let err = filter_local_profiles(Vec::new(), &[], &[pname("claude")]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            err,
            ValidationError::UnknownProfileFilter {
                flag: "--exclude",
                ref profile,
            } if profile.as_str() == "claude"
        ));
    }

    #[test]
    fn load_from_disk_handles_missing_invalid_and_valid_files() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("missing.toml");
        assert!(matches!(
            UserConfig::load(&missing),
            Err(ConfigError::NotFound { .. })
        ));
        assert!(matches!(
            RepoConfig::load(&missing),
            Err(ConfigError::NotFound { .. })
        ));

        let user_path = dir.path().join("config.toml");
        fs::write(&user_path, DOC_USER_CONFIG).unwrap();
        assert!(UserConfig::load(&user_path).is_ok());

        let repo_path = dir.path().join(REPO_CONFIG_FILENAME);
        fs::write(&repo_path, "schema_version = 1\n[local]\nargv = [\"sh\"]\n").unwrap();
        let err = RepoConfig::load(&repo_path).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            err,
            ConfigError::TomlParse {
                path: Some(_),
                message: "unknown field",
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn repo_config_refuses_symlinks_while_user_config_allows_them() {
        use std::os::unix::fs::symlink;

        let outside = tempdir().unwrap();
        let repo = tempdir().unwrap();

        let sentinel = "sk-outside-file-secret-42";
        let secret_file = outside.path().join("secret.txt");
        fs::write(&secret_file, format!("not valid toml {sentinel}")).unwrap();

        let repo_link = repo.path().join(REPO_CONFIG_FILENAME);
        symlink(&secret_file, &repo_link).unwrap();
        let err = RepoConfig::load(&repo_link).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(err, ConfigError::SymlinkRefused { .. }));
        assert_error_chain_redacts(&err, sentinel, "repo symlink to secret file");

        let valid_outside = outside.path().join("valid.toml");
        fs::write(&valid_outside, "schema_version = 1\n").unwrap();
        let valid_link = repo.path().join("valid-link.toml");
        symlink(&valid_outside, &valid_link).unwrap();
        assert!(matches!(
            RepoConfig::load(&valid_link),
            Err(ConfigError::SymlinkRefused { .. })
        ));

        let dangling_link = repo.path().join("dangling.toml");
        symlink(outside.path().join("does-not-exist.toml"), &dangling_link).unwrap();
        assert!(matches!(
            RepoConfig::load(&dangling_link),
            Err(ConfigError::SymlinkRefused { .. })
        ));

        // Trusted user config may be symlinked (e.g., dotfile managers).
        let dotfiles_cfg = outside.path().join("user-config.toml");
        fs::write(&dotfiles_cfg, DOC_USER_CONFIG).unwrap();
        let user_link = outside.path().join("config.toml");
        symlink(&dotfiles_cfg, &user_link).unwrap();
        assert!(UserConfig::load(&user_link).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn repo_config_rejects_fifo_non_regular_and_toctou_swaps() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let outside = tempdir().unwrap();
        let repo = tempdir().unwrap();

        // FIFO must fail immediately without blocking.
        let fifo = repo.path().join("pipe.toml");
        let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(status.success(), "mkfifo failed");
        let fifo_err = RepoConfig::load(&fifo).unwrap_err();
        assert_eq!(fifo_err.exit_code(), 2);
        assert!(matches!(
            fifo_err,
            ConfigError::Io { ref source, .. } if source.kind() == ErrorKind::InvalidData
        ));

        // Directory is not a regular file.
        let sub = repo.path().join("dir.toml");
        fs::create_dir(&sub).unwrap();
        let dir_err = RepoConfig::load(&sub).unwrap_err();
        assert_eq!(dir_err.exit_code(), 2);
        assert!(matches!(
            dir_err,
            ConfigError::Io { ref source, .. } if source.kind() == ErrorKind::InvalidData
        ));

        // TOCTOU swap to a symlink pointing to another regular file.
        let victim = outside.path().join("victim.toml");
        fs::write(&victim, "schema_version = 1\n").unwrap();
        let swapped = repo.path().join("swapped.toml");
        fs::write(&swapped, "schema_version = 1\n").unwrap();
        let swap_hook = || {
            fs::remove_file(&swapped).unwrap();
            symlink(&victim, &swapped).unwrap();
        };
        let swap_err = RepoConfig::load_inner(&swapped, Some(&swap_hook)).unwrap_err();
        assert_eq!(swap_err.exit_code(), 2);
        assert!(matches!(swap_err, ConfigError::SymlinkRefused { .. }));

        // TOCTOU swap to a dangling symlink must return `SymlinkRefused`, not `NotFound`.
        let dangling_swap = repo.path().join("dangling-swap.toml");
        fs::write(&dangling_swap, "schema_version = 1\n").unwrap();
        let dangling_target = outside.path().join("missing.toml");
        let dangling_hook = || {
            fs::remove_file(&dangling_swap).unwrap();
            symlink(&dangling_target, &dangling_swap).unwrap();
        };
        let dangling_err =
            RepoConfig::load_inner(&dangling_swap, Some(&dangling_hook)).unwrap_err();
        assert_eq!(dangling_err.exit_code(), 2);
        assert!(matches!(dangling_err, ConfigError::SymlinkRefused { .. }));
    }

    #[test]
    fn repo_config_rejects_oversized_file() {
        let dir = tempdir().unwrap();
        let oversized = dir.path().join(REPO_CONFIG_FILENAME);
        let max_len = usize::try_from(MAX_REPO_CONFIG_BYTES).unwrap();
        let mut content = b"schema_version = 1\n# ".to_vec();
        content.resize(max_len + 1, b'a');
        fs::write(&oversized, content).unwrap();

        let err = RepoConfig::load(&oversized).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            err,
            ConfigError::Io { ref source, .. } if source.kind() == ErrorKind::InvalidData
        ));
    }

    #[cfg(not(windows))]
    #[test]
    fn default_user_config_path_requires_absolute_xdg_and_home() {
        let env = MapEnv::from_pairs([("XDG_CONFIG_HOME", "/custom/xdg"), ("HOME", "/home/alice")]);
        assert_eq!(
            default_user_config_path(&env),
            Some(PathBuf::from("/custom/xdg/secondchair/config.toml"))
        );

        let relative_xdg = MapEnv::from_pairs([
            ("XDG_CONFIG_HOME", "relative/path"),
            ("HOME", "/home/alice"),
        ]);
        assert_eq!(
            default_user_config_path(&relative_xdg),
            Some(PathBuf::from("/home/alice/.config/secondchair/config.toml"))
        );

        let abs_xdg_rel_home =
            MapEnv::from_pairs([("XDG_CONFIG_HOME", "/custom/xdg"), ("HOME", ".")]);
        assert_eq!(
            default_user_config_path(&abs_xdg_rel_home),
            Some(PathBuf::from("/custom/xdg/secondchair/config.toml"))
        );

        for bad_home in ["", ".", "./home", "relative/home"] {
            let env = MapEnv::from_pairs([("HOME", bad_home)]);
            assert_eq!(
                default_user_config_path(&env),
                None,
                "expected None for HOME={bad_home:?}"
            );
        }

        let both_relative = MapEnv::from_pairs([("XDG_CONFIG_HOME", "."), ("HOME", ".")]);
        assert_eq!(default_user_config_path(&both_relative), None);

        let empty = MapEnv::default();
        assert_eq!(default_user_config_path(&empty), None);
    }

    #[cfg(windows)]
    #[test]
    fn default_user_config_path_requires_absolute_appdata() {
        for bad in ["", ".", "relative", "C:relative", "\\drive-relative"] {
            let env = MapEnv::from_pairs([("APPDATA", bad)]);
            assert_eq!(
                default_user_config_path(&env),
                None,
                "expected None for APPDATA={bad:?}"
            );
        }
        let env = MapEnv::from_pairs([("APPDATA", "C:\\Users\\alice\\AppData\\Roaming")]);
        assert_eq!(
            default_user_config_path(&env),
            Some(PathBuf::from(
                "C:\\Users\\alice\\AppData\\Roaming\\secondchair\\config.toml"
            ))
        );
    }

    const DOC_REPO_CONFIG_V01: &str = r#"
schema_version = 1

[local]
profiles = ["coderabbit-cli", "claude"]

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

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
breaker_scope = "provider+author"
cooldown_minutes_fallback = 60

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
"#;

    #[test]
    fn full_v01_repo_config_example_parses_validates_and_builds_engine() {
        let cfg = RepoConfig::from_toml_str(DOC_REPO_CONFIG_V01).unwrap();
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(cfg.local.profiles.as_ref().map(Vec::len), Some(2));
        assert_eq!(cfg.state.variable_name, "SECONDCHAIR_STATE");
        assert_eq!(cfg.state.max_bytes, 44_000);
        assert_eq!(cfg.state.reserve_headroom_bytes, 2_048);
        assert_eq!(cfg.providers.len(), 2);
        assert_eq!(cfg.providers[0].kind(), ProviderKind::CodeRabbit);
        assert_eq!(
            cfg.providers[0].breaker_scope(),
            BreakerScope::ProviderAuthor
        );
        assert_eq!(cfg.providers[1].kind(), ProviderKind::Greptile);
        assert_eq!(cfg.providers[1].api_key_env(), Some("GREPTILE_API_KEY"));

        let clock = default_clock();
        let gh = cfg.build_github_client_config(Arc::clone(&clock)).unwrap();
        assert_eq!(gh.base_url(), "https://api.github.com/");
        assert_eq!(gh.api_version(), "2026-03-10");
        assert_eq!(gh.max_pages(), 5);

        let engine = cfg.build_pr_engine_config(clock).unwrap();
        assert_eq!(engine.providers.len(), 2);
    }

    #[test]
    fn repo_config_pr_schema_rejects_invalid_fields_and_redacts_secrets() {
        let sentinel = "sk-repo-sentinel-DoNotLeak-987";
        let secret_url = format!("https://user:{sentinel}@api.example.com/v1?token={sentinel}");

        // ADR-006 & M1B/Slice 2.1–2.2 restrictions: local kinds, unknown kinds,
        // api_key_env in coderabbit, argv/env_passthrough/state_file in providers,
        // positional table arrays.
        let rejected = [
            "schema_version = 1\nstate = []\n",
            "schema_version = 1\nrouting = []\n",
            "schema_version = 1\ntriggers = []\n",
            "schema_version = 1\n[triggers]\ndispatch = []\n",
            "schema_version = 1\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit-cli\"\n",
            "schema_version = 1\n[[providers]]\nname = \"cb\"\nkind = \"cubic-cli\"\n",
            "schema_version = 1\n[[providers]]\nname = \"cmd\"\nkind = \"command\"\n",
            "schema_version = 1\n[[providers]]\nname = \"uk\"\nkind = \"unknown_bot\"\n",
            "schema_version = 1\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\napi_key_env = \"X\"\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\nargv = [\"sh\"]\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\nenv_passthrough = [\"AWS_KEY\"]\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\nstate_file = \"/tmp/x\"\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\nunknown = 1\n",
            "schema_version = 1\n[[providers]]\nname = \"dup\"\nkind = \"coderabbit\"\n[[providers]]\nname = \"dup\"\nkind = \"greptile\"\n",
            "schema_version = 1\n[state]\nvariable_name = \"GITHUB_TOKEN\"\n",
            "schema_version = 1\n[state]\nmax_bytes = 8191\n",
            "schema_version = 1\n[state]\nmax_bytes = 48001\n",
            "schema_version = 1\n[state]\nmax_bytes = 8192\nreserve_headroom_bytes = 2048\n",
            "schema_version = 1\n[routing]\ntimeout_seconds = 29\n",
            "schema_version = 1\n[routing]\nhard_timeout_seconds = 59\n",
            "schema_version = 1\n[routing]\ntimeout_breaker_threshold = 0\n",
            "schema_version = 1\n[routing]\nmax_github_pages = 51\n",
            "schema_version = 1\n[routing]\ngithub_api_base_url = \"http://127.0.0.1:8080\"\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\napi_base_url = \"http://127.0.0.1:8080\"\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\nmonthly_cap = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\nmonthly_cap = 1000001\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\nhourly_cap = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\nrolling_7d_cap = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\ncredits_per_dispatch = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\ntimeout_seconds = 1000\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\ntier = \"ultra\"\n",
        ];
        for case in rejected {
            let err = RepoConfig::from_toml_str(case).unwrap_err();
            assert_eq!(err.exit_code(), 2, "expected exit 2 for:\n{case}");
        }

        // Secret-bearing api_key_env, api_base_url, and github_api_base_url never echo.
        for secret_case in [
            format!(
                "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\napi_key_env = \"{sentinel}\"\n"
            ),
            format!(
                "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\napi_base_url = \"{secret_url}\"\n"
            ),
            format!("schema_version = 1\n[routing]\ngithub_api_base_url = \"{secret_url}\"\n"),
        ] {
            let err = RepoConfig::from_toml_str(&secret_case).unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert_error_chain_redacts(&err, sentinel, "repo PR schema secret");
        }

        // Debug redacts api_key_env and URLs unconditionally (including path credentials).
        let path_sentinel = "sk-url-path-sentinel-DoNotLeak-654";
        let path_secret_url = format!("https://api.example.com/v1/{path_sentinel}");
        let mut cfg = RepoConfig::from_toml_str(DOC_REPO_CONFIG_V01).unwrap();
        cfg.routing.github_api_base_url.clone_from(&secret_url);
        if let RepoProviderConfig::Greptile(ref mut g) = cfg.providers[1] {
            g.api_base_url.clone_from(&path_secret_url);
            g.api_key_env = sentinel.to_owned();
        }
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(sentinel), "Debug leaked sentinel: {dbg}");
        assert!(
            !dbg.contains(path_sentinel),
            "Debug leaked path sentinel: {dbg}"
        );
        assert!(
            !dbg.contains("api.example.com"),
            "Debug leaked host in URL: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("[REDACTED_OR_INVALID_URL]"));
    }

    #[test]
    fn repo_config_rejects_positional_providers_zero_retention_and_forbidden_env() {
        let sentinel = "sk-forbidden-env-sentinel-123";
        for case in [
            "schema_version = 1\nproviders = [[\"coderabbit\", \"cr\"], [\"greptile\", \"gr\"]]\n",
            "schema_version = 1\nproviders = [[\"coderabbit\", \"cr\", true, 1, 2, 3, 1, 1, \"provider\", 60, \"coderabbitai[bot]\", \"coderabbitai\"]]\n",
            "schema_version = 1\n[state]\nledger_ttl_days = 0\n",
            "schema_version = 1\n[state]\nmax_ledger_entries = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\napi_key_env = \"GITHUB_TOKEN\"\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\napi_key_env = \"SECONDCHAIR_GITHUB_TOKEN\"\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\napi_key_env = \"ACTIONS_ID_TOKEN_REQUEST_TOKEN\"\n",
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\napi_key_env = \"RUNNER_TEMP\"\n",
        ] {
            let err = RepoConfig::from_toml_str(case).unwrap_err();
            assert_eq!(err.exit_code(), 2, "expected exit 2 for:\n{case}");
            assert!(!err.to_string().contains("SECONDCHAIR_GITHUB_TOKEN"));
        }

        // UserConfig allowlists reject invalid URLs, invalid env names, reserved env names,
        // and positional endpoint arrays.
        let bad_env_user = format!(
            "schema_version = 1\n[[allowed_greptile_endpoints]]\norigin = \"https://api.greptile.com\"\napi_key_env = \"{sentinel}\"\n"
        );
        for bad_user in [
            "schema_version = 1\nallowed_github_api_origins = [\"http://127.0.0.1:8080\"]\n",
            "schema_version = 1\n[[allowed_greptile_endpoints]]\norigin = \"https://user:pass@api.example.com\"\napi_key_env = \"CORP_KEY\"\n",
            bad_env_user.as_str(),
            "schema_version = 1\n[[allowed_greptile_endpoints]]\norigin = \"https://api.greptile.com\"\napi_key_env = \"SECONDCHAIR_GITHUB_TOKEN\"\n",
            "schema_version = 1\nallowed_greptile_endpoints = [[\"https://greptile.internal.example\", \"CORP_KEY\"]]\n",
        ] {
            let err = UserConfig::from_toml_str(bad_user).unwrap_err();
            assert_eq!(err.exit_code(), 2, "expected exit 2 for:\n{bad_user}");
            assert_error_chain_redacts(&err, sentinel, "user allowlist secret");
        }
    }

    #[test]
    fn remote_trust_requires_user_config_approval_for_custom_origins_and_env_names() {
        let custom_gh = "https://github.internal.example/api/v3";
        let custom_gr = "https://greptile.internal.example";
        let custom_env = "CORP_GREPTILE_TOKEN";

        let repo_default = RepoConfig::from_toml_str(DOC_REPO_CONFIG_V01).unwrap();
        assert!(!repo_default.requires_remote_trust_approval());
        assert!(repo_default.validate_remote_trust(None).is_ok());

        let repo_custom_gh = RepoConfig::from_toml_str(&format!(
            "schema_version = 1\n[routing]\ngithub_api_base_url = \"{custom_gh}\"\n"
        ))
        .unwrap();
        assert!(repo_custom_gh.requires_remote_trust_approval());
        assert!(matches!(
            repo_custom_gh.validate_remote_trust(None),
            Err(ValidationError::UntrustedApiOrigin {
                field: "routing.github_api_base_url"
            })
        ));

        let repo_custom_gr = RepoConfig::from_toml_str(&format!(
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\napi_base_url = \"{custom_gr}\"\napi_key_env = \"{custom_env}\"\n"
        ))
        .unwrap();
        assert!(repo_custom_gr.requires_remote_trust_approval());
        assert!(matches!(
            repo_custom_gr.validate_remote_trust(None),
            Err(ValidationError::UntrustedApiOrigin {
                field: "providers.greptile.api_base_url"
            })
        ));

        // Pairing approved strictly for internal origin must NOT allow sending
        // `CORP_GREPTILE_TOKEN` to the default public Greptile origin (or sending
        // default `GREPTILE_API_KEY` to the internal origin).
        let corp_pair_user = UserConfig::from_toml_str(&format!(
            "schema_version = 1\nallowed_github_api_origins = [\"https://github.internal.example\"]\n[[allowed_greptile_endpoints]]\norigin = \"{custom_gr}\"\napi_key_env = \"{custom_env}\"\n"
        ))
        .unwrap();
        assert!(
            repo_custom_gh
                .validate_remote_trust(Some(&corp_pair_user))
                .is_ok()
        );
        assert!(
            repo_custom_gr
                .validate_remote_trust(Some(&corp_pair_user))
                .is_ok()
        );

        let repo_cross_to_public = RepoConfig::from_toml_str(&format!(
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\napi_base_url = \"https://api.greptile.com\"\napi_key_env = \"{custom_env}\"\n"
        ))
        .unwrap();
        assert!(matches!(
            repo_cross_to_public.validate_remote_trust(Some(&corp_pair_user)),
            Err(ValidationError::UntrustedApiKeyEnv { .. })
        ));

        let repo_cross_default_key = RepoConfig::from_toml_str(&format!(
            "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\napi_base_url = \"{custom_gr}\"\napi_key_env = \"GREPTILE_API_KEY\"\n"
        ))
        .unwrap();
        assert!(matches!(
            repo_cross_default_key.validate_remote_trust(Some(&corp_pair_user)),
            Err(ValidationError::UntrustedApiKeyEnv { .. })
        ));

        // Origin paired with default `GREPTILE_API_KEY` rejects `CORP_GREPTILE_TOKEN`.
        let default_key_internal_user = UserConfig::from_toml_str(&format!(
            "schema_version = 1\n[[allowed_greptile_endpoints]]\norigin = \"{custom_gr}\"\n"
        ))
        .unwrap();
        assert!(
            repo_cross_default_key
                .validate_remote_trust(Some(&default_key_internal_user))
                .is_ok()
        );
        assert!(matches!(
            repo_custom_gr.validate_remote_trust(Some(&default_key_internal_user)),
            Err(ValidationError::UntrustedApiKeyEnv { .. })
        ));

        let user_dbg = format!("{corp_pair_user:?}");
        assert!(!user_dbg.contains("github.internal.example"));
        assert!(!user_dbg.contains("greptile.internal.example"));
        assert!(!user_dbg.contains(custom_env));
        assert!(user_dbg.contains("[REDACTED; 1 items]"));
    }

    #[test]
    fn cubic_provider_config_defaults_validation_engine_wiring_and_debug_redaction() {
        let default_toml = r#"
schema_version = 1

[[providers]]
name = "cubic"
kind = "cubic"
enabled = false
monthly_cap = 20
reset_day = 1
"#;
        let cfg = RepoConfig::from_toml_str(default_toml).unwrap();
        assert_eq!(cfg.providers.len(), 1);
        let p = &cfg.providers[0];
        assert_eq!(p.name().as_str(), "cubic");
        assert_eq!(p.kind(), ProviderKind::Cubic);
        assert_eq!(p.trigger_mode(), TriggerMode::Comment);
        assert!(!p.enabled());
        assert_eq!(p.breaker_scope(), BreakerScope::Provider);
        assert_eq!(p.cooldown_minutes_fallback(), 60);
        assert_eq!(p.timeout_seconds(), None);
        assert_eq!(p.quota_limits().monthly_cap.map(NonZeroU32::get), Some(20));
        assert_eq!(p.quota_limits().reset_day.get(), 1);
        assert_eq!(p.quota_limits().credits_per_dispatch.get(), 1);
        assert_eq!(p.bot_login(), DEFAULT_CUBIC_BOT_LOGIN);
        assert_eq!(p.app_slug(), Some(DEFAULT_CUBIC_APP_SLUG));
        assert_eq!(p.api_key_env(), None);
        if let RepoProviderConfig::Cubic(c) = p {
            assert_eq!(c.mention_command, DEFAULT_CUBIC_MENTION_COMMAND);
            assert_eq!(c.check_name, DEFAULT_CUBIC_CHECK_NAME);
        } else {
            panic!("expected Cubic provider config");
        }
        assert!(!cfg.requires_remote_trust_approval());
        assert!(cfg.validate_remote_trust(None).is_ok());

        let sentinel = "sk-cubic-cfg-sentinel-7733";
        let full_toml = format!(
            r#"
schema_version = 1

[[providers]]
name = "cubic-review"
kind = "cubic"
enabled = true
monthly_cap = 40
credits_per_dispatch = 2
reset_day = 15
hourly_cap = 5
rolling_7d_cap = 25
breaker_scope = "provider+author"
cooldown_minutes_fallback = 45
timeout_seconds = 180
mention_command = "  @cubic-dev-ai review {sentinel}  "
bot_login = "  {sentinel}[bot]  "
app_slug = "  {sentinel}-app  "
check_name = "  {sentinel}-check  "
"#
        );
        let full = RepoConfig::from_toml_str(&full_toml).unwrap();
        let fp = &full.providers[0];
        assert_eq!(fp.name().as_str(), "cubic-review");
        assert_eq!(fp.kind(), ProviderKind::Cubic);
        assert_eq!(fp.trigger_mode(), TriggerMode::Comment);
        assert!(fp.enabled());
        assert_eq!(fp.breaker_scope(), BreakerScope::ProviderAuthor);
        assert_eq!(fp.cooldown_minutes_fallback(), 45);
        assert_eq!(fp.timeout_seconds(), Some(180));
        assert_eq!(fp.quota_limits().hourly_cap.map(NonZeroU32::get), Some(5));
        assert_eq!(
            fp.quota_limits().rolling_7d_cap.map(NonZeroU32::get),
            Some(25)
        );
        assert_eq!(fp.quota_limits().monthly_cap.map(NonZeroU32::get), Some(40));
        assert_eq!(fp.quota_limits().reset_day.get(), 15);
        assert_eq!(fp.quota_limits().credits_per_dispatch.get(), 2);
        assert_eq!(fp.bot_login(), format!("{sentinel}[bot]"));
        assert_eq!(fp.app_slug(), Some(format!("{sentinel}-app").as_str()));
        if let RepoProviderConfig::Cubic(c) = fp {
            assert_eq!(
                c.mention_command,
                format!("@cubic-dev-ai review {sentinel}")
            );
            assert_eq!(c.check_name, format!("{sentinel}-check"));
        } else {
            panic!("expected Cubic provider config");
        }

        let dbg = format!("{full:?}");
        assert!(!dbg.contains(sentinel), "Debug leaked sentinel: {dbg}");
        assert!(dbg.contains("[REDACTED]"));

        let clock = default_clock();
        let engine = full.build_pr_engine_config(Arc::clone(&clock)).unwrap();
        assert_eq!(engine.providers.len(), 1);
        assert_eq!(engine.providers[0].adapter().kind(), ProviderKind::Cubic);
        assert_eq!(
            engine.providers[0].adapter().trigger_mode(),
            TriggerMode::Comment
        );
        let engine_loopback = full
            .build_pr_engine_config_with_loopback_for_tests(None, clock)
            .unwrap();
        assert_eq!(
            engine_loopback.providers[0].adapter().kind(),
            ProviderKind::Cubic
        );

        let rejected = [
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nunknown_field = true\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nmonthly_cap = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nmonthly_cap = 1000001\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nhourly_cap = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nrolling_7d_cap = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\ncredits_per_dispatch = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nreset_day = 29\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\ncooldown_minutes_fallback = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\ntimeout_seconds = 901\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nargv = [\"sh\"]\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nenv_passthrough = [\"AWS_SECRET_ACCESS_KEY\"]\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nstate_file = \"/tmp/x\"\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\napi_key_env = \"CUBIC_API_KEY\"\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nmention_command = \"   \"\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nbot_login = \"bad\\nlogin\"\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\napp_slug = \"\"\n",
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\ncheck_name = \"bad\\u0000name\"\n",
            "schema_version = 1\nproviders = [[\"cubic\", \"cu\"]]\n",
            "schema_version = 1\n[[providers]]\nname = \"dup\"\nkind = \"cubic\"\n[[providers]]\nname = \"dup\"\nkind = \"coderabbit\"\n",
        ];
        for case in rejected {
            let err = RepoConfig::from_toml_str(case).unwrap_err();
            assert_eq!(err.exit_code(), 2, "expected exit 2 for:\n{case}");
        }

        // UserConfig still rejects `kind = "cubic"` as a local subprocess profile.
        let user_err = UserConfig::from_toml_str(
            "schema_version = 1\n[profiles.cu]\nkind = \"cubic\"\nbucket = \"cu\"\n",
        )
        .unwrap_err();
        assert_eq!(user_err.exit_code(), 2);

        // Sentinel in rejected cubic field never leaks into errors.
        let bad_ctrl = format!(
            "schema_version = 1\n[[providers]]\nname = \"cu\"\nkind = \"cubic\"\nmention_command = \"@cubic\\n{sentinel}\"\n"
        );
        let ctrl_err = RepoConfig::from_toml_str(&bad_ctrl).unwrap_err();
        assert_eq!(ctrl_err.exit_code(), 2);
        assert_error_chain_redacts(&ctrl_err, sentinel, "cubic control char sentinel");
    }

    #[test]
    fn sourcery_provider_config_defaults_validation_engine_wiring_and_debug_redaction() {
        let default_toml = r#"
schema_version = 1

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = false
"#;
        let cfg = RepoConfig::from_toml_str(default_toml).unwrap();
        assert_eq!(cfg.providers.len(), 1);
        let p = &cfg.providers[0];
        assert_eq!(p.name().as_str(), "sourcery");
        assert_eq!(p.kind(), ProviderKind::Sourcery);
        assert_eq!(p.trigger_mode(), TriggerMode::Comment);
        assert!(!p.enabled());
        assert_eq!(p.breaker_scope(), BreakerScope::Provider);
        assert_eq!(p.cooldown_minutes_fallback(), 60);
        assert_eq!(p.timeout_seconds(), None);
        assert_eq!(p.quota_limits().monthly_cap, None);
        assert_eq!(p.quota_limits().reset_day.get(), 1);
        assert_eq!(p.quota_limits().credits_per_dispatch.get(), 1);
        assert_eq!(p.bot_login(), DEFAULT_SOURCERY_BOT_LOGIN);
        if let RepoProviderConfig::Sourcery(s) = p {
            assert_eq!(s.mention_command, DEFAULT_SOURCERY_MENTION_COMMAND);
            assert_eq!(s.bot_login, DEFAULT_SOURCERY_BOT_LOGIN);
            assert_eq!(s.app_slug, DEFAULT_SOURCERY_APP_SLUG);
            assert_eq!(s.check_name, DEFAULT_SOURCERY_CHECK_NAME);
        } else {
            panic!("expected Sourcery provider config");
        }
        assert_eq!(p.app_slug(), Some(DEFAULT_SOURCERY_APP_SLUG));
        assert_eq!(p.api_key_env(), None);
        assert!(!cfg.requires_remote_trust_approval());
        assert!(cfg.validate_remote_trust(None).is_ok());

        let sentinel = "sk-sourcery-cfg-sentinel-6622";
        let full_toml = format!(
            r#"
schema_version = 1

[[providers]]
name = "sourcery-review"
kind = "sourcery"
enabled = true
monthly_cap = 30
credits_per_dispatch = 2
reset_day = 12
hourly_cap = 4
rolling_7d_cap = 18
breaker_scope = "provider+author"
cooldown_minutes_fallback = 50
timeout_seconds = 240
mention_command = "  @sourcery-ai review {sentinel}  "
bot_login = "  {sentinel}[bot]  "
app_slug = "  {sentinel}-app  "
check_name = "  {sentinel}-check  "
"#
        );
        let full = RepoConfig::from_toml_str(&full_toml).unwrap();
        let fp = &full.providers[0];
        assert_eq!(fp.name().as_str(), "sourcery-review");
        assert_eq!(fp.kind(), ProviderKind::Sourcery);
        assert_eq!(fp.trigger_mode(), TriggerMode::Comment);
        assert!(fp.enabled());
        assert_eq!(fp.breaker_scope(), BreakerScope::ProviderAuthor);
        assert_eq!(fp.cooldown_minutes_fallback(), 50);
        assert_eq!(fp.timeout_seconds(), Some(240));
        assert_eq!(fp.quota_limits().hourly_cap.map(NonZeroU32::get), Some(4));
        assert_eq!(
            fp.quota_limits().rolling_7d_cap.map(NonZeroU32::get),
            Some(18)
        );
        assert_eq!(fp.quota_limits().monthly_cap.map(NonZeroU32::get), Some(30));
        assert_eq!(fp.quota_limits().reset_day.get(), 12);
        assert_eq!(fp.quota_limits().credits_per_dispatch.get(), 2);
        assert_eq!(fp.bot_login(), format!("{sentinel}[bot]"));
        let expected_app_slug = format!("{sentinel}-app");
        assert_eq!(fp.app_slug(), Some(expected_app_slug.as_str()));
        if let RepoProviderConfig::Sourcery(s) = fp {
            assert_eq!(s.mention_command, format!("@sourcery-ai review {sentinel}"));
            assert_eq!(s.app_slug, expected_app_slug);
            assert_eq!(s.check_name, format!("{sentinel}-check"));
        } else {
            panic!("expected Sourcery provider config");
        }

        let dbg = format!("{full:?}");
        assert!(!dbg.contains(sentinel), "Debug leaked sentinel: {dbg}");
        assert!(dbg.contains("[REDACTED]"));

        let clock = default_clock();
        let engine = full.build_pr_engine_config(Arc::clone(&clock)).unwrap();
        assert_eq!(engine.providers.len(), 1);
        assert_eq!(engine.providers[0].adapter().kind(), ProviderKind::Sourcery);
        assert_eq!(
            engine.providers[0].adapter().trigger_mode(),
            TriggerMode::Comment
        );
        let engine_loopback = full
            .build_pr_engine_config_with_loopback_for_tests(None, clock)
            .unwrap();
        assert_eq!(
            engine_loopback.providers[0].adapter().kind(),
            ProviderKind::Sourcery
        );

        let rejected = [
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nunknown_field = true\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nstatus_context = \"Sourcery review\"\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nmonthly_cap = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nmonthly_cap = 1000001\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nhourly_cap = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nrolling_7d_cap = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\ncredits_per_dispatch = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nreset_day = 29\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\ncooldown_minutes_fallback = 0\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\ntimeout_seconds = 901\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nargv = [\"sh\"]\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nenv_passthrough = [\"AWS_SECRET_ACCESS_KEY\"]\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nstate_file = \"/tmp/x\"\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\napi_key_env = \"SOURCERY_API_KEY\"\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\napp_slug = \"   \"\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\napp_slug = \"sourcery-ai\\n\"\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\ncheck_name = \"\\tSourcery review\"\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\ncheck_name = \"\"\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nmention_command = \"   \"\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nmention_command = \"@sourcery-ai review\\n\"\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nbot_login = \"sourcery-ai[bot]\\r\"\n",
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nbot_login = \"bad\\nlogin\"\n",
            "schema_version = 1\nproviders = [[\"sourcery\", \"sr\"]]\n",
            "schema_version = 1\n[[providers]]\nname = \"dup\"\nkind = \"sourcery\"\n[[providers]]\nname = \"dup\"\nkind = \"coderabbit\"\n",
        ];
        for case in rejected {
            let err = RepoConfig::from_toml_str(case).unwrap_err();
            assert_eq!(err.exit_code(), 2, "expected exit 2 for:\n{case}");
        }

        // Removed `status_context` is rejected specifically as an unknown field
        // via `#[serde(deny_unknown_fields)]` without leaking values.
        for bad_status_context in [
            "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nstatus_context = \"Sourcery review\"\n".to_owned(),
            format!(
                "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\nstatus_context = \"{sentinel}\"\n"
            ),
        ] {
            let err = RepoConfig::from_toml_str(&bad_status_context).unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert!(
                matches!(
                    err,
                    ConfigError::TomlParse {
                        message: "unknown field",
                        ..
                    }
                ),
                "expected unknown-field TomlParse error, got: {err:?}"
            );
            assert_error_chain_redacts(&err, sentinel, "removed status_context unknown field");
        }

        // UserConfig still rejects `kind = "sourcery"` as a local subprocess profile.
        let user_err = UserConfig::from_toml_str(
            "schema_version = 1\n[profiles.sr]\nkind = \"sourcery\"\nbucket = \"sr\"\n",
        )
        .unwrap_err();
        assert_eq!(user_err.exit_code(), 2);

        // Sentinel in rejected sourcery fields never leaks into errors.
        for field in ["app_slug", "check_name"] {
            let bad_ctrl = format!(
                "schema_version = 1\n[[providers]]\nname = \"sr\"\nkind = \"sourcery\"\n{field} = \"Sourcery\\n{sentinel}\"\n"
            );
            let ctrl_err = RepoConfig::from_toml_str(&bad_ctrl).unwrap_err();
            assert_eq!(ctrl_err.exit_code(), 2);
            assert_error_chain_redacts(&ctrl_err, sentinel, "sourcery control char sentinel");
        }
    }

    #[test]
    fn repo_dispatch_diff_line_thresholds_parse_and_validate() {
        let default_cfg = RepoConfig::from_toml_str("schema_version = 1\n").unwrap();
        assert_eq!(default_cfg.triggers.dispatch.min_diff_lines, None);
        assert_eq!(default_cfg.triggers.dispatch.max_diff_lines, None);

        let equal_cfg = RepoConfig::from_toml_str(
            "schema_version = 1\n[triggers.dispatch]\nmin_diff_lines = 10\nmax_diff_lines = 10\n",
        )
        .unwrap();
        assert_eq!(equal_cfg.triggers.dispatch.min_diff_lines, Some(10));
        assert_eq!(equal_cfg.triggers.dispatch.max_diff_lines, Some(10));

        let err = RepoConfig::from_toml_str(
            "schema_version = 1\n[triggers.dispatch]\nmin_diff_lines = 50\nmax_diff_lines = 10\n",
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            err,
            ConfigError::Validation(ValidationError::InvalidDiffLineRange { min: 50, max: 10 })
        ));
    }
}
