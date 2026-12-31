//! Cross-field configuration validation and local shell denylist guardrail.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use crate::compiler::merge::resolve_rule_ids;
use crate::config::{
    AgyCliProfile, CONFIG_SCHEMA_VERSION, CodexCliProfile, LocalProfileConfig,
    MAX_MIN_REMAINING_BPS, RepoConfig, RepoOverridesConfig, RepoReviewConfig,
    SUPPORTED_CODERABBIT_SCHEMA_VERSIONS, SUPPORTED_CODERABBIT_SCHEMA_VERSIONS_LABEL, UserConfig,
    default_clock, is_valid_state_file_name,
};
use crate::error::ValidationError;
use crate::github::client::parse_base_url;
use crate::pr::github_var::is_valid_actions_variable_name;
use crate::pr::greptile::is_forbidden_remote_api_key_env;
use crate::types::{
    BucketId, MAX_COOLDOWN_MINUTES, MAX_QUOTA_CAP, MIN_COOLDOWN_MINUTES, ProviderName,
};

/// Minimum allowed timeout in seconds for local subprocess profiles.
pub const MIN_LOCAL_TIMEOUT_SECONDS: u64 = 1;

/// Maximum allowed timeout in seconds for local subprocess profiles (2 hours).
pub const MAX_LOCAL_TIMEOUT_SECONDS: u64 = 7_200;

/// Minimum allowed `max_stdin_bytes` for `command` profiles.
pub const MIN_MAX_STDIN_BYTES: usize = 1;

/// Maximum allowed `max_stdin_bytes` for `command` profiles (64 MiB).
pub const MAX_MAX_STDIN_BYTES: usize = 64 * 1024 * 1024;

/// Shell executables rejected as `argv[0]` in trusted user profiles.
///
/// This is a guardrail against accidental misuse in the user's own config,
/// **not** a security boundary against untrusted repositories (the trust
/// boundary is keeping executable profiles out of `.secondchair.toml`).
pub const FORBIDDEN_SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "ksh",
    "ash",
    "csh",
    "tcsh",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];

/// Returns `true` if `name` matches `^[A-Z_][A-Z0-9_]*$`.
#[must_use]
pub fn is_valid_env_var_name(name: &str) -> bool {
    let Some((&first, rest)) = name.as_bytes().split_first() else {
        return false;
    };
    (first.is_ascii_uppercase() || first == b'_')
        && rest
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Returns `true` if `program` (`argv[0]`) resolves to a forbidden shell.
///
/// Handles both `/` and `\` path separators, ASCII case folding, and an
/// optional `.exe` suffix on all platforms.
#[must_use]
pub fn is_forbidden_shell(program: &str) -> bool {
    let basename = extract_program_basename(program);
    if basename.is_empty() {
        return false;
    }
    let lower = basename.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    FORBIDDEN_SHELLS.contains(&lower.as_str()) || FORBIDDEN_SHELLS.contains(&stem)
}

pub(crate) fn extract_program_basename(program: &str) -> &str {
    program
        .trim()
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
}

/// Validates that a `NonZeroU32` quota cap does not exceed [`MAX_QUOTA_CAP`].
pub fn validate_quota_cap(field: &str, cap: NonZeroU32) -> Result<(), ValidationError> {
    if cap.get() > MAX_QUOTA_CAP {
        Err(ValidationError::CapTooLarge {
            field: field.to_owned(),
            value: cap.get(),
            max: MAX_QUOTA_CAP,
        })
    } else {
        Ok(())
    }
}

/// Validates a [`UserConfig`].
pub fn validate_user_config(cfg: &UserConfig) -> Result<(), ValidationError> {
    validate_schema_version(cfg.schema_version)?;

    if let Some(ref state_file) = cfg.state_file
        && (!state_file.is_absolute() || !is_valid_state_file_name(state_file))
    {
        return Err(ValidationError::InvalidStateFilePath);
    }

    for origin in &cfg.allowed_github_api_origins {
        let _ = parse_base_url(origin)?;
    }
    for (idx, endpoint) in cfg.allowed_greptile_endpoints.iter().enumerate() {
        let _ = parse_base_url(&endpoint.origin).map_err(|err| match err {
            ValidationError::InvalidGithubApiBaseUrl { reason } => {
                ValidationError::InvalidProviderField {
                    provider: ProviderName::try_from("greptile").expect("valid provider name"),
                    field: if idx == 0 {
                        "allowed_greptile_endpoints.origin"
                    } else {
                        "allowed_greptile_endpoints[].origin"
                    },
                    reason,
                }
            }
            other => other,
        })?;
        if !is_valid_env_var_name(&endpoint.api_key_env) {
            return Err(ValidationError::InvalidEnvVarName {
                field: format!("allowed_greptile_endpoints[{idx}].api_key_env"),
            });
        }
        if is_forbidden_remote_api_key_env(&endpoint.api_key_env) {
            return Err(ValidationError::ForbiddenRemoteApiKeyEnv {
                provider: ProviderName::try_from("greptile").expect("valid provider name"),
            });
        }
    }

    let mut seen_order = BTreeSet::new();
    for id in &cfg.default_order {
        if !seen_order.insert(id) {
            return Err(ValidationError::DuplicateProfileInOrder {
                profile: id.clone(),
                location: "user config default_order".to_owned(),
            });
        }
        if !cfg.profiles.contains_key(id) {
            return Err(ValidationError::UnknownProfile {
                profile: id.clone(),
                location: "user config default_order".to_owned(),
            });
        }
    }

    let mut bucket_quotas: BTreeMap<&BucketId, (&ProviderName, &LocalProfileConfig)> =
        BTreeMap::new();
    let mut agy_buckets: BTreeMap<&BucketId, (&ProviderName, &AgyCliProfile)> = BTreeMap::new();
    for (id, profile) in &cfg.profiles {
        validate_local_profile(id, profile)?;
        if let Some(&(first_id, first)) = bucket_quotas.get(profile.bucket()) {
            let mismatch = if first.hourly_cap() != profile.hourly_cap() {
                Some("hourly_cap")
            } else if first.rolling_7d_cap() != profile.rolling_7d_cap() {
                Some("rolling_7d_cap")
            } else if first.monthly_cap() != profile.monthly_cap() {
                Some("monthly_cap")
            } else if first.reset_day() != profile.reset_day() {
                Some("reset_day")
            } else {
                None
            };
            if let Some(field) = mismatch {
                return Err(ValidationError::IncompatibleBucketQuota {
                    bucket: profile.bucket().clone(),
                    first_profile: first_id.clone(),
                    second_profile: id.clone(),
                    field,
                });
            }
        } else {
            bucket_quotas.insert(profile.bucket(), (id, profile));
        }

        // WHY: Track `agy-cli` buckets separately from `bucket_quotas` so a
        // non-`agy-cli` profile sorting alphabetically first on the same bucket
        // cannot mask conflicting `quota_group`, `min_remaining_fraction`, or
        // `usage_check` settings between two `agy-cli` profiles.
        if let LocalProfileConfig::AgyCli(agy) = profile {
            if let Some(&(first_id, first)) = agy_buckets.get(&agy.bucket) {
                let mismatch = if first.quota_group != agy.quota_group {
                    Some("quota_group")
                } else if first.min_remaining_bps != agy.min_remaining_bps {
                    Some("min_remaining_fraction")
                } else if first.usage_check != agy.usage_check {
                    Some("usage_check")
                } else {
                    None
                };
                if let Some(field) = mismatch {
                    return Err(ValidationError::IncompatibleBucketQuota {
                        bucket: agy.bucket.clone(),
                        first_profile: first_id.clone(),
                        second_profile: id.clone(),
                        field,
                    });
                }
            } else {
                agy_buckets.insert(&agy.bucket, (id, agy));
            }
        }
    }

    Ok(())
}

/// Validates a [`RepoConfig`].
///
/// Reuses `is_valid_actions_variable_name`, [`RepoConfig::build_github_client_config`],
/// and [`RepoConfig::build_pr_engine_config`] so validation rules live in one
/// place without duplicating engine or client bounds.
pub fn validate_repo_config(cfg: &RepoConfig) -> Result<(), ValidationError> {
    validate_schema_version(cfg.schema_version)?;

    if let Some(ref profiles) = cfg.local.profiles {
        let mut seen = BTreeSet::new();
        for id in profiles {
            if !seen.insert(id) {
                return Err(ValidationError::DuplicateProfileInOrder {
                    profile: id.clone(),
                    location: ".secondchair.toml [local].profiles".to_owned(),
                });
            }
        }
    }

    if !is_valid_actions_variable_name(&cfg.state.variable_name) {
        return Err(ValidationError::InvalidVariableName);
    }

    let clock = default_clock();
    let _ = cfg.build_github_client_config(std::sync::Arc::clone(&clock))?;
    let _ = cfg.build_pr_engine_config(clock)?;

    validate_review_config(&cfg.review)?;
    if !SUPPORTED_CODERABBIT_SCHEMA_VERSIONS.contains(&cfg.sync.coderabbit_schema_version) {
        return Err(ValidationError::UnsupportedCodeRabbitSchemaVersion {
            found: cfg.sync.coderabbit_schema_version,
            expected: SUPPORTED_CODERABBIT_SCHEMA_VERSIONS_LABEL,
        });
    }
    validate_overrides_config(&cfg.overrides)?;

    Ok(())
}

fn validate_review_config(review: &RepoReviewConfig) -> Result<(), ValidationError> {
    let _ = resolve_rule_ids(&review.rules)?;
    Ok(())
}

fn validate_overrides_config(overrides: &RepoOverridesConfig) -> Result<(), ValidationError> {
    if let Some(ref claude) = overrides.claude
        && claude.raw.is_some()
        && (claude.prepend.is_some() || claude.append.is_some())
    {
        return Err(ValidationError::InvalidOverride {
            vendor: "claude",
            reason: "`raw` cannot be combined with `prepend` or `append`",
        });
    }
    Ok(())
}

fn validate_schema_version(version: u32) -> Result<(), ValidationError> {
    if version == CONFIG_SCHEMA_VERSION {
        Ok(())
    } else {
        Err(ValidationError::UnsupportedSchemaVersion {
            found: version,
            expected: CONFIG_SCHEMA_VERSION,
        })
    }
}

fn validate_local_profile(
    id: &ProviderName,
    profile: &LocalProfileConfig,
) -> Result<(), ValidationError> {
    if let Some(argv) = profile.argv() {
        let Some(program) = argv.first() else {
            return Err(ValidationError::EmptyArgv {
                profile: id.clone(),
            });
        };
        if argv.iter().any(|arg| arg.contains('\0')) {
            return Err(ValidationError::InvalidArgv {
                profile: id.clone(),
                reason: "arguments must not contain NUL bytes",
            });
        }
        let basename = extract_program_basename(program);
        if basename.is_empty() {
            return Err(ValidationError::EmptyArgv {
                profile: id.clone(),
            });
        }
        if is_forbidden_shell(program) {
            return Err(ValidationError::ShellCommandForbidden {
                profile: id.clone(),
                command: basename.to_owned(),
            });
        }
        if program.trim() != program {
            return Err(ValidationError::InvalidArgv {
                profile: id.clone(),
                reason: "executable path must not have leading or trailing whitespace",
            });
        }
    } else if let LocalProfileConfig::AgyCli(agy) = profile {
        validate_agy_cli_profile(id, agy)?;
    } else if let LocalProfileConfig::CodexCli(codex) = profile {
        validate_codex_cli_profile(id, codex)?;
    }

    if let Some(cap) = profile.hourly_cap() {
        validate_quota_cap(&format!("profiles.{id}.hourly_cap"), cap)?;
    }
    if let Some(cap) = profile.rolling_7d_cap() {
        validate_quota_cap(&format!("profiles.{id}.rolling_7d_cap"), cap)?;
    }
    if let Some(cap) = profile.monthly_cap() {
        validate_quota_cap(&format!("profiles.{id}.monthly_cap"), cap)?;
    }
    validate_quota_cap(
        &format!("profiles.{id}.credits_per_dispatch"),
        profile.credits_per_dispatch(),
    )?;

    let cooldown = profile.cooldown_minutes_fallback();
    if !(MIN_COOLDOWN_MINUTES..=MAX_COOLDOWN_MINUTES).contains(&cooldown) {
        return Err(ValidationError::InvalidCooldownRange {
            field: format!("profiles.{id}.cooldown_minutes_fallback"),
            value: cooldown,
            min: MIN_COOLDOWN_MINUTES,
            max: MAX_COOLDOWN_MINUTES,
        });
    }

    let timeout = profile.timeout_seconds();
    if !(MIN_LOCAL_TIMEOUT_SECONDS..=MAX_LOCAL_TIMEOUT_SECONDS).contains(&timeout) {
        return Err(ValidationError::InvalidTimeoutRange {
            field: format!("profiles.{id}.timeout_seconds"),
            value: timeout,
            min: MIN_LOCAL_TIMEOUT_SECONDS,
            max: MAX_LOCAL_TIMEOUT_SECONDS,
        });
    }

    if let Some(env_name) = profile.api_key_env()
        && !is_valid_env_var_name(env_name)
    {
        return Err(ValidationError::InvalidEnvVarName {
            field: format!("profiles.{id}.api_key_env"),
        });
    }

    for (idx, env_name) in profile.env_passthrough().iter().enumerate() {
        if !is_valid_env_var_name(env_name) {
            return Err(ValidationError::InvalidEnvVarName {
                field: format!("profiles.{id}.env_passthrough[{idx}]"),
            });
        }
    }

    if let LocalProfileConfig::Command(cmd) = profile {
        if !(MIN_MAX_STDIN_BYTES..=MAX_MAX_STDIN_BYTES).contains(&cmd.max_stdin_bytes) {
            return Err(ValidationError::InvalidMaxStdinBytes {
                profile: id.clone(),
                value: cmd.max_stdin_bytes,
                min: MIN_MAX_STDIN_BYTES,
                max: MAX_MAX_STDIN_BYTES,
            });
        }
        if cmd.rate_limit_exit_codes.contains(&0) {
            return Err(ValidationError::ZeroRateLimitExitCode {
                profile: id.clone(),
            });
        }
        if cmd.rate_limit_patterns.iter().any(|p| p.trim().is_empty()) {
            return Err(ValidationError::EmptyRateLimitPattern {
                profile: id.clone(),
            });
        }
    }

    Ok(())
}

fn validate_binary_field(binary: &str) -> Result<(), &'static str> {
    if binary.contains('\0') {
        return Err("must not contain NUL bytes");
    }
    let basename = extract_program_basename(binary);
    if basename.is_empty() {
        return Err("must specify a non-empty executable");
    }
    if binary.trim() != binary {
        return Err("must not have leading or trailing whitespace");
    }
    Ok(())
}

fn validate_model_field(model: &str) -> Result<(), &'static str> {
    if model.is_empty() {
        return Err("must not be empty");
    }
    if model.trim() != model || model.chars().any(char::is_whitespace) {
        return Err("must not contain whitespace");
    }
    if model.chars().any(char::is_control) {
        return Err("must not contain control or NUL characters");
    }
    if model.starts_with('-') {
        return Err("must not start with `-`");
    }
    Ok(())
}

fn validate_prompt_field(prompt: &str) -> Result<(), &'static str> {
    if prompt.contains('\0') {
        return Err("must not contain NUL bytes");
    }
    if prompt.trim().is_empty() {
        return Err("must not be empty or whitespace-only");
    }
    Ok(())
}

pub(crate) fn validate_agy_model(id: &ProviderName, model: &str) -> Result<(), ValidationError> {
    validate_model_field(model).map_err(|reason| ValidationError::InvalidAgyModel {
        profile: id.clone(),
        reason,
    })
}

fn validate_codex_cli_profile(
    id: &ProviderName,
    codex: &CodexCliProfile,
) -> Result<(), ValidationError> {
    if let Err(reason) = validate_binary_field(&codex.binary) {
        return Err(ValidationError::InvalidCodexBinary {
            profile: id.clone(),
            reason,
        });
    }
    if is_forbidden_shell(&codex.binary) {
        return Err(ValidationError::ShellCommandForbidden {
            profile: id.clone(),
            command: extract_program_basename(&codex.binary).to_owned(),
        });
    }
    if let Some(ref model) = codex.model
        && let Err(reason) = validate_model_field(model)
    {
        return Err(ValidationError::InvalidCodexModel {
            profile: id.clone(),
            reason,
        });
    }
    if let Some(ref prompt) = codex.prompt
        && let Err(reason) = validate_prompt_field(prompt)
    {
        return Err(ValidationError::InvalidCodexPrompt {
            profile: id.clone(),
            reason,
        });
    }
    if !(MIN_MAX_STDIN_BYTES..=MAX_MAX_STDIN_BYTES).contains(&codex.max_stdin_bytes) {
        return Err(ValidationError::InvalidMaxStdinBytes {
            profile: id.clone(),
            value: codex.max_stdin_bytes,
            min: MIN_MAX_STDIN_BYTES,
            max: MAX_MAX_STDIN_BYTES,
        });
    }
    Ok(())
}

fn validate_agy_cli_profile(id: &ProviderName, agy: &AgyCliProfile) -> Result<(), ValidationError> {
    if let Err(reason) = validate_binary_field(&agy.binary) {
        return Err(ValidationError::InvalidAgyBinary {
            profile: id.clone(),
            reason,
        });
    }
    if is_forbidden_shell(&agy.binary) {
        return Err(ValidationError::ShellCommandForbidden {
            profile: id.clone(),
            command: extract_program_basename(&agy.binary).to_owned(),
        });
    }

    validate_agy_model(id, &agy.model)?;

    if agy.min_remaining_bps > MAX_MIN_REMAINING_BPS {
        return Err(ValidationError::InvalidMinRemainingFraction {
            profile: id.clone(),
        });
    }

    if let Some(ref prompt) = agy.prompt {
        if let Err(reason) = validate_prompt_field(prompt) {
            return Err(ValidationError::InvalidAgyPrompt {
                profile: id.clone(),
                reason,
            });
        }
        if prompt.trim().starts_with('/') {
            return Err(ValidationError::InvalidAgyPrompt {
                profile: id.clone(),
                reason: "must not start with `/` (slash commands are disallowed in stream-json reviews)",
            });
        }
    }

    for entry in &agy.allow_permissions {
        if entry.is_empty() || entry.trim().is_empty() {
            return Err(ValidationError::InvalidAgyAllowPermission {
                profile: id.clone(),
                reason: "entries must not be empty or whitespace-only",
            });
        }
        if entry.trim() != entry {
            return Err(ValidationError::InvalidAgyAllowPermission {
                profile: id.clone(),
                reason: "entries must not have leading or trailing whitespace",
            });
        }
        if entry.chars().any(char::is_control) {
            return Err(ValidationError::InvalidAgyAllowPermission {
                profile: id.clone(),
                reason: "entries must not contain control or NUL characters",
            });
        }
    }

    if !(MIN_MAX_STDIN_BYTES..=MAX_MAX_STDIN_BYTES).contains(&agy.max_stdin_bytes) {
        return Err(ValidationError::InvalidMaxStdinBytes {
            profile: id.clone(),
            value: agy.max_stdin_bytes,
            min: MIN_MAX_STDIN_BYTES,
            max: MAX_MAX_STDIN_BYTES,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ConfigError;

    fn command_config(extra: &str) -> String {
        format!(
            "schema_version = 1\n[profiles.test]\nkind = \"command\"\nbucket = \"test-bucket\"\n{extra}"
        )
    }

    #[test]
    fn shell_denylist_blocks_all_13_shells_and_path_or_case_variants() {
        for shell in FORBIDDEN_SHELLS {
            assert!(is_forbidden_shell(shell), "should block {shell}");
            assert!(
                is_forbidden_shell(&format!("/bin/{shell}")),
                "should block /bin/{shell}"
            );
            assert!(
                is_forbidden_shell(&shell.to_ascii_uppercase()),
                "should block uppercase {shell}"
            );
        }

        for variant in [
            "/usr/local/bin/zsh",
            "C:\\Windows\\System32\\cmd.exe",
            "C:\\Windows\\System32\\CMD.EXE",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "pwsh.exe",
            "bash.exe",
            "  bash  ",
            "/bin/sh/",
        ] {
            assert!(is_forbidden_shell(variant), "should block {variant}");
        }

        for allowed in [
            "claude",
            "coderabbit",
            "/usr/bin/ssh",
            "/opt/bin/bash-wrapper",
            "mysh",
            "fish-tool",
            "ksh-lint",
        ] {
            assert!(!is_forbidden_shell(allowed), "should allow {allowed}");
        }
    }

    #[test]
    fn user_config_rejects_shell_and_empty_argv() {
        for argv in ["[]", "[\"\"]", "[\"   \"]", "[\"/\"]"] {
            let err = UserConfig::from_toml_str(&command_config(&format!("argv = {argv}\n")))
                .unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::EmptyArgv { .. })
                ),
                "argv={argv}, got {err:?}"
            );
        }

        let err = UserConfig::from_toml_str(&command_config(
            "argv = [\"/bin/bash\", \"-c\", \"echo\"]\n",
        ))
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            err,
            ConfigError::Validation(ValidationError::ShellCommandForbidden { ref command, .. })
                if command == "bash"
        ));

        let cr_shell = UserConfig::from_toml_str(
            "schema_version = 1\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [\"sh\"]\n",
        )
        .unwrap_err();
        assert_eq!(cr_shell.exit_code(), 2);
        assert!(matches!(
            cr_shell,
            ConfigError::Validation(ValidationError::ShellCommandForbidden { ref command, .. })
                if command == "sh"
        ));

        for bad_key in ["none", "BadName"] {
            let err = UserConfig::from_toml_str(&format!(
                "schema_version = 1\n[profiles.{bad_key}]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\n"
            ))
            .unwrap_err();
            assert_eq!(err.exit_code(), 2, "expected rejection for key {bad_key}");
        }
    }

    #[test]
    fn quota_caps_reject_zero_and_values_over_one_million() {
        for field in [
            "hourly_cap",
            "rolling_7d_cap",
            "monthly_cap",
            "credits_per_dispatch",
        ] {
            // 0 rejected with ValidationError::ZeroCap and exit code 2.
            let zero_err = UserConfig::from_toml_str(&command_config(&format!(
                "argv = [\"claude\"]\n{field} = 0\n"
            )))
            .unwrap_err();
            assert_eq!(zero_err.exit_code(), 2);
            assert!(
                matches!(
                    zero_err,
                    ConfigError::Validation(ValidationError::ZeroCap { field: ref f })
                        if f == &format!("profiles.test.{field}")
                ),
                "field={field}, err={zero_err:?}"
            );

            // 1 and 1_000_000 accepted.
            for ok_val in [1u32, MAX_QUOTA_CAP] {
                assert!(
                    UserConfig::from_toml_str(&command_config(&format!(
                        "argv = [\"claude\"]\n{field} = {ok_val}\n"
                    )))
                    .is_ok(),
                    "expected {field}={ok_val} to pass"
                );
            }

            // 1_000_001 rejected with CapTooLarge and exit code 2.
            let over_err = UserConfig::from_toml_str(&command_config(&format!(
                "argv = [\"claude\"]\n{field} = 1000001\n"
            )))
            .unwrap_err();
            assert_eq!(over_err.exit_code(), 2);
            assert!(matches!(
                over_err,
                ConfigError::Validation(ValidationError::CapTooLarge {
                    value: 1_000_001,
                    max: 1_000_000,
                    ..
                })
            ));
        }
    }

    #[test]
    fn cooldown_and_timeout_bounds_are_enforced() {
        assert!(
            UserConfig::from_toml_str(&command_config(
                "argv = [\"claude\"]\ncooldown_minutes_fallback = 1\ntimeout_seconds = 1\n"
            ))
            .is_ok()
        );
        assert!(
            UserConfig::from_toml_str(&command_config(
                "argv = [\"claude\"]\ncooldown_minutes_fallback = 1440\ntimeout_seconds = 7200\n"
            ))
            .is_ok()
        );

        for bad_cd in [0u64, 1_441] {
            let err = UserConfig::from_toml_str(&command_config(&format!(
                "argv = [\"claude\"]\ncooldown_minutes_fallback = {bad_cd}\n"
            )))
            .unwrap_err();
            assert!(matches!(
                err,
                ConfigError::Validation(ValidationError::InvalidCooldownRange { .. })
            ));
        }

        for bad_to in [0u64, 7_201] {
            let err = UserConfig::from_toml_str(&command_config(&format!(
                "argv = [\"claude\"]\ntimeout_seconds = {bad_to}\n"
            )))
            .unwrap_err();
            assert!(matches!(
                err,
                ConfigError::Validation(ValidationError::InvalidTimeoutRange { .. })
            ));
        }
    }

    #[test]
    fn env_var_names_are_validated_without_echoing_secret_values() {
        for valid in ["API_KEY", "_PRIVATE_1", "A", "ANTHROPIC_API_KEY"] {
            assert!(is_valid_env_var_name(valid), "expected valid: {valid}");
        }
        for invalid in [
            "",
            "1_STARTS_WITH_DIGIT",
            "lowercase",
            "HAS-DASH",
            "HAS SPACE",
            "KEY=VALUE",
            "sk-ant-api03-secret",
        ] {
            assert!(
                !is_valid_env_var_name(invalid),
                "expected invalid: {invalid}"
            );
        }

        let sentinel = "sk-ant-sentinel-do-not-echo-999";
        let err = UserConfig::from_toml_str(&command_config(&format!(
            "argv = [\"claude\"]\napi_key_env = \"{sentinel}\"\n"
        )))
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            err,
            ConfigError::Validation(ValidationError::InvalidEnvVarName { .. })
        ));
        let rendered = format!("{err} | {err:?}");
        assert!(!rendered.contains(sentinel));

        let err_pass = UserConfig::from_toml_str(&command_config(&format!(
            "argv = [\"claude\"]\nenv_passthrough = [\"{sentinel}\"]\n"
        )))
        .unwrap_err();
        assert!(!format!("{err_pass} | {err_pass:?}").contains(sentinel));
    }

    #[test]
    fn command_specific_and_user_level_invariants_are_enforced() {
        let zero_exit = UserConfig::from_toml_str(&command_config(
            "argv = [\"claude\"]\nrate_limit_exit_codes = [0]\n",
        ))
        .unwrap_err();
        assert!(matches!(
            zero_exit,
            ConfigError::Validation(ValidationError::ZeroRateLimitExitCode { .. })
        ));

        let empty_pat = UserConfig::from_toml_str(&command_config(
            "argv = [\"claude\"]\nrate_limit_patterns = [\"  \"]\n",
        ))
        .unwrap_err();
        assert!(matches!(
            empty_pat,
            ConfigError::Validation(ValidationError::EmptyRateLimitPattern { .. })
        ));

        let zero_stdin = UserConfig::from_toml_str(&command_config(
            "argv = [\"claude\"]\nmax_stdin_bytes = 0\n",
        ))
        .unwrap_err();
        assert!(matches!(
            zero_stdin,
            ConfigError::Validation(ValidationError::InvalidMaxStdinBytes { .. })
        ));

        for bad_state in [
            "",
            "local-state.json",
            "./state.json",
            "~/x.json",
            "/",
            "/var/tmp/",
            "/var/tmp/.",
            "/var/tmp/..",
        ] {
            let err = UserConfig::from_toml_str(&format!(
                "schema_version = 1\nstate_file = \"{bad_state}\"\n"
            ))
            .unwrap_err();
            assert_eq!(err.exit_code(), 2, "state_file={bad_state:?}");
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidStateFilePath)
                ),
                "state_file={bad_state:?}, err={err:?}"
            );
        }

        #[cfg(not(windows))]
        assert!(
            UserConfig::from_toml_str("schema_version = 1\nstate_file = \"/var/tmp/sc.json\"\n")
                .is_ok()
        );

        #[cfg(windows)]
        assert!(
            UserConfig::from_toml_str(
                "schema_version = 1\nstate_file = \"C:\\\\secondchair\\\\state.json\"\n"
            )
            .is_ok()
        );

        for bad_argv in [
            "[\"bash\\u0000\"]",
            "[\"claude\", \"arg\\u0000\"]",
            "[\" claude \"]",
        ] {
            let err = UserConfig::from_toml_str(&command_config(&format!("argv = {bad_argv}\n")))
                .unwrap_err();
            assert_eq!(err.exit_code(), 2, "argv={bad_argv}");
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidArgv { .. })
                ),
                "argv={bad_argv}, err={err:?}"
            );
        }

        let bad_version = UserConfig::from_toml_str("schema_version = 99\n").unwrap_err();
        assert!(matches!(
            bad_version,
            ConfigError::Validation(ValidationError::UnsupportedSchemaVersion {
                found: 99,
                expected: 1
            })
        ));

        let unknown_default =
            UserConfig::from_toml_str("schema_version = 1\ndefault_order = [\"missing\"]\n")
                .unwrap_err();
        assert!(matches!(
            unknown_default,
            ConfigError::Validation(ValidationError::UnknownProfile { .. })
        ));

        let dup_default = UserConfig::from_toml_str(
            "schema_version = 1\ndefault_order = [\"a\", \"a\"]\n[profiles.a]\nkind = \"coderabbit-cli\"\nbucket = \"b\"\n",
        )
        .unwrap_err();
        assert!(matches!(
            dup_default,
            ConfigError::Validation(ValidationError::DuplicateProfileInOrder { .. })
        ));
    }

    #[test]
    fn shared_bucket_profiles_must_agree_on_window_caps_and_reset_day() {
        // Matching bucket caps/reset_day with distinct credits_per_dispatch and timeout is allowed.
        let compatible = r#"
schema_version = 1

[profiles.fast]
kind = "command"
bucket = "shared"
argv = ["claude"]
hourly_cap = 5
rolling_7d_cap = 50
monthly_cap = 100
reset_day = 15
credits_per_dispatch = 1
timeout_seconds = 60

[profiles.deep]
kind = "command"
bucket = "shared"
argv = ["claude"]
hourly_cap = 5
rolling_7d_cap = 50
monthly_cap = 100
reset_day = 15
credits_per_dispatch = 3
timeout_seconds = 900
"#;
        assert!(UserConfig::from_toml_str(compatible).is_ok());

        for (expected_field, extra_a, extra_b) in [
            (
                "reset_day",
                "monthly_cap = 1\nreset_day = 1",
                "monthly_cap = 1\nreset_day = 15",
            ),
            ("monthly_cap", "monthly_cap = 1", ""),
            ("monthly_cap", "monthly_cap = 1", "monthly_cap = 5"),
            ("hourly_cap", "hourly_cap = 3", "hourly_cap = 5"),
            ("rolling_7d_cap", "rolling_7d_cap = 10", ""),
        ] {
            let toml = format!(
                "schema_version = 1\n\
                 [profiles.alpha]\nkind = \"command\"\nbucket = \"shared\"\nargv = [\"claude\"]\n{extra_a}\n\
                 [profiles.beta]\nkind = \"command\"\nbucket = \"shared\"\nargv = [\"claude\"]\n{extra_b}\n"
            );
            let err = UserConfig::from_toml_str(&toml).unwrap_err();
            assert_eq!(err.exit_code(), 2, "expected exit 2 for {expected_field}");
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::IncompatibleBucketQuota {
                        ref bucket,
                        ref first_profile,
                        ref second_profile,
                        field,
                    }) if bucket.as_str() == "shared"
                        && first_profile.as_str() == "alpha"
                        && second_profile.as_str() == "beta"
                        && field == expected_field
                ),
                "unexpected error for {expected_field}: {err:?}"
            );
        }
    }

    #[test]
    fn agy_cli_validation_inference_rounding_redaction_and_shared_bucket_checks() {
        use crate::config::{AgyQuotaGroup, AgyToolPermissions, AgyUsageCheckMode};

        // Valid inference, rounding (0.29 -> 2900 bps, not 2899), and Debug redaction.
        let valid = r#"
schema_version = 1
default_order = ["agy-claude", "agy-gemini"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "/opt/secret-bin/agy"
model = "claude-sonnet-5-5-high"
min_remaining_fraction = 0.29
allow_permissions = ["command(cargo test)", "read_url(secret-internal.example)"]
prompt = "secret custom prompt text"
api_key_env = "AGY_SECRET_VAR"
env_passthrough = ["MY_PROXY_VAR"]

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
model = "gemini-4-neon-high"
usage_check = "off"
tool_permissions = "read_only"
"#;
        let cfg = UserConfig::from_toml_str(valid).unwrap();
        let LocalProfileConfig::AgyCli(ref claude) = cfg.profiles["agy-claude"] else {
            panic!("expected agy-cli profile");
        };
        assert_eq!(claude.quota_group, AgyQuotaGroup::ThirdParty);
        assert_eq!(claude.min_remaining_bps, 2900);
        assert_eq!(claude.usage_check, AgyUsageCheckMode::Required);
        assert_eq!(claude.tool_permissions, AgyToolPermissions::Sandbox);
        assert_eq!(claude.allow_permissions.len(), 2);
        let debug_str = format!("{claude:?}");
        assert!(!debug_str.contains("/opt/secret-bin/agy"));
        assert!(!debug_str.contains("secret custom prompt text"));
        assert!(!debug_str.contains("AGY_SECRET_VAR"));
        assert!(!debug_str.contains("MY_PROXY_VAR"));
        assert!(!debug_str.contains("secret-internal.example"));
        assert!(!debug_str.contains("command(cargo test)"));

        let LocalProfileConfig::AgyCli(ref gemini) = cfg.profiles["agy-gemini"] else {
            panic!("expected agy-cli profile");
        };
        assert_eq!(gemini.quota_group, AgyQuotaGroup::Gemini);
        assert_eq!(gemini.min_remaining_bps, 0);
        assert_eq!(gemini.usage_check, AgyUsageCheckMode::Off);
        assert_eq!(gemini.tool_permissions, AgyToolPermissions::ReadOnly);

        let permissive_cfg = UserConfig::from_toml_str(
            r#"
schema_version = 1
[profiles.p]
kind = "agy-cli"
bucket = "agy-p"
model = "claude-sonnet-5-5-high"
tool_permissions = "permissive"
"#,
        )
        .unwrap();
        let LocalProfileConfig::AgyCli(ref p_prof) = permissive_cfg.profiles["p"] else {
            panic!("expected agy-cli profile");
        };
        assert_eq!(p_prof.tool_permissions, AgyToolPermissions::Permissive);

        // Invalid allow_permissions entries fail without echoing raw sentinel values.
        for bad in [
            "",
            "   ",
            " command(git)",
            "command(git) ",
            "command(secret-sentinel\nrm)",
        ] {
            let err = UserConfig::from_toml_str(&format!(
                "schema_version = 1\n[profiles.a]\nkind = \"agy-cli\"\nbucket = \"b\"\nmodel = \"claude-sonnet-5-5-high\"\nallow_permissions = [{bad:?}]\n"
            ))
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidAgyAllowPermission { .. })
                ),
                "expected InvalidAgyAllowPermission for {bad:?}, got {err:?}"
            );
            assert!(
                !err.to_string().contains("secret-sentinel"),
                "raw allow_permissions value leaked: {err}"
            );
        }

        // Direct validation checks for control characters (NUL / BEL).
        for bad_ctrl in [
            "command(secret-sentinel\0x)",
            "command(secret-sentinel\x07x)",
        ] {
            let mut ctrl_cfg = permissive_cfg.clone();
            if let Some(LocalProfileConfig::AgyCli(p)) = ctrl_cfg
                .profiles
                .get_mut(&ProviderName::try_from("p").unwrap())
            {
                p.allow_permissions = vec![bad_ctrl.to_owned()];
            }
            let ctrl_err = ctrl_cfg.validate().unwrap_err();
            assert!(matches!(
                ctrl_err,
                ValidationError::InvalidAgyAllowPermission { .. }
            ));
            assert!(!ctrl_err.to_string().contains("secret-sentinel"));
        }

        // Unrecognized model prefix requires explicit quota_group.
        let uninferred = UserConfig::from_toml_str(
            r#"
schema_version = 1
[profiles.a]
kind = "agy-cli"
bucket = "agy-x"
model = "custom-model-v1"
"#,
        )
        .unwrap_err();
        assert!(matches!(
            uninferred,
            ConfigError::Validation(ValidationError::UninferredAgyQuotaGroup { .. })
        ));

        // Explicit quota_group allows unrecognized model prefix.
        assert!(
            UserConfig::from_toml_str(
                r#"
schema_version = 1
[profiles.a]
kind = "agy-cli"
bucket = "agy-x"
model = "custom-model-v1"
quota_group = "third_party"
"#,
            )
            .is_ok()
        );

        // Invalid min_remaining_fraction bounds (including 0.99999 rounding to 10_000).
        for bad in ["-0.01", "1.0", "1.5", "0.99999", "nan", "inf"] {
            let err = UserConfig::from_toml_str(&format!(
                "schema_version = 1\n[profiles.a]\nkind = \"agy-cli\"\nbucket = \"b\"\nmodel = \"claude-sonnet-5-5-high\"\nmin_remaining_fraction = {bad}\n"
            ))
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidMinRemainingFraction { .. })
                ),
                "expected InvalidMinRemainingFraction for {bad}, got {err:?}"
            );
        }

        // Forbidden shell in binary, leading `-` in model, leading `/` in prompt.
        let shell_err = UserConfig::from_toml_str(
            r#"
schema_version = 1
[profiles.a]
kind = "agy-cli"
bucket = "b"
binary = "/bin/sh"
model = "claude-sonnet-5-5-high"
"#,
        )
        .unwrap_err();
        assert!(matches!(
            shell_err,
            ConfigError::Validation(ValidationError::ShellCommandForbidden { .. })
        ));

        for bad_model in [
            "",
            "--flag",
            " claude-sonnet-5-5-high",
            "claude opus",
            "claude\nopus",
        ] {
            // Invalid models must fail with InvalidAgyModel even when quota_group is omitted.
            let toml_inferred = format!(
                "schema_version = 1\n[profiles.a]\nkind = \"agy-cli\"\nbucket = \"b\"\nmodel = {bad_model:?}\n"
            );
            let err = UserConfig::from_toml_str(&toml_inferred).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidAgyModel { .. })
                ),
                "expected InvalidAgyModel (without quota_group) for {bad_model:?}, got {err:?}"
            );

            let toml_explicit = format!(
                "schema_version = 1\n[profiles.a]\nkind = \"agy-cli\"\nbucket = \"b\"\nquota_group = \"third_party\"\nmodel = {bad_model:?}\n"
            );
            let err = UserConfig::from_toml_str(&toml_explicit).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidAgyModel { .. })
                ),
                "expected InvalidAgyModel (with quota_group) for {bad_model:?}, got {err:?}"
            );
        }

        for bad_prompt in ["", "   ", "/model foo", "  /plan review"] {
            let toml = format!(
                "schema_version = 1\n[profiles.a]\nkind = \"agy-cli\"\nbucket = \"b\"\nmodel = \"claude-sonnet-5-5-high\"\nprompt = {bad_prompt:?}\n"
            );
            let err = UserConfig::from_toml_str(&toml).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidAgyPrompt { .. })
                ),
                "expected InvalidAgyPrompt for {bad_prompt:?}, got {err:?}"
            );
        }

        // Shared-bucket conflict between two agy-cli profiles is caught even when
        // an alphabetically earlier `command` profile shares the same bucket.
        for (expected_field, extra_b, extra_c) in [
            (
                "quota_group",
                r#"model = "claude-sonnet-5-5-high""#,
                r#"model = "gemini-4-neon-high""#,
            ),
            (
                "min_remaining_fraction",
                r#"model = "claude-opus-5-5-high"
min_remaining_fraction = 0.30"#,
                r#"model = "claude-sonnet-5-5-high"
min_remaining_fraction = 0.05"#,
            ),
            (
                "usage_check",
                r#"model = "claude-opus-5-5-high"
usage_check = "required""#,
                r#"model = "claude-sonnet-5-5-high"
usage_check = "off""#,
            ),
        ] {
            let toml = format!(
                "schema_version = 1\n\
                 [profiles.aaa-cmd]\nkind = \"command\"\nbucket = \"shared\"\nargv = [\"codex\"]\n\
                 [profiles.bbb-agy]\nkind = \"agy-cli\"\nbucket = \"shared\"\n{extra_b}\n\
                 [profiles.ccc-agy]\nkind = \"agy-cli\"\nbucket = \"shared\"\n{extra_c}\n"
            );
            let err = UserConfig::from_toml_str(&toml).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::IncompatibleBucketQuota {
                        ref bucket,
                        ref first_profile,
                        ref second_profile,
                        field,
                    }) if bucket.as_str() == "shared"
                        && first_profile.as_str() == "bbb-agy"
                        && second_profile.as_str() == "ccc-agy"
                        && field == expected_field
                ),
                "expected IncompatibleBucketQuota({expected_field}), got {err:?}"
            );
        }
    }
}
