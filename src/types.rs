//! Validated domain newtypes and shared enums.

use std::borrow::Borrow;
use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;

/// Upper bound for all `NonZeroU32` quota caps and `credits_per_dispatch`.
pub const MAX_QUOTA_CAP: u32 = 1_000_000;

/// Minimum allowed fallback cooldown duration in minutes.
pub const MIN_COOLDOWN_MINUTES: u64 = 1;

/// Maximum allowed fallback cooldown duration in minutes (24 hours).
pub const MAX_COOLDOWN_MINUTES: u64 = 1_440;

const MAX_IDENTIFIER_LEN: usize = 63;

fn is_valid_slug_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= MAX_IDENTIFIER_LEN
        && value != "none"
        && matches!(first, b'a'..=b'z' | b'0'..=b'9')
        && rest
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Validated repository slug of the form `owner/name`.
///
/// Each segment matches `[A-Za-z0-9._-]+` and rejects `.` and `..`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct RepoSlug(String);

impl RepoSlug {
    /// Returns the full `owner/name` string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the `owner` segment before `/`.
    #[must_use]
    pub fn owner(&self) -> &str {
        self.0
            .split_once('/')
            .expect("validated RepoSlug contains '/'")
            .0
    }

    /// Returns the repository `name` segment after `/`.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0
            .split_once('/')
            .expect("validated RepoSlug contains '/'")
            .1
    }
}

impl TryFrom<String> for RepoSlug {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let Some((owner, name)) = value.split_once('/') else {
            return Err(ValidationError::InvalidRepoSlug(value));
        };
        if !name.contains('/') && is_valid_slug_segment(owner) && is_valid_slug_segment(name) {
            Ok(Self(value))
        } else {
            Err(ValidationError::InvalidRepoSlug(value))
        }
    }
}

impl TryFrom<&str> for RepoSlug {
    type Error = ValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl FromStr for RepoSlug {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl AsRef<str> for RepoSlug {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for RepoSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Git commit SHA (40 or 64 lowercase ASCII hexadecimal characters).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct CommitSha(String);

impl CommitSha {
    /// Returns the full lowercase hex SHA.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the leading 8 lowercase hex characters.
    #[must_use]
    pub fn short(&self) -> &str {
        &self.0[..8]
    }
}

impl TryFrom<String> for CommitSha {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if matches!(value.len(), 40 | 64)
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            Ok(Self(value))
        } else {
            Err(ValidationError::InvalidSha(value))
        }
    }
}

impl TryFrom<&str> for CommitSha {
    type Error = ValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl FromStr for CommitSha {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl AsRef<str> for CommitSha {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for CommitSha {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated non-zero pull request number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PrNumber(NonZeroU64);

impl PrNumber {
    /// Wraps a [`NonZeroU64`] as a [`PrNumber`].
    #[must_use]
    pub const fn new(value: NonZeroU64) -> Self {
        Self(value)
    }

    /// Returns the underlying positive integer value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl From<NonZeroU64> for PrNumber {
    fn from(value: NonZeroU64) -> Self {
        Self(value)
    }
}

impl TryFrom<u64> for PrNumber {
    type Error = ValidationError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or_else(|| ValidationError::InvalidPrNumber(value.to_string()))
    }
}

impl FromStr for PrNumber {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<NonZeroU64>()
            .map(Self)
            .map_err(|_| ValidationError::InvalidPrNumber(s.to_owned()))
    }
}

impl fmt::Display for PrNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Validated provider or local profile identifier (`^[a-z0-9][a-z0-9_-]{0,62}$`, excluding `"none"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ProviderName(String);

impl ProviderName {
    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProviderName {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if is_valid_identifier(&value) {
            Ok(Self(value))
        } else {
            Err(ValidationError::InvalidProviderName(value))
        }
    }
}

impl TryFrom<&str> for ProviderName {
    type Error = ValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl FromStr for ProviderName {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl AsRef<str> for ProviderName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for ProviderName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ProviderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated stable local quota bucket identifier.
///
/// Shares syntax with [`ProviderName`] (`^[a-z0-9][a-z0-9_-]{0,62}$`, excluding
/// `"none"`) while remaining a distinct type so bucket accounting stays
/// decoupled from repository-defined provider names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct BucketId(String);

impl BucketId {
    /// Returns the bucket identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for BucketId {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if is_valid_identifier(&value) {
            Ok(Self(value))
        } else {
            Err(ValidationError::InvalidBucketId(value))
        }
    }
}

impl TryFrom<&str> for BucketId {
    type Error = ValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}

impl FromStr for BucketId {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl AsRef<str> for BucketId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for BucketId {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for BucketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated UTC monthly billing reset day (`1..=28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8")]
pub struct ResetDay(u8);

impl ResetDay {
    /// Constructs a [`ResetDay`] if `day` is within `1..=28`.
    pub fn new(day: u8) -> Result<Self, ValidationError> {
        if (1..=28).contains(&day) {
            Ok(Self(day))
        } else {
            Err(ValidationError::InvalidResetDay(day.to_string()))
        }
    }

    /// Returns the day of month (`1..=28`).
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl Default for ResetDay {
    fn default() -> Self {
        Self(1)
    }
}

impl TryFrom<u8> for ResetDay {
    type Error = ValidationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl FromStr for ResetDay {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let day = s
            .parse::<u8>()
            .map_err(|_| ValidationError::InvalidResetDay(s.to_owned()))?;
        Self::new(day)
    }
}

impl fmt::Display for ResetDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Review provider adapter kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderKind {
    #[serde(rename = "coderabbit")]
    CodeRabbit,
    #[serde(rename = "coderabbit-cli")]
    CodeRabbitCli,
    #[serde(rename = "agy-cli")]
    AgyCli,
    #[serde(rename = "codex-cli")]
    CodexCli,
    #[serde(rename = "greptile-cli")]
    GreptileCli,
    #[serde(rename = "cubic-cli")]
    CubicCli,
    Greptile,
    Cubic,
    Sourcery,
    Command,
}

impl ProviderKind {
    /// Returns the canonical wire/CLI label for this provider kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CodeRabbit => "coderabbit",
            Self::CodeRabbitCli => "coderabbit-cli",
            Self::AgyCli => "agy-cli",
            Self::CodexCli => "codex-cli",
            Self::GreptileCli => "greptile-cli",
            Self::CubicCli => "cubic-cli",
            Self::Greptile => "greptile",
            Self::Cubic => "cubic",
            Self::Sourcery => "sourcery",
            Self::Command => "command",
        }
    }

    /// Returns `true` for provider kinds executed locally via subprocess profiles.
    #[must_use]
    pub const fn is_local(self) -> bool {
        matches!(
            self,
            Self::CodeRabbitCli
                | Self::AgyCli
                | Self::CodexCli
                | Self::GreptileCli
                | Self::CubicCli
                | Self::Command
        )
    }
}

/// Scope of an observed rate limit or quota exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitScope {
    RollingWindow,
    FairUse,
    BillingCycle,
}

/// Classification of an active cooldown breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CooldownKind {
    RateLimit,
    Timeout,
}

/// How a remote PR review adapter triggers a review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerMode {
    Comment,
    Api,
}

/// Scope of an immediate rate-limit cooldown breaker.
///
/// Applies strictly to [`CooldownKind::RateLimit`]. Timeout health and
/// [`LimitScope::BillingCycle`] breakers remain provider-wide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BreakerScope {
    #[default]
    #[serde(rename = "provider")]
    Provider,
    /// Applies ONLY to `CooldownKind::RateLimit`. `Timeout` health and `BillingCycle` stay provider-wide.
    #[serde(rename = "provider+author")]
    ProviderAuthor,
}

/// Lifecycle state of an active remote PR dispatch receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStatus {
    /// Persisted BEFORE invoking the vendor API/comment POST.
    Submitting,
    /// Vendor accepted the dispatch (comment ID or remote review ID recorded).
    Pending,
    /// POST returned an ambiguous error/timeout; reconcile resolves without auto-cascading.
    Unconfirmed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct Wrap<T> {
        value: T,
    }

    #[test]
    fn repo_slug_validation_and_accessors() {
        let slug: RepoSlug = "octo-Org_1/second.chair-2".parse().unwrap();
        assert_eq!(slug.as_str(), "octo-Org_1/second.chair-2");
        assert_eq!(slug.owner(), "octo-Org_1");
        assert_eq!(slug.name(), "second.chair-2");

        for valid in ["a/b", ".hidden/repo", "owner/..repo", "owner/repo."] {
            assert!(valid.parse::<RepoSlug>().is_ok(), "expected valid: {valid}");
        }

        for invalid in [
            "",
            "noslash",
            "/name",
            "owner/",
            "/",
            "a/b/c",
            "./repo",
            "../repo",
            "owner/.",
            "owner/..",
            "../..",
            "owner/repo name",
            "owner/repo?x=1",
            "owner/repo#frag",
            "owner\\repo",
            "owner/résumé",
        ] {
            assert!(
                invalid.parse::<RepoSlug>().is_err(),
                "expected invalid: {invalid}"
            );
        }
    }

    #[test]
    fn commit_sha_accepts_only_40_or_64_lowercase_hex() {
        let sha1 = "0123456789abcdef0123456789abcdef01234567";
        let parsed: CommitSha = sha1.parse().unwrap();
        assert_eq!(parsed.as_str(), sha1);
        assert_eq!(parsed.short(), "01234567");

        let sha256 = "a".repeat(64);
        assert!(sha256.parse::<CommitSha>().is_ok());

        for invalid in [
            String::new(),
            "01234567".to_owned(),
            "a".repeat(39),
            "a".repeat(41),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(40),
            format!("{}G", "a".repeat(39)),
            format!("{} ", "a".repeat(39)),
        ] {
            assert!(
                invalid.parse::<CommitSha>().is_err(),
                "expected invalid SHA: {invalid:?}"
            );
        }
    }

    #[test]
    fn pr_number_rejects_zero() {
        assert_eq!("128".parse::<PrNumber>().unwrap().get(), 128);
        assert_eq!(PrNumber::try_from(1u64).unwrap().get(), 1);
        assert!(PrNumber::try_from(0u64).is_err());
        assert!("0".parse::<PrNumber>().is_err());
        assert!("-1".parse::<PrNumber>().is_err());
        assert!("abc".parse::<PrNumber>().is_err());
        assert!(toml::from_str::<Wrap<PrNumber>>("value = 0").is_err());
        assert_eq!(
            toml::from_str::<Wrap<PrNumber>>("value = 42")
                .unwrap()
                .value
                .get(),
            42
        );
    }

    #[test]
    fn provider_name_and_bucket_id_enforce_syntax_and_exclude_none() {
        let max_len = "a".repeat(63);
        let too_long = "a".repeat(64);

        for valid in [
            "a",
            "0",
            "coderabbit-cli",
            "claude_personal_2",
            "none2",
            "a-none",
            max_len.as_str(),
        ] {
            assert!(valid.parse::<ProviderName>().is_ok(), "valid: {valid}");
            assert!(valid.parse::<BucketId>().is_ok(), "valid: {valid}");
        }

        for invalid in [
            "",
            "none",
            "None",
            "CodeRabbit",
            "-leading",
            "_leading",
            "has.dot",
            "has space",
            "has/slash",
            "../escape",
            too_long.as_str(),
        ] {
            assert!(
                matches!(
                    invalid.parse::<ProviderName>(),
                    Err(ValidationError::InvalidProviderName(_))
                ),
                "expected InvalidProviderName: {invalid:?}"
            );
            assert!(
                matches!(
                    invalid.parse::<BucketId>(),
                    Err(ValidationError::InvalidBucketId(_))
                ),
                "expected InvalidBucketId: {invalid:?}"
            );
        }
    }

    #[test]
    fn reset_day_accepts_1_through_28_only() {
        assert_eq!(ResetDay::default().get(), 1);
        for day in 1..=28 {
            assert_eq!(ResetDay::new(day).unwrap().get(), day);
        }
        assert!(matches!(
            ResetDay::new(0),
            Err(ValidationError::InvalidResetDay(ref s)) if s == "0"
        ));
        assert!(matches!(
            ResetDay::new(29),
            Err(ValidationError::InvalidResetDay(ref s)) if s == "29"
        ));
        assert!(matches!(
            ResetDay::new(255),
            Err(ValidationError::InvalidResetDay(ref s)) if s == "255"
        ));
        for bad in ["0", "29", "256", "-1", "abc", ""] {
            assert!(
                matches!(
                    bad.parse::<ResetDay>(),
                    Err(ValidationError::InvalidResetDay(ref s)) if s == bad
                ),
                "expected InvalidResetDay({bad:?})"
            );
        }
        assert!(toml::from_str::<Wrap<ResetDay>>("value = 0").is_err());
        assert!(toml::from_str::<Wrap<ResetDay>>("value = 29").is_err());
        assert_eq!(
            toml::from_str::<Wrap<ResetDay>>("value = 28")
                .unwrap()
                .value
                .get(),
            28
        );
    }

    #[test]
    fn provider_kind_and_shared_enums_serialize_as_specified() {
        let cases = [
            (ProviderKind::CodeRabbit, "coderabbit", false),
            (ProviderKind::CodeRabbitCli, "coderabbit-cli", true),
            (ProviderKind::AgyCli, "agy-cli", true),
            (ProviderKind::CodexCli, "codex-cli", true),
            (ProviderKind::GreptileCli, "greptile-cli", true),
            (ProviderKind::CubicCli, "cubic-cli", true),
            (ProviderKind::Greptile, "greptile", false),
            (ProviderKind::Cubic, "cubic", false),
            (ProviderKind::Sourcery, "sourcery", false),
            (ProviderKind::Command, "command", true),
        ];
        for (kind, wire, is_local) in cases {
            assert_eq!(kind.as_str(), wire);
            assert_eq!(kind.is_local(), is_local);
            let serialized = toml::to_string(&Wrap { value: kind }).unwrap();
            assert_eq!(serialized.trim(), format!("value = \"{wire}\""));
            let parsed: Wrap<ProviderKind> = toml::from_str(&serialized).unwrap();
            assert_eq!(parsed.value, kind);
        }

        for (scope, wire) in [
            (LimitScope::RollingWindow, "rolling_window"),
            (LimitScope::FairUse, "fair_use"),
            (LimitScope::BillingCycle, "billing_cycle"),
        ] {
            let serialized = toml::to_string(&Wrap { value: scope }).unwrap();
            assert_eq!(serialized.trim(), format!("value = \"{wire}\""));
        }

        for (kind, wire) in [
            (CooldownKind::RateLimit, "rate_limit"),
            (CooldownKind::Timeout, "timeout"),
        ] {
            let serialized = toml::to_string(&Wrap { value: kind }).unwrap();
            assert_eq!(serialized.trim(), format!("value = \"{wire}\""));
        }

        for (mode, wire) in [(TriggerMode::Comment, "comment"), (TriggerMode::Api, "api")] {
            let serialized = toml::to_string(&Wrap { value: mode }).unwrap();
            assert_eq!(serialized.trim(), format!("value = \"{wire}\""));
            assert_eq!(serde_json::to_string(&mode).unwrap(), format!("\"{wire}\""));
            assert_eq!(
                serde_json::from_str::<TriggerMode>(&format!("\"{wire}\"")).unwrap(),
                mode
            );
        }

        assert_eq!(BreakerScope::default(), BreakerScope::Provider);
        for (scope, wire) in [
            (BreakerScope::Provider, "provider"),
            (BreakerScope::ProviderAuthor, "provider+author"),
        ] {
            let serialized = toml::to_string(&Wrap { value: scope }).unwrap();
            assert_eq!(serialized.trim(), format!("value = \"{wire}\""));
            assert_eq!(
                serde_json::to_string(&scope).unwrap(),
                format!("\"{wire}\"")
            );
            assert_eq!(
                serde_json::from_str::<BreakerScope>(&format!("\"{wire}\"")).unwrap(),
                scope
            );
        }

        for (status, wire) in [
            (AttemptStatus::Submitting, "submitting"),
            (AttemptStatus::Pending, "pending"),
            (AttemptStatus::Unconfirmed, "unconfirmed"),
        ] {
            let serialized = toml::to_string(&Wrap { value: status }).unwrap();
            assert_eq!(serialized.trim(), format!("value = \"{wire}\""));
            assert_eq!(
                serde_json::to_string(&status).unwrap(),
                format!("\"{wire}\"")
            );
            assert_eq!(
                serde_json::from_str::<AttemptStatus>(&format!("\"{wire}\"")).unwrap(),
                status
            );
        }
    }
}
