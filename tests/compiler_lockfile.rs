//! Integration tests for Slice 3.1: additive M3 `.secondchair.toml` sections,
//! deep-merge, deterministic rule IDs, `VendorConfigKind` deduplication, and
//! `.secondchair/sync.lock` overwrite/symlink-safe atomic writes.

use std::collections::BTreeSet;
use std::error::Error as _;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use secondchair::clock::Clock;
use secondchair::compiler::lockfile::{
    SYNC_LOCK_RELATIVE_PATH, SYNC_LOCK_SCHEMA_VERSION, SyncLockfile, apply_targets,
    apply_targets_with_hook_for_tests, check_targets, is_valid_sha256_digest, sha256_digest,
};
use secondchair::compiler::merge::{
    MAX_RULE_ID_LEN, deep_merge_map, deep_merge_value, is_valid_rule_id, resolve_rule_ids,
    slugify_rule_name,
};
use secondchair::compiler::{
    PlannedTarget, SyncApplyOptions, SyncDiffStatus, SyncPlan, VendorConfigKind, apply_sync,
    check_sync, collect_vendor_config_kinds, diff_sync, vendor_config_kind,
};
use secondchair::config::{
    ClaudeReviewMdMode, DEFAULT_CODERABBIT_SCHEMA_VERSION, RepoConfig, RepoSyncConfig,
    ReviewVerbosity, RuleSeverity, UserConfig, resolve_local_profiles,
};
use secondchair::error::{ConfigError, SyncError, ValidationError, exit_code};
use secondchair::types::ProviderKind;
use serde_json::{Map, Value, json};
use tempfile::tempdir;

struct FixedClock(i64);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.0, 0).expect("valid unix timestamp")
    }
}

fn target(vendor: VendorConfigKind, contents: &str) -> PlannedTarget {
    PlannedTarget {
        vendor,
        relative_path: vendor.relative_path().to_owned(),
        contents: contents.to_owned(),
    }
}

#[test]
fn v01_and_m2_repo_configs_without_m3_sections_parse_with_expected_defaults() {
    let legacy = r#"
schema_version = 1

[local]
profiles = ["coderabbit-cli"]

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true

[[providers]]
name = "greptile"
kind = "greptile"
enabled = true

[[providers]]
name = "cubic"
kind = "cubic"
enabled = false

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = false
"#;
    let cfg = RepoConfig::from_toml_str(legacy).unwrap();
    assert_eq!(cfg.review.language, None);
    assert_eq!(cfg.review.verbosity, ReviewVerbosity::Balanced);
    assert!(cfg.review.ignore.is_empty());
    assert_eq!(cfg.review.instructions, None);
    assert!(cfg.review.rules.is_empty());

    assert!(!cfg.triggers.vendor_native.auto_review);
    assert!(!cfg.triggers.vendor_native.incremental);
    assert!(!cfg.triggers.vendor_native.drafts);
    assert!(!cfg.triggers.vendor_native.rebase);

    assert!(cfg.sync.enabled);
    assert_eq!(cfg.sync.claude_review_md, ClaudeReviewMdMode::Auto);
    assert_eq!(
        cfg.sync.coderabbit_schema_version,
        DEFAULT_CODERABBIT_SCHEMA_VERSION
    );
    assert_eq!(cfg.sync.coderabbit_schema_version, 2);
    assert!(!cfg.sync.backup_on_force);

    assert_eq!(cfg.overrides.coderabbit, None);
    assert_eq!(cfg.overrides.greptile, None);
    assert_eq!(cfg.overrides.cubic, None);
    assert_eq!(cfg.overrides.sourcery, None);
    assert_eq!(cfg.overrides.claude, None);
}

#[test]
fn full_m3_repo_config_parses_and_redacts_debug_output() {
    let sentinel = "sk-sentinel-m3-never-leak-777";
    let toml = format!(
        r#"
schema_version = 1

[triggers.vendor_native]
auto_review = true
incremental = true
drafts = false
rebase = true

[review]
language = "en-US"
verbosity = "thorough"
ignore = ["dist/**", "target/**"]
instructions = "Focus on {sentinel}"

[[review.rules]]
id = "no-unchecked-sql-drops"
name = "No unchecked SQL drops"
instruction = "Flag DROP TABLE ({sentinel})"
paths = ["**/*.sql"]
exclude = ["tests/fixtures/**"]
severity = "high"

[[review.rules]]
name = "Check error handling"
instruction = "Never ignore errors."
severity = "low"

[sync]
enabled = false
claude_review_md = "always"
coderabbit_schema_version = 2
backup_on_force = true

[overrides.coderabbit.reviews]
collapse_walkthrough = true
cutoff = "2026-12-01T00:00:00Z"
note = "{sentinel}"
ratio = 0.75

[overrides.greptile]
custom = [1, 2, 3]

[overrides.cubic]
extra = "ok"

[overrides.sourcery]
enabled = true

[overrides.claude]
prepend = "Header {sentinel}"
append = "Footer {sentinel}"
"#
    );

    let cfg = RepoConfig::from_toml_str(&toml).unwrap();
    assert!(cfg.triggers.vendor_native.auto_review);
    assert!(cfg.triggers.vendor_native.incremental);
    assert!(!cfg.triggers.vendor_native.drafts);
    assert!(cfg.triggers.vendor_native.rebase);

    assert_eq!(cfg.review.language.as_deref(), Some("en-US"));
    assert_eq!(cfg.review.verbosity, ReviewVerbosity::Thorough);
    assert_eq!(cfg.review.ignore, vec!["dist/**", "target/**"]);
    assert_eq!(cfg.review.rules.len(), 2);
    assert_eq!(
        cfg.review.rules[0].id.as_deref(),
        Some("no-unchecked-sql-drops")
    );
    assert_eq!(cfg.review.rules[0].severity, RuleSeverity::High);
    assert_eq!(cfg.review.rules[1].id, None);
    assert_eq!(cfg.review.rules[1].severity, RuleSeverity::Low);
    assert!(cfg.review.rules[1].paths.is_empty());
    assert!(cfg.review.rules[1].exclude.is_empty());

    assert!(!cfg.sync.enabled);
    assert_eq!(cfg.sync.claude_review_md, ClaudeReviewMdMode::Always);
    assert_eq!(cfg.sync.coderabbit_schema_version, 2);
    assert!(cfg.sync.backup_on_force);

    let cr = cfg
        .overrides
        .table_for(VendorConfigKind::CodeRabbit)
        .unwrap();
    assert_eq!(cr["reviews"]["collapse_walkthrough"], json!(true));
    assert_eq!(cr["reviews"]["cutoff"], json!("2026-12-01T00:00:00Z"));
    assert_eq!(cr["reviews"]["ratio"], json!(0.75));
    assert_eq!(
        cfg.overrides.table_for(VendorConfigKind::Greptile).unwrap()["custom"],
        json!([1, 2, 3])
    );
    assert!(cfg.overrides.table_for(VendorConfigKind::Cubic).is_some());
    assert!(
        cfg.overrides
            .table_for(VendorConfigKind::Sourcery)
            .is_some()
    );
    assert!(cfg.overrides.table_for(VendorConfigKind::Claude).is_none());

    let claude = cfg.overrides.claude.as_ref().unwrap();
    assert_eq!(
        claude.prepend.as_deref(),
        Some(&*format!("Header {sentinel}"))
    );
    assert_eq!(
        claude.append.as_deref(),
        Some(&*format!("Footer {sentinel}"))
    );
    assert_eq!(claude.raw, None);

    let debug = format!("{cfg:?}");
    assert!(!debug.contains(sentinel), "Debug leaked sentinel: {debug}");
    assert!(debug.contains("no-unchecked-sql-drops"));

    let raw_only = RepoConfig::from_toml_str(
        "schema_version = 1\n[overrides.claude]\nraw = \"# Custom REVIEW.md\\n\"\n",
    )
    .unwrap();
    assert_eq!(
        raw_only.overrides.claude.as_ref().unwrap().raw.as_deref(),
        Some("# Custom REVIEW.md\n")
    );
}

#[test]
fn m3_config_rejects_invalid_overrides_datetimes_rule_ids_and_positional_arrays() {
    let sentinel = "SECRET_BAD_VALUE_999";

    // Unknown override vendor and unknown fields in `overrides.claude`.
    for bad in [
        format!("schema_version = 1\n[overrides.{sentinel}]\na = 1\n"),
        "schema_version = 1\n[overrides.unknown]\na = 1\n".to_owned(),
        format!("schema_version = 1\n[overrides.claude]\nextra = \"{sentinel}\"\n"),
        "schema_version = 1\n[review]\nunknown = true\n".to_owned(),
        "schema_version = 1\n[sync]\nunknown = true\n".to_owned(),
        "schema_version = 1\n[triggers.vendor_native]\nunknown = true\n".to_owned(),
        "schema_version = 1\n[review]\nverbosity = \"extreme\"\n".to_owned(),
        "schema_version = 1\n[sync]\nclaude_review_md = \"sometimes\"\n".to_owned(),
        "schema_version = 1\n[[review.rules]]\nname = \"A\"\ninstruction = \"B\"\nseverity = \"critical\"\n".to_owned(),
        // Missing required rule fields.
        "schema_version = 1\n[[review.rules]]\nname = \"A\"\ninstruction = \"B\"\n".to_owned(),
        // Positional arrays / non-table sections.
        "schema_version = 1\nreview = []\n".to_owned(),
        "schema_version = 1\n[[review]]\nlanguage = \"en\"\n".to_owned(),
        "schema_version = 1\nsync = []\n".to_owned(),
        "schema_version = 1\n[[sync]]\nenabled = true\n".to_owned(),
        "schema_version = 1\noverrides = []\n".to_owned(),
        "schema_version = 1\n[[overrides]]\n".to_owned(),
        "schema_version = 1\n[triggers]\nvendor_native = []\n".to_owned(),
        "schema_version = 1\n[review]\nrules = [[\"id\", \"name\", \"inst\", [], [], \"low\"]]\n".to_owned(),
        "schema_version = 1\n[overrides]\nclaude = []\n".to_owned(),
        "schema_version = 1\n[overrides]\nclaude = \"raw\"\n".to_owned(),
        "schema_version = 1\n[[overrides.claude]]\nraw = \"x\"\n".to_owned(),
    ] {
        let err = RepoConfig::from_toml_str(&bad).unwrap_err();
        assert_eq!(err.exit_code(), exit_code::USAGE_OR_VALIDATION, "bad={bad}");
        assert!(
            !format!("{err} | {err:?}").contains(sentinel),
            "leaked sentinel for bad={bad}: {err:?}"
        );
    }

    // Non-table structured override values.
    for (vendor, bad_val) in [
        ("coderabbit", "\"string\""),
        ("coderabbit", "42"),
        ("greptile", "[1, 2]"),
        ("cubic", "true"),
        ("sourcery", "2026-01-01"),
    ] {
        let toml = format!("schema_version = 1\n[overrides]\n{vendor} = {bad_val}\n");
        let err = RepoConfig::from_toml_str(&toml).unwrap_err();
        assert_eq!(err.exit_code(), 2, "toml={toml}");
        assert!(
            matches!(
                err,
                ConfigError::Validation(ValidationError::InvalidOverride { vendor: v, .. })
                    if v == vendor
            ),
            "toml={toml}, err={err:?}"
        );
    }

    // Array-of-tables for structured override vendor.
    let aot = "schema_version = 1\n[[overrides.coderabbit]]\na = 1\n";
    let err = RepoConfig::from_toml_str(aot).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::Validation(ValidationError::InvalidOverride {
            vendor: "coderabbit",
            ..
        })
    ));

    // Native TOML Datetime values in every position (top-level, nested, array) and form.
    for dt in [
        "2026-05-01T12:00:00Z",
        "2026-05-01T12:00:00",
        "2026-05-01",
        "12:00:00",
    ] {
        for toml in [
            format!("schema_version = 1\n[overrides.coderabbit]\nwhen = {dt}\n"),
            format!("schema_version = 1\n[overrides.greptile.nested]\nwhen = {dt}\n"),
            format!("schema_version = 1\n[overrides.cubic]\nlist = [{dt}]\n"),
        ] {
            let err = RepoConfig::from_toml_str(&toml).unwrap_err();
            assert_eq!(err.exit_code(), 2, "toml={toml}");
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidOverride { .. })
                ),
                "toml={toml}, err={err:?}"
            );
            assert!(err.to_string().contains("RFC 3339"), "err={err}");
        }
    }

    // Non-finite TOML floats rejected cleanly.
    for float_lit in ["nan", "inf", "-inf"] {
        let toml = format!("schema_version = 1\n[overrides.coderabbit]\nx = {float_lit}\n");
        let err = RepoConfig::from_toml_str(&toml).unwrap_err();
        assert_eq!(err.exit_code(), 2, "toml={toml}");
        assert!(matches!(
            err,
            ConfigError::Validation(ValidationError::InvalidOverride {
                vendor: "coderabbit",
                ..
            })
        ));
    }

    // `overrides.claude` `raw` mutually exclusive with `prepend` / `append`.
    for claude_body in [
        "raw = \"a\"\nprepend = \"b\"\n",
        "raw = \"a\"\nappend = \"c\"\n",
        "raw = \"a\"\nprepend = \"b\"\nappend = \"c\"\n",
    ] {
        let toml = format!("schema_version = 1\n[overrides.claude]\n{claude_body}");
        let err = RepoConfig::from_toml_str(&toml).unwrap_err();
        assert_eq!(err.exit_code(), 2, "toml={toml}");
        assert!(matches!(
            err,
            ConfigError::Validation(ValidationError::InvalidOverride {
                vendor: "claude",
                ..
            })
        ));
    }

    // Invalid and duplicate `rule.id`.
    let too_long = "a".repeat(64);
    for bad_id in [
        "",
        "-lead",
        "Upper",
        "under_score",
        "has space",
        too_long.as_str(),
        sentinel,
    ] {
        let toml = format!(
            "schema_version = 1\n[[review.rules]]\nid = \"{bad_id}\"\nname = \"R\"\ninstruction = \"I\"\nseverity = \"medium\"\n"
        );
        let err = RepoConfig::from_toml_str(&toml).unwrap_err();
        assert_eq!(err.exit_code(), 2, "bad_id={bad_id:?}");
        assert!(matches!(
            err,
            ConfigError::Validation(ValidationError::InvalidReviewRuleId { index: 0 })
        ));
        assert!(!format!("{err} | {err:?}").contains(sentinel));
    }

    let dup_toml = r#"
schema_version = 1
[[review.rules]]
id = "same-id"
name = "First"
instruction = "I1"
severity = "low"
[[review.rules]]
id = "same-id"
name = "Second"
instruction = "I2"
severity = "high"
"#;
    let dup_err = RepoConfig::from_toml_str(dup_toml).unwrap_err();
    assert_eq!(dup_err.exit_code(), 2);
    assert!(matches!(
        dup_err,
        ConfigError::Validation(ValidationError::DuplicateReviewRuleId { ref id })
            if id == "same-id"
    ));

    // Direct `toml::from_str::<RepoConfig>` also rejects invalid overrides via `TryFrom`.
    assert!(
        toml::from_str::<RepoConfig>(
            "schema_version = 1\n[overrides.coderabbit]\nwhen = 2026-01-01\n"
        )
        .is_err()
    );

    // Re-validation after in-memory mutation catches invalid `overrides.claude`.
    let mut mutated =
        RepoConfig::from_toml_str("schema_version = 1\n[overrides.claude]\nraw = \"x\"\n").unwrap();
    mutated.overrides.claude.as_mut().unwrap().append = Some("y".to_owned());
    assert!(matches!(
        mutated.validate(),
        Err(ValidationError::InvalidOverride {
            vendor: "claude",
            ..
        })
    ));
}

#[test]
fn deep_merge_rule_ids_and_vendor_deduplication_integration() {
    // Deep merge via parsed repo override onto a base object (including explicit JSON null replacement).
    let repo = RepoConfig::from_toml_str(
        r#"
schema_version = 1

[overrides.coderabbit.reviews]
collapse_walkthrough = true
path_filters = ["!only-this/**"]
[overrides.coderabbit.reviews.auto_review]
drafts = true
"#,
    )
    .unwrap();
    let mut base: Map<String, Value> = serde_json::from_value(json!({
        "reviews": {
            "profile": "chill",
            "path_filters": ["!dist/**", "!target/**"],
            "auto_review": {
                "enabled": false,
                "drafts": false
            }
        }
    }))
    .unwrap();
    deep_merge_map(
        &mut base,
        repo.overrides
            .table_for(VendorConfigKind::CodeRabbit)
            .unwrap(),
    );
    assert_eq!(base["reviews"]["profile"], json!("chill"));
    assert_eq!(base["reviews"]["collapse_walkthrough"], json!(true));
    assert_eq!(base["reviews"]["path_filters"], json!(["!only-this/**"]));
    assert_eq!(base["reviews"]["auto_review"]["enabled"], json!(false));
    assert_eq!(base["reviews"]["auto_review"]["drafts"], json!(true));

    // No `null`-deletion convention: null replaces an existing object/scalar outright.
    let mut val = json!({ "a": { "nested": 1 }, "b": 2 });
    deep_merge_value(&mut val, &json!({ "a": null }));
    assert!(val.as_object().unwrap().contains_key("a"));
    assert_eq!(val["a"], Value::Null);
    assert_eq!(val["b"], json!(2));

    // Rule IDs from parsed RepoConfig: kebab-case + `-2`/`-3` + 63-char bound.
    let long_name = format!("{} tail", "word-".repeat(20));
    let rules_cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1
[[review.rules]]
name = "No SQL drops"
instruction = "a"
severity = "high"
[[review.rules]]
name = "No SQL drops"
instruction = "b"
severity = "high"
[[review.rules]]
name = "No SQL drops"
instruction = "c"
severity = "high"
[[review.rules]]
name = "{long_name}"
instruction = "d"
severity = "low"
[[review.rules]]
name = "{long_name}"
instruction = "e"
severity = "low"
"#
    ))
    .unwrap();
    let ids = resolve_rule_ids(&rules_cfg.review.rules).unwrap();
    assert_eq!(ids[0], "no-sql-drops");
    assert_eq!(ids[1], "no-sql-drops-2");
    assert_eq!(ids[2], "no-sql-drops-3");
    assert_ne!(ids[3], ids[4]);
    for id in &ids {
        assert!(id.len() <= MAX_RULE_ID_LEN);
        assert!(is_valid_rule_id(id));
    }
    assert_eq!(slugify_rule_name("  Mixed_Case 123  "), "mixed-case-123");

    // Vendor deduplication: coderabbit + coderabbit-cli -> single CodeRabbit.
    assert_eq!(
        vendor_config_kind(ProviderKind::CodeRabbit, &repo),
        Some(VendorConfigKind::CodeRabbit)
    );
    assert_eq!(
        vendor_config_kind(ProviderKind::CodeRabbitCli, &repo),
        Some(VendorConfigKind::CodeRabbit)
    );
    assert_eq!(
        vendor_config_kind(ProviderKind::GreptileCli, &repo),
        Some(VendorConfigKind::Greptile)
    );
    assert_eq!(
        vendor_config_kind(ProviderKind::CubicCli, &repo),
        Some(VendorConfigKind::Cubic)
    );
    assert_eq!(vendor_config_kind(ProviderKind::Command, &repo), None);

    let user = UserConfig::from_toml_str(
        r#"
schema_version = 1
default_order = ["cr", "gp", "ai"]

[profiles.cr]
kind = "coderabbit-cli"
bucket = "cr"

[profiles.gp]
kind = "greptile-cli"
bucket = "gp"

[profiles.ai]
kind = "command"
bucket = "ai"
argv = ["claude", "-p"]
"#,
    )
    .unwrap();
    let repo_pr = RepoConfig::from_toml_str(
        r#"
schema_version = 1
[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
[[providers]]
name = "greptile"
kind = "greptile"
enabled = true
[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = true
"#,
    )
    .unwrap();
    let resolved = resolve_local_profiles(&user, Some(&repo_pr)).unwrap();
    assert_eq!(
        collect_vendor_config_kinds(&repo_pr, &resolved),
        BTreeSet::from([
            VendorConfigKind::CodeRabbit,
            VendorConfigKind::Greptile,
            VendorConfigKind::Sourcery,
            VendorConfigKind::Claude,
        ])
    );

    // greptile-cli alone (with no PR greptile provider) still emits Greptile config.
    let repo_no_pr = RepoConfig::from_toml_str("schema_version = 1\n").unwrap();
    let gp_only_user = UserConfig::from_toml_str(
        r#"
schema_version = 1
default_order = ["gp"]

[profiles.gp]
kind = "greptile-cli"
bucket = "gp"
"#,
    )
    .unwrap();
    let gp_resolved = resolve_local_profiles(&gp_only_user, Some(&repo_no_pr)).unwrap();
    assert_eq!(
        collect_vendor_config_kinds(&repo_no_pr, &gp_resolved),
        BTreeSet::from([VendorConfigKind::Greptile])
    );

    // cubic-cli alone (with no PR cubic provider) still emits cubic.yaml.
    let cb_only_user = UserConfig::from_toml_str(
        r#"
schema_version = 1
default_order = ["cb"]

[profiles.cb]
kind = "cubic-cli"
bucket = "cb"
"#,
    )
    .unwrap();
    let cb_resolved = resolve_local_profiles(&cb_only_user, Some(&repo_no_pr)).unwrap();
    assert_eq!(
        collect_vendor_config_kinds(&repo_no_pr, &cb_resolved),
        BTreeSet::from([VendorConfigKind::Cubic])
    );
}

#[test]
fn clean_write_creates_0644_files_deterministic_lockfile_and_idempotent_rerun() {
    let dir = tempdir().unwrap();
    let clock = FixedClock(1_700_000_000);
    // Intentionally pass targets in non-sorted order to verify deterministic output.
    let targets = vec![
        target(VendorConfigKind::Greptile, "{\n  \"strictness\": 2\n}\n"),
        target(
            VendorConfigKind::CodeRabbit,
            "# GENERATED BY secondchair sync — DO NOT EDIT\nlanguage: en-US\n",
        ),
    ];

    // Before first write, check_targets reports DriftDetected (exit 4) without creating files.
    let missing_err = check_targets(dir.path(), &targets, false).unwrap_err();
    assert_eq!(missing_err.exit_code(), exit_code::SYNC_DRIFT);
    assert!(matches!(
        missing_err,
        SyncError::DriftDetected { ref paths }
            if paths == &vec![
                PathBuf::from(".coderabbit.yaml"),
                PathBuf::from(".greptile/config.json"),
            ]
    ));
    assert!(!dir.path().join(".secondchair").exists());
    assert!(!dir.path().join(".greptile").exists());

    let report = apply_targets(dir.path(), &targets, SyncApplyOptions::default(), &clock).unwrap();
    assert!(report.enabled);
    assert_eq!(
        report.written,
        vec![".coderabbit.yaml", ".greptile/config.json"]
    );
    assert!(report.unchanged.is_empty());
    assert!(report.backups.is_empty());
    assert!(report.pruned.is_empty());
    assert!(report.obsolete_kept.is_empty());
    assert!(report.warnings.is_empty());

    let lock_path = dir.path().join(SYNC_LOCK_RELATIVE_PATH);
    let lock_text = fs::read_to_string(&lock_path).unwrap();
    assert!(lock_text.ends_with('\n'));
    assert!(!lock_text.ends_with("\n\n"));
    assert!(!lock_text.contains('\r'));
    let parsed = SyncLockfile::from_json_str(Some(&lock_path), &lock_text).unwrap();
    assert_eq!(parsed.schema_version, SYNC_LOCK_SCHEMA_VERSION);
    assert_eq!(
        parsed.files.get(".coderabbit.yaml").map(String::as_str),
        Some("sha256:042a4b5943d84bcd4c897759b8e1d9ad2f87640adac4fd98d45557902c15da8b")
    );
    assert_eq!(
        parsed
            .files
            .get(".greptile/config.json")
            .map(String::as_str),
        Some("sha256:77f1b95c09656e46094f4f3a4d7b11775c96b1b943bcaab8759345754c0294f3")
    );
    for digest in parsed.files.values() {
        assert!(is_valid_sha256_digest(digest));
    }

    #[cfg(unix)]
    for rel in [
        ".coderabbit.yaml",
        ".greptile/config.json",
        SYNC_LOCK_RELATIVE_PATH,
    ] {
        let mode = fs::metadata(dir.path().join(rel))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "unexpected mode for {rel}: {mode:#o}");
    }

    // Read-only check is clean.
    let check_report = check_targets(dir.path(), &targets, false).unwrap();
    assert!(check_report.enabled);
    assert!(check_report.clean);
    assert!(check_report.obsolete_kept.is_empty());
    assert!(check_report.warnings.is_empty());

    // Second apply is a no-op (`unchanged`).
    let second = apply_targets(dir.path(), &targets, SyncApplyOptions::default(), &clock).unwrap();
    assert!(second.written.is_empty());
    assert_eq!(
        second.unchanged,
        vec![".coderabbit.yaml", ".greptile/config.json"]
    );
}

#[test]
fn hand_edit_below_header_and_inside_json_refused_before_any_write() {
    let dir = tempdir().unwrap();
    let clock = FixedClock(1_700_000_000);
    let initial = vec![
        target(
            VendorConfigKind::CodeRabbit,
            "# GENERATED BY secondchair sync — DO NOT EDIT\nlanguage: en-US\n",
        ),
        target(VendorConfigKind::Greptile, "{\n  \"strictness\": 2\n}\n"),
    ];
    apply_targets(dir.path(), &initial, SyncApplyOptions::default(), &clock).unwrap();

    // 1. Hand-edit below the generated header in `.coderabbit.yaml`.
    let edited_yaml = "# GENERATED BY secondchair sync — DO NOT EDIT\nlanguage: fr-FR\n";
    fs::write(dir.path().join(".coderabbit.yaml"), edited_yaml).unwrap();

    // Also introduce a brand-new 3rd target (`cubic.yaml`) and verify it is NOT written on abort.
    let updated = vec![
        target(VendorConfigKind::Cubic, "version: 1\n"),
        target(
            VendorConfigKind::CodeRabbit,
            "# GENERATED BY secondchair sync — DO NOT EDIT\nlanguage: de-DE\n",
        ),
        target(VendorConfigKind::Greptile, "{\n  \"strictness\": 1\n}\n"),
    ];
    let check_err = check_targets(dir.path(), &updated, false).unwrap_err();
    assert_eq!(check_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
    assert!(matches!(check_err, SyncError::OverwriteRefused { .. }));

    let apply_err =
        apply_targets(dir.path(), &updated, SyncApplyOptions::default(), &clock).unwrap_err();
    assert_eq!(apply_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
    assert!(matches!(apply_err, SyncError::OverwriteRefused { .. }));
    assert!(!dir.path().join("cubic.yaml").exists());
    assert_eq!(
        fs::read_to_string(dir.path().join(".coderabbit.yaml")).unwrap(),
        edited_yaml
    );
    assert_eq!(
        fs::read_to_string(dir.path().join(".greptile/config.json")).unwrap(),
        initial[1].contents
    );

    // 2. Restore `.coderabbit.yaml`, then hand-edit inside `.greptile/config.json`.
    fs::write(dir.path().join(".coderabbit.yaml"), &initial[0].contents).unwrap();
    fs::write(
        dir.path().join(".greptile/config.json"),
        "{\n  \"strictness\": 3\n}\n",
    )
    .unwrap();
    let json_check_err = check_targets(dir.path(), &initial, false).unwrap_err();
    assert_eq!(json_check_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
    assert!(matches!(json_check_err, SyncError::OverwriteRefused { .. }));
    let json_apply_err =
        apply_targets(dir.path(), &updated, SyncApplyOptions::default(), &clock).unwrap_err();
    assert_eq!(json_apply_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
    assert!(!dir.path().join("cubic.yaml").exists());

    // 3. Restore `.greptile/config.json`; clean config drift returns DriftDetected (exit 4)
    //    and succeeds cleanly without `--force`.
    fs::write(
        dir.path().join(".greptile/config.json"),
        &initial[1].contents,
    )
    .unwrap();
    let drift_err = check_targets(dir.path(), &updated, false).unwrap_err();
    assert_eq!(drift_err.exit_code(), exit_code::SYNC_DRIFT);
    assert!(matches!(drift_err, SyncError::DriftDetected { ref paths } if paths.len() == 3));

    let applied = apply_targets(dir.path(), &updated, SyncApplyOptions::default(), &clock).unwrap();
    assert_eq!(applied.written.len(), 3);
    check_targets(dir.path(), &updated, false).unwrap();

    // 4. Unmanaged file (even with byte-identical content) is refused without `--force`.
    let unmanaged_dir = tempdir().unwrap();
    fs::write(unmanaged_dir.path().join("cubic.yaml"), "version: 1\n").unwrap();
    let one = vec![target(VendorConfigKind::Cubic, "version: 1\n")];
    assert!(matches!(
        check_targets(unmanaged_dir.path(), &one, false),
        Err(SyncError::OverwriteRefused { .. })
    ));
    assert!(matches!(
        apply_targets(
            unmanaged_dir.path(),
            &one,
            SyncApplyOptions::default(),
            &clock
        ),
        Err(SyncError::OverwriteRefused { .. })
    ));
}

#[cfg(unix)]
#[test]
fn symlinks_are_refused_without_touching_outside_victims() {
    let clock = FixedClock(1_700_000_000);
    let outside = tempdir().unwrap();
    let victim_file = outside.path().join("victim.txt");
    fs::write(&victim_file, "DO NOT TOUCH").unwrap();
    let outside_dir = outside.path().join("out_dir");
    fs::create_dir(&outside_dir).unwrap();

    let force_opts = SyncApplyOptions {
        force: true,
        backup: true,
        prune: false,
    };

    // 1. Symlinked target file.
    let r1 = tempdir().unwrap();
    symlink(&victim_file, r1.path().join(".coderabbit.yaml")).unwrap();
    let t1 = vec![
        target(VendorConfigKind::CodeRabbit, "evil: true\n"),
        target(VendorConfigKind::Cubic, "version: 1\n"),
    ];
    for res in [
        check_targets(r1.path(), &t1, false).map(|_| ()),
        apply_targets(r1.path(), &t1, force_opts, &clock).map(|_| ()),
    ] {
        let err = res.unwrap_err();
        assert_eq!(err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
        assert!(matches!(err, SyncError::SymlinkRefused { .. }));
    }
    assert_eq!(fs::read_to_string(&victim_file).unwrap(), "DO NOT TOUCH");
    assert!(!r1.path().join("cubic.yaml").exists());
    assert!(!r1.path().join(".secondchair").exists());

    // 2. Dangling symlinked target file.
    let r2 = tempdir().unwrap();
    let dangling_target = outside.path().join("would-be-created.txt");
    symlink(&dangling_target, r2.path().join(".coderabbit.yaml")).unwrap();
    assert!(matches!(
        apply_targets(r2.path(), &t1, force_opts, &clock),
        Err(SyncError::SymlinkRefused { .. })
    ));
    assert!(!dangling_target.exists());

    // 3. Symlinked parent directory (`.greptile` -> `outside_dir`).
    let r3 = tempdir().unwrap();
    symlink(&outside_dir, r3.path().join(".greptile")).unwrap();
    let t3 = vec![target(VendorConfigKind::Greptile, "{}\n")];
    assert!(matches!(
        check_targets(r3.path(), &t3, false),
        Err(SyncError::SymlinkRefused { .. })
    ));
    assert!(matches!(
        apply_targets(r3.path(), &t3, force_opts, &clock),
        Err(SyncError::SymlinkRefused { .. })
    ));
    assert!(!outside_dir.join("config.json").exists());

    // 4. Symlinked `.secondchair` directory.
    let r4 = tempdir().unwrap();
    symlink(&outside_dir, r4.path().join(".secondchair")).unwrap();
    let t4 = vec![target(VendorConfigKind::Cubic, "version: 1\n")];
    assert!(matches!(
        check_targets(r4.path(), &t4, false),
        Err(SyncError::SymlinkRefused { .. })
    ));
    assert!(matches!(
        apply_targets(r4.path(), &t4, force_opts, &clock),
        Err(SyncError::SymlinkRefused { .. })
    ));
    assert!(!outside_dir.join("sync.lock").exists());
    assert!(!r4.path().join("cubic.yaml").exists());

    // 5. Symlinked `.secondchair/sync.lock`.
    let r5 = tempdir().unwrap();
    fs::create_dir(r5.path().join(".secondchair")).unwrap();
    symlink(&victim_file, r5.path().join(SYNC_LOCK_RELATIVE_PATH)).unwrap();
    assert!(matches!(
        check_targets(r5.path(), &t4, false),
        Err(SyncError::SymlinkRefused { .. })
    ));
    assert!(matches!(
        apply_targets(r5.path(), &t4, force_opts, &clock),
        Err(SyncError::SymlinkRefused { .. })
    ));
    assert_eq!(fs::read_to_string(&victim_file).unwrap(), "DO NOT TOUCH");
    assert!(!r5.path().join("cubic.yaml").exists());
}

#[test]
fn force_backup_same_second_collision_appends_incrementing_suffixes() {
    let dir = tempdir().unwrap();
    let clock = FixedClock(1_700_000_123);
    let sync_cfg = RepoSyncConfig {
        enabled: true,
        backup_on_force: true,
        ..RepoSyncConfig::default()
    };
    let force_only = SyncApplyOptions {
        force: true,
        backup: false,
        prune: false,
    };

    fs::write(dir.path().join(".coderabbit.yaml"), "v0\n").unwrap();

    // First replace uses `.bak.1700000123`.
    let p1 = SyncPlan {
        enabled: true,
        targets: vec![target(VendorConfigKind::CodeRabbit, "v1\n")],
        warnings: vec!["planner-warning".to_owned()],
    };
    let r1 = apply_sync(dir.path(), &p1, &sync_cfg, force_only, &clock).unwrap();
    assert_eq!(r1.backups, vec![".coderabbit.yaml.bak.1700000123"]);
    assert_eq!(r1.warnings, vec!["planner-warning"]);

    // Second replace in same second uses `.bak.1700000123.1`.
    let p2 = SyncPlan {
        enabled: true,
        targets: vec![target(VendorConfigKind::CodeRabbit, "v2\n")],
        warnings: Vec::new(),
    };
    let r2 = apply_sync(dir.path(), &p2, &sync_cfg, force_only, &clock).unwrap();
    assert_eq!(r2.backups, vec![".coderabbit.yaml.bak.1700000123.1"]);

    // Third replace in same second uses `.bak.1700000123.2`.
    let p3 = SyncPlan {
        enabled: true,
        targets: vec![target(VendorConfigKind::CodeRabbit, "v3\n")],
        warnings: Vec::new(),
    };
    let r3 = apply_sync(dir.path(), &p3, &sync_cfg, force_only, &clock).unwrap();
    assert_eq!(r3.backups, vec![".coderabbit.yaml.bak.1700000123.2"]);

    assert_eq!(
        fs::read_to_string(dir.path().join(".coderabbit.yaml.bak.1700000123")).unwrap(),
        "v0\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join(".coderabbit.yaml.bak.1700000123.1")).unwrap(),
        "v1\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join(".coderabbit.yaml.bak.1700000123.2")).unwrap(),
        "v2\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join(".coderabbit.yaml")).unwrap(),
        "v3\n"
    );

    // Pre-existing dangling symlink at `.bak.<unix>.3` is skipped without following via `create_new(true)`.
    #[cfg(unix)]
    {
        let outside = tempdir().unwrap();
        let outside_victim = outside.path().join("do-not-create");
        symlink(
            &outside_victim,
            dir.path().join(".coderabbit.yaml.bak.1700000123.3"),
        )
        .unwrap();
        let p4 = SyncPlan {
            enabled: true,
            targets: vec![target(VendorConfigKind::CodeRabbit, "v4\n")],
            warnings: Vec::new(),
        };
        let r4 = apply_sync(dir.path(), &p4, &sync_cfg, force_only, &clock).unwrap();
        assert_eq!(r4.backups, vec![".coderabbit.yaml.bak.1700000123.4"]);
        assert!(!outside_victim.exists());
    }
}

#[test]
fn interrupted_write_after_two_of_five_targets_recovers_cleanly_with_force() {
    let dir = tempdir().unwrap();
    let clock = FixedClock(1_700_000_500);
    let targets = vec![
        target(VendorConfigKind::CodeRabbit, "cr: 1\n"),
        target(VendorConfigKind::Greptile, "{\"g\": 1}\n"),
        target(VendorConfigKind::Sourcery, "version: \"1\"\n"),
        target(VendorConfigKind::Claude, "# Review\n"),
        target(VendorConfigKind::Cubic, "version: 1\n"),
    ];

    let mut hook = |count: usize, rel: &str| {
        if count == 2 {
            Err(SyncError::Io {
                path: dir.path().join(rel),
                source: std::io::Error::other("simulated crash after 2 of 5 targets"),
            })
        } else {
            Ok(())
        }
    };
    let crash = apply_targets_with_hook_for_tests(
        dir.path(),
        &targets,
        SyncApplyOptions::default(),
        &clock,
        &mut hook,
    )
    .unwrap_err();
    assert_eq!(crash.exit_code(), exit_code::RUNTIME);

    // Lexicographically first 2 targets (`.coderabbit.yaml`, `.greptile/config.json`) exist;
    // remaining 3 and `.secondchair/sync.lock` do not.
    assert!(dir.path().join(".coderabbit.yaml").exists());
    assert!(dir.path().join(".greptile/config.json").exists());
    assert!(!dir.path().join(".sourcery.yaml").exists());
    assert!(!dir.path().join("REVIEW.md").exists());
    assert!(!dir.path().join("cubic.yaml").exists());
    assert!(!dir.path().join(SYNC_LOCK_RELATIVE_PATH).exists());

    // Without `--force`, re-running refuses to touch the 2 unmanaged partial files or write the other 3.
    let refused =
        apply_targets(dir.path(), &targets, SyncApplyOptions::default(), &clock).unwrap_err();
    assert_eq!(refused.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
    assert!(matches!(refused, SyncError::OverwriteRefused { .. }));
    assert!(!dir.path().join(".sourcery.yaml").exists());

    // With `--force` (and `backup = true`), recovers cleanly without creating redundant backups for
    // the 2 already byte-identical files.
    let recovered = apply_targets(
        dir.path(),
        &targets,
        SyncApplyOptions {
            force: true,
            backup: true,
            prune: false,
        },
        &clock,
    )
    .unwrap();
    assert_eq!(
        recovered.unchanged,
        vec![".coderabbit.yaml", ".greptile/config.json"]
    );
    assert_eq!(
        recovered.written,
        vec![".sourcery.yaml", "REVIEW.md", "cubic.yaml"]
    );
    assert!(recovered.backups.is_empty());

    let lock = SyncLockfile::from_json_str(
        None,
        &fs::read_to_string(dir.path().join(SYNC_LOCK_RELATIVE_PATH)).unwrap(),
    )
    .unwrap();
    assert_eq!(lock.files.len(), 5);
    check_targets(dir.path(), &targets, false).unwrap();
}

#[test]
fn obsolete_targets_warn_by_default_and_prune_only_when_digest_matches() {
    let dir = tempdir().unwrap();
    let clock = FixedClock(1_700_001_000);
    let both = vec![
        target(VendorConfigKind::CodeRabbit, "cr: 1\n"),
        target(VendorConfigKind::Cubic, "version: 1\n"),
    ];
    apply_targets(dir.path(), &both, SyncApplyOptions::default(), &clock).unwrap();

    // Remove `cubic` from emitted targets; default leaves it on disk with a warning and keeps lock entry.
    let only_cr = vec![target(VendorConfigKind::CodeRabbit, "cr: 1\n")];
    let kept = apply_targets(dir.path(), &only_cr, SyncApplyOptions::default(), &clock).unwrap();
    assert!(kept.pruned.is_empty());
    assert_eq!(kept.obsolete_kept, vec!["cubic.yaml"]);
    assert_eq!(kept.warnings.len(), 1);
    assert!(kept.warnings[0].contains("cubic.yaml"));
    assert!(dir.path().join("cubic.yaml").exists());
    let lock_kept = SyncLockfile::from_json_str(
        None,
        &fs::read_to_string(dir.path().join(SYNC_LOCK_RELATIVE_PATH)).unwrap(),
    )
    .unwrap();
    assert!(lock_kept.files.contains_key("cubic.yaml"));

    // Hand-editing `cubic.yaml` blocks pruning even with `force = true` and writes zero targets.
    fs::write(dir.path().join("cubic.yaml"), "version: 99\n").unwrap();
    let only_cr_v2 = vec![target(VendorConfigKind::CodeRabbit, "cr: 2\n")];
    let prune_err = apply_targets(
        dir.path(),
        &only_cr_v2,
        SyncApplyOptions {
            force: true,
            backup: false,
            prune: true,
        },
        &clock,
    )
    .unwrap_err();
    assert_eq!(prune_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
    assert!(matches!(prune_err, SyncError::OverwriteRefused { .. }));
    let prune_msg = prune_err.to_string();
    assert!(
        !prune_msg.contains("pass `--force` to replace"),
        "misleading hint on --prune --force: {prune_msg}"
    );
    assert!(prune_msg.contains("only to overwrite existing regular targets"));
    assert!(dir.path().join("cubic.yaml").exists());
    assert_eq!(
        fs::read_to_string(dir.path().join(".coderabbit.yaml")).unwrap(),
        "cr: 1\n"
    );

    // Symlinked obsolete target blocks pruning (`SymlinkRefused`).
    #[cfg(unix)]
    {
        let outside = tempdir().unwrap();
        let victim = outside.path().join("victim.yaml");
        fs::write(&victim, "version: 1\n").unwrap();
        fs::remove_file(dir.path().join("cubic.yaml")).unwrap();
        symlink(&victim, dir.path().join("cubic.yaml")).unwrap();
        let sym_err = apply_targets(
            dir.path(),
            &only_cr_v2,
            SyncApplyOptions {
                force: true,
                backup: false,
                prune: true,
            },
            &clock,
        )
        .unwrap_err();
        assert!(matches!(sym_err, SyncError::SymlinkRefused { .. }));
        assert!(victim.exists());
        fs::remove_file(dir.path().join("cubic.yaml")).unwrap();
    }

    // Restoring exact matching bytes allows pruning and drops `cubic.yaml` from `sync.lock`.
    fs::write(dir.path().join("cubic.yaml"), "version: 1\n").unwrap();
    let pruned = apply_targets(
        dir.path(),
        &only_cr_v2,
        SyncApplyOptions {
            force: false,
            backup: false,
            prune: true,
        },
        &clock,
    )
    .unwrap();
    assert_eq!(pruned.pruned, vec!["cubic.yaml"]);
    assert_eq!(pruned.written, vec![".coderabbit.yaml"]);
    assert!(!dir.path().join("cubic.yaml").exists());
    let lock_after = SyncLockfile::from_json_str(
        None,
        &fs::read_to_string(dir.path().join(SYNC_LOCK_RELATIVE_PATH)).unwrap(),
    )
    .unwrap();
    assert!(!lock_after.files.contains_key("cubic.yaml"));
    assert_eq!(lock_after.files.len(), 1);

    // Already-absent obsolete target is cleanly removed from `sync.lock` with a warning on prune.
    fs::remove_file(dir.path().join(".coderabbit.yaml")).unwrap();
    let empty_prune = apply_targets(
        dir.path(),
        &[],
        SyncApplyOptions {
            force: false,
            backup: false,
            prune: true,
        },
        &clock,
    )
    .unwrap();
    assert!(empty_prune.pruned.is_empty());
    assert_eq!(empty_prune.warnings.len(), 1);
    assert!(empty_prune.warnings[0].contains(".coderabbit.yaml"));
    let lock_empty = SyncLockfile::from_json_str(
        None,
        &fs::read_to_string(dir.path().join(SYNC_LOCK_RELATIVE_PATH)).unwrap(),
    )
    .unwrap();
    assert!(lock_empty.files.is_empty());
}

#[test]
fn lockfile_on_disk_rejects_malformed_manifests_and_disabled_sync_is_noop() {
    let dir = tempdir().unwrap();
    let clock = FixedClock(1_700_002_000);
    let sentinel = "SECRET_MANIFEST_VALUE_42";
    fs::create_dir(dir.path().join(".secondchair")).unwrap();
    fs::write(
        dir.path().join(SYNC_LOCK_RELATIVE_PATH),
        format!(r#"{{"schema_version": 1, "files": {{"../escape": "sha256:{sentinel}"}}}}"#),
    )
    .unwrap();

    let targets = vec![target(VendorConfigKind::Cubic, "version: 1\n")];
    let err = check_targets(dir.path(), &targets, false).unwrap_err();
    assert_eq!(err.exit_code(), exit_code::RUNTIME);
    assert!(matches!(err, SyncError::Lockfile { .. }));
    assert!(err.source().is_none());
    assert!(!format!("{err} | {err:?}").contains(sentinel));

    let apply_err =
        apply_targets(dir.path(), &targets, SyncApplyOptions::default(), &clock).unwrap_err();
    assert_eq!(apply_err.exit_code(), exit_code::RUNTIME);
    assert!(!dir.path().join("cubic.yaml").exists());

    // `sync.enabled = false` skips both `check_sync` and `apply_sync` without touching disk.
    let disabled_cfg = RepoSyncConfig {
        enabled: false,
        ..RepoSyncConfig::default()
    };
    let plan = SyncPlan {
        enabled: true,
        targets: targets.clone(),
        warnings: Vec::new(),
    };
    let disabled_check = check_sync(dir.path(), &plan, &disabled_cfg, true).unwrap();
    assert!(!disabled_check.enabled);
    assert!(disabled_check.clean);
    assert!(disabled_check.obsolete_kept.is_empty());
    assert!(disabled_check.warnings.is_empty());
    let report = apply_sync(
        dir.path(),
        &plan,
        &disabled_cfg,
        SyncApplyOptions::default(),
        &clock,
    )
    .unwrap();
    assert!(!report.enabled);
    assert!(report.written.is_empty());
    assert!(!dir.path().join("cubic.yaml").exists());

    // Non-canonical and duplicate `PlannedTarget` paths are rejected before writing.
    let bad_plan_dir = tempdir().unwrap();
    let mismatched = vec![PlannedTarget {
        vendor: VendorConfigKind::Cubic,
        relative_path: ".coderabbit.yaml".to_owned(),
        contents: "a\n".to_owned(),
    }];
    let mismatch_err = apply_targets(
        bad_plan_dir.path(),
        &mismatched,
        SyncApplyOptions::default(),
        &clock,
    )
    .unwrap_err();
    assert_eq!(mismatch_err.exit_code(), exit_code::RUNTIME);
    assert!(matches!(mismatch_err, SyncError::Render { .. }));

    let duplicate = vec![
        target(VendorConfigKind::Cubic, "a\n"),
        target(VendorConfigKind::Cubic, "b\n"),
    ];
    assert!(matches!(
        apply_targets(
            bad_plan_dir.path(),
            &duplicate,
            SyncApplyOptions::default(),
            &clock
        ),
        Err(SyncError::Render { .. })
    ));
    assert!(!bad_plan_dir.path().join("cubic.yaml").exists());
    assert!(!bad_plan_dir.path().join(".coderabbit.yaml").exists());
}

#[test]
fn review_regressions_unmanaged_prune_duplicate_keys_caps_backup_mode_and_collision_scaling() {
    let clock = FixedClock(1_700_003_000);

    // F1: crafted lockfile entries outside canonical vendor paths (e.g. `.git/HEAD`, `CLAUDE.md`)
    // are rejected before `prune = true` can delete them.
    let prune_dir = tempdir().unwrap();
    fs::create_dir(prune_dir.path().join(".git")).unwrap();
    let head = prune_dir.path().join(".git/HEAD");
    fs::write(&head, "ref: refs/heads/main\n").unwrap();
    let head_digest = sha256_digest(b"ref: refs/heads/main\n");
    fs::create_dir(prune_dir.path().join(".secondchair")).unwrap();
    for bad_path in [
        ".git/HEAD",
        ".SECONDCHAIR/sync.lock",
        ".secondchair.toml",
        "CLAUDE.md",
        ".github/workflows/ci.yml",
        "REVIEW.md:stream",
    ] {
        fs::write(
            prune_dir.path().join(SYNC_LOCK_RELATIVE_PATH),
            format!(r#"{{"schema_version": 1, "files": {{"{bad_path}": "{head_digest}"}}}}"#),
        )
        .unwrap();
        let err = apply_targets(
            prune_dir.path(),
            &[],
            SyncApplyOptions {
                force: true,
                backup: false,
                prune: true,
            },
            &clock,
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), exit_code::RUNTIME, "path={bad_path}");
        assert!(matches!(err, SyncError::Lockfile { .. }), "path={bad_path}");
    }
    assert!(head.exists());

    // F4 + F2a: duplicate keys, positional array, oversized (>1 MiB), and non-UTF-8 lockfiles.
    let valid_d = sha256_digest(b"ok");
    for (label, raw) in [
        (
            "duplicate-key",
            format!(
                r#"{{"schema_version": 1, "files": {{".coderabbit.yaml": "{valid_d}", ".coderabbit.yaml": "{valid_d}"}}}}"#
            )
            .into_bytes(),
        ),
        ("positional-array", b"[1, {}]".to_vec()),
        ("non-utf8", vec![0xff, 0xfe, 0xfd]),
        ("oversized", vec![b' '; 1024 * 1024 + 1]),
    ] {
        fs::write(prune_dir.path().join(SYNC_LOCK_RELATIVE_PATH), &raw).unwrap();
        let err = check_targets(prune_dir.path(), &[], false).unwrap_err();
        assert_eq!(err.exit_code(), exit_code::RUNTIME, "label={label}");
        assert!(matches!(err, SyncError::Lockfile { .. }), "label={label}");
    }

    // F2a: oversized (>10 MiB) sparse target file is rejected without reading it into memory.
    let big_dir = tempdir().unwrap();
    let big_file = fs::File::create(big_dir.path().join(".coderabbit.yaml")).unwrap();
    big_file.set_len(10 * 1024 * 1024 + 1).unwrap();
    let big_err = check_targets(
        big_dir.path(),
        &[target(VendorConfigKind::CodeRabbit, "a\n")],
        false,
    )
    .unwrap_err();
    assert_eq!(big_err.exit_code(), exit_code::RUNTIME);
    assert!(matches!(big_err, SyncError::Io { .. }));

    // F11a: `0o600` backup mode is preserved (not widened to `0o644`), and backup flags stay inert
    // unless both `force` and `backup` (or `backup_on_force`) hold.
    let mode_dir = tempdir().unwrap();
    let cr_path = mode_dir.path().join(".coderabbit.yaml");
    fs::write(&cr_path, "secret-draft\n").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&cr_path, fs::Permissions::from_mode(0o600)).unwrap();

    let plan_v1 = SyncPlan {
        targets: vec![target(VendorConfigKind::CodeRabbit, "v1\n")],
        ..SyncPlan::default()
    };
    assert!(plan_v1.enabled);
    let r = apply_targets(
        mode_dir.path(),
        &plan_v1.targets,
        SyncApplyOptions {
            force: true,
            backup: true,
            prune: false,
        },
        &clock,
    )
    .unwrap();
    assert_eq!(r.backups, vec![".coderabbit.yaml.bak.1700003000"]);
    #[cfg(unix)]
    {
        let bak_mode = fs::metadata(mode_dir.path().join(&r.backups[0]))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(bak_mode, 0o600);
        let new_mode = fs::metadata(&cr_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(new_mode, 0o644);
    }

    // `force = false` with `backup = true` (and `backup_on_force = true`) creates no `.bak.*`.
    let sync_cfg = RepoSyncConfig {
        backup_on_force: true,
        ..RepoSyncConfig::default()
    };
    assert!(
        !SyncApplyOptions::default()
            .with_repo_defaults(&sync_cfg)
            .backup
    );
    let plan_v2 = SyncPlan {
        targets: vec![target(VendorConfigKind::CodeRabbit, "v2\n")],
        ..SyncPlan::default()
    };
    let r_no_force = apply_sync(
        mode_dir.path(),
        &plan_v2,
        &sync_cfg,
        SyncApplyOptions {
            force: false,
            backup: true,
            prune: false,
        },
        &clock,
    )
    .unwrap();
    assert!(r_no_force.backups.is_empty());

    // `force = true` with `backup = false` creates no `.bak.*`.
    let r_no_bak = apply_targets(
        mode_dir.path(),
        &[target(VendorConfigKind::CodeRabbit, "v3\n")],
        SyncApplyOptions {
            force: true,
            backup: false,
            prune: false,
        },
        &clock,
    )
    .unwrap();
    assert!(r_no_bak.backups.is_empty());

    // Empty `targets` on a fresh repo does not create `.secondchair/`.
    let empty_dir = tempdir().unwrap();
    let empty_report =
        apply_targets(empty_dir.path(), &[], SyncApplyOptions::default(), &clock).unwrap();
    assert!(empty_report.written.is_empty());
    assert!(!empty_dir.path().join(".secondchair").exists());

    // F3: large collision set resolves deterministically in linear-ish time with unique IDs.
    let mut rules_toml = String::from(
        "schema_version = 1\n\
         [[review.rules]]\nid = \"dup-2\"\nname = \"Explicit 2\"\ninstruction = \"i\"\nseverity = \"low\"\n\
         [[review.rules]]\nid = \"dup-500\"\nname = \"Explicit 500\"\ninstruction = \"i\"\nseverity = \"low\"\n",
    );
    for _ in 0..998 {
        rules_toml.push_str(
            "[[review.rules]]\nname = \"Dup\"\ninstruction = \"i\"\nseverity = \"low\"\n",
        );
    }
    let cfg = RepoConfig::from_toml_str(&rules_toml).unwrap();
    let ids = resolve_rule_ids(&cfg.review.rules).unwrap();
    assert_eq!(ids.len(), 1_000);
    assert_eq!(ids[0], "dup-2");
    assert_eq!(ids[1], "dup-500");
    assert_eq!(ids[2], "dup");
    assert_eq!(ids[3], "dup-3");
    let unique: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
    assert_eq!(unique.len(), 1_000);
}

#[test]
fn check_targets_reports_obsolete_entries_and_enforces_precedence() {
    let dir = tempdir().unwrap();
    let clock = FixedClock(1_700_004_000);
    let initial = vec![
        target(VendorConfigKind::CodeRabbit, "cr: 1\n"),
        target(VendorConfigKind::Cubic, "version: 1\n"),
    ];
    apply_targets(dir.path(), &initial, SyncApplyOptions::default(), &clock).unwrap();

    // Disable cubic -> clean obsolete entry reported with warning on fail_on_obsolete = false.
    let active_only = vec![target(VendorConfigKind::CodeRabbit, "cr: 1\n")];
    let report = check_targets(dir.path(), &active_only, false).unwrap();
    assert!(report.enabled);
    assert!(report.clean);
    assert_eq!(report.obsolete_kept, vec!["cubic.yaml"]);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("cubic.yaml") && w.contains("--prune"))
    );

    // With `fail_on_obsolete = true`, returns `DriftDetected` (exit 4) with zero writes.
    let lock_before = fs::read_to_string(dir.path().join(SYNC_LOCK_RELATIVE_PATH)).unwrap();
    let obs_err = check_targets(dir.path(), &active_only, true).unwrap_err();
    assert_eq!(obs_err.exit_code(), exit_code::SYNC_DRIFT);
    assert!(matches!(
        obs_err,
        SyncError::DriftDetected { ref paths } if paths == &vec![PathBuf::from("cubic.yaml")]
    ));
    assert!(dir.path().join("cubic.yaml").exists());
    assert_eq!(
        fs::read_to_string(dir.path().join(SYNC_LOCK_RELATIVE_PATH)).unwrap(),
        lock_before
    );

    // Already-absent obsolete target is still listed in `obsolete_kept` with a stale-lock warning.
    fs::remove_file(dir.path().join("cubic.yaml")).unwrap();
    let absent_report = check_targets(dir.path(), &active_only, false).unwrap();
    assert_eq!(absent_report.obsolete_kept, vec!["cubic.yaml"]);
    assert!(
        absent_report
            .warnings
            .iter()
            .any(|w| w.contains("cubic.yaml") && w.contains("already absent"))
    );
    let absent_err = check_targets(dir.path(), &active_only, true).unwrap_err();
    assert_eq!(absent_err.exit_code(), exit_code::SYNC_DRIFT);
    assert!(matches!(
        absent_err,
        SyncError::DriftDetected { ref paths } if paths == &vec![PathBuf::from("cubic.yaml")]
    ));

    // Hand-edited obsolete target returns `OverwriteRefused` (exit 3), even with `fail_on_obsolete = true`.
    fs::write(dir.path().join("cubic.yaml"), "hand-edited: true\n").unwrap();
    let edited_err = check_targets(dir.path(), &active_only, true).unwrap_err();
    assert_eq!(edited_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
    assert!(matches!(edited_err, SyncError::OverwriteRefused { .. }));

    // Non-regular obsolete target (directory) returns `OverwriteRefused` (exit 3).
    fs::remove_file(dir.path().join("cubic.yaml")).unwrap();
    fs::create_dir(dir.path().join("cubic.yaml")).unwrap();
    let dir_err = check_targets(dir.path(), &active_only, true).unwrap_err();
    assert_eq!(dir_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
    assert!(matches!(dir_err, SyncError::OverwriteRefused { .. }));

    // Symlinked obsolete target returns `SymlinkRefused` (exit 3), taking precedence even over
    // a drifted active target and `fail_on_obsolete = true`.
    #[cfg(unix)]
    {
        let outside = tempdir().unwrap();
        let victim = outside.path().join("victim.yaml");
        fs::write(&victim, "secret\n").unwrap();
        fs::remove_dir(dir.path().join("cubic.yaml")).unwrap();
        symlink(&victim, dir.path().join("cubic.yaml")).unwrap();

        let drifted_active = vec![target(VendorConfigKind::CodeRabbit, "cr: 2\n")];
        let sym_err = check_targets(dir.path(), &drifted_active, true).unwrap_err();
        assert_eq!(sym_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
        assert!(matches!(sym_err, SyncError::SymlinkRefused { .. }));
    }
}

#[test]
fn multi_file_coderabbit_instruction_allowlist_and_lifecycle() {
    // 1. Allowlist acceptance/rejection matrix.
    for valid in [
        ".coderabbit.yaml",
        ".coderabbit/instructions/_global.md",
        ".coderabbit/instructions/global.md",
        ".coderabbit/instructions/no-drops.md",
        ".coderabbit/instructions/rule-2.md",
    ] {
        assert_eq!(
            VendorConfigKind::owner_of_relative_path(valid),
            Some(VendorConfigKind::CodeRabbit),
            "expected CodeRabbit to own {valid}"
        );
        assert!(VendorConfigKind::CodeRabbit.owns_relative_path(valid));
        for other in [
            VendorConfigKind::Greptile,
            VendorConfigKind::Cubic,
            VendorConfigKind::Sourcery,
            VendorConfigKind::Claude,
        ] {
            assert!(
                !other.owns_relative_path(valid),
                "expected {other:?} NOT to own {valid}"
            );
        }
    }

    for invalid in [
        ".coderabbit/instructions/../escape.md",
        ".coderabbit/instructions/nested/a.md",
        ".coderabbit/instructions/UPPER.md",
        ".coderabbit/instructions/bad_id.md",
        ".coderabbit/instructions/a.txt",
        ".coderabbit/instructions/.md",
        ".coderabbit/instructions/a.MD",
        ".coderabbit/instructions/a\nb.md",
        ".coderabbit/instructions/_other.md",
        "CLAUDE.md",
    ] {
        assert_eq!(
            VendorConfigKind::owner_of_relative_path(invalid),
            None,
            "expected {invalid:?} to be rejected by allowlist"
        );
    }

    let valid_digest = sha256_digest(b"ok\n");
    let mut lock = SyncLockfile::new();
    lock.files.insert(
        ".coderabbit/instructions/_global.md".to_owned(),
        valid_digest.clone(),
    );
    lock.files.insert(
        ".coderabbit/instructions/no-drops.md".to_owned(),
        valid_digest.clone(),
    );
    lock.validate().expect("valid multi-file lockfile");

    let wrong_owner = vec![PlannedTarget {
        vendor: VendorConfigKind::Cubic,
        relative_path: ".coderabbit/instructions/no-drops.md".to_owned(),
        contents: "x\n".to_owned(),
    }];
    let err = apply_targets(
        tempdir().unwrap().path(),
        &wrong_owner,
        SyncApplyOptions::default(),
        &FixedClock(1_700_000_000),
    )
    .unwrap_err();
    assert!(matches!(err, SyncError::Render { .. }));

    // 2. Lifecycle: apply multi-file CodeRabbit targets -> remove rule -> obsolete_kept /
    //    fail-on-obsolete / diff_targets Prune / hand-edit & symlink refusal / prune keeping dir.
    let dir = tempdir().unwrap();
    let clock = FixedClock(1_700_000_100);
    let global_rel = ".coderabbit/instructions/_global.md";
    let rule_rel = ".coderabbit/instructions/no-drops.md";
    let full_targets = vec![
        target(VendorConfigKind::CodeRabbit, "version: 3\n"),
        PlannedTarget {
            vendor: VendorConfigKind::CodeRabbit,
            relative_path: global_rel.to_owned(),
            contents: "# Global\n".to_owned(),
        },
        PlannedTarget {
            vendor: VendorConfigKind::CodeRabbit,
            relative_path: rule_rel.to_owned(),
            contents: "# No drops\n".to_owned(),
        },
    ];
    apply_targets(
        dir.path(),
        &full_targets,
        SyncApplyOptions::default(),
        &clock,
    )
    .unwrap();

    // Remove both instruction files while keeping `.coderabbit.yaml` unchanged:
    // both instruction files become obsolete_kept (exit 0 without fail_on_obsolete, exit 4 with).
    let cr_only = vec![target(VendorConfigKind::CodeRabbit, "version: 3\n")];
    let check_report = check_targets(dir.path(), &cr_only, false).unwrap();
    assert_eq!(check_report.obsolete_kept, vec![global_rel, rule_rel]);
    let obs_err = check_targets(dir.path(), &cr_only, true).unwrap_err();
    assert_eq!(obs_err.exit_code(), exit_code::SYNC_DRIFT);

    // Downgrade to v2 (`.coderabbit.yaml` only): diff_sync(..., prune=true) marks both as Prune.
    let v2_only = vec![target(VendorConfigKind::CodeRabbit, "version: 2\n")];

    let v2_plan = SyncPlan {
        enabled: true,
        targets: v2_only.clone(),
        warnings: Vec::new(),
    };
    let diff_prune = diff_sync(
        dir.path(),
        &v2_plan,
        &RepoSyncConfig::default(),
        SyncApplyOptions {
            force: false,
            backup: false,
            prune: true,
        },
    )
    .unwrap();
    let prune_diffs: Vec<_> = diff_prune
        .diffs
        .iter()
        .filter(|d| d.status == SyncDiffStatus::Prune)
        .collect();
    assert_eq!(prune_diffs.len(), 2);
    for d in prune_diffs {
        assert_eq!(d.vendor, Some(VendorConfigKind::CodeRabbit));
    }

    // Hand-edited stale file refuses prune even with --force (exit 3).
    fs::write(dir.path().join(rule_rel), "hand-edited\n").unwrap();
    let hand_err = apply_targets(
        dir.path(),
        &v2_only,
        SyncApplyOptions {
            force: true,
            backup: false,
            prune: true,
        },
        &clock,
    )
    .unwrap_err();
    assert_eq!(hand_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
    assert!(matches!(hand_err, SyncError::OverwriteRefused { .. }));

    // Symlinked stale file refuses prune even with --force (exit 3).
    #[cfg(unix)]
    {
        let outside = tempdir().unwrap();
        let victim = outside.path().join("victim.md");
        fs::write(&victim, "# No drops\n").unwrap();
        fs::remove_file(dir.path().join(rule_rel)).unwrap();
        symlink(&victim, dir.path().join(rule_rel)).unwrap();
        let sym_err = apply_targets(
            dir.path(),
            &v2_only,
            SyncApplyOptions {
                force: true,
                backup: false,
                prune: true,
            },
            &clock,
        )
        .unwrap_err();
        assert_eq!(sym_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
        assert!(matches!(sym_err, SyncError::SymlinkRefused { .. }));
        assert!(victim.exists());
        fs::remove_file(dir.path().join(rule_rel)).unwrap();
    }

    // Restoring matching bytes allows --prune; empty `.coderabbit/instructions/` dir remains.
    fs::write(dir.path().join(rule_rel), "# No drops\n").unwrap();
    let pruned = apply_targets(
        dir.path(),
        &v2_only,
        SyncApplyOptions {
            force: false,
            backup: false,
            prune: true,
        },
        &clock,
    )
    .unwrap();
    assert_eq!(pruned.pruned, vec![global_rel, rule_rel]);
    assert!(!dir.path().join(global_rel).exists());
    assert!(!dir.path().join(rule_rel).exists());
    assert!(dir.path().join(".coderabbit/instructions").is_dir());

    // 3. Mid-flight failure after `.coderabbit.yaml` leaves `sync.lock` absent and recovers with --force.
    let crash_dir = tempdir().unwrap();
    let mut hook = |count: usize, rel: &str| {
        if count == 1 {
            Err(SyncError::Io {
                path: crash_dir.path().join(rel),
                source: std::io::Error::other("simulated crash after .coderabbit.yaml"),
            })
        } else {
            Ok(())
        }
    };
    let crash = apply_targets_with_hook_for_tests(
        crash_dir.path(),
        &full_targets,
        SyncApplyOptions::default(),
        &clock,
        &mut hook,
    )
    .unwrap_err();
    assert_eq!(crash.exit_code(), exit_code::RUNTIME);
    assert!(crash_dir.path().join(".coderabbit.yaml").exists());
    assert!(!crash_dir.path().join(SYNC_LOCK_RELATIVE_PATH).exists());

    let recovered = apply_targets(
        crash_dir.path(),
        &full_targets,
        SyncApplyOptions {
            force: true,
            backup: false,
            prune: false,
        },
        &clock,
    )
    .unwrap();
    assert_eq!(recovered.unchanged, vec![".coderabbit.yaml"]);
    assert_eq!(recovered.written, vec![global_rel, rule_rel]);
    assert!(crash_dir.path().join(SYNC_LOCK_RELATIVE_PATH).is_file());
}

#[test]
fn oversized_manifest_rejected_before_writing_any_target() {
    let dir = tempdir().unwrap();
    let pad = "a".repeat(52);
    let mut targets = Vec::with_capacity(6_201);
    targets.push(target(VendorConfigKind::CodeRabbit, "version: 3\n"));
    for i in 0..6_200 {
        let rule_id = format!("rule-{i:05}-{pad}");
        debug_assert_eq!(rule_id.len(), 63);
        targets.push(PlannedTarget {
            vendor: VendorConfigKind::CodeRabbit,
            relative_path: format!(".coderabbit/instructions/{rule_id}.md"),
            contents: "# rule\n".to_owned(),
        });
    }

    let err = apply_targets(
        dir.path(),
        &targets,
        SyncApplyOptions::default(),
        &FixedClock(1_700_000_200),
    )
    .unwrap_err();
    assert!(matches!(err, SyncError::Lockfile { .. }), "got: {err:?}");
    assert!(err.to_string().contains("1 MiB"));
    assert!(!dir.path().join(".coderabbit.yaml").exists());
    assert!(!dir.path().join(".coderabbit").exists());
    assert!(!dir.path().join(SYNC_LOCK_RELATIVE_PATH).exists());
}
