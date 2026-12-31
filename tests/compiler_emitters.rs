//! Golden-file determinism, emitter edge-case, `serde-saphyr` quoting, and
//! `plan_sync` / `diff_sync` integration tests for Slice 3.2.

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::Path;

use chrono::{DateTime, Utc};
use secondchair::clock::Clock;
use secondchair::compiler::emitters::{
    CLAUDE_HEADER, CODERABBIT_CONCISE_TONE_INSTRUCTIONS, CODERABBIT_HEADER, CODERABBIT_V3_HEADER,
    CUBIC_HEADER, MAX_CODERABBIT_TONE_INSTRUCTIONS_CHARS, SOURCERY_HEADER, emit_vendor,
    unified_diff,
};
use secondchair::compiler::lockfile::SYNC_LOCK_RELATIVE_PATH;
use secondchair::compiler::{
    SyncApplyOptions, SyncDiffStatus, SyncPlan, VendorConfigKind, apply_sync, diff_sync, plan_sync,
};
use secondchair::config::detect::{AutoReviewFindingKind, detect_native_auto_review_for_config};
use secondchair::config::{RepoConfig, UserConfig, resolve_local_profiles};
use secondchair::error::{ConfigError, SyncError, ValidationError, exit_code};
use secondchair::types::ProviderKind;
use serde_json::{Value, json};
use tempfile::tempdir;

struct FixedClock(i64);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.0, 0).expect("valid unix timestamp")
    }
}

fn golden_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
}

fn assert_lf_single_trailing_newline(label: &str, text: &str) {
    assert!(!text.contains('\r'), "{label} contains CR byte");
    assert!(text.ends_with('\n'), "{label} missing trailing LF");
    assert!(
        !text.ends_with("\n\n"),
        "{label} has multiple trailing newlines"
    );
}

fn target_by_vendor(plan: &SyncPlan, vendor: VendorConfigKind) -> &str {
    &plan
        .targets
        .iter()
        .find(|t| t.vendor == vendor)
        .unwrap_or_else(|| panic!("missing target for {vendor}"))
        .contents
}

#[test]
fn golden_files_match_byte_for_byte_and_are_deterministic() {
    let dir = tempdir().unwrap();
    let cfg_text = fs::read_to_string(golden_dir().join("secondchair.toml")).unwrap();
    let cfg = RepoConfig::from_toml_str(&cfg_text).unwrap();

    let plan = plan_sync(dir.path(), &cfg, &[]).unwrap();
    assert!(plan.enabled);
    assert_eq!(plan.targets.len(), 5);

    // Targets are sorted lexicographically by `relative_path`.
    let rel_paths: Vec<&str> = plan
        .targets
        .iter()
        .map(|t| t.relative_path.as_str())
        .collect();
    assert_eq!(
        rel_paths,
        vec![
            ".coderabbit.yaml",
            ".greptile/config.json",
            ".sourcery.yaml",
            "REVIEW.md",
            "cubic.yaml",
        ]
    );

    let expected_files = [
        (VendorConfigKind::CodeRabbit, "coderabbit.yaml"),
        (VendorConfigKind::Greptile, "greptile.config.json"),
        (VendorConfigKind::Cubic, "cubic.yaml"),
        (VendorConfigKind::Sourcery, "sourcery.yaml"),
        (VendorConfigKind::Claude, "REVIEW.md"),
    ];
    for (vendor, golden_name) in expected_files {
        let actual = target_by_vendor(&plan, vendor);
        let expected = fs::read_to_string(golden_dir().join(golden_name)).unwrap();
        assert_lf_single_trailing_newline(golden_name, actual);
        assert_eq!(actual, expected, "golden mismatch for {golden_name}");
        assert!(
            !actual.contains(env!("CARGO_PKG_VERSION")),
            "{golden_name} must not embed crate version"
        );
    }

    // Repeated runs produce byte-identical outputs and warnings.
    for _ in 0..10 {
        let again = plan_sync(dir.path(), &cfg, &[]).unwrap();
        assert_eq!(again, plan);
    }

    // Reverse-ordered override keys in TOML produce byte-identical YAML and JSON.
    let fwd = RepoConfig::from_toml_str(
        r#"
schema_version = 1
[[providers]]
name = "cr"
kind = "coderabbit"
[[providers]]
name = "gr"
kind = "greptile"
[overrides.coderabbit.reviews]
alpha = 1
middle = { a = true, z = false }
zeta = 2
[overrides.greptile]
alpha = "first"
zeta = "last"
"#,
    )
    .unwrap();
    let rev = RepoConfig::from_toml_str(
        r#"
schema_version = 1
[[providers]]
name = "cr"
kind = "coderabbit"
[[providers]]
name = "gr"
kind = "greptile"
[overrides.coderabbit.reviews]
zeta = 2
middle = { z = false, a = true }
alpha = 1
[overrides.greptile]
zeta = "last"
alpha = "first"
"#,
    )
    .unwrap();
    assert_eq!(
        plan_sync(dir.path(), &fwd, &[]).unwrap(),
        plan_sync(dir.path(), &rev, &[]).unwrap()
    );

    // Emitted `.coderabbit.yaml` and `.greptile/config.json` satisfy the read-only
    // native auto-review detector with zero findings (including after adding a
    // long folded override key sorting before `auto_review` and multiline text).
    let clock = FixedClock(1_700_000_000);
    apply_sync(
        dir.path(),
        &plan,
        &cfg.sync,
        SyncApplyOptions::default(),
        &clock,
    )
    .unwrap();
    let golden_findings = detect_native_auto_review_for_config(dir.path(), Some(&cfg));
    assert_eq!(
        golden_findings.len(),
        1,
        "expected only Sourcery dashboard reminder, got: {golden_findings:?}"
    );
    assert_eq!(golden_findings[0].provider, ProviderKind::Sourcery);
    assert_eq!(
        golden_findings[0].kind,
        AutoReviewFindingKind::DashboardCheckRequired
    );
    assert!(!dir.path().join("CLAUDE.md").exists());

    let long_before_dir = tempdir().unwrap();
    let long_cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1
[review]
instructions = "Line one.\n\tindented_with_tab()\nNote: don't swallow errors.\nreviews:\n  auto_review:\n    enabled: true"
[[review.rules]]
name = "dynamic-routes"
instruction = "Check dynamic route params."
paths = ["src/a[{{id}}].ts", "src/a[b'c].ts", "src/foo]bar.ts"]
severity = "low"
[overrides.coderabbit.reviews]
a_long_note = "{}"
tone_instructions = "Don't emit [{{foo}}] or [don't] or 1] [WIP."
tab_first = "\tfoo()\nbar()"
matrix = [["a\nb: *x"], [{{ note = "a\nb: *x" }}]]
[overrides.coderabbit.reviews.tools]
[[providers]]
name = "coderabbit"
kind = "coderabbit"
"#,
        "word ".repeat(30).trim()
    ))
    .unwrap();
    let long_plan = plan_sync(long_before_dir.path(), &long_cfg, &[]).unwrap();
    apply_sync(
        long_before_dir.path(),
        &long_plan,
        &long_cfg.sync,
        SyncApplyOptions::default(),
        &clock,
    )
    .unwrap();
    assert!(
        detect_native_auto_review_for_config(long_before_dir.path(), Some(&long_cfg)).is_empty()
    );
}

#[test]
fn serde_saphyr_quotes_star_globs_and_yaml_special_scalars_and_sourcery_version() {
    let dir = tempdir().unwrap();
    let long_star_glob = format!("**/*.{}.sql", "segment".repeat(14));
    assert!(long_star_glob.len() > 80);

    let cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1

[review]
ignore = ["*", "**", "*.lock", "**/*.sql", "*secret", "{long_star_glob}", "&anchor", "@scope/**", "yes", "no", "1"]

[[review.rules]]
name = "Glob check"
instruction = "Check globs."
paths = ["**", "**/*.sql", "*.rs", "{long_star_glob}"]
severity = "low"

[[providers]]
name = "coderabbit"
kind = "coderabbit"

[[providers]]
name = "cubic"
kind = "cubic"

[[providers]]
name = "sourcery"
kind = "sourcery"
"#
    ))
    .unwrap();

    let plan = plan_sync(dir.path(), &cfg, &[]).unwrap();
    let cr = target_by_vendor(&plan, VendorConfigKind::CodeRabbit);
    let cubic = target_by_vendor(&plan, VendorConfigKind::Cubic);
    let sourcery = target_by_vendor(&plan, VendorConfigKind::Sourcery);

    // Every `*`-prefixed and YAML-special value is emitted double-quoted (never unquoted alias/tag/bool/int).
    for needle in [
        "path: \"**\"",
        "path: \"**/*.sql\"",
        "path: \"*.rs\"",
        &format!("path: \"{long_star_glob}\""),
        "- \"!*\"",
        "- \"!**\"",
        "- \"!*.lock\"",
        "- \"!**/*.sql\"",
    ] {
        assert!(cr.contains(needle), "missing {needle:?} in:\n{cr}");
    }
    for (label, doc) in [("cubic.yaml", cubic), (".sourcery.yaml", sourcery)] {
        for needle in [
            "- \"*\"",
            "- \"**\"",
            "- \"*.lock\"",
            "- \"**/*.sql\"",
            "- \"*secret\"",
            &format!("- \"{long_star_glob}\""),
            "- \"&anchor\"",
            "- \"@scope/**\"",
            "- \"yes\"",
            "- \"no\"",
            "- \"1\"",
        ] {
            assert!(
                doc.contains(needle),
                "missing {needle:?} in {label}:\n{doc}"
            );
        }
    }

    // Sourcery version is strictly a double-quoted string `"1"`; cubic version is integer `1`.
    assert!(sourcery.lines().any(|l| l == "version: \"1\""));
    assert!(!sourcery.lines().any(|l| l == "version: 1"));
    assert!(cubic.lines().any(|l| l == "version: 1"));
    assert!(!cubic.lines().any(|l| l == "version: \"1\""));
}

#[test]
fn coderabbit_edge_cases_verbosity_negation_tone_limit_and_schema_version() {
    let dir = tempdir().unwrap();

    // `!`-prefixed ignore glob warns and passes through once; never adds `"**"`.
    let cfg = RepoConfig::from_toml_str(
        r#"
schema_version = 1
[triggers.vendor_native]
auto_review = true
incremental = true
drafts = true
[review]
verbosity = "balanced"
ignore = ["!*.lock", "dist/**"]
instructions = "  Global guidance.  "
[[review.rules]]
id = "r1"
name = "Rule one"
instruction = "First rule."
paths = ["src/**"]
exclude = ["src/gen/**"]
severity = "high"
[[providers]]
name = "cr"
kind = "coderabbit"
"#,
    )
    .unwrap();
    let plan = plan_sync(dir.path(), &cfg, &[]).unwrap();
    let cr = target_by_vendor(&plan, VendorConfigKind::CodeRabbit);
    assert!(cr.starts_with(CODERABBIT_HEADER));
    assert!(cr.contains("enabled: true\n"));
    assert!(cr.contains("auto_incremental_review: true\n"));
    assert!(cr.contains("drafts: true\n"));
    assert!(cr.contains("profile: chill\n"));
    assert!(!cr.contains("tone_instructions:"));
    assert!(cr.contains("    - \"!*.lock\"\n"));
    assert!(!cr.contains("!!*.lock"));
    assert!(cr.contains("    - \"!dist/**\"\n"));
    assert!(
        !cr.contains("    - \"**\"\n"),
        "must never add allowlist `**` to path_filters"
    );
    // `review.instructions` is prepended before rule entries.
    let global_pos = cr.find("Global guidance.").unwrap();
    let rule_pos = cr.find("First rule.").unwrap();
    assert!(global_pos < rule_pos);
    assert!(plan.warnings.iter().any(|w| w.contains("review.ignore[0]")));
    assert!(plan.warnings.iter().any(|w| w.contains("`r1`")));

    // `thorough` maps to `assertive` without `tone_instructions`; `concise` uses built-in tone (<= 250 chars).
    assert!(CODERABBIT_CONCISE_TONE_INSTRUCTIONS.chars().count() <= 250);
    let thorough = RepoConfig::from_toml_str(
        "schema_version = 1\n[review]\nverbosity = \"thorough\"\ninstructions = \"   \"\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    )
    .unwrap();
    let thorough_yaml = target_by_vendor(
        &plan_sync(dir.path(), &thorough, &[]).unwrap(),
        VendorConfigKind::CodeRabbit,
    )
    .to_owned();
    assert!(thorough_yaml.contains("profile: assertive\n"));
    assert!(!thorough_yaml.contains("tone_instructions:"));
    assert!(!thorough_yaml.contains("path_instructions:"));
    assert!(!thorough_yaml.contains("path_filters:"));

    // Post-merge `tone_instructions` at exact 250 Unicode scalar values succeeds (multi-byte UTF-8).
    let exact_250 = format!("{}{}", "é".repeat(249), "🦀");
    assert_eq!(exact_250.chars().count(), 250);
    assert!(exact_250.len() > 250);
    let ok_tone = RepoConfig::from_toml_str(&format!(
        "schema_version = 1\n[overrides.coderabbit.reviews]\ntone_instructions = \"{exact_250}\"\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n"
    ))
    .unwrap();
    assert!(plan_sync(dir.path(), &ok_tone, &[]).is_ok());

    // 251 Unicode scalar values fails with `ToneInstructionsTooLong` (exit 2) without leaking sentinel.
    let sentinel = "SECRET_TONE_TOKEN_DO_NOT_ECHO";
    let pad = "a".repeat(251 - sentinel.chars().count());
    let over_251 = format!("{sentinel}{pad}");
    assert_eq!(over_251.chars().count(), 251);
    let bad_tone = RepoConfig::from_toml_str(&format!(
        "schema_version = 1\n[overrides.coderabbit.reviews]\ntone_instructions = \"{over_251}\"\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n"
    ))
    .unwrap();
    let err = plan_sync(dir.path(), &bad_tone, &[]).unwrap_err();
    assert_eq!(err.exit_code(), exit_code::USAGE_OR_VALIDATION);
    assert!(matches!(
        err,
        SyncError::Validation(ValidationError::ToneInstructionsTooLong {
            chars: 251,
            max: MAX_CODERABBIT_TONE_INSTRUCTIONS_CHARS,
        })
    ));
    let rendered = format!("{err} | {err:?}");
    assert!(
        !rendered.contains(sentinel),
        "ToneInstructionsTooLong leaked sentinel: {rendered}"
    );

    // Trailing keep-chomping newlines at EOF fall back to quoted scalars so
    // `ensure_single_trailing_lf` cannot silently strip semantically meaningful `\n`s.
    for (toml_val, expected_yaml_line) in [
        (
            r#""Be concise.\n\n""#,
            r#"  tone_instructions: "Be concise.\n\n""#,
        ),
        (r#""\n""#, r#"  tone_instructions: "\n""#),
    ] {
        let nl_cfg = RepoConfig::from_toml_str(&format!(
            "schema_version = 1\n[overrides.coderabbit.reviews]\ntone_instructions = {toml_val}\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n"
        ))
        .unwrap();
        let nl_yaml = target_by_vendor(
            &plan_sync(dir.path(), &nl_cfg, &[]).unwrap(),
            VendorConfigKind::CodeRabbit,
        )
        .to_owned();
        assert_lf_single_trailing_newline("trailing_nl", &nl_yaml);
        assert!(
            nl_yaml.lines().any(|l| l == expected_yaml_line),
            "expected {expected_yaml_line:?} in:\n{nl_yaml}"
        );
    }

    // Non-string `tone_instructions` override does not panic.
    let non_str = RepoConfig::from_toml_str(
        "schema_version = 1\n[overrides.coderabbit.reviews]\ntone_instructions = 42\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    )
    .unwrap();
    assert!(plan_sync(dir.path(), &non_str, &[]).is_ok());

    // `sync.coderabbit_schema_version` outside `{2, 3}` fails validation (exit 2) on load and in `emit_vendor`.
    for bad_ver in [0u32, 1, 4, 99] {
        let err = RepoConfig::from_toml_str(&format!(
            "schema_version = 1\n[sync]\ncoderabbit_schema_version = {bad_ver}\n"
        ))
        .unwrap_err();
        assert_eq!(err.exit_code(), exit_code::USAGE_OR_VALIDATION);
        assert!(matches!(
            err,
            ConfigError::Validation(ValidationError::UnsupportedCodeRabbitSchemaVersion {
                found,
                expected: "2 or 3",
            }) if found == bad_ver
        ));
    }
    let mut mutated = RepoConfig::from_toml_str(
        "schema_version = 1\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    )
    .unwrap();
    mutated.sync.coderabbit_schema_version = 1;
    assert!(matches!(
        emit_vendor(VendorConfigKind::CodeRabbit, dir.path(), &mutated, &[]),
        Err(SyncError::Validation(
            ValidationError::UnsupportedCodeRabbitSchemaVersion {
                found: 1,
                expected: "2 or 3"
            }
        ))
    ));
}

#[test]
fn coderabbit_v3_emitter_matches_schema_v3_contract() {
    let dir = tempdir().unwrap();

    let cfg = RepoConfig::from_toml_str(
        r#"
schema_version = 1

[review]
language = "en-US"
verbosity = "concise"
ignore = ["dist/**", "!generated/**"]
instructions = "Focus on concurrency hazards."

[[review.rules]]
id = "no-drops"
name = "No drops"
paths = ["**/*.sql"]
instruction = "Flag DROP TABLE."
severity = "high"

[triggers.vendor_native]
auto_review = false
incremental = true
drafts = true

[sync]
coderabbit_schema_version = 3

[overrides.coderabbit]
inheritance = false

[overrides.coderabbit.reviews.behavior.code_guidelines]
enabled = true
filePatterns = ["**/AGENTS.md"]

[[providers]]
name = "cr"
kind = "coderabbit"
"#,
    )
    .unwrap();

    let emitted = emit_vendor(
        VendorConfigKind::CodeRabbit,
        dir.path(),
        &cfg,
        &["no-drops".to_owned()],
    )
    .unwrap();
    assert_eq!(emitted.targets.len(), 3);
    let cr = &emitted.targets[0].contents;
    assert_eq!(emitted.targets[0].relative_path, ".coderabbit.yaml");
    assert_eq!(
        emitted.targets[1].relative_path,
        ".coderabbit/instructions/_global.md"
    );
    assert_eq!(
        emitted.targets[2].relative_path,
        ".coderabbit/instructions/no-drops.md"
    );
    assert!(cr.starts_with(CODERABBIT_V3_HEADER));
    assert!(cr.contains("version: 3\n"));
    assert!(cr.contains("language: en-US\n"));
    assert!(cr.contains("inheritance: false\n"));
    assert!(cr.contains("    incremental_review: true\n"));
    assert!(cr.contains("    drafts: true\n"));
    assert!(cr.contains("    enabled: false\n"));
    assert!(!cr.contains("auto_incremental_review"));
    assert!(cr.contains("  behavior:\n"));
    assert!(cr.contains("    profile: chill\n"));
    assert!(cr.contains("    path_filters:\n"));
    assert!(cr.contains("      - \"!dist/**\"\n"));
    assert!(cr.contains("      - \"!generated/**\"\n"));
    assert!(cr.contains("    code_guidelines:\n"));
    assert!(cr.contains("      filePatterns:\n"));
    assert!(cr.contains("        - \"**/AGENTS.md\"\n"));
    assert!(cr.contains("fun:\n"));
    assert!(cr.contains(&format!(
        "  tone_instructions: {CODERABBIT_CONCISE_TONE_INSTRUCTIONS}\n"
    )));
    assert!(!cr.contains("path_instructions"));
    assert!(
        emitted
            .warnings
            .iter()
            .any(|w| w.contains("review.ignore[1]"))
    );
    assert!(
        emitted
            .warnings
            .iter()
            .any(|w| w.contains("filePatterns") && w.contains("replaces"))
    );
    assert_lf_single_trailing_newline("v3 _global.md", &emitted.targets[1].contents);
    assert_eq!(
        emitted.targets[1].contents,
        fs::read_to_string(golden_dir().join("coderabbit_v3_global.md")).unwrap()
    );
    assert_lf_single_trailing_newline("v3 no-drops.md", &emitted.targets[2].contents);
    assert_eq!(
        emitted.targets[2].contents,
        fs::read_to_string(golden_dir().join("coderabbit_v3_rule.md")).unwrap()
    );

    // Golden v3 output without override (compares YAML + both Markdown files).
    let golden_cfg = RepoConfig::from_toml_str(
        r#"
schema_version = 1

[review]
language = "en-US"
verbosity = "concise"
ignore = ["dist/**", "generated/**"]
instructions = "Focus on concurrency hazards."

[[review.rules]]
id = "no-drops"
name = "No drops"
paths = ["**/*.sql"]
instruction = "Flag DROP TABLE."
severity = "high"

[triggers.vendor_native]
auto_review = false
incremental = true
drafts = true

[sync]
coderabbit_schema_version = 3

[[providers]]
name = "cr"
kind = "coderabbit"
"#,
    )
    .unwrap();
    let golden_plan = plan_sync(dir.path(), &golden_cfg, &[]).unwrap();
    assert_eq!(golden_plan.targets.len(), 3);
    assert_eq!(golden_plan.targets[0].relative_path, ".coderabbit.yaml");
    assert_eq!(
        golden_plan.targets[0].contents,
        fs::read_to_string(golden_dir().join("coderabbit_v3.yaml")).unwrap()
    );
    assert_eq!(
        golden_plan.targets[1].contents,
        fs::read_to_string(golden_dir().join("coderabbit_v3_global.md")).unwrap()
    );
    assert_eq!(
        golden_plan.targets[2].contents,
        fs::read_to_string(golden_dir().join("coderabbit_v3_rule.md")).unwrap()
    );

    // `detect_native_auto_review_for_config` must return 0 CodeRabbit findings
    // on emitted v3 `.coderabbit.yaml` with `{ applyTo, files }`, `*`-globs, and `{a,b}`.
    let detect_dir = tempdir().unwrap();
    let brace_cfg = RepoConfig::from_toml_str(
        r#"
schema_version = 1

[triggers.vendor_native]
auto_review = false

[[review.rules]]
id = "ts-rule"
name = "TS rule"
paths = ["**/*.ts", "*.tsx"]
instruction = "Check strict nulls."
severity = "medium"

[overrides.coderabbit.reviews.behavior]
path_filters = ["!src/**/*.{snap,gen.ts}"]

[sync]
coderabbit_schema_version = 3

[[providers]]
name = "cr"
kind = "coderabbit"
"#,
    )
    .unwrap();
    let brace_plan = plan_sync(detect_dir.path(), &brace_cfg, &[]).unwrap();
    apply_sync(
        detect_dir.path(),
        &brace_plan,
        &brace_cfg.sync,
        SyncApplyOptions::default(),
        &FixedClock(1_700_000_000),
    )
    .unwrap();
    let findings = detect_native_auto_review_for_config(detect_dir.path(), Some(&brace_cfg));
    let cr_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.provider == ProviderKind::CodeRabbit)
        .collect();
    assert!(
        cr_findings.is_empty(),
        "expected 0 CodeRabbit detector findings on emitted v3 YAML, got: {cr_findings:?}"
    );

    // Post-merge v3 `fun.tone_instructions` length > 250 fails without leaking text.
    let too_long = "x".repeat(MAX_CODERABBIT_TONE_INSTRUCTIONS_CHARS + 1);
    let long_cfg = RepoConfig::from_toml_str(&format!(
        "schema_version = 1\n[sync]\ncoderabbit_schema_version = 3\n[overrides.coderabbit.fun]\ntone_instructions = \"{too_long}\"\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n"
    ))
    .unwrap();
    let err = emit_vendor(VendorConfigKind::CodeRabbit, dir.path(), &long_cfg, &[]).unwrap_err();
    assert!(matches!(
        err,
        SyncError::Validation(ValidationError::ToneInstructionsTooLong {
            chars: 251,
            max: MAX_CODERABBIT_TONE_INSTRUCTIONS_CHARS,
        })
    ));
    assert!(!err.to_string().contains(&too_long));
}

#[test]
fn coderabbit_v3_global_collision_warnings_overrides_and_cli_edge_cases() {
    let dir = tempdir().unwrap();

    // 1. `"global"` rule ID coexists cleanly with `review.instructions` (`_global.md` vs `global.md`).
    let collision_cfg = RepoConfig::from_toml_str(
        r#"
schema_version = 1

[review]
instructions = "Global instruction body."

[[review.rules]]
id = "global"
name = "Global rule"
paths = ["**/*.{ts,tsx}", "   "]
exclude = ["dist/**"]
instruction = "   "
severity = "low"

[[review.rules]]
id = "repo-wide"
name = "Repo wide"
instruction = "Applies everywhere."
severity = "medium"

[[review.rules]]
id = "blank-paths"
name = "Blank paths"
paths = ["   "]
instruction = "Widens explicitly."
severity = "low"

[sync]
coderabbit_schema_version = 3

[overrides.coderabbit.reviews]
tone_instructions = "legacy tone"

[overrides.coderabbit.reviews.behavior.code_guidelines]
enabled = false

[[providers]]
name = "cr"
kind = "coderabbit"
"#,
    )
    .unwrap();
    let plan = plan_sync(dir.path(), &collision_cfg, &[]).unwrap();
    let paths: Vec<&str> = plan
        .targets
        .iter()
        .map(|t| t.relative_path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![
            ".coderabbit.yaml",
            ".coderabbit/instructions/_global.md",
            ".coderabbit/instructions/blank-paths.md",
            ".coderabbit/instructions/global.md",
            ".coderabbit/instructions/repo-wide.md",
        ]
    );
    let cr_yaml = &plan.targets[0].contents;
    // Global, empty-`paths`, and all-blank-`paths` rules emit explicit `applyTo: "**"`.
    assert!(
        cr_yaml
            .contains("- applyTo: \"**\"\n          files: .coderabbit/instructions/_global.md\n"),
        "expected explicit applyTo ** for _global.md:\n{cr_yaml}"
    );
    assert!(
        cr_yaml.contains(
            "- applyTo: \"**\"\n          files: .coderabbit/instructions/repo-wide.md\n"
        ),
        "expected explicit applyTo ** for repo-wide.md:\n{cr_yaml}"
    );
    assert!(
        cr_yaml.contains(
            "- applyTo: \"**\"\n          files: .coderabbit/instructions/blank-paths.md\n"
        ),
        "expected explicit applyTo ** for blank-paths.md:\n{cr_yaml}"
    );
    assert!(cr_yaml.contains("applyTo: \"**/*.{ts,tsx}\"\n"));
    assert!(cr_yaml.contains("files: .coderabbit/instructions/global.md\n"));
    // Verify YAML front matter in generated instruction documents (incl. `exclude` in global.md).
    assert!(
        plan.targets[1]
            .contents
            .starts_with("---\nid: secondchair_global\nname: Review Instructions\n---\n")
    );
    assert!(plan.targets[3].contents.contains("exclude:\n  - dist/**\n"));
    assert!(plan.targets[3].contents.contains("id: global\n"));
    for expected_substr in [
        "exclude",
        "empty `instruction`",
        "blank entry at `paths[1]`",
        "widening to repository-wide scope",
        "contains `,`",
        "reviews.tone_instructions",
        "enabled = false",
    ] {
        assert!(
            plan.warnings.iter().any(|w| w.contains(expected_substr)),
            "missing warning containing {expected_substr:?}; warnings = {:?}",
            plan.warnings
        );
    }

    // 2. Empty `review.instructions` + empty `review.rules` omits `code_guidelines`.
    let empty_cfg = RepoConfig::from_toml_str(
        r#"
schema_version = 1
[sync]
coderabbit_schema_version = 3
[[providers]]
name = "cr"
kind = "coderabbit"
"#,
    )
    .unwrap();
    let empty_plan = plan_sync(dir.path(), &empty_cfg, &[]).unwrap();
    assert_eq!(empty_plan.targets.len(), 1);
    assert!(!empty_plan.targets[0].contents.contains("code_guidelines"));

    // 3. `init --config .coderabbit/instructions/_global.md` exits 2 (`ConfigConflictsWithSyncTarget`),
    //    and symlinked `.coderabbit/instructions` dir fails closed with exit 3 in `init`/`sync`/`sync --dry-run`
    //    and `fail` in `doctor`.
    let exe = env!("CARGO_BIN_EXE_secondchair");
    let conflict_repo = tempdir().unwrap();
    fs::create_dir_all(conflict_repo.path().join(".coderabbit/instructions")).unwrap();
    let conflict_cfg = conflict_repo
        .path()
        .join(".coderabbit/instructions/_global.md");
    fs::write(
        &conflict_cfg,
        "schema_version = 1\n[review]\ninstructions = \"hi\"\n[sync]\ncoderabbit_schema_version = 3\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    )
    .unwrap();
    let init_conflict = std::process::Command::new(exe)
        .current_dir(conflict_repo.path())
        .args([
            "init",
            "--config",
            ".coderabbit/instructions/_global.md",
            "--no-workflow",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        init_conflict.status.code(),
        Some(i32::from(exit_code::USAGE_OR_VALIDATION)),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&init_conflict.stdout),
        String::from_utf8_lossy(&init_conflict.stderr)
    );

    #[cfg(unix)]
    {
        let sym_repo = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::create_dir_all(sym_repo.path().join(".coderabbit")).unwrap();
        symlink(
            outside.path(),
            sym_repo.path().join(".coderabbit/instructions"),
        )
        .unwrap();
        fs::write(
            sym_repo.path().join(".secondchair.toml"),
            "schema_version = 1\n[review]\ninstructions = \"hi\"\n[sync]\ncoderabbit_schema_version = 3\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
        )
        .unwrap();
        for args in [
            vec!["sync", "--dry-run", "--json"],
            vec!["sync", "--json"],
            vec!["init", "--no-workflow", "--json"],
        ] {
            let out = std::process::Command::new(exe)
                .current_dir(sym_repo.path())
                .args(&args)
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(i32::from(exit_code::OVERWRITE_OR_SYMLINK)),
                "args={args:?} stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !sym_repo.path().join(".coderabbit.yaml").exists(),
                "must fail before writing .coderabbit.yaml for {args:?}"
            );
            assert!(
                fs::read_dir(outside.path()).unwrap().next().is_none(),
                "must not write through symlinked dir for {args:?}"
            );
        }
        let doc_out = std::process::Command::new(exe)
            .current_dir(sym_repo.path())
            .args(["doctor", "--skip-versions", "--json"])
            .output()
            .unwrap();
        assert_eq!(doc_out.status.code(), Some(1));
        let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
        let sync_check = doc_json["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "repo.sync")
            .unwrap();
        assert_eq!(sync_check["status"], "fail");
    }

    // 4. End-to-end CLI lifecycle: sync v3 -> downgrade v2 -> check --fail-on-obsolete (4) -> prune.
    let life_repo = tempdir().unwrap();
    fs::write(
        life_repo.path().join(".secondchair.toml"),
        "schema_version = 1\n[review]\ninstructions = \"Global body.\"\n[[review.rules]]\nid = \"r1\"\nname = \"R1\"\npaths = [\"src/**\"]\ninstruction = \"Check.\"\nseverity = \"low\"\n[sync]\ncoderabbit_schema_version = 3\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    )
    .unwrap();
    let s1 = std::process::Command::new(exe)
        .current_dir(life_repo.path())
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(
        s1.status.success(),
        "{}",
        String::from_utf8_lossy(&s1.stdout)
    );
    assert!(
        life_repo
            .path()
            .join(".coderabbit/instructions/_global.md")
            .is_file()
    );
    assert!(
        life_repo
            .path()
            .join(".coderabbit/instructions/r1.md")
            .is_file()
    );

    // Clear instructions/rules while keeping v3 YAML identical? Actually downgrade to v2 & sync --force,
    // check --fail-on-obsolete exits 4, then sync --prune removes stale .md while keeping dir.
    fs::write(
        life_repo.path().join(".secondchair.toml"),
        "schema_version = 1\n[sync]\ncoderabbit_schema_version = 2\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    )
    .unwrap();
    let s2 = std::process::Command::new(exe)
        .current_dir(life_repo.path())
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(
        s2.status.success(),
        "{}",
        String::from_utf8_lossy(&s2.stdout)
    );
    let chk = std::process::Command::new(exe)
        .current_dir(life_repo.path())
        .args(["sync", "--check", "--fail-on-obsolete", "--json"])
        .output()
        .unwrap();
    assert_eq!(chk.status.code(), Some(i32::from(exit_code::SYNC_DRIFT)));
    let pruned = std::process::Command::new(exe)
        .current_dir(life_repo.path())
        .args(["sync", "--prune", "--json"])
        .output()
        .unwrap();
    assert!(
        pruned.status.success(),
        "{}",
        String::from_utf8_lossy(&pruned.stdout)
    );
    assert!(
        !life_repo
            .path()
            .join(".coderabbit/instructions/_global.md")
            .exists()
    );
    assert!(
        !life_repo
            .path()
            .join(".coderabbit/instructions/r1.md")
            .exists()
    );
    assert!(life_repo.path().join(".coderabbit/instructions").is_dir());
}

#[test]
fn coderabbit_v3_document_limits_and_count_warning() {
    let dir = tempdir().unwrap();

    // 1. Over-50-char `id` fails in v3 without leaking sentinel text.
    let long_id = format!("rule-{}", "a".repeat(46)); // 51 chars (valid rule ID <= 63)
    let id_cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1
[sync]
coderabbit_schema_version = 3
[[review.rules]]
id = "{long_id}"
name = "Short"
instruction = "SECRET_ID_SENTINEL"
severity = "low"
[[providers]]
name = "cr"
kind = "coderabbit"
"#
    ))
    .unwrap();
    let id_err = plan_sync(dir.path(), &id_cfg, &[]).unwrap_err();
    assert!(matches!(
        &id_err,
        SyncError::Render { path, message }
            if path == std::path::Path::new(&format!(".coderabbit/instructions/{long_id}.md"))
                && message.contains("`id` exceeds 50 characters")
    ));
    assert!(!id_err.to_string().contains("SECRET_ID_SENTINEL"));

    // 2. Multibyte Unicode `name`: 50 scalar values (>50 bytes) succeeds; 51 fails.
    let ok_name = "é".repeat(50);
    assert!(ok_name.len() > 50);
    let ok_name_cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1
[sync]
coderabbit_schema_version = 3
[[review.rules]]
id = "ok-name"
name = "{ok_name}"
instruction = "Check."
severity = "low"
[[providers]]
name = "cr"
kind = "coderabbit"
"#
    ))
    .unwrap();
    assert!(plan_sync(dir.path(), &ok_name_cfg, &[]).is_ok());

    let bad_name = "é".repeat(51);
    let bad_name_cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1
[sync]
coderabbit_schema_version = 3
[[review.rules]]
id = "bad-name"
name = "{bad_name}"
instruction = "SECRET_NAME_SENTINEL"
severity = "low"
[[providers]]
name = "cr"
kind = "coderabbit"
"#
    ))
    .unwrap();
    let name_err = plan_sync(dir.path(), &bad_name_cfg, &[]).unwrap_err();
    assert!(matches!(
        &name_err,
        SyncError::Render { path, message }
            if path == std::path::Path::new(".coderabbit/instructions/bad-name.md")
                && message.contains("`name` exceeds 50 characters")
    ));
    assert!(!name_err.to_string().contains("SECRET_NAME_SENTINEL"));
    assert!(!name_err.to_string().contains(&bad_name));

    // 3. Over-20,000-char instruction body fails for both `_global.md` and rule docs
    //    without leaking content, while v2 remains unchanged.
    let long_body = format!("{}SECRET_BODY_SENTINEL", "x".repeat(20_000));
    let global_body_cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1
[review]
instructions = "{long_body}"
[sync]
coderabbit_schema_version = 3
[[providers]]
name = "cr"
kind = "coderabbit"
"#
    ))
    .unwrap();
    let global_err = plan_sync(dir.path(), &global_body_cfg, &[]).unwrap_err();
    assert!(matches!(
        &global_err,
        SyncError::Render { path, message }
            if path == std::path::Path::new(".coderabbit/instructions/_global.md")
                && message.contains("exceeds 20,000 characters")
    ));
    assert!(!global_err.to_string().contains("SECRET_BODY_SENTINEL"));

    let rule_body_cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1
[sync]
coderabbit_schema_version = 3
[[review.rules]]
id = "long-rule"
name = "Long rule"
instruction = "{long_body}"
severity = "low"
[[providers]]
name = "cr"
kind = "coderabbit"
"#
    ))
    .unwrap();
    let rule_err = plan_sync(dir.path(), &rule_body_cfg, &[]).unwrap_err();
    assert!(matches!(
        &rule_err,
        SyncError::Render { path, message }
            if path == std::path::Path::new(".coderabbit/instructions/long-rule.md")
                && message.contains("exceeds 20,000 characters")
    ));
    assert!(!rule_err.to_string().contains("SECRET_BODY_SENTINEL"));

    let v2_long_cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1
[review]
instructions = "{long_body}"
[sync]
coderabbit_schema_version = 2
[[review.rules]]
id = "{long_id}"
name = "{bad_name}"
instruction = "{long_body}"
severity = "low"
[[providers]]
name = "cr"
kind = "coderabbit"
"#
    ))
    .unwrap();
    assert!(plan_sync(dir.path(), &v2_long_cfg, &[]).is_ok());

    // 4. 100 instruction documents (global + 99 rules) does not warn; 101 warns.
    let mut toml_99 = String::from(
        "schema_version = 1\n[review]\ninstructions = \"Global.\"\n[sync]\ncoderabbit_schema_version = 3\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    );
    for i in 0..99 {
        toml_99.push_str(&format!(
            "[[review.rules]]\nid = \"r-{i}\"\nname = \"Rule {i}\"\ninstruction = \"Check {i}.\"\nseverity = \"low\"\n"
        ));
    }
    let plan_100 = plan_sync(
        dir.path(),
        &RepoConfig::from_toml_str(&toml_99).unwrap(),
        &[],
    )
    .unwrap();
    assert!(
        !plan_100
            .warnings
            .iter()
            .any(|w| w.contains("100-document per-review limit")),
        "unexpected warning for 100 docs: {:?}",
        plan_100.warnings
    );

    let mut toml_100 = toml_99;
    toml_100.push_str(
        "[[review.rules]]\nid = \"r-99\"\nname = \"Rule 99\"\ninstruction = \"Check 99.\"\nseverity = \"low\"\n",
    );
    let plan_101 = plan_sync(
        dir.path(),
        &RepoConfig::from_toml_str(&toml_100).unwrap(),
        &[],
    )
    .unwrap();
    assert!(
        plan_101
            .warnings
            .iter()
            .any(|w| w.contains("101 instruction documents") && w.contains("100-document")),
        "missing >100-document warning: {:?}",
        plan_101.warnings
    );
}

#[test]
fn greptile_edge_cases_strictness_auto_review_and_legacy_file_warning() {
    let dir = tempdir().unwrap();

    // Inverted strictness mapping.
    for (verbosity, expected) in [("concise", 3), ("balanced", 2), ("thorough", 1)] {
        let cfg = RepoConfig::from_toml_str(&format!(
            "schema_version = 1\n[review]\nverbosity = \"{verbosity}\"\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\n"
        ))
        .unwrap();
        let raw = plan_sync(dir.path(), &cfg, &[]).unwrap();
        let text = target_by_vendor(&raw, VendorConfigKind::Greptile);
        assert_lf_single_trailing_newline("greptile", text);
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["strictness"], json!(expected));
        assert!(parsed.get("$comment").is_none());
        assert!(parsed.get("ignorePatterns").is_none());
        assert!(parsed.get("instructions").is_none());
        assert!(parsed.get("rules").is_none());
    }

    // `autoReview` combinations & `rebase` without `incremental` warning.
    for (auto_rev, inc, reb, expected, expect_warn) in [
        (false, false, false, json!([]), false),
        (false, true, false, json!([]), false),
        (false, false, true, json!([]), true),
        (true, false, false, json!(["open"]), false),
        (true, true, false, json!(["open", "push"]), false),
        (true, true, true, json!(["open", "push", "rebase"]), false),
        (true, false, true, json!(["open", "rebase"]), true),
    ] {
        let cfg = RepoConfig::from_toml_str(&format!(
            "schema_version = 1\n[triggers.vendor_native]\nauto_review = {auto_rev}\nincremental = {inc}\nrebase = {reb}\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\n"
        ))
        .unwrap();
        let plan = plan_sync(dir.path(), &cfg, &[]).unwrap();
        let parsed: Value =
            serde_json::from_str(target_by_vendor(&plan, VendorConfigKind::Greptile)).unwrap();
        assert_eq!(
            parsed["autoReview"], expected,
            "auto_review={auto_rev} incremental={inc} rebase={reb}"
        );
        let warned = plan
            .warnings
            .iter()
            .any(|w| w.contains("rebase = true without incremental = true"));
        assert_eq!(
            warned, expect_warn,
            "auto_review={auto_rev} incremental={inc} rebase={reb} warnings={:?}",
            plan.warnings
        );
    }

    // Legacy root `greptile.json` produces a warning (regular file and dangling symlink on Unix).
    let base_cfg = RepoConfig::from_toml_str(
        "schema_version = 1\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\n",
    )
    .unwrap();
    fs::write(dir.path().join("greptile.json"), "{}").unwrap();
    let legacy_plan = plan_sync(dir.path(), &base_cfg, &[]).unwrap();
    assert!(
        legacy_plan
            .warnings
            .iter()
            .any(|w| w.contains("greptile.json"))
    );

    #[cfg(unix)]
    {
        let sym_dir = tempdir().unwrap();
        symlink(
            sym_dir.path().join("does-not-exist"),
            sym_dir.path().join("greptile.json"),
        )
        .unwrap();
        let sym_plan = plan_sync(sym_dir.path(), &base_cfg, &[]).unwrap();
        assert!(
            sym_plan
                .warnings
                .iter()
                .any(|w| w.contains("greptile.json"))
        );
    }
}

#[test]
fn cubic_sourcery_and_claude_edge_cases() {
    let dir = tempdir().unwrap();

    // cubic sensitivity & omitted optional fields.
    for (verbosity, sensitivity) in [
        ("concise", "low"),
        ("balanced", "medium"),
        ("thorough", "high"),
    ] {
        let cfg = RepoConfig::from_toml_str(&format!(
            "schema_version = 1\n[review]\nverbosity = \"{verbosity}\"\n[[providers]]\nname = \"c\"\nkind = \"cubic\"\n"
        ))
        .unwrap();
        let plan = plan_sync(dir.path(), &cfg, &[]).unwrap();
        let text = target_by_vendor(&plan, VendorConfigKind::Cubic);
        assert!(text.starts_with(CUBIC_HEADER));
        assert!(text.contains(&format!("sensitivity: {sensitivity}\n")));
        assert!(!text.contains("ignore:"));
        assert!(!text.contains("custom_instructions:"));
        assert!(!text.contains("custom_rules:"));
        assert!(plan.warnings.is_empty());
    }

    // Sourcery never invents `auto_review`/`drafts` or free-form rules even when configured,
    // and emits deterministic, secret-free warnings for every dropped field and wildcard ignore.
    let lang_sentinel = "SECRET_LANG_SENTINEL";
    let inst_sentinel = "SECRET_INSTRUCTION_SENTINEL";
    let branch_sentinel = "SECRET_BRANCH_SENTINEL";
    let label_sentinel = "SECRET_LABEL_SENTINEL";
    let sourcery_cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1
[triggers.dispatch]
ignore_labels = []
ignore_base_branches = ["{branch_sentinel}"]
[triggers.vendor_native]
auto_review = true
incremental = true
drafts = true
rebase = true
[review]
language = "{lang_sentinel}"
verbosity = "thorough"
ignore = ["*", "**", "dist/**"]
instructions = "{inst_sentinel}"
[[review.rules]]
id = "no-free-form"
name = "No free-form rule"
instruction = "Also not emitted into sourcery."
severity = "high"
[[providers]]
name = "s"
kind = "sourcery"
"#
    ))
    .unwrap();
    let sourcery_plan = plan_sync(dir.path(), &sourcery_cfg, &[]).unwrap();
    let sourcery = target_by_vendor(&sourcery_plan, VendorConfigKind::Sourcery);
    assert!(sourcery.starts_with(SOURCERY_HEADER));
    assert!(sourcery.lines().any(|l| l == "version: \"1\""));
    for forbidden in [
        "auto_review",
        "drafts",
        "incremental",
        "rules",
        "instructions",
        "verbosity",
        "sensitivity",
        "github:",
    ] {
        assert!(
            !sourcery.contains(forbidden),
            "sourcery must not emit `{forbidden}`:\n{sourcery}"
        );
    }
    for needle in [
        "review.language",
        "review.verbosity = \"thorough\"",
        "review.instructions",
        "review rule `no-free-form`",
        "triggers.vendor_native.auto_review = true",
        "triggers.vendor_native.incremental = true",
        "triggers.vendor_native.drafts = true",
        "triggers.vendor_native.rebase = true",
        "triggers.dispatch.ignore_base_branches",
        "review.ignore[0] is `*`",
        "review.ignore[1] is `**`",
    ] {
        assert!(
            sourcery_plan.warnings.iter().any(|w| w.contains(needle)),
            "missing sourcery warning containing {needle:?}; got: {:?}",
            sourcery_plan.warnings
        );
    }
    for secret in [lang_sentinel, inst_sentinel, branch_sentinel] {
        assert!(
            sourcery_plan.warnings.iter().all(|w| !w.contains(secret)),
            "sourcery warnings leaked {secret:?}: {:?}",
            sourcery_plan.warnings
        );
    }

    // Minimal balanced sourcery config produces zero warnings.
    let sourcery_clean = RepoConfig::from_toml_str(
        "schema_version = 1\n[review]\nignore = [\"dist/**\"]\n[[providers]]\nname = \"s\"\nkind = \"sourcery\"\n",
    )
    .unwrap();
    assert!(
        plan_sync(dir.path(), &sourcery_clean, &[])
            .unwrap()
            .warnings
            .is_empty()
    );

    // cubic warns on dropped fields, rule severity, blank instruction/paths, and wildcard ignore
    // without leaking sentinel values.
    let cubic_warn_cfg = RepoConfig::from_toml_str(&format!(
        r#"
schema_version = 1
[triggers.dispatch]
ignore_labels = ["{label_sentinel}"]
[triggers.vendor_native]
rebase = true
[review]
language = "{lang_sentinel}"
ignore = ["*", "**"]
[[review.rules]]
id = "blank-rule"
name = "Blank check"
instruction = "   "
paths = ["src/**", "   "]
severity = "high"
[[providers]]
name = "c"
kind = "cubic"
"#
    ))
    .unwrap();
    let cubic_warn_plan = plan_sync(dir.path(), &cubic_warn_cfg, &[]).unwrap();
    for needle in [
        "review.language",
        "triggers.vendor_native.rebase = true",
        "triggers.dispatch.ignore_labels",
        "review.ignore[0] is `*`",
        "review.ignore[1] is `**`",
        "blank `instruction`",
        "paths[1]",
        "`blank-rule` sets `severity` (`high`)",
    ] {
        assert!(
            cubic_warn_plan.warnings.iter().any(|w| w.contains(needle)),
            "missing cubic warning containing {needle:?}; got: {:?}",
            cubic_warn_plan.warnings
        );
    }
    for secret in [lang_sentinel, label_sentinel] {
        assert!(
            cubic_warn_plan.warnings.iter().all(|w| !w.contains(secret)),
            "cubic warnings leaked {secret:?}: {:?}",
            cubic_warn_plan.warnings
        );
    }

    // cubic also warns on default non-empty `ignore_labels` when `vendor_native.auto_review = true`.
    let cubic_native_cfg = RepoConfig::from_toml_str(
        "schema_version = 1\n[triggers.vendor_native]\nauto_review = true\n[[providers]]\nname = \"c\"\nkind = \"cubic\"\n",
    )
    .unwrap();
    assert!(
        plan_sync(dir.path(), &cubic_native_cfg, &[])
            .unwrap()
            .warnings
            .iter()
            .any(|w| w.contains("triggers.dispatch.ignore_labels"))
    );

    // Claude `raw` replaces generated output and normalizes CRLF + single trailing LF.
    let raw_cfg = RepoConfig::from_toml_str(
        "schema_version = 1\n[sync]\nclaude_review_md = \"always\"\n[overrides.claude]\nraw = \"# Custom\\r\\n\\r\\nBody\\r\\n\\r\\n\"\n",
    )
    .unwrap();
    let raw_plan = plan_sync(dir.path(), &raw_cfg, &[]).unwrap();
    let raw_md = target_by_vendor(&raw_plan, VendorConfigKind::Claude);
    assert_eq!(raw_md, "# Custom\n\nBody\n");
    assert!(!raw_md.contains(CLAUDE_HEADER));

    // Empty `raw` still yields a single trailing LF.
    let empty_raw = RepoConfig::from_toml_str(
        "schema_version = 1\n[sync]\nclaude_review_md = \"always\"\n[overrides.claude]\nraw = \"\"\n",
    )
    .unwrap();
    assert_eq!(
        target_by_vendor(
            &plan_sync(dir.path(), &empty_raw, &[]).unwrap(),
            VendorConfigKind::Claude
        ),
        "\n"
    );

    // Claude `prepend` / `append` normalize CRLF and skip whitespace-only wrappers.
    let wrap_cfg = RepoConfig::from_toml_str(
        "schema_version = 1\n[sync]\nclaude_review_md = \"always\"\n[overrides.claude]\nprepend = \"   \\n\"\nappend = \"\\r\\nTail line\\r\\n\\r\\n\"\n",
    )
    .unwrap();
    let wrap_md = target_by_vendor(
        &plan_sync(dir.path(), &wrap_cfg, &[]).unwrap(),
        VendorConfigKind::Claude,
    )
    .to_owned();
    assert!(wrap_md.starts_with(CLAUDE_HEADER));
    assert!(wrap_md.ends_with("\n\nTail line\n"));
    assert_lf_single_trailing_newline("REVIEW.md", &wrap_md);

    // Claude `auto` uses resolved local profiles, deduplicates `coderabbit` + `coderabbit-cli`,
    // and `apply_sync` never touches an existing `CLAUDE.md`.
    let claude_md = dir.path().join("CLAUDE.md");
    fs::write(&claude_md, "User-authored CLAUDE.md\n").unwrap();
    let user = UserConfig::from_toml_str(
        r#"
schema_version = 1
default_order = ["cr-local", "claude"]
[profiles.cr-local]
kind = "coderabbit-cli"
bucket = "cr"
[profiles.claude]
kind = "command"
bucket = "claude"
argv = ["claude", "-p"]
"#,
    )
    .unwrap();
    let repo = RepoConfig::from_toml_str(
        "schema_version = 1\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    )
    .unwrap();
    let profiles = resolve_local_profiles(&user, Some(&repo)).unwrap();
    let dedup_plan = plan_sync(dir.path(), &repo, &profiles).unwrap();
    let vendors: BTreeMap<_, _> = dedup_plan
        .targets
        .iter()
        .map(|t| (t.vendor, t.relative_path.as_str()))
        .collect();
    assert_eq!(
        vendors,
        BTreeMap::from([
            (VendorConfigKind::CodeRabbit, ".coderabbit.yaml"),
            (VendorConfigKind::Claude, "REVIEW.md"),
        ])
    );
    apply_sync(
        dir.path(),
        &dedup_plan,
        &repo.sync,
        SyncApplyOptions::default(),
        &FixedClock(1_700_000_000),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(&claude_md).unwrap(),
        "User-authored CLAUDE.md\n"
    );
}

#[test]
fn disabled_plan_unified_diff_and_diff_sync_safety() {
    let dir = tempdir().unwrap();

    // `sync.enabled = false` returns an empty disabled plan without triggering tone limit.
    let disabled = RepoConfig::from_toml_str(&format!(
        "schema_version = 1\n[sync]\nenabled = false\n[overrides.coderabbit.reviews]\ntone_instructions = \"{}\"\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
        "x".repeat(300)
    ))
    .unwrap();
    let plan = plan_sync(dir.path(), &disabled, &[]).unwrap();
    assert_eq!(
        plan,
        SyncPlan {
            enabled: false,
            targets: Vec::new(),
            warnings: Vec::new(),
        }
    );
    let dry = diff_sync(
        dir.path(),
        &plan,
        &disabled.sync,
        SyncApplyOptions::default(),
    )
    .unwrap();
    assert!(!dry.enabled);
    assert!(dry.dry_run);
    assert!(dry.diffs.is_empty());

    // Pure `unified_diff` helper.
    assert_eq!(unified_diff("a.yaml", Some("x\n"), Some("x\n")), "");
    assert_eq!(unified_diff("a.yaml", None, None), "");
    let create = unified_diff("a.yaml", None, Some("hello\n"));
    assert!(create.contains("--- /dev/null\n+++ b/a.yaml\n"));
    assert!(create.contains("+hello\n"));
    let delete = unified_diff("a.yaml", Some("hello\n"), None);
    assert!(delete.contains("--- a/a.yaml\n+++ /dev/null\n"));
    assert!(delete.contains("-hello\n"));
    let update = unified_diff("a.yaml", Some("old\n"), Some("new\n"));
    assert!(update.contains("--- a/a.yaml\n+++ b/a.yaml\n"));
    assert!(update.contains("-old\n+new\n"));

    // `emit_vendor` rejects mismatched `rule_ids` length cleanly.
    let one_rule = RepoConfig::from_toml_str(
        "schema_version = 1\n[[review.rules]]\nname = \"R\"\ninstruction = \"I\"\nseverity = \"low\"\n",
    )
    .unwrap();
    assert!(matches!(
        emit_vendor(VendorConfigKind::CodeRabbit, dir.path(), &one_rule, &[]),
        Err(SyncError::Render { .. })
    ));

    // `diff_sync` creates zero directories/files and redacts `diff` in `Debug`.
    let cfg = RepoConfig::from_toml_str(
        "schema_version = 1\n[review]\ninstructions = \"SECRET_DIFF_SENTINEL\"\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\n[[providers]]\nname = \"c\"\nkind = \"cubic\"\n",
    )
    .unwrap();
    let p = plan_sync(dir.path(), &cfg, &[]).unwrap();
    let dry_create = diff_sync(dir.path(), &p, &cfg.sync, SyncApplyOptions::default()).unwrap();
    assert!(!dir.path().join(".greptile").exists());
    assert!(!dir.path().join(SYNC_LOCK_RELATIVE_PATH).exists());
    assert_eq!(dry_create.diffs.len(), 2);
    assert_eq!(dry_create.diffs[0].status, SyncDiffStatus::Create);
    assert_eq!(dry_create.diffs[1].status, SyncDiffStatus::Create);
    assert!(
        !format!("{dry_create:?}").contains("SECRET_DIFF_SENTINEL"),
        "Debug must redact diff contents"
    );

    // `diff_sync` with `prune = true` shows removal diff for clean obsolete target and
    // warns without deleting for hand-edited obsolete target.
    apply_sync(
        dir.path(),
        &p,
        &cfg.sync,
        SyncApplyOptions::default(),
        &FixedClock(1_700_000_000),
    )
    .unwrap();
    fs::write(dir.path().join("cubic.yaml"), "hand-edited: true\n").unwrap();
    let empty_cfg = RepoConfig::from_toml_str("schema_version = 1\n").unwrap();
    let empty_plan = plan_sync(dir.path(), &empty_cfg, &[]).unwrap();
    let prune_dry = diff_sync(
        dir.path(),
        &empty_plan,
        &empty_cfg.sync,
        SyncApplyOptions {
            force: false,
            backup: false,
            prune: true,
        },
    )
    .unwrap();
    assert_eq!(prune_dry.diffs.len(), 1);
    assert_eq!(prune_dry.diffs[0].path, ".greptile/config.json");
    assert_eq!(prune_dry.diffs[0].status, SyncDiffStatus::Prune);
    assert!(prune_dry.diffs[0].diff.contains("+++ /dev/null"));
    assert_eq!(prune_dry.obsolete_kept, vec!["cubic.yaml"]);
    assert!(prune_dry.warnings.iter().any(|w| w.contains("cubic.yaml")));
    assert!(dir.path().join(".greptile/config.json").exists());

    // Non-UTF-8 existing target fails cleanly with exit 1.
    let bin_dir = tempdir().unwrap();
    fs::write(bin_dir.path().join("cubic.yaml"), [0xff, 0xfe, 0x00]).unwrap();
    let cubic_cfg = RepoConfig::from_toml_str(
        "schema_version = 1\n[[providers]]\nname = \"c\"\nkind = \"cubic\"\n",
    )
    .unwrap();
    let cubic_plan = plan_sync(bin_dir.path(), &cubic_cfg, &[]).unwrap();
    let bin_err = diff_sync(
        bin_dir.path(),
        &cubic_plan,
        &cubic_cfg.sync,
        SyncApplyOptions::default(),
    )
    .unwrap_err();
    assert_eq!(bin_err.exit_code(), exit_code::RUNTIME);
    assert!(matches!(bin_err, SyncError::Io { .. }));

    // Symlinked target fails closed with `SymlinkRefused` (exit 3) even during `--dry-run`.
    #[cfg(unix)]
    {
        let sym_dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let victim = outside.path().join("secret.txt");
        fs::write(&victim, "do-not-read\n").unwrap();
        symlink(&victim, sym_dir.path().join("cubic.yaml")).unwrap();
        let sym_err = diff_sync(
            sym_dir.path(),
            &cubic_plan,
            &cubic_cfg.sync,
            SyncApplyOptions::default(),
        )
        .unwrap_err();
        assert_eq!(sym_err.exit_code(), exit_code::OVERWRITE_OR_SYMLINK);
        assert!(matches!(sym_err, SyncError::SymlinkRefused { .. }));
    }
}
