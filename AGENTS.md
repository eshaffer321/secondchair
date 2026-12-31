# AGENTS.md

Repository guidance for coding agents and contributors working on `secondchair`.

## Architecture & Source of Truth

The architecture is locked in `docs/design/` (see [`docs/design/00-overview.md`](docs/design/00-overview.md) through [`docs/design/06-roadmap-and-verification.md`](docs/design/06-roadmap-and-verification.md)). Implement work in the behavior-sized slices defined in `docs/design/06-roadmap-and-verification.md` without pulling later-milestone scope forward.

### Current Status (`v0.10.0` Released — Multi-File Lockfile Ownership & CodeRabbit v3 Code Guidelines; Remaining `M0.8` Fixtures Pending)

Milestone 1A (Slices 1A.1–1A.4), **Slice 1B.1** (pure PR state, deterministic 4-step compaction, and pure PR state-machine transitions), **Slice 1B.2** (dual-token GitHub REST client, `GithubActionsVarStore`, exclusive-CI-writer guard, markers, `probe_helpers`, and `duration` parser), **Slice 1B.3** (`EngineError`, struct-driven PR engine config/skip-rule/marker-trust helpers, `dispatch`, `reconcile`, and the `coderabbit` comment-only adapter), **Slice 1B.4** (the struct-driven `greptile` REST API v1 adapter in `src/pr/greptile.rs`), **Slice 1B.5** (full `.secondchair.toml` PR schema parsing/validation, read-only native auto-review detector in `src/config/detect.rs`, `secondchair init` workflow generator in `src/cli/init.rs`, and full remote PR CLI commands `status --repo`, `dispatch`, `reconcile`, `reset --repo`, `init`), the **Slice 1B.6 offline deliverables** (`action.yml` composite action, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `deny.toml`, `CHANGELOG.md`, and offline verification tests in `tests/action_and_workflows.rs`), **Slice 2.1** (the comment-only `cubic` PR adapter in `src/pr/cubic.rs` with provisional `M0.8` defaults/templates, `RepoProviderConfig::Cubic` wiring, and `render_workflow` allowlist support), **Slice 2.2** (the comment-only `sourcery` PR adapter in `src/pr/sourcery.rs`, updated per PR #342 and PR #10 `M0.8` captures to probe `check_runs` with `commit_statuses: false`, classify the 2,500-line per-PR OSS skip as `AttemptDisposition::Ineligible { reason: "OPEN_SOURCE_LINE_LIMIT_EXCEEDED" }`, classify the monthly 10,000-line OSS allowance skip anchored to the signal's UTC month-start reset (`QuotaDenied { retry_after: Some(..), scope: LimitScope::BillingCycle, reason: "OPEN_SOURCE_LIMIT_REACHED" }` before reset, or `Ineligible { reason: "OPEN_SOURCE_LIMIT_REACHED" }` after a delayed reconcile crosses reset), and return `Some(&p.app_slug)` from `app_slug()` for `render_workflow` allowlist support), **Slice 3.1** (unconditional unified config compiler core: `sha2 = "0.10"`, `SyncError`, additive M3 `.secondchair.toml` sections `[review]`, `[[review.rules]]`, `[triggers.vendor_native]`, `[sync]`, and `[overrides]`, `VendorConfigKind` deduplication, recursive deep-merge & deterministic rule-ID derivation in `src/compiler/merge.rs`, and `.secondchair/sync.lock` overwrite/symlink-safe atomic writes + read-only `check_targets` in `src/compiler/lockfile.rs`), **Slice 3.2** (`serde-saphyr = "3.1"` serialize-only, `similar = "3.2"`, `ValidationError::{ToneInstructionsTooLong, UnsupportedCodeRabbitSchemaVersion, ConfigConflictsWithSyncTarget}`, `SyncError::Validation`, 5 deterministic vendor emitters and `unified_diff` in `src/compiler/emitters.rs`, `plan_sync` and `diff_sync`, the `secondchair sync` CLI subcommand, the `secondchair init` sync hook, and golden/emitter/CLI tests under `tests/golden/` and `tests/compiler_emitters.rs`), and **`v0.2.0`/`v0.2.1` local adapters & skills** (`greptile-cli` in `src/local/greptile_cli.rs`, `agy-cli` in `src/local/agy_cli.rs` with tool permissions and `--instructions` support, `PR #17` CodeRabbit fixture, and bundled skills under `skills/`) are implemented:

```text
Cargo.toml                  # edition = "2024", rust-version = "1.89", license = "MIT", [lints]; reqwest 0.13 (rustls, query, no default features); sha2 0.10 (3.1); serde-saphyr 3.1 (serialize-only) & similar 3.2 (3.2); dev-only proptest + wiremock
LICENSE                     # MIT license
clippy.toml                 # disallows std::collections::{HashMap,HashSet}
deny.toml                   # (1B.6) Minimal cargo-deny policy (advisories, SPDX license allowlist, private.ignore = true, wildcards/sources)
action.yml                  # (1B.6) Composite GitHub Action (`shell: bash`, zero `${{` in `run:`, musl download + `gh attestation verify`, archive safety, `github.action_path` source fallback, event routing)
CHANGELOG.md                # (1B.6) Release changelog (`[Unreleased]`; `v0.10.0`, `v0.9.0`, `v0.8.0`, `v0.7.0`, `v0.6.1`, `v0.6.0`, `v0.5.0`, `v0.4.1`, `v0.4.0`, `v0.3.0`, `v0.2.3`, `v0.2.2`, `v0.2.1`, `v0.2.0`, `v0.1.0`, `v0.1.0-alpha.7`, `v0.1.0-alpha.6`, `v0.1.0-alpha.5`, `v0.1.0-alpha.4`, `v0.1.0-alpha.3`, `v0.1.0-alpha.2`, `v0.1.0-alpha.1`)
.github/workflows/
  ci.yml                    # (1B.6) CI gates (push main, all PRs, workflow_dispatch): fmt, clippy, test, MSRV 1.89 check, cargo deny --locked check
  release.yml               # (1B.6) `v*` tag workflow: static Linux x86_64/aarch64 musl (`ldd` check) + native macOS aarch64/x86_64 (`otool -L` + `--version` smoke-run), SHA256SUMS, `actions/attest-build-provenance@v4`, draft-then-publish immutable GitHub Release, optional `HOMEBREW_TAP_GITHUB_TOKEN`-gated `update-homebrew-tap` job
  secondchair.yml           # Dogfood PR routing workflow pinned to a 40-char release commit SHA
skills/
  secondchair/
    SKILL.md                # Everyday agent skill (`run`, `status`, `sync --check`, exit codes, guardrails)
  secondchair-setup/
    SKILL.md                # First-time machine & repository onboarding skill
src/
  lib.rs                    # #![forbid(unsafe_code)]; internal-only library target
  main.rs                   # Thin entrypoint: clap parse, stderr tracing init, SIGINT/SIGTERM teardown, exit codes
  types.rs                  # Validated newtypes & enums (incl. M1B `TriggerMode`, `BreakerScope`, `AttemptStatus`)
  error.rs                  # exit_code constants, ValidationError (incl. `RemoteWriteRequiresCi`, `InvalidActionRepo`, `InvalidActionRef`, `ToneInstructionsTooLong`, `UnsupportedCodeRabbitSchemaVersion`, `ConfigConflictsWithSyncTarget`), ConfigError, GitHubError (sanitized, auth->5), StateError (incl. `Conflict`, `GitHub`), SyncError (3.1–3.2; 2/3/4/1, sanitized), EngineError (01 §6, sanitized)
  fs_guard.rs               # Shared pure-`std` symlink refusal, bounded reads (`read_verified_bounded`), Unix `FileId` / `TrackedDir`, `CreatedDirsGuard`, `stage_temp_file`, and `sync_parent_dir`
  clock.rs                  # Clock trait & SystemClock
  env.rs                    # EnvLookup trait (get + vars_with_prefix) & OsEnv
  duration.rs               # (1B.2, moved shared) Linear ASCII human-duration parser (no chrono/regex, cue preference, 24h clamp)
  quota.rs                  # Shared UTC rolling 1h/7d, retry-after clamping, & monthly reset_day quota math (checked arithmetic)
  compiler/
    mod.rs                  # (3.1–3.2/#43) VendorConfigKind, vendor_config_kind, Claude local-profile detection, collect_vendor_config_kinds, PlannedTarget/SyncPlan/SyncApplyOptions/SyncReport/SyncDryRunReport/SyncCheckReport (incl. `obsolete_kept`), plan_sync/diff_sync/apply_sync/check_sync
    emitters.rs             # (3.2/#43) Deterministic per-vendor renderers (`.coderabbit.yaml` v2/v3, `.greptile/config.json`, `cubic.yaml`, `.sourcery.yaml`, `REVIEW.md`), `emit_cubic`/`emit_sourcery` drop & wildcard-ignore warnings, post-merge `tone_instructions <= 250` check, and `similar` `unified_diff`
    merge.rs                # (3.1) Recursive deep-merge (BTreeMap-backed serde_json objects; scalars/arrays replace), rule ID validation, kebab-case slugifier & two-pass `-2`/`-3` suffixing (<= 63 chars)
    lockfile.rs             # (3.1–3.2/#43) `.secondchair/sync.lock` (schema v1, SHA-256, strict path validation, symlink & containment guard built on `src/fs_guard.rs`, shared `pub(crate)` read-only `canonicalize_repo_root`/`inspect_rel_path_readonly`/`TargetFileState` helpers reused by `run --instructions`, pre-flight hash check & `preflight_apply_targets`, `diff_targets`, create_new backups, staged 0644 atomic writes, manifest-last, prune, read-only `check_targets` with `obsolete_kept` & `--fail-on-obsolete`)
  config/
    mod.rs                  # UserConfig, LocalProfileConfig, RepoConfig ([local], [state], [routing], [triggers.{dispatch,vendor_native}], [[providers]], [review], [[review.rules]], [sync], [overrides]), resolve_local_profiles, Engine/GitHub builders
    validate.rs             # Cross-field validation, NonZeroU32 cap upper bounds, FORBIDDEN_SHELLS, `sync.coderabbit_schema_version` in `{2, 3}`, RepoConfig validation delegating to shared builders
    detect.rs               # (1B.5/#43) Read-only native auto-review detector (shared block-YAML scanner for `.coderabbit.yaml` & `cubic.yaml`, `serde_json` for `.greptile/config.json` & legacy `greptile.json`, `DashboardCheckRequired` for enabled `sourcery`, symlink refusal, 1 MiB cap)
  github/
    mod.rs                  # Normalized GitHub REST DTOs (incl. `GhPullRequest`, `GhAuthenticatedUser`), `GitHubReadClient`/`GitHubWriteClient` traits, strict `secondchair:v1` markers & trusted selection
    client.rs               # (1B.2) Dual-token reqwest clients (ValidatedGitHubClientConfig HTTPS-only, 20s/10s timeouts, cross-host & identity guards, pagination, retries, static endpoint logs)
    retry.rs                # (1B.2) Checked/clamped `Retry-After` (delta-seconds & RFC 9110 HTTP-date) and `X-RateLimit-Reset` parsing
  pr/
    mod.rs                  # PrAdapter trait, PrRuntime, EvidenceRequirements, PrEvidence, report enums, (1B.3) struct-driven PrEngineConfig/PrDispatchTriggerConfig/PrEngineRoutingConfig/ConfiguredPrProvider, skip-rule, marker-trust & shared comment-bot helpers
    state.rs                # PrState, PrProviderState, AuthorCooldown, PendingReceipt, AttemptLedgerEntry (TryFrom, unique keys, allowlisted reasons, optional terminal_state)
    compact.rs              # Deterministic 4-step compaction ladder (2,048 B headroom; never deletes pending_dispatches)
    transitions.rs          # Pure, deterministic transition functions covering all 01 §4 rows, resets, adoption, & dry_run
    github_var.rs           # (1B.2) `GithubActionsVarStore` (REST-only, AtomicBool existence tracking, pre-write `PrState::validate`) & `GITHUB_ACTIONS=true` exclusive-CI-writer guard
    probe_helpers.rs        # (1B.2) Whole-second truncation, authenticity/temporal/baseline filters, two-phase same-endpoint ID then cross-endpoint precedence, anchored template matchers
    coderabbit.rs           # (1B.3) Comment-only CodeRabbit `PrAdapter` (verified PR #17 M0.2 in-place rate-limit comment + fixture; other M0.1–M0.3 templates provisional)
    cubic.rs                # (2.1) Comment-only cubic `PrAdapter` (provisional/`UNVERIFIED` M0.8 defaults & anchored templates, passing rate-limited check precedence, redacted `Debug`)
    sourcery.rs             # (2.2) Comment-only sourcery `PrAdapter` (`check_runs` without `commit_statuses`, verified PR #342 per-PR `Ineligible` & PR #10 monthly `BillingCycle` OSS skips, normal/rolling rate-limit M0.8 templates provisional, redacted `Debug`)
    greptile.rs             # (1B.4) REST API v1 Greptile `PrAdapter` (provisional M0.3 repo lookup, structured 403 decoding, & FAILED quota templates; `billableCredits` & `headCommitKey`)
    dispatch.rs             # (1B.3) `dispatch_pr` & shared cascade helper (live head_sha, skip rules, cascade-safe marker recovery, baselines, durable `Submitting` protocol, exhaustion comment)
    reconcile.rs            # (1B.3) `reconcile_pr`/`reconcile_sha`/`reconcile_all_pending` (live PR eviction, declared-evidence fetch, `Submitting`/`Unconfirmed` recovery, cascade, batch error isolation)
  local/
    mod.rs                  # LocalRuntime, LocalOutcome, LocalAdapter, LocalRunReport, run_local()
    state.rs                # LocalState, LocalReservation, FileLocalStore (spawn_blocking File::lock + atomic persist, orphan sweep)
    subprocess.rs           # env_clear() allowlist, git query helper, single-pass placeholders, git_diff stdin, 10 MiB caps, process-group SIGKILL
    diff_filter.rs          # `[review].ignore` Git `:(exclude,top,glob)` normalization & streaming per-file oversized (`256 KiB`) / minified (`16 KiB`) diff omission filter
    coderabbit_cli.rs       # Structured `coderabbit review --agent` NDJSON adapter + exit-code fallback
    greptile_cli.rs         # Dedicated `greptile review` adapter: inline `--instructions=<TEXT>` (<= 2,000 UTF-16, warn-and-omit, ps-visible caveat) & v4.1.0 exit/stderr classification
    cubic_cli.rs            # Dedicated `cubic review` adapter: `stream-json` observer (past 10 MiB) + `--json` mode, exit-1 findings as Completed, empty-diff skip, inline `--prompt=<TEXT>` (<= 24 KiB UTF-8, warn-and-omit)
    instructions.rs         # Shared parameterized inline `--instructions` loader (symlink-refused, bounded read, BOM/control-char checks, redacted Debug)
    agy_cli.rs              # Dedicated Google Antigravity CLI (`agy`) adapter: `usage --json` preflight, per-pool headroom floors, tool permissions, `--instructions` (256 KiB UTF-8, excludes `.coderabbit.yaml`), `stream-json` review
    codex_cli.rs            # Dedicated OpenAI Codex CLI (`codex exec`) adapter: isolated `--ignore-user-config --ignore-rules --no-subagents`, filtered diff + `--instructions` (256 KiB UTF-8) via `stdin -`, JSONL last `agent_message` unwrap
    command.rs              # Generic exit-code `command` adapter
  cli/
    mod.rs                  # clap CLI (`run` incl. `--raw-stdout`, `status [--repo]`, `reset [--repo]`, `dispatch`, `reconcile`, `init`, `sync` incl. `--fail-on-obsolete`, `doctor`, `after_long_help` exit-code table), backend/CI matrix guards, default `--base` resolution, `#[cfg(any(test, feature = "test-support"))]` loopback override entrypoint
    output.rs               # Uniform `--json` envelope (schema_version = 1) & human formatters for local/remote/init/sync reports
    step_summary.rs         # (#53) Pure-Rust `GITHUB_STEP_SUMMARY` Markdown renderer & fail-open verified appender
    init.rs                 # (1B.5/3.2/#46) `secondchair init` starter `.secondchair.toml` (or preserved `--config`), rendered v2 `.github/workflows/secondchair.yml` (`7,22,37,52 * * * *`), `--upgrade-workflow`/`--check-workflow`/`--dry-run` non-destructive lifecycle, and `sync` hook
    workflow.rs             # (#46/#45) Fail-closed linear workflow scanner, managed-anchor validator, SemVer tag helpers, and shared fork-safety lint (used by `init` and `doctor`)
    doctor.rs               # (#45) Strictly read-only `secondchair doctor` health check (local config/PATH/`--version`/state/lock, repo config/`sync`/`detect`/workflow, opt-in `--repo [--pr]` GitHub `GET` probes & budget tier)
tests/
  common/
    mod.rs                  # Shared test helpers (e.g. executable stub helpers on Unix)
  local_state.rs            # Multi-process locking, unlocked sleep, and dead-PID orphan sweep tests
  local_adapters.rs         # Subprocess allowlist, placeholders, git_diff, NDJSON, 10 MiB cap, timeout/cancel killpg, run_local, consolidated 1B.2 manifest contract test
  cli.rs                    # Binary integration tests: exit codes, `--json` envelope, CI/backend & exclusive-CI-writer guards, `--base`, `status`, `reset`, `init`, `sync`, SIGTERM
  doctor.rs                 # (#45) Integration & wiremock tests for `secondchair doctor` (permissions, symlinks, `try_lock`, corrupt state/config, stale pins, `--skip-versions`, `403` scope hints, budget tiers, secret redaction)
  greptile_cli.rs           # Dedicated `greptile-cli` adapter: inline `--instructions`, `.coderabbit.yaml` exclusion, UTF-16/BOM/control-char/read-cap boundaries, v4.1.0 classification, cascades
  cubic_cli.rs              # Dedicated `cubic-cli` adapter: v1.14.2 live fixture replays, exit-1 findings, >10 MiB observer, empty-diff skip, `--prompt=<TEXT>` (`24 KiB`), progress stripping, cascades
  agy_cli.rs                # Dedicated `agy-cli` adapter: `usage --json` preflight, headroom floors, tool permissions, `--instructions` prompt injection, denied-action fail-closed tests
  codex_cli.rs              # Dedicated `codex-cli` adapter: `codex-cli 0.179.0` fixture replays, last `agent_message` unwrap, >10 MiB observer, empty-diff skip, `--instructions` stdin injection, cascades
  pr_cli.rs                 # (1B.5) wiremock integration tests for `status --repo`, `dispatch`, `reconcile`, `reset --repo`, and sentinel token redaction
  pr_state_transitions.rs   # PrState validation/sanitization, all 01 §4 transition rows, compaction, M0.6 capacity, crash-replay tests
  pr_state_proptest.rs      # Property-based tests for 06 §5 invariants (no double refund, no cascade during uncertainty, cross-PR isolation, dry_run/idempotency)
  github_client.rs          # (1B.2) wiremock GitHub REST client, `GithubActionsVarStore`, redirect/Link origin, retry, redaction, marker, `probe_helpers`, & `duration` tests
  pr_engine.rs              # (1B.3) wiremock PR dispatch/reconcile/CodeRabbit integration tests (provisional/synthetic payloads, M0.1–M0.3 still UNVERIFIED)
  greptile_adapter.rs       # (1B.4) wiremock Greptile adapter & end-to-end dispatch/reconcile/cascade integration tests (provisional/synthetic payloads, M0.3 still UNVERIFIED)
  greptile_warn_logs.rs     # Dedicated integration test binary verifying GreptileAdapter `warn!`-level diagnostics and sentinel redaction without colliding with `greptile_adapter`'s global subscriber
  cubic_adapter.rs          # (2.1) wiremock cubic adapter & end-to-end dispatch/reconcile/cascade integration tests (provisional/synthetic payloads, M0.8 still UNVERIFIED)
  sourcery_adapter.rs       # (2.2) wiremock sourcery adapter, sanitized PR #342 & PR #10 fixture replays, & end-to-end dispatch/reconcile/cascade integration tests (normal/rolling rate-limit M0.8 still UNVERIFIED)
  compiler_lockfile.rs      # (3.1) M3 config parsing/validation, deep-merge, rule IDs, VendorConfigKind deduplication, and `.secondchair/sync.lock` safety/recovery tests
  compiler_emitters.rs      # (3.2) Golden-file determinism, `serde-saphyr` `*`-glob & Sourcery `"1"` quoting, per-vendor edge cases, `plan_sync`, `unified_diff`, and `diff_sync` safety tests
  action_and_workflows.rs   # (1B.6) Offline action.yml, workflow, deny.toml, init-contract, archive-safety, source-fallback isolation, event-routing, and doc-parity guardrail tests
  fixtures/
    coderabbit_cli_rate_limit.ndjson        # (M0.4) Sanitized CodeRabbit CLI rate-limit NDJSON fixture
    agy/
      invalid_model_error.json              # Captured `agy` invalid-model error payload
      stream_denied_preamble.ndjson         # Captured `agy` stream-json denied-action preamble
      stream_success.ndjson                 # Captured `agy` stream-json successful review
      usage_ok.json                         # Captured `agy usage --json` payload
    coderabbit/
      itemize_m02d_check_runs.json            # (M0.2d) Sanitized itemize check-runs fixture pairing Finished + auto-review-disabled skipped run
      pr17_a6cd368_issue_comments.json      # (M0.2) Sanitized PR #17 in-place rate-limit issue-comments fixture
    codex/
      invalid_model.ndjson                  # Captured `codex exec --json` invalid-model `error` + `turn.failed` payload
      stream_clean.ndjson                   # Captured `codex exec --json` clean review (interim + final `agent_message`)
      stream_findings.ndjson                # Captured `codex exec --json` findings review with tool call
      unauthenticated.stderr                # Captured `codex exec` unauthenticated exit-1 stderr payload
    cubic/
      cli_json_empty.json                   # Captured `cubic review --json` empty-diff exit-1 payload
      cli_json_unauthenticated.json         # Captured `cubic review --json` unauthenticated exit-1 payload
      cli_stream_clean.ndjson               # Captured `cubic review --output-format stream-json` clean exit-0 payload
      cli_stream_empty.ndjson               # Captured `cubic review --output-format stream-json` empty-diff exit-1 payload
      cli_stream_issues.ndjson              # Captured `cubic review --output-format stream-json` findings exit-1 payload
      cli_stream_unauthenticated.ndjson     # Captured `cubic review --output-format stream-json` unauthenticated exit-1 payload
      pr67_5e4c135_check_runs.json          # (M0.8) Sanitized PR #67 `cubic · AI code reviewer` check-runs fixture
      pr67_5e4c135_pull_reviews.json        # (M0.8) Sanitized PR #67 `cubic-dev-ai[bot]` pull-reviews fixture
      pr84_0a12cfa_issue_comments.json      # (M0.8) Sanitized PR #84 `cubic-dev-ai[bot]` quoted trial-review-limit reply fixture
    greptile/
      cli_billing_required.stderr           # Sanitized `greptile review` exit-1 billing-required stderr fixture
    sourcery/
      pr10_20587f4_check_runs.json          # (2.2) Sanitized PR #10 monthly OSS limit check-runs fixture
      pr10_20587f4_issue_comments.json      # (2.2) Sanitized PR #10 monthly OSS limit issue-comments fixture
      pr342_2e8b7bc_check_runs.json         # (2.2) Sanitized PR #342 per-PR OSS limit check-runs fixture
      pr342_a23dc9a_check_runs.json         # (2.2) Sanitized PR #342 per-PR OSS limit check-runs fixture
      pr342_a23dc9a_issue_comments.json     # (2.2) Sanitized PR #342 per-PR OSS limit issue-comments fixture
  golden/
    REVIEW.md                               # (3.2) Golden compiled Claude review instructions
    coderabbit.yaml                         # (3.2) Golden compiled CodeRabbit v2 config
    coderabbit_v3.yaml                      # (#48) Golden compiled CodeRabbit v3 config
    coderabbit_v3_global.md                 # (#48) Golden compiled CodeRabbit v3 global instructions
    coderabbit_v3_rule.md                   # (#48) Golden compiled CodeRabbit v3 rule instructions
    cubic.yaml                              # (3.2) Golden compiled cubic config
    greptile.config.json                    # (3.2) Golden compiled Greptile config
    secondchair.toml                        # (3.2) Canonical fixture input for golden compiler tests
    sourcery.yaml                           # (3.2) Golden compiled Sourcery config
```

Because local subprocesses run in their own Unix process group (`process_group(0)`), `src/main.rs` registers `SIGINT`/`SIGTERM` handlers (via `tokio::signal`, or Ctrl-C elsewhere) before execution and drops the in-flight future on termination so `ProcessGroupGuard` kills the active process group before exiting (`130`/`143`). `v0.10.0` is released (building on `v0.1.0` after the `eshaffer321/itemize` live canary and `v0.2.0`'s unified config compiler and `greptile-cli`/`agy-cli` adapters); known live gaps (fork-PR events, GitHub App token triggers, and the remaining `M0.1–M0.3` / `M0.5` items) are listed in `CHANGELOG.md` and `docs/design/05-adrs-and-open-questions.md`. `M0.4` `coderabbit --agent` rate-limit/error NDJSON capture is verified by `tests/fixtures/coderabbit_cli_rate_limit.ndjson` (remaining `M0.4` items—`complete`, `--gate` exit `2`, and `claude -p --tools ""`—remain pending), `cubic` (`src/pr/cubic.rs`, Slice 2.1) and `sourcery` (`src/pr/sourcery.rs`, Slice 2.2) still await remaining `M0.8` live fixtures, and `serde-saphyr` `3.1.0` `*`-glob quoting is empirically verified in `tests/compiler_emitters.rs`.

## Non-Negotiable Invariants

1. **Toolchain & safety:** Rust Edition `2024`, `rust-version = "1.89"`, and `#![forbid(unsafe_code)]` (also enforced in `Cargo.toml` under `[lints.rust]`). Never use `std::env::set_var` (unsafe in Edition 2024); inject `EnvLookup` instead.
2. **Deterministic collections:** `clippy.toml` disallows `std::collections::HashMap` and `std::collections::HashSet`, and `[lints.clippy]` sets `disallowed_types = "deny"`. Always use `BTreeMap` and `BTreeSet` (mandatory for deterministic serialization in `state` and `compiler`, enforced crate-wide as a fail-closed guardrail).
3. **M1B → M3 dependency isolation (Slice 3.2):** `reqwest = "0.13"` (`default-features = false`, `features = ["rustls", "json", "query", "http2", "charset", "system-proxy"]`), `sha2 = "0.10"` (default features), `serde-saphyr = "3.1"` (`default-features = false`, `features = ["serialize"]` — never enable `deserialize` or `granit-parser`), and `similar = "3.2"` (`features = ["inline", "text"]`) live strictly under `[dependencies]` only; an empty opt-in `test-support` feature (activated only by a self dev-dependency in `[dev-dependencies]` to expose `http://` loopback-only test client/adapter URL construction and the interrupted-sync persistence hook); and `wiremock = "0.6"` alongside `proptest = "1"` live under `[dev-dependencies]` only, while keeping `serde_json` without `preserve_order`.
4. **Two-file config trust boundary (ADR-006):**
   - `UserConfig` (`$XDG_CONFIG_HOME/secondchair/config.toml`, fallback `~/.config/secondchair/config.toml`, Windows `%APPDATA%\secondchair\config.toml`) is **trusted** and owns all executable profile definitions (`kind` in `{coderabbit-cli, agy-cli, greptile-cli, cubic-cli, command}`, `argv`, `stdin_mode`, `env_passthrough`, `api_key_env`, `bucket`, caps, timeouts, `state_file`; plus `agy-cli` structured fields `binary`, `model`, `quota_group`, `min_remaining_fraction`, `usage_check`, `tool_permissions`, `allow_permissions`, `prompt`, `max_stdin_bytes`) and explicit remote override allowlists (`allowed_github_api_origins` and bound `[[allowed_greptile_endpoints]]` `{ origin, api_key_env }` pairs). Every base directory env var (`XDG_CONFIG_HOME`, `HOME`, `APPDATA`) and any configured `state_file` must be non-empty and absolute (`~` is not expanded); `default_user_config_path` fails closed (`None`) otherwise.
   - `RepoConfig` (`.secondchair.toml`) is **semi-trusted** and may **never** accept `argv`, `env_passthrough`, `state_file`, or inline executable profiles; under `[local]` (must be a TOML table, not a positional array) it may only list approved profile IDs (`profiles = [...]`), and under `[[providers]]` (table elements only; positional arrays rejected) only remote kinds (`coderabbit`, `greptile`, `cubic` as of Slice 2.1, and `sourcery` as of Slice 2.2) are allowed (`api_key_env` in `greptile` is strictly an env-var name, rejecting `GITHUB_TOKEN`/`SECONDCHAIR_GITHUB_TOKEN`/`GITHUB_*`/`ACTIONS_*`/`RUNNER_*`, validated with `is_valid_env_var_name`, and redacted in `Debug`). Non-default remote API origins and Greptile `(origin, api_key_env)` pairings must pass `RepoConfig::validate_remote_trust` against `UserConfig` before reading credentials or issuing requests. `RepoConfig::load` refuses symlinks (`ConfigError::SymlinkRefused`), and `state.ledger_ttl_days` / `state.max_ledger_entries` must be `>= 1` (with `reset_providers` and `compact_pr_state` protecting watermark-bearing provider entries and non-expired reset watermarks from orphan/cap/budget eviction until TTL expiry).
   - Missing profile references must fail with `ValidationError::UnknownProfile` (exit code `2`). Both `UserConfig` and `RepoConfig` deserialize through private raw schemas via `TryFrom` so validation cannot be bypassed, and `resolve_local_profiles` re-validates before returning.
5. **TOML-only input & strict Serde:** Parse TOML only in v1 (no YAML input parser). Put `#[serde(deny_unknown_fields)]` on every config struct and **never** combine `#[serde(flatten)]` with `#[serde(deny_unknown_fields)]`.
6. **Shell denylist is a guardrail, not a sandbox:** `config::validate::FORBIDDEN_SHELLS` guards `argv[0]` against accidental shell misuse in trusted user config. It is **not** a security boundary against untrusted repositories.
7. **Validated caps & bounds:** All numeric quota caps (`hourly_cap`, `rolling_7d_cap`, `monthly_cap`, `credits_per_dispatch`) use `NonZeroU32` bounded to `1..=1_000_000`. Fallback cooldowns are bounded to `1..=1_440` minutes. `ResetDay` is `1..=28`.
8. **No secret leakage:** Never embed raw secret values—or rejected raw `api_key_env` / `env_passthrough` strings (which could be accidentally pasted secrets)—in error messages, `Debug` output, logs, `--json` output, or persisted state. `ConfigError::TomlParse` must never retain the raw `toml::de::Error` (keep only safe path, 1-based line/column, and a `&'static str` message), `redact_url_for_debug` unconditionally returns `"[REDACTED]"` (no host/path leakage), `UserConfig` / `AgyCliProfile` / `CodeRabbitCliProfile` / `GreptileCliProfile` / `CubicCliProfile` / `CommandProfile` / `RepoGreptileProviderConfig` / `RepoCubicProviderConfig` / `CubicConfig` / `RepoSourceryProviderConfig` / `SourceryConfig` / `RepoRoutingConfig` redact allowlists, `argv`, `binary`, `allow_permissions`, `prompt`, `api_key_env`, `env_passthrough`, `rate_limit_patterns`, `cubic`/`sourcery` custom string fields, and URLs in `Debug`, and `UserConfig` / `LocalProfileConfig` / `RepoConfig` / `RepoProviderConfig` do not derive `Serialize`.
9. **Internal library API:** `src/lib.rs` exists for internal modularity and integration tests; do not treat it as a stable public Rust API until `1.0`.
10. **Lockfile & packaging:** Keep `Cargo.lock` committed. `Cargo.toml` sets `license = "MIT"` (root `LICENSE`) and `publish = false`; do not enable publishing without explicit direction.

## Release Process

Releases are tag-driven via `.github/workflows/release.yml` (never published to crates.io; `Cargo.toml` keeps `publish = false`):

1. **Prepare version bump on `main`:** Update `[package].version` in `Cargo.toml`, refresh `Cargo.lock`, and document the release in `CHANGELOG.md`. Merge to `main`.
2. **Tag and push:** Push a matching SemVer tag `v<version>` (e.g., `v0.1.0-alpha.6`) pointing to the release commit on `main`. `release.yml` fails if the tag does not exactly match `v${Cargo.toml version}`.
3. **Automated build & publish (`release.yml`):**
   - `build` compiles and verifies 4 tarballs: static Linux `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` (`ldd` static check) and native macOS `aarch64-apple-darwin` / `x86_64-apple-darwin` (`otool -L` system-only check + `--version` smoke-run).
   - `publish` generates `SHA256SUMS`, runs `actions/attest-build-provenance@v4`, creates a draft GitHub Release (`--prerelease` when the tag contains `-`), uploads all 4 tarballs + `SHA256SUMS`, and publishes it (`--draft=false`).
4. **Homebrew tap (`eshaffer321/homebrew-tap`):**
   - The `update-homebrew-tap` job automatically regenerates `Formula/secondchair.rb` (with all 4 URLs/SHA-256s and a SemVer no-downgrade guard) **only when** the repository secret `HOMEBREW_TAP_GITHUB_TOKEN` (a fine-grained PAT with `Contents: Read and write` on `eshaffer321/homebrew-tap`) is configured.
   - If `HOMEBREW_TAP_GITHUB_TOKEN` is unset, the job logs a notice and skips cleanly—do not assume the tap was updated without checking the `update-homebrew-tap` job logs (or `gh secret list`).
5. **Post-release dogfood action pin:** After the release publishes, bump the pinned 40-char release commit SHA in `.github/workflows/secondchair.yml` (`uses: eshaffer321/secondchair@<release-commit-sha>`) in a small follow-up PR if this repo's own workflow should run the new release.

## Verification Commands

Run these after every change:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
