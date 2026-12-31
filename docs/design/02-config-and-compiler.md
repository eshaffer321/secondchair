# 02 — Configuration Schema & Unified Config Compiler

## 1. Two-File Trust Boundary (TOML-Only in v1)

To prevent an untrusted PR branch from executing arbitrary binaries or reading environment variables when a developer runs `secondchair run`, **executable local configuration is strictly separated from repository configuration**:

| File | Location | Trust Level | May Define |
| :--- | :--- | :--- | :--- |
| **User config** *(M1A)* | `$XDG_CONFIG_HOME/secondchair/config.toml` (fallback `~/.config/secondchair/config.toml`; Windows `%APPDATA%\secondchair\config.toml`) | **Trusted** (owned by developer, `0600` recommended) | Local executable `[profiles.<id>]` (`kind`, `argv`, `stdin_mode`, `env_passthrough`, `api_key_env`, `bucket`, caps, timeouts), `default_order`, optional `state_file` path. |
| **Repo config** *(M1B)* | `.secondchair.toml` (repo root, or `--config <path>`) | **Semi-trusted** (shared in Git; in CI, sparse-checked out from default branch) | Optional `[local] profiles = [...]` (selects user profile IDs only), PR routing (`[state]`, `[routing]`, `[triggers.dispatch]`, `[[providers]]`), and *(M3)* compiler sections (`[review]`, `[triggers.vendor_native]`, `[sync]`, `[overrides]`). **Never** `argv`, `env_passthrough`, executable paths, or local `state_file`. |

* `secondchair run` works even in a repo with **no** `.secondchair.toml` (using `default_order` from user config). If `.secondchair.toml` lists a profile ID absent from user config, `run` fails with `ValidationError::UnknownProfile` (exit `2`).
* All config structs use `#[serde(deny_unknown_fields)]`. Because Serde forbids combining `#[serde(flatten)]` with `#[serde(deny_unknown_fields)]`, each tagged `ProviderConfig` enum variant embeds its shared fields directly.
* Input is **TOML-only** in v1 (`serde-saphyr` is added in M3 with `serialize` only to emit YAML vendor files).

## 2. User Config Example (`~/.config/secondchair/config.toml` — M1A)

```toml
schema_version = 1
default_order = ["coderabbit-cli", "claude"]
# state_file = "/custom/local-state.json" # overrides XDG default

[profiles.coderabbit-cli]
kind = "coderabbit-cli"          # uses structured `--agent` NDJSON output
bucket = "coderabbit-cli"        # stable quota bucket (independent of repo names)
hourly_cap = 3                   # NonZeroU32 (1..=1_000_000); Free tier default
cooldown_minutes_fallback = 60   # 1..=1440
timeout_seconds = 900            # 15 min per CodeRabbit CLI docs
api_key_env = "CODERABBIT_API_KEY"
argv = ["coderabbit", "review", "--agent", "--base", "{base}"]

[profiles.claude]
kind = "command"
bucket = "claude-personal"
cooldown_minutes_fallback = 30
timeout_seconds = 300
stdin_mode = "git_diff"          # feeds `git diff <base>` on stdin (up to max_stdin_bytes)
env_passthrough = ["ANTHROPIC_API_KEY"]
# `--tools ""` disables Claude's entire toolset (unlike `--allowedTools`, which only controls prompts),
# so even `git diff --output=...` cannot write files. Confirm exact flags on your binary in M0.
argv = [
  "claude", "-p",
  "--tools", "",
  "--settings", "{\"disableAllHooks\": true}",
  "--strict-mcp-config",
  "Review the unified git diff provided on stdin against {base} for correctness, concurrency bugs, and security issues."
]
```

*(Note: `argv[0]` is still checked against the shell denylist `{sh, bash, zsh, dash, fish, ksh, ash, csh, tcsh, cmd, cmd.exe, powershell, pwsh}` as a guardrail against accidental misuse in the user's own config—**not** as a security boundary against untrusted repos.)*

## 3. Repository Config Example (`.secondchair.toml` — M1B)

Sections marked **`[v0.2 / M3]`** are added additively when the unified config compiler ships in Milestone 3 (omitted from v0.1 files).

```toml
schema_version = 1

[local]
profiles = ["coderabbit-cli", "claude"] # optional; must match user config profile IDs

[state]
variable_name = "SECONDCHAIR_STATE"     # also rendered into the workflow's schedule skip-gate
max_bytes = 44000                       # 8192..=48000 (safe under GitHub's 48 KB variable limit)
reserve_headroom_bytes = 2048           # reserved when checking Submitting capacity so settle never overflows
ledger_ttl_days = 30                    # bounds deduplication & derived sticky-provider retention
max_ledger_entries = 200

[routing]
sticky_pr_provider = true               # derived from newest completed attempt_ledger entry for the PR
timeout_seconds = 300                   # provisional; calibrate after M0 latency samples
hard_timeout_seconds = 900              # max elapsed time AFTER first_in_progress_at
timeout_breaker_threshold = 3           # provider-wide consecutive timeouts before Timeout cooldown
timeout_cooldown_minutes = 30           # 1..=1440
comment_marker_idempotency = true       # scan newest comments for trusted marker when no pending receipt
trusted_marker_authors = []             # REQUIRED for crash-recovery on GitHub App tokens (e.g. ["my-app[bot]"])
post_exhausted_comment = false          # if true, posts once per (pr, sha) with provider=none
github_api_base_url = "https://api.github.com"
github_api_version = "2026-03-10"
max_github_pages = 5                    # 5 * 100 = 500 items per endpoint

[triggers.dispatch]
on_open = true
on_synchronize = true
on_reopened = false
on_ready_for_review = true
drafts = false
forks = false                           # opt-in true for public OSS after allowing pull_request_target
ignore_authors = ["dependabot[bot]", "renovate[bot]"]
ignore_labels = ["secondchair-ignore", "no-ai-review"]
include_base_branches = []              # empty = all
ignore_base_branches = []
# min_diff_lines = 10                   # optional raw GitHub additions+deletions floor (includes lockfiles/generated files)
# max_diff_lines = 2000                 # optional ceiling; must satisfy min_diff_lines <= max_diff_lines; dispatch-only

# Ordered PR providers (index 0 = highest priority). Tagged via `#[serde(tag = "kind")]`.
# v0.1 ships ONE trigger mode per vendor: CodeRabbit = comment, Greptile = REST API.

[[providers]]
name = "coderabbit"
kind = "coderabbit"                     # comment-only in v0.1 (@coderabbitai review)
enabled = true
breaker_scope = "provider+author"       # rate-limit cooldowns per PR author; timeouts stay provider-wide
cooldown_minutes_fallback = 60          # 1..=1440
# check_name = "CodeRabbit"             # exact check-run name confirmed in M0.2/M0.3

[[providers]]
name = "greptile"
kind = "greptile"                       # REST API v1 only in v0.1
enabled = true
api_base_url = "https://api.greptile.com"
api_key_env = "GREPTILE_API_KEY"        # env var NAME, never the secret value
post_comments = true                    # sends `"post": true` (Greptile defaults to silent `false`)
tier = "base"                           # optional: "base" | "plus" | "apex"
monthly_cap = 50                        # per-repo budget (Starter pool is 50 credits/mo org-wide)
credits_per_dispatch = 1                # reserved before POST; settled against reported billableCredits
reset_day = 1                           # 1..=28 (UTC)
cooldown_minutes_fallback = 60

# Secondary PR providers (Milestone 2 / v0.1.1):
# [[providers]]
# name = "cubic"
# kind = "cubic"                        # comment-only (@cubic-dev-ai review this PR)
# enabled = false
# monthly_cap = 20
# reset_day = 1
#
# [[providers]]
# name = "sourcery"
# kind = "sourcery"                     # comment-only (@sourcery-ai review)
# enabled = false
# app_slug = "sourcery-ai"
# check_name = "Sourcery review"

# --- [v0.2 / M3] Unified config compiler sections (all inside explicit tables; additive) ---
# [review]
# language = "en-US"
# verbosity = "balanced"                # "concise" | "balanced" | "thorough"
# ignore = ["dist/**", "target/**", "vendor/**", "**/*.lock", "**/*.min.js"]
# instructions = "Focus on correctness, concurrency hazards, security boundaries, and missing error handling."
#
# [[review.rules]]
# id = "no-unchecked-sql-drops"         # optional (^[a-z0-9][a-z0-9-]{0,62}$); auto-derived kebab-case if omitted
# name = "No unchecked SQL drops"
# instruction = "Flag DROP TABLE or TRUNCATE statements lacking a migration safety comment."
# paths = ["**/*.sql", "migrations/**"]
# exclude = ["tests/fixtures/**"]
# severity = "high"                     # "low" | "medium" | "high"
#
# [triggers.vendor_native]              # compiled into vendor configs by `sync` (default all false)
# auto_review = false
# incremental = false
# drafts = false
# rebase = false                        # Greptile only (implies incremental & auto_review)
#
# [sync]
# enabled = true                        # if false, `sync`/`--check` exit 0 (skipped) and `init` skips sync
# claude_review_md = "auto"             # "auto" | "always" | "never"
# coderabbit_schema_version = 2         # supported: 2 (default) | 3
# backup_on_force = false
#
# [overrides.coderabbit.reviews]        # ONLY keys in VendorConfigKind: coderabbit|greptile|cubic|sourcery|claude
# collapse_walkthrough = true
#
# [overrides.claude]
# append = "Never propose edits to generated lockfiles."
```

## 4. Tagged PR `ProviderConfig` Variants & Validation

Every PR variant accepts: `name: ProviderName`, `enabled: bool` (`true`), `cooldown_minutes_fallback: u64` (`60`, `1..=1440`), `hourly_cap: Option<NonZeroU32>` (`<= 1_000_000`), `rolling_7d_cap: Option<NonZeroU32>` (`<= 1_000_000`), `monthly_cap: Option<NonZeroU32>` (`<= 1_000_000`), `reset_day: ResetDay` (`1`), `credits_per_dispatch: NonZeroU32` (`1`, `<= 1_000_000`), `breaker_scope: BreakerScope` (`provider`), `timeout_seconds: Option<u64>` (`30..=routing.hard_timeout_seconds`).

| `kind` | Milestone | Variant-Specific Optional Fields |
| :--- | :---: | :--- |
| `coderabbit` | M1B | `mention_command` (`@coderabbitai review`), `bot_login` (`coderabbitai[bot]`), `app_slug` (`coderabbitai`), `check_name` (exact check name from M0.2; default `"CodeRabbit"`) |
| `greptile` | M1B | `api_base_url` (`https://api.greptile.com`), `api_key_env` (`GREPTILE_API_KEY`), `repository_id`, `post_comments` (`true`), `tier` (`"base" \| "plus" \| "apex"`), `bot_login` (`greptile-apps[bot]`), `app_slug` (`greptile-apps`) |
| `cubic` | M2 | `mention_command` (`@cubic-dev-ai review this PR`), `bot_login` (`cubic-dev-ai[bot]`), `app_slug` (`cubic-dev-ai`), `check_name` (`cubic · AI code reviewer`) |
| `sourcery` | M2 | `mention_command` (`@sourcery-ai review`), `bot_login` (`sourcery-ai[bot]`), `app_slug` (`sourcery-ai`), `check_name` (`Sourcery review`) |

**Key validation rules (all exit `2`):**
* `schema_version == 1`; `state.variable_name` matches `^[A-Z_][A-Z0-9_]*$` and does not start with `GITHUB_`; `max_bytes` in `8192..=48000`; `reserve_headroom_bytes < max_bytes / 4`.
* `timeout_seconds >= 30`; `hard_timeout_seconds` in `max(60, timeout_seconds)..=7200`; `timeout_breaker_threshold >= 1`; `timeout_cooldown_minutes` in `1..=1440`; `max_github_pages` in `1..=50`.
* `api_base_url` / `github_api_base_url` must be `https://` with no embedded userinfo/query/fragment.
* `api_key_env` matches `^[A-Z_][A-Z0-9_]*$` (rejects `-`, spaces, `=`).
* Unique `ProviderName` across `[[providers]]` (and `>= 1` entry when PR routing commands run).
* *(M3)* `overrides` values must be tables; TOML native `Datetime` values rejected (use quoted RFC 3339 strings). `overrides.claude` allows only `prepend`, `append`, `raw` (`raw` mutually exclusive with `prepend`/`append`). `rule.id` (when set) matches `^[a-z0-9][a-z0-9-]{0,62}$` with no duplicates.

## 5. Native Auto-Review Detection (`src/config/detect.rs`)

During `init` and `status`, `secondchair` inspects existing repo-root vendor configs (read-only, refusing symlinks and failing closed without a YAML parser) and warns with the exact key to disable if native auto-review is active:

* `.coderabbit.yaml`: shared block-YAML scanner — warn if `reviews.auto_review.enabled` is missing, not `false`, or ambiguous.
* `.greptile/config.json` (and legacy `greptile.json`): parse JSON — warn if `autoReview` is missing or non-empty (should be `[]`).
* `cubic.yaml`: shared block-YAML scanner — warn if `reviews.enabled` is missing, not `false`, or ambiguous.
* `sourcery` *(only when explicitly enabled in `[[providers]]`)*: emit one `DashboardCheckRequired` finding reminding the operator to disable auto-review in the Sourcery dashboard. Default fallback (`config = None` or empty `[[providers]]`) checks `CodeRabbit`, `Greptile`, and `Cubic` only.

## 6. Unified Config Compiler (Milestone 3 / `v0.2.0`)

### 6.1 `sync.enabled`, Deduplication & Deep-Merge

* If `sync.enabled == false`, `sync` and `sync --check` exit `0` with a `"sync disabled"` message, and `init` skips running `sync`.
* `compiler::vendor_config_kind(provider, repo_cfg) -> Option<VendorConfigKind>` deduplicates **enabled** providers into a `BTreeSet<VendorConfigKind>` (`coderabbit` + `coderabbit-cli` profile → one `CodeRabbit`; `greptile` + `greptile-cli` profile → one `Greptile`; `claude` profile → `Claude` when `claude_review_md == "auto"` or `"always"`).
* Deep-merge of `[overrides.<vendor>]` onto the emitter's base `serde_json::Value::Object` (`BTreeMap`-backed): objects merge recursively; scalars and arrays **replace** outright. *(TOML has no native `null`, so there is no `null` replacement convention.)*

### 6.2 Per-Vendor Mapping Tables

#### CodeRabbit — `.coderabbit.yaml` (Schema V2 default & Schema V3)
* **V2 (`coderabbit_schema_version = 2`, default):** Header `# yaml-language-server: $schema=https://coderabbit.ai/integrations/schema.v2.json` + `# GENERATED BY secondchair sync — DO NOT EDIT. Source: .secondchair.toml`.
* **V3 (`coderabbit_schema_version = 3`):** Header `# yaml-language-server: $schema=https://www.coderabbit.ai/integrations/schema.v3.json` + `# GENERATED BY secondchair sync — DO NOT EDIT. Source: .secondchair.toml`, plus required `version: 3`. Moves `profile`/`path_filters` under `reviews.behavior.*`, renames `auto_incremental_review` → `incremental_review`, moves `tone_instructions` under `fun.tone_instructions` (still `<= 250` chars post-merge), and compiles `review.instructions` and `[[review.rules]]` into deterministic `.coderabbit/instructions/{_global,<rule-id>}.md` instruction documents with valid YAML front matter (`id`, `name`, optional `paths`/`exclude`) referenced by `reviews.behavior.code_guidelines.filePatterns` (omitting `code_guidelines` when empty). Using `_global.md` with front-matter `id: secondchair_global` avoids colliding with a rule whose ID is `"global"` (leading `_` and `_` inside rule IDs are rejected by `is_valid_rule_id`) while satisfying CodeRabbit's alphanumeric-leading document ID requirement. V3 enforces CodeRabbit's per-document limits (`id` and `name` `<= 50` Unicode scalar values; body `<= 20,000` Unicode scalar values) with sanitized `SyncError::Render` errors and warns when more than 100 guideline/instruction documents are emitted. Repo-wide entries (`_global.md` and rules without non-blank `paths`) emit explicit `{ applyTo: "**", files: <rel-path> }` because bare string `filePatterns` entries are scoped only to `.coderabbit/instructions/**`. Custom `filePatterns` entries **add to** CodeRabbit's built-in defaults (`**/AGENTS.md`, `**/REVIEW.md`, `**/.greptile/rules.md`, etc.); default discovery remains active. `applyTo` values are comma-separated glob strings (`rule.exclude` is unsupported in `filePatterns` and warns while being preserved in front matter; blank `paths` entries warn and are skipped, with an explicit scope-widening warning if all entries are blank; paths containing `,` warn). Pre-merge `[overrides.coderabbit]` warns on legacy `reviews.tone_instructions`, replacing compiled `filePatterns`, or setting `code_guidelines.enabled = false`.

| Source | Target | Notes |
| :--- | :--- | :--- |
| `review.language` | `language` | Passed through. |
| `triggers.vendor_native.*` | `reviews.auto_review.{enabled, auto_incremental_review, drafts}` | Default `false`. |
| `review.ignore` | `reviews.path_filters` | Each `<glob>` → `"!<glob>"` (warn & pass once if already prefixed with `!`). **Never** add `"**"` (turns into allowlist). |
| `review.verbosity` | `reviews.profile` + `tone_instructions` | `concise` → `profile: "chill"` + `tone_instructions: "Keep review feedback concise and focus only on high-signal issues."` *(66 chars, `<= 250`)*; `balanced` → `"chill"`; `thorough` → `"assertive"`. Post-merge `tone_instructions.chars().count() > 250` fails (`ToneInstructionsTooLong`). |
| `review.instructions` | `reviews.path_instructions` (`path: "**"`) | Prepended as first entry (never in `tone_instructions`). |
| `review.rules` | `reviews.path_instructions` | One `{ path, instructions }` per item in `paths` (default `"**"`). Warn if `exclude` is set. |

#### Greptile — `.greptile/config.json`
No `"$comment"` key; tracked via `.secondchair/sync.lock`. Warn if legacy root `greptile.json` exists.

| Source | Target | Notes |
| :--- | :--- | :--- |
| `triggers.vendor_native` | `autoReview` | `[]` if `!auto_review`; else `["open"]`, plus `"push"` if `incremental`, plus `"rebase"` if `rebase`. Because Greptile's `"rebase"` implies `"push"` and `"open"`, warn (without rejecting) if `rebase = true` without `incremental = true`. |
| `review.ignore` | `ignorePatterns` | Joined with `"\n"` (`.gitignore` syntax). Omitted if empty. |
| `review.verbosity` | `strictness` | `concise` → **`3`** (critical-only), `balanced` → **`2`**, `thorough` → **`1`** (verbose — Greptile's 1–3 scale is a **threshold**, not volume!). |
| `review.instructions` | `instructions` | Trimmed string; omitted if empty. |
| `review.rules` | `rules` | `[{ id, rule, scope?, severity, enabled: true }]`. Warn if `exclude` is set. |

#### cubic — `cubic.yaml`
Header: `# yaml-language-server: $schema=https://cubic.dev/schema/cubic-repository-config.schema.json` + `# GENERATED BY secondchair sync — DO NOT EDIT`.
* `version: 1`, `reviews.{enabled, incremental_commits, check_drafts}` (all default `false`), `reviews.ignore.files` (nested object), `reviews.ignore.base_branches`, `reviews.sensitivity` (`concise` → `"low"`, `balanced` → `"medium"`, `thorough` → `"high"`), `reviews.custom_instructions`, and **`reviews.custom_rules`** (`[{ name, description, include?, exclude? }]`).

#### Sourcery — `.sourcery.yaml`
* `version: "1"`, `ignore`, `github.ignore_labels`, merged `[overrides.sourcery]`. Never invents unsupported `auto_review`/`drafts` keys or free-form rules.

#### Claude — `REVIEW.md`
* Deterministic Markdown sections + `<!-- GENERATED BY secondchair sync — DO NOT EDIT -->`. Applies `[overrides.claude]`. Never touches `CLAUDE.md`.

### 6.3 Determinism & `.secondchair/sync.lock` Safety

```json
{
  "schema_version": 1,
  "files": {
    ".coderabbit.yaml": "sha256:...",
    ".greptile/config.json": "sha256:..."
  }
}
```

* **Determinism:** Sorted keys (`BTreeMap`), preserved array order, no timestamps/versions, LF endings, 2-space indent, single trailing `\n`, deterministic kebab-case rule IDs (`-2`/`-3` on collision).
* **Symlink guard:** Inspect `symlink_metadata` on every target and its parent directories within the repo; refuse symlinks with `SyncError::SymlinkRefused` (exit `3`).
* **Hash check & atomic staged writes:**
  1. Hash every existing target and compare against `.secondchair/sync.lock`. Missing or mismatched without `--force` → abort with `SyncError::OverwriteRefused` (exit `3`) before writing any file.
  2. With `--force` + (`--backup` or `backup_on_force`), copy original to `<P>.bak.<unix>` using `OpenOptions::new().write(true).create_new(true)` (retrying `.1`, `.2`, … on `AlreadyExists`).
  3. Write each new target to a temp file in its target directory, `sync_all()`, and atomically `persist()` it.
  4. Write `.secondchair/sync.lock` **last** (atomically via temp-file + rename). If the process crashes mid-sync after writing 2 of 5 targets, re-running `sync --force` restores consistency cleanly.
* **Multi-file ownership allowlist (`ADR-015`):** `.secondchair/sync.lock` remains at `schema_version = 1` and validates every key via `VendorConfigKind::owner_of_relative_path`: each vendor owns its primary `relative_path`, and `CodeRabbit` exclusively owns direct `.md` children under `.coderabbit/instructions/` whose stem is `"_global"` or passes `merge::is_valid_rule_id`.
* **Obsolete managed targets:** If a previously generated file in `.secondchair/sync.lock` is no longer emitted (provider disabled, rule removed, or v3 → v2 downgrade), warn and leave it on disk by default (`--check --fail-on-obsolete` exits `4`); delete it and remove its lock entry only when `--prune` is passed (after verifying its current digest still matches the lockfile; empty parent directories are left on disk).
* **`--dry-run` / `--check`:** `--dry-run` emits unified diffs via `similar` with 0 writes; `--check` exits `0` clean, `4` drifted/missing, `3` unmanaged/hand-edited.
