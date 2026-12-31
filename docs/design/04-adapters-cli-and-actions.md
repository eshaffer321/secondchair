# 04 — Adapters, CLI, GitHub Actions & Distribution

## 1. Shared PR Adapter Helpers

### 1.1 Marker Comment Format (`src/github/mod.rs`)

```markdown
@coderabbitai review
<!-- secondchair:v1 provider=coderabbit sha=0123456789abcdef0123456789abcdef01234567 attempt=1 -->
```

Optional exhaustion comment (only when `routing.post_exhausted_comment = true` and `!exhausted_notified`):
```markdown
All configured AI reviewers are currently in cooldown or exhausted for this commit. `secondchair` will not retry automatically; push a new commit or run a manual workflow dispatch once a provider's cooldown clears.
<!-- secondchair:v1 provider=none sha=0123456789abcdef0123456789abcdef01234567 attempt=1 -->
```

* Strict parser validates `provider` (`ProviderName` or `"none"`), `sha` (`CommitSha`), and `attempt` (`1..=999_999`).
* **Adoption & scoped resets:** Only trusted-author markers for `(pr, head_sha)` with `attempt > provider_state.cleared_before_attempt["<pr>:<sha>"]` (default `0`) are eligible; resetting provider A never invalidates provider B's markers. If multiple eligible markers exist, select the highest `attempt` (then highest comment `id`). `provider=none` sets `exhausted_notified = true` and never creates a `PendingReceipt`.
* **Clock-domain alignment:** After `POST /repos/{owner}/{repo}/issues/{pr}/comments`, return `dispatched_at_override = Some(comment.created_at)` and `trigger_comment_id = Some(comment.id)`.

### 1.2 Signal Filtering, Precedence & Anchored Templates (`src/pr/probe_helpers.rs`)

GitHub REST ISO8601 timestamps truncate to whole seconds (`with_nanosecond(0)`).

| Signal | Authenticity Filter | Temporal / Commit / Baseline Filter |
| :--- | :--- | :--- |
| `GhIssueComment` | `user.type == "Bot"` and `user.login.eq_ignore_ascii_case(bot_login)` | `floor(created_at) >= floor(receipt.dispatched_at)` **and** (when `trigger_comment_id == Some(tid)`) `id != tid` (and `id > tid` if M0.2 confirms monotonicity). *(Internal adapter hook for `updated_at` in-place edits may be enabled in code if M0.3 shows CodeRabbit edits its summary comment in place; not a user config option.)* |
| `GhPullReview` | `user.type == "Bot"` and `user.login.eq_ignore_ascii_case(bot_login)` | `submitted_at` is `Some(s)` with `floor(s) >= floor(receipt.dispatched_at)` **and** **`commit_id == Some(receipt.sha)`** (missing `commit_id` is rejected) **and** (when `baseline_review_id == Some(bid)`) `id != bid` (and `id > bid`). |
| `GhCheckRun` | `app.slug.eq_ignore_ascii_case(app_slug)` **and** `name.eq_ignore_ascii_case(check_name)` | `head_sha == receipt.sha`. If `completed_at` is `Some(c)`: `floor(c) >= floor(receipt.dispatched_at)`. If `completed_at` is `None` (in-progress/queued): require `started_at.is_none_or(\|s\| floor(s) >= floor(receipt.dispatched_at))`. When `baseline_check_run_id == Some(bid)`: require `id != bid` (or strictly `floor(c) > floor(receipt.dispatched_at)` if updated in place). |
| `GhCommitStatus` | `creator.type == "Bot"` and `creator.login.eq_ignore_ascii_case(bot_login)` and `context == status_context` | `sha == receipt.sha` **and** `floor(updated_at) >= floor(receipt.dispatched_at)` **and** (when `baseline_status_id == Some(bid)`) `id != bid` (or strictly `floor(updated_at) > floor(receipt.dispatched_at)`). |

* **Cross-source precedence (no cross-endpoint ID comparison):** Sort matching signals by whole-second `signal_timestamp` descending (`completed_at.or(started_at)` for check runs, `submitted_at` for reviews, `updated_at` for statuses, `created_at` for comments). On exact second ties **across different endpoints**, break ties by disposition precedence: `QuotaDenied` → `Succeeded` → `NoOp` → `Ineligible` → `TransientFailure` → `ConfigError` → `Uncertain` → `InProgress`. Only compare numeric `id` for ties within the **same** endpoint.
* **Anchored template matching (prompt-injection defense):** Rate-limit matchers inspect **only** check-run `name`/`output_title`, the **first non-empty line** of an issue comment (matching an anchored template from M0 fixtures), or commit-status `description`—never `output_summary` or arbitrary comment bodies.

### 1.3 Human-Duration Parser (`src/duration.rs`)

Linear ASCII scanner (no `chrono`, no backtracking regexes), shared by PR adapters and `coderabbit-cli`. Called **only** on text matching an anchored rate-limit template or structured `metadata.waitTime` on a confirmed rate-limit error; prefers durations immediately following `"wait"`, `"in"`, `"after"`, `"for"`, `"retry in"`. Rejects `0` seconds and duplicate units; uses checked arithmetic; clamps maximum to **`24 hours` (`86_400` s)**.

## 2. Local Adapters (`LocalAdapter` — M1A)

### 2.1 Shared Subprocess Runner (`src/local/subprocess.rs`)
* **Environment allowlist:** `Command::new(&argv[0]).env_clear()`, copying only `PATH`, `HOME`, `USER`, `LANG`, `LC_*`, `TERM`, `TMPDIR`, `XDG_*`, `env_passthrough`, and the profile's own `api_key_env`.
* **Placeholders:** Literal replacement of only `{pr}`, `{repo}`, `{head_sha}`, `{base}` within each discrete `argv` element (no word splitting; leaves JSON braces like `{"disableAllHooks": true}` intact).
* **Stdin diff mode:** When `stdin_mode = "git_diff"` (and in `agy-cli`), computes `git diff <base>` while applying `.secondchair.toml` `[review].ignore` exclusions (normalized to `:(exclude,top,glob)` pathspecs) and streaming whole-file omission for per-file diff sections exceeding `256 KiB` or containing any hunk content line over `16 KiB` (with a `64 MiB` raw-stream drain ceiling), still enforcing `max_stdin_bytes` (default `2 MiB`) fail-closed on the remaining diff. On successful diff collection, excluded/omitted files surface sanitized warnings (`stderr` / `--json` `warnings`) and additive `LocalAttemptRecord.diff_filter` metadata; `agy-cli` also includes a sanitized `OMITTED FILES` metadata note in its prompt while `command` profiles receive raw unified diff on `stdin`.
* **Process-group teardown & output caps:** Spawns in its own process group on Unix (`CommandExt::process_group(0)` — safe in std). Drains `stdout` and `stderr` concurrently with a **`10 MiB` cap per stream**, decoding with `String::from_utf8_lossy`. On timeout or cancellation, sends `SIGKILL` to the entire process group via `rustix::process::kill_process_group` (preventing surviving descendant processes from holding pipes open) and awaits `child.kill().await` (no redundant extra `wait()` — Tokio's `kill()` already waits).

### 2.2 `coderabbit-cli` (Structured NDJSON)
* Default `argv`: `["coderabbit", "review", "--agent", "--base", "{base}"]`; default `timeout_seconds = 900` (15 min per CodeRabbit CLI guidance).
* Runtime flags (`--fresh`, `--instructions <PATH>`): spliced via `SubprocessSpec::extra_args` right before the first `"--"` in `profile.argv[1..]` (or appended if absent) **after** placeholder substitution on `profile.argv` (so instruction filenames containing `{base}`/`{repo}`/`{head_sha}`/`{pr}` pass through verbatim, still checking NUL bytes). `--fresh` is accepted by `coderabbit-cli` (deduplicated if already present before `"--"`) and `agy-cli` (natively fresh on every invocation, no warning), and ignored with a warning by `greptile-cli` and `command`. `--instructions` emits `-c` followed by validated repo-relative paths in first-seen order (deduplicated), prepending `.coderabbit.yaml` first when present as a regular file (and refusing symlinked/non-regular `.coderabbit.yaml`), and fails with exit `2` (`ValidationError` / `LocalOutcome::FailedConfig`) if `profile.argv[1..]` already specifies `-c`/`--config` before `"--"`. `greptile-cli` and `agy-cli` also accept `--instructions` (excluding `.coderabbit.yaml`), while fallback `command` profiles ignore both flags with a warning.
* Parses NDJSON events from `stdout`:
  * `type: "heartbeat"` → liveness (ignored for outcome).
  * `type: "complete"`, `status: "review_completed"` → `LocalOutcome::Completed { reused, review_skipped: false, .. }` (if `reused == true`, reservation is released instead of debited).
  * `type: "complete"`, `status: "review_skipped"` → `LocalOutcome::Completed { review_skipped: true, .. }` (no review ran; reservation released).
  * `type: "action_required"` (`status: "awaiting_confirmation"` for paid credits) → `LocalOutcome::RateLimited { scope: RollingWindow, .. }` (never auto-authorizes paid credits).
  * Exit `2` (severity `--gate` triggered with findings) → `LocalOutcome::GateFailed` (counts as completed review; **does NOT cascade**).
  * Exit `1` or `type: "error"` (or `type: "complete"` with `status: "error" | "failed"`) → if `errorType` is a non-blank string, `"rate_limit"` maps to `RateLimited` (parsing `metadata.waitTime` via `src/duration.rs`, 24 h clamp) and any other explicit `errorType` maps to `FailedTransient` without text fallback. When `errorType` is absent/blank/non-string, check error/stderr against anchored rate-limit templates (M0.4) → `RateLimited` (passing `metadata.waitTime` except on `BillingCycle`), else `FailedTransient`. On all `FailedTransient` outcomes, `partial_stdout`, `stderr`, and both `*_truncated` flags are preserved (sanitized, redacted, and tail-bounded to `4_096` UTF-8 bytes per stream by `run_local`). `policyGuidance` prose is never parsed for durations.
  * If the user overrides `argv` without `--agent`, warn and fall back to exit-code handling (`0` = `Completed`).

### 2.3 `greptile-cli` (Inline `--instructions` & Exit/Stderr Classification)
* Default `argv`: `["greptile", "review", "--agent", "--target-branch", "{base}"]`; default `timeout_seconds = 600` (10 min).
* Runtime `--instructions <PATH>`: reads user-supplied repo-relative instruction files only (explicitly excluding `.coderabbit.yaml`, case-insensitive) via `config::detect::read_bounded_regular_file` with an aggregate `128 KiB` read cap. Strips UTF-8 BOM (`\u{FEFF}`) and whitespace to match Node/JS `.trim()`, joins non-empty chunks with `"\n\n"`, verifies no disallowed control chars (`[\u0000-\u0008\u{000B}\u{000C}\u{000E}-\u{001F}\u{007F}-\u{009F}]`) and `<= 2_000` UTF-16 code units, and splices a single `--instructions=<TEXT>` arg via `SubprocessSpec::extra_args` right before `"--"` (preserving literal `{base}`/`{repo}` placeholders and leading `-` markdown bullets). Inline `--instructions=<TEXT>` is visible to local process inspection (`ps` / `/proc/<pid>/cmdline`) — do not pass secret-bearing files. Content/size/read issues omit `--instructions` atomically with a content-free warning (Greptile still runs with repo `.greptile/` config); symlink races fail closed (exit `3` from CLI, `FailedConfig` in library calls). Fails with exit `2` if `profile.argv[1..]` already specifies `--instructions`/`--instructions=...` before `"--"`.
* Classification (`greptile` CLI v4.1.0, ANSI-stripped `stderr` via `strip_terminal_and_control`):
  * Exit `0` → always `Completed` (never scans output for rate-limit text).
  * Exit `1` / `4` → empty diff (`review_skipped: true`, releases reservation without cascading; note Greptile reviews committed changes only); `429`/daily rate limit (`RollingWindow`, parsing `Retry in <N>s` or `Retry after <HTTP-date>.` via `quota::parse_http_date`); credit/flex/trial exhaustion (`BillingCycle`); auth/billing-gate/repo-setup errors (`FailedConfig`); otherwise `FailedTransient`.
  * Exit `2` (`InvalidInput`) / `6` (`FeatureUnavailable`) → `FailedConfig`.

### 2.4 `command` (Generic User Profile)
* Generic exit-code contract: **exit `0` → always `LocalOutcome::Completed`** (never scans output for `"rate limit"`).
* Non-zero exit matching `rate_limit_exit_codes` or `rate_limit_patterns` on `stderr` → `RateLimited` (static reason, no vendor text); otherwise `FailedTransient` carrying bounded, sanitized, secret-redacted `stderr` and `partial_stdout` tails (`<= 4_096` UTF-8 bytes per stream, preserving upstream `10 MiB` truncation flags). On timeout, already-captured `stdout`/`stderr` and their truncation flags are retained.

## 3. Remote PR Adapters (`PrAdapter` — M1B & M2)

v0.1 ships **one proven trigger mode per vendor** (alternate modes are deferred until post-v0.1).

### 3.1 `coderabbit` *(M1B — Comment-Only)*
* **Defaults:** `mention_command = "@coderabbitai review"`, `bot_login = "coderabbitai[bot]"`, `app_slug = "coderabbitai"`, `check_name = "CodeRabbit"` (confirm exact name in M0.2).
* **`evidence_requirements`:** `issue_comments: true`, `pull_reviews: true`, `check_runs: true`, `check_name_filter: Some(check_name)`, `commit_statuses: false`, `remote_poll: false`.
* **`trigger`:** `github_write.create_issue_comment` with `mention_command` + marker. `5xx`/post-connect timeout → `Ambiguous`; pre-connect error → `Rejected(TransientFailure)`.
* **`probe`:**
  * Check runs matching `app_slug` + `check_name` + `head_sha`: **check anchored `"Review rate limited"` in `name`/`output_title` FIRST** (CodeRabbit documents that a rate-limited check counts as **passing**!) → `QuotaDenied { scope: RollingWindow }`; `queued | in_progress` → `InProgress`; `completed/success` → `Succeeded`; `completed/(skipped | neutral)` with benign template → `NoOp`; `completed/cancelled` → `TransientFailure`; `completed/(failure | timed_out | action_required)` without quota text → ignored (allows companion PR review or timeout cascade).
  * Issue comments (`coderabbitai[bot]`): anchored rate-limit template on first non-empty line → `QuotaDenied { retry_after: parse_human_duration(...), scope: RollingWindow }`.
  * PR reviews (`coderabbitai[bot]`, `commit_id == Some(receipt.sha)`) → `Succeeded`.
* *(Deferred post-v0.1: `/v1/usage` preflight — `429` there is org API throttling, not PR-author review quota, and `callerUsage` is the key owner; beta API trigger — must use CodeRabbit's review-status endpoint verifying `observed_head_sha`, `head_sha`, and `review.target_commit_sha`.)*

### 3.2 `greptile` *(M1B — REST API v1 Only)*
* **Defaults:** `api_base_url = "https://api.greptile.com"`, `api_key_env = "GREPTILE_API_KEY"`, `post_comments = true`, optional `tier` (`"base" | "plus" | "apex"`).
* **`evidence_requirements`:** `remote_poll: true`, all 4 GitHub endpoints `false` (1 request per poll instead of 5).
* **`trigger`:** Requires `api_key_env` (`Authorization: Bearer`). Missing env → `Rejected(ConfigError { billing_inactive: false })`.
  1. If `repository_id` unset, `GET {api_base_url}/v1/repositories` with `.query(&[("remoteUrl", format!("github.com/{repo}"))])`.
  2. `POST {api_base_url}/v1/code-reviews` with `{"repositoryId": id, "changeType": "MERGE_REQUEST", "mergeRequestKey": "<pr>", "post": post_comments}` plus optional `"tier"`.
  3. `2xx` → `Accepted { remote_review_id: Some(resp.id), .. }`.
  4. `429` → `Rejected(QuotaDenied { scope: RollingWindow, retry_after })`.
  5. `401` → `Rejected(ConfigError { billing_inactive: false })`.
  6. `403` → decode Greptile's structured error body or RFC 9457 `application/problem+json` top-level `type` URI (`https://docs.greptile.com/errors/billing_denied` → `ConfigError { reason: "billing_denied", billing_inactive: true }`; `permission_required` → `ConfigError { reason: "auth_rejected", billing_inactive: false }`; inactive subscription → `ConfigError { billing_inactive: true }`; unavailable tier/disabled reviews/posting restriction → `ConfigError { billing_inactive: false }`; do **not** assume every `403` is auth failure). Error bodies are decoded with a 64 KiB cap; `warn!` logs emit strictly static/numeric fields and validated `docs.greptile.com/errors/<slug>` slugs (never prose or tokens).
  7. `5xx`/post-connect timeout → `Ambiguous` (stays `Unconfirmed`; check list-by-PR recovery in M0.3). *(Do not assume HTTP `402` is the billing signal until proven in a fixture.)*
* **`poll_remote`:** `GET {api_base_url}/v1/code-reviews/{percent_encode(id)}` → `Ok` (`200`), `NotFound` (`404`), `FailedTransient` (`429`/`5xx`/transport/`401`/`403`).
* **`probe`:**
  * `RemotePollState::Ok(payload)`: if `payload.headCommitKey` is present and `!= receipt.sha`, return `Resolved(Uncertain { reason: "head_commit_mismatch" })`. Otherwise:

| Greptile `status` | `skipReason` | `ProbeVerdict` |
| :--- | :--- | :--- |
| `PENDING` \| `REVIEWING_FILES` \| `GENERATING_SUMMARY` | — | `InProgress` |
| `COMPLETED` | — | `Resolved(Succeeded { billable_credits: payload.billableCredits })` |
| `SKIPPED` | `NO_REVIEWABLE_FILES` \| `NO_REVIEW_NEEDED` | `Resolved(NoOp)` *(terminal; no cascade; refund)* |
| `SKIPPED` | `AUTHOR_NOT_COVERED` | `Resolved(Ineligible)` *(cascade; no breaker; refund)* |
| `SKIPPED` | `BILLING_CHECK_UNAVAILABLE` \| `CANCELLED` | `Resolved(TransientFailure)` *(cascade; no breaker; refund)* |
| `SKIPPED` | `SUBSCRIPTION_INACTIVE` \| `SUBSCRIPTION_UNPAID` | `Resolved(ConfigError { billing_inactive: true })` *(cascade; `BillingCycle`; refund)* |
| `SKIPPED` | `CREDITS_EXHAUSTED` \| `FREE_PLAN_LIMIT_REACHED` \| `OPEN_SOURCE_LIMIT_REACHED` \| `SPEND_LIMIT_REACHED` | `Resolved(QuotaDenied { scope: BillingCycle })` *(cascade; breaker; refund)* |
| `SKIPPED` | *(unknown)* | `Resolved(Uncertain)` *(no cascade; keep charge)* |
| `FAILED` | — | Check `failureReason` for anchored quota template; else `Resolved(TransientFailure)` |

  * `RemotePollState::NotFound` → `Resolved(TransientFailure { reason: "remote_review_not_found" })`.
  * `RemotePollState::FailedTransient(_)` / `NotRequested` → `Waiting` (timeout breaker suppressed by `Engine`).

### 3.3 `cubic` & `sourcery` *(M2 / `v0.1.1` — Comment-Only)*
* **`cubic`:** `@cubic-dev-ai review this PR`; requests `issue_comments`, `pull_reviews`, `check_runs` (`check_name_filter`). Maps anchored quota templates → `QuotaDenied`, `success` → `Succeeded`, `skipped`/`neutral` → `NoOp`, `cancelled` → `TransientFailure`, `failure`/`timed_out`/`action_required` → ignored, PR review (`commit_id == Some(receipt.sha)`) → `Succeeded`.
* **`sourcery`:** `@sourcery-ai review`; requests `issue_comments`, `pull_reviews`, `check_runs` (`check_name_filter: Some(config.check_name)`, `commit_statuses: false`). Reuses `evaluate_comment_bot_check_run` for `app.slug = "sourcery-ai"` / `name = "Sourcery review"` (anchored quota headers → `QuotaDenied`, `success` → `Succeeded`, benign `skipped`/`neutral` headers → `NoOp`, `cancelled` → `TransientFailure`), and solely inside `src/pr/sourcery.rs` classifies two verified anchored line-1 templates from `output_summary` (for `completed` `skipped`/`neutral` runs only) or a bot issue comment (when no matching check run exists for `receipt.sha`): the PR #342 per-PR 2,500-line OSS skip → `Ineligible { reason: "OPEN_SOURCE_LINE_LIMIT_EXCEEDED" }` (cascade, no cooldown), and the PR #10 monthly 10,000-line OSS allowance skip → anchored to the 1st of the next calendar month UTC relative to the signal timestamp via `monthly_window_bounds(signal_ts, ResetDay::default())` (`QuotaDenied { retry_after: Some(reset_at - captured_sec), scope: BillingCycle, reason: "OPEN_SOURCE_LIMIT_REACHED" }` while `reset_at > captured_sec`, regardless of operator `reset_day`; `Ineligible { reason: "OPEN_SOURCE_LIMIT_REACHED" }` when delayed reconciliation crosses `reset_at` so the skipped PR cascades without locking out the fresh month; the captured date string carries no timezone and is not parsed). Other `failure`/`timed_out`/`action_required`/unrecognized `skipped`/`neutral` outcomes are ignored so a companion PR review (`commit_id == Some(receipt.sha)` → `Succeeded`) or timeout cascade settles cleanly. Normal `success`/`failure`/rolling-window rate-limit payloads remain `UNVERIFIED` pending `M0.8`.

## 4. CLI Reference, Exit Codes & `--json` Envelope

Global flags: `--config <path>`, `--user-config <path>`, `--state-file <path>`, `--state-backend <auto|file|github_actions_var>`, `--json`, `--verbose` (`-v`), `--quiet` (`-q`).

| Subcommand | Flags | Milestone | Notes |
| :--- | :--- | :---: | :--- |
| `run` | `[--base <branch>] [--dry-run] [--explain] [--fresh] [--instructions <path>...] [--profile <ID>...] [--exclude <ID>...] [--include-stderr] [--raw-stdout]` | M1A | Local cascade over `UserConfig` profiles (optional `[local].profiles` from `.secondchair.toml`). Repeatable `--profile <ID>` and `--exclude <ID>` narrow the already-resolved chain in place (preserving resolved priority order, never pulling profiles absent from `[local].profiles`/`default_order`, and exiting `2` on unknown, overlapping, or empty results before `--fresh`/`--instructions` checks). `--explain` implies `--dry-run` (composing with `--profile`/`--exclude`), evaluates the entire filtered chain read-only against a single pruned `LocalState` snapshot without writing state or spawning reviewer CLIs / `agy usage --json` / `git diff`, and emits `RunExplainReport` (per-profile `1h`/`7d`/monthly counters and caps, `skip_reason`, unified `next_slot_*`, `agy-cli` `usage_check_mode`/`usage_check_skipped`, and closed `fresh_effect`/`instructions_effect` enums; exit `0` when a profile is selected or `6` when all exhausted). Default `--base`: `origin/HEAD` → `main` → `master` → exit `2`. `--fresh` applies to `coderabbit-cli` (deduplicated), `agy-cli` and `cubic-cli` (natively fresh, no warning), and is ignored with a warning by `greptile-cli` and `command`; repeatable repo-relative `--instructions` applies to `coderabbit-cli` (`-c`, prepending `.coderabbit.yaml` when present), `greptile-cli` (inline `--instructions=<TEXT>`, excluding `.coderabbit.yaml`, warn-and-omit above 2,000 UTF-16 code units or on content/read issues), `cubic-cli` (inline `--prompt=<TEXT>`, excluding `.coderabbit.yaml`, warn-and-omit above `24 KiB` UTF-8 or on content/read issues), and `agy-cli` (prompt injection, excluding `.coderabbit.yaml`, `256 KiB` UTF-8 budget, no warning). On successful `--json` runs of `coderabbit-cli`, `"type": "heartbeat"` NDJSON frames are stripped from `data.stdout` (before checking non-empty `stdout` for `--include-stderr`) unless `--raw-stdout` is passed. `--include-stderr` preserves child `stderr` on successful `--json` runs with non-empty `stdout`. Exit `2` if no capable profile resolves, path is invalid/missing/non-regular/starts with `-`, or `profile.argv` already specifies a conflicting flag (`-c`/`--config`, `--instructions`, or `-p`/`--prompt`); exit `3` on symlink/escape; warns on fallback or omission. |
| `status` | *(no `--repo`)* | M1A | Reads `LocalState` (buckets, cooldowns, active reservations, `1h`/`7d`/monthly counts, `retained_runs_{1h,24h,7d}` using `>= now - window`, `next_slot_at` / `next_slot_in_seconds` / `next_slot_blocked_indefinitely` across cooldown + rolling + monthly caps, and `last_dispatched_age_seconds` / `last_succeeded_age_seconds` alongside `last_dispatched_at` / `last_succeeded_at`). |
| `reset` | `[--bucket <id>] [--clear-reservations]` | M1A | Clears local cooldowns (and optionally stuck reservations) in `LocalState`. |
| `status` | `--repo <owner/repo> [--step-summary]` | M1B | Read-only `GET` of `SECONDCHAIR_STATE` + local native auto-review check. Emits `reserve_headroom_bytes`, `submitting_limit_bytes` (`max_bytes.saturating_sub(reserve_headroom_bytes)`), integer basis-point usage (`submitting_usage_bps`, `max_usage_bps` against loaded wire bytes), human-only ASCII byte gauge (omitting `--json`), read-only clone dry-run `compaction_tier` (`none` / `routine_prune` / `trim_timestamps` / `evict_ledger` / `budget_exceeded`) + `projected_compacted_bytes`, `budget_warning_level` and `>= 80%` / `>= 95%` warnings against `submitting_limit_bytes` (shared with `dispatch` and `reconcile`), `consecutive_timeouts / timeout_breaker_threshold`, provider-wide `next_slot_at` / `next_slot_in_seconds` / `next_slot_blocked_indefinitely` (strictly separate from `author_cooldown_expires_in_seconds`, max across active author cooldowns), pending receipt `age_seconds` / `in_progress_age_seconds` / `timeout_seconds` / `overdue` (flattened onto `pending_dispatches`), and `last_dispatched_age_seconds` / `last_succeeded_age_seconds` alongside `last_dispatched_at` / `last_succeeded_at`. With `--step-summary` inside `GITHUB_ACTIONS=true`, appends a sanitized four-section Markdown report to `GITHUB_STEP_SUMMARY` (fail-open, omitting raw PR author logins and secrets). |
| `dispatch` | `--repo <owner/repo> --pr <number> [--event-action ...] [--dry-run] [--fail-on-exhausted] [--step-summary]` | M1B | CI-only for writes (`--dry-run` works locally). Manual (no `--event-action`) retries cleared `attempted_providers`. `--step-summary` appends a sanitized Actions job summary when `GITHUB_ACTIONS=true` (including on exit `6` `--fail-on-exhausted`, skipped on hard `CliError`). |
| `reconcile` | `--repo <owner/repo> (--pr <number> \| --sha <sha> \| --all-pending) [--dry-run] [--step-summary]` | M1B | CI-only for writes (`--dry-run` works locally). `--step-summary` appends a sanitized Actions job summary when `GITHUB_ACTIONS=true` (including on exit `1` partial batch failures, skipped on hard `CliError`). |
| `reset` | `--repo <owner/repo> [--provider <name>] [--clear-pending] [--step-summary]` | M1B | CI-only (run via `workflow_dispatch`). `--clear-pending` updates `cleared_before_attempt` **only** for cleared provider(s); without `--clear-pending`, markers are untouched. `--step-summary` appends a sanitized Actions job summary when `GITHUB_ACTIONS=true`. |
| `init` | `[--force] [--no-workflow] [--upgrade-workflow [--dry-run]] [--check-workflow] [--action-repo <owner/repo>] [--action-ref <ref>]` | M1B | Writes `.secondchair.toml` + `.github/workflows/secondchair.yml` (`# secondchair-workflow-template: v2`, off-minute cron `"7,22,37,52 * * * *"`, rendering `state.variable_name` and bot allowlists from config; defaults to `eshaffer321/secondchair@v<cli-version>`). Runs `sync` when `sync.enabled = true` (pre-flight + rollback on failure) and warns on active native auto-review or fork-trigger mismatches. `--upgrade-workflow` upgrades `.github/workflows/secondchair.yml` non-destructively (preserving full-SHA `uses:` pins and `pull_request` vs `pull_request_target`, writing exclusive `create_new` `.bak.<unix>` backups, `--dry-run` unified diff via `similar`); `--check-workflow` is read-only (exits `0` current, `4` drift, `3` symlink/unmanaged/unsafe fork checkout). |
| `sync` | `[--check [--fail-on-obsolete]] [--dry-run] [--force] [--backup] [--prune]` | M3 | Compiles vendor configs and updates `.secondchair/sync.lock`. `--check` reports stale lockfile entries in `obsolete_kept` (exit `0` by default; exit `4` with `--fail-on-obsolete`, zero writes). |
| `doctor` | `[--repo <owner/repo> [--pr <number>]] [--skip-versions]` | M3+ | Read-only health check (`secondchair doctor` itself performs zero writes; default `--version` probes invoke trusted configured executables which could have tool-defined side effects — pass `--skip-versions` to spawn zero subprocesses). Checks local `UserConfig` (permissions `0644` warn vs `0600`, symlinked dotfile allowed), profile executables on `PATH` (`stat`-only + optional `env_clear()` 5 s `--version` probe), `api_key_env_set` (`true`/`false` when configured, omitted otherwise), `local-state.json` symlink/parse/health & non-blocking `File::try_lock()` contention, `.secondchair.toml`, read-only `sync --check` (incl. obsolete entries), `detect.rs` native auto-review findings, workflow template/pin/fork-safety lint (stale version pins vs current binary), and opt-in `GET`-only `--repo [--pr]` GitHub endpoint reachability (`403` scope hints), `SECONDCHAIR_STATE` schema, and byte-budget tier (`empty`/`healthy`/`elevated`/`near_limit`/`over_budget`). Exits `0` when clean or warnings-only, `1` when any check fails. |

**Exit codes:** `0` success (including no-op, `AlreadyCompleted`, `Unconfirmed`, `Waiting`, `sync --check` / `init --check-workflow` clean, `doctor` clean/warnings-only, CI `dispatch` `AllExhausted` by default) · `1` runtime/conflict/`BudgetExceeded`/`doctor` check failure · `2` usage/validation/unsupported backend/remote-write-outside-CI/local `GateFailed` · `3` overwrite, symlink, unmanaged workflow, or unsafe fork-checkout refusal · `4` `sync --check` or `init --check-workflow` drift · `5` auth/permission (or all providers failed auth) · `6` all providers exhausted (`run`, or `dispatch --fail-on-exhausted`) · `7` all attempted providers failed (`run`; `FailedTransient` or `FailedConfig`) · `130`/`143` interrupted (`SIGINT`/`SIGTERM`).

**`--json` envelope:** `stdout` is strictly a single JSON object `{ schema_version: 1, command, ok, timestamp, data, warnings, error }` (`data` serializes `DispatchReport` / `ReconcileOutcome` / `ReconcileBatchReport` / `LocalRunReport` / `RunExplainReport` / `StatusReport` / `ResetReport` / `SyncReport` / `DoctorReport`); all `tracing` logs go to `stderr`. Under `schema_version = 1`, `error` retains `{ code, exit_code, message }` and adds optional fields (omitted when `None`): `retryable` (`bool`), `retry_at` (RFC 3339 `DateTime<Utc>` truncated to whole UTC seconds, derived directly from the error report or `GitHubError::RateLimited` and omitted when any provider failed transiently), and actionable-only `remediation` (`{ action, hint, command? }`, with `action` in `run_workflow_dispatch | wait_until_retry | preview_sync | preview_workflow_upgrade | run_doctor | check_status`). `remediation.command` follows a strictly non-destructive allowlist (read-only `status` / `sync --dry-run` / `init --upgrade-workflow --dry-run` / `doctor --skip-versions` and non-destructive `gh workflow run ... -f mode=dispatch|reconcile-all`), explicitly excluding `reset` (`mode=reset`), `--force`, `--prune`, `--backup`, `--upgrade-workflow` without `--dry-run`, and `doctor` self-references, and omits `command` (keeping `hint`) when custom `--config` / `--user-config` / `--state-file` flags cannot be preserved safely without leaking or interpolating paths. `LocalAttemptOutcome::FailedTransient` retains `has_partial_stdout` and adds optional `partial_stdout`, `partial_stdout_truncated`, `stderr`, and `stderr_truncated` fields (omitted when `None`/`false`); `RateLimited` never carries snippet fields, and human `stderr` renders indented snippet blocks (with `(truncated)` labels) only on `AllExhausted`/`AllFailed`.

## 5. Annotated `.github/workflows/secondchair.yml`

`secondchair init` renders `state.variable_name` (here `SECONDCHAIR_STATE`) and the bot `login`/`app.slug` allowlists directly from `.secondchair.toml`.

```yaml
# secondchair-workflow-template: v2
name: secondchair

on:
  # Default: `pull_request` works on private and public repos (GitHub blocked
  # `pull_request_target` by default on public repos effective Dec 2, 2026).
  # Assumes trusted repository writers (a same-repo writer can edit this file on a branch).
  # To route EXTERNAL FORK PRs on a public repo: switch to `pull_request_target:`,
  # add a GitHub Actions event policy allowing it, set `triggers.dispatch.forks = true`,
  # and remove both same-repo guards below (NEVER check out PR head!).
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  issue_comment:
    types: [created, edited]
  pull_request_review:
    types: [submitted]
  check_run:
    types: [completed]
  schedule:
    # Auto-disabled after 60 days of inactivity on public repos; off-minute schedule
    # avoids top-of-quarter-hour contention, though GitHub `schedule` offers no hard SLA.
    - cron: "7,22,37,52 * * * *"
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
    # `vars.SECONDCHAIR_STATE` (rendered from `state.variable_name`) is used strictly as a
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
        contains(fromJSON('["coderabbitai[bot]"]'), github.event.comment.user.login) &&
        (github.event.action == 'created' ||
          (github.event.action == 'edited' &&
            github.event.sender.type == 'Bot' &&
            github.event.sender.login == github.event.comment.user.login &&
            vars.SECONDCHAIR_STATE != '' &&
            !contains(vars.SECONDCHAIR_STATE, '"pending_dispatches":{}')))) ||
      (github.event_name == 'pull_request_review' &&
        github.event.pull_request.head.repo.full_name == github.repository &&
        github.event.review.user.type == 'Bot' &&
        contains(fromJSON('["coderabbitai[bot]"]'), github.event.review.user.login)) ||
      (github.event_name == 'check_run' &&
        contains(fromJSON('["coderabbitai"]'), github.event.check_run.app.slug)) ||
      (github.event_name == 'schedule' &&
        vars.SECONDCHAIR_STATE != '' &&
        !contains(vars.SECONDCHAIR_STATE, '"pending_dispatches":{}')) ||
      github.event_name == 'workflow_dispatch'

    concurrency:
      group: secondchair-state-${{ github.repository }}
      cancel-in-progress: false
      queue: max

    steps:
      - uses: actions/checkout@v6 # Node 24; pin to full commit SHA in production
        with:
          ref: ${{ github.event.repository.default_branch }}
          sparse-checkout: .secondchair.toml
          sparse-checkout-cone-mode: false
          persist-credentials: false

      - uses: eshaffer321/secondchair@v0.2.1 # pin to full commit SHA in production
        with:
          github-read-token: ${{ github.token }}
          github-write-token: ${{ secrets.SECONDCHAIR_GITHUB_TOKEN }}
          event-name: ${{ github.event_name }}
          event-action: ${{ github.event.action }}
          pr-number: ${{ github.event.pull_request.number || github.event.issue.number || github.event.check_run.pull_requests[0].number || inputs.pr }}
          commit-sha: ${{ github.event.check_run.head_sha || github.event.sha }}
          dispatch-mode: ${{ inputs.mode }}
          reset-provider: ${{ inputs.provider }}
          reset-clear-pending: ${{ inputs.clear_pending }}
        env:
          GREPTILE_API_KEY: ${{ secrets.GREPTILE_API_KEY }}
```

*(**Delivery limitations:** GitHub suppresses `pull_request` workflows on PRs with merge conflicts and suppresses some `check_run` triggers produced by Actions; fork PRs receive no secrets on `pull_request_review` and reconcile via `issue_comment`/`check_run`/`schedule`.)*

### 5.1 Token Split (`C2`)

| Token | Credential | Minimum Repository Permissions | Used For |
| :--- | :--- | :--- | :--- |
| `github-read-token` | Built-in `GITHUB_TOKEN` (App token) | `contents: read`, `checks: read`, `statuses: read`, `pull-requests: read`, `issues: read` | All GitHub `GET` requests (including Checks API) |
| `github-write-token` | `SECONDCHAIR_GITHUB_TOKEN` (fine-grained PAT or GitHub App) | `Variables: read and write`, `Issues: read and write`, `Pull requests: read and write` *(live PR #15 probe: `Issues: write` alone returned `403`; adding `Pull requests: write` returned `422` missing `body`)* | `GET/POST/PATCH /actions/variables`, `POST /issues/{n}/comments` (and `GET /user` for PAT identity) |

## 6. `action.yml` Distribution & Verification

* Composite action (`shell: bash`), zero `${{ ... }}` inside `run:` (all inputs passed via `env:`).
* **Step summary forwarding:** Before `exec "$SECONDCHAIR_BIN" "${args[@]}"`, `run-secondchair` appends `--step-summary` for all Action modes (`dispatch`, `reconcile`, `reset`, `status`) using the runner-inherited `GITHUB_STEP_SUMMARY` environment variable only when `GITHUB_ACTIONS == "true"`, `GITHUB_STEP_SUMMARY` is non-empty, starts with `/`, contains no `\r`/`\n`, is not a symlink (`! -L`), and is not a directory (`! -d`). Rust re-verifies the leaf path via `fs_guard::append_verified_file` and fails open with sanitized `tracing::warn!` diagnostics only.
* **Initial prebuilt targets (`v0.1.0`):** `action.yml` selects `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (expand `action.yml` to macOS after canary validation; `.github/workflows/release.yml` also builds `aarch64-apple-darwin` and `x86_64-apple-darwin` tarballs for Homebrew distribution).
* **Integrity (immutable-release safe):** Because GitHub immutable releases cannot move a tag after adding a checksum commit, `action.yml` verifies downloaded tarballs using **`gh attestation verify`** bound to the expected `--repo`, `--signer-workflow`, and `--source-digest` (matching the pinned action ref). If `gh` is absent, `action.yml` **fails closed** unless `allow-unattested-checksum: "true"` (verifies against `SHA256SUMS` from a separate two-stage wrapper tag/commit) or `build-from-source: "true"` is passed.
* **Source fallback:** Runs `cargo build --release --locked --target-dir "$RUNNER_TEMP/secondchair-target"` with **`working-directory: ${{ github.action_path }}`**. When `github.action_path` resolves inside `$GITHUB_WORKSPACE`, stages only `Cargo.toml`, `Cargo.lock`, and `src/` (rejecting symlinks) under `$RUNNER_TEMP` so Cargo never reads `$GITHUB_WORKSPACE/.cargo/config.toml`; redirects relative or in-workspace `CARGO_HOME` to `$RUNNER_TEMP/secondchair-cargo-home`; and unsets caller `CARGO_BUILD_*`, `CARGO_ENCODED_RUSTFLAGS`, `RUSTC*`, and `RUSTFLAGS` overrides (`action.yml:425-480`).
