# secondchair

[![CI](https://github.com/eshaffer321/secondchair/actions/workflows/ci.yml/badge.svg)](https://github.com/eshaffer321/secondchair/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org)

**Quota-aware failover router and deterministic config compiler for local AI review CLIs and GitHub PR review bots. Single Rust binary, zero hosted infrastructure.**

Run an independent second-pass review from your terminal or coding agent (Claude Code, Codex, Antigravity) with no GitHub PAT, no server, and no database. When a reviewer hits a rate limit, cooldown, or definite failure, `secondchair` advances to the next healthy reviewer and keeps every vendor compiled from one `.secondchair.toml` rulebook. When you want PR automation, the same binary runs as an event-driven GitHub Action.

[Why](#why-secondchair) · [Quickstart](#quickstart-local-cli-zero-pat) · [How Failover Works](#how-failover-works) · [Supported Reviewers](#supported-reviewers) · [GitHub Actions](#github-actions-pr-failover) · [Config Sync](#unified-config-sync) · [Trust Boundaries & Non-Goals](#trust-boundaries-known-gaps--non-goals) · [Docs](#development-skills--docs)

---

## Why secondchair

Running AI code reviewers directly fails in three repeatable ways:

- **Silent stalls and hidden rate limits.** On `eshaffer321/itemize` PR #365 (`99e90bf`), CodeRabbit ignored a repeat `@coderabbitai review` sent 9 minutes after a prior review (no comment, no check run). On `eshaffer321/secondchair` PR #17 (`a6cd368`), CodeRabbit reported its limit by editing an existing placeholder comment in place while leaving its check run at `skipped`. It also documents a `"Review rate limited"` check run that reports `conclusion == "success"`, so `secondchair` checks the title first.
- **Overlapping bot noise.** Enabling every bot on every push buries real defects under duplicate comments. `secondchair` allows at most one active reviewer per commit and cascades only on a definite provider-local failure. On `eshaffer321/itemize` PR #375 (`308308f`), dispatch fired at `05:11:30Z`, CodeRabbit edited its placeholder with a rate limit at `05:11:37Z`, and Greptile completed at `05:12:11Z` (**41 s** end to end).
- **Config drift across five formats.** Ignore globs, verbosity, auto-review shutoff, and custom rules quickly diverge across `.coderabbit.yaml`, `.greptile/config.json`, `cubic.yaml`, `.sourcery.yaml`, and `REVIEW.md`. `secondchair sync` compiles them deterministically from `.secondchair.toml` with SHA-256 verification.

| | Single reviewer | All reviewers enabled | `secondchair` |
| :--- | :--- | :--- | :--- |
| **Rate-limit or silent stalls** | Diffs wait on one cooldown | Masked by running everything | Cascades to the next healthy reviewer |
| **Signal & noise** | One reviewer | Overlapping reviews per commit | At most one active reviewer per commit |
| **Quota & failure safety** | Manual | Dispatches blindly on every push | Reserves quota before dispatch; never cascades while uncertain |
| **Config drift** | One format | Separate YAML/JSON/Markdown files | One `.secondchair.toml` verified by `.secondchair/sync.lock` |
| **Infrastructure** | None | None | Zero: local `local-state.json` lock, or one `SECONDCHAIR_STATE` variable |

## Quickstart: Local CLI (Zero PAT)

Install via Homebrew (macOS and Linux) or build from source (Rust `1.89+`; `publish = false`, not on crates.io):

```bash
brew install eshaffer321/tap/secondchair
cargo install --git https://github.com/eshaffer321/secondchair.git --locked  # or from source
```

Create your trusted user config at `~/.config/secondchair/config.toml` (recommended: `chmod 700` dir, `chmod 600` file; respects `$XDG_CONFIG_HOME`, or `%APPDATA%\secondchair\config.toml` on Windows):

```toml
schema_version = 1
default_order = ["coderabbit-cli", "greptile-cli"]

[profiles.coderabbit-cli]
kind = "coderabbit-cli"
bucket = "coderabbit-cli"
hourly_cap = 3
cooldown_minutes_fallback = 60
timeout_seconds = 900

[profiles.greptile-cli]
kind = "greptile-cli"
bucket = "greptile-cli"
timeout_seconds = 600
```

Run in any git checkout (no `.secondchair.toml` or GitHub token required):

```bash
secondchair run --dry-run                   # preview readiness; no subprocess or state write
secondchair run --base main                 # review diff (default --base: origin/HEAD, main, master)
secondchair status                          # inspect local quota buckets and cooldowns
secondchair doctor                          # read-only local + repo health check (add --repo for GitHub checks)
secondchair reset --bucket coderabbit-cli   # clear cooldowns (add --clear-reservations for active ones)
```

```console
$ secondchair run --dry-run
dry-run: would run profile `coderabbit-cli` (bucket `coderabbit-cli`)

$ secondchair status
Local state: /home/dev/.local/state/secondchair/local-state.json (not yet created)
Default order: coderabbit-cli, greptile-cli

BUCKET          PROFILES        1H   7D   MONTHLY  ACTIVE  COOLDOWN
coderabbit-cli  coderabbit-cli  0/3  0/-  0/-      0       ready
greptile-cli    greptile-cli    0/-  0/-  0/-      0       ready
```

Pass `--json` for a single `schema_version = 1` envelope on `stdout` (logs always go to `stderr`). Common `run` flags: `--fresh`, repeatable `--instructions <PATH>` (no `-c`/`--config` alias), `--include-stderr`, and `--raw-stdout`.

## How Failover Works

Remote reviews have no distributed transactions, so `secondchair` persists intent before calling any reviewer and never sleeps in CI waiting for an async result. Pure state transitions in `src/pr/transitions.rs` are covered by `proptest` invariants.

```mermaid
flowchart TD
    D["dispatch (live head_sha, skip rules, baselines)"] --> S["Persist Submitting + reserve quota (limit = 41,952 B)"]
    S -->|"BudgetExceeded"| Abort["Abort before POST (state untouched)"]
    S --> T["Call PrAdapter::trigger()"]
    T -->|"Comment / review ID"| P["Pending"]
    T -->|"Ambiguous error or timeout"| U["Unconfirmed"]
    T -->|"Definite rejection"| Cas["Cascade to next healthy provider"]
    S -.->|"Crash post-POST"| Rec["reconcile (live PR check + declared evidence)"]
    P --> Rec
    U --> Rec
    Rec -->|"Closed or SHA superseded"| Ev["Evict receipt (settle per policy)"]
    Rec -->|"Waiting / InProgress"| Keep["Keep receipt for next webhook or tick"]
    Rec -->|"Succeeded"| Done["Record completed_provider (sticky)"]
    Rec -->|"NoOp"| StopNoOp["Terminal no_op (no cascade)"]
    Rec -->|"Uncertain"| StopUnc["Terminal uncertain (halt until manual dispatch)"]
    Rec -->|"QuotaDenied / Ineligible / Transient / Config / Timeout"| Cas
    Cas -->|"Candidate ready"| S
    Cas -->|"None left"| Exh["Exhausted (manual retry; optional comment)"]
```

- **Local locking ([ADR-007](docs/design/05-adrs-and-open-questions.md#adr-007--separate-localstate-and-prstate-with-non-destructive-compaction)):** Acquires `std::fs::File::lock` on `<path>.lock` inside `spawn_blocking`, reserves quota in `local-state.json` (`0700` dir / `0600` file on Unix), drops the lock while the child runs, and re-acquires to settle. Concurrent terminals never block on a 15-minute review.
- **Pre-`POST` intent ([ADR-004](docs/design/05-adrs-and-open-questions.md#adr-004--durable-submitting-intent-before-remote-triggers)):** Allocates a monotonic `attempt_id` and persists `Submitting` before triggering a remote vendor. Crashes cannot orphan a live review, and `secondchair` never auto-cascades while `Submitting`, `Unconfirmed`, or `Uncertain`, nor on `NoOp` (terminal in `v0.2.1`, blocking auto and manual retries) or `Succeeded`.
- **Scoped breakers ([ADR-009](docs/design/05-adrs-and-open-questions.md#adr-009--provider-wide-timeout-health-vs-per-author-rate-limit-cooldowns)):** `breaker_scope = "provider+author"` scopes rate-limit cooldowns only. `BillingCycle` exhaustion and `Timeout` breakers (tripping at `consecutive_timeouts >= 3`) stay provider-wide.
- **Bounded 48,000 B state ([ADR-007](docs/design/05-adrs-and-open-questions.md#adr-007--separate-localstate-and-prstate-with-non-destructive-compaction)):** Default `PrState` cap is `44,000 B` with `2,048 B` reserved for `Submitting` (`41,952 B` ceiling). Deterministic 4-step compaction trims unenforced `>1h` timestamps before completed ledger entries and never deletes `pending_dispatches`. In `docs/design/05-adrs-and-open-questions.md` §3, a synthetic worst case (100 ledger PRs, 20 `Pending` receipts, 500 `dispatch_timestamps`, 20 `author_cooldowns`, 4 providers) serialized to `43,562 B` raw and compacted to `<= 41,952 B` by trimming 70 `>1h` timestamps with 0 budget-dropped ledger entries (`>= 4,000 B` headroom to GitHub's `48,000 B` cap).

## Supported Reviewers

Release: `v0.10.0`. Live verification status separates real vendor captures from synthetic `wiremock` or unit tests.

| Mode | Kind | Transport & Key Behavior | Status |
| :--- | :--- | :--- | :--- |
| Local CLI | `coderabbit-cli` | Parses `coderabbit review --agent` NDJSON (`heartbeat`, `complete`, `action_required`, `error`). Releases quota on skip/reuse; credit prompts map to `RateLimited`; `--gate` exit `2` returns `GateFailed` without cascading. Timeout `900s`. | **Partial.** Rate-limit/error NDJSON fixture verified (`tests/fixtures/coderabbit_cli_rate_limit.ndjson`); `complete` and `--gate` exit `2` pending live capture. |
| Local CLI | `greptile-cli` | Runs `greptile review --agent --target-branch {base}` against CLI `v4.1.0` exit codes and ANSI-stripped `stderr`. Empty diff returns `review_skipped: true`; `429` maps to `RollingWindow`; credits/flex/trial map to `BillingCycle`. Timeout `600s`. | Local stub and unit coverage only (no live CLI fixture yet). |
| Local CLI | `cubic-cli` | Runs `cubic review --base {base} --output-format stream-json` via streaming line observer (preserving `<= 2 MiB` `review.started` + `review.completed` frames past the `10 MiB` retained prefix, failing closed if a post-prefix terminal frame exceeds `2 MiB`; also supports `--json`). Maps exit-`1` findings (`outcome: "issues"`) to `Completed` without cascading, `"No uncommitted changes to review."` to `review_skipped: true`, and `--instructions` to inline `--prompt=<TEXT>` (`<= 24 KiB` UTF-8). Timeout `600s`. | **Partial.** `v1.14.2` `stream-json` issues, clean, empty-diff, and unauthenticated captures (`tests/fixtures/cubic/cli_stream_*`) plus `--json` empty-diff and unauthenticated captures (`tests/fixtures/cubic/cli_json_*`) verified live; `--json` issues/clean coverage uses synthetic stubs in `tests/cubic_cli.rs`, and rate-limit/billing templates are provisional. |
| Local CLI | `agy-cli` | Google Antigravity CLI with `agy --no-server usage --json` preflight (`30s` cap), independent `third_party`/`gemini` headroom floors (`min_remaining_fraction` in `[0.0, 1.0)`, rounded to `0.01% <= 0.9999`), hardcoded `useG1Credits: false`, `sandbox` default (`deny: ["write_file(*)"]`), and `stream-json` observer failing closed on `denied_actions` or terminal tool error. Timeout `600s`. | Implemented (`v0.1.0-alpha.7`); headless denial/tool-error fix shipped in `v0.2.1`. |
| Local CLI | `codex-cli` | OpenAI Codex CLI (`codex exec --sandbox read-only --ephemeral --ignore-user-config --ignore-rules --no-subagents --json -`), passing filtered diff + `--instructions` (`<= 256 KiB` UTF-8, excludes `.coderabbit.yaml`) over `stdin`. Skips empty diffs, unwraps the last `agent_message`, isolates personal MCP servers, and classifies structured errors (`CODEX_API_KEY` or `codex login`). Timeout `600s`. | **Partial.** `codex-cli 0.179.0` clean, findings, invalid-model, and unauthenticated fixtures verified live (`tests/fixtures/codex/`); rate-limit/usage-limit templates provisional. |
| Local CLI | `command` | Runs any user-approved executable (e.g. `claude -p`, `codex`, `sourcery`) via discrete `argv` or `git diff` on `stdin`. Exit `0` is always `Completed`; non-zero matches `rate_limit_exit_codes` or `rate_limit_patterns` on `stderr`. Timeout `300s`. | Generic runner tested; `claude -p --tools ""` flags pending live capture. |
| GitHub PR | `coderabbit` | `@coderabbitai review` + line-2 `secondchair:v1` marker. Handles in-place placeholder comment edits and passing `"Review rate limited"` check titles (checked before `conclusion == "success"`). | **Partial.** In-place edit (`secondchair` PR #17) and `itemize` PR #375 cascade verified live. Passing rate-limited check, App token trigger, and author-vs-commenter billing unverified. |
| GitHub PR | `greptile` | REST API v1 (`GET /v1/repositories`, `POST /v1/code-reviews`, `GET /v1/code-reviews/{id}`; zero GitHub list calls while polling). Settles on `billableCredits` and checks `headCommitKey`. | **Partial.** Repo lookup, uppercase `tier`, `monthly_count` settlement (`12` in December), and PR #375 verified live. `SKIPPED`, structured `403`, and list-by-PR recovery synthetic only. |
| GitHub PR | `cubic` | `@cubic-dev-ai review this PR` + marker; probes `issue_comments`, `pull_reviews`, `check_runs` (`name = "cubic · AI code reviewer"`). Quota templates conservatively emit `RollingWindow`. | **Partial.** Identity (`cubic-dev-ai[bot]` / `cubic-dev-ai`), `"cubic · AI code reviewer"` check run, `cubic.yaml` `reviews.enabled: false`, and manual trigger/reconcile verified live (`secondchair` PR #67 & #68); rate-limit and benign-noop templates pending live capture. |
| GitHub PR | `sourcery` | `@sourcery-ai review` + marker; probes `check_runs` (`app.slug = "sourcery-ai"`, `name = "Sourcery review"`, `commit_statuses: false`; [ADR-013](docs/design/05-adrs-and-open-questions.md#adr-013--sourcery-check_runs--scoped-oss-skip-classification)). | **Partial.** Per-PR 2,500-line OSS skip (`Ineligible`, `itemize` PR #342) and monthly 10,000-line OSS skip (`BillingCycle` anchored to UTC month-start, `secondchair` PR #10) verified live; normal and rolling-limit outcomes unverified. |

## GitHub Actions PR Failover

```bash
# Default tag: writes .secondchair.toml and .github/workflows/secondchair.yml (+ sync if enabled)
secondchair init

# Or pin a specific commit SHA from the start (alternative to the command above):
secondchair init --action-repo eshaffer321/secondchair --action-ref <full-commit-sha>

# Non-destructive workflow checks & upgrades (preserves pinned SHAs and trigger mode; creates .bak.<unix>):
secondchair init --check-workflow
secondchair init --upgrade-workflow --dry-run
secondchair init --upgrade-workflow
```

`init` emits `# secondchair-workflow-template: v2`, defaults to `eshaffer321/secondchair@v0.10.0` and `actions/checkout@v6` (`--action-ref` accepts `vX.Y.Z` with optional prerelease, or a `40`/`64`-char hex commit SHA), and warns to pin both to full commit SHAs before production use. Note that `action.yml` downloads prebuilt binaries only for `Linux:X64` (`x86_64-unknown-linux-musl`) and `Linux:ARM64` (`aarch64-unknown-linux-musl`); other runner platforms (including macOS) require `build-from-source: "true"`. The generated workflow uses `concurrency` (`queue: max`, `cancel-in-progress: false`) and an off-minute `"7,22,37,52 * * * *"` reconciliation schedule (GitHub `schedule` still offers no hard SLA). `--upgrade-workflow` and `--check-workflow` fail closed (exit `3`) on unmanaged edits (unrecognized jobs, custom `run:` steps) and loudly reject unsafe `pull_request_target` + PR-head checkouts (`head.sha`/`head.ref`).

Configure repository secrets ([ADR-003](docs/design/05-adrs-and-open-questions.md#adr-003--dual-token-github-authentication)):

| Token / Secret | Minimum Permissions | Purpose |
| :--- | :--- | :--- |
| `GITHUB_TOKEN` (built-in) | `contents: read`, `checks: read`, `statuses: read`, `pull-requests: read`, `issues: read` | All GitHub `GET` calls, including the Checks API (fine-grained PATs cannot call `check-runs`). |
| `SECONDCHAIR_GITHUB_TOKEN` | `Variables: read/write`, `Issues: read/write`, `Pull requests: read/write` | Persist `SECONDCHAIR_STATE` and post PR trigger comments. Live `secondchair` PR #15 probe: `Issues: write` alone returned `403` despite `X-Accepted-GitHub-Permissions: issues=write; pull_requests=write`. |
| `GREPTILE_API_KEY` | Greptile API key | Required only when `greptile` is enabled. |

State lives in a repo-scoped `SECONDCHAIR_STATE` Actions variable created on first CI write. If using a GitHub App token for writes, set `routing.trusted_marker_authors = ["<app>[bot]"]`. From a workstation, `status --repo` is read-only (requires `SECONDCHAIR_GITHUB_TOKEN` exported in your shell), `dispatch` and `reconcile` require `GITHUB_ACTIONS=true` unless `--dry-run` is passed (and require both `GITHUB_TOKEN` and `SECONDCHAIR_GITHUB_TOKEN` in your shell), and `reset --repo` always requires `GITHUB_ACTIONS=true` (it has no `--dry-run` flag):

```bash
secondchair status --repo owner/repo
secondchair dispatch --repo owner/repo --pr 42 --dry-run
secondchair reconcile --repo owner/repo --all-pending --dry-run
```

Inside GitHub Actions (`GITHUB_ACTIONS=true`), the composite action automatically passes `--step-summary` for `dispatch`, `reconcile`, `reset`, and `status` when `GITHUB_STEP_SUMMARY` is a safe absolute non-symlink non-directory path. The summary appends a sanitized four-section Markdown report (state budget, providers, active pending receipts, and execution/cascade trace) without raw PR author logins, secrets, or extra GitHub API calls, and fails open with sanitized warnings on write errors without altering CLI exit codes or `--json` output.

## Unified Config Sync

Compile `[review]`, `[[review.rules]]`, `[triggers.vendor_native]`, `[sync]`, and `[overrides.<vendor>]` from `.secondchair.toml` into deterministic native files (sorted keys, preserved array order, 2-space indent, LF, no timestamps):

```bash
secondchair sync --dry-run          # unified diffs; no writes or mkdir
secondchair sync                    # write vendor configs + .secondchair/sync.lock
secondchair sync --check                     # CI drift check (exit 4 on drift, 3 on hand-edit/symlink)
secondchair sync --check --fail-on-obsolete  # also exit 4 if obsolete managed entries remain
```

| Target (Enabled Source) | Generated Path | Notes |
| :--- | :--- | :--- |
| CodeRabbit (`coderabbit`, `coderabbit-cli`) | `.coderabbit.yaml` (+ `.coderabbit/instructions/*.md` in v3) | `sync.coderabbit_schema_version = 2` (default) or `3` (emits `_global.md` and `<rule-id>.md` wired via `reviews.behavior.code_guidelines.filePatterns`); post-merge `tone_instructions <= 250` Unicode scalar values. |
| Greptile (`greptile`, `greptile-cli`) | `.greptile/config.json` | Inverted `strictness`: `1` = verbose, `2` = default, `3` = critical-only. Warns on `rebase = true` without `incremental = true`. |
| cubic (`cubic`, `cubic-cli`) | `cubic.yaml` | Rules under `reviews.custom_rules`; `reviews.enabled: false` preserves `@cubic-dev-ai review this PR` (verified live on PR #67/#68). |
| Sourcery (`sourcery`) | `.sourcery.yaml` | Double-quotes `*`-prefixed globs and numeric strings (`"1"`). |
| Claude (local `command` profile) | `REVIEW.md` | ID `claude`/`claude-*`/`claude_*` or `argv[0]` basename `claude`/`claude-code` (optional `.exe`); gated by `sync.claude_review_md` (`auto`/`always`/`never`). Never touches `CLAUDE.md`. |

YAML output uses `serde-saphyr` `3.1.0` in `serialize`-only mode ([ADR-002](docs/design/05-adrs-and-open-questions.md#adr-002--rust-edition-2024-msrv-189--toml-only-input)), verified via string assertions in `tests/compiler_emitters.rs` (and recorded as parsed back with Ruby `Psych` / `YAML.safe_load` in `docs/design/05-adrs-and-open-questions.md` §3). `.secondchair/sync.lock` (schema v1, `1 MiB` manifest / `10 MiB` per target) records SHA-256 digests and is written last after pre-flight checks, staged `0644` temp files, `sync_all()`, and atomic rename. Symlinks are always refused (exit `3`); unmanaged or hand-edited regular files are refused (exit `3`) unless `--force` is passed (with `--backup` saving `<path>.bak.<unix>` via `create_new(true)`). Use `--prune` to delete obsolete managed files whose digests still match `sync.lock`.

## Trust Boundaries, Known Gaps & Non-Goals

- **No SaaS, daemon, database, telemetry, or non-GitHub forges.** Runs strictly locally or in your own GitHub Actions workflow.
- **No account pooling or auto-paid overage.** Never rotates accounts or enables over-limit credits (`agy-cli` hardcodes `useG1Credits: false`; `coderabbit-cli` treats credit prompts as `RateLimited`).
- **Two-file config split ([ADR-006](docs/design/05-adrs-and-open-questions.md#adr-006--user-scoped-executable-trust-boundary-for-local-run)) and exclusive CI writer ([ADR-005](docs/design/05-adrs-and-open-questions.md#adr-005--exclusive-ci-writer-for-remote-state)).** `.secondchair.toml` may never define `argv`, `env_passthrough`, local `api_key_env`, or `state_file`; non-default API origins require allowlisting in `UserConfig`. CI sparse-checkouts only `.secondchair.toml` from the default branch and never executes PR-head code.
- **Plaintext `SECONDCHAIR_STATE` bounds.** Persisted `reason` and `remote_review_id` are capped at `160` bytes (`128` bytes for author login); no tokens, diffs, or comment bodies are stored.
- **Pure-`std` pathname-race caveat.** `lockfile.rs` and `init.rs` check `symlink_metadata`, `canonicalize`, and Unix `(dev, ino)` without `rustix/fs` dirfd primitives, which narrows but cannot eliminate a concurrent kernel pathname race between the final check and `rename`.
- **Not a merge-blocking check.** Even with `dispatch --fail-on-exhausted` (exit `6`), an accepted dispatch can still fail asynchronously later. Also out of scope: cross-vendor comment deduplication, SARIF aggregation, YAML config input, prebuilt Windows binaries, automatic watchdog retries of exhausted PRs, and a stable public `src/lib.rs` API before `1.0`.
- **Live canary gaps.** In the `eshaffer321/itemize` canary (PRs #357–#375, 2026-12-22 to 2026-12-26, `v0.1.0-alpha.5`, 36 ledger entries, revision 142, ~10 KB), force-push supersede (#362, #365, #372), mid-flight close (#366), and cascades (#365, #367, #375) all completed, but GitHub skipped three `*/15` ticks on PR #365 (`21:15`/`21:30`/`21:45Z`), so the silent-ignore timeout cascade ran at `21:51Z` (~42 min). Not observed live: fork-PR events, `pull_request_target` (blocked by default on public repos as of Dec 2, 2026 per [`docs/design/05-adrs-and-open-questions.md` §3](docs/design/05-adrs-and-open-questions.md#3-live-verification-ledger), verified 2026-12-17), GitHub App token triggers, author-vs-commenter billing, passing `"Review rate limited"` check runs, Greptile `SKIPPED`/`403`/list-by-PR recovery, and `cubic`/non-skip Sourcery payloads.

<details>
<summary><strong>CLI Reference, Exit Codes &amp; Hardening</strong></summary>

### Subcommands & Global Flags

Global: `--config <PATH>` · `--user-config <PATH>` · `--state-file <PATH>` · `--state-backend <auto|file|github_actions_var>` · `--json` · `-v`/`--verbose` · `-q`/`--quiet` · `-h`/`--help` · `-V`/`--version`

| Command | Flags |
| :--- | :--- |
| `run` | `[--base <BRANCH>] [--dry-run] [--fresh] [--instructions <PATH>...] [--profile <ID>...] [--exclude <ID>...] [--include-stderr] [--raw-stdout]` |
| `status` | `[--repo <OWNER/REPO> [--step-summary]]` |
| `reset` | `[--bucket <ID>] [--clear-reservations] [--repo <OWNER/REPO>] [--provider <NAME>] [--clear-pending] [--step-summary]` |
| `dispatch` | `--repo <OWNER/REPO> --pr <NUMBER> [--event-action <ACTION>] [--dry-run] [--fail-on-exhausted] [--step-summary]` |
| `reconcile` | `--repo <OWNER/REPO> (--pr <NUMBER> \| --sha <SHA> \| --all-pending) [--dry-run] [--step-summary]` |
| `init` | `[--force] [--no-workflow] [--upgrade-workflow [--dry-run]] [--check-workflow] [--action-repo <OWNER/REPO>] [--action-ref <REF>]` |
| `sync` | `[--check [--fail-on-obsolete]] [--dry-run] [--force [--backup]] [--prune]` |
| `doctor` | `[--repo <OWNER/REPO> [--pr <NUMBER>]] [--skip-versions]` |

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success (incl. `review_skipped`, `AlreadyCompleted`, `Unconfirmed`, `Waiting`, clean `sync --check` / `init --check-workflow`, clean/warning-only `doctor`, default CI `dispatch` exhaustion) |
| `1` | Runtime, I/O, state conflict, `BudgetExceeded`, symlinked `local-state.json`/`.lock`, or failing `doctor` checks |
| `2` | Usage/config error (incl. symlinked `.secondchair.toml`), remote write outside `GITHUB_ACTIONS=true`, or local `GateFailed` |
| `3` | Overwrite, symlink, unmanaged workflow, or unsafe fork-checkout refusal in `init`, `sync`, or `run --instructions`/`.coderabbit.yaml` |
| `4` | Drift detected (`sync --check`, incl. `--fail-on-obsolete`, or `init --check-workflow`) |
| `5` | Authentication error or missing token |
| `6` | All profiles/providers exhausted (`run`, or `dispatch --fail-on-exhausted`) |
| `7` | All attempted providers failed (transient or config failure) |
| `130` / `143` | Interrupted (`SIGINT` / `SIGTERM`); Unix process group killed before exit |

### Hardening Details

- **`--instructions` contract:** `coderabbit-cli` passes `-c` (prepending regular `.coderabbit.yaml`, refusing symlinks); `greptile-cli` excludes `.coderabbit.yaml`, caps reads at `128 KiB` and `<= 2,000` UTF-16 code units, and passes inline `--instructions=<TEXT>` (visible to local process inspection; warns and omits on content/size/read errors, exits `3` on symlink races); `cubic-cli` excludes `.coderabbit.yaml`, caps reads at `128 KiB` and `<= 24 KiB` UTF-8, and passes inline `--prompt=<TEXT>` (same process-inspection caveat and warn-and-omit/symlink-refusal rules); `agy-cli` excludes `.coderabbit.yaml` and validates UTF-8 up to `256 KiB`; `command` warns and ignores `--fresh`/`--instructions`.
- **Subprocess & secret hygiene ([ADR-011](docs/design/05-adrs-and-open-questions.md#adr-011--structured-coderabbit-cli---agent-env_clear--process-group-kill), [ADR-014](docs/design/05-adrs-and-open-questions.md#adr-014--redact-before-truncate-using-profile-allowlisted-env-values)):** `env_clear()` plus `PATH`, `HOME`, `USER`, `LANG`, `TERM`, `TMPDIR`, `LC_*`, `XDG_*`, `env_passthrough`, and `api_key_env`; `10 MiB` per-stream output cap; `2 MiB` default `git_diff` stdin cap (up to `64 MiB`) with `[review].ignore` exclusions and automatic whole-file omission when a per-file diff exceeds `256 KiB` or a hunk line exceeds `16 KiB` (`64 MiB` raw drain cap, sanitized warnings on `stderr`/`--json` on successful collection); Unix `kill_process_group` on timeout/cancel. Successful `run --json` clears `data.stderr` when `stdout` has non-whitespace content (override with `--include-stderr`) and strips `coderabbit-cli` NDJSON `heartbeat` frames and `cubic-cli` `stream-json` progress (`item.started`, `item.completed`, `review.heartbeat`, `heartbeat`) frames (override with `--raw-stdout`). On `FailedTransient`, strips ANSI/control/bidi chars and redacts `api_key_env` (always) and `env_passthrough` (excluding ASCII case-insensitive `"0"`, `"1"`, `"true"`, `"false"`) before truncating to a `4,096`-byte UTF-8-safe tail. `FORBIDDEN_SHELLS` is a guardrail, not a sandbox.
- **`action.yml` supply chain:** `shell: bash` with zero `${{` in `run:`. Verifies `gh attestation verify` against `--repo`, `--signer-workflow`, and `--source-digest` (plus `--source-ref` on tags); fails closed when `gh` is absent unless `allow-unattested-checksum: "true"` is paired with a pinned non-symlink `SHA256SUMS` inside `github.action_path`. Never falls back to checksums after a failed attestation. Probes use `filter=all` and `since - 1s` ([ADR-010](docs/design/05-adrs-and-open-questions.md#adr-010--anchored-templates-same-endpoint-ties--since---1s)).

</details>

## Development, Skills & Docs

Mirrors `.github/workflows/ci.yml` (`Edition 2024`, `rust-version = "1.89"`, `#![forbid(unsafe_code)]`, `BTreeMap`/`BTreeSet` only via `clippy::disallowed_types = "deny"`, dev-only `test-support` feature, internal `src/lib.rs` until `1.0`):

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo +1.89 check --locked
cargo deny --locked check
```

Agent skills: [`skills/secondchair/SKILL.md`](skills/secondchair/SKILL.md) (daily `run`, `status`, `sync --check`) · [`skills/secondchair-setup/SKILL.md`](skills/secondchair-setup/SKILL.md) (one-time setup).

Deep dive: [48 KB Actions-Variable State](docs/48kb-actions-queue.md) · Design specs: [00 Overview](docs/design/00-overview.md) · [01 Contracts](docs/design/01-architecture-and-contracts.md) · [02 Config & Compiler](docs/design/02-config-and-compiler.md) · [03 State & Security](docs/design/03-state-concurrency-and-security.md) · [04 Adapters & CLI](docs/design/04-adapters-cli-and-actions.md) · [05 ADRs & Live Ledger](docs/design/05-adrs-and-open-questions.md) · [06 Roadmap](docs/design/06-roadmap-and-verification.md) · [CHANGELOG](CHANGELOG.md) · [MIT](LICENSE)
