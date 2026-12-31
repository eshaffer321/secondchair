---
name: secondchair
description: Run local AI code reviews with quota-aware failover, check review quota/status, or verify/sync vendor review configs using the `secondchair` CLI. Use after finishing edits (before a PR), when checking why a review skipped or failed, or when `.secondchair.toml` changes.
---

# secondchair

Use `secondchair` with `--json` for structured output (logs stay on `stderr`; stdout is always a single JSON envelope with `schema_version = 1`). Run `secondchair <cmd> --help` for full flag details.

## Core Commands

- **Local review (Pass 1 before a PR):**
  ```bash
  git fetch origin <default-branch>
  secondchair run --base origin/<default-branch> --json
  ```
  Run `git fetch origin <default-branch>` first so `--base` diffs against the live remote default branch rather than a stale local tracking ref (in single-branch clones, fetch with `+refs/heads/<default-branch>:refs/remotes/origin/<default-branch>` to update `origin/<default-branch>`). Omit `--base` to default to `origin/HEAD` → `main` → `master`. Add `--dry-run` to preview without running a subprocess or writing state, or `--explain` (implies `--dry-run`) to simulate the entire effective failover chain read-only with per-profile counters, caps, `next_slot_*`, `agy-cli` `usage_check` mode (without calling `agy usage --json`), and per-adapter `--fresh`/`--instructions` effects (exits `0` if a profile is ready, `6` if all exhausted). Narrow a single run without editing config via repeatable `--profile <id>` and `--exclude <id>` (strict subset of the resolved chain, preserving priority order; exits `2` on unknown, overlapping, or empty results). On successful `--json` runs, `coderabbit-cli` `"type": "heartbeat"` NDJSON frames and `cubic-cli` `stream-json` progress (`item.started`, `item.completed`, `review.heartbeat`, `heartbeat`) frames are stripped from `data.stdout` by default (pass `--raw-stdout` to preserve them), and when `data.stdout` is still non-empty after stripping, `data.stderr` is cleared by default (keeping noisy CLI traces such as Codex tool logs out of context; failures and stderr-only successes keep `stderr`, and `--include-stderr` opts back in). Pass `--fresh` to request an uncached review (`coderabbit-cli` deduplicates `--fresh`; `agy-cli` and `cubic-cli` are natively fresh with no warning; `greptile-cli` ignores `--fresh` with a warning) or repeatable repo-relative `--instructions <path>` (e.g., V3 `.coderabbit/instructions/*.md`) for `coderabbit-cli`, `greptile-cli`, `cubic-cli`, and `agy-cli` profiles — for `coderabbit-cli`, `.coderabbit.yaml` is prepended automatically when present as a regular file; for `greptile-cli`, `.coderabbit.yaml` is excluded and validated contents (`<= 2,000` UTF-16 code units) are passed inline as `--instructions=<TEXT>` (visible to local process inspection — do not pass secret-bearing files), or omitted with a warning when oversized or invalid; for `cubic-cli`, `.coderabbit.yaml` is excluded and validated UTF-8 contents (`<= 24 KiB`) are passed inline as `--prompt=<TEXT>` (same process-inspection caveat and warn-and-omit behavior); for `agy-cli`, `.coderabbit.yaml` is excluded and validated UTF-8 contents (up to a `256 KiB` cumulative budget) are injected into the review prompt with no warning. No `-c`/`--config` alias exists, symlinks/traversal are refused, and fallback `command` profiles ignore both flags with a warning.
- **Check local quota buckets & cooldowns:**
  ```bash
  secondchair status --json
  ```
  JSON output reports per-bucket caps, `retained_runs_{1h,24h,7d}` (`>= now - window`), `next_slot_at` / `next_slot_in_seconds` (plus `next_slot_blocked_indefinitely` when permanently blocked) across cooldown + rolling + monthly caps, `last_dispatched_at` / `last_succeeded_at` timestamps, and `last_dispatched_age_seconds` / `last_succeeded_age_seconds`.
- **Check remote PR routing state (read-only):**
  ```bash
  secondchair status --repo <owner/repo> --json
  ```
  JSON output reports `reserve_headroom_bytes`, `submitting_limit_bytes`, integer basis-point usage (`submitting_usage_bps`, `max_usage_bps`), `budget_warning_level`, read-only dry-run `compaction_tier` + `projected_compacted_bytes`, `consecutive_timeouts` / `timeout_breaker_threshold`, provider-wide `next_slot_at` / `next_slot_in_seconds` (excluding per-author `author_cooldown_expires_in_seconds`), pending receipt `age_seconds` + `overdue` flag, `last_dispatched_at` / `last_succeeded_at` timestamps, and `last_dispatched_age_seconds` / `last_succeeded_age_seconds`. Omit `--json` for the human-readable table and ASCII byte-budget gauge. Early budget warnings fire at `>= 80%` and `>= 95%` of `submitting_limit_bytes` (also surfaced in `dispatch` and `reconcile`).
- **Run read-only health check (local, repo, and optional remote GitHub):**
  ```bash
  secondchair doctor --json
  secondchair doctor --skip-versions --json
  secondchair doctor --repo <owner/repo> --pr <N> --json
  ```
  Read-only (`secondchair doctor` itself performs zero writes; default `--version` probes invoke trusted configured executables, so pass `--skip-versions` to spawn zero subprocesses). Verifies user config permissions (`0600` recommended; symlinked dotfiles allowed), profile executables on `PATH`, `api_key_env_set` (`true`/`false` when `api_key_env` is configured, omitted otherwise), local state & non-blocking `try_lock` health, `.secondchair.toml`, `sync --check` (incl. obsolete entries), native auto-review findings, workflow pins/template/fork-safety lint, and optional `GET`-only GitHub endpoint/scope hints + `SECONDCHAIR_STATE` budget-tier checks. Exits `0` when clean or warnings-only, `1` if any check fails.
- **Check vendor config drift (no writes):**
  ```bash
  secondchair sync --check --json
  ```
  Reports clean or already-absent obsolete `.secondchair/sync.lock` entries in `data.obsolete_kept` (with warnings); add `--fail-on-obsolete` to exit `4` when obsolete entries remain. Preview changes with `secondchair sync --dry-run --json`. Apply with `secondchair sync --json` only when requested or when `.secondchair.toml` was updated in-task.

## Exit Codes

| Code | Meaning | Action |
| :---: | :--- | :--- |
| `0` | Success (incl. clean or warning-only `doctor`) | Read `data` and address any review findings or warnings. |
| `1` | Runtime / I/O / state conflict / `doctor` failure | Report `error.message` (or failed `doctor` checks in `data.checks`) and stop. |
| `2` | Usage/config error or `--gate` failure | Fix the code (if gate failure) or report config error. |
| `3` | Overwrite or symlink refusal (`run`/`init`/`sync`) | Do **not** retry with `--force` without asking the user. |
| `4` | Sync drift (`sync --check`) | Report drifted files; run `sync --dry-run` or ask before applying. |
| `5` | Auth / missing token error | Ask the user to fix credentials or env var. |
| `6` | All profiles/providers exhausted | Stop and report cooldowns — do **not** run `reset`. |
| `7` | All attempted providers failed | Report failures from `data`/`error` (bounded redacted `stderr`/`partial_stdout` on `data.attempts`) and stop. |
| `130`/`143` | Interrupted (`SIGINT`/`SIGTERM`) | Stop cleanly. |

## Guardrails

- Never edit `~/.config/secondchair/config.toml` (trusted executable profiles belong to the user).
- Never run `secondchair reset` or pass `sync --force` / `--prune` / `--backup` without explicit user approval.
- Never attempt remote writes (`dispatch`, `reconcile`, `reset --repo`) outside GitHub Actions — use `--dry-run` locally.
