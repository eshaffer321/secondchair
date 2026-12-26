---
name: secondchair
description: Run local AI code reviews with quota-aware failover, check review quota/status, or verify/sync vendor review configs using the `secondchair` CLI. Use after finishing edits (before a PR), when checking why a review skipped or failed, or when `.secondchair.toml` changes.
---

# secondchair

Use `secondchair` with `--json` for structured output (logs stay on `stderr`; stdout is always a single JSON envelope with `schema_version = 1`). Run `secondchair <cmd> --help` for full flag details.

## Core Commands

- **Local review (Pass 1 before a PR):**
  ```bash
  secondchair run --base <base> --json
  ```
  Omit `--base` to default to `origin/HEAD` → `main` → `master`. Add `--dry-run` to preview without running a subprocess or writing state. On successful `--json` runs with non-empty `stdout`, `data.stderr` is cleared by default (keeping noisy CLI traces such as Codex tool logs out of context; failures and stderr-only successes keep `stderr`, and `--include-stderr` opts back in). Pass `--fresh` to request an uncached review (`coderabbit-cli` only) or repeatable repo-relative `--instructions <path>` (e.g., V3 `.coderabbit/instructions/*.md`) for `coderabbit-cli` and `greptile-cli` profiles — for `coderabbit-cli`, `.coderabbit.yaml` is prepended automatically when present as a regular file; for `greptile-cli`, `.coderabbit.yaml` is excluded and validated contents (`<= 2,000` UTF-16 code units) are passed inline as `--instructions=<TEXT>` (visible to local process inspection — do not pass secret-bearing files), or omitted with a warning when oversized or invalid. No `-c`/`--config` alias exists, symlinks/traversal are refused, and fallback `command`/`agy-cli` profiles ignore these flags with a warning.
- **Check local quota buckets & cooldowns:**
  ```bash
  secondchair status --json
  ```
- **Check remote PR routing state (read-only):**
  ```bash
  secondchair status --repo <owner/repo> --json
  ```
- **Check vendor config drift (no writes):**
  ```bash
  secondchair sync --check --json
  ```
  Preview changes with `secondchair sync --dry-run --json`. Apply with `secondchair sync --json` only when requested or when `.secondchair.toml` was updated in-task.

## Exit Codes

| Code | Meaning | Action |
| :---: | :--- | :--- |
| `0` | Success | Read `data` and address any review findings. |
| `1` | Runtime / I/O / state conflict | Report `error.message` and stop. |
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
