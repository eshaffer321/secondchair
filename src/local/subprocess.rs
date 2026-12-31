//! Shared async subprocess runner for local CLI review adapters.
//!
//! Enforces `env_clear()` with an explicit allowlist via injected
//! [`EnvLookup`], single-pass discrete placeholder substitution, optional
//! bounded `git diff` streaming onto `stdin`, per-stream `10 MiB` output caps
//! drained concurrently without deadlocking, and Unix process-group `SIGKILL`
//! teardown via `rustix::process::kill_process_group` on timeout or future
//! cancellation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::process::{ExitStatus, Stdio};
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};

use crate::config::StdinMode;
use crate::config::validate::{is_forbidden_shell, is_valid_env_var_name};
use crate::env::EnvLookup;
use crate::local::LocalRuntime;
use crate::local::diff_filter::{
    DiffFilterSummary, DiffSectionFilter, DiffStreamError, MAX_NAME_ONLY_OUTPUT_BYTES,
    MAX_RAW_GIT_DIFF_BYTES, build_diff_filter_summary, format_diff_filter_warnings,
    normalize_ignore_patterns, parse_nul_path_list,
};
use crate::types::{CommitSha, PrNumber, RepoSlug};

/// Maximum number of bytes retained per output stream (`stdout` and `stderr`).
///
/// Output beyond this cap is drained and discarded until EOF so a verbose child
/// process cannot deadlock on a full pipe or cause unbounded memory growth.
pub const MAX_OUTPUT_BYTES: usize = 10 * 1024 * 1024;

const READ_CHUNK_BYTES: usize = 8 * 1024;
pub(crate) const MAX_OBSERVED_LINE_BYTES: usize = 2 * 1024 * 1024;
const GIT_STDERR_CAP_BYTES: usize = 64 * 1024;
const POST_EXIT_DRAIN_GRACE: Duration = Duration::from_millis(200);

/// Default timeout for short read-only `git` metadata queries (`rev-parse`,
/// `symbolic-ref`).
pub(crate) const GIT_QUERY_TIMEOUT: Duration = Duration::from_secs(10);

const BASE_ENV_ALLOWLIST: &[&str] = &["PATH", "HOME", "USER", "LANG", "TERM", "TMPDIR"];
const BASE_ENV_PREFIX_ALLOWLIST: &[&str] = &["LC_", "XDG_"];
const KNOWN_PLACEHOLDERS: &[&str] = &["{pr}", "{repo}", "{head_sha}", "{base}"];

/// Execution specification passed to [`run_subprocess`].
///
/// [`fmt::Debug`] redacts `argv`, `api_key_env`, and `env_passthrough` so
/// credentials or accidentally pasted values are never formatted.
pub struct SubprocessSpec<'a> {
    pub argv: &'a [String],
    /// Runtime arguments spliced before the first `--` in `argv[1..]` (or
    /// appended if absent) verbatim after placeholder substitution on `argv`.
    /// Never passed through [`substitute_arg`]; still checked for NUL bytes.
    pub extra_args: &'a [String],
    pub stdin_mode: StdinMode,
    pub max_stdin_bytes: usize,
    pub env_passthrough: &'a [String],
    pub api_key_env: Option<&'a str>,
}

impl fmt::Debug for SubprocessSpec<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubprocessSpec")
            .field("argv", &RedactedCount(self.argv.len()))
            .field("extra_args", &RedactedCount(self.extra_args.len()))
            .field("stdin_mode", &self.stdin_mode)
            .field("max_stdin_bytes", &self.max_stdin_bytes)
            .field(
                "env_passthrough",
                &RedactedCount(self.env_passthrough.len()),
            )
            .field("api_key_env", &self.api_key_env.map(|_| "[REDACTED]"))
            .finish()
    }
}

struct RedactedCount(usize);

impl fmt::Debug for RedactedCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED; {} items]", self.0)
    }
}

/// Values available for single-pass literal substitution in discrete `argv`
/// elements (`argv[1..]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placeholders<'a> {
    pub pr: Option<PrNumber>,
    pub repo: Option<&'a RepoSlug>,
    pub head_sha: Option<&'a CommitSha>,
    pub base: &'a str,
}

impl<'a> Placeholders<'a> {
    /// Builds placeholders from a [`LocalRuntime`] (`pr` is always `None` for
    /// purely local runs).
    #[must_use]
    pub fn from_runtime(rt: &'a LocalRuntime) -> Self {
        Self {
            pr: None,
            repo: rt.repo.as_ref(),
            head_sha: rt.head_sha.as_ref(),
            base: &rt.base_ref,
        }
    }
}

/// Redacted environment map passed to a spawned child process.
#[derive(Default, Clone, PartialEq, Eq)]
pub(crate) struct ChildEnv(BTreeMap<String, String>);

impl ChildEnv {
    #[cfg(test)]
    pub(crate) fn as_map(&self) -> &BTreeMap<String, String> {
        &self.0
    }

    fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.0.iter()
    }
}

impl fmt::Debug for ChildEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildEnv")
            .field("entries", &RedactedCount(self.0.len()))
            .finish()
    }
}

/// Result of running a subprocess via [`run_subprocess`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubprocessOutcome {
    Exited {
        exit_code: Option<i32>,
        signal: Option<i32>,
        stdout: String,
        stderr: String,
        stdout_truncated: bool,
        stderr_truncated: bool,
        duration_ms: u64,
    },
    TimedOut {
        stdout: String,
        stderr: String,
        stdout_truncated: bool,
        stderr_truncated: bool,
        duration_ms: u64,
    },
    /// Configuration or precondition error (missing `api_key_env`, forbidden
    /// shell, missing executable, unavailable placeholder, `git diff` failure
    /// or size overflow). Never contains raw secret values or raw `argv`.
    ConfigError { reason: String },
    /// Runtime I/O failure while spawning or communicating with the child.
    IoError { reason: String },
}

/// Expands `{pr}`, `{repo}`, `{head_sha}`, and `{base}` in a single element of
/// `argv` using a single-pass scanner (no word splitting, no recursive
/// expansion of substituted values, and non-placeholder braces such as
/// `{"disableAllHooks": true}` are preserved verbatim).
pub fn substitute_arg(template: &str, placeholders: &Placeholders<'_>) -> Result<String, String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(brace_idx) = rest.find('{') {
        out.push_str(&rest[..brace_idx]);
        let tail = &rest[brace_idx..];
        if let Some(after) = tail.strip_prefix("{pr}") {
            let Some(pr) = placeholders.pr else {
                return Err(
                    "argv references `{pr}` placeholder, which is unavailable in this run"
                        .to_owned(),
                );
            };
            out.push_str(&pr.get().to_string());
            rest = after;
        } else if let Some(after) = tail.strip_prefix("{repo}") {
            let Some(repo) = placeholders.repo else {
                return Err(
                    "argv references `{repo}` placeholder, which is unavailable in this run"
                        .to_owned(),
                );
            };
            out.push_str(repo.as_str());
            rest = after;
        } else if let Some(after) = tail.strip_prefix("{head_sha}") {
            let Some(sha) = placeholders.head_sha else {
                return Err(
                    "argv references `{head_sha}` placeholder, which is unavailable in this run"
                        .to_owned(),
                );
            };
            out.push_str(sha.as_str());
            rest = after;
        } else if let Some(after) = tail.strip_prefix("{base}") {
            out.push_str(placeholders.base);
            rest = after;
        } else {
            out.push('{');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    if out.contains('\0') {
        return Err("resolved argument contains a NUL byte".to_owned());
    }
    Ok(out)
}

/// Validates `argv[0]` and expands placeholders across discrete `argv[1..]`
/// elements.
///
/// `argv[0]` is never substituted so a runtime ref (such as `base_ref`) cannot
/// redirect the executed binary or bypass the shell denylist.
pub fn resolve_argv(
    argv: &[String],
    placeholders: &Placeholders<'_>,
) -> Result<(String, Vec<String>), String> {
    let Some((program, raw_args)) = argv.split_first() else {
        return Err("configured `argv` is empty".to_owned());
    };
    if program.trim().is_empty() || program.contains('\0') {
        return Err("configured executable path is empty or contains a NUL byte".to_owned());
    }
    if KNOWN_PLACEHOLDERS.iter().any(|p| program.contains(p)) {
        return Err("configured executable path must not contain placeholders".to_owned());
    }
    if is_forbidden_shell(program) {
        return Err("configured executable is a forbidden shell".to_owned());
    }

    let mut args = Vec::with_capacity(raw_args.len());
    for raw in raw_args {
        if raw.contains('\0') {
            return Err("configured argument contains a NUL byte".to_owned());
        }
        args.push(substitute_arg(raw, placeholders)?);
    }
    Ok((program.clone(), args))
}

/// Returns the exclusive index ending the option region of `argv` (the index of
/// the first `"--"` in `argv[1..]`, or `argv.len()` if absent).
pub(crate) fn argv_option_end(argv: &[String]) -> usize {
    argv.iter()
        .enumerate()
        .skip(1)
        .find_map(|(idx, arg)| (arg == "--").then_some(idx))
        .unwrap_or(argv.len())
}

/// Splices `extra_args` verbatim into resolved `args` right before the first
/// `"--"` present in `raw_argv[1..]` (or appends if absent), rejecting NUL
/// bytes without echoing rejected values.
pub(crate) fn splice_extra_args(
    raw_argv: &[String],
    args: &mut Vec<String>,
    extra_args: &[String],
) -> Result<(), String> {
    if extra_args.is_empty() {
        return Ok(());
    }
    for extra in extra_args {
        if extra.contains('\0') {
            return Err("runtime extra argument contains a NUL byte".to_owned());
        }
    }
    let insert_at = argv_option_end(raw_argv).saturating_sub(1).min(args.len());
    args.splice(insert_at..insert_at, extra_args.iter().cloned());
    Ok(())
}

fn build_base_env(env: &dyn EnvLookup) -> ChildEnv {
    let mut allowed = BTreeMap::new();
    for &key in BASE_ENV_ALLOWLIST {
        if let Some(value) = env.get(key)
            && !value.contains('\0')
        {
            allowed.insert(key.to_owned(), value);
        }
    }
    for &prefix in BASE_ENV_PREFIX_ALLOWLIST {
        for (key, value) in env.vars_with_prefix(prefix) {
            if key.len() > prefix.len()
                && !key.contains('=')
                && !key.contains('\0')
                && !value.contains('\0')
            {
                allowed.insert(key, value);
            }
        }
    }
    ChildEnv(allowed)
}

pub(crate) fn build_child_env(
    env: &dyn EnvLookup,
    env_passthrough: &[String],
    api_key_env: Option<&str>,
) -> Result<ChildEnv, String> {
    let mut child_env = build_base_env(env);
    for key in env_passthrough {
        if !is_valid_env_var_name(key) {
            return Err("invalid environment variable name in `env_passthrough`".to_owned());
        }
        if let Some(value) = env.get(key) {
            if value.contains('\0') {
                return Err(
                    "an `env_passthrough` environment variable contains a NUL byte".to_owned(),
                );
            }
            child_env.0.insert(key.clone(), value);
        }
    }
    if let Some(api_key_var) = api_key_env {
        if !is_valid_env_var_name(api_key_var) {
            return Err("invalid environment variable name in `api_key_env`".to_owned());
        }
        let Some(value) = env.get(api_key_var) else {
            return Err("required `api_key_env` environment variable is not set".to_owned());
        };
        if value.trim().is_empty() {
            return Err("required `api_key_env` environment variable is empty".to_owned());
        }
        if value.contains('\0') {
            return Err(
                "required `api_key_env` environment variable contains a NUL byte".to_owned(),
            );
        }
        child_env.0.insert(api_key_var.to_owned(), value);
    }
    Ok(child_env)
}

/// Filtered unified `git diff` bytes plus any exclusion/omission summary and
/// non-fatal warnings collected during [`collect_git_diff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CollectedGitDiff {
    pub bytes: Vec<u8>,
    pub summary: Option<DiffFilterSummary>,
    pub warnings: Vec<String>,
}

/// Runs a single subprocess according to `spec` and `rt`, bounded by `timeout`.
///
/// On Unix, the child is spawned in its own process group (`process_group(0)`),
/// so terminal `SIGINT`/`SIGTERM` signals are delivered only to the parent.
/// CLI entrypoints (Slice 1A.4+) should catch termination signals (via
/// `tokio::signal`) and drop the returned future so the process-group guard
/// kills the active child group on shutdown.
pub async fn run_subprocess(
    spec: &SubprocessSpec<'_>,
    rt: &LocalRuntime,
    timeout: Duration,
) -> SubprocessOutcome {
    run_subprocess_with_cap_and_stdin(spec, rt, timeout, MAX_OUTPUT_BYTES, None, None, None)
        .await
        .0
}

pub(crate) async fn run_subprocess_with_diff_context(
    spec: &SubprocessSpec<'_>,
    rt: &LocalRuntime,
    timeout: Duration,
) -> (SubprocessOutcome, Option<DiffFilterSummary>, Vec<String>) {
    run_subprocess_with_cap_and_stdin(spec, rt, timeout, MAX_OUTPUT_BYTES, None, None, None).await
}

pub(crate) async fn run_subprocess_with_stdin(
    spec: &SubprocessSpec<'_>,
    rt: &LocalRuntime,
    timeout: Duration,
    stdin_bytes: Option<&[u8]>,
) -> SubprocessOutcome {
    run_subprocess_with_cap_and_stdin(spec, rt, timeout, MAX_OUTPUT_BYTES, stdin_bytes, None, None)
        .await
        .0
}

/// Callback invoked for each bounded line observed on subprocess stdout.
pub(crate) type LineObserver<'a> = &'a mut (dyn FnMut(&[u8]) + Send);

/// Callback invoked once with a bounded leading prefix whenever a single stdout
/// line exceeds [`MAX_OBSERVED_LINE_BYTES`] and is skipped by the observer.
pub(crate) type OversizedLineObserver<'a> = &'a mut (dyn FnMut(&[u8]) + Send);

const OVERSIZED_PREFIX_BYTES: usize = 4_096;

/// Runs a subprocess with optional pre-built `stdin` bytes while streaming
/// every bounded stdout line (up to `2 MiB` per line) to `on_stdout_line`,
/// even after the retained `10 MiB` `stdout` diagnostic buffer fills.
pub(crate) async fn run_subprocess_with_stdin_and_line_observer(
    spec: &SubprocessSpec<'_>,
    rt: &LocalRuntime,
    timeout: Duration,
    stdin_bytes: Option<&[u8]>,
    on_stdout_line: LineObserver<'_>,
) -> SubprocessOutcome {
    run_subprocess_with_cap_and_stdin(
        spec,
        rt,
        timeout,
        MAX_OUTPUT_BYTES,
        stdin_bytes,
        Some(on_stdout_line),
        None,
    )
    .await
    .0
}

/// Same as [`run_subprocess_with_stdin_and_line_observer`], additionally
/// notifying `on_oversized_line` once per skipped line exceeding
/// [`MAX_OBSERVED_LINE_BYTES`] with its bounded leading prefix.
pub(crate) async fn run_subprocess_with_stdin_and_line_observer_with_drops(
    spec: &SubprocessSpec<'_>,
    rt: &LocalRuntime,
    timeout: Duration,
    stdin_bytes: Option<&[u8]>,
    on_stdout_line: LineObserver<'_>,
    on_oversized_line: OversizedLineObserver<'_>,
) -> SubprocessOutcome {
    run_subprocess_with_cap_and_stdin(
        spec,
        rt,
        timeout,
        MAX_OUTPUT_BYTES,
        stdin_bytes,
        Some(on_stdout_line),
        Some(on_oversized_line),
    )
    .await
    .0
}

async fn run_subprocess_with_cap_and_stdin(
    spec: &SubprocessSpec<'_>,
    rt: &LocalRuntime,
    timeout: Duration,
    output_cap: usize,
    stdin_override: Option<&[u8]>,
    on_stdout_line: Option<LineObserver<'_>>,
    on_oversized_line: Option<OversizedLineObserver<'_>>,
) -> (SubprocessOutcome, Option<DiffFilterSummary>, Vec<String>) {
    let started = Instant::now();

    if !rt.worktree_root.is_dir() {
        return (
            SubprocessOutcome::ConfigError {
                reason: "worktree_root does not exist or is not a directory".to_owned(),
            },
            None,
            Vec::new(),
        );
    }

    let placeholders = Placeholders::from_runtime(rt);
    let (program, mut args) = match resolve_argv(spec.argv, &placeholders) {
        Ok(resolved) => resolved,
        Err(reason) => return (SubprocessOutcome::ConfigError { reason }, None, Vec::new()),
    };
    if let Err(reason) = splice_extra_args(spec.argv, &mut args, spec.extra_args) {
        return (SubprocessOutcome::ConfigError { reason }, None, Vec::new());
    }

    let child_env = match build_child_env(rt.env.as_ref(), spec.env_passthrough, spec.api_key_env) {
        Ok(env) => env,
        Err(reason) => return (SubprocessOutcome::ConfigError { reason }, None, Vec::new()),
    };

    if timeout.is_zero() {
        return (
            SubprocessOutcome::TimedOut {
                stdout: String::new(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 0,
            },
            None,
            Vec::new(),
        );
    }

    let mut diff_summary = None;
    let mut diff_warnings = Vec::new();
    let owned_stdin = match (stdin_override, spec.stdin_mode) {
        (Some(_), _) | (None, StdinMode::None) => None,
        (None, StdinMode::GitDiff) => {
            match collect_git_diff(rt, spec.max_stdin_bytes, timeout, started).await {
                Ok(collected) => {
                    diff_summary = collected.summary;
                    diff_warnings = collected.warnings;
                    Some(collected.bytes)
                }
                Err(outcome) => return (outcome, None, Vec::new()),
            }
        }
    };
    let stdin_data = stdin_override.or(owned_stdin.as_deref());

    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return (
            SubprocessOutcome::TimedOut {
                stdout: String::new(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: elapsed_ms(started),
            },
            diff_summary,
            diff_warnings,
        );
    }

    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .current_dir(&rt.worktree_root)
        .env_clear()
        .envs(child_env.iter())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    configure_process_group(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            return (
                describe_spawn_error("failed to spawn subprocess", &err),
                diff_summary,
                diff_warnings,
            );
        }
    };

    let child_stdin = child.stdin.take();
    let Some(child_stdout) = child.stdout.take() else {
        let mut guard = ProcessGroupGuard::new(child);
        guard.terminate().await;
        return (
            SubprocessOutcome::IoError {
                reason: "failed to capture subprocess stdout pipe".to_owned(),
            },
            diff_summary,
            diff_warnings,
        );
    };
    let Some(child_stderr) = child.stderr.take() else {
        let mut guard = ProcessGroupGuard::new(child);
        guard.terminate().await;
        return (
            SubprocessOutcome::IoError {
                reason: "failed to capture subprocess stderr pipe".to_owned(),
            },
            diff_summary,
            diff_warnings,
        );
    };

    let mut guard = ProcessGroupGuard::new(child);
    let mut stdout_buf = Vec::new();
    let mut stdout_truncated = false;
    let mut stderr_buf = Vec::new();
    let mut stderr_truncated = false;

    let run_result = drive_child_to_completion(
        &mut guard,
        write_stdin(child_stdin, stdin_data),
        read_capped_with_line_observer(
            child_stdout,
            output_cap,
            &mut stdout_buf,
            &mut stdout_truncated,
            on_stdout_line,
            on_oversized_line,
        ),
        read_capped(
            child_stderr,
            output_cap,
            &mut stderr_buf,
            &mut stderr_truncated,
        ),
        remaining,
    )
    .await;

    let duration_ms = elapsed_ms(started);

    let outcome = match run_result {
        DriveOutcome::Exited {
            status,
            stdin_res,
            stdout_res,
            stderr_res,
            streams_incomplete,
        } => {
            if streams_incomplete {
                guard.kill_group_and_disarm();
            } else {
                guard.disarm();
            }

            if let Some(Err(err)) = stdin_res {
                SubprocessOutcome::IoError {
                    reason: format!("failed writing subprocess stdin ({})", err.kind()),
                }
            } else if let Some(Err(err)) = stdout_res {
                SubprocessOutcome::IoError {
                    reason: format!("failed reading subprocess stdout ({})", err.kind()),
                }
            } else if let Some(Err(err)) = stderr_res {
                SubprocessOutcome::IoError {
                    reason: format!("failed reading subprocess stderr ({})", err.kind()),
                }
            } else {
                let stdout = String::from_utf8_lossy(&stdout_buf).into_owned();
                let stderr = String::from_utf8_lossy(&stderr_buf).into_owned();
                SubprocessOutcome::Exited {
                    exit_code: status.code(),
                    signal: exit_signal(&status),
                    stdout,
                    stderr,
                    stdout_truncated,
                    stderr_truncated,
                    duration_ms,
                }
            }
        }
        DriveOutcome::WaitIo(err) => {
            guard.terminate().await;
            SubprocessOutcome::IoError {
                reason: format!("failed waiting for subprocess ({})", err.kind()),
            }
        }
        DriveOutcome::TimedOut => {
            guard.terminate().await;
            SubprocessOutcome::TimedOut {
                stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
                stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
                stdout_truncated,
                stderr_truncated,
                duration_ms,
            }
        }
    };
    (outcome, diff_summary, diff_warnings)
}

pub(crate) async fn collect_git_diff(
    rt: &LocalRuntime,
    max_stdin_bytes: usize,
    timeout: Duration,
    started: Instant,
) -> Result<CollectedGitDiff, SubprocessOutcome> {
    if !rt.worktree_root.is_dir() {
        return Err(SubprocessOutcome::ConfigError {
            reason: "worktree_root does not exist or is not a directory".to_owned(),
        });
    }
    if max_stdin_bytes == 0 {
        return Err(SubprocessOutcome::ConfigError {
            reason: "max_stdin_bytes must be at least 1".to_owned(),
        });
    }
    if rt.base_ref.is_empty() || rt.base_ref.contains('\0') || rt.base_ref.starts_with('-') {
        return Err(SubprocessOutcome::ConfigError {
            reason: "invalid base_ref for git_diff: must be non-empty, contain no NUL bytes, and not start with `-`".to_owned(),
        });
    }

    let normalized = normalize_ignore_patterns(&rt.review_ignore);
    let mut warnings = normalized.warnings;
    let mut ignored_paths: BTreeSet<Vec<u8>> = BTreeSet::new();

    // When `[review].ignore` has active exclude pathspecs, compare NUL-delimited
    // `--name-only -z` lists before and after exclusions so we report exact
    // excluded counts/samples and short-circuit cleanly on empty/all-ignored diffs.
    if !normalized.pathspecs.is_empty() {
        let all_paths = run_git_name_only(rt, &[], timeout, started).await?;
        if all_paths.is_empty() {
            return Ok(CollectedGitDiff {
                bytes: Vec::new(),
                summary: None,
                warnings,
            });
        }
        let included_paths = run_git_name_only(rt, &normalized.pathspecs, timeout, started).await?;
        ignored_paths = all_paths.difference(&included_paths).cloned().collect();
        if included_paths.is_empty() {
            let summary = build_diff_filter_summary(&ignored_paths, 0, 0, Vec::new());
            if let Some(ref s) = summary {
                warnings.extend(format_diff_filter_warnings(s));
            }
            return Ok(CollectedGitDiff {
                bytes: Vec::new(),
                summary,
                warnings,
            });
        }
    }

    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(SubprocessOutcome::TimedOut {
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: elapsed_ms(started),
        });
    }

    // Never pass profile `api_key_env` or `env_passthrough` to `git`.
    // Force `--src-prefix=a/`, `--dst-prefix=b/`, and `--submodule=short` so
    // user `~/.gitconfig` settings (`diff.noprefix`, `diff.mnemonicPrefix`,
    // `diff.submodule=log`, custom prefixes) always emit standard `diff --git`
    // section headers and never corrupt omitted-file path extraction.
    let base_env = build_base_env(rt.env.as_ref());
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "core.quotepath=false",
        "diff",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--submodule=short",
        "--no-ext-diff",
        "--no-textconv",
        "--color=never",
        rt.base_ref.as_str(),
        "--",
    ]);
    if !normalized.pathspecs.is_empty() {
        cmd.arg(":(top)");
        cmd.args(&normalized.pathspecs);
    }
    cmd.current_dir(&rt.worktree_root)
        .env_clear()
        .envs(base_env.iter())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_process_group(&mut cmd);

    let mut child = cmd
        .spawn()
        .map_err(|err| describe_spawn_error("failed to run git diff", &err))?;

    let Some(git_stdout) = child.stdout.take() else {
        let mut guard = ProcessGroupGuard::new(child);
        guard.terminate().await;
        return Err(SubprocessOutcome::IoError {
            reason: "failed to capture git diff stdout pipe".to_owned(),
        });
    };
    let Some(git_stderr) = child.stderr.take() else {
        let mut guard = ProcessGroupGuard::new(child);
        guard.terminate().await;
        return Err(SubprocessOutcome::IoError {
            reason: "failed to capture git diff stderr pipe".to_owned(),
        });
    };

    let mut guard = ProcessGroupGuard::new(child);
    let mut filter = DiffSectionFilter::new(max_stdin_bytes);
    let mut stderr_buf = Vec::new();
    let mut stderr_truncated = false;

    let run_result = tokio::time::timeout(remaining, async {
        try_join_diff_and_capped(
            read_filtered_diff(git_stdout, &mut filter),
            read_capped(
                git_stderr,
                GIT_STDERR_CAP_BYTES,
                &mut stderr_buf,
                &mut stderr_truncated,
            ),
        )
        .await?;
        guard.wait().await.map_err(DiffReadError::Io)
    })
    .await;

    match run_result {
        Ok(Ok(status)) => {
            guard.disarm();
            if status.success() {
                let filtered = filter
                    .finish()
                    .map_err(|err| map_diff_stream_error(err, max_stdin_bytes))?;
                let summary = build_diff_filter_summary(
                    &ignored_paths,
                    filtered.kept_files_count,
                    filtered.omitted_files_count,
                    filtered.omitted_files,
                );
                if let Some(ref s) = summary {
                    warnings.extend(format_diff_filter_warnings(s));
                }
                Ok(CollectedGitDiff {
                    bytes: filtered.bytes,
                    summary,
                    warnings,
                })
            } else if let Some(code) = status.code() {
                Err(SubprocessOutcome::ConfigError {
                    reason: format!("git diff failed with exit code {code}"),
                })
            } else if let Some(sig) = exit_signal(&status) {
                Err(SubprocessOutcome::IoError {
                    reason: format!("git diff terminated by signal {sig}"),
                })
            } else {
                Err(SubprocessOutcome::ConfigError {
                    reason: "git diff failed".to_owned(),
                })
            }
        }
        Ok(Err(DiffReadError::Stream(err))) => {
            guard.terminate().await;
            Err(map_diff_stream_error(err, max_stdin_bytes))
        }
        Ok(Err(DiffReadError::Io(err))) => {
            guard.terminate().await;
            Err(SubprocessOutcome::IoError {
                reason: format!("git diff I/O failed ({})", err.kind()),
            })
        }
        Err(_elapsed) => {
            guard.terminate().await;
            Err(SubprocessOutcome::TimedOut {
                stdout: String::new(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: elapsed_ms(started),
            })
        }
    }
}

fn map_diff_stream_error(err: DiffStreamError, max_stdin_bytes: usize) -> SubprocessOutcome {
    match err {
        DiffStreamError::KeptExceededMaxStdinBytes => SubprocessOutcome::ConfigError {
            reason: format!("git diff output exceeded max_stdin_bytes ({max_stdin_bytes} bytes)"),
        },
        DiffStreamError::RawExceededLimit => SubprocessOutcome::ConfigError {
            reason: format!(
                "raw git diff output exceeded {MAX_RAW_GIT_DIFF_BYTES} bytes; add large generated or fixture paths to [review].ignore in .secondchair.toml"
            ),
        },
    }
}

async fn run_git_name_only(
    rt: &LocalRuntime,
    exclude_pathspecs: &[String],
    timeout: Duration,
    started: Instant,
) -> Result<BTreeSet<Vec<u8>>, SubprocessOutcome> {
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(SubprocessOutcome::TimedOut {
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: elapsed_ms(started),
        });
    }
    let query_timeout = remaining.min(GIT_QUERY_TIMEOUT);

    // Never pass profile `api_key_env` or `env_passthrough` to `git`.
    let base_env = build_base_env(rt.env.as_ref());
    let mut cmd = Command::new("git");
    cmd.args([
        "diff",
        "--name-only",
        "-z",
        "--no-ext-diff",
        "--no-textconv",
        rt.base_ref.as_str(),
        "--",
    ]);
    if !exclude_pathspecs.is_empty() {
        cmd.arg(":(top)");
        cmd.args(exclude_pathspecs);
    }
    cmd.current_dir(&rt.worktree_root)
        .env_clear()
        .envs(base_env.iter())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_process_group(&mut cmd);

    let mut child = cmd
        .spawn()
        .map_err(|err| describe_spawn_error("failed to run git diff", &err))?;

    let Some(git_stdout) = child.stdout.take() else {
        let mut guard = ProcessGroupGuard::new(child);
        guard.terminate().await;
        return Err(SubprocessOutcome::IoError {
            reason: "failed to capture git diff stdout pipe".to_owned(),
        });
    };
    let Some(git_stderr) = child.stderr.take() else {
        let mut guard = ProcessGroupGuard::new(child);
        guard.terminate().await;
        return Err(SubprocessOutcome::IoError {
            reason: "failed to capture git diff stderr pipe".to_owned(),
        });
    };

    let mut guard = ProcessGroupGuard::new(child);
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut stderr_truncated = false;

    let run_result = tokio::time::timeout(query_timeout, async {
        try_join_bounded_and_capped(
            read_bounded(git_stdout, MAX_NAME_ONLY_OUTPUT_BYTES, &mut stdout_buf),
            read_capped(
                git_stderr,
                GIT_STDERR_CAP_BYTES,
                &mut stderr_buf,
                &mut stderr_truncated,
            ),
        )
        .await?;
        guard.wait().await.map_err(ReadBoundedError::Io)
    })
    .await;

    match run_result {
        Ok(Ok(status)) => {
            guard.disarm();
            if status.success() {
                Ok(parse_nul_path_list(&stdout_buf))
            } else if let Some(code) = status.code() {
                Err(SubprocessOutcome::ConfigError {
                    reason: format!("git diff failed with exit code {code}"),
                })
            } else if let Some(sig) = exit_signal(&status) {
                Err(SubprocessOutcome::IoError {
                    reason: format!("git diff terminated by signal {sig}"),
                })
            } else {
                Err(SubprocessOutcome::ConfigError {
                    reason: "git diff failed".to_owned(),
                })
            }
        }
        Ok(Err(ReadBoundedError::TooLarge)) => {
            guard.terminate().await;
            Err(SubprocessOutcome::ConfigError {
                reason: "git diff file list exceeded maximum metadata size".to_owned(),
            })
        }
        Ok(Err(ReadBoundedError::Io(err))) => {
            guard.terminate().await;
            Err(SubprocessOutcome::IoError {
                reason: format!("git diff I/O failed ({})", err.kind()),
            })
        }
        Err(_elapsed) => {
            guard.terminate().await;
            Err(SubprocessOutcome::TimedOut {
                stdout: String::new(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: elapsed_ms(started),
            })
        }
    }
}

/// Runs a short read-only `git` command in `worktree_root` with `env_clear()`
/// and only the base environment allowlist (never profile `api_key_env` or
/// `env_passthrough`).
///
/// Returns `Some(stdout)` with trailing ASCII CR/LF stripped when `git` exits
/// with status `0` and emits valid UTF-8 within `GIT_STDERR_CAP_BYTES`. Returns
/// `None` on non-zero exit, spawn/I/O error, timeout, or oversized/non-UTF-8
/// output.
pub(crate) async fn run_git_query(
    worktree_root: &std::path::Path,
    env: &dyn EnvLookup,
    args: &[&str],
    timeout: Duration,
) -> Option<String> {
    if !worktree_root.is_dir() || timeout.is_zero() {
        return None;
    }

    let base_env = build_base_env(env);
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(worktree_root)
        .env_clear()
        .envs(base_env.iter())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_process_group(&mut cmd);

    let mut child = cmd.spawn().ok()?;
    let Some(git_stdout) = child.stdout.take() else {
        let mut guard = ProcessGroupGuard::new(child);
        guard.terminate().await;
        return None;
    };
    let Some(git_stderr) = child.stderr.take() else {
        let mut guard = ProcessGroupGuard::new(child);
        guard.terminate().await;
        return None;
    };

    let mut guard = ProcessGroupGuard::new(child);
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut stderr_truncated = false;

    let run_result = tokio::time::timeout(timeout, async {
        try_join_bounded_and_capped(
            read_bounded(git_stdout, GIT_STDERR_CAP_BYTES, &mut stdout_buf),
            read_capped(
                git_stderr,
                GIT_STDERR_CAP_BYTES,
                &mut stderr_buf,
                &mut stderr_truncated,
            ),
        )
        .await?;
        guard.wait().await.map_err(ReadBoundedError::Io)
    })
    .await;

    match run_result {
        Ok(Ok(status)) => {
            guard.disarm();
            if !status.success() {
                return None;
            }
            let text = String::from_utf8(stdout_buf).ok()?;
            Some(text.trim_end_matches(['\r', '\n']).to_owned())
        }
        Ok(Err(_)) | Err(_) => {
            guard.terminate().await;
            None
        }
    }
}

fn configure_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.as_std_mut().process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

fn exit_signal(status: &ExitStatus) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        status.signal()
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        None
    }
}

fn describe_spawn_error(subject: &str, err: &io::Error) -> SubprocessOutcome {
    match err.kind() {
        io::ErrorKind::NotFound => SubprocessOutcome::ConfigError {
            reason: format!("{subject}: executable not found"),
        },
        io::ErrorKind::PermissionDenied => SubprocessOutcome::ConfigError {
            reason: format!("{subject}: permission denied"),
        },
        io::ErrorKind::InvalidInput => SubprocessOutcome::ConfigError {
            reason: format!("{subject}: invalid command or environment argument"),
        },
        kind => SubprocessOutcome::IoError {
            reason: format!("{subject} ({kind})"),
        },
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Ensures a spawned child and its entire Unix process group are terminated on
/// timeout, error, or future cancellation (drop).
struct ProcessGroupGuard {
    child: Option<Child>,
    #[cfg(unix)]
    pgid: Option<i32>,
}

impl ProcessGroupGuard {
    fn new(child: Child) -> Self {
        #[cfg(unix)]
        let pgid = child
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .filter(|&pid| pid > 0);
        Self {
            child: Some(child),
            #[cfg(unix)]
            pgid,
        }
    }

    async fn wait(&mut self) -> io::Result<ExitStatus> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| io::Error::other("child process handle already taken"))?;
        let status = child.wait().await?;
        // Clear the reaped child handle immediately while keeping `pgid` until
        // `disarm()` or `kill_group_and_disarm()` runs so `Drop` never signals
        // an already-reaped direct child PID.
        self.child = None;
        Ok(status)
    }

    fn disarm(&mut self) {
        self.child = None;
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }

    fn kill_group_and_disarm(&mut self) {
        #[cfg(unix)]
        self.kill_group();
        self.disarm();
    }

    #[cfg(unix)]
    fn kill_group(&self) {
        if let Some(raw_pid) = self.pgid
            && raw_pid > 0
            && let Some(pid) = rustix::process::Pid::from_raw(raw_pid)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }

    async fn terminate(&mut self) {
        #[cfg(unix)]
        self.kill_group();
        if let Some(mut child) = self.child.take() {
            // Tokio's `Child::kill().await` already waits for exit; no extra
            // `wait()` call is needed.
            let _ = child.kill().await;
        }
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        self.kill_group();
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
    }
}

async fn write_stdin(stdin: Option<ChildStdin>, data: Option<&[u8]>) -> io::Result<()> {
    let Some(mut stdin) = stdin else {
        return Ok(());
    };
    if let Some(bytes) = data
        && let Err(err) = stdin.write_all(bytes).await
        && !is_closed_pipe(&err)
    {
        return Err(err);
    }
    if let Err(err) = stdin.shutdown().await
        && !is_closed_pipe(&err)
    {
        return Err(err);
    }
    drop(stdin);
    Ok(())
}

fn is_closed_pipe(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

async fn read_capped<R: AsyncRead + Unpin>(
    reader: R,
    limit: usize,
    out: &mut Vec<u8>,
    truncated: &mut bool,
) -> io::Result<()> {
    read_capped_with_line_observer(reader, limit, out, truncated, None, None).await
}

async fn read_capped_with_line_observer<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
    out: &mut Vec<u8>,
    truncated: &mut bool,
    mut on_line: Option<LineObserver<'_>>,
    mut on_oversized_line: Option<OversizedLineObserver<'_>>,
) -> io::Result<()> {
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    let mut line_buf: Vec<u8> = Vec::new();
    let mut line_oversized = false;

    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            if let Some(observer) = on_line.as_deref_mut()
                && !line_oversized
                && !line_buf.is_empty()
            {
                observer(&line_buf);
            }
            return Ok(());
        }
        let slice = &chunk[..n];
        let remaining = limit.saturating_sub(out.len());
        if remaining > 0 {
            let take = n.min(remaining);
            out.extend_from_slice(&slice[..take]);
        }
        if n > remaining {
            *truncated = true;
        }
        if let Some(observer) = on_line.as_deref_mut() {
            feed_line_observer(
                slice,
                &mut line_buf,
                &mut line_oversized,
                observer,
                &mut on_oversized_line,
            );
        }
    }
}

fn feed_line_observer(
    mut slice: &[u8],
    line_buf: &mut Vec<u8>,
    line_oversized: &mut bool,
    observer: LineObserver<'_>,
    on_oversized: &mut Option<OversizedLineObserver<'_>>,
) {
    while !slice.is_empty() {
        if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
            let segment = &slice[..nl_pos];
            if !*line_oversized {
                if line_buf.len().saturating_add(segment.len()) <= MAX_OBSERVED_LINE_BYTES {
                    line_buf.extend_from_slice(segment);
                    if !line_buf.is_empty() {
                        observer(line_buf);
                    }
                } else if let Some(drop_cb) = on_oversized.as_deref_mut() {
                    let prefix = if !line_buf.is_empty() {
                        &line_buf[..line_buf.len().min(OVERSIZED_PREFIX_BYTES)]
                    } else {
                        &segment[..segment.len().min(OVERSIZED_PREFIX_BYTES)]
                    };
                    drop_cb(prefix);
                }
            }
            line_buf.clear();
            *line_oversized = false;
            slice = &slice[nl_pos + 1..];
        } else {
            if !*line_oversized {
                if line_buf.len().saturating_add(slice.len()) <= MAX_OBSERVED_LINE_BYTES {
                    line_buf.extend_from_slice(slice);
                } else {
                    if let Some(drop_cb) = on_oversized.as_deref_mut() {
                        let prefix = if !line_buf.is_empty() {
                            &line_buf[..line_buf.len().min(OVERSIZED_PREFIX_BYTES)]
                        } else {
                            &slice[..slice.len().min(OVERSIZED_PREFIX_BYTES)]
                        };
                        drop_cb(prefix);
                    }
                    line_buf.clear();
                    *line_oversized = true;
                }
            }
            break;
        }
    }
}

enum ReadBoundedError {
    TooLarge,
    Io(io::Error),
}

enum DiffReadError {
    Stream(DiffStreamError),
    Io(io::Error),
}

async fn read_filtered_diff<R: AsyncRead + Unpin>(
    mut reader: R,
    filter: &mut DiffSectionFilter,
) -> Result<(), DiffReadError> {
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    loop {
        let n = reader.read(&mut chunk).await.map_err(DiffReadError::Io)?;
        if n == 0 {
            return Ok(());
        }
        filter.push(&chunk[..n]).map_err(DiffReadError::Stream)?;
    }
}

async fn try_join_diff_and_capped<F1, F2>(f1: F1, f2: F2) -> Result<(), DiffReadError>
where
    F1: Future<Output = Result<(), DiffReadError>>,
    F2: Future<Output = io::Result<()>>,
{
    let mut f1 = pin!(f1);
    let mut f2 = pin!(f2);
    let mut d1 = false;
    let mut d2 = false;

    poll_fn(|cx| {
        if !d1 {
            match f1.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => d1 = true,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {}
            }
        }
        if !d2 {
            match f2.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => d2 = true,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(DiffReadError::Io(err))),
                Poll::Pending => {}
            }
        }
        if d1 && d2 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
}

async fn read_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<(), ReadBoundedError> {
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    loop {
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(ReadBoundedError::Io)?;
        if n == 0 {
            return Ok(());
        }
        let remaining = limit.saturating_sub(out.len());
        if n > remaining {
            return Err(ReadBoundedError::TooLarge);
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

enum DriveOutcome {
    Exited {
        status: ExitStatus,
        stdin_res: Option<io::Result<()>>,
        stdout_res: Option<io::Result<()>>,
        stderr_res: Option<io::Result<()>>,
        streams_incomplete: bool,
    },
    WaitIo(io::Error),
    TimedOut,
}

/// Polls stdin, stdout, stderr, and `guard.wait()` concurrently under `timeout`.
///
/// Once the direct child exits, grants `POST_EXIT_DRAIN_GRACE` (capped by the
/// remaining `timeout`) for already-buffered pipe data to reach EOF. If a
/// surviving descendant still holds stdout or stderr open past the grace
/// window, returns `Exited { streams_incomplete: true }` so the caller kills
/// the process group and preserves the completed child's exit status instead of
/// hanging for the full timeout and misreporting a timeout.
async fn drive_child_to_completion<FI, FO, FE>(
    guard: &mut ProcessGroupGuard,
    stdin_fut: FI,
    stdout_fut: FO,
    stderr_fut: FE,
    timeout: Duration,
) -> DriveOutcome
where
    FI: Future<Output = io::Result<()>>,
    FO: Future<Output = io::Result<()>>,
    FE: Future<Output = io::Result<()>>,
{
    let mut stdin_fut = pin!(stdin_fut);
    let mut stdout_fut = pin!(stdout_fut);
    let mut stderr_fut = pin!(stderr_fut);
    let mut wait_fut = pin!(guard.wait());
    let mut overall_sleep = pin!(tokio::time::sleep(timeout));
    // Dormant until `exit_status` becomes `Some` while a stream stays open;
    // never polled before `reset(...)`.
    let mut grace_sleep = pin!(tokio::time::sleep(Duration::ZERO));
    let mut grace_active = false;

    let mut stdin_res: Option<io::Result<()>> = None;
    let mut stdout_res: Option<io::Result<()>> = None;
    let mut stderr_res: Option<io::Result<()>> = None;
    let mut exit_status: Option<ExitStatus> = None;

    poll_fn(|cx| {
        if stdin_res.is_none()
            && let Poll::Ready(res) = stdin_fut.as_mut().poll(cx)
        {
            stdin_res = Some(res);
        }
        if stdout_res.is_none()
            && let Poll::Ready(res) = stdout_fut.as_mut().poll(cx)
        {
            stdout_res = Some(res);
        }
        if stderr_res.is_none()
            && let Poll::Ready(res) = stderr_fut.as_mut().poll(cx)
        {
            stderr_res = Some(res);
        }
        if exit_status.is_none() {
            match wait_fut.as_mut().poll(cx) {
                Poll::Ready(Ok(status)) => exit_status = Some(status),
                Poll::Ready(Err(err)) => return Poll::Ready(DriveOutcome::WaitIo(err)),
                Poll::Pending => {}
            }
        }

        if let Some(status) = exit_status {
            if stdout_res.is_some() && stderr_res.is_some() {
                return Poll::Ready(DriveOutcome::Exited {
                    status,
                    stdin_res: stdin_res.take(),
                    stdout_res: stdout_res.take(),
                    stderr_res: stderr_res.take(),
                    streams_incomplete: false,
                });
            }
            if !grace_active {
                grace_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + POST_EXIT_DRAIN_GRACE);
                grace_active = true;
            }
            if grace_sleep.as_mut().poll(cx).is_ready()
                || overall_sleep.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(DriveOutcome::Exited {
                    status,
                    stdin_res: stdin_res.take(),
                    stdout_res: stdout_res.take(),
                    stderr_res: stderr_res.take(),
                    streams_incomplete: true,
                });
            }
            return Poll::Pending;
        }

        if overall_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(DriveOutcome::TimedOut);
        }

        Poll::Pending
    })
    .await
}

async fn try_join_bounded_and_capped<F1, F2>(f1: F1, f2: F2) -> Result<(), ReadBoundedError>
where
    F1: Future<Output = Result<(), ReadBoundedError>>,
    F2: Future<Output = io::Result<()>>,
{
    let mut f1 = pin!(f1);
    let mut f2 = pin!(f2);
    let mut d1 = false;
    let mut d2 = false;

    poll_fn(|cx| {
        if !d1 {
            match f1.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => d1 = true,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {}
            }
        }
        if !d2 {
            match f2.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => d2 = true,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(ReadBoundedError::Io(err))),
                Poll::Pending => {}
            }
        }
        if d1 && d2 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
}

pub(crate) fn non_empty(value: String) -> Option<String> {
    if value.is_empty() { None } else { Some(value) }
}

pub(crate) fn format_signal_reason(subject: &str, signal: Option<i32>) -> String {
    match signal {
        Some(sig) => format!("{subject} terminated by signal {sig}"),
        None => format!("{subject} terminated by signal"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::test_support::MapEnv;

    #[test]
    fn substitute_arg_replaces_only_known_placeholders_in_single_pass() {
        let repo = RepoSlug::try_from("octo/secondchair").unwrap();
        let sha = CommitSha::try_from("0123456789abcdef0123456789abcdef01234567").unwrap();
        let pr = PrNumber::try_from(42u64).unwrap();
        let placeholders = Placeholders {
            pr: Some(pr),
            repo: Some(&repo),
            head_sha: Some(&sha),
            base: "origin/feat with spaces/{repo}",
        };

        // JSON braces and unknown placeholders stay intact.
        assert_eq!(
            substitute_arg(r#"{"disableAllHooks": true}"#, &placeholders).unwrap(),
            r#"{"disableAllHooks": true}"#
        );
        assert_eq!(
            substitute_arg("{unknown} {BASE} {{base}}", &placeholders).unwrap(),
            "{unknown} {BASE} {origin/feat with spaces/{repo}}"
        );
        // Single-pass: `{repo}` inside `base` is not expanded a second time.
        assert_eq!(
            substitute_arg(
                "pr={pr} repo={repo} sha={head_sha} base={base}",
                &placeholders
            )
            .unwrap(),
            format!("pr=42 repo=octo/secondchair sha={sha} base=origin/feat with spaces/{{repo}}")
        );

        let missing = Placeholders {
            pr: None,
            repo: None,
            head_sha: None,
            base: "main",
        };
        for tmpl in ["--pr={pr}", "--repo={repo}", "--sha={head_sha}"] {
            assert!(
                substitute_arg(tmpl, &missing).is_err(),
                "expected err: {tmpl}"
            );
        }
        // Unexpanded `{pr}` inside `base` itself does not trigger missing placeholder error.
        let with_literal_braces = Placeholders {
            pr: None,
            repo: None,
            head_sha: None,
            base: "feat/{pr}",
        };
        assert_eq!(
            substitute_arg("diff {base}", &with_literal_braces).unwrap(),
            "diff feat/{pr}"
        );
    }

    #[test]
    fn resolve_argv_rejects_placeholders_and_shells_in_program() {
        let placeholders = Placeholders {
            pr: None,
            repo: None,
            head_sha: None,
            base: "main",
        };
        assert!(resolve_argv(&[], &placeholders).is_err());
        assert!(resolve_argv(&["{base}".to_owned()], &placeholders).is_err());
        assert!(resolve_argv(&["/bin/sh".to_owned()], &placeholders).is_err());
        assert!(resolve_argv(&["tool".to_owned(), "a\0b".to_owned()], &placeholders).is_err());

        let (prog, args) = resolve_argv(
            &[
                "claude".to_owned(),
                "--settings".to_owned(),
                r#"{"disableAllHooks": true}"#.to_owned(),
                "Review against {base}".to_owned(),
            ],
            &placeholders,
        )
        .unwrap();
        assert_eq!(prog, "claude");
        assert_eq!(
            args,
            vec![
                "--settings".to_owned(),
                r#"{"disableAllHooks": true}"#.to_owned(),
                "Review against main".to_owned(),
            ]
        );
    }

    #[test]
    fn build_child_env_enforces_allowlist_and_redacts_debug() {
        let secret = "sk-secret-sentinel-value-12345";
        let other_secret = "sk-other-profile-secret-67890";
        let aws_secret = "AKIA-SECRET-SENTINEL";
        let actions_token = "gh-actions-oidc-sentinel";
        let env = MapEnv::from_pairs([
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/home/dev"),
            ("USER", "dev"),
            ("LANG", "en_US.UTF-8"),
            ("LC_ALL", "C.UTF-8"),
            ("TERM", "xterm-256color"),
            ("TMPDIR", "/tmp"),
            ("XDG_CONFIG_HOME", "/home/dev/.config"),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", actions_token),
            ("AWS_SECRET_ACCESS_KEY", aws_secret),
            ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            ("EXTRA_ALLOWED", "ok"),
            ("OWN_API_KEY", secret),
            ("OTHER_API_KEY", other_secret),
        ]);

        let child = build_child_env(
            &env,
            &["EXTRA_ALLOWED".to_owned(), "UNSET_OPTIONAL".to_owned()],
            Some("OWN_API_KEY"),
        )
        .unwrap();
        let map = child.as_map();
        assert_eq!(map.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
        assert_eq!(map.get("LC_ALL").map(String::as_str), Some("C.UTF-8"));
        assert_eq!(
            map.get("XDG_CONFIG_HOME").map(String::as_str),
            Some("/home/dev/.config")
        );
        assert_eq!(map.get("EXTRA_ALLOWED").map(String::as_str), Some("ok"));
        assert_eq!(map.get("OWN_API_KEY").map(String::as_str), Some(secret));
        assert!(!map.contains_key("UNSET_OPTIONAL"));
        assert!(!map.contains_key("ACTIONS_ID_TOKEN_REQUEST_TOKEN"));
        assert!(!map.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!map.contains_key("AWS_ACCESS_KEY_ID"));
        assert!(!map.contains_key("OTHER_API_KEY"));

        let debug = format!("{child:?}");
        assert!(!debug.contains(secret));
        assert!(!debug.contains(other_secret));
        assert!(!debug.contains(aws_secret));
        assert!(!debug.contains(actions_token));
        assert!(!debug.contains("OWN_API_KEY"));
        assert!(!debug.contains("EXTRA_ALLOWED"));

        // Missing or empty api_key_env returns a generic config error without echoing the key name.
        let aws_like_key = "AKIAIOSFODNN7EXAMPLE";
        let missing_err = build_child_env(&env, &[], Some(aws_like_key)).unwrap_err();
        assert!(!missing_err.contains(aws_like_key));
        assert!(missing_err.contains("api_key_env"));
        let empty_env = MapEnv::from_pairs([("EMPTY_KEY", "   ")]);
        let empty_err = build_child_env(&empty_env, &[], Some("EMPTY_KEY")).unwrap_err();
        assert!(!empty_err.contains("EMPTY_KEY"));
        let nul_env = MapEnv::from_pairs([("NUL_PASS", "a\0b")]);
        let nul_err = build_child_env(&nul_env, &["NUL_PASS".to_owned()], None).unwrap_err();
        assert!(!nul_err.contains("NUL_PASS"));

        // Invalid api_key_env / env_passthrough names are never echoed.
        let pasted_secret = "sk-ant-api03-pasted-directly";
        let err = build_child_env(&env, &[], Some(pasted_secret)).unwrap_err();
        assert!(!err.contains(pasted_secret));
        let err = build_child_env(&env, &[pasted_secret.to_owned()], None).unwrap_err();
        assert!(!err.contains(pasted_secret));
    }

    #[test]
    fn subprocess_spec_debug_redacts_argv_and_env_names() {
        let argv = vec!["tool".to_owned(), "--token=sk-inline-secret".to_owned()];
        let extra = vec!["--fresh".to_owned(), "secret-path.md".to_owned()];
        let passthrough = vec!["MY_SECRET_VAR".to_owned()];
        let spec = SubprocessSpec {
            argv: &argv,
            extra_args: &extra,
            stdin_mode: StdinMode::None,
            max_stdin_bytes: 1024,
            env_passthrough: &passthrough,
            api_key_env: Some("CODERABBIT_API_KEY"),
        };
        let debug = format!("{spec:?}");
        assert!(!debug.contains("sk-inline-secret"));
        assert!(!debug.contains("secret-path.md"));
        assert!(!debug.contains("MY_SECRET_VAR"));
        assert!(!debug.contains("CODERABBIT_API_KEY"));
    }

    #[test]
    fn splice_extra_args_inserts_before_double_dash_bypasses_placeholders_and_rejects_nul() {
        let raw_argv = vec![
            "coderabbit".to_owned(),
            "review".to_owned(),
            "--base".to_owned(),
            "{base}".to_owned(),
            "--".to_owned(),
            "src/lib.rs".to_owned(),
        ];
        let placeholders = Placeholders {
            pr: None,
            repo: None,
            head_sha: None,
            base: "main",
        };
        let (_prog, mut args) = resolve_argv(&raw_argv, &placeholders).unwrap();
        let extra = vec![
            "--fresh".to_owned(),
            "-c".to_owned(),
            "doc-{base}.md".to_owned(),
        ];
        splice_extra_args(&raw_argv, &mut args, &extra).unwrap();
        assert_eq!(
            args,
            vec![
                "review",
                "--base",
                "main",
                "--fresh",
                "-c",
                "doc-{base}.md",
                "--",
                "src/lib.rs"
            ]
        );

        // A substituted `--` from `{base}` must not shift the splice position.
        let raw_no_dd = vec![
            "coderabbit".to_owned(),
            "review".to_owned(),
            "--base".to_owned(),
            "{base}".to_owned(),
        ];
        let dd_placeholders = Placeholders {
            pr: None,
            repo: None,
            head_sha: None,
            base: "--",
        };
        let (_prog, mut dd_args) = resolve_argv(&raw_no_dd, &dd_placeholders).unwrap();
        splice_extra_args(&raw_no_dd, &mut dd_args, &["--fresh".to_owned()]).unwrap();
        assert_eq!(dd_args, vec!["review", "--base", "--", "--fresh"]);

        // Empty raw_argv does not panic and NUL bytes in extra_args fail without echoing.
        let mut empty_args = Vec::new();
        splice_extra_args(&[], &mut empty_args, &["ok".to_owned()]).unwrap();
        assert_eq!(empty_args, vec!["ok"]);

        let err = splice_extra_args(&raw_argv, &mut args, &["bad\0secret".to_owned()]).unwrap_err();
        assert!(err.contains("NUL"));
        assert!(!err.contains("secret"));
    }

    #[tokio::test]
    async fn line_observer_captures_trailing_lines_after_output_cap_and_eof_without_newline() {
        let input = b"line-one-filling-cap-xxxxxxxxxxxx\nline-two-after-cap\nfinal-no-newline";
        let mut out = Vec::new();
        let mut truncated = false;
        let mut seen: Vec<String> = Vec::new();
        let mut observer = |line: &[u8]| {
            seen.push(String::from_utf8_lossy(line).into_owned());
        };
        read_capped_with_line_observer(
            std::io::Cursor::new(&input[..]),
            24,
            &mut out,
            &mut truncated,
            Some(&mut observer),
            None,
        )
        .await
        .unwrap();

        assert!(truncated);
        assert_eq!(out.len(), 24);
        assert_eq!(
            seen,
            vec![
                "line-one-filling-cap-xxxxxxxxxxxx",
                "line-two-after-cap",
                "final-no-newline",
            ]
        );
    }
}
