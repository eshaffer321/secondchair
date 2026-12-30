#![forbid(unsafe_code)]

//! Thin CLI entrypoint for `secondchair`.
//!
//! Parses arguments via `clap` (exit `2` on usage errors), initializes
//! `tracing-subscriber` strictly to `stderr`, registers termination signals
//! (`SIGINT`/`SIGTERM` on Unix, Ctrl-C elsewhere) so dropping an in-flight
//! `run_local()` future tears down active child processes (the entire process
//! group on Unix), cancels any contended `FileLocalStore` lock wait without
//! mutating state, shuts down the Tokio runtime with a bounded timeout on
//! interruption, and maps results and errors to documented exit codes.

use std::io::{self, IsTerminal as _, Write};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::error::ErrorKind;
use tracing::warn;
use tracing_subscriber::EnvFilter;

use secondchair::cli::output::{JsonEnvelope, JsonError, write_json_envelope};
use secondchair::cli::{
    Cli, CliError, CommandExecution, execute_cancellable, infer_json_and_command, render_outcome,
};
use secondchair::clock::{Clock, SystemClock};
use secondchair::env::{EnvLookup, OsEnv};
use secondchair::error::exit_code;

/// Grace period given to in-flight blocking tasks (such as an already-started
/// atomic state rename) when exiting due to a termination signal, while
/// preventing contended `flock` waits from hanging process shutdown forever.
const INTERRUPT_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(300);

enum RunOutcome {
    Completed(Result<CommandExecution, CliError>),
    Interrupted(CaughtSignal),
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse_checked() {
        Ok(cli) => cli,
        Err(err) => return handle_clap_error(err),
    };

    init_tracing(cli.verbose, cli.quiet);

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            return emit_startup_error(
                &cli,
                clock.now(),
                "runtime_error",
                exit_code::RUNTIME,
                format!(
                    "failed to determine current working directory: {}",
                    err.kind()
                ),
            );
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            return emit_startup_error(
                &cli,
                clock.now(),
                "runtime_error",
                exit_code::RUNTIME,
                format!("failed to initialize async runtime: {}", err.kind()),
            );
        }
    };

    let env: Arc<dyn EnvLookup> = Arc::new(OsEnv);
    let cancelled = Arc::new(AtomicBool::new(false));

    let (status, interrupted) = runtime.block_on(async {
        let signals = TerminationSignals::register();

        // `select!` drops the in-flight `execute_cancellable` future before
        // exiting the block when a termination signal fires, ensuring
        // `ProcessGroupGuard::drop` kills any active child process group (on
        // Unix) and `CancelOnDrop` marks the lock operation cancelled before we
        // write output and exit.
        let run_result = tokio::select! {
            biased;
            res = execute_cancellable(&cli, &cwd, env, Arc::clone(&clock), Arc::clone(&cancelled)) => {
                RunOutcome::Completed(res)
            }
            sig = signals.recv() => {
                cancelled.store(true, Ordering::Release);
                RunOutcome::Interrupted(sig)
            }
        };

        let outcome = match run_result {
            RunOutcome::Completed(outcome) => outcome,
            RunOutcome::Interrupted(sig) => {
                let code = sig.exit_code();
                let message = format!("interrupted by {}", sig.name());
                let exit = emit_startup_error(&cli, clock.now(), "interrupted", code, message);
                return (exit, true);
            }
        };

        let stdout = io::stdout();
        let stderr = io::stderr();
        let mut out_lock = stdout.lock();
        let mut err_lock = stderr.lock();
        let exit = match render_outcome(&cli, clock.now(), outcome, &mut out_lock, &mut err_lock) {
            Ok(code) => ExitCode::from(code),
            Err(_) => ExitCode::from(exit_code::RUNTIME),
        };
        (exit, false)
    });

    if interrupted {
        runtime.shutdown_timeout(INTERRUPT_SHUTDOWN_TIMEOUT);
    }

    status
}

fn handle_clap_error(err: clap::Error) -> ExitCode {
    if matches!(
        err.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        let _ = err.print();
        return ExitCode::from(exit_code::SUCCESS);
    }

    let (json, command) = infer_json_and_command(std::env::args_os());
    if json {
        let rendered = err.render().to_string();
        let message = rendered
            .trim()
            .strip_prefix("error: ")
            .unwrap_or(rendered.trim())
            .to_owned();
        let envelope = JsonEnvelope::error(
            command,
            SystemClock.now(),
            Vec::new(),
            JsonError::new("usage_error", exit_code::USAGE_OR_VALIDATION, message)
                .with_retryable(Some(false)),
        );
        let stdout = io::stdout();
        let mut out_lock = stdout.lock();
        let _ = write_json_envelope(&mut out_lock, &envelope);
    } else {
        let _ = err.print();
    }
    ExitCode::from(exit_code::USAGE_OR_VALIDATION)
}

fn emit_startup_error(
    cli: &Cli,
    timestamp: chrono::DateTime<chrono::Utc>,
    code: &'static str,
    status: u8,
    message: String,
) -> ExitCode {
    if cli.json {
        let envelope = JsonEnvelope::error(
            cli.command.name(),
            timestamp,
            Vec::new(),
            JsonError::new(code, status, message),
        );
        let stdout = io::stdout();
        let mut out_lock = stdout.lock();
        let _ = write_json_envelope(&mut out_lock, &envelope);
    } else {
        let stderr = io::stderr();
        let mut err_lock = stderr.lock();
        let _ = writeln!(err_lock, "error: {message}");
        let _ = err_lock.flush();
    }
    ExitCode::from(status)
}

fn init_tracing(verbose: u8, quiet: bool) {
    let filter = build_env_filter(verbose, quiet);
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_ansi(io::stderr().is_terminal())
        .with_target(verbose > 0)
        .compact()
        .try_init();
}

fn build_env_filter(verbose: u8, quiet: bool) -> EnvFilter {
    if quiet {
        return EnvFilter::new("error");
    }
    let mut filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    if verbose == 1
        && let Ok(directive) = "secondchair=debug".parse()
    {
        filter = filter.add_directive(directive);
    } else if verbose >= 2
        && let Ok(directive) = "secondchair=trace".parse()
    {
        filter = filter.add_directive(directive);
    }
    filter
}

#[derive(Clone, Copy)]
enum CaughtSignal {
    Interrupt,
    #[cfg(unix)]
    Terminate,
}

impl CaughtSignal {
    const fn name(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            #[cfg(unix)]
            Self::Terminate => "SIGTERM",
        }
    }

    const fn exit_code(self) -> u8 {
        match self {
            Self::Interrupt => 130,
            #[cfg(unix)]
            Self::Terminate => 143,
        }
    }
}

struct TerminationSignals {
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(windows)]
    ctrl_c: Option<tokio::signal::windows::CtrlC>,
}

impl TerminationSignals {
    /// Registers OS signal streams before spawning child subprocesses so a
    /// signal arriving right after startup is not missed.
    fn register() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let sigint = match signal(SignalKind::interrupt()) {
                Ok(stream) => Some(stream),
                Err(err) => {
                    warn!(kind = ?err.kind(), "failed to register SIGINT handler");
                    None
                }
            };
            let sigterm = match signal(SignalKind::terminate()) {
                Ok(stream) => Some(stream),
                Err(err) => {
                    warn!(kind = ?err.kind(), "failed to register SIGTERM handler");
                    None
                }
            };
            Self { sigint, sigterm }
        }
        #[cfg(windows)]
        {
            let ctrl_c = match tokio::signal::windows::ctrl_c() {
                Ok(stream) => Some(stream),
                Err(err) => {
                    warn!(kind = ?err.kind(), "failed to register Ctrl-C handler");
                    None
                }
            };
            Self { ctrl_c }
        }
        #[cfg(all(not(unix), not(windows)))]
        {
            Self {}
        }
    }

    async fn recv(self) -> CaughtSignal {
        #[cfg(unix)]
        {
            match (self.sigint, self.sigterm) {
                (Some(mut int), Some(mut term)) => {
                    tokio::select! {
                        _ = int.recv() => CaughtSignal::Interrupt,
                        _ = term.recv() => CaughtSignal::Terminate,
                    }
                }
                (Some(mut int), None) => {
                    let _ = int.recv().await;
                    CaughtSignal::Interrupt
                }
                (None, Some(mut term)) => {
                    let _ = term.recv().await;
                    CaughtSignal::Terminate
                }
                (None, None) => std::future::pending().await,
            }
        }
        #[cfg(windows)]
        {
            match self.ctrl_c {
                Some(mut stream) => {
                    let _ = stream.recv().await;
                    CaughtSignal::Interrupt
                }
                None => std::future::pending().await,
            }
        }
        #[cfg(all(not(unix), not(windows)))]
        {
            match tokio::signal::ctrl_c().await {
                Ok(()) => CaughtSignal::Interrupt,
                Err(err) => {
                    warn!(kind = ?err.kind(), "failed to listen for Ctrl-C");
                    std::future::pending().await
                }
            }
        }
    }
}
