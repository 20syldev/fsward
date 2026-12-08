mod btf;
mod cli;
mod i18n;
mod ipc;
mod load;
mod notify;
mod path;
mod proc;
mod signal;
mod state;
mod watch;

use std::fs::{self, Permissions};
use std::io::{IsTerminal, stdout};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use aya::maps::{HashMap as KernelMap, RingBuf};
use clap::Parser;
use cli::{Cli, Command, RunOptions};
use fsward_common::Config;
use i18n::Lang;
use tokio::net::UnixListener;

/// How long the command line waits for the daemon to answer.
const REPLY_WITHIN: Duration = Duration::from_secs(5);

/// Entry point: dispatches the subcommand.
fn main() -> Result<()> {
    let cli = Cli::parse();
    let dir = cli.runtime_dir;
    match cli.command {
        Command::Run(options) => run(&dir, options),
        Command::Status => status(&dir),
        Command::Resume { pid } => answer(&dir, format!("resume {pid}"), || signal::resume(pid)),
        Command::Kill { pid } => answer(&dir, format!("kill {pid}"), || signal::kill(pid)),
        Command::Allow { seconds } => allow(&dir, seconds),
        Command::Release => release(&dir),
    }
}

/// Starts the daemon on a single-threaded runtime.
///
/// # Errors
///
/// Fails when the runtime cannot start or the daemon stops on an error.
fn run(dir: &Path, options: RunOptions) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(daemon(dir, options))
}

/// Loads the kernel program, opens the control socket and serves until the daemon is stopped.
///
/// # Errors
///
/// Fails when the kernel program cannot be loaded or attached, or when the socket cannot be
/// created.
async fn daemon(dir: &Path, options: RunOptions) -> Result<()> {
    let mut ignored = options.ignored().map_err(anyhow::Error::msg)?;
    let config = Config {
        threshold: options.threshold,
        min_uid: options.min_uid,
        window_ns: options.window_ms.saturating_mul(1_000_000),
        dry_run: u32::from(options.dry_run),
        daemon_pid: std::process::id(),
    };
    let mut ebpf = load::attach(&options.object, config)?;
    let events = ebpf
        .take_map("EVENTS")
        .context("the kernel program has no EVENTS map")?;
    let ring = RingBuf::try_from(events)?;
    let grace_map = ebpf
        .take_map("GRACE")
        .context("the kernel program has no GRACE map")?;
    let grace: KernelMap<_, u32, u64> = KernelMap::try_from(grace_map)?;
    let windows_map = ebpf
        .take_map("WINDOWS")
        .context("the kernel program has no WINDOWS map")?;
    let windows: state::Windows = KernelMap::try_from(windows_map)?;

    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let names = path::printable(Path::new(&ignored.join(", ")));
    if !ignored.is_empty()
        && let Err(error) = load::ignore(&mut ebpf, &ignored, dir)
    {
        eprintln!("fsward: warning: cannot ignore the directories {names}: {error:#}");
        eprintln!("fsward: warning: every deletion is counted, nothing is ignored");
        ignored.clear();
    }
    let socket = ipc::socket_path(dir);
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)
        .with_context(|| format!("cannot create {}", socket.display()))?;

    // Anyone may connect: the daemon checks who is calling before it acts.
    fs::set_permissions(&socket, Permissions::from_mode(0o666))?;

    let state = state::State::new(grace, windows, options.grace_s, dir.join("paused"));
    let settings = watch::Settings {
        min_uid: options.min_uid,
        group: !options.no_group,
        tty: options.tty,
        notify: !options.no_notify,
        dry_run: options.dry_run,
        timeout_s: options.timeout_s,
        on_timeout: options.on_timeout,
        grace_s: options.grace_s,
        ignored,
    };
    eprintln!(
        "fsward: watching, pause at {} deletions per {} ms for uid >= {}",
        options.threshold, options.window_ms, options.min_uid
    );
    if !settings.ignored.is_empty() {
        eprintln!("fsward: not counting deletions inside directories named {names}");
    }
    if options.dry_run {
        eprintln!("fsward: dry run, nothing will be paused");
    }

    let result = watch::serve(ebpf, ring, listener, state, settings).await;
    let _ = fs::remove_file(&socket);
    result
}

/// Prints the replies of the daemon, turning an `error:` reply into an error.
///
/// # Errors
///
/// Fails when the reply is an error.
fn show(reply: &str) -> Result<()> {
    if let Some(message) = reply.strip_prefix("error: ") {
        bail!("{}", message.trim_end());
    }
    print!("{reply}");
    Ok(())
}

/// Lists the pauses in progress.
///
/// # Errors
///
/// Fails when no daemon answers.
fn status(dir: &Path) -> Result<()> {
    match ipc::ask(
        dir,
        &format!("status {}", Lang::current().code()),
        REPLY_WITHIN,
    )? {
        Some(reply) => show(&reply),
        None => bail!("{}", Lang::current().no_daemon(&dir.display().to_string())),
    }
}

/// Sends a resume or a kill to the daemon, or signals the process directly when none is running.
///
/// Without a daemon there is no grace period, so a resumed process can be paused again.
///
/// # Errors
///
/// Fails when the daemon refuses, or when the direct signal fails.
fn answer(dir: &Path, request: String, fallback: impl FnOnce() -> Result<()>) -> Result<()> {
    let lang = Lang::current();
    match ipc::ask(dir, &format!("{request} {}", lang.code()), REPLY_WITHIN)? {
        Some(reply) => show(&reply),
        None => {
            eprintln!("{}", lang.no_daemon_signalling());
            fallback()
        }
    }
}

/// Asks the daemon to stop counting the user's deletions for a while, or to count them again.
///
/// The daemon only does it once the user confirms on screen, and the command fails otherwise, so
/// that `fsward allow 2m && rm -rf build` does nothing when it is refused.
///
/// # Errors
///
/// Fails when no daemon answers, or when the daemon or the user refuses.
fn allow(dir: &Path, seconds: u32) -> Result<()> {
    let lang = Lang::current();
    if seconds > 0 {
        eprintln!("{}", lang.confirm_on_screen());
    }
    let patience = watch::CONFIRM_WITHIN + REPLY_WITHIN;
    match ipc::ask(dir, &format!("allow {seconds} {}", lang.code()), patience)? {
        Some(reply) if reply.is_empty() => bail!("{}", lang.no_answer()),
        Some(reply) => show(&reply),
        None => bail!("{}", lang.no_daemon(&dir.display().to_string())),
    }
}

/// Continues the processes left paused by a daemon that did not stop cleanly.
///
/// # Errors
///
/// Fails when the state file exists but cannot be read.
fn release(dir: &Path) -> Result<()> {
    let released = state::release_saved(&dir.join("paused"))?;

    // Run by the service, the line goes to the journal, which stays in English.
    let lang = Lang::current().for_output(stdout().is_terminal());
    println!("{}", lang.released(released));
    Ok(())
}
