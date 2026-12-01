use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::state::Decision;

/// Command line of fsward.
#[derive(Parser)]
#[command(name = "fsward", version, about)]
pub struct Cli {
    /// Directory of the control socket and of the state file.
    #[arg(
        long,
        global = true,
        env = "FSWARD_RUNTIME_DIR",
        default_value = "/run/fsward"
    )]
    pub runtime_dir: PathBuf,

    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The subcommands of fsward.
#[derive(Subcommand)]
pub enum Command {
    /// Load the kernel program and watch deletions until interrupted.
    Run(RunOptions),
    /// List the processes that are paused.
    Status,
    /// Let a paused process continue, and stop counting the user's deletions for a while.
    Resume {
        /// Process id shown in the pause message.
        pid: u32,
    },
    /// Kill a paused process.
    Kill {
        /// Process id shown in the pause message.
        pid: u32,
    },
    /// Continue every process listed by a daemon that stopped without releasing them.
    Release,
}

/// Options of `fsward run`.
#[derive(Args)]
pub struct RunOptions {
    /// Deletions per window and per user that pause a process.
    #[arg(long, default_value_t = 1000)]
    pub threshold: u32,

    /// Length of the counting window, in milliseconds.
    #[arg(long, default_value_t = 1000)]
    pub window_ms: u64,

    /// Lowest user id that is watched. System users below it are ignored.
    #[arg(long, default_value_t = 1000)]
    pub min_uid: u32,

    /// Seconds during which a user's deletions are not counted after a resume.
    #[arg(long, default_value_t = 30)]
    pub grace_s: u64,

    /// Seconds after which an unanswered pause is answered by --on-timeout. 0 waits for ever.
    #[arg(long, default_value_t = 0)]
    pub timeout_s: u64,

    /// What an unanswered pause becomes once --timeout-s has passed.
    #[arg(long, value_enum, default_value_t = Decision::Resume)]
    pub on_timeout: Decision,

    /// Pause only the process that crossed the threshold, not the processes of its group.
    #[arg(long)]
    pub no_group: bool,

    /// Stop nothing: only write in the journal what would have been paused.
    #[arg(long)]
    pub dry_run: bool,

    /// Do not show a desktop notification.
    #[arg(long)]
    pub no_notify: bool,

    /// Also write a message on the terminal of the paused processes.
    #[arg(long)]
    pub tty: bool,

    /// Compiled kernel program.
    #[arg(
        long,
        env = "FSWARD_OBJECT",
        default_value = "/usr/local/lib/fsward/fsward-ebpf"
    )]
    pub object: PathBuf,
}
