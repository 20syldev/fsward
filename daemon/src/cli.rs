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
    /// Let a paused process continue. It is paused again at the threshold, unless root asks.
    Resume {
        /// Process id shown in the pause message.
        pid: u32,
    },
    /// Kill a paused process.
    Kill {
        /// Process id shown in the pause message.
        pid: u32,
    },
    /// Stop counting your deletions for a while, once you confirm it on screen.
    Allow {
        /// How long, such as 90s or 5m (15m at most), or `off` to be protected again now.
        #[arg(value_name = "DURATION", value_parser = duration)]
        seconds: u32,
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

    /// Seconds without counting after Resume on the notification, or a resume by root.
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

/// Longest time during which deletions can be allowed, in seconds.
pub const LONGEST_ALLOW: u32 = 15 * 60;

/// Reads a duration such as `90s`, `90` or `5m` as seconds. `off` is zero.
fn duration(text: &str) -> Result<u32, String> {
    if text == "off" {
        return Ok(0);
    }
    let (number, unit) = match text.strip_suffix('m') {
        Some(number) => (number, 60),
        None => (text.strip_suffix('s').unwrap_or(text), 1),
    };
    number
        .parse::<u32>()
        .ok()
        .and_then(|number| number.checked_mul(unit))
        .filter(|seconds| (1..=LONGEST_ALLOW).contains(seconds))
        .ok_or_else(|| "expected a time up to 15m, such as 90s or 5m, or `off`".to_owned())
}

#[cfg(test)]
mod tests {
    use super::duration;

    #[test]
    fn reads_seconds_minutes_and_off() {
        assert_eq!(duration("90"), Ok(90));
        assert_eq!(duration("90s"), Ok(90));
        assert_eq!(duration("5m"), Ok(300));
        assert_eq!(duration("15m"), Ok(900));
        assert_eq!(duration("off"), Ok(0));
    }

    #[test]
    fn refuses_too_long_empty_and_broken_durations() {
        for text in [
            "16m",
            "901",
            "0",
            "0m",
            "m",
            "",
            "5h",
            "-1",
            "1.5m",
            "99999999m",
        ] {
            assert!(duration(text).is_err(), "{text}");
        }
    }
}
