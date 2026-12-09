use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use fsward_common::{MAX_IGNORED, NAME_CAP};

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

    /// Do not count deletions inside directories of these exact names, at any depth.
    ///
    /// Names are separated by commas, and the option may be repeated: at most 16 names of at most
    /// 31 bytes. The environment variable is the way to give a name with a space.
    #[arg(
        long,
        env = "FSWARD_IGNORE_DIR",
        value_name = "NAMES",
        value_delimiter = ',',
        value_parser = directory_name
    )]
    pub ignore_dir: Vec<String>,

    /// Compiled kernel program.
    #[arg(
        long,
        env = "FSWARD_OBJECT",
        default_value = "/usr/local/lib/fsward/fsward-ebpf"
    )]
    pub object: PathBuf,
}

impl RunOptions {
    /// Returns the ignored directory names, each of them once, in the order they were given.
    ///
    /// # Errors
    ///
    /// Fails when there are more of them than the kernel program can hold.
    pub fn ignored(&self) -> Result<Vec<String>, String> {
        let mut names: Vec<String> = Vec::new();
        for name in &self.ignore_dir {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        if names.len() > MAX_IGNORED {
            return Err(format!(
                "--ignore-dir takes at most {MAX_IGNORED} names, {} were given",
                names.len()
            ));
        }
        Ok(names)
    }
}

/// Checks that a text can be the name of an ignored directory.
fn directory_name(text: &str) -> Result<String, String> {
    let longest = NAME_CAP - 1;
    if text.is_empty() {
        Err("a directory name cannot be empty".to_owned())
    } else if text == "." || text == ".." {
        Err("`.` and `..` are not directory names".to_owned())
    } else if text.contains('/') {
        Err("give a name alone, without `/`, such as node_modules".to_owned())
    } else if text.len() > longest {
        Err(format!("a directory name can be {longest} bytes at most"))
    } else {
        Ok(text.to_owned())
    }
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
    use clap::Parser;

    use super::{Cli, Command, RunOptions, directory_name, duration};

    fn run(arguments: &[&str]) -> Result<RunOptions, clap::Error> {
        let line = ["fsward", "run"].iter().chain(arguments);
        match Cli::try_parse_from(line)?.command {
            Command::Run(options) => Ok(options),
            _ => unreachable!(),
        }
    }

    #[test]
    fn ignores_no_directory_by_default() {
        assert_eq!(run(&[]).unwrap().ignored(), Ok(Vec::new()));
    }

    #[test]
    fn reads_ignored_names_with_commas_and_repeated() {
        let arguments = [
            "--ignore-dir",
            "node_modules,.next",
            "--ignore-dir=dist,.next",
        ];
        let names = run(&arguments).unwrap().ignored().unwrap();
        assert_eq!(names, ["node_modules", ".next", "dist"]);
    }

    #[test]
    fn refuses_what_is_not_a_directory_name() {
        let long = "a".repeat(32);
        for text in ["", ".", "..", "a/b", "/", "dist/", &long, &"é".repeat(16)] {
            assert!(directory_name(text).is_err(), "{text}");
        }
        for text in ["...", ".git", "My Files", &"a".repeat(31)] {
            assert_eq!(directory_name(text).as_deref(), Ok(text));
        }
        for list in ["", "dist,", "a,,b", ",a", "ok,a/b"] {
            assert!(run(&["--ignore-dir", list]).is_err(), "{list}");
        }
    }

    #[test]
    fn refuses_more_than_sixteen_names() {
        let names: Vec<String> = (0..17).map(|n| format!("d{n}")).collect();
        let sixteen = names[..16].join(",");
        let options = run(&["--ignore-dir", &sixteen, "--ignore-dir", "d0"]).unwrap();
        assert_eq!(options.ignored().map(|found| found.len()), Ok(16));
        let options = run(&["--ignore-dir", &names.join(",")]).unwrap();
        assert!(options.ignored().unwrap_err().contains("at most 16"));
    }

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
