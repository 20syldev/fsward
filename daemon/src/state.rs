use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aya::maps::{HashMap, MapData};
use clap::ValueEnum;
use tokio::task::JoinHandle;

use crate::proc::{self, Member};
use crate::signal;

/// The counters of the kernel program, one per user. They are only removed here, never read, so
/// their content is left opaque: two words, the size of the structure of the kernel program.
pub type Windows = HashMap<MapData, u32, [u64; 2]>;

/// What to do with paused processes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Decision {
    /// Let them continue.
    Resume,
    /// Kill them.
    Kill,
}

/// One pause: the process that crossed the threshold and the processes paused with it.
///
/// `last` is the file of the deletion that reached the threshold, ready to be printed.
/// `members` starts with the process that crossed the threshold. `id` only identifies the incident
/// inside this run of the daemon. The background tasks that may answer it (the notification and
/// the timeout) are stopped once it is decided.
pub struct Incident {
    pub id: u64,
    pub uid: u32,
    pub pid: u32,
    pub comm: String,
    pub count: u32,
    pub last: Option<String>,
    pub members: Vec<Member>,
    pub since: Instant,
    tasks: Vec<JoinHandle<()>>,
}

/// The pauses in progress, and the kernel maps that decide what a user may go on doing.
///
/// `grace` maps a user id to the kernel time, in nanoseconds, until which that user's deletions are
/// not counted. `file` lists the paused processes, for `fsward release`. `allowed` holds the users
/// who confirmed an allow, with its end, and `asking` the confirmations on screen, with their task.
pub struct State {
    incidents: Vec<Incident>,
    next: u64,
    grace: HashMap<MapData, u32, u64>,
    windows: Windows,
    grace_ns: u64,
    file: PathBuf,
    allowed: BTreeMap<u32, Instant>,
    asking: BTreeMap<u32, JoinHandle<()>>,
}

/// Reads the kernel clock that the kernel program compares against (`CLOCK_MONOTONIC`).
fn monotonic_ns() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    // SAFETY: clock_gettime only writes into the structure it is given.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    (now.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(now.tv_nsec as u64)
}

impl State {
    /// Creates an empty state.
    pub fn new(
        grace: HashMap<MapData, u32, u64>,
        windows: Windows,
        grace_s: u64,
        file: PathBuf,
    ) -> Self {
        Self {
            incidents: Vec::new(),
            next: 1,
            grace,
            windows,
            grace_ns: grace_s.saturating_mul(1_000_000_000),
            file,
            allowed: BTreeMap::new(),
            asking: BTreeMap::new(),
        }
    }

    /// Stops counting the deletions of a user for a number of seconds from now.
    ///
    /// It replaces what the user had, longer or not, so that the kernel does what was confirmed.
    pub fn allow(&mut self, uid: u32, seconds: u32) {
        let length_ns = u64::from(seconds).saturating_mul(1_000_000_000);
        self.set_grace(uid, monotonic_ns().saturating_add(length_ns));
        let length = Duration::from_secs(seconds.into());
        self.allowed.insert(uid, Instant::now() + length);
    }

    /// Counts the deletions of a user again, at once, even after a resume.
    pub fn revoke(&mut self, uid: u32) {
        self.allowed.remove(&uid);

        // Fails when the user has no grace period, which is what is wanted.
        let _ = self.grace.remove(&uid);
    }

    /// Returns the seconds left of an allow of a user, if one is running.
    pub fn allowed_for(&self, uid: u32) -> Option<u64> {
        let left = self
            .allowed
            .get(&uid)?
            .checked_duration_since(Instant::now())?;
        Some(left.as_secs() + 1)
    }

    /// Tells whether the kernel counts the deletions of a user right now.
    pub fn is_counted(&self, uid: u32) -> bool {
        self.grace.get(&uid, 0).unwrap_or(0) <= monotonic_ns()
    }

    /// Tells whether a confirmation is already on the screen of a user.
    pub fn is_asking(&self, uid: u32) -> bool {
        self.asking.contains_key(&uid)
    }

    /// Records the task that holds the confirmation on the screen of a user.
    pub fn asking(&mut self, uid: u32, task: JoinHandle<()>) {
        self.asking.insert(uid, task);
    }

    /// Forgets the confirmation of a user that was answered. Returns false when it was cancelled in
    /// the meantime, and its answer must be ignored.
    pub fn answered(&mut self, uid: u32) -> bool {
        self.asking.remove(&uid).is_some()
    }

    /// Takes the confirmation of a user off the screen, if there is one.
    pub fn cancel_asking(&mut self, uid: u32) {
        if let Some(task) = self.asking.remove(&uid) {
            task.abort();
        }
    }

    /// Gives a user a grace period of at least `length_ns` from now: a longer one is kept.
    fn extend_grace(&mut self, uid: u32, length_ns: u64) {
        let current = self.grace.get(&uid, 0).unwrap_or(0);
        self.set_grace(uid, monotonic_ns().saturating_add(length_ns).max(current));
    }

    /// Writes in the kernel the time until which the deletions of a user are not counted.
    fn set_grace(&mut self, uid: u32, until: u64) {
        if let Err(error) = self.grace.insert(&uid, &until, 0) {
            eprintln!("fsward: cannot give a grace period: {error}");
        }
    }

    /// Records a new pause and returns its identifier.
    pub fn open(
        &mut self,
        uid: u32,
        comm: String,
        count: u32,
        members: Vec<Member>,
        last: Option<String>,
    ) -> u64 {
        let id = self.next;
        self.next += 1;
        self.incidents.push(Incident {
            id,
            uid,
            pid: members.first().map_or(0, |member| member.pid),
            comm,
            count,
            last,
            members,
            since: Instant::now(),
            tasks: Vec::new(),
        });
        self.persist();
        id
    }

    /// Hands a background task to an incident, so that it is stopped when the incident ends.
    pub fn attach(&mut self, id: u64, task: JoinHandle<()>) {
        match self.incidents.iter_mut().find(|incident| incident.id == id) {
            Some(incident) => incident.tasks.push(task),
            None => task.abort(),
        }
    }

    /// Returns the pauses in progress.
    pub fn incidents(&self) -> &[Incident] {
        &self.incidents
    }

    /// Tells whether a pause is waiting for an answer.
    pub fn has_incidents(&self) -> bool {
        !self.incidents.is_empty()
    }

    /// Forgets the paused processes that no longer exist, and the pauses left with none.
    ///
    /// A pause can end without an answer, for instance when the tool that started the command
    /// kills it. Returns the program name and process id of each pause that was closed this way.
    pub fn prune(&mut self) -> Vec<(String, u32)> {
        let mut gone = Vec::new();
        let mut changed = false;
        self.incidents.retain_mut(|incident| {
            changed |= drop_gone(&mut incident.members, proc::is_same);
            if !incident.members.is_empty() {
                return true;
            }
            for task in &incident.tasks {
                task.abort();
            }
            gone.push((incident.comm.clone(), incident.pid));
            false
        });
        if changed {
            self.persist();
        }
        gone
    }

    /// Finds the pause that contains a process.
    pub fn find(&self, pid: u32) -> Option<&Incident> {
        holding(&self.incidents, pid)
    }

    /// Applies an answer to a pause and returns it, or nothing when it was already answered.
    ///
    /// A resume continues the processes and counts their deletions from zero, so that they are
    /// paused again at the threshold. With `trusted`, for an answer that a program of the user
    /// cannot give by itself, the user also gets the grace period.
    pub fn decide(&mut self, id: u64, decision: Decision, trusted: bool) -> Option<Incident> {
        let index = self
            .incidents
            .iter()
            .position(|incident| incident.id == id)?;
        let incident = self.incidents.remove(index);
        for task in &incident.tasks {
            task.abort();
        }
        match decision {
            Decision::Resume => {
                if trusted && self.grace_ns > 0 {
                    self.extend_grace(incident.uid, self.grace_ns);
                }

                // Else the rest of this window is unwatched. Failing means there is none: fine.
                let _ = self.windows.remove(&incident.uid);
                for member in &incident.members {
                    signal::to_member(*member, libc::SIGCONT);
                }
            }
            Decision::Kill => {
                for member in &incident.members {
                    signal::to_member(*member, libc::SIGKILL);
                }
            }
        }
        self.persist();
        Some(incident)
    }

    /// Lets every paused process continue and forgets the pauses. Used when the daemon stops.
    pub fn release_all(&mut self) {
        for incident in self.incidents.drain(..) {
            for task in &incident.tasks {
                task.abort();
            }
            for member in &incident.members {
                signal::to_member(*member, libc::SIGCONT);
            }
        }
        let _ = fs::remove_file(&self.file);
    }

    /// Writes the paused processes to the state file, one `pid start_ticks` pair per line.
    fn persist(&self) {
        let text: String = self
            .incidents
            .iter()
            .flat_map(|incident| incident.members.iter())
            .map(|member| format!("{} {}\n", member.pid, member.start_ticks))
            .collect();
        let temporary = self.file.with_extension("tmp");
        let written = fs::write(&temporary, text).and_then(|()| fs::rename(&temporary, &self.file));
        if let Err(error) = written {
            eprintln!("fsward: cannot write {}: {error}", self.file.display());
        }
    }
}

/// Finds the first pause that has a process among its members.
fn holding(incidents: &[Incident], pid: u32) -> Option<&Incident> {
    incidents
        .iter()
        .find(|incident| incident.members.iter().any(|member| member.pid == pid))
}

/// Removes the processes that are not alive any more and tells whether there were any.
fn drop_gone(members: &mut Vec<Member>, alive: impl Fn(Member) -> bool) -> bool {
    let before = members.len();
    members.retain(|member| alive(*member));
    members.len() != before
}

/// Parses the state file written by [`State::persist`].
pub fn parse_saved(text: &str) -> Vec<Member> {
    text.lines()
        .filter_map(|line| {
            let (pid, start_ticks) = line.split_once(' ')?;
            Some(Member {
                pid: pid.parse().ok()?,
                start_ticks: start_ticks.parse().ok()?,
            })
        })
        .collect()
}

/// Continues every process listed in a state file left by a daemon that did not stop cleanly.
///
/// Returns how many processes were continued.
///
/// # Errors
///
/// Fails when the file exists but cannot be read.
pub fn release_saved(file: &Path) -> std::io::Result<usize> {
    let text = match fs::read_to_string(file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let released = parse_saved(&text)
        .into_iter()
        .filter(|member| signal::to_member(*member, libc::SIGCONT))
        .count();
    let _ = fs::remove_file(file);
    Ok(released)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::{Incident, drop_gone, holding, parse_saved};
    use crate::proc::Member;

    fn incident(id: u64, pids: &[u32]) -> Incident {
        Incident {
            id,
            uid: 1000,
            pid: pids[0],
            comm: "rm".to_owned(),
            count: 1000,
            last: None,
            members: pids
                .iter()
                .map(|&pid| Member {
                    pid,
                    start_ticks: 1,
                })
                .collect(),
            since: Instant::now(),
            tasks: Vec::new(),
        }
    }

    #[test]
    fn finds_the_pause_that_holds_a_process() {
        let incidents = vec![incident(1, &[10, 11]), incident(2, &[20])];
        assert_eq!(holding(&incidents, 11).map(|found| found.id), Some(1));
        assert_eq!(holding(&incidents, 20).map(|found| found.id), Some(2));
        assert!(holding(&incidents, 12).is_none());
        assert!(holding(&[], 10).is_none());
    }

    #[test]
    fn drops_only_the_processes_that_are_gone() {
        let mut members = vec![
            Member {
                pid: 1,
                start_ticks: 10,
            },
            Member {
                pid: 2,
                start_ticks: 20,
            },
            Member {
                pid: 3,
                start_ticks: 30,
            },
        ];
        assert!(drop_gone(&mut members, |member| member.pid != 2));
        assert_eq!(
            members.iter().map(|member| member.pid).collect::<Vec<_>>(),
            [1, 3]
        );
        assert!(!drop_gone(&mut members, |_| true));
    }

    #[test]
    fn reads_the_pairs_and_skips_broken_lines() {
        let saved = parse_saved("12 3400\nbroken\n7 8\n\n9 x\n");
        assert_eq!(saved.len(), 2);
        assert_eq!((saved[0].pid, saved[0].start_ticks), (12, 3400));
        assert_eq!((saved[1].pid, saved[1].start_ticks), (7, 8));
    }
}
