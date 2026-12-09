use std::fs;
use std::os::unix::fs::MetadataExt;

/// Fields of `/proc/<pid>/stat` that fsward uses.
///
/// `start_ticks` is the start time in clock ticks since boot, which tells two processes with the
/// same id apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub ppid: u32,
    pub pgrp: u32,
    pub session: u32,
    pub start_ticks: u64,
}

/// A process as seen at one moment. The start time protects against a process id that has been
/// given to another process since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    pub pid: u32,
    pub start_ticks: u64,
}

/// Parses the content of `/proc/<pid>/stat`.
///
/// The program name sits between parentheses and may itself contain spaces and parentheses, so
/// the other fields are read after the last closing parenthesis.
pub fn parse_stat(text: &str) -> Option<Stat> {
    let rest = &text[text.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();

    // The first field after the name is field 3 (the state); the start time is field 22.
    let _state = fields.next()?;
    let ppid = fields.next()?.parse().ok()?;
    let pgrp = fields.next()?.parse().ok()?;
    let session = fields.next()?.parse().ok()?;
    let start_ticks = fields.nth(15)?.parse().ok()?;
    Some(Stat {
        ppid,
        pgrp,
        session,
        start_ticks,
    })
}

/// Reads the stat of a process, or nothing when it is gone.
pub fn stat(pid: u32) -> Option<Stat> {
    parse_stat(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// Describes a process that is running now.
pub fn member(pid: u32) -> Option<Member> {
    Some(Member {
        pid,
        start_ticks: stat(pid)?.start_ticks,
    })
}

/// Tells whether the process is still the one that was seen.
pub fn is_same(member: Member) -> bool {
    stat(member.pid).is_some_and(|now| now.start_ticks == member.start_ticks)
}

/// Returns the program name of a process, or `?` when it is gone.
pub fn comm(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|name| name.trim_end().to_owned())
        .unwrap_or_else(|_| "?".to_owned())
}

/// Returns the names of the programs that started a process, the closest first, three at most.
///
/// For a command typed in a terminal this is the shell, then the terminal, or the tool that runs
/// the shell: it tells the user who is asking.
pub fn ancestry(pid: u32) -> Vec<String> {
    let mut names = Vec::new();
    let mut current = pid;
    while names.len() < 3 {
        let Some(parent) = stat(current).map(|found| found.ppid) else {
            break;
        };
        if parent <= 1 {
            break;
        }
        names.push(comm(parent));
        current = parent;
    }
    names
}

/// Returns the user id and the group id of a process.
pub fn owner(pid: u32) -> Option<(u32, u32)> {
    let meta = fs::metadata(format!("/proc/{pid}")).ok()?;
    Some((meta.uid(), meta.gid()))
}

/// Tells whether a process group is a job (a pipeline, a script) and not the first group of a
/// session, which holds everything the session leader started without giving it a group.
///
/// On a desktop that is the whole session: the shell of the desktop, its panel, its settings
/// daemons and every program launched from the menu.
fn is_job(stat: &Stat) -> bool {
    stat.pgrp != stat.session
}

/// Returns the process that crossed the threshold and the processes that work with it.
///
/// Those are the processes of the same process group and of the same user, which is what a
/// pipeline such as `find | xargs rm` is made of. Session leaders (shells, terminals), process 1
/// and the daemon itself are never part of it, except for the process that crossed the threshold.
/// A process that sits in the first group of its session is paused alone: that group is the
/// session, not a job.
pub fn group(offender: u32, uid: u32) -> Vec<Member> {
    let Some(base) = stat(offender) else {
        return Vec::new();
    };
    let mut members = vec![Member {
        pid: offender,
        start_ticks: base.start_ticks,
    }];
    if !is_job(&base) {
        return members;
    }
    let Ok(entries) = fs::read_dir("/proc") else {
        return members;
    };
    let own = std::process::id();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == offender || pid == 1 || pid == own {
            continue;
        }
        let Some(found) = stat(pid) else {
            continue;
        };
        if found.pgrp != base.pgrp || found.session == pid {
            continue;
        }
        if owner(pid).map(|(user, _)| user) != Some(uid) {
            continue;
        }
        members.push(Member {
            pid,
            start_ticks: found.start_ticks,
        });
    }
    members
}

#[cfg(test)]
mod tests {
    use super::{Stat, ancestry, comm, is_job, parse_stat, stat};

    #[test]
    fn names_the_programs_that_started_a_process() {
        let own = std::process::id();
        let parent = stat(own).unwrap().ppid;
        let names = ancestry(own);
        assert!(names.len() <= 3);
        assert_eq!(names.first(), (parent > 1).then(|| comm(parent)).as_ref());
    }

    #[test]
    fn reads_the_fields_after_a_name_with_spaces_and_parentheses() {
        let line = "1234 (a b) c) S 1 1234 1200 34816 1234 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 \
                    5000 300 18446744073709551615";
        let stat = parse_stat(line).unwrap();
        assert_eq!(stat.ppid, 1);
        assert_eq!(stat.pgrp, 1234);
        assert_eq!(stat.session, 1200);
        assert_eq!(stat.start_ticks, 987_654);
    }

    #[test]
    fn tells_a_job_from_the_first_group_of_a_session() {
        let stat = |pgrp, session| Stat {
            ppid: 1,
            pgrp,
            session,
            start_ticks: 1,
        };
        assert!(is_job(&stat(2000, 1200)));
        assert!(!is_job(&stat(1200, 1200)));
    }

    #[test]
    fn refuses_a_truncated_line() {
        assert!(parse_stat("1234 (rm) S 1 1234").is_none());
        assert!(parse_stat("no parenthesis").is_none());
    }
}
