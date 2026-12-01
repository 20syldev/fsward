use std::io;

use anyhow::{Context, Result, bail};

use crate::proc::{self, Member};

/// Checks that a process id can safely be given to kill(2).
///
/// Zero and negative values would address a whole process group or every process, so they
/// are refused here rather than passed on.
///
/// # Errors
///
/// Fails when the id is zero or does not fit in a positive `i32`.
fn check(pid: u32) -> Result<i32> {
    match i32::try_from(pid) {
        Ok(value) if value > 0 => Ok(value),
        _ => bail!("{pid} is not a valid process id"),
    }
}

/// Sends a signal to one process.
///
/// # Errors
///
/// Fails when the id is invalid or when the kernel refuses the signal.
fn send(pid: u32, signal: i32) -> Result<()> {
    let pid = check(pid)?;

    // SAFETY: kill(2) only takes integers and does not touch memory of this process.
    if unsafe { libc::kill(pid, signal) } != 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("cannot signal {pid}"));
    }
    Ok(())
}

/// Sends a signal to a process seen earlier, unless its id now belongs to another process.
///
/// Returns whether the signal was sent.
pub fn to_member(member: Member, signal: i32) -> bool {
    proc::is_same(member) && send(member.pid, signal).is_ok()
}

/// Lets a paused process continue.
///
/// # Errors
///
/// Fails when the process does not exist or does not belong to the caller.
pub fn resume(pid: u32) -> Result<()> {
    send(pid, libc::SIGCONT)
}

/// Kills a process.
///
/// # Errors
///
/// Fails when the process does not exist or does not belong to the caller.
pub fn kill(pid: u32) -> Result<()> {
    send(pid, libc::SIGKILL)
}

#[cfg(test)]
mod tests {
    use super::check;

    #[test]
    fn refuses_ids_that_address_more_than_one_process() {
        assert!(check(0).is_err());
        assert!(check(u32::MAX).is_err());
    }

    #[test]
    fn accepts_a_regular_id() {
        assert_eq!(check(4242).unwrap(), 4242);
    }
}
