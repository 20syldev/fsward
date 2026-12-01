use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream as BlockingStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::i18n::Lang;
use crate::state::{Decision, State};

/// Returns the path of the control socket inside the runtime directory.
pub fn socket_path(dir: &Path) -> PathBuf {
    dir.join("fsward.sock")
}

/// A request sent to the daemon by the command line.
///
/// `Resume` and `Kill` take a process id and act on the whole pause that contains it.
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Status,
    Resume(u32),
    Kill(u32),
}

/// Parses one line of the protocol: `status`, `resume <pid>` or `kill <pid>`, optionally followed
/// by the language code of the caller. Without it, the reply is in English.
pub fn parse(line: &str) -> Option<(Request, Lang)> {
    let mut words = line.split_whitespace();
    let request = match words.next()? {
        "status" => Request::Status,
        "resume" => Request::Resume(words.next()?.parse().ok()?),
        "kill" => Request::Kill(words.next()?.parse().ok()?),
        _ => return None,
    };
    let lang = match words.next() {
        None => Lang::En,
        Some("en") => Lang::En,
        Some("fr") => Lang::Fr,
        Some(_) => return None,
    };
    words.next().is_none().then_some((request, lang))
}

/// Answers one client of the control socket.
///
/// Anyone can connect, but the kernel tells the daemon who is calling, and a pause can only be
/// answered by the user whose processes were paused, or by root.
///
/// # Errors
///
/// Fails when the client does not send a line in time or the answer cannot be written.
pub async fn handle(stream: UnixStream, state: &mut State) -> Result<()> {
    let caller = stream
        .peer_cred()
        .context("cannot tell who is calling")?
        .uid();
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    timeout(
        Duration::from_secs(2),
        BufReader::new(read.take(256)).read_line(&mut line),
    )
    .await
    .context("the client sent nothing")??;
    let reply = respond(&line, caller, state);
    write.write_all(reply.as_bytes()).await?;
    write.shutdown().await?;
    Ok(())
}

/// Builds the reply to one request. Errors start with `error:`.
fn respond(line: &str, caller: u32, state: &mut State) -> String {
    match parse(line) {
        None => Lang::En.bad_request().to_owned(),
        Some((Request::Status, lang)) => status(state, caller, lang),
        Some((Request::Resume(pid), lang)) => answer(state, caller, pid, Decision::Resume, lang),
        Some((Request::Kill(pid), lang)) => answer(state, caller, pid, Decision::Kill, lang),
    }
}

/// Lists the pauses of the caller, or all of them for root.
fn status(state: &State, caller: u32, lang: Lang) -> String {
    let lines: Vec<String> = state
        .incidents()
        .iter()
        .filter(|incident| caller == 0 || incident.uid == caller)
        .map(|incident| {
            let pids: Vec<String> = incident
                .members
                .iter()
                .map(|member| member.pid.to_string())
                .collect();
            lang.status_line(
                &incident.comm,
                incident.pid,
                incident.since.elapsed().as_secs(),
                incident.count,
                &pids.join(" "),
            )
        })
        .collect();
    if lines.is_empty() {
        lang.nothing_paused().to_owned()
    } else {
        lines.concat()
    }
}

/// Applies a resume or a kill to the pause that contains a process.
fn answer(state: &mut State, caller: u32, pid: u32, decision: Decision, lang: Lang) -> String {
    let Some(found) = state.find(pid) else {
        return lang.not_paused(pid);
    };
    if caller != 0 && caller != found.uid {
        return lang.other_user().to_owned();
    }
    let id = found.id;
    match state.decide(id, decision) {
        Some(incident) => {
            let past = match decision {
                Decision::Resume => "resumed",
                Decision::Kill => "killed",
            };
            let (comm, first) = (&incident.comm, incident.pid);
            eprintln!("fsward: {comm} (pid {first}) {past} on request");
            let others = incident.members.len() - 1;
            match decision {
                Decision::Resume => lang.resumed(comm, first, others),
                Decision::Kill => lang.killed(comm, first, others),
            }
        }
        None => lang.already_answered(pid),
    }
}

/// Sends one request to the daemon and returns its reply.
///
/// Returns nothing when no daemon is listening, so that the caller can fall back.
///
/// # Errors
///
/// Fails when the daemon is there but the exchange breaks.
pub fn ask(dir: &Path, request: &str) -> Result<Option<String>> {
    let mut stream = match BlockingStream::connect(socket_path(dir)) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error).context("cannot reach the daemon"),
    };
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(format!("{request}\n").as_bytes())?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    Ok(Some(reply))
}

#[cfg(test)]
mod tests {
    use super::{Request, parse};
    use crate::i18n::Lang;

    #[test]
    fn parses_the_three_requests() {
        assert_eq!(parse("status\n"), Some((Request::Status, Lang::En)));
        assert_eq!(parse("resume 42"), Some((Request::Resume(42), Lang::En)));
        assert_eq!(parse("kill 7\n"), Some((Request::Kill(7), Lang::En)));
    }

    #[test]
    fn reads_the_language_of_the_caller() {
        assert_eq!(parse("status fr\n"), Some((Request::Status, Lang::Fr)));
        assert_eq!(parse("resume 42 fr"), Some((Request::Resume(42), Lang::Fr)));
        assert_eq!(parse("kill 7 en"), Some((Request::Kill(7), Lang::En)));
        assert_eq!(parse("resume 42 fr extra"), None);
    }

    #[test]
    fn refuses_anything_else() {
        assert_eq!(parse(""), None);
        assert_eq!(parse("resume"), None);
        assert_eq!(parse("resume x"), None);
        assert_eq!(parse("resume 1 2"), None);
        assert_eq!(parse("shutdown"), None);
    }
}
