use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream as BlockingStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::timeout;

use crate::cli::LONGEST_ALLOW;
use crate::i18n::Lang;
use crate::path;
use crate::state::{Decision, State};
use crate::watch::Settings;

/// Returns the path of the control socket inside the runtime directory.
pub fn socket_path(dir: &Path) -> PathBuf {
    dir.join("fsward.sock")
}

/// A request sent to the daemon by the command line.
///
/// `Resume` and `Kill` take a process id and act on the whole pause that contains it. `Allow` takes
/// a number of seconds, and zero ends it.
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Status,
    Resume(u32),
    Kill(u32),
    Allow(u32),
}

/// A request to allow deletions that waits for the user to confirm it on screen.
///
/// `pid` is the process that asked, `reply` is where its answer goes, and `client` closes when that
/// process gives up.
pub struct Asking {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub seconds: u32,
    pub lang: Lang,
    pub client: OwnedReadHalf,
    pub reply: OwnedWriteHalf,
}

/// Parses one line of the protocol: `status`, `resume <pid>`, `kill <pid>` or `allow <seconds>`,
/// optionally followed by the language code of the caller. Without it, the reply is in English.
pub fn parse(line: &str) -> Option<(Request, Lang)> {
    let mut words = line.split_whitespace();
    let request = match words.next()? {
        "status" => Request::Status,
        "resume" => Request::Resume(words.next()?.parse().ok()?),
        "kill" => Request::Kill(words.next()?.parse().ok()?),
        "allow" => Request::Allow(
            words
                .next()?
                .parse()
                .ok()
                .filter(|&seconds| seconds <= LONGEST_ALLOW)?,
        ),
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
/// answered by the user whose processes were paused, or by root. A request to allow deletions is
/// not answered here: it is returned, to be confirmed on screen.
///
/// # Errors
///
/// Fails when the client does not send a line in time or the answer cannot be written.
pub async fn handle(
    stream: UnixStream,
    state: &mut State,
    settings: &Settings,
) -> Result<Option<Asking>> {
    let caller = stream.peer_cred().context("cannot tell who is calling")?;
    let (mut read, mut write) = stream.into_split();
    let mut line = String::new();
    timeout(
        Duration::from_secs(2),
        BufReader::new((&mut read).take(256)).read_line(&mut line),
    )
    .await
    .context("the client sent nothing")??;

    let reply = match parse(&line) {
        None => Lang::En.bad_request().to_owned(),
        Some((Request::Status, lang)) => status(state, settings, caller.uid(), lang),
        Some((Request::Resume(pid), lang)) => {
            answer(state, caller.uid(), pid, Decision::Resume, lang)
        }
        Some((Request::Kill(pid), lang)) => answer(state, caller.uid(), pid, Decision::Kill, lang),
        Some((Request::Allow(seconds), lang)) => {
            let uid = caller.uid();
            if uid == 0 || uid < settings.min_uid {
                lang.not_watched().to_owned()
            } else if seconds == 0 {
                state.cancel_asking(uid);
                state.revoke(uid);
                eprintln!("fsward: deletions of uid {uid} are counted again");
                lang.counted_again().to_owned()
            } else if !settings.notify {
                lang.cannot_ask().to_owned()
            } else if state.is_asking(uid) {
                lang.already_asking().to_owned()
            } else {
                let pid = caller.pid().and_then(|pid| u32::try_from(pid).ok());
                return Ok(Some(Asking {
                    uid,
                    gid: caller.gid(),
                    pid: pid.unwrap_or(0),
                    seconds,
                    lang,
                    client: read,
                    reply: write,
                }));
            }
        }
    };
    send(&mut write, &reply).await?;
    Ok(None)
}

/// Writes the answer to a client and closes the connection. A client that does not read is left.
///
/// # Errors
///
/// Fails when the answer cannot be written in time.
pub async fn send(write: &mut OwnedWriteHalf, reply: &str) -> Result<()> {
    timeout(Duration::from_secs(2), async {
        write.write_all(reply.as_bytes()).await?;
        write.shutdown().await
    })
    .await
    .context("the client did not take its answer")??;
    Ok(())
}

/// Lists the pauses of the caller, or all of them for root, after what is not counted.
fn status(state: &State, settings: &Settings, caller: u32, lang: Lang) -> String {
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
                &lang.last(incident.last.as_deref()),
            )
        })
        .collect();
    let allowed = state
        .allowed_for(caller)
        .map_or_else(String::new, |seconds| lang.status_allowed(seconds));
    let names = path::printable(Path::new(&settings.ignored.join(", ")));
    let head = lang.status_ignored(&names) + &allowed;
    if lines.is_empty() {
        head + lang.nothing_paused()
    } else {
        head + &lines.concat()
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

    // A program of the user can send this request, so it only gives the grace period to root.
    let trusted = caller == 0;
    match state.decide(id, decision, trusted) {
        Some(incident) => {
            let past = match decision {
                Decision::Resume => "resumed",
                Decision::Kill => "killed",
            };
            let (comm, first) = (&incident.comm, incident.pid);
            eprintln!("fsward: {comm} (pid {first}) {past} on request");
            let others = incident.members.len() - 1;
            match decision {
                Decision::Resume if trusted || !state.is_counted(incident.uid) => {
                    lang.resumed(comm, first, others)
                }
                Decision::Resume => lang.resumed(comm, first, others) + lang.still_counted(),
                Decision::Kill => lang.killed(comm, first, others),
            }
        }
        None => lang.already_answered(pid),
    }
}

/// Sends one request to the daemon and returns its reply, waiting at most `patience` for it.
///
/// Returns nothing when no daemon is listening, so that the caller can fall back.
///
/// # Errors
///
/// Fails when the daemon is there but the exchange breaks.
pub fn ask(dir: &Path, request: &str, patience: Duration) -> Result<Option<String>> {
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
    stream.set_read_timeout(Some(patience))?;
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
    fn reads_a_request_to_allow_deletions() {
        assert_eq!(parse("allow 120"), Some((Request::Allow(120), Lang::En)));
        assert_eq!(parse("allow 0 fr"), Some((Request::Allow(0), Lang::Fr)));
        assert_eq!(parse("allow 901"), None);
        assert_eq!(parse("allow"), None);
        assert_eq!(parse("allow -1"), None);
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
