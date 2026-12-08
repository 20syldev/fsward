use std::io;
use std::mem::{offset_of, size_of};
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use aya::Ebpf;
use aya::maps::{MapData, RingBuf};
use fsward_common::{Event, PATH_CAP};
use tokio::io::AsyncReadExt;
use tokio::io::unix::AsyncFd;
use tokio::net::UnixListener;
use tokio::net::unix::OwnedReadHalf;
use tokio::signal::unix::{SignalKind, signal as unix_signal};
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::time::timeout;

use crate::i18n::Lang;
use crate::ipc::Asking;
use crate::state::{Decision, State};
use crate::{ipc, notify, path, proc, signal};

/// How often a pause is checked for processes that exited without an answer.
const PRUNE_EVERY: Duration = Duration::from_secs(2);

/// How long a confirmation waits on screen before it counts as a refusal.
pub const CONFIRM_WITHIN: Duration = Duration::from_secs(60);

/// Smallest event that can be handled: everything before the path, which older kernel programs
/// did not send.
const SHORTEST_EVENT: usize = offset_of!(Event, dfd);

/// The answer to a pause: which one, what to do, and whether the user clicked it.
type Answer = (u64, Decision, bool);

/// How the daemon reacts to a pause.
///
/// Users below `min_uid` are not watched, so they have nothing to allow. `group` also pauses the processes of the same group, `tty` writes a message on their terminals
/// and `notify` shows a desktop notification. After `timeout_s` seconds without an answer (zero
/// never answers), `on_timeout` is applied. `grace_s` is the grace period that the Resume button
/// gives, and is only used in the messages. With `dry_run` the kernel program stops nothing and the daemon
/// only writes a line in the journal for each event. `ignored` holds the names of the directories
/// whose content the kernel program does not count, only for `status` to tell.
pub struct Settings {
    pub min_uid: u32,
    pub group: bool,
    pub tty: bool,
    pub notify: bool,
    pub dry_run: bool,
    pub timeout_s: u64,
    pub on_timeout: Decision,
    pub grace_s: u64,
    pub ignored: Vec<String>,
}

/// Runs the daemon until it is interrupted or asked to stop, then releases every paused process.
///
/// It reads the pause events of the kernel program, answers the clients of the control socket,
/// and applies the answers that come from the notifications and from the timeout. `ebpf` keeps the
/// kernel program attached: it is dropped before the processes continue, after an error too.
///
/// # Errors
///
/// Fails when the event buffer cannot be polled or the control socket breaks.
pub async fn serve(
    ebpf: Ebpf,
    ring: RingBuf<MapData>,
    listener: UnixListener,
    mut state: State,
    settings: Settings,
) -> Result<()> {
    let (answers, mut inbox) = mpsc::unbounded_channel::<Answer>();
    let (confirmations, mut confirmed) = mpsc::unbounded_channel::<(Asking, Option<bool>)>();

    // SAFETY: the ring buffer keeps its descriptor open and the AsyncFd owns it from now on.
    let mut ready = unsafe { AsyncFd::register(ring) }.map_err(io::Error::from)?;
    let mut terminate = unix_signal(SignalKind::terminate())?;
    let mut interrupt = unix_signal(SignalKind::interrupt())?;

    let result = loop {
        tokio::select! {
            guard = ready.readable_mut() => {
                let mut guard = match guard {
                    Ok(guard) => guard,
                    Err(error) => break Err(error.into()),
                };
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    let Some(event) = read_event(&item) else {
                        eprintln!(
                            "fsward: ignored an event of {} bytes, the kernel program does not match this daemon",
                            item.len()
                        );
                        continue;
                    };
                    on_event(&mut state, &settings, &answers, &event);
                }
                guard.clear_ready();
            }
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) => break Err(error.into()),
                };
                log_gone(state.prune());
                match ipc::handle(stream, &mut state, &settings).await {
                    Ok(Some(asking)) => confirm(&mut state, &confirmations, asking),
                    Ok(None) => {}
                    Err(error) => eprintln!("fsward: a client was refused: {error:#}"),
                }
            }
            Some((asking, accepted)) = confirmed.recv() => {
                conclude(&mut state, asking, accepted).await;
            }
            Some((id, decision, clicked)) = inbox.recv() => {
                if let Some(incident) = state.decide(id, decision, clicked) {
                    eprintln!(
                        "fsward: {} (pid {}) {}",
                        incident.comm,
                        incident.pid,
                        match decision {
                            Decision::Resume => "resumed",
                            Decision::Kill => "killed",
                        }
                    );
                }
            }
            _ = tokio::time::sleep(PRUNE_EVERY), if state.has_incidents() => {
                log_gone(state.prune());
            }
            _ = interrupt.recv() => break Ok(()),
            _ = terminate.recv() => break Ok(()),
        }
    };

    // Detached first: a process that continues would reach the threshold and be paused again.
    drop(ebpf);

    // A pause whose event was not read yet is not in the state. A dry run paused nothing.
    if !settings.dry_run {
        while let Some(item) = ready.get_mut().next() {
            if let Some(event) = read_event(&item) {
                // Fails when the process is gone, which leaves nothing to continue.
                let _ = signal::resume(event.pid);
            }
        }
    }
    state.release_all();
    result
}

/// Shows the confirmation of an allow, in a task of its own so that the daemon keeps watching.
///
/// The notification goes away when the command that asked is interrupted.
fn confirm(
    state: &mut State,
    answers: &UnboundedSender<(Asking, Option<bool>)>,
    mut asking: Asking,
) {
    let (uid, seconds) = (asking.uid, asking.seconds);
    let from = proc::ancestry(asking.pid).join(" < ");
    let from = path::printable(Path::new(&from));
    eprintln!("fsward: uid {uid} asks to allow deletions for {seconds} s, from {from}");

    let lang = asking.lang;
    let title = lang.allow_title().to_owned();
    let body = lang.allow_body(&lang.duration(seconds.into()), &path::markup(&from));

    let answers = answers.clone();
    let task = tokio::spawn(async move {
        let answer = notify::confirm(asking.uid, asking.gid, lang, title, body);
        let accepted = tokio::select! {
            accepted = timeout(CONFIRM_WITHIN, answer) => Some(accepted.unwrap_or(false)),
            () = left(&mut asking.client) => None,
        };
        let _ = answers.send((asking, accepted));
    });
    state.asking(uid, task);
}

/// Waits until a client closes its side of the connection: it has nothing more to send.
async fn left(client: &mut OwnedReadHalf) {
    let mut ignored = [0; 64];
    while client.read(&mut ignored).await.is_ok_and(|read| read > 0) {}
}

/// Applies the answer to a confirmation and tells the process that asked. There is no answer when
/// that process left before the user chose.
async fn conclude(state: &mut State, mut asking: Asking, accepted: Option<bool>) {
    let (uid, seconds, lang) = (asking.uid, asking.seconds, asking.lang);
    let expected = state.answered(uid);
    let Some(accepted) = accepted else {
        eprintln!("fsward: the allow of uid {uid} was given up");
        return;
    };
    let reply = if expected && accepted {
        state.allow(uid, seconds);
        eprintln!("fsward: deletions of uid {uid} are not counted for {seconds} s");
        lang.allowed(&lang.duration(seconds.into()))
    } else {
        eprintln!("fsward: the allow of uid {uid} was not confirmed");
        lang.not_confirmed().to_owned()
    };
    if let Err(error) = ipc::send(&mut asking.reply, &reply).await {
        eprintln!("fsward: cannot answer an allow: {error:#}");
    }
}

/// Indents the lines that follow the first one of an entry of the journal.
fn indented(text: &str) -> String {
    text.replace('\n', "\n        ")
}

/// Reads an event of the kernel program, or nothing when it is too short to be one.
///
/// An older program sends no path: what it does not send stays at zero, so that the process it
/// stopped is still handled.
fn read_event(bytes: &[u8]) -> Option<Event> {
    if bytes.len() < SHORTEST_EVENT {
        return None;
    }

    // SAFETY: Event is plain data, for which all zeroes is a value.
    let mut event: Event = unsafe { std::mem::zeroed() };
    let length = bytes.len().min(size_of::<Event>());

    // SAFETY: both sides hold at least `length` bytes and do not overlap.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), (&raw mut event).cast::<u8>(), length);
    }
    Some(event)
}

/// Writes a line in the journal for each pause that ended because its processes exited.
fn log_gone(gone: Vec<(String, u32)>) {
    for (comm, pid) in gone {
        eprintln!("fsward: {comm} (pid {pid}) is gone, nothing is left to resume");
    }
}

/// Handles one pause event: pauses the rest of the group, records the pause and tells the user.
fn on_event(
    state: &mut State,
    settings: &Settings,
    answers: &UnboundedSender<Answer>,
    event: &Event,
) {
    let end = event
        .comm
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(event.comm.len());
    let comm = String::from_utf8_lossy(&event.comm[..end]).into_owned();
    let pid = event.pid;

    // Read first, while the directory descriptor of the process is most likely still the same.
    let raw = &event.path[..(event.path_len as usize).min(PATH_CAP)];
    let last = path::deleted(pid, event.dfd, raw).map(|found| path::printable(&found));

    if settings.dry_run {
        eprintln!(
            "fsward: dry run: {comm} (pid {pid}, uid {uid}) would have been paused after {count} deletions, {own} of them its own{last}",
            last = indented(&Lang::En.last(last.as_deref())),
            uid = event.uid,
            count = event.count,
            own = event.own_count,
        );
        return;
    }

    // The kernel program can report a process twice (two CPUs reach the threshold together).
    if state.find(pid).is_some() {
        return;
    }

    let members = if settings.group {
        proc::group(pid, event.uid)
    } else {
        proc::member(pid).into_iter().collect()
    };
    if members.is_empty() {
        eprintln!("fsward: {comm} (pid {pid}) was paused and has already exited");
        return;
    }

    // The kernel program stopped the first one. The others are stopped here, a moment later.
    for member in members.iter().filter(|member| member.pid != pid) {
        signal::to_member(*member, libc::SIGSTOP);
    }
    let others: Vec<String> = members
        .iter()
        .skip(1)
        .map(|member| format!("{} (pid {})", proc::comm(member.pid), member.pid))
        .collect();

    // The journal is in English, the texts for the user follow the language of the paused process.
    let also = indented(&Lang::En.also(&others));
    let lang = Lang::of_process(pid);

    let short = last.as_deref().map(path::shortened);
    let id = state.open(
        event.uid,
        comm.clone(),
        event.count,
        members.clone(),
        last.clone(),
    );
    eprintln!(
        "fsward: paused {comm} (pid {pid}, uid {uid}) after {count} deletions, {own} of them its own{deletion}{also}\n        \
         fsward resume {pid}   to let it continue\n        \
         fsward kill {pid}     to stop it for good",
        uid = event.uid,
        count = event.count,
        own = event.own_count,
        deletion = indented(&Lang::En.last(last.as_deref())),
    );

    if settings.tty {
        let text = lang.terminal(&comm, pid, event.count, short.as_deref());
        notify::tty(&members, &text);
    }

    if settings.notify {
        let (uid, gid) = proc::owner(pid).unwrap_or((event.uid, event.uid));
        let title = lang.notice_title(&comm);
        let body = lang.notice_body(
            &comm,
            pid,
            event.count,
            &format!(
                "{}{}",
                lang.last(short.as_deref().map(path::markup).as_deref()),
                lang.also(&others)
            ),
            settings.grace_s,
        );
        let answers = answers.clone();
        let task = tokio::spawn(async move {
            if let Some(decision) = notify::ask(uid, gid, lang, title, body).await {
                let _ = answers.send((id, decision, true));
            }
        });
        state.attach(id, task);
    }

    if settings.timeout_s > 0 {
        let answers = answers.clone();
        let wait = Duration::from_secs(settings.timeout_s);
        let decision = settings.on_timeout;
        let task = tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            let _ = answers.send((id, decision, false));
        });
        state.attach(id, task);
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use fsward_common::Event;

    use super::{SHORTEST_EVENT, read_event};

    #[test]
    fn reads_the_event_of_an_older_program_without_a_path() {
        let mut bytes = vec![0_u8; SHORTEST_EVENT];
        bytes[0] = 42;
        let event = read_event(&bytes).unwrap();
        assert_eq!((event.pid, event.path_len), (42, 0));
    }

    #[test]
    fn refuses_a_truncated_event_and_ignores_what_follows_a_whole_one() {
        assert!(read_event(&[0; SHORTEST_EVENT - 1]).is_none());
        assert!(read_event(&vec![0; size_of::<Event>() + 8]).is_some());
    }
}
