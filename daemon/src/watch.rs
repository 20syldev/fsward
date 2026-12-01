use std::io;
use std::mem::size_of;
use std::time::Duration;

use anyhow::Result;
use aya::maps::{MapData, RingBuf};
use fsward_common::Event;
use tokio::io::unix::AsyncFd;
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal as unix_signal};
use tokio::sync::mpsc::{self, UnboundedSender};

use crate::i18n::Lang;
use crate::state::{Decision, State};
use crate::{ipc, notify, proc, signal};

/// How often a pause is checked for processes that exited without an answer.
const PRUNE_EVERY: Duration = Duration::from_secs(2);

/// How the daemon reacts to a pause.
///
/// `group` also pauses the processes of the same group, `tty` writes a message on their terminals
/// and `notify` shows a desktop notification. After `timeout_s` seconds without an answer (zero
/// never answers), `on_timeout` is applied. `grace_s` is the grace period that a resume gives, and
/// is only used in the messages. With `dry_run` the kernel program stops nothing and the daemon
/// only writes a line in the journal for each event.
pub struct Settings {
    pub group: bool,
    pub tty: bool,
    pub notify: bool,
    pub dry_run: bool,
    pub timeout_s: u64,
    pub on_timeout: Decision,
    pub grace_s: u64,
}

/// Runs the daemon until it is interrupted or asked to stop, then releases every paused process.
///
/// It reads the pause events of the kernel program, answers the clients of the control socket,
/// and applies the answers that come from the notifications and from the timeout.
///
/// # Errors
///
/// Fails when the event buffer cannot be polled or the control socket breaks.
pub async fn serve(
    ring: RingBuf<MapData>,
    listener: UnixListener,
    mut state: State,
    settings: Settings,
) -> Result<()> {
    let (answers, mut inbox) = mpsc::unbounded_channel::<(u64, Decision)>();

    // SAFETY: the ring buffer keeps its descriptor open and the AsyncFd owns it from now on.
    let mut ready = unsafe { AsyncFd::register(ring) }.map_err(io::Error::from)?;
    let mut terminate = unix_signal(SignalKind::terminate())?;
    let mut interrupt = unix_signal(SignalKind::interrupt())?;

    loop {
        tokio::select! {
            guard = ready.readable_mut() => {
                let mut guard = guard?;
                let ring = guard.get_inner_mut();
                while let Some(item) = ring.next() {
                    if item.len() < size_of::<Event>() {
                        eprintln!(
                            "fsward: ignored an event of {} bytes, the kernel program does not match this daemon",
                            item.len()
                        );
                        continue;
                    }

                    // SAFETY: length checked, Event is plain data, and the buffer is not aligned.
                    let event = unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<Event>()) };
                    on_event(&mut state, &settings, &answers, &event);
                }
                guard.clear_ready();
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                log_gone(state.prune());
                if let Err(error) = ipc::handle(stream, &mut state).await {
                    eprintln!("fsward: a client was refused: {error:#}");
                }
            }
            Some((id, decision)) = inbox.recv() => {
                if let Some(incident) = state.decide(id, decision) {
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
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
        }
    }

    state.release_all();
    Ok(())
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
    answers: &UnboundedSender<(u64, Decision)>,
    event: &Event,
) {
    let end = event
        .comm
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(event.comm.len());
    let comm = String::from_utf8_lossy(&event.comm[..end]).into_owned();
    let pid = event.pid;

    if settings.dry_run {
        eprintln!(
            "fsward: dry run: {comm} (pid {pid}, uid {uid}) would have been paused after {count} deletions, {own} of them its own",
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
    let also = Lang::En.also(&others);
    let lang = Lang::of_process(pid);

    let id = state.open(event.uid, comm.clone(), event.count, members.clone());
    eprintln!(
        "fsward: paused {comm} (pid {pid}, uid {uid}) after {count} deletions, {own} of them its own{also}\n        \
         fsward resume {pid}   to let it continue\n        \
         fsward kill {pid}     to stop it for good",
        uid = event.uid,
        count = event.count,
        own = event.own_count,
    );

    if settings.tty {
        notify::tty(&members, &lang.terminal(&comm, pid, event.count));
    }

    if settings.notify {
        let (uid, gid) = proc::owner(pid).unwrap_or((event.uid, event.uid));
        let title = lang.notice_title(&comm);
        let body = lang.notice_body(
            &comm,
            pid,
            event.count,
            &lang.also(&others),
            settings.grace_s,
        );
        let answers = answers.clone();
        let task = tokio::spawn(async move {
            if let Some(decision) = notify::ask(uid, gid, lang, title, body).await {
                let _ = answers.send((id, decision));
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
            let _ = answers.send((id, decision));
        });
        state.attach(id, task);
    }
}
