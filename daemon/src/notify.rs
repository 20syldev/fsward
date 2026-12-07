use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Stdio;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::i18n::Lang;
use crate::proc::Member;
use crate::state::Decision;

/// A notification on screen, closed when this value is dropped.
///
/// The task that waits for the answer owns it, so the notification goes away when the pause ends
/// by another way (a command, the timeout, the paused processes exiting).
struct Bubble {
    uid: u32,
    gid: u32,
    id: u32,
}

impl Drop for Bubble {
    fn drop(&mut self) {
        let _ = std::process::Command::new("setpriv")
            .args(session(self.uid, self.gid))
            .args([
                "gdbus",
                "call",
                "--session",
                "--timeout",
                "2",
                "--dest",
                "org.freedesktop.Notifications",
                "--object-path",
                "/org/freedesktop/Notifications",
                "--method",
                "org.freedesktop.Notifications.CloseNotification",
            ])
            .arg(self.id.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Shows a desktop notification with a Resume and a Kill button to the user who owns the paused
/// processes, and returns the button that was pressed.
///
/// Returns nothing when there is no session bus, when `notify-send` fails or when the notification
/// is closed without a choice. If the buttons are not supported, a plain notification is shown
/// instead. The notification is closed when the returned future is dropped.
pub async fn ask(uid: u32, gid: u32, lang: Lang, title: String, body: String) -> Option<Decision> {
    let body = literal(&body);
    let buttons = [
        ("resume", lang.resume_button()),
        ("kill", lang.kill_button()),
    ];
    match choose(uid, gid, &title, &body, buttons).await {
        Ok(Some(key)) if key == "resume" => Some(Decision::Resume),
        Ok(Some(key)) if key == "kill" => Some(Decision::Kill),
        Ok(_) => None,
        Err(Failure::NoButtons) => {
            let _ = command(uid, gid)
                .args(["--urgency=critical", "--icon=dialog-warning"])
                .arg(&title)
                .arg(&body)
                .output()
                .await;
            None
        }
        Err(Failure::NoSession) => None,
    }
}

/// Asks the user to confirm on screen, with a Refuse and an Allow button.
///
/// Only a press on Allow returns true: no session bus, a failure, a closed notification and a
/// dropped future all mean no.
pub async fn confirm(uid: u32, gid: u32, lang: Lang, title: String, body: String) -> bool {
    let buttons = [
        ("refuse", lang.refuse_button()),
        ("allow", lang.allow_button()),
    ];
    matches!(
        choose(uid, gid, &title, &literal(&body), buttons).await,
        Ok(Some(key)) if key == "allow"
    )
}

/// Why a notification with buttons gave no answer.
enum Failure {
    /// There is no session bus, or nothing could be started.
    NoSession,
    /// `notify-send` failed, which is what happens when it cannot show buttons.
    NoButtons,
}

/// Shows a notification with two buttons, each a key and a label, and returns the key pressed.
async fn choose(
    uid: u32,
    gid: u32,
    title: &str,
    body: &str,
    buttons: [(&str, &str); 2],
) -> Result<Option<String>, Failure> {
    if !fs::exists(format!("/run/user/{uid}/bus")).unwrap_or(false) {
        return Err(Failure::NoSession);
    }
    let mut child = command(uid, gid)
        .args(["--urgency=critical", "--icon=dialog-warning"])
        .args(buttons.map(|(key, label)| format!("--action={key}={label}")))
        .arg(title)
        .arg(body)
        .spawn()
        .map_err(|_| Failure::NoSession)?;
    let stdout = child.stdout.take().ok_or(Failure::NoSession)?;
    let mut lines = BufReader::new(stdout).lines();

    let id = lines.next_line().await.ok().flatten();
    let _bubble = id
        .and_then(|id| id.trim().parse().ok())
        .map(|id| Bubble { uid, gid, id });
    let answer = lines.next_line().await.ok().flatten();

    let status = child.wait().await.map_err(|_| Failure::NoSession)?;
    if !status.success() {
        return Err(Failure::NoButtons);
    }
    Ok(answer.map(|key| key.trim().to_owned()))
}

/// Prepares a text for the body argument of `notify-send`, which decodes backslash escapes.
///
/// A file name such as `a\256` would otherwise make it crash without showing anything.
fn literal(body: &str) -> String {
    body.replace('\\', r"\\")
}

/// Returns the `setpriv` arguments that run what follows as a user, on that user's session bus.
///
/// The capabilities of the daemon are dropped: they would otherwise follow the change of user,
/// since the daemon is not root.
fn session(uid: u32, gid: u32) -> Vec<String> {
    vec![
        format!("--reuid={uid}"),
        format!("--regid={gid}"),
        "--clear-groups".to_owned(),
        "--inh-caps=-all".to_owned(),
        "--ambient-caps=-all".to_owned(),
        "env".to_owned(),
        format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"),
        format!("XDG_RUNTIME_DIR=/run/user/{uid}"),
    ]
}

/// Builds the `notify-send` command that runs as a user on that user's session bus.
///
/// `stdbuf` makes it print the notification id as soon as it is shown, not when it exits. The
/// child dies with the task, so an answer given elsewhere stops it.
fn command(uid: u32, gid: u32) -> Command {
    let mut command = Command::new("setpriv");
    command
        .args(session(uid, gid))
        .args([
            "stdbuf",
            "-oL",
            "notify-send",
            "--app-name=fsward",
            "--wait",
            "--print-id",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true);
    command
}

/// Writes a message on the terminals that the paused processes are attached to.
///
/// Only pseudo terminals are written to, without blocking, and each one once. A program that
/// draws on the whole terminal can show the message in the middle of its screen.
pub fn tty(members: &[Member], text: &str) {
    let mut seen = HashSet::new();
    for member in members {
        for fd in [2, 1, 0] {
            let Ok(target) = fs::read_link(format!("/proc/{}/fd/{fd}", member.pid)) else {
                continue;
            };
            if !target.starts_with("/dev/pts/") || !seen.insert(target.clone()) {
                continue;
            }
            let terminal = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(&target);
            if let Ok(mut terminal) = terminal {
                let _ = terminal.write_all(text.as_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{literal, session};

    #[test]
    fn drops_the_capabilities_before_running_anything_as_the_user() {
        let arguments = session(1000, 1000);
        let program = arguments.iter().position(|a| a == "env").unwrap();
        for option in ["--inh-caps=-all", "--ambient-caps=-all"] {
            assert!(arguments[..program].iter().any(|a| a == option));
        }
    }

    #[test]
    fn keeps_notify_send_from_decoding_backslashes() {
        assert_eq!(literal(r"a\256\n"), r"a\\256\\n");
        assert_eq!(literal("two\nlines"), "two\nlines");
    }
}
