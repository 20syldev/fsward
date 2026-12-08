use std::env;
use std::fs;

/// Language of the texts shown to the user: the notification, the message on the terminal and
/// the replies of `status`, `resume` and `kill`. Logs and errors stay in English, which is also
/// the default language.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lang {
    #[default]
    En,
    Fr,
}

impl Lang {
    /// Returns the code sent on the control socket.
    pub fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Fr => "fr",
        }
    }

    /// Reads a language code or a locale name such as `fr` or `fr_FR.UTF-8`.
    ///
    /// Any other language, `C` and `POSIX` give English.
    pub fn from_code(code: &str) -> Self {
        if code
            .get(..2)
            .is_some_and(|start| start.eq_ignore_ascii_case("fr"))
        {
            Self::Fr
        } else {
            Self::En
        }
    }

    /// Picks the language from `FSWARD_LANG`, then from the first locale variable that is set
    /// among `LC_ALL`, `LC_MESSAGES` and `LANG`, as the C library does.
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Self {
        ["FSWARD_LANG", "LC_ALL", "LC_MESSAGES", "LANG"]
            .into_iter()
            .find_map(|key| get(key).filter(|value| !value.is_empty()))
            .map_or(Self::En, |value| Self::from_code(&value))
    }

    /// Returns the language of the current process, for the command line.
    pub fn current() -> Self {
        Self::from_vars(|key| env::var(key).ok())
    }

    /// Keeps the language for a terminal, and gives English to a pipe or a file such as the log.
    pub fn for_output(self, is_terminal: bool) -> Self {
        if is_terminal { self } else { Self::En }
    }

    /// Returns the language to use for a process of another user, for the notification.
    ///
    /// `FSWARD_LANG` in the environment of the daemon forces the language. Otherwise the locale
    /// of the process itself decides, which the daemon can read because it runs as root.
    pub fn of_process(pid: u32) -> Self {
        if let Ok(forced) = env::var("FSWARD_LANG")
            && !forced.is_empty()
        {
            return Self::from_code(&forced);
        }
        let Ok(raw) = fs::read(format!("/proc/{pid}/environ")) else {
            return Self::En;
        };
        Self::from_vars(|key| {
            raw.split(|&byte| byte == 0).find_map(|entry| {
                let entry = std::str::from_utf8(entry).ok()?;
                entry
                    .strip_prefix(key)?
                    .strip_prefix('=')
                    .map(str::to_owned)
            })
        })
    }

    /// Label of the Resume button.
    pub fn resume_button(self) -> &'static str {
        match self {
            Self::En => "Resume",
            Self::Fr => "Reprendre",
        }
    }

    /// Label of the Kill button.
    pub fn kill_button(self) -> &'static str {
        match self {
            Self::En => "Kill",
            Self::Fr => "Tuer",
        }
    }

    /// Title of the notification.
    pub fn notice_title(self, comm: &str) -> String {
        match self {
            Self::En => format!("fsward paused {comm}"),
            Self::Fr => format!("fsward a figé {comm}"),
        }
    }

    /// Body of the notification. `details` comes from [`Lang::last`] and [`Lang::also`].
    pub fn notice_body(
        self,
        comm: &str,
        pid: u32,
        count: u32,
        details: &str,
        grace_s: u64,
    ) -> String {
        match self {
            Self::En => format!(
                "{comm} (pid {pid}) deleted {count} files in one window.{details}\n\
                 Resume lets you delete freely for {grace_s} s."
            ),
            Self::Fr => format!(
                "{comm} (pid {pid}) a supprimé {count} fichiers en une fenêtre.{details}\n\
                 Reprendre vous laisse supprimer librement pendant {grace_s} s."
            ),
        }
    }

    /// The file of the deletion that reached the threshold, or nothing when it is unknown.
    ///
    /// Starts with a line break, so that it can follow a sentence.
    pub fn last(self, path: Option<&str>) -> String {
        match (self, path) {
            (_, None) => String::new(),
            (Self::En, Some(path)) => format!("\nLast deletion: {path}"),
            (Self::Fr, Some(path)) => format!("\nDernière suppression : {path}"),
        }
    }

    /// The other processes paused with the first one, or nothing when there are none.
    ///
    /// Starts with a line break, so that it can follow a sentence.
    pub fn also(self, others: &[String]) -> String {
        if others.is_empty() {
            return String::new();
        }
        let list = others.join(", ");
        match self {
            Self::En => format!("\nAlso paused: {list}"),
            Self::Fr => format!("\nAussi figés : {list}"),
        }
    }

    /// Message written on the terminal of the paused processes.
    pub fn terminal(self, comm: &str, pid: u32, count: u32, path: Option<&str>) -> String {
        let last = self.last(path).replace('\n', "\r\n");
        match self {
            Self::En => format!(
                "\r\nfsward: paused {comm} (pid {pid}) after {count} deletions.{last}\r\n\
                 fsward resume {pid}   or   fsward kill {pid}\r\n"
            ),
            Self::Fr => format!(
                "\r\nfsward : {comm} (pid {pid}) figé après {count} suppressions.{last}\r\n\
                 fsward resume {pid}   ou   fsward kill {pid}\r\n"
            ),
        }
    }

    /// One line of `status`.
    pub fn status_line(
        self,
        comm: &str,
        pid: u32,
        seconds: u64,
        count: u32,
        pids: &str,
        last: &str,
    ) -> String {
        let last = last.replace('\n', "\n    ");
        match self {
            Self::En => format!(
                "{comm} (pid {pid}) paused {seconds}s ago after {count} deletions, processes: {pids}{last}\n"
            ),
            Self::Fr => format!(
                "{comm} (pid {pid}) figé il y a {seconds} s après {count} suppressions, processus : {pids}{last}\n"
            ),
        }
    }

    /// Reply of `status` when nothing is paused.
    pub fn nothing_paused(self) -> &'static str {
        match self {
            Self::En => "nothing is paused\n",
            Self::Fr => "rien n'est figé\n",
        }
    }

    /// Reply to a resume.
    pub fn resumed(self, comm: &str, pid: u32, others: usize) -> String {
        match self {
            Self::En => format!("resumed {comm} (pid {pid}) and {others} other process(es)\n"),
            Self::Fr => format!("{comm} (pid {pid}) repris, avec {others} autre(s) processus\n"),
        }
    }

    /// What follows the reply to a resume that gives no grace period.
    pub fn still_counted(self) -> &'static str {
        match self {
            Self::En => {
                "still counted: for a large cleanup, use `fsward allow 2m` first,\n\
                 or without notifications `sudo fsward resume <pid>` at the next pause\n"
            }
            Self::Fr => {
                "toujours compté : pour un gros nettoyage, `fsward allow 2m` d'abord,\n\
                 ou sans notifications `sudo fsward resume <pid>` à la prochaine pause\n"
            }
        }
    }

    /// Reply to a kill.
    pub fn killed(self, comm: &str, pid: u32, others: usize) -> String {
        match self {
            Self::En => format!("killed {comm} (pid {pid}) and {others} other process(es)\n"),
            Self::Fr => format!("{comm} (pid {pid}) tué, avec {others} autre(s) processus\n"),
        }
    }

    /// Error reply for a request that is not understood. Errors start with `error: `.
    pub fn bad_request(self) -> &'static str {
        match self {
            Self::En => "error: expected `status`, `resume <pid>`, `kill <pid>` or `allow <s>`\n",
            Self::Fr => "error: attendu : `status`, `resume <pid>`, `kill <pid>` ou `allow <s>`\n",
        }
    }

    /// Error reply for a process that fsward did not pause.
    pub fn not_paused(self, pid: u32) -> String {
        match self {
            Self::En => format!("error: {pid} is not paused by fsward\n"),
            Self::Fr => format!("error: {pid} n'est pas figé par fsward\n"),
        }
    }

    /// Error reply for a process of another user.
    pub fn other_user(self) -> &'static str {
        match self {
            Self::En => "error: that process belongs to another user\n",
            Self::Fr => "error: ce processus appartient à un autre utilisateur\n",
        }
    }

    /// Error reply for a pause that was answered in the meantime.
    pub fn already_answered(self, pid: u32) -> String {
        match self {
            Self::En => format!("error: {pid} was already answered\n"),
            Self::Fr => format!("error: {pid} a déjà reçu une réponse\n"),
        }
    }

    /// A length of time, such as `90 s` written as `1 min 30 s`.
    pub fn duration(self, seconds: u64) -> String {
        match (seconds / 60, seconds % 60) {
            (0, rest) => format!("{rest} s"),
            (minutes, 0) => format!("{minutes} min"),
            (minutes, rest) => format!("{minutes} min {rest} s"),
        }
    }

    /// Label of the button that confirms an allow.
    pub fn allow_button(self) -> &'static str {
        match self {
            Self::En => "Allow",
            Self::Fr => "Autoriser",
        }
    }

    /// Label of the button that refuses an allow.
    pub fn refuse_button(self) -> &'static str {
        match self {
            Self::En => "Refuse",
            Self::Fr => "Refuser",
        }
    }

    /// Title of the confirmation of an allow.
    pub fn allow_title(self) -> &'static str {
        match self {
            Self::En => "fsward: allow deletions?",
            Self::Fr => "fsward : autoriser les suppressions ?",
        }
    }

    /// Body of the confirmation. `from` names the programs that asked, the closest first.
    pub fn allow_body(self, duration: &str, from: &str) -> String {
        match self {
            Self::En => format!(
                "For {duration}, nothing you delete is counted, whatever program deletes it.\n\
                 Asked from: {from}"
            ),
            Self::Fr => format!(
                "Pendant {duration}, rien de ce que vous supprimez n'est compté, quel que soit le \
                 programme.\nDemandé depuis : {from}"
            ),
        }
    }

    /// What `allow` prints while the confirmation is on screen.
    pub fn confirm_on_screen(self) -> &'static str {
        match self {
            Self::En => "fsward: confirm in the notification on your screen",
            Self::Fr => "fsward : confirmez dans la notification à l'écran",
        }
    }

    /// Reply to a confirmed allow.
    pub fn allowed(self, duration: &str) -> String {
        match self {
            Self::En => format!("your deletions are not counted for {duration}\n"),
            Self::Fr => format!("vos suppressions ne sont pas comptées pendant {duration}\n"),
        }
    }

    /// Reply to `allow off`.
    pub fn counted_again(self) -> &'static str {
        match self {
            Self::En => "your deletions are counted again\n",
            Self::Fr => "vos suppressions sont de nouveau comptées\n",
        }
    }

    /// The line of `status` that names the ignored directories, or nothing when there are none.
    pub fn status_ignored(self, names: &str) -> String {
        match self {
            _ if names.is_empty() => String::new(),
            Self::En => format!("deletions are not counted inside directories named: {names}\n"),
            Self::Fr => {
                format!("suppressions non comptées dans les dossiers nommés : {names}\n")
            }
        }
    }

    /// The line of `status` while an allow runs.
    pub fn status_allowed(self, seconds: u64) -> String {
        let left = self.duration(seconds);
        match self {
            Self::En => format!("deletions are allowed for {left} more (`fsward allow off`)\n"),
            Self::Fr => format!("suppressions autorisées encore {left} (`fsward allow off`)\n"),
        }
    }

    /// Error reply when the confirmation was refused, closed or left unanswered.
    pub fn not_confirmed(self) -> &'static str {
        match self {
            Self::En => "error: not confirmed on screen, your deletions are still counted\n",
            Self::Fr => "error: pas confirmé à l'écran, vos suppressions restent comptées\n",
        }
    }

    /// Error reply while another confirmation is on screen.
    pub fn already_asking(self) -> &'static str {
        match self {
            Self::En => "error: a confirmation is already on screen\n",
            Self::Fr => "error: une confirmation est déjà à l'écran\n",
        }
    }

    /// Error reply when the daemon shows no notification.
    pub fn cannot_ask(self) -> &'static str {
        match self {
            Self::En => "error: the daemon runs with --no-notify, it cannot ask you to confirm\n",
            Self::Fr => "error: le démon tourne avec --no-notify, il ne peut pas demander\n",
        }
    }

    /// Error reply to a user whose deletions are never counted, such as root.
    pub fn not_watched(self) -> &'static str {
        match self {
            Self::En => "error: this user is not watched, run it as yourself without sudo\n",
            Self::Fr => "error: cet utilisateur n'est pas surveillé, lancez sans sudo\n",
        }
    }

    /// Error of `allow` when the daemon closes without a reply.
    pub fn no_answer(self) -> &'static str {
        match self {
            Self::En => "the daemon gave no answer, your deletions are still counted",
            Self::Fr => "le démon n'a pas répondu, vos suppressions restent comptées",
        }
    }

    /// Message of `fsward release`.
    pub fn released(self, count: usize) -> String {
        match self {
            Self::En => format!("released {count} process(es)"),
            Self::Fr => format!("{count} processus relâché(s)"),
        }
    }

    /// Warning when `resume` or `kill` falls back to a direct signal.
    pub fn no_daemon_signalling(self) -> &'static str {
        match self {
            Self::En => "fsward: no daemon is running here, signalling the process directly",
            Self::Fr => "fsward : aucun démon ici, le signal est envoyé directement au processus",
        }
    }

    /// Error of `status` when no daemon answers.
    pub fn no_daemon(self, dir: &str) -> String {
        match self {
            Self::En => format!("no daemon is running (looked in {dir})"),
            Self::Fr => format!("aucun démon en cours (cherché dans {dir})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Lang;

    fn vars<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn keeps_english_outside_a_terminal() {
        assert_eq!(Lang::Fr.for_output(true), Lang::Fr);
        assert_eq!(Lang::Fr.for_output(false), Lang::En);
        assert_eq!(Lang::En.for_output(false), Lang::En);
    }

    #[test]
    fn reads_locale_names() {
        assert_eq!(Lang::from_code("fr"), Lang::Fr);
        assert_eq!(Lang::from_code("fr_FR.UTF-8"), Lang::Fr);
        assert_eq!(Lang::from_code("en_US.UTF-8"), Lang::En);
        assert_eq!(Lang::from_code("C"), Lang::En);
        assert_eq!(Lang::from_code("é"), Lang::En);
    }

    #[test]
    fn follows_the_order_of_the_locale_variables() {
        assert_eq!(Lang::from_vars(vars(&[])), Lang::En);
        assert_eq!(Lang::from_vars(vars(&[("LANG", "fr_FR.UTF-8")])), Lang::Fr);
        assert_eq!(
            Lang::from_vars(vars(&[("LANG", "fr_FR.UTF-8"), ("LC_ALL", "C")])),
            Lang::En
        );
        assert_eq!(
            Lang::from_vars(vars(&[("LC_ALL", ""), ("LANG", "fr_FR.UTF-8")])),
            Lang::Fr
        );
        assert_eq!(
            Lang::from_vars(vars(&[("FSWARD_LANG", "en"), ("LANG", "fr_FR.UTF-8")])),
            Lang::En
        );
    }

    #[test]
    fn writes_a_length_of_time() {
        assert_eq!(Lang::En.duration(45), "45 s");
        assert_eq!(Lang::Fr.duration(120), "2 min");
        assert_eq!(Lang::En.duration(90), "1 min 30 s");
    }

    #[test]
    fn shows_the_last_deletion_when_it_is_known() {
        assert_eq!(Lang::En.last(None), "");
        assert_eq!(Lang::En.last(Some("/a/b")), "\nLast deletion: /a/b");
        assert!(
            Lang::Fr
                .terminal("rm", 1, 1000, Some("/a/b"))
                .contains("suppressions.\r\nDernière suppression : /a/b\r\n")
        );
        let last = Lang::En.last(Some("/a/b"));
        assert!(
            Lang::En
                .status_line("rm", 1, 2, 1000, "1", &last)
                .ends_with("processes: 1\n    Last deletion: /a/b\n")
        );
    }

    #[test]
    fn names_the_ignored_directories_only_when_there_are_some() {
        assert_eq!(Lang::En.status_ignored(""), "");
        assert_eq!(Lang::Fr.status_ignored(""), "");
        assert_eq!(
            Lang::En.status_ignored("dist, .next"),
            "deletions are not counted inside directories named: dist, .next\n"
        );
        assert!(Lang::Fr.status_ignored("dist").ends_with("nommés : dist\n"));
    }

    #[test]
    fn lists_the_other_paused_processes() {
        assert_eq!(Lang::En.also(&[]), "");
        let others = vec!["find (pid 1)".to_owned(), "xargs (pid 2)".to_owned()];
        assert_eq!(
            Lang::En.also(&others),
            "\nAlso paused: find (pid 1), xargs (pid 2)"
        );
        assert!(Lang::Fr.also(&others).starts_with("\nAussi figés"));
    }
}
