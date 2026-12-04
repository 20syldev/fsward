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

    /// Body of the notification. `also` comes from [`Lang::also`].
    pub fn notice_body(self, comm: &str, pid: u32, count: u32, also: &str, grace_s: u64) -> String {
        match self {
            Self::En => format!(
                "{comm} (pid {pid}) deleted {count} files in one window.{also}\n\
                 Resume lets you delete freely for {grace_s} s."
            ),
            Self::Fr => format!(
                "{comm} (pid {pid}) a supprimé {count} fichiers en une fenêtre.{also}\n\
                 Reprendre vous laisse supprimer librement pendant {grace_s} s."
            ),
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
    pub fn terminal(self, comm: &str, pid: u32, count: u32) -> String {
        match self {
            Self::En => format!(
                "\r\nfsward: paused {comm} (pid {pid}) after {count} deletions.\r\n\
                 fsward resume {pid}   or   fsward kill {pid}\r\n"
            ),
            Self::Fr => format!(
                "\r\nfsward : {comm} (pid {pid}) figé après {count} suppressions.\r\n\
                 fsward resume {pid}   ou   fsward kill {pid}\r\n"
            ),
        }
    }

    /// One line of `status`.
    pub fn status_line(self, comm: &str, pid: u32, seconds: u64, count: u32, pids: &str) -> String {
        match self {
            Self::En => format!(
                "{comm} (pid {pid}) paused {seconds}s ago after {count} deletions, processes: {pids}\n"
            ),
            Self::Fr => format!(
                "{comm} (pid {pid}) figé il y a {seconds} s après {count} suppressions, processus : {pids}\n"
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
            Self::En => "error: expected `status`, `resume <pid>` or `kill <pid>`\n",
            Self::Fr => "error: attendu : `status`, `resume <pid>` ou `kill <pid>`\n",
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
