use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use fsward_common::AT_FDCWD;

/// Longest path shown in a notification or on a terminal, in characters.
const SHORT: usize = 80;

/// Returns the full path of a deletion, from the arguments the process gave to the kernel.
///
/// A relative path starts at the directory open as `dfd`, or at the working directory, which are
/// read in `/proc/<pid>`. When that directory cannot be told, the path is returned under `.../`.
/// Returns nothing when the kernel program could not read the path.
///
/// The result is only shown to the user: it is not resolved further, and is a best guess for a
/// process that was not stopped, which may have moved to another directory since.
pub fn deleted(pid: u32, dfd: i32, raw: &[u8]) -> Option<PathBuf> {
    if raw.is_empty() {
        return None;
    }
    let path = Path::new(OsStr::from_bytes(raw));
    if path.is_absolute() {
        return Some(path.to_owned());
    }
    let link = match dfd {
        AT_FDCWD => format!("/proc/{pid}/cwd"),
        _ => format!("/proc/{pid}/fd/{dfd}"),
    };
    let base = fs::read_link(link)
        .ok()
        .filter(|base| base.is_absolute() && !base.as_os_str().as_bytes().ends_with(b" (deleted)"));
    Some(base.unwrap_or_else(|| PathBuf::from("...")).join(path))
}

/// Makes a path safe to print: a file name may hold line breaks and terminal escape sequences,
/// which are written as escapes. Bytes that are not UTF-8 become replacement characters.
pub fn printable(path: &Path) -> String {
    path.to_string_lossy()
        .chars()
        .map(|c| {
            if c.is_control() || is_disguise(c) {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Tells whether a character breaks the line or reorders the text around it, which can disguise a
/// file name.
fn is_disguise(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Keeps the end of a long text, which is the part of a path that tells what it is.
pub fn shortened(text: &str) -> String {
    let length = text.chars().count();
    if length <= SHORT {
        return text.to_owned();
    }
    let end: String = text.chars().skip(length - (SHORT - 3)).collect();
    format!("...{end}")
}

/// Escapes a text for the body of a notification, which reads a little markup.
pub fn markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};

    use fsward_common::AT_FDCWD;

    use super::{deleted, markup, printable, shortened};

    #[test]
    fn keeps_an_absolute_path_whatever_the_descriptor() {
        assert_eq!(deleted(0, 7, b"/a/b"), Some(PathBuf::from("/a/b")));
    }

    #[test]
    fn starts_a_relative_path_at_the_working_directory() {
        let here = std::env::current_dir().unwrap();
        let found = deleted(std::process::id(), AT_FDCWD, b"x/y");
        assert_eq!(found, Some(here.join("x/y")));
    }

    #[test]
    fn starts_a_relative_path_at_an_open_directory() {
        let root = File::open("/usr").unwrap();
        let found = deleted(std::process::id(), root.as_raw_fd(), b"lib");
        assert_eq!(found, Some(PathBuf::from("/usr/lib")));
    }

    #[test]
    fn says_when_the_directory_is_unknown() {
        let found = deleted(std::process::id(), -1, b"name");
        assert_eq!(found, Some(PathBuf::from(".../name")));
    }

    #[test]
    fn gives_nothing_for_a_path_that_was_not_read() {
        assert_eq!(deleted(std::process::id(), AT_FDCWD, b""), None);
    }

    #[test]
    fn escapes_what_would_act_on_a_terminal() {
        let shown = printable(Path::new("/a/\u{1b}[2J\nb\u{202e}c é"));
        assert_eq!(shown, "/a/\\u{1b}[2J\\u{a}b\\u{202e}c é");
    }

    #[test]
    fn keeps_the_end_of_a_long_path() {
        assert_eq!(shortened("/short"), "/short");
        let long = format!("/{}/file", "é".repeat(200));
        let short = shortened(&long);
        assert_eq!(short.chars().count(), 80);
        assert!(short.starts_with("...") && short.ends_with("/file"));
    }

    #[test]
    fn escapes_the_markup_of_a_notification() {
        assert_eq!(markup("<b>&amp</b>"), "&lt;b&gt;&amp;amp&lt;/b&gt;");
    }
}
