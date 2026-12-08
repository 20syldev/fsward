#![cfg_attr(not(feature = "user"), no_std)]

/// Index of the single entry of the CONFIG map.
pub const CONFIG_KEY: u32 = 0;

/// Signal sent by the kernel program to the process that crosses the threshold (SIGSTOP).
pub const PAUSE_SIGNAL: u32 = 19;

/// Size of the path buffer of an event (PATH_MAX, NUL included).
pub const PATH_CAP: usize = 4096;

/// Directory file descriptor that means "the working directory" (AT_FDCWD).
pub const AT_FDCWD: i32 = -100;

/// Index of the single entry of the WALK map.
pub const WALK_KEY: u32 = 0;

/// Size of a key of the IGNORED map: a directory name of at most 31 bytes, padded with NUL bytes.
pub const NAME_CAP: usize = 32;

/// Number of directory names that can be ignored.
pub const MAX_IGNORED: usize = 16;

/// Settings the daemon writes into the kernel program before it is attached.
///
/// `threshold` is the number of deletions by one user inside one window that pauses the process
/// making the last one. Users below `min_uid` are ignored. `window_ns` is in nanoseconds.
///
/// With a non-zero `dry_run` the kernel program only reports and stops nothing. `daemon_pid` is the
/// thread group id of the daemon, whose own deletions are not counted.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Config {
    pub threshold: u32,
    pub min_uid: u32,
    pub window_ns: u64,
    pub dry_run: u32,
    pub daemon_pid: u32,
}

/// What the kernel program needs to ignore the deletions below directories of a given name.
///
/// With a zero `enabled`, as when the daemon never writes it, the system call tracepoints count
/// every deletion. With a non-zero one they only remember the arguments of the call, and the
/// kprobes on `security_path_unlink` and `security_path_rmdir` count.
///
/// The other fields are byte offsets of members of kernel structures, which the daemon reads in
/// the BTF of the running kernel: `path_mnt` and `path_dentry` in `struct path`, `mnt_root` in
/// `struct vfsmount`, and in `struct dentry` the `dentry_parent`, and the length `name_len` and
/// the pointer `name_ptr` of its name. `pad` only keeps the structure free of implicit padding.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Walk {
    pub enabled: u32,
    pub path_mnt: u32,
    pub path_dentry: u32,
    pub mnt_root: u32,
    pub dentry_parent: u32,
    pub name_len: u32,
    pub name_ptr: u32,
    pub pad: u32,
}

/// Sent to the daemon each time the kernel program reaches the threshold.
///
/// `pid` is the thread group id, `count` the deletions counted for that user when the threshold
/// was reached, `own_count` how many of them that process made itself, and `comm` the program
/// name padded with NUL bytes.
///
/// `dfd` and `path` are the arguments of the deletion that reached the threshold: a relative path
/// starts at the directory open as `dfd`, or at the working directory for [`AT_FDCWD`]. Only the
/// first `path_len` bytes of `path` mean something, and zero means that it could not be read.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub pid: u32,
    pub uid: u32,
    pub count: u32,
    pub own_count: u32,
    pub comm: [u8; 16],
    pub dfd: i32,
    pub path_len: u32,
    pub path: [u8; PATH_CAP],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Config {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Event {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Walk {}
