#![cfg_attr(not(feature = "user"), no_std)]

/// Index of the single entry of the CONFIG map.
pub const CONFIG_KEY: u32 = 0;

/// Signal sent by the kernel program to the process that crosses the threshold (SIGSTOP).
pub const PAUSE_SIGNAL: u32 = 19;

/// Settings the daemon writes into the kernel program before it is attached.
///
/// `threshold` is the number of deletions by one user inside one window that pauses the process
/// making the last one. Users below `min_uid` are ignored. `window_ns` is in nanoseconds.
///
/// With a non-zero `dry_run` the kernel program only reports and stops nothing. `pad` only keeps
/// the structure free of implicit padding.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Config {
    pub threshold: u32,
    pub min_uid: u32,
    pub window_ns: u64,
    pub dry_run: u32,
    pub pad: u32,
}

/// Sent to the daemon each time the kernel program reaches the threshold.
///
/// `pid` is the thread group id, `count` the deletions counted for that user when the threshold
/// was reached, `own_count` how many of them that process made itself, and `comm` the program
/// name padded with NUL bytes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub pid: u32,
    pub uid: u32,
    pub count: u32,
    pub own_count: u32,
    pub comm: [u8; 16],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Config {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Event {}
