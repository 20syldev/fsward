#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
        bpf_send_signal,
    },
    macros::{map, tracepoint},
    maps::{Array, HashMap, LruHashMap, RingBuf},
    programs::TracePointContext,
};
use fsward_common::{CONFIG_KEY, Config, Event, PAUSE_SIGNAL};

/// Counter of one user inside the current window.
///
/// `start_ns` is the kernel time at which the window started. `pad` only keeps the structure free
/// of implicit padding.
#[repr(C)]
#[derive(Clone, Copy)]
struct Window {
    start_ns: u64,
    count: u32,
    pad: u32,
}

/// Settings written by the daemon before the program is attached.
#[map]
static CONFIG: Array<Config> = Array::with_max_entries(1, 0);

/// Deletion counter of each user, keyed by user id.
#[map]
static WINDOWS: HashMap<u32, Window> = HashMap::with_max_entries(1024, 0);

/// Deletion counter of each process, keyed by thread group id.
///
/// It counts inside the window of the user, so it never exceeds the count of the user, and tells
/// the daemon how much of it the process made itself. The oldest entries are dropped to make
/// room, so it never fills up.
#[map]
static PROCESSES: LruHashMap<u32, Window> = LruHashMap::with_max_entries(4096, 0);

/// Users who were allowed to go on: deletions are not counted until the kernel time (in
/// nanoseconds) stored here, keyed by user id.
#[map]
static GRACE: HashMap<u32, u64> = HashMap::with_max_entries(1024, 0);

/// Pause events for the daemon.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 16, 0);

/// Counts a call to unlinkat(2), which is what rm, find and git use to delete a file.
#[tracepoint]
pub fn unlinkat(_ctx: TracePointContext) -> u32 {
    count();
    0
}

/// Counts a call to unlink(2).
#[tracepoint]
pub fn unlink(_ctx: TracePointContext) -> u32 {
    count();
    0
}

/// Counts a call to rmdir(2).
#[tracepoint]
pub fn rmdir(_ctx: TracePointContext) -> u32 {
    count();
    0
}

/// Adds one deletion to the counter of the calling user and pauses the caller at the threshold.
///
/// The pause fires once per window, for the process that makes the deletion that reaches the
/// threshold. The read-modify-write of the counter is not atomic between CPUs, so a burst
/// spread over several CPUs may be counted slightly short.
fn count() {
    let Some(config) = CONFIG.get(CONFIG_KEY) else {
        return;
    };
    let uid = bpf_get_current_uid_gid() as u32;
    if uid < config.min_uid {
        return;
    }
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;

    // SAFETY: the helper takes no argument and only reads the clock.
    let now = unsafe { bpf_ktime_get_ns() };

    // SAFETY: the reference is copied right away.
    if let Some(until) = unsafe { GRACE.get(&uid) }
        && now < *until
    {
        return;
    }

    // SAFETY: the reference is copied right away.
    let window = next(unsafe { WINDOWS.get(&uid) }.copied(), now, config.window_ns);
    let _ = WINDOWS.insert(&uid, &window, 0);

    // SAFETY: the reference is copied right away.
    let own = tally(unsafe { PROCESSES.get(&pid) }.copied(), window.start_ns);
    let _ = PROCESSES.insert(&pid, &own, 0);

    if window.count == config.threshold {
        pause(config.dry_run != 0, pid, uid, window.count, own.count);
    }
}

/// Returns a counter with one more deletion: the previous one while its window lasts, a new one
/// after that.
#[inline(always)]
fn next(previous: Option<Window>, now: u64, window_ns: u64) -> Window {
    let mut window = match previous {
        Some(known) if now.wrapping_sub(known.start_ns) < window_ns => known,
        _ => Window {
            start_ns: now,
            count: 0,
            pad: 0,
        },
    };
    window.count = window.count.saturating_add(1);
    window
}

/// Returns the counter of a process with one more deletion, inside the window of its user.
///
/// A counter that started in an earlier window is dropped, so that it is never ahead of the user.
#[inline(always)]
fn tally(previous: Option<Window>, start_ns: u64) -> Window {
    match previous {
        Some(known) if known.start_ns == start_ns => Window {
            start_ns,
            count: known.count.saturating_add(1),
            pad: 0,
        },
        _ => Window {
            start_ns,
            count: 1,
            pad: 0,
        },
    }
}

/// Stops the calling process, unless this is a dry run, and tells the daemon.
fn pause(dry_run: bool, pid: u32, uid: u32, count: u32, own_count: u32) {
    if !dry_run {
        // SAFETY: only reads its argument; it is sent before the event to stop the process early.
        unsafe { bpf_send_signal(PAUSE_SIGNAL) };
    }
    let comm = bpf_get_current_comm().unwrap_or([0; 16]);
    let _ = EVENTS.output(
        &Event {
            pid,
            uid,
            count,
            own_count,
            comm,
        },
        0,
    );
}

/// Required by no_std. The verifier rejects any path that could reach it.
#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// License string read by the kernel. Dual MIT/GPL is the usual choice for eBPF programs: the
/// kernel only lets GPL-compatible programs call some of its helpers.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
