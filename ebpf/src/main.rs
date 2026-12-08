#![no_std]
#![no_main]

use core::mem::MaybeUninit;

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_str_bytes, bpf_probe_read_user_str_bytes, bpf_send_signal,
        generated::bpf_get_current_comm,
    },
    macros::{kprobe, map, tracepoint},
    maps::{Array, HashMap, LruHashMap, RingBuf},
    programs::{ProbeContext, TracePointContext},
};
use fsward_common::{
    AT_FDCWD, CONFIG_KEY, Config, Event, MAX_IGNORED, NAME_CAP, PATH_CAP, PAUSE_SIGNAL, WALK_KEY,
    Walk,
};

/// Offsets of the syscall arguments in a sys_enter record: 8 bytes of common fields, the syscall
/// number padded to 8 bytes, then one 8 byte slot per argument.
const ARG0: usize = 16;
const ARG1: usize = 24;

/// Directories looked at above a deleted entry before giving up and counting the deletion.
const DEPTH: usize = 48;

/// Arguments of the deletion system call that a thread is in.
///
/// `path` is the user pointer to the path, zero when unknown. `pad` only keeps the structure free
/// of implicit padding.
#[repr(C)]
#[derive(Clone, Copy)]
struct Call {
    path: u64,
    dfd: i32,
    pad: u32,
}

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

/// Whether directories are ignored, and the offsets it takes, written by the daemon.
#[map]
static WALK: Array<Walk> = Array::with_max_entries(1, 0);

/// Names of the directories below which deletions are not counted, padded with NUL bytes.
#[map]
static IGNORED: HashMap<[u8; NAME_CAP], u8> = HashMap::with_max_entries(MAX_IGNORED as u32, 0);

/// Deletion system call of each thread while directories are ignored, keyed by thread group id
/// and thread id. The entry only lasts as long as the call: [`left`] takes it away.
#[map]
static CALLS: LruHashMap<u64, Call> = LruHashMap::with_max_entries(4096, 0);

/// Set by each kprobe while the walk is not enabled, `path_unlink` first, so that the daemon sees
/// that they run before it relies on them.
#[map]
static FIRED: Array<u32> = Array::with_max_entries(2, 0);

/// Pause events for the daemon.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 18, 0);

/// Handles a call to unlinkat(2), which is what rm, find and git use to delete a file.
#[tracepoint]
pub fn unlinkat(ctx: TracePointContext) -> u32 {
    entered(&ctx, Some(ARG0), ARG1);
    0
}

/// Handles a call to unlink(2).
#[tracepoint]
pub fn unlink(ctx: TracePointContext) -> u32 {
    entered(&ctx, None, ARG0);
    0
}

/// Handles a call to rmdir(2).
#[tracepoint]
pub fn rmdir(ctx: TracePointContext) -> u32 {
    entered(&ctx, None, ARG0);
    0
}

/// Forgets the arguments of a deletion system call that returns, even one that failed, so that a
/// later deletion made without such a call never shows them. Attached to the three exits, only when
/// directories are ignored.
#[tracepoint]
pub fn left(_ctx: TracePointContext) -> u32 {
    let _ = CALLS.remove(&bpf_get_current_pid_tgid());
    0
}

/// Counts a file about to be removed, when directories are ignored:
/// `security_path_unlink(const struct path *dir, struct dentry *dentry)`.
#[kprobe]
pub fn path_unlink(ctx: ProbeContext) -> u32 {
    removing(&ctx, 0);
    0
}

/// Counts a directory about to be removed, when directories are ignored:
/// `security_path_rmdir(const struct path *dir, struct dentry *dentry)`.
#[kprobe]
pub fn path_rmdir(ctx: ProbeContext) -> u32 {
    removing(&ctx, 1);
    0
}

/// Counts the deletion asked by a system call, or, when directories are ignored, only remembers
/// its arguments: the kernel has not looked the path up yet, the kprobes count once it has.
#[inline(always)]
fn entered(ctx: &TracePointContext, dfd_at: Option<usize>, path_at: usize) {
    let Some(config) = CONFIG.get(CONFIG_KEY) else {
        return;
    };
    let uid = bpf_get_current_uid_gid() as u32;
    if uid < config.min_uid {
        return;
    }
    if WALK.get(WALK_KEY).is_some_and(|walk| walk.enabled != 0) {
        let call = arguments(ctx, dfd_at, path_at);
        let _ = CALLS.insert(&bpf_get_current_pid_tgid(), &call, 0);
        return;
    }
    count(config, uid, || arguments(ctx, dfd_at, path_at));
}

/// Reads the arguments of a deletion system call.
#[inline(always)]
fn arguments(ctx: &TracePointContext, dfd_at: Option<usize>, path_at: usize) -> Call {
    let dfd = match dfd_at {
        // SAFETY: the offset is inside the record. The kernel reads the descriptor as an int.
        Some(offset) => unsafe { ctx.read_at::<u64>(offset) }.map_or(-1, |value| value as i32),
        None => AT_FDCWD,
    };
    // SAFETY: same record, the slot holds the user pointer to the path.
    let path = unsafe { ctx.read_at::<u64>(path_at) }.unwrap_or(0);
    Call { path, dfd, pad: 0 }
}

/// Counts a deletion that reached the filesystem, unless it is below an ignored directory.
///
/// Until the daemon enables the walk, it only notes in [`FIRED`] that this `hook` runs, so that a
/// deletion is never counted both here and by the tracepoints.
#[inline(always)]
fn removing(ctx: &ProbeContext, hook: u32) {
    let Some(config) = CONFIG.get(CONFIG_KEY) else {
        return;
    };
    let Some(walk) = WALK.get(WALK_KEY) else {
        return;
    };
    if walk.enabled == 0 {
        if let Some(fired) = FIRED.get_ptr_mut(hook) {
            // SAFETY: the pointer is into the map, and every writer stores the same value.
            unsafe { *fired = 1 };
        }
        return;
    }
    let uid = bpf_get_current_uid_gid() as u32;
    if uid < config.min_uid || ignored(ctx, walk) {
        return;
    }

    // Without an entry, as with io_uring, the daemon gets no path.
    count(config, uid, || {
        // SAFETY: the reference is copied right away.
        let call = unsafe { CALLS.get(&bpf_get_current_pid_tgid()) }.copied();
        call.unwrap_or(Call {
            path: 0,
            dfd: AT_FDCWD,
            pad: 0,
        })
    });
}

/// Tells whether the directory holding the removed entry, or one above it, has an ignored name.
///
/// The walk stops at the root of the mount, whose own name is not looked at. A failed read or a
/// walk longer than [`DEPTH`] answers no, so that a doubt means the deletion is counted.
#[inline(always)]
fn ignored(ctx: &ProbeContext, walk: &Walk) -> bool {
    let Some(dir) = ctx.arg::<u64>(0) else {
        return false;
    };
    let Some(mount) = read::<u64>(dir, walk.path_mnt) else {
        return false;
    };
    let Some(root) = read::<u64>(mount, walk.mnt_root) else {
        return false;
    };
    let Some(mut dentry) = read::<u64>(dir, walk.path_dentry) else {
        return false;
    };
    for _ in 0..DEPTH {
        if dentry == root {
            return false;
        }
        match named(dentry, walk) {
            Some(true) => return true,
            Some(false) => {}
            None => return false,
        }
        match read::<u64>(dentry, walk.dentry_parent) {
            Some(parent) if parent != dentry => dentry = parent,
            _ => return false,
        }
    }
    false
}

/// Tells whether the name of a directory entry is an ignored one, or nothing when it cannot be
/// read.
#[inline(always)]
fn named(dentry: u64, walk: &Walk) -> Option<bool> {
    let length = read::<u32>(dentry, walk.name_len)? as usize;
    if length >= NAME_CAP {
        return Some(false);
    }
    let name = read::<u64>(dentry, walk.name_ptr)?;
    let mut words = MaybeUninit::uninit();
    let key = zeroed(&mut words);
    // SAFETY: the helper checks the address and writes no further than the key.
    let found = unsafe { bpf_probe_read_kernel_str_bytes(name as *const u8, key) }.ok()?;

    // The name and its length differ while it is being renamed.
    if found.len() != length {
        return None;
    }
    // SAFETY: the value is not read.
    Some(unsafe { IGNORED.get(&*key) }.is_some())
}

/// Clears a key of the IGNORED map. The stores are volatile, because the compiler would otherwise
/// call a memset that loops over every byte.
#[inline(always)]
fn zeroed(words: &mut MaybeUninit<[u64; NAME_CAP / 8]>) -> &mut [u8; NAME_CAP] {
    let first = words.as_mut_ptr().cast::<u64>();
    // SAFETY: the four words are the whole array, all written before it is borrowed as bytes.
    unsafe {
        first.write_volatile(0);
        first.add(1).write_volatile(0);
        first.add(2).write_volatile(0);
        first.add(3).write_volatile(0);
        &mut *words.as_mut_ptr().cast::<[u8; NAME_CAP]>()
    }
}

/// Reads a member of a kernel structure, or nothing when the address cannot be read.
#[inline(always)]
fn read<T>(structure: u64, offset: u32) -> Option<T> {
    let address = structure.wrapping_add(u64::from(offset)) as *const T;
    // SAFETY: the helper checks the address and fails instead of faulting.
    unsafe { bpf_probe_read_kernel(address) }.ok()
}

/// Adds one deletion to the counter of a user and pauses the caller at the threshold.
///
/// The pause fires once per window, for the process that makes the deletion that reaches the
/// threshold. The read-modify-write of the counter is not atomic between CPUs, so a burst
/// spread over several CPUs may be counted slightly short.
///
/// `call` gives the arguments of the deletion, and is only called at the threshold.
#[inline(always)]
fn count(config: &Config, uid: u32, call: impl FnOnce() -> Call) {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;

    // The daemon removes files of its own: a low threshold must not make it stop itself.
    if pid == config.daemon_pid {
        return;
    }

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
        // The arguments are only read at the threshold, so the common path costs nothing more.
        let call = call();
        pause(
            config.dry_run != 0,
            pid,
            uid,
            window.count,
            own.count,
            call.dfd,
            call.path as *const u8,
        );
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
///
/// The record is reserved first, so that nothing is stopped when the daemon cannot be told. The
/// signal is sent before the record is submitted, so that a SIGCONT answering it comes after it.
///
/// Always inlined: with more than five arguments a real call passes them in r11, which kernels
/// such as 6.8 do not have.
#[inline(always)]
fn pause(dry_run: bool, pid: u32, uid: u32, count: u32, own_count: u32, dfd: i32, path: *const u8) {
    let Some(mut entry) = EVENTS.reserve::<Event>(0) else {
        return;
    };
    if !dry_run {
        // SAFETY: only reads its argument.
        unsafe { bpf_send_signal(PAUSE_SIGNAL) };
    }

    // The record is filled field by field: an Event value would not fit on the 512 byte stack.
    let event = entry.as_mut_ptr();
    // SAFETY: the reservation is exclusive, aligned and as large as an Event.
    unsafe {
        (&raw mut (*event).pid).write(pid);
        (&raw mut (*event).uid).write(uid);
        (&raw mut (*event).count).write(count);
        (&raw mut (*event).own_count).write(own_count);
        // Written in place by the helper, which zeroes it on failure.
        bpf_get_current_comm((&raw mut (*event).comm).cast(), 16);
        (&raw mut (*event).dfd).write(dfd);
        let buffer =
            core::slice::from_raw_parts_mut((&raw mut (*event).path).cast::<u8>(), PATH_CAP);
        // A failed read leaves length 0. The buffer holds old bytes: never read past the length.
        let length =
            bpf_probe_read_user_str_bytes(path, buffer).map_or(0, |read| read.len() as u32);
        (&raw mut (*event).path_len).write(length);
    }
    entry.submit(0);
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
