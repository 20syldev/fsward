use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use aya::{
    Ebpf,
    maps::{Array, HashMap},
    programs::{KProbe, TracePoint},
};
use fsward_common::{CONFIG_KEY, Config, NAME_CAP, WALK_KEY, Walk};

use crate::btf;

/// The functions of the kernel program that count when directories are ignored, and the kernel
/// functions they probe, which are called once the directory of a deletion is known. They are in
/// the order of the entries of the FIRED map.
const HOOKS: [(&str, &str); 2] = [
    ("path_unlink", "security_path_unlink"),
    ("path_rmdir", "security_path_rmdir"),
];

/// A function of the kernel program and the tracepoint it attaches to, in the `syscalls` group.
///
/// A tracepoint that is `optional` may be missing: `unlink` does not exist on arm64.
struct Probe {
    program: &'static str,
    tracepoint: &'static str,
    optional: bool,
}

/// The deletion entry points that are watched.
const PROBES: [Probe; 3] = [
    Probe {
        program: "unlinkat",
        tracepoint: "sys_enter_unlinkat",
        optional: false,
    },
    Probe {
        program: "unlink",
        tracepoint: "sys_enter_unlink",
        optional: true,
    },
    Probe {
        program: "rmdir",
        tracepoint: "sys_enter_rmdir",
        optional: true,
    },
];

/// Loads the kernel program, writes its settings and attaches it to the deletion tracepoints.
///
/// The returned handle keeps the program attached: dropping it detaches everything.
///
/// # Errors
///
/// Fails when the object file is missing or invalid, or when the kernel refuses to load it
/// (this needs root, or CAP_BPF and CAP_PERFMON).
pub fn attach(object: &Path, config: Config) -> Result<Ebpf> {
    let mut ebpf = Ebpf::load_file(object).with_context(|| {
        format!(
            "cannot load {} (run as root, or grant CAP_BPF and CAP_PERFMON)",
            object.display()
        )
    })?;

    let map = ebpf
        .map_mut("CONFIG")
        .context("the kernel program has no CONFIG map")?;
    let mut settings: Array<_, Config> = Array::try_from(map)?;
    settings.set(CONFIG_KEY, &config, 0)?;

    for probe in PROBES {
        let program: &mut TracePoint = ebpf
            .program_mut(probe.program)
            .with_context(|| format!("the kernel program has no {} function", probe.program))?
            .try_into()?;
        program.load()?;
        match program.attach("syscalls", probe.tracepoint) {
            Ok(_) => {}
            Err(error) if probe.optional => {
                eprintln!(
                    "fsward: {} not available, skipped: {error}",
                    probe.tracepoint
                );
            }
            Err(error) => return Err(error).context(probe.tracepoint),
        }
    }
    Ok(ebpf)
}

/// Stops counting the deletions below directories that have one of these names.
///
/// It moves the counting from the tracepoints, which [`attach`] set up, to the kprobes, and only
/// does so with its last write. After an error, the tracepoints still count everything. `dir` is a
/// directory of the daemon, where it removes entries to see the kprobes run.
///
/// # Errors
///
/// Fails when the kernel program is older than this option, when the kernel publishes no BTF, when
/// it refuses one of the kprobes, or when they do not run.
pub fn ignore(ebpf: &mut Ebpf, names: &[String], dir: &Path) -> Result<()> {
    let map = ebpf
        .map_mut("IGNORED")
        .context("the kernel program has no IGNORED map, it is older than this daemon")?;
    let mut ignored: HashMap<_, [u8; NAME_CAP], u8> = HashMap::try_from(map)?;
    for name in names {
        ignored.insert(&key(name), &1, 0)?;
    }

    let mut walk = btf::running_kernel()?;
    set_walk(ebpf, walk)?;
    for (function, symbol) in HOOKS {
        let program: &mut KProbe = ebpf
            .program_mut(function)
            .with_context(|| format!("the kernel program has no {function} function"))?
            .try_into()?;
        program.load()?;
        program
            .attach(symbol, 0)
            .with_context(|| format!("cannot probe {symbol}"))?;
    }
    check_hooks(ebpf, dir)?;
    forget_on_exit(ebpf)?;
    walk.enabled = 1;
    set_walk(ebpf, walk)
}

/// Removes a file and a directory to see that the kprobes run: the kernel accepts to attach them
/// even while `kernel.ftrace_enabled` or `/sys/kernel/debug/kprobes/enabled` keeps them silent.
///
/// # Errors
///
/// Fails when the two entries cannot be created and removed, or when a kprobe did not run.
fn check_hooks(ebpf: &Ebpf, dir: &Path) -> Result<()> {
    let (file, folder) = (dir.join("probe"), dir.join("probe.d"));
    fs::write(&file, [])
        .and_then(|()| fs::remove_file(&file))
        .and_then(|()| fs::create_dir_all(&folder))
        .and_then(|()| fs::remove_dir(&folder))
        .with_context(|| format!("cannot test the kprobes in {}", dir.display()))?;

    let map = ebpf
        .map("FIRED")
        .context("the kernel program has no FIRED map")?;
    let fired: Array<_, u32> = Array::try_from(map)?;
    for (index, (_, symbol)) in (0..).zip(HOOKS) {
        if fired.get(&index, 0)? == 0 {
            bail!("the probe of {symbol} does not run, are ftrace or kprobes turned off?");
        }
    }
    Ok(())
}

/// Attaches the function that forgets the arguments of a deletion system call when it returns.
///
/// # Errors
///
/// Fails when the kernel program has no such function or the kernel refuses to attach it.
fn forget_on_exit(ebpf: &mut Ebpf) -> Result<()> {
    let program: &mut TracePoint = ebpf
        .program_mut("left")
        .context("the kernel program has no left function")?
        .try_into()?;
    program.load()?;
    for probe in PROBES {
        let exit = probe.tracepoint.replace("sys_enter", "sys_exit");
        match program.attach("syscalls", &exit) {
            Ok(_) => {}
            // A system call that does not exist was already reported on the way in.
            Err(_) if probe.optional => {}
            Err(error) => return Err(error).context(exit),
        }
    }
    Ok(())
}

/// Writes the settings of the walk into the kernel program.
///
/// # Errors
///
/// Fails when the kernel program has no WALK map or the map cannot be written.
fn set_walk(ebpf: &mut Ebpf, walk: Walk) -> Result<()> {
    let map = ebpf
        .map_mut("WALK")
        .context("the kernel program has no WALK map")?;
    let mut settings: Array<_, Walk> = Array::try_from(map)?;
    settings.set(WALK_KEY, &walk, 0)?;
    Ok(())
}

/// Turns a directory name into a key of the IGNORED map. The command line only lets through names
/// that leave room for a NUL byte.
fn key(name: &str) -> [u8; NAME_CAP] {
    let mut key = [0; NAME_CAP];
    for (to, from) in key.iter_mut().take(NAME_CAP - 1).zip(name.bytes()) {
        *to = from;
    }
    key
}

#[cfg(test)]
mod tests {
    use super::key;

    #[test]
    fn pads_a_name_with_nul_bytes() {
        assert_eq!(&key("dist")[..6], b"dist\0\0");
        let longest = key(&"a".repeat(31));
        assert_eq!((longest[30], longest[31]), (b'a', 0));
    }
}
