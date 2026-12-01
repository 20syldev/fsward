use std::path::Path;

use anyhow::{Context, Result};
use aya::{Ebpf, maps::Array, programs::TracePoint};
use fsward_common::{CONFIG_KEY, Config};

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
