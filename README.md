<h1 align="center">
    <picture>
        <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/20syldev/fsward/master/assets/logo-dark.svg" />
        <img src="https://raw.githubusercontent.com/20syldev/fsward/master/assets/logo-light.svg" alt="fsward" width="420" />
    </picture>
</h1>

<p align="center"><em>A safety net against runaway deletions</em></p>

Pauses any process of yours that deletes too many files at once, whatever started it: an AI coding
agent, a script, a mistyped `rm -rf`.

<picture>
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/20syldev/fsward/master/assets/hero-light.svg" />
    <img src="https://raw.githubusercontent.com/20syldev/fsward/master/assets/hero-dark.svg" alt="A rm is paused after 1000 deletions, a notification offers Resume or Kill, and fsward status and fsward resume continue it" />
</picture>

fsward does not look at commands or at the tool that runs them. A small eBPF program inside the
Linux kernel counts file deletions per user, and when the count in one second reaches a threshold
it stops the process doing the deletion (`SIGSTOP`) in the same system call. A daemon then stops
the rest of the pipeline, shows a notification with a Resume and a Kill button, and applies your
answer.

## How it works

- The kernel program is attached to the `unlinkat`, `unlink` and `rmdir` system calls. It keeps one
  counter per user and per window (default: 1000 deletions in 1000 ms, users with an id of 1000 or
  more). With [`--ignore-dir`](#ignored-directories), it counts a little later, once the kernel
  knows which directory the entry is in.
- At the threshold, it sends `SIGSTOP` to the process that makes that deletion and puts an event in
  a ring buffer. Nothing waits for a program in user space, so the cap is the threshold itself.
- The daemon then stops the other processes of the same process group and of the same user (what
  `find | xargs rm` is made of), shows a desktop notification, and waits for an answer. A process
  in the first group of its session, which on a desktop is the whole session, is paused alone.
- The notification, the journal and `fsward status` show the **last deletion**, the file whose
  removal reached the threshold, so that you can tell a build folder from your documents. It is one
  file out of the burst, not a list of what was deleted.
- **Resume** on the notification continues every paused process and gives the user a grace period
  (30 s by default) during which their deletions are not counted, so that a deliberate
  `rm -rf node_modules` goes through. **Kill** kills them.
- `fsward resume` typed in a terminal continues them too, but without the grace period: any program
  can run it, so they are paused again after as many deletions. `sudo fsward resume` gives it, which
  is the way on a machine without notifications. A timeout that resumes gives none either.
- A pause also ends when its timeout runs out, or when all its processes are gone: a tool that
  runs commands may destroy one as soon as its call returns. The daemon notices within 2 s. The
  notification closes with the pause, whoever answered it.
- When the daemon stops, it continues everything it paused. If it dies without doing so, `fsward
  release` continues what it left behind.

## Defaults

The default threshold, 1000 deletions in one second, comes from measures on one machine (Linux
Mint, kernel 6.8) with a throwaway `bpftrace` prototype:

| Measure                                             | Result                             |
| --------------------------------------------------- | ---------------------------------- |
| `rm -rf` of 3000 files with a pause at 500          | stopped at once, 2500 files left   |
| Cost of counting on 100000 deletions (one run each) | 5.10 s without, 5.52 s with (+8 %) |
| Background deletions by the user outside of builds  | at most about 200 per second       |
| A Next.js build                                     | 522 per second, once               |
| `xargs -n 50 rm`, counted per process / per user    | not caught / caught                |

Most activity stays under 1000 per second, a runaway `rm` does not. Counting is per user, not per
process, because `xargs -n 50 rm` starts a new `rm` every 50 files and would never reach the
threshold otherwise. Some tools do go over it: a test suite that removes its 10000 temporary files
in one go did it in about 1.5 s, and it looks exactly like a runaway `rm`. No threshold separates
them, so `--dry-run` shows what would be paused on your machine before you rely on the default.

## Limits

- Slow deletion is not caught. `find -exec rm {} \;` removed 3000 files at about 240 per second and
  stayed under a threshold of 500 per second.
- Without [`--ignore-dir`](#ignored-directories), deletions made through `io_uring` or by 32-bit
  programs are not counted.
- A deliberate bulk deletion such as `rm -rf node_modules` stops too. Nothing separates it from a
  mistake except you, or a name you chose to [ignore](#ignored-directories).
- A tool that removes thousands of files at once, such as a test suite cleaning up its temporary
  files, is paused like a mistake. Spread its deletions out, or run it after `fsward allow`.
- The grace period applies to the whole user, not to one process: for 30 s after the Resume
  button, or for as long as an `allow`, nothing that user deletes is counted.
- `fsward resume` asks for no confirmation: a program that resumes itself again and again still
  gets through, a threshold at a time, with a notification at each pause.
- The confirmation of `allow` stops a tool that only runs commands. A program that fakes clicks, or
  fakes or rewrites the notifications of your session, gets around it.
- Pausing the group can pause more than you expect. A tool that starts its commands in its own
  process group, such as a shell script, is paused as a whole. An agent that does not give its
  commands a group of their own is paused with them. `--no-group` pauses only the process that
  crossed the threshold.
- A tool that runs commands for an agent may destroy a paused command as soon as its call
  returns. The deletion is then stopped for good, and Resume has nothing to continue.
- It limits the damage, it does not undo it. Files deleted before the pause are gone.
- No program can be left out of the count, and folders only by name, with
  [`--ignore-dir`](#ignored-directories), which gives up some protection. The daemon cannot make
  other exceptions: it only learns a path once the process is stopped, and a shell reports a command
  stopped even when it is continued at once, which would break `rm -rf build && make`.
- The file of the last deletion is written in the journal, readable by the administrators. While
  the notification is open, other users of the machine can also see it in the process list.
- It is a safety net against accidents, not a defence against a process that wants to get around
  it.

## Requirements

- Linux 5.8 or later, because of the BPF ring buffer, with `CONFIG_BPF_SYSCALL`,
  `CONFIG_BPF_EVENTS` and `CONFIG_FTRACE_SYSCALLS`. Tested on Linux Mint, kernel 6.8.
- Root, or an account with `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH`, `CAP_KILL` and
  `CAP_SYS_PTRACE`, to load the kernel program, signal processes of other users and read their
  environment to pick a language. The notification also needs `CAP_SETUID` and `CAP_SETGID`. The
  service file runs the daemon as a dynamic user that has only these, and they are all dropped
  before the notification program starts as you.
- Some older kernels ask for more than `CAP_PERFMON` when `kernel.perf_event_paranoid` is 4: on
  Ubuntu's 6.8.0-38 the service fails to start with `Permission denied` on `perf_event_open`, while
  6.8.0-151 starts. Update the kernel.
- Only for [`--ignore-dir`](#ignored-directories): a kernel with BTF (`/sys/kernel/btf/vmlinux`),
  `CONFIG_KPROBE_EVENTS` and `CONFIG_SECURITY_PATH`. Tested in virtual machines on Ubuntu's 6.8
  kernels.
- For the notification: `notify-send` 0.8 or later (for the buttons), `setpriv`, `stdbuf` and
  `gdbus` (to close it).
- To build the daemon: Rust 1.98 or later, which is what `aya` asks for.
- To build the kernel program: a nightly toolchain with `rust-src`, and `bpf-linker`.

## Install

On Debian, Ubuntu and Linux Mint, with the `.deb` of the
[latest release](https://github.com/20syldev/fsward/releases/latest):

```sh
sha256sum -c fsward_0.3.0_amd64.deb.sha256
sudo apt install ./fsward_0.3.0_amd64.deb
```

It puts the daemon in `/usr/bin`, the kernel program in `/usr/lib/fsward` and the service file in
place, then starts the service. Installing a newer package restarts it, and removing the package
stops it first, which continues what it had paused. The options of the service go in
`/etc/default/fsward`.

Coming from the manual install below, remove it first: its files take precedence over the package.

```sh
sudo systemctl disable --now fsward
sudo rm /usr/local/bin/fsward /usr/local/lib/fsward/fsward-ebpf /etc/systemd/system/fsward.service
```

If you added a drop-in with `sudo systemctl edit fsward`, move its options to
`/etc/default/fsward` and delete it: its `ExecStart` would run the old paths.

On other distributions, use the archive of the latest release, a static daemon for Linux x86_64
with the kernel program and the service file:

```sh
sha256sum -c fsward-0.3.0-x86_64-linux.tar.gz.sha256
tar -xzf fsward-0.3.0-x86_64-linux.tar.gz
cd fsward-0.3.0-x86_64-linux
sudo install -m 755 fsward /usr/local/bin/fsward
sudo install -D -m 644 fsward-ebpf /usr/local/lib/fsward/fsward-ebpf
sudo install -m 644 fsward.service /etc/systemd/system/fsward.service
sudo systemctl daemon-reload
sudo systemctl enable --now fsward
```

When upgrading, also run `sudo systemctl restart fsward`.

`cargo install fsward` installs the daemon alone, the kernel program is not part of the crate: take
`fsward-ebpf` from the release or build it as below.

## Build

The kernel program is a separate workspace in `ebpf/`, because it targets `bpfel-unknown-none`.

```sh
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
(cd ebpf && cargo build --release)

cargo build --release
```

Build the kernel program on the CPU architecture it will run on: `--ignore-dir` depends on it.

`cargo install bpf-linker` needs LLVM development files that match the nightly compiler. The
prebuilt binary from the [releases](https://github.com/aya-rs/bpf-linker/releases) of `bpf-linker`
avoids that.

## Usage

```sh
sudo target/release/fsward run --object ebpf/target/bpfel-unknown-none/release/fsward-ebpf
```

| Option          | Default                           | Meaning                                                         |
| --------------- | --------------------------------- | --------------------------------------------------------------- |
| `--threshold`   | 1000                              | Deletions per window and per user that pause a process          |
| `--window-ms`   | 1000                              | Length of the window                                            |
| `--min-uid`     | 1000                              | Lowest user id that is watched                                  |
| `--grace-s`     | 30                                | Seconds without counting after the Resume button or root        |
| `--timeout-s`   | 0                                 | Seconds before an unanswered pause is answered (0: never)       |
| `--on-timeout`  | resume                            | `resume` or `kill`, used once `--timeout-s` has passed          |
| `--no-group`    |                                   | Pause only the process that crossed the threshold               |
| `--no-notify`   |                                   | Do not show a desktop notification                              |
| `--tty`         |                                   | Also write a message on the terminal of the paused processes    |
| `--dry-run`     |                                   | Stop nothing, write in the journal what would be paused         |
| `--ignore-dir`  |                                   | Names of directories not counted (or `FSWARD_IGNORE_DIR`)       |
| `--object`      | /usr/local/lib/fsward/fsward-ebpf | Compiled kernel program (or the `FSWARD_OBJECT` variable)       |
| `--runtime-dir` | /run/fsward                       | Control socket and state file (global, or `FSWARD_RUNTIME_DIR`) |

With `--dry-run`, each time the threshold is reached the journal says which process would have
been paused, how many of the deletions it made itself, which shows who is really behind a burst,
and the file it was deleting. The process is not stopped, so for a name relative to a directory
that file is a best guess. Use it for a few hours of normal work to see what your tools do.

### Ignored directories

Some directories are deleted all the time and cost nothing to rebuild. `--ignore-dir` takes their
names, separated by commas, and may be repeated (16 names of 31 bytes at most). What is inside a
directory with one of these exact names (case matters), at any depth, is not counted. The directory
itself is. The daemon ignores nothing unless you ask, but the Debian package asks for you: a browser
clears its cache in one burst, and a tool that pauses the browser at its first cleanup does not stay
installed. Its list is `node_modules`, `.next`, `Code Cache`, `GPUCache`, `Cache` and `cache2`.

For the service, only root can set it. With the Debian package, change `FSWARD_IGNORE_DIR` in
`/etc/default/fsward`, which is the same option as an environment variable (a name may contain a
space there, and an option on the command line replaces it), then run
`sudo systemctl restart fsward`. A package upgrade keeps your file.

With a manual install nothing is ignored until you ask: run `sudo systemctl edit fsward`, add the
lines below, then restart the service. The empty `ExecStart=` clears the command of the service,
and the next line repeats it with the option added.

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/fsward run --object /usr/local/lib/fsward/fsward-ebpf --ignore-dir node_modules,.next
```

The journal lists the names at startup and so does `fsward status`. A name that is refused stops
the daemon from starting, and then nothing is watched: check `systemctl status fsward` after the
restart. `--dry-run` works with the option too. What it gives up:

- Nothing below such a name is counted, whatever it holds and whoever deletes it: no pause, no
  notification, no line in the journal. What is moved there loses its protection, and any program of
  yours can move files there first, then delete them.
- Only the other deletions count, and the window does not stretch. A project with fewer files and
  folders outside the ignored directories than the threshold is now deleted without a pause. So may
  be several of them in a row, or a larger one: deleting ignored files takes time, and what is left
  to count may never reach the threshold within one window.
- A name says nothing about what a directory holds. `dist` or `build` sometimes hold files you
  wrote, as the `dist/` of this repository does.
- What matters is the directory the file is really in, once symbolic links are followed. The search
  stops at the top of a mounted filesystem or bind mount, whose own name is not looked at: a volume
  mounted on `node_modules` is still counted. Only the 48 directories above a file are looked at.

With the option, the kernel program counts when the kernel is about to remove the entry, instead of
when the system call starts:

- Removing a file that does not exist is no longer counted.
- Deletions made through `io_uring` or by 32-bit programs, which are not counted without the
  option, now are, without a last deletion. Requests already submitted to `io_uring` still run
  before the pause takes effect, and the message may name its worker thread (`iou-wrk-…`).
- Each deletion costs more. In virtual machines on `tmpfs`, where deleting is cheapest, `rm -rf` of
  200000 files took 30 to 60 % longer with the option than without.

It asks more of the kernel (see [Requirements](#requirements)). When the names cannot be applied,
the daemon says why in the journal, counts everything as without the option, and `fsward status`
lists no name. That includes probes turned off by `kernel.ftrace_enabled=0` or
`/sys/kernel/debug/kprobes/enabled`, which it checks when it starts. **Turning either off while it
runs stops all counting, without a warning**: restart the service after such a change.

### Environment

| Variable                 | Effect                                                          |
| ------------------------ | --------------------------------------------------------------- |
| `FSWARD_LANG=fr\|en`     | Language of the notification and of the replies of the commands |
| `FSWARD_OBJECT=<path>`   | Compiled kernel program, same as `--object`                     |
| `FSWARD_RUNTIME_DIR=<d>` | Control socket and state file, same as `--runtime-dir`          |

Without `FSWARD_LANG`, the language follows the locale (`LC_ALL`, `LC_MESSAGES`, then `LANG`): French
for a French locale, English otherwise. The commands use their own locale, and the confirmation of `allow` that of the command which asked. The notification uses the
locale of the paused process, read from its environment. The journal and the error messages stay
in English, and so does what a command writes outside a terminal, such as `fsward release` run by
the service.

When something is paused, from any terminal of the same user:

```sh
fsward status          # what is paused
fsward resume 12345    # let it continue, until the next threshold
fsward kill 12345      # kill it and the processes paused with it
```

Before a large cleanup you know about, allow it instead of being paused in the middle:

```sh
fsward allow 2m && rm -rf node_modules   # 90s, 5m... 15m at most
fsward allow off                         # protected again, without waiting
```

`allow` does nothing by itself: a notification asks you to confirm, and says which programs asked,
so that running the command is not enough for a coding agent.
Without a click on Allow within 60 s the command fails, which is why `&&` is safe above. While it
lasts, **nothing** your user deletes is counted, in any program, and `fsward status` shows the time
left.

The control socket is open to every user, but the daemon asks the kernel who is calling and only
lets the owner of the paused processes (or root) answer. Without a running daemon, `resume` and
`kill` simply signal the process.

## Run as a service

For a build from source: the Debian package already installs and starts the service.

```sh
sudo install -m 755 target/release/fsward /usr/local/bin/fsward
sudo install -D -m 644 ebpf/target/bpfel-unknown-none/release/fsward-ebpf /usr/local/lib/fsward/fsward-ebpf
sudo install -m 644 dist/fsward.service /etc/systemd/system/fsward.service
sudo systemctl daemon-reload
sudo systemctl enable --now fsward
```

When upgrading, also run `sudo systemctl restart fsward`.

The service does not run as root: `DynamicUser=yes` gives it a throwaway user, and only the
capabilities listed in the requirements are kept. `ExecStopPost` runs `fsward release`, so a crash
does not leave anything frozen.

`--tty` writes on the terminal of another user, which the throwaway user may only do through the
group `tty`. If you use it, add `SupplementaryGroups=tty` with `sudo systemctl edit fsward`.
