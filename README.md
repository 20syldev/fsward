# fsward

Pauses any process of yours that deletes too many files at once, whatever started it: an AI coding
agent, a script, a mistyped `rm -rf`.

fsward does not look at commands or at the tool that runs them. A small eBPF program inside the
Linux kernel counts file deletions per user, and when the count in one second reaches a threshold
it stops the process doing the deletion (`SIGSTOP`) in the same system call. A daemon then stops
the rest of the pipeline, shows a notification with a Resume and a Kill button, and applies your
answer.

## How it works

- The kernel program is attached to the `unlinkat`, `unlink` and `rmdir` system calls. It keeps one
  counter per user and per window (default: 1000 deletions in 1000 ms, users with an id of 1000 or
  more).
- At the threshold, it sends `SIGSTOP` to the process that makes that deletion and puts an event in
  a ring buffer. Nothing waits for a program in user space, so the cap is the threshold itself.
- The daemon then stops the other processes of the same process group and of the same user (what
  `find | xargs rm` is made of), shows a desktop notification, and waits for an answer.
- **Resume** continues every paused process and gives the user a grace period (30 s by default)
  during which their deletions are not counted, so that a deliberate `rm -rf node_modules` goes
  through. **Kill** kills them.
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
- A deliberate bulk deletion such as `rm -rf node_modules` stops too. Nothing separates it from a
  mistake except you.
- A tool that removes thousands of files at once, such as a test suite cleaning up its temporary
  files, is paused like a mistake. Spread its deletions out, or resume it.
- The grace period applies to the whole user, not to one process: for 30 s after a resume, nothing
  that user deletes is counted.
- Pausing the group can pause more than you expect. A tool that starts its commands in its own
  process group, such as a shell script, is paused as a whole. An agent that does not give its
  commands a group of their own is paused with them. `--no-group` pauses only the process that
  crossed the threshold.
- A tool that runs commands for an agent may destroy a paused command as soon as its call
  returns. The deletion is then stopped for good, and Resume has nothing to continue.
- It limits the damage, it does not undo it. Files deleted before the pause are gone.
- The tracepoints only see names relative to a directory, so rules by path are not possible with
  them. That would need the `path_unlink` security hook, which needs `bpf` in the kernel `lsm=`
  list and a reboot.
- It is a safety net against accidents, not a defence against a process that wants to get around
  it.

## Requirements

- Linux 5.8 or later, because of the BPF ring buffer, with `CONFIG_BPF_SYSCALL`,
  `CONFIG_BPF_EVENTS` and `CONFIG_FTRACE_SYSCALLS`. Tested on Linux Mint, kernel 6.8.
- Root. The daemon loads the kernel program, signals processes of other users and reads their
  environment to pick a language. It has only been run as root.
- For the notification: `notify-send` 0.8 or later (for the buttons), `setpriv`, `stdbuf` and
  `gdbus` (to close it).
- To build the daemon: Rust 1.98 or later, which is what `aya` asks for.
- To build the kernel program: a nightly toolchain with `rust-src`, and `bpf-linker`.

## Install

From the archive of the [latest release](https://github.com/20syldev/fsward/releases/latest), a
static daemon for Linux x86_64 with the kernel program and the service file:

```sh
sha256sum -c fsward-0.0.1-x86_64-linux.tar.gz.sha256
tar -xzf fsward-0.0.1-x86_64-linux.tar.gz
cd fsward-0.0.1-x86_64-linux
sudo install -m 755 fsward /usr/local/bin/fsward
sudo install -D -m 644 fsward-ebpf /usr/local/lib/fsward/fsward-ebpf
sudo install -m 644 fsward.service /etc/systemd/system/fsward.service
sudo systemctl daemon-reload
sudo systemctl enable --now fsward
```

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
| `--grace-s`     | 30                                | Seconds during which a user is not counted after a resume       |
| `--timeout-s`   | 0                                 | Seconds before an unanswered pause is answered (0: never)       |
| `--on-timeout`  | resume                            | `resume` or `kill`, used once `--timeout-s` has passed          |
| `--no-group`    |                                   | Pause only the process that crossed the threshold               |
| `--no-notify`   |                                   | Do not show a desktop notification                              |
| `--tty`         |                                   | Also write a message on the terminal of the paused processes    |
| `--dry-run`     |                                   | Stop nothing, write in the journal what would be paused         |
| `--object`      | /usr/local/lib/fsward/fsward-ebpf | Compiled kernel program (or the `FSWARD_OBJECT` variable)       |
| `--runtime-dir` | /run/fsward                       | Control socket and state file (global, or `FSWARD_RUNTIME_DIR`) |

With `--dry-run`, each time the threshold is reached the journal says which process would have
been paused and how many of the deletions it made itself, which shows who is really behind a
burst. Use it for a few hours of normal work to see what your tools do.

### Environment

| Variable                 | Effect                                                          |
| ------------------------ | --------------------------------------------------------------- |
| `FSWARD_LANG=fr\|en`     | Language of the notification and of the replies of the commands |
| `FSWARD_OBJECT=<path>`   | Compiled kernel program, same as `--object`                     |
| `FSWARD_RUNTIME_DIR=<d>` | Control socket and state file, same as `--runtime-dir`          |

Without `FSWARD_LANG`, the language follows the locale (`LC_ALL`, `LC_MESSAGES`, then `LANG`): French
for a French locale, English otherwise. The commands use their own locale. The notification uses the
locale of the paused process, read from its environment, because the daemon runs as root. The
journal and the error messages stay in English.

When something is paused, from any terminal of the same user:

```sh
fsward status          # what is paused
fsward resume 12345    # let it continue, and stop counting you for 30 s
fsward kill 12345      # kill it and the processes paused with it
```

The control socket is open to every user, but the daemon asks the kernel who is calling and only
lets the owner of the paused processes (or root) answer. Without a running daemon, `resume` and
`kill` simply signal the process.

## Run as a service

```sh
sudo install -m 755 target/release/fsward /usr/local/bin/fsward
sudo install -D -m 644 ebpf/target/bpfel-unknown-none/release/fsward-ebpf /usr/local/lib/fsward/fsward-ebpf
sudo install -m 644 dist/fsward.service /etc/systemd/system/fsward.service
sudo systemctl daemon-reload
sudo systemctl enable --now fsward
```

`ExecStopPost` runs `fsward release`, so a crash does not leave anything frozen.
