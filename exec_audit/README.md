# `exec_audit` — Rust Process Execution Guard & Live Audit Stream

A Linux kernel module written in **Rust** (`exec_audit_rs.rs` + a kprobe/miscdev C shim
`exec_audit_shim.c`) that monitors process executions (`security_bprm_check`), streams live
events to `/dev/exec_audit`, and can kill processes that execute binaries out of `/tmp/`,
`/var/tmp/`, or `/dev/shm/`.

## Features
- **Live Event Stream (`/dev/exec_audit`):** Streams formatted `[ALLOW]`, `[FLAG ]`, and
  `[BLOCK]` lines with `pid`, `ppid`, `uid`, `comm`, and the resolved `path`. Supports
  blocking `read()` and `poll()`. Single reader at a time (`-EBUSY` otherwise); reads must
  supply a buffer of at least 256 bytes so records are never split.
- **Untrusted Path Guard (`enforce=1`):** Sends `SIGKILL` when a binary is executed from
  `/tmp/`, `/var/tmp/`, or `/dev/shm/`.
- **Safe Default (`enforce=0`):** Starts in audit-only mode so you can inspect traffic
  before enabling enforcement.

Detection uses two independent checks on the file actually opened for execution
(`bprm->file`), not the string passed to `execve()`:
- the resolved `d_path()` prefix, and
- the executed inode's **superblock** against the superblocks of `/tmp`, `/var/tmp` and
  `/dev/shm` resolved at load time.

The superblock check is what catches bind mounts and foreign mount namespaces -- relevant
here because `kernel.unprivileged_userns_clone=1` on this system, so any user can run
`unshare -Urm sh -c 'mount --bind /tmp /mnt; /mnt/x'`. A device is only used if it differs
from the root filesystem's, since `/var/tmp` is normally just a directory on rootfs.

Paths are also sanitised to printable ASCII, so embedded newlines and non-UTF-8 bytes
cannot forge log records or slip past the prefix test.

**Build-verified only.** These modules compile warning-free at `W=1` against the installed
headers, and the sysfs parameters were verified by decoding `__param` in the built `.ko`.
The behavioural fixes have **not** been load-tested on a running kernel.

## Build
```bash
make
```

## Load & Test
```bash
# 1. Load in audit-only mode:
sudo insmod exec_audit.ko

# 2. Stream live executions in another terminal:
sudo cat /dev/exec_audit

# 3. Enable enforcement (kills processes exec'ing from /tmp and /dev/shm):
echo 1 | sudo tee /sys/module/exec_audit/parameters/enforce

# Test blocking:
cp /bin/true /tmp/test_bin && /tmp/test_bin   # -> Killed
```

## Unload
```bash
sudo rmmod exec_audit
```

## Module Parameters
All parameters live in the C shim, because Rust `module!` parameters are emitted with
`perm == 0` and get no `/sys/module/.../parameters/` entries at all. These are all
runtime-writable under `/sys/module/exec_audit/parameters/`.

| Parameter | Default | Description |
|---|---|---|
| `enforce` | `N` | `SIGKILL` processes executing from untrusted paths |
| `block_tmp` | `Y` | Flag/block executions from `/tmp/` and `/var/tmp/` |
| `block_shm` | `Y` | Flag/block executions from `/dev/shm/` |
| `log_all` | `Y` | Stream all `execve` events (`N` = flagged/blocked only) |
| `block_memfd` | `N` | Flag/block fileless exec via `memfd_create()`+`fexecve` |
| `dmesg_blocked` | `Y` | Print flagged/blocked events to `dmesg` (rate-limited) |

`block_memfd` is **off by default on purpose**: some legitimate software (Go binaries,
certain package managers) executes from a memfd, and killing those would break the system.
Turn it on if you want fileless execution stopped and have checked nothing you rely on uses
it. Detection works by matching the `/memfd:` path prefix, which the kernel generates and a
real file cannot have (a memfd name cannot contain `/`). Verified on this kernel: a memfd
exec is logged as `path=/memfd:x (deleted)`.

Read-only counters in the same directory: `total_execs`, `blocked_execs`, and
`dropped_events` (lines evicted from the 64-slot ring before a reader consumed them).

## Limitations — please read before relying on this

**This is defence in depth and a monitoring tool, not a robust execution control.**

1. **`SIGKILL` is not a refusal.** A kprobe `pre_handler`'s return value is discarded, so
   `security_bprm_check()` still returns 0 and the exec proceeds; the task is killed on its
   way back to userspace. Consequences: the whole thread group dies rather than `execve()`
   returning `-EPERM`, the caller cannot handle the failure, and a process that can be
   induced to exec a `/tmp` path can be killed on demand. Refusing properly needs a real
   LSM hook (`bprm_check_security`) or a BPF LSM program.
2. **Interpreters and loaders bypass it entirely.** `bash /tmp/x.sh`, `python /tmp/x.py` and
   `/lib64/ld-linux-x86-64.so.2 /tmp/x` all run untrusted code from `/tmp` while the file
   passed to `execve()` is a trusted interpreter. No exec hook can see this; only `noexec`
   can.
3. **Mount `noexec` is the actual control.** On this system `/tmp` and `/dev/shm` are
   `tmpfs rw,nosuid,nodev`. Adding `noexec` costs nothing and is enforced by the kernel at
   `mmap`/`execve` time:
   ```
   # /etc/fstab
   tmpfs  /tmp      tmpfs  rw,nosuid,nodev,noexec,size=4G  0 0
   tmpfs  /dev/shm  tmpfs  rw,nosuid,nodev,noexec          0 0
   ```
4. **x86_64 is the tested architecture.** Argument fetch uses the arch-generic
   `regs_get_kernel_argument()`, but only x86_64 has been exercised.
