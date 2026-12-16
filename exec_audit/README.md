# `exec_audit` — Rust Process Execution Guard & Live Audit Stream

A lightweight Linux kernel module written in **Rust** (`exec_audit_rs.rs` + minimal kprobe/miscdev C shim `exec_audit_shim.c`) that monitors process executions (`security_bprm_check`), streams live events to `/dev/exec_audit`, and can block untrusted binaries from executing out of `/tmp/`, `/var/tmp/`, or `/dev/shm/`.

## Features
- **Live Event Stream (`/dev/exec_audit`):** Streams formatted `[ALLOW]`, `[FLAG ]`, and `[BLOCK]` lines with `pid`, `ppid`, `uid`, `comm`, and `path`. Supports blocking `read()` and `poll()`.
- **Untrusted Path Guard (`enforce=1`):** Sends `SIGKILL` before execution if a binary or script is launched from `/tmp/`, `/var/tmp/`, or `/dev/shm/`.
- **Safe Default (`enforce=0`):** Starts in audit-only mode so you can inspect traffic before enabling enforcement.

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

# 3. Enable enforcement (blocks /tmp and /dev/shm executions):
echo 1 | sudo tee /sys/module/exec_audit/parameters/enforce

# Test blocking:
cp /bin/true /tmp/test_bin && /tmp/test_bin   # -> Killed
```

## Unload
```bash
sudo rmmod exec_audit
```

## Module Parameters
| Parameter | Default | Description |
|---|---|---|
| `enforce` | `N` | Block (`SIGKILL`) executions from untrusted paths |
| `block_tmp` | `Y` | Flag/block executions from `/tmp/` and `/var/tmp/` |
| `block_shm` | `Y` | Flag/block executions from `/dev/shm/` |
| `log_all` | `Y` | Stream all `execve` events (`N` = flagged/blocked only) |
| `dmesg_blocked` | `Y` | Print flagged/blocked events to `dmesg` |
