# `drivers`

A collection of Linux kernel drivers (in **C** and **Rust**) built to solve real-world hardware/input issues and improve system efficiency.

## Drivers

| Folder | Module(s) | Language | Purpose |
|---|---|---|---|
| [`rclick_ensure/`](rclick_ensure/) | `rclick_ensure.ko`, `rclick_ensure_rs.ko` | C & Rust | Input filter & virtual `BTN_RIGHT` driver that debounces failing right-click switches and provides a `Right Alt + Left Click` fallback |
| [`exec_audit/`](exec_audit/) | `exec_audit.ko` | Rust | Process execution guard & live `/dev/exec_audit` stream that audits `execve` and optionally blocks `/tmp/` & `/dev/shm/` executions |

## Prerequisites

- Linux kernel headers for your running kernel (`/lib/modules/$(uname -r)/build`)
- `gcc` and `make`
- For Rust modules (requires a `CONFIG_RUST=y` kernel): `rustc` and `bindgen`

## Build All Drivers

```bash
make
```

To build or clean a specific driver:

```bash
make -C rclick_ensure
make -C rclick_ensure clean
```

To clean all build artifacts:

```bash
make clean
```

## License

GPL-2.0
