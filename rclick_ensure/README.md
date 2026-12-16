# `rclick_ensure` / `rclick_ensure_rs` — Linux Kernel Input Filter & Right-Click Driver

Built for **Dell Latitude 7490** (`DELL081C:00 044E:121F`) and general Linux pointer devices on kernel `7.3.7-arch1-1`.

Two implementations are included in this directory:
- **Rust (`rclick_ensure_rs.ko`)**: [rclick_rs.rs](rclick_rs.rs) + [rclick_c_shim.c](rclick_c_shim.c) (uses a small C shim because Linux `7.3.7` `rust/bindings` does not yet expose `<linux/input.h>`).
- **C (`rclick_ensure.ko`)**: [rclick_ensure.c](rclick_ensure.c) (pure C, also includes a kernel timer for deferred release).

## What It Does
1. **Attaches via `input_handler`** to pointer/touchpad devices (without replacing `hid-multitouch` or `i2c_hid_acpi`, so multitouch gestures and scrolling continue working).
2. **Debounces & Ensures `BTN_RIGHT` Delivery:** Intercepts `BTN_RIGHT` events, filters switch bounce, and enforces a minimum hold window (`debounce_ms`, default `25 ms`) via a kernel timer before emitting a clean `BTN_RIGHT` press/release pair on a virtual input device (`rclick_ensure virtual mouse`).
3. **Guaranteed Fallback (`Right Alt + Left Click`):** Holding `Right Alt` (`KEY_RIGHTALT`, keycode `100`) and clicking `BTN_LEFT` emits a clean `BTN_RIGHT` even if the physical right-click switch fails to fire.
4. **Live Diagnostics:** Enable `debug=1` to log `BTN_LEFT` / `BTN_RIGHT` events to `dmesg`, or read counters in `/sys/module/rclick_ensure/parameters/`.

## Build
```bash
make
```

## Load & Test
Load **either** the Rust module (`rclick_ensure_rs.ko`) or the C module (`rclick_ensure.ko`), not both at the same time:
```bash
# Rust version with debug logging enabled:
sudo insmod rclick_ensure_rs.ko debug=1

# Watch kernel logs while clicking:
sudo dmesg -w | grep rclick_ensure_rs
```

## Unload
```bash
sudo rmmod rclick_ensure_rs
```

## Module Parameters
| Parameter | Default | Description |
|---|---|---|
| `debounce_ms` | `25` | Minimum hold / debounce window in ms (`0` disables) |
| `fallback_key` | `100` (`KEY_RIGHTALT`) | Modifier keycode + `BTN_LEFT` -> `BTN_RIGHT` (`0` disables) |
| `vendor_filter` | `0` | Optional vendor ID filter (e.g. `0x044e` for Dell/Alps) |
| `product_filter` | `0` | Optional product ID filter (e.g. `0x121f` for Latitude 7490) |
| `debug` | `0` | Set `1` to log `BTN_LEFT`/`BTN_RIGHT` events to `dmesg` |
