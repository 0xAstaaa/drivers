# `rclick_ensure` / `rclick_ensure_rs` — Linux Kernel Input Filter & Right-Click Driver

Built for **Dell Latitude 7490** (`DELL081C:00 044E:121F`) and general Linux pointer devices
on kernel `7.3.7-arch1-1`.

Two implementations are included in this directory:
- **Rust (`rclick_ensure_rs.ko`)**: [rclick_rs.rs](rclick_rs.rs) +
  [rclick_c_shim.c](rclick_c_shim.c) (uses a C shim because Linux `7.3.7` `rust/bindings`
  does not yet expose `<linux/input.h>`, and because the timer, per-device spinlock and
  module parameters have to live in C).
- **C (`rclick_ensure.ko`)**: [rclick_ensure.c](rclick_ensure.c) (pure C).

Both now implement the same behaviour, including the deferred-release timer.

## What It Does
1. **Attaches via `input_handler`** to pointer/touchpad devices (without replacing
   `hid-multitouch` or `i2c_hid_acpi`, so multitouch gestures and scrolling continue
   working).
2. **Debounces & Ensures `BTN_RIGHT` Delivery:** Intercepts `BTN_RIGHT` events, filters
   switch bounce, and enforces a minimum hold window (`debounce_ms`, default `25 ms`) via a
   kernel timer before emitting a clean `BTN_RIGHT` press/release pair on a virtual input
   device.
3. **Guaranteed Fallback (`Right Alt + Left Click`):** Holding `Right Alt` (`KEY_RIGHTALT`,
   keycode `100`) and clicking `BTN_LEFT` emits a clean `BTN_RIGHT` even if the physical
   right-click switch fails to fire.
4. **Live Diagnostics:** Enable `debug=1` to log `BTN_LEFT` / `BTN_RIGHT` events to `dmesg`,
   or read counters in `/sys/module/<module>/parameters/`.

Keystrokes are never logged or suppressed. The filter returns immediately for every key
except the configured fallback modifier, and only `BTN_LEFT`/`BTN_RIGHT` are ever logged
(and only under `debug=1`).

## Build
```bash
make
```

## Load & Test
Load **either** the Rust module (`rclick_ensure_rs.ko`) or the C module
(`rclick_ensure.ko`), not both at the same time. (Each now refuses to attach to the other's
virtual device, so loading both no longer causes an event feedback loop — but it is still
pointless, as you get two virtual right-click devices.)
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
Both modules expose the same set, runtime-writable under
`/sys/module/rclick_ensure[_rs]/parameters/`. For the Rust module these are declared in the
C shim, because Rust `module!` parameters are emitted with `perm == 0` and get no sysfs
entries at all.

| Parameter | Default | Description |
|---|---|---|
| `debounce_ms` | `25` | Minimum hold / debounce window in ms (`0` disables) |
| `fallback_key` | `100` (`KEY_RIGHTALT`) | Modifier keycode + `BTN_LEFT` -> `BTN_RIGHT` (`0` disables). Rejected with `-ERANGE` if `>= KEY_CNT` |
| `vendor_filter` | `0` | Optional vendor ID filter (e.g. `0x044e` for Dell/Alps) |
| `product_filter` | `0` | Optional product ID filter (e.g. `0x121f` for Latitude 7490) |
| `debug` | `0` | Set `1` to log `BTN_LEFT`/`BTN_RIGHT` events to `dmesg` |

Read-only counters in the same directory: `rclick_count`, `bounces_filtered`,
`fallback_count`.

## Notes
- The virtual device reports a synthetic `BUS_VIRTUAL 1d6b:0001` (C) / `1d6b:0002` (Rust)
  rather than reusing the physical touchpad's `044e:121f`, so hwdb/libinput quirks meant for
  the real device are not applied to it.
- It declares only `EV_KEY`/`BTN_RIGHT`, with no relative axes. udev still tags it
  `ID_INPUT_MOUSE=1` (its `input_id` builtin keys on the `BTN_MOUSE..BTN_JOYSTICK` range),
  so libinput picks it up. Verify on your system with:
  ```bash
  udevadm info /sys/devices/virtual/input/inputN | grep ID_INPUT
  ```
- Changing `vendor_filter` / `product_filter` / `fallback_key` at runtime only affects
  devices that connect afterwards; already-attached devices keep the classification they got
  at connect time. Re-plug the device or reload the module to re-evaluate.
