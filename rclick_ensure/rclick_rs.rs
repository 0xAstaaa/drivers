// SPDX-License-Identifier: GPL-2.0

//! `rclick_ensure_rs` — Rust Linux kernel input filter & virtual right-click driver.
//!
//! Designed for Dell Latitude 7490 (`DELL081C:00 044E:121F`) and general Linux
//! pointer devices experiencing intermittent `BTN_RIGHT` drops or switch bounce.

use core::ffi::{c_char, c_int, c_uint, c_void, CStr};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use kernel::prelude::*;

module! {
    type: RclickEnsureRsModule,
    name: "rclick_ensure_rs",
    authors: ["Antigravity"],
    description: "Rust input filter & virtual BTN_RIGHT driver for Dell Latitude 7490",
    license: "GPL",
    params: {
        debounce_ms: u32 {
            default: 25,
            description: "Right-click debounce/minimum-hold window in ms (default: 25)",
        },
        fallback_key: u32 {
            default: 100,
            description: "Modifier keycode + BTN_LEFT -> BTN_RIGHT (0 to disable, default: 100=KEY_RIGHTALT)",
        },
        debug: bool {
            default: false,
            description: "Enable dmesg logging of BTN_LEFT / BTN_RIGHT events",
        },
    },
}

const EV_KEY: c_uint = 0x01;
const BTN_LEFT: c_uint = 0x110;
const BTN_RIGHT: c_uint = 0x111;

static FALLBACK_MOD_HELD: AtomicU32 = AtomicU32::new(0);
static RCLICK_COUNT: AtomicU64 = AtomicU64::new(0);
static BOUNCE_COUNT: AtomicU64 = AtomicU64::new(0);
static FALLBACK_COUNT: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" {
    fn rclick_shim_init() -> c_int;
    fn rclick_shim_exit();
    fn rclick_shim_ktime_ns() -> u64;
    fn rclick_shim_emit_rclick(value: c_int);
}

struct DevState {
    is_pointer: bool,
    is_keyboard: bool,
    rclick_active: AtomicBool,
    fallback_lclick_active: AtomicBool,
    last_press_ns: AtomicU64,
}

/// Allocates per-device state when a matching input device connects.
#[unsafe(no_mangle)]
pub extern "C" fn rclick_rs_on_connect(
    name: *const c_char,
    vendor: u16,
    product: u16,
    is_ptr: bool,
    is_kbd: bool,
) -> *mut c_void {
    let Ok(boxed) = KBox::new(
        DevState {
            is_pointer: is_ptr,
            is_keyboard: is_kbd,
            rclick_active: AtomicBool::new(false),
            fallback_lclick_active: AtomicBool::new(false),
            last_press_ns: AtomicU64::new(0),
        },
        GFP_KERNEL,
    ) else {
        return core::ptr::null_mut();
    };

    // SAFETY: `name` is a valid NUL-terminated C string if non-null.
    let dev_name = if name.is_null() {
        "unknown"
    } else {
        unsafe { CStr::from_ptr(name) }.to_str().unwrap_or("unknown")
    };
    pr_info!(
        "attached to '{}' (vendor=0x{:04x} product=0x{:04x} ptr={} kbd={})\n",
        dev_name,
        vendor,
        product,
        is_ptr,
        is_kbd
    );

    KBox::into_raw(boxed) as *mut c_void
}

/// Frees per-device state and releases any active virtual right-click on disconnect.
#[unsafe(no_mangle)]
pub extern "C" fn rclick_rs_on_disconnect(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: `ctx` was created by `KBox::into_raw` in `rclick_rs_on_connect`.
    let state = unsafe { KBox::from_raw(ctx as *mut DevState) };
    if state.rclick_active.load(Ordering::Acquire)
        || state.fallback_lclick_active.load(Ordering::Acquire)
    {
        // SAFETY: `rclick_shim_emit_rclick` is safe while module is active.
        unsafe { rclick_shim_emit_rclick(0) };
    }
}

/// Filters `EV_KEY` events for `BTN_RIGHT`, `BTN_LEFT`, and the fallback modifier key.
#[unsafe(no_mangle)]
pub extern "C" fn rclick_rs_on_event(
    ctx: *mut c_void,
    r#type: c_uint,
    code: c_uint,
    value: c_int,
) -> bool {
    if r#type != EV_KEY || ctx.is_null() {
        return false;
    }

    // SAFETY: `ctx` is a valid `DevState` pointer while the device is connected.
    let state = unsafe { &*(ctx as *const DevState) };
    let fb_key = module_parameters::fallback_key.value();
    let dbg = module_parameters::debug.value();
    let debounce_ns = (module_parameters::debounce_ms.value() as u64) * 1_000_000;

    if state.is_keyboard && fb_key != 0 && code == fb_key {
        if value == 1 {
            FALLBACK_MOD_HELD.fetch_add(1, Ordering::Relaxed);
        } else if value == 0 {
            let _ = FALLBACK_MOD_HELD.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
        }
        return false;
    }

    if !state.is_pointer {
        return false;
    }

    if code == BTN_RIGHT {
        // SAFETY: `rclick_shim_ktime_ns` calls `ktime_get_ns()`.
        let now_ns = unsafe { rclick_shim_ktime_ns() };

        if value == 1 {
            if !state.rclick_active.swap(true, Ordering::AcqRel) {
                state.last_press_ns.store(now_ns, Ordering::Release);
                RCLICK_COUNT.fetch_add(1, Ordering::Relaxed);
                if dbg {
                    pr_info!("BTN_RIGHT press -> ensured via virtual mouse\n");
                }
                // SAFETY: `rclick_shim_emit_rclick` is safe when module is active.
                unsafe { rclick_shim_emit_rclick(1) };
            } else {
                BOUNCE_COUNT.fetch_add(1, Ordering::Relaxed);
                if dbg {
                    pr_info!("BTN_RIGHT duplicate press bounce suppressed\n");
                }
            }
            return true;
        }

        if value == 0 {
            let pressed_at = state.last_press_ns.load(Ordering::Acquire);
            if debounce_ns > 0 && now_ns.saturating_sub(pressed_at) < debounce_ns {
                BOUNCE_COUNT.fetch_add(1, Ordering::Relaxed);
                if dbg {
                    pr_info!("BTN_RIGHT bounce release suppressed (< debounce_ms)\n");
                }
                return true;
            }
            if state.rclick_active.swap(false, Ordering::AcqRel) {
                if dbg {
                    pr_info!("BTN_RIGHT release\n");
                }
                // SAFETY: `rclick_shim_emit_rclick` is safe when module is active.
                unsafe { rclick_shim_emit_rclick(0) };
            }
            return true;
        }
        return false;
    }

    if code == BTN_LEFT {
        if dbg {
            pr_info!("BTN_LEFT val={}\n", value);
        }

        if fb_key != 0 {
            if value == 1 && FALLBACK_MOD_HELD.load(Ordering::Acquire) > 0 {
                state.fallback_lclick_active.store(true, Ordering::Release);
                FALLBACK_COUNT.fetch_add(1, Ordering::Relaxed);
                // SAFETY: `rclick_shim_emit_rclick` is safe when module is active.
                unsafe { rclick_shim_emit_rclick(1) };
                return true;
            }
            if value == 0 && state.fallback_lclick_active.swap(false, Ordering::AcqRel) {
                // SAFETY: `rclick_shim_emit_rclick` is safe when module is active.
                unsafe { rclick_shim_emit_rclick(0) };
                return true;
            }
        }
    }

    false
}

struct RclickEnsureRsModule;

impl kernel::Module for RclickEnsureRsModule {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        // SAFETY: Registers the virtual mouse and input handler via C shim.
        let err = unsafe { rclick_shim_init() };
        if err != 0 {
            return Err(Error::from_errno(err));
        }

        pr_info!(
            "loaded (debounce_ms={}, fallback_key={}, debug={})\n",
            module_parameters::debounce_ms.value(),
            module_parameters::fallback_key.value(),
            module_parameters::debug.value()
        );
        Ok(Self)
    }
}

impl Drop for RclickEnsureRsModule {
    fn drop(&mut self) {
        // SAFETY: Unregisters input handler and virtual mouse via C shim.
        unsafe { rclick_shim_exit() };
        pr_info!(
            "unloaded (rclick={}, bounces_filtered={}, fallback={})\n",
            RCLICK_COUNT.load(Ordering::Relaxed),
            BOUNCE_COUNT.load(Ordering::Relaxed),
            FALLBACK_COUNT.load(Ordering::Relaxed)
        );
    }
}
