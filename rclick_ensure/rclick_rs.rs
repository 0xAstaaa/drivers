// SPDX-License-Identifier: GPL-2.0

//! `rclick_ensure_rs` — Rust Linux kernel input filter & virtual right-click driver.
//!
//! Designed for Dell Latitude 7490 (`DELL081C:00 044E:121F`) and general Linux
//! pointer devices experiencing intermittent `BTN_RIGHT` drops or switch bounce.
//!
//! The per-device spinlock, the deferred-release timer, the module parameters and
//! the counters all live in `rclick_c_shim.c`; see the comment at the top of that
//! file for why.

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_uint, c_void, CStr};
use core::sync::atomic::{AtomicU32, Ordering};
use kernel::prelude::*;

module! {
    type: RclickEnsureRsModule,
    name: "rclick_ensure_rs",
    authors: ["Antigravity"],
    description: "Rust input filter & virtual BTN_RIGHT driver for Dell Latitude 7490",
    license: "GPL",
}

const EV_KEY: c_uint = 0x01;
const BTN_LEFT: c_uint = 0x110;
const BTN_RIGHT: c_uint = 0x111;

/// How many keyboards currently hold the fallback modifier down.
///
/// Reset whenever a keyboard connects or disconnects: previously, unplugging a
/// keyboard while Right Alt was held left this permanently above zero, after
/// which every left click was rewritten into a right click with no way back
/// short of reloading the module.
static FALLBACK_MOD_HELD: AtomicU32 = AtomicU32::new(0);

unsafe extern "C" {
    fn rclick_shim_init() -> c_int;
    fn rclick_shim_exit();
    fn rclick_shim_ktime_ns() -> u64;
    fn rclick_shim_emit_rclick(value: c_int);
    fn rclick_shim_lock(shim_ctx: *mut c_void);
    fn rclick_shim_unlock(shim_ctx: *mut c_void);
    fn rclick_shim_timer_arm(shim_ctx: *mut c_void, delay_ms: c_uint);
    fn rclick_shim_timer_cancel(shim_ctx: *mut c_void);
    fn rclick_shim_note_rclick();
    fn rclick_shim_note_bounce();
    fn rclick_shim_note_fallback();
    fn rclick_param_debounce_ms() -> c_uint;
    fn rclick_param_fallback_key() -> c_uint;
    fn rclick_param_debug() -> bool;
}

/// Mutable per-device state. Every field is accessed only while the shim's
/// per-device spinlock is held.
struct Inner {
    rclick_active: bool,
    pending_release: bool,
    fallback_lclick_active: bool,
    last_press_ns: u64,
}

struct DevState {
    shim_ctx: *mut c_void,
    is_pointer: bool,
    is_keyboard: bool,
    inner: UnsafeCell<Inner>,
}

// SAFETY: `inner` is only ever touched between `rclick_shim_lock()` and
// `rclick_shim_unlock()` on this device's own `spinlock_t`, taken with
// `spin_lock_irqsave()`. `shim_ctx`, `is_pointer` and `is_keyboard` are written
// once at connect and then only read.
unsafe impl Sync for DevState {}
// SAFETY: As above; the state is not tied to any one task or CPU.
unsafe impl Send for DevState {}

/// RAII guard over the shim's per-device spinlock.
struct Guard<'a> {
    state: &'a DevState,
}

impl<'a> Guard<'a> {
    fn new(state: &'a DevState) -> Self {
        // SAFETY: `shim_ctx` is the live `struct shim_dev_ctx` for this device.
        unsafe { rclick_shim_lock(state.shim_ctx) };
        Self { state }
    }

    fn inner(&mut self) -> &mut Inner {
        // SAFETY: The per-device spinlock is held for this guard's lifetime,
        // giving exclusive access.
        unsafe { &mut *self.state.inner.get() }
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        // SAFETY: Releases the lock this guard acquired.
        unsafe { rclick_shim_unlock(self.state.shim_ctx) };
    }
}

/// Allocates per-device state when a matching input device connects.
#[unsafe(no_mangle)]
pub extern "C" fn rclick_rs_on_connect(
    shim_ctx: *mut c_void,
    name: *const c_char,
    vendor: u16,
    product: u16,
    is_ptr: bool,
    is_kbd: bool,
) -> *mut c_void {
    if shim_ctx.is_null() {
        return core::ptr::null_mut();
    }

    let Ok(boxed) = KBox::new(
        DevState {
            shim_ctx,
            is_pointer: is_ptr,
            is_keyboard: is_kbd,
            inner: UnsafeCell::new(Inner {
                rclick_active: false,
                pending_release: false,
                fallback_lclick_active: false,
                last_press_ns: 0,
            }),
        },
        GFP_KERNEL,
    ) else {
        return core::ptr::null_mut();
    };

    if is_kbd {
        // Drop any stale held-modifier count from a previous keyboard.
        FALLBACK_MOD_HELD.store(0, Ordering::Release);
    }

    let dev_name = if name.is_null() {
        "unknown"
    } else {
        // SAFETY: `name` is a valid NUL-terminated C string when non-null, owned
        // by the input device and valid for this call.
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
    // SAFETY: `ctx` was created by `KBox::into_raw` in `rclick_rs_on_connect`,
    // and the shim has already stopped events and synced the timer.
    let state = unsafe { KBox::from_raw(ctx as *mut DevState) };

    let release = {
        let mut guard = Guard::new(&state);
        let inner = guard.inner();
        let release = inner.rclick_active || inner.fallback_lclick_active;
        inner.rclick_active = false;
        inner.pending_release = false;
        inner.fallback_lclick_active = false;
        release
    };

    if release {
        // SAFETY: The virtual device is live until `rclick_shim_exit()`.
        unsafe { rclick_shim_emit_rclick(0) };
    }

    if state.is_keyboard {
        // A keyboard unplugged mid-chord must not leave the modifier latched.
        FALLBACK_MOD_HELD.store(0, Ordering::Release);
    }
}

/// Emits the deferred `BTN_RIGHT` release once the minimum-hold window expires.
///
/// Without this the Rust module simply swallowed an early release and left the
/// virtual button stuck down until the next slow click.
#[unsafe(no_mangle)]
pub extern "C" fn rclick_rs_on_release_timer(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: The shim syncs this timer before freeing `ctx`, so it is live here.
    let state = unsafe { &*(ctx as *const DevState) };

    let mut guard = Guard::new(state);
    let inner = guard.inner();
    if inner.rclick_active && inner.pending_release {
        inner.rclick_active = false;
        inner.pending_release = false;
        // Emitted while still holding the lock, so a press racing on another CPU
        // cannot slip in between the state change and the emit.
        // SAFETY: The virtual device is live until `rclick_shim_exit()`.
        unsafe { rclick_shim_emit_rclick(0) };
        // SAFETY: Plain parameter read in the C shim.
        if unsafe { rclick_param_debug() } {
            pr_info!("deferred BTN_RIGHT release emitted\n");
        }
    }
}

/// Handles a `BTN_RIGHT` transition. Returns `true` to suppress the original event.
fn handle_rclick(state: &DevState, value: c_int) -> bool {
    // SAFETY: Plain parameter reads in the C shim.
    let (debounce_ms, dbg) =
        unsafe { (rclick_param_debounce_ms(), rclick_param_debug()) };
    let debounce_ns = (debounce_ms as u64) * 1_000_000;
    // SAFETY: Wraps `ktime_get_ns()`.
    let now_ns = unsafe { rclick_shim_ktime_ns() };

    let mut guard = Guard::new(state);
    let inner = guard.inner();

    if value == 1 {
        if !inner.rclick_active {
            inner.rclick_active = true;
            inner.pending_release = false;
            inner.last_press_ns = now_ns;
            // SAFETY: Increments an atomic_long_t in the shim.
            unsafe { rclick_shim_note_rclick() };
            // SAFETY: shim_ctx is live; cancelling an unarmed timer is fine.
            unsafe { rclick_shim_timer_cancel(state.shim_ctx) };
            // SAFETY: The virtual device is live until `rclick_shim_exit()`.
            unsafe { rclick_shim_emit_rclick(1) };
            if dbg {
                pr_info!("BTN_RIGHT press -> ensured via virtual mouse\n");
            }
        } else {
            // Press while already active: switch bounce. If a release was
            // pending, cancel it -- the button never actually came up.
            if inner.pending_release {
                inner.pending_release = false;
                // SAFETY: shim_ctx is live.
                unsafe { rclick_shim_timer_cancel(state.shim_ctx) };
            }
            // SAFETY: Increments an atomic_long_t in the shim.
            unsafe { rclick_shim_note_bounce() };
            if dbg {
                pr_info!("BTN_RIGHT bounce press suppressed\n");
            }
        }
        return true;
    }

    if value == 0 {
        if !inner.rclick_active || inner.pending_release {
            return true;
        }

        let held_ns = now_ns.saturating_sub(inner.last_press_ns);
        if debounce_ns > 0 && held_ns < debounce_ns {
            // Defer the release instead of dropping it.
            inner.pending_release = true;
            let remaining_ms = ((debounce_ns - held_ns) / 1_000_000) as c_uint;
            // SAFETY: shim_ctx is live; mod_timer does not sleep.
            unsafe { rclick_shim_timer_arm(state.shim_ctx, remaining_ms) };
            // SAFETY: Increments an atomic_long_t in the shim.
            unsafe { rclick_shim_note_bounce() };
            if dbg {
                pr_info!("BTN_RIGHT early release deferred ({} ms)\n", remaining_ms);
            }
            return true;
        }

        inner.rclick_active = false;
        inner.pending_release = false;
        // SAFETY: shim_ctx is live.
        unsafe { rclick_shim_timer_cancel(state.shim_ctx) };
        // SAFETY: The virtual device is live until `rclick_shim_exit()`.
        unsafe { rclick_shim_emit_rclick(0) };
        if dbg {
            pr_info!("BTN_RIGHT release\n");
        }
        return true;
    }

    false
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

    // SAFETY: `ctx` is a valid `DevState` pointer while the device is connected;
    // the shim stops delivering events before freeing it.
    let state = unsafe { &*(ctx as *const DevState) };
    // SAFETY: Plain parameter reads in the C shim.
    let (fb_key, dbg) = unsafe { (rclick_param_fallback_key(), rclick_param_debug()) };

    // Track the fallback modifier. Note this never logs or suppresses keystrokes.
    if state.is_keyboard && fb_key != 0 && code == fb_key {
        if value == 1 {
            FALLBACK_MOD_HELD.fetch_add(1, Ordering::AcqRel);
        } else if value == 0 {
            let _ = FALLBACK_MOD_HELD.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |v| Some(v.saturating_sub(1)),
            );
        }
        return false;
    }

    if !state.is_pointer {
        return false;
    }

    if code == BTN_RIGHT {
        return handle_rclick(state, value);
    }

    if code == BTN_LEFT {
        if dbg {
            pr_info!("BTN_LEFT val={}\n", value);
        }

        if fb_key != 0 {
            let mut guard = Guard::new(state);
            let inner = guard.inner();

            if value == 1 && FALLBACK_MOD_HELD.load(Ordering::Acquire) > 0 {
                inner.fallback_lclick_active = true;
                // SAFETY: Increments an atomic_long_t in the shim.
                unsafe { rclick_shim_note_fallback() };
                // SAFETY: The virtual device is live until `rclick_shim_exit()`.
                unsafe { rclick_shim_emit_rclick(1) };
                return true;
            }
            if value == 0 && inner.fallback_lclick_active {
                inner.fallback_lclick_active = false;
                // SAFETY: The virtual device is live until `rclick_shim_exit()`.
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

        pr_info!("loaded (see /sys/module/rclick_ensure_rs/parameters/)\n");
        Ok(Self)
    }
}

impl Drop for RclickEnsureRsModule {
    fn drop(&mut self) {
        // SAFETY: Unregisters input handler and virtual mouse via C shim.
        unsafe { rclick_shim_exit() };
        pr_info!("unloaded\n");
    }
}
