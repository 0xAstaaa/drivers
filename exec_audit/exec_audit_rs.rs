// SPDX-License-Identifier: GPL-2.0

//! `exec_audit` — Rust Linux kernel process execution guard & live `/dev/exec_audit` stream.
//!
//! Hooks `security_bprm_check` via kprobe, audits every `execve` with PID, PPID,
//! UID, `comm`, and binary path, and optionally blocks execution from untrusted
//! writable directories (`/tmp/`, `/dev/shm/`, `/var/tmp/`).

use core::ffi::{c_char, c_int, c_uint, CStr};
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use kernel::prelude::*;

module! {
    type: ExecAuditModule,
    name: "exec_audit",
    authors: ["Antigravity"],
    description: "Rust process execution guard & /dev/exec_audit live stream",
    license: "GPL",
    params: {
        enforce: bool {
            default: false,
            description: "Block (SIGKILL) executions from untrusted paths (default: false = audit only)",
        },
        block_tmp: bool {
            default: true,
            description: "Flag/block executions from /tmp/ and /var/tmp/ (default: true)",
        },
        block_shm: bool {
            default: true,
            description: "Flag/block executions from /dev/shm/ (default: true)",
        },
        log_all: bool {
            default: true,
            description: "Stream all execve events to /dev/exec_audit (false = flagged/blocked only)",
        },
        dmesg_blocked: bool {
            default: true,
            description: "Log flagged/blocked executions to dmesg (default: true)",
        },
    },
}

const RING_SLOTS: usize = 64;
const SLOT_LEN: usize = 256;

static TOTAL_EXECS: AtomicU64 = AtomicU64::new(0);
static BLOCKED_EXECS: AtomicU64 = AtomicU64::new(0);

struct RingSlot {
    len: usize,
    buf: [u8; SLOT_LEN],
}

impl RingSlot {
    const fn empty() -> Self {
        Self {
            len: 0,
            buf: [0; SLOT_LEN],
        }
    }
}

struct LineWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> LineWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
}

impl core::fmt::Write for LineWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
        Ok(())
    }
}

struct EventRing {
    head: usize,
    tail: usize,
    count: usize,
    slots: [RingSlot; RING_SLOTS],
}

impl EventRing {
    const fn new() -> Self {
        const EMPTY: RingSlot = RingSlot::empty();
        Self {
            head: 0,
            tail: 0,
            count: 0,
            slots: [EMPTY; RING_SLOTS],
        }
    }

    fn push(&mut self, line: &[u8]) {
        let slot = &mut self.slots[self.head];
        let n = line.len().min(SLOT_LEN);
        slot.buf[..n].copy_from_slice(&line[..n]);
        slot.len = n;

        self.head = (self.head + 1) % RING_SLOTS;
        if self.count == RING_SLOTS {
            self.tail = (self.tail + 1) % RING_SLOTS;
        } else {
            self.count += 1;
        }
    }

    fn pop_into(&mut self, out: &mut [u8]) -> usize {
        if self.count == 0 {
            return 0;
        }
        let slot = &self.slots[self.tail];
        let n = slot.len.min(out.len());
        out[..n].copy_from_slice(&slot.buf[..n]);
        self.tail = (self.tail + 1) % RING_SLOTS;
        self.count -= 1;
        n
    }
}

struct SpinRing {
    locked: AtomicBool,
    inner: core::cell::UnsafeCell<EventRing>,
}

// SAFETY: Access to `inner` is serialized via `locked` (spin-guard) with IRQ-safe
// disabling performed in the C shim or via atomic try-lock.
unsafe impl Sync for SpinRing {}

static EVENT_RING: SpinRing = SpinRing {
    locked: AtomicBool::new(false),
    inner: core::cell::UnsafeCell::new(EventRing::new()),
};

static RING_PENDING: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    fn exec_audit_shim_init() -> c_int;
    fn exec_audit_shim_exit();
    fn exec_audit_shim_wake_readers();
}

#[inline]
fn cstr_to_str<'a>(ptr: *const c_char, fallback: &'a str) -> &'a str {
    if ptr.is_null() {
        return fallback;
    }
    // SAFETY: Caller passes valid NUL-terminated kernel C strings.
    unsafe { CStr::from_ptr(ptr) }.to_str().unwrap_or(fallback)
}

#[inline]
fn is_untrusted_path(path: &str) -> bool {
    let chk_tmp = module_parameters::block_tmp.value();
    let chk_shm = module_parameters::block_shm.value();

    if chk_tmp && (path.starts_with("/tmp/") || path.starts_with("/var/tmp/")) {
        return true;
    }
    if chk_shm && path.starts_with("/dev/shm/") {
        return true;
    }
    false
}

/// Evaluates an `execve` event from `security_bprm_check` and logs it to `/dev/exec_audit`.
/// Returns `true` if execution should be blocked (`enforce=true` and untrusted path).
#[unsafe(no_mangle)]
pub extern "C" fn exec_audit_rs_on_exec(
    pid: c_int,
    ppid: c_int,
    uid: c_uint,
    comm: *const c_char,
    filename: *const c_char,
) -> bool {
    TOTAL_EXECS.fetch_add(1, Ordering::Relaxed);

    let comm_str = cstr_to_str(comm, "?");
    let path_str = cstr_to_str(filename, "?");
    let untrusted = is_untrusted_path(path_str);
    let enforce = module_parameters::enforce.value();
    let should_block = untrusted && enforce;

    if untrusted {
        if should_block {
            BLOCKED_EXECS.fetch_add(1, Ordering::Relaxed);
        }
        if module_parameters::dmesg_blocked.value() {
            pr_warn!(
                "{} untrusted exec pid={} ppid={} uid={} comm={} path={}\n",
                if should_block { "BLOCKED" } else { "FLAGGED" },
                pid,
                ppid,
                uid,
                comm_str,
                path_str
            );
        }
    }

    if untrusted || module_parameters::log_all.value() {
        let tag = if should_block {
            "BLOCK"
        } else if untrusted {
            "FLAG "
        } else {
            "ALLOW"
        };

        let mut tmp = [0u8; SLOT_LEN];
        let mut w = LineWriter::new(&mut tmp);
        let _ = writeln!(
            w,
            "[{}] pid={} ppid={} uid={} comm={} path={}",
            tag, pid, ppid, uid, comm_str, path_str
        );
        let len = w.pos;

        // Spin-acquire ring buffer
        while EVENT_RING
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: `EVENT_RING.locked` is held exclusively.
        let count = unsafe {
            let ring = &mut *EVENT_RING.inner.get();
            ring.push(&tmp[..len]);
            ring.count
        };
        RING_PENDING.store(count, Ordering::Release);
        EVENT_RING.locked.store(false, Ordering::Release);

        // SAFETY: Wakes any sleeping `/dev/exec_audit` readers.
        unsafe { exec_audit_shim_wake_readers() };
    }

    should_block
}

/// Returns `true` if `/dev/exec_audit` has at least one buffered event line.
#[unsafe(no_mangle)]
pub extern "C" fn exec_audit_rs_has_data() -> bool {
    RING_PENDING.load(Ordering::Acquire) > 0
}

/// Pops one formatted event line into `out` (up to `out_len` bytes). Returns bytes written.
#[unsafe(no_mangle)]
pub extern "C" fn exec_audit_rs_pop_line(out: *mut u8, out_len: usize) -> usize {
    if out.is_null() || out_len == 0 {
        return 0;
    }

    while EVENT_RING
        .locked
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }

    // SAFETY: `EVENT_RING.locked` is held exclusively and `out` is a valid buffer of `out_len`.
    let (written, count) = unsafe {
        let slice = core::slice::from_raw_parts_mut(out, out_len);
        let ring = &mut *EVENT_RING.inner.get();
        let n = ring.pop_into(slice);
        (n, ring.count)
    };
    RING_PENDING.store(count, Ordering::Release);
    EVENT_RING.locked.store(false, Ordering::Release);

    written
}

struct ExecAuditModule;

impl kernel::Module for ExecAuditModule {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        // SAFETY: Registers kprobe on `security_bprm_check` and `/dev/exec_audit`.
        let err = unsafe { exec_audit_shim_init() };
        if err != 0 {
            return Err(Error::from_errno(err));
        }

        pr_info!(
            "loaded (enforce={}, block_tmp={}, block_shm={}, log_all={})\n",
            module_parameters::enforce.value(),
            module_parameters::block_tmp.value(),
            module_parameters::block_shm.value(),
            module_parameters::log_all.value()
        );
        Ok(Self)
    }
}

impl Drop for ExecAuditModule {
    fn drop(&mut self) {
        // SAFETY: Unregisters kprobe and `/dev/exec_audit`.
        unsafe { exec_audit_shim_exit() };
        pr_info!(
            "unloaded (total_execs={}, blocked_execs={})\n",
            TOTAL_EXECS.load(Ordering::Relaxed),
            BLOCKED_EXECS.load(Ordering::Relaxed)
        );
    }
}
