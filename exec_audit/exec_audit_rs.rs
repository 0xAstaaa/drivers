// SPDX-License-Identifier: GPL-2.0

//! `exec_audit` — Rust Linux kernel process execution guard & live `/dev/exec_audit` stream.
//!
//! Hooks `security_bprm_check` via kprobe, audits every `execve` with PID, PPID,
//! UID, `comm`, and the *resolved* binary path, and optionally blocks execution
//! from untrusted writable directories (`/tmp/`, `/dev/shm/`, `/var/tmp/`).
//!
//! Path resolution, sanitisation, the ring spinlock, module parameters and the
//! counters all live in `exec_audit_shim.c`; see the comment at the top of that
//! file for why.

use core::ffi::{c_char, c_int, c_uint, CStr};
use core::fmt::Write as _;
use kernel::prelude::*;

module! {
    type: ExecAuditModule,
    name: "exec_audit",
    authors: ["Antigravity"],
    description: "Rust process execution guard & /dev/exec_audit live stream",
    license: "GPL",
}

const RING_SLOTS: usize = 64;
const SLOT_LEN: usize = 256;

/// The executed file lives on the same filesystem as /tmp or /var/tmp.
const SB_TMP: c_uint = 0x1;
/// The executed file lives on the same filesystem as /dev/shm.
const SB_SHM: c_uint = 0x2;

unsafe extern "C" {
    fn exec_audit_shim_init() -> c_int;
    fn exec_audit_shim_exit();
    fn exec_audit_shim_wake_readers();
    fn exec_audit_shim_ring_lock() -> c_ulong;
    fn exec_audit_shim_ring_unlock(flags: c_ulong);
    fn exec_audit_shim_warn(
        blocked: bool,
        pid: c_int,
        ppid: c_int,
        uid: c_uint,
        comm: *const c_char,
        path: *const c_char,
    );
    fn exec_audit_shim_note_blocked();
    fn exec_audit_shim_note_dropped();
    fn exec_audit_param_enforce() -> bool;
    fn exec_audit_param_block_tmp() -> bool;
    fn exec_audit_param_block_shm() -> bool;
    fn exec_audit_param_block_memfd() -> bool;
    fn exec_audit_param_log_all() -> bool;
    fn exec_audit_param_dmesg_blocked() -> bool;
}

#[allow(non_camel_case_types)]
type c_ulong = usize;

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

/// Fixed-capacity byte writer. Always leaves room for a terminating newline so a
/// truncated record cannot run into the next one.
struct LineWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    truncated: bool,
}

impl<'a> LineWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            truncated: false,
        }
    }

    /// Capacity usable for payload, reserving one byte for the trailing '\n'.
    fn limit(&self) -> usize {
        self.buf.len() - 1
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        let avail = self.limit().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
        if n < bytes.len() {
            self.truncated = true;
        }
    }

    /// Terminates the record. Guaranteed to append '\n' within bounds.
    fn finish(mut self) -> usize {
        if self.truncated {
            // Make truncation visible rather than silently shortening a path.
            let marker = b"...";
            let start = self.pos.min(self.limit().saturating_sub(marker.len()));
            let end = (start + marker.len()).min(self.limit());
            self.buf[start..end].copy_from_slice(&marker[..end - start]);
            self.pos = end;
        }
        self.buf[self.pos] = b'\n';
        self.pos + 1
    }
}

impl core::fmt::Write for LineWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.write_bytes(s.as_bytes());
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

    /// Returns `true` if an unread line had to be evicted to make room.
    fn push(&mut self, line: &[u8]) -> bool {
        let slot = &mut self.slots[self.head];
        let n = line.len().min(SLOT_LEN);
        slot.buf[..n].copy_from_slice(&line[..n]);
        slot.len = n;

        self.head = (self.head + 1) % RING_SLOTS;
        let evicted = self.count == RING_SLOTS;
        if evicted {
            self.tail = (self.tail + 1) % RING_SLOTS;
        } else {
            self.count += 1;
        }
        evicted
    }

    /// Copies one whole line out. The caller guarantees `out` is at least
    /// `SLOT_LEN` bytes, so a record is never split or partially discarded.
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

struct Ring {
    inner: core::cell::UnsafeCell<EventRing>,
}

// SAFETY: `inner` is only ever touched between `exec_audit_shim_ring_lock()` and
// `exec_audit_shim_ring_unlock()`, which is a real `spinlock_t` taken with
// `spin_lock_irqsave()` in the C shim. That serialises the kprobe handler
// against `/dev/exec_audit` readers on every CPU and keeps preemption and IRQs
// off for the duration.
unsafe impl Sync for Ring {}

static EVENT_RING: Ring = Ring {
    inner: core::cell::UnsafeCell::new(EventRing::new()),
};

/// Number of lines currently queued. Written only under the shim ring lock;
/// read locklessly by `exec_audit_rs_has_data` (for `poll`/`read` fast paths),
/// which tolerates a stale value because readers re-check after popping.
static RING_PENDING: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

use core::sync::atomic::Ordering;

/// Borrows a NUL-terminated C string as bytes.
///
/// # Safety
///
/// `ptr` must be null or point to a NUL-terminated string that stays valid and
/// unmodified for the whole of lifetime `'a`.
#[inline]
unsafe fn cstr_bytes<'a>(ptr: *const c_char, fallback: &'a [u8]) -> &'a [u8] {
    if ptr.is_null() {
        return fallback;
    }
    // SAFETY: Guaranteed by this function's contract.
    unsafe { CStr::from_ptr(ptr) }.to_bytes()
}

/// Matches on raw bytes, not `str`.
///
/// The previous version ran `to_str().unwrap_or("?")` first, so any path
/// containing a single non-UTF-8 byte collapsed to `"?"` and sailed straight
/// past this check -- `cp /bin/true $'/tmp/a\xff'` executed with `enforce=1`.
///
/// `sb_flags` comes from comparing the executed inode's superblock against the
/// watched mounts, which catches bind mounts and foreign mount namespaces that
/// no path-string test can see.
#[inline]
fn is_untrusted_path(path: &[u8], sb_flags: c_uint) -> bool {
    // SAFETY: Plain parameter reads in the C shim.
    let (chk_tmp, chk_shm) = unsafe {
        (
            exec_audit_param_block_tmp(),
            exec_audit_param_block_shm(),
        )
    };

    if chk_tmp
        && (sb_flags & SB_TMP != 0
            || path.starts_with(b"/tmp/")
            || path.starts_with(b"/var/tmp/"))
    {
        return true;
    }
    if chk_shm && (sb_flags & SB_SHM != 0 || path.starts_with(b"/dev/shm/")) {
        return true;
    }
    // Fileless execution: memfd_create() + fexecve(). d_path() renders these as
    // "/memfd:<name> (deleted)". The "/memfd:" prefix is produced by the kernel
    // and a memfd name cannot contain '/', so it cannot be spoofed by a real
    // file. Verified on this kernel: the exec is logged but has no watched
    // superblock, so it needs its own check.
    // SAFETY: Plain parameter read in the C shim.
    if unsafe { exec_audit_param_block_memfd() } && path.starts_with(b"/memfd:") {
        return true;
    }
    false
}

/// Evaluates an `execve` event from `security_bprm_check` and logs it to `/dev/exec_audit`.
/// Returns `true` if execution should be blocked (`enforce=Y` and untrusted path).
///
/// `comm` and `filename` are already resolved and sanitised to printable ASCII
/// by the C shim.
#[unsafe(no_mangle)]
pub extern "C" fn exec_audit_rs_on_exec(
    pid: c_int,
    ppid: c_int,
    uid: c_uint,
    comm: *const c_char,
    filename: *const c_char,
    sb_flags: c_uint,
) -> bool {
    // SAFETY: The shim passes pointers to its own stack/per-CPU buffers, which
    // outlive this call, and does not mutate them while we run.
    let comm_bytes = unsafe { cstr_bytes(comm, b"?") };
    let path_bytes = unsafe { cstr_bytes(filename, b"?") };

    let untrusted = is_untrusted_path(path_bytes, sb_flags);
    // SAFETY: Plain parameter reads in the C shim.
    let enforce = unsafe { exec_audit_param_enforce() };
    let should_block = untrusted && enforce;

    if untrusted {
        if should_block {
            // SAFETY: Increments an atomic_long_t in the shim.
            unsafe { exec_audit_shim_note_blocked() };
        }
        // SAFETY: Plain parameter read in the C shim.
        if unsafe { exec_audit_param_dmesg_blocked() } {
            // Rate-limited inside the shim.
            // SAFETY: Both pointers are valid NUL-terminated strings here.
            unsafe {
                exec_audit_shim_warn(should_block, pid, ppid, uid, comm, filename);
            }
        }
    }

    // SAFETY: Plain parameter read in the C shim.
    if untrusted || unsafe { exec_audit_param_log_all() } {
        let tag = if should_block {
            "BLOCK"
        } else if untrusted {
            "FLAG "
        } else {
            "ALLOW"
        };

        let mut tmp = [0u8; SLOT_LEN];
        let mut w = LineWriter::new(&mut tmp);
        let _ = write!(w, "[{}] pid={} ppid={} uid={} comm=", tag, pid, ppid, uid);
        w.write_bytes(comm_bytes);
        let _ = write!(w, " path=");
        w.write_bytes(path_bytes);
        let len = w.finish();

        // SAFETY: Real spinlock_t with IRQs disabled, held across the ring access.
        let flags = unsafe { exec_audit_shim_ring_lock() };
        // SAFETY: The shim ring lock is held, giving exclusive access.
        let (evicted, count) = unsafe {
            let ring = &mut *EVENT_RING.inner.get();
            let evicted = ring.push(&tmp[..len]);
            (evicted, ring.count)
        };
        RING_PENDING.store(count, Ordering::Release);
        // SAFETY: Releases the lock acquired above with its saved flags.
        unsafe { exec_audit_shim_ring_unlock(flags) };

        if evicted {
            // SAFETY: Increments an atomic_long_t in the shim.
            unsafe { exec_audit_shim_note_dropped() };
        }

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
///
/// The shim guarantees `out_len >= SLOT_LEN`, so a record is always copied whole.
#[unsafe(no_mangle)]
pub extern "C" fn exec_audit_rs_pop_line(out: *mut u8, out_len: usize) -> usize {
    if out.is_null() || out_len == 0 {
        return 0;
    }

    // SAFETY: Real spinlock_t with IRQs disabled, held across the ring access.
    let flags = unsafe { exec_audit_shim_ring_lock() };
    // SAFETY: The shim ring lock is held, and `out` is a valid buffer of `out_len`.
    let (written, count) = unsafe {
        let slice = core::slice::from_raw_parts_mut(out, out_len);
        let ring = &mut *EVENT_RING.inner.get();
        let n = ring.pop_into(slice);
        (n, ring.count)
    };
    RING_PENDING.store(count, Ordering::Release);
    // SAFETY: Releases the lock acquired above with its saved flags.
    unsafe { exec_audit_shim_ring_unlock(flags) };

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

        pr_info!("loaded (see /sys/module/exec_audit/parameters/)\n");
        Ok(Self)
    }
}

impl Drop for ExecAuditModule {
    fn drop(&mut self) {
        // SAFETY: Unregisters kprobe and `/dev/exec_audit`.
        unsafe { exec_audit_shim_exit() };
        pr_info!("unloaded\n");
    }
}
