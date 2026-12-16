// SPDX-License-Identifier: GPL-2.0
/*
 * exec_audit_shim.c - C kprobe & miscdevice bridge for exec_audit.ko
 *
 * Hooks `security_bprm_check(struct linux_binprm *bprm)` via kprobe and exposes
 * `/dev/exec_audit` for live streaming of execution events from Rust.
 *
 * Responsibilities kept here rather than in Rust:
 *  - Resolving the *real* path of the binary from `bprm->file` (never the raw,
 *    uncanonicalised `bprm->filename` the caller passed to execve()).
 *  - Sanitising paths and comm to printable ASCII, so neither the dmesg line nor
 *    the /dev/exec_audit stream can be forged with embedded newlines, and so the
 *    Rust side never sees non-UTF-8 bytes.
 *  - The event-ring spinlock (a real spinlock_t with IRQs disabled).
 *  - Module parameters and counters, because Rust `module!` params are emitted
 *    with perm == 0 and therefore get no /sys/module/.../parameters/ entries.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/limits.h>
#include <linux/kdev_t.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/percpu.h>
#include <linux/poll.h>
#include <linux/printk.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/wait.h>

#define EXEC_AUDIT_SLOT_LEN 256
#define EXEC_AUDIT_PATH_LEN 4096

/* Bits passed to Rust in `sb_flags`: the binary lives on the same filesystem as
 * one of the watched directories, whatever path string was used to reach it.
 */
#define EXEC_AUDIT_SB_TMP	0x1
#define EXEC_AUDIT_SB_SHM	0x2

/* Implemented in exec_audit_rs.rs */
extern bool exec_audit_rs_on_exec(int pid, int ppid, unsigned int uid,
				  const char *comm, const char *filename,
				  unsigned int sb_flags);
extern bool exec_audit_rs_has_data(void);
extern size_t exec_audit_rs_pop_line(u8 *out, size_t out_len);

/* Prototypes for symbols called from exec_audit_rs.rs */
int exec_audit_shim_init(void);
void exec_audit_shim_exit(void);
void exec_audit_shim_wake_readers(void);
unsigned long exec_audit_shim_ring_lock(void);
void exec_audit_shim_ring_unlock(unsigned long flags);
void exec_audit_shim_warn(bool blocked, int pid, int ppid, unsigned int uid,
			  const char *comm, const char *path);
void exec_audit_shim_note_blocked(void);
void exec_audit_shim_note_dropped(void);
bool exec_audit_param_enforce(void);
bool exec_audit_param_block_tmp(void);
bool exec_audit_param_block_shm(void);
bool exec_audit_param_log_all(void);
bool exec_audit_param_block_memfd(void);
bool exec_audit_param_dmesg_blocked(void);

/* ------------------------------------------------------------------ */
/* Module parameters							*/
/* ------------------------------------------------------------------ */

static bool enforce;
module_param(enforce, bool, 0644);
MODULE_PARM_DESC(enforce,
	"Block (SIGKILL) executions from untrusted paths (default: N = audit only)");

static bool block_tmp = true;
module_param(block_tmp, bool, 0644);
MODULE_PARM_DESC(block_tmp, "Flag/block executions from /tmp/ and /var/tmp/ (default: Y)");

static bool block_shm = true;
module_param(block_shm, bool, 0644);
MODULE_PARM_DESC(block_shm, "Flag/block executions from /dev/shm/ (default: Y)");

static bool log_all = true;
module_param(log_all, bool, 0644);
MODULE_PARM_DESC(log_all,
	"Stream all execve events to /dev/exec_audit (N = flagged/blocked only)");

static bool block_memfd;
module_param(block_memfd, bool, 0644);
MODULE_PARM_DESC(block_memfd,
	"Flag/block fileless execution from memfd_create()+fexecve (default: N)");

static bool dmesg_blocked = true;
module_param(dmesg_blocked, bool, 0644);
MODULE_PARM_DESC(dmesg_blocked, "Log flagged/blocked executions to dmesg (default: Y)");

bool exec_audit_param_enforce(void) { return READ_ONCE(enforce); }
bool exec_audit_param_block_tmp(void) { return READ_ONCE(block_tmp); }
bool exec_audit_param_block_shm(void) { return READ_ONCE(block_shm); }
bool exec_audit_param_log_all(void) { return READ_ONCE(log_all); }
bool exec_audit_param_block_memfd(void) { return READ_ONCE(block_memfd); }
bool exec_audit_param_dmesg_blocked(void) { return READ_ONCE(dmesg_blocked); }

/* ------------------------------------------------------------------ */
/* Counters, exposed read-only via sysfs				*/
/* ------------------------------------------------------------------ */

static atomic_long_t stat_total_execs = ATOMIC_LONG_INIT(0);
static atomic_long_t stat_blocked_execs = ATOMIC_LONG_INIT(0);
static atomic_long_t stat_dropped_events = ATOMIC_LONG_INIT(0);

static int param_get_atomic_long(char *buffer, const struct kernel_param *kp)
{
	return sysfs_emit(buffer, "%ld\n", atomic_long_read((atomic_long_t *)kp->arg));
}

static const struct kernel_param_ops atomic_long_param_ops = {
	.get = param_get_atomic_long,
};

module_param_cb(total_execs, &atomic_long_param_ops, &stat_total_execs, 0444);
MODULE_PARM_DESC(total_execs, "Total execve events observed");

module_param_cb(blocked_execs, &atomic_long_param_ops, &stat_blocked_execs, 0444);
MODULE_PARM_DESC(blocked_execs, "Total executions blocked (SIGKILL) by enforcement");

module_param_cb(dropped_events, &atomic_long_param_ops, &stat_dropped_events, 0444);
MODULE_PARM_DESC(dropped_events, "Event lines evicted from the ring before being read");

void exec_audit_shim_note_blocked(void)
{
	atomic_long_inc(&stat_blocked_execs);
}

void exec_audit_shim_note_dropped(void)
{
	atomic_long_inc(&stat_dropped_events);
}

/* ------------------------------------------------------------------ */
/* Event ring locking & reader wakeup					*/
/* ------------------------------------------------------------------ */

static DEFINE_SPINLOCK(ring_lock);
static DECLARE_WAIT_QUEUE_HEAD(audit_wq);
static atomic_t reader_open = ATOMIC_INIT(0);

/*
 * A real spinlock with IRQs disabled. The previous AtomicBool spin-guard in Rust
 * left preemption enabled on the reader side: on CONFIG_PREEMPT a reader could be
 * descheduled holding the lock while a kprobe handler (preemption disabled) spun
 * on it forever.
 */
unsigned long exec_audit_shim_ring_lock(void)
{
	unsigned long flags;

	spin_lock_irqsave(&ring_lock, flags);
	return flags;
}

void exec_audit_shim_ring_unlock(unsigned long flags)
{
	spin_unlock_irqrestore(&ring_lock, flags);
}

void exec_audit_shim_wake_readers(void)
{
	wake_up_interruptible(&audit_wq);
}

void exec_audit_shim_warn(bool blocked, int pid, int ppid, unsigned int uid,
			  const char *comm, const char *path)
{
	/* Rate-limited: an unprivileged user can otherwise flood dmesg by
	 * looping execs out of /tmp.
	 */
	pr_warn_ratelimited("%s untrusted exec pid=%d ppid=%d uid=%u comm=%s path=%s\n",
			    blocked ? "BLOCKED" : "FLAGGED",
			    pid, ppid, uid, comm, path);
}

/* ------------------------------------------------------------------ */
/* kprobe on security_bprm_check					*/
/* ------------------------------------------------------------------ */

static DEFINE_PER_CPU(char[EXEC_AUDIT_PATH_LEN], path_scratch);

/*
 * Superblock identities of the watched directories, resolved once at init.
 *
 * A d_path() prefix test alone is still evadable: d_path reports the path in the
 * caller's mount namespace, and unprivileged user namespaces are enabled on this
 * system (kernel.unprivileged_userns_clone=1), so any user can do
 *
 *     unshare -Urm sh -c 'mount --bind /tmp /mnt; /mnt/x'
 *
 * and the binary appears at /mnt/x. Comparing the executed inode's superblock
 * catches that, because a bind mount shares the original superblock.
 *
 * A device is only used if it differs from the root filesystem's: /var/tmp is
 * usually just a directory on rootfs, and matching rootfs's s_dev would flag
 * every binary on the system.
 */
static dev_t watch_dev_tmp;
static dev_t watch_dev_vartmp;
static dev_t watch_dev_shm;

static dev_t resolve_mount_dev(const char *name, dev_t root_dev)
{
	struct path p;
	dev_t d = 0;

	if (kern_path(name, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &p) == 0) {
		d = p.mnt->mnt_sb->s_dev;
		path_put(&p);
	}

	/* Same filesystem as "/" -> not a distinct mount, prefix check only. */
	if (d == root_dev)
		return 0;

	return d;
}

static void resolve_watch_devs(void)
{
	struct path root;
	dev_t root_dev = 0;

	if (kern_path("/", LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &root) == 0) {
		root_dev = root.mnt->mnt_sb->s_dev;
		path_put(&root);
	}

	watch_dev_tmp = resolve_mount_dev("/tmp", root_dev);
	watch_dev_vartmp = resolve_mount_dev("/var/tmp", root_dev);
	watch_dev_shm = resolve_mount_dev("/dev/shm", root_dev);

	pr_info("watching devices tmp=%u:%u var_tmp=%u:%u shm=%u:%u\n",
		MAJOR(watch_dev_tmp), MINOR(watch_dev_tmp),
		MAJOR(watch_dev_vartmp), MINOR(watch_dev_vartmp),
		MAJOR(watch_dev_shm), MINOR(watch_dev_shm));
}

static unsigned int sb_flags_for(struct file *file)
{
	unsigned int flags = 0;
	dev_t d;

	if (!file)
		return 0;

	d = file_inode(file)->i_sb->s_dev;
	if (!d)
		return 0;

	if (d == watch_dev_tmp || d == watch_dev_vartmp)
		flags |= EXEC_AUDIT_SB_TMP;
	if (d == watch_dev_shm)
		flags |= EXEC_AUDIT_SB_SHM;

	return flags;
}

/*
 * Replace every byte outside printable ASCII with '_'. Length is preserved, so
 * this is done in place. Filenames may legally contain newlines and arbitrary
 * non-UTF-8 bytes; without this a crafted path can forge whole "[ALLOW] ..."
 * records in the /dev/exec_audit stream and in dmesg.
 */
static void sanitize_inplace(char *s)
{
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;

		if (c < 0x20 || c >= 0x7f)
			*s = '_';
	}
}

static int bprm_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	/* arch-generic arg0 fetch; the old regs->di open-coding silently left
	 * bprm == NULL (and so enforced nothing) on every non-x86_64 build.
	 */
	struct linux_binprm *bprm =
		(struct linux_binprm *)regs_get_kernel_argument(regs, 0);
	char comm_buf[TASK_COMM_LEN];
	char *path = NULL;
	const char *filename = "?";
	int pid = task_pid_nr(current);
	int ppid = task_ppid_nr(current);
	unsigned int uid = from_kuid(&init_user_ns, current_uid());
	unsigned int sb_flags = 0;
	bool block;

	atomic_long_inc(&stat_total_execs);

	/*
	 * Resolve the file actually being executed. bprm->filename is the raw
	 * string handed to execve() and is trivially evaded ("cd /tmp && ./x",
	 * "//tmp/x", symlinks, /proc/self/root/..., fexecve, ...). bprm->file is
	 * already open by the time security_bprm_check() runs.
	 */
	if (bprm && bprm->file) {
		/* Preemption is disabled inside a kprobe handler, so this_cpu_ptr
		 * is stable; d_path() is safe in atomic context.
		 */
		char *buf = this_cpu_ptr(path_scratch);

		path = d_path(&bprm->file->f_path, buf, EXEC_AUDIT_PATH_LEN);
		if (!IS_ERR_OR_NULL(path)) {
			sanitize_inplace(path);
			filename = path;
		}

		/* Catches bind mounts and foreign mount namespaces, which no
		 * path-string test can see.
		 */
		sb_flags = sb_flags_for(bprm->file);
	}

	memcpy(comm_buf, current->comm, TASK_COMM_LEN);
	comm_buf[TASK_COMM_LEN - 1] = '\0';
	sanitize_inplace(comm_buf);

	block = exec_audit_rs_on_exec(pid, ppid, uid, comm_buf, filename, sb_flags);
	if (block) {
		/*
		 * NOTE: a kprobe pre_handler cannot refuse an operation -- its
		 * return value is discarded and security_bprm_check() still
		 * returns 0. The SIGKILL below kills the whole thread group on
		 * the way back to userspace rather than making execve() fail
		 * with -EPERM. Enforcing properly requires an LSM hook or a
		 * BPF LSM program; see README.
		 */
		send_sig(SIGKILL, current, 1);
	}

	return 0;
}

static struct kprobe exec_kp = {
	.symbol_name = "security_bprm_check",
	.pre_handler = bprm_pre_handler,
};

/* ------------------------------------------------------------------ */
/* /dev/exec_audit							*/
/* ------------------------------------------------------------------ */

static int audit_dev_open(struct inode *inode, struct file *file)
{
	if (file->f_mode & FMODE_WRITE)
		return -EACCES;

	/* One global ring, so concurrent readers would steal each other's
	 * lines. Allow a single reader at a time.
	 */
	if (atomic_cmpxchg(&reader_open, 0, 1) != 0)
		return -EBUSY;

	return 0;
}

static int audit_dev_release(struct inode *inode, struct file *file)
{
	atomic_set(&reader_open, 0);
	return 0;
}

static ssize_t audit_dev_read(struct file *file, char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	u8 kbuf[EXEC_AUDIT_SLOT_LEN];
	size_t n;
	int ret;

	/* A short read used to pop a slot and silently discard the remainder of
	 * the line. Require room for a whole record instead of losing audit data.
	 */
	if (count < sizeof(kbuf))
		return -EINVAL;

	for (;;) {
		if (!exec_audit_rs_has_data()) {
			if (file->f_flags & O_NONBLOCK)
				return -EAGAIN;
			ret = wait_event_interruptible(audit_wq,
						       exec_audit_rs_has_data());
			if (ret)
				return ret;
		}

		n = exec_audit_rs_pop_line(kbuf, sizeof(kbuf));
		if (n)
			break;

		/* Raced with another consumer: wait again rather than returning
		 * 0, which read(2) reports as EOF and makes `cat` exit.
		 */
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
	}

	if (copy_to_user(ubuf, kbuf, n))
		return -EFAULT;

	return n;
}

static __poll_t audit_dev_poll(struct file *file, poll_table *wait)
{
	poll_wait(file, &audit_wq, wait);
	if (exec_audit_rs_has_data())
		return EPOLLIN | EPOLLRDNORM;
	return 0;
}

static const struct file_operations audit_fops = {
	.owner	 = THIS_MODULE,
	.open	 = audit_dev_open,
	.release = audit_dev_release,
	.read	 = audit_dev_read,
	.poll	 = audit_dev_poll,
	.llseek	 = noop_llseek,
};

static struct miscdevice audit_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "exec_audit",
	.fops	= &audit_fops,
	.mode	= 0440,
};

int exec_audit_shim_init(void)
{
	int err;

	resolve_watch_devs();

	err = misc_register(&audit_miscdev);
	if (err)
		return err;

	err = register_kprobe(&exec_kp);
	if (err) {
		misc_deregister(&audit_miscdev);
		return err;
	}

	return 0;
}

void exec_audit_shim_exit(void)
{
	unregister_kprobe(&exec_kp);
	misc_deregister(&audit_miscdev);
}
