// SPDX-License-Identifier: GPL-2.0
/*
 * exec_audit_shim.c - Minimal C kprobe & miscdevice bridge for exec_audit.ko
 *
 * Hooks `security_bprm_check(struct linux_binprm *bprm)` via kprobe and exposes
 * `/dev/exec_audit` for live streaming of execution events from Rust.
 */

#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/miscdevice.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/wait.h>

/* Implemented in exec_audit_rs.rs */
extern bool exec_audit_rs_on_exec(int pid, int ppid, unsigned int uid,
				  const char *comm, const char *filename);
extern bool exec_audit_rs_has_data(void);
extern size_t exec_audit_rs_pop_line(u8 *out, size_t out_len);

/* Prototypes for symbols called from exec_audit_rs.rs */
int exec_audit_shim_init(void);
void exec_audit_shim_exit(void);
void exec_audit_shim_wake_readers(void);

static DECLARE_WAIT_QUEUE_HEAD(audit_wq);

void exec_audit_shim_wake_readers(void)
{
	wake_up_interruptible(&audit_wq);
}

static int bprm_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
#ifdef CONFIG_X86_64
	struct linux_binprm *bprm = (struct linux_binprm *)regs->di;
#else
	struct linux_binprm *bprm = NULL;
#endif
	const char *filename = (bprm && bprm->filename) ? bprm->filename : "?";
	int pid = task_pid_nr(current);
	int ppid = task_ppid_nr(current);
	unsigned int uid = from_kuid(&init_user_ns, current_uid());
	bool block;

	block = exec_audit_rs_on_exec(pid, ppid, uid, current->comm, filename);
	if (block)
		send_sig(SIGKILL, current, 1);

	return 0;
}

static struct kprobe exec_kp = {
	.symbol_name = "security_bprm_check",
	.pre_handler = bprm_pre_handler,
};

static ssize_t audit_dev_read(struct file *file, char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	u8 kbuf[256];
	size_t n;
	int ret;

	if (count == 0)
		return 0;

	if (!exec_audit_rs_has_data()) {
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		ret = wait_event_interruptible(audit_wq, exec_audit_rs_has_data());
		if (ret)
			return ret;
	}

	n = exec_audit_rs_pop_line(kbuf, min(count, sizeof(kbuf)));
	if (n == 0)
		return 0;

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
	.owner	= THIS_MODULE,
	.read	= audit_dev_read,
	.poll	= audit_dev_poll,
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
