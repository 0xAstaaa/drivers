// SPDX-License-Identifier: GPL-2.0
/*
 * rclick_c_shim.c - C input-subsystem bridge for rclick_ensure_rs.ko
 *
 * Needed because upstream Linux 7.3.7 rust/bindings does not yet expose
 * <linux/input.h> types (struct input_handler, struct input_dev).
 *
 * Kept here rather than in Rust:
 *  - Per-device deferred-release timer. The Rust side previously swallowed an
 *    early BTN_RIGHT release with nothing scheduled to emit it later, leaving the
 *    virtual button stuck down.
 *  - Per-device spinlock, so the state transition and the resulting emit happen
 *    in one critical section (a stale release could otherwise land after a new
 *    press and eat a click).
 *  - Module parameters and counters, because Rust `module!` params are emitted
 *    with perm == 0 and therefore get no /sys/module/.../parameters/ entries.
 */

#include <linux/atomic.h>
#include <linux/input.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/timer.h>

#define VIRT_DEV_NAME "rclick_ensure_rs virtual mouse"

/*
 * Synthetic IDs for the virtual device. The real Dell VID:PID (044e:121f) used
 * to be reused here, which risked libinput/hwdb quirks written for the physical
 * touchpad being applied to this device.
 */
#define RCLICK_VIRT_VENDOR	0x1d6b
#define RCLICK_VIRT_PRODUCT_C	0x0001	/* rclick_ensure.ko  */
#define RCLICK_VIRT_PRODUCT_RS	0x0002	/* rclick_ensure_rs.ko */

/* Implemented in rclick_rs.rs */
extern bool rclick_rs_on_event(void *ctx, unsigned int type, unsigned int code, int value);
extern void *rclick_rs_on_connect(void *shim_ctx, const char *name, u16 vendor,
				  u16 product, bool is_ptr, bool is_kbd);
extern void rclick_rs_on_disconnect(void *ctx);
extern void rclick_rs_on_release_timer(void *ctx);

/* Prototypes for symbols called from rclick_rs.rs */
u64 rclick_shim_ktime_ns(void);
void rclick_shim_emit_rclick(int value);
void rclick_shim_lock(void *shim_ctx);
void rclick_shim_unlock(void *shim_ctx);
void rclick_shim_timer_arm(void *shim_ctx, unsigned int delay_ms);
void rclick_shim_timer_cancel(void *shim_ctx);
void rclick_shim_note_rclick(void);
void rclick_shim_note_bounce(void);
void rclick_shim_note_fallback(void);
unsigned int rclick_param_debounce_ms(void);
unsigned int rclick_param_fallback_key(void);
bool rclick_param_debug(void);
int rclick_shim_init(void);
void rclick_shim_exit(void);

/* ------------------------------------------------------------------ */
/* Module parameters							*/
/* ------------------------------------------------------------------ */

static unsigned int debounce_ms = 25;
module_param(debounce_ms, uint, 0644);
MODULE_PARM_DESC(debounce_ms, "Right-click debounce/minimum-hold window in ms (default: 25)");

static unsigned int fallback_key = KEY_RIGHTALT;

/*
 * fallback_key indexes dev->keybit, a fixed KEY_CNT-bit array. An unvalidated
 * value made test_bit() read out of bounds on the next device hotplug.
 */
static int param_set_keycode(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (v >= KEY_CNT)
		return -ERANGE;

	*(unsigned int *)kp->arg = v;
	return 0;
}

static const struct kernel_param_ops keycode_param_ops = {
	.set = param_set_keycode,
	.get = param_get_uint,
};

module_param_cb(fallback_key, &keycode_param_ops, &fallback_key, 0644);
MODULE_PARM_DESC(fallback_key,
	"Modifier keycode + BTN_LEFT -> BTN_RIGHT (0 to disable, default: 100=KEY_RIGHTALT)");

static unsigned short vendor_filter;
module_param(vendor_filter, ushort, 0644);
MODULE_PARM_DESC(vendor_filter, "Optional vendor ID filter for pointer devices (0=all)");

static unsigned short product_filter;
module_param(product_filter, ushort, 0644);
MODULE_PARM_DESC(product_filter, "Optional product ID filter for pointer devices (0=all)");

static bool debug;
module_param(debug, bool, 0644);
MODULE_PARM_DESC(debug, "Enable dmesg logging of BTN_LEFT / BTN_RIGHT events (default: N)");

unsigned int rclick_param_debounce_ms(void) { return READ_ONCE(debounce_ms); }
unsigned int rclick_param_fallback_key(void) { return READ_ONCE(fallback_key); }
bool rclick_param_debug(void) { return READ_ONCE(debug); }

/* ------------------------------------------------------------------ */
/* Counters, exposed read-only via sysfs				*/
/* ------------------------------------------------------------------ */

static atomic_long_t stat_rclick = ATOMIC_LONG_INIT(0);
static atomic_long_t stat_bounces = ATOMIC_LONG_INIT(0);
static atomic_long_t stat_fallback = ATOMIC_LONG_INIT(0);

static int param_get_atomic_long(char *buffer, const struct kernel_param *kp)
{
	return sysfs_emit(buffer, "%ld\n", atomic_long_read((atomic_long_t *)kp->arg));
}

static const struct kernel_param_ops atomic_long_param_ops = {
	.get = param_get_atomic_long,
};

module_param_cb(rclick_count, &atomic_long_param_ops, &stat_rclick, 0444);
MODULE_PARM_DESC(rclick_count, "Total BTN_RIGHT press events seen");

module_param_cb(bounces_filtered, &atomic_long_param_ops, &stat_bounces, 0444);
MODULE_PARM_DESC(bounces_filtered, "Spurious BTN_RIGHT bounce transitions suppressed");

module_param_cb(fallback_count, &atomic_long_param_ops, &stat_fallback, 0444);
MODULE_PARM_DESC(fallback_count, "Total fallback (modifier + BTN_LEFT) right-clicks emitted");

void rclick_shim_note_rclick(void) { atomic_long_inc(&stat_rclick); }
void rclick_shim_note_bounce(void) { atomic_long_inc(&stat_bounces); }
void rclick_shim_note_fallback(void) { atomic_long_inc(&stat_fallback); }

/* ------------------------------------------------------------------ */
/* Per-device context							*/
/* ------------------------------------------------------------------ */

struct shim_dev_ctx {
	struct input_handle handle;
	void *rs_ctx;
	struct timer_list release_timer;
	spinlock_t lock;
	unsigned long flags;
};

static struct input_dev *virt_mouse;

u64 rclick_shim_ktime_ns(void)
{
	return ktime_get_ns();
}

void rclick_shim_emit_rclick(int value)
{
	if (!virt_mouse)
		return;
	input_report_key(virt_mouse, BTN_RIGHT, value);
	input_sync(virt_mouse);
}

/*
 * Lock ordering is source_dev->event_lock -> ctx->lock -> virt_mouse->event_lock.
 * The virtual device is never a filter source (shim_match rejects it), so this
 * can't invert.
 */
void rclick_shim_lock(void *shim_ctx)
{
	struct shim_dev_ctx *ctx = shim_ctx;
	unsigned long flags;

	spin_lock_irqsave(&ctx->lock, flags);
	ctx->flags = flags;
}

void rclick_shim_unlock(void *shim_ctx)
{
	struct shim_dev_ctx *ctx = shim_ctx;
	unsigned long flags = ctx->flags;

	spin_unlock_irqrestore(&ctx->lock, flags);
}

/* Callers hold ctx->lock; mod_timer/timer_delete do not sleep or wait. */
void rclick_shim_timer_arm(void *shim_ctx, unsigned int delay_ms)
{
	struct shim_dev_ctx *ctx = shim_ctx;

	mod_timer(&ctx->release_timer, jiffies + msecs_to_jiffies(delay_ms) + 1);
}

void rclick_shim_timer_cancel(void *shim_ctx)
{
	struct shim_dev_ctx *ctx = shim_ctx;

	timer_delete(&ctx->release_timer);
}

static void release_timer_fn(struct timer_list *t)
{
	struct shim_dev_ctx *ctx = timer_container_of(ctx, t, release_timer);

	if (ctx->rs_ctx)
		rclick_rs_on_release_timer(ctx->rs_ctx);
}

/* ------------------------------------------------------------------ */
/* input_handler								*/
/* ------------------------------------------------------------------ */

static bool is_our_virtual_dev(struct input_dev *dev)
{
	if (dev == virt_mouse)
		return true;
	if (dev->name && strcmp(dev->name, VIRT_DEV_NAME) == 0)
		return true;
	/*
	 * Also reject the sibling C module's virtual mouse. Each module used to
	 * exclude only its own device by name, so loading both made each handler
	 * attach to the other's virtual device and re-emit its events in a loop.
	 */
	if (dev->id.bustype == BUS_VIRTUAL &&
	    dev->id.vendor == RCLICK_VIRT_VENDOR &&
	    (dev->id.product == RCLICK_VIRT_PRODUCT_C ||
	     dev->id.product == RCLICK_VIRT_PRODUCT_RS))
		return true;

	return false;
}

static bool dev_is_pointer(struct input_dev *dev)
{
	if (!test_bit(BTN_LEFT, dev->keybit) && !test_bit(BTN_RIGHT, dev->keybit))
		return false;
	if (vendor_filter && dev->id.vendor != vendor_filter)
		return false;
	if (product_filter && dev->id.product != product_filter)
		return false;
	return true;
}

static bool dev_is_keyboard(struct input_dev *dev)
{
	unsigned int key = READ_ONCE(fallback_key);

	/* key < KEY_CNT is enforced by param_set_keycode, re-checked here
	 * because the parameter can change between calls.
	 */
	return key != 0 && key < KEY_CNT && test_bit(key, dev->keybit);
}

static bool shim_filter(struct input_handle *handle, unsigned int type,
			unsigned int code, int value)
{
	struct shim_dev_ctx *ctx = handle->private;

	if (!ctx || !ctx->rs_ctx)
		return false;

	return rclick_rs_on_event(ctx->rs_ctx, type, code, value);
}

static bool shim_match(struct input_handler *handler, struct input_dev *dev)
{
	if (is_our_virtual_dev(dev))
		return false;

	if (!test_bit(EV_KEY, dev->evbit))
		return false;

	return dev_is_pointer(dev) || dev_is_keyboard(dev);
}

static int shim_connect(struct input_handler *handler, struct input_dev *dev,
			const struct input_device_id *id)
{
	struct shim_dev_ctx *ctx;
	int err;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	spin_lock_init(&ctx->lock);
	timer_setup(&ctx->release_timer, release_timer_fn, 0);

	ctx->rs_ctx = rclick_rs_on_connect(ctx, dev->name ? dev->name : "unknown",
					   dev->id.vendor, dev->id.product,
					   dev_is_pointer(dev), dev_is_keyboard(dev));
	if (!ctx->rs_ctx) {
		err = -ENOMEM;
		goto err_free;
	}

	ctx->handle.dev = dev;
	ctx->handle.handler = handler;
	ctx->handle.name = "rclick_ensure_rs";
	ctx->handle.private = ctx;

	err = input_register_handle(&ctx->handle);
	if (err)
		goto err_rs;

	err = input_open_device(&ctx->handle);
	if (err)
		goto err_unreg;

	return 0;

err_unreg:
	input_unregister_handle(&ctx->handle);
err_rs:
	rclick_rs_on_disconnect(ctx->rs_ctx);
err_free:
	timer_delete_sync(&ctx->release_timer);
	kfree(ctx);
	return err;
}

static void shim_disconnect(struct input_handle *handle)
{
	struct shim_dev_ctx *ctx = handle->private;

	/* Stop events first, then the timer, then free. timer_delete_sync must
	 * not run under ctx->lock: the timer callback takes it.
	 */
	input_close_device(handle);
	input_unregister_handle(handle);

	if (ctx) {
		timer_delete_sync(&ctx->release_timer);
		if (ctx->rs_ctx)
			rclick_rs_on_disconnect(ctx->rs_ctx);
		kfree(ctx);
	}
}

static const struct input_device_id shim_ids[] = {
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT,
		.evbit = { BIT_MASK(EV_KEY) },
	},
	{ },
};
/*
 * Deliberately no MODULE_DEVICE_TABLE here. An input alias matching every
 * EV_KEY device would make udev autoload this module *and* rclick_ensure.ko at
 * boot after modules_install + depmod, which contradicts "load either, not both".
 * Load explicitly with insmod/modprobe.
 */

static struct input_handler shim_handler = {
	.filter		= shim_filter,
	.match		= shim_match,
	.connect	= shim_connect,
	.disconnect	= shim_disconnect,
	.name		= "rclick_ensure_rs",
	.id_table	= shim_ids,
};

int rclick_shim_init(void)
{
	int err;

	virt_mouse = input_allocate_device();
	if (!virt_mouse)
		return -ENOMEM;

	virt_mouse->name = VIRT_DEV_NAME;
	virt_mouse->phys = "rclick_ensure_rs/input0";
	virt_mouse->id.bustype = BUS_VIRTUAL;
	virt_mouse->id.vendor = RCLICK_VIRT_VENDOR;
	virt_mouse->id.product = RCLICK_VIRT_PRODUCT_RS;
	virt_mouse->id.version = 0x0001;

	set_bit(EV_KEY, virt_mouse->evbit);
	set_bit(BTN_RIGHT, virt_mouse->keybit);

	err = input_register_device(virt_mouse);
	if (err) {
		input_free_device(virt_mouse);
		virt_mouse = NULL;
		return err;
	}

	err = input_register_handler(&shim_handler);
	if (err) {
		input_unregister_device(virt_mouse);
		virt_mouse = NULL;
		return err;
	}

	return 0;
}

void rclick_shim_exit(void)
{
	input_unregister_handler(&shim_handler);
	if (virt_mouse) {
		input_unregister_device(virt_mouse);
		virt_mouse = NULL;
	}
}
