// SPDX-License-Identifier: GPL-2.0
/*
 * rclick_c_shim.c - Minimal C input-subsystem bridge for rclick_ensure_rs.ko
 *
 * Needed because upstream Linux 7.3.7 rust/bindings does not yet expose
 * <linux/input.h> types (struct input_handler, struct input_dev).
 * All state, debouncing, fallback logic, and module lifecycle live in Rust.
 */

#include <linux/input.h>
#include <linux/ktime.h>
#include <linux/slab.h>
#include <linux/string.h>

/* Implemented in rclick_rs.rs */
extern bool rclick_rs_on_event(void *ctx, unsigned int type, unsigned int code, int value);
extern void *rclick_rs_on_connect(const char *name, u16 vendor, u16 product,
				  bool is_ptr, bool is_kbd);
extern void rclick_rs_on_disconnect(void *ctx);

/* Prototypes for symbols called from rclick_rs.rs */
u64 rclick_shim_ktime_ns(void);
void rclick_shim_emit_rclick(int value);
int rclick_shim_init(void);
void rclick_shim_exit(void);

#define VIRT_DEV_NAME "rclick_ensure_rs virtual mouse"

struct shim_dev_ctx {
	struct input_handle handle;
	void *rs_ctx;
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
	bool has_ptr;
	bool has_kbd;

	if (dev == virt_mouse || (dev->name && strcmp(dev->name, VIRT_DEV_NAME) == 0))
		return false;

	if (!test_bit(EV_KEY, dev->evbit))
		return false;

	has_ptr = test_bit(BTN_LEFT, dev->keybit) || test_bit(BTN_RIGHT, dev->keybit);
	has_kbd = test_bit(KEY_RIGHTALT, dev->keybit);

	return has_ptr || has_kbd;
}

static int shim_connect(struct input_handler *handler, struct input_dev *dev,
			const struct input_device_id *id)
{
	struct shim_dev_ctx *ctx;
	bool has_ptr, has_kbd;
	int err;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	has_ptr = test_bit(BTN_LEFT, dev->keybit) || test_bit(BTN_RIGHT, dev->keybit);
	has_kbd = test_bit(KEY_RIGHTALT, dev->keybit);

	ctx->rs_ctx = rclick_rs_on_connect(dev->name ? dev->name : "unknown",
					   dev->id.vendor, dev->id.product,
					   has_ptr, has_kbd);
	if (!ctx->rs_ctx) {
		kfree(ctx);
		return -ENOMEM;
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
	kfree(ctx);
	return err;
}

static void shim_disconnect(struct input_handle *handle)
{
	struct shim_dev_ctx *ctx = handle->private;

	input_close_device(handle);
	input_unregister_handle(handle);
	if (ctx) {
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
	virt_mouse->id.vendor = 0x044e;
	virt_mouse->id.product = 0x121f;
	virt_mouse->id.version = 0x0001;

	set_bit(EV_KEY, virt_mouse->evbit);
	set_bit(BTN_RIGHT, virt_mouse->keybit);
	set_bit(EV_SYN, virt_mouse->evbit);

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
