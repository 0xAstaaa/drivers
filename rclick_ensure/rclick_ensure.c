// SPDX-License-Identifier: GPL-2.0
/*
 * rclick_ensure.c - Linux input filter & virtual right-click kernel driver
 *
 * Designed for Dell Latitude 7490 (DELL081C:00 044E:121F) and general pointer
 * devices experiencing intermittent BTN_RIGHT drops or switch bounce.
 *
 * Features:
 *  1. Attaches to pointer/touchpad/keyboard devices via struct input_handler.
 *  2. Debounces and ensures clean BTN_RIGHT press/release delivery on a
 *     virtual input device (or passes through clean events) so short bounces
 *     or missed releases do not cause lost right-clicks.
 *  3. Optional modifier + Left Click fallback (default: Right Alt + BTN_LEFT)
 *     mapped cleanly to BTN_RIGHT when the physical right button fails.
 *  4. Optional debug logging and sysfs counters under
 *     /sys/module/rclick_ensure/parameters/.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/atomic.h>
#include <linux/init.h>
#include <linux/input.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/timer.h>

#define VIRT_DEV_NAME "rclick_ensure virtual mouse"

static unsigned int debounce_ms = 25;
module_param(debounce_ms, uint, 0644);
MODULE_PARM_DESC(debounce_ms, "Right-click debounce/minimum-hold window in ms (default: 25)");

static unsigned int fallback_key = KEY_RIGHTALT;
module_param(fallback_key, uint, 0644);
MODULE_PARM_DESC(fallback_key, "Modifier keycode + BTN_LEFT -> BTN_RIGHT (0 to disable, default: 100=KEY_RIGHTALT)");

static unsigned short vendor_filter;
module_param(vendor_filter, ushort, 0644);
MODULE_PARM_DESC(vendor_filter, "Optional USB/I2C vendor ID filter for pointer devices (0=all, 0x044e=Dell/Alps)");

static unsigned short product_filter;
module_param(product_filter, ushort, 0644);
MODULE_PARM_DESC(product_filter, "Optional USB/I2C product ID filter for pointer devices (0=all, 0x121f=Latitude 7490)");

static bool debug;
module_param(debug, bool, 0644);
MODULE_PARM_DESC(debug, "Enable dmesg logging of BTN_LEFT / BTN_RIGHT events (default: N)");

static unsigned long rclick_count;
module_param(rclick_count, ulong, 0444);
MODULE_PARM_DESC(rclick_count, "Total BTN_RIGHT press events seen");

static unsigned long bounces_filtered;
module_param(bounces_filtered, ulong, 0444);
MODULE_PARM_DESC(bounces_filtered, "Spurious BTN_RIGHT bounce transitions suppressed");

static unsigned long fallback_count;
module_param(fallback_count, ulong, 0444);
MODULE_PARM_DESC(fallback_count, "Total fallback (modifier + BTN_LEFT) right-clicks emitted");

static struct input_dev *virt_mouse;
static atomic_t fallback_mod_held = ATOMIC_INIT(0);

struct rclick_dev_state {
	struct input_handle handle;
	struct timer_list release_timer;
	spinlock_t lock;
	bool is_pointer;
	bool is_keyboard;
	bool rclick_active;
	bool pending_release;
	bool fallback_lclick_active;
	unsigned long last_press_jiffies;
};

static void emit_virt_rclick(int value)
{
	if (!virt_mouse)
		return;

	input_report_key(virt_mouse, BTN_RIGHT, value);
	input_sync(virt_mouse);
}

static void rclick_release_timer_fn(struct timer_list *t)
{
	struct rclick_dev_state *state = timer_container_of(state, t, release_timer);
	unsigned long flags;
	bool should_release = false;

	spin_lock_irqsave(&state->lock, flags);
	if (state->rclick_active && state->pending_release) {
		state->rclick_active = false;
		state->pending_release = false;
		should_release = true;
	}
	spin_unlock_irqrestore(&state->lock, flags);

	if (should_release) {
		if (debug)
			pr_info("deferred BTN_RIGHT release emitted for %s\n",
				state->handle.dev->name);
		emit_virt_rclick(0);
	}
}

static bool handle_pointer_rclick(struct rclick_dev_state *state, int value)
{
	unsigned long flags;
	unsigned long now = jiffies;
	unsigned long window = msecs_to_jiffies(debounce_ms);
	bool suppress_orig = true; /* Route BTN_RIGHT cleanly through virt_mouse */

	spin_lock_irqsave(&state->lock, flags);

	if (value == 1) {
		if (!state->rclick_active) {
			state->rclick_active = true;
			state->pending_release = false;
			state->last_press_jiffies = now;
			rclick_count++;
			spin_unlock_irqrestore(&state->lock, flags);

			timer_delete(&state->release_timer);
			if (debug)
				pr_info("BTN_RIGHT press on %s -> ensured via %s\n",
					state->handle.dev->name, VIRT_DEV_NAME);
			emit_virt_rclick(1);
			return suppress_orig;
		}

		/* Press arrived while already active (switch bounce): cancel pending release */
		if (state->pending_release) {
			state->pending_release = false;
			bounces_filtered++;
			timer_delete(&state->release_timer);
			if (debug)
				pr_info("BTN_RIGHT bounce press suppressed on %s\n",
					state->handle.dev->name);
		}
		spin_unlock_irqrestore(&state->lock, flags);
		return suppress_orig;
	}

	if (value == 0) {
		if (!state->rclick_active) {
			spin_unlock_irqrestore(&state->lock, flags);
			return suppress_orig;
		}

		if (debounce_ms > 0 && time_before(now, state->last_press_jiffies + window)) {
			/*
			 * Release arrived too quickly after press: defer release until
			 * the minimum hold / debounce window expires.
			 */
			state->pending_release = true;
			bounces_filtered++;
			mod_timer(&state->release_timer, state->last_press_jiffies + window);
			spin_unlock_irqrestore(&state->lock, flags);
			if (debug)
				pr_info("BTN_RIGHT early release deferred (%u ms) on %s\n",
					debounce_ms, state->handle.dev->name);
			return suppress_orig;
		}

		state->rclick_active = false;
		state->pending_release = false;
		spin_unlock_irqrestore(&state->lock, flags);

		timer_delete(&state->release_timer);
		if (debug)
			pr_info("BTN_RIGHT release on %s\n", state->handle.dev->name);
		emit_virt_rclick(0);
		return suppress_orig;
	}

	spin_unlock_irqrestore(&state->lock, flags);
	return false;
}

static bool rclick_filter(struct input_handle *handle, unsigned int type,
			  unsigned int code, int value)
{
	struct rclick_dev_state *state = handle->private;
	unsigned long flags;

	if (type != EV_KEY)
		return false;

	/* Track fallback modifier key state across keyboards */
	if (state->is_keyboard && fallback_key != 0 && code == fallback_key) {
		if (value == 1)
			atomic_inc(&fallback_mod_held);
		else if (value == 0 && atomic_read(&fallback_mod_held) > 0)
			atomic_dec(&fallback_mod_held);
		return false;
	}

	if (!state->is_pointer)
		return false;

	if (code == BTN_RIGHT)
		return handle_pointer_rclick(state, value);

	if (code == BTN_LEFT) {
		if (debug)
			pr_info("BTN_LEFT val=%d on %s\n", value, handle->dev->name);

		/* Fallback: modifier + BTN_LEFT -> BTN_RIGHT */
		if (fallback_key != 0) {
			spin_lock_irqsave(&state->lock, flags);
			if (value == 1 && atomic_read(&fallback_mod_held) > 0) {
				state->fallback_lclick_active = true;
				fallback_count++;
				spin_unlock_irqrestore(&state->lock, flags);
				emit_virt_rclick(1);
				return true;
			}
			if (value == 0 && state->fallback_lclick_active) {
				state->fallback_lclick_active = false;
				spin_unlock_irqrestore(&state->lock, flags);
				emit_virt_rclick(0);
				return true;
			}
			spin_unlock_irqrestore(&state->lock, flags);
		}
	}

	return false;
}

static bool rclick_match(struct input_handler *handler, struct input_dev *dev)
{
	bool has_pointer_btns;
	bool has_fallback_key;

	/* Never attach to our own virtual device */
	if (dev == virt_mouse || (dev->name && strcmp(dev->name, VIRT_DEV_NAME) == 0))
		return false;

	has_pointer_btns = test_bit(EV_KEY, dev->evbit) &&
			   (test_bit(BTN_LEFT, dev->keybit) ||
			    test_bit(BTN_RIGHT, dev->keybit));

	if (has_pointer_btns) {
		if (vendor_filter && dev->id.vendor != vendor_filter)
			has_pointer_btns = false;
		if (product_filter && dev->id.product != product_filter)
			has_pointer_btns = false;
	}

	has_fallback_key = fallback_key != 0 &&
			   test_bit(EV_KEY, dev->evbit) &&
			   test_bit(fallback_key, dev->keybit);

	return has_pointer_btns || has_fallback_key;
}

static int rclick_connect(struct input_handler *handler, struct input_dev *dev,
			  const struct input_device_id *id)
{
	struct rclick_dev_state *state;
	int err;

	state = kzalloc(sizeof(*state), GFP_KERNEL);
	if (!state)
		return -ENOMEM;

	spin_lock_init(&state->lock);
	timer_setup(&state->release_timer, rclick_release_timer_fn, 0);

	state->is_pointer = test_bit(EV_KEY, dev->evbit) &&
			    (test_bit(BTN_LEFT, dev->keybit) ||
			     test_bit(BTN_RIGHT, dev->keybit));
	if (state->is_pointer) {
		if (vendor_filter && dev->id.vendor != vendor_filter)
			state->is_pointer = false;
		if (product_filter && dev->id.product != product_filter)
			state->is_pointer = false;
	}

	state->is_keyboard = fallback_key != 0 &&
			     test_bit(EV_KEY, dev->evbit) &&
			     test_bit(fallback_key, dev->keybit);

	state->handle.dev = dev;
	state->handle.handler = handler;
	state->handle.name = "rclick_ensure";
	state->handle.private = state;

	err = input_register_handle(&state->handle);
	if (err)
		goto err_free;

	err = input_open_device(&state->handle);
	if (err)
		goto err_unreg;

	pr_info("attached to '%s' (vendor=0x%04x product=0x%04x ptr=%d kbd=%d)\n",
		dev->name ? dev->name : "unknown",
		dev->id.vendor, dev->id.product,
		state->is_pointer, state->is_keyboard);
	return 0;

err_unreg:
	input_unregister_handle(&state->handle);
err_free:
	timer_delete_sync(&state->release_timer);
	kfree(state);
	return err;
}

static void rclick_disconnect(struct input_handle *handle)
{
	struct rclick_dev_state *state = handle->private;

	input_close_device(handle);
	input_unregister_handle(handle);
	timer_delete_sync(&state->release_timer);

	if (state->rclick_active || state->fallback_lclick_active)
		emit_virt_rclick(0);

	kfree(state);
}

static const struct input_device_id rclick_ids[] = {
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT,
		.evbit = { BIT_MASK(EV_KEY) },
	},
	{ },
};
MODULE_DEVICE_TABLE(input, rclick_ids);

static struct input_handler rclick_handler = {
	.filter		= rclick_filter,
	.match		= rclick_match,
	.connect	= rclick_connect,
	.disconnect	= rclick_disconnect,
	.name		= "rclick_ensure",
	.id_table	= rclick_ids,
};

static int __init rclick_ensure_init(void)
{
	int err;

	virt_mouse = input_allocate_device();
	if (!virt_mouse)
		return -ENOMEM;

	virt_mouse->name = VIRT_DEV_NAME;
	virt_mouse->phys = "rclick_ensure/input0";
	virt_mouse->id.bustype = BUS_VIRTUAL;
	virt_mouse->id.vendor = 0x044e;
	virt_mouse->id.product = 0x121f;
	virt_mouse->id.version = 0x0001;

	set_bit(EV_KEY, virt_mouse->evbit);
	set_bit(BTN_RIGHT, virt_mouse->keybit);
	set_bit(EV_SYN, virt_mouse->evbit);

	err = input_register_device(virt_mouse);
	if (err) {
		pr_err("failed to register virtual mouse device: %d\n", err);
		input_free_device(virt_mouse);
		virt_mouse = NULL;
		return err;
	}

	err = input_register_handler(&rclick_handler);
	if (err) {
		pr_err("failed to register input handler: %d\n", err);
		input_unregister_device(virt_mouse);
		virt_mouse = NULL;
		return err;
	}

	pr_info("loaded (debounce_ms=%u, fallback_key=%u, debug=%d)\n",
		debounce_ms, fallback_key, debug);
	return 0;
}

static void __exit rclick_ensure_exit(void)
{
	input_unregister_handler(&rclick_handler);
	if (virt_mouse) {
		input_unregister_device(virt_mouse);
		virt_mouse = NULL;
	}
	pr_info("unloaded (rclick=%lu, bounces_filtered=%lu, fallback=%lu)\n",
		rclick_count, bounces_filtered, fallback_count);
}

module_init(rclick_ensure_init);
module_exit(rclick_ensure_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Antigravity");
MODULE_DESCRIPTION("Input filter & virtual BTN_RIGHT driver for Dell Latitude 7490 / pointer devices");
MODULE_VERSION("1.0");
