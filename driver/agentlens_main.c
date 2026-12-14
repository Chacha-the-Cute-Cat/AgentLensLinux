// SPDX-License-Identifier: GPL-2.0
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/poll.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>
#include <linux/wait.h>

#include "agentlens_internal.h"

#define AGL_RING_DEFAULT_KIB 1024U

static unsigned int ring_kib = AGL_RING_DEFAULT_KIB;
module_param(ring_kib, uint, 0444);
MODULE_PARM_DESC(ring_kib, "Per-CPU event ring capacity in KiB (critical and normal each)");

atomic_t agl_stopping = ATOMIC_INIT(0);
static struct file *agl_owner;
#define AGL_FILE_OWNER ((void *)1UL)

static int agl_open(struct inode *inode, struct file *file)
{
	if (file->f_mode & FMODE_READ) {
		if (cmpxchg(&agl_owner, NULL, file) != NULL)
			return -EBUSY;
		file->private_data = AGL_FILE_OWNER;
	}

	nonseekable_open(inode, file);
	return 0;
}

static int agl_release(struct inode *inode, struct file *file)
{
	if (cmpxchg(&agl_owner, file, NULL) == file) {
		file->private_data = NULL;
		agl_ring_wake_all();
	}
	return 0;
}

static ssize_t agl_read(struct file *file, char __user *buffer,
			size_t length, loff_t *offset)
{
	int ret;

	if (file->private_data != AGL_FILE_OWNER)
		return -EBADF;
	if (!length)
		return 0;

	for (;;) {
		ret = agl_ring_read(buffer, length);
		if (ret != -EAGAIN)
			return ret;
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		ret = agl_ring_wait();
		if (ret)
			return ret;
		if (atomic_read(&agl_stopping) && agl_ring_empty())
			return 0;
	}
}

static __poll_t agl_poll(struct file *file, struct poll_table_struct *wait)
{
	__poll_t mask = 0;

	if (file->private_data != AGL_FILE_OWNER)
		return EPOLLERR;

	agl_ring_poll_wait(file, wait);
	if (!agl_ring_empty())
		mask |= EPOLLIN | EPOLLRDNORM;
	if (atomic_read(&agl_stopping))
		mask |= EPOLLHUP;
	return mask;
}

static long agl_ioctl(struct file *file, unsigned int command,
		      unsigned long argument)
{
	void __user *user = (void __user *)argument;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	switch (command) {
	case AGL_IOC_GET_VERSION: {
		struct agl_version_info info = {};

		info.protocol_version = AGL_PROTOCOL_VERSION;
		info.abi_version = AGL_ABI_VERSION;
		info.hook_count = agl_probes_count();
		info.event_count = AGL_EVENT_MAX - 1;
		strscpy(info.kernel_release, utsname()->release,
			sizeof(info.kernel_release));
		if (copy_to_user(user, &info, sizeof(info)))
			return -EFAULT;
		return 0;
	}
	case AGL_IOC_GET_STATS: {
		struct agl_stats stats;

		agl_ring_get_stats(&stats);
		agl_filter_get_stats(&stats);
		stats.owner_active = READ_ONCE(agl_owner) ? 1 : 0;
		if (copy_to_user(user, &stats, sizeof(stats)))
			return -EFAULT;
		return 0;
	}
	case AGL_IOC_GET_PROBES: {
		struct agl_probe_batch *batch;

		batch = kzalloc(sizeof(*batch), GFP_KERNEL);
		if (!batch)
			return -ENOMEM;
		agl_probes_snapshot(batch);
		if (copy_to_user(user, batch, sizeof(*batch))) {
			kfree(batch);
			return -EFAULT;
		}
		kfree(batch);
		return 0;
	}
	case AGL_IOC_SET_EVENT_MASK: {
		struct agl_event_mask mask;

		if (copy_from_user(&mask, user, sizeof(mask)))
			return -EFAULT;
		atomic64_set(&agl_event_mask, mask.mask);
		return 0;
	}
	case AGL_IOC_LOAD_FAST_FILTER: {
		struct agl_fast_filter *filter;
		int ret;

		filter = kmalloc(sizeof(*filter), GFP_KERNEL);
		if (!filter)
			return -ENOMEM;
		if (copy_from_user(filter, user, sizeof(*filter))) {
			kfree(filter);
			return -EFAULT;
		}
		ret = agl_filter_load(filter);
		kfree(filter);
		return ret;
	}
	case AGL_IOC_CLEAR_FAST_FILTER:
		agl_filter_clear();
		return 0;
	case AGL_IOC_UPDATE_PROC_CTX: {
		struct agl_proc_ctx context;

		if (copy_from_user(&context, user, sizeof(context)))
			return -EFAULT;
		return agl_context_update(&context);
	}
	case AGL_IOC_SET_AGENT_TAG: {
		struct agl_agent_tag tag;

		if (copy_from_user(&tag, user, sizeof(tag)))
			return -EFAULT;
		return agl_context_agent_tag(&tag);
	}
	default:
		return -ENOTTY;
	}
}

#ifdef CONFIG_COMPAT
static long agl_compat_ioctl(struct file *file, unsigned int command,
			     unsigned long argument)
{
	return -ENOTTY;
}
#endif

static const struct file_operations agl_fops = {
	.owner = THIS_MODULE,
	.open = agl_open,
	.release = agl_release,
	.read = agl_read,
	.poll = agl_poll,
	.unlocked_ioctl = agl_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = agl_compat_ioctl,
#endif
	.llseek = no_llseek,
};

static struct miscdevice agl_miscdevice = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = AGL_DEVICE_NAME,
	.fops = &agl_fops,
	.mode = 0600,
};

static int __init agl_init(void)
{
	int ret;

	atomic_set(&agl_stopping, 0);
	WRITE_ONCE(agl_owner, NULL);

	ret = agl_event_init();
	if (ret)
		return ret;
	ret = agl_context_init();
	if (ret)
		goto err_event;
	ret = agl_filter_init();
	if (ret)
		goto err_context;
	ret = agl_ring_init(ring_kib);
	if (ret)
		goto err_filter;
	ret = agl_probes_init();
	if (ret)
		goto err_ring;
	ret = misc_register(&agl_miscdevice);
	if (ret)
		goto err_probes;

	pr_info("agentlens: ready, %u probes active\n", agl_probes_count());
	return 0;

err_probes:
	agl_probes_exit();
err_ring:
	agl_ring_destroy();
err_filter:
	agl_filter_exit();
err_context:
	agl_context_exit();
err_event:
	agl_event_exit();
	return ret;
}

static void __exit agl_exit(void)
{
	atomic_set(&agl_stopping, 1);
	agl_ring_wake_all();
	misc_deregister(&agl_miscdevice);
	agl_probes_exit();
	agl_event_exit();
	agl_ring_destroy();
	agl_filter_exit();
	agl_context_exit();
	pr_info("agentlens: unloaded\n");
}

module_init(agl_init);
module_exit(agl_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("AgentLensLinux contributors");
MODULE_DESCRIPTION("Kprobe-based Linux host monitoring driver");
MODULE_VERSION("0.2.0");
