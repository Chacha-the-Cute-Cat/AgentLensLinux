// SPDX-License-Identifier: GPL-2.0
#include <linux/bitops.h>
#include <linux/build_bug.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/in.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/mempool.h>
#include <linux/sched/signal.h>
#include <linux/socket.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/time64.h>
#include <linux/workqueue.h>

#include "agentlens_internal.h"

#define AGL_SLOT_POOL_MIN 128
#define AGL_ALIGNMENT 8
/* Current event attribute combinations fit in 768 bytes. */
#define AGL_MAX_BUILT_RECORD_SIZE 768U

atomic64_t agl_event_mask = ATOMIC64_INIT(AGL_EVENT_MASK_ALL);
static mempool_t *agl_slot_pool;
static struct workqueue_struct *agl_workqueue;

struct agl_builder {
	u8 data[AGL_MAX_BUILT_RECORD_SIZE] __aligned(AGL_ALIGNMENT);
	size_t length;
};

static_assert(sizeof(struct agl_record_header) == 24);
static_assert(sizeof(struct agl_event_header) == 88);
static_assert(sizeof(struct agl_attr_header) == 8);
static_assert(sizeof(struct agl_version_info) == 80);
static_assert(sizeof(struct agl_stats) == 96);
static_assert(sizeof(struct agl_probe_info) == 80);
static_assert(sizeof(struct agl_probe_batch) ==
	      8 + AGL_MAX_PROBES * sizeof(struct agl_probe_info));

static size_t agl_align(size_t value)
{
	return ALIGN(value, AGL_ALIGNMENT);
}

bool agl_event_enabled(u32 event_type)
{
	u64 mask;

	if (!event_type || event_type >= 64)
		return false;
	mask = atomic64_read(&agl_event_mask);
	return (mask & BIT_ULL(event_type)) != 0;
}

void agl_meta_from_current(struct agl_event_meta *meta, struct task_struct *task)
{
	struct timespec64 realtime;
	struct task_struct *parent;

	memset(meta, 0, sizeof(*meta));
	if (!task)
		task = current;

	ktime_get_real_ts64(&realtime);
	meta->timestamp_realtime_ns = timespec64_to_ns(&realtime);
	meta->timestamp_monotonic_ns = ktime_get_ns();
	meta->start_time = agl_task_process_start(task);
	meta->tgid = task_tgid_nr(task);
	meta->pid = meta->tgid;
	meta->tid = task_pid_nr(task);
	parent = task->real_parent;
	meta->ppid = parent ? task_tgid_nr(parent) : 0;
	meta->uid = __kuid_val(task_uid(task));
	meta->gid = __kgid_val(task_cred_xxx(task, gid));
	agl_context_fill(task, meta);
}

static u32 agl_default_flags(u32 event_type)
{
	switch (event_type) {
	case AGL_EVENT_PROCESS_CREATE:
	case AGL_EVENT_PROCESS_EXEC:
	case AGL_EVENT_THREAD_EXIT:
	case AGL_EVENT_IMAGE_MPROTECT:
	case AGL_EVENT_NET_CONNECT:
	case AGL_EVENT_NET_DNS:
	case AGL_EVENT_IMAGE_MEMFD:
	case AGL_EVENT_IMAGE_MODULE:
	case AGL_EVENT_CREDENTIAL_CHANGE:
	case AGL_EVENT_PTRACE:
		return AGL_EVENT_FLAG_CRITICAL;
	default:
		return AGL_EVENT_FLAG_NONE;
	}
}

static void agl_builder_init(struct agl_builder *builder,
			     const struct agl_event_meta *meta, u32 event_type,
			     u32 flags, u32 source_probe)
{
	struct agl_record_header *record;
	struct agl_event_header *event;

	memset(builder, 0, sizeof(*builder));
	record = (struct agl_record_header *)builder->data;
	event = (struct agl_event_header *)(builder->data + sizeof(*record));

	record->version = AGL_PROTOCOL_VERSION;
	record->record_type = AGL_RECORD_EVENT;
	record->flags = flags;
	record->source_probe = source_probe;

	event->timestamp_realtime_ns = meta->timestamp_realtime_ns;
	event->timestamp_monotonic_ns = meta->timestamp_monotonic_ns;
	event->pid = meta->pid;
	event->tgid = meta->tgid;
	event->tid = meta->tid;
	event->ppid = meta->ppid;
	event->uid = meta->uid;
	event->gid = meta->gid;
	event->start_time = meta->start_time;
	event->event_type = event_type;
	event->session_id = meta->session_id;
	event->correlation_id = meta->correlation_id;
	event->conversation_id = meta->conversation_id;
	event->tool_call_id = meta->tool_call_id;

	builder->length = sizeof(*record) + sizeof(*event);
}

static int agl_builder_add_attr(struct agl_builder *builder, u16 type,
				const void *value, u32 length)
{
	struct agl_attr_header *header;
	size_t end;
	size_t aligned;

	end = builder->length + sizeof(*header) + length;
	aligned = agl_align(end);
	if (aligned > sizeof(builder->data))
		return -ENOSPC;

	header = (struct agl_attr_header *)(builder->data + builder->length);
	memset(header, 0, sizeof(*header));
	header->type = type;
	header->length = length;
	if (length)
		memcpy((u8 *)header + sizeof(*header), value, length);
	if (aligned > end)
		memset(builder->data + end, 0, aligned - end);
	builder->length = aligned;
	return 0;
}

static int agl_builder_add_u32(struct agl_builder *builder, u16 type, u32 value)
{
	return agl_builder_add_attr(builder, type, &value, sizeof(value));
}

static int agl_builder_add_u64(struct agl_builder *builder, u16 type, u64 value)
{
	return agl_builder_add_attr(builder, type, &value, sizeof(value));
}

static int agl_builder_add_s64(struct agl_builder *builder, u16 type, s64 value)
{
	return agl_builder_add_attr(builder, type, &value, sizeof(value));
}

static int agl_builder_add_string(struct agl_builder *builder, u16 type,
				  const char *value, size_t maximum)
{
	size_t length;

	if (!value || !maximum)
		return 0;
	length = strnlen(value, maximum - 1) + 1;
	return agl_builder_add_attr(builder, type, value, length);
}

static int agl_builder_append_data(struct agl_builder *builder, u32 event_type,
				   const struct agl_event_data *data)
{
	u32 address_length;
	int ret;

	if (data->attr_mask & AGL_DATA_COMM) {
		ret = agl_builder_add_string(builder, AGL_ATTR_COMM, data->comm,
					     sizeof(data->comm));
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_RENAME) {
		ret = agl_builder_add_string(builder, AGL_ATTR_OLD_PATH,
					     data->path, sizeof(data->path));
		if (ret)
			return ret;
		ret = agl_builder_add_string(builder, AGL_ATTR_NEW_PATH,
					     data->name, sizeof(data->name));
		if (ret)
			return ret;
	} else {
		if (data->attr_mask & AGL_DATA_PATH) {
			ret = agl_builder_add_string(builder, AGL_ATTR_PATH,
						     data->path,
						     sizeof(data->path));
			if (ret)
				return ret;
		}
		if (data->attr_mask & AGL_DATA_NAME) {
			u16 type = event_type == AGL_EVENT_NET_DNS ?
				AGL_ATTR_DNS_NAME :
				(event_type == AGL_EVENT_FILE_MOUNT ?
				 AGL_ATTR_MOUNT_TYPE : AGL_ATTR_NAME);

			ret = agl_builder_add_string(builder, type, data->name,
						     sizeof(data->name));
			if (ret)
				return ret;
		}
	}
	if (data->attr_mask & AGL_DATA_INODE) {
		ret = agl_builder_add_u64(builder, AGL_ATTR_INODE, data->inode);
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_DEV) {
		ret = agl_builder_add_u64(builder, AGL_ATTR_DEV, data->dev);
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_MODE) {
		ret = agl_builder_add_u32(builder, AGL_ATTR_MODE, data->mode);
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_FLAGS) {
		ret = agl_builder_add_u32(builder, AGL_ATTR_FLAGS, data->flags);
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_LENGTH) {
		ret = agl_builder_add_u64(builder, AGL_ATTR_LENGTH, data->length);
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_OFFSET) {
		ret = agl_builder_add_u64(builder, AGL_ATTR_OFFSET, data->offset);
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_BYTES) {
		ret = agl_builder_add_u64(builder, AGL_ATTR_BYTES, data->bytes);
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_CRED) {
		if (event_type == AGL_EVENT_FILE_CHOWN) {
			/* chown_common only captures the requested new owner. */
			ret = agl_builder_add_u64(builder, AGL_ATTR_NEW_UID,
						  data->new_uid);
			if (ret)
				return ret;
			ret = agl_builder_add_u64(builder, AGL_ATTR_NEW_GID,
						  data->new_gid);
			if (ret)
				return ret;
		} else {
			ret = agl_builder_add_u64(builder, AGL_ATTR_OLD_UID,
						  data->old_uid);
			if (ret)
				return ret;
			ret = agl_builder_add_u64(builder, AGL_ATTR_NEW_UID,
						  data->new_uid);
			if (ret)
				return ret;
			ret = agl_builder_add_u64(builder, AGL_ATTR_OLD_GID,
						  data->old_gid);
			if (ret)
				return ret;
			ret = agl_builder_add_u64(builder, AGL_ATTR_NEW_GID,
						  data->new_gid);
			if (ret)
				return ret;
			ret = agl_builder_add_u64(builder, AGL_ATTR_OLD_CAPS,
						  data->old_caps);
			if (ret)
				return ret;
			ret = agl_builder_add_u64(builder, AGL_ATTR_NEW_CAPS,
						  data->new_caps);
			if (ret)
				return ret;
		}
	}
	if (data->attr_mask & AGL_DATA_PTRACE) {
		ret = agl_builder_add_u32(builder, AGL_ATTR_TARGET_PID,
					  data->target_pid);
		if (ret)
			return ret;
		ret = agl_builder_add_u32(builder, AGL_ATTR_REQUEST,
					  data->request);
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_RESULT) {
		ret = agl_builder_add_s64(builder, AGL_ATTR_RESULT, data->result);
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_NET) {
		address_length = data->family == AF_INET ? 4 : 16;
		ret = agl_builder_add_u32(builder, AGL_ATTR_FAMILY, data->family);
		if (ret)
			return ret;
		ret = agl_builder_add_u32(builder, AGL_ATTR_PROTOCOL,
					  data->protocol);
		if (ret)
			return ret;
		ret = agl_builder_add_attr(builder, AGL_ATTR_LOCAL_ADDR,
					   data->local_addr, address_length);
		if (ret)
			return ret;
		ret = agl_builder_add_attr(builder, AGL_ATTR_REMOTE_ADDR,
					   data->remote_addr, address_length);
		if (ret)
			return ret;
		ret = agl_builder_add_u32(builder, AGL_ATTR_LOCAL_PORT,
					  data->local_port);
		if (ret)
			return ret;
		ret = agl_builder_add_u32(builder, AGL_ATTR_REMOTE_PORT,
					  data->remote_port);
		if (ret)
			return ret;
	}
	if (data->attr_mask & AGL_DATA_STATE) {
		ret = agl_builder_add_u32(builder, AGL_ATTR_STATE, data->state);
		if (ret)
			return ret;
	}
	if ((data->attr_mask & AGL_DATA_MOUNT) &&
	    !(data->attr_mask & AGL_DATA_FLAGS)) {
		ret = agl_builder_add_u32(builder, AGL_ATTR_FLAGS, data->flags);
		if (ret)
			return ret;
	}
	return 0;
}

static int agl_emit_context(const struct agl_event_meta *meta, u32 event_type,
			    u32 flags, u32 source_probe,
			    const struct agl_event_data *data)
{
	struct agl_record_header *record;
	struct agl_event_header *event;
	struct agl_builder builder;
	int ret;

	if (!agl_event_enabled(event_type))
		return 0;
	if (!flags)
		flags = agl_default_flags(event_type);
	if (!agl_filter_allow(event_type, flags, meta, data))
		return 0;

	agl_builder_init(&builder, meta, event_type, flags, source_probe);
	ret = agl_builder_append_data(&builder, event_type, data);
	if (ret) {
		agl_ring_account_drop(flags, 1);
		return ret;
	}

	record = (struct agl_record_header *)builder.data;
	event = (struct agl_event_header *)(builder.data + sizeof(*record));
	record->size = builder.length;
	event->payload_size = builder.length - sizeof(*record) - sizeof(*event);

	ret = agl_ring_push(builder.data, builder.length, flags);
	return ret;
}

int agl_event_emit(const struct agl_event_meta *meta, u32 event_type,
		   u32 flags, u32 source_probe,
		   const struct agl_event_data *data)
{
	struct agl_event_data empty = {};

	if (!meta)
		return -EINVAL;
	if (!data)
		data = &empty;
	return agl_emit_context(meta, event_type, flags, source_probe, data);
}

static void agl_resolve_path(struct agl_deferred_event *event, bool primary)
{
	char temporary[AGL_MAX_PATH_BYTES];
	char *path;
	struct path *resolved_path = primary ? &event->path : &event->new_path;
	struct dentry *dentry = primary ? event->dentry : event->new_dentry;
	bool has_path = primary ? event->has_path : event->has_new_path;
	bool has_dentry = primary ? event->has_dentry : event->has_new_dentry;
	char *destination = primary ? event->data.path : event->data.name;
	size_t destination_size = primary ? sizeof(event->data.path) :
					  sizeof(event->data.name);
	u32 attr = primary ? AGL_DATA_PATH : AGL_DATA_NAME;

	if (has_path) {
		path = d_path(resolved_path, temporary, sizeof(temporary));
		if (!IS_ERR(path) && strscpy(destination, path,
					     destination_size) > 0)
			event->data.attr_mask |= attr;
		else
			event->data.attr_mask &= ~attr;
		path_put(resolved_path);
	} else if (has_dentry) {
		path = dentry_path_raw(dentry, temporary, sizeof(temporary));
		if (!IS_ERR(path) && strscpy(destination, path,
					     destination_size) > 0)
			event->data.attr_mask |= attr;
		else
			event->data.attr_mask &= ~attr;
		dput(dentry);
	} else {
		event->data.attr_mask &= ~attr;
	}

	if (primary) {
		event->has_path = false;
		event->has_dentry = false;
	} else {
		event->has_new_path = false;
		event->has_new_dentry = false;
	}
}

static void agl_deferred_work(struct work_struct *work)
{
	struct agl_deferred_event *event =
		container_of(work, struct agl_deferred_event, work);

	agl_resolve_path(event, true);
	if (event->event_type == AGL_EVENT_FILE_RENAME)
		agl_resolve_path(event, false);
	if (event->data.attr_mask & AGL_DATA_RENAME &&
	    (!(event->data.attr_mask & AGL_DATA_PATH) ||
	     !(event->data.attr_mask & AGL_DATA_NAME)))
		event->data.attr_mask &= ~AGL_DATA_RENAME;

	agl_emit_context(&event->meta, event->event_type, event->flags,
			 event->source_probe, &event->data);
	mempool_free(event, agl_slot_pool);
}

int agl_event_queue_deferred(const struct agl_event_meta *meta,
			     u32 event_type, u32 flags, u32 source_probe,
			     const struct agl_event_data *data,
			     const struct agl_deferred_paths *paths)
{
	struct agl_deferred_event *event;
	u32 effective_flags;

	if (!agl_event_enabled(event_type))
		return 0;
	if (!meta || !data)
		return -EINVAL;

	effective_flags = flags ? flags : agl_default_flags(event_type);
	event = mempool_alloc(agl_slot_pool, GFP_ATOMIC);
	if (!event) {
		agl_ring_account_drop(effective_flags, 1);
		return -ENOMEM;
	}

	event->meta = *meta;
	event->event_type = event_type;
	event->flags = effective_flags;
	event->source_probe = source_probe;
	event->data = *data;
	memset(&event->path, 0, sizeof(event->path));
	memset(&event->new_path, 0, sizeof(event->new_path));
	event->dentry = NULL;
	event->new_dentry = NULL;
	event->has_path = false;
	event->has_new_path = false;
	event->has_dentry = false;
	event->has_new_dentry = false;

	if (paths) {
		if (paths->has_path) {
			event->path = paths->path;
			path_get(&event->path);
			event->has_path = true;
		}
		if (paths->has_new_path) {
			event->new_path = paths->new_path;
			path_get(&event->new_path);
			event->has_new_path = true;
		}
		if (paths->has_dentry) {
			event->dentry = dget(paths->dentry);
			event->has_dentry = true;
		}
		if (paths->has_new_dentry) {
			event->new_dentry = dget(paths->new_dentry);
			event->has_new_dentry = true;
		}
	}
	INIT_WORK(&event->work, agl_deferred_work);
	if (!queue_work(agl_workqueue, &event->work)) {
		if (event->has_path)
			path_put(&event->path);
		if (event->has_new_path)
			path_put(&event->new_path);
		if (event->has_dentry)
			dput(event->dentry);
		if (event->has_new_dentry)
			dput(event->new_dentry);
		agl_ring_account_drop(effective_flags, 1);
		mempool_free(event, agl_slot_pool);
		return -EBUSY;
	}
	return 0;
}

int agl_event_init(void)
{
	atomic64_set(&agl_event_mask, AGL_EVENT_MASK_ALL);

	agl_slot_pool = mempool_create_kmalloc_pool(AGL_SLOT_POOL_MIN,
						    sizeof(struct agl_deferred_event));
	if (!agl_slot_pool)
		return -ENOMEM;

	agl_workqueue = alloc_ordered_workqueue("agentlens_events", WQ_MEM_RECLAIM);
	if (!agl_workqueue) {
		mempool_destroy(agl_slot_pool);
		agl_slot_pool = NULL;
		return -ENOMEM;
	}
	return 0;
}

void agl_event_exit(void)
{
	if (agl_workqueue) {
		destroy_workqueue(agl_workqueue);
		agl_workqueue = NULL;
	}
	if (agl_slot_pool) {
		mempool_destroy(agl_slot_pool);
		agl_slot_pool = NULL;
	}
}
