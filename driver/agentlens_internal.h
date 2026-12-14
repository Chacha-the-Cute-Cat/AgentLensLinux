#ifndef _AGENTLENSLINUX_INTERNAL_H
#define _AGENTLENSLINUX_INTERNAL_H

#include <linux/atomic.h>
#include <linux/fs.h>
#include <linux/path.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "include/uapi/agentlens.h"

struct agl_event_meta {
	u64 timestamp_realtime_ns;
	u64 timestamp_monotonic_ns;
	u64 start_time;
	u32 pid;
	u32 tgid;
	u32 tid;
	u32 ppid;
	u32 uid;
	u32 gid;
	u64 session_id;
	u64 correlation_id;
	u64 conversation_id;
	u64 tool_call_id;
};

enum agl_data_attr {
	AGL_DATA_PATH = 1U << 0,
	AGL_DATA_NAME = 1U << 1,
	AGL_DATA_COMM = 1U << 2,
	AGL_DATA_INODE = 1U << 3,
	AGL_DATA_DEV = 1U << 4,
	AGL_DATA_MODE = 1U << 5,
	AGL_DATA_FLAGS = 1U << 6,
	AGL_DATA_LENGTH = 1U << 7,
	AGL_DATA_OFFSET = 1U << 8,
	AGL_DATA_RESULT = 1U << 9,
	AGL_DATA_NET = 1U << 10,
	AGL_DATA_STATE = 1U << 11,
	AGL_DATA_RENAME = 1U << 12,
	AGL_DATA_CRED = 1U << 13,
	AGL_DATA_PTRACE = 1U << 14,
	AGL_DATA_BYTES = 1U << 15,
	AGL_DATA_MOUNT = 1U << 16,
	AGL_DATA_DNS = 1U << 17,
};

struct agl_event_data {
	u32 attr_mask;
	u32 mode;
	u32 flags;
	u32 protocol;
	u32 family;
	u32 state;
	u32 local_port;
	u32 remote_port;
	u32 target_pid;
	u32 request;
	u64 inode;
	u64 dev;
	u64 length;
	u64 offset;
	u64 bytes;
	u64 old_uid;
	u64 new_uid;
	u64 old_gid;
	u64 new_gid;
	u64 old_caps;
	u64 new_caps;
	s64 result;
	u8 local_addr[16];
	u8 remote_addr[16];
	char comm[AGL_MAX_COMM_BYTES];
	char path[AGL_MAX_PATH_BYTES];
	char name[AGL_MAX_NAME_BYTES];
};

/* References held by the caller are duplicated by the queue helper. */
struct agl_deferred_paths {
	struct path path;
	struct path new_path;
	struct dentry *dentry;
	struct dentry *new_dentry;
	bool has_path;
	bool has_new_path;
	bool has_dentry;
	bool has_new_dentry;
};

struct agl_deferred_event {
	struct work_struct work;
	struct agl_event_meta meta;
	u32 event_type;
	u32 flags;
	u32 source_probe;
	struct agl_event_data data;
	struct path path;
	struct path new_path;
	struct dentry *dentry;
	struct dentry *new_dentry;
	bool has_path;
	bool has_new_path;
	bool has_dentry;
	bool has_new_dentry;
};

extern atomic64_t agl_event_mask;
extern atomic_t agl_stopping;

static inline u64 agl_task_process_start(struct task_struct *task)
{
	struct task_struct *leader;

	if (!task)
		return 0;
	leader = task->group_leader ? task->group_leader : task;
	return READ_ONCE(leader->start_boottime);
}

int agl_ring_init(unsigned int ring_kib);
void agl_ring_destroy(void);
int agl_ring_push(void *record, size_t length, u32 flags);
void agl_ring_account_drop(u32 flags, u64 count);
int agl_ring_read(char __user *buffer, size_t length);
void agl_ring_wake_all(void);
void agl_ring_poll_wait(struct file *file, struct poll_table_struct *wait);
int agl_ring_wait(void);
bool agl_ring_empty(void);
void agl_ring_get_stats(struct agl_stats *stats);

int agl_event_init(void);
void agl_event_exit(void);
bool agl_event_enabled(u32 event_type);
void agl_meta_from_current(struct agl_event_meta *meta,
			   struct task_struct *task);
int agl_event_emit(const struct agl_event_meta *meta, u32 event_type,
		   u32 flags, u32 source_probe,
		   const struct agl_event_data *data);
int agl_event_queue_deferred(const struct agl_event_meta *meta,
			     u32 event_type, u32 flags, u32 source_probe,
			     const struct agl_event_data *data,
			     const struct agl_deferred_paths *paths);

int agl_context_init(void);
void agl_context_exit(void);
void agl_context_fill(struct task_struct *task, struct agl_event_meta *meta);
void agl_context_inherit(struct task_struct *task, struct task_struct *parent);
void agl_context_ensure(struct task_struct *task);
void agl_context_forget(struct task_struct *task);
int agl_context_update(const struct agl_proc_ctx *ctx);
int agl_context_agent_tag(const struct agl_agent_tag *tag);

int agl_filter_init(void);
void agl_filter_exit(void);
int agl_filter_load(const struct agl_fast_filter *filter);
void agl_filter_clear(void);
bool agl_filter_allow(u32 event_type, u32 flags,
		      const struct agl_event_meta *meta,
		      const struct agl_event_data *data);
void agl_filter_get_stats(struct agl_stats *stats);

int agl_probes_init(void);
void agl_probes_exit(void);
u32 agl_probes_count(void);
void agl_probes_snapshot(struct agl_probe_batch *batch);

#endif
