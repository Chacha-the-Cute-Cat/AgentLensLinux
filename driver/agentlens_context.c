// SPDX-License-Identifier: GPL-2.0
#include <linux/errno.h>
#include <linux/hashtable.h>
#include <linux/kernel.h>
#include <linux/math64.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/time64.h>

#include "agentlens_internal.h"

#define AGL_CTX_BUCKETS 4096U
#define AGL_CTX_MAX_ENTRIES 16384U
/* /proc/<pid>/stat reports starttime in USER_HZ ticks (100 Hz on Linux). */
#define AGL_CTX_USER_HZ 100ULL
#define AGL_CTX_TICK_NS (NSEC_PER_SEC / AGL_CTX_USER_HZ)

struct agl_ctx_entry {
	struct hlist_node node;
	struct rcu_head rcu;
	u32 pid;
	u64 start_time;
	u64 session_id;
	u64 correlation_id;
	u64 conversation_id;
	u64 tool_call_id;
};

static struct hlist_head *agl_ctx_table;
static DEFINE_SPINLOCK(agl_ctx_lock);
static atomic_t agl_ctx_count = ATOMIC_INIT(0);
static atomic64_t agl_ctx_correlation = ATOMIC64_INIT(1);

static u32 agl_ctx_hash(u32 pid)
{
	return (pid * 2654435761U) & (AGL_CTX_BUCKETS - 1);
}

/*
 * Kernel task->start_time is in nanoseconds, while /proc/<pid>/stat exposes
 * starttime in 10 ms USER_HZ ticks. Compare the containing bucket so callers
 * can pass a value derived from /proc without losing PID-reuse protection.
 */
static bool agl_ctx_same_start(u64 first, u64 second)
{
	if (!first || !second)
		return first == second;
	return div_u64(first, AGL_CTX_TICK_NS) ==
	       div_u64(second, AGL_CTX_TICK_NS);
}

static bool agl_ctx_entry_matches(const struct agl_ctx_entry *entry, u32 pid,
				  u64 start_time)
{
	if (entry->pid != pid)
		return false;
	if (!start_time || !entry->start_time)
		return true;
	return agl_ctx_same_start(entry->start_time, start_time);
}

static struct agl_ctx_entry *agl_ctx_lookup_rcu(u32 pid, u64 start_time)
{
	struct agl_ctx_entry *entry;
	struct hlist_head *head;

	if (!agl_ctx_table)
		return NULL;
	head = &agl_ctx_table[agl_ctx_hash(pid)];
	hlist_for_each_entry_rcu(entry, head, node) {
		if (agl_ctx_entry_matches(entry, pid, start_time))
			return entry;
	}
	return NULL;
}

static void agl_ctx_copy_ids(struct agl_event_meta *meta,
			     const struct agl_ctx_entry *entry)
{
	meta->session_id = entry->session_id;
	meta->correlation_id = entry->correlation_id;
	meta->conversation_id = entry->conversation_id;
	meta->tool_call_id = entry->tool_call_id;
}

static struct agl_ctx_entry *agl_ctx_alloc(void)
{
	return kzalloc(sizeof(struct agl_ctx_entry), GFP_ATOMIC);
}

static void agl_ctx_publish(struct agl_ctx_entry *replacement)
{
	struct agl_ctx_entry *old = NULL;
	struct hlist_head *head;
	u32 bucket = agl_ctx_hash(replacement->pid);

	spin_lock(&agl_ctx_lock);
	if (!agl_ctx_table) {
		spin_unlock(&agl_ctx_lock);
		kfree(replacement);
		return;
	}

	head = &agl_ctx_table[bucket];
	if (replacement->start_time) {
		struct agl_ctx_entry *candidate;

		hlist_for_each_entry(candidate, head, node) {
			if (candidate->pid == replacement->pid &&
			    agl_ctx_same_start(candidate->start_time,
					       replacement->start_time)) {
				old = candidate;
				break;
			}
		}
	} else {
		hlist_for_each_entry(old, head, node) {
			if (old->pid == replacement->pid)
				break;
		}
	}

	if (old) {
		/* Preserve the exact kernel start time to prevent PID reuse. */
		replacement->start_time = old->start_time;
		hlist_replace_rcu(&old->node, &replacement->node);
		spin_unlock(&agl_ctx_lock);
		kfree_rcu(old, rcu);
		return;
	}

	if (atomic_read(&agl_ctx_count) >= AGL_CTX_MAX_ENTRIES) {
		spin_unlock(&agl_ctx_lock);
		kfree(replacement);
		pr_warn_ratelimited("agentlens: context table full\n");
		return;
	}
	hlist_add_head_rcu(&replacement->node, head);
	atomic_inc(&agl_ctx_count);
	spin_unlock(&agl_ctx_lock);
}

int agl_context_init(void)
{
	u32 index;

	agl_ctx_table = kcalloc(AGL_CTX_BUCKETS, sizeof(*agl_ctx_table),
				GFP_KERNEL);
	if (!agl_ctx_table)
		return -ENOMEM;
	for (index = 0; index < AGL_CTX_BUCKETS; index++)
		INIT_HLIST_HEAD(&agl_ctx_table[index]);
	atomic_set(&agl_ctx_count, 0);
	atomic64_set(&agl_ctx_correlation, 1);
	return 0;
}

void agl_context_exit(void)
{
	u32 index;

	if (!agl_ctx_table)
		return;

	synchronize_rcu();
	spin_lock(&agl_ctx_lock);
	for (index = 0; index < AGL_CTX_BUCKETS; index++) {
		struct agl_ctx_entry *entry;
		struct hlist_node *temporary;

		hlist_for_each_entry_safe(entry, temporary, &agl_ctx_table[index],
					  node) {
			hlist_del(&entry->node);
			kfree(entry);
		}
	}
	kfree(agl_ctx_table);
	agl_ctx_table = NULL;
	atomic_set(&agl_ctx_count, 0);
	spin_unlock(&agl_ctx_lock);
}

void agl_context_fill(struct task_struct *task, struct agl_event_meta *meta)
{
	struct agl_ctx_entry *entry;
	u32 pid;
	u64 start_time;

	if (!task || !meta || !agl_ctx_table)
		return;
	pid = task_tgid_nr(task);
	start_time = agl_task_process_start(task);
	rcu_read_lock();
	entry = agl_ctx_lookup_rcu(pid, start_time);
	if (entry)
		agl_ctx_copy_ids(meta, entry);
	rcu_read_unlock();
}

void agl_context_inherit(struct task_struct *task, struct task_struct *parent)
{
	struct agl_ctx_entry *entry;
	struct agl_ctx_entry *parent_entry;
	u32 pid;
	u32 parent_pid;
	u64 start_time;
	u64 parent_start;

	if (!task || !agl_ctx_table)
		return;

	pid = task_tgid_nr(task);
	start_time = agl_task_process_start(task);
	rcu_read_lock();
	entry = agl_ctx_lookup_rcu(pid, start_time);
	rcu_read_unlock();
	if (entry)
		return;

	entry = agl_ctx_alloc();
	if (!entry)
		return;
	entry->pid = pid;
	entry->start_time = start_time;

	parent_pid = parent ? task_tgid_nr(parent) : 0;
	if (parent_pid) {
		parent_start = agl_task_process_start(parent);
		rcu_read_lock();
		parent_entry = agl_ctx_lookup_rcu(parent_pid, parent_start);
		if (parent_entry) {
			entry->session_id = parent_entry->session_id;
			entry->correlation_id = parent_entry->correlation_id;
			entry->conversation_id = parent_entry->conversation_id;
			entry->tool_call_id = parent_entry->tool_call_id;
		}
		rcu_read_unlock();
	}
	agl_ctx_publish(entry);
}

void agl_context_ensure(struct task_struct *task)
{
	struct agl_ctx_entry *entry;
	u32 pid;
	u64 start_time;

	if (!task || !agl_ctx_table)
		return;
	pid = task_tgid_nr(task);
	start_time = agl_task_process_start(task);
	rcu_read_lock();
	entry = agl_ctx_lookup_rcu(pid, start_time);
	rcu_read_unlock();
	if (entry)
		return;
	entry = agl_ctx_alloc();
	if (!entry)
		return;
	entry->pid = pid;
	entry->start_time = start_time;
	agl_ctx_publish(entry);
}

void agl_context_forget(struct task_struct *task)
{
	struct agl_ctx_entry *entry;
	struct hlist_node *temporary;
	struct hlist_head *head;
	u32 pid;
	u64 start_time;

	if (!task || !agl_ctx_table)
		return;
	/* Context is process-scoped: only the thread-group leader tears it down. */
	if (task->group_leader != task)
		return;
	pid = task_tgid_nr(task);
	start_time = agl_task_process_start(task);
	head = &agl_ctx_table[agl_ctx_hash(pid)];
	spin_lock(&agl_ctx_lock);
	hlist_for_each_entry_safe(entry, temporary, head, node) {
		if (entry->pid != pid)
			continue;
		if (!agl_ctx_entry_matches(entry, pid, start_time))
			continue;
		hlist_del_rcu(&entry->node);
		atomic_dec(&agl_ctx_count);
		kfree_rcu(entry, rcu);
	}
	spin_unlock(&agl_ctx_lock);
}

static int agl_ctx_resolve_identity(u32 pid, u64 requested, u32 *target_pid,
				    u64 *actual)
{
	struct task_struct *task;
	bool found = false;
	u32 tgid = 0;
	u64 start_time = 0;

	rcu_read_lock();
	task = pid_task(find_vpid(pid), PIDTYPE_TGID);
	if (!task)
		task = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (task) {
		tgid = task_tgid_nr(task);
		start_time = agl_task_process_start(task);
		found = true;
	}
	rcu_read_unlock();

	if (!found || !tgid || !start_time)
		return -ESRCH;
	if (requested && !agl_ctx_same_start(requested, start_time))
		return -ESTALE;
	*target_pid = tgid;
	*actual = start_time;
	return 0;
}

static int agl_ctx_apply(u32 pid, u64 start_time, u64 session_id,
			 u64 correlation_id, u64 conversation_id,
			 u64 tool_call_id, bool agent_only)
{
	struct agl_ctx_entry *entry;
	struct agl_ctx_entry *replacement;
	u32 target_pid = 0;
	u64 actual_start = 0;
	u64 effective_correlation = correlation_id;
	int ret;

	if (!pid || !agl_ctx_table)
		return -EINVAL;

	ret = agl_ctx_resolve_identity(pid, start_time, &target_pid,
				       &actual_start);
	if (ret)
		return ret;

	rcu_read_lock();
	entry = agl_ctx_lookup_rcu(target_pid, actual_start);
	if (entry && agent_only)
		effective_correlation = entry->correlation_id;
	rcu_read_unlock();

	replacement = agl_ctx_alloc();
	if (!replacement)
		return -ENOMEM;
	replacement->pid = target_pid;
	replacement->start_time = actual_start;
	replacement->session_id = session_id;
	replacement->correlation_id = effective_correlation;
	replacement->conversation_id = conversation_id;
	replacement->tool_call_id = tool_call_id;
	if (!replacement->correlation_id)
		replacement->correlation_id =
			atomic64_inc_return(&agl_ctx_correlation);

	agl_ctx_publish(replacement);
	return 0;
}

int agl_context_update(const struct agl_proc_ctx *ctx)
{
	if (!ctx)
		return -EINVAL;
	return agl_ctx_apply(ctx->pid, ctx->start_time, ctx->agent_session_id,
			     ctx->correlation_id, ctx->conversation_id,
			     ctx->tool_call_id, false);
}

int agl_context_agent_tag(const struct agl_agent_tag *tag)
{
	if (!tag)
		return -EINVAL;
	return agl_ctx_apply(tag->pid, tag->start_time, tag->agent_session_id,
			     0, tag->conversation_id, tag->tool_call_id, true);
}
