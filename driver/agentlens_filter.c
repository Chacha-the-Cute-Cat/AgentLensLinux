// SPDX-License-Identifier: GPL-2.0
#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/ktime.h>
#include <linux/kernel.h>
#include <linux/math64.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include "agentlens_internal.h"

struct agl_filter_snapshot {
	struct rcu_head rcu;
	struct agl_fast_filter filter;
};

static struct agl_filter_snapshot __rcu *agl_filter_snapshot;
static DEFINE_MUTEX(agl_filter_update_lock);
static DEFINE_SPINLOCK(agl_filter_token_lock);
static u64 agl_filter_tokens;
static u64 agl_filter_last_ns;
static atomic64_t agl_filter_filtered = ATOMIC64_INIT(0);
static atomic64_t agl_filter_rate_limited = ATOMIC64_INIT(0);

int agl_filter_init(void)
{
	rcu_assign_pointer(agl_filter_snapshot, NULL);
	spin_lock_init(&agl_filter_token_lock);
	agl_filter_tokens = 0;
	agl_filter_last_ns = ktime_get_ns();
	atomic64_set(&agl_filter_filtered, 0);
	atomic64_set(&agl_filter_rate_limited, 0);
	return 0;
}

void agl_filter_exit(void)
{
	struct agl_filter_snapshot *snapshot;

	mutex_lock(&agl_filter_update_lock);
	snapshot = rcu_dereference_protected(agl_filter_snapshot, 1);
	RCU_INIT_POINTER(agl_filter_snapshot, NULL);
	if (snapshot) {
		synchronize_rcu();
		kfree(snapshot);
	}
	mutex_unlock(&agl_filter_update_lock);
}

static int agl_filter_validate(const struct agl_fast_filter *filter)
{
	u32 index;

	if (filter->prefix_count > AGL_MAX_FILTER_PREFIXES)
		return -EINVAL;
	if (filter->rate_per_sec && !filter->burst)
		return -EINVAL;
	if (filter->burst > 1000000U || filter->rate_per_sec > 1000000U)
		return -EINVAL;

	for (index = 0; index < filter->prefix_count; index++) {
		u64 end = (u64)filter->prefixes[index].offset +
			   filter->prefixes[index].length;

		if (!filter->prefixes[index].length)
			return -EINVAL;
		if (end > AGL_FILTER_PREFIX_BYTES)
			return -EINVAL;
	}
	return 0;
}

int agl_filter_load(const struct agl_fast_filter *filter)
{
	struct agl_filter_snapshot *snapshot;
	struct agl_filter_snapshot *old;
	int ret;

	if (!filter)
		return -EINVAL;
	ret = agl_filter_validate(filter);
	if (ret)
		return ret;

	snapshot = kmalloc(sizeof(*snapshot), GFP_KERNEL);
	if (!snapshot)
		return -ENOMEM;
	memcpy(&snapshot->filter, filter, sizeof(*filter));

	mutex_lock(&agl_filter_update_lock);
	old = rcu_dereference_protected(agl_filter_snapshot, 1);
	rcu_assign_pointer(agl_filter_snapshot, snapshot);
	synchronize_rcu();
	kfree(old);
	spin_lock(&agl_filter_token_lock);
	agl_filter_tokens = filter->rate_per_sec ? filter->burst : 0;
	agl_filter_last_ns = ktime_get_ns();
	spin_unlock(&agl_filter_token_lock);
	mutex_unlock(&agl_filter_update_lock);
	return 0;
}

void agl_filter_clear(void)
{
	struct agl_filter_snapshot *old;

	mutex_lock(&agl_filter_update_lock);
	old = rcu_dereference_protected(agl_filter_snapshot, 1);
	RCU_INIT_POINTER(agl_filter_snapshot, NULL);
	if (old) {
		synchronize_rcu();
		kfree(old);
	}
	spin_lock(&agl_filter_token_lock);
	agl_filter_tokens = 0;
	agl_filter_last_ns = ktime_get_ns();
	spin_unlock(&agl_filter_token_lock);
	mutex_unlock(&agl_filter_update_lock);
}

static bool agl_filter_path_matches(const struct agl_fast_filter *filter,
				    const char *path)
{
	u32 index;
	size_t path_length;

	if (!path)
		return true;
	path_length = strnlen(path, AGL_MAX_PATH_BYTES);
	for (index = 0; index < filter->prefix_count; index++) {
		const struct agl_filter_prefix *prefix = &filter->prefixes[index];

		if (prefix->length > path_length)
			continue;
		if (!memcmp(path, &filter->prefix_data[prefix->offset],
			    prefix->length))
			return true;
	}
	return false;
}

static bool agl_filter_take_token(const struct agl_fast_filter *filter)
{
	u64 now;
	u64 elapsed;
	u64 max_elapsed;
	u64 refill;
	bool allowed = false;

	if (!filter->rate_per_sec || !filter->burst)
		return true;

	spin_lock(&agl_filter_token_lock);
	now = ktime_get_ns();
	elapsed = now - agl_filter_last_ns;
	agl_filter_last_ns = now;
	max_elapsed = div_u64((u64)filter->burst * NSEC_PER_SEC,
			      (u64)filter->rate_per_sec);
	if (elapsed > max_elapsed)
		elapsed = max_elapsed;
	refill = div_u64(elapsed * (u64)filter->rate_per_sec, NSEC_PER_SEC);
	agl_filter_tokens = min_t(u64, (u64)filter->burst,
				  agl_filter_tokens + refill);
	if (agl_filter_tokens) {
		agl_filter_tokens--;
		allowed = true;
	}
	spin_unlock(&agl_filter_token_lock);
	return allowed;
}

bool agl_filter_allow(u32 event_type, u32 flags,
		      const struct agl_event_meta *meta,
		      const struct agl_event_data *data)
{
	struct agl_filter_snapshot *snapshot;
	const struct agl_fast_filter *filter;
	bool allow = true;
	bool limited = false;

	rcu_read_lock();
	snapshot = rcu_dereference(agl_filter_snapshot);
	if (!snapshot) {
		rcu_read_unlock();
		return true;
	}
	filter = &snapshot->filter;

	if (filter->event_mask &&
	    !(filter->event_mask & BIT_ULL(event_type)))
		allow = false;
	if (allow && filter->pid && filter->pid != meta->pid)
		allow = false;
	if (allow && filter->uid && filter->uid != meta->uid)
		allow = false;
	if (allow && filter->prefix_count &&
	    (data->attr_mask & AGL_DATA_PATH) &&
	    !agl_filter_path_matches(filter, data->path))
		allow = false;

	if (allow && !(flags & AGL_EVENT_FLAG_CRITICAL) &&
	    !agl_filter_take_token(filter)) {
		allow = false;
		limited = true;
	}
	rcu_read_unlock();

	if (!allow) {
		if (limited)
			atomic64_inc(&agl_filter_rate_limited);
		else
			atomic64_inc(&agl_filter_filtered);
	}
	return allow;
}

void agl_filter_get_stats(struct agl_stats *stats)
{
	stats->filtered = (u64)atomic64_read(&agl_filter_filtered);
	stats->rate_limited = (u64)atomic64_read(&agl_filter_rate_limited);
}
