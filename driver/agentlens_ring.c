// SPDX-License-Identifier: GPL-2.0
#include <linux/atomic.h>
#include <linux/cpumask.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include "agentlens_internal.h"

#define AGL_RING_MAX_TOTAL (256ULL * 1024ULL * 1024ULL)

struct agl_cpu_ring {
	u8 *data;
	size_t size;
	size_t head;
	size_t tail;
	spinlock_t lock;
	atomic64_t produced;
	atomic64_t consumed;
	atomic64_t dropped;
};

struct agl_cpu_state {
	struct agl_cpu_ring critical;
	struct agl_cpu_ring normal;
};

struct agl_read_cursor {
	struct agl_cpu_ring *ring;
	size_t tail;
	size_t copied;
	size_t records;
};

static struct agl_cpu_state __percpu *agl_rings;
static size_t agl_ring_size;
static wait_queue_head_t agl_wait;
static atomic64_t agl_sequence;
static bool agl_ring_ready;

static size_t agl_ring_used_locked(const struct agl_cpu_ring *ring)
{
	if (ring->head >= ring->tail)
		return ring->head - ring->tail;
	return ring->size - ring->tail + ring->head;
}

static size_t agl_ring_available_locked(const struct agl_cpu_ring *ring)
{
	size_t used = agl_ring_used_locked(ring);

	if (!ring->size || used >= ring->size - 1)
		return 0;
	return ring->size - used - 1;
}

static void agl_ring_copy_in_locked(const struct agl_cpu_ring *ring,
				    size_t offset, const void *source,
				    size_t length)
{
	size_t first = min(length, ring->size - offset);

	memcpy(ring->data + offset, source, first);
	if (first < length)
		memcpy(ring->data, (const u8 *)source + first, length - first);
}

static void agl_ring_copy_out_locked(const struct agl_cpu_ring *ring,
				     void *destination, size_t offset,
				     size_t length)
{
	size_t first = min(length, ring->size - offset);

	memcpy(destination, ring->data + offset, first);
	if (first < length)
		memcpy((u8 *)destination + first, ring->data, length - first);
}

static struct agl_cpu_ring *agl_cpu_ring_for_flags(u32 flags)
{
	struct agl_cpu_state *state = this_cpu_ptr(agl_rings);

	if (flags & AGL_EVENT_FLAG_CRITICAL)
		return &state->critical;
	return &state->normal;
}

static int agl_cpu_ring_alloc(struct agl_cpu_ring *ring, size_t size)
{
	memset(ring, 0, sizeof(*ring));
	ring->data = kvzalloc(size, GFP_KERNEL);
	if (!ring->data)
		return -ENOMEM;
	ring->size = size;
	spin_lock_init(&ring->lock);
	atomic64_set(&ring->produced, 0);
	atomic64_set(&ring->consumed, 0);
	atomic64_set(&ring->dropped, 0);
	return 0;
}

int agl_ring_init(unsigned int ring_kib)
{
	u64 requested = (u64)ring_kib * 1024ULL;
	u64 cpus = num_possible_cpus();
	u64 total;
	int cpu;

	if (requested < 64ULL * 1024ULL)
		requested = 64ULL * 1024ULL;
	if (requested > 64ULL * 1024ULL * 1024ULL)
		requested = 64ULL * 1024ULL * 1024ULL;

	if (!cpus)
		cpus = 1;
	total = requested * 2ULL * cpus;
	if (total > AGL_RING_MAX_TOTAL) {
		requested = AGL_RING_MAX_TOTAL / (2ULL * cpus);
		if (requested < 64ULL * 1024ULL)
			requested = 64ULL * 1024ULL;
	}
	requested &= ~7ULL;
	agl_ring_size = (size_t)requested;

	agl_rings = alloc_percpu_gfp(struct agl_cpu_state, GFP_KERNEL);
	if (!agl_rings)
		return -ENOMEM;

	for_each_possible_cpu(cpu) {
		struct agl_cpu_state *state = per_cpu_ptr(agl_rings, cpu);

		if (agl_cpu_ring_alloc(&state->critical, agl_ring_size) ||
		    agl_cpu_ring_alloc(&state->normal, agl_ring_size)) {
			for_each_possible_cpu(cpu) {
				state = per_cpu_ptr(agl_rings, cpu);
				kvfree(state->critical.data);
				kvfree(state->normal.data);
			}
			free_percpu(agl_rings);
			agl_rings = NULL;
			return -ENOMEM;
		}
	}
	init_waitqueue_head(&agl_wait);
	atomic64_set(&agl_sequence, 0);
	agl_ring_ready = true;
	pr_info("agentlens: ring layout %zu KiB critical + %zu KiB normal per CPU, cpus=%u\n",
		agl_ring_size / 1024, agl_ring_size / 1024,
		num_possible_cpus());
	return 0;
}

void agl_ring_destroy(void)
{
	int cpu;

	agl_ring_ready = false;
	if (agl_rings) {
		for_each_possible_cpu(cpu) {
			struct agl_cpu_state *state = per_cpu_ptr(agl_rings, cpu);

			kvfree(state->critical.data);
			kvfree(state->normal.data);
			memset(&state->critical, 0, sizeof(state->critical));
			memset(&state->normal, 0, sizeof(state->normal));
		}
		free_percpu(agl_rings);
		agl_rings = NULL;
	}
	agl_ring_size = 0;
	agl_ring_wake_all();
}

int agl_ring_push(void *record, size_t length, u32 flags)
{
	struct agl_record_header *header = record;
	struct agl_cpu_ring *ring;
	unsigned long irq_flags;
	size_t available;
	int ret = 0;

	if (!record || length < sizeof(*header) ||
	    length > AGL_MAX_RECORD_SIZE || header->size != length ||
	    (length & 7))
		return -EINVAL;
	if (!agl_ring_ready || !agl_rings)
		return -ENODEV;

	get_cpu();
	ring = agl_cpu_ring_for_flags(flags);
	spin_lock_irqsave(&ring->lock, irq_flags);
	if (!ring->data || !ring->size) {
		ret = -ENODEV;
		goto out_unlock;
	}

	header->sequence = atomic64_inc_return(&agl_sequence);
	available = agl_ring_available_locked(ring);
	if (available < length) {
		atomic64_inc(&ring->dropped);
		ret = -ENOSPC;
		goto out_unlock;
	}

	agl_ring_copy_in_locked(ring, ring->head, record, length);
	ring->head = (ring->head + length) % ring->size;
	atomic64_inc(&ring->produced);

out_unlock:
	spin_unlock_irqrestore(&ring->lock, irq_flags);
	put_cpu();
	if (!ret)
		wake_up_interruptible_all(&agl_wait);
	return ret;
}

void agl_ring_account_drop(u32 flags, u64 count)
{
	struct agl_cpu_ring *ring;
	unsigned long irq_flags;

	if (!count || !agl_ring_ready || !agl_rings)
		return;

	get_cpu();
	ring = agl_cpu_ring_for_flags(flags);
	spin_lock_irqsave(&ring->lock, irq_flags);
	/* Reserve sequence numbers so user space observes a telemetry gap. */
	atomic64_add(count, &agl_sequence);
	atomic64_add(count, &ring->dropped);
	spin_unlock_irqrestore(&ring->lock, irq_flags);
	put_cpu();
}

static bool agl_ring_has_pending_normal(void)
{
	int cpu;

	for_each_possible_cpu(cpu) {
		struct agl_cpu_state *state = per_cpu_ptr(agl_rings, cpu);
		struct agl_cpu_ring *ring = &state->normal;
		unsigned long irq_flags;
		bool used;

		spin_lock_irqsave(&ring->lock, irq_flags);
		used = agl_ring_used_locked(ring) != 0;
		spin_unlock_irqrestore(&ring->lock, irq_flags);
		if (used)
			return true;
	}
	return false;
}

int agl_ring_read(char __user *buffer, size_t length)
{
	struct agl_read_cursor *cursors;
	u8 *temporary;
	size_t copied = 0;
	size_t cursor_count = 0;
	size_t cursor_index;
	int cpu;
	int pass;
	size_t critical_limit;
	bool buffer_too_small = false;
	bool corrupt = false;
	int ret = 0;

	if (!buffer)
		return -EFAULT;
	if (length < sizeof(struct agl_record_header))
		return -EMSGSIZE;
	length = min(length, (size_t)AGL_MAX_RECORD_SIZE * 64);
	temporary = kmalloc(length, GFP_KERNEL);
	if (!temporary)
		return -ENOMEM;
	cursors = kcalloc((size_t)num_possible_cpus() * 2,
			  sizeof(*cursors), GFP_KERNEL);
	if (!cursors) {
		kfree(temporary);
		return -ENOMEM;
	}
	if (!agl_ring_ready || !agl_rings) {
		kfree(cursors);
		kfree(temporary);
		return -ENODEV;
	}

	/*
	 * Critical traffic has priority, but reserve a quarter of the caller's
	 * buffer for normal records when both rings have data. This prevents a
	 * critical storm from starving normal events until their sequence numbers
	 * would look stale to the user-space reorder window.
	 */
	critical_limit = length;
	if (length > (size_t)AGL_MAX_RECORD_SIZE * 8 &&
	    agl_ring_has_pending_normal())
		critical_limit = length - length / 4;

	for (pass = 0; pass < 2 && copied < length; pass++) {
		size_t pass_limit = pass == 0 ? critical_limit : length;
		for_each_possible_cpu(cpu) {
			struct agl_cpu_state *state = per_cpu_ptr(agl_rings, cpu);
			struct agl_cpu_ring *ring =
				pass == 0 ? &state->critical : &state->normal;
			struct agl_read_cursor *cursor;
			unsigned long irq_flags;
			size_t tail;
			size_t used;
			size_t local_copied = 0;
			size_t records = 0;

			if (copied >= pass_limit)
				break;
			spin_lock_irqsave(&ring->lock, irq_flags);
			tail = ring->tail;
			used = agl_ring_used_locked(ring);
			while (copied + local_copied + sizeof(struct agl_record_header) <= pass_limit &&
			       local_copied + sizeof(struct agl_record_header) <= used) {
				struct agl_record_header local_header;
				size_t position = (tail + local_copied) % ring->size;

				agl_ring_copy_out_locked(ring, &local_header,
							 position,
							 sizeof(local_header));
				if (local_header.version != AGL_PROTOCOL_VERSION ||
				    local_header.size < sizeof(local_header) ||
				    local_header.size > AGL_MAX_RECORD_SIZE ||
				    local_header.size > used - local_copied ||
				    (local_header.size & 7)) {
					corrupt = true;
					break;
				}
				if (local_header.size > length - copied - local_copied) {
					buffer_too_small = true;
					break;
				}
				if (local_header.size > pass_limit - copied - local_copied)
					break;
				agl_ring_copy_out_locked(ring, temporary + copied + local_copied,
							 position, local_header.size);
				local_copied += local_header.size;
				records++;
			}
			spin_unlock_irqrestore(&ring->lock, irq_flags);

			if (local_copied) {
				cursor = &cursors[cursor_count++];
				cursor->ring = ring;
				cursor->tail = tail;
				cursor->copied = local_copied;
				cursor->records = records;
				copied += local_copied;
			}
			if (buffer_too_small || corrupt)
				break;
		}
	}

	if (!copied) {
		ret = buffer_too_small ? -EMSGSIZE : (corrupt ? -EIO : -EAGAIN);
		kfree(cursors);
		kfree(temporary);
		return ret;
	}

	if (copy_to_user(buffer, temporary, copied)) {
		kfree(cursors);
		kfree(temporary);
		return -EFAULT;
	}

	for (cursor_index = 0; cursor_index < cursor_count; cursor_index++) {
		struct agl_read_cursor *cursor = &cursors[cursor_index];
		unsigned long irq_flags;

		spin_lock_irqsave(&cursor->ring->lock, irq_flags);
		if (cursor->ring->tail != cursor->tail) {
			spin_unlock_irqrestore(&cursor->ring->lock, irq_flags);
			ret = -EAGAIN;
			break;
		}
		cursor->ring->tail =
			(cursor->ring->tail + cursor->copied) % cursor->ring->size;
		atomic64_add(cursor->records, &cursor->ring->consumed);
		spin_unlock_irqrestore(&cursor->ring->lock, irq_flags);
	}

	kfree(cursors);
	kfree(temporary);
	if (ret)
		return ret;
	return copied;
}

void agl_ring_wake_all(void)
{
	wake_up_interruptible_all(&agl_wait);
}

void agl_ring_poll_wait(struct file *file, struct poll_table_struct *wait)
{
	if (agl_ring_ready)
		poll_wait(file, &agl_wait, wait);
}

int agl_ring_wait(void)
{
	return wait_event_interruptible(
		agl_wait, !agl_ring_empty() || atomic_read(&agl_stopping));
}

bool agl_ring_empty(void)
{
	int cpu;
	bool empty = true;

	if (!agl_ring_ready || !agl_rings)
		return true;
	for_each_possible_cpu(cpu) {
		struct agl_cpu_state *state = per_cpu_ptr(agl_rings, cpu);
		struct agl_cpu_ring *rings[2] = { &state->critical, &state->normal };
		int index;

		for (index = 0; index < 2; index++) {
			unsigned long irq_flags;

			spin_lock_irqsave(&rings[index]->lock, irq_flags);
			if (agl_ring_used_locked(rings[index])) {
				spin_unlock_irqrestore(&rings[index]->lock, irq_flags);
				empty = false;
				goto out;
			}
			spin_unlock_irqrestore(&rings[index]->lock, irq_flags);
		}
	}
out:
	return empty;
}

void agl_ring_get_stats(struct agl_stats *stats)
{
	int cpu;

	if (!stats)
		return;
	memset(stats, 0, sizeof(*stats));
	if (!agl_rings)
		return;

	for_each_possible_cpu(cpu) {
		struct agl_cpu_state *state = per_cpu_ptr(agl_rings, cpu);
		struct agl_cpu_ring *rings[2] = { &state->critical, &state->normal };
		int index;

		for (index = 0; index < 2; index++) {
			struct agl_cpu_ring *ring = rings[index];
			unsigned long irq_flags;
			u64 produced;
			u64 consumed;
			u64 dropped;
			u64 used;
			size_t size;

			spin_lock_irqsave(&ring->lock, irq_flags);
			produced = atomic64_read(&ring->produced);
			consumed = atomic64_read(&ring->consumed);
			dropped = atomic64_read(&ring->dropped);
			used = agl_ring_used_locked(ring);
			size = ring->size;
			spin_unlock_irqrestore(&ring->lock, irq_flags);

			stats->produced += produced;
			stats->consumed += consumed;
			stats->dropped += dropped;
			stats->bytes_total += size;
			stats->bytes_used += used;
			if (index == 0) {
				stats->produced_critical += produced;
				stats->dropped_critical += dropped;
			} else {
				stats->produced_normal += produced;
				stats->dropped_normal += dropped;
			}
		}
	}
}
