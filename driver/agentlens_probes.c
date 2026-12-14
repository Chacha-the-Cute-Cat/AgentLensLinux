// SPDX-License-Identifier: GPL-2.0
#include <asm/ptrace.h>
#include <linux/binfmts.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/kprobes.h>
#include <linux/kernel.h>
#include <linux/magic.h>
#include <linux/mman.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/sched/signal.h>
#include <linux/socket.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <net/inet_connection_sock.h>
#include <net/inet_sock.h>
#include <net/ipv6.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <net/udp.h>

#include "agentlens_internal.h"

static u32 agl_active_probes;
static struct agl_probe_info agl_probe_info[AGL_PROBE_MAX];

static void agl_probe_record(u32 id, const char *symbol, int result,
			     bool active, u32 flags)
{
	struct agl_probe_info *info;

	if (id >= AGL_PROBE_MAX)
		return;
	info = &agl_probe_info[id];
	info->id = id;
	info->result = result;
	info->active = active ? 1U : 0U;
	info->flags = flags;
	if (symbol)
		strscpy(info->symbol, symbol, sizeof(info->symbol));
}

void agl_probes_snapshot(struct agl_probe_batch *batch)
{
	u32 id;
	u32 count = 0;

	if (!batch)
		return;
	memset(batch, 0, sizeof(*batch));
	for (id = 1; id < AGL_PROBE_MAX && count < AGL_MAX_PROBES; id++) {
		batch->probes[count].id = id;
		batch->probes[count].result = -ENOENT;
		strscpy(batch->probes[count].symbol, "unregistered",
			sizeof(batch->probes[count].symbol));
		if (agl_probe_info[id].id == id)
			batch->probes[count] = agl_probe_info[id];
		count++;
	}
	batch->count = count;
}

static void agl_copy_comm(struct agl_event_data *data,
			  const struct task_struct *task)
{
	memcpy(data->comm, task->comm, AGL_MAX_COMM_BYTES);
	data->comm[AGL_MAX_COMM_BYTES - 1] = '\0';
	data->attr_mask |= AGL_DATA_COMM;
}

static void agl_meta_current(struct agl_event_meta *meta)
{
	agl_meta_from_current(meta, current);
}

static void agl_emit_current(u32 event_type, u32 source_probe,
			     const struct agl_event_data *data)
{
	struct agl_event_meta meta;

	agl_meta_current(&meta);
	agl_event_emit(&meta, event_type, AGL_EVENT_FLAG_NONE, source_probe, data);
}

static long agl_copy_user_string_nofault(char *destination,
					 const char __user *source,
					 size_t maximum)
{
	size_t copied;
	char character;

	if (!destination || !source || !maximum)
		return -EINVAL;

	maximum--;
	if (copy_from_user_nofault(destination, source, maximum) == 0) {
		destination[maximum] = '\0';
		return strnlen(destination, maximum);
	}

	for (copied = 0; copied < maximum; copied++) {
		if (copy_from_user_nofault(&character, source + copied, 1))
			return -EFAULT;
		destination[copied] = character;
		if (!character)
			return copied;
	}
	destination[maximum] = '\0';
	return maximum;
}

static long agl_kret_int(struct pt_regs *regs)
{
	/* Function returns of type int occupy only eax and are zero-extended. */
	return (long)(s32)regs_return_value(regs);
}

static u64 agl_cap_mask(const kernel_cap_t caps)
{
	u64 mask = 0;
	int cap;

	for (cap = 0; cap <= CAP_LAST_CAP; cap++) {
		if (cap_raised(caps, cap))
			mask |= BIT_ULL(cap);
	}
	return mask;
}

static bool agl_is_pseudo_filesystem(struct file *file)
{
	switch (file_inode(file)->i_sb->s_magic) {
	case PROC_SUPER_MAGIC:
	case SYSFS_MAGIC:
	case DEBUGFS_MAGIC:
	case TRACEFS_MAGIC:
	case SECURITYFS_MAGIC:
	case CGROUP_SUPER_MAGIC:
	case CGROUP2_SUPER_MAGIC:
	case DEVPTS_SUPER_MAGIC:
		return true;
	default:
		return false;
	}
}

static bool agl_track_file_io(struct file *file, bool read_only)
{
	umode_t mode;

	if (!file)
		return false;
	mode = file_inode(file)->i_mode;
	if (!(S_ISREG(mode) || S_ISBLK(mode) || S_ISCHR(mode)))
		return false;

	/*
	 * High-frequency pollers read /proc/meminfo, /proc/<pid>/smaps, and
	 * DRM character devices thousands of times per second. Keep those opens
	 * observable, but avoid a vfs_read event storm that would swamp the ring.
	 * Writes keep character and procfs coverage (for example sysctl writes).
	 */
	if (read_only) {
		if (S_ISCHR(mode))
			return false;
		if (S_ISREG(mode) && agl_is_pseudo_filesystem(file))
			return false;
	}
	return true;
}

static void agl_fill_socket_data(struct sock *sk, struct agl_event_data *data)
{
	struct inet_sock *inet = inet_sk(sk);

	memset(data->local_addr, 0, sizeof(data->local_addr));
	memset(data->remote_addr, 0, sizeof(data->remote_addr));
	data->family = sk->sk_family;
	data->protocol = sk->sk_protocol;
	data->local_port = ntohs(inet->inet_sport);
	data->remote_port = ntohs(inet->inet_dport);

	if (sk->sk_family == AF_INET) {
		memcpy(data->local_addr, &inet->inet_saddr, 4);
		memcpy(data->remote_addr, &inet->inet_daddr, 4);
	}
#if IS_ENABLED(CONFIG_IPV6)
	else if (sk->sk_family == AF_INET6) {
		memcpy(data->local_addr, &sk->sk_v6_rcv_saddr, 16);
		memcpy(data->remote_addr, &sk->sk_v6_daddr, 16);
	}
#endif
	data->attr_mask |= AGL_DATA_NET;
}

static void agl_paths_file(struct agl_deferred_paths *paths, struct file *file)
{
	memset(paths, 0, sizeof(*paths));
	paths->path = file->f_path;
	paths->has_path = true;
}

static void agl_paths_dentry(struct agl_deferred_paths *paths,
			     struct dentry *dentry, struct dentry *new_dentry)
{
	memset(paths, 0, sizeof(*paths));
	paths->dentry = dentry;
	paths->has_dentry = dentry != NULL;
	paths->new_dentry = new_dentry;
	paths->has_new_dentry = new_dentry != NULL;
}

/* Process and thread creation. */
static int agl_wake_up_new_task_pre(struct kprobe *probe,
				    struct pt_regs *regs)
{
	struct task_struct *task = (struct task_struct *)regs->di;
	struct agl_event_meta meta;
	struct agl_event_data data = {};
	struct task_struct *parent;
	u32 event_type;

	if (!task || (task->flags & PF_KTHREAD))
		return 0;

	parent = task->real_parent;
	agl_context_inherit(task, parent);
	agl_meta_from_current(&meta, current);
	meta.pid = task_tgid_nr(task);
	meta.tgid = task_tgid_nr(task);
	meta.tid = task_pid_nr(task);
	meta.start_time = agl_task_process_start(task);
	meta.ppid = parent ? task_tgid_nr(parent) : 0;
	meta.uid = __kuid_val(task_uid(task));
	meta.gid = __kgid_val(task_cred_xxx(task, gid));
	agl_context_fill(task, &meta);

	agl_copy_comm(&data, task);
	event_type = task_pid_nr(task) == task_tgid_nr(task) ?
		AGL_EVENT_PROCESS_CREATE : AGL_EVENT_THREAD_CREATE;
	agl_event_emit(&meta, event_type, AGL_EVENT_FLAG_NONE,
		       AGL_PROBE_PROCESS_CREATE, &data);
	return 0;
}

static int agl_do_exit_pre(struct kprobe *probe, struct pt_regs *regs)
{
	struct agl_event_meta meta;
	struct agl_event_data data = {};

	if (current->flags & PF_KTHREAD)
		return 0;

	agl_meta_from_current(&meta, current);
	agl_copy_comm(&data, current);
	data.result = (long)regs->di;
	data.attr_mask |= AGL_DATA_RESULT;
	agl_event_emit(&meta, AGL_EVENT_THREAD_EXIT, AGL_EVENT_FLAG_NONE,
		       AGL_PROBE_THREAD_EXIT, &data);
	agl_context_forget(current);
	return 0;
}

/* Successful exec through the native x86_64 syscall wrappers. */
struct agl_exec_probe_data {
	struct agl_event_meta meta;
	char path[AGL_MAX_PATH_BYTES];
	u32 source_probe;
};

static int agl_exec_entry_common(struct kretprobe_instance *instance,
				 struct pt_regs *regs,
				 unsigned int filename_register,
				 u32 source_probe)
{
	struct agl_exec_probe_data *data = (void *)instance->data;
	struct pt_regs *syscall_regs = (struct pt_regs *)regs->di;
	const char __user *filename;
	long length;

	if (!syscall_regs)
		return 1;
	filename = (const char __user *)(
		filename_register == 0 ? syscall_regs->di : syscall_regs->si);
	if (!filename)
		return 1;

	memset(data, 0, sizeof(*data));
	data->source_probe = source_probe;
	length = agl_copy_user_string_nofault(data->path, filename,
					      sizeof(data->path));
	if (length < 0)
		return 1;
	agl_context_ensure(current);
	agl_meta_from_current(&data->meta, current);
	return 0;
}

static int agl_execve_entry(struct kretprobe_instance *instance,
			    struct pt_regs *regs)
{
	return agl_exec_entry_common(instance, regs, 0,
				     AGL_PROBE_PROCESS_EXEC);
}

static int agl_execveat_entry(struct kretprobe_instance *instance,
			      struct pt_regs *regs)
{
	return agl_exec_entry_common(instance, regs, 1,
				     AGL_PROBE_PROCESS_EXECVEAT);
}

static int agl_execve_return(struct kretprobe_instance *instance,
			     struct pt_regs *regs)
{
	struct agl_exec_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};

	if (regs_return_value(regs) != 0)
		return 0;

	strscpy(event.path, data->path, sizeof(event.path));
	event.attr_mask |= AGL_DATA_PATH | AGL_DATA_RESULT;
	event.result = 0;
	agl_copy_comm(&event, current);
	agl_event_emit(&data->meta, AGL_EVENT_PROCESS_EXEC,
		       AGL_EVENT_FLAG_NONE, data->source_probe, &event);
	return 0;
}

/* File open/create/read/write. */
static int agl_do_filp_open_return(struct kretprobe_instance *instance,
				   struct pt_regs *regs)
{
	struct file *file = (struct file *)regs_return_value(regs);
	struct agl_event_meta meta;
	struct agl_event_data data = {};
	struct agl_deferred_paths paths;
	struct inode *inode;

	if (IS_ERR_OR_NULL(file))
		return 0;

	agl_meta_current(&meta);
	agl_copy_comm(&data, current);
	data.flags = file->f_flags;
	data.result = 0;
	data.attr_mask |= AGL_DATA_PATH | AGL_DATA_FLAGS | AGL_DATA_RESULT;
	agl_paths_file(&paths, file);
	agl_event_queue_deferred(&meta, AGL_EVENT_FILE_OPEN,
				 AGL_EVENT_FLAG_NONE, AGL_PROBE_FILE_OPEN,
				 &data, &paths);

	inode = file_inode(file);
	if ((file->f_mode & FMODE_CREATED) && inode) {
		struct agl_event_data create = {};
		struct agl_deferred_paths create_paths;

		/*
		 * Modern filesystems commonly create through atomic_open() and
		 * never call vfs_create(). FMODE_CREATED covers both paths and
		 * gives us file->f_path with a complete vfsmount reference.
		 */
		agl_copy_comm(&create, current);
		create.flags = file->f_flags;
		create.mode = inode->i_mode & 07777;
		create.inode = inode->i_ino;
		create.dev = inode->i_sb->s_dev;
		create.result = 0;
		create.attr_mask |= AGL_DATA_MODE | AGL_DATA_INODE |
				    AGL_DATA_DEV | AGL_DATA_FLAGS |
				    AGL_DATA_RESULT;
		agl_paths_file(&create_paths, file);
		agl_event_queue_deferred(&meta, AGL_EVENT_FILE_CREATE,
					 AGL_EVENT_FLAG_NONE,
					 AGL_PROBE_FILE_OPEN,
					 &create, &create_paths);
	}
	return 0;
}

struct agl_file_io_data {
	struct agl_event_meta meta;
	struct file *file;
	u64 length;
};

static int agl_file_io_entry_common(struct kretprobe_instance *instance,
				    struct pt_regs *regs, bool read_only)
{
	struct agl_file_io_data *data = (void *)instance->data;
	struct file *file = (struct file *)regs->di;

	if (!agl_track_file_io(file, read_only))
		return 1;
	memset(data, 0, sizeof(*data));
	data->file = get_file(file);
	data->length = regs->dx;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_file_read_entry(struct kretprobe_instance *instance,
			       struct pt_regs *regs)
{
	return agl_file_io_entry_common(instance, regs, true);
}

static int agl_file_write_entry(struct kretprobe_instance *instance,
				struct pt_regs *regs)
{
	return agl_file_io_entry_common(instance, regs, false);
}

static int agl_file_io_return(struct kretprobe_instance *instance,
			      struct pt_regs *regs, u32 event_type,
			      u32 source_probe)
{
	struct agl_file_io_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	struct agl_deferred_paths paths;

	if (!data->file)
		return 0;

	agl_copy_comm(&event, current);
	event.length = data->length;
	event.result = (long)regs_return_value(regs);
	event.attr_mask |= AGL_DATA_PATH | AGL_DATA_LENGTH | AGL_DATA_RESULT;
	agl_paths_file(&paths, data->file);
	agl_event_queue_deferred(&data->meta, event_type, AGL_EVENT_FLAG_NONE,
				 source_probe, &event, &paths);
	fput(data->file);
	data->file = NULL;
	return 0;
}

static int agl_vfs_write_return(struct kretprobe_instance *instance,
				struct pt_regs *regs)
{
	return agl_file_io_return(instance, regs, AGL_EVENT_FILE_WRITE,
				  AGL_PROBE_FILE_WRITE);
}

static int agl_vfs_read_return(struct kretprobe_instance *instance,
			       struct pt_regs *regs)
{
	return agl_file_io_return(instance, regs, AGL_EVENT_FILE_READ,
				  AGL_PROBE_FILE_READ);
}

/* Dentry-backed delete/rename fallbacks. */
struct agl_dentry_probe_data {
	struct agl_event_meta meta;
	struct dentry *dentry;
	struct dentry *new_dentry;
	u32 mode;
	u32 flags;
	u32 source_probe;
};

static int agl_vfs_unlink_entry_common(struct kretprobe_instance *instance,
				       struct pt_regs *regs,
				       u32 source_probe)
{
	struct agl_dentry_probe_data *data = (void *)instance->data;
	struct dentry *dentry = (struct dentry *)regs->dx;

	if (!dentry)
		return 1;
	memset(data, 0, sizeof(*data));
	data->dentry = dget(dentry);
	data->source_probe = source_probe;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_vfs_unlink_entry(struct kretprobe_instance *instance,
				struct pt_regs *regs)
{
	return agl_vfs_unlink_entry_common(instance, regs,
					   AGL_PROBE_FILE_UNLINK);
}

static int agl_vfs_rmdir_entry(struct kretprobe_instance *instance,
			       struct pt_regs *regs)
{
	return agl_vfs_unlink_entry_common(instance, regs,
					   AGL_PROBE_FILE_RMDIR);
}

static int agl_vfs_unlink_return(struct kretprobe_instance *instance,
				 struct pt_regs *regs)
{
	struct agl_dentry_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	struct agl_deferred_paths paths;

	if (!data->dentry)
		return 0;
	agl_copy_comm(&event, current);
	event.result = agl_kret_int(regs);
	event.attr_mask |= AGL_DATA_RESULT;
	if (data->dentry->d_inode) {
		event.inode = data->dentry->d_inode->i_ino;
		event.dev = data->dentry->d_inode->i_sb->s_dev;
		event.attr_mask |= AGL_DATA_INODE | AGL_DATA_DEV;
	}
	agl_paths_dentry(&paths, data->dentry, NULL);
	agl_event_queue_deferred(&data->meta, AGL_EVENT_FILE_DELETE,
				 AGL_EVENT_FLAG_NONE, data->source_probe,
				 &event, &paths);
	dput(data->dentry);
	data->dentry = NULL;
	return 0;
}

static int agl_vfs_rename_entry(struct kretprobe_instance *instance,
				struct pt_regs *regs)
{
	struct agl_dentry_probe_data *data = (void *)instance->data;
	struct dentry *old_dentry;
	struct dentry *new_dentry;
	u32 flags = 0;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	{
		struct renamedata *rename = (struct renamedata *)regs->di;

		if (!rename)
			return 1;
		old_dentry = rename->old_dentry;
		new_dentry = rename->new_dentry;
		flags = rename->flags;
	}
#else
	/* vfs_rename(old_dir, old_dentry, new_dir, new_dentry, ..., flags) */
	old_dentry = (struct dentry *)regs->si;
	new_dentry = (struct dentry *)regs->cx;
	flags = (u32)regs->r9;
#endif
	if (!old_dentry || !new_dentry)
		return 1;
	memset(data, 0, sizeof(*data));
	data->dentry = dget(old_dentry);
	data->new_dentry = dget(new_dentry);
	data->flags = flags;
	data->source_probe = AGL_PROBE_FILE_RENAME;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_vfs_rename_return(struct kretprobe_instance *instance,
				 struct pt_regs *regs)
{
	struct agl_dentry_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	struct agl_deferred_paths paths;

	if (!data->dentry || !data->new_dentry)
		return 0;
	agl_copy_comm(&event, current);
	event.flags = data->flags;
	event.result = agl_kret_int(regs);
	event.attr_mask |= AGL_DATA_RENAME | AGL_DATA_FLAGS | AGL_DATA_RESULT;
	agl_paths_dentry(&paths, data->dentry, data->new_dentry);
	agl_event_queue_deferred(&data->meta, AGL_EVENT_FILE_RENAME,
				 AGL_EVENT_FLAG_NONE, data->source_probe,
				 &event, &paths);
	dput(data->dentry);
	dput(data->new_dentry);
	data->dentry = NULL;
	data->new_dentry = NULL;
	return 0;
}

/*
 * Mount-aware path hooks. security_path_* receive the parent directory path
 * (including its vfsmount) and the target dentry, so deferred d_path() can
 * recover the full path even inside bind mounts and tmpfs mounts.
 */
struct agl_pathop_probe_data {
	struct agl_event_meta meta;
	struct path old_path;
	struct path new_path;
	u64 inode;
	u64 dev;
	bool has_old_path;
	bool has_new_path;
	bool has_inode;
	u32 flags;
	u32 event_type;
	u32 source_probe;
};

static int agl_security_path_single_entry(struct kretprobe_instance *instance,
					  struct pt_regs *regs,
					  u32 event_type, u32 source_probe)
{
	struct agl_pathop_probe_data *data = (void *)instance->data;
	const struct path *dir = (const struct path *)regs->di;
	struct dentry *dentry = (struct dentry *)regs->si;

	if (!dir || !dir->mnt || !dir->dentry || !dentry)
		return 1;
	memset(data, 0, sizeof(*data));
	data->old_path.mnt = dir->mnt;
	data->old_path.dentry = dentry;
	path_get(&data->old_path);
	data->has_old_path = true;
	data->event_type = event_type;
	data->source_probe = source_probe;
	if (dentry->d_inode) {
		data->inode = dentry->d_inode->i_ino;
		data->dev = dentry->d_inode->i_sb->s_dev;
		data->has_inode = true;
	}
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_security_path_unlink_entry(struct kretprobe_instance *instance,
					  struct pt_regs *regs)
{
	return agl_security_path_single_entry(instance, regs,
					      AGL_EVENT_FILE_DELETE,
					      AGL_PROBE_FILE_UNLINK);
}

static int agl_security_path_rmdir_entry(struct kretprobe_instance *instance,
					 struct pt_regs *regs)
{
	return agl_security_path_single_entry(instance, regs,
					      AGL_EVENT_FILE_DELETE,
					      AGL_PROBE_FILE_RMDIR);
}

static int agl_security_path_rename_entry(struct kretprobe_instance *instance,
					  struct pt_regs *regs)
{
	struct agl_pathop_probe_data *data = (void *)instance->data;
	const struct path *old_dir = (const struct path *)regs->di;
	struct dentry *old_dentry = (struct dentry *)regs->si;
	const struct path *new_dir = (const struct path *)regs->dx;
	struct dentry *new_dentry = (struct dentry *)regs->cx;

	if (!old_dir || !old_dir->mnt || !old_dir->dentry ||
	    !new_dir || !new_dir->mnt || !new_dir->dentry ||
	    !old_dentry || !new_dentry)
		return 1;
	memset(data, 0, sizeof(*data));
	data->old_path.mnt = old_dir->mnt;
	data->old_path.dentry = old_dentry;
	path_get(&data->old_path);
	data->has_old_path = true;
	data->new_path.mnt = new_dir->mnt;
	data->new_path.dentry = new_dentry;
	path_get(&data->new_path);
	data->has_new_path = true;
	data->flags = (u32)regs->r8;
	data->event_type = AGL_EVENT_FILE_RENAME;
	data->source_probe = AGL_PROBE_FILE_RENAME;
	agl_meta_current(&data->meta);
	return 0;
}

static bool agl_resolve_path_inline(const struct path *path, char *destination,
				    size_t size)
{
	char temporary[AGL_MAX_PATH_BYTES];
	char *resolved;

	if (!path || !path->mnt || !path->dentry || !destination || !size)
		return false;
	resolved = d_path(path, temporary, sizeof(temporary));
	if (IS_ERR(resolved))
		return false;
	return strscpy(destination, resolved, size) > 0;
}

static int agl_security_path_return(struct kretprobe_instance *instance,
				    struct pt_regs *regs)
{
	struct agl_pathop_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	bool old_resolved;
	bool new_resolved = false;

	if (!data->has_old_path)
		return 0;

	/*
	 * security_path_* runs before VFS mutates the dentries. Resolve paths
	 * here; waiting for the deferred workqueue after unlink/rename would
	 * report "(deleted)" or the wrong name because d_move()/d_delete()
	 * changes dentry linkage in place.
	 */
	old_resolved = agl_resolve_path_inline(&data->old_path, event.path,
					       sizeof(event.path));
	if (data->event_type == AGL_EVENT_FILE_RENAME && data->has_new_path)
		new_resolved = agl_resolve_path_inline(&data->new_path,
						       event.name,
						       sizeof(event.name));

	agl_copy_comm(&event, current);
	event.result = agl_kret_int(regs);
	event.attr_mask |= AGL_DATA_RESULT;
	if (data->has_inode) {
		event.inode = data->inode;
		event.dev = data->dev;
		event.attr_mask |= AGL_DATA_INODE | AGL_DATA_DEV;
	}
	if (data->event_type == AGL_EVENT_FILE_RENAME) {
		if (old_resolved && new_resolved) {
			event.flags = data->flags;
			event.attr_mask |= AGL_DATA_RENAME | AGL_DATA_FLAGS;
		} else if (old_resolved) {
			event.attr_mask |= AGL_DATA_PATH;
		}
	} else if (old_resolved) {
		event.attr_mask |= AGL_DATA_PATH;
	}

	agl_event_emit(&data->meta, data->event_type, AGL_EVENT_FLAG_NONE,
		       data->source_probe, &event);
	path_put(&data->old_path);
	data->has_old_path = false;
	if (data->has_new_path) {
		path_put(&data->new_path);
		data->has_new_path = false;
	}
	return 0;
}

/* Path-backed chmod/chown/mount. */
struct agl_path_probe_data {
	struct agl_event_meta meta;
	struct path path;
	char type[AGL_MAX_NAME_BYTES];
	u32 mode;
	u32 uid;
	u32 gid;
	u32 flags;
	bool has_path;
};

static int agl_chmod_entry(struct kretprobe_instance *instance,
			   struct pt_regs *regs)
{
	struct agl_path_probe_data *data = (void *)instance->data;
	const struct path *path = (const struct path *)regs->di;

	if (!path || !path->mnt || !path->dentry)
		return 1;
	memset(data, 0, sizeof(*data));
	data->path = *path;
	path_get(&data->path);
	data->has_path = true;
	data->mode = (u32)regs->si;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_chmod_return(struct kretprobe_instance *instance,
			    struct pt_regs *regs)
{
	struct agl_path_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	struct agl_deferred_paths paths;

	if (!data->has_path)
		return 0;
	agl_copy_comm(&event, current);
	event.mode = data->mode;
	event.result = agl_kret_int(regs);
	event.attr_mask |= AGL_DATA_MODE | AGL_DATA_RESULT;
	memset(&paths, 0, sizeof(paths));
	paths.path = data->path;
	paths.has_path = true;
	agl_event_queue_deferred(&data->meta, AGL_EVENT_FILE_CHMOD,
				 AGL_EVENT_FLAG_NONE, AGL_PROBE_FILE_CHMOD,
				 &event, &paths);
	path_put(&data->path);
	data->has_path = false;
	return 0;
}

static int agl_chown_entry(struct kretprobe_instance *instance,
			   struct pt_regs *regs)
{
	struct agl_path_probe_data *data = (void *)instance->data;
	const struct path *path = (const struct path *)regs->di;

	if (!path || !path->mnt || !path->dentry)
		return 1;
	memset(data, 0, sizeof(*data));
	data->path = *path;
	path_get(&data->path);
	data->has_path = true;
	data->uid = (u32)regs->si;
	data->gid = (u32)regs->dx;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_chown_return(struct kretprobe_instance *instance,
			    struct pt_regs *regs)
{
	struct agl_path_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	struct agl_deferred_paths paths;

	if (!data->has_path)
		return 0;
	agl_copy_comm(&event, current);
	event.new_uid = data->uid;
	event.new_gid = data->gid;
	event.result = agl_kret_int(regs);
	event.attr_mask |= AGL_DATA_CRED | AGL_DATA_RESULT;
	memset(&paths, 0, sizeof(paths));
	paths.path = data->path;
	paths.has_path = true;
	agl_event_queue_deferred(&data->meta, AGL_EVENT_FILE_CHOWN,
				 AGL_EVENT_FLAG_NONE, AGL_PROBE_FILE_CHOWN,
				 &event, &paths);
	path_put(&data->path);
	data->has_path = false;
	return 0;
}

static int agl_mount_entry(struct kretprobe_instance *instance,
			   struct pt_regs *regs)
{
	struct agl_path_probe_data *data = (void *)instance->data;
	const struct path *path = (const struct path *)regs->si;
	const char *type_page = (const char *)regs->dx;

	if (!path || !path->mnt || !path->dentry)
		return 1;
	memset(data, 0, sizeof(*data));
	data->path = *path;
	path_get(&data->path);
	data->has_path = true;
	data->flags = (u32)regs->cx;
	if (type_page)
		strscpy(data->type, type_page, sizeof(data->type));
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_mount_return(struct kretprobe_instance *instance,
			    struct pt_regs *regs)
{
	struct agl_path_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	struct agl_deferred_paths paths;

	if (!data->has_path)
		return 0;
	agl_copy_comm(&event, current);
	event.flags = data->flags;
	event.result = agl_kret_int(regs);
	event.attr_mask |= AGL_DATA_MOUNT | AGL_DATA_RESULT;
	if (data->type[0]) {
		strscpy(event.name, data->type, sizeof(event.name));
		event.attr_mask |= AGL_DATA_NAME;
	}
	memset(&paths, 0, sizeof(paths));
	paths.path = data->path;
	paths.has_path = true;
	agl_event_queue_deferred(&data->meta, AGL_EVENT_FILE_MOUNT,
				 AGL_EVENT_FLAG_NONE, AGL_PROBE_FILE_MOUNT,
				 &event, &paths);
	path_put(&data->path);
	data->has_path = false;
	return 0;
}

/* Image load and executable protection transitions. */
struct agl_image_probe_data {
	struct agl_event_meta meta;
	struct file *file;
	u32 flags;
};

static int agl_load_elf_entry(struct kretprobe_instance *instance,
			      struct pt_regs *regs)
{
	struct agl_image_probe_data *data = (void *)instance->data;
	struct linux_binprm *bprm = (struct linux_binprm *)regs->di;

	if (!bprm || !bprm->file)
		return 1;
	memset(data, 0, sizeof(*data));
	data->file = get_file(bprm->file);
	data->flags = 0;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_load_elf_return(struct kretprobe_instance *instance,
			       struct pt_regs *regs)
{
	struct agl_image_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	struct agl_deferred_paths paths;

	if (regs_return_value(regs) != 0) {
		if (data->file)
			fput(data->file);
		return 0;
	}
	agl_copy_comm(&event, current);
	event.result = 0;
	event.attr_mask |= AGL_DATA_PATH | AGL_DATA_RESULT;
	agl_paths_file(&paths, data->file);
	agl_event_queue_deferred(&data->meta, AGL_EVENT_IMAGE_ELF,
				 AGL_EVENT_FLAG_NONE, AGL_PROBE_IMAGE_ELF,
				 &event, &paths);
	fput(data->file);
	data->file = NULL;
	return 0;
}

static int agl_mprotect_entry(struct kretprobe_instance *instance,
			      struct pt_regs *regs)
{
	struct agl_image_probe_data *data = (void *)instance->data;
	struct vm_area_struct *vma = (struct vm_area_struct *)regs->di;
	unsigned long prot = regs->dx;

	if (!vma || !vma->vm_file || !(prot & PROT_EXEC))
		return 1;
	memset(data, 0, sizeof(*data));
	data->file = get_file(vma->vm_file);
	data->flags = (u32)prot;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_mprotect_return(struct kretprobe_instance *instance,
			       struct pt_regs *regs)
{
	struct agl_image_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	struct agl_deferred_paths paths;

	if (regs_return_value(regs) != 0) {
		if (data->file)
			fput(data->file);
		return 0;
	}
	agl_copy_comm(&event, current);
	event.flags = data->flags;
	event.result = 0;
	event.attr_mask |= AGL_DATA_PATH | AGL_DATA_FLAGS | AGL_DATA_RESULT;
	agl_paths_file(&paths, data->file);
	agl_event_queue_deferred(&data->meta, AGL_EVENT_IMAGE_MPROTECT,
				 AGL_EVENT_FLAG_NONE,
				 AGL_PROBE_IMAGE_MPROTECT, &event, &paths);
	fput(data->file);
	data->file = NULL;
	return 0;
}

/* TCP/UDP connect, bind, accept and flow state. */
struct agl_socket_probe_data {
	struct agl_event_meta meta;
	struct sock *sk;
	struct sock *new_sk;
	u32 family;
	u32 source_probe;
	u16 remote_family;
	u16 remote_port;
	u8 remote_addr[16];
	bool has_remote;
	u64 length;
};

static void agl_capture_sockaddr(struct msghdr *msg,
				 struct agl_socket_probe_data *data)
{
	u8 buffer[sizeof(struct sockaddr_storage)] = {};
	size_t length;
	const struct sockaddr *address;

	if (!msg || !msg->msg_name ||
	    msg->msg_namelen < (int)sizeof(sa_family_t))
		return;
	length = min_t(size_t, (size_t)msg->msg_namelen, sizeof(buffer));
	/* __sys_sendto/___sys_sendmsg already moved the address to kernel memory. */
	memcpy(buffer, msg->msg_name, length);
	address = (const struct sockaddr *)buffer;
	if (address->sa_family == AF_INET &&
	    length >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *ipv4 =
			(const struct sockaddr_in *)buffer;

		data->remote_family = AF_INET;
		data->remote_port = ntohs(ipv4->sin_port);
		memcpy(data->remote_addr, &ipv4->sin_addr.s_addr, 4);
		data->has_remote = true;
	}
#if IS_ENABLED(CONFIG_IPV6)
	else if (address->sa_family == AF_INET6 &&
		 length >= sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6 *ipv6 =
			(const struct sockaddr_in6 *)buffer;

		data->remote_family = AF_INET6;
		data->remote_port = ntohs(ipv6->sin6_port);
		memcpy(data->remote_addr, &ipv6->sin6_addr, 16);
		data->has_remote = true;
	}
#endif
}

static int agl_connect_entry(struct kretprobe_instance *instance,
			     struct pt_regs *regs, u32 family,
			     u32 source_probe)
{
	struct agl_socket_probe_data *data = (void *)instance->data;
	struct sock *sk = (struct sock *)regs->di;

	if (!sk)
		return 1;
	memset(data, 0, sizeof(*data));
	sock_hold(sk);
	data->sk = sk;
	data->family = family;
	data->source_probe = source_probe;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_tcp_v4_connect_entry(struct kretprobe_instance *instance,
				    struct pt_regs *regs)
{
	return agl_connect_entry(instance, regs, AF_INET,
				 AGL_PROBE_NET_CONNECT_V4);
}

#if IS_ENABLED(CONFIG_IPV6)
static int agl_tcp_v6_connect_entry(struct kretprobe_instance *instance,
				    struct pt_regs *regs)
{
	return agl_connect_entry(instance, regs, AF_INET6,
				 AGL_PROBE_NET_CONNECT_V6);
}
#endif

static int agl_udp_v4_connect_entry(struct kretprobe_instance *instance,
				    struct pt_regs *regs)
{
	return agl_connect_entry(instance, regs, AF_INET,
				 AGL_PROBE_NET_UDP_CONNECT_V4);
}

#if IS_ENABLED(CONFIG_IPV6)
static int agl_udp_v6_connect_entry(struct kretprobe_instance *instance,
				    struct pt_regs *regs)
{
	return agl_connect_entry(instance, regs, AF_INET6,
				 AGL_PROBE_NET_UDP_CONNECT_V6);
}
#endif

static int agl_connect_return(struct kretprobe_instance *instance,
			      struct pt_regs *regs)
{
	struct agl_socket_probe_data *probe = (void *)instance->data;
	struct agl_event_data event = {};
	u32 event_type = AGL_EVENT_NET_CONNECT;

	if (!probe->sk)
		return 0;
	agl_copy_comm(&event, current);
	agl_fill_socket_data(probe->sk, &event);
	event.result = agl_kret_int(regs);
	event.attr_mask |= AGL_DATA_RESULT;
	if (probe->sk->sk_protocol == IPPROTO_UDP)
		event_type = AGL_EVENT_NET_UDP;
	agl_event_emit(&probe->meta, event_type, AGL_EVENT_FLAG_NONE,
		       probe->source_probe, &event);
	sock_put(probe->sk);
	probe->sk = NULL;
	return 0;
}

static int agl_tcp_set_state_pre(struct kprobe *probe, struct pt_regs *regs)
{
	struct sock *sk = (struct sock *)regs->di;
	int state = (int)regs->si;
	struct agl_event_meta meta;
	struct agl_event_data event = {};

	if (!sk)
		return 0;
	if (state != TCP_ESTABLISHED && state != TCP_CLOSE &&
	    state != TCP_CLOSE_WAIT)
		return 0;
	agl_meta_current(&meta);
	agl_copy_comm(&event, current);
	agl_fill_socket_data(sk, &event);
	event.state = state;
	event.attr_mask |= AGL_DATA_STATE;
	agl_event_emit(&meta, AGL_EVENT_NET_FLOW_STATE,
		       AGL_EVENT_FLAG_NONE, AGL_PROBE_NET_FLOW_STATE, &event);
	return 0;
}

static int agl_inet_bind_entry(struct kretprobe_instance *instance,
			       struct pt_regs *regs, u32 family,
			       u32 source_probe)
{
	struct agl_socket_probe_data *data = (void *)instance->data;
	struct socket *socket = (struct socket *)regs->di;

	if (!socket || !socket->sk)
		return 1;
	memset(data, 0, sizeof(*data));
	sock_hold(socket->sk);
	data->sk = socket->sk;
	data->family = family;
	data->source_probe = source_probe;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_inet_bind_return(struct kretprobe_instance *instance,
				struct pt_regs *regs)
{
	struct agl_socket_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};

	if (!data->sk)
		return 0;
	agl_copy_comm(&event, current);
	agl_fill_socket_data(data->sk, &event);
	event.result = agl_kret_int(regs);
	event.attr_mask |= AGL_DATA_RESULT;
	agl_event_emit(&data->meta, AGL_EVENT_NET_BIND, AGL_EVENT_FLAG_NONE,
		       data->source_probe, &event);
	sock_put(data->sk);
	data->sk = NULL;
	return 0;
}

static int agl_inet_bind_v4_entry(struct kretprobe_instance *instance,
				  struct pt_regs *regs)
{
	return agl_inet_bind_entry(instance, regs, AF_INET,
				   AGL_PROBE_NET_BIND_V4);
}

#if IS_ENABLED(CONFIG_IPV6)
static int agl_inet6_bind_entry(struct kretprobe_instance *instance,
				struct pt_regs *regs)
{
	return agl_inet_bind_entry(instance, regs, AF_INET6,
				   AGL_PROBE_NET_BIND_V6);
}
#endif

static int agl_inet_csk_accept_entry(struct kretprobe_instance *instance,
				     struct pt_regs *regs)
{
	struct agl_socket_probe_data *data = (void *)instance->data;
	struct sock *sk = (struct sock *)regs->di;

	if (!sk)
		return 1;
	memset(data, 0, sizeof(*data));
	sock_hold(sk);
	data->sk = sk;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_inet_csk_accept_return(struct kretprobe_instance *instance,
				      struct pt_regs *regs)
{
	struct agl_socket_probe_data *data = (void *)instance->data;
	struct sock *new_sk = (struct sock *)regs_return_value(regs);
	struct agl_event_data event = {};

	if (!data->sk)
		return 0;
	sock_put(data->sk);
	data->sk = NULL;
	if (IS_ERR_OR_NULL(new_sk))
		return 0;
	agl_copy_comm(&event, current);
	agl_fill_socket_data(new_sk, &event);
	event.result = 0;
	event.attr_mask |= AGL_DATA_RESULT;
	agl_event_emit(&data->meta, AGL_EVENT_NET_ACCEPT, AGL_EVENT_FLAG_NONE,
		       AGL_PROBE_NET_ACCEPT, &event);
	return 0;
}

static int agl_udp_sendmsg_entry_common(struct kretprobe_instance *instance,
					struct pt_regs *regs,
					u32 source_probe)
{
	struct agl_socket_probe_data *data = (void *)instance->data;
	struct sock *sk = (struct sock *)regs->di;
	struct msghdr *msg = (struct msghdr *)regs->si;

	if (!sk)
		return 1;
	memset(data, 0, sizeof(*data));
	sock_hold(sk);
	data->sk = sk;
	data->source_probe = source_probe;
	data->length = regs->dx;
	agl_capture_sockaddr(msg, data);
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_udp_sendmsg_entry(struct kretprobe_instance *instance,
				 struct pt_regs *regs)
{
	return agl_udp_sendmsg_entry_common(instance, regs,
					    AGL_PROBE_NET_UDP_SEND);
}

#if IS_ENABLED(CONFIG_IPV6)
static int agl_udpv6_sendmsg_entry(struct kretprobe_instance *instance,
				   struct pt_regs *regs)
{
	return agl_udp_sendmsg_entry_common(instance, regs,
					    AGL_PROBE_NET_UDPV6_SEND);
}
#endif

static int agl_udp_sendmsg_return(struct kretprobe_instance *instance,
				  struct pt_regs *regs)
{
	struct agl_socket_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	u32 event_type;
	long result;

	if (!data->sk)
		return 0;
	agl_copy_comm(&event, current);
	agl_fill_socket_data(data->sk, &event);
	if (data->has_remote) {
		event.family = data->remote_family;
		event.remote_port = data->remote_port;
		memset(event.remote_addr, 0, sizeof(event.remote_addr));
		memcpy(event.remote_addr, data->remote_addr,
		       data->remote_family == AF_INET ? 4 : 16);
	}
	result = agl_kret_int(regs);
	event.bytes = result > 0 ? (u64)result : 0;
	event.length = data->length;
	event.result = result < 0 ? result : 0;
	event.attr_mask |= AGL_DATA_LENGTH | AGL_DATA_BYTES | AGL_DATA_RESULT;
	event_type = event.remote_port == 53 ? AGL_EVENT_NET_DNS :
					       AGL_EVENT_NET_UDP;
	agl_event_emit(&data->meta, event_type, AGL_EVENT_FLAG_NONE,
		       data->source_probe, &event);
	sock_put(data->sk);
	data->sk = NULL;
	return 0;
}

/* Credentials, ptrace, memfd and module load. */
static int agl_commit_creds_pre(struct kprobe *probe, struct pt_regs *regs)
{
	const struct cred *old = current_cred();
	const struct cred *new = (const struct cred *)regs->di;
	struct agl_event_data data = {};
	u64 old_caps;
	u64 new_caps;

	if (!new)
		return 0;

	old_caps = agl_cap_mask(old->cap_effective);
	new_caps = agl_cap_mask(new->cap_effective);
	if (__kuid_val(old->euid) == __kuid_val(new->euid) &&
	    __kgid_val(old->egid) == __kgid_val(new->egid) &&
	    old_caps == new_caps)
		return 0;

	agl_copy_comm(&data, current);
	data.old_uid = __kuid_val(old->euid);
	data.new_uid = __kuid_val(new->euid);
	data.old_gid = __kgid_val(old->egid);
	data.new_gid = __kgid_val(new->egid);
	data.old_caps = old_caps;
	data.new_caps = new_caps;
	data.attr_mask |= AGL_DATA_CRED;
	agl_emit_current(AGL_EVENT_CREDENTIAL_CHANGE, AGL_PROBE_CREDENTIAL,
			 &data);
	return 0;
}

struct agl_syscall_probe_data {
	struct agl_event_meta meta;
	struct file *file;
	char name[AGL_MAX_NAME_BYTES];
	u32 flags;
	u32 target_pid;
	u32 request;
};

static int agl_memfd_entry(struct kretprobe_instance *instance,
			   struct pt_regs *regs)
{
	struct agl_syscall_probe_data *data = (void *)instance->data;
	struct pt_regs *syscall_regs = (struct pt_regs *)regs->di;
	const char __user *name;

	if (!syscall_regs)
		return 1;
	memset(data, 0, sizeof(*data));
	name = (const char __user *)syscall_regs->di;
	data->flags = (u32)syscall_regs->si;
	if (name)
		agl_copy_user_string_nofault(data->name, name, sizeof(data->name));
	agl_context_ensure(current);
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_memfd_return(struct kretprobe_instance *instance,
			    struct pt_regs *regs)
{
	struct agl_syscall_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	long result;

	agl_copy_comm(&event, current);
	strscpy(event.name, data->name, sizeof(event.name));
	event.flags = data->flags;
	result = (long)regs_return_value(regs);
	event.result = result < 0 ? result : 0;
	event.attr_mask |= AGL_DATA_NAME | AGL_DATA_FLAGS | AGL_DATA_RESULT;
	agl_event_emit(&data->meta, AGL_EVENT_IMAGE_MEMFD,
		       AGL_EVENT_FLAG_NONE, AGL_PROBE_IMAGE_MEMFD, &event);
	return 0;
}

static int agl_finit_module_entry(struct kretprobe_instance *instance,
				  struct pt_regs *regs)
{
	struct agl_syscall_probe_data *data = (void *)instance->data;
	struct pt_regs *syscall_regs = (struct pt_regs *)regs->di;
	int fd;
	struct fd file;

	if (!syscall_regs)
		return 1;
	memset(data, 0, sizeof(*data));
	fd = (int)syscall_regs->di;
	file = fdget(fd);
	if (!file.file)
		return 1;
	data->file = get_file(file.file);
	fdput(file);
	agl_context_ensure(current);
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_finit_module_return(struct kretprobe_instance *instance,
				   struct pt_regs *regs)
{
	struct agl_syscall_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};
	struct agl_deferred_paths paths;

	if (!data->file)
		return 0;
	if (regs_return_value(regs) == 0) {
		agl_copy_comm(&event, current);
		event.result = 0;
		event.attr_mask |= AGL_DATA_PATH | AGL_DATA_RESULT;
		agl_paths_file(&paths, data->file);
		agl_event_queue_deferred(&data->meta, AGL_EVENT_IMAGE_MODULE,
					 AGL_EVENT_FLAG_NONE,
					 AGL_PROBE_IMAGE_MODULE, &event,
					 &paths);
	}
	fput(data->file);
	data->file = NULL;
	return 0;
}

static int agl_init_module_entry(struct kretprobe_instance *instance,
				 struct pt_regs *regs)
{
	struct agl_syscall_probe_data *data = (void *)instance->data;
	struct pt_regs *syscall_regs = (struct pt_regs *)regs->di;
	const char __user *args;

	if (!syscall_regs)
		return 1;
	memset(data, 0, sizeof(*data));
	data->flags = (u32)syscall_regs->si;
	args = (const char __user *)syscall_regs->dx;
	if (args)
		agl_copy_user_string_nofault(data->name, args,
					     sizeof(data->name));
	agl_context_ensure(current);
	agl_meta_from_current(&data->meta, current);
	return 0;
}

static int agl_init_module_return(struct kretprobe_instance *instance,
				  struct pt_regs *regs)
{
	struct agl_syscall_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};

	if (regs_return_value(regs) != 0)
		return 0;
	agl_copy_comm(&event, current);
	if (data->name[0]) {
		strscpy(event.name, data->name, sizeof(event.name));
		event.attr_mask |= AGL_DATA_NAME;
	}
	event.flags = data->flags;
	event.result = 0;
	event.attr_mask |= AGL_DATA_FLAGS | AGL_DATA_RESULT;
	agl_event_emit(&data->meta, AGL_EVENT_IMAGE_MODULE,
		       AGL_EVENT_FLAG_NONE, AGL_PROBE_IMAGE_INIT_MODULE,
		       &event);
	return 0;
}

static int agl_ptrace_entry(struct kretprobe_instance *instance,
			    struct pt_regs *regs)
{
	struct agl_syscall_probe_data *data = (void *)instance->data;
	struct pt_regs *syscall_regs = (struct pt_regs *)regs->di;

	if (!syscall_regs)
		return 1;
	memset(data, 0, sizeof(*data));
	data->request = (u32)syscall_regs->di;
	data->target_pid = (u32)syscall_regs->si;
	agl_meta_current(&data->meta);
	return 0;
}

static int agl_ptrace_return(struct kretprobe_instance *instance,
			     struct pt_regs *regs)
{
	struct agl_syscall_probe_data *data = (void *)instance->data;
	struct agl_event_data event = {};

	agl_copy_comm(&event, current);
	event.target_pid = data->target_pid;
	event.request = data->request;
	{
		long result = (long)regs_return_value(regs);

		event.result = result < 0 ? result : 0;
	}
	event.attr_mask |= AGL_DATA_PTRACE | AGL_DATA_RESULT;
	agl_event_emit(&data->meta, AGL_EVENT_PTRACE, AGL_EVENT_FLAG_NONE,
		       AGL_PROBE_PTRACE, &event);
	return 0;
}

/* Probe declarations and health-aware registration. */
static struct kprobe agl_kp_process_create = {
	.symbol_name = "wake_up_new_task",
	.pre_handler = agl_wake_up_new_task_pre,
};
static struct kprobe agl_kp_process_exit = {
	.symbol_name = "do_exit",
	.pre_handler = agl_do_exit_pre,
};
static struct kretprobe agl_krp_execve = {
	.kp.symbol_name = "__x64_sys_execve",
	.entry_handler = agl_execve_entry,
	.handler = agl_execve_return,
	.data_size = sizeof(struct agl_exec_probe_data),
};
static struct kretprobe agl_krp_execveat = {
	.kp.symbol_name = "__x64_sys_execveat",
	.entry_handler = agl_execveat_entry,
	.handler = agl_execve_return,
	.data_size = sizeof(struct agl_exec_probe_data),
};
static struct kretprobe agl_krp_open = {
	.kp.symbol_name = "do_filp_open",
	.handler = agl_do_filp_open_return,
};
static struct kretprobe agl_krp_write = {
	.kp.symbol_name = "vfs_write",
	.entry_handler = agl_file_write_entry,
	.handler = agl_vfs_write_return,
	.data_size = sizeof(struct agl_file_io_data),
};
static struct kretprobe agl_krp_read = {
	.kp.symbol_name = "vfs_read",
	.entry_handler = agl_file_read_entry,
	.handler = agl_vfs_read_return,
	.data_size = sizeof(struct agl_file_io_data),
};
static struct kretprobe agl_krp_security_unlink = {
	.kp.symbol_name = "security_path_unlink",
	.entry_handler = agl_security_path_unlink_entry,
	.handler = agl_security_path_return,
	.data_size = sizeof(struct agl_pathop_probe_data),
};
static struct kretprobe agl_krp_security_rmdir = {
	.kp.symbol_name = "security_path_rmdir",
	.entry_handler = agl_security_path_rmdir_entry,
	.handler = agl_security_path_return,
	.data_size = sizeof(struct agl_pathop_probe_data),
};
static struct kretprobe agl_krp_security_rename = {
	.kp.symbol_name = "security_path_rename",
	.entry_handler = agl_security_path_rename_entry,
	.handler = agl_security_path_return,
	.data_size = sizeof(struct agl_pathop_probe_data),
};
static struct kretprobe agl_krp_unlink = {
	.kp.symbol_name = "vfs_unlink",
	.entry_handler = agl_vfs_unlink_entry,
	.handler = agl_vfs_unlink_return,
	.data_size = sizeof(struct agl_dentry_probe_data),
};
static struct kretprobe agl_krp_rmdir = {
	.kp.symbol_name = "vfs_rmdir",
	.entry_handler = agl_vfs_rmdir_entry,
	.handler = agl_vfs_unlink_return,
	.data_size = sizeof(struct agl_dentry_probe_data),
};
static struct kretprobe agl_krp_rename = {
	.kp.symbol_name = "vfs_rename",
	.entry_handler = agl_vfs_rename_entry,
	.handler = agl_vfs_rename_return,
	.data_size = sizeof(struct agl_dentry_probe_data),
};
static struct kretprobe agl_krp_chmod = {
	.kp.symbol_name = "chmod_common",
	.entry_handler = agl_chmod_entry,
	.handler = agl_chmod_return,
	.data_size = sizeof(struct agl_path_probe_data),
};
static struct kretprobe agl_krp_chown = {
	.kp.symbol_name = "chown_common",
	.entry_handler = agl_chown_entry,
	.handler = agl_chown_return,
	.data_size = sizeof(struct agl_path_probe_data),
};
static struct kretprobe agl_krp_mount = {
	.kp.symbol_name = "path_mount",
	.entry_handler = agl_mount_entry,
	.handler = agl_mount_return,
	.data_size = sizeof(struct agl_path_probe_data),
};
static struct kretprobe agl_krp_load_elf = {
	.kp.symbol_name = "load_elf_binary",
	.entry_handler = agl_load_elf_entry,
	.handler = agl_load_elf_return,
	.data_size = sizeof(struct agl_image_probe_data),
};
static struct kretprobe agl_krp_mprotect = {
	.kp.symbol_name = "security_file_mprotect",
	.entry_handler = agl_mprotect_entry,
	.handler = agl_mprotect_return,
	.data_size = sizeof(struct agl_image_probe_data),
};
static struct kretprobe agl_krp_tcp_v4_connect = {
	.kp.symbol_name = "tcp_v4_connect",
	.entry_handler = agl_tcp_v4_connect_entry,
	.handler = agl_connect_return,
	.data_size = sizeof(struct agl_socket_probe_data),
};
#if IS_ENABLED(CONFIG_IPV6)
static struct kretprobe agl_krp_tcp_v6_connect = {
	.kp.symbol_name = "tcp_v6_connect",
	.entry_handler = agl_tcp_v6_connect_entry,
	.handler = agl_connect_return,
	.data_size = sizeof(struct agl_socket_probe_data),
};
#endif
static struct kretprobe agl_krp_udp_v4_connect = {
	.kp.symbol_name = "ip4_datagram_connect",
	.entry_handler = agl_udp_v4_connect_entry,
	.handler = agl_connect_return,
	.data_size = sizeof(struct agl_socket_probe_data),
};
#if IS_ENABLED(CONFIG_IPV6)
static struct kretprobe agl_krp_udp_v6_connect = {
	.kp.symbol_name = "ip6_datagram_connect",
	.entry_handler = agl_udp_v6_connect_entry,
	.handler = agl_connect_return,
	.data_size = sizeof(struct agl_socket_probe_data),
};
#endif
static struct kretprobe agl_krp_inet_bind = {
	.kp.symbol_name = "inet_bind",
	.entry_handler = agl_inet_bind_v4_entry,
	.handler = agl_inet_bind_return,
	.data_size = sizeof(struct agl_socket_probe_data),
};
#if IS_ENABLED(CONFIG_IPV6)
static struct kretprobe agl_krp_inet6_bind = {
	.kp.symbol_name = "inet6_bind",
	.entry_handler = agl_inet6_bind_entry,
	.handler = agl_inet_bind_return,
	.data_size = sizeof(struct agl_socket_probe_data),
};
#endif
static struct kretprobe agl_krp_accept = {
	.kp.symbol_name = "inet_csk_accept",
	.entry_handler = agl_inet_csk_accept_entry,
	.handler = agl_inet_csk_accept_return,
	.data_size = sizeof(struct agl_socket_probe_data),
};
static struct kretprobe agl_krp_udp_sendmsg = {
	.kp.symbol_name = "udp_sendmsg",
	.entry_handler = agl_udp_sendmsg_entry,
	.handler = agl_udp_sendmsg_return,
	.data_size = sizeof(struct agl_socket_probe_data),
};
#if IS_ENABLED(CONFIG_IPV6)
static struct kretprobe agl_krp_udpv6_sendmsg = {
	.kp.symbol_name = "udpv6_sendmsg",
	.entry_handler = agl_udpv6_sendmsg_entry,
	.handler = agl_udp_sendmsg_return,
	.data_size = sizeof(struct agl_socket_probe_data),
};
#endif
static struct kprobe agl_kp_tcp_set_state = {
	.symbol_name = "tcp_set_state",
	.pre_handler = agl_tcp_set_state_pre,
};
static struct kprobe agl_kp_commit_creds = {
	.symbol_name = "commit_creds",
	.pre_handler = agl_commit_creds_pre,
};
static struct kretprobe agl_krp_memfd = {
	.kp.symbol_name = "__x64_sys_memfd_create",
	.entry_handler = agl_memfd_entry,
	.handler = agl_memfd_return,
	.data_size = sizeof(struct agl_syscall_probe_data),
};
static struct kretprobe agl_krp_finit_module = {
	.kp.symbol_name = "__x64_sys_finit_module",
	.entry_handler = agl_finit_module_entry,
	.handler = agl_finit_module_return,
	.data_size = sizeof(struct agl_syscall_probe_data),
};
static struct kretprobe agl_krp_init_module = {
	.kp.symbol_name = "__x64_sys_init_module",
	.entry_handler = agl_init_module_entry,
	.handler = agl_init_module_return,
	.data_size = sizeof(struct agl_syscall_probe_data),
};
static struct kretprobe agl_krp_ptrace = {
	.kp.symbol_name = "__x64_sys_ptrace",
	.entry_handler = agl_ptrace_entry,
	.handler = agl_ptrace_return,
	.data_size = sizeof(struct agl_syscall_probe_data),
};

static bool agl_kp_process_create_active;
static bool agl_kp_process_exit_active;
static bool agl_krp_execve_active;
static bool agl_krp_execveat_active;
static bool agl_krp_open_active;
static bool agl_krp_write_active;
static bool agl_krp_read_active;
static bool agl_krp_security_unlink_active;
static bool agl_krp_security_rmdir_active;
static bool agl_krp_security_rename_active;
static bool agl_krp_unlink_active;
static bool agl_krp_rmdir_active;
static bool agl_krp_rename_active;
static bool agl_krp_chmod_active;
static bool agl_krp_chown_active;
static bool agl_krp_mount_active;
static bool agl_krp_load_elf_active;
static bool agl_krp_mprotect_active;
static bool agl_krp_tcp_v4_connect_active;
#if IS_ENABLED(CONFIG_IPV6)
static bool agl_krp_tcp_v6_connect_active;
#endif
static bool agl_krp_udp_v4_connect_active;
#if IS_ENABLED(CONFIG_IPV6)
static bool agl_krp_udp_v6_connect_active;
#endif
static bool agl_krp_inet_bind_active;
#if IS_ENABLED(CONFIG_IPV6)
static bool agl_krp_inet6_bind_active;
#endif
static bool agl_krp_accept_active;
static bool agl_krp_udp_sendmsg_active;
#if IS_ENABLED(CONFIG_IPV6)
static bool agl_krp_udpv6_sendmsg_active;
#endif
static bool agl_kp_tcp_set_state_active;
static bool agl_kp_commit_creds_active;
static bool agl_krp_memfd_active;
static bool agl_krp_finit_module_active;
static bool agl_krp_init_module_active;
static bool agl_krp_ptrace_active;

static int agl_register_kprobe(struct kprobe *probe, u32 id, bool *active)
{
	int ret = register_kprobe(probe);

	if (!ret) {
		*active = true;
		agl_active_probes++;
		agl_probe_record(id, probe->symbol_name, 0, true,
				 AGL_PROBE_FLAG_PRIMARY);
	} else {
		agl_probe_record(id, probe->symbol_name, ret, false,
				 AGL_PROBE_FLAG_PRIMARY);
		pr_warn("agentlens: kprobe %s unavailable: %d\n",
			probe->symbol_name, ret);
	}
	return ret;
}

static int agl_register_kretprobe_raw(struct kretprobe *probe)
{
	u32 minimum = max_t(u32, 64U, 2U * num_possible_cpus());

	if (probe->maxactive < minimum)
		probe->maxactive = minimum;
	return register_kretprobe(probe);
}

static int agl_register_kretprobe(struct kretprobe *probe, u32 id,
				  bool *active)
{
	int ret = agl_register_kretprobe_raw(probe);

	if (!ret) {
		*active = true;
		agl_active_probes++;
		agl_probe_record(id, probe->kp.symbol_name, 0, true,
				 AGL_PROBE_FLAG_PRIMARY);
	} else {
		agl_probe_record(id, probe->kp.symbol_name, ret, false,
				 AGL_PROBE_FLAG_PRIMARY);
		pr_warn("agentlens: kretprobe %s unavailable: %d\n",
			probe->kp.symbol_name, ret);
	}
	return ret;
}

static int agl_register_kretprobe_pair(u32 id,
				       struct kretprobe *primary,
				       bool *primary_active,
				       struct kretprobe *fallback,
				       bool *fallback_active)
{
	int primary_ret = agl_register_kretprobe_raw(primary);
	int fallback_ret;

	if (!primary_ret) {
		*primary_active = true;
		agl_active_probes++;
		agl_probe_record(id, primary->kp.symbol_name, 0, true,
				 AGL_PROBE_FLAG_PRIMARY);
		return 0;
	}

	pr_warn("agentlens: kretprobe %s unavailable: %d; trying %s\n",
		primary->kp.symbol_name, primary_ret,
		fallback->kp.symbol_name);
	fallback_ret = agl_register_kretprobe_raw(fallback);
	if (!fallback_ret) {
		*fallback_active = true;
		agl_active_probes++;
		agl_probe_record(id, fallback->kp.symbol_name, 0, true,
				 AGL_PROBE_FLAG_FALLBACK);
		return 0;
	}

	agl_probe_record(id, primary->kp.symbol_name, primary_ret, false,
			 AGL_PROBE_FLAG_PRIMARY);
	pr_warn("agentlens: fallback kretprobe %s unavailable: %d\n",
		fallback->kp.symbol_name, fallback_ret);
	return primary_ret;
}

static void agl_unregister_kprobe(struct kprobe *probe, bool *active)
{
	if (*active) {
		unregister_kprobe(probe);
		*active = false;
	}
}

static void agl_unregister_kretprobe(struct kretprobe *probe, bool *active)
{
	if (*active) {
		unregister_kretprobe(probe);
		*active = false;
	}
}

int agl_probes_init(void)
{
	u32 id;

	agl_active_probes = 0;
	memset(agl_probe_info, 0, sizeof(agl_probe_info));
	for (id = 1; id < AGL_PROBE_MAX; id++) {
		agl_probe_info[id].id = id;
		agl_probe_info[id].result = -ENOENT;
		strscpy(agl_probe_info[id].symbol, "unregistered",
			sizeof(agl_probe_info[id].symbol));
	}

	agl_register_kprobe(&agl_kp_process_create,
			    AGL_PROBE_PROCESS_CREATE,
			    &agl_kp_process_create_active);
	agl_register_kprobe(&agl_kp_process_exit, AGL_PROBE_THREAD_EXIT,
			    &agl_kp_process_exit_active);
	agl_register_kretprobe(&agl_krp_execve, AGL_PROBE_PROCESS_EXEC,
			       &agl_krp_execve_active);
	agl_register_kretprobe(&agl_krp_execveat,
			       AGL_PROBE_PROCESS_EXECVEAT,
			       &agl_krp_execveat_active);
	agl_register_kretprobe(&agl_krp_open, AGL_PROBE_FILE_OPEN,
			       &agl_krp_open_active);
	agl_register_kretprobe(&agl_krp_write, AGL_PROBE_FILE_WRITE,
			       &agl_krp_write_active);
	agl_register_kretprobe(&agl_krp_read, AGL_PROBE_FILE_READ,
			       &agl_krp_read_active);
	agl_register_kretprobe_pair(AGL_PROBE_FILE_UNLINK,
				    &agl_krp_security_unlink,
				    &agl_krp_security_unlink_active,
				    &agl_krp_unlink,
				    &agl_krp_unlink_active);
	agl_register_kretprobe_pair(AGL_PROBE_FILE_RMDIR,
				    &agl_krp_security_rmdir,
				    &agl_krp_security_rmdir_active,
				    &agl_krp_rmdir,
				    &agl_krp_rmdir_active);
	agl_register_kretprobe_pair(AGL_PROBE_FILE_RENAME,
				    &agl_krp_security_rename,
				    &agl_krp_security_rename_active,
				    &agl_krp_rename,
				    &agl_krp_rename_active);
	agl_register_kretprobe(&agl_krp_chmod, AGL_PROBE_FILE_CHMOD,
			       &agl_krp_chmod_active);
	agl_register_kretprobe(&agl_krp_chown, AGL_PROBE_FILE_CHOWN,
			       &agl_krp_chown_active);
	agl_register_kretprobe(&agl_krp_mount, AGL_PROBE_FILE_MOUNT,
			       &agl_krp_mount_active);
	agl_register_kretprobe(&agl_krp_load_elf, AGL_PROBE_IMAGE_ELF,
			       &agl_krp_load_elf_active);
	agl_register_kretprobe(&agl_krp_mprotect,
			       AGL_PROBE_IMAGE_MPROTECT,
			       &agl_krp_mprotect_active);
	agl_register_kretprobe(&agl_krp_tcp_v4_connect,
			       AGL_PROBE_NET_CONNECT_V4,
			       &agl_krp_tcp_v4_connect_active);
#if IS_ENABLED(CONFIG_IPV6)
	agl_register_kretprobe(&agl_krp_tcp_v6_connect,
			       AGL_PROBE_NET_CONNECT_V6,
			       &agl_krp_tcp_v6_connect_active);
#endif
	agl_register_kretprobe(&agl_krp_udp_v4_connect,
			       AGL_PROBE_NET_UDP_CONNECT_V4,
			       &agl_krp_udp_v4_connect_active);
#if IS_ENABLED(CONFIG_IPV6)
	agl_register_kretprobe(&agl_krp_udp_v6_connect,
			       AGL_PROBE_NET_UDP_CONNECT_V6,
			       &agl_krp_udp_v6_connect_active);
#endif
	agl_register_kretprobe(&agl_krp_inet_bind,
			       AGL_PROBE_NET_BIND_V4,
			       &agl_krp_inet_bind_active);
#if IS_ENABLED(CONFIG_IPV6)
	agl_register_kretprobe(&agl_krp_inet6_bind,
			       AGL_PROBE_NET_BIND_V6,
			       &agl_krp_inet6_bind_active);
#endif
	agl_register_kretprobe(&agl_krp_accept, AGL_PROBE_NET_ACCEPT,
			       &agl_krp_accept_active);
	agl_register_kretprobe(&agl_krp_udp_sendmsg,
			       AGL_PROBE_NET_UDP_SEND,
			       &agl_krp_udp_sendmsg_active);
#if IS_ENABLED(CONFIG_IPV6)
	agl_register_kretprobe(&agl_krp_udpv6_sendmsg,
			       AGL_PROBE_NET_UDPV6_SEND,
			       &agl_krp_udpv6_sendmsg_active);
#endif
	agl_register_kprobe(&agl_kp_tcp_set_state,
			    AGL_PROBE_NET_FLOW_STATE,
			    &agl_kp_tcp_set_state_active);
	agl_register_kprobe(&agl_kp_commit_creds, AGL_PROBE_CREDENTIAL,
			    &agl_kp_commit_creds_active);
	agl_register_kretprobe(&agl_krp_memfd, AGL_PROBE_IMAGE_MEMFD,
			       &agl_krp_memfd_active);
	agl_register_kretprobe(&agl_krp_finit_module,
			       AGL_PROBE_IMAGE_MODULE,
			       &agl_krp_finit_module_active);
	agl_register_kretprobe(&agl_krp_init_module,
			       AGL_PROBE_IMAGE_INIT_MODULE,
			       &agl_krp_init_module_active);
	agl_register_kretprobe(&agl_krp_ptrace, AGL_PROBE_PTRACE,
			       &agl_krp_ptrace_active);

	pr_info("agentlens: %u probes active\n", agl_active_probes);
	return 0;
}

void agl_probes_exit(void)
{
	agl_unregister_kretprobe(&agl_krp_ptrace, &agl_krp_ptrace_active);
	agl_unregister_kretprobe(&agl_krp_init_module,
				 &agl_krp_init_module_active);
	agl_unregister_kretprobe(&agl_krp_finit_module,
				 &agl_krp_finit_module_active);
	agl_unregister_kretprobe(&agl_krp_memfd, &agl_krp_memfd_active);
	agl_unregister_kprobe(&agl_kp_commit_creds,
			      &agl_kp_commit_creds_active);
	agl_unregister_kprobe(&agl_kp_tcp_set_state,
			      &agl_kp_tcp_set_state_active);
#if IS_ENABLED(CONFIG_IPV6)
	agl_unregister_kretprobe(&agl_krp_udpv6_sendmsg,
				 &agl_krp_udpv6_sendmsg_active);
#endif
	agl_unregister_kretprobe(&agl_krp_udp_sendmsg,
				 &agl_krp_udp_sendmsg_active);
	agl_unregister_kretprobe(&agl_krp_accept, &agl_krp_accept_active);
#if IS_ENABLED(CONFIG_IPV6)
	agl_unregister_kretprobe(&agl_krp_inet6_bind,
				 &agl_krp_inet6_bind_active);
#endif
	agl_unregister_kretprobe(&agl_krp_inet_bind,
				 &agl_krp_inet_bind_active);
#if IS_ENABLED(CONFIG_IPV6)
	agl_unregister_kretprobe(&agl_krp_udp_v6_connect,
				 &agl_krp_udp_v6_connect_active);
#endif
	agl_unregister_kretprobe(&agl_krp_udp_v4_connect,
				 &agl_krp_udp_v4_connect_active);
#if IS_ENABLED(CONFIG_IPV6)
	agl_unregister_kretprobe(&agl_krp_tcp_v6_connect,
				 &agl_krp_tcp_v6_connect_active);
#endif
	agl_unregister_kretprobe(&agl_krp_tcp_v4_connect,
				 &agl_krp_tcp_v4_connect_active);
	agl_unregister_kretprobe(&agl_krp_mprotect, &agl_krp_mprotect_active);
	agl_unregister_kretprobe(&agl_krp_load_elf, &agl_krp_load_elf_active);
	agl_unregister_kretprobe(&agl_krp_mount, &agl_krp_mount_active);
	agl_unregister_kretprobe(&agl_krp_chown, &agl_krp_chown_active);
	agl_unregister_kretprobe(&agl_krp_chmod, &agl_krp_chmod_active);
	agl_unregister_kretprobe(&agl_krp_security_rename,
				 &agl_krp_security_rename_active);
	agl_unregister_kretprobe(&agl_krp_rename, &agl_krp_rename_active);
	agl_unregister_kretprobe(&agl_krp_security_rmdir,
				 &agl_krp_security_rmdir_active);
	agl_unregister_kretprobe(&agl_krp_rmdir, &agl_krp_rmdir_active);
	agl_unregister_kretprobe(&agl_krp_security_unlink,
				 &agl_krp_security_unlink_active);
	agl_unregister_kretprobe(&agl_krp_unlink, &agl_krp_unlink_active);
	agl_unregister_kretprobe(&agl_krp_read, &agl_krp_read_active);
	agl_unregister_kretprobe(&agl_krp_write, &agl_krp_write_active);
	agl_unregister_kretprobe(&agl_krp_open, &agl_krp_open_active);
	agl_unregister_kretprobe(&agl_krp_execveat, &agl_krp_execveat_active);
	agl_unregister_kretprobe(&agl_krp_execve, &agl_krp_execve_active);
	agl_unregister_kprobe(&agl_kp_process_exit,
			      &agl_kp_process_exit_active);
	agl_unregister_kprobe(&agl_kp_process_create,
			      &agl_kp_process_create_active);
	agl_active_probes = 0;
}

u32 agl_probes_count(void)
{
	return agl_active_probes;
}
