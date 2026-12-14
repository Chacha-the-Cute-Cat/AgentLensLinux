#ifndef _UAPI_LINUX_AGENTLENSLINUX_H
#define _UAPI_LINUX_AGENTLENSLINUX_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define AGL_PROTOCOL_VERSION 2U
#define AGL_ABI_VERSION 2U
#define AGL_DEVICE_NAME "agentlens"

#define AGL_MAX_RECORD_SIZE 1024U
#define AGL_MAX_PATH_BYTES 256U
#define AGL_MAX_NAME_BYTES 256U
#define AGL_MAX_COMM_BYTES 16U
#define AGL_MAX_PROBES 40U
#define AGL_MAX_PROBE_SYMBOL 64U
#define AGL_MAX_FILTER_PREFIXES 64U
#define AGL_FILTER_PREFIX_BYTES 4096U

enum agl_event_type {
	AGL_EVENT_PROCESS_CREATE = 1,
	AGL_EVENT_THREAD_CREATE = 2,
	AGL_EVENT_PROCESS_EXEC = 3,
	AGL_EVENT_THREAD_EXIT = 4,
	AGL_EVENT_FILE_OPEN = 5,
	AGL_EVENT_FILE_WRITE = 6,
	AGL_EVENT_IMAGE_ELF = 7,
	AGL_EVENT_IMAGE_MPROTECT = 8,
	AGL_EVENT_NET_CONNECT = 9,
	AGL_EVENT_NET_FLOW_STATE = 10,
	AGL_EVENT_FILE_CREATE = 11,
	AGL_EVENT_FILE_READ = 12,
	AGL_EVENT_FILE_RENAME = 13,
	AGL_EVENT_FILE_DELETE = 14,
	AGL_EVENT_FILE_CHMOD = 15,
	AGL_EVENT_FILE_CHOWN = 16,
	AGL_EVENT_FILE_MOUNT = 17,
	AGL_EVENT_NET_BIND = 18,
	AGL_EVENT_NET_ACCEPT = 19,
	AGL_EVENT_NET_UDP = 20,
	AGL_EVENT_NET_DNS = 21,
	AGL_EVENT_IMAGE_MEMFD = 22,
	AGL_EVENT_IMAGE_MODULE = 23,
	AGL_EVENT_CREDENTIAL_CHANGE = 24,
	AGL_EVENT_PTRACE = 25,
	AGL_EVENT_MAX = 26,
};

#define AGL_EVENT_MASK_ALL (~0ULL)

enum agl_record_type {
	AGL_RECORD_EVENT = 1,
	AGL_RECORD_GAP = 2,
};

enum agl_event_flags {
	AGL_EVENT_FLAG_NONE = 0,
	AGL_EVENT_FLAG_CRITICAL = 1U << 0,
};

/* One probe ID per registered kernel symbol for unambiguous health reporting. */
enum agl_source_probe {
	AGL_PROBE_PROCESS_CREATE = 1,
	AGL_PROBE_PROCESS_EXEC = 2,
	AGL_PROBE_THREAD_EXIT = 3,
	AGL_PROBE_FILE_OPEN = 4,
	AGL_PROBE_FILE_WRITE = 5,
	AGL_PROBE_IMAGE_ELF = 6,
	AGL_PROBE_IMAGE_MPROTECT = 7,
	AGL_PROBE_NET_CONNECT_V4 = 8,
	AGL_PROBE_NET_FLOW_STATE = 9,
	AGL_PROBE_FILE_READ = 10,
	AGL_PROBE_FILE_RENAME = 11,
	AGL_PROBE_FILE_UNLINK = 12,
	AGL_PROBE_FILE_CHMOD = 13,
	AGL_PROBE_FILE_CHOWN = 14,
	AGL_PROBE_FILE_MOUNT = 15,
	AGL_PROBE_NET_BIND_V4 = 16,
	AGL_PROBE_NET_ACCEPT = 17,
	AGL_PROBE_NET_UDP_CONNECT_V4 = 18,
	AGL_PROBE_NET_CONNECT_V6 = 19,
	AGL_PROBE_IMAGE_MEMFD = 20,
	AGL_PROBE_IMAGE_MODULE = 21,
	AGL_PROBE_CREDENTIAL = 22,
	AGL_PROBE_PTRACE = 23,
	AGL_PROBE_FILE_RMDIR = 24,
	AGL_PROBE_NET_BIND_V6 = 25,
	AGL_PROBE_NET_UDP_CONNECT_V6 = 26,
	AGL_PROBE_NET_UDP_SEND = 27,
	AGL_PROBE_IMAGE_INIT_MODULE = 28,
	AGL_PROBE_PROCESS_EXECVEAT = 29,
	AGL_PROBE_NET_UDPV6_SEND = 30,
	AGL_PROBE_MAX = 31,
};

enum agl_probe_flags {
	AGL_PROBE_FLAG_PRIMARY = 1U << 0,
	AGL_PROBE_FLAG_FALLBACK = 1U << 1,
};

enum agl_attr_type {
	AGL_ATTR_COMM = 1,
	AGL_ATTR_PATH = 2,
	AGL_ATTR_NAME = 3,
	AGL_ATTR_INODE = 4,
	AGL_ATTR_DEV = 5,
	AGL_ATTR_MODE = 6,
	AGL_ATTR_FLAGS = 7,
	AGL_ATTR_LENGTH = 8,
	AGL_ATTR_OFFSET = 9,
	AGL_ATTR_RESULT = 10,
	AGL_ATTR_LOCAL_ADDR = 11,
	AGL_ATTR_REMOTE_ADDR = 12,
	AGL_ATTR_LOCAL_PORT = 13,
	AGL_ATTR_REMOTE_PORT = 14,
	AGL_ATTR_PROTOCOL = 15,
	AGL_ATTR_FAMILY = 16,
	AGL_ATTR_STATE = 17,
	AGL_ATTR_OLD_PATH = 18,
	AGL_ATTR_NEW_PATH = 19,
	AGL_ATTR_TARGET_PID = 20,
	AGL_ATTR_REQUEST = 21,
	AGL_ATTR_OLD_UID = 22,
	AGL_ATTR_NEW_UID = 23,
	AGL_ATTR_OLD_GID = 24,
	AGL_ATTR_NEW_GID = 25,
	AGL_ATTR_OLD_CAPS = 26,
	AGL_ATTR_NEW_CAPS = 27,
	AGL_ATTR_BYTES = 28,
	AGL_ATTR_ACCESS_MASK = 29,
	AGL_ATTR_DNS_NAME = 30,
	AGL_ATTR_MOUNT_TYPE = 31,
};

struct agl_record_header {
	__u32 size;
	__u16 version;
	__u16 record_type;
	__u32 flags;
	__u32 source_probe;
	__u64 sequence;
};

struct agl_event_header {
	__u64 timestamp_realtime_ns;
	__u64 timestamp_monotonic_ns;
	__u32 pid;
	__u32 tgid;
	__u32 tid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u64 start_time;
	__u32 event_type;
	__u32 payload_size;
	__u64 session_id;
	__u64 correlation_id;
	__u64 conversation_id;
	__u64 tool_call_id;
};

struct agl_attr_header {
	__u16 type;
	__u16 flags;
	__u32 length;
};

struct agl_version_info {
	__u32 protocol_version;
	__u32 abi_version;
	__u32 hook_count;
	__u32 event_count;
	char kernel_release[64];
};

struct agl_stats {
	__u64 produced;
	__u64 consumed;
	__u64 dropped;
	__u64 bytes_used;
	__u64 bytes_total;
	__u32 owner_active;
	__u32 reserved;
	__u64 produced_critical;
	__u64 produced_normal;
	__u64 dropped_critical;
	__u64 dropped_normal;
	__u64 filtered;
	__u64 rate_limited;
};

struct agl_event_mask {
	__u64 mask;
};

struct agl_probe_info {
	__u32 id;
	__s32 result;
	__u32 active;
	__u32 flags;
	char symbol[AGL_MAX_PROBE_SYMBOL];
};

struct agl_probe_batch {
	__u32 count;
	__u32 reserved;
	struct agl_probe_info probes[AGL_MAX_PROBES];
};

struct agl_filter_prefix {
	__u32 offset;
	__u32 length;
};

struct agl_fast_filter {
	__u64 event_mask;
	__u32 pid;
	__u32 uid;
	__u32 rate_per_sec;
	__u32 burst;
	__u32 prefix_count;
	__u32 reserved;
	struct agl_filter_prefix prefixes[AGL_MAX_FILTER_PREFIXES];
	char prefix_data[AGL_FILTER_PREFIX_BYTES];
};

struct agl_proc_ctx {
	__u32 pid;
	__u32 flags;
	__u64 start_time;
	__u64 agent_session_id;
	__u64 correlation_id;
	__u64 conversation_id;
	__u64 tool_call_id;
};

struct agl_agent_tag {
	__u32 pid;
	__u32 reserved;
	__u64 start_time;
	__u64 agent_session_id;
	__u64 conversation_id;
	__u64 tool_call_id;
};

#define AGL_IOC_MAGIC 'A'

#define AGL_IOC_GET_VERSION \
	_IOR(AGL_IOC_MAGIC, 0x00, struct agl_version_info)
#define AGL_IOC_GET_STATS \
	_IOR(AGL_IOC_MAGIC, 0x01, struct agl_stats)
#define AGL_IOC_GET_PROBES \
	_IOR(AGL_IOC_MAGIC, 0x02, struct agl_probe_batch)
#define AGL_IOC_SET_EVENT_MASK \
	_IOW(AGL_IOC_MAGIC, 0x10, struct agl_event_mask)
#define AGL_IOC_LOAD_FAST_FILTER \
	_IOW(AGL_IOC_MAGIC, 0x11, struct agl_fast_filter)
#define AGL_IOC_CLEAR_FAST_FILTER \
	_IO(AGL_IOC_MAGIC, 0x12)
#define AGL_IOC_UPDATE_PROC_CTX \
	_IOW(AGL_IOC_MAGIC, 0x21, struct agl_proc_ctx)
#define AGL_IOC_SET_AGENT_TAG \
	_IOW(AGL_IOC_MAGIC, 0x22, struct agl_agent_tag)

#endif
