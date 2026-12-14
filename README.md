# AgentLensLinux

AgentLensLinux is a Linux host-security monitoring stack built on Kprobe/Kretprobe. It emits a
generic Linux host-security JSON Lines stream, evaluates YAML rules, writes persistent rotated
logs, and supports AgentLens-style session/correlation context for agent-driven processes.

- Driver kernel interface: `/dev/agentlens`, protocol/ABI `2`
- Event sources: 30 active Kprobe/Kretprobe registrations covering 25 event types
- Transport: per-CPU critical + normal rings, bounded deferred path workqueue
- User space: `agentlensd` daemon and `agentlensctl` control CLI
- Log format: `agentlens.event.v1`, `agentlens.alert.v1`, plus `telemetry.gap`
- Rule format: versioned Linux host-security YAML (`config/rules.yaml`)
- Persistent logs: `/var/log/agentlens/{events.jsonl,alerts.jsonl,agentlensd.log}`
- Related docs: [Implementation](docs/IMPLEMENTATION.md), [Code Review](docs/CODE_REVIEW.md),
  [Architecture HTML](docs/agentlenslinux-architecture-design.html)

> The JSON Lines schema is a Linux host-security envelope for process/file/image/network/credential
> telemetry. It intentionally does not copy Windows EventLog/Sysmon XML or binary EVTX encoding.

## Quick Start: Build and Run Locally

The commands below were verified on Ubuntu 22.04.5 x86_64 with kernel
`6.8.0-149-generic`; the driver also compiles cleanly against Ubuntu 22.04 GA `5.15.0-208`
headers.

### 1. Install prerequisites

```bash
sudo apt-get update
sudo apt-get install -y build-essential linux-headers-$(uname -r)

# The module must use the compiler that built the running kernel.
grep '^CONFIG_CC_VERSION_TEXT=' /boot/config-$(uname -r)
# Ubuntu 22.04 GA 5.15 uses GCC 11; 6.8 HWE uses GCC 12:
sudo apt-get install -y gcc-11 gcc-12
```

Install Rust/Cargo 1.78 or newer (`service/Cargo.lock` uses lockfile v4):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
source "$HOME/.cargo/env"
rustc --version
cargo --version
```

### 2. Build and test

```bash
make -C driver
cargo fmt --manifest-path service/Cargo.toml -- --check
cargo test --manifest-path service/Cargo.toml
cargo clippy --manifest-path service/Cargo.toml --all-targets -- -D warnings
cargo build --release --manifest-path service/Cargo.toml
```

Optional static musl build and clippy:

```bash
rustup target add x86_64-unknown-linux-musl
cargo clippy --manifest-path service/Cargo.toml --all-targets \
  --target x86_64-unknown-linux-musl -- -D warnings
cargo build --release --target x86_64-unknown-linux-musl \
  --manifest-path service/Cargo.toml
```

Build artifacts:

| Artifact | Path |
| --- | --- |
| Kernel module | `driver/agentlens.ko` |
| Event daemon | `service/target/release/agentlensd` |
| Control CLI | `service/target/release/agentlensctl` |
| Static binaries | `service/target/x86_64-unknown-linux-musl/release/` |

To verify compilation against explicit 5.15 headers (for example after unpacking
`linux-headers-5.15.0-*`):

```bash
make -C driver KDIR=/usr/src/linux-headers-5.15.0-208-generic CC=gcc-11
```

### 3. Load the kernel module

```bash
sudo insmod driver/agentlens.ko ring_kib=1024
ls -l /dev/agentlens
sudo dmesg | grep -i agentlens
```

Expected messages include `30 probes active` and `ready, 30 probes active`.
`/dev/agentlens` is created with mode `0600`, owner `root:root`.

`ring_kib` is the capacity of **each** per-CPU ring (critical and normal each receive this
capacity). It defaults to `1024` KiB and is clamped to `64`–`65536` KiB per ring, with a total
allocation cap of 256 MiB.

### 4. Run the service and control tool

Create persistent log/rules directories:

```bash
sudo install -d -m 0750 -o root -g root /var/log/agentlens
sudo install -d -m 0750 -o root -g root /etc/agentlens
sudo install -m 0640 -o root -g root config/rules.yaml /etc/agentlens/rules.yaml
```

Start `agentlensd` in terminal 1:

```bash
sudo ./service/target/release/agentlensd \
  --output /var/log/agentlens/events.jsonl \
  --alerts /var/log/agentlens/alerts.jsonl \
  --log /var/log/agentlens/agentlensd.log \
  --rules /etc/agentlens/rules.yaml \
  --file-event-limit 500 \
  --queue-capacity 8192 \
  --agent-socket /run/agentlens/agent.sock
```

Or run it under systemd (recommended for long-running local use):

```bash
sudo systemd-run --unit=agentlensd-local --collect \
  --property=WorkingDirectory="$PWD" \
  --property=StandardError=journal \
  "$PWD/service/target/release/agentlensd" \
  --output /var/log/agentlens/events.jsonl \
  --alerts /var/log/agentlens/alerts.jsonl \
  --log /var/log/agentlens/agentlensd.log \
  --rules /etc/agentlens/rules.yaml \
  --file-event-limit 500 \
  --queue-capacity 8192 \
  --agent-socket /run/agentlens/agent.sock
```

Inspect and control the running driver from terminal 2:

```bash
sudo ./service/target/release/agentlensctl version
sudo ./service/target/release/agentlensctl stats
sudo ./service/target/release/agentlensctl probes
./service/target/release/agentlensctl check-rules config/rules.yaml
```

Example output:

```text
protocol=2 abi=2 hooks=30 events=25 kernel=6.8.0-149-generic
probes: active=30/30
produced=55881 consumed=55881 dropped=0 ... owner_active=1
```

`agentlensctl` commands:

```text
agentlensctl [--device PATH] version
agentlensctl [--device PATH] stats
agentlensctl [--device PATH] probes
agentlensctl [--device PATH] mask VALUE
agentlensctl [--device PATH] load-filter [--mask VALUE] [--pid PID] [--uid UID]
                            [--rate N] [--burst N] [--prefix PATH]...
agentlensctl [--device PATH] clear-filter
agentlensctl [--device PATH] update-ctx --pid PID [--start-time NS]
                            [--session N] [--correlation N]
                            [--conversation N] [--tool-call N]
agentlensctl [--device PATH] agent-tag --pid PID [--start-time NS]
                            [--session N] [--conversation N] [--tool-call N]
agentlensctl check-rules FILE
```

- `stats` prints both critical/normal produced and dropped counters plus `filtered` and
  `rate_limited`.
- `probes` prints all logical probe slots, the registered symbol, active state, result, and
  whether a fallback symbol was used.
- `mask` accepts decimal or `0x`-prefixed hexadecimal. Event type `N` uses bit `N`
  (`1..25`); default is all bits set, and `0` disables all events.
- `load-filter --mask 0` means no event-type filtering. `--rate` requires `--burst`.
  The kernel token bucket applies to non-critical events; critical events bypass it.
- `update-ctx`/`agent-tag` read `/proc/<pid>/stat` when `--start-time` is omitted, so the kernel
  validates PID + process start time.

`agentlensd` options:

```text
--device PATH               default /dev/agentlens
--output FILE               events JSONL (default stdout)
--alerts FILE               alerts JSONL (default stderr)
--log FILE                  diagnostics log
--rules FILE                YAML rules (default embedded config/rules.yaml)
--mask U64                  driver event mask (default all events)
--file-event-limit N        user-space sampling limit for file.open/read/write (default 500/s; 0=off)
--queue-capacity N          bounded queue per Sink worker (default 8192)
--journald                  mirror events and alerts to systemd-journald
--agent-socket PATH         default /run/agentlens/agent.sock
--no-agent-socket           disable the Agent context socket
--filter-pid N              kernel fast-filter PID (0=off)
--filter-uid N              kernel fast-filter UID (0=off)
--kernel-rate N             kernel token bucket refill rate per second (0=off)
--kernel-burst N            kernel token bucket burst (must be >0 with --kernel-rate)
--filter-prefix PATH        kernel path-prefix filter (repeatable, up to 64 / 4096 bytes)
```

If the driver is missing or closes, `agentlensd` logs the reason and retries every 1 second. It
does not exit while waiting for `/dev/agentlens`.

### 5. Agent context socket

`agentlensd` listens on `/run/agentlens/agent.sock` (`0660`). A client sends one JSON object over
a UNIX stream connection; the daemon validates the peer PID with `SO_PEERCRED` and reads the peer
start time from `/proc/<pid>/stat`.

```python
import json, os, socket

payload = {
    "pid": os.getpid(),          # optional; if present it must equal SO_PEERCRED
    "agent_session_id": 1001,
    "correlation_id": 2001,      # present -> UPDATE_PROC_CTX
    "conversation_id": 3001,
    "tool_call_id": 4001,
}
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.connect("/run/agentlens/agent.sock")
    sock.sendall(json.dumps(payload).encode())
    print(sock.recv(4096).decode())
```

- If `correlation_id` is present, the daemon calls `AGL_IOC_UPDATE_PROC_CTX`.
- If `correlation_id` is absent, the daemon calls `AGL_IOC_SET_AGENT_TAG`, preserving any existing
  correlation ID and generating one when none exists.
- Context is process-scoped (TGID) and inherited by children created after the update.
- Events and alerts carry `process.agent_session_id`, `correlation_id`, `conversation_id`, and
  `tool_call_id`.

### 6. Kernel fast filter and rule hot reload

Kernel fast filter examples:

```bash
# Keep only events for PID 1234 and rate-limit normal events to 1000/s (burst 2000)
sudo ./service/target/release/agentlensctl load-filter \
  --pid 1234 --rate 1000 --burst 2000

# Only emit paths beginning with /etc/ or /tmp/ for path-bearing events
sudo ./service/target/release/agentlensctl load-filter --prefix /etc/ --prefix /tmp/

# Remove the filter
sudo ./service/target/release/agentlensctl clear-filter
```

Rule hot reload:

- `agentlensd` checks the rules file metadata every 5 seconds and loads a new rule set atomically
  when it changes.
- Send `SIGHUP` for an immediate reload: `sudo pkill -HUP -x agentlensd`.
- An invalid rule file is logged as `rules reload failed; keeping previous rules`; the previous
  compiled rule set continues running.

### 7. Generate test events

```bash
# File create/open/write/read/rename/delete/chmod/chown
python3 - <<'PY'
import os, pathlib
base = pathlib.Path(f"/tmp/agentlens-demo-{os.getpid()}")
base.mkdir()
a = base / "a.txt"
a.write_text("hello")
a.read_text()
os.chmod(a, 0o600)
os.chown(a, os.getuid(), os.getgid())
b = base / "b.txt"
a.rename(b)
b.unlink()
(base / "dir").mkdir()
(base / "dir").rmdir()
base.rmdir()
PY

# Execution from /tmp -> temporary_directory_exec alert
cp /bin/true /tmp/agentlens-demo-bin && /tmp/agentlens-demo-bin
rm /tmp/agentlens-demo-bin

# File-backed mprotect(PROT_READ|PROT_EXEC) -> executable_memory_mapping alert
python3 - <<'PY'
import ctypes, mmap
path = "/tmp/agentlens-mprotect-demo"
with open(path, "wb") as f:
    f.write(b"A" * 4096)
with open(path, "r+b") as f:
    mm = mmap.mmap(f.fileno(), 4096)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    addr = ctypes.addressof(ctypes.c_char.from_buffer(mm))
    assert libc.mprotect(addr, 4096, 5) == 0
    mm.close()
PY
rm /tmp/agentlens-mprotect-demo
```

IPv4/IPv6 TCP, UDP, and DNS-shaped UDP send:

```bash
python3 - <<'PY'
import socket

# TCP bind/accept/connect
for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    server = socket.socket(family, socket.SOCK_STREAM)
    server.bind((host, 0))
    server.listen(1)
    client = socket.socket(family, socket.SOCK_STREAM)
    client.connect((host, server.getsockname()[1]))
    conn, _ = server.accept()
    conn.sendall(b"ok")
    client.recv(2)
    conn.close(); client.close(); server.close()

# UDP connect/send
for family, address in ((socket.AF_INET, ("127.0.0.1", 9)),
                        (socket.AF_INET6, ("::1", 9))):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.connect(address)
    s.send(b"x")
    s.close()

# DNS-shaped sendto to port 53 (result may be -ENETUNREACH; the attempt is still recorded)
query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
for family, address in ((socket.AF_INET, ("8.8.8.8", 53)),
                        (socket.AF_INET6, ("2001:4860:4860::8888", 53))):
    s = socket.socket(family, socket.SOCK_DGRAM)
    try:
        s.sendto(query, address)
    except OSError:
        pass
    s.close()
PY
```

memfd and ptrace:

```bash
python3 - <<'PY'
import ctypes, os, subprocess, time
fd = os.memfd_create("agentlens-memfd-demo", os.MFD_CLOEXEC)
os.close(fd)

child = subprocess.Popen(["sleep", "5"])
time.sleep(0.1)
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
if libc.ptrace(16, child.pid, None, None) == 0:   # PTRACE_ATTACH
    os.waitpid(child.pid, 0)
    libc.ptrace(17, child.pid, None, None)         # PTRACE_DETACH
child.kill(); child.wait()
PY
```

Privileged probes for local validation (safe, temporary targets only):

```bash
# Credential change / root escalation alert
sudo setpriv --reuid=65534 --regid=65534 --clear-groups id

# Mount probe (tmpfs under /tmp)
sudo mkdir -p /tmp/agentlens-mnt
sudo mount -t tmpfs -o size=1m tmpfs /tmp/agentlens-mnt
sudo umount /tmp/agentlens-mnt
rmdir /tmp/agentlens-mnt

# Module load probe (uses the in-tree dummy driver and unloads immediately)
sudo modprobe dummy
sudo rmmod dummy
```

Inspect persistent output:

```bash
sudo tail -n 20 /var/log/agentlens/events.jsonl
sudo tail -n 20 /var/log/agentlens/alerts.jsonl
sudo tail -n 40 /var/log/agentlens/agentlensd.log
sudo python3 - <<'PY'
import json
for line in open("/var/log/agentlens/events.jsonl"):
    event = json.loads(line)
    print(event["event_type"], event["sequence"], event["source"]["probe"])
PY
```

### 8. Stop and unload

```bash
sudo systemctl stop agentlensd-local 2>/dev/null || sudo pkill -TERM -x agentlensd
sudo rmmod agentlens
```

Persistent logs remain under `/var/log/agentlens/`. If `rmmod` reports `Module agentlens is in
use`, `agentlensd` still holds `/dev/agentlens` open.

## 1. Architecture Overview

```text
Kprobe/Kretprobe handlers
  |-- scalar snapshots, reference acquisition, inline security-path hooks
  |-- deferred path workqueue (bounded mempool + ordered workqueue)
  v
Per-CPU rings: critical + normal, global sequence assigned under ring lock
  v
/dev/agentlens  (exclusive event owner; poll/read)
  v
agentlensd
  |-- continuous-sequence reorder + gap confirmation after rings drain
  |-- process tracker (PID + start_boottime, bounded /proc enrichment)
  |-- YAML rule engine (match / sequence / process lineage / CIDR)
  |-- Agent UNIX socket (SO_PEERCRED + /proc start time validation)
  |-- bounded SinkPool: ordered worker per Sink
        |-- events JSONL (rotating)
        |-- alerts JSONL (rotating)
        `-- optional journald sink
  `-- diagnostics log + periodic probe/filter/drop/rate-limit health
```

### Kernel components

| File | Responsibility |
| --- | --- |
| `driver/agentlens_main.c` | miscdevice, exclusive reader ownership, ioctl dispatch |
| `driver/agentlens_probes.c` | Kprobe/Kretprobe handlers, probe health, symbol fallbacks |
| `driver/agentlens_event.c` | binary record builder, TLV encoding, deferred path workqueue |
| `driver/agentlens_ring.c` | per-CPU critical/normal rings, sequence allocation, read/stats |
| `driver/agentlens_context.c` | RCU process-context table, PID/start-time validation, inheritance |
| `driver/agentlens_filter.c` | kernel fast filter + token bucket + filtered/rate-limited stats |
| `driver/include/uapi/agentlens.h` | ABI v2 structures, event types, probes, ioctl commands |

### User-space components

| File | Responsibility |
| --- | --- |
| `service/src/driver.rs` | typed ioctl/read/poll bindings and ABI-size assertions |
| `service/src/model.rs` | binary event parser, normalization, JSONL event/alert serialization |
| `service/src/process.rs` | bounded process tracker, `/proc` enrichment, start time reading |
| `service/src/rules.rs` | YAML rule compiler, match/sequence engine, alert serialization |
| `service/src/sink.rs` | `Sink` trait, JSONL/journald sinks, rotating files, bounded SinkPool |
| `service/src/bin/agentlensd.rs` | daemon loop, reconnect, reorder, hot reload, agent socket |
| `service/src/bin/agentlensctl.rs` | version/stats/probes/filter/context/rule-check CLI |

## 2. Implemented Events and Probes

The driver registers 30 probes covering 25 event types. Probe health is available through
`AGL_IOC_GET_PROBES` and `agentlensctl probes`.

| Event type | Probe(s) / kernel symbol(s) | Notes |
| --- | --- | --- |
| `process.create` | `wake_up_new_task` | PID == TGID; kernel threads skipped |
| `thread.create` | `wake_up_new_task` | PID != TGID |
| `process.exec` | `__x64_sys_execve`, `__x64_sys_execveat` | Successful exec only; bounded path copy |
| `thread.exit` / `process.exit` | `do_exit` | User space normalizes leader exit to `process.exit` |
| `file.open` | `do_filp_open` | Full deferred `d_path()` |
| `file.create` | `do_filp_open` (`FMODE_CREATED`) | Covers atomic_open and vfs_create filesystems |
| `file.read` | `vfs_read` | Real regular/block files; pseudo-fs and char-device read noise filtered |
| `file.write` | `vfs_write` | Regular/block/char files and procfs writes; includes bytes written |
| `file.rename` | `security_path_rename` → fallback `vfs_rename` | Paths resolved before VFS mutates dentries |
| `file.delete` | `security_path_unlink`/`security_path_rmdir` → fallback `vfs_unlink`/`vfs_rmdir` | Full mounted path, inode, dev |
| `file.chmod` | `chmod_common` | New mode |
| `file.chown` | `chown_common` | New UID/GID |
| `file.mount` | `path_mount` | Mount target and filesystem type |
| `image.elf_exec` | `load_elf_binary` | Successful ELF load |
| `image.mprotect_exec` | `security_file_mprotect` | File-backed VMA gaining `PROT_EXEC` |
| `image.memfd` | `__x64_sys_memfd_create` | Name and flags |
| `image.module_load` | `__x64_sys_finit_module`, `__x64_sys_init_module` | Successful module loads |
| `net.connect` | `tcp_v4_connect`, `tcp_v6_connect` | Tuple and return status |
| `net.flow_state` | `tcp_set_state` | TCP_ESTABLISHED/TCP_CLOSE/TCP_CLOSE_WAIT |
| `net.flow_established` / `net.flow_closed` | normalized from `tcp_set_state` | User-space normalization |
| `net.bind` | `inet_bind`, `inet6_bind` | Local tuple |
| `net.accept` | `inet_csk_accept` | Accepted tuple |
| `net.udp` | `ip4_datagram_connect`, `ip6_datagram_connect`, `udp_sendmsg`, `udpv6_sendmsg` | Connect and datagram send events |
| `net.dns_query` | `udp_sendmsg`, `udpv6_sendmsg` | UDP sendto/send destined for port 53; remote IP/port/bytes/result |
| `credential.change` | `commit_creds` | Emitted only when effective UID/GID or effective caps change |
| `system.ptrace` | `__x64_sys_ptrace` | Target PID and request |

Probe IDs are unique per registered kernel symbol. Fallback support is implemented for
`security_path_unlink/rmdir/rename` → `vfs_unlink/rmdir/rename` and is reported through the
probe flags (`primary` or `fallback`).

### Kernel path-failure and ring behavior

- Records are built in a fixed 768-byte aligned buffer; attributes are bounded TLV fields.
- Normal file/open/read/write paths are resolved in an ordered bounded Workqueue using `d_path()`.
- `security_path_*` hooks resolve source and destination paths immediately on return, before VFS
  unlink/rename modifies `dentry` linkage, so paths do not become duplicated `(deleted)` values.
- Each CPU has separate critical and normal rings. Critical rings are drained first, but up to 25%
  of a read buffer is reserved for normal records when both have data to prevent starvation.
- Global sequence numbers are assigned under the destination ring lock. Ring-full and event-build
  drops consume sequence numbers; `agl_stats` exposes separate critical/normal produced and
  dropped counters.
- `agentlensd` drains available records until the driver returns `EAGAIN`, then emits
  `telemetry.gap` only when the missing sequence range is confirmed after all rings are drained.
- Driver-build failures, slot-pool exhaustion, and queue failures increment the dropped counters.

## 3. Driver UAPI (Protocol/ABI v2)

Device: `/dev/agentlens` (`0600`, root). A read-write open attempts to become the single event
owner; a second read-open returns `-EBUSY`. Write-only control clients may open the device for
ioctls. All ioctls require `CAP_SYS_ADMIN`.

| ioctl | Code | Purpose |
| --- | --- | --- |
| `AGL_IOC_GET_VERSION` | `_IOR('A', 0x00, struct agl_version_info)` | protocol/ABI, hook count, event count, kernel release |
| `AGL_IOC_GET_STATS` | `_IOR('A', 0x01, struct agl_stats)` | produced/consumed/dropped critical+normal, bytes, owner, filtered, rate_limited |
| `AGL_IOC_GET_PROBES` | `_IOR('A', 0x02, struct agl_probe_batch)` | per-probe ID, result, active, flags, registered symbol |
| `AGL_IOC_SET_EVENT_MASK` | `_IOW('A', 0x10, struct agl_event_mask)` | event bitmask |
| `AGL_IOC_LOAD_FAST_FILTER` | `_IOW('A', 0x11, struct agl_fast_filter)` | event mask, PID, UID, prefixes, token bucket |
| `AGL_IOC_CLEAR_FAST_FILTER` | `_IO('A', 0x12)` | clear kernel fast filter |
| `AGL_IOC_UPDATE_PROC_CTX` | `_IOW('A', 0x21, struct agl_proc_ctx)` | set/inherit Agent context for a live TGID |
| `AGL_IOC_SET_AGENT_TAG` | `_IOW('A', 0x22, struct agl_agent_tag)` | update Agent tag while preserving correlation ID |

Record and event headers (sizes 24 and 88 bytes):

```c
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
    __u32 pid, tgid, tid, ppid, uid, gid;
    __u64 start_time;             /* CLOCK_BOOTTIME ns, process leader start */
    __u32 event_type;
    __u32 payload_size;
    __u64 session_id;             /* agent_session_id */
    __u64 correlation_id;
    __u64 conversation_id;
    __u64 tool_call_id;
};
```

`struct agl_stats` is 96 bytes; `struct agl_probe_batch` is 3208 bytes (40 slots);
`struct agl_fast_filter` is 4640 bytes; `struct agl_proc_ctx` is 48 bytes;
`struct agl_agent_tag` is 40 bytes. Rust compile-time assertions verify these ABI sizes.

## 4. User-Space Service

### Ingestion and reconnect

- `agentlensd` opens `/dev/agentlens`, validates protocol/ABI v2, logs probe health, loads an
  optional kernel fast filter, and applies the event mask.
- It polls with a 250 ms timeout, reads batches up to 64 KiB, and drains all currently available
  records before deciding that a sequence gap is real.
- If the device is absent, returns an error, or reports `POLLERR`/`POLLHUP`, the session closes and
  retries every 1 second. On reconnect it starts a fresh sequence baseline and keeps the sink pool
  alive.
- `SIGTERM`/`SIGINT` perform a clean shutdown, drain pending records, flush sinks, and log sink
  statistics. `SIGHUP` forces an immediate rule reload.

### Process tracking and rule evaluation

- Process key is `(TGID, process start_boottime ns)`; `/proc/<pid>/exe` and bounded
  `/proc/<pid>/cmdline` (2048 bytes / 64 args) enrich logs when available.
- `EventIdGenerator` produces ULID event IDs.
- Rule engine supports single-event `match`, ordered `sequence`, process lineage, 30s/default
  windows, and IPv4/IPv6 CIDR membership. Partial sequence state is bounded to 1024 entries/rule.
- Rules reload when file metadata changes (checked every 5 seconds) or on `SIGHUP`. Invalid files
  are rejected without replacing the active rules.

### SinkPool and persistence

- `trait Sink` has `write_line(kind, line)` and `flush()`.
- `JsonlSink` writes JSONL through `RotatingFile` (64 MiB active file, 10 gzip backups, mode
  `0600`).
- `JournaldSink` sends native journald datagrams with `SYSLOG_IDENTIFIER=agentlensd`,
  `SYSLOG_FACILITY=4`, `AGENTLENS_RECORD_TYPE=event|alert`, and `MESSAGE=<JSON>`. Enable with
  `--journald`.
- `SinkPool` starts one ordered writer thread per sink with a bounded `sync_channel`
  (`--queue-capacity`, default 8192), preserving order within each sink while allowing event,
  alert, and journald persistence to proceed independently. A full queue provides backpressure to
  the reader; sink failures are reported to `agentlensd.log`.
- Diagnostics are written to `/var/log/agentlens/agentlensd.log` and stderr/journal.
- At shutdown the daemon logs per-sink `delivered`, `errors`, and `max_pending` counters.

## 5. Linux Host-Security Log Format

All event and alert logs are newline-delimited UTF-8 JSON. Each line is a complete JSON object;
unknown/extension attributes are preserved under `attributes`.

### Event envelope (`agentlens.event.v1`)

```json
{
  "schema": "agentlens.event.v1",
  "event_id": "01M9T23VQ1FKN9HAYCHNE5HPBP",
  "event_type": "file.rename",
  "sequence": 145601,
  "flags": 0,
  "host": {
    "hostname": "ubuntu-host",
    "boot_id": "98326e61-b1fd-4881-a66b-ab3c170d6e32",
    "kernel": "6.8.0-149-generic",
    "architecture": "x86_64"
  },
  "time": {
    "realtime_ns": 1797244710624639689,
    "monotonic_ns": 13609570513979,
    "utc": "2026-12-14T10:38:30.624639689Z"
  },
  "process": {
    "pid": 39737,
    "tgid": 39737,
    "tid": 39737,
    "ppid": 39735,
    "uid": 0,
    "gid": 0,
    "start_time": 13593400000000,
    "comm": "python3",
    "exe": "/usr/bin/python3.10",
    "argv": ["python3", "/tmp/agent.py"],
    "agent_session_id": 1001,
    "correlation_id": 2001,
    "conversation_id": 3001,
    "tool_call_id": 4002
  },
  "file": {
    "old_path": "/tmp/agent-demo/a.txt",
    "new_path": "/tmp/agent-demo/b.txt",
    "flags": 0
  },
  "result": {"errno": 0},
  "source": {
    "probe": "file.rename",
    "probe_id": 11,
    "probe_version": 1
  }
}
```

Common top-level fields:

| Group | Fields |
| --- | --- |
| Common | `schema`, `event_id` (ULID), `event_type`, `sequence`, `flags`, `host`, `time`, `process`, `result`, `source`, optional `attributes` |
| Host | `hostname`, `boot_id`, `kernel`, `architecture` |
| Time | `realtime_ns`, `monotonic_ns`, `utc` (RFC 3339 UTC) |
| Process | `pid`, `tgid`, `tid`, `ppid`, `uid`, `gid`, `start_time`, `comm`, `exe`, `argv`, `agent_session_id`, `correlation_id`, `conversation_id`, `tool_call_id` |
| File | `path`, `old_path`, `new_path`, `flags`, `offset`, `length`, `bytes_written`, `bytes_read`, `inode`, `dev`, `mode`, `uid`, `gid`, `mount_type` |
| Image | `path`, `name`, `prot`, `flags` |
| Network | `family`, `protocol`, `local_ip`, `local_port`, `remote_ip`, `remote_port`, `state`, `state_name`, `bytes`, `dns_name` |
| Credential | `old_uid`, `new_uid`, `old_gid`, `new_gid`, `old_caps`, `new_caps` |
| Ptrace | `target_pid`, `request` |
| Result | `errno`, optional `exit_code` |
| Source | `probe`, `probe_id`, `probe_version` |

Event-type normalization:

- `process.create`, `thread.create`, `process.exec`, `process.exit`, `thread.exit`
- `file.open`, `file.create`, `file.read`, `file.write`, `file.rename`, `file.delete`,
  `file.chmod`, `file.chown`, `file.mount`
- `image.elf_exec`, `image.mprotect_exec`, `image.memfd`, `image.module_load`
- `net.connect`, `net.flow_state`, `net.flow_established`, `net.flow_closed`,
  `net.bind`, `net.accept`, `net.udp`, `net.dns_query`
- `credential.change`, `system.ptrace`
- `telemetry.gap` (when a driver-consumed sequence gap is confirmed)

`file.create` is produced from `do_filp_open` with `FMODE_CREATED`, so it covers filesystems that
create files through `atomic_open()` as well as `vfs_create()`. `net.dns_query` is a UDP
send/sendto event whose destination port is 53; it records the destination IP/port, byte count,
and return status (DNS query-name parsing is not implemented).

### Alert envelope (`agentlens.alert.v1`)

```json
{
  "schema": "agentlens.alert.v1",
  "alert_id": "01M9...:temporary_directory_exec",
  "rule_id": "temporary_directory_exec",
  "rule_name": "Temporary-directory execution",
  "rule_version": 1,
  "severity": "high",
  "message": "Process executed an image from a temporary directory",
  "tags": ["temporary_execution"],
  "host": {"hostname": "ubuntu-host", "boot_id": "...", "kernel": "...", "architecture": "x86_64"},
  "time": {"realtime_ns": 0, "monotonic_ns": 0, "utc": "2026-12-14T10:38:30.624639689Z"},
  "process": {
    "pid": 39738,
    "uid": 0,
    "gid": 0,
    "start_time": 13593400000000,
    "comm": "demo-bin",
    "exe": "/tmp/agent-demo/demo-bin",
    "agent_session_id": 1001,
    "correlation_id": 2001,
    "conversation_id": 3001,
    "tool_call_id": 4002
  },
  "event_id": "01M9T23VQ1FKN9HAYCHNE5HPBP",
  "event_type": "process.exec",
  "sequence": 145601,
  "related_event_ids": ["01M9..."]
}
```

### Sequence, gaps, and sampling

- `sequence` is assigned by the driver in event-arrival order and is monotonic across the output.
- Actual driver loss (ring full, slot/build failure) leaves a sequence gap; when all rings are
  drained, `agentlensd` writes a `telemetry.gap` event:
  `gap: {"expected_sequence": N, "received_sequence": M, "missing": M-N}`.
- Filtered events (kernel fast filter) do not allocate a ring sequence. User-space self-events are
  suppressed and user-space file sampling (`file.open`, `file.read`, `file.write`) can omit lines;
  those omissions can appear as sequence jumps in the JSONL without a `telemetry.gap`, and are
  reported in diagnostics. `file.create` is not sampled.

## 6. Linux Host-Security Rule Format

Rules are UTF-8 YAML. A file may contain a top-level `rules` list, a YAML sequence of rules, or a
single rule mapping. The default set is in `config/rules.yaml` (version 1, 9 rules).

```yaml
version: 1
rules:
  - id: credential_escalation_to_root
    name: Credential escalation to root
    description: A non-root process changed its effective credentials to UID 0
    enabled: true
    severity: critical
    version: 1
    match:
      event: credential.change
      where:
        old_uid.not_in: [0]
        new_uid.equals: [0]
    actions:
      - alert
      - tag:
          name: credential_escalation
```

### Rule schema

| Field | Meaning |
| --- | --- |
| `id` | Required unique rule identifier |
| `name`, `description`, `version` | Metadata |
| `enabled` | Defaults to `true` |
| `severity` | `info`, `low`, `medium`, `high`, or `critical` |
| `window` | Sequence window, e.g. `30s`, `5m`, `1h`; default `30s` |
| `match` | Single-event predicate (`event` + optional `where`) |
| `sequence` | Ordered event list; each step has `event` + optional `where` |
| `actions` | `alert`, `log`, `tag: { name: ... }` |

Supported operators under `where`: `equals`, `prefix`, `suffix`, `contains`, `in`, `not_in`,
`exists`, `gt`, `gte`, `lt`, `lte`. Multiple operators under one field are ORed; different fields
are ANDed. IPv4/IPv6 addresses and CIDRs are accepted by `in`/`not_in` on `remote.ip` and
`local.ip`. Wildcards (`*`, `?`) in path fields are rejected.

Supported event names are the normalized names listed in section 5. Common rule fields include:

- Process: `process.pid`, `process.tgid`, `process.tid`, `process.ppid`, `process.uid`,
  `process.gid`, `process.start_time`, `process.comm`, `process.exe`, `process.argv`,
  `agent_session_id`, `correlation_id`, `conversation_id`, `tool_call_id`
- File: `path`, `old_path`, `new_path`, `name`, `flags`, `length`, `offset`, `mode`, `inode`,
  `dev`, `uid`, `gid`, `mount_type`, `bytes`
- Image: `image.path`, `image.name`, `image.prot`, `image.flags`
- Network: `remote.ip`, `remote.port`, `local.ip`, `local.port`, `protocol`, `family`, `state`,
  `network.bytes`, `dns_name`
- Credential/ptrace: `old_uid`, `new_uid`, `old_gid`, `new_gid`, `old_caps`, `new_caps`,
  `target_pid`, `request`

Actions:

- `alert`: write `agentlens.alert.v1` to the alert sink (always retained even if file sampling is
  active).
- `log`: keep the event stream without creating an alert.
- `tag: { name: ... }`: attach a label to alerts.
- `drop`, `suppress`, and `deny`: rejected in this observe-only release; Kprobe is not an
  enforcement boundary.

### Default rules

| Rule ID | Signal | Severity |
| --- | --- | --- |
| `temporary_directory_exec` | `process.exec` under `/tmp/`, `/var/tmp/`, `/dev/shm/` | high |
| `web_server_shell_spawn` | web server process executes a shell within 30s | critical |
| `persistence_configuration_write` | write to cron/systemd/`authorized_keys`/`/etc/ld.so.preload` | high |
| `executable_memory_mapping` | `image.mprotect_exec` | high |
| `unexpected_outbound_connection` | web server connects to public IP | medium |
| `memfd_exec_chain` | `image.memfd` followed by `process.exec` within 30s | high |
| `credential_escalation_to_root` | effective UID changes from non-zero to 0 | critical |
| `ptrace_injection` | `PTRACE_ATTACH`/`PTRACE_SEIZE` | high |
| `kernel_module_load` | `image.module_load` | high |

Rule hot reload behavior is described in Quick Start section 6. The default rules file header
documents all supported event names, fields, operators, and actions.

## 7. Systemd Deployment and Secure Boot

Install artifacts:

```bash
make -C driver
sudo cargo build --release --manifest-path service/Cargo.toml
sudo install -Dm644 driver/agentlens.ko /lib/modules/$(uname -r)/extra/agentlens.ko
sudo depmod -a
sudo install -Dm644 config/agentlens.modules-load.conf /etc/modules-load.d/agentlens.conf
sudo install -Dm755 service/target/release/agentlensd /usr/sbin/agentlensd
sudo install -Dm755 service/target/release/agentlensctl /usr/sbin/agentlensctl
sudo install -Dm644 config/rules.yaml /etc/agentlens/rules.yaml
sudo install -Dm644 config/agentlens.service /etc/systemd/system/agentlensd.service
sudo systemctl daemon-reload
sudo modprobe agentlens
sudo systemctl enable --now agentlensd
sudo systemctl status agentlensd --no-pager
```

The unit in `config/agentlens.service` runs with:

```ini
ExecStart=/usr/sbin/agentlensd \
  --output /var/log/agentlens/events.jsonl \
  --alerts /var/log/agentlens/alerts.jsonl \
  --log /var/log/agentlens/agentlensd.log \
  --rules /etc/agentlens/rules.yaml \
  --file-event-limit 500 \
  --queue-capacity 8192 \
  --agent-socket /run/agentlens/agent.sock
```

`LogsDirectory=agentlens` creates `/var/log/agentlens` (`0750`), and `RuntimeDirectory=agentlens`
creates `/run/agentlens` (`0770`). Append `--journald` to mirror events/alerts into
systemd-journald if desired.

### Secure Boot / MOK

Ubuntu with Secure Boot rejects unsigned out-of-tree modules. The repository includes
`scripts/sign-module.sh` for signing a built module with a MOK key/certificate:

```bash
# One-time MOK key/cert generation (example)
openssl req -new -x509 -newkey rsa:2048 -nodes \
  -keyout MOK.priv -outform DER -out MOK.der \
  -subj "/CN=AgentLensLinux MOK/" -days 3650
sudo mokutil --import MOK.der
# Reboot, enroll the key in the MOK manager, then:
bash scripts/sign-module.sh MOK.priv MOK.der driver/agentlens.ko driver/agentlens.signed.ko
```

A signed module must be built for the exact target kernel release. The current verification VM
does not expose EFI variables (`mokutil --sb-state` reports `EFI variables are not supported`),
so Secure Boot/MOK enrollment remains an environment-specific validation item.

## 8. Verification and Remaining Limits

### Verified in this repository / host session

- Kernel builds:
  - Ubuntu 6.8.0-149-generic headers with GCC 12 (loaded and run on the host)
  - Ubuntu 22.04 GA 5.15.0-208 headers with GCC 11 (compile verified, not live-booted)
- User-space:
  - 25 library unit tests + 2 `agentlensctl` tests + 10 `agentlensd` tests (37 total), all passed
  - `cargo fmt --check` passed
  - `cargo clippy --all-targets -- -D warnings` passed on GNU and musl targets
  - Release builds passed on GNU and `x86_64-unknown-linux-musl`
- Live host verification on Ubuntu 22.04.5 / 6.8.0-149-generic:
  - 30/30 probes active; `/dev/agentlens` owner/mode and exclusive reader behavior checked
  - Controlled events verified for process/thread/exec/exit, file open/create/read/write/rename/
    delete/chmod/chown/mount, ELF/mprotect/memfd/module load, TCP/UDP/bind/accept/flow state,
    IPv4/IPv6 DNS-shaped send, credential changes, and ptrace
  - Default-rule alerts observed for temporary-directory execution, executable memory mapping,
    persistence writes, memfd+exec, credential escalation, ptrace injection, and module load
  - Agent socket: PID mismatch rejected; context IDs appear in events and descendant alerts
  - Kernel fast filter: PID filter, path-prefix filter, event mask, and token bucket verified;
    `filtered`/`rate_limited` counters and diagnostics logging verified
  - Rule hot reload: invalid YAML preserves previous rules; valid reload and SIGHUP reload work
  - Reader reconnect retry was verified by starting `agentlensd` before loading the module
  - Ring-full test with `ring_kib=64`: separate critical/normal drop counters and 84
    `telemetry.gap` records verified
  - Stress burst (~55,881 events in 0.5s): `dropped=0`, no JSON errors, no sequence regression
  - Persistent logs verified under `/var/log/agentlens/` with mode `0600`, directory `0750`;
    live 64 MiB rotation and gzip JSONL backups verified, and rotation unit-tested
  - Optional `--journald` sink verified with `journalctl -t agentlensd`
  - Sanitized, gzip-compressed verification log snapshots are archived in
    `test-logs/2026-12-14/` (53 gzip files, 1,553,533 lines; see
    `test-logs/2026-12-14/MANIFEST.md`). Raw logs remain under `/var/log/agentlens/`.

### Known limits / not yet verified

- Live boot and event validation on Ubuntu 22.04 GA kernel 5.15 (only header compilation was
  verified here).
- Secure Boot/MOK enrollment in an EFI-enabled VM and KASAN/KCSAN/fuzz/lockdep stress campaigns.
- Kprobe observation is not an enforcement mechanism: `deny`, `drop`, and `suppress` rule actions
  are intentionally not implemented.
- `file.create` is derived from `do_filp_open` (`FMODE_CREATED`); `mknod`/`O_TMPFILE` corner cases
  are not separately instrumented.
- `vfs_read` intentionally skips character devices and proc/sysfs/debugfs/tracefs/securityfs/cgroup
  reads to avoid high-frequency noise; real regular-file and block-device reads remain covered.
  `vfs_write` retains procfs/char-device coverage.
- Kernel fast-filter prefixes apply to events that carry a path; events without a path (process,
  credential, ptrace, socket-only) are only filtered by event mask/PID/UID and rate-limited by the
  token bucket.
- DNS events record endpoint/port/bytes/status only; DNS query-name extraction is not implemented.
- Namespace/cgroup/container enrichment, image hashing/signatures, Kafka/HTTP sinks, alert `fsync`,
  and full process exit synthesis are future work.
- The Agent context socket is root/root-group accessible by default (`0660` under `0770`); access
  control is enforced by filesystem permissions plus `SO_PEERCRED` and PID/start-time validation.

## 9. Repository Layout

```text
AgentLensLinux/
|-- driver/
|   |-- agentlens_main.c
|   |-- agentlens_probes.c
|   |-- agentlens_event.c
|   |-- agentlens_ring.c
|   |-- agentlens_context.c
|   |-- agentlens_filter.c
|   |-- agentlens_internal.h
|   |-- include/uapi/agentlens.h
|   `-- Makefile
|-- service/
|   |-- Cargo.toml
|   |-- Cargo.lock
|   `-- src/
|       |-- lib.rs
|       |-- driver.rs
|       |-- model.rs
|       |-- process.rs
|       |-- rules.rs
|       |-- sink.rs
|       `-- bin/
|           |-- agentlensd.rs
|           `-- agentlensctl.rs
|-- config/
|   |-- rules.yaml
|   |-- agentlens.service
|   |-- agentlens.modules-load.conf
|   `-- agentlens.logrotate
|-- scripts/sign-module.sh
|-- test-logs/
|   `-- 2026-12-14/                 # sanitized, gzip-compressed verification logs
|-- docs/
|   |-- IMPLEMENTATION.md
|   |-- CODE_REVIEW.md
|   `-- agentlenslinux-architecture-design.html
`-- .github/workflows/ci.yml
```

## 10. Security Notes

- `/dev/agentlens` is `0600 root:root`; ioctls require `CAP_SYS_ADMIN`.
- Only one read-open may own the event stream; a second read-open receives `-EBUSY`.
- Process identity uses TGID plus the process leader's `start_boottime`, matching
  `/proc/<pid>/stat` at 10 ms resolution; PID reuse cannot inherit old context.
- Agent socket updates validate `SO_PEERCRED` PID, `/proc/<pid>/stat` start time, and the kernel
  re-resolves the live task before publishing the context entry.
- Kernel records use bounded fixed structures; no user content is copied into JSONL except bounded
  process/file/network metadata.
- Log injection is prevented by JSON serialization through `serde_json`.
- Large bursts are absorbed by per-CPU critical/normal rings and bounded sink queues; drops and
  filter counters are visible in stats and diagnostics.
