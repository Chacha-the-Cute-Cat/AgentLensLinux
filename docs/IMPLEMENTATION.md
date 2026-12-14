# AgentLensLinux v2 Implementation

This document describes the current protocol/ABI v2 implementation of AgentLensLinux for Ubuntu
22.04 LTS x86_64. Detailed review findings and remaining verification limits are tracked in
[CODE_REVIEW.md](CODE_REVIEW.md) and the local run guide is in [README.md](../README.md).

## 1. Components

### Kernel driver

- Module: `driver/agentlens.ko` (`MODULE_VERSION("0.2.0")`)
- Device: `/dev/agentlens` (`0600`, root)
- Exclusive event-owner read open; a second read open returns `-EBUSY`
- Write-only control clients may open the device for ioctls; all ioctls require `CAP_SYS_ADMIN`
- Protocol/ABI: `2`; 25 event types; 30 Kprobe/Kretprobe registrations; 40-slot probe batch ABI
- Blocking and non-blocking `read()`/`poll()`; driver error/hangup detection in user space
- Per-CPU critical + normal rings (`ring_kib` per ring per possible CPU, 64–65536 KiB each, total
  cap 256 MiB)
- Global sequence assignment under the destination ring lock; dropped events also consume sequence
  numbers; separate `produced_critical/normal` and `dropped_critical/normal` counters
- Critical-first reads with a 25% normal-ring reservation to prevent starvation
- Preallocated deferred event slots (`mempool`) and an ordered bounded Workqueue for `d_path()`
- `security_path_unlink/rmdir/rename` resolved inline before VFS mutates dentry linkage, with
  `vfs_unlink/rmdir/rename` as fallback symbols
- Bounded event builder (768-byte aligned buffer, 1024-byte maximum record)
- Kernel fast filter: event mask, PID, UID, up to 64 path prefixes (4096 bytes), global token bucket
  for non-critical events; visible `filtered`/`rate_limited` counters
- RCU process context table (4096 buckets, 16,384 entries) keyed by TGID + process leader
  `start_boottime`; fork inheritance; live-task validation via PID and start-time bucket
- Probe health snapshot with unique probe IDs, registered symbol name, result, active state, and
  primary/fallback flags

### Kernel source files

```text
driver/
|-- Makefile
|-- agentlens_internal.h
|-- agentlens_main.c
|-- agentlens_probes.c
|-- agentlens_event.c
|-- agentlens_ring.c
|-- agentlens_context.c
|-- agentlens_filter.c
`-- include/uapi/agentlens.h
```

## 2. Implemented Event and Probe Matrix

| Event type | Registered symbol(s) | Source files / notes |
| --- | --- | --- |
| `process.create`, `thread.create` | `wake_up_new_task` | `agentlens_probes.c`; process vs thread by PID == TGID; kernel threads skipped |
| `process.exec` | `__x64_sys_execve`, `__x64_sys_execveat` | Successful exec; bounded path copy |
| `thread.exit` / `process.exit` | `do_exit` | User space normalizes leader exit to `process.exit` |
| `file.open` | `do_filp_open` | Deferred `d_path()` |
| `file.create` | `do_filp_open` with `FMODE_CREATED` | Covers atomic_open and vfs_create filesystems |
| `file.read` | `vfs_read` | Real regular/block files; pseudo-fs and char-device read noise filtered |
| `file.write` | `vfs_write` | Regular/block/char and procfs writes; bytes_written rendered |
| `file.rename` | `security_path_rename` → `vfs_rename` fallback | Paths resolved before VFS mutation |
| `file.delete` | `security_path_unlink`/`security_path_rmdir` → `vfs_unlink`/`vfs_rmdir` fallback | Full mounted path, inode, dev |
| `file.chmod` | `chmod_common` | New mode |
| `file.chown` | `chown_common` | New UID/GID |
| `file.mount` | `path_mount` | Mount target and filesystem type |
| `image.elf_exec` | `load_elf_binary` | Successful ELF load |
| `image.mprotect_exec` | `security_file_mprotect` | File-backed `PROT_EXEC` transition |
| `image.memfd` | `__x64_sys_memfd_create` | Name and flags |
| `image.module_load` | `__x64_sys_finit_module`, `__x64_sys_init_module` | Successful module load |
| `net.connect` | `tcp_v4_connect`, `tcp_v6_connect` | Tuple and errno |
| `net.flow_state` / `net.flow_established` / `net.flow_closed` | `tcp_set_state` | User-space normalization |
| `net.bind` | `inet_bind`, `inet6_bind` | Local tuple |
| `net.accept` | `inet_csk_accept` | Accepted tuple |
| `net.udp` | `ip4_datagram_connect`, `ip6_datagram_connect`, `udp_sendmsg`, `udpv6_sendmsg` | UDP connect and datagram sends |
| `net.dns_query` | `udp_sendmsg`, `udpv6_sendmsg` | Destination port 53; remote IP/port/bytes/errno |
| `credential.change` | `commit_creds` | Only when effective UID/GID or effective caps change |
| `system.ptrace` | `__x64_sys_ptrace` | target PID, request, error status |

`AGL_IOC_GET_PROBES` exposes 30 logical probes (IDs 1–30). The probe flags distinguish primary and
fallback registrations.

## 3. UAPI Summary

- `/dev/agentlens` miscdevice, `0600`
- `AGL_IOC_GET_VERSION` (80 bytes): protocol/ABI, hook count, event count, kernel release
- `AGL_IOC_GET_STATS` (96 bytes): produced/consumed/dropped, bytes, owner active,
  critical/normal produced/dropped, filtered, rate_limited
- `AGL_IOC_GET_PROBES` (3208 bytes): 40-slot probe batch; each info record 80 bytes
- `AGL_IOC_SET_EVENT_MASK` (8 bytes)
- `AGL_IOC_LOAD_FAST_FILTER` (4640 bytes) / `AGL_IOC_CLEAR_FAST_FILTER`
- `AGL_IOC_UPDATE_PROC_CTX` (48 bytes) / `AGL_IOC_SET_AGENT_TAG` (40 bytes)
- Record header 24 bytes; event header 88 bytes; attribute header 8 bytes; 8-byte aligned TLV

## 4. User-Space Service

### Files

- `service/src/driver.rs`: UAPI bindings, size assertions, non-blocking poll/read
- `service/src/model.rs`: binary parsing, normalization, JSONL event/alert/gap serialization
- `service/src/process.rs`: bounded process tracker, `/proc` start-time parsing and enrichment
- `service/src/rules.rs`: YAML rule compiler, match/sequence engine, CIDR/path matching, alerts
- `service/src/sink.rs`: `Sink` trait, `JsonlSink`, `JournaldSink`, `RotatingFile`, bounded
  `SinkPool`
- `service/src/bin/agentlensd.rs`: daemon, reconnect, reorder, hot reload, Agent socket, diagnostics
- `service/src/bin/agentlensctl.rs`: control CLI

### Main-loop behavior

1. Opens `/dev/agentlens` and verifies protocol/ABI 2.
2. Logs probe health (`GET_PROBES`) and connection details.
3. Applies event mask and optional kernel fast filter.
4. Polls with 250 ms timeout; reads 64 KiB batches until `EAGAIN`.
5. Sorts by global sequence; emits contiguous prefixes immediately and confirms a sequence gap only
   after all rings are drained, emitting `telemetry.gap` once per gap.
6. Enriches process data from bounded caches/`/proc`, evaluates rules, writes events/alerts to the
   ordered bounded SinkPool.
7. On device failure, drains pending records and retries every 1 s. On `SIGTERM`/`SIGINT`, drains
   and flushes sinks cleanly. On `SIGHUP`, forces rule reload.
8. Checks driver statistics and rule-file metadata every 5 seconds; logs drop deltas, filter
   counters, sampling totals, and sink errors.

### Agent context socket

- Path: `/run/agentlens/agent.sock` (`0660`, parent `0770`)
- Peer identity: `SO_PEERCRED` via `getsockopt(SO_PEERCRED)`; optional JSON `pid` must match
- Start time: `/proc/<pid>/stat` field 22 converted from 100 Hz USER_HZ ticks to nanoseconds;
  the kernel re-resolves the live TGID and compares 10 ms buckets
- JSON request fields: `pid` (optional), `agent_session_id`, `correlation_id`, `conversation_id`,
  `tool_call_id`
- With `correlation_id`: `AGL_IOC_UPDATE_PROC_CTX`
- Without `correlation_id`: `AGL_IOC_SET_AGENT_TAG` (preserves existing correlation or generates one)
- Response: `{"ok":true,"pid":PID,"start_time":NS}` or `{"ok":false,"error":"..."}`

### SinkPool

- `Sink` trait: `write_line(kind, line)` + `flush()`
- `JsonlSink`: rotating file or stdout/stderr
- `JournaldSink`: native datagram to `/run/systemd/journal/socket` with
  `SYSLOG_IDENTIFIER=agentlensd`, `SYSLOG_FACILITY=4`, `AGENTLENS_RECORD_TYPE=event|alert`
- One ordered writer thread and one bounded `sync_channel` per sink (`--queue-capacity`, default
  8192); backpressure propagates to the reader
- File rotation: 64 MiB active file, 10 gzip backups, mode `0600`, directory `0750`
- Shutdown logs per-sink `delivered`, `errors`, and `max_pending`

## 5. Linux Host-Security Log Format

Events use `agentlens.event.v1`; alerts use `agentlens.alert.v1`; loss notifications use
`event_type: "telemetry.gap"`. All are UTF-8 JSON Lines.

Core event groups: `schema`, `event_id` (ULID), `event_type`, `sequence`, `flags`, `host`,
`time`, `process`, optional event-specific groups (`file`, `image`, `network`, `credential`,
`ptrace`), `result`, `source`, and optional `attributes`.

Process fields include `agent_session_id`, `correlation_id`, `conversation_id`, and
`tool_call_id`. Alert `process` objects include the same context identifiers.

Sampling and sequence notes:

- Kernel-filtered events do not allocate ring sequences.
- User-space sampling applies to `file.open`, `file.read`, and `file.write` (`--file-event-limit`,
  default 500/s; alert-matching events are always written). `file.create` is not sampled.
- Daemon self-events are suppressed in user space.
- Sampling/self-suppression can produce sequence jumps without `telemetry.gap`; actual driver
  loss is reported through `telemetry.gap` after rings drain.

See [README.md](../README.md) and
[docs/agentlenslinux-architecture-design.html](agentlenslinux-architecture-design.html) for
complete event and alert JSON examples.

## 6. Linux Host-Security Rule Format

- UTF-8 YAML, version 1; `config/rules.yaml` contains 9 default rules
- Rule fields: `id`, `name`, `description`, `enabled`, `severity`, `version`, `window`, `match` or
  `sequence`, `actions`
- Predicates: `equals`, `prefix`, `suffix`, `contains`, `in`, `not_in`, `exists`, `gt`, `gte`,
  `lt`, `lte`; fields ANDed, operators under one field ORed; IPv4/IPv6 CIDR supported
- Events: all normalized event names in the event matrix
- Actions: `alert`, `log`, `tag`; `drop`, `suppress`, `deny` rejected
- Hot reload: mtime check every 5 seconds or `SIGHUP`; invalid YAML is rejected and previous rules
  remain active

## 7. Build and Run Commands

```bash
# Build/test
make -C driver
cargo fmt --manifest-path service/Cargo.toml -- --check
cargo test --manifest-path service/Cargo.toml
cargo clippy --manifest-path service/Cargo.toml --all-targets -- -D warnings
cargo build --release --manifest-path service/Cargo.toml

# Static musl
rustup target add x86_64-unknown-linux-musl
cargo clippy --manifest-path service/Cargo.toml --all-targets \
  --target x86_64-unknown-linux-musl -- -D warnings
cargo build --release --target x86_64-unknown-linux-musl \
  --manifest-path service/Cargo.toml

# Load driver (30 probes active)
sudo insmod driver/agentlens.ko ring_kib=1024
sudo dmesg | grep -i agentlens

# Persistent service
sudo install -d -m 0750 -o root -g root /var/log/agentlens
sudo install -d -m 0750 -o root -g root /etc/agentlens
sudo install -m 0640 -o root -g root config/rules.yaml /etc/agentlens/rules.yaml

sudo ./service/target/release/agentlensd \
  --output /var/log/agentlens/events.jsonl \
  --alerts /var/log/agentlens/alerts.jsonl \
  --log /var/log/agentlens/agentlensd.log \
  --rules /etc/agentlens/rules.yaml \
  --file-event-limit 500 \
  --queue-capacity 8192 \
  --agent-socket /run/agentlens/agent.sock

# Control
sudo ./service/target/release/agentlensctl version
sudo ./service/target/release/agentlensctl stats
sudo ./service/target/release/agentlensctl probes
./service/target/release/agentlensctl check-rules config/rules.yaml
sudo ./service/target/release/agentlensctl load-filter --prefix /etc/ --prefix /tmp/
sudo ./service/target/release/agentlensctl clear-filter

# Stop
sudo systemctl stop agentlensd-local 2>/dev/null || pkill -TERM -x agentlensd
sudo rmmod agentlens
```

## 8. Verification Performed

- Kernel builds:
  - Ubuntu 6.8.0-149-generic headers with GCC 12 (loaded/live-tested)
  - Ubuntu 22.04 GA 5.15.0-208 headers with GCC 11 (header compile verified)
- Rust:
  - 37 unit tests passed (25 library, 2 `agentlensctl`, 10 `agentlensd`)
  - `cargo fmt --check`, GNU/musl Clippy with `-D warnings`, GNU/musl release builds passed
- Live Ubuntu 22.04.5 / 6.8.0-149-generic host run:
  - 30/30 probes active; 25 event types exercised; default-rule alerts observed for temporary execution, mprotect, persistence writes, memfd+exec, credential escalation, ptrace, and module load
  - Agent socket `SO_PEERCRED` PID mismatch rejection, update/tag behavior, context propagation,
    and descendant inheritance verified
  - Kernel PID/prefix/mask filters and token bucket verified; filter counters logged
  - Rule hot reload success/failure and SIGHUP verified
  - Reader retry before module load verified
  - Ring-full `ring_kib=64` test produced separate critical/normal drops and 84 `telemetry.gap`
    records; output remained monotonic
  - Stress burst: 55,881 events consumed, `dropped=0`, no JSON errors or backwards sequences
  - Persistent logs verified at `/var/log/agentlens/` with `0600` files and `0750` directory; live 64 MiB rotation/gzip JSONL backups verified
  - Optional `--journald` sink verified with `journalctl -t agentlensd`
  - Sanitized, gzip-compressed verification log snapshots archived under
    `test-logs/2026-12-14/` (53 gzip files, 1,553,533 lines; see
    `test-logs/2026-12-14/MANIFEST.md`). Raw logs remain under `/var/log/agentlens/`.

## 9. Known Limits

- 5.15 live boot/event validation and Secure Boot/MOK enrollment were not possible in the current
  non-EFI verification VM; 5.15 was compile-verified only.
- KASAN/KCSAN/lockdep/kmemleak/fuzz testing requires dedicated instrumented kernels.
- Kprobe is observation-only; rule actions `drop`, `suppress`, and `deny` are not implemented.
- `file.create` is derived from `do_filp_open` (`FMODE_CREATED`); `mknod`/`O_TMPFILE` edge cases
  are not separately instrumented.
- `vfs_read` intentionally excludes pseudo-filesystem regular files and character devices to avoid
  polling noise; `vfs_write` retains procfs and character-device coverage.
- `net.dns_query` records destination endpoint, port 53, byte count, and result; it does not parse
  DNS query names.
- Namespace/cgroup/container enrichment, image hashing/signatures, Kafka/HTTP sinks, alert `fsync`,
  and multi-thread exit aggregation remain future work.
