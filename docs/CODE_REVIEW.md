# AgentLensLinux v2 代码审查与实现验证报告

- 审查日期：2026-12-14
- 审查范围：`driver/`、`service/`、`config/`、`scripts/`、`.github/workflows/ci.yml`、`docs/`
- 实测环境：Ubuntu 22.04.5 LTS x86_64，内核 `6.8.0-149-generic`（GCC 12），Rust/Cargo 1.100.1
- 兼容编译环境：Ubuntu 22.04 GA `5.15.0-208` 内核头文件，GCC 11
- 参考设计：AgentLens Windows 的事件语义、会话/关联 ID 思路；Linux 通用主机安全 JSONL 日志与 YAML 规则格式

## 1. 结论

上一轮审查列出的主要设计差距已经落实到代码并通过宿主机实测：

1. 事件覆盖从 10 类扩展到 25 类事件 / 30 个实际注册探针。
2. 单全局环升级为每 CPU critical/normal 双环，独立丢包计数，并修复跨 CPU 读取时的重排误丢。
3. 内核快速过滤器与全局令牌桶已实现（事件掩码、PID、UID、路径前缀、rate/burst），并在统计和诊断日志中可见。
4. `agent_session_id`、`correlation_id`、`conversation_id`、`tool_call_id` 已通过 Agent UNIX socket 和 ioctl 注入内核上下文，支持子进程继承，并写入事件和告警。
5. 探针健康接口 `AGL_IOC_GET_PROBES` 与 `agentlensctl probes` 已实现，支持唯一探针 ID、真实注册符号、active/result 与主/回退符号标记。
6. 规则热加载已实现（5 秒元数据检查 + SIGHUP），非法 YAML 保留旧规则。
7. 服务断线重连、有界 SinkPool 工作池、可插拔 `Sink` trait、JSONL Sink 与原生 journald Sink 已实现。
8. 驱动在 6.8 与 5.15 头文件下均干净编译；宿主机完成了模块加载、日志持久化、全部事件类型触发、压力与环形队列满测试。

当前剩余未完成项主要是运行环境限制与后续增强：5.15 实机启动验证、Secure Boot/MOK 入 EFI VM 验证、KASAN/KCSAN/fuzz/lockdep 测试、以及当前观察型发布不包含的 `deny/drop/suppress` 强制动作。

## 2. 设计差距落实情况

| 设计需求 | 实现位置 | 当前状态与验证 |
| --- | --- | --- |
| 文件读/创建/删除/重命名/挂载、chmod/chown | `driver/agentlens_probes.c`、`service/src/model.rs` | 已实现并宿主机触发验证；`file.create` 由 `do_filp_open` + `FMODE_CREATED` 产生，覆盖 atomic_open；rename/unlink 在 `security_path_*` 返回时解析路径，避免 `(deleted)`/旧新路径错乱；mount 使用 `path_mount` |
| UDP/DNS/accept/bind、IPv4/IPv6 | `agentlens_probes.c`、`model.rs` | 已实现 TCP v4/v6、UDP v4/v6 connect/sendmsg、bind、accept、flow state；`net.dns_query` 识别端口 53 并记录远端/端口/字节/errno；UDP sendto 的内核 `msg_name` 正确拷贝 |
| memfd、模块加载、凭证变化、ptrace | `agentlens_probes.c` | 已实现 `__x64_sys_memfd_create`、`__x64_sys_finit_module`、`__x64_sys_init_module`、`commit_creds`、`__x64_sys_ptrace`；凭证事件仅在 effective UID/GID/caps 变化时发出，避免普通 exec 噪声 |
| 每 CPU critical/normal 双环及独立统计 | `driver/agentlens_ring.c`、`agentlens.h` | 已实现；`agl_stats` 96 字节含 produced/dropped critical/normal；critical 优先读取但保留 25% buffer 给 normal，避免饥饿；`ring_kib=64` 实测 normal 丢包计数与 84 条 `telemetry.gap` |
| 全局序号与乱序修复 | `driver/agentlens_ring.c`、`service/src/bin/agentlensd.rs` | 序号在目标环锁内分配；丢弃也消耗序号；用户态按序号连续输出，仅在确认驱动所有环已读空后生成 gap，不再丢弃“晚到”的真实事件 |
| 内核快速过滤与令牌桶 | `driver/agentlens_filter.c`、`driver.rs`、`agentlensctl.rs` | 已实现事件掩码、PID、UID、路径前缀（64 条/4096 字节）、全局令牌桶（non-critical）；实测 PID/前缀过滤、rate_limited 计数与诊断日志 |
| 进程上下文与 Agent 上下文 | `driver/agentlens_context.c`、`agentlensd.rs`、`agentlensctl.rs` | RCU 哈希表按 TGID + 进程 leader `start_boottime` 存储，fork 继承；Agent socket 使用 `SO_PEERCRED` + `/proc/<pid>/stat` 启动时间，内核重新解析活进程并校验 10ms tick 区间；事件与告警均输出 4 个上下文 ID |
| 探针健康/替代符号 | `driver/agentlens_probes.c`、`driver.rs`、`agentlensctl.rs` | 30 个唯一 probe ID；`GET_PROBES` 返回 symbol/result/active/flags；unlink/rmdir/rename 支持 `security_path_*` → `vfs_*` 回退，实测 30/30 active |
| 规则热加载与规则格式 | `service/src/rules.rs`、`agentlensd.rs`、`config/rules.yaml` | 5 秒 mtime 检查 + SIGHUP；非法 YAML 保留旧规则；实测 9→10 条热加载、触发测试告警、SIGHUP 恢复 9 条；默认 9 条规则覆盖进程/文件/mprotect/出站/memfd/凭证/ptrace/模块 |
| 服务断线重连 | `agentlensd.rs` | 打开/轮询/读失败后 1 秒重连，保留 SinkPool；实测先启动 daemon 后加载模块时自动重连成功 |
| 工作池与可插拔 Sink | `service/src/sink.rs`、`agentlensd.rs` | `Sink` trait + `JsonlSink` + `JournaldSink` + 有界 `SinkPool`（每 Sink 一个有序写线程，默认队列 8192）；背压与错误上报；退出时输出 delivered/errors/max_pending；journald 已用 `journalctl -t agentlensd` 验证 |
| 日志持久化与 Linux 通用格式 | `sink.rs`、`model.rs`、`rules.rs` | `/var/log/agentlens/{events.jsonl,alerts.jsonl,agentlensd.log}`；`agentlens.event.v1` / `agentlens.alert.v1` JSONL；64 MiB × 10 gzip 轮转；文件 0600、目录 0750；事件/告警字段与上下文 ID 符合通用 Linux 主机安全分组模型 |
| 5.15 兼容 | `driver/*.c` | 修复 5.15 `vfs_rename`/`struct renamedata` 参数、`kernel_cap_t` 兼容、`path_mount`、显式头文件、网络头文件顺序；`5.15.0-208` 头编译通过 |
| CI | `.github/workflows/ci.yml` | 新增 Rust fmt/test/clippy（GNU+musl）/release 构建，以及 5.15 GA 与 6.8 HWE 内核头编译矩阵 |

## 3. 本轮审查发现并修复的关键问题

| 级别 | 问题 | 修复 |
| --- | --- | --- |
| 致命 | 跨 CPU 环首次读取时旧的 50ms/512 条重排策略会提前输出较大序号，随后把其他 CPU 稍后读到的小序号当作 late event 丢弃 | 改为连续序号立即输出；仅当驱动所有环已读空（或达到安全上限）才确认 gap 并写 `telemetry.gap`，不再丢弃真实事件 |
| 致命 | `do_mount` 第二参是用户路径地址而非 `struct path *`，原探针会在挂载时读错内存 | 改探针 `path_mount`，实测记录 `/tmp/agentlens-mnt` + `mount_type=tmpfs` |
| 致命 | 5.15/6.8 的 `vfs_rename` 已使用 `struct renamedata *`；旧条件分支参数位置错误 | 5.12+ 使用 `renamedata`，旧内核回退按 `si/cx/r9`；5.15/6.8 均编译通过 |
| 致命 | `vfs_create` 在 ext4 的 `atomic_open` 路径不触发，`file.create` 覆盖缺失 | 改由 `do_filp_open` 返回 `FMODE_CREATED` 产生 file.create，获得完整挂载感知路径；`/dev/shm` 路径实测正确 |
| 高 | `security_path_unlink/rename` 延迟解析时 dentry 已被 VFS 修改，rename 出现旧新路径相同且带 `(deleted)` | 在 `security_path_*` kretprobe 返回时、VFS 修改前立即 `d_path()`；实测 a.txt→b.txt、unlink 路径准确 |
| 高 | UDP `sendto` 的 `msghdr.msg_name` 是内核栈地址，使用 `copy_from_user_nofault` 导致 DNS 端口 53 未识别 | 改为拷贝内核 `msg_name`，并新增 `udpv6_sendmsg` 探针；IPv4/IPv6 `net.dns_query` 实测正确 |
| 高 | kretprobe 对 `int` 返回值直接转换为 `long`，x86_64 上错误码被零扩展，导致 UDP errno/bytes 异常 | 新增 `agl_kret_int()` 对 32 位返回值符号扩展；IPv6 不可达测试得到 `errno=-101`、`bytes=0` |
| 高 | 上下文表以 `task->start_time` 和每线程键存储，导致同进程线程上下文不一致、Agent 更新只影响 leader | 统一为 TGID + `group_leader->start_boottime`；线程不重复建表，leader 退出清理，内核 ioctl 重新解析活任务 |
| 高 | 上下文 lookup 在非 RCU 区间调用；`commit_creds` 对每次普通 exec 都产生事件 | 修复 RCU 读写；凭证事件只比较 effective UID/GID/caps 的变化 |
| 高 | 单读者打开未拒绝第二个读者；`poll` 未把 `POLLERR/POLLHUP` 传给 daemon 触发重连 | 第二次读打开返回 `-EBUSY`；新增 `PollStatus`，daemon 在 error/hangup 时断线重连 |
| 高 | 令牌桶空闲时间固定截断到 1 秒，burst > rate 时无法回满 | 按 `burst / rate` 计算最大回填时间，实测 rate_limited 与 clear-filter 行为 |
| 高 | 文件读探针被 `/proc/meminfo`、`/proc/<pid>/smaps`、DRM 字符设备高频读淹没（实测 >60k events/s） | `vfs_read` fast path 过滤伪文件系统与字符设备读，保留真实普通文件/块设备与 `vfs_write` 的 proc/char 覆盖；事件率降至约 1k/s |
| 中 | 探针 ID 复用（IPv4/IPv6、unlink/rmdir、UDP/DNS）导致健康信息互相覆盖 | 改为每个实际注册符号唯一 probe ID；增加 primary/fallback flags；30/30 实测 active |
| 中 | 延迟槽池/构建/排队失败未计入 dropped | 新增 `agl_ring_account_drop()`，丢弃路径分配序号并累加对应 critical/normal 丢弃计数 |
| 中 | 普通 `exec` 的凭证噪声、告警缺少 Agent 上下文、输出路径可能冲突 | 过滤无变化凭证；告警 process 增加 4 个上下文 ID；拒绝 output/alerts/log 路径冲突 |

## 4. 实际验证结果

### 4.1 构建与静态门禁

- 5.15 内核头编译：`linux-headers-5.15.0-208-generic` + GCC 11，驱动全部源码编译链接通过。
- 6.8 内核头编译：`linux-headers-6.8.0-149-generic` + GCC 12，驱动全部源码编译链接通过。
- Rust 单元测试：25 个库测试 + 2 个 `agentlensctl` 测试 + 10 个 `agentlensd` 测试，共 37 个全部通过。
- `cargo fmt --check`：通过。
- `cargo clippy --all-targets -- -D warnings`：GNU 与 `x86_64-unknown-linux-musl` 目标均通过。
- release 构建：GNU 与 musl 目标均成功；musl 生成静态 ELF。
- 脱敏测试日志归档：`test-logs/2026-12-14/` 包含 53 个 gzip 压缩日志文件、1,553,533 行，
  JSON 解析 0 错误、口令/令牌/私钥/API Key 扫描 0 命中；原始日志保留在 `/var/log/agentlens/`。

### 4.2 宿主机加载与核心功能

- `insmod driver/agentlens.ko ring_kib=1024` 成功：`30 probes active`；最终 `agentlensctl version` 返回
  `protocol=2 abi=2 hooks=30 events=25`，`agentlensctl probes` 返回 `active=30/30`。
- 最终事件与探针清单：30 个唯一探针全部 active，包括 `security_path_unlink/rmdir/rename`、
  `path_mount`、`udpv6_sendmsg`、`__x64_sys_init_module`、`__x64_sys_execveat`。
- `agentlensd` 以 systemd 临时单元 `agentlensd-local` 运行，日志持久化到
  `/var/log/agentlens/events.jsonl`、`alerts.jsonl`、`agentlensd.log`；文件模式 `0600`，目录 `0750`。
- 日志 JSON 全部可解析；事件包含 `schema/event_id/event_type/sequence/flags/host/time/process/result/source` 及事件专属分组；告警包含 `agentlens.alert.v1`、规则 ID/版本/严重级别/标签/关联事件 ID。
- 受控事件覆盖：
  - `process.create`、`thread.create`、`process.exec`、`process.exit`、`thread.exit`
  - `file.open`、`file.create`、`file.read`、`file.write`、`file.rename`、`file.delete`、`file.chmod`、`file.chown`、`file.mount`
  - `image.elf_exec`、`image.mprotect_exec`、`image.memfd`、`image.module_load`
  - `net.connect`、`net.flow_established`、`net.flow_closed`、`net.bind`、`net.accept`、`net.udp`、`net.dns_query`（IPv4/IPv6）
  - `credential.change`、`system.ptrace`
- 典型实测样本：`file.rename` 输出 `old_path=/tmp/.../a.txt`、`new_path=/tmp/.../b.txt`；`file.create` 在 `/dev/shm` 输出完整路径与权限位 `mode=420`；`file.mount` 输出 `path=/tmp/agentlens-mnt`、`mount_type=tmpfs`；`image.module_load` 输出 `dummy.ko` 路径。
- 默认规则告警实测：`temporary_directory_exec`、`executable_memory_mapping`、`persistence_configuration_write`、`memfd_exec_chain`、`credential_escalation_to_root`、`ptrace_injection`、`kernel_module_load`；`web_server_shell_spawn` 与 `unexpected_outbound_connection` 由单元测试覆盖（本机未运行 nginx 公网连接场景）。

### 4.3 上下文、过滤、热加载、重连与 Sink

- Agent socket：PID 不匹配返回 `{"ok":false,...}`；`UPDATE_PROC_CTX` 后 `SET_AGENT_TAG` 保留
  correlation 2001 并更新 tool_call 4002；文件事件、子进程 `process.create`/`exec` 以及
  `temporary_directory_exec` 告警均携带 `(1001, 2001, 3001, 4002)`。
- 内核过滤：`--pid 999999` 实测 `filtered` 增长且目标路径事件不进入输出；`--prefix /tmp/agl-prefix-test-file`
  实测仅允许匹配前缀事件；`--rate 100 --burst 100` 实测 `rate_limited` 增长并写入
  `agentlensd.log` 的 `kernel fast filter counters`。
- 规则热加载：写入非法 YAML 时日志记录 `rules reload failed; keeping previous rules`；写入 10 条规则后
  `reloaded rules ...: 10 rules`；触发 `test_hot_reload_file_read` 告警；恢复默认规则并 `SIGHUP` 后
  `reloaded rules ...: 9 rules`。
- 断线重连：先启动 daemon（设备不存在）时持续记录 `retrying in 1s: failed to open /dev/agentlens`；
  `insmod` 后 1 秒内自动连接并记录 `connected ... protocol=2`。
- SinkPool：JSONL 事件/告警 Sink 与可选 journald Sink 并发工作；停止时日志记录
  `sink=events delivered=... errors=0 max_pending=...` 等统计。`--journald` 已通过
  `journalctl -t agentlensd` 验证收到 `agentlens.event.v1` JSON。
- 轮转：`RotatingFile` 单元测试验证压缩/恢复逻辑；宿主机最终运行实测在 64 MiB 触发轮转并生成可解压的 `events.jsonl.1.gz`（56,327 条有效 JSONL）。

### 4.4 队列、重排与压力

- `ring_kib=64` 无消费者突发：`produced=1975 consumed=0 dropped=22694`，其中
  `dropped_critical=0`、`dropped_normal=22694`；启动 daemon 后输出 84 条 `telemetry.gap`，无序号倒退。
- 压力测试：0.5 秒内生成 55,881 个驱动事件，全部消费，`dropped=0`、`bad_json=0`、`backwards=0`；
  daemon 约 19 秒内 CPU 791ms、RSS 26.9MB；诊断日志无 `late event` / `sequence gap` / 写失败错误。

## 5. 仍未完成/受限项

| 项目 | 当前状态 | 说明 |
| --- | --- | --- |
| Ubuntu 22.04 GA 5.15 实机启动 | 仅头文件编译验证 | 当前宿主机内核为 6.8.0-149；需在 5.15 VM 中实机跑探针注册与事件触发 |
| Secure Boot / MOK | 已提供 `scripts/sign-module.sh` 与文档 | 当前 VM `mokutil --sb-state` 报 `EFI variables are not supported`，无法完成实际入钥/重启验签 |
| KASAN / KCSAN / lockdep / fuzz | 未运行 | 需专用内核与 fuzz harness；本轮完成了高吞吐和环满压力测试 |
| 强制动作 | 未实现 | `deny`/`drop`/`suppress` 仍被规则校验拒绝；Kprobe 不适合作为可靠强制边界 |
| DNS 查询名解析 | 未实现 | 目前 `net.dns_query` 记录远端 IP/端口 53/字节/返回状态，不解析 DNS 名称 |
| 命名空间/cgroup/容器、镜像哈希/签名 | 未实现 | 当前日志提供进程/文件/网络基础事实字段 |
| Kafka/HTTP Sink、告警 fsync | 未实现 | 已实现 JSONL 与 journald Sink；需要外部传输时可在 `Sink` trait 上扩展 |
| 多线程进程退出聚合 | 未实现 | 主线程退出由 `tid == tgid` 归一化为 `process.exit`；未做全线程集合的延迟合成 |
| 部分 VFS 事件 | 未实现 | link/symlink/xattr/unmount、library_load、TCP 字节计数、process_vm_writev 未加入本轮探针集 |
| `file.create` 边缘路径 | 部分覆盖 | `FMODE_CREATED` 覆盖 open(O_CREAT) 与 atomic_open；mknod/O_TMPFILE 未单独覆盖 |
| 高频读过滤 | 有意设计 | `vfs_read` 过滤 proc/sysfs/debugfs/tracefs/securityfs/cgroup 与字符设备读；`vfs_write` 保留 procfs/字符设备覆盖 |

## 6. 建议后续优先级

1. 在 Ubuntu 22.04 GA 5.15.0 实机 VM 上执行模块加载、30 探针注册与全事件冒烟测试。
2. 在启用 Secure Boot 的 EFI VM 上执行 `scripts/sign-module.sh`、MOK 入钥与重启验签。
3. 建立 KASAN/KCSAN/lockdep/kmemleak 及 ioctl/record 解析 fuzz 流水线。
4. 根据规则需求增加 `suppress` 等用户态日志动作，以及告警 fsync、Kafka/HTTP Sink。
5. 按安全需求扩展 DNS 名称解析、命名空间/cgroup/容器富化、镜像哈希/签名。
