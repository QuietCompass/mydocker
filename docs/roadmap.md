# mydocker 路线图

本文档规定里程碑顺序和完成门槛。详细设计见 [architecture.md](architecture.md)，
功能契约见 [`features/`](features/)，度量规则见
[evaluation/README.md](../evaluation/README.md)。

允许使用的进度状态为 `Not started`、`In progress`、`Implemented`、`Measured`
和 `Verified`。只有里程碑规定的行为及验收检查全部通过后，才可以标记为
`Verified`；仅有文档并不能验证未来的运行时行为。

## 总览

| 里程碑 | 状态 | 产出 |
| --- | --- | --- |
| M0 仓库初始化 | Verified | 已审计的基线与可度量架构契约 |
| M1 生命周期基础 | Verified | 纯领域模型、状态及 operation 契约 |
| M2 隔离与 cgroup v2 | Verified | rootful 隔离、资源强制执行与 OOM 证据已通过一次性 KVM 验收 |
| M3 守护进程与本地 API | Verified | 精简 provider 的 daemon/API/CLI/launcher/恢复与 rootful 生命周期已验收 |
| M4A 镜像与内容 | Verified | 指定 revision 已通过 OCI 导入/content/unpack 的一次性 KVM 正确性验收；非 Measured |
| M4B 文件系统与 Snapshot | Verified | 指定 revision 已通过真实 OverlayFS/image-to-process 的一次性 KVM 正确性验收；非 Measured |
| M4C Sandbox 网络 | Verified | 指定 revision 已通过六个真实网络场景及独立 cold/warm 调试证据门；非 Measured |
| M5 监督与可靠性 | In progress | `327915b9` 的单节点可靠性已达 Verified，16 项正式场景全部通过。未知仓库及模型代码的完整准入仍开放。 [验收范围](m5-final-327915b.md) |
| M6 性能与发布基线 | Not started | 实测基线与证据驱动的优化 |
| C0 派生 mycluster | Not started | 仅在运行时通过门槛后创建 `mydocker-cluster` 分支 |
| C1 控制面基础 | Not started | API/存储/控制器/代理基础 |
| C2 调度器 | Not started | 资源感知的放置与模拟 |
| C3 协调与幂等性 | Not started | 在重试下实现期望/实际状态收敛 |
| C4 故障恢复 | Not started | Lease、节点故障、重新调度、MTTR |
| C5 集群性能 | Not started | 规模/E2E 基线与受控优化 |

Coding Agent readiness 是跨 M4C–M6 的 workload gate，不是新的 daemon、分支或集群
里程碑：M4C 提供网络强制原语，M5 完成长期 Executor、流/Workspace/安全与恢复契约，
M6 才建立 Agent workload 基线。详见
[Coding Agent 工作负载与执行契约](features/coding-agent-workloads.md)。

M4A/M4B 的 `Verified` 严格绑定 commit
`1531ed4d130803e7fb08240ad3eb4e00da51f1ce` 和 run
`m4ab-1531ed4-20260903t1442z`；它不会自动覆盖后续未验收的 revision、性能或生产
安全性。证据哈希见
[rootful 验收记录](../integration/rootful/README.md#m4am4b-2026-09-03-正式验收记录)。

## M0：仓库初始化

**状态：** Verified（仅限仓库/文档初始化）。M0 未实现或验证任何 2.0 运行时行为。

### 功能目标

- 审计实际的 Legacy 实现，不改变其行为。
- 固定带注释的 Legacy tag，并安全创建 `mydocker-2.0` 工作分支。
- 建立一个根 `AGENTS.md`、入口 README、架构/功能/路线图/Legacy 文档和评测契约。
- 记录真实分支拓扑，而不是虚构 `master` 分支。

### 正确性验收

- 从 `origin/legacy/v1` 确认 CLI、生命周期、namespace、cgroup、rootfs、
  network/IPAM、状态、测试和 Git 事实。
- 将已确认事实与需要隔离宿主机才能验证的场景分开。
- 所有尚未实现的运行时/集群能力保持标记为 Proposed 或 Planned。
- 只创建允许的 12 份核心文档；不创建代码骨架或虚假结果。

### 可靠性验收

- 保留用户/远端历史；不推送、不重写历史，也不改变默认分支。
- 给实际 Legacy commit 打 tag，而不是给无关的空 2.0 根提交打 tag。
- 不执行任何特权 mount、namespace、cgroup、bridge 或 firewall 操作。
- 记录不执行不安全 Legacy 测试体的原因。

### 度量准备

- 定义 cold Sandbox、Container create/start、cold full start、warm restart，
  以及两种生命周期吞吐量边界。
- 分开正确性、集成、失败、压力、benchmark、profiling 和可观测性验证。
- 定义环境/结果清单、比较规则、泄漏检测方法和故障集合。

### 完成条件

- 核心文件存在，相对链接和 Markdown 结构验证通过，且不存在额外骨架、依赖或结果。
- `git diff --check` 和状态审查通过。
- 如实报告安全的 Go 检查；危险的 Legacy 测试继续跳过。
- 在将 M0 标记为 `Verified` 前审查此清单；运行时里程碑保持 `Not started`。

## M1：生命周期基础

**状态：** Verified。纯 Go 领域/协调层、operation/event、rollback 与事务状态边界已由
单元测试、race detector 和静态检查验证；不包含任何宿主机资源实现。

### 功能目标

- 定义最小化的 Sandbox、Container/Attempt、spec/status、resources、generation、
  operation 和 event 模型。
- 固定初始的一对一 Container/Attempt 规则、不可变的 create generation，以及客户端
  生成 operation ID/request-fingerprint 的契约。
- 实现纯状态机和 `create/start/state/kill/delete` 契约。
- 将 argv/environment 保持为结构化数据。
- 加入 operation ID、stage-event 语义、回滚抽象及持久化接口边界，不涉及任何特权
  Linux 行为。

### 正确性验收

- 表驱动测试覆盖 Sandbox 和 Attempt 的每一个合法/非法转换。
- 强制执行单活跃 Attempt 及顺序 Attempt 不变量。
- 重复 operation IDs 和冲突 operations 具有确定性结果。
- exit outcome 字段和 graceful-stop 策略得到表达，且不捏造数据。

### 可靠性验收

- 每项建模的资源获取都有幂等逆操作和逆序回滚测试。
- state/operation 持久化接口明确原子性和 schema 要求。
- 任何代码路径都不得依据裸 PID 或拼接后的命令字符串授权操作。

### 度量准备

- 定义 operation/stage 名称和 monotonic duration 采样点。
- 测试 event 顺序和 operation 关联，但不作性能声明。
- 建立后续生命周期度量所需的场景契约。

### 完成条件

- 领域模型/状态/operation/回滚单元测试通过，且功能/架构契约与代码一致。
- 不引入 namespace、cgroup、daemon、network 或过早优化。

## M2：隔离与 cgroup v2

**状态：** Verified（M2 范围）。宿主机原语、所有权/回滚契约和 provider 边界已实现，
并通过纯单元测试、race detector、静态检查，以及一次性 KVM 来宾机中的真实
namespace/mount/PID 1/cgroup v2/limits/OOM 集成验收。M4+ 文件系统/网络与 M5 的长期
压力、故障矩阵不属于本里程碑的 `Verified` 声明。

### 功能目标

- 实现 rootful UTS/IPC/network/PID/mount namespace 的创建/加入边界。
- 实现 mount propagation、`pivot_root`、`/proc` 和 rootfs mount 原语。
- 实现 cgroup v2 的 process-free Sandbox controller parent、固定 keeper leaf 和
  sibling Attempt leaves，支持 CPU、memory、pids 控制、request/limit 分离及 OOM 证据。

### 当前实现

- `internal/isolation` 通过窄 `Ops` 边界实现 rootful/cgroup-v2/namespace/pidfd
  read-only preflight、专用 helper 中的 namespace creation、锁定 OS thread 的 join/restore、
  pidfd 加 boot ID/start time/cgroup/executable 强身份，以及 private propagation、
  self-bind、`pivot_root`、old-root detach、新 `/proc` 和最小 `/dev` tmpfs 原语。
- `internal/cgroupv2` 只支持 unified cgroup v2，在专用 delegated root 下使用
  deterministic、process-free Sandbox parent，以及固定 `keeper/` 与
  `attempt-<sha256(id)>/` sibling leaves。parent 只启用 controllers、不承载进程；
  manager 提供 keeper 的创建、精确删除、只读 membership/identity confirmation，
  并在 Attempt leaf 强制 `cpu.max`、`memory.max` 和 `pids.max`，读回 effective values、
  membership、current/events 及 `memory.events.local` OOM 证据。
- `cpu.max` period 已固定为 `100000` µs，CPU milli quota 向上取整；为满足
  kernel `1000` µs quota 下限，domain/API 在任何宿主机副作用前拒绝
  `1m`–`9m` CPU limit，`10m` 是最小可执行值。
- `PidsLimit` 缺省值已固定为 `1024`。Sandbox 保留原始 `Resources`，
  immutable `ContainerSpec.Limits`（`ResolvedResourceLimits`）对 CPU/memory unlimited 以及具体 pids
  默认值进行显式 JSON 序列化和 clone；CPU 和 memory requests 只保存调度
  意图，绝不写入 enforcement controllers。
- cgroup manager 使用 `HostProbe` page size 验证 `memory.max` 向上页对齐的
  canonical effective readback，上层返回/持久 effective 值，不强行宣称非对齐
  请求值原样存在。
- `AttachProcess` 与 keeper confirmation 在 membership read 前后各验证一次
  strong process evidence，并要求 PID 保持一致；它们只读确认目标 leaf membership，
  对退出、PID reuse 或二次验证失败均失败关闭，绝不在捕获 cgroup-bound
  ProcessHandle 后写 `cgroup.procs` 迁移进程；
  后续真实 launcher 必须先把 helper 创建在目标 cgroup，再捕获 receipt。
- `internal/ownership`、state/lifecycle checkpoint、receipt adoption、failure rollback 和
  `internal/provider` 契约已表达每个宿主机副作用的所有者证据、原子阶段
  进度、转移与精确逆操作。
- Linux provider operation 必须先持久化无副作用 intent，随后每个事务最多确认一个
  acquisition receipt；Start 的 `attach_cgroup`、`release_start_gate` 和
  `observe_process` checkpoint 不可跳过。

### M2/M3 process profile 边界

- M2 固定 identity/gate/provider 契约：Attempt init 是 PID namespace 内 PID 1，
  是长期存活且不执行 `exec` 的 wrapper；`KindInitProcess` receipt 永远绑定该
  wrapper 的稳定 executable，不创建随 workload `exec` 变化的 receipt。
- M3 负责实现并编排具体 wrapper。start gate 释放后由 wrapper `fork`/`exec`
  workload child；wrapper 负责 descendant reaping、workload exit/OOM evidence
  关联，以及在作用时验证 child identity 后进行信号转发。
- PID 1 wrapper 先只完成 PID/mount identity readiness；daemon 分别持久化 init、PID 和
  mount receipts 后才发出一次性 rootfs prepare 指令。`RootfsRequest` 必须携带三项
  同 owner evidence；cgroup attachment evidence 必须绑定精确 Attempt cgroup 与 init
  receipts，rootfs receipt 与该 attachment 均确认后才允许释放 gate。
- Sandbox namespace keeper 直接位于固定 `keeper/` leaf，Attempt wrapper 与
  workload descendants 位于 sibling Attempt leaf。M2 的纯原语测试不等同于
  已运行 M3 launcher 或真实 PID 1/cgroup 集成场景。

### 当前验证与边界

- 已验证：fake `Ops`、fake/临时 cgroup filesystem（包括空 parent、keeper/Attempt
  siblings、只读双重身份 membership 与精确 leaf-to-parent cleanup）、状态/生命周期
  事务和 provider 契约的普通单元测试、race detector 与 `go vet`。
- 已验证：2026-08-25 在专用 Ubuntu 24.04 KVM 来宾机（Linux
  `6.8.0-137-generic`、unified cgroup v2、`cpu memory pids` controllers）中，双重
  opt-in 和全部 read-only preflight 通过后，真实运行 `unshare`/namespace、
  self-bind/`pivot_root`、PID 1/`/proc`、keeper/Attempt sibling membership、
  `cpu.max`/`memory.max`/`pids.max` 读回、`memory.events.local` OOM 归因及
  leaf-to-parent cleanup。完整命令与边界见
  [rootful 验收记录](../integration/rootful/README.md)。
- 未运行且不属于 M2 完成门：特权故障注入全矩阵、长期压力与 hostile-workload
  安全测试；它们分别进入 M5 和后续执行安全 profile 工作。

### 正确性验收

- 隔离宿主机测试验证预期的 namespace 共享/分离及 `/proc` 视图。
- CPU quota、memory limit/OOM、pids limit 和 cgroup membership 场景通过。
- 无效资源 spec、未验证的 namespace handles 和不受支持的宿主机，都必须在工作负载
  启动前失败。

### 可靠性验收

- 每个 namespace/mount/cgroup 阶段的失败都会回滚已拥有资源。
- 清理按 Attempt/keeper leaves 到 Sandbox parent 的顺序逐个执行，保持幂等且
  禁止递归，并拒绝掩盖处于 populated/busy/unknown 状态的宿主机资源。
- 前置检查阻止在不合适的普通宿主机上运行特权测试。

### 度量准备

- 按已定义边界发出 namespace/mount/cgroup 阶段事件。
- 定义每个 Sandbox/Attempt 的资源清单和开销观测方法。
- 建立基线前，不为追求速度而调整 kernel/resource 设置。

### 完成条件

- 单元测试和隔离集成测试在有记录的 cgroup v2 宿主机上通过。
- 不存在 cgroup v1 兼容路径；记录限制条件和 kernel matrix。

## M3：守护进程与本地 API

**状态：** Verified（M3 精简 provider 范围）。纯 Go、注入 provider、版本化公共 API
与生产 Linux launcher 已组成；非特权完整生命周期套件和一次性 KVM 中的真实 rootful
lifecycle/daemon restart/OOM 套件均通过。共享 prepared-rootfs 是被明确验收的 M3
边界，不是尚未实现的 per-Attempt snapshot。

### 功能目标

- 实现 `mydockerd`、版本化 UDS API、CLI 客户端、持久元数据、operations、
  events/logs 及守护进程协调。
- 让守护进程成为后台生命周期的权威组件。
- 使用显式的精简 provider，在 M1/M2 原语之上实现初始 Sandbox/Attempt 编排：
  预先准备的测试 rootfs、`network=none`/loopback，以及由守护进程启动、用于持有
  Sandbox namespaces、直接位于固定 keeper leaf 的最小 keeper；同时实现长期不
  `exec` 的 Attempt init wrapper（PID namespace 内 PID 1），由其在 start gate
  释放后 `fork`/`exec` workload child，并负责 reap、exit/OOM 关联和经验证的信号
  转发。`KindInitProcess` receipt 始终绑定 wrapper executable。M3 不声称具备 M4A/M4B 的
  image/snapshot 路径或 M4C 的 veth 路径，
  也不声称具备 M5 的可重连 supervisor。
- 为这个具名的精简 provider 加入首个可通过公共 API 运行的评测工具和生命周期基线
  定义（不是优化）。

### 当前实现

- `internal/state.FileStore` 已为 schema/CAS、Sandbox/Container/Attempt、operation、
  rollback 和事件提供独占锁与原子持久边界，并覆盖 close/reopen、
  失败注入和不确定 commit 恢复测试。
- FileStore schema v3 已实现确定性的 count-based retention 与旧 event 计时语义迁移：active operation 永不淘汰；
  最近 `1024` 个终态 operation 保留完整响应，更早记录转换为防 ID 复用的 tombstone；
  最近 `8192` 个 event 构成连续 suffix，过旧或超前的非空 cursor 返回版本化 `resume_gap`。
  完整 identity+tombstone 总数默认最多 `65536`，状态 envelope 最多 `64 MiB`；达到上限
  在副作用前以 `resource_exhausted` 失败关闭。小限额可注入测试，策略不依赖 wall clock。
- `internal/engine`、shim 协议、精简 isolation/cgroup provider 和 owner-bound artifact
  已实现创建、启动、kill、停止、删除、反向 rollback 和 daemon restart
  reconciliation 编排。全量 recovery 只在 UDS 绑定前运行；上线后的终态 watcher
  将自然退出投影为持久 outcome，独立 kill-deadline watcher 只扫描 active Kill，
  使已持久 escalation deadline 不依赖客户端再次请求且不向在线对象写回旧全局快照。
- `api/runtime/v1`、HTTP/JSON UDS server、`pkg/client` 和 JSON CLI 已实现严格
  version/error/request-ID/operation-ID 契约，包括 Sandbox/Container 生命周期、
  operation 查询、事件 resume 和绑定 Container/Attempt 身份的 log cursor。
- events 保留资源与 operation 关联，log frames 绑定精确的 Container/Attempt
  身份；`mydocker-eval` 只经公共 API 运行，
  已实现 cold/warm prepared-rootfs 场景、调用方单调 span、daemon stage-event
  关联、失败后清理尝试、环境快照及持久 JSONL 原始证据。
- Sandbox hostname、DNS 和 `network=none/loopback` 已有 typed validation/provider/fake
  契约；一次性 KVM 套件还验证了 workload 实际读取 hostname/托管
  `/etc/resolv.conf`，以及 loopback 配置的内核 readback。
- 默认关闭的 [M3 rootful 一次性主机套件](../integration/rootful/README.md) 已组合
  production daemon/launcher/shim、公共 UDS client、none/PID1/exit、loopback/DNS/limits、
  daemon reopen/SIGTERM、固定内存压力/OOM attribution 和资源清理场景。普通安全
  gate/race、带 tag 的编译/vet，以及 2026-08-25 的一次性 Ubuntu 24.04 KVM 特权
  lifecycle 均通过；最终复跑直接使用 `newProductionServer`，未保留诊断 service 包装。

### 已验证边界与后续工作

- 生产 `LinuxShimLauncher` 的 cgroup-at-fork/pidfd、namespace reattach、
  UTS/none/loopback、deferred-rootfs ACK、DNS 绑定、跨 pivot artifact descriptor、
  keeper/init readiness、作用时 inspect/remove/signal 和 daemon reopen 组合，已由真实
  rootful 场景覆盖；非特权注入测试继续负责异常阶段和并发窗口。
- M3 的 prepared-rootfs catalog 目前只把 opaque ID 映射到一个受信但共享的目录；它不
  创建每 Attempt snapshot，也没有证明并发/连续 Attempt 之间写入隔离。签入的 M3
  场景必须如实记录 `not-created-prepared-rootfs-shared`，不能将其作为 M4B snapshot
  性能或正确性证据。
- M3 workload 尚无 UID/GID、capability、`no_new_privs`、seccomp 或 LSM profile；root
  workload 与 init wrapper 同处宿主 user namespace，跨 pivot artifact descriptor 不是
  hostile-workload 安全边界。在执行安全 profile 落地前仅允许受信测试 workload。
- operation/event 的无界增长已由固定窗口、tombstone、原子 compaction 和显式 gap
  消除；但达到 `65536` identity 或 `64 MiB` envelope 后尚无在线 rollover/归档/迁移
  流程。当前会安全拒绝新 intent，而不是无限增长；仍不得据此声称长期生产可用。
- 验收环境使用受控、可销毁 KVM 来宾机，Linux `6.8.0-137-generic`、Go `1.22.2`、
  unified cgroup v2；三场景结束后专用 cgroup root 无 child/member，工作根无残留
  mount 或 shim 进程。该单一 kernel matrix 足以关闭 M3 门，但不代表跨发行版、跨 kernel
  或长期运行已由 M5 验证。

### 正确性验收

- API 版本/错误/幂等性测试及 CLI 退出状态测试通过。
- CLI 退出后，后台工作负载继续正确运行，且守护进程/minimal keeper 拥有精简
  生命周期。
- Attempt wrapper 在 gated start 前后保持同一 strong executable identity；workload
  child 的退出、OOM 与信号结果经 wrapper 关联，不通过改写 init receipt 表达。
- 生命周期 operations 和状态查询与持久/观测 generations 一致。
- 结构化 logs/events 保留资源与 operation 的关联。

### 可靠性验收

- 守护进程在精简 provider 每个持久阶段重启时都能安全协调。M5 之前，对于重启前正在
  运行的工作负载，可以安全检测，并在当前 phase 上显式标记 `unknown` condition。
  `stopped` 要求确认进程不存在并遵守 outcome 策略；此阶段尚不声称能无缝重连
  supervisor。
- 部分请求或重复请求不会造成副作用重复。
- 原子元数据测试覆盖写入失败和无效 schema。
- retention 测试覆盖 exact replay window、过期 ID、active intent、容量拒绝、event gap、
  FileStore v1/v2→v3 与 event-v2 计时语义迁移、oversized 文件，以及 checksum 正确但
  retention binding 被篡改的文件。

### 度量准备

- 评测工具记录调用方 spans、阶段事件、环境、失败及原始 samples。
- 建立带 `prepared-rootfs+loopback` 标签、可执行的 cold/warm 场景定义；不得与
  M4A–M4C 完整路径直接比较。
- 为 Proposed 的低基数指标加入 label-cardinality 测试。

### 完成条件

- 首个非特权生命周期测试套件和隔离特权生命周期测试套件通过。
- 可复现的基线流程存在；不作性能提升声明。
- 文档说明哪些完整 Ready/Created 资源仍推迟到 M4A–M4C/M5。

## M4A：镜像与内容

**状态：** Verified（仅限 commit `1531ed4d130803e7fb08240ad3eb4e00da51f1ce`
的正确性范围）。Linux/sha256 OCI Image Layout 的本地导入、content store、
tar/tar+gzip layer unpack、持久 Image/reference/operation、公共 API/CLI 和 evaluator
证据链已通过非特权 race/故障测试，并在 2026-09-03 的全新一次性 KVM
中通过真实存储正确性门。该 run 的 cold/warm image-import 原始记录均通过 harness
baseline eligibility 门，但每个场景只有一个正式样本，尚未建立稳定、可重复的
M4A 性能 baseline，所以不是 `Measured`。证据位置见
[正式验收记录](../integration/rootful/README.md#m4am4b-2026-09-03-正式验收记录)。

### 当前实现

- `internal/content` 使用 owner-bound directory descriptor、流式 digest/size 校验、
  `RENAME_NOREPLACE`、文件及目录同步发布不可变 blob；并发相同 digest 只保留一个完整对象。
- `internal/unpack` 按 manifest 顺序应用安全 tar/tar+gzip、whiteout/opaque、symlink/
  hardlink 和 mode/owner 语义；DiffID 与递归 ChainID 必须一致，不同压缩表示必须重新
  解码证明 DiffID 后才能复用相同 chain。
- `internal/image` 只从 daemon 配置的 opaque OCI Layout catalog 读取来源，最后以一次
  state 事务发布 available Image 与 operation 结果；reference、删除保护、exact replay、
  active import recovery 和 schema-v4 migration 已有测试。不存在的 reference 删除会
  固化为 `image_reference` target 的持久 `noop`，不会在重试时跟随后来创建的映射。
- M4A 私有存储子目录在创建和 EEXIST 重开后都同步父目录；旧 file schema 拒绝 M4A
  词汇偷渡，StorageM4A profile 只允许可恢复的 active import，delete 必须原子终态。
- UDS v1、`pkg/client`、JSON CLI 实现 `ImportImage`、`EnsureImage`、`GetImage`、
  `ListImages`、`RemoveImage`。`EnsureImage` 返回 path-free storage inventory：压缩
  descriptor 的 logical/unique bytes，以及 final-chain unique-inode 的 apparent/
  allocated bytes 和 inode 数。
- `mydocker-eval` 的 schema-v2 image-import 场景保留调用方 span、daemon 单调阶段、
  immutable 输入和权威 inventory，并计算声明为 compressed-descriptor basis 的
  `content_dedup_ratio`。raw-v5 还保存 daemon 观测的 image root 与 OCI layout storage
  provenance；只有该 provenance 缺失、无效或未覆盖当前 layout 等资格条件不满足时，
  才会被标为 baseline-ineligible。初始样本资格不等于可重复性能基线。

### 功能目标

- 实现 OCI Image Layout 导入、manifest/config/layer digest 校验、
  content-addressable blob store 和版本化镜像元数据。
- 按 manifest 声明的顺序实现 layer unpack，并将可变镜像引用解析为
  一个不可变 digest 后再持久化执行身份。
- 实现 `ImportImage`、`EnsureImage`、`GetImage`、`ListImages` 和 `RemoveImage`
  的最小本地契约，使用预加载 OCI Image Layout 完成首个可运行路径。

### 正确性验收

- 正确 OCI layout 可导入，错误、缺失或 digest 不匹配的 blob 在进入
  snapshot 路径前被明确拒绝。
- 相同 digest 的重复导入和 `EnsureImage` 重试不重复写入内容或生成不一致的元数据；
  get/list/remove 遵守稳定查询、引用保护和显式删除契约。
- layer 顺序、whiteout 输入和路径安全检查有自动化测试覆盖。

### 可靠性验收

- 导入、digest 校验、blob 提交和 layer unpack 的每个失败阶段都有
  逆序回滚与崩溃恢复覆盖。
- 临时内容和版本化元数据采用原子提交；守护进程重启后只协调
  经过 digest 与所有者验证的本地内容。
- 删除受引用的 content/layer 必须失败或按明确的延迟回收策略处理。

### 度量准备

- 记录 `image_import_duration`、`digest_verification_duration`、
  `layer_unpack_duration`、`content_dedup_ratio` 和 `unpacked_disk_usage`。
- 区分 content/layer 缺失与已存在的 cold/warm 路径，并保留原始样本和
  输入 OCI layout 的 digest/环境清单。

### 完成条件

- OCI Image Layout 能经由 digest 校验、内容存储和 layer unpack 形成
  M4B 可消费的本地输入，正确性/失败测试通过。
- benchmark 场景保留原始数据和环境清单，但尚不作为发布性能声明。
- Registry pull 可以后续增强；Dockerfile build、container commit 和 push 不属于
  mydocker 2.0 的完成条件。

## M4B：文件系统与 Snapshot

**状态：** Verified（仅限 commit `1531ed4d130803e7fb08240ad3eb4e00da51f1ce`
的正确性范围）。纯 Go、临时文件系统与注入 host-ops 的正确性、回滚和恢复测试
已覆盖；2026-09-03 的全新一次性 KVM 又通过真实 OverlayFS mount、镜像
workload 与 image-to-process 正确性门，并封存通过各自资格门的 lifecycle/filesystem
原始记录。每个场景只有一个正式样本，尚未建立稳定、可重复的 filesystem 性能
baseline，因此不是 `Measured` 或生产可用声明。

### 当前实现

- `internal/snapshot` 将 M4A 验证过的 chain 作为 immutable lower，为每个 Attempt
  原子发布独享 upper/work、schema-v1 owner 元数据和结构化 mount spec。
- `internal/mount` 在 mount syscall 前持久化 owner intent，只接受单一受管 OverlayFS
  rootfs，并用 `/proc/self/mountinfo` 校验 source/type/options；busy/unknown 时不使用
  lazy unmount，也不删除可能仍暴露数据的目录。
- `internal/bundle` 合并已验证 image config 与结构化 Container process，使用 checksum、
  Attempt owner 和 no-replace rename 原子发布 schema-v1 bundle；当前尚无 UID/GID 切换，
  因而非空 image `User` 会失败关闭而不会被忽略。
- engine/API 要求 `image_digest` 与 M3 `rootfs` 恰选其一；镜像缺失或未发布会在生命周期
  intent 前失败。镜像路径依次持久化 snapshot、overlay、gated init、PID/mount namespace、
  bundle 与 Attempt 内 rootfs receipt；最终 bundle 绑定实际 namespace receipt，并在
  rootfs 准备和 workload gate 释放前复核。
- daemon 按 image、snapshot、mount、bundle、engine 的依赖顺序恢复；未知或所有权不足的
  目录/mount 只报告并失败关闭。首版没有通用 nested mounts、volume 或 secrets。

### 功能目标

- 以 M4A 经验证的 unpacked layers 为输入，实现每个 Attempt 的
  OverlayFS snapshot 和单一 rootfs mount；通用嵌套挂载留给后续扩展。
- 实现 mount manager 与 bundle builder，产生供低层 runtime 消费的
  rootfs/bundle，而不让 runtime 解析镜像。
- 实现版本化 snapshot/mount 元数据、引用与 daemon restart recovery。

### 正确性验收

- bundle/path、snapshot 所有权、OverlayFS lower/upper/work/merged 约束和
  mount 验证在受控环境中通过。
- 每个 Attempt 获得独立可写层，共享的不可变 layers 不被容器写入修改。
- 已验证 digest 到 rootfs、bundle 再到运行时输入的关联可追溯。

### 可靠性验收

- snapshot prepare、mount、bundle persistence 和 teardown 的每个失败阶段
  都有逆序回滚与重启协调覆盖。
- unmount 失败不能通过暴露的宿主机 mount 导致递归删除；状态保留为
  可诊断且可重试。
- 守护进程重启后只协调经过所有者、digest 和 mount identity 验证的资源。

### 度量准备

- 记录 `snapshot_prepare_duration`、`overlay_mount_duration` 和
  `bundle_prepare_duration`，不将它们隐式合并为单一启动数字。
- 实现 copy-versus-OverlayFS、cold/warm snapshot、allocated/apparent disk usage
  以及 native/OverlayFS 工作负载场景。
- 建立 cold/warm 启动 benchmark 输入和 content/unpack/snapshot/page-cache 定义。

### 完成条件

- 镜像到 rootfs/snapshot/bundle 的最小路径可通过公共生命周期 API 启动
  workload，正确性、回滚和恢复测试通过。
- 文件系统 benchmark 保留原始数据与环境清单，但尚不作为发布性能声明。

## M4C：Sandbox 网络

**状态：** Verified（仅限 commit `3dabc377a70dfc147e58ddac9a1b7ce05b47d84c` 的正确性范围）。
2026-09-07 的独立 correctness/evaluation KVM 门与证据封存均通过；六个真实子场景无 skip，
cold/warm raw-v8 均为非 baseline 调试证据。完整 hash 见
[M4C 正式记录](../integration/rootful/README.md#m4c-2026-09-07-正式验收记录)。不是 `Measured`
或 hostile-workload 安全声明，也不自动覆盖后续 M5 修改。

### 当前实现

- 公共 API/domain 分离 `control_port_mappings`、`preview_port_mappings` 与
  `egress_allowlist`，拒绝含糊的历史 `port_mappings` 权限语义。
- FileStore schema v8 持久精确策略与 network allocation。v1–v5 可迁移为无
  bridge allocation；v6/v7 只有在不含旧 generic mapping 或新策略字段时才可迁移，
  避免隐式授权升级。
- `internal/network` 已实现不可变 catalog、并发分配、owner/dependency-bound receipt、
  类型化 rtnetlink 和 nftables Linux `HostOps`；它不组装 shell 命令。
- 生产 `mydockerd --network-config` 安全加载 schema-v1 operator catalog，在 UDS
  绑定前完成 preflight/reconcile；control/preview 的地址权限与精确 protocol/host-port
  权限必须成对配置；bridge、forwarding/IPv6 sysctl 由 operator 预先管理。
- slim launcher 仅在重新验证 owner/process/cgroup/namespace receipt 后向网络动作提供
  短生命、`CLOEXEC` 的 network namespace FD；清理与恢复按精确 host identity
  失败关闭，tombstoned allocation 只能依据 receipt/Sandbox intent/namespace 证据重建权限。
- 默认关闭的 production rootful 组合套件与 `mydocker-eval` schema-v5/raw-v8
  cold/warm network-lifecycle 场景已实现，并在上述 revision 产生正式通过证据。
- 同一 FileStore 内的 publication 冲突原子拒绝，但当前没有跨 daemon crash 的宿主
  listener lease；operator 必须分配专用且已确认空闲的 publish 地址/端口。

### 功能目标

- 实现由 keeper 持有的 Sandbox network namespace、veth/bridge、本地并发 IPAM、
  routes、DNS inputs，以及分离的 control/preview publication 与 default-deny egress。
- 将网络所有权、持久化状态、生命周期回滚及 daemon recovery 集成。
- 为 Coding Agent 场景区分 host-private Executor control endpoint、显式 preview port 与
  outbound egress attachment；mydocker 只负责 L3/L4 强制和防绕过，域名/L7/secret
  proxy 由外部 Gateway 持有。

### 正确性验收

- netns、IP uniqueness、route、DNS 和 control/preview/egress 行为测试在受控环境中通过。
- 顺序 Attempts 保持 Sandbox 网络身份。
- 并发 IPAM 请求具有唯一性和幂等性。
- 默认拒绝 egress、未授权 private/link-local/metadata 目标、control/preview 端口隔离与
  endpoint 撤销行为均有测试。

### 可靠性验收

- 每个 network/IPAM/link/route/firewall 失败阶段都有逆序回滚覆盖。
- 原子 IPAM/network 状态能承受注入的写入/崩溃故障。
- 守护进程重启后只协调经过所有者验证的本地网络资源。

### 度量准备

- 实现 Sandbox 网络建立、并发配置和清理观测。
- 建立网络 cold/warm 定义，并与 M4A/M4B 的 content、snapshot 缓存状态分开。

### 完成条件

- 正确性/失败测试套件通过，网络场景保留原始数据和环境清单。
- 不加入多节点 VXLAN 或集群网络。

## M5：监督与可靠性

**冻结版本 `327915b9` 的节点监督、故障恢复和资源泄漏压力门为 Verified。** 有界隔离、Workspace 与数据流逐项留有原件。两次独立百轮和一次实际超过一小时的慢读均通过。完整工作负载准入的剩余条件列在报告末尾。 [同版裁定与原件](m5-final-327915b.md)

### 历次验收记录

上一版 `b652ce0e` 修复 FileStore 响应丢失后的 OOM 终态核对后，固定 Executor 与子命令的隔离、六项进程与持久化故障、四项端口与 Workspace 场景，以及两项压测都取得同版原件。完整引用域与不受信工作负载准入仍待验证。[上一版 M5 验收](m5-final-b652ce0.md)

2026-12-01，顺序生命周期压力门在 `63177d02` 的受限本地 KVM 通过。
32 次 prepared-rootfs Attempt 已完成并清理。随后 `07a15994` 在同上限通过 100 次
Attempt、14 次重开检查及 303 个终态 operation 的独立核对。独立的公开 OCI Executor 门在
`f95e3a36` 成功启动 actor 和 daemon、导入 OCI 镜像并创建 Sandbox，随后
Container Create 失败。空 AppArmor namespace 与策略首次加载的检查已修复并
通过定向测试。在 `660b75e4` 的独立复验中，原始 PID1 已创建，首次握手收到 EOF。
`2cfcbb3b` 记录了 PID1 设置控制管道写入期限失败。修复后，`9be33be6` 已取得 PID1 回执，
完成快照和 overlay，Create 在 bundle 阶段失败。后续 `1d2528ea` 的 bundle 与 rootfs 元数据已完成。`cf53a7af` 的原始 PID1 在准备执行器文件时返回 `invalid argument`。`7469a81d` 已完成文件与 spool 挂载和根文件系统切换。`9ea9094` 已通过 DNS，公开 Create 在重读私有 devpts 挂载表时失败。修复后，`88562fa8` 的公开 Create 与 11 类资源核验通过，Start 在释放启动门后因打开 cgroup 路径返回 ENOENT 而失败。
12 月 3 日，`e786d47f` 首次公开 Start 成功，返回 Running 和已验证进程身份。读取应用就绪日志时，配额日志接口缺少可核验的 wrapper 摘要。随后 `e47015c1` 成功读取公开就绪日志，SIGTERM 后 Wait 返回退出码 0。R14 的 Delete 拒绝了测试镜像创建的输出目录名。修正后的 `70a77945` 已清理应用输出，并在原 actor journal 中记录十项私有资源的回收。R15 的公开 Delete 在最后回收 Attempt cgroup 时收到不支持该操作的错误。R16 在 `77508f12` 改为核对原父、子 cgroup 身份和此前的十项回收记录，公开生命周期首次完整通过，11 项原资源在 Delete 后均已确认缺席。独立的稳定 Workspace 源门在 `bac6377c` 通过。
R17 的 `3302a04e` 收到应用退出码 0，但 Delete 核对原 PID1 身份时失败。
原盘未记录任何一项资源已释放。R18 在 `4bc3e36c` 上通过完整公开流程，
修复后的 actor 确认原 PID1 已退出，11 项资源全部回收。30 秒 Attempt 时限的 R1 在终态记录失败，
R2 捕获 SIGKILL 后在 Delete 失败。R3 在 `873ede72` 上走通完整时限流程，原 supervisor 和公开 Wait
均记录 SIGKILL，stdout 保留 163 字节、状态为 `unsealed`，Delete 后 11 项资源均确认缺席。[时限 R3 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-attempt-deadline-r3.json)
公开 OOM 在 `72aaff6b` 的 128 MiB Attempt 中取得原进程的 SIGKILL 和内核 OOM kill 计数。公开 Wait 返回 `oom=true`，删除后 11 项资源均确认缺席。来宾测试退出 0，原驱动因存储与公开响应的版本字段比较错误退出 1，同包更正审计退出 0。[OOM R2 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-oom-r2.json)

双盘 I/O 首轮在挂载预检阶段失败。R2 通过预检，在 Create 阶段查明数据盘上的 shim 缺少执行位，已修正测试副本的权限。[R2 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-io-r2.json)
R3 在 `9865a8b0` 核实了六类来源和两盘的四项 I/O 限额，Running 时重开、Stop、Wait 和 Delete 均成功。随后 Sandbox 已删除，daemon 重开时无法核验原 Attempt cgroup 的缺席。[R3 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-io-r3.json)
R4 在 `85ae337c` 通过无 Workspace 的公开 Executor 双盘 I/O 验收。删除后重开的 daemon 核实原 cgroup 缺席，FileStore 保留原 Create 的 12 份收据与逐项匹配的 Delete 释放记录。[R4 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-io-r4.json)
公开 OCI 的同 boot Running 重连在 `9865a8b0` 通过。原应用在重开后继续运行，收到 SIGTERM 后退出 0，Delete 后 11 项原资源全部确认缺席。[重连原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-reconnect-r4.json)
已退役 Attempt 的原历史与公开重放在 `3ee8e280` 的真实来宾重启门通过。
12 月 2 日，`1b30ff73` 在同一来宾 boot 中两次真实杀死并重启 daemon。两次原 workload 自然退出 23，原资源经核实已清理。另在 `10fab2bb` 的真实双 boot 中，
旧 keeper、init 和 workload 句柄全部拒认，原终态缺席时保留身份未知和原 reservation。
在 `9ea9094` 上重验的原始日志收尾四个场景全部通过，五个 Attempt 产生三份有效结束记录。
`88562fa8` 的输出配额门也通过，两路输出共享 128 KiB 上限，写入 16 MiB 后仍可完整核对保留量、丢弃量及停止重开后的记录。
公开 OCI 的真实 daemon SIGKILL 在 `9865a8b0` 通过。原应用与 11 份收据跨 daemon 进程保持一致，Stop、Wait 和 Delete 均成功。[崩溃原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-oscrash-r1.json)

`e4971b87` 已验证固定慢消费者在丢弃超额输出后仍可取消、重放和按原游标读取，两条输出均有 EOF。同一候选的命令级时限 R4 已确认 5 秒到期的命令收到 SIGKILL，另一命令自然退出 37，两者结束后原 Attempt 继续运行。该候选的八轮连续慢读已在同一 Attempt 通过，保全了 17 个进程、输出与 cgroup 检查点。[八轮原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-stress-r6.json) [命令时限原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-command-deadline-r4.json) [单命令原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-r6.json)
同一候选的前台 PTY、resize 重放、后台 pipe 与公开会话关闭已通过。[交互原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-interactive-r4.json)
带 Workspace 的双盘 R5 在原 init 释放后停止。R6 在 `06d4272b` 完成七类来源、双盘限额、卸载后原文件读回与租约退役；重开后十二项原释放记录均匹配，独立 Workspace project 也已回收。[R6 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-workspace-io-r6.json) [R5 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-workspace-io-r5.json)
同一候选的两次独立 Attempt 也通过了读写转只读验收。第一次原子替换文件，第二次从同一 Workspace 读回新文件；两个 Attempt 各自的 11 项资源都已回收。来宾通过，修正配额诊断字段读法后，同包复核通过，原校验器的失败记录已保留。[跨 Attempt 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-workspace-retry-r1.json)
在 `06d4272b` 上，公开 OCI Attempt 带可写 Workspace 运行期间重启来宾，第二次启动拒认四个旧进程句柄。原 daemon 在开放管理接口前拒绝接管，原租约、所有权记录和 70 字节文件仍可核对。该项验证了身份失效时的拒绝接管和数据保留，工作负载自动续跑与遗留资源回收仍无此项证据。[跨重启原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-workspace-crossboot-r3.json)
[本轮命令、结果和原件](m5-reacceptance-20261023.md#2026-12-01-验收)

2026-10-23 源码恢复和重新验收以[当前记录](m5-reacceptance-20261023.md)为准；
下方指定 revision 的结论不自动适用于恢复候选。

**状态：** In progress。首个固定 `restricted-v1` 增量的 API/domain、FileStore v9、
bundle v2/config 绑定、固定策略与实际 bootstrap/exec 已在
`17a09bbadb523578553baae2789bf1c0a96562f7` 通过非特权门及完整固定安全 VM 套件，
见 [正式记录](../integration/rootful/README.md#m5-restricted-v1-2026-09-07-正式验收记录)。
capability discovery、bounded Attempt wait、bounded event watch 与 raw-output completion 已实现；原始日志完成
增量已在 `72221d97` 的全新 KVM 通过四个场景、清理、严格 gate 和封存，见
[正式记录](../integration/rootful/README.md#m5-log-completion-2026-09-08-正式验收记录)。
私有 devpts 和 snapshot/mount 根权限修复已在 `e67a4a3` 的全新 KVM 通过并封存，见
[正式记录](../integration/rootful/README.md#m5-private-devpts-2026-09-07-正式验收记录)。
Workspace ext4 持久源在 `4f7f4cf` 的独立 KVM 完成三个真实场景及封存，见
[正式记录](../integration/rootful/README.md#m5-workspace-source-2026-09-08-正式验收记录)；
源后端范围不包含公共 API 或挂载。后续 `ba232f64de2ac5a59b010fe5b6618a12212b4361`
已在新 KVM 完成公共 API、namespace pin、RW/RO mount、跨 Attempt 保留、daemon 重开
和最终清理的三个真实场景并封存，见
[挂载正式记录](../integration/rootful/README.md#m5-workspace-attachment-2026-09-08-正式验收记录)。
原 Attempt 的同 boot 监督重连在 `fd7808fd` 的 fresh KVM 完成两个顺序 Attempt、
自然 exit 23、原身份/日志保留及清理，见
[重连正式记录](../integration/rootful/README.md#m5-supervisor-reconnect-2026-09-08-正式验收记录)。
其 daemon 重开是同一测试进程内的实例重建；OS 进程 crash、reboot 与长期压力仍待验证。
输出配额在 `715fee8b` 的新 KVM 通过两个二进制输出/共享配额截断场景、Stopped
重开和最终清理，独立 gate、正常停机与封存均通过，见
[配额正式记录](../integration/rootful/README.md#m5-output-quota-2026-09-08-正式验收记录)。
此门不覆盖 Running 重连、nil legacy、OS crash、reboot 或长期压力。
后续开发树为已接通的 quota 只读端点补齐独立能力声明，并提供保持原 cursor、
显式 retention gap 和取消语义的 `events.watch`；它不等于实时原始输出 follow。
本工作树的 [Attempt 执行时限](features/attempt-wall-time.md)已在 `db5c7c8` 的
全新 KVM 通过三个 prepared-rootfs 正确性场景、原结果重开、独立证据门与清理并封存，
见[正式记录](../integration/rootful/README.md#m5-attempt-wall-time-2026-09-08-正式验收记录)。
该 prepared-rootfs 时限增量为 Verified。公开 OCI 的 30 秒 Attempt 时限也已在
`873ede72` 通过。Workspace、OS crash/reboot 与时限的组合及长期压力仍待覆盖。
M5 总体仍为 In progress，M6 仍须等待完整 M5 正确性与可靠性门闭合。
其余安全、流/PTY、Workspace quota/fault/reboot、长期监督与恢复、压力及 Agent 组合门仍待
完成；首个增量完成不等于本 milestone 或完整 Agent 执行能力目标完成。

开发树新增公共 `managed-oci-io-v1` 的四轴策略、原 FD 全量来源准入、immutable
IOIntent 与 shim 独立封门，以及 same-epoch 只读恢复和原 cgroup 最后释放。受影响包
和末轮兼容修正的组合普通验证已完成；双盘四轴公共原生 R1 已运行，
在 Create 的 DNS runtime 跨 mount namespace 原件校验处失败，未执行 I/O 写入。
第二轮公共 I/O 仍在 host mount inventory 校验处失败，未生成 IOIntent。
持久会话原生 R1 的私有 `/dev` 准备失败保留；修复后的 R2 已在 `cde69297`
通过同 E 下两个固定 pipe/PTY 命令、resize、EOF/关闭和原挂载树恢复。
这些组件结果不包含任意命令树或完整公共存储准入。restricted-v1 的
foreign FD/SCM 引用域仍未关闭，
不能把受管路径覆盖等同 hostile I/O 不可绕过或完整 M5 通过。细节见
[I/O 限制](features/io-limits.md)。

2026-10-30 后续组件门已有新证据：固定命令树正例 `c818d1f` 的原生/清理/driver
均通过；固定 E/A/C quota `c74b6eb` 的原生 Retire 已独立校验通过，但原外层
driver 的身份/版本谓词失败保持原样。公共 I/O 基本生命周期 `8ebdd013` 已通过
原生和独立证据复核；`68b3a136` 的 daemon-off 与 Stopped-reopen 终态路径均已
独立复核通过，前者原外层失败保留，后者原生/清理/外层均 0。
A-loss R1 与修复后 `c6f8a3cd` 的 A+E-loss R3 已通过限定故障安全门，保留 Unknown
和原四层非零退出，不宣称正常清理。外部 Executor 公共准入、完整引用域和 M5 完成门
仍未完成。
详见[重新验收记录](m5-reacceptance-20261023.md)及对应功能文档。

### 功能目标

- 用每个 Sandbox 一个、可重连的 shim/supervisor 及最终 namespace-keeper 拓扑，
  替换/扩展 M3 minimal keeper。
- 使用 pidfd 或经过验证的后备身份，持久化 exit outcome，并让守护进程
  与 supervisors 重连。
- 完成崩溃一致的协调和有主孤儿资源清理。
- 固定 Coding Agent 首版为“一个长期 Sandbox Executor 对应一个 active Attempt”，
  不放宽现有单 active Attempt 不变量；Gateway 只能通过版本化 API 使用它。
- 增加 capability discovery、durable wait/watch、可重连 stream、EOF/gap/truncation、
  output quota、stdin/PTY/resize/signal 和显式 cancel 的契约；命令级协议可先由 Executor
  提供，不能把 schema 占位或 HTTP 断线描述成已实现行为。
- 定义独立 Workspace 资源和 hostile-code execution profile；Workspace 不复用 Attempt
  upperdir，安全门覆盖 UID/GID、capability、`no_new_privs`、seccomp/LSM、devices/mount
  及 disk/inode/FD/I/O/wall-time/output 限制。

### 正确性验收

- exit code、signal、OOM、log stream 和 process identity 测试通过。
- 重连会保留当前 Attempt 和顺序历史。
- PID reuse/unowned process 测试证明不会意外发信号或收养进程。
- pipe/PTY、stdin EOF、resize、后台服务加后续前台命令、stream cursor/EOF，以及
  transport disconnect/command deadline/turn cancel/session close 的区别均通过测试。
- Workspace 的 mount、跨 Executor retry 保留、rootfs 隔离和最终清理，以及 hostile
  resource exhaustion/host-path/socket/network escape 测试通过。

### 可靠性验收

- 守护进程、supervisor 和用户进程崩溃矩阵通过。
- 每个 setup/teardown/persistence 失败都具有确定性的恢复行为。
- 长期/重复生命周期压力测试能区分有界缓存与持续泄漏。
- 高输出、慢消费者、断线重连、cancel race 和 output quota 场景保持内存/磁盘有界，
  仍可取消且不会把 gap 或 runtime loss 伪装成成功。

### 度量准备

- 记录每个 Sandbox 的 supervisor 开销及恢复阶段时长。
- 实现故障矩阵和资源清单趋势采集。
- 同时定义恢复正确性和时长；绝不单独报告 MTTR。
- 为 cold Executor readiness、warm command、time-to-first-output、stream reconnect、
  terminal/cancel convergence 和 output spool 建立逻辑边界；不预填目标数值。

### 完成条件

- 故障矩阵、重启恢复和资源泄漏压力测试在有记录的环境中达到 Verified，且不存在
  无法解释的、经所有者验证的残留资源。
- [Coding Agent 工作负载与执行契约](features/coding-agent-workloads.md)中的安全、流、
  Workspace 和恢复门均有证据后，才可称为适合执行模型生成代码；这不等于多租户、
  E2B/OpenHands 兼容或生产 SLO 声明。

## M6：性能与发布基线

**状态：** Not started。

### 功能目标

- 建立稳定的 benchmark 环境和节点本地发布基线。
- 度量启动/生命周期、文件系统及内存/资源开销场景。
- 度量 Agent Executor readiness、warm command、首个输出、重连、取消、workspace I/O
  与受控端口路径；Gateway 的日志/token 压缩另属中间层评测。
- 对一个已观测瓶颈进行 profiling，实现一项受控优化，并重复完全相同的 benchmark。
- 只有正确性/可靠性门槛通过后，才生成明确的发布基线 tag。

### 正确性验收

- 所有场景在优化前后都通过语义检查。
- 不得为获得好看的数值而让行为、清理或故障处理退化。

### 可靠性验收

- 压力/故障/重启测试套件在候选 commit 上通过。
- 原始结果包含失败、重试、清理和环境元数据。

### 度量准备

- 固定机器、kernel、Go/build、镜像 digest、存储/网络、工作负载、并发度、
  samples、warm-up 和 profiling 状态。
- 保留原始结果与摘要结果，并记录比较资格和限制。

### 完成条件

- 可复现基线达到 Measured。
- 至少一个瓶颈得到 profile 证据支持。
- 在可比条件下重新运行一项受控优化；如实记录其结果，包括无提升或退化的结果，
  不捏造百分比。
- 发布基线 tag 标识供未来集群使用且已验证的 runtime/API。

## C0：派生 mycluster（`mydocker-cluster` 分支）

**状态：** Not started；该分支不存在。

### 功能目标

从满足下述任一分支创建门槛的明确 `mydocker-2.0` tag 或 commit 派生集群项目。

### 分支创建门槛

C0 有两条可审查的进入路径：

1. **发布门槛：** M6 的发布基线和受控优化验收全部通过。
2. **等效 alpha 门槛：** 经明确、留档的审查批准，并且同一候选
   commit 同时提供以下证据：
   - Sandbox/Attempt 生命周期在公共 API 上稳定，状态转换、清理和单活跃
     Attempt 不变量有自动化测试；
   - 受支持 Linux 环境上的 namespace 和 cgroup v2 最小路径可用，前置检查与
     资源限制测试通过；
   - M4A 的 image/content、M4B 的 snapshot/rootfs 和 M4C 的 Sandbox network
     最小路径可组合启动 workload；
   - 本地 API 已版本化，agent 所需操作可全部经由 API/`pkg/client`
     完成；
   - daemon restart recovery 和 operation 幂等性有自动化测试，重复请求不会
     创建重复的活跃 workload；
   - 已建立可复现的节点本地 baseline，保留候选 commit、场景版本、环境
     清单、原始结果和失败。

等效 alpha 门槛不要求先完成 M6 的 profiling 或最终性能优化。它只允许派生
集群分支，不会将未完成的 M5/M6 自动标记为 `Verified`，也不支持发布性能声明。

### 正确性验收

- Sandbox/Attempt 生命周期和版本化本地 API 稳定且有文档记录。
- Agent 访问可以完全通过 API/`pkg/client` 边界实现。

### 可靠性验收

- 守护进程重启恢复和 operation 幂等性有自动化测试覆盖。
- supervisor/协调行为足够稳定，可以支持 at-least-once Assignment。

### 度量准备

- 存在节点本地基线，且未来每次集群运行都能记录其 runtime 基础 commit。
- Trace/correlation context 跨越未来 agent/本地 API 边界。

### 完成条件

- 发布门槛或上述全部等效 alpha 门槛已在候选 commit 上审查并留档；
  只有此后才能创建 `mydocker-cluster`。

## C1：控制面基础

**状态：** Not started。

### 功能目标

实现集群 API 服务端、基于 etcd 的持久状态、controller、agent、
Node/Task/Assignment 模型和关联上下文。使用 etcd 的事务/watch/lease 边界，
不自研 Raft，也不复刻完整 Kubernetes API/对象。

### 正确性验收

对期望/实际 generations 和本地 Sandbox/Attempt 映射进行端到端测试。

### 可靠性验收

controller/agent 重启和重复投递可以保持状态，且不绕过 `mydockerd`。

### 度量准备

对 Submit、persist、Assignment delivery、agent reconcile、本地 API 以及
controller-observed 边界插桩记录。

### 完成条件

一个小型真实节点流程和一个确定性模拟流程都能在固定 runtime 基础 commits 的条件下
收敛。

## C2：调度器

**状态：** Not started。

### 功能目标

实现 resource request 计量、eligibility、Spread、Bin-Packing 以及确定性模拟器。

### 正确性验收

记录的输入能够生成有效且确定性的放置结果，并拒绝资源不足的节点。

### 可靠性验收

过期的 Node/Task generations 和并发调度具有明确的重试行为。

### 度量准备

为 10、100 和 500 个模拟节点的配置实现 scheduler queue/execution
throughput/latency 和 utilization 场景，但不把场景名称当作结果。

### 完成条件

策略正确性通过，模拟器保真度有明确边界，且原始调度基线数据可复现。

## C3：协调与幂等性

**状态：** Not started。

### 功能目标

实现期望/实际状态协调、at-least-once Assignment、稳定的 operation identity、
状态收敛及重试处理。

### 正确性验收

重复、丢失、延迟和乱序的 requests/statuses 能收敛到最新 generation，且不会产生
重复的存活工作负载。

### 可靠性验收

agent/controller 重启后从持久状态恢复协调。

### 度量准备

记录协调吞吐量、重试负载、收敛延迟、重复量及不一致状态持续时间。

### 完成条件

确定性故障/重试测试套件跨控制面和本地 API 边界通过。

## C4：故障恢复

**状态：** Not started。

### 功能目标

实现心跳、Lease、节点故障检测、隔离策略、重新调度及 controller 恢复。

### 正确性验收

故障/分区/恢复状态机可以阻止隐蔽的重复所有权，并准确报告 Task 结果。

### 可靠性验收

agent 崩溃、controller 重启、RPC 丢失/延迟/重复以及节点分区等故障场景，能按记录的
策略收敛。

### 度量准备

分别度量故障检测、重新调度、节点本地替换启动和 controller 观测，以及总恢复时间（MTTR）。

### 完成条件

故障测试通过，在声明的模拟与真实节点范围内，重复/不一致状态有明确边界，且恢复
结果可复现。

## C5：集群性能

**状态：** Not started。

### 功能目标

建立 scheduler、reconciliation 和 E2E 规模基线；对一个已观测瓶颈进行 profile；
实施并重新度量一项受控优化。

### 正确性验收

在每个实测规模下，placement、lifecycle 和状态收敛都保持正确。

### 可靠性验收

故障行为和恢复保持在实测场景声明的语义范围内；失败/重复工作保留在原始结果中。

### 度量准备

固定 cluster/runtime commits、模拟或真实拓扑、存储/网络设置、到达/资源分布、
samples 及 trace/profiling 状态。

### 完成条件

可复现的调度和 E2E 基线、阶段分解、profile 证据、一项受控优化
结果及限制，均达到 Measured 并完成审查。

## 下一里程碑

M2/M3、指定 revision 的 M4A/M4B 与 M4C 均已闭合各自正确性门；均未达到 M6 的
`Measured` 基线。下一阶段是 M5 的安全执行、流与交互、独立 Workspace、长期监督和
故障/压力验收；按独立增量实现并在最终候选上重新验证。集群工作仍须等待 C0 门。
