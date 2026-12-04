# Sandbox 与 Container Attempt 生命周期

## 状态

**M3 Verified（精简 provider 范围）；M4A/M4B 在指定 revision 上已通过正式正确性验收；
M4C 在指定 revision 达到 Verified（正确性范围）。** M1 已验证纯领域对象/FSM、一对一与单活跃 Attempt 不变量、结构化
进程参数、强身份验证端口、operation 幂等性、event、rollback、事务状态边界和两阶段
生命周期协调器。M3 已实现版本化 UDS API、持久 engine/provider 编排、daemon recovery、
`network=none/loopback`、hostname/DNS、共享 prepared-rootfs catalog 及 cold/warm 评测工具；
非特权完整控制面测试已覆盖 API 到重启恢复，2026-08-25 的
[rootful 套件](../../integration/rootful/README.md)又通过真实 namespace/cgroup/process、
daemon reopen、signal、exit 与 OOM 生命周期。M4B 已把 per-Attempt snapshot、单一
OverlayFS root、versioned bundle 与 image-backed create 接入同一 lifecycle/receipt/
rollback 边界；commit `1531ed4d130803e7fb08240ad3eb4e00da51f1ce` 已在 run
`m4ab-1531ed4-20260903t1442z` 通过 M4A/M4B 一次性 KVM 正确性验收。M4C 又把
schema-v8 network allocation、六阶段 setup、五个逆操作及恢复接入 Sandbox lifecycle，
并在 `3dabc37` 的独立 fresh KVM rootful/evaluation 门通过并封存。本状态不覆盖
`Measured`、M5 长期可靠性、
hostile-workload 安全或生产可用性。

### M5 Workspace 内部状态与独占租约子切片

M5 任务计划中的 **C1-state/lease** 已实现内部 domain、operation、ownership、state 和
lifecycle 协调契约；这里的 C1 不是 roadmap 中未来集群分支的 C1。当前没有 Workspace
公共 API、capability，也尚未接入 engine 的实际 mount/namespace-pin 编排；以下纯事务、
迁移和注入 readback 测试不能记作真实内核 Workspace 验收或完整 M5 完成。

一个 Sandbox 最多拥有一个独立 Workspace，创建时固定非零 numeric UID/GID；它不借用
Attempt snapshot/upper/work。Workspace 经过 creating、ready、deleting；Ready 需要原
create owner 绑定的完整 source authority。source 的持久摘要包含完整 ext4 UUID、三个
目录的 inode/generation 和数值身份；不把跨 boot 可变的 st_dev/mount ID 放进稳定身份。
目录内容允许变化，数据不随 Attempt 删除或 Sandbox Stop 隐式擦除。Sandbox Remove 必须
先显式完成 Workspace 删除。

Container 的可选 Workspace 输入只允许 image-backed、显式 restricted Attempt，且必须与
Workspace 的 Sandbox、UID/GID 一致。RW 和 RO 都占用唯一 attachment lease，目标固定
`/workspace`；reservation 与原 CreateContainer fingerprint/create owner 在同一事务持久化。
独立 CAS journal 记录 reserved、attached、release-pending、released，以及副作用开始标志、
pin/mount receipts 和精确 absence proof。v12 将权限和效果分开：先提交绑定原 create owner、
Attempt、boot、host/target mount namespace、原 init/mount-namespace receipt 完整摘要及
固定 pin scope 的 `PinIntent`，再由 backend 实际创建和读回 pin。只有其 receipt 已持久化，
才可提交绑定 source、原 rootfs receipt、实际 root/target 身份与固定 `/workspace` 模式的
`MountIntent`；成功 mount receipt 又是独立提交。Linux profile 校验原 checkpoint receipts，
但其摘要不能推导出 namespace/boot/path 的真实状态；backend 必须另外验证这些字段间的
关系和实际内核读回。纯模型 profile 的注入事实不构成此证明。

部分创建或未知状态继续占用；Stopped 或普通
missing-PID 错误不能释放 lease。Container Created/Running 需要 attached 证据，最终删除及失败创建
封口需要持久 released；这些条件也在整图提交与 reopen 时检查。原 create 进入 rollback 后，
迟到的副作用开始、pin 或 mount acquisition 回调被拒绝。真实 RO mount flag、namespace pin
和最终卸载读回仍由后续接线负责。

清理先提交绑定 active operation、原 owner/Attempt、CAS revision 及 acquisition 高水位的
`CleanupIntent`：仅原 create 的 `StageRollback` 加持久 cause，或同 Attempt 的 active delete
可获得此权威。之后依次独立提交 `MountAbsent`、`PinAbsent`、released，不能将 mount absence
和解除 pin 合并成一次持久提交。丢失 receipt 的读回仅能通过显式 `RediscoverWorkspaceAttachment`
补充已授权的事实，不能新增 intent、改变清理高水位或在 mount absence 后补 acquisition。
PinIntent 已持久但尚未创建 pin 的失败可用真实 pin 库存/引用关闭证明完成；只有从未提交
MountIntent 的路径才允许 `never_authorized`，该分支明确不声称观察过 mount table。
真实 mount absence、完整 pin 库存、独立 source 身份验证、helper/FD 关闭均由 backend 负责。
跨 boot 也必须新读回这些事实；若 MountAbsent 已在前一 boot 持久化，PinAbsent 可显式绑定
其完整摘要并携带新 boot 的观察，不改写旧证明、不回填旧 boot。普通 ENOENT、摘要字符串、
失去 namespace 访问或 reboot 本身都不能单独成为完整清理证明。

Workspace 删除在同一事务检查无占用 lease、持久 deleting intent，再向 backend 发出绑定
原 create owner、删除 operation、CAS revision 和 source digest 的 authority。仅匹配该
authority 的 typed source/staging absence proof 可以在该 operation 仍是精确 active authority 时
移除元数据；元数据移除和 operation 终结必须在同一事务完成。失败或取消的 Workspace
create 使用原 operation 的显式 rollback，保留首次 cause；未确认 source 可保持未知，
Prepare 已成功但 Confirm 未提交时可绑定已知 source。未证明完整清理前保持 deleting，
不会用新 Delete 绕过 active create；完成后原 create 精确重试返回原失败结果。

FileStore v11 增加独立、有序、非 null 的 `workspaces` 和 `workspace_attachments` 集合；
当前 v12 增加可选 `kernel` journal，含完整、严格 JSON 的 intent/absence 对象。
v1–v10 先校验旧 checksum/vocabulary，再迁移为空集合；v11 的旧 checksum、lease bytes 与
BindingDigest 保留，拒绝 `kernel`（包括 null）和新 intent receipt vocabulary。旧未开始副作用的
reservation 可在原 create 下显式进入 v12；旧 `effects_started=true` 且无 kernel authority 的
lease 保持占用并返回明确 unknown，不自动迁移成 never-authorized，不伪造 pin receipt。
旧 released 历史仍可读取。新字段的显式 null、嵌入的 Workspace
operation/receipt 和 canonical replay slot 也不能混入旧版本。旧 nil 输入的 fingerprint、
create binding、opaque replay 与 snapshot v1/v2 契约保留。已释放 lease journal 保留其清理
证明，不由 operation retention 猜测或重建 absence；缺失、错配与同 ID 新 owner 不被收养。
历史 create/delete/rollback response 仍绑定原 operation、target 与对应 fingerprint/owner，
即使资源已删除也不能回放另一个合法 Workspace；同 ID 新创建不会改写旧回放结果。

## 目的

本设计解决的核心是将 **workload 级运行环境** 与 **单次执行实例** 的身份、资源所有权和生命周期明确分离。

当前 Docker / OCI 模型主要以 **Container** 作为运行时边界。对于单 Container 工作负载，这种模型简单且有效；但当一个 workload 需要跨多次执行保持稳定环境，或者由多个协作 Container、Pod、VM / MicroVM 共同组成时，仅以 Container 为中心会同时承载“运行环境”和“实际执行”两种不同生命周期。

### 当前 Docker 模型及其边界

Docker 已经提供 Namespace、Network 和 Cgroup 的组合能力。例如可以通过：

```text
--network=container:<id>
--ipc=container:<id>
--pid=container:<id>
--cgroup-parent=<parent>
```

让 Container 加入另一个 Container 的部分 Namespace，或者将多个 Container 放到共同的父 Cgroup 下。Docker 也支持独立的 user-defined Network：多个 Container 可以连接到同一个 Network，而 Network 本身拥有独立生命周期。

这些能力分别解决了共享或互联问题，但没有形成统一的 workload execution environment：

```text
Container B
    │
    └── join Container A's Namespace
```

这种模式下，共享 Namespace 的引用和生命周期仍可能依赖某个具体 Container；而：

```text
          Docker Network
          /            \
Container A          Container B
  NetNS A              NetNS B
  IP A                 IP B
```

解决的是“多个独立 Container 如何通信”，并不意味着它们共享同一个 Network Namespace、IP identity、IPC/UTS 或统一的 workload 生命周期。

因此 Docker 已经证明了底层共享能力本身并不是问题，真正缺少的是：

> **一个不依赖任意业务 Container、能够独立拥有共享运行环境并具有自身生命周期的上层资源。**

### Kubernetes 已经存在这一实际需求

Kubernetes 的 Pod 是这一需求最直接的现实例子。Pod 在 CRI 层首先通过 `RunPodSandbox` 建立 `PodSandbox`，然后再在其中创建业务 Container。Pod 内 Container 可以共享 Pod 的网络命名空间、IP 和端口空间，而业务 Container 可以独立退出和重新创建。

```text
RunPodSandbox()
      ↓
  PodSandbox
    /      \
  app     sidecar
```

因此，Kubernetes 已经明确区分：

```text
Pod execution environment lifetime
                 >
individual container execution lifetime
```

在当前常见的 Kubernetes + containerd + runc 路径中，containerd 默认 `podsandbox` controller 仍可通过一个特殊的 pause container 承载 PodSandbox：

```text
             PodSandbox
                 │
          pause container
         ┌───────────────┐
         │ shared env    │
         └───────────────┘
            /        \
          app       sidecar
```

pause container 几乎不承担业务工作，它的重要作用之一就是让 Pod 级共享环境不依赖某一个业务 Container 的生命周期。这不是 Kubernetes 缺少 Sandbox；恰恰相反，Kubernetes/CRI 早已有 `PodSandbox`，而 pause container 反映的是传统通用 Container Runtime 对这种上层 execution environment 缺少直接的一等表示。

containerd 2.x 已将 Sandbox Service 提升为 stable，并支持由 runtime shim 原生管理 Sandbox 生命周期；默认 `podsandbox` controller 仍是 pause-based 实现之一。这使 Pod、VM 和其他 multi-container environment 可以共享统一的 Sandbox 抽象，而不要求所有 runtime 都把 Sandbox 硬编码成特殊 Container。

### VM / Kata / MicroVM 场景进一步放大生命周期差异

对于 Kata Containers、Firecracker 或其他 VM-based runtime，运行环境可能天然表现为：

```text
Sandbox
└── MicroVM
    ├── Container A
    └── Container B
```

VM 通常先于业务 Container 创建，并晚于业务 Container 销毁：

```text
Create VM
   ↓
Create / restart containers
   ↓
Delete containers
   ↓
Destroy VM
```

如果 runtime 只有 Container 生命周期，就需要把 VM 创建、复用、恢复和销毁逻辑塞进某个 Container 的操作中。Sandbox 提供独立生命周期后，VM / shared environment 可以自然成为 Sandbox 的实现，而业务执行只是其中的成员。

### Container Attempt 的设计目的

Sandbox 解决“执行环境生命周期”之后，还需要区分 **稳定的 API / workload 身份** 与 **某一次具体的内核执行实例**。

传统 Container 对象往往同时承载配置和运行状态；当 workload 经历创建失败、退出、retry、daemon recovery 或重新执行时，如果所有执行都覆盖同一个运行时记录，就容易混淆：

- 当前进程属于哪一次执行；
- exit/signal/OOM outcome 属于哪一次执行；
- 遗留 PID、Mount、Cgroup 是否属于当前执行；
- transport retry 与真正的 workload retry 是否代表同一 intent；
- terminal history 是否会被下一次执行覆盖。

因此，本设计区分：

```text
Container
=
面向 API 的稳定 spec / query / log aggregate

Container Attempt
=
一次具体的 kernel/runtime execution instance
```

在当前 M3 中，两者是 **一一对应的 pair**，不是一个 Container record 下同时挂多个 Attempts：

```text
Sandbox S
│
├── Container C1 ── Attempt A1 → stopped
├── Container C2 ── Attempt A2 → stopped
└── Container C3 ── Attempt A3 → running
```

workload retry 会在同一个 Ready Sandbox 中创建新的 Container/Attempt pair；已经 terminal 的 pair 保持不可变，不通过覆盖旧记录来表示下一次执行。

Attempt 是 process、执行期 Namespace/Cgroup、输出以及 exit/signal/OOM outcome 的规范归属，因此每次执行都有独立、不可混淆的身份和结果。这为 retry、幂等操作、daemon recovery、精确 cleanup 和历史审计提供了稳定基础。

### Sandbox 的设计目标

基于上述需求，本设计将 **Sandbox** 建模为一等运行时资源：

```text
Sandbox
=
生命周期更长的 workload execution environment

Container / Attempt pair
=
该环境中的一次具体 workload execution
```

Sandbox 与 Attempt 的资源归属遵循一个统一原则：

> **应该跨执行保持稳定的资源属于 Sandbox；应该随一次执行创建、验证并销毁的资源属于 Attempt。**

因此 Sandbox 可以承载稳定的共享环境、资源策略和 runtime/VM，而 Attempt 承载具体 process 与 execution-local resources。UTS、IPC、Network、PID、Mount、Rootfs 和 Cgroup 为什么分别落在 Sandbox 或 Attempt，以及对应的 Docker/Kubernetes 隔离模型和实际故障场景，统一由 [isolation-resources.md](./isolation-resources.md) 定义。

这套生命周期模型主要解决：

- donor-container 生命周期耦合；
- workload 重试或重建时共享环境需要保持稳定；
- Pod / Sidecar / multi-container workload 的共同环境所有权；
- VM / MicroVM 生命周期高于具体 Container 的场景；
- 单次执行结果、遗留资源和当前执行之间的身份混淆；
- runtime 对 Sandbox 语义的重复、特例化实现。

从这个角度看，Sandbox 并不是替代 Docker Network，也不是新增一种 Linux Namespace，而是把已经存在于 Kubernetes PodSandbox、pause container 和 VM runtime 中的“高于单次 Container 的执行环境”正式建模为 runtime 一等资源；Attempt 则把一次实际执行从这个长期环境中进一步拆分出来。

跨领域的所有权与状态规则以 [architecture.md](../architecture.md) 为准。Namespace、Rootfs 和 Cgroup 的具体所有权与隔离契约以 [isolation-resources.md](./isolation-resources.md) 为准。度量定义以
[evaluation/README.md](../../evaluation/README.md) 为准。

## 范围

本功能涵盖：

- Sandbox 的 create、inspect、stop 和 remove；
- Container Attempt 的 create、start、inspect、kill 和 delete；
- `run` 作为便捷组合，而非独立的状态机；
- exit code、signal、OOM、graceful stop、retry、rollback 和 recovery；
- 初始的 one-active-Attempt 约束，以及之后连续执行的 Attempts。

目前不涵盖 concurrent sidecars、init containers、共享 PID namespace、CRI、kubelet
或完整的 Pod 生命周期语义。

## 核心对象与流程

### 资源所有权

当前 Sandbox 拥有稳定身份、UTS/IPC/network namespaces、hostname/DNS 设置、
父 cgroup、labels，以及 keeper 身份；M4C 候选实现还增加单 bridge attachment、地址/route、
control/preview publication 与 egress allowlist。Container Attempt 拥有其进程、mount/PID namespaces、子 cgroup、输出、
退出码、退出信号和 OOM 结果。在文件系统维度，prepared-rootfs Attempt 只拥有由配置过
的共享 source 建立的 mount 视图及其 owner receipt，不拥有或删除该 source；M4B
image-backed Attempt 还拥有独享 snapshot/writable layer、单一宿主 OverlayFS mount、
版本化 bundle 和 Attempt 内 rootfs receipt。M4B 不提供通用 nested mounts；Attempt 内
固定的 `/proc`/最小设备准备仍属于既有 isolation 协议。

因此，Sandbox 是一个保留的 workload environment，而不是空包装器。当一个 Attempt
停止、后续 Attempt 被创建时，其网络身份和共享 namespaces 仍然存在。

初期，一个面向 API 的 `Container` aggregate 恰好对应一个面向 kernel 的
`Container Attempt`。Container 保留 immutable spec、query/log identity 和 atomic
status projection；Attempt 拥有 process、mount 视图、namespaces/cgroup，并且是输出及
exit/OOM outcome 的规范权威。`CreateContainer` 会返回两个 ID。后续 workload retry
会在同一 Sandbox 中创建新的 Container/Attempt pair，而不会修改 terminal record。

### 状态机

Sandbox 的规范 phases：

```text
absent -> creating -> ready -> stopping -> stopped -> absent
```

Container Attempt 的规范 phases：

```text
absent -> creating -> created -> running -> stopped -> absent
```

失败（Failure）是当前 phase 和 operation 上的 condition，而不是另一个 phase。它需要执行
rollback 或 reconciliation，且不得被静默转换为 `absent`、`ready` 或 `running`。
完整 transition rules 和图示见
[architecture.md](../architecture.md#5-生命周期状态机)。

### 一个 active Attempt

处于 `creating`、`created` 或 `running` 的 Attempt 为 active Attempt。初期，一个
Sandbox 最多只能有一个 active Attempt。daemon 会串行处理同一 Sandbox 上相互冲突的
operations；在前一个 Attempt 达到 terminal state 且释放必要资源前，拒绝新的 Attempt。

当后续 pair 复用同一个 Ready Sandbox 时，已停止的 Container/Attempt history 可以继续
供查询。两个 ID 和结果均不可变；Sandbox 的 current Container/Attempt references
以原子方式推进。移除 Sandbox 前，必须显式删除这些 Container records；需要保留更久的
审计历史则由 operation/event retention policy 管理。

Coding Agent 需要在同一工作区执行多条命令并保留后台进程，但这不自动要求放宽上述
不变量。首选映射是：一个 Agent session 创建一个长期 Sandbox Executor Attempt，由
Executor 在自己的 cgroup/namespace 边界内管理 command/PTY 子进程；Gateway 只把
Sandbox/Container/Attempt/operation ID 作为 opaque 基础设施身份。把每条命令映射成
新的 Attempt 只适用于无后台状态的串行 batch；runtime-native `ExecSession` 若后续引入，
必须另行定义身份、流、取消和恢复。见
[Coding Agent 工作负载与执行契约](coding-agent-workloads.md)。

### 操作

`CreateSandbox` 校验 spec、持久化 intent、创建父 cgroup 和由 keeper 持有的
UTS/IPC/network namespaces、配置 hostname/DNS/network、持久化 observed state，
并且只有在验证后才报告 `ready`。

`StopSandbox` 要求不存在 active Attempt（`creating`、`created` 或 `running`），
使 attachments 和 keeper 停止活动，并记录 `stopped`。keeper 继续存活只为在 Remove
之前保留其拥有的 namespaces；stopped Sandbox 不接受新的 Attempt。初始 API 不执行
隐式 cascade。

`RemoveSandbox` 要求 Sandbox 为 `stopped` 且 Container records 数量为零；只有验证
host 上已经不存在相关资源后才执行移除。资源已不存在时重复执行 removal 会成功。

`CreateContainer` 要求 Sandbox 为 Ready 且不存在 active Attempt。请求必须在不可变
`image_digest` 与 daemon 配置的 prepared-rootfs ID 中恰选其一。prepared-rootfs 路径
准备 Attempt-owned mount 视图/receipt、子 cgroup、PID/mount namespaces、init process
和 start gate。image-backed 路径允许 argv 为 `nil`，由已验证 image config 的
Entrypoint/Cmd 补齐；显式结构化 process 字段按定义覆盖或合并 image 默认值。其
canonical receipt 顺序是：

```text
Attempt cgroup
-> start gate
-> streams
-> snapshot
-> host OverlayFS mount
-> gated init wrapper
-> PID namespace
-> mount namespace
-> bundle（绑定实际 PID/mount namespace receipts）
-> Attempt 内 rootfs（来自已复核 bundle 的动态 source）
```

M5 开发工作树可显式请求 `rootfs_view.profile=private-devpts-v1`，但仅限 image-backed、
restricted Attempt。该值属于不可变 ContainerSpec，进入 create fingerprint、原始
binding、rollback proof 和 FileStore v10；相同 operation ID 不能换 view，历史 nil
不自动升级。既有阶段顺序保持不变，init/bundle/rootfs 各阶段及 FileStore reopen
必须保留同一 view 与实际镜像身份。普通恢复/重放测试及 `e67a4a3` 的真实 devpts 门已通过，
不据此宣称 Workspace 或完整 Agent 执行能力完成。

每个 receipt 都单独 checkpoint。只有 Attempt 内 rootfs、cgroup attachment 和 gated init
均验证后才持久化 `created` 并返回 Container/Attempt IDs；创建过程不会释放 gate 或执行
workload。

`StartContainer` 释放 start gate，并确认状态已转为 `running`。收到请求响应不足以作为
证据；daemon 需要来自 process/supervisor 的确认。

`GetContainer`（即 `state` operation）返回 Container 和 Attempt IDs、immutable spec
generation、observed generation、phase、经过验证的 process identity、outcome、
stream references 和 conditions，且不修改状态。`ListContainers` 列出同样的
aggregates；log/event records 始终携带两个 ID。

`KillContainer` 通过 supervisor 或 strong process handle 发送经过校验的信号。
Graceful stop 会发送已配置的 termination signal，等待声明的 grace period；如果进程
仍在运行，再升级为 `SIGKILL`。该操作报告真实结果。
初始信号送达并持久化后，grace 期间如果原 supervisor 的只读观察暂时不可用，
daemon 会在同一原进程上继续观察。截止时间沿用该次送达的持久记录；调用取消或
截止时仍缺乏可信状态，会保留待完成操作。仅凭一次读取失败不能发送升级信号。

`DeleteContainer` 要求状态为 `created` 或 `stopped`；它会按依赖顺序拆除 Attempt
拥有的资源，然后移除一一对应的 Container/Attempt metadata。此前的 delete 失败会保留
`stopped` 状态并附带 cleanup condition；使用相同 operation ID 的 retry 或 background
reconciler 会继续执行 teardown。`GetOperation` 只报告该进度，相互冲突的 operations
仍然被阻塞。M1 协调器返回 operation 级的 stage/result；逐项 rollback progress 保存在
Store 的 OperationRecord 中。M3 的 v1 API 已投影稳定的 operation identity、target、
stage/result/reason 和终态，但有意不公开 provider receipt 或逐项 rollback descriptor。
验证资源不存在后重复执行 deletion 会成功。

`run` 是客户端或 daemon 中的编排，其等价过程为：

```text
CreateSandbox (when needed)
-> CreateContainer
-> StartContainer
-> optionally attach/wait
```

它不会绕过 operation IDs、persistence 或各个 lifecycle rules。当前 v1 尚无公开
`attach`/`wait`/stdin API，上面的可选步骤只是组合目标，不能描述为已实现。transport
断线只表示调用方失去连接；它不等价于 workload cancel。未来取消必须用持久身份表达，
并分别定义 creating、created、running、terminal 竞态，不能依赖 request context 隐式
杀死进程。

## 关键设计

### 结果模型

workload 退出时，supervisor 会持久化规范的 Attempt outcome，`ContainerStatus` 再以
原子方式投影该 outcome：

- 正常退出时记录 exit code；
- 因信号退出时记录 terminating signal；
- OOM status 基于 cgroup v2 evidence，而不是根据一个 exit code 推断；
- 带 clock semantics 的 start 和 finish facts；
- 最后一个 operation/event sequence 和 reason class。

实际进入过 `running` 的 workload 只有捕获 outcome 后才会变为 `stopped`；未知 outcome
是显式 condition，不得伪造成成功。启动前删除的 Attempt 使用
`not_applicable` 表示从未运行，不要求虚构 exit evidence；后续 metadata 删除仍要求
外部确认其资源已经不存在。

### 幂等性与重试

| 请求情形 | 契约 |
| --- | --- |
| operation ID 相同，operation 已完成且仍在完整 replay window | 返回已存储的结果 |
| operation ID 相同，但已离开完整 replay window | 返回 typed `operation_expired`；禁止创建新的 intent |
| operation ID 相同，operation 未完成 | 继续/协调同一 operation |
| operation ID 相同，请求 fingerprint 不同 | 拒绝误用 idempotency key |
| operation ID 不同，目标状态已经达到 | 返回当前状态，不产生重复副作用 |
| 新的冲突 operation | 串行处理，或返回 typed conflict 并拒绝 |
| Delete 的目标已经不存在 | 验证不存在后成功 |
| Kill 的目标已经停止 | 返回 terminal outcome；不向已复用的 PID 发送信号 |

客户端在首次发送前生成 operation ID。服务端在定义明确的 retention window 内持久化其
operation type、target、canonical request fingerprint、stage 和 result。Transport
retry——包括第一次响应丢失后的 retry——会复用该 ID，不会被视为新的 lifecycle intent。
`GetOperation` 报告该 record；内容相同的 retry 或 background reconciler 会在它未完成时
继续执行。Lifecycle operations 不会增加 immutable spec generation。

对于无 Workspace、无 I/O policy 的公开 Executor Delete，普通 UDS 用例
`TestV1ExecutorDeleteRetriesOnlyTheOriginalCgroup` 以真实 FileStore 和记录调用的
测试 provider 验证同一 daemon 内的重试。前十项释放已落盘、最后一次 cgroup 调用
在产生效果前中断时，同一请求只会再次调用原 cgroup 的所有者。若它继续返回
未知状态，原操作停在 teardown，保留原 Attempt 与前十项释放记录。该用例的资源
均由测试 provider 持有，原生 cgroup 的回收与 daemon 重开另有独立验收。

### 删除顺序

Attempt teardown 按以下依赖执行：

```text
unmount Attempt 内 rootfs
-> remove bundle（仅 image-backed）
-> release mount namespace
-> release PID namespace
-> stop/confirm init wrapper
-> unmount host OverlayFS（仅 image-backed）
-> remove snapshot（仅 image-backed）
-> close streams and start gate
-> remove Attempt cgroup
-> persist absence and remove Container/Attempt metadata
```

实际运行过的 Attempt 在进入可删除的 `stopped` 前已经捕获 outcome。对于启动前删除或
创建失败，init wrapper 仍必须保留到 Attempt 内 rootfs teardown 完成；之后 bundle、
namespace receipts、init、宿主 OverlayFS 与 snapshot 按反向依赖清理。prepared-rootfs
共享 source 永远不作为 Attempt 数据删除。

Sandbox removal 按以下顺序执行：

```text
verify Sandbox stopped and zero Container records
-> stop namespace keeper
-> release UTS/IPC/network namespaces
-> remove parent cgroup
-> persist absence and remove Sandbox metadata
```

bridge Sandbox 的实际顺序会在停止 namespace keeper 前，先按 receipt 逆序移除 owned
firewall rules、network configuration、bridge attachment 和 veth，最后才释放 IP
allocation；none/loopback 保持上面的精简顺序。任一步缺少 exact identity 都失败关闭，
不会以名称猜测删除。

具体实现可以细化这些步骤，但在保留下来的 intent 尚不足以完成 recovery 前，绝不能
删除 metadata。

## 故障与恢复

每个 setup step 都在 rollback stack 中注册一个幂等的 inverse。发生失败时，rollback
必须先封存 stack，并在执行第一个 inverse 前将 `started` 进度与 operation 原子持久化；
daemon 恢复已封存的 stack 后不得再登记新的 inverse。随后 rollback 按逆序运行，并同时
记录 primary error 和 rollback error。某个 inverse 失败时必须停止清理其更早的依赖，
保存当前位置供 retry/recovery 继续，不能在下游资源仍存在时误删上游资源。成功的
cleanup 必须经过验证；如果仍有 host resource 遗留，则当前 phase 应保留 failure/cleanup condition，
而不是错误地报告 terminal 或 absent phase。

daemon restart 后，当前 reconciliation 会将 durable intent 与 shim/process identity、
namespaces、cgroups、Attempt mount view/receipt、M4B snapshot/OverlayFS/bundle 和 M4C
network allocation/link/route/firewall receipts 进行比较。系统根据最后一个 durable stage 继续 operation、执行 rollback、
接管已验证的资源，或标记需要
operator 处理的 condition。删除 orphan 前必须证明其所有权；tombstoned allocation
只允许由原 create rollback 或 active delete authority 联合 Sandbox intent、namespace
receipt 与后续 host receipt 重建 cleanup authority，正常 acquisition 不会借此重新分配。

supervisor 会持久化 exit outcome，并保持 namespace/process handles 可供重新连接。
持久化的裸 PID 绝不足以用于向进程发送信号或接管进程。

同 boot 重连增量保留原 Running Attempt 的 owner、强身份与输出引用，不创建
新 Attempt 或重试启动；完整 discovery 与 fresh supervisor 验证后，才恢复其自然终态
观察。仅历史 `DaemonRestart` 条件可通过精确 CAS 事务解除，其他 unknown 不被放行。
已结束的 workload 继续使用真实 terminal/Stop 路径；Stopped 不证明 raw log 完整。
实现和首次 discovery 处于封口窗口时的保守边界见
[监督重连增量](daemon-recovery-observability-api.md#同-boot-原-attempt-的监督重连增量)。
指定 revision `fd7808fd` 已在 fresh KVM 通过原 Attempt 自然退出与顺序新 Attempt 的
实例重开场景并封存，见[正式记录](../../integration/rootful/README.md#m5-supervisor-reconnect-2026-09-08-正式验收记录)。
该范围不包含 OS 进程 crash、reboot、完整故障矩阵或长期压力。

## 可观测性与评测点

每个 operation 都会产生 operation ID 和 stage events。必需的生命周期指标包括：

- Sandbox cold create latency：从接受 `CreateSandbox` 到经过验证的 `ready`；
- Container create latency：从接受 `CreateContainer` 到 `created`；
- Container start latency：从接受 `StartContainer` 到确认 `running`；
- full cold start：从新 Sandbox 加新 Attempt 到 workload 进入 `running`；
- warm Attempt restart：从现有 Ready Sandbox 加新 Attempt 到 `running`；
- full lifecycle throughput：从 create Sandbox 到 remove Sandbox；
- 现有 Ready Sandbox 内的 Attempt-only throughput；
- repeated-operation correctness 和 idempotent retry results。

Fault scenarios 覆盖每个 setup/teardown/persistence boundary 上的故障、重复请求、
进程 `SIGKILL`、daemon crash 和响应丢失。Stress scenarios 跟踪 processes、cgroups、
mounts、interfaces、FDs、goroutines、metadata 和 daemon memory。

## 未来集群兼容性

未来的 Task/workload replica 对应一个稳定 Sandbox 和一系列一一对应的
Container/Attempt pairs。Assignment delivery 是 at least once，因此本地 API 必须具备
operation identity、spec generation 和 idempotency。Transport redelivery 会复用同一
Attempt intent；terminal outcome 之后的 workload retry 会创建下一组 pair。集群报告
runtime outcome，但不拥有本地 PIDs 或资源。

未来可以用显式的 membership、ordering 和 shared-resource semantics 替换 one-active
规则，以此扩展 Sandbox 来支持 concurrent containers。只有实现这些语义后，未来的 CRI
adapter 才能将外部请求转换为本地 API。当前设计不兼容 CRI。

## 验收条件

只有自动化测试证明以下各项后，本功能才达到 Verified：

- 每一种合法和非法状态转换；
- Container/Attempt 一一对应的身份、one-active 约束和连续历史；
- 结构化 argv/environment 的 fidelity；
- 真实的 exit code、signal、OOM 和 graceful-stop 行为；
- 重复请求下 create/start/kill/delete 的幂等性；
- 每个注入的 setup failure 都会触发逆序 rollback；
- 完整的删除顺序，且不留下可验证归属的残余资源；
- 每个 durable stage 上的 daemon restart reconciliation；
- 由可复现 harness 记录的 cold/warm 指标边界。

M4B 的上述要求已由指定 commit 的 2026-09-03 一次性 KVM run 闭合：它覆盖真实
OverlayFS image-backed create/start/delete、gate 顺序和 teardown 无自有 snapshot/mount/
bundle 残留。该证据不自动覆盖当前 M4C 候选 revision；完整 hash 见
[rootful 验收记录](../../integration/rootful/README.md#m4am4b-2026-09-03-正式验收记录)。

M4C 的指定 revision 已在全新一次性 KVM 中验证生产
`--network-config`、rtnetlink/nftables、强 namespace FD、策略防绕过、并发冲突、逆序
rollback、daemon reopen、foreign replacement 拒绝和有界 churn，并另行运行公共 API
evaluator、封存 raw-v8 与环境证据。完整 hash 见
[M4C 正式记录](../../integration/rootful/README.md#m4c-2026-09-07-正式验收记录)。
tagged 编译或 fake `HostOps` 不能替代该门。

## 未决问题

- M3 已选择分离的 Sandbox keeper 与长期 init wrapper；M5 是否扩展为可无缝重连的
  per-Sandbox supervisor，以及重连失败时的最终 orphan policy，仍待真实故障矩阵决定。
- FileStore v15 在 v14 时限意图上增加独立终态结果；v1–v14
  保持各自的旧词汇与重放契约，拒绝混入新结果。指定 revision `db5c7c8` 已在三个
  prepared-rootfs 时限场景中验证 Stopped 后重开与原结果保留，详见
  [Attempt 执行时限](attempt-wall-time.md)。历史管理仍保留原子 snapshot、event ordering、旧事件计时迁移、最近 `1024` 个终态
  operation 的精确响应、最多 `65536` 个 identity/tombstone 及最近 `8192` 个 event；
  达到 identity/envelope 上限后的在线 rollover、归档和运维迁移仍未实现。
  当前开发树写 v16，增加真实 IO policy/不可替换 IOIntent 与最终 admit_io；nil 旧 bytes
  保留，旧 schema 拒新词汇，未知副作用不得补写，详见 [I/O 限制](io-limits.md)。
- Kill API/CLI 要求显式 signal、grace period 和 escalation signal，不选择隐式默认值；
  未来高级策略是否由更上层控制面提供仍待决定。
- 历史 Container/Attempt 记录与 workload log 的长期 retention、删除、反压和导出策略。
  已验收的[单 Attempt 输出配额](output-spool.md)只约束其编码文件，不能替代全部历史
  总量和在线状态轮换；Wait satisfied、Stopped 或分页末尾也不能代替 quota completion。
