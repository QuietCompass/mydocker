# 隔离与资源

2026-10-23 重建的 [I/O 内部原语](io-limits.md)提供显式四轴写入、全设备读回和
只读计数；尚未接入公共 policy、持久 receipt 或原生验收，不改变下述既有能力声明。

## 状态

**M2 Verified（M2 范围）；M4A/M4B 在指定 revision 上已完成正式正确性验收；M4C
在指定 revision 达到 Verified（正确性范围）。** M2 已实现 `internal/isolation`、
`internal/cgroupv2`、`internal/ownership` 和 `internal/provider` 中的隔离原语、
cgroup v2 管理、宿主机资源所有权收据以及 provider 契约，并把分阶段
checkpoint、receipt adoption 和失败后 rollback 接入 M1 的状态/生命周期边界。

上述行为已通过测试替身和临时文件系统的纯单元测试、race detector、`go vet`，以及
2026-08-25 一次性 KVM 来宾机中的真实 namespace、mount、PID 1/`/proc`、cgroup
membership、CPU/memory/pids controller 读回、OOM 归因和精确清理验收。跨 kernel
矩阵、长期 stress 与特权故障注入全矩阵仍是 M5 后续门，不包含在 M2 声明中。M4B
新增 per-Attempt snapshot、单一 owner-scoped OverlayFS root、versioned bundle 及其
receipt/recovery/rollback 接线，已通过非特权测试，并在 commit
`1531ed4d130803e7fb08240ad3eb4e00da51f1ce` 的 2026-09-03 一次性 KVM run 中通过真实
OverlayFS 与完整 image-to-process 正确性验收。M4C 已增加 receipt-bound network
namespace FD 与 network cleanup/recovery 组合，其正式 rootful/evaluation
验收已在指定 revision 通过，见下方正式记录。以上均不是 `Measured` 或 hostile-workload/生产安全声明。

M5 的显式 `restricted-v1` 固定执行增量已在指定 revision 通过内核组合验收，详见下一节。
没有 security 请求的旧执行路径保留原语义：root workload 与 PID 1 wrapper 仍在宿主 user
namespace 中，可能经 `/proc/1/fd` 触达 wrapper 为跨 `pivot_root` 保留的 descriptor；
因此这些 owner-bound artifact 只防止路径替换和 daemon 误操作，不是抵御恶意 root
workload 的安全边界。完成明确的执行安全 profile 前只能运行受信 workload，并且不得
把当前实现描述成多租户或 hostile-code 隔离。

模型生成命令、未知仓库脚本和第三方 package install 应按 hostile workload 处理，而
不是“开发工具所以可信”。Coding Agent readiness 的安全门至少包括：非 root UID/GID、
capability bounding/drop、`no_new_privs`、seccomp/LSM、受控 `/proc`/`sysfs`/`devpts`/
devices/mount、禁止宿主 Unix socket，以及 CPU/memory/pids 之外的 wall-time、FD、I/O、
disk/inode 和 output-spool 限制。每项必须有 effective readback、资源耗尽 outcome 与
清理测试；在这些条件完成前只能进行受信原型实验。完整威胁与验收矩阵见
[Coding Agent 工作负载与执行契约](coding-agent-workloads.md)。

## M5 首个受限执行增量（Verified，仅限指定 revision）

`ProcessSpec.security` 显式指定 `profile=restricted-v1` 与非零 UID/GID；没有该字段
不会自动降权或切换策略。首个固定策略仅支持 Linux amd64，清空 supplementary groups
与 inheritable/permitted/effective/bounding/ambient capabilities，设置 `no_new_privs`，
并固定 soft/hard `nofile=1024`、`fsize=1 GiB`、`core=0`。这些值是该版本策略的契约，
不是性能测量，也不是新增的可调资源 API；未来可调限制仍应以 Sandbox resources 为规范来源。

seccomp 使用显式 native syscall allowlist；未知调用返回 EPERM，错误架构和 x32 ABI
终止进程，`clone3` 返回 ENOSYS 以允许受约束的 clone 回退。clone 不能新建 namespace，
socket 限定 UNIX/IPv4/IPv6，禁止 ptrace、跨进程内存、mount/setns/unshare、bpf、keyring、
perf、io_uring 和额外 seccomp 安装。该列表不替代文件系统、网络或 Executor 命令间的
信任边界；固定私有 devpts 增量另有下述验收记录，完整 LSM、额外设备策略、Workspace
和资源耗尽矩阵仍待实现与验收。

策略进入 state v9、bundle v2 与独立 runtime config v2，并绑定规范策略及 filter digest。
bundle/config v2 都要求完整策略 JSON，不能把缺失的零值字段或 null 当成实际执行证据。
旧 bundle/config v1 拒绝新 security 词汇，包括显式 null，未请求 security 的旧 checksum
和 replay 语义保持不变。镜像的非空 OCI User 仍明确拒绝，不能靠忽略 User 获得成功。

受限启动器在 pivot 前保留当前静态、root-owned shim executable 的 FD；拒绝带 PT_INTERP
的动态 shim，以免降权前加载镜像内的 interpreter。它只通过不可执行且不可修改的 memfd
传递配置，可信 bootstrap 使用固定环境，最终 workload 继续使用结构化 argv/environment。
此时 `/proc` 仍可能使用宿主 PID 视图，自身 cgroup 必须从 `/proc/self/cgroup` 读取，
不能用 namespace 内的数字 PID 1 访问 `/proc/1/cgroup`。缺失、歧义或错误归属均拒绝，
不得回退到数字 PID；目标进程的数字 PID 校验只在 fresh proc 完成后执行。
stdin 当前为显式 EOF pipe，不从镜像路径打开 `/dev/null`。长期 PID1 保留监督职责，
受限 bootstrap 只是同一 `mydocker-shim` 程序的内部启动模式，不增加 runtime 程序入口。

bootstrap 接收完整的 restricted config v2、private-devpts config v3 和 Workspace
config v4。v4 的 lease、source 身份、image digest、可选 view 与 wrapper evidence
必须原样通过不可变配置协议，不能降级为 v2 或删掉挂载字段；所有版本仍要求完整
security intent/effective policy，以及精确 Sandbox/Attempt cgroup 绑定。普通 codec
回归覆盖 RW/RO 与有无 devpts 四种组合，并拒绝重签后的身份漂移和原始 JSON 缺项。
这修复了 Workspace Create 成功后 Start 被旧 v2/v3 门误拒绝的问题；真实全链验收
仍需新候选和一次性 VM，普通测试不构成实际 workload 已启动的证明。

clone-time pidfd 与同一锁定 OS thread 上的 ptrace 区分初始 helper exec 和最终 workload
exec。父进程在最终 exec-stop 读回精确 UID/GID、所有 capability 集、NNP、soft/hard rlimits
以及唯一一份内核 seccomp 指令，并在用户代码运行前核验只剩 stdio FD 0/1/2，再 detach
并允许 Running。用户态 Go runtime 后来创建的 eventpoll/eventfd 或旧版 wake pipe 不是
继承证据；真实探针分别检查其 CLOEXEC 和非阻塞双向端点。pipe EOF 或 helper 消失不能
证明 exec；缺失执行证据时保留 Unknown。启动失败只有在 direct child 已被唯一 waiter
回收、PID1 完成后代清理并观察到 ECHILD 后才能持久终态；超时保留 unavailable 和已消费
的 gate，不重新执行。新 `start_unknown` 终态使用独立 terminal v2，旧终态仍为 v1。

普通测试只使用策略解释器、fake syscall/ptrace、协议与非特权 memfd。首轮真实 VM
验收在 init 就绪前因上述 proc 视图错误失败。第二轮已通过真实 exec 与策略读回，随后
探针错误地把 Go 1.22 自建的 wake pipe 当成继承 FD 而退出；原始日志完整保留。已补齐
exec-stop 的 stdio-only 检查和探针运行时 FD 分类。第三轮首场景的实际策略、11 项拒绝、
后代继承和输出检查已通过，随后测试误将允许保留的历史诊断文件判为清理失败。
第四轮修正历史校验后，又发现测试错误分类服务端 RemoteError；修复断言并增加真实
UDS 客户端纯回归后，第五轮在全新 VM 完成完整套件：实际 kernel readback、11 项拒绝、
后代继承、短命令、legacy nil、daemon reopen、信号清理和未知启动精确重放全部通过。
结论仅绑定 `17a09bbadb523578553baae2789bf1c0a96562f7`，原始证据和正常停机已封存，
见 [正式记录](../../integration/rootful/README.md#m5-restricted-v1-2026-09-07-正式验收记录)。
这不是完整 M5 或 hostile-code readiness。诊断 running duration 从
观察到最终 exec-stop 开始，不包含可信 helper 的策略准备时间，也不自动成为 benchmark。

## M5 私有 devpts 增量

开发工作树支持显式 `rootfs_view: {"profile":"private-devpts-v1"}`；它仅适用于
image-backed、显式 restricted-v1、非 root UID/GID 的新 Attempt。输入在 create
fingerprint 和持久 ContainerSpec 中独立于 process security 保存。nil 保留原 rootfs
行为；未知 profile、prepared-rootfs 或 legacy security 组合在创建前拒绝。

FileStore 使用 v10，旧 v1–v9 的准确 spec 槽位出现新词汇（包括 null）会被拒绝。
bundle 与 runtime config 对显式 view 使用 v3，绑定完整固定 plan 与其 digest；runtime
config 另绑定实际 image digest。rootfs 准备前须再次验证同 owner、Attempt 和 source
的 pending bundle receipt，防止恢复或合法重签后换成另一份镜像。旧 v1/v2 的 checksum
与 replay 保持不变，不会为历史 Attempt 自动选择新 view。

固定 view 在 fresh `/dev` tmpfs 下创建独立 `/dev/pts`，设置
`nosuid,noexec,relatime,mode=0600,ptmxmode=0666,max=32`，允许使用设备节点并建立
`/dev/ptmx -> pts/ptmx`。32 对是该 profile 的资源上限，不是性能结论。挂载后重新打开
目标，使用 statx/fstatfs、完整 mountinfo、link 与 mount namespace 身份读回，拒绝
缺失、额外挂载、传播或替换。新 RootfsRequest/ACK 使用 v2；ACK 的实际 inventory
与完整请求分别绑定，成功后 exact replay 不重复 pivot/mount。失败不发布成功证据，
通过现有逆序生命周期清理整个 Attempt 视图。

普通 test/race/vet 已覆盖上述传递、版本、身份拒绝、恢复及注入失败；首轮真实套件
在首个 Start 的降权后根路径遍历失败，后两个子测试未运行，证据已独立封存。
新的 snapshot/mount 根权限策略见[文件系统契约](image-filesystem.md#m5-新-snapshot-的根目录访问策略)，
修复后的 `e67a4a3` 已通过完整 A 门并封存，见[正式记录](../../integration/rootful/README.md#m5-private-devpts-2026-09-07-正式验收记录)。该增量不改变 Attempt 主进程的 pipe stdio，也不提供完整
Executor PTY、Workspace、LSM 或 hostile-code readiness。分期与验收矩阵见
[挂载与 Workspace 计划](../agent-mounts-workspace-plan.md)。

## 目的

本模块在 [lifecycle-sandbox.md](./lifecycle-sandbox.md) 定义的 Sandbox / Container Attempt 生命周期模型之上，回答一个更具体的问题：

> **Linux Namespace、Rootfs 和 Cgroup 应该由谁拥有，为什么这样划分，以及在失败、重试和 daemon recovery 后如何证明这些资源仍属于正确的执行实体。**

目标是将现有 Linux 隔离原语映射到明确的资源所有权和生命周期边界，并建立可验证、可恢复、可幂等清理的隔离契约。

### 资源划分原则：按生命周期，而不是按原语类型

本设计的基本划分是：

```text
Sandbox
=
稳定的 workload execution environment

Container Attempt
=
一次具体 workload execution
```

因此资源 ownership 按“它应该活多久”决定：

```text
Sandbox-owned
=
跨 Attempt 保持稳定的 environment-level resources

Attempt-owned
=
随一次执行创建、验证并销毁的 execution-local resources
```

对应到当前设计：

```text
Sandbox
├── UTS Namespace
├── IPC Namespace
├── Network Namespace
└── process-free Parent Cgroup
      ├── keeper leaf
      └── Attempt leaf
            ├── PID Namespace
            ├── Mount Namespace
            ├── Rootfs / mount view
            └── Process Tree
```

这种划分不是 Linux 内核的强制规定，而是本 runtime 针对 workload retry、共享运行环境、精确 recovery 和 cleanup 做出的生命周期策略。

### 当前 Docker 模型：Container 是主要隔离边界

当前 Docker 仍主要以 **Container** 作为隔离和资源配置单位。默认情况下，一个 Container 拥有自己的 PID、Mount、IPC、UTS、Network Namespace、root filesystem view 和 Cgroup；Docker 也允许显式改变这些关系，例如：

```text
--network=container:<id>
--ipc=container:<id>
--pid=container:<id>
--cgroup-parent=<parent>
```

这说明 Docker/Linux 并不缺少 Namespace 共享或共同 Cgroup parent 的能力。

Docker 的 user-defined Network 也已经很好地解决了多个独立 Container 之间的通信：

```text
          Docker Network
          /            \
Container A          Container B
  NetNS A              NetNS B
  IP A                 IP B
```

删除 A 不会因为 Network 本身的存在而删除 B 的 NetNS；但 A/B 仍是不同 Network Namespace、不同 IP identity 的独立 Container。

而 `--network=container:A` / `--ipc=container:A` / `--pid=container:A` 表达的是另一种关系：

```text
Container B
    ↓
join Container A's Namespace
```

这可以实现共享，但共享资源的引用点仍是具体 Container。对于独立 Container 这是合理能力；对于一个需要独立 environment lifetime 的 workload，则会引入 donor-container dependency、restart order 和资源 owner 不对称的问题。

Docker 的 `--cgroup-parent` 同样可以把多个 Container 放入共同父 Cgroup，但这个 parent 不是 Docker API 中统一代表 Network/IPC/UTS、runtime state 和生命周期的 Sandbox 对象。因此，Docker 提供的是足够的底层组合能力，而不是本设计所要求的统一 environment ownership contract。

### 当前 Kubernetes 模型：Pod 已经体现两级隔离需求

Kubernetes 的 Pod 是 multi-container workload 的现实先例。当前 Kubernetes 明确定义：同一个 Pod 中的 Container 共享 Pod 的 Network Namespace、IP 地址和端口空间，可以通过 `localhost` 通信；Pod 还可以提供共享 IPC/volume 语义，而 PID Namespace 是否 Pod 级共享则可以通过显式配置控制。

与此同时，每个 Container 仍保有自己的 filesystem/rootfs view，PID 隔离也默认是 Container 级的。这说明真实生产系统已经采用类似的原则：

```text
Pod-level environment resources
        ≠
Container-level execution resources
```

在 CRI 层，Kubernetes 先创建 `PodSandbox`，再在其中创建业务 Container。当前 containerd 2.x 的 Sandbox Service 已稳定；其默认 `podsandbox` controller 仍可使用 pause container 实现 PodSandbox，同时支持由 runtime shim 原生实现 Sandbox 生命周期。

因此 Kubernetes 提供了一个重要现实依据：

> **对于 multi-container workload，共享网络身份等 environment-level resources 的生命周期确实需要高于单个业务 Container；但 filesystem、process tree 等 execution-local resources 仍需要保持独立。**

Kubernetes 同时要求 kubelet 和底层 container runtime 通过 cgroups 对 Pod 和 Container 的资源管理进行协调；cgroup v2 的 unified hierarchy 和 delegation 正适合表达这种上层 workload boundary 与下层执行成员之间的层级关系。

### 为什么 UTS / IPC / Network 属于 Sandbox

#### UTS Namespace → Sandbox

UTS 中的 hostname 描述的是 workload execution environment 的稳定身份，而不是某一次进程运行。

期望语义是：

```text
Sandbox hostname = worker-17

Attempt A1 → stopped
Attempt A2 → running

hostname 仍为 worker-17
```

因此 UTS Namespace 跟随 Sandbox 生命周期，可以避免单次执行重建导致 environment identity 无意义地变化。

#### IPC Namespace → Sandbox

IPC 表达的是同一 workload environment 内协作进程之间的通信域。当前设计将其作为 Sandbox-owned resource，使后续 Attempt 可以重新加入同一 IPC environment，也为未来显式 multi-container membership 留下稳定边界。

这是本 runtime 的 policy，而不是“所有 Container 都必须共享 IPC”。如果未来需要不同的 IPC sharing policy，应通过显式 Sandbox/member semantics 扩展，而不是把 ownership 隐含在某个 donor Container 上。

#### Network Namespace → Sandbox

Network Namespace 承载 interface、route、loopback；M4C 候选实现又加入 attachment、IP
allocation 与 control/preview/egress 策略。对于一个稳定 workload environment，这些资源
不应该因为单次 workload process 退出就被迫重新创建。

因此期望语义是：

```text
Sandbox S
├── NetNS N
├── network identity
│
├── Attempt A1 → stopped
└── Attempt A2 → running
```

而不是：

```text
Attempt A1 stops
      ↓
NetNS / IP owner disappears
      ↓
Attempt A2 rebuilds environment
```

这与 Kubernetes Pod 的共享 network namespace / Pod IP 所解决的实际问题一致：业务 Container 可以独立重启，而 Pod 级网络身份保持稳定。

### 为什么 PID / Mount / Rootfs 属于 Attempt

#### PID Namespace → Attempt

PID Namespace 描述的是**这一次执行的 process tree**。

每次 Attempt 都需要新的 PID namespace、PID 1 wrapper 和 descendants：

```text
Attempt A1
├── PID NS P1
├── PID 1 wrapper
└── process tree #1

Attempt A2
├── PID NS P2
├── PID 1 wrapper
└── process tree #2
```

这样可以明确判断：

- 哪些 descendants 属于本次 execution；
- 什么时候整个 Attempt 真正停止；
- 哪个 exit/signal/OOM evidence 属于哪次运行；
- daemon recovery 时某个 PID 是否已经被复用；
- cleanup 是否会误作用于新的 execution。

如果 PID Namespace 被长期复用于 Sandbox，则上一轮 execution 的 descendants、PID 1 生命周期和 process visibility 会与下一轮执行耦合，增加 retry 和 recovery 的歧义。因此当前默认将 PID Namespace 严格放在 Attempt 生命周期内；未来多容器共享 PID 需要显式 policy，而不是改变这个默认 ownership。

#### Mount Namespace / Rootfs → Attempt

Mount Namespace 和 rootfs view 描述的是**这一次 execution 看到的文件系统状态**。

一次 Attempt 可能执行 `pivot_root`、创建新的 `/proc`、挂载 tmpfs/device paths，并在失败时留下部分 mount side effects。因此新的 Attempt 不应该继承上一轮 execution 的 mount namespace。

期望模型是：

```text
Attempt A1
└── Mount NS M1 / Rootfs View R1
        ↓ teardown

Attempt A2
└── Mount NS M2 / Rootfs View R2
```

这样可以保证 mount mutation、旧 `/proc`、残留 bind mount 和失败中的中间状态不会成为下一次执行的隐式输入。

prepared-rootfs 路径继续使用共享 source；Attempt 拥有的是从该 source 建立的 mount
view/receipt，而不是共享 source 本身。M4B image-backed 路径改为由每个 Attempt 独享
snapshot/writable layer、一个宿主机 OverlayFS merged root、版本化 bundle，以及由该
merged root 在 Attempt mount namespace 内建立的 rootfs view/receipt。两条路径在
Attempt 内的 PID/mount namespace 所有权相同。

### 为什么 Cgroup v2 使用 Sandbox parent + Attempt leaf

Namespace ownership 和 Cgroup layout 实际上遵循同一个生命周期原则。

当前逻辑布局为：

```text
delegated-mydocker-root/
└── sandbox-<id>/             process-free Sandbox controller parent
    ├── keeper/               Sandbox keeper leaf
    └── attempt-<id>/         Attempt process leaf
```

Sandbox parent 表达稳定的 workload resource/accounting boundary；Attempt leaf 表达一次 execution 的真实 process membership 和 enforcement boundary。

因此：

```text
SandboxSpec.Resources
        ↓
stable workload policy
        ↓
resolved immutable limits
        ↓
Attempt cgroup enforcement
```

Sandbox parent 不直接承载进程；keeper 和 Attempt 分别进入 sibling leaf。这既满足 cgroup v2 对 controller subtree / internal process 的约束，也让 Sandbox descendant accounting 可以覆盖 keeper 与 workload，同时保留每次 Attempt 的独立 membership、OOM attribution 和 cleanup 边界。

这种设计解决的不是“Docker 做不到父 Cgroup”——Docker 的 `--cgroup-parent` 已经能建立共同 parent——而是让 **Cgroup 层级成为 Sandbox/Attempt 生命周期和 ownership contract 的固定组成部分**，并要求创建、attach、readback、OOM 归因、teardown 和 recovery 都围绕同一 owner identity 验证。

### 实际解决的问题

上述资源划分针对的是 runtime 中已经真实存在的故障和恢复问题：

1. **共享环境不依赖业务执行。** Attempt crash/retry 不应自动销毁 hostname、IPC 或网络环境；共享资源由 Sandbox/keeper 持有。
2. **新的执行不继承旧 process tree。** 每次 Attempt 使用新的 PID Namespace 和 child Cgroup，避免 descendants、PID reuse 和旧 OOM/exit evidence 污染下一次执行。
3. **新的执行不继承旧 mount 状态。** Mount Namespace/Rootfs view 随 Attempt 创建和 teardown，避免部分失败或 workload mount mutation 泄漏到后续执行。
4. **稳定资源策略与瞬时执行分离。** Sandbox 保存 workload-level request/limit intent，Attempt 使用已解析的 immutable enforcement 副本。
5. **OOM 可以归属于具体 execution。** 使用 Attempt cgroup v2 events、timing 和 strong identity，而不是仅根据通用 exit code 推断。
6. **daemon crash 后可以安全恢复。** Namespace、process、mount 和 cgroup 都绑定 owner evidence/receipt；恢复时验证实际 host resource，而不是信任裸 PID 或可变路径。
7. **cleanup 可以证明不会误删。** teardown 按 Attempt leaf → keeper leaf → Sandbox parent 和 mount dependency 顺序执行，只删除经过 ownership 验证的资源。

因此，本模块的最终目标可以概括为：

> **把 Linux 的进程、文件系统、网络和资源控制原语，映射成与 Sandbox/Attempt 生命周期一致的、可验证的 ownership graph；使 retry、failure、daemon recovery 和 cleanup 不再依赖“猜测当前 host 上的资源属于谁”。**

本文件只定义隔离资源的 ownership 和 kernel contract；Sandbox/Attempt 状态机、operation idempotency、历史记录和 workload retry 语义以 [lifecycle-sandbox.md](./lifecycle-sandbox.md) 为准。当前安全能力边界仍以“状态”章节为准，本设计不因此宣称已经具备 hostile-workload 或多租户安全隔离。

## 范围

- PID、mount、UTS、IPC 和 network namespaces；
- 创建新 namespace，或加入经所有者验证的现有 namespace；
- `pivot_root`、`/proc`、device tmpfs 和 mount propagation；
- image-backed Attempt 的 snapshot、单一 OverlayFS root 与 bundle 所有权；
- rootful Linux preflight 和故障处理；
- 使用 CPU、memory 和 pids controls 的 cgroup v2 父子层级；
- 相互独立的 request 与 limit 字段、OOM attribution 和 cleanup。

User namespaces、rootless 运行、cgroup v1 兼容、device policy、NUMA placement 和
多容器共享 PID 的语义不在初始范围内。

## 核心对象与流程

### Namespace 所有权

| Namespace | 默认所有者 | 原因 |
| --- | --- | --- |
| UTS | Sandbox | 在多个 Attempts 间保持稳定 hostname |
| IPC | Sandbox | 共享 workload environment |
| Network | Sandbox | 保持稳定的 attachment 和 IP identity |
| PID | Container Attempt | 每次执行使用全新的 PID 1 和 process tree |
| Mount | Container Attempt | rootfs 和 mounts 随每次执行创建与销毁 |

新 Sandbox 会创建 UTS/IPC/network namespaces，并交由 keeper 或 supervisor 通过
strong handle 持有。新 Attempt 先加入这些 Sandbox namespaces，再创建新的 PID 和 mount
namespaces。加入操作只接受从自有状态中解析出的 handle；如果没有验证 process identity，
绝不直接打开 `/proc/<persisted-pid>/ns/*`。

当前实现用 runtime-only pidfd 和可序列化的 boot ID、`/proc` start time、
cgroup path 与 executable 组成 strong process identity；任何信号、cgroup attach 或
namespace 打开前都会重新验证。Namespace handle 只能从这种已验证进程获得，
并绑定 nsfs、inode、namespace type 和 owner evidence。`setns` 只在锁定的
OS thread 上执行，session 持有并验证原 namespace descriptor 后才恢复；
`unshare` 和会改变 root 上下文的操作必须位于专用 runtime helper，不得从
`mydockerd` 的普通 goroutine 调用。

M4C 的固定 peer IPv6 sysctl 动作复用这一线程边界：仅接受 slim 已持有 owner lock 并
在前后复核 process/namespace receipt 的 callback 借出 FD。borrowed session 自身只证明
nsfs/type/device/inode，不能替代外层 owner authority；它复制 CLOEXEC FD、拒绝原始
netns，并在动作前后和恢复时复核身份。调用方取消不会取消独立恢复；setns 成功后
专用 OS thread 一律销毁，恢复或 close 失败必须返回错误，不能继续使用该线程。

初始 M2/M3 process profile 还固定了一个跨里程碑契约：Attempt helper 是
PID namespace 内长期存活且**不执行 `exec`** 的 init wrapper（PID 1）。M2 只提供
strong identity、start gate、cgroup 和 provider 边界；M3 才交付具体 wrapper 与 daemon
编排。释放 gate 后，由 wrapper `fork` 并 `exec` workload child；wrapper 负责回收
后代、关联 workload exit/OOM evidence，并在重新验证 child identity 后转发信号。
`KindInitProcess` receipt 始终绑定 wrapper 的稳定 executable，不会因 workload
`exec` 改写成可变 receipt。这样 gated start 之后 `/proc/<pid>/exe` 不会变化并使
wrapper 的 strong identity 失效。

当前 PID 1 wrapper 将 direct workload 的终态与整个 PID namespace 的静止分开处理：
direct child 退出后先关闭外部 signal gate，再对仍存活的 namespace descendants 发送
`SIGKILL`，并用 `wait4(-1, __WALL)` 循环处理 `EINTR`、同时回收普通 child 与
非 `SIGCHLD` clone child，直到 `ECHILD`；stdout/stderr 复制也完成后才允许提交
Attempt terminal outcome。这样 daemonize/fork/clone 的后代不能在
Attempt 已报告 `stopped` 后继续运行，且 direct workload 的退出结果不会被清理信号
覆盖。direct child 的 `FinishedAt`/running duration 在其 `Wait` 返回时立即截取，不包含
随后后代清理和日志排空耗时；Attempt terminal record 则只在整棵树静止后生成。若
`wait4` 未能明确到达 `ECHILD`，wrapper 不提交 terminal，Inspect 返回 unavailable，
由 daemon 的显式 teardown 收敛。该顺序已有非特权 seam/race 测试，真实 PID namespace
中的 PID 1/`/proc`、direct exit、信号与 OOM 路径也已由一次性 VM 验收。

PID 1 child 的 readiness 分成两个持久边界。child 首先只验证自己确实是 PID 1，且
active PID/mount namespace inode 与 bootstrap 一致；此时不得 mount 或 pivot。daemon
必须把 init、PID namespace 和 mount namespace receipt 分别原子 checkpoint。对于
image-backed Attempt，daemon 随后用这些真实 namespace receipts、snapshot、OverlayFS
和 cgroup receipt 构建并复核 bundle；只有这样才可从 bundle 解析动态 rootfs source，
并显式要求 child 执行一次性的 `PrepareRoot`。prepared-rootfs 路径直接使用已配置的
opaque source ID。`RootfsRequest` 同时要求 init/PID/mount 三项同 owner
receipt；rootfs 失败或成功后都禁止在同一 helper 上重放 pivot，恢复只能 inspect 或
清理。rootfs receipt 与 cgroup attachment 均持久化后，Start 才能按
`attach_cgroup -> release_start_gate -> observe_process` 顺序推进。
attachment observation 的 canonical evidence 必须同时绑定 OwnerKey、精确 Attempt
cgroup receipt 和精确 init receipt；gate release request 还必须携带同 owner 的 rootfs
receipt，不能复用另一 Attempt 的合法 membership digest。

未来的多容器共享可以增加显式 PID-namespace policy；这不会改变初始默认值。

### Mount/root 配置

M4B 的宿主机 MountManager 只建立一个 owner-scoped OverlayFS merged root：verified
unpacked lower directories 与 Attempt 独享 upper/work 共同产生该 root。它在返回 receipt
前核对 mount table 和 owner evidence，删除时执行精确的非 lazy unmount。此接口不接收
通用 nested mounts 列表，也不实现任意 bind、tmpfs 或 read-only mount 配置。

image-backed create 的相关 receipt 顺序固定为：

```text
Attempt cgroup
-> start gate
-> streams
-> snapshot
-> host OverlayFS mount
-> gated init wrapper
-> PID namespace
-> mount namespace
-> bundle
-> Attempt 内 rootfs
```

bundle 必须绑定上述实际 PID/mount namespace receipts；不能在 namespace 创建前用计划值
代替。随后 rootfs provider 只接收已复核 bundle 解析出的动态 source ID，gate 保持关闭，
直到 Attempt 内 rootfs receipt 与 cgroup attachment 都已持久化。

Attempt 的 mount namespace 首先将适当的 root propagation 设置为 private 或 slave，
防止 mount events 逸出至 host。随后按以下步骤配置：

```text
verify configured prepared-rootfs source or bundle-derived OverlayFS source
-> bind rootfs to itself as a mount point
-> create private old-root directory
-> pivot_root
-> chdir /
-> detach old root
-> remove old-root directory
-> mount a fresh /proc for the new PID namespace
-> mount only the explicitly allowed device/tmpfs paths
```

每个 syscall 都会将错误返回给 orchestration。所有必需的 mounts 和 isolation checks
通过之前，workload start gate 始终保持关闭。`/proc` 必须反映 Attempt 的 PID namespace。
这里的 fresh `/proc` 和固定最小设备挂载属于既有 Attempt 内 isolation 协议，不表示
M4B 增加了用户可配置的 nested-mount 能力；teardown 时先拆除这些固定内部挂载，再卸载
Attempt 内 rootfs。

runtime 初期仅支持 Linux 且以 rootful 模式运行。当前的 read-only preflight
验证 root 权限、cgroup v2 filesystem、配置的 cgroup root、所需 namespace 的
nsfs descriptor 和 pidfd 存活探测。当调用方声明要运行 privileged test 时，
preflight 还必须同时收到显式 opt-in 和“已确认为一次性环境”的标记，否则
失败关闭。cgroup manager 另外要求专用 delegated root 存在且为非符号链接
目录，并可用 `cpu`/`memory`/`pids` controllers。

### Workspace rootfs 与借用 namespace 的实际证据

新建 `/workspace` 的固定 `0755` 权限不依赖 daemon 继承的 umask。PID1 finalizer 在
pivot 完成并验证实际 root 后，显式对当前 locked helper 线程执行 `unshare(CLONE_FS)`，
然后只在一次固定 `mkdirat` 周围将私有 umask 设为 `0022` 并恢复原值；原有
`fsPrivate` 标记不能代替这次与其他 shim Go 线程的分离。恢复在 target readback 前完成，
失败或取消不发布 ACK，被修改的 OS thread 保持 tainted 并在 helper 结束时丢弃。
`EEXIST` 只进入原有严格检查，既有目录不 chmod/chown；默认 ACL 等造成的非 canonical
结果仍拒绝，不扩大接管或修复权限。该修复使用普通子进程验证 mkdir/umask、纯注入模型
验证线程隔离及错误路径，不代表已完成真实 namespace/Workspace 验收，也不改变 ACK schema。

Workspace 专用 rootfs ACK v3 只由已验证 fresh mount namespace 中的 PID1 一次性
finalizer 产生；它在 pivot、fresh proc/dev 和可选 devpts 之后读取新的根 FD，不能使用
self-bind 前的源 FD 作为实际根 MountID。固定 `/workspace` 的目录与 mountinfo 缺挂载
事实一起绑定入 ACK。根与目标必须是 root-owned 0755 overlay directory，拒绝符号链接、
非空目标、已有子挂载或不完整 mountinfo。关闭任何新旧 rootfs 临时 FD 失败也不 ACK。

后续 pin 后端通过 `WorkspaceNamespaceAccess` 同步借用真实 mount namespace FD。
slim 保持 owner operation lock，前后验证 init 的 strong process/config/ns receipt，
确认借用 FD 的 nsfs Device/Inode，并从 held cgroup2 FD 读回 Device/Inode/MountID 与
实际 init membership。回调不得持有或关闭借用 FD；回调、取消、重新验证和 close 的
任一错误均向调用方传播。数字 PID 只用于强身份验证之后的 membership 比对，不用于
重新授权进程。销毁 wrapper 不证明 pin、mount 或 cgroup 已消失；这些资源的清理仍需
独立 typed absence 与 durable lease gate。

当前本切片提供真实生产接口和非特权 fake 回归测试，没有在普通主机执行 mount、
namespace、cgroup 操作；完整 Workspace kernel backend 的真实验收另行记录。

### cgroup v2 层级

已实现的逻辑布局：

```text
delegated-mydocker-root/
└── sandbox-<sha256(id)>/             process-free Sandbox controller parent
    ├── keeper/                       fixed Sandbox keeper leaf
    └── attempt-<sha256(id)>/         Container Attempt leaf
```

配置的 delegated root 和每个 Sandbox parent 在启用 child controllers 前都必须
确认 `cgroup.procs` 为空。Sandbox parent 自身从不承载进程：初始 profile 要求
namespace keeper 直接启动在固定 `keeper/` leaf，Attempt init wrapper 与其 workload
descendants 直接启动在对应的 `attempt-<sha256(id)>/` leaf；二者是 siblings。这样满足
cgroup v2 no-internal-process 约束，同时 controller 与 descendant accounting 仍归属
Sandbox 层级。keeper overhead 计入 Sandbox descendant aggregate；独立 keeper leaf
保留以后单独报告其开销的明确边界。

`KeeperPath`、`CreateKeeper`、`RemoveKeeper`、`KeeperMembership` 和
`ConfirmKeeperProcess` 提供最小的确定性 leaf API。membership confirmation 与
Attempt 一样只读，不会把 receipt 已绑定的进程迁移到 `cgroup.procs`；launcher
必须在捕获 strong process evidence 前把进程安全地创建在目标 leaf。

预留以下资源字段：

```text
CPURequestMilli
CPULimitMilli
MemoryRequestBytes
MemoryLimitBytes
PidsLimit
OutputSpoolLimitBytes
```

规范且版本化的 `Resources` 值存放在 `SandboxSpec` 中。Requests 保留在稳定的 Sandbox
上，代表未来的 scheduling/accounting intent。执行 `CreateContainer` 时，daemon 解析
默认值，将 `ResolvedResourceLimits` 复制到 immutable `ContainerSpec`；Attempt 子
cgroup 只消费这份已解析副本。该持久/API JSON 对 CPU 和 memory 分别保存
`*_unlimited` 布尔值与可空的数值，并始终保存具体 `pids_limit`；因此
`max` 和默认值在 clone、持久化与返回中都是显式事实，不需要重读 Sandbox
原始请求来推断。初始 API 不允许 Container 覆盖 Sandbox resource policy。因此，
连续 Attempts 会继承同一 policy，除非未来通过显式 Sandbox update 增加 spec generation。

所有字段都是采用所述单位的可选整数。request 不存在表示不保留调度资源。CPU 或 memory
limit 不存在表示在 delegated parent 范围内使用 cgroup `max`。`PidsLimit` 不存在时
使用已固定的 daemon safety default `1024`。提供的 memory byte 和 pids 值必须
为正数；CPU limit 在固定 `100000` µs period 下必须至少为 `10m`，因为
Linux `cpu.max` quota 的最小可用值为 `1000` µs。`1m`–`9m` 会在 domain/API
验证阶段被拒绝，不得等到创建 cgroup 后才失败。
如果两侧都存在，则 CPU request 不得超过 CPU limit，memory request 不得超过 memory
limit。在多核 host 上，CPU milli 可以超过 1000。

`OutputSpoolLimitBytes` 对应可选 `output_spool_limit_bytes`，范围 131072–1073741824
字节，由 Sandbox 复制到每个 Attempt；它限制 stdout/stderr 共用的完整编码 spool，
超限后明确记录截断并持续排空。该限制由 shim/log store 执行，不写入 cgroup，也不
代表 Workspace/upperdir 或全节点磁盘配额。版本、恢复和指定 revision 的验收范围见
[输出配额](output-spool.md)。

`WallTimeLimitMilliseconds` 对应可选 `wall_time_limit_ms`，范围为
1000–604800000 毫秒，由 Sandbox 复制到每个 Attempt；只接受显式 restricted 非 root
进程。生产入口已接入原 init 的 `CLOCK_BOOTTIME`，监督从消费 Start gate 到后代全部
回收的区间；不写入 cgroup，不从 daemon 请求超时推导。指定 revision `db5c7c8` 已通过
三个 prepared-rootfs 场景的真实 VM 正确性验收；版本、结果和剩余边界见
[Attempt 执行时限](attempt-wall-time.md)。这不代表完整 M5 或定时精度已验证。

Requests 本身不强制执行 quota，cgroup 实现不会把 request 字段写入任何
controller。CPU、memory 和 pids limits 分别转换为 `cpu.max`、`memory.max` 和 `pids.max`。
`cpu.max` 的 period 固定为 `100000` µs，CPU milli 采用向上取整的转换：
`quota = ceil(CPULimitMilli * 100000 / 1000)`；CPU limit 缺省时写入
`max 100000`。Memory limit 缺省时为 `max`，`PidsLimit` 缺省时为
`1024`。由于真实 cgroup v2 可以将非页对齐 `memory.max` 向上规整为 host
`PAGE_SIZE` 倍数，cgroup manager 从 `HostProbe` 获取 page size，写入请求值后将
`ceil(value / PAGE_SIZE) * PAGE_SIZE` 作为 canonical readback 期望。返回给上层并应持久
的是读回的 effective 值，而不是伪造原始非对齐值未被 kernel 调整。CPU、
memory 和 pids 语义读回不一致时，创建失败并回滚新建子 cgroup。

## 关键设计

- 只支持 cgroup v2 unified hierarchy；在不支持的 host 上让 preflight 失败。
- 创建一个不承载进程的 Sandbox controller parent，在其下创建固定 keeper leaf
  和每个 Attempt 的独立 sibling leaf。
- 将 cgroup identity/path 作为 metadata 持久化，但使用前必须验证。
- 释放 workload start gate 前应用 controls。
- 将 controller write 和 process attachment 失败视为生命周期故障。
- strong process evidence 已包含 cgroup identity，因此 `AttachProcess` 和 keeper
  confirmation 会在只读 membership observation 前后各验证一次进程，并要求 PID
  保持一致；退出、PID reuse 或任一次 evidence failure 都会失败关闭。它们只确认
  PID 已存在于目标 `cgroup.procs`，绝不写入
  `cgroup.procs` 迁移捕获后的进程。真实 launcher 必须在捕获 ProcessHandle/receipt
  之前，通过专用 launcher、`clone3(CLONE_INTO_CGROUP)` 或等价安全启动协议
  将 helper 创建在目标 Attempt cgroup 中。
- 在 kernel 提供验证能力时，读回 effective/current values。
- 资源 API 值使用稳定单位；将 kernel 字符串格式化限制在 cgroup 实现内部。
- 保持 `SandboxSpec.Resources` 的权威性，并持久化用于强制执行的已解析 Attempt
  limit 副本。
- 不得将 CPU request 用作 CPU quota，也不得将 memory request 用作 `memory.max`。
- 使用 cgroup v2 events 和 Attempt timing/identity 判断 OOM，不得仅凭 exit code。
- 将 peak/current counters 作为 observations，而不是 lifecycle truth。
- 对宿主机资源使用 deterministic owner key 和带证据的 receipt；operation 的
  rollback descriptor 在每一个 provider 副作用后与 stage event 一起原子 checkpoint。
- Linux M2 create 从无副作用的 `persist_intent` 开始；每次事务最多追加一个 receipt，
  不能把多个 acquisition 压进同一个未持久化崩溃窗口。
- 只有在状态事务中完成 receipt adoption 后，宿主机资源所有权才从
  operation rollback 转移到 Sandbox/Attempt inventory；失败操作必须先完成已验证
  rollback，不得只改写 metadata。

## 故障与恢复

Namespace、cgroup 和 M4B filesystem 步骤都参与 lifecycle rollback stack。在启动前
失败的 image-backed Attempt 按 receipt 的反向依赖拆除：Attempt 内 rootfs、bundle、
mount namespace、PID namespace、init wrapper、宿主 OverlayFS、snapshot、streams、
start gate、Attempt cgroup。init wrapper 必须保留到 Attempt 内 rootfs 已拆除，避免失去
进入其 mount namespace 和验证内部卸载的锚点。任一 inverse 失败时，系统记录失败并停止
清理其更早的依赖；不能在依赖仍存活时继续删除上游资源，后续 retry 从持久 rollback
进度继续。只有所有 Attempts
都不存在后，才能停止 keeper，并按 `Attempt leaf -> keeper leaf -> Sandbox parent`
的拥有关系逐层清理。每一步只删除已验证、空且无子节点的 exact path；禁止以递归删除
代替 leaf-to-parent cleanup。

Removal 是幂等的。`EBUSY`、仍有进程的 cgroups、遗留 mounts 或存活 processes 会保留
可恢复的 failure/cleanup condition 和详细 event；不得隐藏这些情况，也不得通过递归删除
host 文件来处理。Reconciliation 只枚举配置 root 下自有的 paths/handles，根据 durable
state 进行验证，并且绝不删除未知的 cgroup 或 namespace。

同一 owner 的 launcher `Ensure` 与 `Remove` 使用同一把进程内操作锁；`Remove` 持锁完成
精确进程恢复、终止、absence 证明和 control socket 清理。在 unlink socket 前还必须读取
launch journal，并确认它仍绑定 receipt 中完全相同的 `ProcessEvidence`。如果 recovery 已将
journal 绑定到新进程，旧 receipt 的迟到 `Remove` 只能返回 `already_absent`，不得触碰新
进程或删除新进程发布的 endpoint。

M2 本身只交付 checkpoint/receipt/reverification 与 Linux 原语，不交付 daemon。
M3 已有 daemon/engine/shim 协调、生产 Linux launcher 与启动恢复的非特权/注入测试，
且一次性 KVM 套件已验证 Running Attempt 在 daemon 关闭后由同一 FileStore 重开、
重新发现并接受经身份校验的 SIGTERM。恢复只使用已持久 receipt 重新发现并作用时
验证资源；无法证明身份时报告显式的
`unknown`/`orphan` condition，而不是信任裸 PID 或可变路径。

M4B recovery 还会校验 snapshot 元数据与目录 identity、OverlayFS mount table、bundle
schema/evidence 及它们共同的 OwnerKey；无法证明的对象保留为显式问题，不能因路径形似
就接管或删除。M4C 候选恢复又校验 allocation、namespace receipt、veth/bridge membership、
namespace 内地址/route 和 nftables evidence；slim 只在 owner、process、cgroup 与 namespace
身份重新验证后把短生命、`CLOEXEC` FD 交给回调，未知或 foreign identity 不会被接管或删除。

## 可观测性与评测点

正确性场景包括：

- namespace inode 相互隔离，并按预期共享 UTS/IPC/network；
- Attempt 内的 PID 1 和 `/proc` visibility；
- mount propagation containment 和 old-root absence；
- 受控负载下的 CPU quota 行为；
- memory limit 和 OOM classification；
- pids 限制的强制执行；
- process-free parent、keeper/Attempt sibling membership 和 leaf-to-parent cleanup；
- 拒绝加入无法通过身份验证的现有 namespace；
- 注入任意 namespace/cgroup failure 后的 cleanup。

Resource overhead 会度量每个 Sandbox 的 supervisor memory/cgroup cost，以及每个 Attempt
的 process/cgroup/mount cost。Stress tests 会比较重复执行生命周期前后的 cgroup、mount、
zombie、FD、goroutine 和 daemon RSS 数量；测试允许有文档说明的 caches 和 delayed
cleanup，而不会假定每个 counter 都能立即归零。

常规 correctness tests 不断言不稳定的 latency thresholds。正确性得到确认后，
benchmarks 可以记录 namespace/cgroup stage duration。

### 当前验证边界

已在非特权路径上验证：

- 通过 fake `Ops` 验证 namespace create/join/restore、pidfd 强身份、信号重验证与
  rootfs 操作顺序和故障传播；
- 通过 fake/临时 cgroup filesystem 验证 process-free Sandbox parent、keeper/Attempt
  sibling leaves、controller 写入/读回、leaf-to-parent 精确清理、
  requests 不 enforcement、`8193` bytes 在 `4096` page size 下读回 `12288`、
  双重身份验证包围的只读 membership、PID reuse 失败关闭与 OOM counter delta；
- 通过状态和生命周期单元测试验证 checkpoint、receipt 不可变性/adoption、
  单次 acquisition acknowledgement、Start 必经 attach/gate/observe、failure rollback
  完成前不得提交失败终态，以及 provider 契约的所有者绑定；
- 通过临时目录与 fake mount operations 验证 M4B snapshot/OverlayFS/bundle 的 owner
  evidence、实际 namespace receipt 绑定、动态 source 解析、反向清理与恢复拒绝规则；
- 通过 typed fake rtnetlink/nftables backend 与 launcher tests 验证 M4C 强 network namespace
  FD、link/config/firewall evidence、逆序 cleanup 和 foreign replacement 拒绝；
- 上述包通过常规单元测试、race detector 和 `go vet`。

2026-08-25 还在任务专用、可销毁的 Ubuntu 24.04 KVM 来宾机（Linux
`6.8.0-137-generic`、unified cgroup v2、`cpu memory pids`）中验证：

- 双重 opt-in、root/路径/marker、namespace/mount/pidfd、cgroup controller 与
  `clone3(CLONE_INTO_CGROUP|CLONE_PIDFD)` 的全部 fail-closed 前置门；
- 真实 namespace 创建/重新加入、prepared-rootfs self-bind/`pivot_root`、新 `/proc`
  中的 PID 1、最小 `/dev`、hostname、DNS 和 loopback；
- process-free Sandbox parent、keeper/Attempt sibling membership，500m CPU、64 MiB
  memory、64 pids 的 controller 读回，以及 128 MiB 场景的 OOM-kill counter 归因；
- daemon reopen 后的身份重验证、SIGTERM、自然退出，以及每个场景的 leaf-to-parent
  cleanup；套件退出后专用 cgroup root 无 child/member，工作根无 mount/shim 残留。

普通开发宿主机没有运行上述特权行为，只负责源码传输和日志收集。M4B 的真实
OverlayFS/image-to-process 场景不属于上述 2026-08-25 M2/M3 证据，而是由 commit
`1531ed4d130803e7fb08240ad3eb4e00da51f1ce` 的 2026-09-03 独立 M4A/M4B run 验收；
完整 hash 见 [rootful 验收记录](../../integration/rootful/README.md#m4am4b-2026-09-03-正式验收记录)。
M4C 的真实网络 suite 和独立 evaluator 已在 `3dabc37` 通过正式门。特权故障注入全矩阵、
长期压力、hostile-workload 与跨发行版/kernel 场景仍未运行，不得由 M2/M3 正确性验收
或 M4B 非特权测试推断。

特权验收只能在专用、一次性 Linux VM 或等价隔离宿主机放行。该环境需要：

- rootful 执行与所需 namespace/mount/pidfd 内核能力；
- 专用且确认由 mydocker 所有的 cgroup v2 delegated root，可用并可启用
  `cpu`/`memory`/`pids` controllers；
- 与宿主机的 mount/cgroup/process 资源隔离，并允许销毁和重建整个验收环境；
- 显式的 privileged-test opt-in，preflight 全部通过后才运行集成、故障和压力测试。

## 未来集群兼容性

集群调度使用 `CPURequestMilli` 和 `MemoryRequestBytes`；node-local enforcement 使用
`CPULimitMilli`、`MemoryLimitBytes` 和 `PidsLimit`。agent 创建 Sandbox 时会传递完整、
规范的 `Resources` 值。后续 Container 创建引用该 Sandbox policy；agent 不会发送可独立
修改的 limit 副本，也不会写入 cgroup 文件。本地 API 会随 observed status 一同报告
解析后的 effective limits。

Resource-aware scheduling policy、overcommit、Spread 和 Bin-Packing 属于集群关注点。
父子 cgroup accounting 和 limit correctness 仍属于 2.0 runtime 关注点。

## 验收条件

M2 里程碑的以下条件已经由非特权测试与一次性 KVM 场景共同闭合：

- supported-host preflight 能区分 cgroup v2 和必需的 namespace features；
- new/join namespace paths 都有正向和负向 integration tests；
- 在隔离 host 中验证 `pivot_root`、`/proc`、propagation 和 teardown；
- CPU、memory/OOM 和 pids controls 通过确定性的 correctness scenarios；
- requests 与 limits 分别持久化，且前者绝不会隐式改变 enforcement；
- absent/default values、units、ranges、request-versus-limit validation 和解析后的
  Container limit 副本通过 API/persistence tests；
- process-free parent 与 keeper/Attempt sibling membership 在 daemon restart
  reconciliation 后保持正确；
- 注入 setup failures 后可以 rollback，且不泄漏自有的 mount/cgroup/process；

M4B 的指定 commit 已在专用一次性 rootful VM 中证明真实 OverlayFS 的 owner/mountinfo
复核、image-backed init/PID/mount/bundle/rootfs 顺序、gate 最后释放，以及创建失败和
删除后的 OverlayFS/snapshot/bundle 无残留。该证据不自动覆盖当前 M4C 候选 revision。

M4C 的强 namespace FD、veth/route/firewall 和恢复实现在指定 revision 已通过独立
rootful KVM suite 与公共 evaluator 验收，完整 hash 见
[M4C 正式记录](../../integration/rootful/README.md#m4c-2026-09-07-正式验收记录)。
普通宿主上的 fake backend 或 tagged 编译不能替代这项验收。

以下是 M5/生产化门，尚未由 M2 `Verified` 覆盖：

- 长期 stress observations 能说明 cgroup、mount、zombie、FD、goroutine 与 RSS 行为有界；
- 特权 setup/teardown 故障矩阵、跨 kernel/delegation 组合与 hostile-workload 安全
  profile 通过独立验收。

## 未决问题

- systemd 和非 systemd host 上确切的 cgroup root/delegation 契约。
- `memory.high` 是否作为单独的 enforcement field 暴露，而不是从
  `MemoryRequestBytes` 推断。
- 后续 milestones 中最小的 `/dev`、capability、seccomp 和 LSM policy。


### Workspace 清理的严格进程退出与 cgroup 读回（开发中）

Workspace namespace pin 会在 wrapper 退出后保留挂载视图，因此新增的
`VerifyWorkspaceAttemptQuiescent` 仅证明清理前的进程/cgroup 前置条件，不证明 mount
或 namespace 已经消失。后端必须另外提供 mount absence、释放所有借用 FD、normal
unpin 和独立 pin absence，才可释放 lease。开发工作树已接入实际 attachment backend、
engine 与公共 API；新组合的真实 KVM 门仍待完成。

该方法只消费原 owner/Attempt 的 canonical init 与 cgroup receipts，以及 pin 创建时
独立读取并写入 backend journal 的 cgroup device/inode/mount ID。它在 owner lock 内
要求 same-boot 的严格 init 退出事实，使用保留 FD 有界读取 `cgroup.procs`、
`pids.current`、`cgroup.events` 与直属目录清单，确认成员和 pids 为零、populated 为零
且无子 cgroup；重开配置路径并在读取前后比较原身份，任何取消、读取或关闭错误都拒绝。

独立 `isolation.WorkspaceProcessExited` 使用 pidfd 只读 signal-zero probe、当前 boot
和 `/proc/<pid>/stat` starttime 区分退出/PID 复用。同 boot、同 PID、同 starttime 的
executable 或 cgroup 漂移是 unknown，不能因原 cgroup 恰好为空就放行；单独缺失 exe
或其他 procfs 字段也不证明退出。旧 `ProcessEvidencePresent` 的匹配语义保持不变，
Workspace cleanup 明确不能退回该旧谓词。跨 boot 由后端独立 absence 契约处理，
不得重用旧 cgroup MountID。普通 fake-proc 和临时目录测试覆盖上述反例，不代表该
新增调用链已通过真实 Workspace mount 或 hostile-workload 验收。

## M5 存储配额开发增量

固定 ext4 project quota 策略、私有 FD 内核适配器，以及带独立 owner 记录、
boot/unique-mount 校验的持久 allocator 已进入独立开发工作树，仅通过普通注入验证；
当前 allocator schema 3 保存 schema 1 原目录绑定、标签准备和单向 retiring/retired
协议，标签修改前先持久化原 inode 图。Workspace 源已有通用 owner2/fresh/delete2
原目录记录；Snapshot 的通用稳定创建/取消/删除也保留原无配额语义，不能原地补标。
新 Snapshot quota creator 已保存完整 reservation、UUID/generation/project 出生属性
并调用 manager 准备 labels，但只保留私有 staging，不发布可执行 Snapshot，取消与
退休仍待完成。engine 另已把原创建 binding/fingerprint/Sandbox 传到 SnapshotRequest。
新增 manager 的分步出生采集和只读准备阶段观察，供后续 creator discovery 接线；
原 InspectDirectories 含同步和 quota 查询，OpenManager 也可能同步/提升原 next，
两者均不能替代无副作用的全局库存发现。
新增 DiscoverManager/List 只读保留完整原控制库存和 root flock，再由 Activate 重核
原文件后同步/提升原 next 并转移同一 FD。未激活的 discovery 现可执行四项原目录
只读观察；Snapshot 的 DiscoverSnapshotStore 不经普通构造器，只打开并保留既有
原管理目录和库存，再通过该 observer 核对 quota staging。Workspace 源请求也已传递
原 create fingerprint，保持历史磁盘格式不变。daemon 的完整打开顺序仍待接线。

独立 `deny_project_mutation_v1` seccomp guard 已有固定解析、实际 Linux 安装适配器
和最终 exec-stop 双 filter 精确验证入口，普通测试覆盖 ioctl 编码/高位别名、安装
顺序和失败读回；原 restricted-v1 字节及默认执行路径保持原样。shim/bundle 尚未
选择或调用新 guard，所以跨 boot 恢复、creator 清理证据与实际执行保护仍待完整接线。
当前公共 API 没有可用的 storage quota 字段。范围、ABI、副作用和后续验收要求见
[Workspace 与 Attempt 存储配额](storage-quotas.md)。M5 整体继续保持 In progress。

### Executor PID1 的 Workspace 目标

在已有的双向 pivot 和 private-devpts 视图中，Workspace 准备命令绑定实际 Bundle 的
租约摘要、原 PID/mount namespace 和 DNS。带 I/O 的 v4 命令保留相同的 v3 Workspace
输入。PID1 在新锁定线程里比对已持有的 overlay 根 FD 与当前根，再创建或核验
固定的空目录 `/workspace`。回执包括实际目录和挂载身份。daemon 获取回执时，actor
复查原进程、cgroup、Gate/Streams、当前根与 wrapper 保存的完整准备结果。之后由
attachment provider 单独核验实际数据挂载。已配置来源、挂载和清理原件仍是开放
Workspace Bundle 准入的前置条件。

actor 管理的配额 Workspace 可另设 `workspace_pin_root`。该目录必须是独立的
root 私有 ext4 挂载点，启动时检查并独占持有。PlanPin 在原 data FD 借用期内
核对 PID1 的进程、mount namespace 及 cgroup，回传与当前 boot 绑定的意图。
EnsurePin 用已经回读的同一意图获取独占数据描述符并通过原 attachment store
创建 nsfs pin。原始 cgroup 的名字和描述符、PID1 自身的 wait 结果及当前空组
是退出后清理的校验条件。

Executor 的数据挂载使用独立 pin 内原先提交的 MountIntent。宿主读取实际数据树的
设备、inode、两个 mount ID 和 ext4 根，PID1 在同一根 FD 下再次打开固定目标并验证
整张 mountinfo 仅新增对应的私有 RW 或 RO 行。E 的首次启动依赖该原件。反向 pivot
保留这条挂载行，仅核验固定目标重新位于管理目录内。PID1 被唯一定义的 wait
回收且原 cgroup 为空后，清理在原 pin 下核对恢复的管理根和 overlay、正常卸载
数据，再移除 nsfs pin。原 data FD 的关闭记录需要上述两项属实的缺席证明。

最终解除 overlay 前，actor 核对两份完整 mountinfo。反向 pivot 的记录须包含原 Workspace 的挂载行，解除并退还租约后的实时记录须与正向 pivot 前的整表一致。这会同时检出尚未解除的 Workspace 和被替换的其他挂载。

### 公开 OCI Attempt 的内存归因复验

`TestNativePublicExecutorOOM` 仅在专用一次性来宾中运行。它以公开 API 创建 128 MiB、
64 个任务上限的 Attempt，在 Start 前核实实际 cgroup 和来宾零 swap。测试镜像中的受信
Executor 完成应用就绪握手后，对一个固定的 160 MiB 缓冲区执行一次 SHA-256 计算。
测试在同一 cgroup 目录描述符上保存前后 `memory.events.local`、实际限额及内存读数。
通过须同时取得原 cgroup 的 OOM 与 OOM kill 计数增量、公开 Wait 的 SIGKILL 与
`oom=true`、原 11 项资源清理与 Sandbox 清退。来宾 OOM 与宿主 QEMU 的 OOM 计数分别核查。

Start 返回的原始 phase 取决于 daemon 在放行 gate 后首次看到的状态。公开回包、
按相同 ID 读取的 operation、原请求的指纹与目标、含完成事件的 FileStore 原件均在
判定前保存。若回包为 Running，后续 Wait 必须报告同一进程的捕获终态；若回包
已为 Stopped，Start 与独立 Wait 必须给出相同的完整 outcome，包括信号和原始时间。
后一种路径没有观察到公开 Running 投影。两种路径均须通过相同的应用就绪检查，
在 Wait 后从同一 Attempt 的 QuotaLogs 再次核对原就绪帧，核对 PID1 在该次就绪
握手记录的原 E 身份与 cgroup 成员，并完成下述 v4 终态、计数与全部清理核验。
Unknown、启动失败和缺少就绪原件均不满足正例。

外部 Executor 在应用就绪后直接遭遇内核 SIGKILL 时，PID1 可以保留单独的原进程
wait 结果和 Attempt 的局部 OOM 证据。采样使用 actor 在 clone 时保留、只传给
PID1 的原 cgroup 目录 FD。PID1 在回复第一帧应用就绪请求前读取一次，在原 E
完成唯一 consuming wait、所有子进程均已回收且两条原管道关闭后再读取一次。
两次均核对 boot、设备、inode、普通与唯一 mount ID、原 membership 和同一个
有限的 `memory.max`。原成员读数先是 PID1 和 E，随后只有 PID1。
可接受的 `memory.events.local` 增量要求 oom 增加、oom_kill 恰增一、
oom_group_kill 不变。原 E 的 SIGKILL 独立来自已核对 UID 和身份的真实 waitid。

该判定只用于无时限、从未启动命令、正常完成第一帧就绪回复后在帧边界收到 EOF
的原会话。显式信号发送尝试、普通协议错误、额外成员、读数缺失或控制文件身份
不符均保留原有的不确定结果。PID1 的私有终态采用 v4，保存在
`child_exit.external_oom` 中的前后原始计数、原身份、等待状态和关闭事实
随终态一起校验。重开仅恢复已写入的事实。v1–v3 继续按各自历史格式读取。
应用输出缺少最终确认，公开 QuotaLogs 保留 `unsealed`。daemon 根据创建时的
独立持久化 cgroup 收据和终止后的局部读数确定公共 `oom`。
