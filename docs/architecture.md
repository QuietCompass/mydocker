# mydocker 2.0 架构

**状态：** M3 Verified（限精简 provider 范围）；M4A、M4B 在指定 revision 上已
Verified（正确性范围）；M4C 在指定 revision 达到 Verified（正确性范围）。M1 已验证纯领域模型、状态机、
operation/event、rollback、事务状态边界和两阶段协调契约。M2 的 rootful Linux
isolation/cgroup v2 原语、宿主机所有权收据与 provider 契约，以及 M3 的 FileStore、
engine/shim/provider 编排、HTTP/JSON UDS API、`pkg/client`、CLI、logs/events、recovery
watcher 和评测基础均通过非特权测试。2026-08-25，生产 `LinuxShimLauncher` 组合又在
一次性 Ubuntu 24.04 KVM 来宾机中通过真实 namespace/mount/PID 1/cgroup v2、
none/loopback、daemon reopen、信号和 OOM 验收。M4A 的 image/content/unpack 与 M4B
的 snapshot/OverlayFS/bundle/image-to-process 又在 2026-09-03 的一次性 KVM run
`m4ab-1531ed4-20260903t1442z` 中通过；该结论仅绑定 commit
`1531ed4d130803e7fb08240ad3eb4e00da51f1ce`，不是 `Measured` 或生产安全声明。
M4C 的 schema-v8 策略、生产 Linux network provider 与 evaluator 已在 commit
`3dabc377a70dfc147e58ddac9a1b7ce05b47d84c` 的独立 fresh KVM correctness/evaluation
门通过并封存，见 [M4C 正式记录](../integration/rootful/README.md#m4c-2026-09-07-正式验收记录)。上述结论均不
覆盖 hostile-workload 安全、M5 长期可靠性或 M6 性能。

本文档是跨功能架构的主要依据。生命周期、隔离、镜像与文件系统、网络、
守护进程/API 以及面向集群的详细行为，分别记录在 [`features/`](features/) 下的
对应文档中。

## 1. 目标与非目标

### 目标

mydocker 2.0 定位为 **Node-local Container Execution Engine（单节点容器执行
引擎/执行面）**。它要回答的是：一个 Linux 节点如何以正确、可恢复、可诊断且
可度量的方式，把镜像变成运行中的工作负载并管理其生命周期。它将：

- 将稳定的 Sandbox 与每一次具体的 Container Attempt 分离；
- 明确生命周期转换和所有权；
- 使用守护进程而非短生命周期 CLI 作为生命周期权威；
- 使用 cgroup v2 和父子资源层级；
- 消费 OCI Image Layout，验证内容并将有序 layer 准备为每个 Attempt 的 rootfs；
- 持久化带版本的状态，并在重启后将其与宿主机实际状态进行协调；
- 让部分失败的回滚与重试行为可测试；
- 暴露版本化本地 API，供未来的节点代理调用；
- 先建立正确性和可靠性，再度量并优化性能。

之所以需要完全重写，是因为旧版的状态、PID 所有权、命令编码、cgroup v1
假设以及清理行为都与单体 CLI 紧密耦合。在验证新生命周期模型之前保持这些格式
兼容，会反过来限制新模型。Legacy 版本仍可通过 `v0.1.0-legacy` 定位；选择性复用
必须建立新的边界并配套测试。

### 非目标

2.0 初期不提供：

- 调度、放置、心跳、租约、etcd、集群控制器或节点代理；
- 多节点 overlay 网络或集群 API 服务端；
- 并发边车容器、init container 或完整的 Pod 语义；
- Kubernetes CRI、kubelet 集成或兼容性声明；
- 完整的 OCI 或 containerd 协议兼容性；
- Dockerfile/build graph、构建缓存或其他镜像构建能力；
- 将运行中容器导出为镜像的 `commit`，以及 `push` 或 registry server；
- rootless 运行；
- 在所有权和可达性规则设计完成前进行垃圾回收；
- 在可复现基线定位出真实瓶颈前进行优化。

未来的集群项目回答另一个独立问题：期望的工作负载如何跨多个节点放置、协调和
恢复。它消费本地 API，而不会把运行时内部实现扩散到控制平面。

## 2. 组件模型

这里必须先区分四种不同概念。**进程边界**说明谁可以独立启动、崩溃和重启；
**Go package** 只是同一进程内的代码依赖边界；**领域对象**是被持久化和操作的事实；
**未来能力边界**则只描述职责，不代表仓库中已经存在同名进程或目录。按功能拆分
`internal/` package 与按 `dockerd`、`containerd`、`runc` 拆分进程是两个正交问题，
不能从目录名推断进程拓扑。

### 当前进程拓扑

```mermaid
flowchart LR
    User[用户] --> CLI[进程：mydocker CLI]
    Eval[进程：mydocker-eval]

    subgraph DaemonProcess[进程：mydockerd]
        API[internal/server + internal/daemon<br/>传输与 DTO 适配]
        Engine[internal/engine<br/>生命周期编排]
        Store[FileStore<br/>持久权威事实]
        Providers[provider + filesystem + network + slim + isolation + cgroupv2<br/>宿主机动作适配]
        API --> Engine
        Engine <--> Store
        Engine --> Providers
    end

    CLI -->|版本化 HTTP/JSON over UDS| API
    Eval -->|通过 pkg/client 直接访问 UDS| API
    Providers -->|启动、校验、控制| Keeper[进程：mydocker-shim<br/>keeper 模式，每个 Sandbox 一个]
    Providers -->|启动、校验、控制| Init[进程：mydocker-shim<br/>init/PID 1 模式，每个 Attempt 一个]
    Keeper --> SharedNS[Sandbox 的 UTS / IPC / network namespaces]
    Init --> AttemptResources[Attempt 的 PID / mount / rootfs 视图 / 子 cgroup]
    Init --> Workload[用户 workload 进程树]
    Agent[未来的 mydocker-agent] -.->|只调用同一版本化 API| API
```

图中的方框不都对应目录，也不都对应进程。当前关键名称的准确含义如下：

| 名称 | 当前类型 | 当前职责 | 明确不是什么 |
| --- | --- | --- | --- |
| `mydockerd` | 常驻可执行进程 | 暴露本地 API，持有权威状态，驱动恢复、串行化生命周期并管理 shim | 不是某个单纯的“daemon 功能目录” |
| `internal/engine` | `mydockerd` 内的 Go package | 按状态机编排 provider、checkpoint、幂等重放、回滚与恢复 | 不是独立 daemon，也没有自己的 socket/PID |
| `mydocker-shim` | 独立可执行进程 | keeper 模式维持 Sandbox 共享 namespace；init 模式作为 Attempt 的 PID 1 wrapper，控制 gate、监督并回收 workload 进程树、保存终态 | 不是 API 权威来源，也不决定全局状态转换 |
| `mydocker-eval` | 独立评测进程 | 通过 `pkg/client` 和公共 UDS API 执行受控场景，定义 sample 边界并保存原始证据 | 不是 daemon、provider、runtime 层或生命周期权威，也不导入 `internal/` 实现 |
| `mydocker-runtime` | 目标职责名称 | 表示 bundle/rootfs 到 Linux process 的低层能力边界 | **当前没有** `cmd/mydocker-runtime` 二进制；不能按已实现组件描述 |
| `Container Attempt` | 持久领域对象 | 表示稳定 Sandbox 中某一次不可变执行实例；拥有进程、PID/mount 视图、子 cgroup、日志、outcome 与 rootfs receipt；image-backed 路径还拥有独享 snapshot、OverlayFS mount 和 bundle | 不是进程、服务、package 或目录；其执行载体才是 init shim 与 workload |

当前 `mydockerd` 同时承载了 Docker 体系中 `dockerd` 的节点 API/策略职责，以及
`containerd` 的一部分状态、任务编排和 shim 管理职责；项目规模尚不足以证明再拆一个
常驻 daemon 更正确。`mydocker-shim` 最接近 `containerd-shim`。`runc` 对应的是低层
进程创建职责：M3 已实现的子集由 `internal/slim`、`internal/isolation`、
`internal/cgroupv2` 与 shim 协作承担；M4B 已将版本化 bundle 接到同一能力边界，当前没有独立的
短生命周期 runtime 进程。未来只有在安全隔离、升级边界或独立兼容性确实需要时，才考虑
把这部分收敛成一个 `mydocker-runtime`/OCI runtime 风格的二进制；`engine` 和公开 API
不应因此改变语义。

因此，这些映射只是职责类比，并非兼容性声明，也不是一比一复刻：

| Docker/containerd 体系 | 典型职责 | mydocker 当前对应物 |
| --- | --- | --- |
| `docker` CLI | 将用户请求发给 daemon，本身不持有 detached workload | `cmd/mydocker` |
| `dockerd` | 对外 API、节点策略和高层资源编排 | `cmd/mydockerd` 的 API、策略和资源权威职责 |
| `containerd` daemon | 管理 content/snapshot/task 生命周期并协调 shim | 暂未单独拆进程；状态、M4A content/image/unpack、M4B snapshot/mount/bundle、M4C network、任务编排和 shim 管理位于 `mydockerd` 内 |
| `containerd-shim` | 在上层 daemon 重启或退出边界之外保持并监督具体 task | `cmd/mydocker-shim` 的 keeper/init 两种模式 |
| `runc` | 以 OCI bundle 创建 Linux 进程后退出的低层 runtime | 暂无独立二进制；低层能力由 slim/isolation/cgroupv2/shim 组合承担，M4B 的版本化 bundle 由该组合消费 |
| container/task execution | 被管理的执行实例及其进程 | `Container`/`Container Attempt` 领域记录及其 init shim/workload |

### 目标功能边界，而非目标进程清单

M4A 已增加 image/content/unpack，M4B 已增加 snapshot/mount/bundle，M4C 候选实现
已增加 Sandbox network。下面的图按职责
分层，方框可以先是 `mydockerd` 内的 package；除非后续决策明确说明，否则它们不表示
需要新增同名 daemon：

```mermaid
flowchart TD
    API[版本化本地 API] --> Engine[engine 用例编排]
    Engine --> ImageSvc[ImageService]
    Engine --> NetworkSvc[Sandbox 网络协调]
    Engine --> Store[版本化状态存储]
    Engine --> Observe[事件 / 日志 / 指标]
    Engine --> RuntimeBoundary[低层 runtime 能力边界]
    ImageSvc --> Content[ContentStore / Unpacker]
    Content --> Snapshot[Snapshotter / MountManager / BundleBuilder]
    Snapshot --> RuntimeBoundary
    NetworkSvc --> RuntimeBoundary
    RuntimeBoundary --> Kernel[进程 / namespace / mount / cgroup v2]
```

依赖通过窄接口指向内层。宿主机相关实现可以依赖 Linux 原语；状态和 engine 包
依赖接口，而不依赖评测工具或未来的集群类型。

当前 M3 已经把 CLI → UDS server → daemon service → engine → provider 的版本、
身份、幂等性和恢复边界组合起来，并实现生产 Linux launcher 与 shim/keeper/PID 1
路径；普通开发主机上的纯测试之外，任务专用 KVM 验收还覆盖真实 hostname/DNS、
none/loopback、namespace、mount、cgroup、daemon reopen、signal 与 OOM。完整证据边界见
[rootful 验收记录](../integration/rootful/README.md)。
M4A 另已把 `image import/ensure/get/list/remove` 经相同 UDS/client 边界接到进程内
`internal/image`、`internal/content` 和 `internal/unpack`；Image operation recovery
发生在 UDS 绑定前。M4B 又把不可变 image digest 接入 Container create provider；
prepared-rootfs 兼容路径保留，但一次请求必须在 image digest 与 prepared-rootfs ID 中
恰选其一。

### M4A/M4B 已实现的镜像到进程数据路径

外部 builder 生产镜像；mydocker 只消费镜像，并负责从不可变镜像身份到 Linux
进程之间的节点本地执行路径：

```mermaid
flowchart LR
    Builder[外部 Builder] -->|OCI Image| Layout[OCI Image Layout]
    Layout --> ImageService
    ImageService --> ContentStore
    ContentStore --> LayerUnpacker
    LayerUnpacker --> Snapshotter
    Snapshotter --> MountManager
    ImageService --> ProcessMerge[合并 image process 默认值]
    ProcessMerge --> Init[受 gate 约束的 init wrapper]
    Init -->|实际 PID/mount namespace receipts| BundleBuilder
    MountManager --> BundleBuilder
    BundleBuilder -->|已复核的动态 rootfs source| Rootfs[Attempt 内 rootfs]
    Rootfs --> Start[Start 释放 gate 并启动 workload]
```

这条路径分为两个可独立恢复和度量的阶段；第 1 项由 M4A 实现，第 2 项由 M4B 实现：

1. `ImportImage` 将 OCI Image Layout 解析为镜像对象，ContentStore 原子接收并验证
   manifest、config 和压缩 layer blob，LayerUnpacker 按顺序准备不可变文件系统层；
2. `CreateContainer` 先以解析后的镜像 digest 确认内容可用，再为新的 Attempt
   准备可写 snapshot 和单一 owner-scoped OverlayFS merged root；随后创建受 gate 约束的
   init wrapper 及 PID/mount namespaces，用它们的真实 receipt 生成带版本 bundle，最后
   从已复核 bundle 解析动态 rootfs source，在 Attempt mount namespace 内准备 rootfs。

M4B 的公共输入在 `image_digest` 与 prepared-rootfs ID 之间恰选其一。image-backed
请求允许 argv 为 `nil`，此时由已验证 image config 的 Entrypoint/Cmd 生成最终 argv；
Container 中显式提供的结构化 process 字段按定义覆盖或合并 image 默认值。M4B
尚未实现 workload UID/GID 切换，因此 image config 的 `User` 非空时会在任何 workload
启动前失败关闭，绝不会接受该字段后仍以 root 静默执行。最终 bundle 的 process 还会与
启动 init 时使用的同一 digest/override 重新解析结果作精确证据比较，漂移时回滚。
MountManager 只拥有上述单一 OverlayFS 根，不提供通用 nested mounts 列表。Attempt 内
固定的 `/proc` 和最小设备挂载仍属于既有 isolation/rootfs 准备路径，不能据此声称已实现
任意 bind/tmpfs/nested-mount API。

image-backed create 的 canonical receipt journal 顺序固定为：

```text
Attempt cgroup
-> start gate
-> streams
-> snapshot
-> host OverlayFS mount
-> gated init wrapper
-> PID namespace
-> mount namespace
-> bundle（绑定上述实际 namespace receipts）
-> Attempt 内 rootfs
```

默认路径只有最后一个 rootfs receipt 也完成 checkpoint 后，`StartContainer` 才能释放 gate。
显式 `managed-oci-io-v1` 增加最终 `rootfs → admit_io → Created`：真实 source owner
持锁和原 FD，在已 Prepared 的原 init 上先原子持久 IOIntent，再唯一写入全部盘的四轴
及 swap0，完整读回后 SealIO。它使用 FileStore v16/config+bundle v7，不改变 nil 旧路径。
shim 自身拒绝未 seal 的 Release；可能写过的部分失败恢复只读、不 repair，IO release
延至原 cgroup absent。覆盖范围与尚未关闭的 foreign FD/受信映射边界见
[I/O 限制](features/io-limits.md)。
删除和创建失败回滚按相反依赖顺序执行；init wrapper 至少保留到 Attempt 内 rootfs 已
卸载，随后才清理 bundle、namespace receipts、init、宿主 OverlayFS 和 snapshot。若某个
inverse 失败，则停止清理更早依赖并保留可重试进度。

镜像引用是可变的用户意图；解析后的 digest 才是执行身份，必须在 Attempt 创建前
持久化。filesystem 与底层 runtime 能力边界只交换经过验证的 bundle projection、rootfs、
结构化进程参数、mounts、namespaces 和 cgroup path；它们不理解 tag、registry、layer
下载或 image cache。当前该边界不是
`mydocker-runtime` 独立二进制。具体对象、API、回滚和评测契约见
[image-filesystem.md](features/image-filesystem.md)。

## 3. 核心领域模型

以下是语义定义，而不是 Go 声明。

| 对象 | 含义 |
| --- | --- |
| `Sandbox` | 稳定的工作负载身份，以及共享环境资源的所有者 |
| `SandboxSpec` | 初期不可变的 hostname、DNS、labels、网络及规范工作负载资源 |
| `SandboxStatus` | 观测到的生命周期状态、网络/cgroup 挂接、keeper 身份及 conditions |
| `Container` | Sandbox 下单次执行请求的 API/持久化聚合对象 |
| `Container Attempt` | 面向内核的执行子记录，包含进程和执行资源 |
| `ContainerSpec` | 当前公共 API 包含结构化进程覆盖、强制限制，以及恰选其一的 image digest 或 prepared-rootfs ID；image argv 可为 `nil` 并由 image config 补齐 |
| `ContainerStatus` | 聚合 phase，以及对其规范 Attempt 结果的原子投影 |
| `Image`（M4A） | 用户和 engine 可见的镜像记录，将可变 reference 映射到已验证的 manifest digest |
| `Content Blob`（M4A） | 由 digest 标识的不可变 manifest、config 或压缩 layer 内容 |
| `Unpacked Layer`（M4A） | 校验并应用 OCI layer/whiteout 语义后发布的不可变文件系统层 |
| `Snapshot`（M4B） | 基于不可变镜像层、由单个 Attempt 独享可写层的文件系统状态 |
| `Bundle`（M4B） | 由镜像配置、ContainerSpec 覆盖、rootfs、资源与实际 namespace receipt 生成的 runtime 输入 |
| `Resources` | Sandbox spec 中的值，分别包含 requests、limits 和进程限制 |
| `Generation` | 权威组件接受的单调递增期望 spec 修订号 |
| `ObservedGeneration` | 其影响已被协调并报告的最高 generation |
| `OperationID` | 客户端生成的身份，用于标识跨重试和多个 stage 的一次外部生命周期意图 |
| `Event` | 关于某次 operation 或资源转换的有序事实，包含结果和原因类别 |

ID 只用于标识记录；它们不能证明某个宿主机进程或内核资源仍属于该记录。进程
身份必须包含更强的证据，例如 pidfd、进程启动身份，或 supervisor 持有的句柄。

首版 API 保持 Sandbox 和 Container 规格不可变：create 将 `generation = 1`，且仅在
该规格协调完成后，`observed_generation` 才变为 `1`。Start、kill、stop 和 delete
会改变生命周期 phase，但不会增加 spec generation。未来显式的 update API 必须使用
expected-generation 前置条件并递增 generation；在此之前不存在隐式变更或乱序 spec
更新。集群 Task/Assignment generation 属于独立的版本域。Generation 永远不能替代
生命周期 phase 或 event sequence。

## 4. Sandbox 与 Container Attempt 的边界

### 所有权

在初始 API 中，每个用户可见的 `Container` 恰好有一个 `Container Attempt`。
Container 记录拥有不可变的请求/spec 以及查询/日志身份；其 Attempt 拥有内核执行
及执行结果。`CreateContainer` 同时创建二者并返回两个 ID。`GetContainer`、
`ListContainers`、日志和事件都显式暴露 Attempt ID。终态之后的工作负载重试，
会在同一 Sandbox 下创建新的 Container 和 Attempt，而不会修改旧记录。这个一对一
规则为未来一个稳定 Container 对应多个 Attempts 留出空间，同时不会让当前尚不支持
的基数关系产生歧义。

| Sandbox 拥有 | Container Attempt 拥有 |
| --- | --- |
| 稳定 ID 和生命周期 | Attempt ID 和生命周期 |
| UTS、IPC 和 network namespaces | 默认拥有 PID 和 mount namespaces |
| Hostname 和 DNS 配置 | 用户进程及结构化 argv/environment |
| network namespace 与 none/loopback；M4C 候选路径还拥有单 bridge 挂接、IPv4/route/DNS、control/preview publication 与 egress 策略 | rootfs mount 视图与 receipt；image-backed 路径还拥有 bundle、OverlayFS mount 和独享 snapshot |
| 父 cgroup 和规范 `Resources` | 子 cgroup 和解析后的强制限制 |
| Labels 和 keeper/supervisor 身份 | 规范 stdout/stderr、退出码、signal、OOM 结果 |

Sandbox 不是空壳。M3 已让它在顺序 Attempts 之间保持工作负载身份、namespace
keeper 和父 cgroup 边界；M4C 候选实现将同一稳定语义扩展到分配地址、route
和网络策略。这些身份可跨顺序 Attempts 保持，而无需让运行时理解调度；
其真实内核行为已在 M4C 指定 revision 通过正式验收。

M5 开发工作树新增不可变 `AttemptRootfsViewSpec`，首值 `private-devpts-v1` 只接受
image-backed、显式 restricted 的 Attempt。它在 Attempt mount namespace 内提供固定
私有 devpts，保持现有 lifecycle receipt 顺序；并将完整 plan、实际镜像和 mount 读回
绑定到 bundle/config/ACK。根权限修复后的 `e67a4a3` 已通过真实 devpts 正式验收，
具体证据见[rootful 记录](../integration/rootful/README.md#m5-private-devpts-2026-09-07-正式验收记录)。
它不改变 Sandbox 资源归属、主进程 pipe stdio 或单 active Attempt 规则，也不代表
Workspace、Executor 协议和完整 M5 已完成。具体版本见[隔离与资源](features/isolation-resources.md)。

Workspace 后续公共 API、namespace pin、RW/RO 挂载、跨 Attempt 数据保留与最终清理
已在 `ba232f64de2ac5a59b010fe5b6618a12212b4361` 的独立 KVM 通过并封存，见
[挂载正式记录](../integration/rootful/README.md#m5-workspace-attachment-2026-09-08-正式验收记录)。
该增量保留稳定 Sandbox、独立 Workspace 和每 Attempt 私有 rootfs 的归属；它没有
完成 Workspace 配额、完整故障/reboot、长期 Executor 或其 command 安全边界。

### 初始基数

一个 Ready Sandbox 最多可以有一对活跃的 Container/Attempt（`creating`、
`created` 或 `running`）。终态 Container/Attempt 记录可以继续供查询，同时允许创建
后续组合。在引入多容器共享之前，将活跃执行串行化可使清理、重试、资源
计量和恢复保持可控。

```text
Sandbox S1（稳定网络身份）
├── Container C1 / Attempt A1: stopped, OOM
├── Container C2 / Attempt A2: stopped, start failed
└── Container C3 / Attempt A3: running
```

默认情况下，每个 Attempt 拥有自己的 PID namespace，因此替换执行时会获得全新的
PID 1 和进程树。UTS、IPC 和 network namespaces 属于 Sandbox，因为它们描述共享的
工作负载环境。keeper 或 supervisor 必须独立于用户进程持有这些 namespaces。

并发容器、边车容器、init containers 和共享 PID namespaces 需要新的顺序与
失败语义。它们属于未来扩展，初始模型不隐含这些能力，也不能据此声称兼容 CRI。

操作契约见 [lifecycle-sandbox.md](features/lifecycle-sandbox.md)。

## 5. 生命周期状态机

### Sandbox

```mermaid
stateDiagram-v2
    [*] --> creating: CreateSandbox
    creating --> ready: 资源已持久化并验证
    creating --> [*]: 创建失败，回滚已验证
    ready --> stopping: StopSandbox
    stopping --> stopped: keeper 已静止，无活跃 Attempt
    stopped --> [*]: RemoveSandbox
```

规范的外部 phases 为：

```text
absent -> creating -> ready -> stopping -> stopped -> absent
```

失败是某个 phase/operation 上的 condition，而不是额外的生命周期 phase。create
失败会保持 `creating`，并带有失败/清理 condition，直到确认回滚达到 `absent`。
stop 失败会保持 `stopping`，直到重试/协调达到 `stopped`。清理未完成时阻止冲突操作。

`StopSandbox` 要求不存在活跃的 Container/Attempt。`RemoveSandbox` 要求 Sandbox
处于 `stopped`，且每条 Container 记录都已被显式删除；初始 API 不做级联删除。资源
记录被删除后，operation/event 历史可以按自身的保留策略继续存在。Sandbox 的
network/namespace/cgroup 元数据最后删除，且只在确认宿主机上对应资源不存在后删除。

`stopped` 是静止但保留的 Sandbox：它不接受新的 Attempt，而其 keeper 可以仅为持有
既有 namespaces 继续存活，直到执行 `RemoveSandbox`。Remove 会停止 keeper 并销毁
这些保留资源；Stop 不会先销毁它们，再要求 Remove 重复同一工作。

### Container Attempt

```mermaid
stateDiagram-v2
    [*] --> creating: CreateContainer
    creating --> created: rootfs、bundle（如适用）、cgroup 和 init 已验证
    creating --> stopped: 创建失败，回滚已验证
    created --> running: StartContainer
    created --> stopped: 启动前删除 / 不可重试的启动失败
    running --> stopped: 退出或 KillContainer
    stopped --> [*]: DeleteContainer
```

image-backed 路径只有在 snapshot、OverlayFS、实际 namespace receipt 绑定的 bundle 和
Attempt 内 rootfs 均已验证后才进入 `created`；prepared-rootfs 路径不产生 bundle。两条
路径共用同一组外部 phase。

规范的外部 phases 为：

```text
absent -> creating -> created -> running -> stopped -> absent
```

Start 使用 gate：创建过程准备 init 进程，但不允许工作负载运行；start 释放 gate，
并确认进入 running。对实际进入过 `running` 的 Attempt，报告 `stopped` 前需捕获退出码、
signal、OOM 或显式 unknown evidence。启动前删除的 `creating/created -> stopped` 不捏造
进程结果，而是记录 `not_applicable`；metadata 删除仍须在外部确认资源不存在之后完成。

create 失败仅在所有已获取的 Attempt 资源都完成回滚后才进入 `stopped`；其
Container/operation 记录保留失败结果，直至 delete。若 gate/init 仍处于可安全重试
状态，start 失败后保持 `created`，否则清理至 `stopped`。delete 失败会保持
`stopped` 并带有清理 condition；在确认拆除完成前绝不报告 `absent`。

### 转换规则

- 必要时，持久转换要在产生非幂等宿主机副作用前记录意图。
- 每个建立步骤都在回滚栈上注册其逆操作。
- 执行第一个逆操作前，必须先封存回滚栈并将 `started` 进度与 operation 原子持久化；
  恢复后的已封存栈不得再追加逆操作。
- 回滚按逆序执行并且可以安全重试；某个 inverse 失败时记录该失败并停止清理其更早的
  依赖，避免在下游资源仍存活时误删上游资源，后续 retry 从持久进度继续。
- 客户端在首次发送前生成 operation ID。使用该 ID 和相同规范请求指纹的重复请求，
  会返回/恢复已存储的结果；用不同请求体复用该 ID 会被拒绝。
- 对已达成状态重复执行 delete/stop 会成功返回，且不会重复产生副作用。
- 同一资源上的冲突操作会被串行化或被显式拒绝。
- 守护进程重启后加载持久意图、观察宿主机资源并协调差异；它绝不只信任元数据。
- 恢复可以继续执行、回滚或附加失败/清理 condition，但不能凭空宣称成功或终态。

## 6. 职责与依赖方向

### CLI

校验用户输入、发送结构化请求、流式传输响应，并将类型化错误映射为退出状态。它不
拥有任何守护进程状态，也不能监督后台工作负载。

### `mydocker-eval`

它是 `evaluation/cmd/mydocker-eval` 构建出的独立评测进程，只通过 `pkg/client` 和公共
UDS API 执行受控场景、定义调用方 sample 边界并保存逐行 JSONL 原始证据。它不是生产
运行时层或第二个生命周期权威，不得导入 `internal/` package；完整测量契约见
[evaluation/README.md](../evaluation/README.md)。

### `mydockerd`

它是常驻 OS 进程，也是节点本地的唯一生命周期和元数据权威。它拥有本地 API、
资源串行化、持久元数据、Sandbox/Container 协调、事件/日志发布，以及重启后的协调。
这里的“拥有”是进程级责任；具体代码分布在 server、daemon、engine、state 与 provider
等 package 中。

### `internal/engine`

它是 `mydockerd` 进程内的编排 package，不是第二个 daemon。它实现用例顺序、
状态机守卫、幂等性、回滚栈与 state/provider 协调。当前 provider 集合包含
cgroup、isolation/supervisor、rollback、M4B filesystem 和 M4C network；image/content/unpack 已由
daemon 服务持有，snapshot/mount/bundle 已接入 image-backed Container create，network
六阶段也已接入 Sandbox create/reconcile/delete。Engine 不会直接
成为 API transport，也不会通过 CLI 字符串发出临时拼装的 shell 命令。

### 底层 Runtime 能力边界

当前已实现部分理解 process、namespace、mount、prepared rootfs、image-derived bundle、cgroup 挂接以及底层
生命周期原语，代码分布在 `internal/slim`、`internal/isolation`、`internal/cgroupv2`
和 `mydocker-shim` 中。M4B 的 bundle 输入止于这一职责边界。当前**不存在名为
`mydocker-runtime` 的独立进程**；如果未来将该边界拆成独立二进制，它仍不应理解镜像
reference/tag、registry、layer 获取或 image cache，也不应理解 Task、Node、心跳、
调度器、租约、assignment 或集群期望状态。

### `mydocker-shim`

同一个可执行文件有两种受限模式，但它们是不同进程实例：每个 Sandbox 一个 keeper
实例，保持稳定的 UTS/IPC/network namespaces；每个 Attempt 一个 init/PID 1 wrapper
实例，保持 PID/mount namespace 和强进程身份，控制一次性 start gate，监督并回收
workload 进程树，保存 exit outcome。它们在 CLI 退出后继续存在，并为 daemon 重启后的
重新校验提供证据，但不取代 `mydockerd` 的权威状态机。

### `Container Attempt`

Attempt 是“第几次执行”的持久事实，而不是实现组件。一次 Attempt 从 `creating` 经
`created`、`running` 到 `stopped`，绑定精确的 init shim、workload 进程树、rootfs、
PID/mount namespaces、子 cgroup、日志和 outcome。prepared-rootfs 路径中的 `rootfs`
来自 catalog 选择的共享 source；Attempt 只拥有自己的 mount 视图和 receipt，不拥有
该 source。image-backed 路径则由 Attempt 拥有独享 snapshot、单一 OverlayFS mount、
版本化 bundle 和 Attempt 内 rootfs receipt。初版中一个 `Container` 恰好对应一个 Attempt；以后如需
workload retry，应新建 Attempt，而不是把旧执行记录改写成另一条进程身份。

### M4A/M4B/M4C 在指定 revision 已验证的能力

ImageService、ContentStore 与 LayerUnpacker 已由 M4A 实现为 `mydockerd` 内的 Go
package；Snapshotter、MountManager、BundleBuilder 及其 filesystem provider 已由 M4B
实现，也都不是新增 daemon。prepared-rootfs 与 image-backed workload 路径并存。
M4C 又以 `internal/network` 和现有 engine/slim 接口实现 bridge/veth/IPAM，同样没有
新增运行时进程。

#### Sandbox 网络（M4C 在指定 revision 已验证）

通过六个幂等阶段创建和拆除 Sandbox 范围的 network namespace、owner-bound veth 与
operator-managed bridge 挂接、本地 IPv4 分配、route/DNS 和精确 L3/L4 策略。公共 spec
区分 control/preview publication 与 default-deny egress；生产 `--network-config` 加载
不可变 operator catalog，其中 publication 地址与精确 protocol/host-port 权限必须成对；
Linux `HostOps` 使用类型化 rtnetlink/nftables，并只在 slim
重新验证身份后使用短生命的强 namespace FD。回滚和 daemon recovery 只接管
receipt-bound 对象；未知或 foreign identity 失败关闭。

#### ImageService（M4A 已实现）

拥有用户和 engine 可见的镜像对象、reference 到 digest 的映射以及镜像可用性。
首版公开操作是 `ImportImage`、`EnsureImage`、`GetImage`、`ListImages` 和
`RemoveImage`；未来可以按 digest 增加 `PullImage`，但不规划 `BuildImage`、
`CommitContainer` 或 `PushImage`。

#### ContentStore（M4A 已实现）

以 digest 保存并校验不可变 manifest、config 和压缩 layer blob，提供原子写入、
读取、状态查询和受引用保护的显式删除。它不解析 tag，不创建 snapshot，也不决定
Attempt 生命周期。

#### LayerUnpacker（M4A 已实现）

读取已验证的 layer blob，校验解压内容，按顺序应用 OCI whiteout 语义，并原子发布
不可变 unpacked layer。它拒绝路径遍历和链接逃逸，不创建 Attempt 可写层或真实 mount。

#### Snapshotter（M4B 已实现）

以不可变 image filesystem 为 parent，为每个 Attempt 准备独享的 upper/work 数据，
并通过 `Prepare`、`Mounts`、`Usage` 和 `Remove` 暴露最小 snapshot 语义。它不理解
image tag、Task、Sandbox 网络或用户 CLI。

M5 开发增量增加完整只读发现门：snapshot/bundle 先检查全部控制记录和暂存项，
mount 返回完整 managed inventory；engine 对配置的 filesystem 先执行该门，再读取
host receipts/supervisors 和恢复状态，且不依赖 Workspace flags。daemon 在 image
存储恢复之前也执行该检查。任何未知项阻止后续清理，实际动作仍重新验证原身份；
构造阶段已有 mkdir/fsync 不属于这一承诺。详见
[存储恢复检查](features/image-filesystem.md#m5-存储恢复前的完整只读检查)。

#### MountManager（M4B 已实现）

执行、验证并精确卸载一个 owner-scoped OverlayFS merged root；它拒绝 lazy unmount，
daemon 恢复时只接管能够证明属于 mydocker 的 mount。M4B 没有通用 bind、tmpfs、
read-only 或 nested mounts 输入；Attempt 内固定 `/proc`/最小设备等仍由既有 isolation
路径负责。

#### BundleBuilder（M4B 已实现）

把 image config、ContainerSpec 覆盖、OverlayFS root、资源和实际 PID/mount namespace
receipt 转换为带版本且可验证的 bundle。它可用 image Entrypoint/Cmd 补齐 `nil` argv，
但不下载或解包镜像，也不启动进程。

### 状态存储

提供原子且带版本的记录，以及 operation/event 排序。它不是未经验证 PID 的缓存。
M1 已定义 Store/Tx 接口和仅供确定性单元测试使用的 copy-on-write 内存实现，验证
schema、CAS、跨记录完整性、operation/rollback/event 原子性和严格事件顺序。M3
选用单 daemon `FileStore`：它使用独占锁、owner-only 文件、checksum envelope、
原子替换与文件/父目录同步，成功 Update 后才更新内存可见性；对于 rename
后持久性不确定的失败，当前实例被 poison，需 close/reopen 后从盘面事实恢复。
它已覆盖 daemon restart 所需的状态重放纯测试；M4A 将 FileStore 升级到 schema-v4，
在同一原子 envelope 中加入 Image/reference 和 StorageM4A operation profile；M4B 再升级到
schema-v5，允许 image-backed Container spec、filesystem receipts、inverse/release 和对应
stage；M4C 以 schema-v6 增加 network allocation、以 v7 加入 create binding/rollback proof，
M4C schema-v8 将 generic port mapping 替换为 control/preview publication 与精确 egress
allowlist。所有旧 envelope 先按原版本词汇和 checksum 完整验证；v6/v7 中存在
旧 generic mapping 或偷带新策略字段时拒绝启动，不猜测其授权含义。M5 开发工作树的
schema-v9 又加入固定 execution-security 意图并保留旧 nil 语义；`restricted-v1` 增量已在
指定 revision 通过实际安全验收，范围与证据见 [验收记录](../integration/rootful/README.md#m5-restricted-v1-2026-09-07-正式验收记录)。
生命周期 profile 与 StorageM4A profile 仍互相排斥，Image delete 不允许留下无人接管
的 active 状态。持久 state snapshot 同时完成 count-based operation/event
retention、compaction，以及旧事件计时语义的
显式迁移。默认保留最近 `1024` 个终态
operation 的完整响应、最多 `65536` 个完整 identity 或 tombstone、最近 `8192` 个 event；
启动读取和每次编码另受 `64 MiB` envelope 上限保护。达到 identity 或 envelope 上限时
在新 intent/commit 前失败关闭。当前尚无在线状态 rollover/归档，因此有界不等于可以
无限期生产运行。

### 可观测性

当前已有按 operation/resource 关联的持久 stage events、daemon 启停/故障结构化日志，
以及按 Container/Attempt 身份绑定、带 checksum 和 cursor 的 stdout/stderr
frames。当前 daemon 诊断日志尚未接入逐请求/逐 operation 关联，不能拿 stage events
替代这一缺口。事件和 workload log cursor 支持有界分页；它们自身不是 benchmark 事实。
低基数 metrics 仍是后续目标，不得用现有日志/事件推断已实现 Prometheus 契约。

### 未来的集群 agent 与 Coding Agent 适配层

未来 mycluster 的 `mydocker-agent` 监听 assignments、协调期望/实际状态、报告节点与
workload 状态，并调用版本化本地 API。它不能导入 engine/runtime 内部实现，也不能
绕过 `mydockerd` 修改本地文件、PIDs、cgroups 或 namespaces。

Coding Agent 不使用这个名称，也不直接成为 runtime 组件。拟议的 Agent Runtime
Gateway 在应用层持有 session、command、审批、工作区和 observation 语义；它通过
`pkg/client` 创建一个长期 Sandbox Executor Attempt，再经受保护的控制通道驱动该
Executor 内的多条命令。mydocker 保留 Attempt 级原始 stdout/stderr、真实
exit/signal/OOM、资源与隔离事实；首版 command 级原始流由 Executor/Gateway 保留，
ANSI 清理、重复行折叠、head/tail、secret redaction 和 LLM 摘要也留在 Gateway。
这样可以保持“一个 Sandbox 最多一个 active Attempt”，又允许该 Attempt 的
后代进程承载后台 dev server 和后续命令。完整边界与 readiness gate 见
[Coding Agent 工作负载与执行契约](features/coding-agent-workloads.md)。

## 7. 状态、事件与度量边界

每个公共生命周期 operation 预留以下上下文：

```text
request_id
operation_id
trace context
resource kind and resource ID
operation type
event sequence
stage
result
reason class
wall-clock timestamp
monotonic duration where available
generation
observed_generation
```

`request_id` 关联一次传输请求。客户端在首次发送前创建 `operation_id`；它标识持久
生命周期意图，即使首次响应丢失及后续发生传输重试也保持不变。当前服务端
将其绑定到 operation type、target 和规范请求指纹，并持久 terminal response 用于
同 ID 重放。一次 operation 会按适用
情况发出有序的 stage events，例如 `validate`、`persist_intent`、`prepare_rootfs`、
`attach_cgroup`、`configure_network`、`release_start_gate` 和 `persist_result`。

`duration_ns` 是可选证据：字段缺失表示该阶段没有在一次 daemon 进程调用内被可靠
测量，显式 `0` 才表示实测零。当前 provider action 会在调用前后用同一个 daemon
进程的 `time.Time` 单调分量计时；`persist_intent` 和纯恢复 bookkeeping 不伪造耗时。
FileStore schema-v3 使用独立的 event schema-v2 表达这项可选语义；加载旧 FileStore
schema-v1/v2 时，会在完整校验后把历史占位零迁移为“缺失”，再原子重写当前格式。
只有本次调用接受了新 operation intent（`ResolutionNew`）时，complete event 才记录
整个调用跨度；resume/recovery 的 complete duration 留空，不能把重启两侧的 wall time
拼成单调样本。exact replay 不新增事件，也不重测或覆盖原证据。

事件支持恢复、诊断和阶段时长分析。FileStore 保留连续的 event suffix；空 resume token
从当前最早可用事件读取，非空 token 落在已清理前缀或超过最新已提交 sequence 时返回
版本化 `resume_gap`，不会把缺口或 future cursor 伪装成空页。完整终态 operation 超出
replay window 后转换为保留 type、target、
fingerprint、reason 和顺序的 ID-digest tombstone；相同 ID 返回 `operation_expired`，
不会作为新 intent 接受。达到总 identity 上限返回 `resource_exhausted`，需要显式状态
迁移/轮换。runtime 元数据中的时间戳记录一个事实；它不会自动成为精确的 benchmark
观测值。

两类计时保持分离。调用方可见的 API 延迟，使用同一评测进程的单调时钟，从发送前
一刻计至观察到响应/已确认结果。守护进程的可用 operation/stage 时长使用该守护进程
的单调时钟，从当前调用的明确起点计至其收到/确认结果；不得跨进程相减 supervisor 的
时间戳，也不能把缺失 duration 当作零。
跨进程或跨节点时，不得把未同步时间戳当作共享同一个时钟而直接相减。追踪可以展示
因果分解，但必须记录时钟限制。

精确的指标边界在 [evaluation/README.md](../evaluation/README.md) 中定义。

## 8. 可观测性与 benchmark 的区别

| 机制 | 主要问题 | 身份策略 |
| --- | --- | --- |
| 指标 | 当前发生了什么聚合趋势或速率？ | 仅使用低基数 labels |
| 结构化日志 | 这个具体资源/operation 发生了什么？ | 允许将 ID 和详细错误作为 fields |
| 追踪 | 时间和失败在组件间如何传播？ | trace/span context 加具体 ID |
| Benchmark 评测工具 | 受控场景在已记录条件下表现如何？ | 在原始结果中记录实验/sample 身份 |

Prometheus labels 不得包含 `sandbox_id`、`container_id`、`task_id`、
`operation_id`、镜像 digest 或完整错误字符串。在词汇表定义后，有界 labels 可以
包含 operation type、stage、result 和 reason class。

一次 scrape 会聚合观测，且可能漏掉短暂事件；它不是精确延迟 sample 的唯一
来源。benchmark 评测工具调用公共 API、定义 sample 边界、记录失败和原始结果，
并固定环境。

## 9. 数据目录

推荐的宿主机布局：

```text
/var/lib/mydocker/   durable, restart-relevant state
/run/mydocker/       boot-scoped sockets, locks, pidfds/handles and transient state
```

当前 `mydockerd` 不隐式选择这些路径：`--state`、`--runtime-root` 和
`--socket` 都要求干净的绝对非根路径，`--cgroup-root` 和 `--shim` 也必须显式给出；
daemon 还必须配置至少一个 `--prepared-rootfs ID=/absolute/path`，或配置
`--image-root` 以启用 image-backed 路径。需要 bridge 时另以可选
`--network-config /absolute/path` 加载 operator catalog；不配置时仍只允许 none/loopback。
`FileStore` 保存带
schema version 的 Sandbox/Container/Attempt、operation、rollback 和 event 记录；
runtime root 存放 owner-bound shim/config/terminal/log artifacts。配置 `--image-root` 时，
M4A/M4B 在其下管理精确 `0700` 的 `content/`、`unpacked/`、`snapshots/` 和 snapshot
staging；owner-scoped OverlayFS target 与 bundle 位于 runtime root 的受管目录。M4C
network allocation、策略和 host receipt 与其他生命周期事实一样原子保存在 schema-v8
`FileStore` 中；daemon 不需要也不声称拥有一个额外的隐式 network 状态目录。

守护进程必须容忍 `/run/mydocker` 在主机重启后消失。当前 M3/M4B 能以持久的强
ProcessEvidence 证明对应进程已不存在，并继续幂等清理后续 bundle、mount、snapshot
和 cgroup；若进程仍在但临时身份材料已经丢失，则失败关闭并报告 condition。对仍在运行
workload 的完整重连或重建属于 M5，不能由“路径缺失”推断成功。
FileStore 和当前 workload log 已明确文件同步、目录同步、所有者/权限与
不确定 commit 边界；operation/event 已采用上述固定数量与 gap 规则。secrets、长期
workload 日志，以及达到 identity/envelope 上限后的在线轮换仍需生产策略。

## 10. 目标代码与评测布局

当前 M1–M4C 实际创建的主要布局为：

```text
go.mod
api/runtime/v1/
cmd/
├── mydocker/
├── mydockerd/
└── mydocker-shim/
internal/
├── domain/
├── lifecycle/
├── operation/
├── rollback/
├── state/
├── ownership/
├── cgroupv2/
├── isolation/
├── provider/
├── slim/
├── shim/
├── engine/
├── image/
├── content/
├── unpack/
├── snapshot/
├── mount/
├── bundle/
├── filesystem/
├── network/
├── daemon/
├── server/
├── logstore/
└── observability/
pkg/client/
evaluation/
├── cmd/mydocker-eval/
└── scenarios/
```

其中运行时交付面只有 `cmd/mydocker`、`cmd/mydockerd` 与 `cmd/mydocker-shim` 三个程序
入口；`evaluation/cmd/mydocker-eval` 是独立评测程序。`internal/engine`、
`internal/slim` 等均为进程内 package。生产 Linux launcher 的 M3 精简路径以及
指定 revision 的 M4A/M4B 路径已通过各自一次性 VM 正确性验收；M4C
`internal/network` 和生产装配已在 `3dabc37` 通过独立正式正确性验收。它仍是
`mydockerd` 内的 package，不是新增 daemon。

只在有真实实现、测试或实验数据时创建目录。生产代码绝不导入评测工具。评测工具
通过公共 API 做端到端度量；包级 Go benchmark 仅作为微基准。故障注入使用接口
包装器、测试替身或明确仅供测试的构建，
而不是在生产路径中散布随机条件。

## 11. 分支策略

概念上的三阶段模型仍是 Legacy、单节点 2.0、再到集群。实际仓库名称和拓扑才是
权威依据：

| 阶段 | 实际 ref | 规则 |
| --- | --- | --- |
| Legacy 教程版 | `origin/legacy/v1`、`v0.1.0-legacy` | 冻结的参考版本；不进行 2.0 开发 |
| 2.0 单节点执行引擎 | 从现有空 `main` 根创建的 `mydocker-2.0` | 单节点代码、API、可靠性、评测 |
| mycluster 控制面 | 未来的 `mydocker-cluster` 分支 | 仅从已验证的 2.0 tag/commit 派生 |

原始方案把 Legacy 分支称为 `master`，但此仓库没有 `master`。`main` 是用于 2.0
初始化的独立空根，并不是 Legacy commit。M0 不虚构或重命名分支，不合并无关
的根，不重写历史、不推送 refs，也不改变远端默认分支。

创建集群分支必须满足 [roadmap.md](roadmap.md) 的 C0 发布门槛或完整等效 alpha
门槛。等效 alpha 证据包括稳定的 Sandbox/Attempt 生命周期、可用的
namespace/cgroup v2 与 image/snapshot/network 最小路径、版本化本地 API、经过测试的
daemon recovery/operation 幂等性，以及可复现的节点本地 baseline；它不强制先完成
M6 的最终性能优化。runtime 修复必须先落到 `mydocker-2.0` 并通过验证；仅限集群的
控制器/调度器变更留在集群中。API 变更在 2.0 中设计。

每个集群结果都记录其准确的 mydocker 基础 commit。不同分支、机器、kernel 或场景的
结果，若未经受控实验且未明确列出差异，不得声称可比。

## 12. 关键决策

| ID | 决策 | 影响 |
| --- | --- | --- |
| D1 | 完全重写 | 不以兼容 Legacy 代码/状态/CLI 为目标 |
| D2 | Sandbox 是一等资源 | M3 的共享 namespaces/父 cgroup 及 M4C 的完整网络身份可跨顺序 Attempts 保持 |
| D3 | 初期只允许一个活跃 Attempt | 模型成熟过程中，生命周期和恢复保持确定性 |
| D4 | 仅支持 cgroup v2 | 不为 Legacy v1 controller 文件提供兼容层 |
| D5 | CLI 调用 daemon API | 后台生命周期拥有长期运行的权威组件 |
| D6 | 集群使用版本化本地 API | 控制平面无法绕过节点所有权边界 |
| D7 | Requests 与 limits 分离 | 不混淆调度意图与本地强制执行 |
| D8 | 目前不实现 CRI | 借鉴资源模型不意味着协议兼容 |
| D9 | 评测优先，而非优化优先 | 先定义边界、验证行为、建立基线、分析性能剖析数据，再优化 |
| D10 | 测试类别保持分离 | 正确性、benchmark、压力、故障和 profiling 证据不可互换 |
| D11 | 镜像消费属于单节点执行面 | M4A/M4B 路径中的 OCI image 必须经过 content、unpack、snapshot、mount 和 bundle 边界后才进入 runtime |
| D12 | 镜像生产不属于 2.0 核心范围 | 不实现 Dockerfile build、container commit、push 或 registry server |
| D13 | Coding Agent 通过独立 Gateway 使用 mydocker | prompt、turn、工具协议、审批、Git 与 observation 语义不进入节点 runtime；Gateway 只能调用版本化 API |
| D14 | 原始执行证据与 Agent 降噪分离 | mydocker 对 Attempt stream/outcome 权威，Executor/Gateway 对首版 command stream 权威；Gateway 的摘要保留原始引用 |
| D15 | 首版 Agent session 使用一个长期 Executor Attempt | 不放宽 D3；多条命令和后台进程先由该 Attempt 内的 Executor 管理，native ExecSession 另行设计 |

这些决策集中保留在此处，而不拆分成独立 ADR 文件。未来的变更需要同时更新此表，
以及归属该变更的 feature/evaluation 契约。
