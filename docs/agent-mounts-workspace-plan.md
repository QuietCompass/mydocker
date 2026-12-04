# M5 Attempt 挂载、PTY、Workspace 与 Executor 隔离任务设计

**状态：A 和 C 的窄范围在指定 revision Verified；D 在独立工作树开发；B/E Proposed。** 本文于 2026-09-07 根据
开发工作树的源码审查形成。A 的版本化输入、provider/runtime 接线与固定挂载读回已有
实现和非特权测试；根目录权限修复后的 `e67a4a3` 已通过完整 devpts VM 门并封存。
首轮失败记录保留，完整证据见[正式验收记录](../integration/rootful/README.md#m5-private-devpts-2026-09-07-正式验收记录)。
首个 `restricted-v1` 安全候选的验收由[父任务计划](agent-execution-readiness-plan.md)
记录；其结果不能替代本文的 devpts、PTY、Workspace、LSM、恢复或压力门。

2026-09-26 续接核对：C 的持久源与 RW/RO attachment、跨 Attempt 保留、daemon 实例
重开和最终清理已有 [2026-09-08 正式记录](../integration/rootful/README.md#m5-workspace-attachment-2026-09-08-正式验收记录)。
D 的 allocator、目录原件、私有 quota snapshot 准备/取消及启动恢复在
`/home/steven/m5w/storage-20260908` 开发，尚未接通 workload 存储强制或验收；下文
C 的早期实施顺序是历史进度，不能覆盖后续正式记录。整体 M5 和 M6 仍未完成。

本文从属于 [M5 路线图](roadmap.md#m5监督与可靠性)和
[Coding Agent 工作负载契约](features/coding-agent-workloads.md)。外部 Gateway 负责命令
调度、产品策略及日志转写；容器内可信 Executor 管理命令、PTY 和文件协议；mydocker
负责节点生命周期、资源所有权与内核强制。保持一个 Ready Sandbox 最多一个 active
Attempt，不新增 scheduler、集群组件或 runtime 二进制。本文不会修改已冻结候选或
历史证据，也不将任何一个增量的完成扩大为完整 M5 或 hostile-code readiness。

## 1. 已读源码与现有限制

下表保留开始 A 前的源码基线；A 的后续实现进度见下一节。

| 位置 | 当前事实 | 对本任务的约束 |
| --- | --- | --- |
| [`internal/isolation/rootfs.go`](../internal/isolation/rootfs.go) | `RootfsConfig` 只有 AllowedRoot、Rootfs、OldRootName、DevSizeBytes；`prepareRoot` 是经过 PID 1/OS thread/mount namespace 验证的一次性动作 | 任一步失败后不能重跑 pivot；新挂载应在 workload gate 前完成并验证 |
| 同上 | 新 `/proc` 与 `/dev` tmpfs；六个固定设备 null/zero/full/random/urandom/tty；没有 pts/ptmx | 当前配置没有真实 PTY；不得复用宿主 devpts 或增加任意设备号输入 |
| [`internal/shim/rootfs.go`](../internal/shim/rootfs.go) | `RootfsRequest` 没有独立版本或挂载清单；ACK 绑定完整请求摘要和完成时间 | ACK 尚不是实际 mount inventory；新请求需要显式版本及实际读回证据 |
| [`internal/slim/provider.go`](../internal/slim/provider.go)、[`launcher_actions.go`](../internal/slim/launcher_actions.go) | `EnsureRootfs` 的 configuration digest 只覆盖 DNS，另有完整 RootfsRequest digest；`InspectRootfs` 验证 wrapper 的 retained ACK | 新 view 配置须进入不可变 fingerprint；不能仅凭旧 ACK 声称新挂载已生效 |
| [`internal/mount/types.go`](../internal/mount/types.go)、[`manager.go`](../internal/mount/manager.go) | schema v1 是宿主单个 OverlayFS；HostOps 读取调用方 mountinfo；`UnmountAll` 按 target ID 逆序处理有效 intent | 不能将其当成跨 namespace 的通用挂载树；没有 intent 或枚举为空不证明指定目标无挂载 |
| [`internal/snapshot/types.go`](../internal/snapshot/types.go) | snapshot schema v1 的 upper/work 属于单个 Attempt；Remove 要求 MountStateAbsent | Workspace 不能转让、重命名或复用这些可写层 |
| [`internal/provider/filesystem.go`](../internal/provider/filesystem.go) | snapshot、OverlayFS、bundle 各有独立 Ensure/Inspect/Remove；ResolvedBundle 没有设备/attachment 计划 | 增加窄契约，不把 Workspace 内容操作塞进 snapshot/provider |
| [`internal/bundle/types.go`](../internal/bundle/types.go)、[`internal/shim/config.go`](../internal/shim/config.go) | bundle/config v1 保留 legacy；v2 绑定完整 effective security 与 digest | 新 mount vocabulary 不能暗中改变现有 v1/v2 的含义、checksum 或 replay |
| [`internal/ownership/model.go`](../internal/ownership/model.go)、[`internal/state/file.go`](../internal/state/file.go) | receipt Kind/Action/profile 为封闭集合；FileStore 当前写 schema v9 | Workspace 与 lease 必须有完整领域/operation/receipt/migration/recovery 接线 |
| [`api/runtime/v1/types.go`](../api/runtime/v1/types.go) | ContainerSpec 没有 rootfs view/attachment；Resources 只强制 CPU、memory、pids；StreamReferences 不是 stdin/PTY 协议 | 新资源输入与实际支持必须同时交付；不复用旧字段含义 |
| [`internal/security/seccomp_linux_amd64.go`](../internal/security/seccomp_linux_amd64.go) | 允许常见 PTY、session、job-control 原语；ioctl 特判拒绝 TIOCSTI/TIOCLINUX；拒绝 ptrace、PR_SET_DUMPABLE 等 | devpts 无须放宽现有 syscall 表；同 UID Executor 的秘密、FD 与信号仍需另一安全边界 |

当前 self-bind rootfs 会重新打开被覆盖的目录后再 pivot，这是新挂载读回应保持的模式：
挂载前的 FD 仍指向下层 mount，不能仅对该 FD 做 fstat 就认定目标挂载成功。
现有 old-root 的 `MNT_DETACH` 只服务于 pivot 收尾；不得推广为 Workspace 的通用删除方法。

### A 的开发工作树进度

`AttemptRootfsViewSpec{profile:"private-devpts-v1"}` 已作为独立不可变输入接入
API/domain、create fingerprint、FileStore v10、bundle/runtime config v3 与完整
provider/engine/recovery 路径。runtime config 额外绑定实际 immutable image digest，
rootfs 请求再与同 owner/Attempt/source 的 pending bundle receipt 比较；nil 保留旧
字段、checksum 和 DNS-only 配置摘要。v1–v9 状态及旧 bundle/config 拒绝新词汇，
包括 null，不会给历史 Attempt 自动增加挂载。

`RootfsRequest` 与 ACK 的显式 view 使用 v2；历史无版本 wire 保持不变。新 ACK 绑定
完整请求、固定 plan 和实际 namespace/statx/fstatfs/mountinfo/ptmx 读回，缺失字段
不能由 Go 零值补成证据。private devpts 为固定 32 对上限，mount 明确包含 relatime，
不修改 restricted-v1 syscall 或其他安全策略。

普通测试已覆盖错误组合无副作用、完整 raw JSON、旧版本迁移、合法重签后的身份替换、
三个 create response-loss 阶段的 FileStore reopen、exact replay/rollback、逐步 mount/
link/readback/close 失败，以及 ACK 深复制和拒绝降级。相关 package 的 test/race/vet
通过；它们本身不证明真实 devpts/PTY 或完整 M5 已通过。后述根权限修复已在
同一 clean candidate `e67a4a3` 的全新 KVM 中通过 A1/A2，并按精确 revision 封存。

首轮候选 `ed85f3ab691cfe15b4013aadc5bad37c7030c53c` 的 run
`m5d-ed85f3a-20260907t063517z` 已取得 Created 的挂载/ACK 证据，但第一个
Start 返回内部错误：降权后的 bootstrap 读取 `/proc/16/status` 得到 permission denied。
首个子测试失败，后两个未运行；六项清理读回为空，正常停机与失败封存成功。
代码与 Linux OverlayFS 审查表明原 upper 0700 会成为可见根目录权限，阻止非 root
遍历。修复采用 fresh snapshot v2 的固定 upper 0755，保留 private parent/work 0700，
并将源目录身份和真实挂载根权限纳入 mount v2 证据；旧 v1 不原地 chmod 或升级。
修复后的全新 VM 已通过并封存，但原始失败证据不改写，详见[失败记录](../integration/rootful/README.md#m5-private-devpts-2026-09-07-首轮失败记录)。

## 2. 分期与完成声明

| 增量 | 最小交付范围 | 通过后仍不能宣称 |
| --- | --- | --- |
| A：显式 private devpts | 不可变 Attempt view、版本/读回/回滚接线、私有 devpts 与数目硬上限 | Executor 命令协议、可重连 PTY、Workspace 或敌对命令隔离完成 |
| B：Executor PTY 协议 | 真实终端、stdin/resize/前台信号、断线与取消区分、有界输出和后代收敛 | native runtime ExecSession 已实现，或同 UID broker 已安全 |
| C：Workspace RW/RO | 独立数据身份与 attachment lease、跨 Attempt 保留、路径防护、回收与故障恢复 | disk/inode quota 或完整 hostile-code profile 已完成 |
| D：Workspace 配额 | 指定文件系统后端的真实 byte/inode 强制、身份与崩溃恢复 | I/O 带宽、wall-time、output quota 或其他 M5 门自动完成 |
| E：Executor/command LSM | 可信入口授权、不同 LSM 域、FD/proc/文件/信号/控制通道防护 | 多租户、抗宿主 root 管理员、任意内核/发行版支持 |

这些增量可以独立 review，但命令、Workspace 的早期 VM fixture 只运行受控输入。
E 与既有 restricted profile、网络及其余资源限制组合通过前，不允许把 C 或 B 描述为
可承载敌对模型生成代码。最终在同一候选上重跑组合门，不能拼接不同 revision 的结果。

## 3. 不可变 view 与版本迁移

view 作为 Container/Attempt 的独立输入，不把设备配置混入 Process argv，也不修改
`restricted-v1`。已实现的类型为 `AttemptRootfsViewSpec`。
首个可选择值仅为 `private-devpts-v1`；nil 保持原 rootfs 行为。首版只接受 image-backed、
显式 restricted Process 的新 Attempt，暂不为共享 prepared-rootfs 开放新 view。
unsupported 组合在产生 receipt 或宿主副作用前拒绝。

`private-devpts-v1` 固定完整有效配置：devpts mount flags、slave mode、ptmx mode、
PTY 数目上限及固定 target/link。上限为 32 对，作为可 review 的资源政策常量，
不是性能测量或吞吐目标；已写入 profile 与测试，不由调用方传任意 mount
options。改变该固定配置必须增加 view revision，不能继续使用原 revision/digest。

rootfs view 与 security policy 是两份独立、都必须绑定的有效输入。nil Security 的历史
legacy 继续使用原配置；`restricted-v1` 的 syscall、UID/GID、capability、NNP、rlimit、
policy JSON 与 digest 语义均不改变。未来 LSM 或 Executor 专用 syscall 要采用新 profile。

版本方案需要覆盖整条路径，而非只给 bundle 增加字段：

| 数据面 | 迁移与校验要求 |
| --- | --- |
| API/domain/operation | 新字段进入 Clone、Validate、请求 fingerprint、持久 ContainerSpec 与响应校验；exact replay 不重新选择默认值，不接受同 operation ID 的不同 view |
| FileStore | v10；先按旧 v1–v9 严格校验 checksum 与 raw vocabulary，再迁移为“无新 view”。旧记录出现新字段（包括 null）拒绝；不为历史 Running/Stopped Attempt 自动挂载；Workspace 内部切片另以 v11 增加独立资源和 attachment 集合，旧 v1–v10 拒绝新字段（包括 null） |
| bundle/runtime config | 显式 view 使用 v3；保留 v1/v2 精确读取和 checksum；新版本要求 complete effective view、digest 与 Attempt 绑定，缺项/null/duplicate/trailing/未知字段均拒绝；runtime 还绑定实际 image digest |
| RootfsRequest/ACK | 显式 view 使用 v2。历史无版本 payload 只按原格式读取；不能因缺新字段降级。新 ACK 分开保存 request digest 与实际 mount evidence，不用时间戳代替内核观察 |
| receipt/launch journal | version/profile 与 configuration evidence 均绑定 view；未知 profile 不 adopt、不删除。A 可继续由一个版本化 rootfs-view receipt 覆盖其固定挂载树，不要求为每个设备增加 lifecycle stage；C 必须有独立 attachment receipt/lease |
| recovery/delete | 按原记录版本检查，不能用当前默认 view 重新生成历史配置；未完成的新格式 launch 保留 unknown/rollback-required；旧清理路径只清理旧资源集 |

以上版本号对应当前 A 实现；后续 B–E 不提前保留编号。所有新版本必须具备历史 raw fixture、
canonical round-trip、错误版本拒绝、exact replay、daemon reopen 和失败 rollback 测试。
新数据被旧程序拒绝是预期，不提供通过删除字段实现的降级或有损回写。

## 4. A/B：devpts 与 PTY 的实现顺序

### A. 固定私有 devpts

1. API 到 init launch intent 绑定 view；bundle 在已有阶段继续绑定真实 PID/mount
   namespace receipt。`EnsureRootfs` 验证 request/config/bundle 的 view 完全一致。
2. 经已有强身份、locked OS thread、PID 1 与 mount namespace 检查进入一次性 rootfs
   preparation；pivot 和 fresh `/dev` tmpfs 完成后，在 root 所有的 `/dev` 创建 pts。
3. 挂载独立 `devpts`，使用 `MS_NOSUID|MS_NOEXEC|MS_RELATIME`、`mode=0600,ptmxmode=0666,max=32`，
   不使用 `MS_NODEV`，不 bind 宿主 `/dev/pts`，不依赖宿主 tty group 数字。未固定 uid/gid
   时 slave 归创建者 fsuid/fsgid；由非 root Executor 分配 PTY。
4. 创建固定相对 symlink `/dev/ptmx -> pts/ptmx`。目标必须是该新实例的 ptmx，不能由
   image 内容、Workspace 或用户 mount option 重定向。
5. 重新打开目标，结合当前 namespace 的完整 mountinfo 与 statx/fstatfs 验证唯一挂载、
   mount ID、设备号、devpts 类型、private propagation、有效 flags/options、ptmx 的
   char 5:2、权限及链接目标。任何不完整、未知、冲突或读回错误都不得发送成功 ACK。
6. ACK 保存请求与实际效果的独立摘要；在发布 rootfs receipt/gate 前完成 ValidateFor。
   已 ACK 的重放只校验和观察，不重复 mount/pivot。失败保留阶段与证据，销毁精确
   Attempt 的资源集；不创建第二个 view 来覆盖失败现场。

Linux 6.8 的每个 devpts mount 已独立分配 PTY index，ptmx 默认权限为 0000，`max` 控制
每实例数量，宿主另有全局限制。[内核 devpts 文档](https://docs.kernel.org/6.8/filesystems/devpts.html)
`newinstance` 在该版本实现中被接受但忽略，show_options 不回显；验证应比较语义，
不能要求 mountinfo 包含这个字符串。mode 的八进制文本也应严格解析后比较数值。
[Linux 6.8 devpts 实现](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/devpts/inode.c)

### B. Executor 中的命令 PTY

mydocker 提供 devpts 条件并继续监督一个 Attempt。Executor 负责命令 handle、PTY master、
输出缓冲、resize、命令截止时间和重连；Gateway 仅收发协议字节，不获得宿主或容器的
PTY FD。Attempt 主进程原有 pipe stdio 不因本增量被改成终端。

- master 用 CLOEXEC/NOCTTY 打开；解锁后优先通过 TIOCGPTPEER 获取 slave，避免拼接可被
  替换的路径。child 执行 setsid、TIOCSCTTY、winsize 与 stdio dup，关闭所有多余 FD。
- 只有命令进程组成为终端前台组，Executor 保持独立控制身份。resize 对应真实窗口大小
  与 SIGWINCH；Ctrl-C 作用于前台组。后台服务与后续前台命令不能共享错误的 job-control
  状态；整个 Attempt 结束仍由 cgroup/强进程身份收敛全部后代。
- PTY 为合并字节流；pipe 保留 stdout/stderr。不得按 UTF-8 行切分内核输出或丢弃二进制。
  流协议必须显式标记 cursor、EOF、gap、truncation、quota 和未知终态。
- pipe stdin close、终端规范模式 Ctrl-D、master 关闭、网络断线、command deadline、
  turn cancel 与 session close 是不同动作。断线不自动取消；Linux master read 的 EIO
  只在已核验终端关闭并处理剩余输出的路径中收敛，不能把所有 I/O 错误吞成 EOF。
- 开启 PTY 数和输出/内存上限；慢消费者、无消费者和持续输出不能阻塞取消或导致无界
  spool。PTY FD 不跨 Attempt 重用；Stopped 记录不是还持有 master/namespace FD 的许可。

devpts 的隔离单位是 Attempt，不是同一 Executor 中的每条 command。C 域能否再次打开
其他 slave 或创建嵌套 PTY必须明确列入权限契约；不能仅因使用了多个 PGID 就声称命令
之间互相隔离。首版可不支持嵌套终端，但必须显式拒绝并记录兼容边界。

## 5. C/D：Workspace 与 attachment 生命周期

### C. 独立数据与独立租约

最小资源模型如下，字段名在 API 实施时定稿：

| 对象 | 不可变身份与策略 | 生命周期 |
| --- | --- | --- |
| Workspace | opaque WorkspaceID、所属 Sandbox、generation、持久 owner、存储根/文件系统与 data 目录身份、UID/GID、保留策略 | 跨 Attempt 保留；显式 Create/Get/List/Delete 和 operation 幂等性；数据内容允许变化但资源身份不变 |
| Attachment | Workspace identity/generation、Container/Attempt、acquire operation、独立 owner/receipt、固定 target、RW/RO、源身份、mount namespace/实际 mount identity | 每次 Attempt 新建，经历 reservation、attached、release-pending、released；开发工作树已接实际 mount/pin，真实全链 VM 验收待完成 |

首版一个 Sandbox 最多一个 Workspace，一次只允许一个 attachment，即使 RO 也不共享
多租约；目标固定 `/workspace`，不开放 `/`、`/proc`、`/dev`、`/sys`、`/run`、`/etc`
覆盖或多目标/嵌套/重叠挂载。只开放 image-backed restricted Attempt。以后增加 RO input、
cache、secret、多个 target 必须另定资源保留、quota 与依赖顺序；secret 不进入 Workspace。

Workspace 由独立 `--workspace-root` 管理，父目录保持 daemon 私有，owner metadata 位于
workload 不可写的 data 目录之外；data 根按资源 UID/GID 初始化。当前提案不支持已有
Workspace 的在线 UID/GID 变更或自动递归 chown。API 不返回宿主路径；File API 可以由
Executor 在被授权 root 内提供，mydocker 不理解 Git、patch 或 artifact 格式。

创建/绑定顺序：

1. 在同一 state 事务内检查 Sandbox、Workspace generation、无其他 reservation/attachment
   与 Container 输入，持久化 acquire intent/owner 后再产生目录或挂载副作用。跨 state 与
   文件系统的发布使用有 owner 的 staging/journal、fsync 和可恢复阶段，不能假装为一个
   原子事务。发现未知目录只保留，不按名称收养。
2. 每个 Attempt 创建全新 snapshot/upper/work；取得新的 attachment lease/receipt，不能
   转让之前的 mount receipt。bundle/rootfs view 绑定 Workspace 的不可变身份和 lease。
3. daemon 在宿主 mount namespace 从受管根打开 source FD，核验源目录及预期文件系统
   身份，在进入目标 namespace 前生成 detached mount FD；source 与目标都采用
   descriptor-relative、BENEATH、NO_SYMLINKS、NO_MAGICLINKS 等价约束。
   不允许未声明子挂载或递归导入宿主 mount tree；创建、打开、动作前后均核验路径替换。
4. 接入目标只发生在 Attempt 的私有 mount namespace，不能先在宿主 OverlayFS merged
   target 上 bind Workspace。采用宿主 namespace 中的 open_tree 生成 detached mount、
   mount_setattr 设置 nosuid/nodev 与 RO 属性，再进入 Attempt namespace 使用 move_mount
   原子接入目标；具体 Linux Ops 必须有独立 seam
   与 kernel fixture。若采用 bind/remount，须证明所有步骤在 gate 前且错误不发布 RW。
5. 重新打开目标并严格读回唯一 mount、源 root inode、namespace、flags 与 RO/RW。
   不默认 noexec，因为 Workspace 包含要直接执行的编译产物；nosuid/nodev 仍固定强制。
   读回成功、ACK 校验及 attachment checkpoint 完成后才发布可使用状态。
6. source/管理目录 FD 在用后关闭，不传入 Executor/command。尚不能证明 FD、挂载或
   journal 绑定时保留 unknown；不能把“不见 metadata”当成 namespace 内已经没有挂载。

清理和复用顺序：终止并回收整棵 Attempt 进程树及所有服务端 PTY/控制引用 → 验证并
撤销精确 attachment/view → 最终读回不存在 → 持久提交 lease release → 完成原有
bundle/OverlayFS/snapshot 依赖清理。各资源按真实依赖逆序处理，不使用 target ID 的
字典序代替 mount 树依赖，也不用 lazy unmount 绕开 busy。

Container Stopped、原 owner process absent、metadata/intent 缺失或 `UnmountAll` 返回空
都不能单独证明 mount gone。持有强 namespace FD 时检查其前后身份和完整 mount inventory；
无法检查的存活 namespace 保留 unknown。若需要在 wrapper 退出后继续检查，必须先设计
trusted namespace handle 的获取、持有、关闭及 daemon crash 恢复，不能为读回反而泄漏
永久 namespace 引用。boot ID 改变可作为旧易失内核对象消失的证明之一，仍需核验当前
持久源身份及无新冲突；同一 boot 的裸 PID/inode 或普通错误不可替代该证明。

上一 lease 未持久 release，下一 Attempt 即使通过单 active Attempt 检查也不能绑定。
Attempt Delete 保留 Workspace 数据；Sandbox Stop 保留数据。首版 Sandbox Delete 在仍有
Workspace 时拒绝，要求先显式 Workspace Delete，避免隐式数据擦除。Workspace Delete
要求无 reservations/attachments、fresh absence、精确 source 身份与持久 deleting intent；
不得按相邻路径删除 snapshot、cache、secret 或 foreign replacement。

### C 的内核接线约束（2026-09-08 已核对主源）

Linux 6.8 的 `mntns_install` 要求独立 `fs_struct`，成功时会将 root/cwd 重设为目标
mount namespace 的根。因此 helper 必须先 `unshare(CLONE_FS)`，不能只锁 Go OS thread。
既有 `LockedHelper.ensurePrivateFS` 已提供这一机制；新的 borrowed mount session
扩展已实现并通过普通注入测试，必须在所有成功/失败路径恢复原 namespace/root/cwd、关闭私有 FD，并
丢弃被修改的 OS thread。namespace identity 本身不授予 rootfs owner authority；挂载
回调必须另外比较外层提供的完整 root Device/Inode/MountID，不能拿 helper 的当前读值
回填成预期证据。开发工作树的 rootfs request/ACK v3 已增加实际根和 target 的完整
身份读回，并接到 Workspace pin/mount backend；这条新组合尚未在真实内核中验收。

`open_tree(OPEN_TREE_CLONE)` 对普通目录要求源 mount 属于调用者当前 namespace。
宿主打开的普通 source FD 不能先随 helper 进入 Attempt namespace 再克隆；应在宿主
完成 detached clone/attributes，进入目标后再 `move_mount`。持久 namespace pin 也由
宿主 namespace 创建；pin 在 init namespace 强身份确认后、rootfs preparation 副作用前
建立，实际 Workspace attachment 在 rootfs ACK 后、Created 发布前完成。
[Linux 6.8 mount 实现](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/namespace.c)

mountinfo 的 open 会捕获被观察 task 当时的 mount namespace 和 root。因此先保留并
验证 host proc 的固定 task/TID 目录 FD，切换之后才从它打开 mountinfo；不能预开
mountinfo，也不能在切换后依赖 workload 的 `/proc`。读取必须有大小上限及完整性检查，
Close 错误不能丢失；该 FD 本身保留 namespace 引用，必须在释放 pin 前关闭。
[Linux 6.8 proc mountinfo 实现](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/proc_namespace.c)

这些是实现约束与主源核对结果，不是实际 mount/pin 内核验收。持久 pin intent、mount
intent、cleanup fence 和分开的 mount/pin absence checkpoint 正在补齐；不能因为没有
成功 receipt 就把已授权或已开始的副作用视为不存在。

### D. 真正的磁盘字节与 inode 限制

WorkspaceSpec 应有独立 byte/inode limits 与实际 enforcement identity；它们不属于 CPU/
memory requests，不用 `RLIMIT_FSIZE`（单文件）或 Usage（扫描统计）代替。Attempt upper、
cache、输出 spool 也需要各自限制，不能因为 Workspace 有 quota 就称磁盘耗尽已全面解决。

建议第一种持久后端使用 operator 预置的独立 ext4 project-quota 存储。创建前验证 filesystem
identity、quota feature/启用状态、project ID 分配/继承及硬限制，并将身份纳入 journal。
不假定 Ubuntu 根文件系统已启用该功能，不让 daemon 自动改造任意宿主文件系统。
[ext4 官方格式说明](https://docs.kernel.org/filesystems/ext4/super.html)
实际 backend 还要证明 workload 不能改变 project identity/继承标记或借 hardlink、rename、
稀疏文件、open-unlinked 文件绕过预算；需要额外 syscall/ioctl 限制时增加新 policy revision。
tmpfs size/nr_inodes 可作为另一个明确的易失后端，但 host reboot 丢失语义不能写成持久
Workspace。I/O 带宽与 wall-time/output 的强制另属 M5，不由 project quota 自动提供。

## 6. E：固定 Ubuntu 24.04 / Linux 6.8 的 LSM 路径

### 内核能力与信任范围

相同非 root UID 不隔离同 UID 文件、signals 或 proc FD 重开；CLOEXEC 只限制 exec 继承。
当前 restricted-v1 禁止 ptrace syscall，不等于禁止全部 ptrace-access 所关联的 proc 访问；
应用也不能调用当前被拒绝的 PR_SET_DUMPABLE 来补救。devpts、session、PGID 不是这些
访问的安全边界。可信 Executor 与 hostile command 必须成为内核可区分的权限域。

上游 6.8 Landlock ABI 为 4，Ubuntu 发行内核仍须运行时 probe，不能只看 uname 推断 ABI 6。
ABI 4 可限制文件层级与 TCP port，但没有后续 signal/abstract Unix scope；没有全线程
TSYNC，规则只作用当前线程及未来后代。故它可作额外防线，不作为本设计唯一 broker 边界。
已有 FD 的读写也不能靠事后路径规则撤回；rootfs merged hierarchy 与 underlying layers
分别受规则约束。[Linux 6.8 Landlock](https://raw.githubusercontent.com/torvalds/linux/v6.8/Documentation/userspace-api/landlock.rst)、
[6.8 ABI 常量](https://raw.githubusercontent.com/torvalds/linux/v6.8/security/landlock/syscalls.c)、
[后续 ABI 功能](https://docs.kernel.org/userspace-api/landlock.html)

建议首先验证 AppArmor 的固定 E/C 双域策略。LSM 启用、parser/kernel feature ABI、enforce
mode、已加载策略内容与预期摘要的绑定必须进入 preflight；只发现同名 profile 不足以
证明策略内容。profile 由可信 operator 预置，不允许调用方提交任意策略文本。宿主 root
及能替换已加载策略的管理员仍属于信任范围；本文不宣称抵御该权限。

### 不可逆命令域与可信入口授权

- E 只授予 operator 批准的 immutable Executor image/binary digest、固定入口与经过验证
  的启动参数。不能让 caller 给任意 Process.Argv 选择 E；否则 E 加 `/bin/sh` 就绕过
  broker/command 区分。digest/入口授权须在创建前与最终 exec 读回时都核验。
- 可信 command bootstrap 在最终 exec 前设置 stack-on-exec C，形成 E//&C，保持 NNP=1。
  禁止 change_hat 可返回 token、unconfined fallback 或 silent best-effort。失败不得执行
  command；命令后代继续继承限制。
- NNP 下直接切到另一个“更严格”的独立 profile 不保证成功；内核按 label subset 约束
  domain transition，stacked subset 才具有明确的限制单调性。设置 on-exec 需要受限而
  显式的 transition permission，且 ptrace tracer 必须能观察目标新域。
  [Linux 6.8 AppArmor domain 实现](https://raw.githubusercontent.com/torvalds/linux/v6.8/security/apparmor/domain.c)
- 命令启动通过专用可信子进程执行，不能在多线程 Executor 中临时改变当前线程安全域
  后继续调度任意 Go 代码。最终 label、NNP、FD 白名单与 exec 的关系必须有正向证据；
  不能用 error-pipe EOF 单独宣称最终 command exec 成功。
- 当前 E 若继承 restricted-v1，就已经不能 ptrace；不能原样复用 PID 1 的 positive-exec
  tracer。首个命令协议可以保留明确的 start-unknown 且禁止错误自动重试；若要求同等级
  positive-exec gate，应定义另一个 Executor policy 并由 LSM 限制允许观察的 command。
  不得为实现 E 而修改既有 restricted-v1 的 syscall 表。

### 必须覆盖的权限面

C 不能读取 E 的 secret/control 文件、经 proc 的 fd/root/mem/environ 等敏感路径取得权限、
向 E 发送 signal 或连接控制通道；E 仍能管理 C，C 保留自身命令组正常 job control。
AppArmor 的 signal/ptrace 规则涉及双方与 peer label，必须用实际 stacked label 在 VM
中验证正反例，避免拒绝 shim cleanup 或最终 exec 观察。
[AppArmor 官方规则参考](https://www.apparmor.net/reference/profiles-quick-reference/)

控制 socket 优先放在受保护的 pathname 目录；abstract Unix 的实际 feature/peer mediation
未验证前不提供 abstract 控制端点。TCP 控制即使受到 M4C publish 策略限制也仍需独立
认证，token 绑定 Sandbox/Attempt 并仅由 E 持有，不能放入 Workspace、command environment
或其继承 FD。FD 白名单同时排除 secret、host directory、管理 socket、PTY master，不能
只设置 CLOEXEC 后忽略 proc 重开与显式 SCM_RIGHTS。

Workspace 内容是攻击者可修改输入。E 不执行其中的 Git hooks、package scripts、插件、
shell init 或项目配置驱动的命令；这些都在 C 中执行。E 自身二进制、配置和控制秘密来自
不可被 Workspace 覆盖的可信路径。增加不同 UID 可作额外限制，但需要新 UID 分配、
Workspace 权限和迁移契约，不能把当前同 UID 设计描述成已经实现不同身份隔离。

## 7. 恢复与故障验收矩阵

所有新资源阶段在副作用前写入可恢复 intent；receipt acquisition、adoption、inverse 和
release 保持逐项对称。cleanup operation 必须绑定原资源 identity，不能用新 operation
创建的同名资源顶替。daemon 在开放生命周期 API 前先协调 Workspace/lease 与 live mount
inventory，再允许新的 Attempt；pending/unknown 不在重启时被默认转成 released。

| 注入点/观察 | 必须行为 |
| --- | --- |
| state intent 写失败，副作用尚未开始 | 返回 no-effect；没有新目录/mount/lease；重试仍用原 operation fingerprint |
| staging 或 lease 已持久，mount 尚未开始 | 重开验证同 owner 后继续或精确回滚；foreign staging 保留 |
| mount 成功，readback/ACK/checkpoint 失败 | 不发布 Created/Running 成功；通过原 intent 重查精确目标，不能因没有 receipt 就略过 mount |
| ACK 已保留，客户端丢响应 | exact replay 返回同一 view/attachment 事实；不得第二次 pivot、挂载或消耗第二份 lease |
| wrapper/daemon 在使用期间退出 | 区分连接丢失、process authority absent 与真实资源消失；未知状态阻止接管和新绑定 |
| unmount 返回 busy、读回 foreign 或 dump 失败 | 不 release lease，不删除数据/upper；保留可定位的诊断与原错误 |
| unmount 成功，release 持久化失败 | 重试先验证最终 absence，再提交同一 lease 的 release；不能先授予下一 Attempt |
| host reboot，runtime root 消失 | 验证 boot 变化、持久 Workspace/lease/源身份与当前冲突，按新 schema 协调；不凭空创建可替代旧证据的 receipt |
| Workspace Delete 中途失败 | deleting journal 与资源 owner 允许精确继续；不能把路径缺失当成所有依赖清理成功 |

## 8. 真实 VM 门与证据

普通开发主机只运行纯测试、fake Linux Ops、临时目录测试、gofmt/test/race/vet 和 tagged
编译，不运行 mount、namespace、PTY 隔离实验、LSM 加载或 hostile probe。真实场景在
独立 clean candidate 和新的专用 KVM child 上完成只读 preflight 后执行；kernel/config、
资产、工具链、source/build/profile/view digest、run identity、原始输出和各层退出状态
按[评测契约](../evaluation/README.md)封存。A 的指定 revision 结果见前述记录；B–E 的真实门仍待执行。

| 门 | 证据要求与执行环境 |
| --- | --- |
| A1 mount identity | 两个独立 Sandbox/Attempt 拥有不同 devpts 实例，可各分配本实例 index；不暴露宿主 pts。验证 namespace/mount/statx/devpts/ptmx/有效 options；legacy nil view 仍没有新挂载 |
| A2 hard bound/rollback（VM） | 实际分配到固定上限后继续申请失败，关闭后可重新申请；prepared view 后的 missing-exec 与启动前取消/删除均收敛，无受管 FD、mount、shim/cgroup 残留 |
| A2 fixed-view fault（非特权） | 注入每个 mount/link/readback/close/ACK 失败点，均不发布成功或允许第二次 pivot；使用 fake Ops 与 wrapper 协议测试，不能记作逐点真实 VM fault |
| B1 terminal | 真实 isatty、双向字节、窗口 resize/SIGWINCH、foreground Ctrl-C、后台服务后再执行前台命令、pipe EOF 与 Ctrl-D 区分 |
| B2 stream/recovery | 大输出、慢消费者、断线重连、cursor/gap/truncation、quota、cancel race；不丢失已确认原始帧，不把 gap 或 runtime loss 伪装为正常 EOF |
| C1 persistence/isolation | A 写入/fsync/atomic rename 后删除 Attempt；B 全新 snapshot/upper 仍见 Workspace 内容；A 的 rootfs 临时内容不进入 B；RO 下 write/truncate/rename/link 拒绝 |
| C2 ownership/escape | source/target symlink、目录替换、伪造 owner、未声明子挂载、同名 foreign mount、跨 Workspace 硬链接/rename；拒绝错误接管，原对象保留 |
| C3 recovery | 覆盖第 7 节各阶段；Stopped 但仍持 namespace/PTY 引用不能提前 release；同 Sandbox 下一 Attempt 不获得第二份 lease；明确最终 Workspace 删除 |
| D1 quota | 实际 byte/inode 耗尽及恢复；验证 hardlink、sparse、open-unlinked、project identity/继承标记，证明正确作用域；与 Attempt upper/output 分开记录 |
| E1 broker protection | 同 UID command 对 E 的文件/proc/FD/signals/socket/控制 token 越界全部拒绝；E 对 C 的监督、清理和 PTY job control 正常；后代仍在 C 约束域 |
| E2 policy/exec | 缺 profile、complain、策略摘要/label/可信入口错误、transition 失败拒绝；极短 exec、缺 executable、signal 和 reopen 不制造 false Running 或自动重复执行 |

suite 必须验证预定场景全部执行、无 skip、结果类型与值、外层命令/归档/cleanup 状态；
不能仅匹配 PASS 文本。失败也要封存，保留 namespace/mount/FD/lease/operation 关联证据；
不得用手工删除私有资源或放宽断言制造 cleanup 成功。VM 正常停止、child/backing 检查及
host manifest 完成后，才按精确 revision 更新增量状态。正确性 budget 是有界等待，不是
毫秒性能阈值；这些结果不自动具备 baseline eligibility，也没有 Measured 结论。

A 的结论需同时列明上述非特权故障矩阵与真实 VM 场景；它不表示每个 syscall 失败点
都已在内核中注入。更广泛的实际内核故障与 crash/stress 矩阵仍属完整 M5，不能由该
固定 view 增量自动覆盖。

## 9. 当前实施顺序

A 已完成指定 revision 验收；后续改动需要在同一冻结候选上做安全、devpts 和日志组合
回归，不能把旧 revision 的 Verified 自动转移到新代码。

C 先完成内部状态和独占租约、ext4 持久源，再接 mount namespace pin、实际 RW/RO
attachment、版本化 bundle/config 和 engine 的逆序回收，最后提供公共 API 与真实 VM
套件。此处 C 的内部子步骤有时简称 C1，不是路线图中的集群 C1；没有开始任何集群工作。

当前 `internal/workspace` 已有真实持久源代码和普通测试，`internal/lifecycle`/`state`
已增加 Workspace 创建、删除、失败创建回滚、同事务 reservation 及精确 receipt/release
journal；FileStore v11/v12 的新词汇不进入旧 v1–v10 记录。后续已接公共路由、实际
attachment 和 namespace pin，但尚无 Workspace capability 或新组合的真实 VM 结论。
存储源的固定 ext4 身份、删除 proof、同步和
未识别创建窗口的限制见[文件系统功能文档](features/image-filesystem.md#m5-workspace-的持久源后端)。

开发工作树已组合 namespace pin 的持久 receipt、作用时强身份校验、source FD、
open_tree/mount_setattr/move_mount、实际读回 ACK 与 lease checkpoint。rootfs cleanup
等待附件和 pin 都有明确 absence，再持久 release lease。RO 与 RW 均占同一独占租约，
不提前增加多租约模型。下一步骤是冻结新的完整候选，在专用 VM 验证跨 Attempt 数据
保留、RO enforcement、daemon reopen 和最终清理；通过前不更新 Verified 状态。


### 2026-09-08 Workspace cleanup 的进程与 cgroup 读回

开发工作树新增 `slim.IsolationProvider.VerifyWorkspaceAttemptQuiescent`，供独立
attachment backend 在同 boot 的 mount/unpin 清理前只读调用。它消费 pin 创建时在
强 init 身份下独立取得、随后保存在 backend journal 的 cgroup device/inode/mount ID，
不把按路径重新打开的值当作期望身份，也不把此方法的成功当作 namespace absent。

调用在原 owner lock 内完成：重建并比较完整 init receipt，核对 canonical Attempt
cgroup receipt 与 lease 的 Sandbox/Attempt，要求原 boot 与强 init absence；保留 cgroup
FD 读取完整且有界的 `cgroup.procs`、`pids.current`、`cgroup.events` 和直属目录清单，
要求没有成员、populated 为零、pids 为零且无子 cgroup。随后重新打开原配置路径，与
保留 FD 及原期望身份反复比较；所有读取、取消和 Close 错误都会阻止清理。

普通测试覆盖迟到的身份替换、非空/畸形计数、另一 boot、进程重新出现、取消与
关闭错误，另在普通临时目录验证实际 fd-relative reader 的 no-follow、完整读和大小
上限。这些测试不访问真实 cgroup。实际 namespace pin/mount 已接入开发工作树，
新组合的真实 KVM 验收仍待完成；这一方法本身不发布 Workspace capability，
也不代表完整 M5 验收。

### 2026-09-08 Workspace API 与 daemon 接线

后续开发增量已把 source Service、attachment backend、engine 与 daemon 的同 Store
组合接到四个公共 Workspace API/client 方法，以及 Container 的可选 Workspace 字段；
固定 target、非 root identity、RW/RO 独占 lease 与 explicit delete 的范围不变。
具体 wire 字段、两个 operator storage flags 和恢复顺序见
[公共接入合同](features/daemon-recovery-observability-api.md#workspace-公共接入增量开发中)。

新增启动门在任何 image/filesystem 构造或恢复前拒绝“保留 Workspace/lease 但缺少
Workspace 配置”；配置完整则完成 source/attachment/host 的全局只读发现后，才允许
source 等组件恢复，并由最终 engine reconcile 重新发现。源 verifier 通过完整
Workspace、相关 operations、包含 Released 的全部 leases 的同来源 hash，拒绝
跨 revision 或漏项快照；源的实时发现失败也不能被相同 metadata hash 覆盖。

普通契约、UDS、故障与 race 测试不是实际 pin/mount/跨 Attempt VM 证据。
完整组合仍需重新冻结 candidate 并使用新的专用 KVM 验收，不能复用 `4f7f4cf`
持久源结论提升 M5 状态。
