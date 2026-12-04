# 镜像消费与文件系统

## 状态

**M4A/M4B：Verified（仅限指定 revision 的正确性范围；非 Measured）。** M4A 已实现本地 OCI
Image Layout 导入、content-addressable blob store、安全 layer unpack、Image/reference
持久化、公共 API/CLI、恢复和 path-free storage inventory。M4B 已实现每 Attempt 独享的
FileSnapshotter upper/work、单一 OverlayFS rootfs MountManager、schema-v1 BundleBuilder、
engine receipt/checkpoint/rollback 编排，以及从 immutable `image_digest` 发起的
`CreateContainer`。这些组件已通过非特权、注入 host-ops、race 与故障测试；commit
`1531ed4d130803e7fb08240ad3eb4e00da51f1ce` 又在 2026-09-03 一次性 KVM run
`m4ab-1531ed4-20260903t1442z` 中通过真实存储、OverlayFS、镜像 workload 与 evaluator
正确性门。完整 hash 见
[rootful 验收记录](../../integration/rootful/README.md#m4am4b-2026-09-03-正式验收记录)。
该 run 的 image-import/lifecycle 原始记录通过 harness baseline eligibility 门，
filesystem 记录也通过其 comparison eligibility 门；但每个场景只有一个正式样本，
尚未建立稳定、可重复的性能 baseline，尚无文件系统性能结论，也不构成生产安全声明。

M3 prepared-rootfs bridge 仍作为单独路径保留：daemon 把 opaque ID 解析到管理员配置的
共享 source，低层 provider 为 Attempt 建立 mount 视图并持久化 owner receipt。该路径的
self-bind、`pivot_root`、`/proc` 与 teardown 已通过
[rootful 验收](../../integration/rootful/README.md)，但它不是 M4B snapshot。M4B 首版也
只交付一个根 OverlayFS mount；通用 nested mounts、volume 和 secrets 尚未实现。

M5 开发工作树已把显式 `rootfs_view.profile=private-devpts-v1` 接入 image process
解析、bundle v3、init、rootfs 与恢复路径；仅接受 image-backed restricted Attempt。
有效 plan 与实际 image、owner、Attempt、rootfs source 和 namespace receipts 共同绑定；
合法重签但改变 view/image/source 的 bundle 也不能被现有 init 接受。nil 保留原 bundle
v1/v2 和 receipt 字节。首轮真实验收在镜像 workload 降权后遭遇根目录权限拒绝，
已保留失败证据；修复后的 `e67a4a3` 已通过完整 devpts 门并封存。它不提供通用
nested mounts 或 Workspace，具体协议见[隔离与资源](isolation-resources.md#m5-私有-devpts-增量)。

## M5 新 snapshot 的根目录访问策略

独立存储配额增量另提供 intent/schema 3 的 Snapshot 发布与对称清理，完整原件位于
数据树之外，旧 unbounded metadata v1/v2 保持原样。它尚未接入公共 Sandbox policy、
实际 mount/bundle/guard 或 daemon 配置；详见[配额发布协议](storage-quotas.md#已实现的独立-snapshot-发布与清理协议)。

M4B 的旧 schema-v1 将 upper/work 都固定为 0700。OverlayFS 使用 upper 的目录属性
作为可见根目录属性，因此该策略不能支持镜像 workload 降权后的根路径遍历。
M5 首轮 private-devpts VM 已记录相应启动权限错误；本修复已在 `e67a4a3` 的全新 VM
通过并封存，见[正式记录](../../integration/rootful/README.md#m5-private-devpts-2026-09-07-正式验收记录)。

新创建的 snapshot 使用 metadata v2，并显式绑定固定 `traversable-root-v1` 策略：
upper 为 daemon 所有的 0755，work 和 snapshot 私有父目录仍为 0700。proof 绑定父目录、
upper、work 的 device/inode 与固定相对名称；三者必须处于同一文件系统且互不重叠。
解包链的私有根目录仍为 0700。本增量不改变 OCI tar 根条目的解释，也不提供可配置的
任意 root mode、Workspace 或通用 mount 权限策略。

对应 OverlaySpec 通过可选 `root_access` 传递这份源目录证明；mount intent/record v2
要求该字段与真实 mounted-root identity 一起存在。除了原 mountinfo/statx mount ID
核验，还要通过同一 descriptor 读回实际根目录 inode、完整类型/0755 mode、UID；
缺失的 kernel readback 字段不能由零值补齐。源目录在作用前后按 descriptor 重验，
恢复、receipt 比较和删除仍受完整 owner/版本/身份约束。权限或身份漂移返回明确错误。

旧 snapshot metadata v1、mount intent/record v1 只按原 0700 规则读取、回放和清理，
保留旧 checksum/evidence 字节；不原地 chmod、补 proof 或自动升级。v1 中即使显式写入
`root_access:null` 也应拒绝。未发布的空 upper 可处于 0700→0755 的创建中间态；
这不放宽已发布 v2 的校验。独立 storage 开发分支的新创建协议如下，失败后保留原目录。

## M5 Snapshot 的稳定创建与清理

独立 storage 工作树的通用 Snapshot 创建使用固定 `unbounded-v1` 私有协议，仍支持
原通用文件系统路径。公共 Snapshot metadata 和 RootAccess 保持 schema 2；私有 owner
使用 schema 3，并以必填 `creation_intent` 摘要绑定外部原件。旧 owner/metadata 1、2
按原格式读取、重放和清理，不补出生记录；旧 owner 拒绝新字段，包括显式 null。

创建先在 image root 的 `.intents/<key hash>` 持久化 `intent.json`，固定完整 key、
chain、Attempt、唯一原 staging 名称和原控制目录 device/inode，然后才创建数据目录。
parent、upper、work 各自在成功 mkdir 后，把实际新 inode 与初始 0700 写入外部
`parent.json`、`upper.json`、`work.json`，按依赖顺序同步。只有两叶出生原件完整后
才把 upper 改为 0755、写入 metadata，并以 no-replace rename 发布。

同规范重试只续建原意图和原 inode；记录成功但响应丢失、发布失败或 rename 成功但
响应丢失均不能换一组 staging。mkdir 成功但对应出生记录未持久化时，即使目录为空
也保持 Unknown，不能补采、自动删除或重新创建。仅控制目录存在却缺 intent 同样拒绝。
这些 device/inode 记录不包含 quota 所需的原 UUID、generation、project/flags，不能
将此 incarnation 原地升级为配额目录；quota 创建须在 mkdir 前选择新的完整协议。

`Get` 对合法未发布或删除中的对象返回 `ErrPending`；只有已发布原图可供执行。
`Cancel(key, chain, attempt, MountStateAbsent)` 按原规范取消无 receipt 的创建。
删除先在同一外部控制目录写入 `delete.json`，保存完整原意图、出生记录、原 owner、
metadata 及原位置，之后只允许按 work、upper、metadata、owner、parent 的顺序清理。
每步重验剩余原图；最后同步原路径的父目录并写入永久 `deleted.json`。已删除 key
不能再次 Prepare；`Get` 只有验证原两条路径仍缺失后才返回 `ErrNotFound`。

有原 published receipt 的部分删除通过 `GetForCleanup` 读回历史 Snapshot，供 provider
比较完整原 receipt；它不授予挂载或执行权限。engine 仅在原 Store 已持久化 active
Delete 或 create rollback 时使用这种清理观察。无 Snapshot receipt 的 image 创建
回滚先持久化 rollback fence，从原 create binding 还原请求并取消 Snapshot，再进行
更早资源的 LIFO 清理；取消失败保留 rollback，重开后继续原操作。

EnsureSnapshot 与无 receipt 的 CancelSnapshot 请求现在均携带强制 SandboxID 和完整
SnapshotCreateBinding（schema、Container、Attempt、原 Create operation、request
fingerprint、spec digest）。engine 在同一 Store View 内重算并比较独立持久 binding、
原 operation 与精确三项 receipt 前缀；Ensure 还拒绝此前读取的 pair/receipt 已变化
或 rollback 已开始。Cancel 只能使用原 rollback fence。旧请求形状拒绝，但此内部传递
不改变旧 Snapshot owner/metadata、FileStore 或 bundle wire，不给旧目录补写新权限。

Remove/Cancel 先检查完整 `.intents`、staging、published 库存，未知项阻止清理。合法
新 pending/delete 原图由原操作推进，Recover 只自动清理旧协议的合法 staging。
每个控制目录最多六个固定文件；控制目录库存上限 65536，tombstone 暂不回收，达到
上限明确拒绝新建。已发布 payload 不纳入不可变控制摘要；删除前预扫两叶，使用 held
FD、no-follow 和 openat2 NO_XDEV 拒绝跨挂载。遍历最多 262144 项、深度 256，超限
保留原件并返回错误；不声称可自动清理任意恶意布局或证明所有外部 FD 已排空。

当前验证使用普通临时目录、注入写入/同步/关闭/删除故障和真实 FileStore 重开；
此协议未完成新一轮真实 OverlayFS、OS crash/reboot 或 quota 验收，M5 仍在进行。

## M5 Snapshot 的 quota 目录准备

新 `NewFileSnapshotterWithQuota`/`PrepareQuota` 在真正 mkdir 前选择私有 intent
schema 2 的 ext4-project-v1，固定完整原 Reservation；key 必须等于原 OwnerToken。
先检查所有存储库存并准备原 limits，再经原 held parent FD 的 mkdirat 创建固定
parent/upper/work，每次保存完整 UUID/generation/project/flags 等出生事实后才继续。
三份原件完整后调用 manager 准备标签，并将精确 DirectoryAuthority 写入外部
quota-prepared.json。原件丢失、同 reservation 换 key、丢失标签或未知目录均拒绝。

这条真实 creator 路径当前停在 0700 staging，返回无路径的 QuotaPreparation。
它不创建普通 owner/metadata、不发布 Snapshot，也不返回 MountSpec 或 lifecycle
receipt。InspectQuota/Discover 只读验证原准备阶段和图；合法 quota staging 作为
pending 保留，普通 Get/Mounts/Usage 不能执行它，Prepare/Cancel/Remove 也不能把
它转成通用协议或声称 quota 已清理。已有 unbounded-v1 及旧 owner1/2 保持原语义；
不能为旧目录事后补采 quota 出生记录。

完整 quota 取消/剩余目录校验/Retire、Workspace、Sandbox policy 到 allocator 的
生产传递，以及 Snapshot/MountSpec/bundle/config/rootfs ACK/执行 guard 仍待接通。
目录准备和读写故障测试使用真实普通临时目录与注入 quota 结果，尚无原生 EDQUOT、
quota 挂载、crash/reboot 或压力验收。具体协议与下一阶段要求见
[存储配额](storage-quotas.md#已实现的-snapshot-quota-目录创建)。

## 目的

mydocker 是单节点容器执行引擎。M4A 已接收外部 builder 产出的 OCI Image 并形成已验证
content/unpacked chain；M4B 把该输入转换为单个 Container Attempt 可使用的 rootfs 和
bundle，再交给
低层 runtime 能力边界创建 Linux 进程。该名称描述职责；当前仓库没有独立的
`mydocker-runtime` 二进制。

本功能负责把“镜像可用”与“Attempt 文件系统已准备”变成可持久恢复、可幂等重试、
可逆序清理且可分阶段度量的事实。

## 范围与非目标

M4A/M4B 首版范围包括：

- OCI Image Layout 导入，以及 reference 到不可变 manifest digest 的解析；
- manifest、config 和压缩 filesystem layer 的摘要/大小校验；
- 内容寻址 blob store 和相同 blob 去重；
- layer 解压、diffID 校验、有序应用及 OCI whiteout 语义；
- 不可变 image filesystem 和每个 Attempt 独享的 OverlayFS writable snapshot；
- 单一 OverlayFS rootfs；既有低层 runtime 继续负责 Attempt 内的 `pivot_root` 与 `/proc`；
- 由 image config、ContainerSpec 覆盖和节点本地配置生成带版本 bundle；
- 显式镜像查询/删除、失败回滚、daemon 重启恢复以及文件系统评测。

其中前四项的 M4A 子集及 Image 查询/删除、导入恢复和 image-import 原始证据已经实现；
per-Attempt snapshot、真实 mount 调用边界、bundle 与镜像驱动的 `CreateContainer` 已由
M4B 实现。filesystem evaluator 与原始证据格式也已实现，并在上述 run 中取得具备
初始资格的原始样本，但尚未形成稳定、可重复的性能 baseline；通用 nested mounts
仍未实现。当前明确边界如下：

- 只支持 Linux、canonical `sha256:` digest、单一明确选择的 OCI manifest，以及
  OCI manifest/config 与 tar、tar+gzip（含 nondistributable 变体）layer media type；
- layout 只能通过 `--oci-layout opaque-id=/absolute/path` 进入 daemon 信任边界，API
  不接受宿主路径，也不执行 registry 获取；
- blob 和 chain 使用 owner-only staging、文件/目录同步及 no-replace 原子发布；Image
  记录由 M4A 的 state schema-v4 首次表达，M4B schema-v5 首次允许 filesystem 生命周期
  词汇，M4C 验收使用 schema-v8，M5 Workspace 内部开发工作树使用 schema-v12 事务发布；失败不会
  产生虚假 available Image；
- 解包拒绝绝对路径、`..`、链接逃逸、未支持文件类型和 DiffID/ChainID 不一致；同一
  DiffID 的另一压缩 descriptor 必须重新解码验证，不能凭现有 chain 快速放行；
- `EnsureImage` 的 inventory 以压缩 descriptor bytes 计算 content logical/unique，
  以 final-chain unique inode 计算 unpacked apparent/allocated bytes，不暴露受管路径。

首版不包括 registry 分发、自动 snapshot/content 垃圾回收、通用 snapshotter 插件
系统、多架构 image index、镜像签名、SBOM 或 lazy pull。未来可以增加按 digest 的
registry pull，但它不是初始可用性语义。

以下能力明确不属于 mydocker 2.0 核心范围，也不规划对应 API：

- `BuildImage`：Dockerfile frontend、build graph、build context、layer 生成和构建缓存；
- `CommitContainer`：把运行中容器 writable snapshot 转换为新 OCI image；
- `PushImage` 或 registry server。

若以后研究 writable snapshot 导出，应作为 M6 之后独立的 **Optional Storage
Experiment**，先定义冻结/一致性、OCI whiteout 转换、volume 排除、崩溃清理和引用
关系；它不能成为 2.0 的完成条件。

## 镜像到进程的数据路径

当前 M3 的实际桥接路径是：

```text
--prepared-rootfs ID=/trusted/shared/source
-> daemon prepared-rootfs catalog
-> Attempt-owned mount namespace/view + owner receipt
-> 低层 runtime 能力边界
-> Linux process
```

共享 prepared-rootfs source 由 daemon 配置边界管理，不归任一 Attempt 所有；删除
Attempt 只清理其 mount 视图和 receipt。M3 不提供独享 writable snapshot，也不生成下述
M4B bundle。当前 cold/warm 评测把该条件明确记录为
`not-created-prepared-rootfs-shared`，不能与 M4A/M4B 的 image/snapshot 性能比较。

M4A/M4B 已完成如下生产组合的数据路径：

```text
外部 Builder
-> OCI Image Layout
-> ImageService
-> ContentStore
-> LayerUnpacker
-> Snapshotter
-> MountManager
-> BundleBuilder
-> 低层 runtime 能力边界
-> Linux process
```

M4A/M4B 有两条相关但不同且均已实现的操作路径：

```text
ImportImage
-> 解析 layout/index/manifest
-> 原子接收并验证 config/layer blobs
-> 按 layer 顺序准备不可变 image filesystem
-> 原子发布 Image 记录

CreateContainer
-> EnsureImage(manifest digest)
-> Prepare per-Attempt snapshot
-> 获取并应用 MountSpecs
-> 挂载单一 OverlayFS rootfs
-> 创建受 start gate 约束的 init wrapper，并捕获 Attempt PID/mount namespace receipt
-> 构建绑定实际 namespace receipt 的带版本 bundle
-> 在 Attempt 内准备 rootfs
-> 释放 gate 并启动 workload
```

`ImportImage` 与 `CreateContainer` 使用各自的 operation ID 和阶段事件。导入成功不
创建 Sandbox/Container；创建 Attempt 也不会隐式修改镜像 reference。

## 核心对象

下表中的 Image/content/unpacked 由 M4A 实现，snapshot/rootfs/mount/bundle 由 M4B
实现。它们都不是 M3 prepared-rootfs catalog 的别名。

| 对象 | 身份与语义 |
| --- | --- |
| Image reference | 用户可读的 name/tag；它是可变映射，不能作为已创建 Attempt 的执行身份 |
| Image | 用户和 engine 可见的记录，包含 reference、manifest digest、config digest、有序 layer descriptors 和可用状态 |
| Manifest digest | 解析后持久化到 Container/Attempt spec 的不可变镜像身份 |
| Content descriptor | digest、size 和 media type；描述一个预期 blob，而不是证明 blob 已完整落盘 |
| Content blob | ContentStore 中经摘要和大小校验、按 digest 寻址的不可变字节 |
| Layer digest | 压缩 layer blob 的内容身份；必须与 descriptor 匹配 |
| diffID / chain identity | 解压后 layer 的摘要，以及由有序父子 diffID 派生的文件系统链身份 |
| Unpacked layer | 已安全解压并实现 OCI layer/whiteout 语义后原子发布的不可变结果 |
| Snapshot | 一个 immutable parent chain 加一个由单个 Attempt 独享的 upper/work 状态 |
| Rootfs | Snapshot 经真实 mount 后呈现给该 Attempt 的合并文件系统视图 |
| Mount | 内核中的挂接事实；必须有 owner、target、依赖顺序和可观测状态 |
| Bundle | image config、ContainerSpec 覆盖、rootfs、资源与 namespace 配置的带版本 runtime 输入 |

相同 manifest digest 可以被多个 reference 指向，也可以被多个 Attempt 复用其不可变
内容与 unpacked layers；任何 Attempt 的 writable layer、merged mount 和 bundle 都不得
被另一 Attempt 隐式复用。

## 组件与 API 契约

所有修改状态的操作都接收 operation context，并使用规范请求 fingerprint 约束重试。
重复请求只能恢复或返回相同意图的结果；同一 operation ID 携带不同输入必须被拒绝。

### ImageService

ImageService 是用户、CLI、engine 和未来 node agent 看到的唯一镜像对象边界。它拥有
reference 映射、Image 元数据和可用状态，协调 ContentStore 与 LayerUnpacker，但不
直接执行 mount、构建 bundle 或启动进程。

首版公开操作：

| 操作 | 输入 | 成功后的保证 |
| --- | --- | --- |
| `ImportImage` | 归本系统允许读取的 OCI Image Layout、可选 expected digest/reference | manifest/config/layers 全部校验并完成所需 unpack；Image 记录最后原子发布 |
| `EnsureImage` | manifest digest | 对应 Image、全部必需 blob 和 immutable unpacked chain 已验证可用于 `Snapshotter.Prepare` |
| `GetImage` | reference 或 digest | 返回解析后的 digest、descriptor、引用和 content/unpack 完整状态，不产生获取副作用 |
| `ListImages` | 有界过滤与分页条件 | 返回稳定排序的 Image 元数据和可用状态，不扫描未受管目录来臆造记录 |
| `RemoveImage` | reference 或 digest 及适用的并发前置条件 | 删除目标映射/记录；仍被 reference、导入 operation 或 snapshot 使用时拒绝破坏性删除 |

初始 `EnsureImage` 是只针对 digest 的本地可用性检查，不执行网络获取。缺失、不完整或
摘要不匹配返回类型化 `ImageUnavailable`/`ContentInvalid`，且不得继续创建 Snapshot。
未来可选的 `PullImage(digest)` 必须是显式 acquisition operation；不能让 mutable tag
在重试时解析成不同内容。

重新导入相同已验证 digest 必须复用内容且安全成功。reference 指向变化是显式、原子
的元数据更新，不能回写已创建 Attempt 的 digest。按 reference 删除只删除映射；按
digest 删除 Image 记录前必须证明没有引用或 snapshot 使用它。首版没有自动 GC，因而
`RemoveImage` 不得顺便递归猜测并删除可能共享的 blob/unpacked layer。

按 reference 删除时，服务先把当时的解析结果固化到 operation。若 reference 当时
不存在，请求以 `noop` 完成，operation target 使用 `image_reference` 和原始 reference，
而不是伪造 manifest digest；之后即使同名 reference 被创建，复用原 operation ID 也
只能重放该 `noop`，不能跟随新映射删除它。已解析的 reference 删除仍以不可变 Image
digest 为 target，并在事务提交前再次检查映射未发生变化。

### ContentStore

ContentStore 只管理 `digest -> immutable blob`。它不理解 tag、layer 顺序、Snapshot、
Task 或 Container 生命周期。

最小内部接口：

| 操作 | 契约 |
| --- | --- |
| `Put(descriptor, reader)` | 写入本系统 staging 文件，同时校验 size/digest；同步并原子发布，已存在的完整同 digest blob 直接复用 |
| `Open(digest)` | 只打开已经发布且标记完整的 blob；staging/截断内容不可见 |
| `Stat(digest)` | 返回 size、media type、完整性及受管路径信息，不把“文件存在”等同于“已验证” |
| `Delete(digest)` | 仅在调用方已通过引用前置条件且能证明所有权时显式删除；首版不进行可达性 GC |

manifest、config 和压缩 layers 都作为 blob 管理。media type/size 属于 descriptor
校验的一部分；不支持的 digest algorithm、media type 或压缩格式必须显式拒绝。
任何原子发布都遵循临时写入、文件同步、原子重命名和目录同步要求；不完整元数据或
截断 JSON 不能成为唯一的期望状态。

### LayerUnpacker

LayerUnpacker 把已验证的压缩 layer blob 变成不可变文件系统链。它不修改 Image
reference，不创建 Attempt upperdir，不执行真实 mount，也不生成 runtime bundle。

最小内部接口：

| 操作 | 契约 |
| --- | --- |
| `Unpack(parentChainID, descriptor, expectedDiffID)` | 从 ContentStore 读取 blob，校验解压流 diffID，基于 parent 顺序应用 layer，原子发布新的 immutable chain |
| `Get(chainID)` | 只返回已经完整发布、所有权可验证的 unpacked 结果 |
| `Remove(chainID)` | 仅在没有子 chain、Image 或 Snapshot 引用时显式删除；不承担自动 GC |

解包必须：

- 处理普通 whiteout 与 opaque directory，使最终有序文件系统视图符合声明的 OCI
  layer 语义；具体落盘表示可以实现相关，但 observable 结果不能改变；
- 对每个 tar entry 规范化相对路径，拒绝绝对路径、`..`、symlink/hardlink 越界和
  任何会写出受管根目录的操作；
- 保存受支持的 mode、UID/GID、symlink、hardlink 和必要 xattr；遇到未支持但会改变
  文件系统语义的类型/属性时失败，而不是静默丢弃；
- 只通过结构化文件系统 API 解包，不拼装 shell 命令；
- 写入受管 staging 目录，失败时只清理本次 operation 获取的路径，完成验证后才以
  immutable 状态发布。

### Snapshotter

Snapshotter 管理 image filesystem 与 per-Attempt writable state 的关系。它理解
snapshot key、parent chain、upper/work 和 mount specification，但不理解 image tag、
Task、scheduler、Sandbox 网络或用户 CLI，也不执行 bundle/runtime 操作。

首版接口有意保持最小：

| 操作 | 契约 |
| --- | --- |
| `Prepare(snapshotKey, parentChainID, attemptID)` | 为唯一 Attempt 原子保留 snapshot 身份并准备独享 upper/work；同一规范重试幂等 |
| `GetForCleanup(snapshotKey)` | 清理专用：核验原 published 身份及合法删除剩余图，供原 receipt 比较；不允许执行 |
| `Cancel(snapshotKey, parentChainID, attemptID, mountState)` | 在证明 mount 缺失后取消原规范创建；新协议保留外部原件和终态 fence |
| `Mounts(snapshotKey)` | 返回结构化 `MountSpec`（lowerdirs、upperdir、workdir、options），不把它拼为 shell 字符串 |
| `Usage(snapshotKey)` | 按声明方法报告 writable/allocated usage；不得把共享 lower layer 全量重复计入每个 Attempt |
| `Remove(snapshotKey)` | 仅在所有真实 mounts 已消失后移除 snapshot 数据；busy/未知 owner 时保持可恢复状态 |

首版不复制 containerd 的通用 plugin API，也不提供把 writable snapshot 转成镜像的
`Commit`。Snapshot 元数据必须保存 Attempt owner、parent chain、目录身份和期望状态，
但一条路径或裸 ID 本身不是宿主机资源所有权证明。

### MountManager

MountManager 执行实际 mount/unmount，并维护 owner、target 与依赖顺序。它不解析
镜像、不创建 snapshot 元数据，也不决定 Container 状态转换。

最小内部接口：

| 操作 | 契约 |
| --- | --- |
| `MountRootfs(owner, target, spec)` | 校验受管 target/路径后应用单一 OverlayFS rootfs，并验证结果 |
| `UnmountAll(owner)` | 对 owner 的受管 target 执行普通非 lazy unmount，记录前后状态；重复执行安全 |
| `Inspect/InspectTarget` | 对照 mountinfo 和持久意图返回可证明归属、缺失、busy 或 unknown 状态 |
| `Recover` | 枚举有效 intent，并将无 intent 的受管 target/mount 保持为 unknown；不自动接管或删除 |

M4B 首版每个 owner 只有一个 OverlayFS rootfs target，并未实现通用 nested mount。
所有 mount 使用 syscall 或结构化参数。target、lower、upper 和 work 必须满足各自的
路径/所有权策略；破坏性操作前拒绝路径遍历或 symlink 逃逸。unmount 失败时禁止递归
删除仍可能暴露主机或 volume 数据的目录，也不能用 lazy unmount 掩盖未知使用者。
daemon 重启后只协调能由持久 owner 元数据和宿主机观测共同证明的 mount。

### BundleBuilder

BundleBuilder 将已经准备好的执行输入转换为低层 runtime 能力边界可消费的 bundle。它
不获取/解包镜像，不执行 mount，不创建 namespace/cgroup，也不启动进程。

最小内部接口：

| 操作 | 契约 |
| --- | --- |
| `Build(input)` | 合并 image config、ContainerSpec 显式覆盖、rootfs mount、资源/namespace/cgroup 输入，校验后原子发布每个 Attempt 独享的带版本 bundle |
| `Validate(bundle)` | 拒绝未知 schema、不安全路径、非法 argv/environment、矛盾 mount 或缺失 rootfs 引用 |
| `Remove(attemptID)` | 仅删除归该 Attempt 所有且 runtime 已不再使用的 bundle；重复执行安全 |

image config 提供默认值，ContainerSpec 中明确存在的字段按已定义规则覆盖；argv 和
environment 始终保持结构化，不能经 shell 字符串拼接再解析。Sandbox 所有的 UTS、
IPC/network namespace 输入和 Attempt 所有的 PID/mount namespace、子 cgroup path 由
engine 提供，而不是从镜像推导。当前执行层还没有 UID/GID 切换，因而非空 OCI
`config.User` 会在创建 init 前失败关闭；不能将其解释为已经应用，或让它被静默忽略。

低层 runtime 能力边界最终只接收 rootfs、结构化 process、namespace 与 cgroup 输入。
当前 gated init 创建前先使用与 BundleBuilder 相同的已验证 image/process 合并规则；
捕获实际 PID/mount namespace receipt 后再发布最终 bundle，随后以该 bundle 复核并注册
rootfs 输入；最终 bundle process 与同一不可变 digest/Container override 重新解析出的
启动意图必须具有相同证据，最后才允许准备 Attempt 内 rootfs 和释放 gate。这些职责由进程内
slim/isolation/cgroupv2 package 与 `mydocker-shim` 协作承担；如果未来拆出独立 runtime
二进制，`ubuntu:24.04`、registry、tag、layer 下载和 image cache 仍不能穿透这一边界。

### Restricted execution bundle v2（M5 首个增量）

显式 `Process.Security` 使用固定 `restricted-v1` 和 numeric UID/GID。image process
merge 与 `ResolveProcess` 保留其独立副本；镜像默认值不提供或覆盖 security。首个增量
仍拒绝全部非空 OCI `config.User`，包括恰好与显式 UID/GID 相同的数字形式；名称解析与
OCI User 优先级不在本增量中实现，不能借宿主 `/etc/passwd` 猜测身份。

image-backed Attempt 只有在显式 security 非 nil 时生成 bundle schema v2。v2 同时绑定
原始安全请求、`internal/security` 解析的完整固定有效策略、64 位小写 SHA-256 policy
digest 和原有 bundle checksum。验证与重开要求请求、有效策略和摘要完全一致；原始
policy JSON 还必须包含全部规范字段，不能用 Go 解码补齐缺失的零值 capability 字段。
profile 的 UID/GID、groups、capability sets、NNP、rlimits 和 seccomp 策略进入同一份
有效策略证据；实际执行与内核读回由 shim bootstrap 负责，bundle 存在本身不是策略已
执行的证明。未知或漂移策略阻断 runtime rootfs 解析，不回退为 legacy 行为。

nil security 继续生成和接受 schema v1，其原始 checksum、replay、owner-bound removal
和 recovery 语义保持不变。v1 原始 JSON 出现 `process.security`、`effective_security`
或 `security_policy_sha256` 即拒绝，包括显式 null；历史记录不被原地升级，也不被标记
为已加固。已有 v1 的 `user` 元数据继续按旧格式读取，但生产 image 入口仍拒绝 OCI
User，不将该旧元数据解释为身份切换。v2 同样不接受非空 `user`。

这些版本和策略绑定由纯测试、临时目录 publication/reopen/replay/cleanup 及注入
filesystem provider 验证；它们不替代一次性 VM 中的安全执行和越界访问验收，也不代表
M5 或 Coding Agent 的完整安全、交互、Workspace、恢复与长期压力目标已经完成。

### Coding Agent Workspace（RW/RO 挂载增量已验收）

公共 API、namespace pin、RW/RO attachment、跨 Attempt 保留、daemon/source 重开和
最终清理已在 `ba232f64de2ac5a59b010fe5b6618a12212b4361` 的专用 KVM 通过，见
[正式记录](../../integration/rootful/README.md#m5-workspace-attachment-2026-09-08-正式验收记录)。
配额、完整故障/reboot 和长期压力仍待完成，不能据此宣称整个 Workspace 或 M5 完成。

Coding Agent 的工作区生命周期不同于 Attempt rootfs。一个 Agent session 会连续编辑、
编译和测试同一棵文件树，Executor 重启后也可能需要保留修改；而当前 M4B 的 upper/work
严格归单个 Attempt 所有，不能转让给下一 Attempt 或被重命名成共享 volume。

Workspace 是显式、owner-bound 的 Sandbox 资源，并与以下数据分开：

- immutable image rootfs；
- Attempt-owned writable layer；
- 可丢弃的依赖 cache/tmpfs；
- 只读输入和可导出的 artifact；
- secret delivery；secret 绝不属于可 snapshot 的 Workspace 数据。

当前公共 API 只接受 opaque Workspace identity 和 RW/RO 模式，目标固定为 `/workspace`，
不能接受任意宿主路径。完整目标还包括 quota、UID/GID、原子写/rename、symlink 与 mount escape
防护、crash recovery、跨 Attempt attach/detach 和最终回收。文件内容的 read/write/watch/
upload/download 可以先由 Sandbox Executor 在受限 workspace root 内提供；mydocker 只
负责 mount、owner receipt、资源限制与 teardown，不理解 Git branch、patch 或 artifact
语义。完整映射见 [Coding Agent 工作负载与执行契约](coding-agent-workloads.md)。

受信公开 OCI 的 `TestNativePublicExecutorWorkspaceRetry` 在同一 Sandbox 的两个
Attempt 上检查真实的文件替换。第一个 RW Attempt 先写并打开固定目的文件，再将同目录
中已经写入并同步的新文件 rename 到该名称，随后同步目录。公开就绪帧保存两个 FD
实际读到的字节、设备、inode 和硬链接数。仍打开的旧文件必须保有原字节且链接数为零，
重新打开的路径必须指向另一 inode，包含原 writer incarnation 绑定的新字节。第二个
RO Attempt 从自己的挂载重新打开该文件，核对同一替换 inode 和相同字节。来宾同时
从原 quota source 在每次 Attempt 运行及删除后核对该文件。两个 Attempt 的独立 upper、
租约、11 项资源和最终退休沿用原检查。这里的就绪帧属于固定验收应用的日志。

#### Workspace bundle v4 与 rootfs ACK v3（接线增量）

开发工作树的非 nil Workspace Attempt 使用 bundle/runtime config v4，保存唯一的
`ownership.WorkspaceAttachmentBinding` 与完整摘要。这个投影逐字段保留原 lease
`BindingDigest`；workspace/source/create owner、Container/Attempt、request fingerprint、
固定 `/workspace` 和 RW/RO 模式不会从当前路径或后来的同名资源重新推导。数据 UID/GID
必须与显式 `restricted-v1` 完全一致。配置独立保存 image digest；可省略 devpts，或同时
完整绑定现有 private-devpts plan，二者的 image 必须相同。

只有 Workspace 非 nil 才选择新版；nil 的 bundle/config v1/v2/v3 与 DNS/view 摘要保持
原字节和 hash。旧文档即使携带 `workspace: null` 也被拒绝。新 binding、可选 view 和
actual evidence 均严格解析 unknown、duplicate、case alias、null 及缺失零值字段。

Workspace 的 post-pivot 根读回复用私有 current-root `O_PATH` 描述符；通用受管路径
`OpenDirectoryNoSymlink("/")` 仍拒绝文件系统根，普通回归分别验证调用边界与真实只读 FD。

生产 rootfs command/ACK v3 将完整 binding、bundle receipt evidence、DNS、可选 devpts
和真实 PID/mount namespace 绑定。PID1 在一次性 pivot 后重新打开实际 `/`，以该 FD
创建固定 root:root 0755 的 `/workspace`；已有目标只接受无 symlink、同一根挂载内、
root:root 0755 的空目录，拒绝既有 mount、非目录及不安全权限，不自动修复旧内容。
ACK 包含同 FD fstat/statx/fstatfs、实际 namespace、完整 mountinfo 摘要和根 mount 行。
任何 effect/readback/close 错误都不产生成功 ACK，也不允许再次 pivot。

`slim.ObserveWorkspaceRootfs` 在精确 rootfs receipt checkpoint 后只读查询活 PID1 保留的
完整 ACK，再核对 immutable config、SO_PEERCRED、strong process、namespace 和 cgroup。
它返回 typed root/target Device/Inode/MountID 供后续 MountIntent 使用；普通 digest-only
Inspect、丢失的 ACK 或死亡 wrapper 都不能补造历史 root evidence。

engine 已消费独立的 `WorkspaceAttachmentProvider`：先持久化 PinIntent，再调用真实
EnsurePin 并单独 checkpoint Pin receipt，随后才允许 rootfs pivot。rootfs receipt
落盘后读取上述 typed ACK，将实际 root/target 身份写入 MountIntent；该 intent 提交
成功后才调用 EnsureMount，并以独立的 Attached checkpoint 作为 Created 的必要门。
原有 image-backed 十个 receipt 的顺序与编码不变，Workspace journal 仍是独立集合。
原 create receipts 在成功 adoption 后只清除 `Adopted` 标志恢复 acquisition 投影；
owner、evidence、attributes 及其他字段都不能变化，原 Pin/MountIntent 摘要不重签。
缺少 backend 或不确定的部分效果继续占用 Creating lease，不发布虚假 Created。

`open_tree` 返回的 detached `O_PATH` tree 只记录 stat/statx/statfs 身份，UUID 为空且
generation 为 0，不能从声明中的 source authority 补填 ioctl 事实。完整 ext4 UUID、
inode generation 和 UID/GID 仍由可读 source 及挂载后可读 target 的生产读回逐次校验；
验收另以实际非 root probe 比对 device/inode、两个 mount ID、mode/UID/GID 和读写行为。
这些 probe 原件不包含独立的 target UUID ioctl 读回。

Workspace 验收通过真实公共客户端以每页最多 100 帧读取 probe 输出；观察和最终
归档共用同一分页入口，并由普通 UDS 回归覆盖。观察在单个 observation deadline 内按 exact-Attempt
cursor 累积不超过 32 MiB，只有唯一、完整、换行结束的 JSON facts 才能触发后续
daemon 重开。短暂的 `has_more=false` 或分帧中的 marker 前缀不能视作完整输出。
该普通回归验证分页契约，不替代真实 RW/RO、跨 Attempt 或最终清理验收。

前一 Attempt 完整释放后，下一 Attempt 可以取得相同的 namespace inode；Linux
会将已释放编号交还分配器，见 [ns_free_inum](https://raw.githubusercontent.com/torvalds/linux/v6.8/include/linux/proc_ns.h)
和 [proc_free_inum](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/proc/generic.c)。
跨 Attempt 独立性由新的 owner、pin unique mount ID、rootfs 路径和 snapshot key
验证；同一 Attempt 重开前后仍必须保持完整的 namespace 和其他 authority 不变。

Start 在释放一次性 gate 前独立复核 exact Pin 和 retained Mount。恢复先读取一致的
source/operation/lease 全图，再完成只读内核 inventory；retained mount 观测只消费
backend 已持久的原 ACK 链，不要求退出后的 shim 重新提供 ACK，也不从 intent 补造
actual evidence。旧 v11 已开始效果却没有 kernel journal 的记录保持 unknown，
包括只保留旧 release 摘要的历史记录。

Delete 和原 create rollback 先持久化 cleanup fence，停止精确 init；这一步不消费
旧 namespace/rootfs inverse。后端独立验证原 Attempt cgroup 的 quiescence 后卸载，
完整 MountAbsent 必须单独落盘，后端关闭临时 FD 后才能 normal unpin；PinAbsent
和最终 Released 又分别提交，之后才继续旧 rootfs、namespace、cgroup 等逆序清理。
任一读回、后端或 state checkpoint 失败都保留 lease 与剩余资源，不能仅凭 wrapper
消失推断 pinned mount 消失。未开始效果的 reservation 直接释放，不伪造内核证明。

这批普通测试覆盖版本、RW/RO 独占 lease、跨 Attempt 源保留、假内核读回、效果后响应
丢失、七处独立 checkpoint 故障及实际 FileStore 重开恢复。内核后端已接线，但实际
RW/RO attach、卸载和恢复仍须由新的专用 VM 套件闭合；不据此发布 Workspace capability
或宣告 M5、hostile-code readiness 完成。

#### M5 Workspace 的持久源后端

开发工作树已增加 `internal/workspace.FileStore`，与 snapshot 的 upper/work 独立。
`Prepare`、`Inspect`、`OpenSource`、`Remove` 消费内部持久 create/delete authority。
该持久源切片自身不实现 mount；bundle/config v4 与 rootfs ACK v3 见前一节。
单凭源后端验收不发布 Workspace capability，也不能据此声称跨 Attempt mount 已可用。

后端只接受 operator 预先准备的私有 ext4 root；构造时不创建目录、不改造文件系统，
并持有单 writer 的目录 flock。每个原 create owner 使用独立派生目录；parent 为 daemon
所有、0700，owner/fresh/source metadata 为 0600、single-link，data 初始按 Workspace 的
明确非 root UID/GID 设置 0700。data 内容和权限位可以改变，后端不递归 chown，也不把
可变文件内容、mtime 或目录 nlink 当成资源身份。

持久 `WorkspaceSourceAuthority` 绑定完整 128-bit ext4 UUID 及 root/parent/data 的
inode 和 `i_generation`；generation 的零值和全 1 均合法。Linux 6.8 amd64 使用目录 FD
上的 `EXT4_IOC_GETFSUUID` 和 `EXT4_IOC_GETVERSION` 读取，`f_fsid` 仅用于交叉检查，
不代替完整 UUID。Device/MountID 只用于本次运行的同文件系统与无子挂载校验，不能写成
跨 reboot 的稳定身份。其他架构的实际读取明确拒绝。getter 不授予操作者选择任意宿主
路径的能力；UUID/inode/generation 也不防御恶意宿主 root 或整块磁盘克隆。
[Linux 6.8 ext4 UAPI](https://raw.githubusercontent.com/torvalds/linux/v6.8/include/uapi/linux/ext4.h)、
[实际 ioctl 实现](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/ext4/ioctl.c)。

所有路径都从固定根以 no-follow directory FD 派生，并在返回前重开验证 root、parent、
source record 和 data。已经打开的 metadata 后续消失属于 unknown，不能退化成“从未
创建”而重新初始化。成功发布要求同一已验证 metadata FD 的 Sync、父目录 Sync 和
最终 Close 均成功；明确完整记录可在重新校验后重试同步，截断/不完整记录不自动收养。

独立 storage 开发分支新增内部 owner schema 2：原 owner 本身声明固定 `data` 的创建
意图，先同步 owner 与父层级，再 mkdir。新建叶以 daemon 的 UID/GID 和 0700 准备，
核对 held/named inode，同步 data 与 parent，再独占写入不可变 `fresh.json`。fresh
绑定原 owner checksum、完整 UUID、root/parent/data inode-generation 及显式初始
UID/GID/mode；采用完整 canonical schema 1，零 generation 和 root ID 必须明确存在。
只有原件完整、同步并重新核对后才 chown 和发布 source。Prepare/Open/Inspect/Discover
都会核对新协议的 fresh；source 已存在而 fresh 丢失属于 Unknown，不能当作 source
未创建。新建目录权限受 umask 收紧时，只能在原 held/named 身份确认后规范为 0700。

`preparedRecord`、`WorkspaceSourceAuthority` 仍为原 schema 1，现有 FileStore 15 和
bundle/config 6 不变。owner1 + 已发布 source 的原字节、内容和重放保持不变，不补写
fresh。owner1 未发布且 data 存在时拒绝接管；只有 owner 且无 data/source 时可以只读
观察或按原授权取消，但不能继续创建或重写 owner；未提供隐式迁移。未知文件按协议
白名单检查，最多读 allowed+1 项，不能让第五个未知项藏在四个合法项之后。

Remove 要求 coordinator 已持久化 deleting intent 并排除所有占用 lease，精确绑定原
create owner、delete operation、state revision 与 source digest。删除 intent 保存于
受管 root 中、待删除 parent 之外；它在删除完成后保留，支持最终元数据提交失败后的
精确重放，并防止同 owner 的 Prepare 复活。后端使用普通 unlink/rmdir；不跟随 symlink，
不递归进入未声明 mount。每批最多读 256 个目录项，每次删除最多访问 262144 项、深度
最多 256；超限保留明确错误和原 journal。纯深度超限的布局不会因相同重试自动推进，
本切片不声称能自动清理任意恶意布局。byte/inode quota、journal retention 和 hostile
workload 下的总体磁盘边界仍属后续工作。

取消未 Confirm 的创建可精确移除已验证 source，或有原 fresh 记录的初始空 data；
不能根据当前空目录补造 fresh。新 delete schema 2 在 parent 外保存原 fresh 和实际
partial data/source 交叉身份，先完成日志同步，再逐步删除 data、source、fresh、owner
和 parent。每个仍存在的原件都必须匹配；已在授权清理中删除的 fresh 可以由外部日志
证明，不能再要求原路径存在。旧合法 delete1 + PartialData 按已持久证据继续重放；
delete1 拒绝任何新 `fresh` 字段（含 null），保持旧字段顺序与 checksum 字节。

最早 `mkdir -> owner durable`
窗口如果崩溃后只留下无有效 owner 的目录，当前会保持 unknown，不能自动取消，也不会
仅凭前缀和空目录生成 absence proof。新协议的 `data mkdir -> fresh durable` 窗口同样
可能留下不可确认的叶；即使为空，也不会自动收养、重建或删除。没有副作用的原 creating intent 可依据受管 root 的
实际 absence 封口。以上均不等同于 mount namespace 或 attachment 已不存在的证明。

普通测试使用真实临时目录及注入的 ext4 identity/同步读回。`4f7f4cf` 的持久源切片已经
在专用 VM 验证实际 ext4 UUID/inode generation、明确非 root 写入、Prepare 幂等及内容
保留、Inspect/OpenSource、foreign rename/symlink 拒绝和 Remove 的跨重开精确重放；
见[正式验收记录](../../integration/rootful/README.md#m5-workspace-source-2026-09-08-正式验收记录)。
namespace pin/mount、跨 Attempt persistence 与 crash/reboot 仍需后续专用 KVM 验收。
pin 的临时 leaf 先以 `O_TMPFILE` 取得 inode 身份并持久化 prepared journal，再通过
`linkat` 发布。发布后必须从保留的 pin-root FD 重新以 no-follow 打开命名 leaf，逐项
比较原 UUID、inode/generation、device、两种 mount ID、mode、UID/GID 和 filesystem
type，随后才允许 `move_mount`。原匿名 FD 的 dentry 不会因 hard link 自动成为挂载点；
该边界依据 Linux 6.8 的
[`d_tmpfile` / `d_set_mounted`](https://github.com/torvalds/linux/blob/v6.8/fs/dcache.c)
及 [`ext4_link`](https://github.com/torvalds/linux/blob/v6.8/fs/ext4/namei.c) 实现核对。
命名 FD 关闭失败同样撤销本次成功并污染 backend，必须关闭重开后重新观察；不能仅凭
pin receipt 已写入而返回成功。此修正保持既有 journal、receipt 和恢复 schema 不变。
宿主 noatime 导致真实访问时间自动更新测试明确跳过，纯 Stat 回归另行检查仅 atime 变化
不造成错误拒绝；该跳过不得登记为内核行为已验证。

2026-09-08 增加默认关闭的 `TestRootfulM5WorkspaceSourceAcceptance`，仅在显式三重
opt-in、实际 QEMU DMI UUID、fresh 私有 ext4 root 和只读 preflight 全部通过后运行。
三个场景分别验证真实 source identity 与非 root 写入后重开、foreign rename/symlink
替换拒绝，以及持久 delete authority 的跨重开清理和重放。三个场景都显式删除 Workspace
元数据和 source，仅保留独立原始证据、历史删除 journal 与指定 foreign 对照文件。
其中 Sandbox 是有明确标记的 metadata fixture，不创建实际 namespace/cgroup/container；
该 suite 的 `4f7f4cf` 源后端切片已通过正式门，不证明 attachment、reboot、quota 或性能。
当前 source suite 已增加 fresh 原件捕获和重开后的字节比较，但新增 owner2/fresh/delete2
协议尚未运行真实 VM 验收。普通测试覆盖三个入口对未记录叶的拒绝、完整同步/Close
失败的重试、部分记录保留、原件/目录交叉替换、旧 wire、删除窗口及只读发现屏障。
宿主 atime 用例的已有跳过继续单独报告；不能把普通测试或旧 VM 记录算作新协议已
Verified。此 fresh 记录尚不包含 quota reservation/project flags，也没有调用 quota
Manager；实际存储 enforcement、snapshot fresh、完整 quota recovery 仍待接通。

源后端 `Request.Fingerprint` 现在按值携带 `WorkspaceRecord` 的原 create fingerprint。
创建、检查、取消和删除使用同一原件，不能改用 cleanup 或 Container create fingerprint。
后端在任何目录观察或写入前核对其与完整 Workspace 创建语义一致；坏原件不重算修复。
该字段不进入旧 wire：历史 request/owner/delete 的字节和 checksum 保持不变，严格解码
从旧完整创建语义恢复相同 fingerprint 用于值比较。这是兼容投影，不是新增独立持久
证明。attachment 从原 lease 已保存的完整 Workspace 创建语义恢复它，再比较原 source，
不借用 attachment 的 Container fingerprint；公共 schema 和存储配额准入均未改变。

#### Workspace 源服务与只读恢复屏障

`internal/workspace.Service` 组合同一个 `state.Store` 的 C1 coordinator
与源后端，负责实际 source create/delete 编排。返回值保留内部 `lifecycle.WorkspaceResult`；
后续 daemon/public API 和 engine recovery 已接入该服务。构造和查询不创建目录，
也不拥有依赖的 Close。source 的原 create owner、操作 fingerprint 和删除 revision 始终
来自生命周期事务；不会通过当前路径或新 operation ID 重新推断清理权限。
`Get`/`List` 仅返回持久的内部 Workspace 领域对象，支持 Sandbox 过滤，不暴露 owner、
source authority 或后端路径，也不会因为发现 live storage 不可用而自动触发恢复。

创建先持久化 intent，再 Prepare 并确认 Ready。Prepare 或 Ready 提交失败时，先持久化
原 create 的 rollback cause、可用 source 与 deleting fence，随后才允许 Remove。取消
仅解除保存首个错误的事务取消限制，不在已取消的调用中开始清理；恢复沿用原错误和原
操作，不再次 Prepare。清理完成的 create 仍是 failed，重放返回原失败。已完成操作的
历史重放使用保留响应，不读取或修改后来同 ID 的 Workspace。最终删除提交失败保留
最后已知的 deleting fence，下次通过后端外部 journal 和真实 absence 重新验证。

`Service.Discover` 在一个 state View 中读取全部 Workspace、原 C1 create/delete
操作与 attachment journal，随后通过 `FileStore.DiscoverInventory` 完整枚举配置的
source root，并与原状态双向核对。根目录最多接受 65536 个条目，只接受原 owner token
对应的 `object-<token>` 目录和 `delete-<token>.json` 删除记录；未知名字、symlink、
无 owner 的部分目录或越界库存明确失败，不截断、不忽略。没有当前状态的 live/partial
对象不能被收养；完整且经真实 parent absence 验证的历史删除记录可以保留，同一
Workspace ID 的新 owner 不会覆盖旧记录。此历史 absence 不提供新的删除权限。

完整库存绑定原控制文件的字节及 inode、根成员和 parent/data 身份。语义读回结束后
再直接复核完整原件，拒绝较早对象被晚期回调替换，包含同字节换 inode；workload 的
可变文件内容不进入控制摘要。服务保留首次库存，逐对象观察后和每次源副作用前必须
仍与原库存一致，不能采用一份后来出现的有效图继续旧操作。`SnapshotSHA256` 仍只
表示原 state 图；独立的库存证据不改变持久 schema 或历史 request fingerprint。

`FileStore.Discover` 显式区分完整
source、durable owner/fresh 下的初始空 data、精确 absence、已授权删除中的部分布局及保留
删除 journal。它不调用 Prepare/Remove，不 Sync、不重建 owner、不收养未知文件。
删除中缺失的 control/data 仅能由精确 journal、原 source 与真实 root/parent 身份解释；
Ready source 缺失、foreign source、无 owner 的残留或任何 unknown 都使整个屏障失败。

`Reconcile` 只续跑完整发现结果中原本 active 的 C1 操作，不为 Ready 资源创设删除
意图。每次源副作用前再次比较完整状态快照与首次源库存，并在现有 MemoryStore/FileStore 的 View
锁内执行后端步骤，阻止状态 revision 或占用 lease 在验证与副作用间改变。源后端不得
在该调用中反向进入状态 store。未释放的有效 attachment 会列为独立内核恢复工作；
v11 已开始 effects 却缺少 v12 kernel journal 的 lease 保持 unknown，不能依据 source
存在或 wrapper absence 推断 Released；旧 lease 即使已标 Released，也不能仅靠历史
摘要绕过该恢复屏障。源 Delete 始终要求没有占用 lease。

`CaptureRecoverySnapshot` 为 engine 的全局只读屏障提供同一来源校验：先完成真实源
Discover，再将全部 Workspace、C1 operation 和包含 Released 的 lease 图与 engine
同一次 state View 取得的图精确比较，并返回绑定首次库存和状态摘要的验证函数。
engine 在全部 attachment、host receipt 和 supervisor 回调结束后、发布进程身份前，
调用这份原验证函数；同字节换 inode 不能通过重新发现一份新有效图绕过检查。
验证函数不新增 FD，支持对原证据重复只读复核；`VerifyRecoverySnapshot` 保留为单次
状态与源检查入口。revision 或清单不一致返回冲突；只匹配元数据 hash 不能绕过 live
source 缺失检查。配置了源后端时，即使 state 没有 Workspace，也必须完整检查实际
数据根。这些方法不恢复 C1，也不创建内核恢复授权；原 root EX
锁协调同协议的后端实例，库存检查并不是对任意特权外部写者的永久授权。

Discover/Service 的普通测试使用临时文件、真实生命周期事务和明确注入身份，不执行
宿主 ext4 ioctl、权限切换或 namespace 操作。后续 `ba232f64` 的独立 VM 组合门实际
覆盖 public create/delete、daemon/source 重开及 RW/RO attachment，不能把这份后续
证据归到先前 `4f7f4cf` 的源后端 revision。

当前 v12 在独立 attachment journal 中新增 Pin/Mount/Cleanup intent 和分别持久化的
MountAbsent/PinAbsent；完整协议见[生命周期](lifecycle-sandbox.md)。borrowed mount
namespace helper 要求调用者另行提供并校验 namespace 与 root Device/Inode/MountID；
实际 rootfs ACK、mount/pin backend 和 engine 接线已随上述挂载增量完成真实读回与清理
验收。完整 fault/reboot 和 capability 范围仍需独立验证。

## 主机数据边界

显式 `--state` 保存 Image/reference/operation 与 Container/Attempt 元数据；
`--image-root` 是精确 `0700` 的持久根，`--runtime-root` 是精确 `0700` 的临时运行根。
直接调用各组件 `New*` 时，仍按原协议创建固定子目录并确认目录项耐久性。
daemon 对完整的已有布局使用 `Open*`，不创建或同步；保留原目录 FD，等完整恢复
发现通过后，才按子目录到父目录的顺序同步。`EEXIST` 本身仍不代表已经耐久。
当前布局如下：

```text
--state             durable schema-v15 state envelope
--image-root/
├── content/        durable digest-addressed blobs and completeness metadata
├── unpacked/       durable immutable unpacked layer/chain data
├── snapshots/      durable snapshot metadata and per-Attempt upper/work
├── .intents/       stable snapshot creation/birth/deletion originals
└── .staging/       owner-proven unpublished snapshot staging

--runtime-root/
├── mounts/         transient owned rootfs targets and mount coordination
└── bundles/        reconstructible realized runtime bundles
```

持久记录携带 schema version。`/run/mydocker` 可以在主机重启后消失；底层清理协议可在
ProcessEvidence 证明进程不存在后清理持久 snapshot，但新的 daemon 布局准入会拒绝
不完整或丢失的临时布局，不再在验证这些事实前自动补建。把已证明缺失的临时布局
接回完整启动恢复，以及存活 workload 的完整重连/重建，仍是 M5 待完成项。
realized bundle、mount target 和协调文件不能被当作唯一持久
事实。大体积内容、
日志、secrets、bind source 和 volume 数据需要各自明确的所有权与保留策略；它们不能
因为位于某个相邻目录就被当作 snapshot 数据删除。

## M5 存储恢复前的完整只读检查

实际 daemon 在任何 image/filesystem 初始化之前，一次检查 image-root/runtime-root
及全部 16 个固定子目录。任一固定子目录存在，就要求整组已有布局完整、安全；缺失、
符号链接、权限不符均直接报错，保留现场，不逐个组件把 ENOENT 当成首次初始化。
content、unpack、snapshot、mount 和 bundle 的 `Open*` 仅打开既有布局；原 `New*`
仍为独立的初始化入口。daemon 保存原目录 inode、mount ID 与 FD，确认耐久性时
只同步这些原 FD；任何失败阻止后续状态激活和清理，已经完成的 Sync 不被当作撤销。

已有 Snapshot、mount、bundle 同时提供 `RecoveryFingerprint`，在实际构造后保存第一次
完整库存摘要，在每次延后 Sync 前后、状态激活后及镜像恢复后比较原摘要。摘要包含
控制原字节、inode 和受管成员，不把已发布 upper/work 或 mounted rootfs 内合法数据
写入、无关宿主挂载当成不可变控制证据。mount/bundle 每目录最多 65,536 个条目，
超限拒绝；bundle 指纹对超过 1 MiB 的未完成 bundle 原件也拒绝，不将前缀当完整证明。
这些摘要只用于本次静止的启动阶段，不刷新基线，不授予跨重启或永久删除权限；
实际 filesystem 清理仍按各组件自身的原剩余图协议执行。

只有两个预建根都精确为空、没有当前镜像、镜像 Attempt、Workspace/lease 或未完成
镜像操作的状态引用时，才保留首次初始化分支。空目录在状态读回后及首次初始化前
再次核对；OCI catalog 的纯只读验证先于任何目录创建。这个分支不能区分全新根和
整份无引用历史被删除的根，当前没有持久初始化身份或可重放初始化 journal。
初始化 I/O 中断留下的部分布局，以及 reboot 后丢失临时布局，都明确拒绝自动修补；
可恢复的初始化与重建仍需实现，不能通过删除 state 或旧持久数据绕过错误。

M4A 的 content、unpack 和 Image Service 也提供独立 `Discover`。它们先检查完整
published/staging 库存与持久 Image/operation 关联，保留原目录、文件身份和字节证据，
不进行 mkdir、Sync、删除或 Store.Update。合法的新文件、同字节新 inode 以及原文件
内容变化都属于本次发现后的漂移，不能重新扫描后当成新的清理基线。

content 验证全部已发布摘要；未知 staging 计入 `Preserved` 并阻止清理。unpack
先验证全部发布链及 parent 关系，再识别 staging；未知项或损坏链会阻止任何暂存目录
删除。原来“保留未知项但继续删除其他项”的恢复行为改为完整拒绝，保留原件供处理。
Image Service 在这两个组件清理之前检查当前 Image 的真实内容、配置和 ordered chain，
以及要恢复的原 import intent。历史终态响应不会被当成要求仍保留已删除 Image 的依据。

返回的发现句柄绑定原实例，最多执行一次恢复，调用方须保持启动生命周期静止。
每次删除前检查原剩余图；只有本次确切删除的原成员从预期图剔除，其他原件不得刷新。
部分失败返回已经执行的真实清理计数；句柄保留至跨组件末尾复核及 Close 完成。
两组件关闭后还通过 `VerifyFinal` 对原剩余证据做纯原生读取，防止最后一个组件的
Close 回调改变另一个已关闭组件；该方法不能重新开放 Recover。unpack 清理合法
hardlink 时，只按跨 unlink 保留的原 inode 更新其所有已知别名的 link count/ctime，
其他字段仍保持原件。两组件拒绝固定子目录或数据项跨越原配置根的 mount 边界。
unpack 的完整库存最多 1,048,576 个节点，包含各发布树和暂存 payload；超限明确拒绝，
不截取部分库存继续恢复。私有 chain metadata 原始字节最多 64 KiB，普通数据流式校验。
这不是跨组件原子快照，也不能在开放并发生命周期写入后当作长期清理权限。

daemon 在末次 filesystem 发现之前取得 Image Service 的原发现句柄，并在该发现
之后再次复核镜像原库存，才激活同一 FileStore。接着消费同一镜像句柄清理并恢复原
import，完成后再执行 filesystem 恢复。直接调用 Image Service.Recover 也经过同一
完整发现路径，不能先删 content、再发现坏 unpack 或损坏的持久 import 意图。
持久 Image 或 active image operation 仍存在时，省略 `image-root` 会在其他构造器和
状态激活之前被拒绝；没有 Container 引用不表示镜像状态可以忽略。只有纯终态历史而
没有当前 Image 或未完成镜像操作时，才允许不配置该存储后端。
这些步骤从构造器完成后开始，尚未取消 content/unpack 等构造器的初始化和 Sync。

配额启动另有 `DiscoverQuotaSnapshotStore`：只打开既有布局，首次持有 EX，并在原
allocator 激活来源与完整原 Snapshot 图复核后，将同一根 FD 交给创建后端。其
`QuotaInventory` 保留完整私有准备/删除原件，供后续原 ledger/state 图校验；普通 SH
发现入口不提供激活。daemon 尚未使用这条新交接路径，所以不能据此扩大现有
daemon 构造阶段的只读承诺。完整边界见[配额启动交接](storage-quotas.md#配额-snapshot-启动发现与交接)。

active Snapshot 后端也提供保留原 EX/lifecycle 锁的 `QuotaInventory`。filesystem 将
完整 Snapshot 原件保留跨过 mount/bundle 回调；engine 传入同一 View 的原 Container/
create 记录，并在 host/supervisor 观察后重验原库存，才发布进程身份。当前 public
state 没有 storage policy，故私有 quota 图即使与旧创建身份匹配也明确拒绝恢复，
不以孤立 prepared/retired 记录授权清理；空 quota 库存仍绑定整个 legacy Snapshot 图。
此增量不含 allocator 全库存关联、Workspace quota 或公开发布/挂载/guard 接线。

开发工作树新增 snapshot 与 bundle 的 `Discover`，以及 filesystem provider 的统一
`DiscoverFilesystem`。engine 的只读发现先验证配置的全部 snapshot、mount、bundle
库存，包括尚无 lifecycle receipt 的孤立条目；没有 Workspace 配置时也必须执行。
若仍保留 image-backed Container 或 filesystem receipt 而未配置 filesystem backend，
启动/engine recovery 明确失败。daemon 还在 image/content/unpack 恢复之前检查
filesystem，直接调用 Provider.Recover 时同样先执行完整检查。

Snapshot 完整读取 `.intents`、staging 和 published 三份库存，每个根最多 65536 项，
超出返回明确错误，不能只读取前缀后继续。旧 staging 和 published 使用已有
owner/metadata v1/v2 规则；新 owner3 必须与外部 intent/fresh 及原位置相符，合法
pending/deleting/deleted 均保留给原操作推进。任一未知名称、破损原件、权限/目录身份错误或缺失 parent chain
都会阻止本次全部 staging 清理。两次只读扫描比对原控制字节摘要与即时 inode 图；
恢复每次删除前重验剩余完整图，并在作用前单独重验选中的 staging。中途发生变化
则停止后续删除，保留已发生操作的真实计数。已发布 upper/work 的 workload 内容
不进入此控制摘要。该过程不补 owner、不 chmod，也不重新发布目录。

Bundle 按原 marker 和 build/remove 中断布局检查全部发布与暂存记录。未知暂存项
使 `PreservedStaging` 非零，调用者必须阻止恢复；`Discover.RemovedStaging` 恒为零。
只有全图有效后才按原协议重开、比较并清理原 staging，每次动作和结束后均复核。
MountManager 的 `Recover` 是只读库存接口：非法/临时 intent 名、孤立 target、未知
managed-root 条目和没有精确目标授权的嵌套 mount 都会返回 Unknown，不再静默忽略。
正常 Absent、MountedOwned、Busy 均可通过发现门；发现门本身不会卸载它们。
管理员在构造前已挂载的三个固定控制目录（mount root、targets、intents）仍允许：
构造器只读捕获各自原 mountinfo，并把 held FD 的 mount ID/device、原目录 inode 与
命名路径读回交叉核对。发现阶段允许相同原挂载，新增、丢失、替换或叠挂则 Unknown。
该基线只存在于当前 Manager 生命周期，不进入旧 receipt/checksum，也不是跨 boot
恢复证明；任意其他子目录不会成为管理员挂载例外。

各组件独立 `New*` 及 daemon 首次空布局分支仍可能创建、同步固定子目录；已有布局
的实际 `Open*` 已把这些动作移至恢复发现之后。不能把已有布局结论扩大成整个 daemon
打开阶段没有任何副作用。发现结果是本次观察，不是跨进程、
跨重启的删除授权；私有存储独占及作用时原身份检查仍是前提。现有持久 wire、
checksum、公共 Snapshot v1/v2、FileStore 15 和 bundle/config 6 保持原格式；新私有
owner3 与外部控制 schema 单独校验，不隐式转换旧记录。

当前 snapshot 的旧 staging 仍按旧协议清理；新稳定创建与可恢复取消/删除见
[协议说明](#m5-snapshot-的稳定创建与清理)。通用协议使用无配额出生身份；新的 quota
目录准备保存完整 reservation/出生属性，并在配置原 manager 时只读核验和保留 pending，
私有未发布 Snapshot 现已接通原回滚、固定剩余前缀 rmdir 与 quota retirement，见
[存储配额取消协议](storage-quotas.md#已实现的私有-snapshot-quota-取消)。daemon 全图、
公开配额和已发布数据的引用清理仍未接通；不得在删除后给同一 reservation 换新 inode。本增量仅有
普通临时文件/注入 host 测试，不构成原生 quota、真实 mount、crash/reboot 或 M6 验收。

`DiscoverSnapshotStore` 是另外的既有目录只读打开入口：不调用普通构造器，不 mkdir、
Sync、chmod 或删除；缺少固定管理目录时保留错误。它在首个原 root FD 上取得 SH
flock 后才观察数据图，持有到全部观察结束且 Close，排斥同根的 quota EX creator。
普通构造和每次普通公开操作也在整个调用中持有临时 SH；普通多实例仍可并存。
返回句柄保留原四个目录 FD 和完整库存，借用仅含观察方法的 `QuotaObserver`；真实 `ManagerDiscovery` 在 Activate 前即可
提供这些方法。重复 Discover 只重验原图，合法的新条目或同字节替换也视为漂移。
所有语义读取之后还要做一次不调用 chain/allocator 的完整原控制字节、inode 和成员
复核，防止后面条目的回调替换前面已检查的原件；普通 Discover/Recover 同样执行此门。
Close 的值副本共享 FD 所有权，不关闭借入的 quota observer。它不提供 Prepare、Recover、
Mounts 或任何 quota authority，不能把合法 pending 宣称为可挂载 Snapshot。此入口尚未
接入 daemon 的全部打开流程；完整跨组件 quota 关联、生命周期静止和作用前复核仍必要。


## 故障、回滚与恢复

准备顺序中的每个步骤先记录足够的 intent/owner，再注册逆操作。CreateContainer
失败时按以下依赖逆序清理本次 operation 获取的资源：

```text
拆除 Attempt 内 rootfs
-> 删除 bundle
-> 释放 mount/PID namespace receipt
-> 停止并删除 init wrapper
-> unmount 宿主机 OverlayFS rootfs
-> Snapshotter.Remove
```

共享 Image、Content 和 Unpacked Layer 不属于 Attempt 回滚栈。导入失败只清理该导入
创建且尚未发布的 staging 数据；已经完整发布的去重 blob 可以保留，但不得产生一个
虚假的 Available Image 记录。原始错误和每个回滚错误分别输出。

若 unmount 失败，Snapshot 保持可恢复并阻止目录删除。若 daemon 在任一边界崩溃，
恢复流程将持久 Image/Snapshot/Attempt 意图与 content 完整性、受管路径、mountinfo、
runtime/supervisor 状态进行比较，再决定继续、回滚或附加失败/清理 condition。未知的
主机目录或 mount 只报告，不接管、不删除。

首版没有自动 GC。只有显式 API、引用检查和所有权验证共同满足时才允许删除持久
内容；“当前目录扫描未发现引用”不能替代原子引用状态。

## 可观测性与评测点

一次 image/Attempt operation 按适用情况记录以下有序阶段：

```text
image_import
digest_verification
layer_unpack
snapshot_prepare
overlay_mount
bundle_prepare
```

具体资源 ID、image digest 和详细错误进入 structured logs/traces，不能成为
Prometheus labels。大部分导入/文件系统成本由 benchmark harness 采集，不能为了展示
数字把每个高基数样本都转成常驻指标。

评测场景包括：

- OCI layout 导入、摘要校验和 layer unpack 的独立 duration；
- cold snapshot 准备与复用已存在且已验证层的 warm 准备；
- 完整 rootfs copy 与 OverlayFS snapshot 的准备延迟和持久/allocated 磁盘用量；
- 原生文件系统与 OverlayFS 的顺序写、随机写和 metadata-intensive 工作负载；
- `content_dedup_ratio` 与 `unpacked_disk_usage`，并明确逻辑字节、物理字节和共享层
  的计算方法；
- content-read、digest/diffID、unpack、snapshot、mount、bundle/state 发布等确定性
  故障边界下的回滚与重启恢复。

文件系统对比必须固定机器、kernel、文件系统、存储设备、mount options、镜像 digest、
工作负载、cache/cold 定义、样本数、build 与 profiling 状态。微基准不能证明端到端
容器启动性能；准确契约和原始结果元数据见
[evaluation/README.md](../../evaluation/README.md)。

## 未来集群兼容性

Cluster MVP 要求镜像预先通过 OCI Image Layout 导入到每个候选节点：

```text
TaskSpec(image_digest)
-> Scheduler 选择 Node
-> Assignment
-> Node Agent
-> mydockerd.EnsureImage(image_digest)
-> CreateSandbox
-> CreateContainer
```

若 `EnsureImage` 失败，agent 报告 `ImageUnavailable`，不得自己读取 ContentStore、解包
layer 或 mount rootfs。后续可以增加显式 `PullImage(digest)`；届时 control-plane、image
acquisition、snapshot preparation 和 runtime startup latency 分开度量。Image locality
可以成为后期可选 placement signal，但不改变 mydockerd 对节点内容与 snapshot 生命周期
的权威性。

## 验收条件

仅在满足以下条件时，此功能才达到 **Verified** 状态：

- `ImportImage`、`EnsureImage`、`GetImage`、`ListImages` 和 `RemoveImage` 的成功、重试、
  冲突和缺失语义都有测试；
- OCI layout/schema、descriptor、digest、size、diffID 和不支持的 media type 会被校验；
- layer 顺序、whiteout、opaque directory 和路径/链接逃逸具有正确性与恶意输入测试；
- 相同 blob 并发导入只产生一个完整内容，截断/崩溃边界不会发布可用 Image；
- 每个 Attempt 的 upper/work、merged mount 和 bundle 都有唯一且可验证的 owner；
- snapshot/mount/bundle 任一阶段部分失败时按逆序回滚，且不会删除暴露的主机数据；
- daemon 重启能够安全协调归本系统所有的 content、unpack、snapshot、mount 和 bundle；
- cold/warm、copy/OverlayFS、磁盘用量和文件系统 benchmark 可以产生可复现原始结果；
- 公共 API 中不存在 `BuildImage`、`CommitContainer` 或 `PushImage`，且没有隐式 registry
  获取路径。

## 未决问题

- 首版支持的 OCI Image Layout/index、manifest、media type、压缩和 digest algorithm
  子集。
- unpacked chain 的身份和落盘表示；whiteout/opaque 的 observable 语义是必做项，
  其内部表示以及可选 xattr/device node 的支持边界仍需确定。
- Image/Content/Snapshot 元数据事务、引用计数与后续显式删除/垃圾回收策略。
- Bundle schema 与最低限度 OCI Runtime Specification 借鉴范围；不据此声称兼容。
- bind mount/volume/secrets 的来源许可、只读默认值与保留语义。
- 未来是否以及何时增加只按 digest 的 registry pull。


### Bundle 临时引用的关闭失败

Builder 的 managed-root、rootfs target、published owner directory 与 bundle reader
均须实际 Close 成功后才返回可用结果。迟到的 Close 错误通过 `ErrReferenceClosure`
保留，并与原读/校验错误合并；不会返回已解码 Bundle、成功 Build/replay，或重复
关闭可能已经复用的 descriptor。创建前的 rootfs 检查失败不会发布 Bundle；对已有
Bundle 的失败读取不会改写该 publication。此错误供持有实际生命周期的 actor 保持
Unknown，不能被当作最后引用已闭合的证明。

独立普通门位于 `m5-executor-admission/verification-bundle-reference-close-autodl-20261030-r1/`。
gofmt、version、bundle ordinary/race、vet、全仓空 test 编译六命令与 driver 全部 0；
ordinary/race 各 218 pass、0 skip。反例关闭真实 FD 后确定注入迟错，分别覆盖四种
临时引用、主错误与关闭错误同时保留、失败前后 FD 数与原 publication 不变。
root 独立核对 1166 输入、40 raw：review
`6f3c7500004d22ec7fc738982f6e8c36874b791e99c4a47e356ddf9547a456ff`；
archive `74f88c0809b168cd9707537ab614e4661caf4f7c9a66fd2a712d57670384570f`。
Go 字节保持被测原件，后补本文档。使用 AutoDL 单 CPU/GOMAXPROCS1/-p1，没有声明
独立 memory hard cap；未运行本地 Go、原生或性能验证。真实 actor Bundle 发布与
完整 M5 组合仍须另行验证。
