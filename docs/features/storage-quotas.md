# Workspace 与 Attempt 存储配额

**状态：M5 开发中。** 当前独立开发工作树新增 `internal/storagequota` 的固定策略、
Linux/amd64 FD 内核适配器、唯一文件系统分配器、持久 reservation/限额准备账本和
原目录采集/绑定、标签准备/复核、分配退休协议及普通注入测试。Snapshot 已新增真实
quota 目录创建/准备入口，保存完整原 reservation 和出生原件并调用 manager。
原私有 intent schema 2 永不发布；新增独立 intent schema 3 的发布、挂载描述与引用围栏
清理入口，仍须由真实上层生命周期接线。私有未发布目录的取消与退役协议保持不变。
本轮开发片已增加 Sandbox 公共资源字段及完整持久化/Bundle/shim 意图绑定；daemon
的真实 actor、Workspace、实际 mount/执行和公开清理仍在接线，不能声明 workload
已受存储配额保护。
另有无写入 manager discovery/激活顺序和固定 storage seccomp guard 的安装/精确验证
入口；完整 daemon 恢复图和 bundle/shim 仍待组合接线。
新 `storage` / `workspace_storage` 字段只表示明确意图。缺少实际 Executor actor 时创建执行必须拒绝，
不能接受配置后静默按 unlimited 执行；旧非 Executor 路径拒绝该控制。

本功能落实 [Agent 执行契约](coding-agent-workloads.md) 的 AR-08/09/10。
调度及日志转写仍属于外部 Agent Runtime；这里仅实现节点内的资源约束。

## 固定语义

本轮未发布的 FileStore 17、Bundle/runtime 8 增量把
`SandboxSpec.Resources.Limits.Storage` 定义为显式 `allocated_bytes`/`inodes` 对，
`ResolveResourceLimits` 为每次 Attempt 复制完整 `attempt_upper_work` 固定策略。
公共 API 同时投影输入和解析后策略；全部转换深拷贝，requests 与 limits 仍分离。
`storage` 只控制 Attempt upper/work；`workspace_storage` 独立定义持久数据预算。
后者解析为 `workspace_data`，绝不从 Attempt 的预算借用或默认复制。

FileStore 保留原 Sandbox 意图，并校验每个 Attempt 的完整策略与其一致；删除、
替换或跨 scope 的策略不能靠重签单条记录通过全图恢复。v1–16 出现该字段（包括
null、alias 及 retained response 中的实际字段路径）均拒绝，旧 omitted 字节、
checksum 和 replay 不变，不在迁移时补配额。v17 的真实签名文件重开保留原字节。
此处沿用尚未发布的 17/8 开发版本，不把已有主线 16/7 记录视为已拥有新能力。

Bundle 8 checksum 覆盖完整解析策略。runtime 8 在 `BindRuntimeExecutor` 后调用
`BindRuntimeExecutorStorage`，把完整策略和独立 digest 加入最终 WrapperEvidence；
PID1 的 InitSpec 获得深拷贝。旧 Bundle/config 1–7 拒绝 storage 字段。原有 v8
元数据夹具允许 omission；实际 newborn 必须有完整策略，且 `Storage` 与
`Limits.Storage` 逐值一致。以上均为意图和恢复校验，不替代真实 quota 原件、
seccomp guard、rootfs/I/O 最终观察或引用排空。

AutoDL storage R1 保留原失败：8 包普通测试 2852 pass、6 环境 skip，唯一失败为
既有 replay 反例只改 newborn 策略，违反了新增 Sandbox 策略一致性检查，父/子共
2 fail；race/vet/空编译未运行。R2 只修该反例，使两份策略一致改变，再验证原 birth
digest 拒绝其重放。1199 个冻结输入，gofmt、Go version、8 包 ordinary/race/vet、
全仓空编译共 6 项及 driver 全部退出 0。ordinary/race 各 2854 pass、6 skip；六项
均为 AutoDL 内核不支持非可执行 memfd seals 的既有跳过，不计 native 通过。
R2 root review 为 `af653334e935e692332344ec44ee18424130edfd9da8167e60d90f24bf53421b`，
archive 为 `8c5657dbf15c67122aed443ca7f123a2c2e288043ce93ceb677b9d9593ed21ba`；
R1 failure review 为 `ca9a013e19f9b8cf1d4019ebfa2e380cee33b6e993e93188dc9da1fb2d70e96c`。
各交付 Go 字节与 R2 返回的格式化输入一致，验证覆盖同一组合树中的领域、provider、
state 和 public API 增量。使用单 CPU、GOMAXPROCS=1、-p=1，无远端独立内存硬限制，
未执行本地 Go 或 native，空编译不替代全仓普通测试。

Workspace 的独立预算仍使用尚未发布的 FileStore 17/Bundle 8 增量。
`BeginWorkspaceCreate` 在读取原 Sandbox 的同一事务中派生 `Workspace.Storage`；
公共 Workspace create 仍只接受 ID 与 UID/GID，不接受调用方提供的有效策略。
原请求 fingerprint 不变，派生策略另由 Sandbox、Workspace CAS 和恢复图固定；
Container 的 Workspace reservation 必须匹配同一份独立预算。返回对象和 source
request 深拷贝策略，完整 wire 拒绝 null、缺失维度、弱化字段与错误 scope。
旧文件 v1–16 的所有实际路径（含内部/公共 retained Workspace response）均拒绝
新配额词汇；不会通过迁移把已有目录变为 quota source。

当前只有意图层完成：legacy Workspace service 在 Begin 前拒绝新预算，目录
backend 的 prepare/open/inspect/discover/remove 和 inventory 都拒绝新 quota request；
状态层不允许旧 SourceAuthority 把它标成 Ready。真实 quota source、project/epoch
原件、attachment 与最终退役由实际 owner 后续接入，不能仅删除这些拒绝条件。

AutoDL Workspace storage R1 保留失败：3562 pass、6 既有 memfd 环境 skip、1 fail。
失败为旧 stale-plan 测试按固定第 3 次 View 注入，新增 pre-Begin 只读门使其早于
持久创建；R2 仅改该测试，以首次实际 persisted Creating 读取触发，仍要求原
revision conflict、无提前 backend effect 和完整 rollback 恢复。生产字节未因此改动。
R2 冻结 1215 文件，10 包 ordinary/race 各 3563 pass、6 skip；gofmt、Go version、
ordinary、race、vet、全仓空编译共 6 命令及 driver 全部 0。root 独立核对 70 份 raw、
源前后 hash 和全部测试起止，review SHA-256 为
`0e11f9f59785e0c103aa9dd7a9e93ce31a9ccc4a9fd8b060ea311d70fa2b5395`，
archive 为 `0c32de0ac57a76c291b0b2532bd2dd1cb0e643c6a667c6e9b6e18a2c39db7eea`；
R1 failure review 为 `9c4b5f47b14bff1e0d6679bdd2569444c9a594d9a8c36a128d1e38f2fe5bd47b`。
验证环境仍为 AutoDL 非特权 UID/GID 1002、单 CPU、GOMAXPROCS=1、-p=1，无独立
内存硬上限；未执行本地 Go/native，也未宣称完整 M5 通过。

固定意图类型位于纯值包 `internal/storagepolicy`；`internal/storagequota` 通过 Go
类型别名直接复用，现有调用与持久 JSON、证据摘要保持一致。该依赖方向允许领域层
复用相同语义而不引入 allocator → domain 的循环依赖；它不增加公共字段、迁移或
执行权限，也不能替代分配原件、内核读回和完整引用排空。

首个 profile 为 `ext4-project-v1`，只接受 Linux/amd64、Linux 6.8+ 的 operator 专用 ext4
文件系统及其内置 VFS v1 project quota。Workspace data 使用一个持久 project ID，
每个 Attempt 的 upper/work 共用另一个独立 project ID；immutable lower、控制记录、
镜像缓存和输出 spool 不在这两个项目预算中。

输入需要同时指定 `allocated_bytes` 和 `inodes`，不默认缺失的一维，不隐式取整。
首版 admission 为 bytes 16 MiB–1 TiB 且为 1024 的整数倍、inodes 128–1,048,576；
这些是版本化产品范围，不是性能数据或 ext4 的理论极限。规范来源将是
`SandboxSpec.Resources.Limits`，解析后的值分别绑定 Attempt 和 Workspace。
第一版不支持在线 resize 或自动给旧目录补标。

字节限制指 ext4 原生 allocated-block hard quota，inode 限制包含目录、whiteout 等
实际计账 inode。稀疏文件的逻辑长度不等于分配字节。内核以 EDQUOT 拒绝分配，
进程可以处理错误后继续；引擎不从退出码、日志或当前使用量猜测“磁盘超限终止”。
ENOSPC 也不能作为 EDQUOT enforcement 的正例。

原生 quota 不是独立卷的绝对物理容量上限：ext4 delayed allocation 的部分 metadata
使用 no-fail 计账路径，不能宣称所有操作后物理占用始终 ≤ 请求值，也没有已证明的
统一额外字节常数。节点磁盘保留空间、I/O 限速、tmpfs、FD 和全局历史容量仍需独立
完成，不能由本功能替代。内核依据为固定 Linux v6.8 的
[ext4 block allocation](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/ext4/balloc.c)
和 [quota implementation](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/quota/dquot.c)。

## 已实现的内核边界

适配器是包内私有步骤，不是分配权威或可被上层直接调用的 provider API。它不打开
路径、不分配 ID、不发布 Ready，不承担 parent/source 所有权判定。每次操作通过
`os.File.SyscallConn.Control` 持有调用者借出的 FD，保留所有 syscall、同步和 Control
错误；调用方仍负责强文件系统/目录身份、锁、durable intent、最终 Close 与资源发布。

- `Q_GETFMT` 要求 `QFMT_VFS_V1`，`Q_GETINFO` 要求完整 valid mask 和内置 system file。
  `Q_XGETQSTATV` 要求 version 1、project accounting 与 enforcement 同时启用、非零
  project quota inode，以及符合固定 ext4 的保留字段和配置读回。
- `Q_GETQUOTA` 的 block limits 使用 1024-byte 单位，current space 使用 bytes；要求
 完整 valid mask。**该查询在 Linux 中可能创建磁盘 quota record**，只能在原 ID
 已有 durable reservation 后调用，不能用于无副作用 preflight 或推导 ID 所有权。
- `Q_SETQUOTA` 只允许 `QIF_LIMITS`、两项 hard limits、soft=0。接口拒绝 usage、
 grace、未知 masks、其他 quota 类型和全局开关。exact replay 不重新 SET，不重置
 current usage；foreign limits、timer 或未授权的已用 ID 返回错误。
- `Q_SYNC` 后执行同一 held filesystem FD 的 `syncfs`，再读回原 limits 和 quota
 configuration。ext4 internal quota 的 Q_SYNC 可以在 journal 提交之前返回，不能
 单独作为耐久证明。`syncfs` 可能同步该文件系统内的其他数据；它不是全主机 sync。
- 目录 `FSGETXATTR/FSSETXATTR` 使用明确的 28-byte native ABI，保留 SYNC、NOATIME、
 NODUMP，增加原 project ID 和 PROJINHERIT；拒绝 extent hints、未知字段以及此
 profile 不支持的 immutable、append、DAX。DAX 是范围排除，不是内核普遍禁止。
 设置前比较原 fresh-inode intent 的属性，设置后 fsync 和完整读回；精确重试不重写。
- `FSSETXATTR` 可能先修改 flags，再在修改 project 时失败；任何失败都不能被解释为
 “没有副作用”，不能自动清除或修复已改变的属性。上层必须保留原 journal 供恢复。
- 清限额前要求原 hard/soft/timer 状态及 current bytes/inodes 均为零，清理后同步、
 读回两项 limits 和 usage 全零；open-unlinked/O_TMPFILE 的残留计账会阻止释放。
 这只是 manager 完成引用排空和精确删除后的内核步骤，不证明目录/引用已不存在。

ABI 依据为 Linux v6.8 的
[quota.h](https://raw.githubusercontent.com/torvalds/linux/v6.8/include/uapi/linux/quota.h)、
[dqblk_xfs.h](https://raw.githubusercontent.com/torvalds/linux/v6.8/include/uapi/linux/dqblk_xfs.h)、
[fs.h](https://raw.githubusercontent.com/torvalds/linux/v6.8/include/uapi/linux/fs.h)、
[quotactl dispatcher](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/quota/quota.c)
和 [ext4 ioctl](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/ext4/ioctl.c)。
Go 缓冲区采用显式 little-endian offset，不依赖 Go struct padding。

## 已实现的分配与恢复边界

`Manager` 是进程内对象；`InitializeManager` 仅显式初始化专用文件系统，
`OpenManager` 只重开原记录。两者持有真实 ext4 根 inode 2 的独占 flock，路径逐层
no-follow 打开；root 必须由 daemon 拥有且为精确 `0700`。锁绑定 inode，因此路径别名
不能同时创建第二个 allocator。operator 必须独占该文件系统及配置的 ID 区间；这不是
多租户共享现有 project quota 的自动发现机制。

**OpenManager 不是只读 discovery 入口。** 重开会同步已读控制文件，并可能把合法的
原 next 提升为 head。active Manager 的只读方法不会撤销打开时的效果；生产接线仍须
接通无写入的全局库存发现/打开顺序，不能在全局门前调用 OpenManager 后宣称没有副作用。

新增 `DiscoverManager` 持有原 root FD/flock，并保留 owner/head/next 的原 readable FD、
存在性、canonical 字节和 inode/stat；只读验证完整账本、原配置和 epoch，不同步、
提升 next 或 GETQUOTA。`List` 返回完整有效账本的值副本；合法原 next 优先于 head，
但此待恢复图不是已耐久 authority。完全缺失返回 Uninitialized；marker-only、损坏、
不合法后继、同字节换 inode 或后来新增/替换 next 均不能当成新的初始化机会。

`ManagerDiscovery` 现在也提供 `InspectAllocation`、`ReadFreshPrefix`、
`InspectControlParent` 和 `InspectDirectoryPreparation`。它们在同一共享 mutex 和
原 root/control FD 库存下直接消费原有效 next/head；不会把待恢复账本填入 dormant
Manager，或调用 active `Manager.check` 来伪装已打开状态。原目录观察内核检查与
active Manager 共用，但前后检查明确绑定本次 discovery 库存。所有借用目录 FD 保留
至最后一次原库存校验；Close/Activate 后观察失败，不转用另一个 manager。成功只证明
所观察的准备阶段，不证明待恢复 next 已耐久、限额 enforcement 或当前可用容量。

调用方完成全局只读门后，才调用同一句柄的 `Activate`：重验原库存，仅同步已保留的
原文件 FD，并只提升这次发现的原 next。最后的控制文件复核必须位于 root/config
读回之后、Sync/rename 之前，防止配置读取期间的替换被推广。成功转移同一 root
FD/flock；失败消耗句柄、关闭自有 FD、返回零 Manager，磁盘可能已有真实同步/rename
效果，必须显式重新发现。Close 幂等，句柄值复制不能误关已转移的 Manager。
这两个步骤已实现，旧 Open/Initialize 不变；daemon 尚未使用这个全局打开顺序。

`ManagerDiscovery.VerifyActivatedManager` 现在可以核验由本次成功 Activate 返回的
确切 Manager 对象、原 root FD、配置/epoch 和提升后的原 owner/head/next 图。另一个
实例即使重开相同路径、配置和账本也不能替代它；旧 discovery 的副本或 Close 不会
关闭已交出的 manager。它只适用于首次交接窗口，后续合法账本写入也会使原见证失效，
不是长期健康检查。验证不执行 quota/config GET、SET 或 Sync，不更新基线、不关闭
借用 manager。Activate 和验证都在最后一次临时 FD Close 后，用无回调的原 root/
控制文件身份检查拒绝晚期替换；失败保留已经发生的同步或 rename 事实。

身份包含完整 FSUUID、root inode/generation、boot ID、device、普通 mount ID 和
`STATX_MNT_ID_UNIQUE`。普通和 unique mount ID 分别请求、验证 mask，不混用字段语义；
普通 ID 可以复用，不能单独证明 mount incarnation。每次打开和操作同时校验 held FD
与原配置路径，跨 boot 或 mount 变化直接拒绝。此增量**尚无跨 boot/rebind 恢复协议**，
它仍是完整 M5 storage 交付的待办；不能通过替换 epoch 或重新初始化跳过原身份。
零 inode generation 合法，不能以零值代表字段缺失。

`Reserve` 先持久化原 operation/target/generation/owner token、request fingerprint、
Sandbox/Attempt 与完整 policy，再允许首次 GETQUOTA。一个 operation 的相同请求返回
原 reservation，不同请求返回 conflict。ID 为配置区间内连续、不可回收的非保留 uint32；
区间最多 65536 项，耗尽明确报错。该容量是产品约束，不是运行性能结论。

控制根使用 default project 0 且不继承 workload project。三份私有 `0600`、单 link、
同文件系统文档分别为 `.mydocker-projects.owner`、`.mydocker-projects.json` 和
`.mydocker-projects.next`。owner 是独立、不可覆盖的初始记录，先同步文件与父目录，
再创建第一个 next；它使“尚无数据目录但分配账本已丢失”也不能重置 ID。
owner 存在而 head/next 均缺失时，连显式 Initialize 也返回 Unknown；marker-only 的
中断初始化同样保留为 Unknown，因为当前无法与旧历史丢失可靠区分。

账本采用包内 schema 3、完整规范 JSON、checksum、递增 revision 和前驱 checksum；
所有字段必填，不接受 null、大小写 alias、重复/未知字段或其他 schema。后继只允许一次
append reserved，或一次原记录的相邻准备状态变更：
reserved → limits_prepared → directories_bound → directories_prepared。
任何准备阶段还可单向进入 retiring，再进入 retired；原准备阶段、完整清理证明和
原目录绑定永久保留，不能跳过 retiring、修改证明、复活或删除已消耗的 ID。
写入、同步、Close、rename
任一步失败均不发布新 authority，旧实例停止分配，重开只恢复完整、合法的原单步后继。
部分文档、孤立非初始后继或缺少 owner 都保留并报错；不会自动 unlink、重签或迁移。
这里的 checksum 检查完整性，不抵抗特权操作者整体回滚/克隆持久盘；后续接入也须保留
operator 独占和原生命周期事实的交叉验证。

schema 3 保留必填 `directories`，并增加必填 `retirement`；准备中的 retirement 必须为
完整零值。前两个准备状态的 directories 必须为零，后两个必须有完整原目录绑定；
退休保留其原准备阶段对应的目录图。此前 allocator schema 1 和 2 不做隐式迁移；
Open 和显式 Initialize 都保留旧 owner/head/next 并拒绝，不修改 checksum、清空历史或
重新分配 ID。旧 schema 尚未接入生产 Workspace/snapshot；未来生产升级与恢复协议必须
单独设计，不能通过删除旧文件绕过拒绝。

`PrepareLimits` 只发布限额读回 checkpoint，不证明目录、mount 或 workload 已准备。
reserved 的精确内核重试不重复 SET；已持久化 limits_prepared 的 ID 只检查当前限额，
限额被清空或改变也不会自动补设。当前 usage 被保留，混合/部分限额状态拒绝覆盖。
creator 的引用排空和目录删除仍待生产接线；内部 Retire 消费可信调用方原证据，
不向公共 API 提供可绕过这些证明的 retire/reuse 方法。
新账本尚未接入 FileStore，现有 FileStore 15
和 bundle/config 6 不变；未来 schema/migration 要随完整生产接线单独设计和验收。

## 已实现的目录准备边界

`ReadFreshDirectories` 为可信 creator 采集原 parent 和固定 data 或 upper/work 的
完整 ext4 UUID、inode/generation、当前 device/mount ID、UID/GID/mode 及原
project/flags，并携带原 Reservation 的 boot/unique-mount 绑定。它要求原 reservation
仍在 reserved 或 limits_prepared；目录均为 daemon 私有 0700、default project，叶目录
为空，固定名称与 held FD 相符。两轮完整图读回必须一致，自有描述符 Close 和最终
原账本检查失败均返回零结果。借用 FD 在整段组合读取期间保留，由 caller 最终关闭。
该方法只读取配置、属性和原文件，不调用 GETQUOTA、SET、fsync/syncfs 或持久化写入。

这个结果不是创建权限、fresh journal 或 DirectoryAuthority，不包含生成的 owner/fresh
摘要。creator 只能在自己原持久创建意图内完成 mkdir 后记录首次事实；重试必须核对
已经保存的原件，不能为缺失 journal 的旧目录补采“出生身份”，也不能将通用无配额
目录原地升级为 quota incarnation。已有 `PrepareDirectories` 的首次绑定现复用完整
采集并与调用方已经持久化的原 binding 比较；之后才检查 quota usage 并推进原账本。

`ReadFreshPrefix` 支持 creator 在每次 mkdir 后立即记录出生事实：Workspace 的
parent、parent/data，或 Snapshot 的 parent、parent/upper、parent/upper/work。
结果带完整 Reservation、Parent、固定两个 Leaves 槽位和明确 LeafCount；未出生槽位
为零，固定后缀名称必须确实不存在，symlink 或其他类型也不能冒充缺失。
它只允许 reserved/limits_prepared，复用整组身份/权限/属性检查，并在两轮采集后复核
原 held/named 图、原属性、parent 和缺失后缀，防止后读 work 时发生的 upper 变化漏过。
控制文件可由 creator 保留在 parent 中；命名 parent、创建锁和每份原件的持久化仍由
creator 负责。重试不补造原件，不采纳已有无日志目录，也不授权 quota 标签修改。

`InspectAllocation` 在两次完整 manager 检查之间按完整原 Reservation 读取账本记录，
包含 retiring/retired。读取 tombstone 不会恢复准备权限或分配新 ID。
`InspectDirectoryPreparation` 只返回原目录的准备阶段：limits_prepared 要求原 fresh
图；directories_bound 要求账本中的完整原绑定、空叶目录和原始或完整准备好的属性；
directories_prepared 要求原 project/inherit 标签，允许已发布叶目录的数据与权限变化。
后者的最终 UID/GID/mode 仍由 creator 检查；reserved、retiring 和 retired 均拒绝。
该入口同样在多轮读取后复核整组原目录与标签、parent 和原账本，发现漂移返回零结果。
三项新观察入口都不调用 GETQUOTA、SET、fsync/syncfs 或持久化写入，不证明当前容量、
限额 enforcement、创建权限或引用排空。它们是持锁调用方使用的分阶段观测，不能把
跨多个内核读取的结果当作抵抗外部并发变更的原子快照；作用前仍须核对完整原图。

`PrepareDirectories` 接受可信 source/snapshot 调用方借出的原 parent 与固定叶目录 FD。
Workspace 使用 `data`，Attempt 使用同一 project 的 `upper`/`work`；绑定包含原 owner
和 fresh journal 的摘要、parent/leaf inode 与 generation、原始 default-project flags。
摘要只连接调用方已经持久化并核验的原件，不能认证调用者或证明任意空目录归属。
配额包测试中的 creator 原件仍是注入边界。Workspace 生产源后端已新增通用的
owner2/fresh/delete2 协议，先保存实际 data inode 再改属主，并在外部删除日志中保留
原件；见[持久源后端](image-filesystem.md#m5-workspace-的持久源后端)。该 fresh 尚未
绑定 quota reservation 和初始 project attributes，也没有调用本 Manager。Snapshot 的
通用 `unbounded-v1` 外部 intent/fresh/取消/删除仍按原 device/inode 协议执行；新 quota
incarnation 另有下面的目录准备入口，不能把通用 source 或 snapshot 原地升级或补采
quota 出生原件。见[Snapshot 创建与清理](image-filesystem.md#m5-snapshot-的稳定创建与清理)。

首次绑定先校验所有 held/named 目录、完整 filesystem/boot/mount 身份、精确私有权限、
叶目录为空及 default project 属性，并确认原 ID 的 usage 为零；然后将原绑定持久化为
directories_bound，才允许修改标签。每次标签设置前重验全组目录。中断后只继续原
inode、原 project、原属性组合；已完成的标签不重复 SET，flags-only 等部分状态保留
Unknown。同步目录与 quota 后，要求初始目录 inode 已计账且空目录基线在请求内，
再发布 directories_prepared。此初始准入不改变前述 ext4 原生计账范围。

`InspectDirectories` 复核原 prepared 绑定、当前标签和限额，不修复被清除的标签。
已发布数据可以增长；叶目录后续 UID/GID/mode 由 source/snapshot 各自的契约检查，
不永久锁为初始 root/0700。所有 active 或 retiring 绑定的 parent/leaf inode 不得相互重叠；
只有已完成 retired 的原 inode 号可由新创建的独立目录合法复用，原 project ID 仍永不复用。
方法返回前再次核对 manager 原账本；文件同步、quota 查询和自有 FD 的 Close 错误
都阻止返回 authority。借出的 FD 始终由调用方关闭并处理其最终错误。
**该方法执行 fsync/syncfs 和 Q_GETQUOTA，不能用于启动时禁止副作用的 discovery 阶段。**

source/snapshot 继续独占 mkdir/rmdir、命名 parent 校验、最终权限与发布；manager 不
另建 staging/data 管理器。接线必须由上层先保存创建意图，再保存实际新 inode 原件，
之后才能调用配额准备；仅有 mkdir 意图且存在空目录不能作为采纳依据。snapshot 恢复
也不能先删掉已绑定的 staging，再把同一 operation/project 接到另一组新目录。
manager 使用专用文件系统根 inode 2，Workspace/image store 使用其私有子目录；
现有两个 store 的目录参数不能直接当作 manager 根或重复锁定同一 inode。

启动前置门已在开发工作树接通：snapshot/bundle 先完整只读发现，mount 库存不再
忽略未知名字，engine 在有无 Workspace 配置时均先验证 filesystem 全图，daemon
在 image 恢复前执行相同检查。显式配置 quota manager 的 Snapshot 实例会验证新
quota 原目录图并保留合法 pending；它不调用含同步/用量 GET 的 InspectDirectories。
新增 `snapshot.DiscoverSnapshotStore` 可直接借用尚未激活的 `ManagerDiscovery`，
无需调用会 mkdir/Sync 的 Snapshot 构造器。它只打开既有四个私有管理目录，持有原 FD，
验证整个旧协议与 quota 库存；返回的 Discovery 只有只读复核和 Close，不提供创建、
恢复删除或准备能力。后续复核必须仍匹配首次的原目录、控制字节与 inode 图，不能
悄悄刷新为另一份合法库存；缺固定目录直接失败，不隐式初始化。调用方仍须维持
生命周期静止，并在作用前复核；它不是跨组件原子快照或永久执行授权。语义回调
全部结束后再做完整文件原件复核，不能只比管理根名字而漏掉较早条目的晚期替换。
daemon 配置和完整跨组件 quota graph 仍未接通。实际范围、构造阶段例外和
旧 staging 语义见[存储恢复检查](image-filesystem.md#m5-存储恢复前的完整只读检查)。

Workspace 源服务现有完整 source-root 库存与原生命周期状态的双向核对；未知孤立
对象会在源恢复动作之前失败，原历史删除 journal 保留并验证实际 absence，作用前
重验首次控制原件。该检查补足原先仅遍历 state 已知 Workspace 的缺口，仍属于现有
无配额 source 协议；它不绑定 quota ledger，也不代表 Manager 已接入 daemon。

## 已实现的 Snapshot quota 目录创建

`NewFileSnapshotterWithQuota` 显式借用同一文件系统 manager；先在原 private root FD
取得独占非阻塞 flock，再以 held FD 初始化固定目录并同步。第二个创建实例在任何
初始化效果前失败。构造有文件系统副作用，不能宣称只读。`PrepareQuota` 只接受完整原 Reservation，
key 必须等于其 OwnerToken，Attempt 与 scope 必须匹配。它先完成全库存只读检查，
拒绝旧通用 incarnation、另一 key 的同一 reservation 或缺失原件的旧 staging。

新的私有 intent schema 2/profile ext4-project-v1 在 data mkdir 前固定原 Reservation、
chain、Attempt、唯一 staging 和控制 inode；旧 schema 1 字节不变，连 quota:null 也拒绝。
先准备原限额，然后通过 held parent FD 的 mkdirat 依次创建 parent、upper、work。
每次采集完整 UUID、generation、project/flags、UID/GID/mode 与 epoch，比较此前全部
原件，同步新 inode 和原 parent entry，才写入该次外部出生记录并继续下一次 mkdir。
mkdir 成功但出生记录缺失时保留 Unknown，不能补采，也不能新建另一 staging 重试。

三份出生记录齐全后，DirectoryBinding 以完整 intent checksum 绑定 creator owner，
以三份完整出生记录数组的 checksum 绑定 fresh journal；再调用 PrepareDirectories。
标签动作和 prepared 记录写入前必须重验原 live 图、名称和完整原控制记录。
`InspectControlParent` 在叶目录已标记后仍只读比较原 parent 的完整出生事实，阻止
将“仍是 private/default project”误当成原 flags、generation 或身份未变。

外部 `quota-prepared.json` 保存精确 DirectoryAuthority。成功只返回无路径的内部
QuotaPreparation；parent/upper/work 均保留 0700，不写普通 owner/metadata、不 rename
发布。InspectQuota 和 Discover 只读核对准备状态、原图与标签；Get/Mounts/Usage 仍
返回 Pending，普通 Prepare/Cancel/Remove 拒绝此 profile，GetForCleanup 不返回执行
Snapshot。Recover 保留这些合法 staging，不删除，也不计作 VerifiedSnapshots。
响应丢失和重开只续用原 reservation、staging、inode 和 checkpoint，不重复标记。

生产 engine 的 EnsureSnapshot 和 receipt-free CancelSnapshot 现在都通过单次 Store
View 验证独立持久 CreateBinding、原 operation fingerprint、spec digest、Sandbox 和
精确三项 receipt 前缀，再传入强制值字段 SnapshotRequest；旧请求形状拒绝。
CancelSnapshot 另携带完整原 active Create operation、StageRollback、原失败原因和
三份原 receipt 的深拷贝，filesystem 在任何观察前校验；这些值来自同一 Store View。
既有 pendingSnapshotCleanup.Request 持久 JSON 仍保持原 SnapshotRequest 形状。
这是原请求来源的实际接线，尚未从 Sandbox storage policy 分配 quota 或调用 PrepareQuota。
FileStore 15、公共 Snapshot metadata 1/2、mount、bundle/config 6 均未升级。

## 已实现的私有 Snapshot quota 取消

内部 `CancelQuota` 已接通原回滚、实际 rmdir 和 manager Retire。它只消费当前私有
intent schema 2 的未发布 incarnation：该协议从未产生普通 Snapshot、MountSpec、
mount/launch receipt，也从未向调用方导出数据路径或 FD。完整原回滚必须与 Reservation
的 operation、target、generation、fingerprint、Sandbox 和 Attempt 一致；重试保留
整个原取消值，不能换失败原因、receipt 属性或 operation response。

创建实例持有原 root 的 EX flock；其所有读写入口与 Close 共享 lifecycle 锁，关闭后
不能重新打开数据 FD。独立 DiscoverSnapshotStore 在任何数据观察前取得同一 root
的 SH flock，保留到观察完成且 Discovery.Close；普通构造和每次普通公开操作也在
整个调用期间持有临时 SH。SH 持有者阻止配额创建实例进入，EX 持有者阻止新读者及
另一个创建实例进入。普通实例仍允许互相并存，不要求长期持锁或新增锁文件。
这些是本包协议参与者的排空边界，不证明外部 root 调用者不存在。

先在数据树外写入不可变 `quota-delete.json`（record schema 1），冻结完整原
rollback、FromState、DirectoryBinding 和所有出生事实，再按 work、upper、parent
逆序执行真实 rmdir。`InspectCleanupPrefix` 只接受原出生图的剩余前缀；即使叶目录
已删除，原 binding 也不缩短。它同时校验原 UUID/generation、epoch、权限、标签和
控制账本原 inode；parent 只允许固定 upper/work 名称，叶必须为空，外来 payload
不会被递归删除。Reserved/LimitsPrepared 的原 ledger binding 保持显式零值。

每一步保留 no-follow 原 FD，rmdir 后同步原 entry parent；最后 parent 已消失的重试
仍补同步原 .staging。所有自有 data FD 的 Close 必须完成，随后再次检查原控制文件
字节及 inode、原固定根和两处数据路径 absence，才写 `quota-removed.json`。
该记录绑定原 delete 摘要及实际删除完成证据，然后才能调用 Retire。Retire 的零使用量、
同步和原账本读回通过后写永久 `quota-retired.json`；已退役重试仍执行 manager 的
只读/同步零值复核，不能仅凭 tombstone 返回完成。

新记录均完整 canonical JSON 校验，固定数组多出的 receipt 也拒绝；旧私有 intent
和旧通用协议字节不变，旧二进制会拒绝不认识的 cleanup 文件，不自动降级或补原件。
只读恢复可核对合法剩余前缀和已退休记录，不删除也不重新准备它们。缺原 intent、
mkdir 后缺出生记录、外来 inode/条目或不一致的 retiring 原件仍失败关闭。

此引用排空论证依赖当前协议**从未发布**的语义，不能用于将来已 mount/launch 的 quota
Snapshot。后续公开数据前必须新增持久发布和引用账本及对应清理许可；路径当前缺失、
MountStateAbsent 或 flock 单独均不证明历史未发布。Sandbox storage policy、Workspace
quota incarnation、mount/launch guard、公共资源字段和原生 ext4 quota 验收仍待完成。

## 配额 Snapshot 启动发现与交接

新增 `DiscoverQuotaSnapshotStore` 只打开既有四个私有管理目录，首次即在原 root FD
取得 EX，不能由 SH 关闭再重开，也不调用会创建目录或同步的 constructor。原 SH
`DiscoverSnapshotStore` 保持独立只读用途；它不能转为创建实例。两者都不会自动建立
缺失布局。EX 生命周期内，其他同协议 Snapshot 构造和访问被排除；这不覆盖任意
特权外部写者。

调用方完成完整跨组件启动门后，先由原 ManagerDiscovery Activate，再将返回的
确切 Manager 交给 `QuotaDiscovery.Activate`。后者先校验激活来源，用 active manager
重新验证首次 Snapshot 图，再校验来源；关闭三个原子目录 FD 后，末尾复核原根和
全部原控制字节/inode，然后把同一个持 EX 的 root `*os.File` 交给 FileSnapshotter。
不重新初始化、不释放再争抢锁、不采纳另一份有效库存。错误消耗 discovery，关闭
全部自有 FD，但不关闭借用 manager；成功后旧句柄及其副本只能保持已消费状态。
空或纯 legacy 库存的只读方法也必须检查原 allocator discovery 仍有效，不能在它已
Close/Activate 后凭空库存跳过来源校验。

两个发现句柄提供 `QuotaInventory`，供后续跨组件 validator 使用：从首次完整库存的
原控制键投影每个私有 schema 2 的 Request/Reservation、Allocation、全部出生、
Prepared/Delete/Removed/Retired 原件及 checksum。保留原完整清理图，不随剩余目录
缩短；可选记录和原 rollback response/receipt maps 深拷贝。首尾复核整个原 Snapshot
图，包括不进入 quota entries 的 legacy 对象，最后结束于无回调的 raw 原件检查。
该报告是临时 schema 1 观察值，不改变任何持久 wire；不新增可挂载的数据路径、
staging 名称或 FD。原回滚诊断字符串保持原样，所以此完整原件报告只供内部校验使用。
它不代表已经与完整 ledger、原 Sandbox storage policy 或 lifecycle state 完成双向核对。

active `FileSnapshotter.QuotaInventory` 现在沿用原 EX creator gate，在整个观察期间持有
lifecycle 读锁，不释放再打开 SH。普通 unbounded 实例沿用短期 SH operation gate。
先捕获完整 Snapshot 原件及 allocation 值，再以这些原 allocation 复核全部目录语义，
末尾检查原控制字节/inode、原根和 context。所有失败返回零报告；不会调用 Prepare、
Retire、GETQUOTA 或同步。返回值可以在一次恢复流程中比较，但不是长期有效许可。

filesystem 的 Discover 将该完整原件报告保留跨过 mount/bundle 回调并复核；engine
通过生产 provider 的 `CaptureRecoverySnapshot` 传入同一 Store View 的 Container/
operation 原件，在所有 host/supervisor 和 Workspace 检查后再次复核原 Snapshot 图，
之后才发布进程身份。即使 quota entries 为空，legacy 控制或 inode 的替换也不能成为
新的基线。旧 provider 仍使用原 DiscoverFilesystem 契约。

当前公开 state 没有 storage policy/publication binding，因此此接线只识别并拒绝
私有 quota 与原 Container/create 的孤儿或冲突；即使 owner、Attempt、fingerprint、
独立 create binding 全部匹配，也不能把 private prepared/retired 状态采纳为公开资源。
独立 DiscoverFilesystem 和 Recover 同样拒绝非空私有 quota 图，且在任何 cleanup
之前返回。此门没有假设 mount absent、数据缺失或零用量能够授权回收。
当前仍没有完整 allocator List ↔ Snapshot/Workspace 的双向关联；allocator 孤儿、
Workspace quota incarnation、公共字段/receipt 与跨 boot 恢复不在本增量范围内。
没有新增 public API、持久 schema 或配置字段，旧 nil/wire/checksum 保持原样。

私有准备、出生、恢复、取消及引用释放证据派生显式限定 intent schema 2/profile，
新增可发布 quota 协议另用 intent schema 3；保留旧 schema 1/2 的字节和 checksum，不迁移
现有 incarnation。当前 daemon 尚未调用新的 EX 交接路径，完整初始化流程、全图
校验、公开 API/实际挂载/guard 和原生 VM 门仍待完成，本增量不改变现有启动命令。

daemon 的已有 FileStore 已单独改为启动只读发现，在 engine 和末次 filesystem
发现通过后激活同一状态句柄，延后迁移、retention 写入和同步。此状态库接线不等于
上述 allocator/Snapshot 交接或完整 quota 图已经接通；其他组件构造器的初始化
效果仍保留。具体顺序见[已有状态启动](daemon-recovery-observability-api.md#已有状态库的启动发现与激活)。

## 已实现的分配退休边界

内部 `Retire` 接受原 Reservation 与 creator 已经验证的原清理证明。创建回滚必须
保持原 operation ID、target 和 create fingerprint；删除使用独立 cleanup operation
和 fingerprint。证明携带完整原目录绑定及“引用已排空”“原目录已删除”两份持久
原件摘要。摘要不认证调用者，也不能让 manager 从路径消失推断进程、FD、mount 或
lease 已不存在；这些仍由可信 creator 在持有其生命周期锁时真实验证并保留原件。

首次退休先验证原账本与原限额；只有 reserved 可以处于尚未设置限额的全零状态。
随后持久化 retiring，才允许清限额。该状态立即禁止 PrepareLimits、PrepareDirectories
和 ReadFreshDirectories。同步同一文件系统后若 current bytes/inodes 任一非零，
包括 open-unlinked/O_TMPFILE 仍被计账，清理就失败且保留原 retiring，不能完成退休。
只有原 limits 或原 retiring 下合法的全零重放可继续；部分或外来 limits 不覆盖。

清限额后的同步、全零读回和完整原账本复核通过，才持久化 retired tombstone。
写入、同步、Close、rename 中断按原 head/next 单步协议重开；同证明重试保持原项目，
不同证明拒绝。retired 重试只同步和确认 limits/timers/usage 全零，外界重新设置原
限额也会拒绝，绝不再执行 SET。返回 authority 前再核整个 ledger 和 filesystem epoch。
Reserve 的精确历史重放可返回原 reservation，但不会恢复准备权限或分配新 ID。

此增量实现 manager 内的退休协议，并由上述私有 Snapshot 取消协议调用；Workspace
quota、已发布 Snapshot 的引用清理和整个公开 quota 生命周期仍未接通，也不解决
跨 boot/rebind 与 marker-only 恢复。
当前测试以普通目录、真实私有账本和注入 quota 使用量验证，尚非原生 EDQUOT 或
open-unlinked 内核验收；FileStore 15、bundle/config 6 与公共 API 均保持原版本。

## 已实现的独立 Snapshot 发布与清理协议

`PrepareExposureTrackedQuota` 只创建新的 intent schema 4 incarnation；同 key 的私有 schema 2、
旧 unbounded 或已删除 incarnation 均不能升级/复活。它复用原 reservation、准备账本与
三个完整 ext4 出生原件，但另在数据树外的 `.intents/<key>/publication.json` 保存
schema 4 发布原件，双向绑定原 intent checksum、完整 DirectoryAuthority、必需 exposure origin 和固定
RootAccessProof。数据父目录只有 upper/work；旧 owner/metadata 格式及 nil Snapshot
JSON 不变，不向旧数据树补文件。

发布原件先持久化，再将原 upper 从 0700 改为 0755，work/parent 仍为 0700；此时
private parent 继续隔离数据，Get 仍为 pending。经 `Manager.InspectDirectories` 同步并
读回原标签/硬限额后，才原子 rename 原父目录，确认两个 rename parent 持久性，再返回
带完整 quota proof 的 Snapshot schema 4。丢失响应或 context 结束保留相同原件和 inode，
精确重试不分配新 ID。原 `PrepareQuota` 成功仍不返回挂载路径。

Get、Mounts、Usage、Discover、QuotaInventory 和 GetForCleanup 分别理解新协议。
Mounts 额外执行当前同步限额读回；只读发现不 GETQUOTA、不 sync、不改权限。
全图发现包含发布原件、实际 staging/published 位置和清理进度；只有完整、未被删除
围栏冻结的发布才计入 verified Snapshot。普通 Prepare/Remove/Cancel 不能接管 quota。
当前 filesystem/engine 仍拒绝非空 quota 图，因为原 Sandbox 公共政策/receipt 尚未接线；
新本地接口的成功不是 Running、实际 mount 或公开 API 支持的证明。

`RemovePublishedQuota` 必须获得真实上层 `QuotaCleanupFence` 的活跃 lease。调用方要在
同一冻结生命周期下证明原强进程身份及后代终态、所有保留 mount 普通卸载、helper/reader
及数据 FD 关闭、相关 lease 释放，并阻止重新 acquire。lease 的 Verify 重验这组完整原件，
不能以 MountStateAbsent、flock、路径缺失或任意摘要替代。当前生产上层只实现本节后述从未 exposure 的 pre-init rollback；
已 exposure 的图仍拒绝，nil 或旧清理 API 同样拒绝。

锁顺序固定为上游生命周期 freeze → Snapshot key → Snapshot lifecycle。清理先短暂只读
捕获原控制文件，再释放本地锁后调用 Acquire；两层锁全部持有后重新核对原 inode/字节。
竞争 Create 改变原件会返回 conflict，不追认新基线。已持上游锁的调用方只能借用该锁，
不得递归获取；Verify 不得获取外层锁或回入 Snapshot。释放按相反顺序进行，Close 在
本地锁释放后执行；lease Close 错误即使发生在 Retire 之后也返回错误和空 authority。

外部 `publication-delete.json` 冻结原 cleanup operation/fingerprint、完整引用释放原件、
原目录图和唯一数据位置。删除先扫描所有剩余 payload，再按 work → upper → parent
顺序处理；每次 unlink 前重验 lease、原控制与完整已知 Snapshot 图。递归删除使用原
no-follow/NO_XDEV 描述符协议，不跟随 symlink，不跨 bind mount。未知或预算超限先失败；
任何后续失败保留可恢复的部分 payload/固定目录前缀。

allocator 增加明确的 `published_overlay_external_controls_v1` 只读 cleanup 布局，限定
AttemptUpperWork 的 directories_prepared 全图；保留出生 mode0700，仅另记录删除围栏
冻结的 upper mode（尚未发布时0700或0755，已发布必须0755）。它允许 payload，却仍检查
完整原 UUID/generation/boot/mount、UID/GID、parent默认project及精确project/inherit。
旧 external_controls_v1 继续要求空、私有叶目录。这个观察接口不授权 unlink 或引用释放。

全部数据 FD（包括已 unlink inode）成功 Close、目录 absence 同步后，才写
`publication-removed.json`；再用真实 release 原件摘要与删除完成原件调用 Retire，获得
同步零使用量/零限制读回后写永久 `publication-retired.json`。响应丢失、非零 quota usage、
close/fsync 错误都保留原状态；已退休重试仍验证同一 release 原件并重新读回 allocator。

普通回归使用真实临时目录、权限、rename/unlink、payload 和 FD lifetime，注入的仅是
ext4 身份/标签/配额内核边界。覆盖发布与每个删除响应丢失点、各创建前缀 rollback、
旧 private2 拒升级、迟到 context、竞争 Create 锁顺序、上层 lease 撤销/变化、原件同字节
替换、限额/标签/权限漂移、FD Close 失败和 retirement 后 lease Close 失败。
这些不构成原生 EDQUOT、copy-up、guard 绕过、Workspace 或跨 boot 恢复验收。

## 已实现的独立执行 guard

`internal/security` 新增固定 `deny_project_mutation_v1` guard，独立于原
`restricted-v1` policy。Resolve/Validate 要求 schema、平台、flags、全部 BPF 指令和
digest 与本地固定定义一致；修改字节后重算 digest 也不能通过。Clone 深复制指令，
EvidenceDigest 只为可信调用方生成确定的连接摘要；它不是严格 wire decoder 或启动授权。

Linux/amd64 filter 拒绝 FSSETXATTR、native SETFLAGS 和 compat SETFLAGS 的低 32 位
ioctl command，非零高 32 位别名也被拒绝；错误 architecture 或 x32 syscall 被终止。
它只补充 project 属性变更限制，其他 native syscall 留给原 restricted filter 决定。
原 `restricted-v1` 指令、策略 JSON 与默认单 filter 路径保持不变。

`ApplyWithStorageGuard` 复用实际 UID/GID、capability、NNP 和 rlimit bootstrap，先
安装 storage guard，再安装原 restricted filter，因为原 filter 会禁止继续安装 seccomp。
每次 TSYNC 必须返回零，并读回身份、seccomp mode 和精确 filter 数量；任一步失败必须
退出 bootstrap，不能重试或释放部分准备的 workload。`VerifyProcessWithStorageGuard`
要求原独立 tracer 的最终 exec-stop，精确读回两份内核程序、确认第三份不存在，并保留
原身份、capability、NNP、rlimit、单线程和稳定停止检查。
Linux 的 dump 索引按最早安装在前：index 0 是 guard，index 1 是 restricted；依据见
[Linux v6.8 seccomp get_nth_filter](https://raw.githubusercontent.com/torvalds/linux/v6.8/kernel/seccomp.c)。
ioctl command 编码依据见
[Linux v6.8 fs.h](https://raw.githubusercontent.com/torvalds/linux/v6.8/include/uapi/linux/fs.h)。

这两个入口已连接实际 Linux syscall 适配器，但 **shim 当前没有调用它们**。生产接线
仍须把原 quota policy/guard 贯穿创建指纹、bundle/config、rootfs ACK 和恢复原件，
在最终 workload exec 前真实安装和验证。当前测试解释固定 BPF 并注入 syscall/dump
结果，未在本轮安装 native seccomp，也未证明真实 workload 已不能绕过 quota。

## 内部 provider 与 host mount 接线（2026-10-25）

`filesystem.NewProviderWithQuota` 现可显式组合原 allocator、schema-4 Snapshot
creator/retirer 与持有真实锁的 mount manager。此内部构造器使用固定 Attempt upper/work
policy；公共字段和 daemon 启动配置尚未开放。`EnsureSnapshot` 从原 engine create
binding 派生 Reserve 请求，完整绑定 operation、target、generation、owner token、
fingerprint、Sandbox、Attempt 和 policy。它不为未知旧目录补采出生证明。

`MountManager` 的 schema 4 保存完整 quota publication 和既有 root-access 原件；
新 mount、原样 replay、inspection 和正常卸载均经 `SnapshotQuotaVerifier` 重开原
Snapshot，检查同步 quota 读回与所有 source 路径。新的字段必须完整保留，包含
显式零 generation、false 和完整 checksum；缺失/null/alias 不能解释为旧语义。
无 quota 的 schema 1/2 字节、checksum 与行为不变，旧 intent 不会原地升级。
未配置 live verifier 的 manager 不得使用已有 schema 3 进行 mount 或卸载。

engine guard 只接受原 Create 正在 rollback 且 canonical acquisition journal 恰好含
3 或 4 项的前缀：前者可能存在未返回 receipt 的 Snapshot，后者有原 Snapshot receipt，
两者都尚未到达本 Attempt 的 init acquisition。provider 进一步要求 v4 的完整
never-exposed 原件、无 pending-next；可以回滚尚未发布或已发布但从未 mount 的原创建前缀。
旧 schema 3 缺少此必需出生原件，即便 host target absent 也拒绝清理，不会补造原件。engine 在已经持有 Container target lock 的
调用域内借出 guard，逐次从同一 Store View 重读 create operation、独立 create binding、
原 rollback cause 与 receipts；调用返回前撤销该 guard。5 项或更多 receipt 一律拒绝，
因为 init 可能已经生效却尚未持久化 receipt。不能将这种窗口改称“无进程”。

清理按 engine target → provider writer → mount manager → Snapshot lifecycle 的顺序
冻结新获取，并反向释放。provider 实际检查无动态 source 和 bundle，mount manager 以自身 acquisition mutex
保持 exact target、全部 owner intent、boot 和当前 mount namespace 的连续 absence
检查。此 lease 不执行卸载。quota mount intent 在首次 mount syscall 前已耐久，
即使随后正常卸载也永久保留原 intent/target，并拒绝以 absent 为由 remount；有此
intent 就不能获得当前 prefix 的 absence lease。Snapshot 在该 live
lease 下关闭自身 data FD、逆序移除数据并退休原 project；任一观察、Close、响应丢失
或返回 authority 不一致都不能完成 engine rollback。release 摘要只记录这些已执行的
检查，不可反过来用一个摘要证明进程、namespace、FD 或 lease 已释放。

quota execution 仍明确拒绝。engine 在取得 overlay receipt 前先检查 admission，
避免当前未接通路径进入第 5 项窗口，并在首次 init 前再次复核。
Bundle publication 也拒绝。真实 host overlay 可经内部组件独立组合，但不能据此
声称公共 quota Attempt 可运行。特别是 CLONE_NEWNS 会复制其他 Sandbox 的 host overlay，仅检查 owner 的 init
或普通卸载 host target 不能证明全图排空。原
allocator Reserve 已完成而 Snapshot 创建原件完全未出现的窗口、Delete/post-init
cleanup、跨 boot/rebind、独立 namespace pin、project
mutation guard、Workspace quota 与全图恢复仍待接通；缺失原件不会被当成零资源。

普通测试分别验证真实 engine Store/target scope、provider writer/mount lease 锁、
普通临时控制文件的 schema-4 mount/replay/unmount、后置 quota 漂移、失效 guard、
5-receipt init 响应丢失及 strict wire。内核 quota/mount 边界使用注入结果；这些测试
不等于原生 EDQUOT、namespace 释放、reboot 或完整 M5 验收，也不生成性能结论。

## 必需 exposure 原件与 v4 迁移边界（2026-10-25）

新入口在首次创建私有 control 目录时，先独占写入并同步 `exposure-origin.json` 与
`exposure-head.json`，然后才提交 `intent.json`；后续 data mkdir、标签和 publication
均要求三份原件齐全。origin 保留完整 reservation、原 control inode 和 intent checksum，
后者完整绑定 key/chain/Attempt/staging。publication 再固定 origin checksum。
初始 head 是 `never_exposed`，不能由“未找到 exposed 文件”推断；丢失 head/origin、
部分 JSON、未知字段或跨原件漂移均拒绝发现、创建、挂载及退休。首次出生中断导致
control 已出现而 intent 未提交时保留 unknown，不清理、不重建，也不开始 data 创建。

首次 kernel mount 前，MountManager 在同一 acquisition mutex 内调用 Snapshot 的
`RecordQuotaMountExposure`：对原 publication 和实时 quota/source 复核，持有 creator
key/lifecycle 锁，将精确 `exposed` next 写入并同步，保留该 next 的 no-follow FD、
原 inode/stat 与规范字节，再在持有原 control FD 下原子替换 head。返回后必须证明
head 仍是这个 next inode、next 名已消失、其余原文件字节/inode 未变，最后同步 head
与目录并做全原件末尾检查；同字节的新 inode 不能被采为新基线。任一失败
不授予 mount 权限。已 exposed 精确重试只确认持久性；没有退回初始 head 的接口。
next 成功写入而响应丢失时，只读发现保留该 pending，cleanup 拒绝；只有相同原件的
显式 mount transition 可完成它。rename 后同步失败同样返回错误，不能据此执行 mount。

现阶段任何 `exposed` v4 都拒绝退休，包括宿主机已普通卸载、当前 target absent 或无
本 Attempt init。init 的 CLONE_NEWNS 可复制其他 Attempt 的 host overlay，仍须补齐
全 namespace clone 图与引用释放契约。只有 birth 原件有效、head 恰为 never-exposed、
无 next 且真实 engine/provider/mount/Snapshot 冻结及读回全部通过时，允许前缀回滚。

这是未公开内部开发协议的显式收紧。历史 v3 bytes/checksum 继续只读校验；
`PreparePublishedQuota` 仅重放既有 v3 完整 publication，不再新建。v3 不得执行挂载或
退休，不能进入 v4 creator。schema 1/2 不变；没有自动 migration、降级或补写 origin。
普通测试覆盖真实文件 head 持久推进、出生/next 响应丢失、rename 后 sync 失败、末尾
原 inode 替换、重开、缺失原件、旧 v3 只读，以及 mount syscall 前实际锁内 recorder
失败/取消和禁止 effect。所有 quota/mount 内核调用均注入，未运行特权测试。

## 后续 quota 独占 mount namespace 方案（整体设计，pin 子片开发中）

建议新 execution profile 将 quota overlay **首次且仅在原 Attempt mount namespace 内**
创建，并用经过证明的最后引用释放协议清理。host 永不挂载该 quota overlay，其他
Attempt 从 host 创建 namespace 时便不会复制它；目标 namespace 必须在任何 quota
mount 前转为递归 private 并实际读回无传播关系。这比持有第二个管理 root、两次 pivot
再逐一卸载 quota root 更小。当前 v4 host exposure 不满足此条件，仍永久拒绝退休；
新路线须使用独立版本/曝光类型，不能为已有 v3/v4 补造独占来源。

最小可信边界是原 daemon/provider、可信 init/E、固定 quota+E/C 执行 profile、原
Attempt cgroup 和唯一受管 namespace pin。host 管理员不在敌对 workload 边界内。
全部 C 后代必须从原 cgroup 内出生，不能迁出；固定 seccomp 禁止新 namespace、setns、
mount、ptrace、pidfd_getfd、io_uring 等另建或取得外部引用的路径。只有 trusted borrow
能持有操作内临时 namespace/data/root/cwd FD；它不得 fork 或把 FD 交给其他进程，所有
退出路径必须关闭并报告错误。关闭 acquire、停止 init 并确认 cgroup 子树无 live process，
仍不能单独代替这些引用条件。[cgroup v2 的 populated 定义](https://docs.kernel.org/6.8/admin-guide/cgroup-v2.html#un-populated-notification)
只覆盖进程存在性。

FD 不跨 Attempt 可以由实际 E/C LSM 门保证，而不必禁止全部 sendmsg。必须绑定不可
复用的 Attempt/owner scope、实际 enforce compound label、原编译 bytes 与当前内核
profile 关联；每个使用该 C label 的进程均受原 cgroup 约束。现 sibling executor 开发片
的固定 AppArmor 模板只用 peer label 限制 abstract/anonymous Unix；pathname Unix
仍由文件路径规则保护。因此所有可写/可达挂载（尤其持久 Workspace）必须证明没有
外部 pathname socket peer，且无法被外部添加；或者增加真实强制的 FD 出口限制。
仅列出 C compound allow 不能覆盖这一条件。受信 E 的协议只传结构化帧，C bootstrap
清空所有继承控制/namespace/数据 FD；restricted-v1 单独启 quota 必须拒绝。
[Linux Unix socket 实现](https://raw.githubusercontent.com/torvalds/linux/v6.8/net/unix/af_unix.c)
将传递中的 FD 留在消息队列中，故还须验证外部 peer、继承 socket 及排队 SCM_RIGHTS
负例，不能只扫描活进程的 FD。上述 E/C 编译片尚无生产 launch/kernel verifier 接线。

新 quota-only acquisition 顺序建议为 Snapshot → gated init → PID/mount namespace
receipts → durable namespace pin → namespace 内 overlay → bundle/rootfs → 最终 guard
验证 → gate release。`internal/engine/container.go` 的现 init request 不需要 overlay
receipt，`internal/slim/launcher_linux.go` 已在 fork 时放入 Attempt cgroup，故该重排
不需要伪造 init 或先在 host 暴露 quota。应新增独立 receipt profile，保留旧 canonical
顺序。任何 namespace mount effect 前必须持久保存原 pin intent 与 quota exposure；
pin bind 响应丢失须核对原 namespace/原节点后重放，不能重新取一个 namespace 身份。

最小共享内容与负责边界如下；名称仅为设计说明，本片不新增占位 API：

| 边界 | 必需原件/操作 | 实现归属 |
| --- | --- | --- |
| execution intent | 原 Attempt/create binding、quota reservation/publication、固定 E/C+guard 和 scope、独占 namespace profile/version | root 统一 domain/state/API/bundle/config |
| namespace pin | boot、强 init 原件、原 cgroup、ns device/inode、pin root/leaf inode 与 mount ID、原 intent checksum | slim/provider；isolation 执行原 FD 的受限 session |
| overlay | 原 publication/exposure、原 pin、目标目录及 namespace 内实际 mountinfo；host 不存在该 overlay 的出生约束 | filesystem/mount/snapshot |
| 操作内借用 | 在 owner 生命周期锁内借原 pin；readback、Close 与 acquire freeze；不能以 Workspace receipt 代替 Snapshot scope | slim/isolation 与 mount |
| release | 原 cleanup operation/fingerprint、不可逆 acquire freeze、强 init 终态/cgroup 空、全部 borrow 已关闭、原 pin 与精确 unpin 进度 | engine/provider/slim；state 统一持久 checkpoint |
| retirement | 完整 release 原件、原目录逆序删除、全部数据 FD 关闭、同步 quota usage 零与限额零读回 | snapshot/storagequota |

namespace 操作不能简单把当前 host `MountManager` 包进 setns：其 Linux adapter 读取
`/proc/self/mountinfo`，且持有 host 根身份。新入口必须使用真实目标线程的 mountinfo、
原 pin 与 source FD；可复用 `RunBorrowedMountNamespaceSession` 的线程/root/cwd 恢复
机制，但不得依赖已经死亡的 init。已有 Workspace namespace borrower 依赖具体
Workspace config，不能拿假 Workspace binding 绕过其验证。

释放在整个原 owner acquire freeze 下进行：先持久冻结不可重启/不可借用，强校验 init
终态及原 cgroup `populated=0`，等待所有 tracked helper/session/reader 退出并关闭其
FD/root/cwd 引用；随后持久保存 release-prepared 原件，正常卸载**唯一 pin bind**并
确认原 pin leaf 裸 inode，关闭执行该检查所持的最后临时 FD，提交 release-complete。
独占引用不变量成立时，最后 namespace 引用释放触发内核拆除该 namespace mount tree；
这是所有权证明，不是以路径缺失或旧 namespace inode 查不到来猜测销毁。
[Linux v6.8 put_mnt_ns](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/namespace.c)
在引用计数归零后丢弃其 mount tree。外部 data/mount 引用另受上述 FD 封闭条件约束。
之后才允许删除原 Snapshot payload/upper/work，关闭这些删除句柄并同步 quota；任何
残余 usage、异步释放尚未完成或观察错误都保留原 reservation，不清限额、不退休。

现普通卸载要求见本文前述 `QuotaCleanupFence`，以及
[image-filesystem 的原 host-overlay 逆序清理](image-filesystem.md#故障回滚与恢复)。
`internal/workspace/attachment_cleanup_linux.go` 的 RemoveMount/RemovePin 也要求先普通
卸载 Workspace。它们保护可被其他 namespace 持有的既有 mount/source，不能自动套用为
独占 namespace 销毁证明。新 quota profile 若采用最后引用协议，须显式版本化该差异；
不改 legacy/Workspace 的卸载门，也不能把 namespace 销毁称为每个 mount 普通 umount。

恢复必须闭合：init 已死但原 pin 完整时，可凭 pin 与持久原件继续冻结/清理；daemon
crash 会关闭它自己的临时 FD，重开仍须证明旧实例已失去所有权，并重验原 cgroup、pin、
profile 和全部持久 release 阶段。release-prepared 前 pin 缺失、外来替换、未知临时
holder 或跨 boot 一律拒绝。prepared 后 unpin 响应丢失只能按已保存的唯一操作和原
bare leaf/冻结原件恢复，不能把任意缺失当成功；原 cgroup 与 pin 控制原件保留到完成。
必须用真实 crash 边界证明此重放，再开放目录删除。未落实这些条件前不推进执行接线。

### 独立 pin 出生、借用与冻结子片

`internal/slim/quota_namespace_*` 新增只供内部组合与默认关闭 fixture 使用的 Linux/amd64
后端。它不增加公共 API、canonical receipt、FileStore version 或 RuntimeConfig 字段，
也不借用伪造的 Workspace binding。私有 journal schema 1 保留完整
`storagequota.AllocationIntent`，把原 create operation/fingerprint、Owner、Sandbox、
Attempt、policy 与强 init、cgroup、namespace/root 身份绑定。AllocationIntent 是原始意图，
不是 allocator/live Snapshot 准备或发布证明；本子片没有 quota 数据挂载入口。

生产 native adapter 使用 pidfd 验证原 init，核对实际 cgroup membership、原 cgroup
路径/FD、namespace nsfs type 和 namespace root，然后通过 `open_tree`、
`mount_setattr`、`move_mount` 发布唯一 pin。ext4 pin root、裸叶、原控制文件使用
device/inode/generation、普通及 unique mount ID；所有控制读取先用非阻塞/no-follow
打开，拒绝非 regular、非 root-owned 0600、多链接、空或超长文件，避免 FIFO 卡住锁。
detached tree 与匿名裸叶原件先同步并持久出生，才 link 和 move。目标 namespace
递归 private 后读取目标线程完整 mountinfo，确认不存在传播边；再次验证、关闭所有
出生临时句柄并验证 source 后才发布 private checkpoint。缺失 birth、外来替换、
不同 boot/mount epoch、响应丢失或部分 pin 都保留原效果并拒绝重新初始化；当前片没有
自动修复未完成出生或重新构造 detached tree 的协议。

借用持有整个 controller mutex 与原 root flock，通过实际
`RunBorrowedMountNamespaceSession` 进入已验证 pin，不依赖 init 仍存活。每次 session
前写不可覆盖的 `borrow-open`，在目标 session 恢复 root/cwd、关闭 helper 和借用 pin FD
且所有读回成功后才写 `borrow-closed`；控制写入/Close 失败也阻止操作返回成功。完整
记录逐次回验，最多 64 次借用，耗尽时报错而不删历史。callback 必须受信且同步，不得
fork、保留或转交借用 FD。callback 前后都核对实际 private inventory。关闭错误会消费
本 controller 对该 FD 的所有权并保留首次错误，后续 Close 不重试可能已复用的 FD。

`freeze` 等待本 controller 的 session 结束并持久禁止以后借用；只有同一 cleanup
operation 可以重放。未闭合 durable borrow 拒绝重开。即使日志完整，重开句柄也只能
验证/冻结，不能重新 acquire，因为旧 daemon 所有权丢失与全图恢复尚未证明。
这里的锁与 freeze **只覆盖 pin 组件**，不替代原 engine/provider 生命周期锁、禁止
init 重启、C/E guard、外部 FD 或排队 SCM_RIGHTS 证明。没有 unpin、release-complete、
Snapshot 删除或 quota retirement 方法。未来接线必须统一 owner 冻结与这些原件；
不能把 cgroup 空、recursive-private、借用计数或单独 pin birth 当作最后引用证明。

特别是 private + pin 不证明目标未从 host 继承旧 quota overlay。本子片不消费 v3/v4
publication 来补造独占来源。后续 profile 仍须以 Snapshot 从未在 host 曝光、真实
acquisition 顺序和首次 namespace 内 overlay 创建建立独占出生。

普通测试使用真实临时控制文件与注入 syscall/namespace/mount backend，验证出生先于
effect、每次借用的持久开闭、freeze 重放、FIFO/权限/大小/外来 mount 拒绝、原 root
替换、独占 flock、响应丢失、callback/Close 不确定与跨 boot/scope 拒绝。同字节出生记录
替换反例在 unlink 前持有原记录 FD，直到新记录写完并确认 inode 不同后才关闭；注入
identity 的 generation 固定为 1，不能依赖删除后 inode 恰好不被复用。夹具准备或 FD
关闭错误会使测试失败，不能充当预期的 borrow 拒绝。生产内核适配器仍读取实际 ext4
generation，完整原件判定没有变化。另有
`mydocker_rootful` 下默认关闭的 `TestRootfulQuotaNamespacePinAcceptance` 真实调用者：
它要求固定 QEMU/q35 VM UUID/boot、外部校验配置、预备好的专用 private ext4 pin root
与专用 cgroup root，只创建受信 init、验证 init 退出后借用和持久冻结，保留 pin/cgroup
原件供整台 VM 正常关机。它不运行 hostile workload、不安装或冒充 E/C guard，也不挂
quota 数据。该 native fixture 尚未执行；普通/注入测试不能替代内核验收或 crash/reboot。

## 必须继续接通的完整链路

1. 把已实现的唯一 manager 与 daemon 管理的专用文件系统及原生命周期事务接通；
   完成跨 boot/rebind 的强校验恢复，保持原范围、已消耗 ID 和明确未知状态。
2. 将 Snapshot 已实现的 quota 创建/原件/准备接到原 Sandbox policy 和生命周期，
   并为 Workspace 实现对应 quota incarnation；保存完整 reservation、UUID/generation/
   project attributes，绑定原 owner、operation、fingerprint、policy，保留通用旧语义。
   未知、部分完成和恢复重试均使用原 ID；
   零使用量不等于拥有 ID。控制文件留在 workload quota tree 外。
3. Workspace source 与 Attempt upper/work 的 project/inherit、准备后实际 usage、
   snapshot/mount/source authority 完整绑定；数据暴露、OverlayFS mount 与 Running
   发布必须依赖整条准备链。逆序清理先证明进程/FD/挂载/lease 排空，再删数据并清限额。
4. 当前 `restricted-v1` 允许一般 ioctl，inode owner 可能自行转移 project 或清除
   inheritance。将已实现的固定 storage guard 安装/精确验证入口与实际 workload
   bootstrap/tracer 接通，并以原 storage policy 强制选择；在新 VM 中验证属性修改
   绕过负例、旧策略兼容及部分安装失败不能进入 Running。
5. 公共 raw/resolved 字段、owner/source、snapshot/mount、bundle/config/rootfs ACK、
   创建指纹与恢复图一同接线。wall-time 基线已使用 FileStore 15、bundle/config 6；
   storage 下一版本须在接线时统一分配，不能沿用旧设计报告中的 14/6。旧 nil
   格式、checksum、replay 和启动策略保持原语义；旧版本出现 storage 字段含 null 均拒绝。
6. fresh disposable VM 验证 Workspace 和 upper/work 的 bytes/inodes EDQUOT、copy-up、
   属性修改绕过负例、跨 Attempt 数据和剩余额度、正常清理及 quota zero readback。
   另行完成 crash/reboot、持久化故障、exhaustion 与长期 stress；不以普通注入测试
   代替内核 enforcement，也不将正确性耗时解释为 benchmark。

## 普通验证

新增 `TestManagerDiscovery` 场景使用真实私有控制文件与注入内核结果，验证只读阶段
无 Sync/rename/GETQUOTA、合法原 next 激活、同字节 inode 替换、不同后继、FD/flock
转交和错误消耗。独立反例保留“最后配置读回后替换 owner/head/next，仍执行 rename”
的修前真实失败；修后原三槽测试要求没有推广。ControlParent 测试覆盖标记叶目录后
仍比较原 parent 全部事实、属性漂移和取消，禁止同步或 quota 用量读取。

`ManagerDiscovery` 四项观察测试覆盖原 pending next 的四个准备阶段及双 scope、
逐步出生、已退休记录、Close/取消和共享句柄。独立反例确认最后配置读取时改变
parent flags、替换 upper 或清除标签、替换 manager 根仍可能返回成功；active Manager
的相同窗口还覆盖原 head 丢失和新增 next。修复后的 finish 先完成配置和根检查，再
复核原目录，最后核原控制记录、原生根路径/stat 绑定与 context，避免又读配置产生
新的后置窗口。根路径核对在最后目录读取及控制 FD 关闭之后执行，临时 named-root
FD 关闭错误也会阻止成功；它补充原 UUID/generation/boot/unique-mount 校验，不能替代
这些强身份字段。末尾路径替换的六个反例和关闭失败的六个场景另有测试。
不改 Reserve/Prepare/Retire 的协议，仍不宣称多个内核读取是原子快照。

Snapshot 只读打开测试覆盖真实 quota 创建的五个记录响应丢失点、缺固定目录、
无/错 observer、旧 unbounded publication/staging、原库存漂移、共享 Close 与取消。
独立修前反例保存“较晚条目回调替换较早 control 字节、同字节新 inode、upper inode”
仍成功的输出；修后完整原件末尾扫描阻止这些情况，另覆盖 quota 回调及 Close 错误。
Workspace provenance 测试验证历史 wire/checksum 原样、严格拒绝未知词汇、错误原
fingerprint 在文件观察前失败，以及真实 FileStore 重开后的创建回滚和独立删除操作。

Snapshot creator 测试使用真实目录创建/持久原件和注入 QuotaManager，覆盖出生先于
标签、五个记录的成功写入后响应丢失、三个 mkdir-to-birth 缺口、原地重开、标签丢失、
缺失 manager、普通 API 拒绝发布/清理以及 Recover 保留 pending。独立修前反例确认
原 intent 丢失后仍打标签和同 reservation 换 key 创建；修后相同测试均拒绝且无标签
副作用。编译检查同时要求实际 Linux/amd64 Manager 满足 creator 的完整接口。
SnapshotRequest/engine 测试另覆盖完整强制值、单 View 原件冲突、旧 pair/receipt、
原 operation 身份错误、checkpoint response loss 与 FileStore 重开后原取消请求不变。

`go test -count=1 ./internal/storagequota` 检查成对单位、完整严格 JSON、scope/digest
区分、固定 ABI 输入、完整 readback、exact retry、每阶段 syscall/sync 故障、部分
属性写入、foreign 状态和 open-unlinked 非零计账拒绝。新增真实临时文件/flock 验证
唯一分配、并发/耗尽、head/next 单步恢复、owner 丢失与账本丢失、部分写入、Close/
rename/sync 错误、已打开文档的 ENOENT 分类、跨 boot/unique mount 拒绝，以及
限额准备失败后的原 ID 重试。Owner token 由独立测试与真实 ownership 包交叉验证。
原目录采集测试覆盖整组读回中的 parent flags 漂移、named 与 held FD 替换、最后取消、
自有 Close 失败、原 owner/head/next 变化，以及采集路径禁止 GETQUOTA/SET/同步。
新增 prefix 与只读阶段测试覆盖 parent-only/固定出生顺序/缺失后缀、完整 reservation
冲突、各准备和退休阶段，以及最后 work 读回时 earlier upper 的 flags、名称/inode
或 prepared project 标签变化；所有反例要求错误与零结果。独立 peer 保留修复前
实际失败和修复后相同测试通过的证据。
退休测试覆盖四个原准备阶段、两种 scope、非零残留计账、禁止复活、清除后的原地
重放、各持久化/内核边界故障、原 cleanup 操作冲突和旧 schema 2 原始字节保留。
schema 3 的零 retirement 字段同样必须完整，null、缺失、alias 和重复字段拒绝。
目录测试覆盖首次标签前的真实账本绑定、两叶中途失败后的原地重试、部分属性拒绝、
命名叶替换、generation/文件系统/mount 漂移、已发布数据与权限变化、prepared 标签
丢失、初始 quota 记账反例、无效 borrowed FD、跨记录 inode 冲突，以及真正 schema 1
wire 的保留/拒绝。目录 owner/fresh 原件只在测试 creator seam 中构造，不能算作生产
上层日志或全图恢复验收。
全部 ext4 identity、boot/statx 和 quota 内核读写均注入；真实文件动作只在普通临时
目录中执行，不调用生产 native adapter，不进行 mount/namespace/cgroup 特权操作。

`go test -count=1 ./internal/security` 新增固定 BPF 解释器检查三个 command 及高位
别名、install 顺序与旧路径不变、每次安装/读回失败、TSYNC 非零、filter 数量与
两份精确 kernel dump、额外 filter 和身份漂移；这属于普通策略/协议验证。

Go 改动还需 `gofmt`、相关 race、完整普通 `go test` 与 `go vet`。尚未增加 rootful
入口或 evaluator 场景；本增量不改变 benchmark 采样契约。真实特权验证必须等完整
链路和验收套件准备好，在新 VM 中完成明确 preflight 后独立运行。

私有 Snapshot 取消测试使用真实普通目录及 rmdir，覆盖逐步出生、固定逆序删除、
三种删除响应丢失和三份记录响应丢失后的重开、Close 失败、Retiring 使用量失败、
原件缺失、外来 payload、回滚替换及 surplus receipt 拒绝。原 root flock 的同进程/
子进程互斥、只读观察排空、关闭后访问、late root/控制 inode 替换均有独立反例。
这些不等于原生 quota enforcement、OS crash/reboot 或完整 Agent 组合验收。

## 独立 allocator 原生门（准备中，尚未执行）

`internal/storagequota/native_linux_amd64_test.go` 提供默认关闭的
`TestRootfulStorageQuotaAcceptance`。只有专用 QEMU/KVM guest、匹配的 UUID/boot、
root-owned `0600` 固定配置及独立配置 SHA-256、显式
`MYDOCKER_QUOTA_NATIVE=disposable-kvm-project-quota-v1` 才允许进入。外部 harness
须另外封存源码和构建，准备全新专用 ext4 project-quota 文件系统于
`/m5-storage-quota`；测试不格式化磁盘、挂载、启用全局 quota 或改宿主配置。
该文件系统根须为 root-owned `0700`、inode 2，配置绑定完整 FSUUID 与新 manager ID。

此门通过实际 Manager 初始化、reservation、双维 hard limits 与目录标签操作，分别
创建 Workspace data 和 Attempt upper/work。当前矩阵仅覆盖 **Workspace data 的 inode
EDQUOT** 与 **Attempt upper/work 的 allocated-byte EDQUOT**，不是两个 scope 各自的
全部轴。外部 preflight 与测试分别要求真实状态仅启用 project accounting/enforcement
（flags 恰为 `0x30`）、4 KiB ext4 block，以及至少 16384 个可用块和 2048 个空闲 inode，
排除其他 quota 类及整盘耗尽混淆。由直接子进程持有原 data FD，在显式
非 root UID/GID、空附加组和零 inheritable/permitted/effective/ambient capabilities
下进行有限次数分配：零长度文件创建触发 inode EDQUOT，逐块同步的单文件写入触发
allocated-byte EDQUOT。ENOSPC、零次成功分配、超过固定次数仍无 EDQUOT 都是失败，
不靠耗时阈值推断配额。这里使用受信、不会 fork 或导出 FD 的测试 child；没有加载
hostile execution guard，也不证明敌对程序不能修改 project 属性。

每个场景保留原 creator intent/birth/readback/child output。结构化 child 输出列出实际
创建的逐文件 device/inode/mode/UID/GID/link/size/block 原件；parent 独立复核完整名字
集合、各原 FD 与相对路径，并要求原 project 的选定轴接近或达到 hard limit、另一轴
仍有余量，不能把准备目录本身的非零 usage 当作 workload 已计费。关闭并重开同 boot
manager 后检查 reservation、标签和限额未变。child 已回收后，仅经原目录 FD 删除
精确 payload，逆序删除原目录并逐次确认 ENOENT，关闭全部借用 data FD，保留真实清理
证据，再调用 Retire 要求内核限额和 usage
为零；随后重复退休并确认下一 scope 没有复用 project ID。失败保留未知目录与证据，
不能由正常 VM poweroff 推断测试成功。原件写到 `/opt/m5-storage-quota/evidence/runtime`，
该目录独占创建，重复 native 调用拒绝。

普通契约反例另验证其他 quota 类、baseline-only 假通过、错误轴、缺字段/重复消息、
同 UID/同前缀外来文件、同名 inode 替换和相对 FD 清理；运行它们不会调用 native quota。
完整外部 preflight/资产封存、首次原生执行仍待完成；不覆盖 overlay/copy-up、公开
Workspace/storage API、执行安全组合、跨 boot 或性能度量。

### Fresh namespace source v5（独立组件，原生来源修复中）

Snapshot 的新私有 creation schema 5 只供 `slim` 的 quota pin 借用 caller
使用。它不改变 FileStore、canonical receipt、RuntimeConfig 或公开 API，也不
把 schema 2/3/4 的既有目录迁移成独占来源。`WithNewQuotaNamespaceSource` 只接受
完全不存在的 key；包括已经完成的 v5 key 在内，重开、重复调用均拒绝。原来的
v4 exposed 状态仍不能退休。

| 已持久化阶段 | 本次允许的下一步 | 返回错误或重开后的处理 |
| --- | --- | --- |
| `namespace-origin.json`，先于 `intent.json` | 写入同次 fresh intent，再创建 quota 目录 | 丢失 intent 是明确 corruption，保留原件，不补建 |
| v5 intent / 原始目录 birth / quota prepared | 持有原 lower/upper/work FD；读取实际 quota labels 和 limits | 只读发现并保留；不激活、不恢复 source capability |
| `namespace-prepared.json` exposure v2 | 本次仍活的 borrowed session 内至多一次 overlay mount；同时保存原 FD 与该 namespace 内重开 FD 的身份 | 效果可能发生，任何错误都保留 prepared；不猜测未挂载、不自动重挂 |
| 内核 mountinfo 和 overlay FD 已读回 | 等待 pin borrow 正常恢复，关闭所有临时 source/target FD | 任一 callback、恢复、验证、Close 错误都不写 complete |
| `namespace-complete.json` | 仅作为本次来源/效果证据读取 | pin、overlay、allocation 继续保留；不授予 unpin、删除或 quota retirement |

prepared 保存完整原 quota reservation/directory authority、实际 limits readback、
原 pin birth/private checkpoint、原 init/boot、实际借用 namespace/root/thread、
原 lower/upper/work FD 的 inode/generation/两种 mount ID 和 bare target。
源 FD 的 mount ID 是它们从 host 打开时持有的原 mount，不改写成 clone 后的
namespace mount ID。`BorrowedMountSession.Observe` 每次实际重读线程 namespace
和 root/cwd；过期或别的线程不能用保存的值获取能力。

2026-10-30 的受限 overlay R2 在候选 `2989dbd` 实际执行一次并失败：唯一原生
测试报告 `invalid argument`，内核记录 `overlayfs: failed to clone upperpath`。
原 quota epoch/host mount ID 是 94，原 pin namespace 中同一 filesystem 的 mount ID
是 247。第二次 borrow-open 后没有 borrow-closed/frozen；五条 journal 原件被保留，
严格 retention 拒绝宣称七条完整记录。VM 正常 poweroff、原 Docker ExitCode 0/Pid 0，
driver 和 native 仍为 exit 1；失败不转换为组件通过或引用释放。失败的完整来源和
正常关闭审计在外部 `audit-namespace-overlay-20261030-r2/`，没有重跑或改写 R2。

精确 Ubuntu `6.8.0-138.138` 的
[`fs/overlayfs/super.c` 510–514](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/tree/fs/overlayfs/super.c?h=Ubuntu-6.8.0-138.138#n510)
在 `clone_private_mount` 失败时生成该日志；
[`fs/namespace.c` 864–866、2129–2153](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/tree/fs/namespace.c?h=Ubuntu-6.8.0-138.138#n2129)
要求源 mount 属于当前 mount namespace，违反时返回 EINVAL。
[`fs/proc/fd.c` 177–190](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/tree/fs/proc/fd.c?h=Ubuntu-6.8.0-138.138#n177)
仍返回原 FD 的 `f_path`，不会随 setns 重绑。原实现先在 host 打开源 FD，再在目标
namespace 传入其 proc magic link，存在明确归属违约，与本轮原件吻合；本轮没有
kernel 分支 trace，且未归档 partial Snapshot controls，不能声称逐 FD 的原生定位已闭合。

修复保持原三 FD、quota authority/epoch 和 control witness 全程持有，仅在原
`BorrowedMountSession.WithRoot` 的锁定线程内，以 Snapshot 自身派生的 lower/stage
路径重开来源。每个祖先必须 root:root、不可被 group/other 写入，逐段 directory/no-follow
打开，不走 proc magic link 或 host fallback。新旧 FD 的 device/inode/generation/type/
mode/uid/gid/filesystem magic 精确相同；普通和 unique mount ID 分别保存，不覆盖原 epoch。
新 mount ID 必须出现在该 session 完整、递归 private 的 mountinfo 中，upper/work
属于同一 mount。持久化前和系统调用前再次检查原件、同路径重开身份及整个 mount 表。
完整 mountinfo 最多 32 KiB，超过时在 effect 前拒绝，不增大现有 64 KiB metadata 上限。

仅新建 source 写 exposure schema 2；新增 `borrowed_sources` 是 nil-omitted 的版本字段，
历史 v5/exposure-v1 的 canonical JSON/checksum 不变。v1 继续只读识别，缺少新字段
不会触发补写或重开；v2 缺字段、host FD 冒充 alias、mount 表/对象变化都拒绝。
别名 FD 的关闭、WithRoot 临时 root 关闭、pin borrow 恢复以及全部原 FD 关闭成功后
才发布 complete；effect 成功后的任一 Close 响应丢失仍保留 unknown，不再 mount。

Mount 的新入口只接收活 session 和不透明 fresh source capability。它检查完整
namespace mountinfo 已递归 private、target 没有已有挂载/子挂载，以该 namespace
中重开的来源 FD 和原 target FD 作为 `/proc/thread-self/fd/N`，在该线程执行一次固定 OverlayFS
系统调用，然后要求只增加一个 overlay、原 mount 记录不变、upper/work/lower
来源与原 FD 拼写一致，并实际打开 overlay target 验证。没有 host MountManager
fallback。prepared 写入失败（包括响应丢失）时不进入 syscall；syscall 后任何
不确定状态均保留，既不强制 unmount，也不再次 mount。

v5 的只读 discovery/inventory 显式保留 origin/prepared/complete 的完整原件；
字段仅在 v5 inventory 中出现，历史 inventory 的 nil 字段不改变原有编码。
当前 `QuotaDiscovery.Activate` 对所有 v5 incarnation 拒绝：恢复 owner、跨组件
引用闭合和最后引用 release 尚未实现。仅有这个来源协议、pin freeze 或 cgroup
为空，都不能证明外部 FD、mmap、排队的 SCM_RIGHTS、core handler、trusted
reader 和 namespace 引用已经消失。后续 Executor 必须提供整个命令树和所有
受信借用的不可逆关闭证据，才能设计普通精确 unpin 与 retirement。

默认关闭的 `TestRootfulQuotaNamespaceOverlayAcceptance` 是具体原生 caller：
它复用 pin fixture 的精确 fresh VM UUID/boot 与有界 child 生命周期，另需
`MYDOCKER_QUOTA_NAMESPACE_OVERLAY_NATIVE=disposable-kvm-quota-namespace-overlay-v1`
以及全新独立 project-quota ext4 volume。fixture 使用真实 content/unpack 构建
空 OCI lower，真实 manager Reserve 与 v5 upper/work，执行上述生产调用，并
保留 host mountinfo 完整 raw before/after 和相同字节比较。它保留 pin/overlay/
allocation 到 VM 销毁，不执行 C、不证明关闭引用域、不把 VM teardown 当作
最后引用 release。本组件的原生运行仍须单独冻结、preflight 和授权；代码存在
与 compile-only 通过不等于原生验收通过。
source/mount 错误现在包含阶段 context；tagged fixture 在 create 错误时先以 no-follow、
regular/0600/nlink-1、同 device 和有界读回保存已存在的 partial controls 原字节（JSON
中的 base64 字节字段）及读取/Close 错误，再报告原失败。它不要求 complete 才采集，
不将缺失字段补齐，也不把诊断副本作为 activation 或释放证明。此修复的普通和原生
验证状态须以随后独立冻结的真实结果为准，当前没有新原生通过结论。

固定 mount 参数使用 `redirect_dir=nofollow,nfs_export=off`。Linux 6.8 的
[`fs/overlayfs/params.c`](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/overlayfs/params.c)
中 `ovl_parse_param` 会把 `redirect_dir=off` 按全局 `redirect_always_follow`
转换为 follow 或 nofollow；`ovl_show_options` 输出转换后的实际模式，且与默认
相同的选项可以省略。因此这里直接选择 nofollow，读回若出现该选项必须仍为
nofollow；follow/off/未知值均拒绝。相同源文件的 `ovl_mount_dir_noesc` 用
`kern_path(..., LOOKUP_FOLLOW, ...)` 解析保留 FD 的 proc magic-link 路径，
`ovl_show_options` 保留 caller 给定的 lower/upper/work 拼写。
[`fs/overlayfs/super.c`](https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/overlayfs/super.c)
是实际 overlay superblock/layer 建立与销毁路径；本组件没有把 mount 参数
关闭某功能当作 layer 或 namespace 引用已经销毁的证明。

本增量在 AutoDL 的独立 UID 1002 目录中完成普通验证，固定单个允许 CPU、
`GOMAXPROCS=1`、`GOFLAGS=-p=1 -mod=readonly`，不执行 native adapter。
`verification-namespace-overlay-20261030-r5` 保存 source archive、逐文件 SHA-256、
原始 JSON 测试输出与实际退出状态：snapshot/mount/isolation 的新增定向普通和
race 各 8 个顶层、37 个含子用例通过；snapshot/mount/isolation/slim 四包完整
普通和 race 各 391 个顶层、1306 个含子用例通过，均无 skip/fail；四包 `go vet`
及 16 个改动 Go 文件的 `gofmt` 均退出 0。完整测试命令为
`go test [-race] -json -count=1 -timeout=180s ./internal/snapshot ./internal/mount ./internal/isolation ./internal/slim`。

R5 的 tagged compile-only 发现新夹具需要显式 `content.Digest` 类型转换，
其失败原件保留。R6 只修改该 tagged fixture 文件，其余逐文件 hash 与 R5
格式化后源码相等；重新 `gofmt`、`go test -c -tags=mydocker_rootful ./internal/slim`
及 `go vet -tags=mydocker_rootful ./internal/slim` 均退出 0。R1/R2/R4 的实际
失败以及 R3 未启动记录分别保留：早期远端临时路径权限、恢复记录词汇缺失与
异步测试等待、测试子进程 umask 导致既有目录权限反例失效，均没有放宽生产
路径检查来跳过；Go 子进程最终采用 `0022`，输入与证据目录保持私有。
这一证据不包括完整仓库矩阵、真实 overlay 原生执行、压力或性能测试；新原生门
仍默认关闭，必须在独立 fresh VM 中另行冻结并验收。


本次 namespace alias 修复另有独立的
`verification-overlay-alias-autodl-20261030-r1` 与 `-r2` 原件，基础为 `4aa62d8`，
990 个输入文件。环境仍为 AutoDL UID/GID 1002、实际单 CPU、Go 1.22.2、
`GOMAXPROCS=1` 和 `GOFLAGS=-p=1 -mod=readonly`；Go umask 022，私有短 TMPDIR，
无独立 memory cap。R1 的 8 个变更 Go 文件格式化成功；snapshot/mount 定向
普通与 race 各 10 个顶层、63 个含子例 PASS，snapshot/mount/slim 全包普通与
race 各 301 个顶层、1010 个含子例 PASS，均 0 fail/skip。命令分别是
`go test [-race] -json -count=1 -run '^TestQuotaNamespace' ./internal/snapshot ./internal/mount`
及 `go test [-race] -json -count=1 ./internal/snapshot ./internal/mount ./internal/slim`。

R1 随后的 tagged 纯归档测试实际失败：Go 1.22 的 `t.TempDir()` 子目录在 umask 022
下不是夹具要求的 0700，因此 4 个子例均在控制根校验被拒；driver exit 1，未运行
的后续检查显式记录，原件没有改写。R2 只在这个 tagged 测试中显式建立私有 0700
子目录；与 R1 格式化后的所有生产 Go 字节相等。R2 的该测试普通/race 各 1 个
顶层、5 个含子例 PASS、0 fail/skip；三包 `go vet`、slim tagged compile-only 与
`go vet -tags=mydocker_rootful ./internal/slim` 均 exit 0，driver exit 0。
测试仅使用普通临时文件；没有执行被标签编译进来的 native caller。

R1 archive SHA-256 为
`d84931a572071e7601db6b9b7422bdc3f287bac8ddd394d0cedc58a10fe34d62`，
R2 为 `fbfb3192535d342d4f27b8632fd34089f2c6e774fb840fd571b7eedc2699206d`。
两轮均保存真实命令、JSON 输出、exit、source before/after 和格式化原件；提交前
仅补充本验证说明，并将 mount 的一处注释明确为 namespace 内的 alias FD。
该注释的逐字节差异单独封存，Go 行为未改变。新 alias 的真实 OverlayFS 执行尚未运行，
原 native R2 的失败不因这些普通结果变成通过；仍没有公开接线或最后引用释放资格。


### Reserve-only 调用方出生与取消窗口（开发增量）

`filesystem.Provider.EnsureSnapshot -> prepareConfiguredSnapshot` 现在在私有 quota
配置下要求显式持有 `QuotaAcquisitions`。其目录必须由调用方先建立为私有 0700；
`InitializeQuotaAcquisitions` 只初始化空目录，保留原目录 FD、独立 flock、boot 与
普通/唯一 mount identity 和实际 mount namespace。所有路径祖先只信任 root 或服务
principal，拒绝组/其他用户可写目录；唯一例外是 root 拥有的 sticky 目录（如 `/tmp`），
实际控制叶仍必须 0700。新追加控制格式是独立 schema 1；不改变 FileStore、receipt、
Snapshot v3/v4/v5 或公共 storage policy。普通 `NewProvider` 的无配额路径保持原样。
旧的私有 `QuotaConfig` 若未提供该实际 store，构造会明确失败，不隐式迁移。

实际顺序为 `store -> birth -> reserved -> entered`：birth 保存完整原
SnapshotRequest/CreateBinding、固定 policy 与 image chain，以及真实 Manager 锁内
ObserveOriginal 返回的完整 config/root/epoch。控制根必须在不同于 quota data 的
文件系统，且 boot 相同；该条件在 birth/Reserve 之前检查。先完成文件和目录 fsync、
临时 FD Close 与原 inode 读回，然后调用 Manager 锁内的 `ReserveFresh`。该方法与
既有幂等 `Reserve` 共用 durable append，但原子拒绝任何已存在 operation/owner；
在锁内再次精确比较保存的 ManagerOriginal，不能用 List 后再 Reserve 的竞态或
后来查询到的 reservation 后补出生。
reserved 保存完整原 reservation（含 allocator 配置、FS root 与 boot/mount epoch）。
进入 Snapshot 前先持久化不可逆的 entered。当前仅“Reserve 正常返回、reserved
完整持久化后 context 取消、尚未写 entered”提供同实例取消窗口；一般错误不会
产生同类权限。entered 后继续现有 v4 creator/清理边界，不赋予 v5 release 能力。

该窗口通过真实 `CancelSnapshotWithGuard` 消费 engine 持有的原 target lock、原
rollback cause、完整三个 canonical receipt 与 create binding。Provider 先持 writer
锁，再取 acquisition 锁及实际 MountManager absence lease；确认 source/bundle 和
Snapshot inventory/lookup 没有该 owner，Manager 的同步原件观察仍为 reserved 且
无 directory binding。之后持久化 `cancel-prepared`，将这些实际原件形成的 proof
交给共用原退休协议的 Manager.RetireReserved；该入口在同一 manager 锁内再次
拒绝已进入 limits_prepared/目录绑定/retiring/retired 的前驱，不能先产生清限额效果
再以 returned FromState 拒绝。原 Retire 的 replay 语义保留。临时 FD 与 mount lease Close 均成功后才写 `retired`、返回
CleanupRemoved。这个证明只来自“从未进入 Snapshot”的正向原件，不使用空 cgroup、
单个进程退出、unmount 或 VM 关闭推断全域引用释放。无 guard 的 quota
CancelSnapshot/RemoveSnapshot 入口直接拒绝。

每次追加均使用独占新文件，持有已读原 inode 防止同字节替换/复用，最多 1024 条
控制记录；达到上限明确拒绝，不回收 ID 或轮换历史。当前未为整条完成/取消链
预留容量，birth 用完最后槽位后仍可能已 Reserve、而下一次追加因容量不足失败；
此时保留 unknown allocation，不声称无泄漏或自动回收。写入、fsync、Close、Reserve
或 Retire 返回丢失，以及 cancel-prepared 之后的任意错误都会保留原件并封闭本实例。
已 retired 的重放也不自动重新回收或报告 absence。`OpenQuotaAcquisitions` 仅验证
同 boot 原图并支持只读 Inspect，不激活创建或取消；跨 boot/rebind、缺 birth、未知
版本、部分文件、FIFO、foreign 文件均拒绝，不补建或清理。配置过 quota 的
Discover 在整个观察前后复核原 acquisition digest/count，拒绝回调期间新增 birth；
Recover 在 quota 配置下始终拒绝激活，包括空图。任何非空 acquisition 图
（包括 Snapshot inventory 为空）都不能被旧解析路径忽略。只读 Open 没有外部持久 head 锚，能验证保留下来的连续前缀，不能证明末尾未被
截断；任何这类只读结果仍不可激活或用于清理。缺中间 birth/记录、部分文件和
不合法转换会明确报错。完整 daemon 恢复与 public policy 接线仍待独立实现。

engine 的原 rollback guard 同时逐项校验真实 Store 中的逆序回滚 descriptor：
数量必须与三/四个 receipt 相等、按原 acquisition 顺序逐一匹配且已 Started；
空 rollback 集合不会通过空循环获得资格。

后续负面复审补强：匹配到同一 live reserved 原件后，Provider 在 writer/store 锁内
开始验证原 guard；自此任一外部观察、借用或 Close 错误都会永久 taint 该实例，
包括发生在 cancel-prepared 之前的 Manager.InspectAllocation、mount Verify 和
Snapshot inventory 读错误。依赖后来恢复正常也不能再次观察或 Retire。错误请求
若尚未匹配原 record 则直接拒绝，不进入该验证窗口。实际 mount lease 的
NamespaceDevice/Inode 必须与 acquisition birth 相等，而不只要求非零。
真实 Manager 的普通临时根 FD Close 注入反例保留了“本次 Inspect unknown、下一次
只读 Inspect 可能成功”的事实，用以说明 Provider 必须自行保留不确定性。


R1、R2 均在 AutoDL UID/GID 1002、实际单 CPU affinity、GOMAXPROCS=1、
`GOFLAGS=-p=1 -mod=readonly`、Go 1.22.2 环境完成普通验证，无独立 memory cap。
Go 子进程 umask 为 022，输入与证据仍为私有目录；没有修改共享祖先权限。
R1 原件保留，不覆盖后续补强。R2 的 976 个输入逐文件绑定到 b5c67965 基础加
本增量，freeze SHA-256 为 `e6ad56048b6fb8aa1565a534402b3a00481d2433271a49f9a417fdd0a017ddee`。

- 定向 ordinary / race 各 24 个顶层、含子例 80 个 PASS，0 fail/skip。
- `go test -json -count=1 ./internal/filesystem ./internal/storagequota ./internal/engine`
  及同范围 `-race` 各 310 个顶层、含子例 1443 个 PASS，0 fail/skip。
- 同范围 `go vet` 与 12 个变更 Go 文件的 `gofmt` 均 exit 0；driver 实际 exit 0。

R2 results archive SHA-256 为
`8e6a630f177ed3b8accae398f6a953cd3d4a1214678e48e35afe50728227ad62`，
原件位于任务外部 `verification-reserve-only-autodl-20261030-r2/`。当时提交 `56cfe79` 仅另有
一处 sticky 目录说明注释及本验证文档修正，明确保留与 R2 原格式化文件的差异。
未运行 native quota、mount、namespace、压力测试或本地 Go；本结果不开放公开
storage admission，不代表完整 M5 或跨 boot 恢复通过。


外部观察不确定性和 namespace join 修复另有 R3 原件，未覆盖 R1/R2：同一 AutoDL
单 CPU 约束、976 输入文件；定向 ordinary/race 各 28 个顶层、89 个含子例 PASS，
包含真实 Manager 的临时原 root FD Close response-loss 反例和真实 engine guard
兼容性。受影响的 `internal/filesystem`、`internal/storagequota` 两包 ordinary/race
各 194 个顶层、1225 个含子例 PASS，均 0 fail/skip；两包 vet、4 文件 gofmt 和
实际 driver 均 exit 0。未变化的 engine 全包结果保留在 R2，R3 未重复该完整矩阵。
R3 archive SHA-256 为
`9181a5757ace6a8f290d7e052e74c5666a3d653a1aba2c52fbd783505fcb90a5`，
原始输入、输出、命令及前后逐文件校验在外部
`verification-reserve-only-autodl-20261030-r3/`。验证后只有本段及容量限制等文档补充，
没有 Go 语义或注释变化；没有 native、本地 Go、公共接线或完整恢复资格。

### Namespace Overlay alias 的原生确认（2026-10-30）

合并候选 `3512a8b` 已在独立受限 VM 的 Overlay R3 通过唯一原生用例、原件归档及
正常关闭。实际 v2 borrowed aliases 与原 lower/upper/work 的对象身份相同、mount
身份不同，allocator epoch 保持原件；完整宿主 mountinfo 前后不变。7 条 pin journal
和 8 份 Snapshot control 已独立核对。pin/Overlay/allocation 保留到关机，本门没有
证明运行时最后引用释放、unpin、删除或 Retire，也没有开放公共 quota admission。
完整环境、失败保留、原始命令与 hash 见
[Overlay R3 记录](../m5-reacceptance-20261023.md#namespace-overlay-r3原生-alias-与挂载组件通过)。

### 固定 childless owner 的对称清理（独立增量，原生默认关闭）

新增内部清理路径只服务默认关闭的 `TestRootfulQuotaChildlessLifecycleAcceptance`。
它的具体 caller 自己启动固定 ready/EOF child，保留 clone-time pidfd、唯一 wait 权、
原 cgroup FD 与显式管道，并在任何 quota source 出生前完成正常 exit 0、WNOWAIT
观察、唯一 consuming reap、原 pidfd/stdio/进程句柄 Close。该 child 不接受命令、
不 fork、不打开 quota data，也没有传递 FD 的协议。`ReapAfter` 的固定前驱检查
只验证这段真实出生和结束历史，不要求配额已 Retired；因此不会与后面的卸载形成
循环依赖。普通 `exec.Cmd.Wait` 和 `StdoutPipe` 的隐式 pipe Close 不进入该证明。
这些能力没有公开构造函数，不能从一个 stopped 布尔、裸 PID、摘要或空 cgroup 获得。

在原 fresh pin 上先独占创建 `childless-owner/` 和独立 schema 1 的八阶段 journal：
`birth -> child-closed -> overlay-created -> cleanup-prepared -> overlay-unmounted
-> unpin-prepared -> namespace-released -> quota-retired`。每条记录绑定原 pin intent、
完整 phase payload、原目录/文件身份及前一条 checksum；文件与目录同步、临时 FD
Close 和原件读回都成功后才能继续。既有 pin schema 1、Snapshot v3/v4/v5 和公共
receipt 不迁移。旧 pin/v5 记录不能后补 owner；journal 的重开只允许诊断，缺阶段、
未知 phase、响应丢失、跨 boot/rebind 或缺原 live owner 都没有继续清理权限。

实际生命周期由同一私有 owner mutex 串行。原 pin 被 adoption 后，旧的裸 borrow/
freeze 入口拒绝绕过；fresh source 只能经该 owner，且沿用 v2 alias 原件和同步借用。
清理先不可逆 freeze 并保存独立 delete operation，再通过原 pin 的专用固定 teardown
进入原 mount namespace。核对原 completed overlay 的完整 mountinfo、普通及唯一
mount ID、目标目录与管理 root 后，先关闭用于校验的 overlay FD，再执行一次
`umount2(target, 0)`；不得使用 MNT_DETACH、强制卸载、host MountManager 或重试。
完整 inventory 必须只少原 overlay 一行，裸目标必须回到原 inode/mount 身份。
返回 checkpoint 之前必须恢复原线程 namespace/root/cwd，并关闭所有 session 和
pin 借用 FD。随后在 host 再核原 nsfs pin、关闭校验 FD、正常 unpin，并用完整 raw
mountinfo 证明只少这一条 pin，读回原 bare leaf 后关闭该 FD。plain ext4 journal
控制根与 cgroup 控制 FD 保留用于后续持续核验，不是 quota 数据引用。

`FileSnapshotter.RemoveNamespaceQuota` 使用独立 `namespace-delete.json`、
`namespace-removed.json`、`namespace-retired.json`。只有本 Snapshotter 实例成功
完成的 fresh v2 source 才有一次清理资格；资格在匹配原件后、任何依赖观察或效果
前消费，重开不会从记录重建。实际 Slim owner 在整个删除调用期间保持 mutex，
给 Snapshot 一次短期 lease；该 lease 逐次复核原 boot、journal、cgroup 和完整
prepared/completion 原件，结束后不可重新获取。Snapshot 的锁序保持上游 owner、
key、lifecycle；lease 不能在内层锁里反向获取上游锁。

v5 专用 `namespace_overlay_external_controls_v1` 删除 graph 保留原 parent/upper/
work birth 和 allocator binding，只接受 directories_prepared、upper 0700，允许
原 overlay 内核 work payload。先有界扫描，再按 work、upper、parent 逆序删除；
每次 unlink 前复核 lease 和控制原件，所有数据 FD Close 后才能写 removed，并调用
真实 `Manager.Retire`。Retire 仍同步核验实际 quota usage/limits，保留 retiring 或
retired 原件；没有给零 usage 或空路径额外的身份资格。任何写入、sync、观察、
Close、unmount、unlink、Retire 或返回丢失都保留真实效果，本实例与重开均不重试。
成功的 plain control FD 关闭也要单独检查，不能用 VM 关闭补齐运行时清理证据。

原生夹具额外要求 `MYDOCKER_QUOTA_CHILDLESS_NATIVE=disposable-kvm-quota-childless-v1`
和唯一 `MYDOCKER_QUOTA_CHILDLESS_CASE=positive|busy|usage`；三种 case 必须分别在
独立 fresh VM/filesystem 中运行。正例组合原 birth 到真实 Retire 的完整循环；busy
故意多持原 overlay FD，必须在普通 unmount 的 EBUSY 停止且不 unpin/Retire；usage
故意保留 open-unlinked 数据 FD，必须由真实 allocator 在精确 zero-usage 边界拒绝，
并保留 Retiring、原 project、未改变的限额、4096 字节原 unlinked inode 与
`Q_GETQUOTA` 非零 bytes/inodes 的实际读回；其他错误不能算预期拒绝。负例关闭
故障 FD 后仍不得重试。原有资源上限、显式 VM/boot preflight 和 root 唯一启动约束
不变。本增量不接受 R3 已保留的对象为可清理来源。

本增量的普通验证已在 AutoDL UID/GID 1002、单允许 CPU、`GOMAXPROCS=1`、
`GOFLAGS=-p=1 -mod=readonly`、Go 1.22.2 下完成，没有私有 memory cap。R3 的四包
`internal/storagequota`、`internal/snapshot`、`internal/mount`、`internal/slim` ordinary/race
各 458 顶层、2138 含子例 PASS，无 fail/skip；定向新增链各 11 顶层、71 含子例 PASS，
借用线程 restore 故障定向各 6 顶层、47 含子例 PASS，tagged factory 纯故障各 1 顶层、
7 含子例 PASS。R3 的 vet、tagged compile/vet、20 文件 gofmt 与 driver 均 exit 0，
archive SHA-256 为 `be44c195a410bb8222ec6a6693592b3b70b7fe9b92e987c5526d48ad84fd12ed`。

R4 为补充 journal read/writer Close 与实际重开拒绝，以及 native `ReserveFresh`；
21 文件 gofmt 后，journal ordinary/race 各 4 顶层、8 含子例 PASS，slim 全包
ordinary/race 各 83 顶层、235 含子例 PASS，tagged factory 各 1 顶层、7 含子例 PASS，
均无 fail/skip；vet、tagged compile/vet、driver 全部 exit 0。R4 archive SHA-256 为
`b403e6faddf5713acc6862dfc4817453b43574edef78a7bc3447016055da79c2`。
两轮源与原始输出保留在独立 `verification-childless-autodl-20261030-r3/`、`r4/`。

R1 仅 compile 通过；R2 真实保留了 sync 故障测试未触发的失败，原因是测试注入
旧 `deleteOperations` 不采用的字段，修正为实际 `syncDirectoryFn` 后由 R3 验证，
没有为此改变生产删除语义。另一次 R3 本地准备因引用不存在的复用脚本路径而
在上传前终止，明确为 not-run。以上原件均不覆盖。R5 只加强 tagged usage 夹具的独立原 inode/project/实际 charge
读回，生产 Go 字节与 R4 完全相同；tagged pure 2 顶层、25 含子例 PASS，compile/vet、
gofmt 与 driver 均 exit 0，无 fail/skip，archive SHA-256 为
`6f24b9e685b3015d36017275cbd6b71d55a213135d3128427b879b570020cc80`。
此普通验证阶段没有在本地运行 Go；随后完成的独立原生组件结果见下节，
不包含压力或性能结论。
公开 storage policy、实际 Attempt
创建/删除接线、敌对 workload、Executor E/C 命令树、SCM_RIGHTS/stdio 导出、PTY、
corepipe、任意后代、跨 daemon/boot 恢复仍未闭合；childless 的验证不能扩大为这些
场景的最后引用证明，也不改变完整 M5 尚未通过的状态。

### Childless 完整清理与拒绝边界的原生结果

2026-10-30，合并候选 `cd7236196372dc0fe923f9b5ae416397cc68263c`
（1003 个冻结文件）在三台全新、严格串行的受限 KVM 中完成组件验收。
每台 VM 在上一台正常关闭、原 runner 确认 `Exited/ExitCode=0/Pid=0`、driver
退出且原锁 inode `1337054` 重新取得后才独立启动。每轮 native、保留证据和
实际 driver 均 exit 0；它们分别验证以下行为，而非三次相同的清理成功。

| 场景 | 实际观察 | 运行时清理结论 |
| --- | --- | --- |
| positive | 原 child 正常退出并唯一 reap、原 FD 关闭，八个 owner 阶段完成；正常卸载 overlay/unpin，删除 work/upper/parent，allocator 为 `retired`，原 project GET 的八个数值均为 0 | 完成此固定 childless 原件链 |
| busy | 原挂载正常卸载返回 `EBUSY`；owner 停在第四个 `cleanup-prepared`，allocator 保持 `directories_prepared`，未执行 unpin/delete/Retire | 按预期拒绝；残留随 VM 销毁 |
| usage | 正常卸载/unpin/delete 后，原未链接文件 FD 为 nlink 0、size 4096、blocks 8；同 project 8192 实际 charge 为 8192 bytes/2 inodes，限额仍为 16384 quota blocks/128 inodes，精确零占用门拒绝退役，allocator 保持 `retiring` | 按预期拒绝；残留随 VM 销毁 |

usage 故障 FD 在拒绝后关闭，最终独立 GET 的占用变成零，但硬限额仍保留，
没有再次调用 cleanup/Retire，也没有 `namespace-retired`。该后读零值不能替代
原失败边界或将此负例改记为运行时清理成功。

三轮均实际核验六个资源阶段和十个串行镜像 helper；每个阶段保持四个原始
O_DIRECT 镜像 FD。runner 为 1 CPU、1536 MiB、swap 0、128 pids，guest 为
1 vCPU/1024 MiB，helper 为 0.5 CPU/256 MiB/swap 0/32 pids；宿主整盘读写各
10 MiB/s、256 IOPS，没有超限后的预算提升、强制杀机或故障自动重跑。
证据、UUID/boot、原始 archive 和独立复核摘要见
[本轮验收记录](../m5-reacceptance-20261023.md#childless-quota-r1三台串行原生组件通过)。
现有默认关闭 opt-in 保持不变。这些结果不授予活 init/常驻 E 的最后引用资格，
不开放公共 storage admission，也不证明任意命令树、外部 FD、重启恢复或完整 M5。

### 固定 persistent E/A/C 与 quota 的同 owner 生命周期（私有实现，原生默认关闭）

`quota-executor-native` 是 tagged fixture 的真实调用者；普通构建和公共
`RuntimeConfig` 不选择它。外部控制器自己持有原 PID1 clone-time pidfd、唯一 wait、
显式 stdin/stdout/stderr 管道、原 cgroup 和 namespace pin。PID1 先通过
`StartExecutorSession` 启动并收到实际 E ready，随后保持同一 session：外部 owner
在其 mount namespace 内创建 fresh v5 source，准备固定 rootfs，再允许 E→A→C
出生。C 使用受验证的同一 shim，只接受固定 `w` 操作，向
`/workspace/data/quota-fixed-command` 创建 4096 字节文件、fsync、原 FD 读回并 Close。
外部 owner 随后借原 namespace 独立核验文件类型、inode、普通/unique mount ID、
UID/GID、project ID、完整内容与 EOF；原生 caller 另保存原 project 的实际 Q_GETQUOTA
字节、同一 hard limits 和非零 charge。这里没有任意 argv、路径或任意清理回调。

新 `fixed-command-owner/` 是独立 schema-v1 私有 journal，固定顺序为 birth、
overlay-created、rootfs-prepared、rootfs-ready、command-started、command-written、
cleanup-prepared、admission-frozen、process-closed、overlay-unmounted、unpin-prepared、
namespace-released、quota-retired。记录仍位于独立 plain ext4 控制卷；它不会替换
旧 childless journal，也不会给活 PID1 复用 childless 资格。任何 response loss、
临时 FD Close、读回、restore、持久化或 wait 不确定均封闭该 instance 的下一步；
reopen 只保留原件，不重建 process owner、不重新放行 C、不重挂或自动清理。

固定 `fixed-command-rootfs-v1` metadata 是单独 schema-v1 intent/ready：先持久记录
原 v2 namespace exposure/completion、原 overlay 身份及目标，再由真实
BorrowedMountSession.WithRoot 内的原 FD 创建 `data`（0700、65532:65532），最后把
原 root 改为 0755。前后完整 private mountinfo、同对象身份、继承 project 属性及
所有临时 Close/restore 成功才发布 ready。旧 v2 completion 的 0700 原字节不改；
旧 childless/namespace 删除仍仅接受旧 0700 layout。新 namespace release/delete
schema-v2 必须携带并核对独立 metadata，才选择
`namespace_runtime_rootfs_external_controls_v1` 的 0755 upper；原 quota epoch、
project、出生 inode/generation 和 work 0700 约束不变。旧 v1 删除仍按原规则读取，
新 v2 部分前缀也只读保留，不迁移或恢复效果权限。

清理先从实际 E 获得不可逆 FreezeAdmission ACK，再冻结该原 pin 的新 borrow。
原 C 正常退出后逐个观察终态/EOF，A 回收 C、E 回收 A、PID1 回收 E；外部控制器
保留 PID1 zombie 至原 terminal 复核，再唯一 reap、关闭原 pidfd/进程句柄和三条管道。
PID1 stderr 只接受有界完整 EOF，保留非空/读取失败原文，不能用 Close 成功替代排空。
随后只借原 root 普通卸载原 overlay，关闭 aliases/root/namespace helpers 并完成线程
restore，普通 unpin 后才由同调用期 lease 进入 Snapshot 逆序删除与真实 Manager.Retire。
这个顺序不循环依赖 Retired 来允许进程 reap；空 cgroup 只是额外检查。

当前能力仅覆盖同进程、同 boot、固定无后代程序和受信控制器，尚无公共 storage
admission、managed OCI receipt 接线、Workspace quota、任意命令树/PTY 导出闭合或
跨 daemon/boot 恢复证明。`M5Complete` 与 general-reference-release 仍为 false。
普通验证已完成，原生验证尚未运行；本节不能作为原生或完整 M5 验收通过声明。

首次普通验证发现 generic Snapshot 原件门仍只接受 upper0700；该失败已保留，不能
仅靠外部 owner journal 放宽旧路径。固定 metadata 现在还经过真实
`WithQuotaNamespaceFixedRootfs` 同步调用门：在 Snapshot 原 creator 锁内消费该实例
刚出生的 namespace completion，先写独立 `namespace-rootfs-intent.json`，才调用
owner 的真实 borrowed-session action；原 inode/labels/quota、全部临时 Close、
ready 持久化读回成功后，才恢复该同实例的一次 cleanup 资格。两个控制记录各用
独立 schema1；`namespace-rootfs-ready.json` 与外部 owner metadata 必须逐值相等，
新 refs2 才能删除。partial intent 的只读发现允许固定的 upper0700/0755 两种部分
状态，parent/work仍0700且全部原 inode/UID/GID/epoch/project不变；它没有完成
metadata或cleanup资格，reopen及原方法重试均拒绝。旧无metadata记录的v5依旧固定
0700；旧refs1不能接管新增metadata的源。

固定文件观察不把 `st_dev` 与 overlay 根目录或原 upper ext4 的 device 混同。
精确 [Ubuntu 6.8.0-138.138 `ovl_map_dev_ino` 与 `ovl_getattr`](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/tree/fs/overlayfs/inode.c?h=Ubuntu-6.8.0-138.138#n98)
在不同底层文件系统且 `xino=off` 时，为普通文件返回每层的匿名 pseudo device，
而目录仍返回 overlay device。新 observer 保留实际非零 device，并要求原 FD 前后
与重新打开的同名 FD 全部一致；原 overlay statfs、普通/unique mount ID、project、
固定内容及完整 EOF 仍为独立必需条件，原 quota epoch/source 身份不变。

同实例 metadata 出生在首次依赖原件观察前即被消费；原件读取或其临时 Close 的
响应丢失，即使后来恢复可读也不能重新进入 action 或旧 layout 删除。一个有效但
错误匹配的同 key 请求也只会保守封闭该窗口，不授予清理权限。PID1 正常终态还
要求原 PID 与 UID0，随后才允许唯一 consuming wait。

本增量普通验证在 AutoDL UID/GID1002、单允许 CPU、Go1.22.2、GOMAXPROCS1、
`GOFLAGS=-p=1 -mod=readonly`、私有短 TMPDIR、Go 子进程 umask022 下进行，没有
私有 memory cap。R3 的 14 项检查均 exit0：四包 slim/snapshot/mount/storagequota
ordinary/race 各 480 顶层、2359 含子例 PASS；新增定向 19 顶层、214 含子例 PASS；
tagged charge 1 顶层、14 含子例 PASS，tagged fixture ordinary/race 各 37 顶层、
135 含子例 PASS；vet、tagged vet/compile、两个 CGO=0 静态构建及全仓 compile-only
全部通过，没有 fail/skip。R3 archive SHA-256 为
`0d6cb40d30a6f6a744934efd3d54908a6029578e5a13a42d7401fd3c9eab7ceb`。

R4 仅补首个原件读取 unknown 的不可逆门、PID1 terminal PID/UID0、原生入口参数
拒绝与相应反例；9 项检查均 exit0。定向 ordinary/race 各 8 顶层、62 含子例 PASS，
tagged fixture ordinary/race 各 38 顶层、146 含子例 PASS，vet/tagged compile/vet
全部通过，没有 fail/skip；archive SHA-256 为
`c424d4d05b0b0825d9992f0ec0f1a04682a83cdf9bd5dca975d5d219f4d5c49a`。
此阶段 Go 原件与 R4 格式化输出逐文件一致；未在本地运行 Go 或 native。

R1 实际失败保留了旧 Snapshot0700 门拒绝新 metadata，以及测试未先释放原 flock
就重开的错误；R2 实际失败保留了 stable recovery digest 尚未接入两种新记录名的
遗漏。修复均由新目录 R3/R4 验证，未覆盖失败或放宽旧协议。四轮原件分别位于
`verification-fixed-quota-autodl-20261030-r1/` 至 `r4/`。本片没有压力、benchmark、
性能结论或公开 storage admission；默认关闭原生 fixture 必须在另一个明确资源
上限的一次性 VM 内运行并独立核对原始结果，才能声称该固定场景原生通过。

原生准备期还核对了 pin 与真实 shim payload 的 cgroup 命名：历史私有 pin intent v1
按原 ID 的十六进制编码，实际 runtime 强制 SHA-256(ID)。固定 E/C caller 因此仅
出生独立 intent v2，并与真实 `WorkloadBootstrapPayload.Validate` 的两个散列叶名
精确一致；旧 v1 的命名和读取原字节不改，固定 owner 不接受 v1。两版本都只允许
新根出生，同键重开不能转版本或恢复 borrow；这不改变外层 pin record schema1，
也没有公共 receipt/FileStore migration。版本与完整 intent 参与原记录 checksum。

R5 只验证上述真实 caller 命名修正：8 项检查全部 exit0，定向 5 顶层、30 含子例
PASS，完整 slim ordinary/race 各 94 顶层、335 含子例 PASS，vet 与三个真实调用包
的 rootful-tag compile/vet 均通过，无 fail/skip；环境沿用 R3/R4 单 CPU 约定。
archive SHA-256 为 `02c755274101d24bafa3a10674d56b469567488d19d8437e143e0739b6ca80f0`，
原件位于 `verification-fixed-quota-autodl-20261030-r5/`。该轮五个 Go 文件采用远端
格式化后的精确字节，其他 Go 仍等于已验证 R4 输出；所有旧失败与 R3/R4 原件保留。
原生仍未运行，不能将编译或普通测试当作实际 quota/E/C 生命周期验收。


## 固定 E/C quota R1：sealed input 共享游标修复

`3da8778d` 的固定 E/C quota fresh VM R1 在真实 PID1 出生后、E/source/pin 出生前失败。
最早原件为 factory stderr `quota executor: quota native original input digest differs`；
未进入 reservation、overlay 或 C 写入。factory 的原 pidfd 已回收/关闭，但 fixture 的
整体清理被保守拒绝，本轮 native、retain 与宿主 driver 均保留失败，不能升级为通过。

原因是同一个密封 memfd 的 open-file description 在 producer 写完后停留于 EOF；
`ExtraFiles` 继承相同游标，而旧 quota reader 使用当前位置的 `ReadAll`，读到空字节。
修复限定于 tagged quota fixture：改为 offset 0 的 `ReadAt` 有界读取，不通过 `Seek`
修改共享游标；保留 512 KiB 上限、完整 digest、规范 JSON/版本和 release-only case。
读取前要求原 anonymous regular fd、0600、UID 0、nlink 0、完整不可执行 seal 集合，
读取后核对原 inode/device/mode/UID/GID/nlink/size。每条路径只关闭一次原 FD；短读、
属性变化或 Close 未知都丢弃结果，不能启动 E。生产 admission、旧 profile/schema 与
已封存 R1 输入不变。

普通验证将真实匿名 memfd 的 EOF/任意共享游标回归与 root-only 原件验证区分开；
非特权环境只能用自己的真实 UID 验证底层读取，绝不把 UID 1002 假装成 root。
缺少不可执行 memfd seal 的内核须明确记录完整 producer 用例 skip；读取 offset 的
低层实际 memfd 回归与注入 owner/type/seals/短读/Close 反例仍独立运行。
修复后的 root PID1 全链及后续 native R2 尚未运行，需新的合并候选和 fresh VM。


2026-10-30 的 AutoDL 独立普通验证已完成：Go 1.22.2、UID/GID 1002、实际单 CPU、
`GOMAXPROCS=1`、`GOFLAGS=-p=1 -mod=readonly`、私有短 TMPDIR，未设额外独立内存上限。
9 项命令全部退出 0，包括 remote gofmt、定向 tagged ordinary/race、slim 全包 ordinary/race、
vet、三个调用方包的 tagged compile-only/vet。定向 ordinary/race 各 35 pass、3 skip；
三个 skip 都是实际内核对 `MFD_NOEXEC_SEAL` 返回 `invalid argument`，不声称完整
producer 或 root-only PID1 被普通环境验证。真实四 seal memfd+dup 的 EOF/0/1/中间/超过
文件尾游标回归实际通过；slim 全包 ordinary/race 各 398 pass、101 顶层、无 skip/fail。
未在本地执行 Go、未运行新 native；原 R1 失败保持不变。

原件保存在 `m5-quota-sealed-offset/verification-quota-input-autodl-20261030-r1/`，
1112 文件输入 freeze SHA-256
`3b09774656bdc86ea36f1feb7bf4310845a789797eab21851e676e8e50ae3cee`；
远端结果 archive SHA-256
`7a8c0e14fdf5391dbc3d59f5f7f42001cae4c6151e30492c066ca0cf79c69b96`，
54 份结果逐 hash/status/JSON 计数核对。所有最终 Go 与该轮远端格式化后的实际测试字节一致；
验证后仅追加本文结果说明。


## 固定 quota R2：外部借用线程的 proc FD 解析

R2 的 sealed-input 修复已越过真实 PID1 启动门，E ready、原 pin 的
birth/private/borrow-open 和 project 8192 均已建立。七份部分 Snapshot controls 中包含
namespace-prepared v2，尚无 complete；实际错误为
`verify borrowed overlay proc source interface: no such file or directory`。
C 未出生，owner 仅有 birth，引用保留为 Unknown；native/retain/driver/supervisor 均失败，
正常 VM 关闭不构成 runtime 清理成功。原 R2 输入及所有失败证据保持不变。

根因由精确 Ubuntu `Ubuntu-6.8.0-138.138` 源与原件共同确定：PID1 先在自身 namespace
挂载 proc，再启动 E；外部 borrowed helper 只加入 mount namespace，未加入其 PID
namespace。原 prepared 记录的 helper TID 2438 在该 proc superblock 的 PID namespace
中没有 PID，`fs/proc/thread_self.c:15–21` 因而直接返回 ENOENT。
`fs/proc/root.c:252` 将 proc mount 绑定到挂载者的 active PID namespace。
[thread_self.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/fs/proc/thread_self.c?h=Ubuntu-6.8.0-138.138)
和 [root.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/fs/proc/root.c?h=Ubuntu-6.8.0-138.138)
是本次依据；不是通过忽略 proc 校验恢复运行。

`MountQuotaNamespace` 现在实际消费 `BorrowedMountSession.WithProcFDPaths`：只在已
LockOSThread、成功 unshare CLONE_FS 的 disposable helper 上，复核其早已持有的原
proc task FD、真实 TID/start、原 proc fd-directory 和所有源/目标目录 FD。为本次
syscall 创建 CLOEXEC 私有副本，并逐个通过原 task 的固定 fd magic link 复核身份；
随后仅把该线程 cwd 临时切到原 task 目录，用固定 `fd/N` 相对名字执行一次 mount。
没有新 proc mount、没有 host path fallback，也不把 host proc 暴露给 E/C。
回调不得 fork、重入 session 或把路径作为可持久恢复的权能。

每条错误、panic 和取消路径均先尝试恢复并实核原 namespace root/cwd，再按逆序消费
全部私有 FD。恢复、临时 Close、原 task/FD 身份或回调不确定会永久封闭 session；
即使调用方吞掉内层错误，外层 borrow 也失败。ReadMountInfo/Observe 和 source
completion 都发生在恢复完成之后；原 namespace 退出线程仍被丢弃，不归还 Go 线程池。

精确内核 [overlayfs/params.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/fs/overlayfs/params.c?h=Ubuntu-6.8.0-138.138)
通过 `kern_path(..., LOOKUP_FOLLOW)` 解析源，并保留传入字符串供 mountinfo 显示；
[namei.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/fs/namei.c?h=Ubuntu-6.8.0-138.138)
的 AT_FDCWD 相对查找以当前 fs_struct.cwd 为起点。因此新 mountinfo 必须逐字匹配
本次 resolver 生成的不同 `fd/N` 原串。现 v2 record 本就保存实际完整 mountinfo，
不约定 pathname 类别，不按其字符串重开来源；本次不升级 schema 或迁移旧记录。
旧绝对 proc 行仍是原历史事实，不能据此获得新的 source authority。新原生 verifier
需要绑定新 relative 行并拒绝任意相对路径，不能修改已封 R2 谓词。

当前新增 ordinary faults 覆盖临时读取/Close、源与 task 更换、cwd restore、回调
错误/panic、session 重入、取消和拒绝第二次 effect；原生复验尚未运行。


本次普通验证在 AutoDL UID/GID 1002、单允许 CPU、`GOMAXPROCS=1`、
`GOFLAGS=-p=1 -mod=readonly`、私有 TMPDIR 和 Go 子进程 umask 022 下执行；
该环境没有独立私有 memory cap。本地未执行 Go、namespace 或 mount 测试。
R1 的 9 项命令全为实际 exit 0：定向 ordinary/race 各 50 pass，相关四包
ordinary/race 各 1749 pass。随后自审补齐最初 `session.verify` 中临时 Close
不确定也必须黏住的入口：先验证原线程，再安装失效状态，再进行任何会开临时 FD 的观察。
R1 原件保持，最终 R2 重新执行同一完整相关矩阵，9 项命令仍全部 exit 0：

- `gofmt -w` 与 `go version`；仅远端格式化，再取回实际测试字节。
- isolation/mount 的 `^TestBorrowedFDPaths|^TestQuotaNamespaceMount` ordinary/race
  各 55 pass、8 顶层；包括 27 个失效场景，以及真实只读 proc task/FD 链检查和
  普通文件伪造 proc stat 的拒绝。只读 Linux backend 测试不调用 setns、unshare、
  fchdir 或 mount。
- isolation/mount/snapshot/slim 全相关 ordinary/race 各 1754 pass、451 顶层，
  无 fail/skip；涵盖 source 不写 complete、同 key 不重开、owner teardown 失效后
  不重试及 namespace cleanup 不继续 Retire 的既有实际调用方回归。
- 上述四包 `go vet`；slim、mydocker-shim 和 executor-apparmor tagged caller 的
  `-tags=mydocker_rootful -run ^$` 编译与 tagged vet，均 exit 0。

原件位于 `m5-quota-proc-resolver/verification-quota-proc-autodl-20261030-r{1,2}/`。
R1/R2 archive SHA-256 分别为
`080e29d6303c0296b99b5c5312bd4869fb120323142030e4d60f15d396353fc8`、
`6879342d8e4d4c42fdb4aec5373430966f857c59b4e1648489205389a61137ba`；
57+58 份 raw 逐 hash、status、JSON run/terminal 和 package 完成事件核对。
最终全部 1050 个 Go 文件与 R2 远端格式化后的原字节相同；验证后仅追加本文结果。
新原生 verifier 草案同时收紧 driver 与独立 component 的两个谓词，只接受实际
mountinfo 中三个不同的规范 `fd/N`（N 从 3 到 INT_MAX）；64 项 pure mocks 通过。
草案首轮因漏拷两个既有 module 输入而失败的原件单独保留，补齐原字节后通过。
草案默认禁用，待主审绑定新合并候选；旧 native R2 仍失败，修复后的原生效果尚未验证。

### Fixed quota R3 的 pipe 关闭字段修复

`da34339e` 的 fresh R3 已实际完成 namespace 内 overlay、rootfs metadata、
C 的 4096 字节写入及原 FD 读回；原 project 保持 16 MiB/128 inode hard limits，
实际 charge 为 20480 字节、5 inode。owner 原件停在 `admission-frozen`，pin 已冻结；
PID1 stderr 为 `quota executor: fixed executor complete normal closure missing`。
本轮失败且正常关闭 VM；没有 process-closed、normal unmount、unpin、删除或 Retire 证明。

根因是 quota 的 pipe-only 检查错误要求 `TerminalOriginalsClosed=true`。
真实 `ExecutorSession.Close` 只在持有可选 terminal owner 且其所有原 FD 关闭成功时
才设置该字段；nil `TerminalView` 的 pipe session 正确保持 false。现在 quota 的
全部阶段严格要求 nil/false 配对，拒绝伪造的 terminal Close；其余 E/A/C 原 wait、
原 FD、控制与输出 EOF 条件不变。实际 Close 的末尾原件处理提取为私有函数，普通
测试用真实普通 FD 验证 pipe、terminal 和关闭错误，未启动进程或 namespace。

PID1 原有失败发生在发送 closed 帧之前，因此 R3 外部只保留上一 frozen session；
不能把这份旧快照当作最后 E/A/C 状态。新 caller 在错误退出前，经原控制管道保留
有界 `failed` 帧及实际 session snapshot。外部仅保留正确 incarnation 的 canonical
诊断帧，始终拒绝该响应、黏住 Unknown，且不更新最后 accepted session。诊断保存
不是 cleanup 或恢复权限；旧 R3 原件不修改。新 native 验证仍需独立 fresh VM。

本次普通 R1 在 AutoDL UID/GID 1002、单允许 CPU、`GOMAXPROCS=1`、
`GOFLAGS=-p=1 -mod=readonly`、私有 TMPDIR、Go 子进程 umask 022 下完成；
环境没有独立私有 memory cap。本地未执行 Go 或原生验证。9 项命令实际 exit 0：

- 远端 `gofmt -w` 七个 Go 文件及 `go version`。
- slim/shim 的 `^TestQuotaFixed|^TestFixedCommandTeardown|^TestExecutorSessionClose`
  ordinary/race 各 106 pass、13 顶层、无 skip。
- slim/shim 全包 ordinary/race 各 1508 pass、366 顶层、6 个既有 skip。
  这些 skip 均因 AutoDL 内核缺少 non-executable/executable-mode memfd seals，
  返回 `invalid argument`；没有修改所有权或 seal 校验来绕过它们。
- 两包 `go vet`，以及 slim、mydocker-shim、executor-apparmor caller 的
  `-tags=mydocker_rootful -run ^$` 空编译与 tagged vet，全部通过；无 native body 执行。

原件为 `m5-quota-pipe-close/verification-quota-pipe-autodl-20261030-r1/`，
archive SHA-256 `06ca116d8e698d5388b62beaad5cbb0a7ddd9c2d9f7556aca6c19d0f87c3d295`；
58 份 raw、9 个实际命令的 status/JSON events/package terminal 逐 hash 核对。
全部 1068 个 Go 文件等于远端格式化后的实际测试字节；验证后仅追加文档结果。
外部 R4 verifier-only 草案的 65 个 pure mocks 通过，严格要求 pipe nil/false、
拒绝 terminal 伪造及 failed 帧；未冻结新 native 候选或启动 VM。
这些结果仅验证 fixed quota 组件合同修复；真实 native closed/Retire 仍需 fresh R4。

### Fixed quota R4：完整受信 E/A/C 组件闭合及独立校验

候选 `c74b6eb36dbe4070a6b4bafd5097eba091ab3526` 的 fresh VM
`e3040309-d57e-4ce6-bdf2-daebef4432e7`、boot
`39013e41-f6aa-430e-99d7-64dadd8d45cc` 已实际完成 native 和 retain，二者 exit 0。
1141 个源文件在 guest 前后一致；1 CPU、1536 MiB、swap 0、128 pids、原块设备双向
10 MiB/s 和 256 IOPS 的低负载上限不变。原 VM 正常关闭由 root 独立复核。

实际原件包含 13 条 owner、9 条 pin 和 13 份 snapshot 控制记录。受信 E 存活期间
创建 namespace 内 overlay，准备 root 0755 与固定 data UID/GID 65532；C 经原 FD
写入、读回并关闭 4096 字节文件。原 project 的 16 MiB/128 inode hard limits 保持，
写后实际 charge 为 20480 字节、5 inode。随后按原件完成 admission freeze、C/A/E
终态与原 FD/EOF、PID1 唯一 wait/Close、正常 overlay unmount、namespace 引用释放、
unpin、原目录删除和真实 allocator Retire。最终 Q_GET 原始 72 字节中八个 uint64
字段均为零，valid=63；不是由空 cgroup 或 VM 销毁代替释放证明。

原 driver 和 supervisor 均 exit 1，原因是离线 verifier 的两个错误；原失败状态及
缺失的 `result.json` 保持不变：

- `CommandAnchorIdentity.PIDNamespace` 记录 adopt 调用方的 PID namespace。
  外部控制者观察 PID1 的值为 4026531836；真实 PID1 内采用 E 的原 anchor 值为
  4026532275。旧谓词错误要求二者相等。独立校验把内层原 anchor 与 E 的实际
  final snapshot 相连，要求 ParentPID=1、ParentStart=外层原 PID1 StartTicks=13844
  及相同 boot；外层 identity 另与 factory 原件和实际 controller proc 观测相连。
  不能从 E final snapshot 自行推导目标 PID1 身份。
- 带固定 rootfs metadata 的删除记录及 references 都是版本 2，既有生产
  `validateNamespaceDelete` 要求两者相等。旧谓词仍要求 childless 删除版本 1。
  独立谓词只接受实际 runtime-rootfs 版本 2，未放宽旧版本合同。

独立审计仅替换这两处谓词，完整重放原 `verify()` 的资源、来源、AppArmor、
生命周期、模块和关闭检查；拦截最后发布动作，不执行 subprocess 或重跑 native。
全部检查通过；基于真实成功原件的 28 个负例全部拒绝，包括 outer/inner namespace
交换、ParentStart/Boot 更换、伪 terminal Close、删除版本 0/1/3，以及八个 Q_GET
字段分别非零。两份 archive 的 226/297 个普通文件逐 hash 核验，共同文件全字节相同。
早期 archive 尚无最终 retention/GET，因此其相同 native JSON 与后期实际控制原件
共同校验，不补造早期观测。审计前后的 3785 个原输入及运行文件保持不变。

原目录为 `m5-fixed-quota-r4-freeze/acceptance-fixed-quota-low-impact-20261030-r4/`；
`after-retain.tar.gz` SHA-256
`6999bfba0c0a73f25283e4bb4ea7657afc9b4652991e5214e646a2a670e13144`。
独立目录 `m5-fixed-quota-r4-freeze/independent-r4-verifier-audit/` 的 summary SHA-256
`568172b1e7c32550b27f04fa586e48ea1ae0ec85f92c170826c8f37caa98895b`，
manifest `8acb8e9152a677c07b67748a29690ad3ce90d1082148d47f22fbc1da6921db30`；
root 在 `root-independent-r4-review/` 独立重放得到逐字相同 summary。
root 关闭复核 SHA-256 为
`1f914f45c3dc82b6ea788e9b7bcd5b0e766ff89bd62e8f4974a5dd00c3b74461`。

因此受信固定 E/A/C quota 组件取得独立通过结论；原 driver gate 仍失败。
这不证明一般敌对命令树的全域引用闭合，不开放公共 storage admission，不具备
actor 丢失后的 v5 激活能力，也不代表完整 M5 通过。本次仅记录已有实测与纯校验，
没有重复 Go、VM 或原生测试。


### Filesystem actor Bundle transport and independent receipt

The private `ExecutorBundleRequest` carries the full original phase receipts
and canonical OCI process defaults. `ExecutorBundleResult` returns the actual
Builder publication and exact final RuntimeConfig bytes, each with its own
transport SHA-256. The actor producer uses its original runtime-artifact paths;
the daemon compares complete typed intent and sends those exact bytes back for
finalization. Newborn intent also retains the original Sandbox DNS list in its
canonical birth digest. This does not turn a serialized path or receipt into an
FD capability or change the existing public quota rejection.

`bundle.ExecutorReceipt` uses the existing independent filesystem Bundle
receipt vocabulary and complete-component digest. It does not append actor
incarnation attributes or add a host mount catalog entry. Namespace Snapshot,
Overlay, Pin and process receipts remain distinct original stage evidence.
The private actor journal is fresh-only; an earlier actor cannot be activated
by reopening these request/result bytes, including empty-DNS legacy input.

Ordinary AutoDL verification `verification-storage-actor-autodl-20261030-r7`
ran gofmt, Go version, targeted ordinary/race and vet: all five commands and the
driver exited zero; ordinary and race each recorded 215 passing test events,
no failures or skips. The full producer/client WIP was compiled in that source
snapshot; this commit exports only the shared transport and receipt slice for
the concrete ongoing actor and engine implementation. R5's incorrect closed-FD
test assertion and R6's bootstrap-consumer omission/operator-fixture failure
remain in their original raw evidence. R7 audit SHA-256 is
`12063093bac5567b77b4d4c437f4e9f4506124a9983555c2ea7e484d4fa02719`.
No local Go, namespace, mount, quota effect or native acceptance ran here;
server finalization, runtime/Workspace integration and symmetric cleanup are
still required before public admission can be enabled.


### Actor Bundle Workspace birth join

The private Bundle transport requires the exact Workspace presence, ID, mode,
fixed target, Sandbox/Container/Attempt scope, original create fingerprint and
leased UID/GID from the immutable newborn request. A separately valid foreign
Workspace binding cannot add or replace the original intent. The actual actor
producer still rejects Workspace until its quota SourceAuthority and lifecycle
are connected; this wire check does not grant source or mount authority.

AutoDL R10 targeted ordinary/race each recorded 257 passing test events with no
skips or failures across provider/slim/snapshot/bundle, including ten Workspace
join counterexamples. Gofmt, vet, tagged compile-only and the driver also exited
zero (six commands total). This slice's two Go files match the tested formatted
bytes. R8's fingerprint test compile error remains preserved; R9 was not run
after a constructor phase-gate omission was found during review. R10 raw audit
SHA-256 is `cf20689373452110caae9d28ea1e5c32e3c1b14379476b59b115ddc11b9f11a8`.
No local Go or native operation was run.


### Filesystem actor development: original newborn and staged source

The in-progress `slim/storage_actor_*` path separates the original newborn
process receipt from final runtime readiness. Its private journal version 1
binds one actor incarnation, boot/process/executable original and the one
filesystem-wide allocator original. Opening an existing journal cannot activate
its history. Every read, persistence or descriptor-close ambiguity permanently
fences this actor instance. Records retain their original create reference;
later operation requests cannot overwrite that fingerprint.

The actual newborn factory uses clone-time pidfd and the original cgroup FD,
then joins the three retained Sandbox namespace FDs and acknowledges a new
private mount/PID context before storage creation. Pre-finalization cancellation
uses the original pipe exchange, terminal WNOWAIT observation, consuming wait
and explicit EOF/descriptor closes; it cannot stand in for quota retirement.
The separate pin intent version 3 requires the concrete same-instance actor
owner. Existing pin versions 1/2 keep their canonical bytes and cannot gain actor
authority through additional metadata or reopening.

`QuotaNamespaceSource.PreparationCheckpoint` observes the actual fresh v5 source
only inside its synchronous creator callback. The actor continuation retains
that callback and its original FDs between Snapshot and Overlay requests. A
request cancellation ends only the transport wait, while the original
continuation remains. The following typed Overlay request must consume the
exact prepared receipt. The actual `MountQuotaNamespace` consumer runs through
the original pin; completion follows creator/session restoration and every
temporary close. Checkpoint read uncertainty consumes source effect admission,
and neither checkpoint bytes nor FD path strings support reconstruction.

The client authenticates the exact root actor with socket peer credentials and
one retained communication-lifetime pidfd, joining boot/start/PID namespace and
static executable before and after the response. Canonical response framing,
nonce, full requested owner/birth/phase and component digest are all checked.
Socket or pidfd close failure discards the response. Authentication does not
reconstruct any actor-owned child wait, pin or source capability.

The same-shim actor now has concrete server routes for original newborn,
namespace checkpoints, pin, Snapshot, Overlay and full Builder output. Namespace
observation duplicates the original clone pidfd without acquiring wait ownership.
`ConfirmCgroup` verifies the gated original child and complete current cgroup
inventory; it never moves a numeric PID. Source reservation records the original
filesystem Manager before `ReserveFresh`, so missing responses cannot be repaired
by finding an allocation later. The filesystem acquisition slot covers only the
incomplete creator callback, not all active Attempts. Changed receipt requests
cannot enter these effects; matched original observation or Close uncertainty
permanently fences that Attempt.

Same-actor read-only lookup and receipt replay also verify the retained journal's
whole current prefix; an in-memory receipt cannot bypass a missing or uncertain
history inode. Operator configuration and client-origin readers reopen the named
file with nonblocking/no-follow flags and compare its full mount/inode identity
with the held original before publishing, including the temporary Close result.

Bundle Workspace input must match the original birth intent, including exact
presence, Workspace ID/mode, scope, create fingerprint and UID/GID. This is a
transport join, not quota SourceAuthority; the actual producer still refuses
Workspace until its independent quota owner and policy proof are connected.

This work is not yet a production admission path: actual final root owner,
AppArmor finalization, symmetric pending source cancellation, runtime/Workspace
handling and complete engine integration remain under implementation. The
existing public quota rejection and historical recovery contracts remain.
No new native, stress or performance qualification follows from this work.

The actor journal admits only its real global constructor sequence: `actor-born`
at index zero and `actor-configuration` at index one. Global service/transport
unknown records preserve the actual frontier and irreversibly fence later
publication. Per-Attempt records cannot impersonate those global phases. R9
was prepared but never run after static review found that the former nil-scope
allowlist would reject the constructor's real configuration record. R10 keeps
that preparation and tests the complete constructor sequence and unknown fence.

AutoDL R10 is ordinary correctness validation of these actual callable paths,
with native syscalls injected where required: six commands and the driver
exited zero; targeted ordinary/race each produced 257 passing test events and
zero skips/failures. The 1208-file input and all 44 changed Go files were frozen,
then formatted on the remote single CPU; all changed files were pulled back
only after matching their frozen local originals. Eighty raw files and the
pre/post source maps were independently hashed. The result archive SHA-256 is
`24c5494327e9f189c0ef4b0cbec5a6ae13f72dbe4e74788135523d614d109ec2`;
the independent audit SHA-256 is
`cf20689373452110caae9d28ea1e5c32e3c1b14379476b59b115ddc11b9f11a8`.
This verifies the stage machinery and its fault boundaries, not an actual
privileged actor deployment, source mount or complete public lifecycle.

### 显式全新节点初始化（私有 Executor 接线）

`mydocker-shim initialize-storage-node <absolute-operator-config> <sha256>` 是同一
既有 shim 程序的管理员角色；它不由 daemon 启动、Create 或任何 Attempt 自动调用。
配置使用 storage actor 的 canonical、root:root、0600 原配置与固定 hash，执行文件必须
就是配置指定的静态 shim 原件。该角色不启动 actor，也不代表 Executor 公开链已经可用。

操作员先准备专用 ext4 quota 文件系统（根 inode 2、0700、project accounting/enforcement
已开启、根不继承 project），独立控制盘上的 private controller（仅含空 `journal`、`pins`）
以及空 private Bundle/Runtime 根。`SnapshotRoot` 此时必须不存在；quota 文件系统仅允许
空 `lost+found`。初始化成功退出后，操作员才在配置指定位置创建 0700 SnapshotRoot，随后
由 actor 的现有构造器重新验证全套原件。初始化不改变 mount/quota 开关，不删除 recovered
文件，不格式化磁盘，也不创建 Snapshot/Attempt、策略或工作负载。

初始化全程持原 controller flock 和预检时打开的 quota 根目录 FD。配额管理器用
`openat(原目录 FD, ".")` 获取独立的文件描述并加 flock，所有 owner/head 写入都相对于
该描述执行。首次写入前会重新打开配置路径，核对 filesystem UUID、inode/generation、
owner/mode、boot、设备及普通与 unique mount ID。若预检后路径指向了另一个可用的
空卷，初始化会在创建任何元数据前失败。`storagequota.InitializeFreshManager` 在
quota-root flock 内检查全树，只在确认空卷后写入持久 owner/head。已有 owner、head、next、任何数据目录或
未知/部分历史一律拒绝。与原 `InitializeManager` 的 recovery-capable 行为区分，新的
operator 角色不能通过再次调用来修复、恢复或重用首次初始化；响应丢失/Close 失败仍是
未知，不清除任何部分结果。原 `OpenManager` 只打开既有有效原件，不因部署步骤缺失暗中
初始化。成功返回要求原 Manager/config/双 mount identity/空 allocation 历史全部读回，
且所有 FD Close 都成功；它不授予重启后跨 boot 的配额回收权限。

本角色普通证据：独立 AutoDL dispatcher R4 `b29091bb` 的 initializer 定向普通/race
各 40 PASS，storagequota/slim 全包普通/race 各 1731 PASS、0 FAIL；上述九个 Go
文件在 R6 `0f2a091b` 中逐字相同，affected vet 与全仓空编译退出 0。R4 新 engine
测试的编译错误、provider Workspace 夹具失败、R5 事务锁中断以及 R6 的四项 Executor
阶段快照失败分别保留；它们不能被初始化角色通过替代。R4 audit SHA256
`a0679846ad183ba009739e4268a5bf07c4da1d2d1434a0bb75df03b3d5bea05a`，R6 audit
`848eab3932c3cc6a1bc296aa02d36906a21da0a232f4f34c9d1ec6160ffbc96f`。Go 1.22.2、
单 CPU affinity、GOMAXPROCS=1/-p=1、driver077/Go022；未在本机运行 Go，未运行
初始化角色的特权原生行为，也未启动新的 actor 或 VM。

### Actor 最终 root 元数据与 newborn proc 对称关闭（开发中）

`storage-actor-rootfs-v1` 使用独立 `namespace-actor-rootfs-intent/ready.json`，
不改写 v5 的 0700 source completion 或固定命令的 metadata 记录。原 creator 在
同实例的不可逆门内保持 host upper/work 原 FD，先持久 intent，再由原 pin 的
borrowed session 修改原 Overlay root 为 0755。两侧分别读回原 host upper 与
namespace Overlay、project inheritance、实际限额和四个镜像自带 root-protected
control anchors。任何 read、restore、持久化或 Close 未知均拒绝 ready/retry；
重开只读识别这些记录，不重建 creator 或开放旧删除能力。这些元数据本身不能证明
control/oldroot 对 workload 不可达，也不能证明最后引用释放。

新的 newborn 观察使用 private schema 2，保存继承 proc 与新 PID1 proc 的独立
FD identity、完整前后 mountinfo 和原 namespace。PID1 保持两份原目录 FD；正常
取消先卸 scratch，再关闭新 proc 原 FD、普通 `umount`，验证继承 proc 原件及
完整原表恢复，最后关闭继承 FD。任一未知使 same-instance owner 不可重试，
不会把 PID1 退出当作原 proc 已卸载。旧 schema 1 观察只保留历史，不升级为新
cleanup 权能。此段尚未完成 Finalize、可逆 pivot、Workspace 和 runtime 公开接线，
当前代码及普通验证结果不会替代后续 fresh VM 组合验收。


普通首轮 R11 已保留：targeted 的 slim 221 pass、mount 20 pass，Snapshot 新
fixture 25 fail；错误发生在 fixture 将 source UID/GID 改成 0、而原 Fresh 记录仍
为 AutoDL UID/GID 1002 的严格 join。生产 owner 校验未放宽。后续完整 creator
正例、Close 未知及持久化响应丢失三组只在真实 root 的一次性 VM 执行；普通门
仍执行完整 root 事实的值反例、真实临时 JSON 的部分历史读取、mount syscall seam
和实际普通 FD 的 proc/取消故障测试。当前还不能把这些门称为 actor 原生闭合。

回 pivot 的目标固定为原 scratch 的 `rootfs` 裸目录；PID1 在 Overlay 出生前持有
该目录的原 FD 和双 mount identity。新 Overlay 搬到 `/` 后，回 pivot 仍须通过
原 oldroot 下的路径与这份裸目录原件逐字段核验，禁止只凭路径或历史 inode 重开。
这样逆向可恢复原 mount 图后再普通卸 Overlay，无额外 cleanup 根或 self-bind。

R12 在 gofmt 发现一个测试缺少右花括号。R13 已纠正该语法错误，定向测试中 slim 226 项和 mount 20 项通过。snapshot 有 17 项通过、3 个 root-only 场景跳过，`TestQuotaActorRootfsReadsPartialControls` 的 3 个子用例及父用例失败。原因是夹具写出的 JSON 缺少持久格式要求的末尾换行。当前夹具按实际写入格式生成正例，保留缺换行的负例。修正后仍需重跑。

同一个静态 shim 的 `storage-actor <配置绝对路径> <配置 SHA256>` 入口运行文件系统
actor。它通过原 clone 和密封输入启动 `bootstrap-storage-init`，后者在 PID1 的
初始线程完成 Sandbox namespace 加入、重新 exec 及 newborn 确认，再等待原控制管道。
取消在真实 PID1 中卸载 scratch、恢复原 proc 并关闭继承 FD 后确认，外部 owner 仍须
观察 EOF 并完成唯一 wait。actor 停止监听后先等待已接收的连接结束，再处理保留资源。
当前尚未实现公开 Finalize/Start 和带 Workspace 的完整生命周期。

PID1 的可逆 root 准备保留初始 root、Overlay root、被覆盖的裸 scratch 目录、
镜像内受保护的 oldroot 目标和原线程的 proc FD。切根后，把 newborn 在本 PID
namespace 创建的单个私有 proc 挂载通过两份原 FD 移至镜像 /proc。该过程记录
挂载前后完整表，要求其子挂载为空，并读回相同 mount ID 和新的父挂载。
逆向路径在同一原件上恢复 proc 原位置、回 pivot、逐项核对原挂载树。
这些内部操作仍需 Finalize 接入、一次性 VM 验证及完整 /dev、devpts 与 DNS 管理。

actor 的新 root 在该 proc 就位后，要求镜像内 /dev 是同一 Overlay 上的受保护
裸目录。它安装 4 MiB、1024 inode 的私有 tmpfs，读回容量与独立挂载号，再由
同一 PID1 helper 创建六个固定设备和 private-devpts-v1。退出时先检查同一
artifact 的关闭及剩余完整挂载表，依次关闭 devpts/dev 的原 FD、普通卸载、
读回原裸 /dev 和整表，才把 proc 移回并切回旧 root。此段仍待独立 VM 验证。

### 创建回滚时停止资源获取

收到 daemon 已持久化的 rollback 请求后，actor 核对原始出生请求、已确认的
receipt 前缀与 operation。若出生 RPC 尚未到达，actor 登记该身份并拒绝迟到的
出生请求。若 snapshot 回调已准备好、Overlay 尚未获准，原回调核对 checkpoint，
依次关闭原 lower、upper、work 及父目录。若 Overlay 已经获准，回滚等待同一次
回调结束。actor 随后持久化 acquisition-closed 并返回其实际索引和摘要。

在同一 actor 实例中重试时，已关闭的获取过程保留原始 journal 位置。已有的
配额、挂载、namespace pin、进程和其他资源仍各自需要逆序清理。原回调关闭
失败会使该 Attempt 保持未知状态。

执行器清理 RPC 同时携带资源的原始创建 owner 和当前清理 operation。engine 在持有
目标锁时，从同一个 Store View 读取该 operation、原 create 和 Attempt。正常删除要求
Stopped、已成功的原 create 和这个 Attempt 实际采用的 receipt。创建回滚使用活动的
rollback operation 和实际停止获取资源时返回的 actor reference；Init 回执丢失时，前三个
公共 receipt 也据此关联。客户端校验回执的操作摘要和连接 nonce 后才接收缺席观察。

Actor-rootfs retirement uses release version 3. It carries the complete
actor-rootfs ready record together with the original namespace exposure,
overlay completion checksums and independent actor journal checkpoints for
birth, sole PID1 reap and normal unpin. Snapshot compares that ready record to
its durable original before accepting the 0755 upper deletion graph. Existing
release versions retain their original encodings and only admit their own
metadata profiles. An interrupted version-3 deletion is read-only on reopen.
The in-memory creator, frozen pin and live reference lease are required for
filesystem cleanup. Exact completed requests replay their per-resource result
under the same cleanup operation ID and fingerprint.

When a fenced create stops before a Snapshot request, the actor cancels the
original gated PID1, verifies its normal exit and consumes its original handles.
A v3 namespace pin created in that window is frozen and normally unmounted.
If cancellation won registration before any birth, the actor reads the original
Gate and Streams under the configured private runtime root before removing them
in dependency order. These stages have no quota reservation to retire.

Daemon 连接原 actor 时，可通过单独的只读请求核对操作员配置文件的 SHA-256。
actor 复核原 journal 及出生和配置两条记录，并比较内存配置的规范字节；
客户端在已经认证的连接上核对 incarnation、nonce 和配置摘要。

For a fresh v5 source stopped before its mount callback, snapshot release
version 4 binds the real closed callback to its preparation checkpoint and
the creating operation. Its cleanup lease covers PID1 termination and unpin.
The directory graph must still be empty. The creator removes work, upper,
then their parent, and records allocator retirement. Reopening the store
permits inventory of this history. Cleanup requires the same live creator
and the original callback outcome.

Each actor-owned v3 namespace pin has a private ext4 mount rooted at its newly
created attempt directory. The actor clones that directory by its open file
descriptor, applies private propagation and fixed mount flags, and checks the
detached mount and attached name against the same inode and both mount IDs.
The controller's containing ext4 mount must have private propagation.
After the nsfs leaf is normally unmounted, the actor verifies the frozen pin
records, closes the controller descriptor, normally unmounts the ext4 tree
and reads the same records and bare leaf from the original directory. The
actor retains that directory as read-only history for inventory. This sequence
requires private VM integration evidence.

同一 actor 的逐资源检查通过带随机 nonce 的私有 RPC 返回。请求包含完整的
`OwnedReceiptRequest`，回复绑定该请求摘要、原 actor incarnation 和出生记录。对
Gate、Streams 和 Attempt cgroup 等先于 PID1 出生的 receipt，actor 使用完整
OwnerKey 定位仍在内存中的原 Attempt，并逐字段核对原件及其 adoption 状态。

检查从持有的原件重新读取资源。已形成的 PID1 视图经原控制管道读取当前 root、
私有设备和 DNS。Snapshot 在 creator 回调内检查仍打开的原目录，回调关闭后核对当前
staging 树、创建身份及配额状态。清理后的资源需要原关闭或卸载证据及相应的实际读回。
丢失原 actor、替换名称、回调转换中或缺少关闭证据时，检查返回 unknown；此结果
保留资源和所有权供后续核查。

Between Snapshot reservation and Finalize, the create rollback holds the
original acquisition-closed operation. A completed 0700 overlay remains
under its frozen v3 pin. The gated PID1 checks the exact overlay row and
descriptor, closes its proc, scratch and inherited descriptors, and returns
the completion on its original pipe. After both EOFs and the sole wait, the
actor removes the original Bundle, normally unmounts the overlay, restores
the original bare target, removes scratch and proc, and releases the pin.
If the source stopped before its mount callback, the gated PID1 removes
its own scratch and proc and the actor consumes the version-4 release.
A lost stage reply can leave a real source or Bundle ahead of the daemon's
receipt prefix. The same fenced operation settles those originals in order
before releasing their predecessors. Missing creator outcomes, metadata
writes with a lost response, and failed closes retain the unknown frontier.

### Workspace 首次交付前的 project source

`workspace.NewUnattachedQuotaSources` 接受同一 ext4 mount 的独占 FileStore、
已经打开的真实配额管理器和 daemon 状态库。它在已持久化的 Workspace create
下分配单独的 project ID。来源绑定原 Sandbox、Workspace、创建操作和请求指纹，
不依赖某次 Container Attempt。私有来源目录和独立控制目录在该 FileStore
的专用根下创建。原始 root/parent/data 的 UUID、inode/generation 和原始
FS 属性写入控制记录并同步，再将 project 和继承位设在原 data FD 上。
移交给已租用 UID/GID 后，每次检查都重新打开名字和核验配额。

此阶段覆盖的来源从未借出 data FD、挂载或交付给 Attempt。相同原件可以重放
准备；其他进程重新打开非空根或遇到部分操作时保留历史，等待核查。删除须持有
状态库中的原 Deleting revision 和精确 cleanup 操作，并确认该 Workspace 完全
没有 attachment 历史。正常删除只移除原空 data 与 parent，关闭原 FD，回读
物理缺席，再由配额管理器核验零使用量、清除硬限制并持久退役。控制记录用于
审计。带 attachment 的来源仍需要单独的挂载所有权、引用关闭及 recovery
协议；现有公共 WorkspaceStorage 准入继续要求完整的后端。

FileStore v19 允许持久化 quota Workspace 的 v2 source。新增的 `quota_sha256`
覆盖有类型的原 Workspace create、Sandbox、策略与 ext4 project 目录读回，保留
64 位 inode。无配额 Workspace 继续使用 v1。历史 v17/v18 envelope 在首次打开时
迁移；来源、旧 lease hash 与 I/O 陈述保持原值。旧版本中的 v2 source（含正在
回放的 Workspace 响应）会被拒绝。该摘要绑定身份，每次来源观察仍重读目录和配额。

在 `linux/amd64` 上，配置过 Workspace 公共 API 的 daemon 可以通过经认证的既有
actor 创建和删除有配额的 Workspace。operator 的可选 `workspace_root` 是
`quota_root` 的专用直接子目录，与 `snapshot_root` 分开。在一次性的存储初始化
完成后，以 root 创建 0700 空目录，然后启动 actor。原 FileStore 承载无配额
Workspace。创建与删除在 daemon 持有原状态读锁时，通过包含原 Sandbox、Workspace、
operation 和附件清单的 RPC 执行。全局发现读取两份独立库存并验证每一份来源。
目前来源删除只接收未借出的对象。新 actor 重开已占用的私有目录会返回错误。

Bundle 与 PlanPin 可以在 source 锁内短暂检查实际 data FD。EnsurePin 在已持久化的
lease 下取得独立 holder。重试返回原 holder，其他 Attempt 不能同时取得同一来源。
原 actor 在其子进程、挂载、pin 收尾后提交同一绑定的真实读回，来源方关闭 FD 并
持久化结果。删除曾借出的 Workspace 还要求所有历史 lease 的 mount/pin 证明与
原 holder 的闭合记录完全相符，然后对原目录执行有界清理与配额归零读回。

Executor 的独立附件公开操作依次使用原 actor 的 PlanPin、EnsurePin、InspectPin、
EnsureMount、InspectMount、InspectRetainedMount、RemoveMount 和 RemovePin RPC。
daemon 在 Container create 前向认证进程核对后端可用性；没有完整 namespace、
mount 与 holder owner 时拒绝创建。回复绑定本轮 nonce、原 scope 和操作原文的哈希。

daemon 重连仍存活的 actor 时，Workspace 来源所有者重读自己的物理 inventory，
将每一项的完整 project 分配、原目录和最终清理检查点逐个对齐共享 ledger。
其余项目继续由原 snapshot/recovery 边界核验；外来的 Workspace 分配不会因为
scope 相同而被跳过。观察摘要进入同一轮捕获与复读的 actor witness。

Workspace actor 逐份留存历史控制记录的原始 inode、元数据及内容哈希。即使替换文件内容相同，独立观察也会失败。

一次性 KVM 双 ext4 来宾选择 `MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=workspace` 后，
可单独运行 `TestNativePublicQuotaWorkspaceLifecycle`。
它经 UDS 创建具备独立 quota 的 Sandbox 与 Workspace，重启 daemon 并复用原
actor，再通过公开删除核验同一 project 的退休、目录消失与 quota 归零。这个测试
需要和公开 Executor 一样的 guest manifest、原静态 E/OCI、parser 和独占磁盘，
每轮在新的来宾冷启动，单独记录 `workspace-ready.json` 与
`workspace-retired.json`。

未取得 project 的创建回滚会验证原 allocator 账本中没有该创建操作和 owner、原数据父目录缺席，以及已写入的 intent 控制文件。它保存失败创建的清理事实，原始 project 从未分配的情况下无需执行 quota 清零。

Workspace 附件准入在独立 pin 根已实际打开并通过 VerifyPinRoot 的同进程读回后才通过。只开启稳定 source 的 actor 仍可执行独立 Workspace 创建和删除。

公开 OCI Executor 附加 Workspace 时，同一 Attempt 的原 mount namespace 有两个分别持有的私有 nsfs 挂载。actor 的 v3 配额 pin 用于原 overlay，Workspace pin 只服务该 lease。检查完整 host 挂载表时，两行须属于同一 boot、host 与目标 namespace、actor 和创建 owner；每行的固定目标、父 mount ID、设备、原 mount ID 和私有标志均须吻合。检查方通过另一持有者的原根 FD 和固定叶名重新读取对象，核对原 inode 与两个 statx mount ID。Workspace 只有在原 pin 回执和底层 journal 均存在后才向配额侧提供这项只读核验。未知第三行、堆叠、身份替换或提前消失都会中止。普通 Workspace 与早期配额协议继续要求各自的单个 pin。

清理时，原 Workspace owner 先确认 mount 和 pin 的实际缺席，再归还数据 holder。actor 卸载 overlay 前，会从原 Workspace 来源重读已登记 holder 的关闭记录，核对本次清理操作、原 pin intent 和同一 boot 的缺席证明。PID1 已封存挂载时，还须将原 mount intent 摘要、pin 与 mount 两份回执和归还记录逐项对应。原件缺失或内容改变会中止卸载。仅规划了 pin 的 Attempt 可以直接回滚，已经授权但尚未封存的挂载按原有缺席证明回滚。同 boot 重开已经彻底退休的 Attempt 时，原 lease 与两个后端的关闭记录须与实际缺席一致。新的 boot 没有旧 actor 的两个持有句柄。

带 Workspace 的公开 OCI Executor 在 PID1 安装 DNS 前，必须完整验证绑定了 Bundle、lease、配置摘要和私有 rootfs view 的 v3 请求。启用 I/O 的 v4 请求还须验证原 I/O 策略摘要，其基础视图保留原 Workspace 绑定；普通 Executor 使用 v2 基础视图。PID1 只在原 overlay 的固定 `/etc/resolv.conf` 上安装来自已核验运行目录的生成文件。原目录 FD、nsfs 及挂载身份继续独立核验。Workspace 的最终 ACK 还须带有实际目标目录的读回。

恢复已附加的 Executor 时，daemon 把同一状态读事务中的原 lease 与已采用的
Bundle、完整 create 和删除历史一起提交给原 actor。对仍存在的 Attempt，actor
重新打开原已授权 pin 下的挂载投影，并向同一 PID1 作只读查询，核对挂载行、数据根
与最初 seal。对已删除的 Attempt，要求同一 delete 的两份原缺席证明、已关闭
holder（含实际源控制记录）、原 pin 路径缺席和已释放的 PID1。来源已退休时，
同样要读回原配额归零及历史，不会按路径重建它。未完成附加或清理仍返回未知。

稳定 Workspace 的原生验收会在公开删除和实际 project 退休读回后立即保存两份证据。随后它经公开 API 停止 Sandbox，重新读取 stopped 状态，再删除并确认 ID 已消失。

已借出的 quota Workspace 可保留工作负载写入的文件。公开删除核对全部已释放的
lease、原 holder 的关闭证据、同一数据目录和实际 project 后，在原目录句柄下逐项
删除内容。目录遍历有单次数量与深度上限，符号链接只删除链接本身，遇到其他挂载
停止。中断时同一 actor 可报告 `cleanup_partial`，相同删除操作重新核对原目录、
journal 和项目后继续。数据及父目录均消失、原句柄关闭、ext4 配额归零后才确认删除。

已关闭 pin 的只读恢复按原始 phase 链读取同一组 journal，核对每个文件的内容、身份及原路径。获取和清理仍使用带 fsync 的读回；只读恢复不发起文件或目录同步。

Workspace pin 已创建、PID1 尚未封存挂载时，回滚在原 host 视图中核对已关闭的数据 holder 以及同一次操作的挂载、pin 缺席证明。只有实际从未授权挂载或由原 namespace 完整读回缺席，并且反向 pivot 前、恢复后及当前的完整挂载表都相符时，才能卸载原 overlay。

关闭 Workspace 来源提供者会释放它实际持有的原目录及所有尚未归还的出借描述符。进程关闭不会生成已回收 lease 或已退休 project 的证据。

仍已挂载的 Workspace 在 Executor 重连时也只读核验原 pin、mount journal 和完整 namespace 视图。PID1 的 seal 查询与实际文件和挂载观察共同绑定到原 source。

公开 Executor 写入 Bundle 前的 intent 后，若原 pin 或目录读取、Bundle 发布或配置生成失败，原 actor 在同一 Attempt 的 journal 记录失败步骤及有界错误文本。失败仍保留未知状态，证据收集可区分发布前的原件检查和发布后的复核。

公开 Executor 的新生 PID1 和借用原 mount namespace 的 actor 对同一内核挂载可能读到不同的进程组编号。R7 在挂载前的 27 行中有 26 行逐字节相同，剩余一行是 `/proc/sys/fs/binfmt_misc` 的私有 autofs。来宾 init 进程组在 actor 的 PID namespace 中显示为 `pgrp=1`，在新 PID1 的 namespace 中显示为 `pgrp=0`。Linux 的 `autofs_show_options` 通过 `pid_vnr` 输出观察者所在 namespace 的进程组编号。[Linux 6.8 autofs 实现](https://github.com/torvalds/linux/blob/v6.8/fs/autofs/inode.c#L57-L87)

Bundle、Inspect 和退役在原 pin 借用期间比对 PID1 的出生全表与同一 snapshot 真实挂载前保存的 v2 借用全表。两者必须保留完整私有挂载集合。仅上述继承的 autofs 行可具有这对进程组编号，其 mount ID、parent、设备、来源、控制管道和其他选项必须完全相同。每次读取仍要找到 actor 原来的完整行，再以 PID1 的对应行核验 Bundle、反向 pivot 和正常卸载后的整表。PID1 自己的读取继续使用原始全表。其他挂载差异、未知进程组或不匹配的 exposure 会中止操作。

公开 Executor 的 Finalize 在 `finalize-before` 后若失败，私有 actor journal 会写入 `finalize-unknown`，记录失败时正在执行的父进程步骤。步骤覆盖 rootfs metadata、AppArmor 加载与取回、启动原件验证、PID1 控制管道和最终回执验证。成功收据仍须完成原有的原件与 ACK 检查。

原 PID1 控制请求一旦开始发送，读写或 ACK 校验失败会写入 `pid1-exchange-unknown`，包含动作、序号和实际失败的读写阶段。EOF、短帧或写端已关闭时，actor 从固定 shim 的私有 stderr 管道读取最多 2048 字节，分别记录读到 EOF、超时和截断。固定 PID1 会在错误中注明当前 Finalize 或运行阶段。私有 stderr 仅进入本 Attempt 的诊断记录；调用方继续获得原控制错误，原 Attempt 保持未知，不会重发请求、消费进程退出状态或据此释放资源。

### 稳定 Workspace 的公开 Executor 重试验收

`TestNativePublicExecutorWorkspaceRetry` 是独立的可选双盘来宾用例。它使用同一
Sandbox、Workspace、镜像、受信测试程序和 Sandbox 身份租约。两个 Container 和
Attempt 分别使用新的 ID 和 operation。参考程序从原启动协议读到各自的 Attempt
与本次进程的 incarnation，才执行固定的文件操作。

第一个 Attempt 将包含其 incarnation 的二进制值写入 RW Workspace，经过 fsync 和
rename 发布，并在本次 snapshot 的私有目录内写一份标记。其 Delete 返回后检查
原挂载、pin、cgroup 和 snapshot staging 目录均已释放，而原 Workspace 仍有完整数据。
第二个 Attempt 将原源以 RO 挂载，通过公开日志报告读到的第一个进程的 incarnation
和内容摘要，并核对本次根目录中没有前次标记。来宾另从原项目目录读取 payload，
从两个 snapshot 的原始记录核对 upper 身份，从两次的 pin 读取实际挂载表。
每次 Create、Start、Delete 使用原 operation 重放。第二次 Running 时还会重放已删除
的第一个 Attempt 的原 Start，并核对两个应用实例及其公开进程身份。

两份 lease 的原始 mount/pin absence 与项目 release 中的两份 holder 必须逐项相同。
最后核对同一 project reservation 的退休、公共 NotFound、原数据目录缺席、
Sandbox 删除和专用 cgroup 清理。运行须在原公开 Executor 预检通过的全新来宾内，
配置 `MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=workspace-retry` 并只执行
`^TestNativePublicExecutorWorkspaceRetry$`。每项原件和失败阶段写入来宾
`/m5e/evidence`。当前仅准备了测试入口，原生结果待实测。
