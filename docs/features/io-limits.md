# cgroup v2 I/O 限制重建

公开 `managed-oci-io-v1` 已在 `85ae337c` 通过无 Workspace 的 Executor 双盘原生门。
六类来源、两块原盘各自的四轴限额、Running 重开、删除及 Sandbox 删除后再重开
均有原件。历史轮次按候选和场景分别记录于下文。[R4 原件](../../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-io-r4.json)
2026-10-02 文档中的后续源码已丢失；本实现不继承旧候选的验证结果。

## 公共受管 OCI 策略

`SandboxSpec.Resources.Limits.IO`（JSON `resources.limits.io`）是唯一规范来源；
解析后的完整策略复制到 Attempt，不能在 Start 时替换。profile 固定为
`managed-oci-io-v1`，四个成员 `read_bytes_per_second`、`write_bytes_per_second`、
`read_iops`、`write_iops` 每个都必须是完整 `{ "unlimited": false, "value": N }`，
或显式 `{ "unlimited": true, "value": 0 }`。至少一个轴有限；拒绝 null、缺成员、
重复/别名/未知成员、零有限值和内核 unlimited 哨兵。限额逐个作用于完整 source 集合
解析出的每块唯一物理整盘，**不是所有设备的聚合预算**。API 不接受宿主路径、
major:minor、盘名或用户提供的 source 集合。

nil/省略 IO 保留既有路径及原 JSON/fingerprint。能力
`resources.io.managedoci` revision 1 仅在 admission 与原 cgroup 清理 owner 都真实接线时
发布，表示协议可调用；它不是当前设备准入、原生通过或敌对工作负载安全声明。

首版只接受受管 OCI、`restricted-v1` 非 root 进程及 `private-devpts-v1`。存储 owner
持锁借出已验证的单一不可变 lower、Attempt 独享 upper/work、原 host OverlayFS root；
可选 Workspace 必须是当前独占 lease 的完整 RO/RW 原件。runtime/DNS 使用真实 owner
目录 FD 以及 rootfs 准备时保留的 DNS 原 inode/generation 与 bind target，不能由配置
路径的父设备推断。各目录路径在可信原 root 下 `openat2(NO_XDEV)` 解析，root mount
这一个明确跨越由 mount owner 的原 record 与本次 FD 对齐。每个源持有普通及 unique
mount ID；完整 host inventory 禁止源目录上或其下新增挂载，也拒绝源路径的叠加
mount ancestor。宿主其他子树的合法 stacked target（例如 Ubuntu 的 autofs 与
binfmt_misc）保留全部行，不再错误套用最终 workload 的 target 唯一性约束；重复
mount ID、坏行与不完整清单仍整体拒绝。host parser 只额外识别实际 nsfs
mount-namespace pin 的 `mnt:[非零规范 inode]` root 标签，要求 filesystem/source 都是
nsfs，保留原字符串，不将其当作路径。该 pin 若落在 source 上、其下或构成 stacked
ancestor，仍被完整 host gate 拒绝。通用 final parser 不接受这个标签。
读取 inventory/path selection 前后逐一复核
全部已持 source/root FD 的完整身份，任何普通/unique mount ID、inode、mode 或
所有者变化都拒绝，不以 path 或父设备代替原件。最终进入原 Attempt
namespace 只读核对全量 mountinfo，固定只有 OverlayFS root、proc、private dev/devpts、
DNS 以及可选 Workspace；额外、共享传播、未知 backing path 或不一致原件整体拒绝。
Workspace 保留既有可执行及精确 RO/RW 合同；新 v4 DNS bind 独立固定为
ro/nosuid/nodev/noexec。内核会为已 unlink、仍 bind 的 DNS inode 输出
`.mydocker-resolv.conf.mount-source//deleted` root；仅专用 I/O final parser 在完整
DNS ACK 有效且实际 held target FD 的 inode/两个 mount ID/元数据/generation 全等后
接受这一个 `/etc/resolv.conf` ext4 记录的标记。其前缀必须原本就是 clean absolute
path；只验证语法，不把清理后的名字作为查找或所有权依据。实际 DNS FD 保留至全量
graph 读完并再验，Close 错误保留；raw mountinfo 前后逐字一致、所有 mount flags/
parent/源计划及其他 final roots 约束不变。不 remount 宿主 `/run` 或数据盘，也不放宽现有 owner 检查。
私有 quota snapshot v5、不完整 Workspace、非 ext4、软件块设备、foreign/nested mount、
外置 journal 或缺少明确 `dax=never` 均不支持。此路径不依赖尚未完成的公开 storage quota。

Init 在 `CLONE_NEWNS` 后打开 runtime 目录，因此原 FD 的普通/unique mount ID 与
宿主重新打开的 alias 不同。新 admission 保持强 pidfd、原 nsfs 和 owner 锁，通过
真实 procfs 原进程 FD 表有界读取最多 1024 项；只打开目录，选择与已认证 ACK
**全部字段**相同的原对象，并允许多个 FD 指向这个相同对象。核对 proc 目录身份、
原进程/namespace 前后不变，保留选中的原 FD 到门结束，再分别核对两侧 ext4 UUID、
inode generation 和元数据。两侧双 mount ID 各自固定，不能用删除 mount 比较或
仅 `st_dev` 相同代替这个 join。枚举、身份、UUID/generation、Close 失败均拒绝。
IOIntent v2 的 `runtime_join` 保存这个 original/host-alias 对应；完整 source inventory
继续使用实际位于 daemon mount 表中的 host alias，DNS ACK 保留 init 原件。v1 历史
仍可解码与原 cgroup 清理，但不能自动补 join、迁移成新写入权限或通过 Start/live
readback；FileStore 16、config/bundle 7 与 rootfs ACK 4 的既有字节契约不变。

覆盖承诺限于最终工作负载从这个已核对 namespace **按路径打开的持久文件源**。
受信 shim 在 pivot 前已有的 executable mappings 可能来自 OS 盘；daemon、镜像准备、
日志服务及其他受信管理开销也不因此成为此 source 集合。不能称整个 cgroup 所有
persistent I/O 均已枚举。`restricted-v1` 仍未关闭 foreign FD / SCM_RIGHTS 引用域，
共享 inode 的 buffered writeback 归属也受内核语义约束。此 profile 不承诺对 hostile
command 的不可绕过 I/O 安全边界；关闭引用域和完整 M5 安全门仍是剩余工作。

## 最终准入、持久化与恢复

旧 image create 的十个 receipts 顺序不变。新 profile 在 rootfs ACK、原 init membership、
OOM baseline 与真实 Prepared gate 均成立后，先将完整 `IOIntent` 同 CAS 原子写入
ContainerAttempt 与原 create operation，再执行唯一一次 `memory.swap.max=0` 和逐盘
四轴写入。初态必须没有 IO 行且 swap.current=0；既有非空/任意 cgroup 不能走此入口。
写后核对完整 io.max（包括额外行）、swap0、所有源 FD 与全量 namespace graph，最后
向原 owner 的 shim 提交绑定 policy/rootfs/intent digest 的 `SealIO`。`admit_io` stage
及第十一个 `io_admission` receipt 落盘后才能 Created；shim 自身在同一 Release mutex
下拒绝 IO 未 sealed 的 gate，不依赖 daemon 的布尔承诺。Start 再只读核对原 source、
原 cgroup、live seal；公开 operation/event/watch 允许且保留 `admit_io`，不暴露私有证据。

FileStore 写 schema 16，增加真实 copied policy 和不可替换的 IOIntent；bundle/runtime
config 使用 v7，rootfs ACK/request v4，private observation v3（Prepared 也明确带
policy digest），新 seal action 使用 control v2。旧 control actions 仍为 v1。
旧 FileStore 1–15、config/bundle 1–6 的新 IO 词汇包括 null 都拒绝，不把旧 opaque replay
重算成新 fingerprint。只有完整新字段路径触发词汇限制；无 IO 叶子的历史 opaque
primitive/array/大小写相近前缀仍保留。无 IO 的旧记录迁移保留原 bytes/owner/create binding；历史结果
继续可读。IOIntent 存在后 nil checkpoint 表示保留，不能删除、换盘或修补它。

任何 intent 后可能写过的失败都保留未知；同 owner 重试只能重新打开并核对同 boot 的
原 FD/双 mount ID/原 receipt 和已经存在的完整 live seal，不能补写缺行或重新构造 seal。
后续 preflight/Prepared 观察丢失也不能自动选择 rollback；显式 rollback 仍必须走原件清理。
完整 seal 的响应丢失可通过原件只读复核补记 receipt；已持久第十一个 receipt 但 Created
事务未完成的重试不重新进入 Workspace mount/旧 ACK 协议。尚无 receipt 的
IOIntent 也参与恢复发现，不能被遗漏后重新走 fresh write。相同数字在另一个 boot
不构成权限，原路径仍存在但 epoch/原件不匹配时拒绝动作。没有当前 live seal 的 terminal
恢复不能伪造过去的 admission；历史 intent 仅作证据。

删除与显式 rollback 不写 unlimited、不提前清 IO 行。init/rootfs/namespace/storage
按原依赖释放，IO cgroup 原目录经 boot/inode/双 mount ID 核对并确认无进程/子 cgroup
后才能普通删除。最后只在原 cgroup 已被证明 absent 时记录 IO release；close/readback
失败不会升级为成功。原 cgroup 生命周期观察与 Start 的 enforcement 观察分别使用，
因此 init 已正常退出不会被当成放宽 live seal 或阻断有主清理的理由。

## 公共双盘原生门（默认关闭）

`cmd/mydockerd` 的 `TestNativeManagedOCIIOPublic` 仅在 `mydocker_rootful` tag、
既有三个 disposable-rootful opt-in、`MYDOCKER_PUBLIC_IO_NATIVE=disposable-kvm-public-io-v1`
以及 `MYDOCKER_PUBLIC_IO_CONFIG_SHA256` 同时成立时可运行。固定 root-owned 配置为
`/opt/m5-public-io/native.json`，schema 1；绑定 candidate、实际 VM UUID/boot、run/environment ID、
两盘 path/UUID/serial 和预编译 shim/probe hash。不存在 opt-in 时的 skip 不是原生通过。

一次性 guest 准备 `/mio`（原 preflight 要求的短私有根）、prepared rootfs 与 shim；
prepared rootfs 仅用于既有安全预检，实际 workload 不走这个 fallback。
数据 A 为 `/dev/vdb1` → `/dev/vdb`，挂载 `/m5-io-a`；数据 B 为 `/dev/vdc`，挂载
`/m5-io-b`。两者均为独立 ext4、显式 `dax=never`、nosuid/nodev、可执行，A 的
`i` 存 image/unpack/snapshot，B 的 `r` 存 runtime/DNS，`w` 存 Workspace，`s` 存状态。
B 的 `p` 是 guest 预先建立且读回的独立 private ext4 pin mountpoint；caller 不修改传播。
四轴正例要求 Workspace B，从 `/data` 的 A upper 和 `/workspace` 的 B source 各完成
16 次 4096 字节 O_DIRECT 写、fsync、seek、读和逐字节比对，分别保存 close/munmap 结果。

guest 在准备阶段以单 CPU 编译固定 `testdata/public_io_probe.go` 与 tagged test binary，
保存实际源码、Go/toolchain、命令和二进制 hashes；native caller 不再启动编译器。
probe 输出一次完整 JSON 后等待固定的有界观察窗口并自然退出，不做负载循环、信号升级
或吞吐统计。这个窗口只给 control/readback 与 daemon 重开留出时间，不是限速判定阈值。

caller 通过真实 production UDS 完成 Import → Sandbox(IO) → Workspace → Create →
精确 Create replay → Start → Inspect/reopen → 自然 Wait → Delete，再删除 Workspace 和
Sandbox。Start 前还通过公共 Events 与 WatchEvents 保留唯一 `admit_io` 事件及精确游标
重放。保存原 FileStore 16、完整 `IOIntent`、公开响应、原 cgroup FD/双 mount ID、
每盘四轴 `io.max`、swap0、前后 `io.stat`、实际 probe 输出和原 cgroup absent 事实。
每个盘必须确实出现读写字节与操作增量；不以总吞吐、耗时或 cache 命中代替这些事实。

此候选的该门尚未执行。外部 driver 必须独立核对实际 host CPU、memory、swap、pids、
双向带宽与 IOPS 硬上限、全局单 runner 锁、source 前后 hash、退出码及普通关机/卸载原件。
`result.json` 中组件通过也不代表引用域闭合、整个 cgroup 的全部持久 I/O 覆盖或 M5 完成。

## 2026-10-30 普通验证记录

基线为 `15278ab43e3d9b40723b52f88a6e955e48557182`；使用 AutoDL UID/GID 1002、
Go 1.22.2、实际单 CPU affinity、`GOMAXPROCS=1`、`-p=1 -mod=readonly`，每轮新建
0700 私有目录与短 TMPDIR。没有本地主机 Go、特权 syscall 测试、压力或原生门；
远端没有独立 memory cap，不将其说成本地受限 VM。R6/R7 均冻结 1041 文件；每轮
保留各自的前后 hash、gofmt 后原件、命令、stdout/stderr、真实退出码与结果 archive。

| 轮次 | 实际结果及修正 |
| --- | --- |
| R1–R4 | 定向测试曾失败，原件保留。依次修正 wire oversize 测试构造、devpts fixture 与实际 OOM baseline checkpoint、admit_io baseline 事务门和错误 stage rank；编译或 vet 的单项通过不抵消测试失败。 |
| R5 | 定向 ordinary/race 各 189 pass；完整 18 包 ordinary/race 各 4942 pass、15 fail、6 skip。失败来自新 IO 词汇探测误拒旧 opaque JSON，以及迁移测试仍期望 schema 15。 |
| R6 | 定向 ordinary/race 各 192 pass；完整 18 包 ordinary/race 各 4958 pass、2 fail、6 skip。仅余同一旧 v15 末尾断言的父/子失败；本轮仍 failed。vet、全仓空编译、tagged 纯测试 16 pass、tagged 空编译/vet、probe 静态构建均退出 0。 |
| R7 | 只改 state 词汇探测/测试和 lifecycle 迁移 fixture 三文件。完整 state+lifecycle ordinary/race 各 848 pass、0 skip；engine IO 7 pass、vet、全仓空编译全部退出 0。旧 1–15 schema 无 IO alias 前缀实际迁移及真实 IO/null/alias 拒绝均覆盖。 |

以上测试数量含子例。R6 的 6 个 skip 均为 AutoDL 内核缺少非可执行 memfd seal 支持，
包括两项实际 seal 测试与四个 missing-seal 子例；它们未执行，不能作为 native pass。
R7 与 R6 的其余 973 个 Go 文件逐字节相同；本次资格使用该精确差异的组合证据，
不宣称新候选重新执行了完整 `./...` ordinary/race。空编译确认零测试体。

原件目录分别为 `verification-public-io-20261030-r6-01e605f8` 和
`verification-public-io-20261030-r7-7960b8c1`；R6 archive SHA256 为
`e395bf0dbfe6bca82b946770310f2f90d38b7f29609c0047473cf77d92649071`，R7 为
`fa4a50446896f6f8e628af16df9a9110ea0432fcebea392b7333f83230a8f790`。
R6 独立原件审计 SHA256 为 `97c909fafc30cfd809de9edca0791ccca8c24f92a16de468a729ebfed2f5d38a`，
R7 为 `05038f08fd5cb7aa98cfcc07bfccff2f2cbe7839a9102633cb733c7ba3828362`。
提交前仅追加这份验证说明与范围导航；Go 源码逐文件绑定 R7 的 gofmt 后原件。

## 内部空 cgroup 原语

`internal/cgroupv2.Manager.CreateAttemptWithIO` 是显式内部入口，接收已解析的
CPU/memory/pids limits 与 1–64 个当前 boot 的受管设备编号。每个设备均指定
rbps、wbps、riops、wiops；不限值必须明确表达，至少一个轴有限。BPS 的最大
无符号 64 位值和 IOPS 的最大无符号 32 位值是内核不限哨兵，不能作为有限值提交。
拒绝重复、零/越界设备号、零限额和模糊 unlimited/value 组合。

调用方必须独立验证实际 backing-device 身份、原 owner/receipt 并串行持有
Sandbox/Attempt 生命周期权限。major:minor 只表示当前内核编号，不能用作跨 boot
身份或允许用户选择宿主磁盘的 API。此入口不解析宿主路径、不持久化策略、不提供
生产 device admission；公共新 profile 使用后述保留原目录的 `GatedIO` 最终准入，
不把这个要求空 leaf 的接口用于已含 init 的 cgroup。

对于新 leaf，先验证无进程的父级可提供 io，再显式启用 cpu/memory/pids/io，逐设备
写入全部四轴，最后核对完整 `io.max` 设备集合及 CPU/memory/pids 读回。任何副作用前
检查 context。部分失败只逆向删除本调用创建且仍为空的精确 leaf，父级 delegation
保留；删除失败与原错误一起返回。对既有 leaf 只读核对完整策略，不修补不同的限额，
不删除或收养未知资源；包括 unrelated 设备行在内的差异都会拒绝重放。

`ReadIOLimits` 读取完整有序库存；`ReadIOStats` 返回逐设备累计读写字节/次数和可选
discard 计数。空库存、缺文件和格式错误分别表示不同结果；Linux 6.8 在四个基础
计数均为零时会只输出设备号，此行保留为该设备的零基础计数，未输出的 discard
计数仍为未知。除此之外，部分计数、重复字段和未知 debug/policy 扩展均失败关闭，
不能当作零用量或不限。统计不能证明进程归属、限制生效或 benchmark 结果。

内核协议依据为 [cgroup v2 I/O 文档](https://docs.kernel.org/admin-guide/cgroup-v2.html#io)
和 [Linux 6.8 blk-throttle 实现](https://github.com/torvalds/linux/blob/v6.8/block/blk-throttle.c)。
空闲行的语义依据为 [Linux 6.8 blkcg_print_one_stat](https://github.com/torvalds/linux/blob/v6.8/block/blk-cgroup.c#L1036-L1082)。
限流允许暂时突发；buffered writeback 的归属还有文件系统与共享 inode 约束，因此
不能只靠壁钟耗时或缓存命中断言 rbps/wbps/IOPS 已被真实强制。

普通测试使用内存 cgroup 文件系统，验证双设备四轴写入、完整集合重放、foreign rows、
每个 mutation 边界的确定性取消、父级观察后取消、部分写失败、失败清理、内核数值
边界和 stats 解析。它们不在开发宿主创建 cgroup 或运行 I/O 实验。

上述公共接线不能继承内部原语的测试结论。原生门必须在全新专用 VM 中检查真实
四轴、双数据盘、同 boot 重连及 reboot 的身份关系；必须保存控制器、原始 `io.max` /
`io.stat`、实际 workload 与清理证据。完整 M5 仍为 In progress，M6 未开始。

## 受管目录的 backing-device 观察

`internal/iobinding.Capture` 已实现独立的只读发现器。输入是可信生命周期调用方已
确认所有权的原 ext4 目录 FD 及内部 source key；不接受 API 宿主路径或磁盘号。
它复制并保留 FD，在固定 OS 线程上对完整 source 集合做两轮观察，绑定 boot ID、
mount namespace、完整 ext4 UUID/inode/generation、普通及 unique mount ID，以及
精确 mountinfo 行。目录身份复用 storagequota 的只读双读逻辑，不调用 quota 写操作。

sysfs 解析将分区映射到真实父整盘，核对 `dev`、`diskseq` 和 sysfs inode；不会用
minor 运算猜整盘，也不会把分区号写进 `io.max`。这是 Linux 6.8
[blkg_conf_open_bdev](https://github.com/torvalds/linux/blob/v6.8/block/blk-cgroup.c#L697-L744)
的明确约束。软件块设备（dm/md/loop 等）、非 ext4、缺失原件、重复 mount ID 或任一
source 漂移均拒绝；相同整盘下的各 source 必须给出相同 disk generation。

仅有 `st_dev` 不能排除 ext4 外置 journal。每次原目录观察还通过同一个 FD 调用
只读 `FS_IOC_GETFSMAP`：首条全设备记录必须属于原 data device；第二条查询从
该设备最大字节偏移开始，要求没有后续记录（残余 data extent 也拒绝）。两次均只允许一个输出槽，
校验完整 header/保留字段；错误、未知 ioctl、空首条或外置 journal 都拒绝。
依据为 [Linux 6.8 ext4 fsmap](https://github.com/torvalds/linux/blob/v6.8/fs/ext4/fsmap.c)
和 [ioctl 实现](https://github.com/torvalds/linux/blob/v6.8/fs/ext4/ioctl.c)。该内核的
设备比较器使用无符号相减转有符号数，故当前还拒绝编码值超过 `INT32_MAX` 的
data device，避免高 minor 使较小 journal 被错误排序后漏检。此限制是显式准入
范围，不能自动放宽为所有 Linux major/minor；不打开或读取 raw block device。
输出证据有界并不保证 ioctl 的延迟或内核开销有界；ext4 内部仍需枚举固定元数据。

原 mountinfo 的 filesystem options 必须明确且唯一地含 `dax=never`；缺省、
`dax=inode`、`dax=always`、旧 `dax` 别名、重复或矛盾选项均拒绝。
[内核 DAX 契约](https://docs.kernel.org/filesystems/dax.html)允许子文件按 inode 标志
启用 DAX，因此仅观察目录当前没有 `STATX_ATTR_DAX` 不能证明所有子文件均经过
普通块 I/O 路径。调用方必须预先建立这一受支持的 mount 配置，观察器不会 remount。

`Lease.Verify` 重新观察全量原 FD，`Plan` 验证四轴并对全部唯一整盘生成控制行。
`Close` 只关闭复制的 FD；输入 FD、目录、挂载和 cgroup 均不改变。Inventory 返回
独立副本，反序列化的清单不能重建 live lease。major/minor、diskseq 和 mount ID 均
不是跨 boot 权限；当前没有提供从持久清单恢复 lease 或认可新 boot 的入口。

调用方仍须证明 source 集合包含 workload 可达的全部持久存储，并在验证、使用控制
行和末次复核期间持有真实生命周期/存储锁。只读发现不能代替该权限，也不能独自
阻止外部管理员改变挂载/设备。观察器自身没有公共权限；上述最终 admission 通过实际生命周期 owner 组合这些证明。
普通测试及旧 observer 通过仍不能据此称为公共 I/O 原生强制完成。

普通反例使用真实临时目录 FD 和注入的 kernel observations，覆盖保留 FD、完整两轮
变化、mount/device 重用、跨 source 矛盾、分区整盘映射、软件设备拒绝、read/Close
失败、并发 Close、相同整盘去重及全盘计划；另外覆盖 ext4 外置 journal、内核
设备排序溢出的高 minor 反例、不完整 FSMap 响应及 DAX policy 拒绝。
不会在开发主机挂载或写 cgroup。
真实 ext4/sysfs/双盘观察已在后述固定候选通过；reboot 与控制器强制限流仍未验证。

默认关闭的 `TestRootfulIOBindingReadOnlyAcceptance` 专门检查观察器的真实内核
边界。外部操作者先在全新 QEMU/KVM 建立两块专用空数据盘：第一块使用分区并
准备两个目录，第二块直接放置 ext4 并准备一个目录；两者明确 `dax=never`。
测试只读，不格式化磁盘、不创建挂载、不写 quota 或 cgroup。它核对独立 blkid/sysfs
事实、真实 GETFSMAP/statx、分区到整盘映射、相同整盘去重，并在关闭调用者 FD 后
复核内部保留的原目录。四轴计划只是控制器输入，不证明限流生效。

运行必须使用 `mydocker_rootful` build tag，显式设置
`MYDOCKER_IO_BINDING_NATIVE=disposable-kvm-read-only-v1`，并以
`MYDOCKER_IO_BINDING_CONFIG_SHA256` 绑定 root-owned `0600` 的
`/opt/m5-io-binding/native.json`。配置固定 schema 1、真实 VM UUID/boot ID、声明的
candidate commit 和三个原目录；测试还独立核对 QEMU DMI 与当前 boot。源码、构建、
配置、设备初态、原始输出、普通卸载及正常关机必须由外部证据流程封存；缺 opt-in
的 skip 或仅 tagged 编译不能记作 native 通过。固定目录为 `/m5-io-a/first`、
`/m5-io-a/second`、`/m5-io-b/first`。这个只读组件门不包含控制器 enforcement、
reboot、生产 source 完整性或 M5 整体验收。

## 独立只读原生结果（2026-10-29）

候选 `8a9714bd7d7a79bf4dd9768809e6b01a58e48d6d` 在全新 QEMU/KVM
`bc29c74f-a12d-4088-a739-3bf3d82f0062`、boot
`3149421f-4df2-4a37-9336-553d50ecdd15` 唯一执行上述默认关闭的门，通过真实 ext4
UUID/generation、statx/GETFSMAP、sysfs、分区到整盘映射、三个不同目录的两盘去重、
调用者 FD 关闭后的原 FD 复核，以及 Close 后拒绝再用。native、前后归档、普通卸载、
正常 poweroff、runner exit 0、磁盘闭合和最终 verify 均为 0；源码前后与冻结清单一致。

原件位于 `m5-io-binding/acceptance-io-observer-20261025/`，目录日期是准备日期；实际
执行发生于 10 月 29 日。最终 `after-teardown.tar.gz` 的 SHA-256 为
`1812697b88c7bc193a298c631d4c441a9529129af631d8793f6ed89d45f17a55`。
只读 observer 不写 `io.max`，四轴 Plan 只是经核对的输入；该通过不证明限流效果、
source 集合完整性、跨 boot 权限、生产接线或完整 M5。


### 公共 I/O R1 失败与后续修复边界

冻结候选 `ea8b7608` 的首次双盘公共原生验收在 Create 的 final I/O admission 前
失败，daemon 原 stderr 为 `I/O DNS runtime original differs from retained owner directory`。
原状态只有十份 receipt 和 OOM baseline，没有 IOIntent、IO receipt 或 Start；不能
称四轴执行或清理通过。原 VM 正常关机与原生业务清理失败分别记录。原件未修改。
该失败揭示此前直接比较 host alias 与 init clone mount ID 的错误；上述 v2 join
修复仍需 fresh VM 实测，普通 mock 不证明本轮原生门通过。

同候选 AutoDL 全仓 ordinary/race 的真实退出均为 1，vet 为 0；除 `/root` 0711
祖先读取及私有 TMPDIR 导致 UDS 路径过长的环境失败，还发现两处 cmd/mydockerd
测试 fixture 遗漏 schema 16 更新（当前 writer 的未知版本负例与旧 v14 migration
原件构造）。后续仅修正这些测试，不改变生产迁移拒绝语义；原失败完整保留。
新的默认关闭 caller 在失败时先保存实际 checksummed state，并在原 init 强身份和
SO_PEERCRED 验证后只读保存 wrapper ACK 与 host runtime alias。诊断本身不重试
Create、不发信号，也不授予 cleanup 或 admission 权限。


### Runtime join 与终态恢复的普通验证

2026-10-30 的修复验证固定在 `ea8b7608` 后的独立源码树，AutoDL UID/GID 1002、
实际单 CPU affinity、Go 1.22.2、`GOMAXPROCS=1`/`-p=1`；私有输入与结果保持
0700，工具子进程 umask 022。未运行本地主机 Go 或新的原生 workload。

- recovery R1：14 个原始命令完整结束。ownership/slim/state 与内部终态反例通过；
  新增公共 UDS 用例因测试栈未配置 Image service，Create 返回 `image_unavailable`。
  四包 ordinary/race 均 1390 pass、3 fail（同一顶层及两个子例），targeted 均
  179 pass、3 fail。两处 schema fixture 各轮 18 pass；tagged public pure 各轮
  19 pass；vet、tagged-empty 与全仓 empty 编译为 0，empty 没有测试体。失败不改写。
  原始结果包 SHA256：`8c3e880a9e55db246e64b60bd59f30e0d4f75a5eaff075ee67068ae043d65a44`。
- recovery R2：只新增真实 Image.Service/FileStore 测试接线，生产 Go 字节不变。
  “退出后重开恢复”子例通过；“预先持久化终态”子例未调用生产终态同步，公共 Wait
  正确返回未满足的 Running 状态。engine ordinary/race 均 250 pass、2 fail，
  vet 和全仓 empty 为 0。原包 SHA256：
  `eb136706b4af0a2f5f27d2cd30d42f7eac12f0ff553fb58f5c1b7348b5c5541a`。
- recovery R3：仅修改该 UDS 测试，在同一实际 Engine 调用一次
  `SynchronizeTerminals` 并检查恰好一份终态 operation，再走公共 Wait；没有直接
  seed Stopped。7 命令全为 0：定向 ordinary/race 各 25 pass，engine 完整
  ordinary/race 各 252 pass、0 skip，vet 通过。原包 SHA256：
  `a28f070f1095c9f1d7e16894673ea56b5fb52b72a8a050a5075b64313f3faafe`；
  raw/status/source 审计 SHA256：
  `cfeb6997133407babca06ddcf747dd8820d2ab659ecb23e66029e14aa731079e`。

R1→R2 只有两个测试 Go 文件变化，R2→R3 只有同一 UDS 测试变化；最终 999 个 Go
文件逐字匹配 R3 格式化后的输入。v1 history、v2 双 mount 原件、Clone/CAS、坏 join
不修补及 Close/FD reuse 反例使用 R1 未变源码的真实普通结果，终态公共链使用 R3。
这些组合证据不把旧失败重写成新候选完整 `./...` 通过；最终整合候选仍需受限本地
普通门和 fresh VM 的双盘公共 I/O 原生门。后者尚未通过，不能声称 M5 完成。

### 公共 I/O R2 的 host inventory 拒绝

候选 `a83ed03307faf47ce60257bc15f2cbdbd1223e96` 的第二轮真实 API Create
在 `attach_cgroup` 后失败；保留十个 receipts 与 OOM baseline，没有 IOIntent、
IO receipt 或 Start。归档 `025-native-public-io.stderr` 实际错误为
`mount inventory repeats identity or stacked target`。该轮原 preflight mountinfo
含 ID 36 的 autofs 和 ID 48 的 binfmt_misc，target 同为
`/proc/sys/fs/binfmt_misc`。旧 host source guard 使用 final-view parser，会确定拒绝
这份已保存的清单；失败瞬间的 host/final 清单未保存，因此不能把 preflight 字节
冒充失败时原件或声称有实际 stack trace。

后续修正只分开 host 全表与 final workload 的 target 约束；final-view parser 继续
拒绝任何叠加 target。错误增加 host/final 阶段前缀。默认关闭的 caller 在失败时保存
有界 host raw mountinfo，并在原 pidfd/process 与原 nsfs/ACK inode 前后检查下读取
init 的 raw mountinfo。即使最后身份检查失败，已采原始字节仍保留，但 verified=false；
Close 错误也不能变成已验证。采样不进入 namespace、不改变 guest、不赋予 retry 或
cleanup 权限。R2 的 native/teardown/driver 均失败，VM 正常关闭不是原生通过。

本片普通验证在 AutoDL UID/GID 1002、单一实际 CPU affinity、GOMAXPROCS=1、
`-p=1 -mod=readonly`、私有 0700 source/TMP 与 Go child umask 022 下完成，
没有设置 native opt-in，没有在开发宿主执行 Go 或启动 VM：

- `verification-public-io-host-inventory-20261030-r1-fe301fb9`：12 项命令退出均为 0；
  定向普通/race 各 69 pass，isolation+slim 全包普通/race 各 764 pass，均 0 fail/skip；
  tagged PublicIO 纯测试普通/race 各 24 pass。vet、tagged vet、tagged 空集及全仓
  空集编译均为 0，空集实际 0 测试体。输入 1110 文件；archive SHA256
  `41375a58afbafc82dab184a9881493b4b7745dc621739d4b682759e170f2f38a`。
- 后续只修改诊断文件：除 held nsfs 验证外，每次 raw mountinfo 读取前后重新打开
  原 process 的当前 namespace 并比较完整 NamespaceEvidence；新 FD 的 Close 错误
  仍拒绝。`verification-public-io-host-inventory-20261030-r2-026751ea` 六项命令与
  driver 均为 0，tagged 纯测试普通/race 各 24 pass、0 fail/skip，tagged 空集 0 body
  与 vet 均为 0；archive SHA256
  `27c515bfb9f104b9783593d8d852c8732330728cac82c1f85a684eb007aabc6d`。
  最终生产 Go 字节与 R1 测试后原件一致。

这不是新候选全仓普通/race 通过，也不是公共 I/O 原生通过。源码前后哈希、真实
stdout/stderr/status、两轮格式化结果及独立审计均在上述任务外部目录保存；下一次
原生执行需 fresh VM、新 candidate 绑定及既有受限串行授权，不重用或修改 R2 原件。

## R3 的内核 root 标签修正（普通验证通过，原生待重验）

冻结候选 `0468986baef0006cdcfd397fcde9e299f572735d` 的公共 R3 在 Create 失败，
实际错误是 host inventory 把 nsfs pin 的 `mnt:[4026532353]` 当作非法目录路径。
该次绑定原 shim 的 failure diagnostics 还保存了最终 namespace 的 DNS root
`.../.mydocker-resolv.conf.mount-source//deleted`；这是同一严格 parser 的下一处
确定不匹配，不是已执行后续阶段失败的声称。R3 未 Start、未生成完整 IO admission，
原失败、残留与正常 VM 关闭分别保留；本修正不将其重分类为通过。

精确 Ubuntu `Ubuntu-6.8.0-138.138` 的
[nsfs_show_path](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/tree/fs/nsfs.c?h=Ubuntu-6.8.0-138.138#n249)
输出 namespace 类型及 inode 标签；
[dentry_path](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/tree/fs/d_path.c?h=Ubuntu-6.8.0-138.138#n371)
为 unlinked dentry 添加 `//deleted`；
[show_mountinfo](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/tree/fs/proc_namespace.c?h=Ubuntu-6.8.0-138.138#n145)
调用 [show_path](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/tree/fs/namespace.c?h=Ubuntu-6.8.0-138.138#n4733)，后者选择 filesystem show_path 或 seq_dentry 生成 root 字段。namespace.c 原件
SHA256 为 `2ddb77451ed84612064ab16d17a6fb0990ad65d362a12221aa575e1e7fdd6daf`；前三份下载源码 SHA256 依次为
`6c301a7a9efc1df69b85c56dcb729de1fa09b44993796bfd81619cf20a0f1c97`、
`8efe078c0d3915c65ec1a7e77e3caeea4c138aada27afc12bc58ca31f3c59d46`、
`2c763d7a7e4c5ecd6f0034f57b1bbed42c99c9989237b039325032811d0032a5`。
新纯回归保留这次完整 host/final raw 与实际 ACK；它们只作解析输入，不把封存 PID、
inode 或 mount ID 当作当前宿主权限。无 schema 升级，不补旧 intent，不改变 controller 写入。

修复的 AutoDL R1 冻结 1116 个文件，基于 `4da665234db3b247b601ca56b82f866019f465ed`。
单 CPU affinity、GOMAXPROCS=1、Go 1.22.2、私有 0700 目录、工具子进程 umask022；
不设 native opt-in，不执行本地主机 Go。12 项命令与 SSH driver 实际全为 0：

- gofmt、go version；目标 isolation/slim ordinary/race 各 119 pass、0 fail/skip。
- 完整 isolation/slim/shim ordinary/race 各 1798 pass、0 fail、6 skip；vet 为 0。
- PublicIO tagged 纯测试 ordinary/race 各 24 pass、0 fail/skip；tagged 空编译/vet 为 0。
- 全仓 `go test -json -run '^$' ./...` 为 0，逐条 JSON 确认空编译均零测试体。

6 个 skip 是 AutoDL 5.15 缺少 non-executable memfd seals：两项实际 seal 测试与四个
missing-seal 子例，原始输出全部保留，不作为原生通过。完整 ordinary/race 范围仅上述
三个受影响包；没有声称新候选全仓 ordinary 或原生通过，没有独立远端 memory cap。
目录 `verification-public-io-mountroots-20261030-r1-4f87982c` 的 result archive SHA256 为
`c38477c34091e192c256c42f0ddf050d824febc69f90f4f7e8458f09a0d77073`；逐命令/流 hash、
真实 JSON counts 和前后源码审计 SHA256 为
`dddcbc3d3259c711aff4845f896985620babafdc20e0d2bde9237cd138c261fb`。
提交前所有 Go 与远端 gofmt 后被测原件逐字相等，随后只追加本节验证/主源说明。


## R4 的第二层 inventory 与 v7 bootstrap 修复（组合普通验证通过，原生待重验）

公共 R4 的冻结候选 `db5af63bfe4f1a42600c488ba904b5d9a15d53f2` 仍在 Create
失败，实际错误 `invalid mountinfo field shape` 来自 `iobinding.parseMounts`。
上层完整 host graph 已识别 nsfs root，但第二层设备观察器仍要求每个 root 以 `/`
开头。新修正只在这个只读 observer 中同样接受精确 nsfs `mnt:[非零规范32位inode]`
标签，并保留原行 hash；每个受管 source 仍必须由原 FD 对齐 ext4 行及物理整盘。
这不授予 namespace pin 作为 source 的权限，也不改变上层 foreign/nested mount、
source ancestor、NO_XDEV 和完整清单前后核验。R4 的实际完整 host raw 另存为普通
回归输入；该轮失败、残留和正常关机不重新解释为通过。

静态检查另发现已实现的 runtime config v7 未列入 restricted workload bootstrap 的
显式版本集合；这是后续 Start 的确定代码遗漏，并非本轮执行到 Start 的结果。
新修正只加入 `IORuntimeConfigVersion`，不接受未来版本；完整 `RuntimeConfig.Validate`、
原 WrapperEvidence、外层 payload SHA256、精确 Sandbox/Attempt cgroup 与最终
restricted security profile/结构化 argv/environment 全部保留。bootstrap 外壳仍为 v1，
config/bundle v7、持久状态16及 IOIntent v2 均无迁移或重新授权。普通回归从真实
encode/decode 到 bootstrap 的模拟 Apply/Exec，执行不可逆动作由 fake 明确隔离；
它不能替代真实 exec-stop、Start 或公共双盘原生验收。


本片普通验证使用 AutoDL Go 1.22.2、单 CPU affinity、GOMAXPROCS=1、`-p=1`、
私有 0700 输入/临时目录及 Go 子进程 umask022；无 native opt-in，无本地主机 Go，
无独立远端 memory cap。冻结基础为 `db5af63bfe4f1a42600c488ba904b5d9a15d53f2`，
两轮均含 1135 个输入文件，真实命令/流/状态/前后源码 hashes 全部封存。

- R1 `verification-public-io-bootstrap-20261030-r1-4cc3a4b2` 的 12 项命令中，目标
  ordinary/race 和受影响包 ordinary/race 返回 1；唯一失败为新测试中
  `source_unique_mount` 注入在 `hostReader` 值拷贝后替换函数，实际 observer 未变，
  其子例与父例均如实 FAIL。该轮不能称完整通过，driver 仍为 1。
  同轮 shim 完整 ordinary/race 各 1076 pass、6 skip、0 fail，slim 各 419 pass、
  0 fail/skip；PublicIO tagged 纯测试各 24 pass。vet、tagged 空集/vet 与全仓空集
  编译均为 0，空集实际 0 测试体。6 个 skip 是 AutoDL 5.15 缺少 non-executable
  memfd seals，不代表真实 seal 或原生通过。archive SHA256
  `32fe8e231106aea430733196ae1dcc77f33624a7f0799e5931616185531a7109`，
  raw/源码审计 SHA256 `70f4b12492c7b039325f835ccc44200ef049cac461b459cebe96e4f595c2bd8b`。
- R2 `verification-public-io-bootstrap-20261030-r2-8db54b98` 仅把上述反例改为捕获前
  预装 directory observer，再于第二轮读取前改变其闭包的 unique-ID 漂移开关。
  所有生产 Go 与 R1 被测原件逐字相等。8 项命令及 driver 全部为 0：目标普通/race
  各 20 pass，完整 iobinding 普通/race 各 112 pass，均 0 fail/skip；vet 与全仓
  空集编译为 0。archive SHA256
  `de9c0f2f56781cd4f456b3910d97b0c1e1a8d4999b5f6f9f4c9ddf650a86a55d`，
  审计 SHA256 `d27567ef87c1a9d57fd50a541618263cfe441ae4aae911f73705a50b8b98eb2e`。

最终 Go 与 R2 frozen/tested source 完全一致，随后只追加本节验证记录。此为明确的
组合普通资格，不是新候选全仓 ordinary/race 或真实 Start 通过。R4 未到 Start；
未来 fresh VM 必须绑定新候选并重新完成公共 Create/Start/Inspect/Delete 与关闭门。


## R5 公共基本原生门与终态恢复增量

候选 `8ebdd0137725bb33d616eb0bfaf717b6ef55cdc3` 的受限 fresh VM R5 首次完成
真实公共 `Create -> Start -> Running reopen -> Stopped -> Delete`：原生测试和
teardown 实际退出 0，两个整盘的四轴控制、swap0、有限 O_DIRECT 原始调用、
IOIntent v2、11 个原 receipt、Workspace/source/runtime 的绑定及正常关闭均已独立
复核。旧 driver/supervisor **仍为 1**：外层 `public-io-verifier.py:108` 错误要求
删除后的 Workspace attachment 列表为空，实际保留的是既有 append-only 合同规定的
唯一 `released` 历史 journal，而非 active lease。原脚本、断言 trace、所有原件和
失败状态保持不变；没有为了外部误判重跑该原生场景。

独立审计改为核验原 immutable binding、完整 pin/mount receipt、cleanup intent、
same-boot namespace 与 mount/pin absence 的整条 digest 链，并与 IOIntent 的
Workspace binding、两侧 namespace 和原 root 三字段投影逐一相连。修正只用于新
审计及后续 gate；29 个重新签外层 checksum 的否定输入均拒绝，另有独立 peer
验证四个 intent-only 替换，旧谓词接受而修正后全部拒绝。根复核原件
`root-public-result-review.json` SHA256 为
`4e77cb42e1ec3f32745b94503dfa6a8be6acfe0424a1c763b640a84157bdec7f`。
该结果是本 revision 的原生正确性与 runtime cleanup 通过、原外层 driver 失败，
不是 hostile 引用域、全 M5、跨 boot 恢复或性能结论。

新增两个默认关闭的 tagged native caller，分别使用独立 fresh VM 和同一已构建
90 秒 probe；每个 test 仍有 3 分钟外层预算，不在一次测试叠加两轮 workload：

- `TestNativeManagedOCIIOWithDaemonOffTerminal`：确认原 shim/child 仍 Running，
  完成生产 daemon runtime 的 Stop（API、watcher 与 FileStore 已关闭），再以原
  pidfd、receipt、config 和 SO_PEERCRED 证实它仍 Running；随后只读查询直到原
  child 的真实自然 exit terminal。停机期间 state raw 前后必须逐字相同，重开后
  必须由实际生产恢复和公共 Inspect/Wait 显示 Stopped，最后公共 Delete。
- `TestNativeManagedOCIIOWithStoppedReopen`：先由真实公共 Wait 与 checksummed
  FileStore 捕获 Stopped，再关闭/reopen daemon runtime；原终态、IOIntent 和全部
  receipt 不得替换，原 cgroup 四轴与 swap0 保留到公共 Delete 后强原件 absent。

两个场景增加精确 `MYDOCKER_PUBLIC_IO_TERMINAL_CASE` opt-in，仍须全部既有
native/environment/config 门；普通测试不会提供这些变量。每次 inspect 使用独立
request ID 和原 process 前后校验；该已 admission 场景的 Running/Terminal 均必须
保留原 Rootfs ACK 与 IOSeal，并精确连接原 policy/rootfs/intent。任一
read/identity/Close 错误均 sticky，原
pidfd 只关闭一次。查询 cadence 与 90 秒 workload 都不能代替 terminal 证据。
这是同测试进程内生产 daemon runtime 的正常停止/重开，不是 daemon OS crash。
控制文件前后相同仅证明读回一致，不声称观测了所有写 syscall；既有实际
FileStore+UDS 普通恢复测试另外用 effect counters 验证重开无重新放行、写控制器、
信号或资源创建。两个场景在源码普通验证交付时尚未执行；后续逐台原生结果见下节。

终态 caller 的普通资格为 AutoDL R1
`verification-public-io-terminal-native-20261030-r1-adba027d`：1142 个冻结输入，
Go 1.22.2、实际单 CPU affinity、GOMAXPROCS=1/`-p=1`、私有 0700 目录，
driver umask077/Go 子进程 umask022。13 个命令和 driver 实际全 0；tagged
PublicIO 纯测试 ordinary/race 各 59 pass，真实 `^TestIO` engine 恢复各 25 pass，
engine 全包 ordinary/race 各 252 pass，均 0 fail/skip。engine vet、tagged
cmd vet/静态 test binary 构建及全仓空集编译均成功；两项空集实际没有测试体。
未设置 native opt-in，未运行本地 Go，也没有远端独立 memory cap。结果 archive
SHA256 `266a4d0458629ba6c51e53c22c9df04ce382653ba3e648ccf5d72461029bb5bd`，
完整源码/命令/状态/流审计 SHA256
`f96ed7a48bd4c8dd63d204749ed2b3f6abad6843befcc8b33ed347020144e1a8`。
初版 03d 的 Go 与该轮格式化后测试源逐字相等；随后仅追加此验证记录。此普通矩阵不是
新候选全仓 ordinary/race，也不是两条真实终态 native 已通过。

初版 `03dbe048d8def1904818cac3cfd062c88638ba8c` 及两个 R1 disabled 包保留；
发布前 peer 复核发现外层谓词只检查 Stopped phase，没有将持久 Container 与
Attempt 双 outcome 连接原 terminal，同时 runtime 只比较摘要字符串而未重算全文。
已补双 outcome 与公共 response 原值、完整 RuntimeConfigEvidence、实际
Process/image/IO 绑定和有效 security/rootfs plan 各自的摘要算法；原 observer
也显式重算完整 runtime 摘要并连到原 public Attempt。纯回归使用原 IO R1 失败
archive 中完整 shim.json 字节，通过真实 DecodeRuntimeConfig 后验证补充 join；
该文档仅作 inert protocol fixture，不授予旧 PID、路径或失败运行任何 live 权限。

独立短 R2 `verification-public-io-terminal-native-20261030-r2-b43114c2` 含1144
冻结文件，7 项命令及 driver 全 0；PublicIO pure ordinary/race 各66 pass、
零 fail/skip，tagged empty 为零测试体，tagged vet与静态 test binary构建成功。
R1 的 engine ordinary/race/vet与真实 UDS恢复原件保留；生产 Go及原 native流程
与R1逐字相等，只补observer/纯反例和两份fixture。Archive SHA256
`1140cad633d40255d4d66c63ac02938e4f33203bc4e5215f383c5c773a9a49d9`；源码/命令/流审计 SHA256
`57b26e325fe3af6e80937449d70b246a6eb33960b8361d3c9921c04e47281a4c`。最终Go等R2格式化后源，文档验证段随后追加。
没有为了这些验收 join 更改生产语义、控制限额或运行新的 native。


## 公共 I/O 终态原生结果（2026-10-30）

候选 `68b3a1368b4bbb92b3e8677998c3fec962eb1894` 的 1144 个冻结输入，在两台
串行 fresh VM 分别完成前述 90 秒场景，每台仍用 3 分钟测试预算。daemon-off R3
真实 native/teardown 退出 0、正常关机，但原 driver/supervisor **仍为 1**。
外层误将 shim/domain/public 的不同 typed outcome 当作同一 JSON：要求 shim 的
OOM 为 false，并把 domain `running_duration` 与 API `running_duration_ns` 混比。
原输入、失败断言、退出码和原 result 未发布状态保持不变，没有重跑该 native。

独立只读谓词按真实投影分别核对：shim ChildExit/Outcome 的 OOM 为 unknown，
公共 Wait/Get 及持久 Container/Attempt 为实际 engine 报告的 false；原 identity、
exit、时间、duration 和全部非 OOM 字段精确相连。原 OOM baseline 必须在创建
operation 与 attach_cgroup checkpoint 一致，并绑定原 boot/cgroup receipt。
archive 没有最终 memory.events 原始计数，因此此结果不独立证明最终 OOM 归因，
不能把 baseline/hash 承诺补写成一次未采集的内核观察。此场景只验 I/O 终态恢复。
根独立复核 SHA256 为
`bade84cd32b683a4fd9376388d0d36a80409c940c090a7c6304008f9c766e7b8`；
after archive 为 `284516b26af43210bfc8c84bb081836753e47872a8efd0e8a397c3c646acc790`。

Stopped-reopen R4 使用新冻结的 typed predicate，native、teardown、driver、supervisor
实际全 0，29 条 guest command 全 0，原 driver 的完整只读 verify 重放与已发布 result
内容一致。根结果复核 SHA256 为
`2dfe0c820e25aab0fa121307685092b3319605c6f7087437bf67926412364518`；
after archive 为 `6393fba52b01649fc67565b4e2ff59bb08021425addb9c26038a27a82f6d26ce`。

两场景均已验证原 IOIntent/11 receipts、两盘来源与四轴、终态/reopen 控制读回保留到
原 cgroup absent、公共 Delete 和 released Workspace 历史原件。原运行环境不加预算：
1 CPU、1536 MiB、host swap0、128 pids、双向 10 MiB/s 和 256 IOPS；正常关机与
无 OOM、七次资源读回、五个镜像原 FD、15 个 helper 及原锁释放由 root 独立复核。
Stopped R4 的关闭复核为
`004ad5a80a88b792694868392451b350141493dd1ac18f8ead30322d37eab9bf`。
这是 same-boot、正常 daemon runtime 停止/重开后的公共 I/O 正确性门，不是 daemon
OS crash、跨 boot、hostile FD 引用域闭合、性能结论或完整 M5 通过。

### Executor 原始设备记录

文件状态 v18 可保存 Executor I/O intent v3。该版本记录同一个私有 overlay 在 pivot 前后的 mount ID、PID1 继承的运行目录，以及原 actor、Snapshot、overlay、namespace pin、Bundle 和进程内投影视图的摘要。设备清单还包含静态 shim 所在目录和应用输出目录。普通历史 intent v1/v2 按原规则读回，v1–v17 状态文件不能包含新的 actor 记录。保存的记录用于比对；控制器写入仍须由原进程持有的文件描述符和内核读回授权。

在无 Workspace 的 Executor 上，actor 持有同一次 quota 发布的 lower、upper、work，PID1 重新读取已封存的完整 mountinfo、DNS、静态程序和 spool 投影。actor 从这些目录的真实 ext4 及主机 sysfs 构造设备行，将 intent 发给 daemon；只有同一连接确认了已落盘记录的摘要，才会设置原 cgroup 的 swap 与各设备 I/O 控制并向原 PID1 请求 seal。重试只检查设置与 seal；原件不全、daemon 未确认或物理设备不受支持会返回错误。删除期间由原 cgroup 目录的设备、inode 和 mount ID 限定清理对象。

成功创建后的 daemon 重启还会比对 Store 中的 create/pair、actor 记录的原始 intent 以及 PID1 实际返回的 seal。仍保留原 PID1 和挂载的 Attempt 会重读物理设备清单与当前 cgroup 行；已正常删除的记录必须有最后一次 seal、同一 actor 的清理结果和原 cgroup 的缺席观察。原 actor 替换、部分提交或原件丢失时恢复保持待处理。

FileStore 第一次打开合法的 v17 文件时，沿用原有的原子迁移流程改写为当前 v18 封装。迁移保留 v2 I/O intent、原始 receipt、回滚记录、存储策略和永久身份预留。再次打开当前版本且无 retention 变化时，原始文件字节保持一致。

daemon 落盘成功后、发回写入授权前，还会再次核对连接对端的 pidfd 和身份。actor 仅在设备、控制器与借用目录的读回和关闭均成功后记录完成回执。丢失最终客户端响应可通过同一 actor 的只读复核收敛；未确认的关闭不能靠另开一组 FD 转为成功。Start 在 actor 的 Attempt 锁内也会复核控制器行和 seal。原 cgroup 的删除一旦尝试，后续请求只观察是否已缺席。

### 无 Workspace 的 Executor 双盘公开验收

双盘用例将同一构建的静态 shim 放入普通 ext4 盘的私有目录。R2 的副本权限为
`0500`，原 PID1 在 Create 期间按启动约定拒绝了该文件。用例现以独占方式写入，
随后在原文件描述符上设置并读回 `0555`、核对长度，再复核源码构建的字节摘要。
两种 Workspace 配置使用相同的复制步骤。

`TestNativePublicExecutorIO` 使用专用的一次性 rootful guest，同时要求标准 rootful opt-in、`MYDOCKER_PUBLIC_EXECUTOR_NATIVE=disposable-kvm-public-executor-v1` 和 `MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=io`。guest 提供预先挂载的私有 ext4 分区 `/m5e`、`/m5q`，后者启用项目配额；这两个分区必须由两个不同的 guest 整盘设备支持。测试复用同一候选的 OCI、静态 shim 和受信 Executor，并将同摘要的 shim 放入 `/m5e`。

用例每次只运行一个善意 Attempt，限制为每盘读写各 1 MiB/s、读写各 64 IOPS。它通过公共 API 完成 Create/Start/Stop/Delete。原始证据位于 guest 的 `/m5e/evidence`，包括独立盘点的 sysfs 全盘身份、六项数据源、原 cgroup inode，以及从同一原目录读取的 `io.max`、`io.stat`、`memory.swap.max` 和 `memory.swap.current`。运行中重开 daemon 后再次对照上述证据；正常删除后重开，并检查原 cgroup、Attempt、Workspace lease 及额外挂载均已清理。该用例是正确性验收，不用于报告带宽或 IOPS 性能。

### 带 Workspace 的 Executor I/O

当 Bundle 和创建请求绑定同一份 quota Workspace 租约时，actor 从仍持有的源目录 FD 增加第七项 `workspace`。它重新读取 ext4 UUID、inode、generation、属主以及对应整盘身份，并在落盘与控制器写入前后对照固定挂载、原 namespace pin 和 PID1 的完整挂载表。Store 将这条源记录关联到同一次 Attempt 的租约和原 Bundle。重新验证已采用的 rootfs 回执时，只还原 acquisition 时的 Adopted 标记，其他字段须逐项相等。

`TestNativePublicExecutorWorkspaceIO` 使用专用 `MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=workspace-io` 和已有一次性 KVM opt-in。它要求两个不同整盘上的 ext4 分区，通过公共 API 创建 quota Workspace 及带 I/O 限制的 Attempt。受信 E 在固定挂载下独占创建一个小文件，写入本次进程的 incarnation，同步后重新打开读取。验收在 Ready、daemon 重连后及 Attempt 删除后独立核对源文件，保留文件直至公开删除 Workspace；还检查真实 namespace 挂载、七项来源、两条 cgroup 设备限额、独占租约的双重清理证明和最终保留的 release 历史。

同一 actor 在重连时也把 I/O 中 Workspace 行的 inode、generation、UUID、UID 与 GID 对应到该次已附加或已释放的原 lease。恢复核对完整 I/O intent 及 create 收据，再使用原 actor 的独立设备观察。

在同一次开机内，已成功 Delete 的 Executor Attempt 允许先于 daemon 重开删除其 Sandbox。
actor 在创建时记录管理根和 Sandbox 父 cgroup 的身份。恢复核对成功 Delete 的 operation
和 fingerprint、原有清退记录和已关闭的描述符，然后从原管理根只读复查缺席。父目录还在时
必须匹配出生时的身份，并确认 Attempt 子目录缺席；父目录已删除时，须在同一根目录
描述符上两次确认父名称缺席。根目录的具名引用、挂载身份和 boot 必须保持一致。
带 I/O 的 Attempt 还要核对原 I/O admission、PID1 seal 和独立的 cgroup 删除确认。

### 公开 OCI Workspace 的完整挂载表读回

双盘 Workspace 验收在 Created、Running 和同 boot 重开后分别保留原准入表、原 PID1
新读出的表，以及夹在这次读取前后的两份 Workspace pin 观察。每次仍检查七个物理来源、
两块整盘的四轴 `io.max` 和 swap 内核读回，最后核对原租约、cgroup、配额及挂载的退休。

私有 actor 查询仅在已完成 I/O 准入、原 cgroup 和原 Workspace 绑定仍存活时可用。
查询复核既有 I/O seal、七个来源和原 pidfd。随后 PID1 在其锁定线程持有的 proc task FD
下新读完整 `mountinfo`。采样字节必须与已签的 IOIntent 完全一致。这个查询没有持久化
格式变更；旧 actor 遇到新观察请求会返回错误。

夹具另从来宾外层 PID namespace 持有并进入原 Workspace mount pin，保存 namespace、
根身份和未经改写的原表。两份外层采样须逐字一致。与 PID1 对照时，只允许出生时真实配对的
同一条 binfmt autofs 挂载在 pivot 后的固定 oldroot 路径显示两种原始 `pgrp`。
挂载 ID、父 ID、设备、源、管道 inode、标志、其余各行及顺序均须一致。此前 R4 的原包保留
了 PID1 准入表，首个 Created 比较失败时，外层读者的原字节未被保存。
