# M5 源码恢复与重新验收：2026-10-23

**M5 已在专用节点边界内达到 Verified，M6 尚未开始。** 当前结论对应冻结运行时 `3aaf77d7`。同版完成 29 项验证，公开仓库和本地送验源码的 Git tree 已逐项核对。此页保留源码恢复过程及历次结论。[最终验收报告](m5-final-3aaf77d.md)

2026-12-04，冻结运行时 `327915b9` 的 16 项正式场景已验收。另有一场独立百轮内存诊断及专用节点隔离补验。下方各轮保留当时的版本和结论。[本版裁定、命令与原件](m5-final-327915b.md)

## 恢复依据

用户确认 `/home/steven/m5q` 和 `/home/steven/m5w` 已丢失，并授权重新处理。
10 月 2 日的联合树、后续未提交实现和对应原始证据不可用。主仓库对象库也没有
`56d84ba`、`f225174`、`dbea25d`，不能根据文档重新生成相同 commit 或冒充原证据。

第一轮恢复树为 `/home/steven/.codex/worktrees/m5-reacceptance/mydocker`，基于仍存在的
`9fb72444473c3c4d8deb49c77cf6f4e26b78caf0`。主工作树的原 HEAD `1531ed4`、索引和
未提交源码已保存独立原件。恢复时逐文件比较得到 592 个相同文件、65 个不同文件、157 个仅在
存储分支中的文件，以及 10 个仅在主树中的文件。

恢复树保留存储分支的启动 discovery/activation、完整库存检查、私有 Snapshot quota
准备/取消和 Workspace 源实现；迁入主树的八个 watch 文件及七个依赖接线文件，并
保留两份后续交接文档作历史。不能仅复制新增 watch 文件而遗漏 HTTP 路由和 capability。

## 本轮工作顺序

1. 恢复统一源码，验证普通正确性、race、vet、构建和真实 `mydocker_rootful` tag 编译。
2. 重建独立 OS daemon SIGKILL 门，核对原 Attempt、Start operation、进程身份、输出、
   自然退出与最终清理；纯进程测试不执行宿主 namespace/mount/cgroup 操作。
3. 冻结候选及源码清单，在全新、专用 KVM 内重新执行已有 M5 内核套件和新 crash 门。
   每个角色使用独立 UUID/child disk/run，启动前执行明确的只读 preflight。
4. 重新实现下表的缺失链路；每个行为增量都需要功能文档、普通反例和适用的原生门。
5. 同一最终候选完成组合、安全、fault/reboot、stress 和 owner-verified 清理后，才可将
   M5 标为 Verified。通过一个角色不能代替本步骤。

## 可恢复能力与缺口

| 能力 | 当前实现与已取得的证据 | 剩余验收责任 |
| --- | --- | --- |
| restricted-v1、devpts、日志完成、Workspace source/attachment、输出配额、时限 | 已恢复，既有 R6 的十组套件全部通过并复核 | 最终组合候选仍需独立验收，不继承其他 revision 的资格 |
| durable event watch 与 quota capability | 已从主树完整整合 | 普通 API/client/daemon/server 契约及 race |
| daemon same-boot 重连 | 实例重开和独立 OS daemon SIGKILL 均在既有 R6 通过 | 新存储/执行器接线后的恢复及跨 boot 组合 |
| Snapshot/Workspace storage quota | allocator EDQUOT、namespace pin 和修复后的 Overlay R3 原生通过；reserve-only 取消普通通过；旧 R2 失败保留 | 完成公开策略、guard、引用释放、逆序清理与恢复 |
| I/O 四轴限制 | 四轴 cgroup 原语与设备观察器已重建；双盘只读观察门通过 | 公开策略、持久绑定、四轴 enforcement 及 reboot 门 |
| AppArmor E/C 边界 | R6 新收紧合同 22 项原生通过；旧 R5 仍失败 | 与 seccomp/Executor 合并后的真实安全门；foreign pathname 引用边界 |
| Executor/command 的 PTY、后台命令和安全域 | 受信参考程序与私有固定 C 出生组件已实现并通过相关普通检查 | 固定 C 原生、任意命令树、PTY、cancel/deadline、引用封闭及公开接线 |
| crash/fault/reboot/stress | 既有 OS crash 和受限 32 次顺序压力门通过，组件故障反例已实现 | 最终同候选完整矩阵、长期趋势库存与全部资源清理 |

本地验收仅允许一个受限 runner：1 CPU、1536 MiB 内存、swap 0、pids 128；整盘
读写各 10 MiB/s 和 256 IOPS。原生测试仅在可销毁 KVM 内运行，普通 Go 使用非 root
受限容器或 AutoDL；开始前核对实际 kernel 限额，上一任务关闭后才启动下一项。

历史 AppArmor R8 和 OS crash R2 只保留文档结论，本轮没有原件可复核。Docker 中存在
I/O R4 的已停止 runner，退出码 255，其三个 bind 源盘已丢失；仅凭 runner 元数据不能
判断 native 结果或停机原因。相关失败记录保持原样。

## devpts 初始 Create 的显式传输重试

后续候选仅在 `createRootfulM5DevptsAttempt` 的初始 `CreateContainer` 使用
`createM5DevptsContainer`：最多调用三次，保持原总 context、现有客户端每次 45 秒
上限、同一 operation ID、Sandbox 路由和完全相同的 JSON 请求内容。每次调用从首次
冻结的 JSON 独立恢复请求，避免 argv、environment 或嵌套策略的引用改变后续提交。
其他 API、重放断言与原生套件不使用此辅助函数，生产 deadline 没有改变。

只允许客户端分类为 `TransportError` 的不确定传输失败，或已通过客户端协议校验、
关联原 operation、HTTP 504、`deadline_exceeded` 且 `retryable=true` 的远端错误继续。
总 context 结束、调用取消、conflict、operation_expired、未知/损坏协议及其他远端错误
立即停止；三次耗尽仍使场景失败。成功仍须通过原有 phase、RootfsView 和 Security
断言，重试不生成新的 Container Attempt。

每次调用通过 `t.Logf` 输出固定 `M5_DEVPTS_CREATE_ATTEMPT ` marker 及 JSON，保留
顺序、原 operation、Sandbox、请求体 SHA-256、错误 code、完整错误文本和是否继续。
成功行也保留，先前失败行不会被最终成功覆盖；该 SHA-256 是实际 JSON body 的摘要，
不是服务端规范 fingerprint，Sandbox 路由另有字段。完整 Go test JSON 原件是重试证据。

无特权回归覆盖相同 ID/字节、嵌套数据隔离、三次上限、关联与错误分类、原 context
取消和迟到成功。此变更尚未通过新候选的原生 devpts 验收，不取得任何既有 revision
的资格；`22c1c20e2f5fdeb73d3cc694511c947222e19b29` 的 R2 EOF、active Create 后 Delete
冲突及残留失败保持原结论，不能用后续重试成功改写。

## 本轮证据位置与规则

普通检查保存在恢复树相邻的 `verification-20261023/`，VM 工具和新原件保存在
`acceptance-20261023/`。初始 `original-main-sha256.json` 保存主树 667 个输入文件摘要。
每次正式候选须保留独立输入清单、命令、exit status、输出和测试前后摘要；运行中被
修改的输入不能当作最终冻结候选的验证。

主机 Go 为 `go1.27.3-X:nodwarf5 linux/amd64`；原生环境使用保留的 Go 1.22.2 和
固定 Ubuntu 24.04/Linux 6.8 资产。普通主机不运行特权测试体，不改用户 Documents
目录权限以绕过 FileStore 的安全祖先检查。测试耗时不作为 benchmark。

恢复整合期间的 `go test -count=1 -json ./...` 与 `go test -race -count=1 -json ./...`
均退出 0，覆盖 38 个包、2047 个顶层测试（7677 个含子测试）。两项 skip 分别是明确的
子进程辅助入口，以及临时文件系统没有更新 atime 的环境限制；后者不能算作覆盖通过。
全仓 `go vet ./...`、`go build ./cmd/... ./evaluation/cmd/...`、实际
`mydocker_rootful` tag 的空集编译和 vet 也退出 0。

首次 ordinary/race 都退出 1：`TestV1UDSLifecycleSurvivesFileStoreRestart` 把 UDS 放在
较长的仓库路径下，导致 staging socket 超出 Linux 107 字节限制。仅将测试 socket 改用
短私有临时目录，保留 FileStore 的安全祖先与生产校验；修后定向 ordinary/race/vet
和上述全仓检查通过。原失败输出保留。

新 OS crash 门的纯进程测试、race、tagged 编译/vet通过；独立 peer 用确定性的 context
竞态证明旧清理条件会丢弃未关闭 pidfd 的进程 owner，修后通过，旧条件的 overlay
负向验证仍失败。32 次顺序压力门也完成纯 namespace 复用/socket 夹具、race 和 vet；
每轮保存释放前后的身份、输出、mount 表及资源趋势。两者均等待原生执行。

这些结果属于恢复整合门，未冻结输入期间的检查不会冒充正式候选验收。最终候选和
原生结果在实际完成后追加，当前不得据此声明 M5 完成。

下一 milestone 仍为 M6；本轮不自动开始性能基线、profiling、优化或集群开发。

## 第一轮原生结果与夹具修复

已冻结 `98e1857b6e8b44b073f22f58bf9c4bf23ecb5ac1`（841 个源码输入）并保存 bundle。
在三台独立 UUID 的 fresh KVM 中，security、OS daemon SIGKILL、32 次顺序 lifecycle
stress 已分别通过唯一原生执行、source-before/after、原 archive 一致性、postflight、
正常 poweroff、runner exit 0 和三层磁盘链/只读基盘摘要核验。

- security：四个子场景及顶层通过；独立读取 parent/child 原始事实确认 UID/GID 65532、
  capabilities 全零、NNP=1、seccomp=2/filter=1。
- OS crash：两个顺序 Attempt 的原进程均自然 exit 23；独立核对实际 daemon Wait 为
  signal 9、signal 9、最终 exit 0，以及公共删除后的原 owner 资源缺席。
- bounded stress：32 个 Attempt、五次 daemon 实例重开、逐次强身份清理；检查点
  4/8/16/24/32 的测试进程 FD 均为 13、goroutine 均为 12。owner 历史按设计保留为
  completed+1，RSS 与历史字节增长也原样保留，不作长期无泄漏或性能声明。

第四台 devpts VM 失败，native/verify 均退出 1：fixture 仍断言 FileStore envelope v10，
而当前生产 writer 已为 v15；首次 created 状态采集便中止，没有执行后续 PTY 断言。
失败 archive SHA-256 为 `9fa42eb288c4c3c2e7f981bac0bf93eff1894ef53952d10bd3b0a46a8ebbbfa7`。
postflight、正常停机与磁盘闭合均为 0，无重跑。其余六个角色没有开始。
第一轮总结位于 `acceptance-20261023/r1-summary.json`，SHA-256 为
`bfa73bdcaad2c6b2b1ea16d437590408c80425a31887c049c8b8129d3202289c`。

修复范围仅是 native fixture：devpts(v10)、Workspace(v12)、output quota(v13) 与
wall-time(v15) 改用同一严格当前 envelope/checksum 读取器，各自资源图核验保留。
普通测试直接读取真实新 FileStore，并拒绝旧/未知版本、坏 checksum、重复字段和
空 payload；没有把版本条件改成范围，也没有修改生产 schema。第一轮原候选与原件
保持不变。修复候选位于独立 `m5-reacceptance-r2` 工作树，后续重新冻结后使用全新
VM；第一轮通过的范围不自动扩展到新候选或完整 M5。

## 第二轮失败与第三轮准备

第二轮冻结 `22c1c20e2f5fdeb73d3cc694511c947222e19b29`（842 个输入），在全新
devpts VM 执行一次。初始 Create 出现 EOF，状态保留为 `running/prepare_streams`；
真实 Snapshot 已留下 staging intent、parent 和 upper 原件，尚无 work、metadata、
rootfs mount 或 init。随后 Delete 因 active Create 冲突而失败。原始资料中没有 OOM
或 panic；没有堆栈证据能将迟滞归因于某个具体系统调用。

native、postflight、verify 均退出 1；keeper 和 cgroup 残留如实记录。证据采集、正常
poweroff、runner exit 与磁盘闭合检查完成，VM 已停止。没有在失败 VM 重跑，其余九个
角色未启动。原 archive SHA-256 为
`4931e0444ebe0ecb93a2f718421fc4d645f20ccb5e55098d4370820283f355cb`；
第二轮摘要 SHA-256 为
`3a6de85e44e058f1407344bea446a63c60912c7bf5192c1b5d063ae91a2b1ac1`，
位于 `m5-reacceptance-r2/acceptance-20261023-r2/r2-summary.json`。

后续组合树为 `/home/steven/.codex/worktrees/m5-next/mydocker`。修复/API 回归将处理
context 与响应传输的期限分开：handler 的原 30 秒期限不变，首次响应写入才启用
有界 write deadline；协议解析错误仍受服务器 write deadline 约束。显式拒绝 Expect
避免隐式 100-continue 绕过此边界。真实 UDS 反例验证调用方可收到关联的超时响应，
并保留旧 EOF 反例。此修复不证明已找到第二轮迟滞根因。

真实 FileSnapshotter 中断回归验证 upper 创建之后的 context 取消/超时：原 Create
请求与 operation ID 可续接，原 inode、owner 和控制记录不被替换；原 Delete conflict
也不会因稍后创建成功而被改写。另补齐 Snapshotter 测试替身缺失的只读库存方法，
保留首次组合测试因此 panic 的原失败输出。

在 `80ef9eec1685791b39e58532a57726d5d82b978e` 上，完整 ordinary/race 均退出 0，
覆盖 38 包、2065 个顶层测试、7740 个含子测试，857 个输入前后完全一致。两项 skip
仍是辅助进程入口和 atime 环境限制。原件位于
`m5-next/verification-integrated-20261023/repaired/`。随后整合了上文 devpts 有界
同 ID 重试及独立 [trusted Executor 参考夹具](features/trusted-executor-reference.md)；
后者不是新的运行时入口，当前只覆盖 pipe、单活跃命令和有限输出，没有取得 PTY、
后台命令、cancel/deadline 或 hostile-code 安全资格。其三个独立反例及修后 race 原件
保存在 `m5-executor-rebuild/executor-verification-20261023/`。

I/O 的四轴解析、完整 `io.max` 校验和合法 idle `io.stat` 读回已补齐普通/race 反例，
仍是内部原语；公开策略、实际设备绑定、恢复与双盘/reboot 门尚未完成。Snapshot 的
原件保留和恢复拒绝也已加强，但公开 quota 的完整 image-to-process 链仍未完成。

第三轮使用 `m5-next/acceptance-20261023-r3/` 的十份独立配置，先 devpts，再
Workspace、output、logs、wall-time、reconnect、source、security、OS crash、stress。
所有 UUID、run、端口和磁盘路径均与前两轮不同；冻结输入、明确 preflight 后才可
逐台执行。任一失败保留全部资料并停止本轮，不把前两轮结果拼成第三轮通过。

## 第三轮原生失败与 Kill 观察重试

第三轮冻结 `92b19565c5079a2c22b320d8b0739d4a58103b32`（867 个输入）。全新
devpts VM 的 UUID 为 `4ed46a9d-ee7d-4a22-8528-98a86bcb1d1e`，boot 为
`23c02fef-2a1e-42d5-a926-d6c9de86e239`。prepare 通过，两次初始 Create 均在
第一次提交成功；两个私有 devpts 探针、原操作重放和 daemon 实例重开后的首个
Container 身份比较均通过。测试在重开后的第一个 Kill 返回 `unavailable` 时失败。
native、test、postflight 和 verify 均退出 1，其余九个角色未创建。

原始事件表明 `op-rootful-m5d-a-kill-container` 于 10:08:54.774110 UTC 送达 SIGTERM，
terminal 原件记录 workload 于 10:08:54.775058 UTC 退出。10:08:59.984354 UTC 的
测试错误为 `workload supervisor is temporarily unavailable`；同一 Kill operation
随后于 10:09:01.263288 UTC 持久完成，Container 为 Stopped、captured SIGTERM、
OOM=false。这些时间仅用于原件因果核对，不是性能样本。原 fixture 只记录了错误
文本，没有保留该响应的完整 HTTP status、request ID 或 error envelope；不能反补
这些缺失的 wire 事实。503/retryable 分类来自同候选的 API error mapper。

该窗口符合已有日志封口契约：terminal 持久化及输出 seal 完成前，shim 的 Inspect
和 Signal 可以返回 unavailable；Kill 保留已送达信号的 checkpoint，后台 watcher
继续原操作。后续同 ID 重试不重复初始信号、不延长已持久的 grace deadline。此证据
不支持把首错解释为 Create EOF 或尚未启动 supervisor，也不将内核等待栈猜测为
某个具体 Go 调用的瓶颈。

失败时存在两条 shim、一个 OverlayFS mount 和专用 cgroup 残留，原 postflight 保留。
已采集完整 Go JSON、state/operation/event、两份 terminal、原始 workload log，以及
journal、dmesg、进程/线程 stat、wchan、kernel stack、FD、mount 和 cgroup 库存。
随后仅正常 poweroff，runner exit 0/Pid 0，磁盘三层链和只读基盘摘要闭合；源码
before/after 与冻结的 867 个输入一致，archive 关键文件原字节一致。原 archive SHA-256：
`7636c9432ceeb557de6e83afc953e173ed1f4dee98226ffee2036aba259c188f`。
`m5-next/acceptance-20261023-r3/r3-summary.json` 的 SHA-256 为
`6ad4d9e4393bcf8fb5d36e34e3314af0f01bc6e63f96057e3e1dc8e33c092b5b`。
未在失败 VM 重跑，也没有用正常关机替代原生 cleanup 通过。

下一候选只在 devpts 重开场景的 Kill 使用 `killM5DevptsContainer`。最多三次显式调用，
保持原总 context、Container 路由、同一 operation ID 和完全相同的 termination policy，
不增加 sleep、不改变客户端或生产 deadline、不放宽既有 stopped/captured 断言。
仅完整有效、关联原 operation、HTTP 503、`unavailable` 且 `retryable=true` 的
RemoteError 可继续；TransportError、504、其他远端错误及 context 结束都立即返回。
这不改变 `pkg/client` 自身已有的传输行为，也不扩展初始 Create 辅助函数的错误范围。
每次合格错误后、还有提交额度时，先用原 context 调用一次
`WaitContainer(containerID, attemptID, 10000)`，最多两次。该只读调用等待精确 Attempt
的持久状态；返回尚未满足的合法快照后也只沿原 Kill 继续，不延长既有 grace deadline。
Wait 错误、身份/快照不合法或 context 结束立即失败；即使 `satisfied=true`，也必须
再次提交原 Kill 并通过其响应和原终态断言，不能把 Wait 当成 mutation 成功。

每次显式调用保留 `M5_DEVPTS_KILL_ATTEMPT ` JSON marker，包括实际请求体摘要、
Container 路由和 operation、原错误、context 错误、是否继续，以及实际 RemoteError
的 HTTP status、response request/operation ID 和完整 ErrorEnvelope。没有远端错误
时上述响应字段为零值/null，不虚构成功响应的 wire 状态。普通确定性反例覆盖同请求
续接、三次上限、完整错误保留、相关性/错误分类拒绝、原 context 取消和迟到成功。
每次 Wait 的完整响应、错误和选择器以独立 `M5_DEVPTS_KILL_WAIT ` marker 保留，
同时验证 Wait 的顺序、两次上限、未知 outcome 保留、错误/身份漂移失败，以及
已满足 Wait 后仍必须收到有效 Kill 响应。第四轮必须用新候选、新 UUID 与新 child disk
重新验收；本修复没有取得原生资格。

## 第四轮结果与 2026-10-25 续接

R4 冻结候选 `7921fc1f5c5abf2f159c25fffd96953b6560a9ac`，共 868 个源码输入。
前三个独立 fresh KVM 的 devpts、Workspace attachment、output quota 分别通过
4、4、3 个含子测试检查，原生、postflight、verify 与正常停机/磁盘闭合均为 0。
其 archive SHA-256 依次为：

- devpts：`009726d0d30079641a541529e8e943767445ffb85a139d41de6406db5a96528a`。
- Workspace：`e1e52731c09b042c7cdef877a4b9582793a1e086f23e5ee395f1313f6bbf027d`。
- output quota：`af50a0727f7d49848f0ab453687d7c357593da6514b48719271fe5f7f5c6189a`。

logs 在 `signal_descendant_drain` 失败：前两个场景通过，第三个在 daemon 重开后的
单次 Kill 返回 supervisor unavailable，第四个没有执行；native 退出 1，串行驱动停止，
剩余六个角色没有创建。原 logs VM 没有完成 collect/normal-poweroff/close；其 runner
虽退出 0，console 明确记录 QEMU 收到 signal 15，不能补记为正常关闭或验收通过。
后续宿主重启后也没有重新启动这台 VM。

2026-10-25 只读取证保留原 qcow2、console 和命令输出。在固定 runner 中将三个原盘
只读转换到独立派生 regular file，再由普通用户使用只读 debugfs 导出原 guest 文件；
没有宿主 mount、guest 重启、journal replay 或原盘修复。派生 ext4 与转换盘中的完整
分区范围逐字节核对。取回原 `test.jsonl`、test status 1、guest postflight status 0、
原 source-before/after（与冻结清单一致）、FileStore、terminal 和日志；这些资料归为
离线恢复原件，不能冒充缺失的在线 collect archive 或 normal closure。

原状态记录的同一 Kill operation 在 10:41:58.163865603 UTC 已送出 SIGTERM；child
finished 为 `.16440245`，terminal 原件 recorded 为 `.175234639`，Go JSON 的
Unavailable 错误输出为 `.246228611`，随后 event 30 在 `.398847355` 观察到 captured
SIGTERM，event 31 在 `.425953057` 提交原 operation succeeded。清理后原 Container
与 Sandbox 已删除，guest postflight 无剩余 work mount、cgroup 子项或 workload 进程。
原失败没有保存完整 HTTP error envelope，故 503/retryable 分类只能依据相同源码的
错误映射推断；原始文本及状态时序本身不等于 wire 证据。

证据位于 `m5-reacceptance-r4/acceptance-20261023-r4/offline-recovery-20261025/`。
R4 的失败、未完成关闭与原盘均保留；前三通过仍只绑定 R4 候选。

## 共享 M5 Kill 夹具的窄重试

第五轮仅扩展已有 R4 devpts 的合法 finalization 观察窗口处理，将算法搬入
`cmd/mydockerd/m5_kill_retry_test.go`。保留 devpts 薄包装及原
`M5_DEVPTS_KILL_ATTEMPT ` / `M5_DEVPTS_KILL_WAIT ` marker；logs、Workspace、
security 的终止检查和 OS-crash/stress 的失败清理使用同一核心与通用
`M5_KILL_ATTEMPT ` / `M5_KILL_WAIT ` marker，不复制算法。

每个调用保留原 context、operation ID、Container/Attempt ID 与终止策略。只有关联
同一 operation、有效 envelope 的 HTTP 503 unavailable 且 retryable=true，才允许
在同一总 context 内执行一次精确 Attempt 的 Wait（上限 10000 ms），随后重放原 Kill。
最多三次 Kill、两次 Wait；Wait 成功不替代 Kill 成功，失败或身份/响应校验失败即停止。
不延长总 deadline、重设 grace、不更换 operation 或改变最终 captured/信号/排空断言。
每次调用保留原错误与完整 RemoteError envelope；普通传输错误、504、取消与其他错误
都不适用此重试。此次更改不改变生产 API、状态版本或超时行为。

第五轮必须在新候选上用十台全新隔离 VM 重新执行十角色；不能把 R4 前三通过的证据
移贴到新 revision。普通测试、反例、原生结果与关闭情况在实际完成后另行记录；当前
M5 仍为 In progress，M6 未开始。


## 第五轮结果与第六轮 Start 夹具

R5 冻结候选 `6aa113d9e703981a88a90ab67861be341912bc17`，868 个源码输入；
logs 先行的新 VM UUID 为 `6c57c755-944e-4be1-bd94-b2d68d81ec63`，boot ID 为
`1854da4d-0087-4fbe-8c2b-6fa8f617d5ae`。首个 binary 场景在单次 Start 返回
Unavailable 时失败，native/postflight/verify 均为 1，后九个角色没有启动。
collect、正常 poweroff、close 均为 0，runner 最终 exit 0/Pid 0；原 VM 没有重跑。
archive SHA-256 为
`04166ae3723317ca8bdb751fb984c9153f3969ca94bda4a353898ca8871fc5ac`。
证据位于 `m5-reacceptance-r5/acceptance-20261025-r5/runs/logs/`。

原 Start `op-rootful-m5o-b-start-container` 在 04:32:19.252006737 UTC 已持久化
release_start_gate；child 在 `.277335384` 自然 exit 23，terminal 在 `.286028694`
记录，Unavailable 输出在 `.287975505`。Start 原 operation 仍 active；没有其最终
succeeded 原件。原日志 12 帧与完整双流数据、footer 的 checksum/binding 在只读取证中
验证，但这不替代失败的原生断言。错误没有保存 wire envelope，不能宣称已实际捕获
503/retryable。旧 cleanup 已经注册并执行；它只在 running 时 Kill，在 starting 时
直接 Delete 遇到 active Start 冲突且吞掉错误，留下 keeper/init cgroup。正常停机
不等于原生 cleanup 成功。R5 首错不适用 Kill 的 Wait 策略：终态 watcher 不推进由
客户端持有的 active Start，Wait 不能使原 Start 成功。

R6 在独立树中增加 `startM5Container`，只供正常 M5 验收请求使用。每次保留原
context、operation ID、Container 路由及空 JSON 请求体；只有有效且关联同一 operation
的 HTTP 503 unavailable、retryable=true 才继续。最多三次调用，中间分别等待 1s、2s，
受同一原总 context 限制，不重启 daemon、不重设 deadline、不用 Wait 或读取状态
替代 Start 响应。19 个正常 Start/transport replay 调用迁移到该夹具；故意缺失 exec、
unknown outcome 及错误重放反例保持单次原调用和原断言。

`M5_START_ATTEMPT ` 逐次记录完整原始 RemoteError envelope、HTTP status、request/
operation ID、请求体 SHA-256、Container 路由、context 错误与继续决策；
`M5_START_PAUSE ` 记录有界等待及其中断。成功/本地错误没有远端 envelope 时不虚构
wire 证据。纯测试注入 pause，检查 1s/2s、三次上限、错误相关性、取消/过期和原错误
保留。engine 的确定性回归从 release checkpoint 后的 Observe unavailable 开始，
验证错误 op 不能推进，原 op 重放可记录自然 exit 23 并成功，gate 只 release 一次。

logs 注册专用失败清理，保留已有 30s 独立 cleanup 预算；这不延长失败原生请求的
验收 deadline。starting 先有限重放原 Start，再查询最终状态；running/stopping 使用
原 Kill 策略，只有 created/stopped/deleting 可 Delete。每个清理和 daemon 关闭错误
都报告为测试错误，不能吞掉或将失败改成成功。每次 GetContainer 都核对原 Container/
Attempt，身份漂移立即停止后续 mutation；Kill/Wait 始终使用原选择器。
全局 M3 cleanup 保持原行为。
R6 仍须经源码复核和十角色全新一次性环境验收，不能移用 R4/R5 的通过部分。

## 2026-10-25 普通验证续接与主树恢复

宿主中断前未结束的 race 执行保留为中断，不补记通过。续接后在冻结的整合候选
`7209475386762a4310b353a8483a8c1f3b299185` 重新完成全仓 race、外部可信 Executor
race、独立 PTY pollability 反例、全仓 vet、真实 rootful tag 空集编译/vet、module verify
及三个运行时入口和 evaluator 构建，全部退出 0；前后 882 个输入摘要不变。全仓 race
覆盖 39 个包、2101 个顶层测试、7930 个含子测试检查，无失败。两个 skip 分别是专用
子进程入口与当前文件系统无法观察 atime 更新，后者不算覆盖通过。
原始命令和状态位于 `m5-integration/verification-resume-20261025/summary.json`。

后续 `e50ec960b984961b11ba3005843707701f466229` 的 pure storage policy 抽取、allocator、
Snapshot/filesystem 与 I/O observer 普通检查、全仓 vet 和 tagged 空集编译均为 0，
892 个输入不变。主开发目录逐文件同步为该候选的 892 个输入：新增 25、替换 39、
原样 828；原 HEAD 与索引不变，未推送。覆盖前原件位于
`m5-integration/main-sync-20261025/main-before-e50ec96.tar.gz`，SHA-256 为
`434a7acd3055b619d70f680916cbcbcadecbc2d87ec2c6cf6ad91e21b437314a`。
该同步是恢复检查点，不表示后续组件已经在主树验证。

`0a3d352b77efe02ebda5f2f9afc3bf7df4e7546f` 的 quota 创建前缀清理收紧另通过
engine/filesystem/mount/provider/Snapshot 普通与 race、相关 vet、daemon tagged 空集
编译，均退出 0，901 个输入不变。只允许经原 target/owner 锁复核、尚未可能创建 init
的三项或四项 receipt 前缀；五项起拒绝，不能把未返回 receipt 解释成未产生进程。
后续必需 exposure 原件、原生配额组件门及 E/C AppArmor 增量有各自候选和检查，不继承
以上全仓结果，尚须在最终整合候选再执行适用检查。

当前恢复出的 I/O observer 和 E/C seccomp/AppArmor 仍为内部组件。公开 storage/I/O
策略、独占 quota mount namespace、执行 guard、完整引用释放、真实 Executor launch
以及 crash/reboot 与组合门未闭合；本记录不把组件编译或单项原生通过写成完整 M5。

## 第六轮完整结果与 2026-10-29 复核

R6 候选 `652d1d12cb33f5aa174bcedec655f79d341e2fd9`（873 个输入）的十组原生套件
已于 2026-10-25 05:03:55 UTC 全部结束。10 月 29 日只读续接审计重新核对原冻结清单、
各 archive/source-before/source-after、postflight、实际 runner owner/退出状态及磁盘
与只读基盘摘要。所有角色唯一执行、全部 36 个含子测试检查通过，无 skip/fail；
native、collect、正常 stop、close 与 verify 均为 0，驱动总退出 0。
原 `progress-latest.json` 停留在 7/10，只是过期的中间摘要，保留原样。新完整审计为
`m5-reacceptance-r6/acceptance-20261025-r6/resume-audit-20261029/r6-complete-summary.json`，
SHA-256 `14d4062393b2380f8ca58a58394073a4315126fb6d5a0c0535c02c50ca9819d5`。

| 角色 | 含子测试通过数 | 原 archive SHA-256 |
| --- | ---: | --- |
| 日志完成 | 5 | `1b535193957b2b374080f9d2735944b24c16e699e71692bc2e994e66f481715c` |
| 私有 devpts | 4 | `78a96201dc4d1a121fbc14978276829abc43f2263da979a09c46a40042c060d0` |
| Workspace 挂载 | 4 | `41697ed8522d0d26ee705b90cccc0fb6a23cbfd74d0fe85e4cae6be2c058262f` |
| 输出配额 | 3 | `848ef269ac05fab7c4067ac5bc339dc97b182a6491c50bb621de283e69c4aba9` |
| 执行时限 | 4 | `b7bc563637ceeb966524090db4fe52c9c0c3b468b197a7f2a95a9c71acc0a9cd` |
| 同 boot 重连 | 3 | `28f38075bace7c3d1308edb9b50a495d538565beb8c4a0ce4f3b6202326373c5` |
| 持久 Workspace 源 | 4 | `d0357185119c0ce4128fa30746535a845ca20aaf797149642b9eba4191c7dd74` |
| restricted-v1 | 5 | `fb9b0327f2fec6d2ecaeb8d1bf9dedd19cc05b1aa30e742725ec7413a0c1eb34` |
| OS daemon SIGKILL | 3 | `3bab7f94ec719407e0e6844666799388cc5ff78a227b3fd403713aa3998e6aa7` |
| 32 次顺序压力 | 1 | `17ada3ca00b8270e073315aaaa93f94cc10e515bc10a25543584ae04fa10a14a` |

security 中 `op-rootful-m5-legacy-start-container` 首次 Start 真实返回 HTTP 503、
`unavailable`、`retryable=true`，完整 response operation ID 与原请求一致；原 context
中的 1 秒等待后，第二次相同 operation/Container/空请求体调用成功。该 wire envelope
与全部重试 marker 已保存，不再用 R5 错误文本推断本轮分类。其余通过不代表每一种
重试分支都在内核套件触发；确定性普通反例继续负责其分类与上限契约。

这个通过只恢复了表中的既有 M5 增量资格，不覆盖新 allocator/I/O/Executor 组件，
也不完成 hostile-code、Workspace quota、跨 boot、完整 fault 或组合门。32 次固定压力
只说明此场景的逐次原身份清理和库存观察通过，不能推导长期无泄漏或性能结论。
R1–R5 失败与中断证据保持原样；完整 M5 仍为 In progress，M6 未开始。

## 配额组件准备失败与运行位置调整

2026-10-29，allocator 候选 `88661730287ed4f3657d2250543d76ba169dec55` 的
独立 VM（UUID `8ba8dd73-a3dc-437b-8992-6d5fd5045721`）在 prepare 阶段失败。
ext4 格式化退出 0，挂载退出 32；内核报告
`ext4_enable_quotas(type=2, err=-3, ino=12)`。原生测试未调用，不能记作
allocator 产品失败或通过。固定 Linux 6.8 的调用路径将此错误定位到 VFS v1
配额格式未成功注册或获取；原件不足以区分模块缺失、版本或加载策略问题。
后续新 VM 须先核对匹配内核的 `quota_v2` 配额格式支持；原失败盘不修复或重跑。

driver 退出 1；两次 collect 因尚无 `native.json` 而退出 2，实际部分归档保持原样。
teardown 与正常 poweroff 完成，runner `exited/Pid 0/Exit 0`；865 项源码原件不变。
独立失败摘要位于
`m5-storage-rebuild/acceptance-quota-allocator-20261025/closure-audit-20261029/quota-failure-summary.json`，
SHA-256 `b31762a359f25116db800bbd91b8226726068e0f00542783fbb7be041bbfdd94`。
这与已完成的 I/O 观察器组件门分开记录，不补记完整 M5。

用户随后要求减轻开发机负载。AutoDL SSH 已连通，普通验证迁至其独立私有目录；
实际 cgroup 配额为 25 CPU、90 GiB 内存。当前 AutoDL 容器无 `/dev/kvm`、Docker
或免密 sudo，非特权隔离环境创建返回 EPERM，不能直接执行现有 rootful 验收。
环境预检保存在 `m5-integration/autodl-migration-20261029/preflight.json`，SHA-256
`f0fbc754b106a74bdbea85dcfc0d2e13dc62c51cae87af17fcb2f8512e817cdb`。

用户已明确改为允许本地压力门继续，但须设置性能消耗硬上限，以保留其他任务的
资源。新配置为每次一台 VM、宿主 CPU 1 核/内存 1536 MiB/零 swap/128 pids，
guest 1 vCPU/1024 MiB；读写各 10 MiB/s 与各 256 IOPS，guest 串行编译。
必须通过实际 cgroup 与原进程身份读回后才开始；本段记录目标配置，尚不宣称已生效
或新压力门通过。普通验证优先在 AutoDL 串行执行；其环境不满足原安全门的部分
另在本地受相同硬上限约束的隔离环境接续，不直接在宿主叠加全仓 Go 任务。
任何超时、OOM 或资源不足都保留原结果，不能自动提高上限重跑。原有 R6、I/O 和
失败 quota runner 已全部停止，没有将 AutoDL 普通容器当成特权测试环境。

AutoDL 首轮 `3c7ea222e6701b6e8b949d99f369606c9ea54067` 的 ordinary/race 退出 1：
源码路径祖先 `/root` 无法被当前 UID 1002 逐级只读打开，初始 clone 目录继承 0775，
且长临时路径超过 UDS 限制。第二轮使用真实 0700 短目录后，FileStore 仍明确拒绝
公共可写的 `/tmp` 祖先，因此 preflight 即停止。没有改变共享目录权限或放宽生产检查。
首轮全仓 vet、tagged 空集编译/vet、build，以及独立 trusted Executor 的
ordinary/race/vet/build 均退出 0；不能将这些结果合并成 full ordinary/race 通过。

同时发现真实的测试兼容问题：Go 1.22 的关闭后 `File.Stat` 返回内部 closed-file
错误，不能依靠 `errors.Is(err, os.ErrClosed)` 证明关闭。`a382b4601c85739ecada12a36ab97d88f5e7f111`
仅改测试，使用标准库文档保证的 `File.Fd() == ^uintptr(0)` 并要求 Stat 失败，
不改变实际关闭行为。远端独立旧反例退出 1；修后定向 ordinary/race 各 8 PASS、vet 0；
overlay 故意删除 owner Close 后 7 个子场景及顶层均按预期失败。930 项源码前后不变。
已核对并取回的完整摘要为
`m5-integration/verification-autodl-20261029/autodl-verification-summary.json`，SHA-256
`722ab361bfefe5d23a79f0e56c2f14de94d9a6d2b3f0ba95ec45b19dd04b4005`。
远端本任务进程已全部结束；没有执行 native 或 C probe。

## 受限本地压力复验与校验器修复

`low-impact-v1` 首轮 `f9ec2202` 在 start 观察时未找到全部磁盘句柄，未进入 native。
五个磁盘辅助容器实际限额通过，VM 正常 poweroff/close；原观察未保存部分 FD 事实，
不能确定具体缺失项。修复后仅在 start、原进程和实际限额两次读回均不变时，允许
最多 90 秒只读等待；每次原始观察都保存。后续 phase 不重试，限额没有提高。

新候选 `1cd2a639b8f9c74c0fd591eae7d60d24b97685da`（932 个输入）于
2026-10-29 09:10–09:19 UTC 在独立 VM
`1d91375f-1bc1-465e-a49b-525ba68c7868`、boot
`fba7f039-c3f0-49aa-9f2f-347f2264c5c1` 执行一次 32 Attempt 压力门。
第三次只读启动观察在约 2.96 秒确认三层原磁盘 FD 均为 O_DIRECT。
实际控制器为 CPU `100000/100000`、weight 21、内存 `1610612736` 字节、
swap 0、pids 128；整盘 `259:4` 的读写各 `10485760 B/s`、各 `256 IOPS`。
guest 为 1 vCPU/1024 MiB，`GOMAXPROCS=1`、`GOFLAGS=-p=1`。
构建、native、postflight、collect、正常 stop 和 close 均退出 0。32 份 Attempt 原件
逐个确认 Start 原响应重放、exit 23、原进程和 namespace 引用释放、cgroup 删除；
五个 checkpoint 和最终 33 个保留历史 owner 的清理检查通过，源码前后与冻结清单一致。

截至 native-after，VM cgroup 的实际 `memory.peak` 为 `1126227968` 字节，
`pids.peak` 为 36，OOM/进程数耗尽事件均为零。原 `io.stat` 表明整个 VM 的构建及测试
I/O 计入受限整盘；这些是限额与归属诊断，不是吞吐、延迟或长期无泄漏结论。
原归档 `runtime-evidence.tar.gz` 的 SHA-256 为
`ad323c9c1a714427a106d62bba2a957d192a19846e858989b9de5afadbea05ad`。

最后的 host verify 因 `python -I` 下 `from validate` 不可见而退出 1，驱动总退出 1
和原 traceback 保留。未改变冻结代码或原结果，通过显式加载原 `validate.py` 的
独立 bootstrap 重新执行相同只读校验，退出 0；没有重新创建 VM 或执行 native。
代码随后改为按 harness 自身绝对路径加载校验器，新增隔离模式与同名外部模块反例。
独立审计位于
`m5-integration/acceptance-low-impact-20261029-r2/verification-recovery/acceptance-audit.json`，
SHA-256 `ed3d370a92f6fa0c24e34e64e1a30be9a97ab54e933b2e3ab43d26a60d324be7`。
该结果是本候选的有界压力正确性通过，不是原驱动全程零退出或完整 M5 通过。

同一 fresh VM 构建期间另做只读模块库存，确认当前 golden 的
`6.8.0-138-generic` 配置要求模块形式的 `quota_v2`/`quota_tree`，而匹配模块目录中
两者的 modinfo 与 dry-run 均报 not found。本次没有加载模块或改变 stress 环境；
新的 quota 专用 VM 将先提供并验证完全匹配的离线模块。这个新观察不能倒推出旧
quota R1 的唯一失败原因。

## 受限普通验证的目录替换夹具修复

本地 R4 在冻结候选 `d700d5d4f94e565493ed0c29c9e3de7d9462dc4d` 上完成的
ordinary 与 race 均退出 1；唯一失败包是 `internal/workspace`，失败场景为
`TestWorkspaceInventoryOriginalRecordBindings/resurrected-parent`。
两轮各有 8235 个 test/subtest PASS、3 个 SKIP、该子测试及父测试共 2 个 FAIL。
原始输出保留于 `m5-integration/verification-limited-host-20261029-r4/`；
失败不会因之后的夹具修复而改写为通过。完整矩阵其余阶段及后续本地复验另行记录。

普通 Workspace reader 保留实际 inode，但将不能在任意临时文件系统上获取的 ext4
generation 固定为 7。该反例原先先删除目录再创建同名目录，没有保留旧 inode。
本机同 ext4 上的 16 个极小普通目录诊断均立即复用 inode，保留旧目录 FD 的 16 个
对照均未复用；原 R4 未记录该次 inode 数值，因此该诊断是可复现的夹具缺口依据，
不能充当原失败时刻的 inode 原件。修复仅在这个反例中持有旧目录 FD，并确认新目录
与旧目录不同；production `verifyDeletingParent` 对真实 inode/generation 的比较不变。
这不削弱未知或外来目录必须被拒绝的断言。

AutoDL 上首次定向复验在 `/root` 的不可读祖先处失败，尚未到达待测逻辑；该结果保留。
随后使用新的 `/tmp` 私有 0700 工作目录，未修改共享目录权限。Go 1.22.2、单 CPU affinity、
`GOMAXPROCS=1`、`GOFLAGS=-p=1 -mod=readonly`、工具子进程 umask 022 下，修复场景
100 次及整个 Workspace 包 ordinary/race/vet 全部退出 0；两轮完整包各 480 个 test/subtest
PASS，无 skip。远端原夹具的 100 次诊断没有发生 inode 复用，也通过；这明确是环境差异，
不宣称远端复现了 R4 的失败。935 个冻结源文件前后完全一致，没有特权操作或压力测试。

封存摘要为 `m5-io-binding/workspace-inventory-verification-20261029-r2/verification-summary.json`，
SHA-256 `5094226ebfeac699e1c5cb00da14310745d18102d9656715e90d595f939b22c6`。
本机 inode 诊断 SHA-256 为
`b8e468f7ec916c5592b8da154cc06aa7094c9b928d002bb530cdbc74b5253a20`。
本地相同硬限额下的完整复验见后续 R5 记录；完整 M5 保持 In progress。

## 同一候选的受限普通完整复验 R5

候选 `33c6c644181e2068dd0fd479abca5dbdccafaea2` 于 2026-10-29
14:27–14:47 UTC 完成 R5。隔离容器无特权、无网络，以 UID 1000/GID 1001
运行；只使用冻结的 938 个源文件、离线依赖和独立私有工作目录。Go 为
`go1.27.3-X:nodwarf5 linux/amd64`，`GOMAXPROCS=1`、`GOFLAGS=-p=1 -mod=readonly`。
控制器和证据目录保持 umask 077；工具子进程使用 umask 022，以保留明确要求
0755/0644 的权限拒绝反例。没有调整生产权限校验。

以下命令全部退出 0：

- `go test -json -count=1 -p=1 ./...` 与对应的 `-race`：各 40 个包、
  8269 个 test/subtest PASS、3 个 SKIP、0 FAIL；原失败的目录替换反例两轮均通过。
- `go vet -p=1 ./...`、`go build -p=1 ./...`。
- `go test -json -tags=mydocker_rootful -run=^$ -count=1 -p=1 ./...` 与 tagged vet；
  空集编译的实际测试运行数为零，没有执行特权测试体。
- `trusted-executor` 和 `executor-apparmor` 两个 testdata 程序的普通、race、vet、
  build；普通/race 各 61 PASS、1 SKIP。

普通/race 的三个跳过项分别是没有不同于有效 GID 的 supplementary group、明确的
子进程辅助入口，以及临时文件系统未更新 atime。Executor 的跳过项是需要独立显式
opt-in 的 `TestCommandAnchorReference`；它在 R5 没有执行，不计作覆盖通过。

实际限额为 CPU `100000/100000`、weight 21、内存 `1610612736` 字节、宿主 swap 0、
pids 128，整盘 `259:4` 的读写各 `10485760 B/s`、各 `256 IOPS`。最终
`memory.peak=1057828864`、`pids.peak=33`，OOM 和进程数耗尽事件为零。
原容器正常退出 0/Pid 0；inner、host driver 和外层监督到的实际 driver 均退出 0，
没有取消或 cleanup 错误。源码前后与冻结清单一致；原全局锁 inode 1337054 已释放。

完整原件位于 `m5-integration/verification-limited-host-20261029-r5/`，审计摘要
`completion-audit/summary.json` SHA-256 为
`3f069730850b28f1d48639a6b43af2a9d4fbe7f8278da11e4a153c84849a4345`。
R4 的失败仍独立保留；R5 是普通正确性通过，不是 native 或完整 M5 通过。

## 受限配额分配器原生门 R2

同一候选 `33c6c644181e2068dd0fd479abca5dbdccafaea2` 在全新 VM
`0fa94ad5-f86f-4efd-80d2-db222307b745`、boot
`a64a57c1-e6a5-46a5-ba1c-149d39d7413b` 于 2026-10-29 14:50–14:54 UTC
完成唯一一次 allocator 组件验收。guest 为 Linux `6.8.0-138-generic`、1 vCPU/
1024 MiB；宿主 VM 与 qemu-img 辅助容器继续使用已记录的 `low-impact-v1` 限额，
所有辅助容器与 VM 串行运行，四个原磁盘 FD 的身份和 O_DIRECT 均通过实际检查。

准备过程只在这台 guest 中加载对应 Ubuntu `6.8.0-138.138` 的 `quota_tree` 和
`quota_v2` 模块。签名索引、原 deb、模块摘要、vermagic、依赖顺序及加载后的状态
均绑定封存；没有在开发主机或 AutoDL 加载模块。旧 R1 的 prepare 失败原件保留，
这次成功不改写其失败，也不证明旧失败只有一个原因。

Go 1.22.2 在 guest 构建的测试程序唯一运行
`-test.v -test.count=1 -test.timeout=4m -test.run=^TestRootfulStorageQuotaAcceptance$`，
退出 0、一个顶层 PASS、无 SKIP。真实检查包含字节和 inode 的 EDQUOT、原限额与标签
保持、manager 重开、原目录删除后的零用量，以及 project 8192（Workspace data）和
8193（Attempt upper/work）的退役。它只使用独立组件夹具，不代表公共 Workspace、
image/OverlayFS、execution guard 或已发布 Snapshot 的引用清理已经接通。

prepare、native、前后采集、teardown、正常 poweroff、close、verify 和驱动均退出 0。
guest teardown 的剩余挂载列表为空，原容器退出 0/Pid 0/OOMKilled=false。
938 个源文件前后与冻结清单一致。`memory.peak=1116299264`、`pids.peak=37`，
OOM/进程数耗尽事件为零，宿主 swap 使用为零；这些是资源上限诊断，不是性能结论。

原件位于 `m5-integration/acceptance-quota-low-impact-20261029-r2/`。最终
`runs/quota/after-teardown.tar.gz` SHA-256 为
`bb2dfda6f04ec807d8850b55679b3b27400906568f4063417ec3b551f32f3e2a`；
`completion-audit/summary.json` SHA-256 为
`e0cd5fd86ff25a8f30171072068468586c6fcc637b8f783cf4ab20e462b6c0c1`。
`component_passed=true` 只覆盖 allocator，`engine_integration=false`、
`m5_complete=false` 保持不变。

## AppArmor 原生门 R1 超时与 revision 读取修复

候选 `33c6c644181e2068dd0fd479abca5dbdccafaea2` 的首轮 AppArmor 专项在
2026-10-29 14:59–15:08 UTC 使用全新 VM
`ff559d22-53ae-4c72-937f-3f96a8e2ae3c`、boot
`922cb9dd-9c81-4af9-b3d9-f6a7b66fd92a`，沿用相同 `low-impact-v1` 上限。
prepare 退出 0；native 阶段达到 360 秒上限，SSH transport 经 TERM 后退出 255。
`native.status` 和 `native/result.json` 均不存在，因此原生程序的实际退出码未知，
不能把 transport 的 255 当作程序退出码。teardown 因缺少原生结果退出 1；host driver
和外层实际监督到的 driver 均退出 1，外层监督程序自身退出 0。

该轮仅确认 938 个 source-before 文件匹配冻结清单；source-after 和
teardown-complete 缺失，不能声称完整前后绑定或原生清理通过。VM 正常 poweroff，
原容器退出 0/Pid 0/OOMKilled=false；所有实际限额与三个原镜像 FD 检查通过，
`memory.peak=1109897216`、`pids.peak=41`、OOM/进程数耗尽事件和 swap 使用为零，
原全局锁已释放。正常关闭仅证明隔离环境关闭，不能替代 native 结果。

失败原件位于 `m5-integration/acceptance-executor-apparmor-low-impact-20261029/`。
`completion-audit/summary.json` SHA-256 为
`dd74b94ccab09c18b2f05657d569c219d8df92ede64a3c73573a3f111a9f8889`；
`runs/apparmor/after-teardown.tar.gz` 为
`a2680b7af9f064f206340aa70310c3c9afa85ad6d28e7e5856fa56bf24899b78`。
没有取得当时阻塞进程的堆栈，不推断其实际停止指令。

后续源码审查确认一个独立缺陷：AppArmor 的 `policy/revision` 是通知流，
首次完整读取后继续等待 EOF 会等待后续 revision，不能使用普通 `ReadAll`。
依据 [Linux 6.8 原实现](https://github.com/torvalds/linux/blob/v6.8/security/apparmor/apparmorfs.c#L504-L530)，
新增固定路径、实际 AAFS/type 校验、单次非阻塞原始读取及严格格式/Close 检查，
替换夹具 preflight 和策略观察前后的三个调用。该修复不改变策略或放宽验收断言，
也没有证明上述超时的唯一原因。

修复在 AutoDL 的 Go 1.22.2、单 CPU affinity、`GOMAXPROCS=1`、`GOFLAGS=-p=1`
下完成 gofmt、定向 ordinary/race、security 与 AppArmor 夹具完整 ordinary/race、
`go vet` 和 `go build`，均退出 0。定向每轮 14 PASS，两个包每轮 713 PASS，均无 skip；
这些数量各包含一个仅用于验证的外部 overlay 对照测试，它确认旧 ReadAll 会请求第二次
读取而新实现只读一次，不计作仓库内新增测试。实际源文件在 gofmt 后前后完全一致；
仅两份新文件发生格式变化，已原样采用。之后补写本节文档，未改动已测 Go 内容。
远端没有私人 memory cap；没有 native、压力测试或本地 Go 执行。

验证原件位于 `m5-io-binding/verification-apparmor-revision-autodl-20261029-r1/`，
`verification-audit.json` SHA-256 为
`c1e40f583e1720b7d20f3dfa4efddc9120392096ac3811eb50397c144d4f7fb5`。
修复后的原生结果须由新的独立 VM 另行验证；完整 M5 仍为 In progress。

## AppArmor 原生门 R2：特征输入拒绝

修复后的候选 `3b566a658358f5747b36fae33510823177da570a` 在全新 VM
`ad9538c0-4fa6-45e5-83b7-89446ab8db01`、boot
`a116546b-5208-42e8-beeb-51aadf2fa881` 于 2026-10-29 15:32–15:35 UTC
完成一次专项执行。prepare 退出 0；native 实际退出 1、没有 timeout，原 stderr 为
`AppArmor feature document contains an invalid byte`。944 个 source-before/after
文件均与冻结清单一致。该失败不能记作 AppArmor 安全策略通过。

特征读取失败发生于夹具建立 native 结果目录之前；原 archive 没有实际 kernel
feature bytes 和 `native/result.json`。因此不能从本轮推断具体非法字节或直接放宽
parser。teardown 因缺少结果退出 1；单独库存观察中本轮 profile 和 fixture 路径均
不存在，这不等于完整 native cleanup 通过。新增有界只读失败诊断退出 0，找到使用
原 frozen binary 的 live root 进程数为零；它没有修改 guest 或发送信号。

host driver 和被监督 driver 均退出 1，VM 正常 poweroff，原容器实际
Exited/ExitCode 0/Pid 0/OOMKilled=false。全部限额及三个原镜像 FD 检查通过，
`memory.peak=1111171072`、`pids.peak=38`，OOM/进程数耗尽事件及 swap 使用为零。
后续 namespace 专项启动前，root 再次确认原 VM 已关、原锁可取得和无并行验收。

原件位于 `m5-integration/acceptance-executor-apparmor-low-impact-20261029-r2/`。
`completion-audit/summary.json` SHA-256 为
`b6b2e63b1aa3a0f8303ec1fc786e70718e906e6002fe9a47fc94d3d403554af5`；
最终 archive 为 `b765cfcc0f4fab47fcc661ffa86dccf55539fc7b3bf96e4c2d201b8ae634b909`。
审计首次尝试因后续 namespace VM 已启动而在“无 active runner”断言失败，原件保留；
最终审计明确区分原 AA 已关闭与后续独立 VM，不把后者报告为 AA 残留。

## 命名空间 pin 的独立原生门 R1

同一候选 `3b566a658358f5747b36fae33510823177da570a` 在全新 VM
`56005ec7-ce65-48ba-9879-f5ee6bbc9887`、boot
`2aa07bf4-b88f-436a-b64e-817a8d20ca3b` 于 2026-10-29 15:37–15:40 UTC
通过 `TestRootfulQuotaNamespacePinAcceptance` 的唯一执行，native 退出 0、一个 PASS、
无 SKIP。Go 1.22.2、1 vCPU/1024 MiB guest 和同一 `low-impact-v1` 宿主硬上限保持。

真实组件在新 plain ext4 根记录 birth、private、borrow-open、borrow-closed、frozen
五个持久 checkpoint。可信 init 正常退出后，原持久 pin 仍可借用其 mount namespace；
冻结后借用被拒绝。外部校验独立比对原 journal bytes、inode、mount/namespace 身份、
顺序与完整 intent。944 个源文件前后与冻结清单一致，测试 binary/config 摘要均绑定。

prepare、native、retain、前后归档、正常 poweroff、close、verify、host driver 与外层
监督到的实际 driver 均退出 0。六阶段实际限额、四个原镜像 FD 以及十个辅助容器的
正常关闭检查通过；原 VM 实际 Exited/Running=false/Pid 0/ExitCode 0/OOMKilled=false。
随后独立审计确认无活动验收 runner 且原全局锁可获取，立即释放该锁。

本门刻意将原 pin 和 cgroup 保留至整机正常关闭，不执行 unpin、quota 分配或 project
退役。`reference_release_proven=false`、`engine_integration=false`、`m5_complete=false`；
它不证明全局引用闭合或把原 v3/v4 host 暴露路径升级为独占。

原件位于 `m5-next/acceptance-namespace-pin-low-impact-20261029-r1/`，最终
`runs/namespace-pin/after-retain.tar.gz` SHA-256 为
`095b65d2c3224293a1a2a7b04b57ddea03869804152a0ed0724dc16bca4b1352`。
独立审计 `m5-next/audit-namespace-pin-20261029-r1/summary.json` SHA-256 为
`fef714578a69135e48f3d144b4fc4f489aa477f176d40d4838be36d3c5b609ad`。

## AppArmor 特征树的独立只读观察

为定位 R2 未保存的输入，2026-10-29 15:52–15:54 UTC 在全新 VM
`54a8017d-9ef2-4a41-87ee-c192189a153e`、boot
`db8d18e3-8c80-4540-84dd-10c54225f4be` 执行一次有界只读采集。候选记录仍为
`3b566a658358f5747b36fae33510823177da570a`，但源码没有传入、构建或执行；
本门也没有加载 AppArmor 策略、执行 Go/native 测试或改变来宾配置。

原始资料包含 68 个节点、1653 字节叶值；每个打开的 FD 均核对 securityfs magic，
采集前后 VM UUID/boot 身份一致。唯一超出当前 lexer 字母表的值来自
`namespaces/userns_create` 的 `pciu&\n`（offset 4，byte 38）。此外，实际
`policy/permstable32_version` 为 `0x000003\n`，而原代码只接受 v2；完整 13 字段
及顺序与固定 ABI 相同。这些是本次观察的事实，不能倒填为 R2 已丢失的原输入。

同版 Ubuntu `Ubuntu-6.8.0-138.138` 的 `apparmorfs.c` 定义了该 scalar 和 table v3，
`policy_unpack.c` 明确为旧 v2 policy table 补充零化 ACCEPT2 表。修复据此只考虑
显式支持已核对的 v2/v3、保留未知版本拒绝和固定 policy ABI 原字节；源码依据不能
代替固定 parser 的实际编译、加载和 enforcement 验收。

采集、host driver、被监督 driver、正常关闭和磁盘核验均退出 0；原 runner 实际
Exited/ExitCode 0/Pid 0/OOMKilled=false。全部既定 CPU、内存、swap、pids 和整盘 I/O
上限、三个原镜像 FD 及五个串行 helper 检查通过；`memory.peak=628379648`、
`pids.peak=43`，OOM/进程数耗尽事件和 swap 使用为零。审计确认无活动验收 runner，
原 inode 1337054 的全局锁可获取并立即释放。

原件位于 `m5-integration/observation-apparmor-features-low-impact-20261029-r1/`。
`completion-audit/summary.json` SHA-256 为
`7a7f1cfce7641c6368078a05774d441a16075344ee11dd14f94c23e744e1d864`；
原采集 stdout 为 `933f82bede5553af42d7e6608fd07977eff067c72a0d0d08ea12fef0a59c3e2f`；
由本次完整叶值按既有顺序重建的 brace 文档为
`21b452bc7b0c19173f5348fdebdbe8c0f4da67ac80d0ddfac86fd3474fe4f631`。
本门只确认实际特征输入，不取得 AppArmor native 或完整 M5 通过资格。

## AppArmor 特征解析与早期失败证据修复

修复 commit `4a59957940335a56106a21d3515c8ff70b91794d` 显式接受已审 kernel table
v2/v3，要求完整 13 字段和顺序；固定 policy ABI、策略字节与 parser 资产不变。
feature key 保留窄字母表，scalar 只增加实际观察到的 `&`，未知版本、required feature
丢失和异常 framing 仍拒绝。新完整树回归输入保留前述只读观察来源。
native 夹具在安全 preflight 与原资产检查后先建立结果 finalizer，再保存完整
`kernel-features.raw` 并校验；capture、validation、策略生效与 cleanup 各自独立。

AutoDL R2 在 Go 1.22.2、单 CPU affinity、`GOMAXPROCS=1`、`GOFLAGS=-p=1` 下完成
gofmt、定向 ordinary/race、security/shim/AppArmor fixture 三包 ordinary/race、vet 和
build，全部退出 0。定向每轮 45 PASS/0 SKIP；三包每轮 1648 PASS/6 SKIP/0 FAIL。
六个 skip 均来自 AutoDL 5.15 不支持当前 non-executable memfd seal，不能算作原生通过。
没有私人 memory cap，没有本地 Go、压力或 native 执行。954 个提交文件与远端 gofmt 后
及测试后的输入逐字一致；root 独立核对所有命令输出摘要、测试数量和文件绑定。

R1 失败仍保留：一个反例替换先命中同名 scalar，未改到 feature key；另四个 shim UDS
测试因 TMPDIR 太长而 bind 失败。R2 仅将反例定位到 key 加左括号并验证位置，使用新的
短私有 0700 TMPDIR，未放宽生产逻辑或修改共享 `/tmp` 权限。

原件位于 `m5-apparmor-feature-repair/verification-feature-autodl-20261030-r2/`；
`verification-audit.json` SHA-256 为
`81261fb9ea8a398b37ac318b58de835e57ece8f634014de5e2c857aeb2a22dff`，
结果 archive 为 `e7ed32803296a50b5bcb25c18239d2e074842938665b7c53d5f58edeb51ad6fe`。
R1 审计为 `fc8dd6536a76074e04ef89f65a26d6e26893af5bb6bfb5b4021b906658b5aa0f`。
修复已整合入候选 `3dd975f79a3dabedc5a05ab9fd30d438b0fc7edb`；原生通过仍须新的独立 VM。

## AppArmor 原生门 R3：解析/加载成功，固定路径不可执行

候选 `3dd975f79a3dabedc5a05ab9fd30d438b0fc7edb` 在全新 VM
`40833707-5196-4719-b720-fe2b0a7a56d5`、boot
`1eaaaae0-11a9-409e-8888-1e52a0ecdcbe` 于 2026-10-29 16:29–16:32 UTC
完成一次执行。native 实际退出 1、无 timeout，原错误为
`fork/exec /run/mydocker-executor/bin/executor: permission denied`。

这次完整保存了实际 kernel feature brace 文档（2503 字节），其 SHA-256 仍为
`21b452bc7b0c19173f5348fdebdbe8c0f4da67ac80d0ddfac86fd3474fe4f631`，与实际 compiler
输入逐字一致，captured/validated 均为 true。固定 policy ABI 未改变；固定 parser
成功生成并加载两份 enforce profile，实际编译 blob SHA-256 为
`b29f0fc78b8aaa24cbea683cbbffec64c29d2511f5cf90099918881cb19543c0`。
尚未到达 trace exec stop，不能把这些前置步骤升级为 E/C enforcement 通过。

原 archive 的完整 mountinfo 明确记录 `/run` 为 `rw,nosuid,nodev,noexec` 的 tmpfs；
被执行路径位于该 mount。后续需要为固定受保护 bin 路径准备独立、明确可执行的
验收挂载，验证实际身份和 flags，并以普通 unmount 逆序清理；不能全局 remount
`/run`、改策略权限或在本轮失败 VM 重试。

960 个 source-before/after 文件均匹配冻结清单。teardown 退出 1，原 profiles 和
fixture 路径仍存在；all_reaped、profiles_removed、fixture_paths_removed 和
foreign_peer_removed 均为 false。只读失败诊断退出 0，匹配 live frozen binary 数为
零，不证明唯一原 native PID。host driver/被监督 driver 均退出 1，外层监督程序退出 0。

VM 正常 poweroff；原 runner 实际 Exited/ExitCode 0/Pid 0/OOMKilled=false，原身份
不变。五阶段实际上限、三个镜像 FD、辅助容器和磁盘闭合检查通过；
`memory.peak=1115746304`、`pids.peak=43`，OOM/进程数耗尽事件及 swap 使用为零。
审计时原 inode 1337054 的全局锁可获取并释放，无活动验收 runner。
正常关闭不代表 native 清理通过，完整 M5 仍未通过。

原件位于 `m5-integration/acceptance-executor-apparmor-low-impact-20261030-r3/`。
`completion-audit/summary.json` SHA-256 为
`0b035ed415f0a9c5f5588084bedc5853fa7a56e4c1702c14c9429dd2890f2546`；
`feature-and-noexec-facts.json` 为
`dfbfa235b1311d9d108cb53409c0c736814ea25321b563dc2885ccae66401251`；
最终 archive 为 `c85a4408a7cd5d383718c7d21120dc99086cceaf96417e28fca257fb41810e58`。

## R3 后的隔离夹具与 namespace overlay 普通验证

当前整合候选 `b5c67965a250878e194b6038430eb4467ba2df9a` 包含 972 个文件。
它新增了下面两个经过普通验证的增量；原生验收结论仍须分别取得，完整 M5 未通过。

- 夹具修复 `f3ee7693fc5d844a4010fd769316a17365798642` 在实际初始 VM preflight
  后锁定线程，先建立独立 mount/FS context 并使整棵挂载树 private，再创建固定
  executable leaf。该 tmpfs 为 16 MiB、16 inode，实际读回只读、nosuid/nodev、
  可执行及普通/unique mount ID；其余完整 mountinfo 行必须不变。确认原进程
  回收后只允许一次普通 unmount，完整基线恢复及每个 FD Close 均先于结果发布。
  无全局 `/run` remount、lazy detach 或锁定线程恢复到池中的路径。
- Snapshot 来源增量 `5f47bf0df421861563fab3dc5350a311cc2cb3b1` 只创建新的私有
  schema v5 incarnation，先持久化 one-shot prepared，再在原 pin 的同步借用中
  使用保留的 lower/upper/work FD 挂载一次 OverlayFS。任何不确定效果保留原件，
  不自动重挂；完成记录等待借用恢复与临时 FD 关闭。它没有公开 receipt、恢复激活、
  最后引用 release 或 quota retirement 能力，不能解释成完整存储接线。

两项普通验证均在 AutoDL UID 1002 的独立目录执行，单 CPU、`GOMAXPROCS=1`、
`GOFLAGS=-p=1 -mod=readonly`、短的私有 0700 临时目录；Go 子进程 umask 为 0022，
driver/evidence 为 0077。未建立 AutoDL 私有内存 cap，未在本地执行 Go 或原生测试。

夹具 R1 的 gofmt、定向普通/race、fixture 全包普通/race/vet、tagged 空跑/纯测试/vet、
普通与静态构建共 12 项命令均退出 0。定向每轮 79、全包每轮 96、tagged 纯测试
100 个含子用例通过，无 fail/skip；965 个提交文件与测试后源码逐字一致。
原件目录为 `m5-apparmor-feature-repair/verification-exec-leaf-autodl-20261030-r1/`；
audit SHA-256 为 `8cb8e6ee10ad07b4ea31ff4cec5e60c3e892d4204dda1fed5a96525fbe680798`，
独立 raw/source 复核为 `b98a059fa69af56490c86d7cd1cec7f8de408372d34f66eba619f72c297f6f0e`。

namespace overlay R5 的定向普通/race 各 37 个含子用例，四包完整普通/race 各
391 个顶层、1306 个含子用例通过，零 skip/fail，gofmt/vet 退出 0。tagged compile
发现夹具缺少显式 `content.Digest` 转换；保留 R5 失败后，R6 仅修该 tagged 文件，
gofmt、compile-only 和 tagged vet 均退出 0，其余源码与 R5 格式化后逐字一致。
最终源码再仅补充功能文档中的验证事实。最终 946 个文件和 74 份证据已独立复核。
原件目录为 `m5-next/verification-namespace-overlay-20261030-final/`；summary
SHA-256 为 `5f7d2475fbedd41f6ec1603f98ce51f37af29da3678b2727701d78a384ccbd83`，
独立复核为 `328b6e6b0551df3f86e0ec11d5b0b014bbc01c0f707639cb3a69cf1d955b581e`。
这些结果没有覆盖整合候选的完整仓库矩阵、原生执行、压力或性能。

## 整合候选的 AutoDL 环境失败与独立检查

同一 `b5c67965a250878e194b6038430eb4467ba2df9a` 的 972 个文件在 AutoDL
进行两次完整普通回归尝试；两轮均退出 1，不能记为通过。R1 的源码位于 `/root`
之下，该祖先对 UID 1002 可搜索但不可按安全路径契约打开；另有临时 UDS 路径
超过内核长度上限。原输出含 8483 PASS、67 FAIL、8 SKIP（含子用例），以及一个
后台启动超时；该超时在 R2 未重现，不能据此断言唯一原因。R2 将源码移至独立的
短 `/tmp` 目录后，UDS 场景通过，但安全存储测试明确拒绝可被其他用户写入的
`/tmp` 祖先；原输出为 8250 PASS、342 FAIL、8 SKIP。没有修改共享祖先权限、
放宽路径契约或把失败换算成 skip。

在确认上述环境限制后，完整 race 未继续执行。与该布局无关的 15 项独立检查
全部退出 0：全仓 vet/build、tagged compile-only/vet、两个夹具的普通/race/vet/
build/tagged compile-only/vet、tagged anchor 纯测试/race，以及三种静态构建。
夹具普通/race 各 146 个含子用例通过，另有原 opt-in `TestCommandAnchorReference`
跳过；anchor 纯测试/race 各 18 个含子用例通过，无 fail/skip。两个 tagged
compile-only 范围均未执行测试体。三个 ELF 均为 amd64 且无 PT_INTERP，未执行。
全部 972 个文件及 907 个 Go 文件在检查前后逐字一致。

R1/R2 原件分别位于 `m5-executor-rebuild/verification-integration-ordinary-20261030-3c5d930401-r1/`
和 `m5-executor-rebuild/verification-integration-ordinary-20261030-05cf282cfa-r2/`；
summary SHA-256 分别为
`03cf59f9d2b91e8d6fe207a0cae0d7bd5b2f1a77c0a4874a11026195e41cd530`、
`5724b5b7a079ef1cce48bc80305f9fdde9da3db06453fa46902d6a2b982624b8`。
R2 下 `remaining-matrix/verification-summary.json` 为
`03bb7dd4b186302363d9120d244bf80b21946c3f32de075e5ed13c483227c7ca`，
root 独立复核为 `11eb2b7af98f5d97f4c3c140eabd6cec61ca9dada045496d8f8405e061dd50fc`。
这些独立检查没有取得完整普通/race、native、压力或性能通过资格；后续完整回归
改用单个本地受限非 root 容器，保持既定 CPU/内存/swap/pids/I/O 硬上限。

## 本地普通 R6：完整矩阵结束，出生记录替换反例失败

`b5c67965a250878e194b6038430eb4467ba2df9a` 于 2026-10-29 17:32–17:51 UTC
在单个非 root 受限容器执行完整 12 项矩阵。Go 为
`go1.27.3-X:nodwarf5 linux/amd64`；此环境不同于 AutoDL 的 Go 1.22.2，结果不作
性能比较。全仓 ordinary/race 各退出 1，各有 8604 个含子用例通过、3 个 skip，
失败均为 `TestQuotaNamespacePinBorrowUncertaintySurvivesReopen/birth-replaced`
及其父测试，只有 `internal/slim` 包失败。三个 skip 分别是缺少额外 supplementary
group、独立子进程 helper 和 noatime 文件系统不能产生所需 atime 更新；均保留原原因。

其余 10 项均退出 0：全仓 vet/build、tagged compile-only/vet，以及两夹具的
ordinary/race/vet/build/tagged compile-only/vet。夹具普通/race 各 146 个含子用例
通过，原 opt-in anchor reference 各跳过一次；两个 tagged 空跑范围均未执行测试体。
972 个文件在前后与冻结源码逐字一致；没有修改运行中的候选或自动重试。

内核前后读回均确认 1 CPU quota、weight 21、1536 MiB、swap 0、pids 128，以及整盘
`259:4` 双向各 10 MiB/s、256 IOPS。`memory.peak=1131339776`、`pids.peak=32`，
OOM、memory max、pids max 事件与 swap 使用均为零。原容器正常结束，实际 Exited 1、
Pid 0、OOMKilled=false；inner、host 和被监督 driver 均退出 1，无取消、无清理错误。
独立审计确认原全局锁 inode 1337054 可取得并释放、无活动验收 runner。
原件位于 `m5-integration/verification-limited-host-20261030-r6/`；
completion audit 为 `18094affdfbd8a983f004a3c9bbb8e95bfa40ca506c42c4a7d474f8cc33be613`，
root 独立复核为 `74d1f873ba3aa19c163c60ae6fda5ff5c2cd24d8974416da5302b07674a389eb`。
正常关闭不改变本轮普通验证失败的结论。

静态检查发现测试的 fake identity 将 generation 固定为 1，删除后立即重写同字节
可能重用同 inode。修复 `f712fa1bb0e6743e9d6d18b2b88bcde2542961ac` 仅修改该测试和
功能说明：持旧 FD 跨过 unlink/新建，明确核对不同 inode；准备和两次 FD Close 错误
独立使测试失败。生产的实际 ext4 generation 读取与原件拒绝逻辑未变。
AutoDL 新输入的 11 项检查均退出 0，目标子例 ordinary/race 各重复 100 次通过，
父例各 4 个、完整 slim 各 202 个含子用例通过，无 fail/skip，vet/tagged 空跑/vet
及 gofmt 通过。972 个测试前后文件与提交完全相同。
原件为 `m5-quota-pin-fixture/verification-birth-fixture-autodl-20261030-r1/`；
audit 为 `95d66cd8ccdb388c4b74e473d997565448b402a780d114805724e9e172d1da6d`，
root 复核为 `a9bbe6fb74336b4fb344bff12eeec9e4ea5e4dab990a493d31da9a7901bbbeae`。
这是定向修复证据，不能把失败的 R6 改写成通过，也不是新的全仓矩阵或原生验收。

## 同机定向 R7：修复在原失败环境通过

`f712fa1bb0e6743e9d6d18b2b88bcde2542961ac` 随后在同机新非 root 容器执行七项
定向补验：完整 `internal/slim` ordinary/race/vet、tagged compile-only/vet，及出生
记录替换子例 ordinary/race 各 100 次。两次完整包测试各 202 个含子用例通过，重复
反例各 100 个子例和 100 个父例通过；全部零 fail/skip，tagged 空跑没有测试体。
环境/模块检查与七项矩阵合计 16 个命令均退出 0，972 个文件与冻结清单前后相同。
新容器使用独立工作目录和 cache，没有修改或复用 R6 的可写输入。

全部前后硬上限和原进程身份检查通过；无 OOM、pids 耗尽或 swap 使用。原容器
`2574836e50bf4d6e4b568476c5404f34daed750e8b8f7aefd1770719620299a5`
于 2026-10-29 17:57:51 UTC 正常结束，实际 Exited 0/Pid 0/OOMKilled=false，inner、
host 和被监督 driver 全部退出 0，清理错误为空。审计确认原全局锁可取得并释放，
没有活动验收 runner。

原件位于 `m5-integration/verification-limited-host-20261030-r7/`；completion audit
为 `2bdbd4b3bd53f06dca0b18616ce54caa1ec7c98c63dc31224db450ce56408d8a`，
root 独立复核为 `a920ef1b79f9443555adab37a82c2f395ceae654feff8eea7aefe9a60cbd9102`。
该候选相对 R6 只改变一个普通测试文件和说明，生产与 AppArmor 夹具字节不变。
后续组件原生门的普通资格由 R6 未受影响的完整检查及这两份定向修复证据共同支持；
不宣称 f712 又执行了全仓矩阵，也不改变 R6 的失败记录。完整 M5 仍未通过。


## AppArmor R5：两次真实 exec 读回通过，复合 Unix peer 探针失败

`f712fa1bb0e6743e9d6d18b2b88bcde2542961ac` 的 972 文件于 2026-10-29
18:00–18:02 UTC 在 fresh VM `9520d92c-ac18-4306-96d5-474882a19ba3` 执行。
实际 boot 为 `7819b03f-70c5-46f0-9cc4-07957997e6a6`。本轮 private mount namespace
与独立 16 MiB/16 inode 可执行叶验证通过，E、C 两个 PTRACE_EVENT_EXEC 的实际
标签、程序及 FD 读回均通过，先前 `/run` noexec 问题没有再出现。

native 与 host/supervised driver 均退出 1：21 个 probe case 中 20 PASS、1 FAIL，
唯一失败是 `compound-unix-peer result=-1 errno=13`。该旧探针把 socketpair/write/read
合并报告，所以没有逐 syscall 返回值。独立保留的实际 dmesg 和 kernel journal
补充显示 PID 2238 的 C profile 在 Unix stream `file_perm` 权限检查中拒绝
`send receive`，peer 分别显示单 E、单 C 标签；这缩小了匹配问题的范围，尚不据此
宣称具体 libc 调用或修复方案。真实 foreign pathname 诊断原始行显示收到 sentinel，
但 native 结果字段因 trace 失败尚未解析，不能把默认字段或正常关机当成隔离通过。

E/C/peer 退出码分别为 137/1/0，tracer 报告并回收全部原进程。private namespace
完整 mountinfo baseline 恢复，叶普通 unmount、所有相关 FD Close、profiles/路径/
foreign peer 删除均通过；独立 teardown 退出 0。原容器实际 Exited 0、Pid 0、
OOMKilled=false，虚拟机正常关闭，磁盘检查零错误，全局原锁 inode 1337054 已释放。

五个阶段的原进程、三个镜像 FD/O_DIRECT、限额及五次 qemu-img helper 门均通过；
硬上限仍为 1 CPU、1536 MiB、swap 0、pids 128、整盘双向各 10 MiB/s 和 256 IOPS。
实际 memory.peak=1125052416、pids.peak=38，OOM/memory max/pids max 事件为零。
源码前后逐字一致；固定 ABI 和工具资产重新绑定，没有重试原 VM 或扩大资源。

原件位于 `m5-integration/acceptance-executor-apparmor-low-impact-20261030-r5/`。
completion audit SHA-256 为
`0e3a827f5944bc2460a68fb4ddb3144aec4364fdc43d93a30ef9c89c26164ce4`，
root 独立复核为 `d5145cedff7b125a5bfa202a86e3c0d4d6fa1f722d20ebd4ca4e58322b7e1cea`。
原 dmesg 为 `runs/apparmor/host/0338-diagnostic-dmesg.stdout`，SHA-256
`3e1295e78146ba281a6651ab043f095f5039fb2feb7db535f0b3afedb3974e27`。
本轮仅确认上述失败与清理事实，AppArmor 组件、完整引用域及 M5 均未通过。


## Reserve-only 原调用方取消：普通验证与未知状态封闭

独立提交 `56cfe79f06b02da59b793dbcb0d4ca36a44e4857` 与补充修复
`96245813b166218e9b19346640787444c8661dbf` 增加真实 filesystem Provider 调用的
独立 acquisition schema 1。birth 在 ReserveFresh 前保存原 request、allocator root/
config/epoch；reserved 后的 Snapshot entry 必须先不可逆持久化。只有同一活实例中
已正常预留、尚未进入 Snapshot 的窗口，可在真实 engine rollback guard、provider
writer 与原 mount absence lease 下调用锁内 RetireReserved。旧幂等 Reserve/Retire
语义保留；无 guard 清理、reopen 激活、跨 boot 继承和空 quota 图 Recover 均拒绝。

复审发现依赖只读方法可能在临时 FD Close 响应丢失后再次读成功。补充修复使正确
reserved 原件开始取消验证后的任何未分类依赖错误永久封闭该实例；恢复依赖也不能
再次进入观察或 Retire。另精确比较 lease 与 birth 的 mount namespace device/inode。
测试用真实 Manager 的临时 root FD Close 反例证明该风险，再验证三种依赖未知状态的
第二次取消均拒绝。没有用错误请求预先消耗合法原件，没有新增 v5 最后引用释放。

AutoDL R2 三包 filesystem/storagequota/engine ordinary/race 各 310 个顶层、1443 个
含子用例通过；R3 对补充修复的 filesystem/storagequota ordinary/race 各 194 个顶层、
1225 个含子用例通过，engine guard 另含在定向普通/race 中。R3 定向各 28 个顶层、
89 个含子用例。以上均零 fail/skip，gofmt/vet 和实际 driver 退出 0。环境仍为 Go
1.22.2、非 root、实际单 CPU affinity、GOMAXPROCS=1、GOFLAGS=-p=1，无独立 memory cap；
没有在本地运行 Go 或 native。R1/R2/R3 原件均保留，最终全部 Go 字节与 R3 formatted
输入相同，仅随后补充功能文档。

976 个最终源码与 168 份原件已独立逐文件复核。外部证据在
`m5-quota-reservation/verification-reserve-only-autodl-20261030-r3-final/`，summary
SHA-256 为 `de1d18f9cfdb02f6a1caec9ff291c88f49957481adb69f6196b584d0deef614d`，
root 复核为 `b1f7d94744c65974480f54c9f0626b693b6850746110b560ee580709718e1617`。
只读 reopen 没有外部 head 锚，不能证明现存连续前缀未被尾部截断；1024 记录上限也
未保留整条事务的容量，耗尽可能留下明确 unknown 的分配。这些限制已记入功能契约。
本片没有开放公共 storage admission、真实 mount/配额取消验收、跨 boot 恢复或完整 M5。

## AppArmor R6：收紧 Unix 合同后的独立原生通过

精确 Ubuntu `6.8.0-138.138` 的 AF_UNIX 实现逐个 peer profile 匹配，不能用完整
`E//&C` label 规则表达原来的匿名 Unix 通信许可。允许单个 E/C profile 会扩大权限，
因此修复删除该许可，并明确不支持匿名/抽象 Unix 通信；pipe/TCP 仍保留。signal 的
完整 label 匹配路径没有改变。新门名为
`apparmor-local-ec-boundary-no-anonymous-ipc-v2`，旧 R5 仍为失败，不视为原合同通过。

候选 `030b785e4d214b03b98d7fa4528c2a074ac4ad7d` 的 973 文件先在 AutoDL 完成
12 项普通检查：四个相关包 ordinary/race 各 1801 pass、7 skip、0 fail；其中 6 个
skip 为旧内核缺少 memfd seal，另 1 个为默认关闭的 trusted-executor 原生门。
tagged pure 101 pass，vet、格式化和静态构建均退出 0，构建产物未在宿主执行。

R6 新 VM UUID 为 `b9a40164-25d2-4c1a-a12f-30cfc04150fe`，boot 为
`90ec8c82-3b87-4b76-a641-d515cf80c63d`。实际 E/C exec-stop、label 读回及 22 项
原始探针全部通过：匿名 socketpair 创建成功，两个方向 write 和显式尝试的 read 均
返回 EACCES，两个 Close 均成功；pipe/TCP 正例成功。E/C/foreign peer 三个退出码均
为 0，全部 reap；私有 namespace、可执行 leaf、profiles 和夹具路径完整清理。
native、teardown、driver 和 supervisor 均为 0；原 runner 正常 Exited0/Pid0，非 OOM。

实际硬上限保持 1 CPU、1536 MiB、swap 0、pids 128、整盘双向各 10 MiB/s 和
256 IOPS，六次资源观察保持原 Docker/PID/starttime/cgroup 及原 image FD。
native 后 memory.peak 为 1091055616 字节、pids.peak 为 38，OOM/max 事件为零。
这些是本次运行的诊断，不是通用资源上界或性能结论。源码前后逐文件等于冻结清单。

外部 pathname socket 的负面诊断仍真实存在：直接读被拒绝，但 connect 成功、接收
一个 FD、读取 18 字节并匹配 sentinel。因此 `external_pathname_socket_isolated=false`，
不能宣称 closed-reference domain 或 hostile-workload 整体安全完成。

原件在 `m5-integration/acceptance-executor-apparmor-low-impact-20261030-r6/`。
after-teardown archive SHA-256 为
`f10cf5aec1e71a9ffc6038fff9bcdc4eef0886371416ed25713cb1ec18ca73e9`；独立审计为
`25fae81ca654f8cade85c0204f4922c837f3ebf7359dfa850f938c8ae94aa54d`，root 原件复核为
`993f2c76e615d2f365e544db9b2945152d2475cd08590b5ad4de14213ee58230`。

## Namespace Overlay R2：原生挂载失败并正常关闭

候选 `2989dbd634604da48472bd8f94176a533476464a` 的 976 文件在独立新 VM
`e46518e6-20cb-4b43-8270-16976035e579`、boot
`4d828ee8-5c24-4176-b3ef-b4212877c03b` 唯一执行原生门。配额 filesystem、原 pin、
init 退出后借用及 reservation 已建立；创建 namespace overlay 时返回 EINVAL，
原始内核日志为 `overlayfs: failed to clone upperpath`。唯一用例 1 RUN/1 FAIL，
没有 PASS/SKIP。详细归因与修复仍须结合精确内核约束，不从报错推断挂载未发生。

native 和 retain 均退出 1；pin journal 停在第二次 borrow-open，只有五条。
完整 Snapshot/namespace completion 未生成，成功路径的八份 Snapshot 原件未归档；
这些部分状态保持 unknown，不能视为 unmount、引用释放、Retire 或可重新执行。
两次证据 archive 成功；原 boot 正常 poweroff、原 runner Exited0/Pid0、两个磁盘
检查均为 0。driver 的实际失败码为 1，`supervisor.status` 与 supervisor summary
保存该码；supervisor 包装进程自身正常返回 0，不能用它覆盖实际 driver 失败。

六次资源观察和十个串行 qemu-img helper 均保持既定 low-impact-v1 限额及原身份；
四个原镜像 FD 的 O_DIRECT 已复核。两次 source manifest 等于冻结清单，无提限重跑。
原件位于 `m5-quota-reservation/acceptance-namespace-overlay-low-impact-20261030-r2/`；
after-retain archive SHA-256 为
`3d672764e511ee40c98d2b16b4ba055d3c80930ba83fe786f87b575b1a25bb8c`。
独立失败审计为 `af73c023b8c86c1f4d8e93b9c5aa9111b901900702f870ecd54b946b7a67693d`，
root 复核 3665 份 runtime 原件和 211 个 archive 文件，记录为
`a6dbc470f480064597cccddf233282b6475eb26730fb8d9a21556b37be5baf79`。
首版封存清单错误包含自身的旧 hash，原清单保留；排除自引用的 v2 为
`89b5890c8917ecbda4b5c3c80eb412635ec22809bfc6056358799caddf3b5f72`。

## 固定 C 出生组件：普通验证与合并候选

`7e8d9a3ccd1878f5b77465ff1172ac851b45d6b0` 增加私有固定无后代 C 的真实
E fork、原 pidfd 交接、copy/bootstrap/final 三个 gate、原 exec 读回及唯一 wait/reap。
尚未支持任意命令、PTY/后台命令树或公开 Running。复制到的 pidfd 必须完成实际身份
绑定才允许信号；Start 失败保留 fork-attempted/unknown；E 退出后的缓冲失败帧只补充
诊断，不能覆盖 liveness error 或授权动作。具体不变量见执行安全功能文档。

AutoDL R3 的 18 项检查全部退出 0：新定向 ordinary/race 各 73 pass，security 各
915 pass，shim 定向各 279 pass/6 个既有 seal skip，fixture 各 96 pass，tagged pure/race
各 72 pass；vet、格式化和三个静态构建通过。982 文件输入中的全部 917 个 Go 文件与
最终提交一致，测试后只补充文档。没有本地 Go 或 native 执行，也不是完整 `./...` 通过。
结果 archive SHA-256 为
`5991dfef00937f816f724645849181063186bc97dbc0a86417e9f99ffefe5dbc`，root 复核为
`28d19c143b0cd62156202c24c01234a1eeef7fa089bf0165a24cd6c71aba9e0f`。

该片已合入 `4aa62d86516a3be43c8dd4a191398de1ef1ceeca`，保留 AppArmor 新合同；
合并候选需要独立普通与原生验收。主工作目录已同步 987 份源码，原 HEAD/index 保留。
公开 storage/I/O 接线、完整执行器安全/命令树、引用释放、fault/reboot 和长期压力组合
仍未闭合，M5 保持 In progress，未开始 M6。

## 合并候选普通 R8：完整受限矩阵通过

冻结 `4aa62d86516a3be43c8dd4a191398de1ef1ceeca` 的 987 文件、922 个 Go 文件，
在非 root、只读容器根、drop-all capabilities、NNP 的独立 runner 完成验证。
实际 Go 为 `go1.27.3-X:nodwarf5 linux/amd64`；`GOMAXPROCS=1`、`GOFLAGS=-p=1`，
fresh private cache/work。14 项矩阵与 9 条准备命令全部退出 0：

- `go test -json -count=1 -p=1 ./...` 与对应 `-race` 各 8742 pass、3 skip、0 fail。
- 全仓 `go vet`、`go build`、`mydocker_rootful` tagged 空集编译及 vet 通过。
- 两个 executor testdata 包的 ordinary/race 各 147 pass、1 skip；vet/build、tagged
  空集编译及 vet 通过。该 skip 是默认关闭的 `TestCommandAnchorReference`。
- fixture 的 `^TestNative(Anchor.*Pure|FixedCommandClosurePure)$` 普通与 race 均精确
  执行 5 个 pure 测试且全部通过；两个 tagged 空集确实没有执行测试体。

全仓的三个 skip 分别是无不同的 supplementary group、明确的 subprocess helper
入口，以及临时 filesystem 没有更新 atime。它们没有计入覆盖通过。旧 R6 的
birth-replaced 用例失败原件保留；R7 仍只是该测试夹具修复后的定向补验。

实际 kernel 上限为 1 CPU、1536 MiB、swap 0、pids 128，整盘读写各 10 MiB/s、
256 IOPS。前后身份、限额与 ordinary principal 读回通过，无 OOM/max 事件。
本次 memory.peak 为 1481023488 字节、pids.peak 为 32；这些仅是运行诊断。
driver、inner 与 supervisor 记录的实际 driver 退出码均 0；原 Docker
`9deb074fb172bfb8d7703cfc26bdb24ff3a7e752465a9263c74ab691fdf1fe47`
已 Exited0/Pid0，原 inode 1337054 的全局锁已重新取得并释放。没有并发启动原生 runner。

原件位于 `m5-integration/verification-limited-host-20261030-r8/`。前后源码清单
SHA-256 均为 `477558f1f2b720f708e2469777aa01888615ec98fa7bd7c3bbd4685b10350e18`；
独立审计为 `20ec6c7a3a138eba098133df9187d83186417498517bc492d9893ac3fac897de`，
root 逐命令/stream/hash/测试体/987 源文件/实际关闭复核为
`ca61dce87ab9bcb5c333661ccb2679ff2b01b2b2875e572af089b09171473a45`。

同一合并候选也在 AutoDL Go 1.22.2 完成固定 C 的 18 项定向矩阵，全为 0；security
ordinary/race 各 916 pass，fixture 各 97 pass，其余范围与前述固定 C R3 相同。
该远端检查没有执行 native，summary 为
`3639868f3ac6e87e661659f169ea3ca267df91d60ce8af21454c250aab67d05a`，root 复核为
`98bafa505710a56593cbec0674931b19e70faea4e944799f6c59fb02fb7376fd`。
两种 Go 环境分别记录，不将耗时作比较。固定 C 原生、Overlay 修复与后续公开接线、
完整资源关闭及压力组合仍待完成，M5 继续 In progress。

## 固定 C R1：anchor 父进程解析失败，C 未执行

候选 `4aa62d8` 在新 VM `1c21a3bf-66ba-40d5-adc4-7245ed641c65`、boot
`c33794d5-d198-47cd-8bcf-d10254ae9e7e` 唯一执行组件门。missing-original 用例通过；
release 用例中的 E 已完成实际 exec-stop、559 条 E BPF、身份/label/namespace 读回，
但 `AdoptCommandAnchor` 报 `unsafe or stale isolation identity / parent stat is invalid`。
实际 PID1 status 是 Pid=1、PPid=0、NSpgid=0、NSsid=0；原 parser 对 group/session
零值的拒绝与此冲突。没有保存父 `/proc/1/stat` 原文，不能补造该证据。

E 的失败回滚记录 reap/close；这不等于完整组件清理。abort 用例未执行；archive 中
13 条真实 guest command 只有 anchor 原生调用，没有 fixed C command/status/result
或 anchor-before-fixed-C 通过门，因此固定 C 没有执行。native、teardown 和实际 driver
均退出 1，supervisor 保存的 driver 状态也是 1；包装进程自身正常退出 0。
两个 owned profiles、夹具路径、cgroup 与私有 mount baseline 的清理门未通过。

VM 另经正常 poweroff，原 Docker
`30f8f264237a6f8e23c08e2741ad8cb0cbad60836796202b8386969f331de19a`
实际 Exited0/Pid0/OOMfalse，原 driver 已结束，原全局锁可取得并已释放。
六次资源观察、三个原 image FD 及五个串行 helper 通过既定上限；没有提限或自动重跑。
987 文件前后等于原冻结清单。失败诊断的匹配进程集合为空，不用它推断失败停点。

原件在 `m5-fixed-command-freeze/acceptance-executor-fixed-command-low-impact-20261030-r1/`。
after-teardown archive SHA-256 为
`aa6bc795871c76c12f8c14a32d887b534cef8a7c5e5ca646fbf596f1ab09b8bc`；独立失败审计为
`e6e5caee159ce91ea9f2757802baf2f37b1ef0d37a165be288183f94e5bd796e`，root 原件复核为
`0a5552e581099f10b893d65049b3e62d1e007d50c271ad3d651314a0967e30aa`。
本次宿主资源关闭通过与 guest 组件失败分别记录；固定 C 和完整 M5 均未通过。

## Namespace Overlay alias 修复与普通验证

`b50c5d3` 已整合为 `3512a8b98beb003c489ee3667badb5ce882560c2`，共 990 文件。
保留原配额 epoch 和三个原目录 FD；在同一 borrowed session 的 root FD 下重新取得
安全目录 alias，核对同一 dev/inode/generation/owner/mode、不同的普通/unique mount ID
与完整 private mountinfo。只把这些 alias 交给 OverlayFS；任何 Close、还原或原件复核
未知均阻止 completion。新 namespace exposure 使用 v2，旧 v1 仍只读，不激活或迁移。
原生失败路径补存已存在的 partial control 原字节，不生成成功状态或引用释放结论。

AutoDL R1 的 snapshot/mount/slim ordinary/race 各 1010 个含子测试、301 个顶层测试
通过，定向各 63/10 通过，均零 skip；随后 tagged 归档夹具因临时目录非 0700 失败，
其后命令按约 not-run。R2 仅修复夹具自有 private child 目录，tagged pure 普通/race
各 5/1 通过，vet、tagged 编译/vet 退出 0。两轮生产 Go 字节相同，最终只补一处 mount
注释和功能文档；精确差异单独保存。没有本地 Go 或此修复的原生通过声明。

普通证据在 `m5-overlay-alias/verification-overlay-alias-autodl-20261030-final/`，
summary SHA-256 为 `bdfdff684f40ecdb3a67fb28f160aff63171c4bc629c74bcb0781bd1d874e104`，
root 复核 107 份原件、990 文件和 14 个实际检查的记录为
`d9b347b5cc4273e925e95c780db1c5ef2d1fae1e595b736c40617e2aef9f2674`。
新的独立 Overlay R3 负责原生确认；旧 R2 失败保留，公开接线和最后引用释放仍待完成。

## Namespace Overlay R3：原生 alias 与挂载组件通过

候选 `3512a8b` 在新 VM `4548da21-37be-41c5-b7eb-f39ce732aaf3`、boot
`6bc907f4-e782-4adf-ae11-b69f27b5d159` 唯一运行
`TestRootfulQuotaNamespaceOverlayAcceptance`：1 RUN/1 PASS、0 FAIL/SKIP。
native、retain、driver 与 supervisor 记录的实际 driver 状态全部为 0。
7 条 pin journal 的两个 borrow 均关闭并到达 frozen；8 份 Snapshot control 的 partial
与 strict 归档原字节和 metadata 完全一致，源码前后等于 990 文件冻结清单。

实际 lower mount ID 为原 29、alias 133；upper/work 为原 93、alias 246，unique mount
ID 从原 4294968300 对应到 alias 4294968333。各目录的 dev/inode/generation/owner/mode
仍与原件一致，allocator epoch 保持原 93。实际 Overlay mount ID 为 322、unique ID
4294968337。宿主 mountinfo 前后完整 2637 字节一致；这里的“宿主”是一次性来宾机中
未进入 borrowed namespace 的控制进程，不是开发主机。

六阶段内核限额、四个原 O_DIRECT 镜像 FD 和十个串行 helper 均通过原资源预算；
普通 poweroff 实际退出 0，原 Docker
`40da0b439e6b26ab924efc0c3507f612a1d849efb1b97f67f25823de60129a90`
为 Exited0/Pid0/OOMfalse，原 QEMU/driver 已退出，原锁取得后释放。
pin、Overlay 与 allocation 有意保留到 VM 关机；本门不证明运行时 unpin、最后引用
释放、目录删除、Retire、公开 admission 或完整 M5。

原件在 `m5-overlay-alias/acceptance-namespace-overlay-low-impact-20261030-r3/`，
after-retain archive SHA-256 为
`1f42011cc92a9ba6d9a6463885820aef8d5f15e21ce44ed484a713c18a759023`。
独立审计 `m5-overlay-alias/audit-namespace-overlay-20261030-r3/summary.json` 为
`dd680263190cf3db9eaa2d61ce39695b1686e7ff15e7c82e9c6b73e0b30df3b5`，root 复核为
`ef6caedf561f25da386041c847f210550c615ae260c4258168f95f0a3a276d64`。
root 重验 3549 份 runtime 原件、451 个 archive 文件、全部源码、实际 alias 关系、
资源 gate 与正常关闭。审计的早期补充说明误称 identity probe 为 poweroff 命令，原件
保留并由 `normal-shutdown-correction.json` 明确纠正；实际独立 normal-poweroff 命令与
退出状态无误，最终封存使用排除自身的 `sealed-files-v2.json`。


## Fixed C R2：anchor 通过，C 终态失败

候选 `eaedb307b0cc1f99f6888234a5c6659e10edd163`（990 文件/925 Go）在新 VM
`390f22c5-e5e0-4ac1-8b43-d842e0d17842`、boot `af8e403d-8542-4688-905d-26d8fa4b4cb2`
执行。childless anchor 的 missing-original、release、abort 三项及各自 FD、profile、
私有 proc/namespace、路径和 cgroup 清理通过；该通过门满足后才实际运行固定 C。
14 条真实 guest command 中，前 13 条退出 0，最后的 fixed-command-native 退出 1。

C 完成原 pidfd 复制、gate、final exec 与 ptrace detach。其快照保存真实 E/C 两层
过滤器，SHA-256 分别为 `064f449e6eb7c143c6b0f47aa116fcf02294b99afe2e69807e4cfb6ae931ba44`
和 `7ee39fd11ed328e61b3e837f4d12d6aeea3c0dc2bb8e1e0c2976b01c45f82b66`。
随后 root 拒绝 `fixed C terminal facts differ`。被拒绝的原始 terminal 帧和 C 输出未保存，
结果中的零值 exit 不是实际 waitid 事实，现有证据不能判定哪项终态不符。
C 用例的 PID1 已回收，但内部 20 个 owned file object 只确认关闭 9 个，私有 proc 未卸载；
profile/路径/cgroup 清理未完成。native、teardown 和实际 driver 均退出 1，不能记为通过。

宿主仍执行正常 VM poweroff，原 Docker runner 最终 Exited、PID 0、ExitCode 0、无 OOM，
原 driver 进程结束且原锁 inode 1337054 已可重新取得并释放。1 CPU、1536 MiB、swap 0、
pids 128、底层 whole disk 双向 10 MiB/s 与 256 IOPS 的实际读回，以及原 3 个 image FD、
5 个串行 image helper 均通过资源检查。正常关机与测试失败分别记录，不推断 guest 内部清理。

原件目录为 `m5-fixed-command-r2-freeze/acceptance-executor-fixed-command-low-impact-20261030-r2/`。
completion audit 摘要 SHA-256 `73366453d74ec41f7a08aa909afe7861bcd3022aecc0afb7a671173c7f9ff85e`；
独立 root review 为 `fa0290aa18206b00c7fa9bc9489b6ab5e7cdbf7b4c0cabb6915fe5aa89e8fe92`。
两份 archive 的 SHA-256 分别为
`9233da2c6918883d0dd8c0fb20e88d271709c77dceb0d5cfb707659e95a48cf4` 与
`04410825bf5061b113242bbdf5fb73c2c5080d3c2cf40dc95aa10f2e6efe2c1d`。

诊断修复 `aff0211` 已合入 `fce325016fbbf4cd8c18efa7ce3865d75054a759`；固定成功条件、
策略和清理门保持原样，只保存会话绑定的 terminal 帧与原 pipe 的单次有界 nonblocking
读数，前缀仍计入最终输出上限。AutoDL 13 项检查实际均为 0，992 文件/927 Go；
固定 C ordinary/race 各 78 pass，相关 shim 各 304 pass/6 个既有环境 skip，fixture 各
97 pass，command 30 pass，vet/tagged 编译及静态构建通过。源码/原始结果独立复核为
`ed9d57270374766f73e18bc7e68c6935c36810d7e8a0abf13093b8ca86f4fbe0`。
此修复的普通通过与后续 R3 原生结果分开；完整 M5 仍为 In progress。


## Fixed C R3：实际终态诊断与环境边界修复

冻结候选 `fce325016fbbf4cd8c18efa7ce3865d75054a759` 的 R3 已正常关闭，
但原生组件仍失败：anchor 三场景通过，固定 C、guest teardown 和实际 driver
均退出 1。14 条实际 guest command 的前 13 条退出 0，最后一条退出 1。
本次保存了原会话的完整 terminal 帧：PID 13、UID 65532、code 1、status 1；
唯一不符的终态字段是要求为 0 的 status。原 stderr 单次非阻塞读取实际取得 47 字节
`fixed component: invalid fixed C terminal role\n`，stdout 零字节并观察到 EOF。
stderr 未观察到 EOF，不能把这一段称为完整输出。原 nonce/digest 匹配；被拒绝后
尚未赋值的出口零值不是内核 exit 事实。

R3 没有记录 C main 的实际完整 environment 或 AT_SECURE，不能声称第三个变量已
被直接观测。目标 Go 1.22.2 和精确来宾内核源码分析见执行安全功能文档：安全 exec
路径会强制 `GOTRACEBACK=none`，而旧入口精确比较两项固定环境。修复仅让最终 C
显式接收并严格比较三项固定环境，同时区分 digest、UID、environment 错误；
E/bootstrap 的两项环境、安全策略、成功谓词和清理要求不变。

R3 的进程回收及部分 FD 关闭没有证明整个私有引用域已关闭，仍为 unknown；
私有 proc、profile、cgroup 和路径没有完整清理证据。虚拟机正常关机，原 Docker
实例实际 exited/0、PID 0、无 OOM；原 inode 1337054 的全局锁已重取并释放。
5 次原始资源观察均符合约定：1 CPU、1536 MiB、swap 0、pids 128，整盘
259:4 每方向 10 MiB/s 和 256 IOPS；宿主关闭不替代原生通过。

原件目录为 `m5-fixed-command-r3-freeze/acceptance-executor-fixed-command-low-impact-20261030-r3/`。
审计 summary SHA-256 为 `2c46118c65a814587de4a5618e44c7fd29de42d30472706ec6be9a58ee48f9b3`，
实际 terminal 诊断为 `9253a24dba2506b1fd87b60f34d7f447607a973c6dcc2edcb8bdc3bf587565fc`，
独立 root 复核为 `bd4a17a2530c8b10f57e4897fe671063d03ee11e3b9226b4a4d279359521f018`。

环境修复 `6ea886c4f9fd4cbda7521def159fd117f61dbc2c` 已在 AutoDL 完成 13 项普通检查，
实际 command/driver 全部退出 0：固定 C ordinary/race 各 89 pass，相关 shim 各
315 pass、6 个既有环境 skip，fixture 各 97 pass，命令入口 30 pass；gofmt、vet、
tagged 空跑编译/vet、普通与 tagged 静态构建均通过。源码 993 文件/928 Go 文件，
最终全部 Go 字节与被测原件一致，仅补写验证文档。summary SHA-256 为
`92105c0db4541cb458d01dff8fb9b6d4b51f1551ace55584fa6ebb70d8e24567`。
该普通验证不使旧 R3 变成通过，也不代表完整 M5 已完成。


## Fixed C R4：固定无后代命令组件原生通过

冻结候选 `6ea886c4f9fd4cbda7521def159fd117f61dbc2c` 已在独立 fresh KVM
通过 anchor 与固定 C 组合。UUID 为 `66ba0dfa-0132-49d9-a449-735ac99a3f93`，
boot ID 为 `7d38e295-3497-49d7-9c1b-cdb29f498dbc`。14 条原始 guest command、
prepare/native/teardown、实际 driver 与 supervisor 记录的退出状态均为 0。
anchor 的 missing-original、release、abort 三场景先通过，随后固定 C release 通过。

原 C terminal 为 PID 14、UID 65532、code 1、status 0；原 stdout 最终排空得到
`fixed-C\n`，stderr 为空。root 接受会话绑定终态，E 独立完成唯一 consuming wait
和 C pipe 关闭，root 关闭其复制 pidfd/program，再观察并回收 E。实际 final exec
读回确认 E 的 559 条 filter，以及 C 叠加的原 E 与 557 条 C filter，原 BPF
字节没有因环境修复改变。20/20 个 owned file objects 已关闭，私有 proc 卸载，
profile、路径与 cgroup 移除，executable leaf 普通卸载且完整 mount baseline 恢复。

6 组资源观察、5 个串行 qemu-img helper 和源文件前后复核通过；本地限额继续为
1 CPU、1536 MiB、swap 0、pids 128，整盘每方向 10 MiB/s、256 IOPS。
虚拟机正常关机，原 Docker `a217d88e716db8d722c954230502ffad855ca27b427b28dc5775dc8f3c10c415`
实际 exited/0、PID 0、无 OOM，原 driver 退出，全局锁 inode 1337054 重取释放，
无活动验收 runner。原失败 R1–R3 均保留，不被新结果覆盖。

原件目录为 `m5-fixed-command-r4-freeze/acceptance-executor-fixed-command-low-impact-20261030-r4/`。
configuration manifest SHA-256 为
`c15aebb49a736be8800ee00c3f74f5af765d68148427b3112555436f712f9ffd`，
summary 为 `f5a81d57ebe62743f2c987d3ec5541b5a729b918123a3d28d3aa15b6b56ae62f`，
component facts 为 `18d29938c996fe0e4a0a2ff59fcabe04dbc8a6e9c3d1a889c33eab1820932f64`，
独立 root 复核为 `9c16033c6ccd1dd7a6cc3694d3877877a9f4338c6880d2e990eb874447a94e42`。
复核重新执行两组件严格谓词，逐项验证 14 个原始命令、两份 archive、993 个源码文件、
实际资源与正常关闭事实。

通过范围仅为受信固定无后代命令的出生、exec、ptrace/pidfd、wait 与私有资源关闭。
它不是任意命令、多命令树、PTY、跨 boot 恢复或完整 hostile reference-domain 证明，
也不是性能或长期 stress 结论。公开 storage/I/O、完整 Executor 及最终组合验收继续
进行，完整 M5 仍为 In progress。

## Childless quota R1：三台串行原生组件通过

2026-10-30 在冻结候选 `cd7236196372dc0fe923f9b5ae416397cc68263c`、1003 个
源码文件上，分别运行 `TestRootfulQuotaChildlessLifecycleAcceptance` 的 positive、
busy、usage。三台均独立新建磁盘/VM，严格按此顺序串行；上一台实际正常关闭、
原 Docker identity/进程确认退出、原锁 inode `1337054` 重取并释放后，主任务才
单独启用下一台。没有后台自动运行下一例或自动重试。

| 场景 | VM UUID | boot ID | 原生结论 |
| --- | --- | --- | --- |
| positive | `52068559-5d04-4552-afc6-5d6c62757de0` | `b9793498-d272-4486-a467-99b327c182aa` | 八个 owner 阶段全部完成，真实 `retired`，project GET 八值全零 |
| busy | `bbebde7e-0441-40a1-b8fe-7ded53b36d8c` | `f2ce16b1-392f-43fd-a219-06028a720461` | `EBUSY` 停在第四阶段 `cleanup-prepared`，无 unpin/delete/Retire |
| usage | `e9b3a3fd-4e38-4d83-9c15-8bad2c9a5962` | `7c3a6685-cb56-4727-89bc-8b86b15acd75` | 第七阶段后真实零占用门拒绝，allocator `retiring`，没有最终退役记录 |

三轮实际 native/证据采集/driver/supervisor 均 exit 0，原 runner 正常
`Exited/ExitCode=0/Pid=0/OOMKilled=false`。每轮 44 个 guest command 中，只有
预先验证 fresh image 尚未提供 quota 模块的两项 `modinfo` 和一项 dry-run
`modprobe` 为预期 exit 1；随后只在来宾中按已冻结签名来源安装加载模块。
原件与三项预期非零结果均保留，不将所有 guest command 统称为零退出。

positive 原 child 在 source birth 前退出，原 pidfd/stdio 全部关闭；随后 fresh
v2 overlay 依次完成不可逆 freeze、normal umount、alias/session/root/ns FD
关闭、normal unpin、v5 work/upper/parent 删除及真实 allocator Retire。
busy 保留七个 pin record、四个 owner record、八个 snapshot control，原正常
卸载明确返回 `device or resource busy`，allocator 保持 `directories_prepared`。
usage 保留五个 pin record、七个 owner record、十个 snapshot control，原 fault
FD nlink=0、size=4096、blocks=8；同 project 8192 在拒绝时实际 charged bytes=8192、
charged inodes=2，原硬限额保持 16384 quota blocks/128 inodes。关闭故障 FD 后
最终 GET 的占用为零，但限额仍保留且没有 cleanup/Retire 重试。后读零值不能
把此前 unknown/refusal 变成成功。两个负例的残留只随 VM 正常销毁，均记录
`runtime_cleanup_complete=false`。

每轮六个资源阶段均核验四个原始 O_DIRECT 镜像 FD，十个 helper 严格串行。
固定 runner 1 CPU/1536 MiB/swap 0/pids 128，guest 1 vCPU/1024 MiB，helper
0.5 CPU/256 MiB/swap 0/pids 32，宿主 whole disk `259:4` 读写各 10 MiB/s、
256 IOPS；没有放宽预算、Docker stop/KILL 或强制/懒卸载。CPU 时间、测试耗时和
该小规模固定 fixture 均不是 benchmark 或长期压力结果。

证据根：
`/home/steven/.codex/worktrees/m5-childless-quota-cleanup/acceptance-childless-quota-low-impact-20261030-r1/`。
各 case 的 `runs/childless-quota/after-retain.tar.gz` SHA-256：

- positive：`01a96db7854feebd6f3106e395d4f4f24babd76250d699de60bee767de828e50`；原件前/后 archive 202/258 文件。
- busy：`3b5d9ea3996b067563a56cc0a9234ea2170c2760201f4b5345207b2bb6617e45`；202/250 文件。
- usage：`6aa9bce6bfe13ffb138f780ddc11b4740c4fc48ac6b9aa74621fdb53147767f2`；203/256 文件。

主任务逐原件校验并只读重放完整 driver 判据，实际重新核验原 Docker/driver
进程关闭和原锁。各 `root-completion/root-review.json` SHA-256：

- positive：`29d33ea5499c4c97fd7e391b2ce06f76178d8a1da1beef5cc31d172dcd827bb4`。
- busy：`8d8bc2455dcae8e168cffc1c3ac28ddaa90b336f5cace58c35271f158806a1a9`。
- usage：`abbc239db627456884e9018e59ce7961950b610b087d86cf8219e5a031feba5a`。

另一审阅者分别复核 3635/3627/3744 raw 文件、每轮 1003 个 source 文件和全部
archive 成员；`independent-final-audit/summary.json` SHA-256 依次为
`118e3085ba5935ecc7f8ca0eca1735f3135e66c87acbba4c6b8a5ed5f43eaf95`、
`9bad20bf82d264dade50aa239cfad0486df1063a9280c61d29292701b15d6cc5`、
`a8b1a88a4b47834cd3113b262ced2202067d88f59fe59944fdc127bb061e141a`。
准备期 50 项纯故障测试通过；首次启动时未齐的 QEMU FD 观察保留为准备期重读，
没有越过原件 FD gate 放行 guest。此前 Overlay R2、固定 C R2/R3 和普通验证
R2 的失败原件均不改写。

结论只覆盖 **trusted fixed childless quota lifecycle**。活 init/常驻 E 必须
另有真实外部 owner、原件 last-reference 与 rootfs 准备链；不能复用此场景在
source 出生前 child 已死的资格。公开 storage admission、常驻命令树、外部
SCM_RIGHTS/PTY/corepipe、跨 daemon/boot 恢复与完整 M5 仍未通过。

## 公共 I/O R1：Create 失败，原件保留与正常关闭

冻结候选 `ea8b7608bb57530b2836ce6a221c519e1b0a665d` 的双盘公共门在
2026-10-30 运行。VM UUID `7f1f2794-1415-4c1a-aa72-cd3d39ce2f15`，
boot ID `d4169dc1-7068-4aa7-94bf-355a15948beb`。26 条 guest command 中
25 条 exit 0，原生测试 exit 1；实际错误为
`I/O DNS runtime original differs from retained owner directory`。
持久 Create 停在 `attach_cgroup`，有 10 个 receipts、没有 IOIntent，未 Start，
未执行 `io.max` 写入或 O_DIRECT workload。

原 ACK 没有在该失败 archive 中保留，因此不倒填具体 mount ID 数值。源码显示
init 在 `CLONE_NEWNS` 后持有其 runtime 目录，daemon 却把 host namespace 别名的
完整 mount identity 与 init ACK 直接比较；这是从源码推断的修复方向。后续修复需
保留两侧真实 FD，分别验证各自 mount identity，并以 ext4 UUID/generation 和
同 inode 元数据关联，不能只忽略 mount ID。

原 teardown 有 cgroup/process 残留，旧 shutdown 错把启动前无残留检查用于关机，
因此旧 driver/supervisor 都是 exit 1。主任务另行保留原 state/launch/shim/bundle
元数据，核对同一 Docker、UUID、boot、原镜像 FD 和资源上限后只执行正常 poweroff。
原 Docker `ffcb36d7bdfc70a7102c5c71040051256c11f04fe50f2260bd53a13dabc1b5cc`
实际 exit 0、PID 0、无 OOM；15 个 helper 关闭，原锁重取释放。
这只证明隔离环境正常关闭，`runtime_cleanup_complete=false`，原失败不变。

原件位于 `m5-public-io/acceptance-public-io-low-impact-20261030-r1/`。
补充原件 archive SHA-256：
`54502a2592c557bd9bc45f620c56a529c414635998606e0be32b74e0d7ef30a5`；
独立 `root-failure-review.json`：
`51c930a6db88e8121ac3501c0738fa0eae6efa99c353316c3610b577904803ab`。

## 持久执行会话 R1：私有 /dev 准备失败

候选 `a011101f8624614bea3d8b195f96fb46d0fe7b96` 整合持久 E、两个独立
A/C 命令、pipe/PTY、取消和实际 resize ACK。22 个变更 Go 文件与 AutoDL R4
被测字节相同；R4 的 11 项检查全部 exit 0（普通/race 各 112 PASS，tagged
fixture 普通/race 各 138 PASS），独立普通原件复核 SHA-256 为
`e6cd875485db1b1abd59d8253690d1b086872c25dff6deadc33828cd5c5f15b0`。
这些普通结果不代表真实内核会话通过。

首轮 fresh VM UUID `c7b53192-98e1-4921-8a88-7f36bd95394e`，boot ID
`bb6d5642-cf65-4a97-b871-50562b08b5bf`。13 条 guest command 中 12 条
exit 0，原生 session exit 1。最早 PID1 错误为
`rootfs view /dev mount differs from its private descriptor`；尚未产生
`executor_session` 记录。原 PID1 已 reap、原 pidfd 已关闭，但 private mount
baseline 未恢复，native/teardown/driver/supervisor 均保留失败。

独立 shutdown 仅核验原 VM 身份和资源，不再要求测试残留先消失；随后正常
poweroff。原 Docker `114f70294b18e57bd440323bd61d0715e9b1f1c8effe783be6bed3221ed974f3`
实际 exit 0、PID 0、无 OOM；5 个 helper 全部关闭，原锁 inode 1337054 可重取，
无活动验收 runner。正常关闭不等于 runtime 清理成功，也不解锁后续任意命令能力。

原件目录为
`m5-executor-session-freeze/acceptance-executor-session-low-impact-20261030-r1/`。
`after-teardown.tar.gz` SHA-256 为
`4f7585a2706597b00ea1aad36c6b07d32ebae88d33e2bd3c7e86365f01168f4a`；
独立失败/关闭复核 `root-failure-review.json` 为
`123accbd55d8d2c82dc509cf7ea2cd9d27dae81ad4b1e5be704f3b77fb44b484`。
1073 个 source 文件在 guest 前后保持一致。两轮均维持固定的本地资源上限，
完整 M5 继续 In progress，未开始 M6。

## 公共 I/O R2：host 挂载清单拒绝，正常关闭

修复后的冻结候选 `a83ed03307faf47ce60257bc15f2cbdbd1223e96` 含 1107 个源文件。
新的 runtime join 同时保留 init 原 FD 与 host 别名 FD，独立核验两侧 mount identity、
ext4 UUID/generation 及 inode 元数据；IOIntent v2 保留该关联，v1 历史数据不继承
新的准入权限。终态恢复另只保留原 cgroup 的生命周期权威，不重写 I/O 控制。
相关 AutoDL 普通验证及后续 fixture 修正保留三轮原始结果；最后 engine ordinary/race
各 252 PASS、定向 ordinary/race 各 25 PASS，无失败或跳过。独立原件审计为
`53d2e95a3b574aed9ff0258132cc4a7e3fe54c88653b676173405bb84dd9a39b`。
这不是全仓最终候选或原生通过。

VM UUID `6152fe83-2061-4f2e-a55c-e96e2d353f04`，boot ID
`7165696a-85f4-4993-9d2b-f70d3e4c010f`。26 条 guest command 中 25 条 exit 0，
native exit 1。原始 daemon stderr 的 Create 错误是
`mount inventory repeats identity or stacked target`；持久状态仍停在 `attach_cgroup`、
10 receipts 和 OOM baseline，没有 IOIntent。原 ACK 显示 init 为 Prepared，runtime
原件与 host 别名同 device/inode/UID/GID/mode，但分别具有自己的 mount ID 和
unique mount ID。新的失败诊断成功保存了这些实际值。

preflight 的 host mountinfo 有 autofs 与 binfmt_misc 同 target 的合法叠挂，按当前源码
可复现该拒绝；失败瞬间的完整 mountinfo 未留存，不能用 preflight 冒充当时原件。
后续修复需区分 host source 清单与最终 workload namespace 严格清单，仍拒绝来源
自身、祖先或子树内的含糊叠挂，并在观察前后核验所有原 FD。

native、teardown、driver、supervisor 均 exit 1，结果保持失败。正常关机独立通过，
原 Docker `5edb834240871eebab5871c12b116d75fc52899428c8c93e0a3c2cae0401b051`
实际 exit 0、PID 0、无 OOM；七次资源检查、五个原镜像 FD、15 个 helper 及原锁释放
已复核。正常关闭不代表 runtime cleanup 成功。
原件目录 `m5-public-io-recovery/acceptance-public-io-low-impact-20261030-r2/`；
`after-teardown.tar.gz` SHA-256
`352bea605123b9eccac8f0836942d35daef594d9795fe3890e38ee7b6db608e0`；
独立 `root-failure-review.json`
`c6b6bacdfad1cef6906a6d855cd9cbba23f9318c06a9f9e67701aad8eb95b0df`。

## 持久执行会话 R2：固定 pipe/PTY 组件通过

候选 `cde692976e0744b7e4b125294693ce82e893b0a0` 的 1109 个源文件在 guest 前后
保持一致。夹具在原私有 namespace 中，通过持有的目录 FD 将完整原 `/dev` 树暂移至
独占目录，再准备私有 tmpfs/devpts；会话关闭后正常卸载新树并移动同一原树回来。
生产严格 rootfs observer 和 E/C 策略字节未放宽。夹具普通 AutoDL 验证的 13 条命令
均 exit 0，定向 ordinary/race 各 207 PASS、rootfs 回归各 32 PASS、fixture 各
147 PASS，无失败或跳过；vet、tagged 编译和三个静态构建通过。
独立普通原件审计为
`701c0f0d2b29ce82830a0f7cefed5938c98defc5f62a6285f6b113397892d0b7`。

受限 VM UUID `6b7d1630-abb1-4a54-896c-64d3c7259f19`，boot ID
`07238ce3-5278-43bb-9c1a-3e7fdbbb3d07`。13 条 guest command 全部 exit 0；
native、teardown、driver、supervisor 均 exit 0。一个常驻 E（namespace PID 6）下，
第一条 pipe 命令 C22 收到 SIGTERM 并记录 signal 15；第二条 PTY 命令 C37 继续
运行，实际确认从 24×80 resize 到 40×100，随后自然 exit 0。各自 A/C 的原身份、
terminal/wait、stdout/stderr EOF、control/diagnostic EOF 和 FD Close 均核对；E 最后
自然 exit 0。原 PID1 已 reap、pidfd 已关闭；`/dev` 原树 23/23 句柄关闭、完整
mountinfo baseline 恢复，暂存目录及测试 policy/cgroup 正常清理。

七次实际资源检查保持 1 CPU、1536 MiB、swap 0、pids 128、整盘双向 10 MiB/s 和
256 IOPS；三个原镜像 FD、五个 helper 及正常 VM 关闭复核通过。原 Docker
`10741f24cd606d537bc04f58552ab3644325da5238f1bac0192e01fd09709856`
实际 exit 0、PID 0、无 OOM，原锁可重取。
原件目录 `m5-executor-session-r2-freeze/acceptance-executor-session-low-impact-20261030-r2/`；
`after-teardown.tar.gz` SHA-256
`a432ae9c4c0f2cb3a67d98b2c1374490ac966e5135d7ceea62ac2a2709719a88`；
独立 `root-result-review.json`
`9d5951493d92e14bb07faaea2dcc554011e97d7fe2a9aabfc1ad542c7b75814b`。

此结果只验证受信固定无后代命令的常驻会话，不证明任意命令树、公开 storage
准入、hostile closed-reference domain、跨 boot 恢复或完整 M5。原失败均保留；
后续公共 I/O、命令树、配额及最终组合验收继续，M6 未开始。

## 受限普通 R9：实际矩阵通过，外层汇总失败保留

冻结候选 `cde692976e0744b7e4b125294693ce82e893b0a0` 的 1109 个源文件在运行前、
运行后及保留工作目录中完全一致。受限普通 Docker 内 25 条实际命令（9 条环境检查、
16 项验证）全部 exit 0：全仓 ordinary/race 各 9519 PASS、3 SKIP，无 FAIL；vet、
构建、tagged 编译/vet 和定向普通/race 均通过。三个全仓 SKIP 分别是环境没有不同于
当前 egid 的 supplementary group、仅供子进程调用的测试 helper，以及临时文件系统
未更新 atime；原输出完整保留。新增 tagged pure ordinary/race 各 184 PASS。

内层已运行完整 16 项验证，外层汇总仍按旧 14 项标签及末尾 14 条命令比较，因此原
driver/supervisor 均 exit 1，错误为 `ordinary command matrix is incomplete or failed`。
运行中没有修改冻结脚本；原 summary 的 `ordinary_passed=false` 保持不变。独立只读
审计逐项核对原 command/result/status/stdout/stderr、JSON 测试事件与源文件摘要，
确认实际 16 项矩阵通过；这不能改写成原驱动通过。后续新候选使用修正后的标签数量，
不为覆盖本次失败而重复运行同一矩阵。

环境为 Go `1.27.3-X:nodwarf5`，非 root 1000:1001、cap-drop ALL、NNP、无网络、
只读根文件系统及独立 PID/cgroup namespace。实际 CPU、内存、swap、pids、整盘 I/O
保持既定 low-impact-v1 上限；memory peak 为 1487863808 字节，pids peak 为 32，
没有 OOM 或资源耗尽事件。这些是资源观察，不是性能基线。原 Docker
`1c097f5ebde5cde4651f329abe0b71601514438f7b9d5b09d9672cd98c6cc09f`
在完成内层结果后经原进程 TERM 关闭，实际 exit 1、PID 0、无 OOM；没有 KILL fallback。
原锁释放和后续串行切换已复核。

原件目录 `m5-public-io-recovery/verification-limited-host-20261030-r9/`；独立审计
`m5-public-io-terminal/r9-independent-audit-20261030/summary.json` SHA-256
`d8099df5ced240d932451f21279027f75ad116d60e013564e81973be839ac2d5`；root 原件复核
`root-result-review.json` 为
`b32f97278809fb33657e5f9b715170d0cc73566a4285f37451ac15f0da486cd2`。
此结果仅绑定该候选的普通矩阵，不能代替后续改动、原生门或完整 M5。

## 固定 E/C 配额 R1：密封输入游标错误，正常关闭

候选 `3da8778dcecc50fc5093f20e71f69d8ddb5c6ad8` 的 1097 个源文件在 guest 前后
一致。VM UUID `e117fd67-0838-4d22-bfd1-4567153362c6`，boot ID
`97b7839b-2ac6-40e2-9516-c1efd7c12fb2`。45 条 guest command 中，三条预期的模块
尚未安装检查 exit 1、其他 41 条准备命令 exit 0，最后 native exit 1。最早原 stderr
为 `quota executor: quota native original input digest differs`，来自 factory 的真实
stderr/EOF，而非占位 lifecycle PID1 字段。

原 factory 进程启动后已关闭，原 pidfd 释放；但生命周期没有产生 owner/pin records，
reservation/allocation project ID 为零，未通过原 PID1 完整释放和测试环境清理。
源码复核显示 sealed memfd producer 写入后保留共享 open-file-description 的 EOF
游标，而该 consumer 使用顺序 `ReadAll`，从 EOF 得到空输入；canonical reader 原本
使用 offset-zero SectionReader。失败发生在读取私有输入阶段、E/pin/配额分配之前；
前面的文件系统、挂载及策略准备已经发生，不能据此声称整轮没有副作用。
修复须使用不改变共享游标的有界 offset-zero 读取，继续验证 owner/type/mode/seals、
前后原身份、digest 和 Close；修复的后续验证单独记录。

native、retain、driver、supervisor 均 exit 1，runtime cleanup 仍为失败。VM 正常
关机通过，原 Docker
`96ce1be0ca77b9335214a7a3db5d36737b151f9dd55d0fc359c5a30e382ebf86`
实际 exit 0、PID 0、无 OOM。七次资源读回、四个原镜像 FD、10 个 helper 正常关闭及
原锁释放已复核；正常 VM 关闭不替代配额释放、Retire 或 runtime cleanup。

原件目录 `m5-fixed-command-quota/acceptance-fixed-quota-low-impact-20261030-r1/`；
`after-retain.tar.gz` SHA-256
`bdbddffea18244eeab53925cab52e8ebe373b3d5c3c4eef7c753218dce1d00fc`；独立
`root-failure-review.json` 为
`6d1f06d8306ff58564b7bbf92c18e555ca76cf8f47d8f7d55d254dd6c21c869e`。
固定 E/C 配额及完整 M5 保持未通过，旧 childless quota 组件结论不扩展到本场景。

## 公共 I/O R3：原生 mount root 语法拒绝

候选 `0468986baef0006cdcfd397fcde9e299f572735d` 修复 host 清单中无关的叠挂处理，
仍保留最终 workload 清单的严格检查；普通 AutoDL 两轮共 18 项命令通过，独立复核
为 `0fb9910c709aa03b4d0a947dedefc80ea4f7af6229d50b9e2fdf38cfdb0c1108`。
新 VM UUID `20e77153-20da-410c-8dcf-0cdbc4252dd6`、boot ID
`40be4a3f-9540-4e5b-87a9-a7ee1d991f25` 的 1110 个源文件在 guest 前后完全一致。

26 条 guest command 中 25 条 exit 0，native exit 1。Create 最早原错误为
`I/O host source inventory: rootfs view mountinfo root or target is not a clean absolute path`；
仍停在 `attach_cgroup`、10 receipts 和 OOM baseline，没有 IOIntent 或 I/O 执行。
本轮成功保存了失败时的完整 host/init mountinfo，并以原 init 身份、namespace FD 和
control ACK 验证其来源。host 清单包含真实 nsfs pin 的 `mnt:[4026532353]` root；
该内核对象标识不是绝对路径，现有解析器误拒。最终清单还包含已解绑受管 DNS bind
源的 `.mydocker-resolv.conf.mount-source//deleted` root，须在原 FD/ACK/mount identity
约束下单独处理，不能通过普遍规范化或放宽路径检查掩盖。

native、teardown、driver、supervisor 均 exit 1，失败和 runtime 残留原样保留。
正常关机独立通过：原 Docker
`b67974d29dd4be42ed91d62de375a4098d8d58674f56295f62f6356250ee674c`
实际 exit 0、PID 0、无 OOM，七次资源读回、五个原镜像 FD、15 个 helper 和原锁释放
均复核。未提高资源上限，未把正常关机当成 runtime cleanup。

原件目录 `m5-public-io-terminal/acceptance-public-io-low-impact-20261030-r3/`；
`after-teardown.tar.gz` SHA-256
`a18c64c2a18795f673b2274156f141c9df984d0c239fe439418049d3b04c6483`；
独立 `root-failure-review.json` 为
`4fb1e9dff2a78f5139c8b47efc50126d61fed5f66947b2b748d9323c6a203d11`。
公共 I/O 与完整 M5 继续未通过；两种原件语法修复及终态恢复原生场景分别待验。

## 固定 E/C 配额 R2：借用线程的 proc 视图不匹配

密封输入修复以 `c21d1e31da072f36f474e7f754559b07949897d3` 冻结，1112 个源文件
在 guest 前后一致。AutoDL 修复验证的 9 项命令全为 0；定向 ordinary/race 各 35
PASS、3 项完整 producer 因实际内核不支持不可执行 memfd seal 而 SKIP，真实共享游标
回归通过；slim ordinary/race 各 398 PASS。root 独立 54 份原件复核为
`f96fed5f0bee47bf27ff6806031cf1f206a6a7df32c56b1cc21ce32d78d70a5f`。

新 VM UUID `b3df3424-b17c-4f9f-9d3b-b430fc39b2c9`、boot ID
`d3a612cf-8327-4142-93f0-3080b5457116` 已越过旧输入失败。实际 PID1 为 host PID 2444，
E 的 namespace PID 为 6，原 ready/exec-stop 证据已产生；owner journal 只有 birth，
pin journal 为 birth/private/borrow-open，原配额 reservation 为 project 8192。
Snapshot 已留下 namespace-prepared 等部分创建记录，但没有 complete/rootfs 结果，
尚未运行 C。返回结构中的 allocation project ID 为零，不表示前面没有源创建副作用。

最早错误为 `verify borrowed overlay proc source interface: no such file or directory`，
随后等待 PID1 stderr EOF 超时。借用线程只进入目标 mount namespace，仍属于原 PID
namespace；目标 `/proc` 已由 PID1 挂为它的私有 PID namespace 视图，因此该 proc 中
外部线程的 `thread-self` 不存在。原件与对应 Ubuntu 内核源码已交叉核对；这不是
配额耗尽或源 FD 失效，不能通过放宽身份校验解决。后续修复需使用已持有的原线程
proc FD，在独立 fs_struct 的短期借用中完成相对 FD 路径解析并验证恢复；不新增向
Attempt 暴露宿主 `/proc` 的挂载。

45 条 guest command 中，三条预期模块缺席检查 exit 1、41 条准备命令 exit 0，native
exit 1；retain、driver、supervisor 同为 1。原 PID1 句柄仍保留，stderr EOF、owner/pin
完整释放、Retire 和环境清理均未通过。VM 正常关机、七次资源读回、四个原镜像 FD、
10 个 helper 与原锁释放另行复核通过；旧 R1 及本轮失败保持原样。

原件目录 `m5-fixed-quota-r2-freeze/acceptance-fixed-quota-low-impact-20261030-r2/`；
`after-retain.tar.gz` SHA-256
`1d2a38c79076ab162623bb0b184964044a75d0b929f13d50967a0cf3e59c744c`；
独立 `root-failure-review.json` 为
`44ab98f0884d4d7876ad1d45bb419cfb0572177a60a70176670da809c5e4804c`。
固定 E/C quota、公开 storage 与完整 M5 仍未通过。

## 公共 I/O R4：来源绑定层的旧 mountinfo 解析器

候选 `db5af63bfe4f1a42600c488ba904b5d9a15d53f2` 已限定处理 host nsfs 标签及
原 DNS FD/ACK 所绑定的 deleted root；1131 个源文件在 guest 前后一致。合并候选的
AutoDL tagged compile/vet 三项命令 exit 0，未运行原生测试体。新 VM UUID
`5e1d5dbe-2318-4db3-a6b9-888a957be981`、boot ID
`b161c1dc-a628-445f-94c8-6b21eec41218` 在 Create 再次失败：原 stderr 为
`invalid mountinfo field shape`。实际调用已越过前一层，随后
`internal/iobinding` 的独立来源清单解析器仍要求每行 root 以 `/` 开头，误拒真实
nsfs pin 标签。失败时完整 host/init mountinfo 及对应原身份验证均已保存。

26 条 guest command 中 25 条 exit 0，native exit 1；Create 仍停在 `attach_cgroup`、
10 receipts 和 OOM baseline，没有 IOIntent，未到 Start 或 I/O 写入。静态检查另发现
实际 workload bootstrap 对 runtime config v7 的白名单遗漏；它不是本轮最早错误，
须连同独立解析器修复及实际编码/解码链测试另行验证，不能把普通测试当作原生通过。

native、teardown、driver、supervisor 均 exit 1；运行时清理未通过。原 Docker
`f8b08402fb081118e16309841dc38aed6ab8da9129a2591187b18e20c72fc21c`
已正常关机，实际 exit 0、PID 0、无 OOM。七次资源读回、五个原镜像 FD、15 个 helper
及原锁释放经独立复核，资源上限未提高，正常关机不替代运行时清理。

原件目录 `m5-public-io-r4-freeze/acceptance-public-io-low-impact-20261030-r4/`；
`after-teardown.tar.gz` SHA-256
`1b7326c9aa2874ffc29506e69ac093db9a7af463847474b11bec438a17c8da37`；
独立 `root-failure-review.json` 为
`09b3a88ccd917031b3edc9ebcdecc178d051b1ee9578d0ada63d850a7ddb0fc5`。
公共 I/O、终态恢复原生场景和完整 M5 仍未通过。

## 命令树 R1：实际 core 管道环境拒绝

候选 `438d6abfb4e9b39c62c37a4320f95c6f6f26841b` 的 1125 个源文件在 guest 前后
一致。启动前独立校验补齐精确三层 cgroup 的 12 项控制值，并纠正纯 pipe 会话没有
PTY owner、其 `terminal_originals_closed` 为 false 的实际语义；82 项纯检查通过。
新 VM UUID `80681f26-f5a5-40c2-b7de-f765744ee007`、boot ID
`c483ee49-5c8e-4752-aa1b-2647344df229` 的 13 条 guest command 中，准备 12 条
exit 0，native exit 1。真实 PID1 stderr 与内部 error 均包含
`tree requires observed non-pipe core_pattern`；guest 原 `core_pattern` 为 Apport
管道，前后字节一致，本轮没有改写 sysctl。

原 E 的 namespace PID 为 6，ready 已验证；命令 1 尚未创建 A/C，二者 PID 为零。
会话保留 Unknown，原 E 未证明 reap/close；PID1 记录 20 个 owned file objects、8 个
已关闭，私有 proc 与原挂载基线未恢复。外部 controller 已回收原 PID1 并关闭其 pidfd，
这不等于 E/命令树的完整清理。native 和 teardown 均失败。

包装脚本另有两项诊断缺陷，原件保持不变：`first-native-failure.json` 只检查顶层
聚合错误，遗漏内部 PID1 的明确 core 错误，原分类仍是 `native_failed`；独立复核据
原 PID1 字节将原因记为不支持的 core 环境。`supervisor.status` 与
`actual_driver_exit_code` 都记录 driver exit 1，但 supervisor 缺少退出码传播，
实际外层进程 exit 0。不能把该 0 解释为通过；后续包需修正并验证此传播。

VM 正常关机独立通过，原 Docker
`f3881a5cc773a047b01a699d61fba7e3455697c9badf6a9e24989d76495a0ce3`
实际 exit 0、PID 0、无 OOM；七次资源读回、三个原镜像 FD、五个 helper 和原锁释放
均复核。后续使用明确配置、记录写前后证据的非管道 core 来宾环境单独复验，不改宿主
sysctl，也不把这轮失败覆盖成新环境的结果。

原件目录 `m5-command-tree-freeze/acceptance-executor-command-tree-low-impact-20261030-r1/`；
`after-teardown.tar.gz` SHA-256
`0204fb3a5d6851b6b4be7790122d8a646063fc38dea1b6115c70327ff9ebc5aa`；
独立 `root-failure-review.json` 为
`46972d11c79f2833a2fb0406e9d824948e7f3641de55277c34392bcfb376cab1`。
命令树原生、公开 Executor 与完整 M5 均未通过。

### Fixed E/C quota R3：写入已完成，pipe closure 检查失败

候选 `da34339eb9392272dc5949bc2f09ae0d011ea031`，fresh VM
`26dccbb3-644b-4e97-83b3-43da172245fa`。实际 native/retain/driver/supervisor
失败，VM 正常关闭。C 已创建并核验 4096 字节文件，原 project charge 20480 字节/5 inode；
owner 8 条记录止于 admission-frozen，pin 9 条记录止于 frozen。PID1 原 stderr 为
`quota executor: fixed executor complete normal closure missing`。quota 的 pipe 检查
错误要求只有实际 PTY terminal owner 才会设置的关闭字段；修复与边界见
[存储配额说明](features/storage-quotas.md#fixed-quota-r3-的-pipe-关闭字段修复)。

本轮没有 normal unmount/unpin/Retire，也没有最终 closed session 原帧；源码说明
该错误发生在 Finish/Close 返回后，但不能据此补造未归档的最终证据。原 namespace
pin/overlay 与未知原 PID1 引用保留到 VM 关闭，不能把 VM 关闭当成 runtime cleanup。
旧 R3 及先前失败均保留；新普通修复不改变本轮失败分类，不开放公共 storage admission。

R3 原 `after-retain.tar.gz` SHA-256 为
`4d7ff134633bf6844632e059a78c095da3480cf34b3004c7b6f744802cb2ce53`；
root 独立失败/资源/关闭审计 SHA-256 为
`a65fa776a328010c9aaeca8dab177c3c6d958615adf3de294af9a6c3c6b48f86`。
后续 pipe-close 普通 R1 的 9 项命令全部 exit 0，定向普通/race 各 106 pass，
相关 slim/shim 全包普通/race 各 1508 pass、6 个旧内核 memfd seal skip；
具体命令、原件和限制见存储功能文档。此修复尚未取得新的原生 closed 事实。

### 公共 I/O R5：原生独立通过，旧外层 driver 失败保留

`8ebdd0137725bb33d616eb0bfaf717b6ef55cdc3` 的 fresh R5 原生测试 PASS（99.75s），
native/teardown 退出 0；该 duration 只是测试输出，不是性能样本。旧 driver 与
supervisor 均 1，原因是把应保留的唯一 released Workspace 历史 journal 当成残留。
原输入/脚本/失败 trace/result 缺失状态全部保留，另以严格原 binding、两个 namespace、
原 root 与完整 typed absence 链完成只读独立审计，不发布伪造原 result.json。
独立审计 R2 summary SHA256
`5885410c594e4ac52fca29e27559103ca778c035c29064332b1128c9af872edf`；根最终复核
`4e77cb42e1ec3f32745b94503dfa6a8be6acfe0424a1c763b640a84157bdec7f` 确认原生/runtime
cleanup 通过。资源仍为原单 runner、1 CPU、1536 MiB、swap0、128 pids、双向
10 MiB/s 与 256 IOPS，正常关机、无 OOM。完整 M5 仍未通过。

后续独立分支基于 `da34339eb9392272dc5949bc2f09ae0d011ea031` 增加 daemon-off
真实终态和 Stopped-reopen 两条 caller，分别 fresh VM，每台保持同一 90 秒 probe
与 3 分钟测试预算。AutoDL R1 普通矩阵 13 项及 driver 全 0（PublicIO pure 每组 59、engine IO恢复每组 25、engine 全包每组 252，均无 fail/skip），原始审计为
`f96ed7a48bd4c8dd63d204749ed2b3f6abad6843befcc8b33ed347020144e1a8`。
未执行新原生；不得把 R5 的
Running reopen 结果当作这两条终态恢复已通过。

终态增量的发布前 peer 进一步收紧完整 runtime 摘要/Process/image/IO 与持久双
outcome 到原终态的 join。初版03d与两个R1 disabled包保留；短R2七项全0，
pure ordinary/race各66通过且零fail/skip，审计
`57b26e325fe3af6e80937449d70b246a6eb33960b8361d3c9921c04e47281a4c`。两个场景仍未执行原生，待各自新禁用包独立审核。
### Fixed E/C quota R4：原生完成，独立纠正离线谓词

候选 `c74b6eb36dbe4070a6b4bafd5097eba091ab3526` 在 fresh VM
`e3040309-d57e-4ce6-bdf2-daebef4432e7` 完成 native/retain exit 0，并正常关闭。
1141 个源文件前后一致，低负载资源上限保持。原件包含 13 owner/9 pin/13 snapshot
记录：E 存活时创建 quota overlay，C 实际写/readback/Close 4096 字节，随后
freeze、C/A/E 与 PID1 原件关闭、普通 unmount、unpin、删除和 Retire 全部完成。
写后 charge 20480 字节/5 inode，最终原始 Q_GET 八字段均零、valid=63。

原 driver/supervisor exit 1 和未发布 result 保留。离线 verifier 错误地把外部
控制者与内部 PID1 的 PID namespace 当成同一值，并把实际 runtime-rootfs 的
删除 schema 2 当成 schema 1。独立审计只纠正这两条合同，完整重放原 verify，
拦截发布、不运行 subprocess；全部原谓词及 28 个真实证据反例通过。两份 archive
226/297 普通文件、共同字节一致，3785 个冻结及运行原件未改变；root 另行独立重放
得到相同结果，并独立复核实际 VM 关闭。

`after-retain.tar.gz` SHA-256
`6999bfba0c0a73f25283e4bb4ea7657afc9b4652991e5214e646a2a670e13144`；
独立 summary `568172b1e7c32550b27f04fa586e48ea1ae0ec85f92c170826c8f37caa98895b`；
root closure `1f914f45c3dc82b6ea788e9b7bcd5b0e766ff89bd62e8f4974a5dd00c3b74461`。
完整原件位置、两处语义依据及限制见
[存储配额 R4 记录](features/storage-quotas.md#fixed-quota-r4完整受信-eac-组件闭合及独立校验)。
结论仅是受信固定 E/A/C quota 组件独立通过，原 driver gate 仍失败；公共 storage、
一般命令树引用闭合与完整 M5 不由此通过。未重跑原生或 Go 验证。


### 命令树正例 R4：原生、清理与外层全部通过

候选 `c818d1f121f8c9c0ef7f6dbe408dd19aa40aa8e9` 的 fresh VM 正例全部 13 条
来宾命令及 native/teardown/driver/supervisor 返回 0，独立 root 复核通过。
实际空 controller mask 与两个 pre-A parent membership 原件均保留；同一个 E
下两个命令的原 wait/pidfd/EOF、后代回收和正常资源清理全部闭合。资源上限、
原锁及正常 VM 关闭单独核验。root review 为
`ceeb03b9d1255217347c7b4f6a8ecd70e978f6aa04751feadee9a929f24d4685`，
after archive 为 `c60d02797b537405f165fc6ba9389d2ac263e727e9b41f9cf507a2d950249174`。
完整身份和范围见[命令树 R4](features/executor-command-tree.md#positive-native-r4-result)。
A-loss/A+E-loss、外部 Executor 公共准入和完整 M5 仍待完成，旧 R1/R2/R3 失败保留。


### 公共 I/O 两条终态恢复：same-boot 原生门已复核

冻结候选 `68b3a1368b4bbb92b3e8677998c3fec962eb1894`（1144 源文件）分别运行
`TestNativeManagedOCIIOWithDaemonOffTerminal` 与
`TestNativeManagedOCIIOWithStoppedReopen`；两台 fresh VM 严格串行，各保持 90 秒
probe 与 3 分钟测试预算。此前“未执行”仅记录源码/普通验证交付时的状态。

- daemon-off R3：boot `6fe7a39d-bf6b-41de-bfa1-2eeb01e92dc5`，真实 native/teardown
  0，原 driver/supervisor 1 保留。原因是外层混淆 shim/domain/API 的 OOM 与 duration
  typed 投影；独立审计没有改原输入或发布伪造 result，没有重跑同一 native。
  root 复核 `root-terminal-daemon-off-review-r2/root-result-review.json` SHA256
  `bade84cd32b683a4fd9376388d0d36a80409c940c090a7c6304008f9c766e7b8`；after archive
  `284516b26af43210bfc8c84bb081836753e47872a8efd0e8a397c3c646acc790`。
- Stopped-reopen R4：boot `86222e7c-d783-464e-b744-da7690e153af`，native/teardown/
  driver/supervisor 全 0，29 条 guest command 全 0；原完整 verify 重放与 result 一致。
  `root-result-review.json` SHA256
  `2dfe0c820e25aab0fa121307685092b3319605c6f7087437bf67926412364518`；after archive
  `6393fba52b01649fc67565b4e2ff59bb08021425addb9c26038a27a82f6d26ce`。

原件分别位于 `m5-public-io-terminal-native/` 下的
`acceptance-public-io-terminal-daemon-off-low-impact-20261030-r3/` 与
`acceptance-public-io-terminal-stopped-reopen-low-impact-20261030-r4/`。
两场景均通过实际公共 Create/Start、原 IOIntent/11 receipt 保留、双盘四轴与 swap0
读回、原终态/reopen、公共 Delete 与原 cgroup absent；released Workspace journal
按 append-only 合同保留并严格校验，不能把正常历史视为 active 残留。

shim 实际 OOM unknown 与 engine/API false 分层保留，全部非 OOM 原件和精确
投影、原创建 baseline/cgroup/boot 已连接；没有 final memory.events raw，故不将此
门当作独立的新 OOM 归因证明。正常关闭、原限额、五原 image FD、15 helper、原锁释放
另经 root 独立复核；Stopped R4 closure SHA256
`004ad5a80a88b792694868392451b350141493dd1ac18f8ead30322d37eab9bf`。
不加资源、不篡改失败记录；same-boot 正常 daemon runtime 重开已覆盖，跨 boot、
OS crash、hostile 引用域与完整公开 Executor 链仍在 M5 剩余范围。


## 命令树父进程丢失：限定故障安全门

A-loss R1（`c818d1f`）经独立原件复核通过：E 作为原 waiter 回收三名原成员，
并保留 Unknown 与未闭合资源。原外层谓词错误要求已退出 C 仍是 live/KILL，且把
Unknown 中保留的控制副本当成必须已关闭；只修独立只读审计，未覆盖原失败记录。
root review：`11c63b471ffda44b3587dcb67cf1c72f85c246cb29b2abd7cfa8b27d31d010d6`。

A+E-loss R2 的 ENOENT 是真实运行时失败，root failure review
`92947ea805e02c14a20b7966581450fd54f918e4c58a55d767a66779fd18cd60` 保留。
修复后 `c6f8a3cd` 的 fresh R3 用同一套未修改的 fault predicate 通过限定安全门：
PID 1 接管三名原成员，Unknown 与资源保留符合预期；四层实际退出仍均为 1。
root result review `ba98f00086c5d8f41371bc2c5527faabfaed0b40c416ebfc3cdb7ba692919f3a`，
after archive `266de56befd429d7084d81cc9739fa4019c9a3d7edeaf0255c9963797edd572c`。
VM 正常退出 0、无 OOM、原 image/helper/锁关闭另经独立复核。资源未加码。
该结论不是正常 cleanup 或完整 closed-reference domain 证明；外部 Executor、
公开 storage actor、完整故障恢复/压力组合仍待完成。细节见
[命令树功能记录](features/executor-command-tree.md#parent-loss-native-fault-safety-2026-10-30)。

## 2026-12-01 验收

当前验收使用 FileStore 修复后的冻结候选 `b652ce0e`。[同版结果](m5-final-b652ce0.md) · [前一版 06d4272b 的原始记录](m5-final-06d4272.md)

旧的开发目录已丢失。本轮使用实际保留的 Git 对象、冻结源码清单和可校验的
原件重建候选。主工作树的 `mydocker-2.0` 分支、原提交和暂存区保留。下面各行
只涵盖对应候选、命令和环境。完整 M5 继续为 In progress。

**完整 M5 的签署条件仍有缺口。** 公开命令和资源回收的原生记录使用固定可信 Executor。对于敌对代码，当前候选仍缺少对宿主 Unix socket、继承文件描述符及其跨进程持有范围的完整隔离证明，`closed_reference_domain` 和 `hostile_workload_ready` 均保持为 false。历史 AppArmor 组件的 22 项检查有独立记录。带应用层授权的 preview 与凭据处理属于 Gateway，固定私有控制端口仅验证节点侧映射与回收。[安全能力范围](features/executor-security.md) · [AppArmor 组件范围](features/executor-apparmor.md) · [Gateway 与节点的职责](features/coding-agent-workloads.md#网络端口与-secret)

| 本轮验收项 | 最新可核对的结果 |
| --- | --- |
| 单节点顺序生命周期压力 | 早期 32 次、100 次通过。冻结候选 `b652ce0e` 已核对 100 次 Attempt 的 Start 重放和逐次清理、14 个检查点、303 个终态 operation。[同版 R4 原件](../integration/rootful/reacceptance/evidence/2026-12-04-b652ce0-lifecycle-stress-100-r4.json) |
| 同一 Sandbox 内的 Workspace RW→RO | `06d4272b` 的 R1 在同一 boot 完成两个 Attempt。写入方用 rename 原子替换文件，已打开的旧 FD 读到原字节；只读方重开同一新 inode，读到相同的 40 字节。两个 Attempt 各以退出码 0 结束，删除后各 11 项原资源确认缺席。Workspace 项目 50010 退休，保留两条已释放的附件历史。来宾通过，冻结的宿主验证器误读 JSON 字段而退出 1；修正字段名后，同一原包及宿主闭场独审通过。[R1 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-workspace-retry-r1.json) 冻结版 `b652ce0e` 的 R2 也通过。写入方 rename 后，旧 FD 读回原 43 字节，新打开的文件和下一 Attempt 的只读挂载均读回同一 inode 的 40 字节。两个 Attempt 各以退出码 0 完成，各有 11 份资源缺席证明。项目 50010 已退休，持久状态只保留两条 revision 9 的已释放租约，原生测试、驱动、宿主审核均退出 0。[本版原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-workspace-retry-r2.json) |
| 独立 Workspace 配额源 | 创建、daemon 重开、删除和 ext4 project 退休通过，project ID 为 50010。 |
| 公开 OCI Executor | `77508f12` 的 R16 首次通过 Create、Start、公开就绪日志、SIGTERM、Wait（退出码 0）、Delete 及 Sandbox 回收。原 actor 在删除前确认 11 项自有资源，在删除后逐项确认 11 项全部缺席。R17 删除时未能确认原 PID1 身份。R18 在 `4bc3e36c` 上重验全部通过，11 项资源均确认缺席。 |
| 公开 OCI 的单节点桥接控制端口 | R1（`5d404ff2`）在专用来宾内通过。持有原 token 的测试客户端经唯一 TCP 映射 `198.18.64.1:28080` 访问 `198.18.64.2:8765`，取得与原 Sandbox、Attempt 和运行实例一致的 discovery 响应。读回的预览映射和出站允许表均为空。Stop 后 Wait 记录退出码 0，Delete 的释放记录与 Sandbox、Attempt 各自 11 项原件一致。撤销后原 veth、两张规则表和 IP 分配均已回收。[R1 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-bridge-control-r1.json) |
| 同一 daemon 的四轮控制端口与 Workspace 回收 | R1（`ec69c3d1`）连续创建并删除四组 Sandbox 和 Workspace，重复使用同一控制端口，创建的 Attempt 数为 0。每轮撤销后原 veth、规则表和 IP 分配均已回收。四个独立 ext4 project（50010 至 50013）分别绑定 32 MiB、1,024 inode 限额，退休后实际配额均归零。9 个检查点的 daemon FD 数均为 26，RSS 从 23,824 KiB 变为 27,484 KiB。结束时活动项目数为 0，保留了 20 个 operation。[四轮原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-port-workspace-cycles-r1.json) `b652ce0e` 的 R2 已独立核对四轮原端口分配、各轮的五份网络收据，以及逐轮归零的活动项目和租约。[同版原件](../integration/rootful/reacceptance/evidence/2026-12-04-b652ce0-port-workspace-cycles-r2.json) |
| 公开 OCI Executor 双盘 I/O | `85ae337c` 的 R4 通过。六类来源对应两块原盘，三阶段均读回同一 cgroup 的四轴限额和零 swap。运行中及删除后的 daemon 重开均成功，12 条原释放记录与 Create 收据逐项匹配。 |
| 公开 OCI Executor 附带 Workspace 的双盘 I/O | R6（`06d4272b`）通过。Created、Running 和运行中重开后三次确认七类来源、两块原盘的四项 I/O 限额与零 swap。原 70 字节文件在运行、重开和卸载后三次读回一致。Delete 按原操作依次确认 Workspace 挂载与 pin 缺席，lease 修订 9 已释放；十二项原释放证明在重开后保持一致，原 cgroup 缺席，Workspace project 50010 已退休。R5 止于 init 释放。[R5 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-workspace-io-r5.json) · [R6 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-workspace-io-r6.json) 冻结版 `b652ce0e` 的 R7 核对两块原盘、七类来源和同一受管 Workspace 的三次读回。Create、Running 及 daemon 重开后，两盘均保持每方向 1 MiB/s、64 IOPS，swap 为 0；PID1 与借用原 pin 的完整挂载表按原观察视角核验。公开 Wait 退出码 0，删除后重开仍有全部 12 份释放回执，原 cgroup 缺席，项目 50010 已退休。[本版原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-workspace-io-r7.json) |
| 公开 OCI 慢消费者 | R6（`e4971b87`）通过单个固定命令。暂停读取期间 stdout 产生 1,048,582 字节、stderr 产生 1,048,576 字节；16,384 字节的 spool 保留两帧、合计 11,850 字节 stdout。取消及重放响应逐字相同，命令终态记录 SIGKILL。续读、游标越界、命令清理、E 退出 0 和 Delete 均通过，十一项原资源全部确认缺席。八轮连续命令另行验收。[R5 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-r5.json) · [R6 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-r6.json) |
| 公开 OCI 连续八轮慢读 | R5（`e4971b87`）在来宾准备阶段遇到宿主关机。记录止于 `prepare/start`，原生测试尚未执行。宿主独审确认原 QEMU 和六个辅助容器均已退出，原锁已释放。[R5 中断原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-stress-r5-interrupted.json) 八轮 R6 在同一 Attempt 中通过。每轮外部客户端暂停消费期间，E 仍从子进程读入 stdout 1,048,582 字节、stderr 1,048,576 字节，spool 为 16,382 字节。八次取消重放均与原响应逐字相同，命令均以 SIGKILL 结束。清理后 spool 归零，E 和包装进程的 FD 数每次分别回到 7 和 62。基线及八次清理的 E RSS 为 5,784 至 11,132 KiB，17 个检查点均保存在原件中。E 最终退出 0，原十一项资源均已回收。[R6 八轮原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-stress-r6.json) `b652ce0e` 另以同一 Executor 完成至少一小时慢读，3,600 次查询、72 个窗口，八轮清理后缓存均归零。[同版一小时原件](../integration/rootful/reacceptance/evidence/2026-12-04-final-b652ce0-executor-stream-soak.json) |
| 公开 OCI 前台 PTY 与后台管道 | R4（`e4971b87`）通过。前台 PTY 从 24×80 调整为 41×93，重复调整返回相同响应，二进制输出逐字节相符，前台退出码为 23。后台命令保持 Running 至公开 Stop。Executor 退出 0，Delete 后十一项原资源确认缺席。[R4 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-interactive-r4.json) |
| 公开 OCI Attempt 时限 | R1 真实达到 30 秒，Wait 返回 Stopped。关机盘上的原终态记录了 `wait_failed/EOF`，未取得原进程退出码或信号。R2 捕获 SIGKILL 后在删除时失败。R3 在 `873ede72` 通过，公开 Wait 捕获 SIGKILL，163 字节 stdout 保留未封口，Delete 后十一项原始资源全部确认缺席。[R3 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-attempt-deadline-r3.json) |
| 外部 Executor 单命令时限 | R4（`e4971b87`）通过。5,000 ms 命令到期收到投递回执，Wait 记录 SIGKILL。另一个设置 60,000 ms 时限的命令在读取一个字节后自然退出 37，定时器记录终态。两个 Start 均可重放，命令清理后原 Attempt 仍在运行。公开 Stop 后 Executor 退出 0，Delete 后十一项原资源全部缺席。[R4 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-command-deadline-r4.json) |
| 公开 OCI Attempt OOM | R2（`72aaff6b`）原生通过。128 MiB 原 cgroup 的本地 `oom` 和 `oom_kill` 各增加 1，原 PID1 唯一 Wait 确认受信 E 收到 SIGKILL。公开 Start 已返回 stopped，公开 Wait 记录 SIGKILL、OOM=true，输出为 unsealed。十一份原释放证明、逐项缺席和 Sandbox 回收通过。来宾测试退出 0。原驱动与原离线验收器因多比较一个私有 schema 字段各退出 1；严格区分两种表示后，同一原包的独立审计退出 0。R1 在 Start 后留下 unknown。[R1 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-oom-r1.json) · [R2 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-oom-r2.json) 修复版 `b652ce0e` 的 R5 通过。原 PID1 唯一 Wait 记录 SIGKILL，原 Attempt cgroup 的 oom 和 oom_kill 计数各增加 1。Start 回应时已经 stopped；原 UDS 关闭后重开同一 FileStore，两次公开 Wait 的 OOM=true、完整退出事实和时钟一致，原 owner 终态、计数和 11 份收据一致。输出为 unsealed，Delete 后全部 11 项缺席。[本版原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-oom-r5.json) |
| Attempt 日志完成 | `9ea90941` 的四个固定子用例通过。五份原日志中有三份有效 footer；创建后取消与未知 exec 保持未封口。 |
| Attempt 输出配额 | `88562fa8` 的完整输出及超额截断两个场景通过。两路共享 131,072 字节预算，超额后继续排空，停止重开后的计数与字节一致。 |
| Sandbox 终态等待 | `5ffcda03` 通过公开 UDS 与真实 FileStore 验证。等待原创建操作的请求在 Stop 后重开仍返回 `stopped`，删除后返回 `not_found`，同名重建后旧请求返回 `failed_precondition`。资源效果由测试 provider 提供。[接口契约](features/daemon-recovery-observability-api.md) |
| 普通与 race | `b652ce0e` 的全仓普通和 race 各 11,652 通过、12 跳过、0 失败，构建和 vet 均通过。[同版命令及跳过项](../integration/rootful/reacceptance/evidence/2026-12-04-final-b652ce0-ordinary.json) |
| daemon 进程崩溃 | `1b30ff73` 两次确认原 daemon 被 SIGKILL，重启后原 Attempt 自然退出 23，原资源全部清理。首轮的日志 503 失败另行保留。 |
| prepared-rootfs Attempt 的 PID1 丢失 | `18849f4b` 的独立 R2 通过。对原 pidfd 发送 SIGKILL 后，原 PID1 和子进程退出，Sandbox keeper 存活。daemon 在同一 boot 重开，Wait 仍未满足，退出结果为 pending，并记录 `ProcessIdentityUnknown`。Delete 返回 `failed_precondition`，原空 cgroup、Sandbox 六项与 Attempt 七项收据均保留。[原件](../integration/rootful/reacceptance/evidence/2026-12-03-prepared-supervisor-loss-r2.json) 冻结版 `b652ce0e` 的 R6 也通过。原 PID1 与其子进程已退出，原 keeper 仍在；重开 daemon 后 Wait 未满足，原状态保留 pending 及 ProcessIdentityUnknown。Delete 返回 failed_precondition，原空 cgroup、Sandbox 的 6 份和 Attempt 的 7 份收据都保留。[本版原件](../integration/rootful/reacceptance/evidence/2026-12-04-prepared-supervisor-loss-r6.json) |
| 同 boot daemon 重开 | `e786d47f` 上，两个顺序 prepared-rootfs Attempt 均在重开后维持原进程、原 Start 和日志，并自然退出 23。 |
| 公开 OCI daemon 进程崩溃 | `9865a8b0` 的 R1 通过。原 daemon 从创建时的 pidfd 收到 SIGKILL，唯一 Wait 确认信号 9。原 actor 在 daemon 缺席期间仍响应。新 daemon 在同一 boot 恢复原 Start、外部 E、wrapper、netns 和 11 项收据。公开 Stop、Wait 退出码 0、Delete 及 11 项资源缺席均获确认。[R1 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-oscrash-r1.json) 同一冻结候选 `06d4272b` 的 R2 再次通过。原 daemon 的 pidfd 确认 SIGKILL，替代 daemon 重读同一已完成 Start，原 E、网络与十一份回执一致，公开 Wait 捕获 exit 0，Delete 后十一项缺席。原生耗时 21.58 秒，宿主 27 份实际限额读回。[R2 原件索引](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-oscrash-r2.json) 冻结版 `b652ce0e` 的 R3 已在运行中的受信 OCI Executor 上按原 daemon 的 pidfd 发出 SIGKILL，唯一 Wait 确认信号 9。无 daemon 期间原 actor 仍可观察，替代 daemon 使用同一状态文件读回同一 Attempt、应用及 11 份资源。公开 Stop/Wait 得到退出码 0，删除后 11 项均确认缺席。[本版原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-oscrash-r3.json) |
| 公开 OCI Running 重连 | `3302a04e` 重开前取得 Running 身份、实时应用响应和 11 项原收据。新 daemon 在开放 UDS 前拒绝了原成功 Create 的恢复记录。R2 在 `873ede72` 上重开成功，11 项原收据、原进程及应用一致；随后 Stop 在初始信号送达后返回暂时不可用。R3 仍未能确认进程树静止。R4 在 `9865a8b0` 上通过重开、原进程 SIGTERM、Wait 退出码 0、Delete 和 11 项缺席核对。 |
| 重启恢复 | 已退役 Attempt 的历史和重放通过。Running prepared-rootfs 的独立双 boot 门也已通过，新 boot 拒认三个旧进程句柄，公开保留身份未知并拒删。带活动 Workspace 的 OCI R1 在第一次启动取得公开 Running、11 项原收据、RW 租约和 70 字节 marker。来宾监督程序误将 PID1 的私有 PID namespace 与出生进程观察者的 namespace 直接比较，重启授权前停止。R1 未进入第二次启动。[R1 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-workspace-crossboot-r1.json) R2 的首次公开用例也通过（18.43 秒）。监督交接从第 2 条 journal 读取缺失的父 PID namespace 字段，未发出重启请求。关机盘确认该字段位于第 6 条，原始 payload 摘要与第 9 条 PID1 ACK 相符。[R2 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-workspace-crossboot-r2.json) 同一候选的 R3 完成两次真实启动。第一次启动记录原 11 份收据、活动 RW 租约和四个活进程。重启后四个旧句柄均被拒认，FileStore、配额项目 50010 和 70 字节标记保留。原 actor 的 mount 标识变化，生产 daemon 拒绝启动；此次保留验收未执行删除。[R3 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-workspace-crossboot-r3.json) 冻结版 `b652ce0e` 的 R4 完成同一来宾的两次真实启动。重启前公开 Running、11 项原资源及活动 RW 租约均已确认。新 boot 拒认原 actor、keeper、PID1 和应用的四份进程句柄，替代 daemon 在发布 UDS 前因原 actor 出生绑定不符退出。两次读取的 FileStore 字节一致，Workspace 项目 50010 与 70 字节 marker 继续保留。此门只核实保留与拒绝旧权限。[本版原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-workspace-crossboot-r4.json) |

### 故障恢复的证据范围

| 场景 | 已有证据 | 公开 OCI Executor 的当前边界 |
| --- | --- | --- |
| 部分创建后回滚 | M4B 的真实 VM 在进程解析失败后逆序回收 snapshot 和 overlay，并验证原操作重放、daemon 重开与清理。R69 的 `TestStorageActorPreQuotaRollbackRequiresItsClosedPrefix` 和 `TestM4BRollbackStopsAtFailedInverseAndResumes` 在普通与 race 中通过。 | 原 actor 的成功创建和删除已有 R18 记录；部分 Create 的私有故障及保留状态在双盘 R2 得到观察。R72 后的普通用例在 actor 出生前的 Streams 阶段注入明确无副作用失败，核对了原 gate 与 cgroup 倒序退回、同指纹重放和失败证明留存。受限来宾 R1（`ff07b5cc`）验证了 PID1 未回送完成确认时的保留行为。固定镜像缺少投影目标，同一 Create 与重试均返回 HTTP 500，10 项收据仍待接管，8 项逆操作均未开始。重开时 daemon 在公开 UDS 就绪前拒绝恢复；三次核对的持久状态、原 cgroup、原 upper 和 31 条 actor 日志一致。[R1 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-setup-retained-r1.json) 冻结版 `b652ce0e` 的 R2 在 bundle_prepare 的固定故障后取得首次请求、同一 Create 重放与 daemon 重开的三组原件。10 份收据保持未采用，8 个已登记的逆操作均未启动，31 项 actor 日志摘要、原 cgroup 与 upper 均一致。重开期间公共 UDS 按约定拒绝发布。[本版原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-setup-retained-r2.json) |
| 部分删除后重试 | `76242ad6` 的普通 UDS 用例使用真实 FileStore 与测试 owner。末项在执行前失败时，同 daemon 的原 Delete 可重试；owner 持续报告未知时保留原 Attempt 和十项释放记录。 | 原生 R15 在十项已释放后停止，R18 在新 Attempt 上独立完成回收。专用 R1（`e3a3b0e6`）的测试包装器首次在转发原 cgroup 请求前返回错误。现场核对十项缺席且原 cgroup 仍在，同一公开 Delete 与指纹只派发最后一项；第三次调用复用原终态。最终十一项全部缺席，Sandbox 已删除。[R1 原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-delete-retry-r1.json) 冻结版 `b652ce0e` 的 R2 通过。首次 Delete 在 10 份原释放回执持久化之后、转发最终 Attempt cgroup 删除之前遇到预设错误。相同操作重试仅向原 actor 转发剩余 cgroup 一次，第 11 份释放回执补齐，逐项复核全部缺席；再次重放保持原操作与回执，Sandbox 已删除。[本版原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-delete-retry-r2.json) |
| 持久化错误 | R69 的 `TestFileStoreDirectorySyncFailurePoisonsUntilReopen`、`TestDirectorySyncFailureLeavesRecoverableRecord` 和 `TestRetirementPersistenceFaults` 普通与 race 均通过。真实 prepared-rootfs 另有 daemon SIGKILL 和跨 boot 记录。 | 公开 UDS 的 Sandbox Create 触发真实写入错误 EFBIG 后，重开同一 FileStore，原操作重试和重放通过。测试 provider 在失败前执行零项效果，成功后保有六项。目录同步故障另在 FileStore 层注入。 同版候选 `06d4272b` 的公开 OCI FileStore R1 在替代 daemon 重开时失败。真实 EROFS 发生在创建临时文件时，原状态逐字保留；恢复可写后 Stop 提交、调用方响应丢失，原 daemon 收到 SIGKILL。替代进程在发布 UDS 前退出 1。关机盘原件确认同一子进程 exit 0 和时钟完全一致，仅原 wrapper 的 OOM unknown 与 Store 归因的 false 有别。未执行替代进程上的重放、Wait 或清理。[R1 原件索引](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-filestore-retry-r1.json) 修复版 `b652ce0e` 的 R2 通过。原 daemon 在 Stop 提交后、客户端得到应答前被 SIGKILL，替代 daemon 在原 FileStore 上重放同一操作。原客户端收到 EOF，持久事件仍为 #37–40，其中 SIGTERM 递送记录一条。重开前后的完整终态一致，公开 Wait 返回退出码 0、OOM=false，Delete 后 11 项原资源均确认缺席。[本版原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-filestore-retry-r2.json) |
| 退出、信号及 OOM | M3 真实 128 MiB 来宾用例 `memory_oom_attribution` 比较原 Attempt 的 `memory.events.local` 增量，并取得 `SIGKILL/oom=true`。历史归档保留了通过该断言的日志。 | 公开 R18 得到退出码 0；时限 R3 得到 `SIGKILL/oom=false`。公开 OCI OOM 的 R1 留下 unknown；R2 已核对原 E 的 SIGKILL 和同 cgroup 的本地计数，公开 Wait 返回 OOM=true，十一项资源全部回收。 |

AutoDL 归档 `ordinary/public-delete-retry-r1` 内的普通及 race 各通过 7 项，其中
`TestV1ExecutorDeleteRetriesOnlyTheOriginalCgroup` 的 `before-effect` 和
`unknown-observation` 均通过，engine vet 退出 0。结果包 SHA-256 为
`37014c4944abcf508ae30d2cdc2c4d71f08650501b15b59ee2dc9c2a87bb7fd4`。

R72 另验证了客户端确认丢失。无特权的临时 Unix 套接字代理先读完服务端真实的
`CreateSandbox` HTTP 201，再在客户端收到任何响应字节前断开。重开服务与实际
FileStore 后，相同 operation ID 和请求正文得到原结果。持久事件、状态文件和测试 provider
的六项资源均保持一致。此项针对已提交操作的确认丢失；文件系统写入故障由上表另列。

Linux 定向验证 `ed7adc7d` 在独立测试子进程中把普通文件写入上限临时设为 0，并通过
探针确认内核返回 `EFBIG`。公开 CreateSandbox 在首次持久化 intent 时返回错误。
原状态文件字节、目录内容和事件均未改变，测试 provider 的效果计数为零。
恢复原上限并重开同一 FileStore 后，原 operation ID 和请求成功创建 Sandbox；
再重放得到同一结果，仍只有六项资源。这个用例覆盖 rename 前的写失败。
同组另测服务端提交后客户端断线，以及用故障注入验证 rename 后的目录同步不确定性。
普通、race 各 3 项通过，vet 退出 0。原件在 `ordinary/public-write-fault-r1/`，
归档 SHA-256 为 `77e9fa01eb0559ce50c4f251d2221b0279d2892e5c3a264dec4c488a94edbd4a`。

上述 actor 出生前回滚用例使用 `a9369459` 的真实 UDS、镜像进程解析器与 FileStore，
资源效果由测试 provider 记录。定向普通、race 各 5 项通过；完整 engine 包两种方式各
312 项通过，vet 退出 0。结果在 `ordinary/rollback-contract-r1/`，归档 SHA-256 为
`eb9cb81b48ef4d30b71e13007999ca40781abfe3980f1605457b360c29418f3e`。

历史场景的环境、命令和原始输出位置见 [M3 验收](../integration/rootful/README.md#m32026-08-25-验收记录) 和 [M4A/M4B 验收](../integration/rootful/README.md#m4am4b-2026-09-03-正式验收记录)。
本轮验证的原始命令与逐测试 JSON 输出在 `ordinary/integrated-r69/results.tar.gz`。

### 本地生命周期压力

`63177d02f346439c729b187ed043cecdad0b0db9` 在一次性 Ubuntu 24.04
Q35/KVM 执行 `mydocker/cmd/mydockerd.TestRootfulM5LifecycleStressAcceptance`。
固定 Go 1.22.2 和离线依赖，`GOMAXPROCS=1`、`GOFLAGS=-p=1`。
来宾使用 1 vCPU、1024 MiB，外层 QEMU 的 cgroup v2 配额如下。数据来自
QEMU 原进程及其块设备读回。

| 项目 | 上限 | 实际观察 |
| --- | --- | --- |
| CPU | `cpu.max=100000 100000` | `cpu.weight=21` |
| 内存与交换 | 1,610,612,736 字节；swap 为 0 | 峰值 1,112,539,136 字节，OOM 和 OOM kill 均为 0 |
| 进程和线程 | `pids.max=128` | 峰值 37，无触顶事件 |
| 整盘 `259:4` | 读、写各 10,485,760 B/s，各 256 IOPS | 四项均在实际 `io.max` 中读回 |

R1 的 UUID 以 `ec2` 开头，cloud-init 等待 EC2 元数据并更换 SSH 主机密钥；
压测开始前 SSH 就绪超时，driver 退出 1。核对原 QEMU、串口主机密钥及 DMI
身份后正常关机。R2 使用新的 UUID，原 golden 主机密钥和来宾预检均通过。
2026-12-01 18:40 至 18:43（北京时间），32 次公共生命周期全部执行，逐次验证
Start 重放、退出码 23、原 Attempt cgroup 及 namespace 引用释放。重开和最终
33 个历史 owner 的清理有独立记录。原生 test、postflight 和 archive 均退出 0。
原始归档 `runtime-evidence.tar.gz` SHA-256 为
`d7bfc9d27088daf67ccad159ec389d6345300995947a19316b6b09df64094275`。
各阶段原件位于本机 `~/.codex/worktrees/m5-native-20261201/stress-r2/`，
失败 R1 单独在同级 `stress-r1/`。上述场景使用既有顺序 Attempt 工作负载，
覆盖范围不含完整外部 Executor、跨 boot 恢复或性能基线。

最终宿主复核确认 R1、R2 的 QEMU 与 10 个镜像辅助进程均已退出，验收锁已释放。
5 个采样点对应第 4、8、16、24、32 次 Attempt，每次测试进程均为 13 个 FD、
12 个 goroutine。归档校验、独立审计与关闭均退出 0。独立审计 SHA-256 为
`6ea0404c04de062507e26875dc64da914a348823205159c1ea22b256089df03d`，
宿主关闭记录 SHA-256 为
`5cd3f3e1853f3fa3f97b42184735821ab3aa94c7fc5ed6d81aa2c9370c344b36`。
[宿主资源读回与五次采样](../integration/rootful/reacceptance/evidence/2026-12-01-lifecycle-stress.json)

### 100 次顺序生命周期压力

`07a15994ca1f42c407ebc0f8e102ae3d458e1902` 使用同一资源规格，在全新 Q35/KVM
运行 `TestRootfulM5LifecycleStress100Acceptance`。2026-12-01 21:34 至 21:54（北京时间），
实际 Go 测试用时 1114.38 秒。100 次 Attempt 均读回 exit 23，精确重放 Start，
并在下一次 Create 前核对原进程、namespace 及 cgroup 释放。14 次 daemon 重开检查
（4、8，之后每 8 次至 96，以及 100）均观察到 13 个 FD 和 12 个 goroutine。
最终 FileStore 有 303 个终态 operation，保留 101 份历史 owner，活动自有资源为 0。

QEMU 内存峰值为 1,117,593,600 字节，任务数峰值为 38。六次实际 cgroup 读回中
OOM、OOM kill、PID 触顶事件均为 0。来宾测试、后置清理、归档、宿主驱动及独立审计
全部退出 0。原 QEMU 及 5 个辅助进程均正常退出，互斥锁已重新获取并释放。

[机器可读结果与 14 个检查点](../integration/rootful/reacceptance/evidence/2026-12-01-lifecycle-stress-100.json)。
16 件结果在 `~/Documents/mydocker-acceptance/m5-20261201/lifecycle-stress-100/r1/`，
21 件冻结输入在 `~/Documents/mydocker-acceptance/m5-20261201/lifecycle-stress-100-inputs/r1/`。
独立宿主审计使用限速读取的脚本，执行版另存于 `~/Documents/mydocker-acceptance/m5-20261201/lifecycle-stress-100-host-audit/r1/`。
原始归档 SHA-256 为 `2b6d1414addeb08a0d176b5fa133d08888c461f651682e697d33b8e1ab1a6231`。
该门覆盖固定次数的顺序负载；更长时段、并发和高输出的趋势仍需分别验收。

### 已退役 Attempt 的跨 boot 恢复

`3ee8e280cb912bdd1900c04e32648c830bf0aedf` 的 `TestRootfulM5RetiredBootAcceptance`
在同一台受限 Q35 来宾的真实重启前后各运行一次。第一个 boot 的公开 Attempt 自然退出 23，
并由原 owner 正常删除。将历史原字节及 SHA-256 交给宿主后才重启来宾。
原 QEMU 及其系统盘不变。boot 从 `334519c5-1b9f-40df-b427-0a3c438a3404`
变为 `3e04ea56-4b75-45af-a424-09a9301d0bcd`。

第二个 boot 重新打开原 FileStore，复核历史与旧操作重放，两份旧进程身份均无法恢复 pidfd。
已删除的 Container 和 Sandbox 返回 NotFound。在同一来宾的独立状态目录中，新 Attempt
正常退出 23 并完成清理。本门覆盖已退役状态。重启时仍在运行的 Executor、活动 Workspace
和未退役配额各有独立的恢复契约。

两个 boot 的测试、后置清理、宿主 driver、独立审计均退出 0。QEMU 和 5 个辅助进程
均正常退出，原锁释放。原始归档 SHA-256 为
`1e2c008adda813e62e02786418482c73bb44462f89454e37bf9641aca9d3c938`。
27 件结果位于 `~/Documents/mydocker-acceptance/m5-20261201/crossboot/r1/`，
23 件冻结输入位于 `~/Documents/mydocker-acceptance/m5-20261201/crossboot-inputs/r1/`。
[跨 boot 原件索引](../integration/rootful/reacceptance/evidence/2026-12-01-retired-crossboot.json)

### 运行中 prepared-rootfs Attempt 的跨 boot 恢复

2026-12-02，`10fab2bb91b921683ecca42d97bd5ec69547d209` 在一台受限 Q35/KVM 中运行
`TestRootfulM5RunningBootAcceptance`。重启前核对了仍在运行的受信 workload、原 keeper 和
init。原 QEMU 和系统盘保持相同，来宾 boot ID 从 `a322fd47-6755-4f9c-99d3-cd48e74404ff`
变为 `6a29b8c1-21b5-499c-8642-f0473698e3b5`。原记录在打开 daemon 前没有终态文件。
新 boot 拒认全部三个旧进程句柄，公开 Wait 未满足，容器保持 `running`，并带有
`ProcessIdentityUnknown / DaemonRecoveryEvidenceMissing`。删除请求返回 `failed_precondition`。
原 Start operation、1 个 Sandbox、1 个 Attempt 和 4 个不可变的 owner 文件均按契约保留。
第二阶段检查时，旧运行时进程数为 0。该场景覆盖终态缺席；正常关机期间写出合法终态的
路径已做夹具检查，当轮来宾没有产生该条件。

宿主在两个 boot 两侧核对了原始证据和 8 次硬限额读回。两个阶段的原生测试、
postflight、宿主 driver 和独立关闭审计均退出 0。QEMU 内存峰值为 1,114,783,744 字节，
最多 39 个任务，QEMU 和 5 个辅助进程均正常退出，原独占锁已释放。29 件验收结果
保存在 `~/Documents/mydocker-acceptance/m5-20261201/runningboot/r1/`，原始归档 SHA-256
为 `4582bf952417f6ee4bb5a9f5fc52668ebf5f2b63c617ef4acd7f70345c5aec4c`。
[运行中 Attempt 的跨 boot 原件索引](../integration/rootful/reacceptance/evidence/2026-12-02-running-crossboot.json)

### AutoDL 普通验证

AutoDL 使用非 root 用户、一个 CPU、Go 1.22.2 和离线依赖。通过数包含子测试。
每轮保留命令、退出码、标准输出、标准错误和源码执行前后哈希；
原件目录为 `~/.codex/worktrees/m5-executor-admission/verification-20261201/`。

| 目录与候选 | 结果 | 原始归档 SHA-256 |
| --- | --- | --- |
| integrated-r1 / `63177d02` | 全仓 ordinary、race 各 10,945 通过、28 失败、12 跳过，退出 1。失败集中于 daemon 启动夹具读取受权限限制的 /root 祖先目录。构建、vet、tagged 空集编译退出 0。 | `be0ab73cf54368cf4bfe4e8fa4d911af1e8443cc368ae12445730e9434f0d742` |
| integrated-r2 / `02c11594` | 7 个受影响包 ordinary、race 各 4,144 通过、10 跳过。构建、vet、tagged 空集编译和 driver 均为 0。 | `eb4b26f184ad346d72d3336e1b287f70a4864577963b049b656a2be7d0e9d874` |
| integrated-r3 / `dfd6a6e5` | 4 个受影响包 ordinary、race 各 3,119 通过、9 跳过。定向 ordinary、race 各 14 通过。vet、tagged 空集编译和 driver 均为 0。 | `bf81ab617c087cd1cc362b2d038c0d37fdd1b85790f1326d4c1dd5ee8789e0e6` |
| integrated-r4 / `588d33da` | logstore、shim 和 shim 主入口 ordinary、race 各 1,641 通过、6 跳过。定向各 82 通过。构建、vet、tagged 空集编译和 driver 均为 0。 | `58c96201180e0b2b7ff834cd56fbb1ecd49c5618cf767789c30fdb6d3ac8b912` |
| integrated-r5 / `75c7e768` | 全仓扣除 cmd/mydockerd，含两个显式测试夹具，ordinary、race 各 10,751 通过、12 跳过。vet、tagged 空集编译和 daemon 两个测试二进制构建均退出 0。Python 3.10 缺少 BaseExceptionGroup，脚本及 driver 退出 1。 | `500d2178abe6914dd4078ce7eea5ea1ad8ac92d101bcc9fd23b054630f6e1837` |
| integrated-r6 / `af033f92` | 构建通过。engine 测试仍调用旧 removeAttemptCgroup 签名，普通、race、vet 和 tagged 编译退出 1。Python 3.12 测试中有一个 mock 依赖该发行版未导出的 os.pidfd_open。 | `0bc58771ddcc8dffb20bd84bfae7153ea37f1f984267534e2033923f3b396a46` |
| integrated-r7 / `1e3b07a5` | 24 项 Python 测试通过。新回滚测试未能编译，普通和 race 各有 10,023 项通过、12 跳过，命令整体退出 1。两个 daemon 测试二进制与生产构建均通过。 | `e65f3aaedaf31afaf6d5909ae0a1da44be1f57e9f4b07ca171158a8935926799` |
| integrated-r8 / `7bba81e5` | 含显式夹具的全仓扣除 cmd/mydockerd，普通和 race 各 10,782 通过、12 跳过。gofmt、vet、生产构建、tagged 编译、24 项 Python 检查通过。另一个定向命令误把正则作为包名，driver 退出 1。R9 修正了命令。 | `e62ffcce8694fdd2a5c91fd7a34b128fa825ffe5ab1cb5ce7f7ca6a4cb6fd30b` |
| integrated-r9 / `bd460026` | 真实 actor 控制、资源读回、退役等定向普通与 race 各 453 通过、3 跳过。gofmt、go build、vet、全仓 tagged 编译与两个 daemon 二进制构建均退出 0，driver 退出 0。 | `95d5190ddc8ca248f4159247cd677c4e92c0fffe0f4873aa1c9166a508ef06de` |
| integrated-r10 / `4c570ab9` | 完整全仓含 daemon 与两个显式夹具，普通、race 各 11,113 通过、12 跳过、0 失败。另 478 项定向普通测试、24 项 Python 测试、gofmt、go build、vet、tagged 编译及 driver 均通过。 | `0fecf1de72ca2bc3d52d448be5f9831d416a286e8f26bfc022839c19c41aa372` |
| integrated-r11 / `72da20f9` | 同一公开 Executor 原生候选的 tagged 普通检查 1 通过、1 跳过（缺少一次性来宾标记），driver 退出 0。 | `7e38f4e32cc86c8f02e900e8dae47485f7b39266e23aee958c48ae605766e326` |
| integrated-r12 / `93501a7` | ownership 与 state 普通、race 各 952 通过、14 失败，driver 退出 1。14 项均来自两处将 v17 当作当前版本的测试；v18 会迁移旧状态。 | `61f404caf30e7881cd3b1b9d9c4e7ffb2c6a01db6cb5d6b1a7320ddf06ef1f14` |
| integrated-r13 / `d6ccd18d` | 四包普通、race 各 2,569 通过、14 失败、3 跳过，14 个失败与 R12 相同。vet 和原生测试编译成功，driver 退出 1。 | `84a6e82d7b668bbdc6c0bad30fef51c54a70087789516500576f7f73f8d894aa` |
| integrated-r14 / `4758121` | 时限、原件核验与恢复定向普通、race 各 348 通过。tagged 检查 1 通过、2 项原生场景按标记跳过。vet、driver 均退出 0。 | `d4fadc244515146e608b1cf0a6b5a777072fefb87c6e3091fabcbe82726d3cd3` |
| integrated-r15 / `f95e3a36` | v17 迁移与 v18 同版重开分开验证，state 普通、race 各 794 通过、0 跳过。解析器三原件依赖检查、tagged 静态构建、测试枚举及默认跳过检查均成功，driver 退出 0。 | `94425e4d9dffb8ca237c29aeaa059b352cf75282831fb5758c8e61f25e52fe8d` |
| integrated-r16 / `d7df1d33` | 全仓普通 11,079 通过、61 失败、12 跳过。race 在命令时限内未完成，终止前 7,916 通过、60 失败、11 跳过。保留该轮失败原件。 | `169c0c9eec46d561e4aa195444387b1760ae1c0e78d09fed78919acdd89eb17c` |
| integrated-r17 / `bf11d015` | daemon 状态夹具使用存储写入器的当前 schema 后，daemon 普通、race 各 309 通过。原生门的枚举、编译及 vet 通过。 | `24b1a06873484c6bcb1e6e1fa60c5cc4a14e9138cf0aa038b7bb7dad211ba72c` |
| integrated-r18 / `869111a7` | FileStore v19、旧记录迁移和 Workspace 配额证明的定向普通、race 各 1,454 通过，另有 1 项 daemon 状态验证通过，driver 退出 0。 | `528d3ea0ea98a0c052daebc5326d6dff350968e10ded5f9a30a731025058f3cf` |
| integrated-r19 / `4026ae32` | 全仓普通 11,140 通过、3 失败、12 跳过。失败来自同一 v11 迁移夹具的父测试和两个子测试，其中把当前写入版本固定为 v17。race 到达单命令时限，8,071 通过、3 失败、11 跳过，退出 -15。`d8c8e56` 修复夹具并保留真实 v11 输入。 | `eecdb0f84126ed0e9b3d3d082c3fc593227d91fcb915b5f8d2b5090ef2219fa4` |
| integrated-r20 / `94807a0c` | Workspace、配额、slim、状态和 daemon 五包的普通与 race 各 3,462 通过，构建、vet、tagged 编译和 driver 均退出 0。 | `10e71e5844479a26fde50a0550b5d0e94510a21379df4bfab6a6485ca89891c1` |
| integrated-r21 / `660b75e4` | 新建 AppArmor namespace 与已加载策略的核验分开覆盖，定向普通 14 通过，security 定向 race 33 通过。静态原生二进制构建、默认环境运行、vet 和 driver 均退出 0。 | `684dbeb013455aeedc33b70f96d4cad27f8551e67e45d733db5c48c5b7009580` |
| integrated-r22 / `f5b1b6bd` | 四包普通、race 各 1,878 通过、1 失败。唯一失败的夹具给 actor 传了旧格式的 init 回执；生产检查保持严格。构建、tagged 测试及 vet 退出 0。 | `f79400e7e08967efaafa29f56b94f25bbb40ef33019097e9bc1e6b42afae03cb` |
| integrated-r23 / `4b5ab1b1` | 夹具使用真实 actor 格式后，定向普通、race 各 5 通过。静态原生二进制构建、默认环境运行及 vet 退出 0，driver 退出 0。 | `98910dd3289ed7a3c061f58851278bef249712567da0438c3ca85d6055120d85` |
| integrated-r24 / `2ce413bc` | 全仓普通、race 各 11,172 通过、12 跳过、0 失败，含 daemon 和显式列出的两个测试程序。定向迁移与 Workspace 断言、生产构建、vet、tagged 编译均通过。源码包和原始结果均已单独保存。 | `f6ff06df9d9a1b278947b603426c9a6b448541448de1601447ed38e00629586a` |
| integrated-r25 / `2cfcbb3b` | 定向普通、race 各 33 通过。静态原生二进制、默认环境和 vet 通过。 | `b33a1eab8b31bcbd037f9db8b108fc92891688076303c80724676d5350a8b21c` |
| integrated-r26 / `9c4f2bc3` | Workspace 恢复代码残留未使用的 import，构建失败。 | `fd7e1071ad7f346ab83fce0590ca75b8febfc523b1f4a960a4aba42534abc583` |
| integrated-r27 / `3736ccad` | 定向普通、race 各 49 通过、1 失败。已退役附件夹具使用了旧版路径。vet 及 tagged 编译通过。 | `1d1a71ae86add9ca3e3343d940c18a789f18109a46d2f336c8d7face25642841` |
| integrated-r28 / `e6cf4baf` | 定向普通、race 各 50 通过、2 失败。只读恢复路径执行了 fsync，另一个夹具未建立私有的 0700 目录。 | `decb623ec17b53e02d8e2058320f03bdec86ec648bc35c17ae8c2f7fa4349b1c` |
| integrated-r29 / `bac6377c` | 源生命周期对照修复的定向普通 5 项、race 4 项通过。原生二进制构建、默认环境和 vet 通过。该候选与 Workspace R1 的生产源码相同。 | `7cf46c15a1b79148e0c99c10a94387c3e3bfc9f30a734e60c18e0f63ff84a42d` |
| integrated-r30 / `5790b52` | 定向普通和 race 各 5 通过，Workspace 全包另有 488 项通过，vet 通过。 | `aab89d7c8551f5e5c7be046f711bb7c03d7e94a38cee7901477dd9f33fb38eb6` |
| integrated-r31 / `b2d1b86f` | 全仓普通和 race 各 11,183 通过、12 跳过、0 失败。定向普通和 race 各 22 通过，生产构建、vet、tagged 编译均通过。 | `ae24e064e08fb6ff63a3b0fad9c2c45ffdc8f4237582d3d98acd1efc3ba7b889` |
| integrated-r32 / `42f779e9` | 普通和 race 编译及 vet 失败。跨 exec 管道测试引用了只在 rootful 标签下存在的辅助函数。带标签的原生构建及默认环境检查通过。 | `e0e3623488c02816d9c2c90eea3c4278bbdd636565ca5dfed247650e94d24013` |
| integrated-r33 / `abe42d48` | 编译失败后驱动尝试枚举尚未生成的二进制并中断，退出 1。此处摘要对应独立收取的 51 件部分原件；缺少末次源码检查、vet 和驱动最终归档。 | `1ce37181fe28db1408019d2cfbbf2b06b9b400eecc4733090e9da614bb71b99f` |
| integrated-r34 / `9be33be6` | 修正测试依赖后，控制管道定向普通和 race 各 3 项通过，包含两次真实 exec 的 stdin/stdout 握手。原生编译、默认环境及 vet 通过。 | `015a395d6125a631811eb32434ae5743c6438f0a344b69a9c1ae15db20db3940` |
| integrated-r35 / `3afdfbeb` | 两组定向各 6 通过、1 失败，均为夹具通过 Stat 的错误类型判定文件是否已关闭。顺序压力夹具的普通和 race 各 3 项通过，原生构建及 vet 通过。 | `82404f6fb8d8139df5eecacd38aab2c3823d7162d17e8b17c78b7270823229c1` |
| integrated-r36 / `07a15994` | 100 次压力门的普通和 race 夹具各 3 项通过，另有 27 项 Python 检查通过。原生编译、枚举、shell、默认环境、vet 均退出 0。 | `5ef19865d7693833c6f538b5f280ceff6224d10ba45b2c446450b958a8be3964` |
| integrated-r37 / `0fdf1e02` | 全仓普通和 race 各 11,184 通过、12 跳过、0 失败。定向普通和 race 各 24 项通过，另有压力夹具各 3 项和 27 项 Python 检查通过。静态构建、vet、tagged 编译和默认环境检查均退出 0。 | `e9162e1d630ecfc712c5d1796352c9446b75065a7e6612039a7c0f74649cd736` |
| integrated-r38 / `ba44be23` | Workspace 文件关闭检查改为核对原 FD 无效及 Read 返回 os.ErrClosed，两组定向各 1 项通过，gofmt 退出 0。 | `b03f8220f36c24a27d18781bd638c5fc0d21636aab272d041fb692f161ff5f61` |
| integrated-r39 / `3ee8e280` | 已退役 Attempt 跨 boot 的静态来宾二进制编译、枚举、默认环境跳过、30 项 Python 检查与 tagged vet 均通过；实际重启验收单列。 | `c0ecb65865238d286a0f7ef41a1fb04f12bceeb18f8221d1fdd8604dadaffdb4` |
| integrated-r40 / `c288ae1d` | bundle 故障记录、原件核对和控制管道的定向普通与 race 各 13 项通过。静态原生编译、默认环境和 vet 通过。 | `c92d9205c7fa38a40af97d429f590f38c068e8cb2ee7a375b78203ad2dd957e1` |
| integrated-r41 / `8aa7b7eb` | 真实 HTTP 客户端暂停分页、输出截断、取消重放和新连接续读，以及 bundle 和管道检查，定向普通、race 各 3 项通过。vet 与 tagged 编译通过。 | `fddd72bda57338f34ac8eeb687e7d276ac68a09665c9ab4c1126d32007d29bab` |
| integrated-r42 / `d161023f` | 完整普通、race 各 11,186 通过、12 跳过、0 失败。两组定向检查各 26 项通过，30 项 Python 检查、生产构建、vet 和 tagged 编译均通过。 | `5134165c58bcc362d149336001f73d2965cb91364349e8b35077321b5313de1c` |
| integrated-r43 / `d35f0086` | 同 boot 的 Running Executor 重连夹具定向普通、race 各 2 项通过。tagged vet、原生二进制编译和枚举通过，默认环境正确跳过实际来宾场景。 | `47c73ad077f9e683822ca3189de27db8739d1e1f195bf6d3982e724466c9693b` |
| integrated-r44 / `86242ced` | 受限 autofs 两份原始观察的正面、字段核对及相关退役、pivot 回归，普通和 race 各 61 项通过。原生编译、默认环境及 vet 通过。 | `018cada2d5b9e249092e4024d4326f708426c9992c762ee4e3258f7b5a122007` |
| integrated-r45 / `203d3e92` | 含 autofs 原观察核验的全仓普通和 race 各 11,204 通过、12 跳过、0 失败。生产构建、vet、tagged 编译和重启夹具检查通过。 | `fa9a5346b527aab525c1b88d95e5acababfae610c1e395f941ee792bb3f094e3` |
| integrated-r46 / `1d2528ea` | 受控单门候选同时覆盖 autofs 原件和 actor 私有失败帧，包括真实 EOF、I/O 检查点和公共错误投影。定向普通和 race 各 57 项通过，原生编译和 vet 通过。 | `665c7c4a829ffe2d53293dbe0282a6069ed70c81bb3d15db2c0d2ef5293d5540` |
| integrated-r47 / `e0ab9ca` | 全仓普通和 race 各 11,221 通过、12 跳过、0 失败。构建、vet 与 tagged 编译通过。 | `648dd24f293cb0112b034ba6c066cc657510f2b5875765f7fd1ee59149ec0b21` |
| integrated-r48 / `cf53a7af` | Finalize 诊断和原控制管道的定向普通与 race 各 34 项通过，原生编译、默认环境及 vet 通过。 | `3313518a24ef2bd8d7730c8a7f20afb58fc32f6e406dc7a12b44c4a845381d64` |
| integrated-r49 / `f689af99` | 全仓普通和 race 各 11,224 通过、12 跳过、0 失败，定向普通和 race 各 77 项通过，含 shim 的 PID1 错误长度与投影回归。构建、vet 与 tagged 编译通过。 | `7579a6383436a1c3f1b94a92c1d1693ccd82bc6126dfcc7c6e76bd8142bf4187` |
| integrated-r50 / `1b30ff73` | 在同一个游标重读临时不可用日志的定向普通与 race 各 8 项通过，普通与 tagged vet、原生编译均退出 0。未显式启用时，唯一原生入口按预期跳过。 | `36cf93170b18acbed546d583f465fd0d39cd4c4a0b5eec330b007194a802f703` |
| integrated-r51 / `ebd66953` | 全仓普通和 race 各 11,232 通过、12 跳过、0 失败，构建、vet 和 tagged 编译均退出 0。 | `c827916ac26e9f18d6b6126f6a04ea647e596fbaf58ca55f3aeed1b7a516d047` |
| integrated-r52 / `7469a81d` | 执行器文件和 spool 原件投射定向普通与 race 各 67 通过，另各 34 项兼容回归通过。静态命令构建、原生编译、默认环境和 vet 均退出 0。 | `e7f310b4fe279f82caf2983741bde53d847c585b97fbff8b487d5752dd8aef45` |
| integrated-r53 / `7a4ebcf1` | Running 跨 boot 夹具通过 32 项 Python 驱动测试，tagged 编译、精确枚举、默认环境、vet 均通过。 | `c48b8edb21542f8b51178f650b7d483167d2a6cb72d60c46981ff1b97f019fcc` |
| integrated-r54 / `10fab2bb` | 对正常关机期间晚到的终态记录，定向普通与 race 各通过 1 项，32 项 Python 驱动检查、tagged 编译、默认环境与 vet 通过。 | `2776f0692c0eda6dabdbf680b9fbd557f1efbc075e693c5eef6579dcb7e99c22` |
| integrated-r55 / `ce5ed240` | 全仓普通和 race 各 11,259 通过、12 跳过、0 失败。执行器投射、跨 boot 与日志夹具的定向检查以及构建、vet、tagged 编译均通过。 | `d25e9746dccfbd415fcd3fc933bd58d1b2f1b1b2cd3ae36fe4de8c1f4e2643c7` |
| integrated-r56 / `35245c37` | 应用有界输出和重连的定向普通与 race 各 4 项通过；静态受信应用构建、原生编译、枚举、默认环境及 tagged vet 退出 0。 | `40ea0723d9ecfe290daf98fdcbffc2cbb994250a9bbdba796c68b5d4a91336d3` |
| integrated-r57 / `1b028055` | DNS 目标原件、生成文件、投射及其受管 I/O 条件的定向普通和 race 各通过 95 项。静态构建、原生编译和 vet 通过。 | `8eb8f6a8cf8a3b70a3ccbfc43eb676d898406d66b573ee5a098c6f15de5080e6` |
| integrated-r58 / `9ea90941` | 1,465 个冻结文件。全仓普通和 race 各 11,280 通过、12 跳过、0 失败。DNS、quota 日志、命令就绪及续读定向测试均通过，另有 32 项 Python 驱动测试通过。生产构建、tagged 编译、默认环境与 vet 退出 0。 | `279dd71f4db4d4df5cf3ca3eff8f960b6ed2e8e9e8b2b4a6d9ef07b981bc07b8` |
| integrated-r59 / `88562fa8` | 1,466 个冻结文件。全仓普通和 race 各 11,292 通过、12 跳过、0 失败。DNS 与私有 devpts 同时存在的定向普通与 race 各 45 项通过。生产构建、tagged 编译与 vet 退出 0。 | `128447aa3f2ac0bb36978230c9b6cadab197e59ac5b93449c2f778e0612e506b` |
| integrated-r60 / `e786d47f` | 1,470 个冻结文件。原 Attempt cgroup 核验相关普通与 race 各 33 项通过。全仓普通和 race 各 11,300 通过、12 跳过、0 失败，生产构建、tagged 编译和 vet 均退出 0。 | `48300da8ab68276030779d7fc09dc50ef1ed36407bf2ceabf6f200d8e41680f5` |
| integrated-r61 / `39c1e37b` | 全仓普通与 race 均退出 1。新回归测试有未使用的导入，另一夹具沿用了不同 Create 请求的指纹。原控制脚本退出 143，未生成正常收尾归档。事后逐项取回远端各命令的原 status、stdout、stderr，复算摘要并核对远端源码与冻结清单。 | `35dfd022f06cf8e816947c215d2de34962c3242d0e09bee0060d758839294c9f`（独立补收的命令原件） |
| integrated-r62 / `e47015c1` | 两处夹具修正后，4 个受影响包的预检通过 1,450 项。1,475 个冻结文件的全仓普通与 race 各通过 11,324 项、跳过 12 项、失败 0 项，日志权限定向普通及 race 各通过 40 项，生产构建、tagged 编译和 vet 退出 0。 | `80ed498d9cf354fbb241b89ec716b8fea3fe0334a8bc96af279d01603c145c7e` |
| integrated-r63 / `70a77945` | 1,477 份冻结源码的全仓普通及 race 各通过 11,325 项、跳过 12 项、失败 0 项。应用输出目录定向普通及 race 各通过 22 项，生产构建、tagged 编译和 vet 退出 0。受信应用直接子进程的 pipe EOF、PTY resize、前后台并行、会话回收与 cancel 重放在全仓普通及 race 均通过。 | `0bc492f49141a58e88024a9568448cdf8a976692bb953afe314daacf6af6889e` |
| integrated-r64 / `77508f12` | 1,482 份冻结源码的全仓普通与 race 各通过 11,356 项、跳过 12 项、失败 0 项。原 cgroup 回收定向普通及 race 各通过 60 项，交互样例定向各通过 20 项。全部 44 条检查退出 0，包括构建、tagged 编译、默认关闭行为及 vet。 | `40162a701fd8d8e15e52d5d95b00e49f85cbe0bfc43cb5e1e0cfd85cf2271978` |
| integrated-r65 / `3302a04e` | 1,487 份源码的全仓普通与 race 各通过 11,367 项、跳过 12 项、失败 0 项。命令级时限定向普通及 race 各通过 12 项。共 47 条检查均退出 0，构建、tagged 编译、默认关闭行为与 vet 全部通过。 | `47530067b8f39a6ea99d9630296da3e3600f966d4c543ce8803677f205afacc8` |
| integrated-r66 / `1167a10f` | 1,489 份冻结源码的全仓普通与 race 各通过 11,385 项、跳过 12 项、失败 0 项。原时限终态、Shim 与 Executor ABI 的定向普通与 race 各通过 383 项。全部 50 条检查退出 0。 | `159194be95f76eab59cf4584e5000fcd1c498e952e0b173872cb94bea6e4a807` |
| integrated-r67 / `4bc3e36c` | 1,489 份冻结源码。等待原 pidfd 可读后再验证退出身份的定向普通与 race 各通过 86 项。全仓普通与 race 各通过 11,389 项、跳过 12 项、失败 0 项，全部 52 条检查退出 0。 | `dae31030c5e11d6bc4d5a98031b8c1e69cd69d4869be0a42a20e85188308cecc` |
| integrated-r68 / `873ede72` | 1,489 份冻结源码，55 条检查全部退出 0。恢复历史定向普通与 race 各 25 项通过；state 与 slim 两包普通通过 1,679 项。全仓普通与 race 各通过 11,411 项、跳过 12 项、失败 0 项。 | `6b505072673f16a3b462ba5835402bfe050301c588f6beaec566451789891319` |
| integrated-r69 / `379d779b` | 1,497 份冻结源码，57 条检查全部退出 0。初始信号送达后观察原 supervisor 的定向普通与 race 各通过 7 项。全仓普通与 race 各通过 11,415 项、跳过 12 项、失败 0 项。 | `0fd4358fdc8e42d7fd80ad2fcb9ed687844dd01e7a56c907d206b44e0bd3ae0e` |
| integrated-r70 / `1a589344` | 1,505 份冻结源码，67 条检查均退出 0。整合两次 Attempt 共享 Workspace 和同一 Executor 上的八次慢消费者命令用例；全仓普通与 race 各通过 11,428 项，跳过 12 项，失败 0 项。 | `45f28522ba9f76ec219ad8fb9d0016bfd2acb6a1b56682a1fdb43d44d473268e` |
| integrated-r71 / `1f24283e` | 1,505 份冻结源码，69 条检查全部退出 0。时钟回拨与已送达信号的观察定向普通、race 各通过 6 项。全仓普通与 race 各通过 11,429 项，跳过 12 项，失败 0 项。 | `edd0347e0ad44c6438def9c90a21ea232d31200309c7acf8feb3f1f1f5f926c4` |
| integrated-r72 / `bf907af2` | 1,509 份冻结源码，79 条检查全部退出 0。全仓普通与 race 各通过 11,447 项、跳过 12 项、失败 0 项。原进程退出观察定向各 19 项，静态 shim 准入各 7 项，管道空闲回复各 3 项，公开 UDS 重放各 2 项。 | `caabd49d496ff0d65b680eb15ffe484d7e4618035c83a0d7ae0ef57662303841` |
| r73-retired-parent / `85ae337c` | 1,512 份冻结源码，81 条检查全部退出 0。全仓普通与 race 各通过 11,460 项，跳过 12 项。退休 cgroup 定向两种方式各通过 36 项，覆盖父目录已删除、同名父目录重新出现、根挂载或启动身份改变、关闭失败。 | `d19c2dc16e8824f1dbaad874fdc97271df835738cd39474851ccc775a8501226` |
| r74-guard / `17494cfd` | 1,520 份冻结源码，87 条检查全部退出 0。全仓普通与 race 各通过 11,472 项、跳过 12 项。原始子进程 pidfd 观察、协议失败回执与既有权限策略的定向检查各通过 31 项。 | `9419184e9a58ce1daa8dd4f483aa64df0dcebc0f98f90177190dff9ab1eb7d96` |
| r75-native-delete / `16a55b47` | 1,523 份冻结源码，92 条检查全部退出 0。全仓普通与 race 各通过 11,474 项、跳过 12 项。生产 actor 工厂及公开 Delete 定向普通、race 各通过 5 项。原生部分删除入口成功枚举，缺少专用来宾 opt-in 时按约定跳过。 | `7f79ab0517b24f52aaf3a42769e3f808d33ffb5009311a44ee7e7162738475b9` |
| r76-original-pins / `af69799a` | 1,527 份冻结源码，97 条检查全部退出 0。全仓普通与 race 各通过 11,485 项，跳过 12 项。Workspace 与配额 pin 的定向普通、race 各通过 22 项。 | `eadb2b513cfa44ee9e4bcbeb7b594d78b66a66b2f75b298287cfdcc1fab4dd48` |
| r77-tree-label / `a694a3a6` | 1,528 份冻结源码，100 条检查全部退出 0。全仓普通与 race 各通过 11,496 项，跳过 12 项。命令树标签与身份拒绝的定向普通、race 各通过 19 项。 | `9ad4a76b0f3d435d53f0d72657b50b92fc4bb19f87b2be446878775e2359f145` |
| r78-workspace-dns / `b8f37ebc` | Workspace、根挂载视图与 DNS 准备的定向普通及 race 各通过 41 项。覆盖 shim 与 slim 两个包的完整普通及 race 测试各通过 2,231 项、跳过 6 项。七条检查全部退出 0。 | `232f7b90bd3867b5d5026a6df1fb7720f7b892b42d8cb281f64ce7b9ca41b69e` |
| r79-sandbox-wait / `44281ab2` | 全仓普通、race 各有 11,526 项通过、1 项失败、12 项跳过。配额日志用例的测试服务没有原 Sandbox 创建身份查询接口，断言误要求它公布 `sandbox.wait`。同一错误也出现在定向测试。 | `1b9310466ffb22f7efc3354641da39b607ed57f246480fa83af38a3bf06c964e` |
| r80-wait-discovery / `5ffcda03` | 修正能力断言后，定向普通、race 各通过 47 项，vet 退出 0。实际 UDS 与 FileStore 用例从配置了身份查询的 daemon 发现 `sandbox.wait`，重开后读回原 Stopped，同名重建的 Sandbox 拒绝旧的创建 ID。 | `306fdab40cb2685988926c4c9b2ed1164b49b13d2b28fe29b1ceebbd045f728d` |
| r81-full / `e4971b87` | 1,538 份冻结源码，108 条检查全部退出 0。全仓普通与 race 各通过 11,530 项、跳过 12 项。固定子进程的 TERM/KILL 行为与单帧读取上限定向各通过 21 项，Sandbox 等待各通过 47 项。 | `375b15fcc6f93e8c88104bc150756e1a31cdd66eb9c02b2006583ab274e0605c` |
| r82-workspace-inventory / `7376f794` | Workspace 挂载表与原 DNS 的定向普通及 race 各通过 80 项。三个受影响包的普通与 race 各通过 2,715 项、跳过 6 项。七条检查全部退出 0。 | `86876ef323872ae2919f995593c8e70b8165e0aa72514405f9f7a31de39d58af` |
| r83-oom / `49a83ea1` | 1,543 份冻结源码，114 条检查全部退出 0。全仓普通与 race 各通过 11,583 项、跳过 12 项；原进程等待、cgroup OOM 与旧终态兼容的定向普通及 race 各通过 61 项、跳过 1 项原生门。 | `c224c54f749f5055e17ac3fea7fb9d34e0f000145d6c4f9c2158e1bbeeb943a0` |
| r84-mount-observers / `698c4f63` | 六条检查全部退出 0。对原挂载表、观察者和受管 I/O 身份的定向普通及 race 各通过 54 项、跳过 1 项原生门。 | `4fe9f440948eb639cd967a98e67242bb31987ae9a250228a3323a1d5dcfa3a5a` |
| r85-start-order / `72aaff6b` | 1,549 份冻结源码，121 条检查退出 0。全仓普通与 race 各通过 11,602 项、跳过 12 项。公开 Start 两种完成次序的定向普通及 race 各通过 17 项。 | `6676a6d4742c7ae128764b7ff589491b8de5265f21e6e208dc2b34725527a637` |
| r86-port-cycles / `ec69c3d1` | 六条检查退出 0。四轮端口及 Workspace 清理清单与桥接契约的普通、race 各通过 2 项，tagged 入口列举和 vet 通过。 | `e4a5ae92547656bc698ef95f7559573d7896cb9451b7d87b0868a10d9c0930ed` |
| r87-workspace-release / `42750840` | 七条检查退出 0。Workspace 删除与原 init 释放证明的定向普通、race 各通过 25 项，engine 与 workspace 两包完整普通、race 各通过 828 项。 | `a2924185fc823e8a1bdc4dc5eb8161667750f058f48f77df040b85b688cc28e6` |
| r88-workspace-full / `3527fd62` | 1,552 份冻结源码，九条检查退出 0。全仓普通与 race 各通过 11,614 项、跳过 12 项，生产构建与 vet 通过。原 init 已释放时，借用另一份租约或 namespace 的清理请求仍被拒绝，相关定向普通及 race 各通过 22 项。 | `30cc111602da810230b9c0e1b9285c093eafcdfa942e742c8d462b5adc67a862` |
| r89-workspace-absence / `06d4272b` | 七条检查退出 0。定向普通与 race 各通过 27 项，两包完整普通与 race 各通过 830 项。原 init 的释放摘要必须来自 provider 确认的删除或已缺席结果，其他合法长度的摘要会中止清理。 | `04832b21e5f69dd8ee4decdcf255c79ee4082eedafcfcf28b84a7b22a65b84d4` |
| r90-workspace-accepted / `06d4272b` | 与 Workspace 双盘 R6 相同的 1,553 份冻结源码。九条检查退出 0，构建、vet、rootful tagged 编译通过。全仓普通与 race 各通过 11,616 项、跳过 12 项，两种方式的原释放检查各通过 24 项。 | `7f634c4aaa14f8f791833637b55264971cadb3439ee97075f62c1f0b4ac1e915` |

另在 AutoDL 检查了三个独立测试入口。停止失败后的只读诊断（`afa56986`）通过 tagged 编译、入口列举与 vet；Workspace 跨 Attempt 用例（`d2fdf534`）的定向普通及 race 各通过 2 项；八次命令的慢消费者用例（`cbb280b7`）各通过 14 项。这些记录位于 `ordinary/{stop-followup-r1,workspace-retry-r1,stream-pressure-r1}`。原生运行单独记录。

`75c7e768` 的 daemon 普通及 race 二进制另在本地受限、无特权容器中运行。
两组各 306 通过、2 失败，均退出 1。失败对应同一 tmp-ancestor 子测试及其父测试；
该环境的临时目录为用户私有。后续夹具在测试自有目录内显式创建带 sticky 位且
可写的公共祖先，并复核其下的私有目录。原容器已退出，无 OOM。

修复后 `1e3b07a5` 的同一 daemon 包在同资源上限的本地无特权容器通过，
ordinary 与 race 各 308 通过、0 跳过。两条测试和容器 driver 均退出 0；
原始结果在 `daemon-local-r2/work/evidence`。
其外层 `summary.json` SHA-256 为
`52c68916ee5f37fdafb6b80e0e989e179aa81567be21167e2ad844c447706013`。

12 月顺序压力门的独立副本位于本机
`~/Documents/mydocker-acceptance/m5-20261201/lifecycle-stress/`。
其中包含原始 tar、原生测试输出、退出状态、R1 事件及宿主关闭记录。
该目录内执行 `sha256sum -c SHA256SUMS`，12 个文件全部通过。

AutoDL 的完整 R10 源码包、命令、普通和 race 原始输出，以及后续各轮独立保存的逐文件清单另存于
`~/Documents/mydocker-acceptance/m5-20261201/ordinary/`。R10 以非 root 和离线依赖执行
`go test -json -count=1 ./... ./integration/testdata/trusted-executor ./integration/testdata/executor-apparmor`，
race 加 `-race`。12 项跳过的具体测试及各自原因均在原始 JSON 输出中。

### 本地公开 OCI Executor

`72da20f95e41a9e92a35ba034ecba6b6f47b64ed` 使用一台独立的限额 KVM 运行
`TestNativePublicExecutorLifecycle`，使用真实 OCI 镜像和受信任的静态测试应用。
来宾新建独立普通 ext4 与开启项目配额的 ext4，完成预检和三个测试程序的编译。
原生测试在 `actor-start` 退出 1，日志记录 `AppArmor compiler dependency closure differs`。
冻结解析器的 DT_NEEDED 同时列出 libc 和已经固定的 ELF loader，原校验只接受 libc。
本轮尚未调用公开 Create、Start、Wait 或 Delete。该失败与已通过的 prepared-rootfs
顺序压力门分别保留。

宿主已独立复核 R2 的 QEMU 与全部 10 个辅助进程正常退出，原锁已释放，
两个测试盘的检查及 backing 原件校验均通过。原始归档 SHA-256 为
`3a1aafdbb8cffde613025fa908db6a83702754bfa360853c4a7494d38fc96354`。
完整原件和宿主审计保存在 `~/Documents/mydocker-acceptance/m5-20261201/public-executor/r2/`。

`f95e3a36` 的下一轮独立虚拟机已核对解析器、加载器和 libc 的原始文件。
actor 与 daemon 均启动，公开 API 完成了 OCI 导入及 Sandbox 创建。Container
Create 返回内部错误，原生日志为 `actor response rejected or mismatched`。
这一轮尚未进入 Start、Wait、Delete。测试进程退出 1，原始失败记录继续保留。

压力运行使用的 Git bundle、冻结清单、虚拟机配置、资源限额脚本和独立核验程序
另外存放在 `~/Documents/mydocker-acceptance/m5-20261201/lifecycle-stress-inputs/`。
其中 20 个文件均已计算 SHA-256；bundle 的摘要与运行前冻结清单逐字节一致。

R3 正常关机后，在已封存 ext4 设备上只读检查了 1,179,760 字节。状态文件显示
Create 仍在 prepare_streams，actor journal 的 newborn-unknown 保存了 EAGAIN
对应的原始错误摘要。仅凭该摘要无法唯一定位系统调用。随后查明，原代码要求
新建的空 AppArmor namespace 立即提供 revision，且在首次加载策略前已经要求读回
已加载策略。`660b75e4` 修复了这两处先后顺序，仍须由独立的公开生命周期门验证。
宿主已确认 R3 的 QEMU 及全部 10 个辅助进程退出、原锁已释放。原始 guest 归档、
actor 日志、只读检查及宿主审计的 13 个文件已逐份校验，存放在
`~/Documents/mydocker-acceptance/m5-20261201/public-executor/r3/`。清单 SHA-256
为 `b474d072759b2e4f4742a048127fd439fd78ecdb0ac9f6e84604ba288d8107fd`。

R4 在 `660b75e4` 上通过了上一轮的 AppArmor 新建检查。actor 记录了应用 spool
就绪、newborn-prepared 和 newborn-cloned，已绑定原始 PID1。第一次 begin 交换在
读取 ACK 时得到 EOF。公开 Create 继续停在 prepare_streams，Start、Wait 和 Delete
尚无结果。原生与 driver 均退出 1。原记录只保存了 EOF，无法据此确定子进程的退出原因。
随后修复了借用 namespace FD 的生命周期问题，并为这条失败路径补充限长的引导诊断。

R4 的两块盘和 backing 已核验，QEMU 与十个辅助进程均正常退出，原锁已释放。
正常关机后的只读定位使用 22 次 pread，共 1,310,832 字节。原归档 SHA-256 为
`63c8043ac30c70ef7f01884d4463f4cc7f88cfe364d67e3b9a6b9f88ad976a25`。
12 件结果在 `~/Documents/mydocker-acceptance/m5-20261201/public-executor/r4/`，
23 件冻结输入和源码 bundle 在 `~/Documents/mydocker-acceptance/m5-20261201/public-executor-inputs/r4/`。

R5 在 `2cfcbb3b` 上再次执行独立公开 OCI 生命周期门。newborn-cloned 之后，
原始 PID1 的 stderr 明确记录它在校验继承原件后设置回执管道写入期限失败，错误为
`file type does not support deadline`。公开 Create 收到 EOF，native 和 driver
均退出 1。真实源码中的这一阶段只在首次 ACK 写入前调用 SetWriteDeadline。
原始归档 SHA-256 为 `62d415fa5c99b4a85b7678b73f33c77cb8e868472ee0d39d695b6e84dc59267a`。
11 件结果已保存在 `~/Documents/mydocker-acceptance/m5-20261201/public-executor/r5/`。
QEMU 和 10 个辅助进程均正常退出，独立闭场审计退出 0。

R6 使用 `9be33be63d0e400a0c9fab919459c413e78975ab` 复验两次 exec 后的控制管道。
原始 PID1 已应答，随后核对了 namespace、pin、准备好的快照和实际 overlay 挂载。
持久日志第 24 条为 `bundle-before`。公开 Create 返回 internal，未生成 bundle 完成回执。
关机后只读核验原盘，最后一条为 `actor-unknown`，原日志未记录 bundle 阶段的具体错误。
native 和 driver 各退出 1。独立宿主审计退出 0，QEMU 和 10 个辅助进程均正常退出。
12 件结果及原件清单位于 `~/Documents/mydocker-acceptance/m5-20261201/public-executor/r6/`，
原归档 SHA-256 为 `22d414197a3a3d1ee3289486b783604015efaaa6c830cc30fcb106d5e4542712`。
23 件冻结输入（含完整源码 bundle）位于 `~/Documents/mydocker-acceptance/m5-20261201/public-executor-inputs/r6/`。

R7 的 `c288ae1d451df584f5b418b3c62c1ba9116e2bc8` 在相同的受限来宾中保留了
bundle 发布前的确切错误。第 25 条 journal 记录为 `bundle-unknown`，步骤为
`verify-original-view`，原因为 `actor bundle inventory row changed or duplicated`。
关闭来宾后读回 PID1 和 actor 在挂载 overlay 前各自保存的 27 行原始挂载表。挂载 ID 完全
一致，26 行逐字相同。唯一差异在 autofs 的进程组选项，同一挂载 ID 243 在 PID1 中显示
`pgrp=0`，在 actor 中显示 `pgrp=1`。其 fd、pipe inode、挂载点及其余字段相同。
完整的失败时活动挂载表当轮未持久化。Linux autofs 在显示挂载选项时使用观察者可见的进程组号。
[内核 autofs 实现](https://kernel.googlesource.com/pub/scm/linux/kernel/git/next/linux-next/%2B/eb413c99c921f34ccb49044c884d540c025990d8/fs/autofs/inode.c)

测试和驱动各退出 1，独立关闭审计退出 0。原 QEMU 及 10 个辅助进程均正常退出。
12 件结果位于 `~/Documents/mydocker-acceptance/m5-20261201/public-executor/r7/`，
原归档 SHA-256 为 `554dac572dd526db79648ebfae25ba74d07aae6b30ba7bcc540105a287e566ca`，
原盘只读比较摘要为 `6c3e28033e783336da4575e3e048a76cec0a3c519e1604b0ed699cfcd94bd199`。
23 件冻结输入（含完整源码 bundle）位于 `~/Documents/mydocker-acceptance/m5-20261201/public-executor-inputs/r7/`。

R8 在 `1d2528ea1749026f4a89a31a36466f4281fd6e0c` 取得 `bundle-complete`，继而
持久化 `finalize-before`、`rootfs-metadata-before` 和 `rootfs-metadata-ready`。
公开 Create 仍返回 internal。原 daemon 日志收到了经认证的 `actor finalize failed: "EOF"`。
来宾测试和宿主 driver 各退出 1，关机和宿主独立审计退出 0，原 QEMU 和 10 个辅助进程均退出。
关机后独立读回第 29 条 `actor-unknown`，原配额 rootfs 元数据已落盘，原 control socket 和
退出记录尚未生成。本轮没有持久化策略加载结果或 PID1 在 Finalize 时的 stderr，无法进一步
定位 EOF。该结论保留在 `~/Documents/mydocker-acceptance/m5-20261201/public-executor/r8/`，
原始归档 SHA-256 为 `d012fc7d5bf3be3cb27442a9d502fc2005895ed3741b0e9aaaeddab76cf61175`。

R9 使用 `cf53a7af83e5432bcf826af27c2b8ec51a40927c`。12 月 1 日的原生运行再次完成
bundle 与 rootfs 元数据。Finalize 的第 1 号请求在读取原 PID1 回执时收到 EOF，
同时读到原 PID1 的 stderr，即 `storage actor PID1 finalize prepare-artifact: invalid argument`。
公开 Create operation 仍位于 `bundle_prepare`，没有 Start。该轮记录将问题定位到执行器
文件准备函数，尚未记录具体失败的系统调用。来宾测试与 driver 各退出 1。12 月 2 日复核
初始限额、两块子盘与 backing、原锁及进程退出记录，独立审计退出 0，原 QEMU 与 10 个
辅助进程均已正常退出。11 件结果存放在 `~/Documents/mydocker-acceptance/m5-20261201/public-executor/r9/`，
原始归档 SHA-256 为 `65ec1bdcb42f49a1cafc740d54a10d6fe5b4619852fddc315430ba8a1bed8ce3`。

12 月 2 日，R10 以 `7469a81d0212df4c6612f257df9f3f63239cbb67` 复验同一公共生命周期。
原 PID1 已完成静态执行器和应用 spool 的实际挂载、切换根文件系统及读取切换后的挂载表。
在设置固定 DNS 文件时，原 stderr 记录 `Executor DNS image file is writable or outside overlay`。
该检查同时核对 owner、mode、设备、inode 与普通及唯一 mount ID。错误没有指明具体不符字段。
bundle、rootfs 元数据仍完成，公开 Create 挂在 `bundle_prepare`。本轮未到 Start。
来宾原生和宿主 driver 各退出 1，独立闭场审计退出 0。原 QEMU 与 10 个辅助进程均正常退出。
11 件结果位于 `~/Documents/mydocker-acceptance/m5-20261201/public-executor/r10/`，原始归档
SHA-256 为 `14df99945f870aeecac91ce29fd99367039f6bbd2e10b5c5b1ce72b0b0259ceb`。

R11 在统一候选 `9ea90941533e1d53a3fc9c0a33460b7105d6dcd4` 上完成 DNS 源创建、
目标挂载、原 inode 校验及最终视图封存。此后原 PID1 在 `prepare-rootfs` 返回
`actor private devices changed before ACK`，内层错误为 `rootfs view mountinfo root is not a clean absolute path or authorized kernel label`。
该轮没有保留出错挂载行的原文；此消息足以定位解析步骤，无法单独证明私有设备实际被替换。
公开 Create 仍处于 `bundle_prepare`，没有 Start。来宾和 driver 各退出 1，独立闭场退出 0。
原 QEMU 与 10 个辅助进程全部正常退出。11 件结果位于
`~/Documents/mydocker-acceptance/m5-20261201/public-executor/r11/`，原始归档 SHA-256 为
`e0c05d4e633201ddae3d0ebe0d40d4241862a3c87823f756a493fd1198b55b0f`。

R12 采用 `88562fa875590fe30559b384ce5b44ad8eec6736`。公开 Create 返回
`smoke-container` / `smoke-attempt` 的 Created 投影，原 operation `op-smoke-create`
成功。独立读回验证了 schema 19 的 FileStore 校验和、创建请求 fingerprint、外部执行器摘要和
11 项已接管资源。原 actor 返回的 11 项 `present` 均为 `verified=true`，每项摘要与原
Create 的相应收据一致。随后 `op-smoke-start` 到达 `complete`，结果为
`failed/internal`。原归档未收录 Running 响应、应用就绪、停止、Wait、删除或删除后缺席的观察。

来宾原生测试和宿主 driver 均退出 1。来宾正常关机，独立宿主核验确认原 QEMU 和
10 个辅助容器全部退出，原锁已释放，活动验收 runner 为 0。11 件结果保存在
`~/Documents/mydocker-acceptance/m5-20261201/public-executor/r12/`。原始归档 SHA-256 为
`b811e7383fa937627edfdc656825ca70469ecd61759e44c598c600febf6c9833`。
索引列出每一项资源的实际摘要及其在原归档中的位置。[R12 逐项核验](../integration/rootful/reacceptance/evidence/2026-12-02-public-executor-r12.json)

关机后另行只读提取原 owner 的终态文件。其原因是 `start_failed`，诊断记录 PID1 打开
Attempt 的 cgroup 目录返回 ENOENT。FileStore 的事件 31–36 依次记录 intent、cgroup
关联、启动门释放、两次进程观察和 Start 失败。原件保存在同级 `public-executor-r12-host-review/`，
独立于最初的来宾归档。该次启动没有工作负载退出码。

2026-12-03，R13 在候选 `e786d47f87f0e61bfa6de59b708fed780f1e820b` 上首次通过
公开 Start。公开 Create 成功，原 actor 对 11 项资源逐项返回 `present`，各项摘要均匹配
schema 19 的 FileStore 收据。`op-smoke-start` 记录为 `complete/succeeded`，返回的
`smoke-container` / `smoke-attempt` 处于 Running，退出结果为 `pending`。
返回的进程身份为 `verified=true`，其句柄与证据摘要均可从原 `init_process` 收据复算。

随后，夹具读取该 Attempt 的配额日志以取得应用 stdout 的就绪消息。公开客户端收到
`internal: internal server error`（HTTP 500），原测试停在 `application-readiness`。
读取记录中的 `unavailable` 次数为 0。归档内的 daemon stderr 说明无法从输出读取权限中
取得规范的不可变 wrapper 摘要。原 `init_process` 收据含六个属性，其中缺少
`wrapper_evidence_sha256`。原始来宾归档保存了 `started.json`，应用监听地址、
应用 incarnation、公开停止、Wait、删除及删除后资源缺席的记录均未产生。

来宾原生测试和宿主 driver 均退出 1，来宾正常关机。独立闭场确认原 QEMU 和
10 个辅助容器均退出，活动验收 runner 为 0，独占锁已释放。11 件原始结果保存在
`~/Documents/mydocker-acceptance/m5-20261201/public-executor/r13/`，来宾归档 SHA-256 为
`2f131a500b0bdd7b2902a1122aba0eccca09d067c9912fa8e989a7e10ccaf433`。
同轮原 daemon stderr 明确指出输出权限核验缺少不可变 wrapper 摘要。关机后按原 owner
只读核对了实际日志和 actor journal。原 stdout 中已有一条 163 字节的就绪消息，
包含该 Attempt 的回环地址和进程实例身份。原 owner 目录缺少 `shim.json`，
而 journal 保留了配置原件。该轮公开日志 GET 仍失败。六件读盘结果位于同级
`public-executor-r13-readiness/`。
[R13 的 Start 回执、11 项资源与就绪读取错误](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-r13.json)

2026-12-03，R14 在候选 `e47015c1d42faa1c7edf08c19521e638bbdc3ca6` 上首次从公开
Logs 取得外部应用的 stdout 就绪消息。Create 后 11 项资源的原 actor 观察均为
`present/verified`，与同一 FileStore 创建记录的各项收据摘要一致。Start 返回
Running。就绪消息给出 `smoke-sandbox`、`smoke-attempt`、该应用实例身份和
回环监听地址 `127.0.0.1:46181`，本次读取的 `unavailable` 次数为 0。

夹具调用 `KillContainer` 发送 SIGTERM，宽限期为 5 秒。`op-smoke-stop` 的操作类型
为 `kill`，状态为 `complete/succeeded`。公开 Wait 返回 `satisfied=true`，
`smoke-attempt` 为 Stopped，结果为 `captured`，退出码 0，OOM 为 false，
退出信号字段缺省。Stop 和 Wait 返回相同的 Container，`public-wait.json` 与
`terminal.json` 两份原件逐字节相同。

随后的 `DeleteContainer` 返回内部错误。原 daemon stderr 将 `op-smoke-delete`
关联到 `application source contains an unapproved root entry`。来宾诊断捕获到的
操作阶段为 `persist_intent`、状态为 `running`、结果为 `pending`。同一归档中，
actor 最后的两条摘要记录依次为 `remove-before` 和 `runtime-reversed`。
原测试在 `container-delete` 失败，未生成 `deleted.json`、`absent.json`。
本轮未核验删除后 11 项资源、Attempt cgroup 缺席及 Sandbox 停止、删除。

来宾原生测试与宿主 driver 均退出 1。来宾正常关机，原 QEMU 和 10 个辅助容器均
以 0 退出，独立闭场确认活动 runner 为 0，原锁已重新取得并释放。12 件原始结果在
`~/Documents/mydocker-acceptance/m5-20261201/public-executor/r14/`，来宾原包 SHA-256
为 `d1777b1f2169bc66434b1f191314021f297f799c2d4f169e76e47944cb2540a4`。
关机后只读核对同一数据盘。原 application-spool 目录（inode 81）仅有一个空子目录 `commands`（inode 77，0700，UID/GID 均为 26000）。它与固定镜像中的配置相符，受管回收规则要求的子目录为 `application`。关机盘 journal 最后一条为 `actor-unknown`。50 次读取共 3,145,840 字节，仅核对目录元数据和原 journal，未打开应用数据文件。四件附加原件保存在同级 `public-executor-r14-retirement/`。
[R14 的公共就绪消息、停止结果及 Delete 错误](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-r14.json)

R15 使用 `70a77945669ccd94007a0bd31f9dc7543bd1386a`，修正后的固定 OCI 应用在
受管的 `application` 子目录写入。Create 时核对原始 11 项资源，随后取得公开就绪
消息。SIGTERM 后 Wait 返回退出码 0。Delete 时，原 actor 的 journal 第 33 条确认
应用输出目录已删除，第 41 条确认 OverlayFS 卸载，第 46 条确认 pin 释放，第 54 条
确认配额退役。关机后的只读核对将十条已持久化的 release 与原始 Create 回执逐一对应。
第十一项 `attempt_cgroup` 没有 release，公开删除停在 `teardown/pending`。daemon
报错为 `actor cleanup resource unsupported`。本轮缺少 Delete 成功响应和删除后的
完整资源检查。

原生与 driver 均退出 1，独立关机核对退出 0，QEMU 和 10 个辅助容器全部退出。
七次 QEMU 资源读回记录的内存峰值为 1,107,742,720 字节，进程数峰值 37，OOM 为 0。
来宾原包 SHA-256 为 `adebbaa6ddcf4cd798e635c4b01e0af2939e10993aa2704e8b419b29e56c87cc`。
[R15 的 11 项原始回执与十条已确认的回收记录](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-r15.json)

R16 在 `77508f129bac83b79d7c6cde280d838498407469` 上首次完成公开 OCI
Executor 的正常生命周期。Create 验证的 11 项原始回执涵盖 Attempt cgroup、启动门、
输出流、init 进程、两个 namespace、namespace pin、快照、OverlayFS、bundle 和 rootfs。
Start 返回 Running，公开日志读到原应用就绪消息。SIGTERM 后 Wait 返回 Stopped、
退出码 0、OOM 为 false。Delete 成功，原 actor 再次逐一观察同一批资源，全部
`verified/absent`。原测试也确认 Attempt cgroup 路径消失、Sandbox 停止和删除、
专用 cgroup 根为空且挂载清单与开始前一致。

来宾原生、宿主 driver、独立语义与关机核验均退出 0。七次 QEMU 限额读回的内存峰值
为 1,121,587,200 字节，任务数峰值 38，OOM 为 0。QEMU 和 10 个辅助容器正常退出。
11 件结果、28 件冻结输入、13 件公开接口原件与复核记录分别留存。来宾归档 SHA-256
为 `8b2169a2a11b6fbbd42e71e664e09aa62efaf58149383240ee456392821440e5`。
[R16 的操作、资源与闭场证据](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-r16.json)

R17 使用 `3302a04e`。Create 时原 11 项资源均在，公开 Logs 读到就绪消息，
SIGTERM 后公开 Wait 取得退出码 0。Delete 返回内部错误。原 daemon stderr
记录了 PID1 的可执行文件已经消失，而身份读取没有确认同一原进程已进入僵尸态。
关机盘的 actor 日志依次记录 `remove-before`、`runtime-reversed` 和
`actor-unknown`。删除操作停在 `persist_intent/pending`，首项 `init_process`
尚未闭合，11 项回执均未记录释放。原生和 driver 均退出 1，独立宿主核对通过。
QEMU 和 10 个辅助容器均退出 0，原锁已回收。七次限额读回的内存峰值为
1,115,447,296 字节，任务数峰值 37，OOM 为 0。
[R17 的公开结果、原盘身份错误与回收记录](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-r17.json)

R18 在 `4bc3e36c` 上通过完整生命周期。收到最终协议回执及两路 EOF 后，actor
先等待原 clone pidfd 可读，再核对原身份、退出状态并执行唯一一次消费式 wait。
公开日志取得真实就绪消息，SIGTERM 后 Wait 捕获退出码 0。公开 Delete 成功，
此前在场的 11 项资源删除后全部缺席，Sandbox 收尾完成。原生、driver 与独立宿主核验
均退出 0。七次限额读回的内存峰值为 1,116,504,064 字节，任务数峰值 50，OOM 为 0。
QEMU 和十个辅助容器退出，原锁释放。
[R18 的完整生命周期与资源核验](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-r18.json)

### 公开 OCI Running 重连

`3302a04e` 运行 `TestNativePublicExecutorRunningReconnect`。重开前的公开
Running、原进程句柄、稳定的网络 namespace、应用 discovery 和 11 项已采用的
资源全部核对通过。重新启动 daemon 时，恢复图检查在 UDS 就绪前报
`incomplete or ambiguous Executor operation during recovery`。原持久记录中
Create 和 Start 都是 `complete/succeeded`。Create 有 11 项收据，预登记的
9 项回滚操作均未开始，原记录没有回滚原因。原生与 driver 退出 1，本轮缺少
重开后的身份、Wait 和 Delete 结果。QEMU 及 10 个辅助容器退出 0，独占锁已释放。
[原始状态、失败位置与关机核验](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-reconnect-r1.json)

R2 使用 `873ede72`。重开前后的公共 Container、原 wrapper 和子进程、网络
namespace、应用 discovery 均相同。两份 v19 状态中采用的 11 项收据，也分别和
重开前后的实际资源对应。随后公开 Stop 返回 503。关机盘记录了
`op-smoke-stop` 的 `signal_process/pending` 和送达后计算的宽限截止时间。
持久状态仍为 Running，原 owner 目录没有 terminal，公开 Wait、Delete 和删除后缺席
均无原件。已送达的初始信号可以确认，应用退出结果仍未知。原生和 driver 均退出 1。
宿主独立核验确认 QEMU 和十个辅助容器均退出 0，独占锁已释放。
[R2 重开前后身份、原信号检查点和关机盘](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-reconnect-r2.json)

R3 在 `afa56986` 再次证实重开前后应用、原进程和 11 项收据一致。
Stop 返回 HTTP 503 后，测试立即通过同一 init 收据向原 supervisor 查询，得到
`workload process tree is not verified quiescent`。原盘上仅有 Stop 的初始意图和
信号阶段事件（37、38）。宽限截止时间表明 provider 已确认初始信号送达，补充摘要未导出事件的完整送达字段。操作仍为 `signal_process/pending`，没有终态记录。
本轮未取得后续 Wait、Delete 或资源缺席证据。原生和 driver 退出 1，QEMU 与十个
辅助容器均退出 0。原错误将范围缩小到已启动 Executor 的收尾阶段，具体失败步骤仍未知。
[R3 的原进程、公开失败、私有观察和关机盘](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-reconnect-r3.json)

另在相同的原始 ABI 管道上复核空闲后的回复期限。使用旧控制循环的精确函数字节时，
已过期的握手写期限导致 `finish` 成功回复和拒绝回复都得到 `i/o timeout`，对照退出 1。
`9865a8b0` 在发送当前帧前重设有界写期限，定向普通与 race 各 3 项通过，vet
退出 0。归档位于 `ordinary/idle-reply-r1/`，结果包 SHA-256 为
`9f2bd15748196a501870e79a5cb0f4078741f1b52e35d35d84aa06587d7549d8`。
R3 原 supervisor 的错误未携带这项写入的系统调用结果。

R4 使用 `9865a8b0`。同一 boot 内重开 daemon，公开进程、应用身份、两路输出、网络
namespace 和全部 11 项原收据在重开前后一致。公开 Stop 成功，Wait 捕获退出码 0、
OOM 为 false，Delete 后核对了 11 项原资源缺席。原生、driver 和宿主独立核验均退出 0。

原盘信号事件 38 只有一份已确认的 SIGTERM 投递，包含原子进程身份摘要和送达时间。
事件 39 观察到终态，事件 40 完成操作，没有升级信号记录。原盘最终有零个活动
Attempt，保留的 owner 历史目录中有 `shim.json`、`terminal.json` 和 `workload.log`。
actor 在关机时为其保留的 owner 登记了 `actor-unknown`。这些原件涵盖同 boot daemon
重开与公开回收；完整 actor 重启另行验证。QEMU 和十个辅助容器正常退出，七次宿主核验的
内存峰值为 1,102,401,536 字节，任务数峰值为 41，OOM 为 0。
[R4 的原应用、持久信号、终态与关机盘记录](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-reconnect-r4.json)

### 公开 OCI Executor 的 30 秒 Attempt 时限

在 `77508f129bac83b79d7c6cde280d838498407469` 上，
`TestNativePublicExecutorDeadline` 为整个 Attempt 指定 30,000 毫秒。公开 Create、
11 项资源在场、Start 返回 Running 和通过公开日志取得原应用就绪消息均已通过。
本轮没有发送公开停止请求。原 `public-wait.json` 的 `satisfied` 为 true，容器
已 Stopped，`wall_time.state` 为 `reached`。进程结果仍为 `presence=unknown`，
OOM 状态为 unknown，既无退出码，也无信号。

原生测试在 `container-wait` 因缺少已捕获的进程结果退出 1（41.12 秒）。
来宾归档缺少随后才会写出的 `deadline.json`、`terminal.json`、`deleted.json`
和 `absent.json`。该归档确认了公开时限状态，尚缺原 actor 的终态观测、
SIGKILL 退出证据和删除后资源核验。

独立关机核验确认 QEMU 和 10 个辅助容器以 0 退出，宿主 driver 保留退出码 1，
原锁已重新取得并释放。来宾原包 SHA-256 为
`a1640abf573d886ba015f5ff49f1c319f42337401ad763753484466ef8f4f45c`。

关机后另以只读方式检查原盘，28 次读取共 1,704,048 字节。原 30 秒绝对 BOOTTIME
锚点与 terminal 的同一 owner、wrapper 和 boot 匹配。原 terminal 记载
`expired=true`、`children_reaped=true`、无监督故障，同时其 reason 为
`wait_failed`，diagnostic 与 `child_exit.wait_error` 都是 `EOF`。原记录没有
保存内核退出码或信号。独立的六件关机盘材料和原生失败分别保存在
`public-executor-deadline-r1-terminal/` 与 `public-executor-deadline/r1/`。
[30 秒 Attempt 时限的公共 Wait、原生失败与原盘终态](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-attempt-deadline-r1.json)

R2 使用 `1167a10f`。在没有发起公开停止请求的情况下，30 秒绝对 BOOTTIME
时限到期。两份原 supervisor 终态一致，均记录 `child_exit`、实际 SIGKILL 和子进程
已回收。公开 Wait 返回 Stopped、captured 和 SIGKILL。应用就绪的 163 字节 stdout
得以保留，输出状态为 `unsealed`。Delete 随后遇到 R17 相同的原 PID1 身份校验错误。
原生和 driver 均退出 1，缺少删除后资源缺席的回执。宿主确认 QEMU 和十个辅助容器
均退出 0，原锁释放。七次资源读回的内存峰值为 1,111,089,152 字节，任务数峰值 35，
OOM 为 0。[R2 的原进程终态、公开 Wait、日志与 Delete 失败](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-attempt-deadline-r2.json)

R3 在 `873ede729368d55840658ffc033874cc2b6fab43` 的独立受限 KVM 中通过。原 supervisor
在同一 boot 的 `CLOCK_BOOTTIME` 上记录起点 224,633,834,584 ns、到期点
254,633,834,584 ns、后代回收完成点 254,638,881,981 ns。公开 Wait 返回后，actor 读取原 supervisor 的终态，来宾在校验前后分别保存
同一次观察。两份原件逐字节相同，记录 `child_exit`、实际 SIGKILL 和 `children_reaped=true`。
本轮未发出公开停止或终止信号请求。公开 Wait 返回 `satisfied=true`，进程结果为
`captured/SIGKILL`，时限状态为 `reached`。公开日志保留 stdout 163 字节、stderr
0 字节，编码 spool 共 1,243 字节，完成状态为 `unsealed`。原 actor 确认创建态的 11 项
原始资源都在场，公开 Delete 成功后逐项确认缺席，Sandbox 收尾完成。

来宾为 1 vCPU、1,024 MiB。QEMU 的宿主硬上限为 1 CPU、1,536 MiB 内存、零 swap 和
128 个任务，底层盘双向各限 10 MiB/s、256 IOPS。七次宿主读回中内存峰值
1,118,572,544 字节，任务峰值 37，OOM 为 0。原生测试与驱动均退出 0，QEMU
与十个辅助容器亦全部退出 0，原锁经重取后释放。18 件正式原件和 SHA-256 清单
保存在 `public-executor-deadline/r3/`。[R3 公开 Wait、原 supervisor、输出与回收原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-attempt-deadline-r3.json)

### 公开 OCI Executor 的首个慢消费者命令

`4bc3e36c` 在独立受限 VM 运行 `TestNativePublicExecutorStream`。公开 Start 返回
Running，应用返回了原身份，11 项已接管的资源均确认存在。首个固定命令 `paused-reader`
返回 `start_unknown`，原应用诊断为 `tree requires observed non-pipe core_pattern`。
这次归档未保存来宾该设置的原始字节，慢消费者的输出、取消、Wait 和 Delete 也尚未取得。
后续涉及命令树的专用来宾输入在 guest 内记录该设置的原值、写入及前后读回。

原生与 driver 退出 1。QEMU 和十个辅助容器均退出 0。七次宿主采样中内存峰值为
1,107,759,104 字节，任务数峰值为 43，OOM 为 0。
[公开启动、原命令错误与宿主上限](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-r1.json)

R2 在 `9865a8b0` 的独立来宾中将原 apport 管道配置改为五字节的 `core\n`。
原生用例前后的读回逐字相同。公开 Create、Start、应用就绪和 11 项原资源核验完成后，
应用收到序号 1 的固定命令 `paused-reader`。原操作回复摘录记录了
`start_unknown`、命令状态 `unknown` 和 `operation not permitted`。
关机盘中该命令目录只包含空的 `output.jsonl`。同一来宾的测试时间窗中，
内核审计记录了该进程名和 PID 的三次 AppArmor 拒绝，分别为文件打开和两条
ptrace 访问检查。命令回复没有标明具体系统调用，原件也未将该错误关联到其中
某一条审计记录。用例在 `command-stream` 阶段退出 1，尚未执行慢消费者的输出、
取消及后续生命周期检查。
[R2 原始字节、命令回复摘录及宿主闭场](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-r2.json)

R3 在 `17494cfd` 上再次运行同一门。公开 Create 和 Start 完成，原应用就绪，
受信控制器在创建后及 Running 时确认相同的 11 项资源。客户端读取第一页的一帧，
放行生产者，然后暂停输出分页。序号 3 的取消回复记录 `paused-reader` 仍在运行，
stdout 已读取 1,048,582 字节，保留 11,850 字节；stderr 已读取 1,048,576 字节，
全部丢弃。应用返回 `cancel_pending` 和 `runtime cancellation outcome unknown`。
用例只保留该回复的前 500 字节，取消内部错误的字段在摘录范围之外。
关机盘上的原始命令 spool 恰好为 16,384 字节，记录两帧 stdout，分别为 6 和
11,844 字节。两帧的 owner、cursor、内容和 SHA-256 均已独立复核。原工作日志没有记录
取消内部错误。用例于 16.78 秒时退出 1，取消重放、命令终态、续读和公开 Delete 均待验证。
QEMU 与十个辅助容器均退出 0。七次宿主读回记录到内存峰值 1,109,434,368 字节、
38 个任务，OOM 为 0。
[R3 原命令字节计数、执行阶段及宿主读回](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-r3.json)

### 公开 OCI Executor I/O R1 的双盘预检

`70a77945669ccd94007a0bd31f9dc7543bd1386a` 在无 Workspace 的双盘来宾运行
`TestNativePublicExecutorIO`。两块 256 MiB 数据盘分别为 `vdb`（253:16）、
`vdc`（253:32）。两个 ext4 分区均挂载成功。原命令在 `/dev/vdb1` 的
`/m5e` 上使用 `rw,nosuid,nodev,exec`，内核读回的超级块选项只有 `rw`。
`/dev/vdc1` 的 `/m5q` 显式请求项目配额和 `dax=never`，内核读回
`rw,prjquota,dax=never`。

原生测试在 `io-disk-preflight` 退出 1，stdout 记录
`capture original guest disks I/O binding requires explicit ext4 dax=never`。
来宾保留了两条挂载命令、状态和 mountinfo，原生 `io-disks.json` 尚未写入。
测试停在 OCI 布局、actor 与 daemon 启动之前。本轮未覆盖公开 Create、Start
及停止删除，也未覆盖六个 I/O 来源的映射、Attempt cgroup 在运行中及重开后的
`io.max` 和 swap 读回、删除后两次缺席核对。

来宾正常关机，宿主 driver 保留退出码 1。独立审计核对了五个镜像文件描述符及三个
qcow2 镜像。原 QEMU 与 15 个辅助容器均以 0 退出，原锁已重新取得并释放，活动
runner 数为 0。九件结果保存在
`~/Documents/mydocker-acceptance/m5-20261201/public-executor-io/r1/`，来宾原包
SHA-256 为 `1dc10096db2cf4cdeebc53d31ebcabd571a2080fac67713964a53f4dce4a888f`。
[双盘挂载原件、失败阶段和闭场记录](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-io-r1.json)

R2 在 `873ede72` 通过原双盘预检。`vdb1` 的 `/m5e` 读回 `rw,dax=never`，
`vdc1` 的 `/m5q` 读回 `rw,prjquota,dax=never`。OCI 导入和 Sandbox 创建成功。
公开 Container Create 留在 `bundle_prepare/pending`。原 actor 的第 29 条记录保留了
PID1 的诊断 `Executor static shim metadata differs`。关机后只读核对原 ext4 inode 14，
shim 为 root:root、`0500`、14,323,498 字节。启动校验要求其他用户执行位，
双盘夹具复制文件时丢失了该位。修正的夹具在原文件描述符上设置并读回 `0555`。

本轮原生和 driver 均退出 1；QEMU 及 15 个辅助容器正常退出。七次 QEMU 核验中，
内存峰值为 1,106,141,184 字节，任务数峰值为 44，OOM 为 0。整盘限额与所有辅助容器
的实际 cgroup 读数已随原件保存在 `resource-limits/public-executor-io/r2/`。
[R2 双盘、原 PID1 诊断、关机盘与资源记录](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-io-r2.json)

R3 在 `9865a8b0` 的同一来宾运行 `TestNativePublicExecutorIO`。普通盘承载
`executor`、`lower`、`runtime`、`spool`，项目配额盘承载 `upper`、`work`。
在 Create 完成、Running 和 Running 时重开 daemon 后，三份 FileStore 记录都保留
相同的 I/O intent、11 份基础收据和第 12 份 `io_admission` 收据。原 Attempt cgroup
对两块整盘分别读回每方向 1,048,576 B/s、64 IOPS，`memory.swap.max` 和
`memory.swap.current` 均为 0。没有 Workspace 或租约。

公开 Stop 成功，Wait 记录退出码 0。Delete 完成后，原 actor 逐一确认 11 项资源
缺席，独立 I/O 查询也读回原 cgroup 缺席。随后 Sandbox 删除成功，重开的 daemon
在发布 UDS 前遇到 `original actor resource attempt_cgroup presence differs`。
原生用例停在 `deleted-io-reopen`，缺少此次重开后的清空状态及 I/O cgroup 读回。
[R3 双盘、限额、退出和恢复失败原件](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-io-r3.json)

R4 在 `85ae337c` 通过了同一无 Workspace 场景。两块 256 MiB 数据盘分别承载与
R3 相同的六类来源。Create、Running 与运行中重开后的 FileStore 保留同一 I/O
intent 和同一组 12 份已接管收据。原 cgroup 的两行 `io.max` 对每块整盘分别为
每方向 1,048,576 B/s、64 IOPS，`memory.swap.max` 和 `memory.swap.current` 均为 0。

Wait 记录应用正常退出 0。公开 Delete 后，11 项基础资源和独立查询的原 I/O
cgroup 都确认缺席。Sandbox 删除后 daemon 再次重开，原 I/O cgroup 仍然缺席。
重开的 FileStore 保留 12 条与原 Create 收据匹配的 Attempt 释放记录及 6 条
Sandbox 释放记录。Sandbox、Attempt、Workspace 和挂载租约均为零，按设计保留
原 Executor 身份分配记录及历史操作。[R4 双盘、原收据与两次重开](../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-io-r4.json)

### 公开 OCI Executor 附带 Workspace 的双盘 I/O R1

`85ae337c` 在两块独立的 256 MiB 数据盘上运行 `TestNativePublicExecutorWorkspaceIO`。
来宾读回普通盘 `/m5e` 的 `dax=never` 和项目配额盘 `/m5q` 的
`prjquota,dax=never`。公开导入和 Sandbox 创建成功，Workspace 创建调用返回后，
Container Create 的原请求 `op-smoke-create` 收到内部错误。daemon 记录
`actor workspace-lease-ensure-pin failed: "workspace namespace has another host pin"`。
测试历时 11.02 秒，退出 1。

失败时，FileStore 中的 Create 仍在 `bundle_prepare`，结果为 `pending`。
actor 的第 18 条记录已保存原 quota 命名空间 pin 的回执，第 25 条为
`bundle-complete`。来宾包没有 Workspace pin 或挂载成功回执。后续七个来源的
I/O 准入、原 cgroup 上的四轴读回、应用读写、运行中重开、删除与退役均未到达。

关机后的只读盘记录显示，Workspace 为 Ready，租约为 rev2 `reserved`，`effects_started=true`，
仅有 pin intent。原 quota pin 和 Workspace pin intent 的目标均为设备 4、namespace
inode 4026532353。原 quota pin 的挂载 ID 为 329，Workspace pin 根的挂载 ID 为 157。
Create 记录中的 namespace、quota pin 和 bundle 三份回执均为 `adopted:false`。
宿主 7 次读回覆盖 QEMU，另有 15 个辅助进程的前后读回。原 QEMU 与辅助进程全部退出 0，
QEMU 内存峰值为 1,113,063,424 字节，任务峰值为 43，原锁已释放。
[R1 双盘、daemon 原错误与关机记录](../integration/rootful/reacceptance/evidence/2026-12-03-public-workspace-io-r1.json)

### 独立的公开 Workspace 源验收

`4b5ab1b1` 在同上限的新 KVM 运行 `TestNativePublicQuotaWorkspaceLifecycle`。
公开 API 创建了 Workspace，daemon 重启后读回同一对象，原 actor 核对了相同的 ext4
项目与数据源。随后 DeleteWorkspace、已回收项目的核对、原数据目录缺席和
GetWorkspace 返回 NotFound 均已执行。最后直接删除仍在运行的 Sandbox，公开 API
按契约返回 failed_precondition。本轮原生与 driver 各退出 1，正常关机和独立宿主
复核退出 0。该轮仅先行保存了 workspace-ready.json，另外两份结果当时排在
DeleteSandbox 之后。这轮保持失败分类。

`3736ccad` 将退休和删除记录提前到各自验证完成的位置，并显式调用 StopSandbox、
读回 Stopped、DeleteSandbox 和 GetSandbox。R1 的 11 件结果已独立保存于
`~/Documents/mydocker-acceptance/m5-20261201/public-workspace/r1/`。原始归档
SHA-256 为 `557fc7da768d94ef74e4b19d9d700b037248b44606d6de01f15bc67b2063600a`。

第二轮采用 `bac6377c96739ac409f98fbac28a68ba8233c9ce`，相对 R1 只修改
测试收尾和文档。全新来宾运行同一公开 Workspace 源场景，核对了创建、daemon
重启后原 actor 的数据源、删除后的配额项目退休、公开 NotFound，以及 Sandbox
停止与删除。创建、退休使用同一份 reservation，实际 project ID 为 50010。
来宾 native、宿主 driver 和独立审计均退出 0。原 QEMU 和 10 个辅助进程全部退出，
原锁已释放。该门覆盖稳定源，不含 Executor 附挂或应用写入。

原归档 SHA-256 为 `5bd891a3b078cab7b3b8aac7acbb206d747457eda85d81e0ccc4a8076f93b797`。
13 件结果位于 `~/Documents/mydocker-acceptance/m5-20261201/public-workspace/r2/`，
25 件冻结输入和源码 bundle 位于 `~/Documents/mydocker-acceptance/m5-20261201/public-workspace-inputs/r2/`。
[Workspace 原件索引](../integration/rootful/reacceptance/evidence/2026-12-01-public-workspace.json)

### 同 boot 的 daemon 进程崩溃

`203d3e92` 的 `TestRootfulM5OSCrashAcceptance` 首轮在同上限的新 KVM 执行。
第一个公开 Start 成功，等候两路日志前缀时首个 GET 返回 `unavailable`，夹具立即退出。
原始输出中 11 个已提交帧的校验和、前缀和 nonce 均吻合；没有足够证据把当次 503
归因于某一系统调用。首次 daemon 在清理时收到 SIGTERM 请求并正常退出，SIGKILL
次数为 0。最终 Sandbox 和 Attempt 各为 0。来宾测试和 driver 各退出 1；postflight、
归档、独立关闭审计均退出 0。QEMU 及 5 个辅助进程已退出，原独占锁已释放。

18 个结果文件及校验清单存于 `~/Documents/mydocker-acceptance/m5-20261201/oscrash/r1/`，
其中来宾原始归档 SHA-256 为 `b2a03f4d9630cfc7494bf124815ba0d48655896c533e55cf17bfbe55a4428677`。
`1b30ff73` 修正了前缀夹具。只有可重试且经过请求身份核验的 HTTP 503 才能重读相同的游标。
首次错误和拒绝次数保存在测试输出，重读有次数与时间上限。

2026-12-02，`1b30ff730eb9b8546191bc88704efdb6a1f70d43` 在另一台受限 Q35/KVM
运行同一测试。两个 Attempt 分别在读取原日志前缀时遇到 4 次和 8 次可重试拒绝，
随后均从原游标读全了前缀。两次 KILL 的 pidfd 与原 daemon 匹配，其真实退出均由 signal 9
证实。每次重启 daemon 后均复核原 Attempt 和原 Start operation，再释放探针。两个原
workload 均自然退出 23。第三个 daemon 优雅退出 0，最终公开删除成功，原进程、namespace
引用、cgroup、挂载和控制 socket 均已清理。保留的 3 个 owner 为历史。

原生测试用时 15.04 秒。来宾测试、postflight、归档、宿主 driver 与独立审计全部退出 0。
宿主 6 次核对实际硬限额，QEMU 内存峰值为 1,138,401,280 字节，任务数峰值为 39。
验收盘的实际整盘身份为 `259:4`，此次设备名为 `/dev/nvme1n1`。QEMU 和 5 个辅助进程均正常退出。
原始归档 SHA-256 为 `d329bd74e5846e6c3d9b30251c80de1a6672d731f9903d02c31be53ccbfd88b5`。
27 件结果保存在 `~/Documents/mydocker-acceptance/m5-20261201/oscrash/r2/`。
[同 boot 崩溃恢复结果](../integration/rootful/reacceptance/evidence/2026-12-02-daemon-oscrash.json)

### Attempt 日志完成的独立复验

2026-12-02，统一候选 `9ea90941533e1d53a3fc9c0a33460b7105d6dcd4` 在全新 Q35/KVM
运行 `mydocker/cmd/mydockerd.TestRootfulM5LogCompletionAcceptance`。四个子用例均通过。
五个 prepared-rootfs Attempt 均未配置输出配额。独立核验把八次 API 日志读回及十六份
stdout/stderr 原始文件，与十个原 owner 目录中的实际日志、启动记录和终态逐一匹配。

| 子用例 | 经原件核对的结果 |
| --- | --- |
| `binary_multiframe_exit_and_reopen` | 自然退出 23。stdout 为 196,625 字节，stderr 为 131,081 字节，共 12 帧。daemon 重开前后的字节、分页及完成证明相同。 |
| `zero_output_complete` | 自然退出 0。两路输出各 0 字节，物理日志含有效 footer，最终游标为空。 |
| `signal_descendant_drain` | 运行时已读到父、子、孙进程的 72 字节标记以及 8,193 字节 stderr，Wait 仍在等待，日志为 `unsealed`。SIGTERM 后 Wait 返回实际信号，日志完成并通过 footer 校验。 |
| `created_cancel_and_unknown_unsealed` | 创建后取消的 Attempt 保留空日志，没有 terminal 或 footer。另一个 Attempt 的程序缺失，原 Start 失败，终态为 `start_unknown`。86 字节诊断输出在 daemon 重开后相同，日志仍为 `unsealed`。 |

五份 schema 19 的 FileStore 共保留 31 个终态 operation。独立核验读取了六个公开 Wait、
四份原 terminal，逐帧复算了五份 `workload.log` 和其中三个 footer。公开删除后五份
FileStore 的资源库存均为空。来宾 test、postflight、归档、宿主 driver 和独立闭场核验
均退出 0。宿主六次复核资源硬限额，QEMU 内存峰值为 1,109,905,408 字节，任务数峰值
为 36。原来宾按相同 boot 身份正常关机，QEMU 与五个辅助容器退出，原独占锁已释放。

结果目录为 `~/Documents/mydocker-acceptance/m5-20261201/logs/r1/`，含 16 件原始结果及
SHA-256 清单。原始归档 SHA-256 为 `3af02a200a8365eb722d283744cb462db3fbdbd024a458025fd43afa43389e33`。
同级 `logs-inputs/r1/` 保存冻结输入，`logs-host-audit/r1/` 保存关机命令、宿主读数和
审计程序。独立核验列出归档内 70 件原件的相对路径及各自摘要。[日志验收索引](../integration/rootful/reacceptance/evidence/2026-12-02-log-completion.json)

### Attempt 输出配额的独立复验

2026-12-02，统一候选 `88562fa875590fe30559b384ce5b44ad8eec6736` 在一次性受限
Q35/KVM 运行 `mydocker/cmd/mydockerd.TestRootfulM5OutputQuotaAcceptance`。两个
prepared-rootfs Attempt 分别使用 131,072 字节的共享编码预算。独立核验比较了原
`workload.log`、活动期间取得的日志前缀、实际 child 终态及公开分页和完成响应。

| 子用例 | 写入 stdout / stderr（字节） | 保留 stdout / stderr（字节） | 丢弃 stdout / stderr（字节） | 最终日志和状态 |
| --- | ---: | ---: | ---: | --- |
| `binary_complete_and_stopped_reopen` | 8,193 / 4,097 | 8,193 / 4,097 | 0 / 0 | 14,678 字节，`final_complete` |
| `shared_quota_truncate_drain_and_stopped_reopen` | 8,388,608 / 8,388,608 | 65,168 / 0 | 8,323,440 / 8,388,608 | 68,168 字节，`final_truncated` |

超额场景在进程仍运行时返回 `truncated_unsealed`。进程继续写完两路输出并自然退出 23，
最终记录给出精确丢弃计数。正常场景也自然退出 23。两个 Attempt 达到 Stopped 后重开
daemon，分别读回相同的分页、字节和终态。公开删除后，原容器的 Wait 和两种配额日志读取
都返回 `not_found`，专用 cgroup、namespace 引用和活动进程通过清理核验。

来宾测试、postflight、归档、宿主 driver 和独立闭场核验均退出 0。宿主六次复核
硬限额，QEMU 内存峰值为 1,120,006,144 字节，任务数峰值为 40。来宾正常关机，
原 QEMU 与五个辅助容器均退出，独占锁已释放。16 件结果保存在
`~/Documents/mydocker-acceptance/m5-20261201/output/r1/`，原始归档 SHA-256 为
`1ae756b396f3cd841b00b889eb67707a6acbc08189bcada64fcb3c37429a609d`。独立核验列出
145 件归档成员的摘要。冻结输入和宿主关机、资源读数与核验程序分别存于同级
`output-inputs/r1/` 和 `output-host-audit/r1/`。[输出配额验收索引](../integration/rootful/reacceptance/evidence/2026-12-02-output-quota.json)


### 同一 boot 的两个 Running Attempt 在 daemon 重开后退出

`e786d47f87f0e61bfa6de59b708fed780f1e820b` 的 `TestRootfulM5ReconnectAcceptance` 在
一次性受限 KVM 内通过两个顺序场景。两次公开 Start 都成功。重开 daemon 实例后，
keeper、对应的 init 和 workload 均与重开前的进程身份一致，原 Start operation 和两路
日志前缀也一致。释放各自的固定探针后，两次 Wait 均记录自然退出码 23。
A 和 B 分别留下 17 帧和 16 帧，每个 Attempt 的 stdout 为 196,743 字节，stderr 为
196,640 字节。最终 11 个 operation 成功，自有活动资源清空，三份原 owner 历史保留。

原生、postflight、归档、宿主 driver 和独立核验均退出 0。独立核验逐项核对 81 份来宾
记录。六次限额读回中，QEMU 内存峰值 1,126,424,576 字节，任务数峰值 37。
原 QEMU 和五个镜像辅助进程均正常退出，原独占锁释放。16 件结果、23 件冻结输入和
53 件宿主记录各有单独的 SHA-256 清单。归档 SHA-256 为
`e55a60719e01c6c55dfddb646131af3940a52db4b47ce7653de0c8698e74eeb7`。
本次重开的是同一测试进程内的 daemon 实例。同 boot 的 OS 进程 SIGKILL 和真实来宾 reboot 各有独立记录。
[两次重开的进程、日志与资源核验索引](../integration/rootful/reacceptance/evidence/2026-12-03-prepared-reconnect.json)
