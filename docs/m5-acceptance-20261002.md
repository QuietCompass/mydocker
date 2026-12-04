# M5 验收续接：2026-10-02

用户本轮明确要求：**补齐全部 M5、完成整体验收后再推送**。本轮没有授权把组件通过
等同于 M5 完成；M6 和集群工作不在本轮范围。M5 仍为 In progress，尚未 push。

本记录接续 [9 月 28 日交接](m5-m6-handoff-20260928.md)，旧证据和失败记录保持原样。

## 当前源码与整合边界

- 主树 `/home/steven/Documents/mydocker` 保持 `mydocker-2.0` 和原 HEAD `1531ed4`。
  大量既有未提交修改仍保留；本轮修正了 `internal/engine/engine.go` 的 gofmt 格式。
- 主要开发树 `/home/steven/m5w/storage-20260908` 已按冻结哈希合入 Source inverse R4、
  完整 inverse storage graph 和 quiescence R2。36 个文件中 35 个 Go 文件逐字节采用
  复核原件，功能文档保留了并行修改。分支、HEAD 和 index 没有改变。
- 独立整合目录 `/home/steven/m5q/joint-20261002` 以 c13 `56d84ba` 为父，保留主树
  独有的 8 个 watch Go 文件，并补回它们在路由、capability 和 quota 查询中的依赖。
  仅复制独有文件会使 `/v1/events/watch` 返回 404；这次失败及修复均保留在证据中。
  该目录是待完成的候选，不是已验收的 release，也未覆盖主工作树。
- inverse quiescence 的作者树为 `/home/steven/m5q/riq13`；删除协调器作者树为
  `/home/steven/m5q/rc13`。未完成或未经独立审查的代码不自动进入主树。

## 已完成的核验

Source R4 在新的只读记录中再次核对了全部 1031 个输入和 18 个作者文件，均未变化。
历史 ordinary/race 各 260 个顶层、997 个含子测试，fail/skip 均为 0。
原 `git diff --no-index --check` exit 1、空输出保留；独立小夹具确认该组合会对无空白
错误的文件差异返回 1，不能擅自把原命令改记为 0。

| 记录 | SHA-256 |
| --- | --- |
| Source R4 readback summary | `7b722eb3eab1315635c6a7443c2c1d6554ff0aa85a4f096f71049d616fa83cdb` |
| Source R4 76 项 manifest | `245f227c22487a27fbec8d7460580ca73f4870e1a01b1104b3368fc1c179f9ea` |

证据根为 `/home/steven/m5q/acceptance-20261002/`，其中：

- `baseline-main/` 保存原主树的命令、原始输出、环境问题和 before/after 文件清单。
- `source-r4-readback/` 保存 Source R4 的新只读复核，不改 9 月 28 日原件。
- `frozen-integration/` 保存三组冻结文件的逐文件条件合并及编译/vet 结果。
- `integration/` 保存联合候选、watch 整合失败/修复及相关验证。
- `inverse-quiescence/` 保存 inverse 引用观察器的作者源码、测试和依赖原件。

## 普通门与环境限制

主树 `go vet ./...` exit 0；`go test -count=1 ./...` exit 1。6 个包的 79 个顶层失败
均指向原 `/home/steven/Documents` 的 0775 祖先权限，189 条诊断均属这一类。
FileStore 的拒绝是其既有安全契约；没有修改用户目录权限或放宽校验。

权限合规的联合候选首轮全仓 ordinary 仅发现遗漏 watch 接线导致的 daemon/server
失败，其他包通过。补回主树的完整相关实现后，API/daemon/server/client 四包测试
exit 0；inverse/quiescence 的独立定向测试 exit 0。随后全仓 race 的 39 个包通过
（exit 0），完整 rootful tag 空集编译、独立 testdata 夹具和全仓 vet 均 exit 0。
1067 个固定输入在检查期间未变；summary SHA-256 为
`a66b4f616679bed5115d83d47442796d383c9cb1e647f014ec42d35dc915eb78`。
该轮不包含后续删除协调器、active 库存和 OS crash 新增场景。

宿主普通检查使用 Go `1.27.1-X:nodwarf5`、Linux `7.2.7-arch1-1`；专用 VM 仍使用
固定 Go 1.22.2 和 Ubuntu Linux `6.8.0-138-generic`。测试耗时不作为性能数据。

## AppArmor R6：真实失败，已关机封存

全新一次性 KVM run 为 `apparmor-ec-native-r6-20261002`，候选为
`7ee94da69f97f97d450907760130e4fdaf31ffdb`。UUID
`f4ded14c-fd28-4016-aba6-922cb5a1d8ff`，boot
`b49f33e9-191c-4c08-95ec-199248f509b5`。

只读身份/服务/664 包基线、固定 24 包离线事务、候选构建和四角色静态编译均通过。
唯一 native 执行 exit 1：已成功读回实际 ABI `v7\n`，但 direct-stack 的首次 launcher
exec 返回 permission denied。实际 mountinfo 明确 `/run` 为 noexec，足以解释该失败；
不能把未执行的后续场景写为通过。另在代码审查中发现 bin 的 0755 创建会被 0077
umask 收紧；它是尚未走到的后续风险，不冒充本次实际失败原因。

raw archive、正常 poweroff、runner 停止、disk chain/check 和 base 哈希复核已完成。
三个 action flags 已关闭；没有在同 VM 修补重跑。后置 environment 检查因保留实验
profiles 而失败关闭，kernel journal 因脚本随后停止而未采集，此缺失保留。

| 记录 | SHA-256 |
| --- | --- |
| R6 failed-summary | `2760a95e0724a811bb2dca0fa8071548352b516ed5df8ed476ea739d4f8bcc67` |
| R6 541 项 FAILED-MANIFEST | `291fa7be47b3395878857bee9ca9f3d8b2509202c1af983c32d2459e7b0eb0f7` |

原件位于 `/home/steven/m5q/apparmor-ec-native-r6-20261002/`。下一轮必须采用修复后
独立候选及新 UUID/boot/child；不 remount 普通宿主或来宾的系统 `/run` 来绕过问题。

## 后续组件与实际阻断

删除协调器已完成内层协议实现，普通 223 顶层/978 含子测试、定向 race 34/196 均通过，
相关 vet/gofmt/diff 通过。它在原 publication gate 和一次 Store View 内验证正常 Delete，
先 Fence，再只移除目标强身份 init，完整排空引用后调用真实 source/consumer 逆序。
不在删除其他 owner 的资源后假装目标已 quiescent，也不开放公共 Start/Delete guard。
摘要 `fd157eb0311750e192c00445b37b18bd44c321cfbe1dd3a088a7630e1445478f`；
48 项 manifest `5db2f370dd0f3285fc37f3902340fb23df43771d548236cf69280c5b3ccdd8fd`。

真实类型编译暴露 `FileSnapshotter` 缺少运行期 `QuotaInventory`，红记录未删除。
后续通过原实例 lifecycle 写锁与原 root FD 的只读扫描补齐，不重新 flock、不复制 mutex，
并在返回前复核完整原件/目录。Snapshot 普通 266/1023、定向 race 6/26 通过，真实类型
组合编译转绿，root 在联合树独立运行 cleanup/active 定向测试 exit 0。
摘要 `66f4eb83eb1f9bf04d387d873bd4fb0c51338578e84ce3b43caf23b6886947d8`；
35 项 manifest `1b61d5bc36efc61adf48ac66904f382c85b51719ef1c6d34ab2543d9a50053b0`。
上述两片已按冻结哈希进入 WIP 与联合树。双 owner mixed inverse 正例和 typed retirement 基础已独立复核；
生产 Delete/recovery 与删除后的新 launch 正在接线，原件缺失不得用删除后的摘要自证。

AppArmor R7 使用 `/opt` 与显式模式修复候选 `6fbf6cb`，却在新 guard 请求 mountinfo 时
以 `invalid bounded evidence reader` 失败：调用上限 16 MiB 超过既有 reader 的 8 MiB。
实际失败发生在创建实验根、加载 profile 和执行 launcher 前；没有原生场景 PASS。
R7 已正常关机并封存，完整 kernel journal 保留；summary
`8bdb7666c90f1480c7bcb236f341b8f9ca62c31ce8bffb96ba43daddec0b2497`，527 项 manifest
`24863e078cabd37176e30a875804f137b3ea054a7c8efc1c118866c74073ca4e`。
新候选 `f225174` 将 mountinfo 接到合法固定上限，并补齐真实只读 proc/FD 调用回归；
普通 114/467、夹具 race 21/167 通过。R8 的真实结果见下一节，不能以普通测试替代正式门。

## AppArmor R8 内核可行性验收

`f22517444255cf5327c65a1a4f405ea5e77be1f1` 在全新一次性 VM
`10a792c9-0ef8-4dd5-a4b8-93707da148ec`、boot
`3728d81a-89e1-4cfa-9f6e-89423f72d535` 上仅执行一次 native suite，exit 0。
五个场景 direct-stack、two-exec、parent-death、missing-exec、missing-profile 全通过；
12 份策略轨迹与 96 份原始归档均经完整 checker 联结验证。采集、正常关机、runner exit、
初末磁盘与 base 闭合均为 0，全部执行开关关闭。

冻结的最终 checker 首次 exit 1：其 expected milestone label 残留 R7 值，在检验 native
原件之前即拒绝。原件和冻结工具未修改；独立保存的一行严格字符串修正经 review、
普通反例及完整只读原件检查后 exit 0。修正版 SHA-256
`406bc885d673bca8f579b054e7feda5d9fca982a7d5c4f1b723ea0c897db6811`。
这属于 validator defect，不能隐藏成首次全绿。

原件 `/home/steven/m5q/apparmor-ec-native-r8-20261002/`：accepted-summary
`7d3113f336a9c40a62abb5aaac5db190b5c0ccc507d2efdac14f96d0d41c173b`，732 项
ACCEPTED-MANIFEST `f8bbf81554458c6715ce09f1d72f924a1aceaeaf2090066196b07a91cd59286b`，
root 独立 manifest check exit 0。修复的 9 文件已按旧 Go 哈希和明确文档增量合入
WIP/联合树，联合夹具普通测试 exit 0；首次整体文档 patch 因其他增量已追加而 check
失败，尚未修改文件，随后保留内容并按追加段落合并。

另发现旧 host 摘要将 `-tags=rootful` 错列为 rootful 编译，实际 build tag 为
`mydocker_rootful`，不能沿用该分类；guest 原构建使用正确 tag，native 结果不受影响。
host 正确 tag 的更正附录已完成：实际 `mydocker_rootful` 相关包/全仓空集编译和 vet 均 exit 0，
未执行宿主特权测试体；原记录保留。附录 summary
`72a3f7f1c6be0f45f9f4ceb34f833be7173f80df046fe74b05dec6f30241696d`，manifest
`5eb2073d0ef9c7462fc3ad957a6dda2f650b49f39c55c98b4189dc0fcfa5f60f`，独立校验 exit 0。

此结果仅验证固定内核实验的 E/C 机制可行性，生产 Executor 接线、敌对 workload
安全、M5 总体完成与性能资格仍为 false。R6/R7 的失败记录保持独立。

双 owner mixed inverse 的完整 Store/launch 正例与缺失反例已审读并合入 WIP/联合树，
联合定向测试 exit 0。typed retirement 基础的 26 文件已按冻结哈希合入：完整原件、
精确释放顺序、强进程身份与 cgroup 根/父目录身份共同约束历史复用。真实 64 MiB
FileStore 容量拒绝后，内存、磁盘与重开原件保持不变。最终父目录增量普通 7/38、
定向 race、slim vet exit 0；联合 peer 普通 18/92 exit 0。两次全 slim race 的 10 分钟
超时失败仍保留，不声明最终全包 race 通过。摘要
`b822e8227d04175fc2ea08c8b1b80c3a2bcec2024d391418235f3b815be92e31`，manifest
`cd7218b32575cd99ac30f6dd59aa446472b89d682ef4e78e3e24ea669dfc46f7`。
这些基础测试不代替真实删除后新 launch 和恢复的完整门。

## OS daemon SIGKILL 场景（指定 revision 原生通过）

新增独立生产 daemon 进程场景，使用 clone-time pidfd 施加 SIGKILL，并核对实际 Wait
与退出事实；重启原 state 后，两个顺序 Attempt 均须保持原身份、Start operation、输出
和自然 exit 23。失败清理独立复核发现“已经发出 KILL 后超时却改用 TERM”会遗留 owner，
已改为沿原请求完成 Wait，再以新 deadline 重启并通过公共 API 清理，保留全部错误。
普通惰性子进程测试覆盖该前缀，不执行 namespace/mount/cgroup。

候选 `/home/steven/m5q/oscrash-20261002`，本地 commit
`dbea25d1203b632b01717ba66e257c9dd8974c86`，1069 个固定源码输入。普通 cmd 包
93/300、tagged 定向 race 5/21，vet、全 rootful tag 空集编译和 57 个具名函数注释检查
均通过；后续 native 结果如下。4 个 Go 与 3 个文档已按父哈希合入 WIP 和联合树。
摘要 `1955fc86a76c8f11964e65f26e853d376e1e8645be9ec579ef801e1b464241fe`；53 项 manifest
`1e2c4f3e998233b838db78d585fa8f3c51137ac43f9dca1b64837ed5527815c7`。
首次注释工具输入格式错误的失败也保留；修正输入后的独立记录通过。
R1 的正式执行因 SSH key 模式 0670 被拒，未运行 native；已正常关机并保存失败原件。
R2 使用独立 0600 key 副本及全新 VM `cc5433ae-38ff-4131-9c86-d73e7295180b`，boot
`acaad4c4-dc01-4f51-9ca1-f5c35e96d82d`，run `m5-oscrash-r2-dbea25d-20261002`。
唯一 native 执行包含两个顺序 Attempt，全部通过、无 skip；daemon Wait 为 signal 9、
signal 9、exit 0，两个原 workload 均自然 exit 23，最终 API 清理和正常关机通过。

冻结 checker 首次因仍期待旧 same-process 标记而 exit 1。独立一行修正仅匹配源码实际
OS-SIGKILL 标记，经 32 项合同反例及完整原件只读验证后通过；旧失败与原工具未改写。
最终 `/home/steven/m5q/daemon-oscrash-r2-20261002/accepted-summary.json` SHA-256
为 `cd5248830e2e786a3c6e6306c4385036f3bde09f3597d14c76d45ca139973051`；583 项
ACCEPTED-MANIFEST 为 `ea51c25a7c03f2887a52ef80e72279e436ac6c3a5145f2e4217a2358a9513eec`，
root 独立逐项校验 exit 0。此结果只覆盖同 boot 运行中 OS daemon crash，不能替代
reboot、setup/persistence/shim crash、storage quota、stress 或整个 M5。

## 生产 I/O 接线（尚待原生验收）

管理员启用后，API 的四轴 I/O limits 绑定所有经过双轮身份验证的受管物理设备，
以完整 `io.max` 读回和类型化 receipt 约束创建、重试、恢复与删除；关闭时显式拒绝
带 I/O 限额的请求，nil 保持旧语义。FileStore wrapper17/payload16、bundle8 的版本边界
与旧版本注入拒绝已验证。43 个 Go 文件和两份功能文档已进入 WIP/联合候选。
普通 11 包 884/2900、定向 race 25/98、vet 与联合定向复核均 exit 0；最初版本词汇及
测试 nil 访问失败已保留。摘要
`4a0f7f99e60fd0a865a2db1b52c90f137b485c2e45db4ace90fed5a1ef62dd9d`，97 项 manifest
`020558aa63b4825b0d29152f8afe0c4da05fc6d43006eb5a4aed59f644a47f8b`。
双数据盘、真实 reboot、Stopped 状态重开与清理的专用 VM 门正在准备；没有吞吐结论。

续验保留两次失败：R2 在 SSH pin 阶段因工具错误处理 ssh-keyscan banner 被拒，未执行
guest/native；正常停机和三盘/base 闭合通过。修复后 fresh R3 的 pin、离线 Go 1.22.2
构建及 prepare 均通过，1110 个源码输入保持一致。首次 native 因夹具 `/mip/pins` 落在
prepared-rootfs 的允许根 `/mip` 内，被生产配置校验拒绝，未启动 workload；native 和
checker 均 exit 1。正常关机、三盘检查、backing chain 与 base/archive 哈希均通过。
440 项失败 manifest 位于 `/home/steven/m5q/io-production-20261002-r3/evidence/`，SHA-256
`9780751d53b92313996bf8dea8f191018c12f1bd68e27aa1222ab3a8232c91cd`。后续夹具将 pin
元数据移到独立 OS ext4 private bind，并先用完整实际 argv 验证所有目录交叉约束；不
放松生产隔离校验，不在失败 VM 重跑，也不将预检成功写成 I/O 原生通过。

## Runtime Delete 与后续 Create 整合（普通测试范围）

Delete/Remove 的 28 文件增量已进入 WIP 和联合树：实际生命周期持有 publication gate，
各外部清理与 Store checkpoint 分离，只允许当前 Delete 的规范进度前缀；丢失响应后
通过原件复核恢复。未完成或身份不符的其他 owner 仍会阻塞。定向 slim race 20 个顶层、
73 个含子测试，adapter race 233/890，context 修正后定向普通 22/25，均 exit 0；早先
两次完整 slim race 超时原件继续保留。最终摘要 SHA-256
`99776cb8e907ca76e496eb04b7a09e32a61255b9383a971583db96fbfcc4383f`。

后续 Create 的 R2 为 22 文件（21 Go、1 文档）。它保留完成退役的原 Store/native/storage
历史，仅凭强进程退出与原 cgroup 锚定缺席排除旧 mount；当前未完成 Create 只允许其
精确前缀。已有 process/namespace/bundle/rootfs receipt 必须与完整原件及实际观察相符。
R1 曾因当前 owner 的后缀 receipt 核对不全未获接受；R2 已补齐并复核，旧失败不删除。
普通 slim/isolation/state 488/1922、定向 race 9/53、vet、gofmt、注释检查均 exit 0；
1126 个输入未变化。R2 manifest SHA-256
`21748c13165beec004c6ef16eb892d22b2d8eadab2b497c4dd13c586b4a386b5`。

两片整合的两个冲突点已同时保留 private launch scope 和 exact Delete binding，并拒绝
两者同时存在。联合定向测试 15/68、五包 vet exit 0；此前 Delete 整合定向 7/23 exit 0。
这些结果尚不覆盖实际 guarded Start、跨 boot、公开配额配置、Workspace 或完整 M5。

## 外部 Executor PTY 与后台命令（普通测试范围）

协议 v2 增加真实控制终端、canonical VEOF、resize/readback/SIGWINCH、clone-time
pidfd 的 direct-child signal，以及一个 foreground/最多三个 active command 的有界
后台准入。控制请求独立 sequence/fingerprint，Unknown 不重放；Wait 与实际输出 EOF
结束后才发布终态。独立复核发现 Wait 失败时 nil ProcessState 可能 panic，已修复并以
真实失败 Wait 和管道 drain 场景验证；HTTP 断线仍不取消 workload。

10 个文件已按父哈希合入 WIP/联合树。普通和 race 各 20 个测试全部通过，vet、实际
rootful tag 空集编译、静态构建、gofmt 和具名函数注释检查 exit 0，联合普通复验 exit 0。
摘要 `5fe86365218284f4faffba35a58f6012f6f3466d0f796558061c6694afc7c8f8`；53 项
manifest `607191ef5d5593342c44d6f6fd34d5f2bd73656f47816a69cbcd4ea053d8454b`。

此片未通过原生组合门：private-devpts 需要 image-backed Attempt，而旧 pipe 场景是
prepared-rootfs；restricted-v1 拒绝 pidfd_send_signal，仍须独立 Executor policy。
命令树 cancel/deadline、Executor crash 和 E/C 安全不是上述测试的完成声明。

## 尚未闭合

完整 M5 仍需要 runtime rootfs 删除/新启动/恢复的生产整合、storage/Workspace quota
和跨 boot 身份恢复、I/O 原生门、Executor/command 安全与交互组合，以及剩余 crash、
reboot、fault、持续 stress 和最终资源清理门。组件级通过不能替代最终组合验收。

只有同一最终候选完成 M5 正确性与可靠性验收后才提交并推送。下一 milestone 为 M6，
本轮不自动开始 benchmark、profiling、优化或集群开发。
