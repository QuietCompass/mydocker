# mydocker 2.0：单节点容器运行时与执行引擎

mydocker 2.0 计划实现为一个仅支持 Linux、以 rootful 模式运行的**单节点容器执行引擎**
（Node-local Container Execution Engine）。它是容器化 workload 的节点执行面：给定镜像
digest、命令、资源限制和网络配置，负责在一台 Linux 节点上准备 rootfs、创建 Sandbox、
执行并监督进程、维护状态、处理失败、恢复 daemon、清理资源，并以可复现方式度量结果。

**mydocker 2.0 的完整目标只消费 OCI 镜像，不负责构建镜像。** M4A 已实现
`OCI Image Layout -> verified content -> immutable unpacked chain`；M4B 已把该链路接到
每 Attempt 独享的 snapshot、单一 OverlayFS rootfs 和带版本 bundle，并允许
`CreateContainer` 在镜像 digest 与 M3 prepared-rootfs ID 之间恰选其一。项目不实现
Dockerfile 构建、`docker commit`、镜像 push 或 registry server。未来的 mycluster 是独立的
Distributed Workload Control Plane（分布式工作负载控制面），负责跨节点的放置、期望
状态调谐和故障恢复；mydocker 不承担这些全局控制面职责。

## 当前状态

当前候选 `3d1961e0` 在卸载 overlay 前增加了对 Workspace 原始归还记录的复核。同版 16 项正式场景、独立百轮堆诊断均已通过。双 Sandbox 补验中，删除相邻 Sandbox 后，公开 Wait 曾将仍存活的原命令标成 `unknown`。M5 仍待该项修复及同版复验。[本轮结果及专用节点的信任边界](docs/m5-final-3d1961e.md)

**冻结版本 `327915b9` 的单节点监督与可靠性已验收。** 16 项正式场景全部通过，包括故障恢复、Workspace、PTY 与时限、100 次生命周期和一小时慢读；另一次百轮压测核实了 Go 堆和持久历史的增长与释放。隔离结论适用于报告列出的专用节点和受管工作负载。未知仓库及模型代码的整套准入仍开放，M5 总体为 **In progress**。 [本版验收报告与原件](docs/m5-final-327915b.md)

上一候选 `b652ce0e` 修复了 Stop 已落盘、客户端丢失响应后的 OOM 终态恢复。其 12 项独立通过记录保留在[上一版验收](docs/m5-final-b652ce0.md)。

专用节点可通过 `mydockerd` 的 catalog、actor 配置和摘要连接已启动的外部
Executor actor；应用 spool 由 catalog 显式批准。公开 OCI Executor 的首轮
原生运行发现 AppArmor 解析器依赖清单不匹配。修复后，actor、daemon、OCI 导入和
Sandbox 创建通过。修复空 AppArmor namespace 检查和控制管道的写入期限后，
`9be33be6` 已取得原始 PID1 握手回执，并完成快照准备和 OverlayFS 挂载。
修正 autofs 挂载的跨 PID 观察后，`1d2528ea` 成功生成 bundle 和 rootfs 元数据。
`77508f12` 首次在受限 KVM 中通过公开 OCI Executor 的完整生命周期。Create 时核对的
11 项原始资源在 Delete 后全部确认缺席。Start 后公开 Logs 读到应用就绪消息，
SIGTERM 后 Wait 返回退出码 0。Sandbox 的停止、删除和专用 cgroup 检查均通过。
后续候选 `3302a04e` 删除时未能确认原 PID1 身份。修复后，`4bc3e36c`
在 R18 再次走通完整流程。公开 Wait 捕获退出码 0，Delete 成功，11 项资源均确认缺席。
稳定配额 Workspace 的公共创建、重连、删除和项目退休已在 `bac6377c` 的专用 KVM 通过。
在 `3ee8e280` 真实重启来宾后，已退役 Attempt 的历史与公开 Start 重放均通过。
`10fab2bb` 在另一次真实重启后拒认运行中 Attempt 的三个旧进程句柄，原终态缺席时保留身份未知状态，并拒绝删除。
`1b30ff73` 的同 boot daemon 崩溃门也已通过。两次 SIGKILL 后重开 daemon，两个原 Attempt 均自然退出 23。
带可写 Workspace 的公开 OCI Attempt 在运行中经历了同一虚拟机的真实重启。新内核拒认四个旧进程句柄，原 daemon 在开放管理接口前拒绝接管。两次启动读回同一份 70 字节文件，原租约和所有权记录保留供诊断。[活动 Workspace 跨重启原件](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-workspace-crossboot-r3.json)
在 `18849f4b` 的 prepared-rootfs 场景中，原监督进程和子进程退出后，keeper 继续运行。重开 daemon 后，公开 Wait 保留未知身份，Delete 被拒，13 份原收据完整保留。[监督进程故障验收](integration/rootful/reacceptance/evidence/2026-12-03-prepared-supervisor-loss-r2.json)
`e786d47f` 的独立重开门通过，两个顺序 prepared-rootfs Attempt 均保留原进程身份和完整日志后自然退出。
`9ea9094` 的日志收尾验收通过四个场景。二进制输出与空输出均有可验证的结束记录，创建后取消和未能启动的程序保留未封口状态。
`88562fa8` 的 128 KiB 共享输出配额在两种负载下通过。超额场景实际写出 16 MiB，物理日志为 68,168 字节，重开后保留量与丢弃计数一致。
公开 OCI 的 30 秒 Attempt 时限在 `873ede72` 上通过。原 supervisor 与公开 Wait 均记录
SIGKILL，163 字节 stdout 保留为未封口，Delete 后十一项原始资源全部确认缺席。[R3 原件索引](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-attempt-deadline-r3.json)
公开 OOM 在 `72aaff6b` 的 128 MiB Attempt 中取得原进程的 SIGKILL 和内核 OOM kill 计数。公开 Wait 返回 `oom=true`，删除后 11 项资源均确认缺席。来宾测试退出 0，原驱动因存储与公开响应的版本字段比较错误退出 1，同包更正审计退出 0。[OOM R2 原件](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-oom-r2.json)

在 `9865a8b0` 上，公开 OCI Executor 的同 boot daemon 重连已通过。重开前后的应用、进程和 11 项收据一致，Stop 后 Wait 捕获退出码 0，Delete 后 11 项均确认缺席。[重连 R4 记录](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-reconnect-r4.json)

同一版本的独立崩溃验收用原 pidfd 向 daemon 发送 SIGKILL。替代 daemon 恢复了同一应用和 11 份收据，公开 Wait 捕获退出码 0，随后完成清理。[公开 OCI 崩溃验收](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-oscrash-r1.json)

无 Workspace 的双盘 I/O 在 `85ae337c` 通过。两盘各自的读写带宽和 IOPS 限额在 Running 重连后保持一致。删除 Sandbox 后再次重开，12 条释放记录均匹配原收据。[双盘 I/O 原件](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-io-r4.json) · [Executor 接线和所有权约定](docs/features/external-executor-runtime-abi.md)

带 Workspace 的双盘 I/O 在 `06d4272b` 完整通过。创建、运行及 daemon 重开后三次读回七类来源和两盘的四项限额。卸载后仍读到同一份 70 字节文件，租约释放、原 cgroup 缺席、12 项资源的释放记录与 Workspace 配额项目回收均已核实。R5 在原 init 退出后中断的记录已保留。[R6 通过原件](integration/rootful/reacceptance/evidence/2026-12-03-public-workspace-io-r6.json) · [R5 失败原件](integration/rootful/reacceptance/evidence/2026-12-03-public-workspace-io-r5.json)
同一候选的两次独立 Attempt 也通过了读写转只读验收。第一次原子替换文件，第二次从同一 Workspace 读回新文件；两个 Attempt 各自的 11 项资源都已回收。来宾通过，修正配额诊断字段读法后，同包复核通过，原校验器的失败记录已保留。[跨 Attempt 原件](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-workspace-retry-r1.json)

`e4971b87` 已通过单个公开 OCI 命令的慢读、取消及重放验收。分流输出超过 2 MiB，原 spool 恰为 16 KiB，按游标重连读回的字节一致。原 Wait 记录 SIGKILL，删除后 11 项资源均已核实缺席。八轮重复慢读也已通过。17 个检查点显示，各轮清理后 spool 归零，Executor 和包装进程的文件描述符数分别回到 7 和 62。[八轮原件](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-stress-r6.json) · [慢消费者原件](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-stream-r6.json)

同一候选的公开交互验收通过。前台 PTY 从 24×80 调整到 41×93，原尺寸读回与重放一致，前台退出码为 23。后台 pipe 命令持续到公开 Stop，清理后 11 项原资源全部缺席。[交互原件](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-interactive-r4.json)

公开命令的 5 秒时限在 `e4971b87` 上通过。到期命令由原 Wait 捕获 SIGKILL，同一 Executor 中另一条命令读入一个字节后自然退出 37。期间 Attempt 保持 Running，后续公开 Stop 和 Delete 通过。[命令时限原件](integration/rootful/reacceptance/evidence/2026-12-03-public-executor-command-deadline-r4.json)

2026-10-23 源码丢失后的恢复与本轮验收状态见
[M5 重新验收记录](docs/m5-reacceptance-20261023.md)。2026-10-29 已复核 R6 同一冻结
候选的十组既有原生套件全部通过，另完成独立 I/O 设备观察门；当时公开 storage/I/O 接线、
Executor 安全与完整恢复组合尚未完成，完整 M5 仍未通过。
后续受限本地 VM 在 `1cd2a639` 完成 32 次顺序压力门，实际限额和正常关闭已复核；
原封存脚本的导入失败及只读校验恢复分别留档，不继承为完整 M5 通过。
配额分配器与 namespace pin 也已分别通过受限 fresh VM 的组件验收；前者验证真实
disk/inode EDQUOT 与原 project 退役，后者验证 init 退出后的原 pin 借用与冻结。
AppArmor R6 已通过收紧后的 22 项组件原生门：明确不支持 anonymous/abstract Unix
通信，保留 pipe/TCP 与独立 signal 规则；旧 R5 仍失败，外部 pathname socket 的 FD
传递边界尚未闭合。详见 [AppArmor 范围](docs/features/executor-apparmor.md#r5-暴露的-unix-peer-能力限制)。
Namespace Overlay R3 已通过修复后的组件原生门，原配额身份与 namespace 内目录
alias 对应正确；旧 R2 失败仍保留。执行器 R4 的 childless anchor 三项和固定 C
组件原生门均已通过，旧 R2/R3 的失败独立保留。
Childless quota 在 `cd723619` 的三台严格串行受限 VM 中通过正常清理、忙引用和
已删除但仍打开的文件占用配额三个组件门：正例完成真实配额退役，两个负例明确拒绝
提前回收，残留随 VM 正常关闭。该组件只覆盖源创建前受信 child 已退出的场景；
该轮未覆盖公开 storage/I/O 接线、常驻执行器完整命令树及跨 boot 引用回收。
合并候选 `4aa62d8` 的受限普通 R8 已完整通过：全仓 ordinary/race 各 8742 pass、
3 skip，vet、构建与 tagged 编译/纯测试通过；这不替代后续原生和完整 M5 验收。


2026-10-30 后续验收：固定命令树正例在 `c818d1f` 通过两个并行命令、后代回收、
EOF/原 FD 关闭和完整清理；固定 E/A/C quota 在 `c74b6eb` 完成真实 Retire，
原生与 retain 均 0，独立纠正外层身份/版本谓词后通过。后者原 driver 的失败记录
仍保留。公共双盘四轴 I/O 基本生命周期的 `8ebdd013` 原生结果已独立复核通过；
`68b3a136` 的 daemon-off 和 Stopped-reopen 两条终态路径也已独立复核通过；
前者保留原外层 typed outcome 校验失败，后者原生/清理/外层均 0。
A-loss R1 和修复后 `c6f8a3cd` 的 A+E-loss R3 已通过限定故障安全复核，保持
Unknown 和未闭合资源；原始四层非零退出保留，不能视为正常清理通过。
截至这轮十月验收，外部 Executor 公共准入、存储 actor 和完整恢复与压力组合仍待验证。

**M0 状态：仓库和文档初始化已达到 Verified。** 这并不代表未来任何 runtime
行为已经过验证。

**M1 状态：生命周期基础已达到 Verified。** 当前实现是纯 Go 的领域模型、状态机、
operation/event、rollback、事务状态边界和两阶段生命周期协调契约；Ready、Created、
Running、`running -> stopped` 及 metadata 删除都要求明确外部验证。启动前删除可依据
尚未运行这一已持久事实进入 `stopped/not_applicable`，但真正删除仍需确认资源不存在。

**M2 状态：Verified（M2 范围）。** 当前已有 rootful Linux
namespace/mount/rootfs 原语、cgroup v2 Sandbox/Attempt 父子层级、pidfd 强身份、
宿主机所有权 receipt/checkpoint/rollback 与窄 provider 契约。CPU period 固定为
`100000` µs，缺省 pids limit 为 `1024`；CPU/memory requests 不会写入
enforcement controllers。这些边界已通过纯单元测试、race detector、静态检查，以及
一次性 KVM 来宾机中的真实 namespace/mount/PID 1/cgroup v2/limits/OOM 验收。

**M3 状态：Verified（M3 精简 provider 范围）。** 已实现带版本的 HTTP/JSON over UDS 契约、
`pkg/client`、JSON CLI、持久 `FileStore`、engine、shim 协议与精简 provider、
operations/events/logs 查询、daemon 重启协调、终态观测及 kill deadline 后台恢复，
以及只调用公共 API 的 `mydocker-eval` 评测工具。纯 Go、临时文件系统、注入 provider
和公共 UDS 组合测试均已通过。

生产 `LinuxShimLauncher` 已组合持久 launch intent、cgroup-at-fork、pidfd、
namespace reattach、keeper/init bootstrap、作用时校验与控制协议；兼容宿主机上的
只读 preflight 和恢复会在 UDS 绑定前完成。2026-08-25，该生产组合在专用、一次性
Ubuntu 24.04 KVM 来宾机中通过了默认关闭的
[M3 rootful 一次性主机套件](integration/rootful/README.md)：真实验证
`network=none`、PID namespace 内 PID 1、prepared-rootfs pivot、日志与 exit 23；
验证 loopback、hostname/DNS、CPU/memory/pids controller 读回、daemon 关闭后重开与
经身份校验的 SIGTERM；并以 `memory.events.local` 和公共 outcome 双重确认 OOM。
套件结束后专用 cgroup root 无子 cgroup、无 member，工作根无残留 mount 或 shim 进程。
M3 的验收范围不包含 UID/GID、capability、`no_new_privs`、seccomp 或 LSM 执行配置；
没有显式 security 的 legacy root workload 与 init shim 同属宿主 user namespace，因而 shim 持有的跨-pivot descriptor
不能被当作抵御恶意 workload 的安全边界。M3 只能运行受信测试 workload，且只能放在
可销毁验收环境中；`Verified` 只表示路线图规定的 M3 正确性门已通过，不是生产安全、
多租户隔离或长期运行可用性声明。
`FileStore` 已实现按数量的 operation/event retention、原子 compaction 和版本化
resume-gap 错误，但默认 `65536` 个 operation identity 是
fail-closed 的硬生命周期上限，尚无在线 rollover/归档流程；这不是“无限历史”的
生产方案。M3 仍只映射管理员配置的共享 prepared-rootfs，不创建每 Attempt snapshot；
M4A 的镜像/content/unpack 与 M4B snapshot/rootfs/bundle 已在后述指定 revision
通过一次性 KVM 正确性验收。M4C 已在下述指定 revision 通过真实 rootful/evaluation 正式门。hostile-workload 安全 profile、长期 stress 和在线
状态轮换仍属于 M5 后续范围。

**M4A 状态：Verified（仅限指定 revision 的正确性范围）。** 当前已有仅支持 Linux/sha256 的 OCI Image Layout 导入、
严格 manifest/config/layer 校验、原子 content store、安全 tar/tar+gzip 解包、DiffID/
ChainID 验证、whiteout/hardlink/path-escape 防护、Image/reference 持久模型、幂等 operation、
崩溃恢复以及 `Import/Ensure/Get/List/RemoveImage` API、CLI 和 evaluator 场景。
`EnsureImage` 还返回不泄露宿主路径的压缩 content 与 final-chain unique-inode 清单。
除纯 Go/临时文件系统测试外，指定 revision 已通过一次性 KVM 中的真实
存储正确性门，并封存通过 harness baseline eligibility 门的初始原始样本。
每个场景只有一个正式样本，尚未建立稳定、可重复的性能基线；该结论不是
`Measured`，也不包含生产安全声明。

**M4B 状态：Verified（仅限指定 revision 的正确性范围）。** 当前已有 owner-bound、schema-v1 的 FileSnapshotter、
OverlayFS MountManager 和 BundleBuilder；engine 会按
`snapshot_prepare -> overlay_mount -> create_process -> prepare_namespaces`，再按
`bundle_prepare -> prepare_rootfs` 分阶段取得 receipt。gated init 使用同一份经验证的 image/process 合并
结果；最终 bundle 绑定实际 PID/mount namespace receipt，并在 rootfs 准备和 gate 释放前
再次校验。snapshot 的
upper/work 由 Attempt 独享，mount intent 会与实时 mountinfo 共同校验，普通 unmount 的
busy/unknown 结果会失败关闭，bundle 以校验和及 Attempt owner 原子发布。daemon 启动时
先协调 image，再依次恢复 snapshot、mount 与 bundle，最后执行全局 engine reconcile。
当前首版只实现一个 OverlayFS rootfs，没有通用 nested mount/volume/secrets 支持。
指定 revision 除通过纯 Go、临时文件系统和注入 host-ops 测试外，还已在
一次性 KVM 中通过真实 OverlayFS/image-to-process 正确性门，并封存具备初始资格的
lifecycle/filesystem 原始样本。每个场景只有一个正式样本，尚无可报告的性能结论，
因此不是 `Measured`，也不是生产可用声明。

**M4C 状态：Verified（指定 revision 的正确性范围，2026-09-07）。**
生产 `--network-config`、FileStore schema v8、类型化 rtnetlink/nftables、强身份 namespace
FD、control/preview publication 与默认拒绝 egress，已在 commit
`3dabc377a70dfc147e58ddac9a1b7ce05b47d84c` 的两台独立 fresh KVM VM 中通过完整
rootful 套件及 cold/warm 公共 API evaluator。六个网络子场景全部通过，无 skip，
包含 daemon reopen、八路唯一分配/端口冲突、foreign replacement 拒绝、十二次 churn，
以及晚期 firewall 失败的逆序回滚和精确重放。

run 为 `m4c-3dabc37-20260907t033345z`，summary SHA-256 为
`21c0e878a8264ac484c888ebfb671499130b2656087fdc5725efa4b1c1868f2f`，证据 manifest
SHA-256 为 `d22581e0925df707d7c504fb33c163cd017b77d8dd524a9a1186cc16173369fb`。
两份 raw-v8 各只有一个正式调试样本，`baseline_eligible=false`，不属于 `Measured`，
没有性能结论。完整环境、gate hash、补充校验和边界见
[M4C 正式验收记录](integration/rootful/README.md#m4c-2026-09-07-正式验收记录)。
先前五轮失败及修复保存在[任务验收记录](docs/agent-execution-readiness-plan.md#当前记录)。

**M5 单节点可靠性已验收，完整工作负载准入仍开放。** [当前冻结版本的验收报告](docs/m5-final-327915b.md) · [历次结果](docs/m5-reacceptance-20261023.md)
[2026-10-02 记录](docs/m5-acceptance-20261002.md)保留作历史；完整 M5 验收通过后才推送。
首个固定 `restricted-v1` 增量的 API/domain、FileStore v9、
bundle v2/config 绑定、固定策略和实际 workload bootstrap/exec 已进入开发工作树；
该增量已在 `17a09bbadb523578553baae2789bf1c0a96562f7` 的一次性 KVM 中通过完整
固定安全套件并封存，见 [M5 restricted-v1 正式记录](integration/rootful/README.md#m5-restricted-v1-2026-09-07-正式验收记录)。
私有 devpts 及版本化 snapshot/mount 根权限修复已在
`e67a4a3fdb9d2050576fe03eddf510ae9edf3f63` 的全新 KVM 通过并封存，见
[private-devpts 正式记录](integration/rootful/README.md#m5-private-devpts-2026-09-07-正式验收记录)。
首轮根目录权限失败仍保留独立证据。
独立 capability discovery、exact-Attempt durable wait 和 raw-output completion 接口已接通，
其中原始输出完成增量已在 `72221d97f0b78bcb53a23e0408d26fb43a8e1460` 的全新 KVM
通过四个真实场景、严格证据门、正常停机和封存，见
[日志完成正式记录](integration/rootful/README.md#m5-log-completion-2026-09-08-正式验收记录)。
Workspace 的 ext4 持久源后端已在 `4f7f4cf48cfb7bf41746de5688a58d6c4ed4b1af`
的全新 KVM 通过三个真实场景并封存，见
[持久源正式记录](integration/rootful/README.md#m5-workspace-source-2026-09-08-正式验收记录)。
源后端结论只覆盖源数据身份、非 root 写入、重开与删除。后续公共 API、namespace pin、
RW/RO attachment、跨 Attempt 保留及最终清理已在
`ba232f64de2ac5a59b010fe5b6618a12212b4361` 的全新 KVM 通过三个真实场景并封存，见
[Workspace 挂载正式记录](integration/rootful/README.md#m5-workspace-attachment-2026-09-08-正式验收记录)。
同 boot 的原 Attempt 监督重连已在 `fd7808fd0460d64d89dd7fb328a8e3d9f491030a`
的新 KVM 通过两个顺序 Attempt 的自然退出、原身份/日志保留及最终清理，并封存，见
[重连正式记录](integration/rootful/README.md#m5-supervisor-reconnect-2026-09-08-正式验收记录)。
该门只覆盖同一 Go 测试进程内的 daemon 实例重开，不覆盖 OS 进程 crash 或 reboot。
后续 `dbea25d` 的独立 OS daemon SIGKILL 场景已在全新 KVM 通过两个顺序 Attempt、
原身份/日志保留、自然 exit 23 与最终清理，见
[本轮验收记录](docs/m5-acceptance-20261002.md#os-daemon-sigkill-场景指定-revision-原生通过)；
该结论仍限于 same-boot 运行中 daemon crash。
Attempt 输出配额已在 `715fee8b38a8a7ce05e6c11c0fb145e49868cc7c` 的新 KVM
通过正常二进制输出、共享配额截断排空、Stopped 后重开与最终清理，并封存，见
[输出配额正式记录](integration/rootful/README.md#m5-output-quota-2026-09-08-正式验收记录)。
该增量提供独立的 quota 分页/完成接口；不覆盖运行中重连、OS crash、reboot 或长期压力。
当前工作树已接通 [Attempt 执行时限](docs/features/attempt-wall-time.md)的生产入口：
以原 init 的 `CLOCK_BOOTTIME` 监督整个后代树，并独立报告时限结果。该增量在
`db5c7c8eda94b5bb89fb470597ef59e60f3d89b9` 的全新 KVM 中通过自然完成、daemon 实例
关闭期间的后代超时回收、输出配额与超时组合，以及 Stopped 重开和最终清理，见
[执行时限正式记录](integration/rootful/README.md#m5-attempt-wall-time-2026-09-08-正式验收记录)。
结论仅覆盖该 revision 的三个 prepared-rootfs 场景，不包括 crash/reboot 或长期压力。
后续 API 增量增加 `events.watch` 的有界持久事件查询，以及按实际依赖声明的
`logs.quota.page` / `logs.quota.completion`。事件查询可从原游标继续读取；断线只结束
观察，过期游标明确返回 gap。协议和验证边界见
[API 功能文档](docs/features/daemon-recovery-observability-api.md#有界-durable-event-watch)。
以下存储说明记录十月开发树。十二月已验收固定公开 Executor 的存储生命周期、稳定 Workspace 配额源，以及无 Workspace 的双盘 I/O。[各场景的候选和结果](docs/m5-reacceptance-20261023.md#2026-12-01-验收)

当时的存储配额已有内部 Snapshot 创建、发布和原件复核协议，以及要求上游真实清理锁的
取消/退役接口；creator、普通访问和只读发现使用同根锁协调。生产 provider 尚未
提供完整引用排空证明，不能把单独的 host unmount 当成所有 namespace 都已释放。
公开 storage policy、Workspace 配额和原生 quota 门仍未接通，见
[存储配额](docs/features/storage-quotas.md)。该开发增量不改变现有启动命令。
配额启动另有只打开既有布局的 EX 发现、原 Manager 激活来源验证及同根 FD 交接，
并可输出完整私有配额库存；daemon 全图校验、公开发布/挂载/执行接线仍待完成。
active Snapshot 现可保留原锁输出同类库存，filesystem/engine 会跨恢复回调复核原件，
并拒绝没有公开 storage policy 绑定的私有 quota 图；这仍不是 allocator 全图接线。
daemon 已延后已有状态库的迁移与写入；已有 image/filesystem 布局也先只读打开，
保留原目录 FD 与库存摘要，经恢复发现后才同步目录并激活状态。不完整布局不再自动
补建，首次空布局仍显式初始化；初始化中断和丢失临时布局的恢复协议仍待完成。
这不代表 quota 全图接线完成。
镜像恢复另先检查完整 content、unpack 与 Image/operation 图，保留原库存跨越末次
filesystem 检查；未知或漂移阻止状态激活和后续清理，具体见[恢复检查](docs/features/image-filesystem.md#m5-存储恢复前的完整只读检查)。
外部受信 Executor 参考程序已有 pipe/PTY、EOF/resize、前台/后台命令和 pidfd 信号的
普通测试；PTY FD 保持非阻塞，后代占用输出导致无法确认排空时保留未知结果。
这不包含 hostile command 安全、整树取消或持久重连。另有固定 E/C seccomp 编译器和
保留 ext4 FD 的 I/O 设备观察器。开发树新增 `managed-oci-io-v1` 公共四轴策略与最终
准入/恢复/删除接线，已完成受影响包和兼容修正的组合普通验证，尚无该 revision 公共
原生限流通过；首轮 `ea8b7608` 在 DNS runtime 跨 mount namespace 原件校验处失败，
原失败与正常 VM 关闭分别留档。`a83ed033` 的第二轮公共 I/O 门取得跨 namespace
runtime 原件后，仍在 host mount inventory 校验处失败，尚未生成 IOIntent。
持久 E/双命令/PTY 组件在 `cde69297` 的第二轮受限 VM 已通过：pipe 取消、PTY
实际 resize、终态/EOF/FD 关闭及完整 `/dev` 原树恢复均有原件；首轮 `/dev`
准备失败保留。详见[本轮记录](docs/m5-reacceptance-20261023.md)。
I/O 范围只覆盖
已验证 namespace 中按路径打开的受管持久源，不包括受信 shim 既有映射或 foreign FD/SCM
引用域，不能称 hostile I/O 不可绕过。固定 E/C 编译器仍未开放任意命令生产能力。
另有私有固定 C 出生组件及默认关闭的真实 PID1 调用者，
只验证固定无后代角色的原 pidfd/trace/wait 衔接；原生 anchor 与固定 C R4 已通过，
旧 R1–R3 失败保留，尚未开放任意命令，见
[执行安全](docs/features/executor-security.md)和 [I/O 限制](docs/features/io-limits.md)。
其余安全边界、流/PTY 组合、Workspace 配额和故障/reboot、长期监督与恢复、压力和
Agent 组合验收也仍未闭合；一个增量完成不代表 M5 或整体目标完成，当前不能据此
运行敌对的模型生成代码。

M4A/M4B 的 `Verified` 只绑定 commit
`1531ed4d130803e7fb08240ad3eb4e00da51f1ce` 和 2026-09-03 的一次性 KVM run
`m4ab-1531ed4-20260903t1442z`。`acceptance-summary.json` SHA-256 为
`2922620762f50201904d6ff126072993369c31a6741f5e7e5b37a2ebaabae8ff`，证据 manifest
SHA-256 为 `25a17fb78e8cefeba9d5eef5c87ed2f69d9d840e22f4e28a80e74bbfd3da44b1`。
完整 gate hash 与验收边界见
[rootful 验收记录](integration/rootful/README.md#m4am4b-2026-09-03-正式验收记录)。

仓库的实际 Git 布局与最初的分支名称提案不同：

| Ref | 仓库事实 | 用途 |
| --- | --- | --- |
| `origin/legacy/v1`, `v0.1.0-legacy` | 保留的 Legacy commit | 冻结的教程实现 |
| `main` | 现有的空 root | 上游默认/初始化 root；无 runtime 或文档 |
| `mydocker-2.0` | 本地 M0–M4 开发分支 | 单节点容器执行引擎开发 |
| `mydocker-cluster` | 不存在 | 通过 2.0 gate 后派生未来 mycluster 的计划分支名 |

`main` 与 `origin/legacy/v1` 是两条彼此独立、没有共同祖先的 root histories。
legacy tag 使旧实现仍可被定位，而无需将其代码复制到这棵彻底重写的工作树中。
M0 未修改任何远程分支或默认分支设置。已验证的仓库事实见
[legacy 审计](docs/legacy.md)。

## 当前如何构建和操作

从编译三个可执行文件到启动 daemon、创建 Sandbox 并执行受信命令，见
[当前版本启动说明](docs/quickstart.md)。

在普通开发主机上，当前可安全执行的是编译、纯测试和静态检查：

```bash
go mod verify
go build ./cmd/... ./evaluation/cmd/...
go test ./...
go test -race ./...
go vet ./...
```

上述命令不执行 namespace、mount 或 cgroup 宿主机副作用。不要在普通主机上
为了“试跑”而给命令加 `sudo`；真实 rootful 验收必须在一次性 Linux VM 中
完成 preflight 后单独进行。

`mydockerd` 的基础运行参数必须显式给出；路径必须是干净、绝对且不能是文件系统根目录。
`--image-root` 可选；一旦配置 `--oci-layout` 就必须同时配置它。daemon 至少需要一个
prepared-rootfs 映射或一个 image root：

| 参数 | 用途 |
| --- | --- |
| `--state` | 持久 `FileStore` 文件 |
| `--runtime-root` | shim、stream 和 owner-bound 临时 artifact 的私有目录 |
| `--socket` | 对外 HTTP/JSON UDS 路径 |
| `--cgroup-root` | 已委托的专用 cgroup v2 目录 |
| `--shim` | `mydocker-shim` 可执行文件绝对路径 |
| `--prepared-rootfs ID=/absolute/path` | 可重复；保留 M3 路径，将 API 中的 opaque rootfs ID 绑定到受信路径 |
| `--image-root` | M4A/M4B 私有 content、unpacked 与 snapshot 根；必须是 daemon 所有的精确 `0700` 目录 |
| `--oci-layout ID=/absolute/path` | 可重复；将 API 的 opaque layout ID 绑定到只读 OCI Image Layout 来源 |
| `--network-config /absolute/path` | 可选；加载 daemon UID 所有、非 group/world-writable、无 symlink 的 schema-v1 M4C catalog |
| `--workspace-root /absolute/path` | M5 开发增量；预先准备的私有 ext4 持久数据根，须同时配置 image root 和 pin root |
| `--workspace-pin-root /absolute/path` | M5 Workspace 增量；预先准备的 root-owned `0700`、独立 private ext4 mountpoint，用于持有 Attempt namespace；指定 revision 已通过 RW/RO 正确性验收 |
| `--shutdown-timeout` | API 排空与后台 watcher 停止两个阶段各自的上限，默认每阶段 `15s` |

CLI 请求使用严格 JSON 文件。固定 wire 字段名必须与 API 声明精确匹配大小写，不能把
`mode` 写成 `Mode` 或 `MODE`；map key 则保持大小写敏感，大小写不同的键可以同时存在。
完整边界见
[Daemon、恢复、可观测性与本地 API](docs/features/daemon-recovery-observability-api.md)。
以下示例可连接注入 provider 的测试 server；若连接生产 `mydockerd`，只能在已完成
preflight 的一次性 rootful 验收环境中使用。例如 `sandbox.json`：

```json
{
  "sandbox_id": "sandbox-demo",
  "spec": {
    "network": { "mode": "none" },
    "resources": { "requests": {}, "limits": {} }
  }
}
```

```bash
go run ./cmd/mydocker \
  --socket /run/mydocker/mydockerd.sock \
  --operation-id op-sandbox-demo-001 \
  sandbox create --input sandbox.json
```

`container.json` 保持 argv/environment 的结构。M3 路径的 `rootfs` 填写 daemon
配置过的 opaque ID，而不是客户端自行选择宿主机路径：

```json
{
  "container_id": "container-demo",
  "attempt_id": "attempt-demo",
  "process": {
    "argv": ["/bin/sleep", "30"],
    "working_directory": "/",
    "termination": {
      "signal": "SIGTERM",
      "grace_period_ns": 2000000000,
      "escalation_signal": "SIGKILL"
    }
  },
  "rootfs": "prepared-rootfs-baseline-v1"
}
```

```bash
go run ./cmd/mydocker --socket /run/mydocker/mydockerd.sock \
  --operation-id op-container-demo-001 \
  container create --input container.json sandbox-demo
go run ./cmd/mydocker --socket /run/mydocker/mydockerd.sock \
  --operation-id op-start-demo-001 container start container-demo
go run ./cmd/mydocker --socket /run/mydocker/mydockerd.sock events --limit 100
go run ./cmd/mydocker --socket /run/mydocker/mydockerd.sock \
  logs --attempt-id attempt-demo --limit 100 container-demo
```

M4A 镜像操作使用 daemon 配置的 opaque layout ID；客户端不提交宿主路径。示例输入
`image-import.json`：

```json
{
  "layout_id": "demo-layout",
  "manifest_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "reference": "example.test/demo:v1"
}
```

```bash
go run ./cmd/mydocker --socket /run/mydocker/mydockerd.sock \
  --operation-id op-image-import-001 image import --input image-import.json
go run ./cmd/mydocker --socket /run/mydocker/mydockerd.sock \
  image ensure sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
go run ./cmd/mydocker --socket /run/mydocker/mydockerd.sock image list --limit 20
```

`image ensure` 的响应包含 path-free storage inventory；它验证本地 content 与 unpacked
chain，但不会拉取 registry 内容。M4B 镜像路径在 `container create` 中改用不可变
`image_digest`，且不得同时提交 `rootfs`；缺失或未完整发布的本地镜像会在创建任何
Container/Attempt 生命周期意图前被拒绝。例如：

```json
{
  "container_id": "container-image-demo",
  "attempt_id": "attempt-image-demo",
  "process": {
    "argv": ["/bin/sleep", "30"],
    "working_directory": "/"
  },
  "image_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

可变操作的 `--operation-id` 必须在首次发送前产生，并在传输重试时保持不变；
不同请求体不得复用同一 ID。CLI 也支持 `sandbox get/list/stop/delete`、
`container get/list/kill/delete`、`operation get`、events resume 和 identity-bound log cursor。
当前这些 CLI 示例只说明编码与操作契约；生产 launcher 已编码并不等于其真实内核路径
已经验收，普通开发主机上不得用 `sudo` 试跑。

默认状态保留策略保存最近 `1024` 个终态 operation 的完整响应、最多 `65536` 个
完整 operation 或已过期 identity tombstone，以及最近 `8192` 个 event。过期
operation ID 返回 `operation_expired`，不得自动换 ID 重做；非空 event resume token
落在已清理前缀或超过最新已提交事件时返回 `resume_gap`，显式传空 token 才会从当前
最早可用事件重新开始。
identity 上限返回 `resource_exhausted`，需要运维迁移/轮换状态，自动重试无效。
状态 envelope 另有 `64 MiB` 总上限，因此较大的响应或事件也可能先触发拒绝。

## Legacy 与 2.0 对比

legacy 项目是一个教学实现，包含单体 CLI、Linux namespaces、cgroup v1 风格的
controllers、OverlayFS 工作区配置、bridge/veth 网络、本地 IPAM，以及基于文件的
容器状态。它仍然只是参考，并不构成 API 或状态兼容性契约。

mydocker 2.0 将围绕显式状态机、rollback、daemon recovery、cgroup v2、稳定的
Sandbox 身份、版本化本地 API 和可复现评测进行彻底重写。M0 不迁移 legacy 业务代码。

它不是“小 Docker”或 Docker API 替代品。在完整的 2.0 目标中，镜像生产由外部 builder
完成；M4A/M4B 的 mydocker 已消费 OCI Image Layout，验证并保存内容，解包 layers，为
每个 Attempt 准备可写 snapshot/rootfs，再构建底层 runtime 能力边界可消费的 bundle。
M3 prepared-rootfs 路径仍作为明确的兼容评测输入保留，但不会被重新命名为 snapshot。

## 以 Sandbox 为核心的模型

**Sandbox** 拥有稳定的 workload 边界：身份、生命周期、UTS/IPC/network namespaces、
hostname/DNS 设置、labels、父 cgroup，以及 namespace keeper 或 supervisor 的身份。
M3 已验证 none/loopback；M4C 候选实现又把单 bridge attachment、IPv4/IPAM、
route、control/preview publication 和 default-deny egress 放在这个稳定边界中，但
其指定 revision 已通过下述正式 rootful/evaluation 验收。

**Container Attempt** 拥有一次执行：进程、mount 和 PID namespaces、子 cgroup、
logs、退出码、信号、OOM 结果；M3 输入拥有 prepared-rootfs mount 视图，M4B 镜像输入
还拥有独享 snapshot、OverlayFS mount 与 bundle receipt。初期，一个 Ready Sandbox
最多只能有一个 active Attempt，但在保持稳定网络身份的同时，可以承载多个连续的 Attempts。

在首版 API 中，每条用户可见的 `Container` 记录恰好对应一个 Attempt，并会返回两个
ID。terminal outcome 之后的 workload retry 会在同一 Sandbox 中创建新的 pair；
transport retry 则复用原 operation ID 和 pair。

权威的所有权与状态机设计见 [architecture.md](docs/architecture.md)；生命周期细节见
[lifecycle-sandbox.md](docs/features/lifecycle-sandbox.md)。

## 评测优先模型

度量与生命周期一同设计，而不是事后附加。每个外部 operation 都会拥有 operation ID
和 stage events。Cold Sandbox 创建、Container 创建、Container 启动、完整 cold start
和 warm Attempt restart 分别作为独立指标。Correctness tests、stress tests、fault tests、
benchmarks 和 profiling 各自回答不同问题。

当前已有上述 M4A/M4B run 的初始原始样本，但尚无稳定、可重复的性能基线或性能结论。
只有在建立可复现且经过正确性检查的基线后，才会开始优化。
度量契约见 [evaluation/README.md](evaluation/README.md)。

## 当前进程与目标能力边界

运行时交付面只有三个程序入口：`mydocker` CLI、常驻的 `mydockerd`，以及由 daemon
启动的 `mydocker-shim`；此外还有直接使用 `pkg/client` 的独立评测程序
`mydocker-eval`。它只通过公共 API 定义 sample 边界并写出原始证据，不是 daemon、
provider 或生产运行时层。`engine` 是 `mydockerd` 内的 Go package；`Container Attempt`
是一次执行的持久领域记录；低层 runtime 是职责边界，当前并不存在
`cmd/mydocker-runtime` 二进制。完整的当前进程图和 Docker/containerd/runc 对照见
[组件模型](docs/architecture.md#2-组件模型)。

```mermaid
flowchart LR
    User[用户] --> CLI[mydocker CLI]
    Eval[mydocker-eval]
    subgraph DaemonProcess[mydockerd 进程内]
        Daemon[internal/server + internal/daemon<br/>传输与 DTO 适配] --> Engine[internal/engine]
        Engine <--> State[FileStore]
        Engine --> Provider[provider / network / slim / isolation / cgroupv2]
    end
    CLI -->|versioned API over UDS| Daemon
    Eval -->|pkg/client over UDS| Daemon
    Provider --> Keeper[mydocker-shim<br/>Sandbox keeper]
    Provider --> Init[mydocker-shim<br/>Attempt PID 1]
    Init --> Workload[workload 进程树]
```

CLI 不会拥有 detached workloads。`mydockerd` 协调单节点状态；当前低层实现处理
process、namespace、mount、prepared rootfs、image-derived bundle、network 和 cgroup 原语，不理解
镜像 tag、registry、layer 下载或 cache。M4A/M4B 已经正式正确性验收；M4C 已实现
链路，并在指定 revision 完成正式验收。未来 bundle 到进程的职责仍止于这一低层能力边界。未来的 agent 必须使用公共本地 API，且
不得导入 runtime 内部实现。

Coding Agent 是另一类上层消费者，不等同于未来 mycluster 的节点 agent。拟议集成由
独立 Agent Runtime Gateway 管理命令会话、PTY、工作区、策略和日志降噪；mydocker 只
提供生命周期、原始执行证据和内核强制边界。完整的需求反推、当前缺口和 M4C–M6
映射见 [Coding Agent 工作负载与执行契约](docs/features/coding-agent-workloads.md)。

## 范围

计划中的 2.0 范围包括：

- Sandbox 和 Container Attempt 生命周期；
- OCI Image Layout 导入、digest 校验、内容寻址 blob store 和 layer unpack；
- 不可变 image filesystem、每个 Attempt 的 OverlayFS snapshot、rootfs/mount 和
  受 OCI 启发的 bundle；
- 结构化的 argv/environment；
- Linux namespaces、`pivot_root`、mounts 和 cgroup v2；
- Sandbox bridge/veth/IPAM 网络；
- 长期运行的 daemon、supervisor/shim、版本化 UDS API 和持久元数据；
- rollback、idempotency、daemon restart reconciliation、logs、events 和 metrics；
- correctness、integration、fault、stress、benchmark 和 profiling 工作流。

## 2.0 非目标

- scheduler、workload placement、node heartbeat、lease、etcd 或 cluster controller；
- 多节点 overlay 网络或 cluster API server；
- Dockerfile frontend/build graph/cache、镜像构建、`docker commit`、push 或
  registry server；
- 自动 snapshot/content GC、多架构 image index、镜像签名、SBOM 或 lazy pull；
- Kubernetes kubelet 集成、CRI 兼容或完整 Pod 语义；
- 声称完全兼容 OCI/containerd；
- 初始设计中的 rootless 运行；
- 可重复度量前的性能结论。

## 安全

计划中的 runtime 仅支持 Linux 且以 rootful 模式运行。Namespace、mount、cgroup、
bridge、veth 和 firewall 操作可能改变宿主机。特权 integration、stress 和 fault
场景只能在隔离的一次性机器或 VM 中完成 preflight 后运行。M2/M3 与指定
revision 的 M4A/M4B rootful 验收
严格在任务专用 KVM 来宾机内执行；普通开发宿主机只运行非特权检查并负责传输源码与
收集日志。M4C/M5 特权场景仍必须重新使用全新隔离环境和明确 opt-in 安全门。

当前能调用 `mydockerd` UDS 的主体可以要求 daemon 执行尚未降权的 root workload，因而
socket 访问权是 root-equivalent，不能授予普通不受信用户。更完整的 UID/GID、capability
drop、`no_new_privs`、seccomp/LSM 与多用户安全边界属于 M5。

## 文档

建议阅读顺序：

1. 本 README。
2. [架构](docs/architecture.md)。
3. [路线图](docs/roadmap.md)。
4. 相关的[功能文档](docs/features/lifecycle-sandbox.md)。
5. 涉及测试或度量工作时阅读[评测契约](evaluation/README.md)。

其他参考资料：

- [Legacy 审计](docs/legacy.md)
- [隔离与资源](docs/features/isolation-resources.md)
- [镜像与文件系统](docs/features/image-filesystem.md)
- [Sandbox 网络](docs/features/network.md)
- [Daemon、恢复、可观测性与 API](docs/features/daemon-recovery-observability-api.md)
- [Attempt 输出配额与截断](docs/features/output-spool.md)
- [Attempt 执行时限](docs/features/attempt-wall-time.md)
- [Coding Agent 工作负载与执行契约](docs/features/coding-agent-workloads.md)
- [未来集群兼容性](docs/features/cluster-compatibility.md)

实现顺序和 milestone gates 仅由[路线图](docs/roadmap.md)定义。M1 已验证纯领域与
协调契约；M2/M3 与指定 revision 的 M4A/M4B 已通过各自范围内的正确性门。
在线状态轮换、安全执行 profile、长期压力/故障矩阵和生产 SLO
尚未完成，所以不得把任一 `Verified` 扩写成“生产可用”。后续设计
在相关 milestone 达到 Verified 前仍是 **Proposed** 或 **Planned**，不代表相应行为已经可用。
