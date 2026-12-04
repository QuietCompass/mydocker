# M5 恢复修复与同版复验

本轮冻结 `b652ce0e0e460613feee568ef95e0d6afba6f6ef`，含 1,553 个跟踪文件。同一源码完成了 12 个原生场景，其中包含固定 Executor 和子命令的隔离读回、真实故障恢复、Workspace 及两项压测。100 次顺序生命周期均完成，慢消费者累计持有 3,605.84 秒。完整 M5 仍为 **In progress**。一次性虚拟机和本地普通验证共用同一把宿主锁。资源上限和负载场景沿用[上一版的登记](m5-final-06d4272.md#本地资源和持续时间)。

## 发现与修复

旧版的 FileStore 故障发生在 Stop 已经写入、客户端尚未收到确认的窗口。关机盘显示，同一进程的 shim 和 Store 都记录了退出码 0、相同的起止时间和 3,154,003,541 纳秒运行时长。shim 保留原始 Wait 事实，OOM 字段为 `unknown`。引擎另用原 cgroup 计数将 OOM 归因为 `false`。原恢复路径对整份结果直接比较摘要，因此替代 daemon 启动失败。[原始失败与关机盘核对](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-filestore-retry-r1.json)

修复后，已有记录与原终态完全相等时仍可直接恢复。需要重建 OOM 归因时，actor 使用 Create 当时的计数快照，从保留的原 cgroup 描述符读取本地计数，检查前后身份，再用重建的完整终态核对 Store 摘要。原 receipt 不符、计数回退或其他 Wait 字段不符时均拒绝。公开 API 和 FileStore v19 沿用现有格式。[内部恢复协议](features/external-executor-runtime-abi.md)

## 同版验收结果

| 场景 | 本版实测结果 |
| --- | --- |
| 全仓与故障契约 | AutoDL 上普通和 race 各有 11,652 项通过、12 项跳过、0 项失败。构建、vet、gofmt 与 rootful 标签编译均退出 0。两组定向隔离和准入各通过 72、33 项，另逐项复核了 24 组故障契约，普通和 race 均有 145 个通过记录。跳过项涉及 memfd、UID/组及独立启动的辅助用例。[命令、跳过原因和原件摘要](../integration/rootful/reacceptance/evidence/2026-12-04-final-b652ce0-ordinary.json) |
| 固定 Executor 和子命令隔离 | 从原 Executor 和第一个固定命令各读取两次内核状态。UID/GID 均为 26000，五组 capability 全为零，`NoNewPrivs=1`。两者均启用 seccomp filter，分别有 2 层和 3 层，AppArmor 处于强制模式。七类 namespace 身份相同，Executor 有 7 个 FD，子命令只有 3 条标准流管道。原件还记录了命令的设备、rlimit 和所属 cgroup。[固定进程读回](../integration/rootful/reacceptance/evidence/2026-12-04-b652ce0-executor-defensive-readback.json) |
| FileStore 只读、响应丢失、进程崩溃 | 第一次 Stop 遇到 EROFS，状态文件逐字未变，查询返回 404。恢复可写后 Stop 落盘，原客户端收到 EOF。原 daemon 被 SIGKILL 后，替代 daemon 重放同一操作及四条事件，全程共投递一次信号。公开 Wait 与原盘均为退出码 0、`oom=false`。删除后 11 项资源均确认缺席。来宾、驱动、宿主独审均退出 0。[R2 故障原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-filestore-retry-r2.json) |
| 真实 OOM 后重开 daemon | 原工作负载进程被 SIGKILL，原 cgroup 的 `oom` 和 `oom_kill` 都从 0 增至 1。公开 Wait 归因为 `oom=true`，与原 shim 的 Wait 和计数证据一致。daemon 重开前后，两次公开 Wait 的完整终态和时间相同，原组计数和 11 项收据均可核对。删除后 11 项资源均确认缺席。[R5 原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-oom-r5.json) |
| Create 部分完成后重开 | 原故障发生在 `bundle_prepare`。首次失败、同 ID 重放、daemon 重开后，10 份待采用收据、8 个待执行的逆操作和 31 条 actor 日志均保留。重开时 daemon 拒绝开放管理接口，保留原 cgroup 与可写层供后续处置。[故障原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-setup-retained-r2.json) |
| Delete 部分完成后重试 | 前 10 项释放后，最后一次对原 Attempt cgroup 的释放请求在转发前失败。相同操作 ID 与指纹只补做了这一项。再次重放保留原结果，最终 11 项均缺席，Sandbox 已删除。[故障原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-delete-retry-r2.json) |
| Running 中 daemon 被杀死 | 通过创建时持有的 pidfd 对原 daemon 投递 SIGKILL。daemon 缺席期间 actor 仍在，替代 daemon 恢复了原 Executor、网络、日志流和 11 份收据。随后公开 Stop 和 Wait 取得退出码 0，Delete 后逐项核实资源已释放。[崩溃恢复原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-oscrash-r3.json) |
| Supervisor 丢失且缺少终态 | 原 supervisor 和子进程消失后，Sandbox keeper 仍存活。重开后的 Wait 保持未满足，结果为 `pending`、OOM 为 `unknown`。Delete 返回 `failed_precondition`，原空 cgroup 和 13 份收据保留。[保留与拒绝处置原件](../integration/rootful/reacceptance/evidence/2026-12-04-prepared-supervisor-loss-r6.json) |
| 端口复用与 Workspace 回收 | 四个 Sandbox 依次绑定同一 TCP 地址和端口，各使用一个新的 Workspace 配额项目。每轮核对五份网络收据，删除后端口分配、活动项目和租约均归零，已退役的项目从 1 个增至 4 个。[四轮逐项原件](../integration/rootful/reacceptance/evidence/2026-12-04-b652ce0-port-workspace-cycles-r2.json) |
| 双盘 Workspace I/O | 创建、运行、daemon 重开三个阶段，七类 I/O 来源均能对应到原来的两块来宾盘，每盘读写带宽与 IOPS 四项限额均可读回。工作负载退出 0。删除并重开后核实原 cgroup 缺席、读写租约释放、配额项目退役，12 份原始释放记录齐全。[双盘 R7 原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-workspace-io-r7.json) |
| 同一 Workspace 由读写转为只读 | 第一个 Attempt 原子替换文件后，已打开的描述符仍能读到原来的 43 字节。重新打开文件以及第二个 Attempt 的只读挂载均读到相同的 40 字节新内容。两次公开 Wait 均返回退出码 0，各自的 11 项资源逐一确认缺席。最后仅保留两条已释放附件的历史记录。[两次 Attempt 原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-workspace-retry-r2.json) |
| 挂载可写 Workspace 时重启来宾 | 重启前原 Attempt 为 Running，11 份收据和租约可核对。重启后，4 个旧进程句柄均被拒绝。daemon 核对原 actor 身份失败，在开放管理接口前退出 1。这是该场景的预期结果，来宾验收、驱动和独审均退出 0。原 FileStore 逐字一致，70 字节文件和原配额项目保留。[两次启动的原件](../integration/rootful/reacceptance/evidence/2026-12-04-public-executor-workspace-crossboot-r4.json) |
| 100 次顺序生命周期 | 100 个 prepared-rootfs Attempt 均返回各自的输出和退出码 23，重放 Start 逐字一致。下一轮创建前均核实原进程、PID/mount namespace 和 cgroup 缺席。最终没有活动 Sandbox 或 Attempt，303 项操作均有终态事件。[百轮原件](../integration/rootful/reacceptance/evidence/2026-12-04-b652ce0-lifecycle-stress-100-r4.json) |
| 一小时慢消费者 | 同一公开 OCI Executor 中的八个固定命令各生成一批输出，每轮暂停消费，并通过新连接核对状态 450 次。累计持有 3,605.835940891 秒，共 3,600 次查询、72 个观测窗口。八轮取消、重放、清理均通过，最后 11 项原始资源全部确认缺席。[逐轮原件](../integration/rootful/reacceptance/evidence/2026-12-04-final-b652ce0-executor-stream-soak.json) |

本地受限定向回归已通过，普通和 race 各通过 36 项，gofmt 和两包 vet 均退出 0。首轮测试中有两个反例未能构造合法的另一代 owner，已保留失败日志。修正测试数据后，在本轮冻结版本复跑通过。

百轮压测的 14 个检查点中，测试进程保持 13 个 FD、12 个 goroutine。第 4 轮至第 100 轮，该进程 RSS 从 26,664 KiB 变为 84,720 KiB。保留的历史文件从 18 个增至 402 个，共 2,130,853 字节。逐轮的活动资源清理和持久历史增长分别记录。

八轮慢读中，每轮 stdout 实际生成 1,048,582 字节、stderr 生成 1,048,576 字节。每轮暂停消费期间编码后的缓存均为 16,382 字节，清理后均归零，Executor 和包装进程的 FD 数分别回到 7 和 62。第一轮至末轮清理后，Executor RSS 从 11,136 KiB 变为 11,288 KiB，包装进程从 16,664 KiB 变为 17,136 KiB。负载为定量突发写入后持续查询，观察时长和资源趋势仅适用于这八轮。

## 验收边界

FileStore、OOM 与 Running 中 daemon 丢失覆盖了可以找回原进程或完整终态的情形。当原身份无法核实，部分创建和跨重启的场景会保留具名资源并拒绝继续。表中保留的收据和租约供核查，恢复运行与最终删除需要另有证据。[里程碑完成条件](roadmap.md#m5监督与可靠性)

本轮隔离验收限定于固定 Executor、固定子命令和已配置的策略。进程外仍可能持有文件描述符或其他内核引用，完整引用域为 `closed_reference_domain=false`，任意不受信代码准入为 `hostile_workload_ready=false`。早期版本另有 PTY、命令时限等专项结果，版本和原件在历史矩阵逐项列出。[执行器隔离契约](features/executor-security.md) · [历次验收矩阵](m5-reacceptance-20261023.md)

在同一小时测试的 89 个进程快照中，原 Executor 和包装进程都持有相同的三个独立管道对象，分别用于 ABI 输入、输出和日志。第一个固定命令的三个标准流另有各自的管道。其十次活动快照均显示包装进程持有 stdout 与 stderr，Executor 对该命令的三个管道均无描述符；清理后两者均无这三个管道的描述符。核对依据为 boot、进程出生身份、设备号和 inode。[管道逐项核对](../integration/rootful/reacceptance/evidence/2026-12-04-b652ce0-executor-stdio.json)

## 本地压测资源

原生场景串行运行，共用一把宿主锁。一次性来宾分配 1 vCPU 和 1 GiB 内存。宿主按 cgroup v2 强制并读回下列上限，整盘设备为 `259:4`。

| 对象 | CPU 配额 | 内存 | swap | 任务数 | 整盘读、写各自上限 |
| --- | --- | --- | --- | --- | --- |
| QEMU | 1 核 | 1.5 GiB | 0 | 128 | 10 MiB/s、256 IOPS |
| 镜像辅助进程 | 0.5 核 | 256 MiB | 0 | 32 | 10 MiB/s、256 IOPS |

12 台测试虚拟机依次运行，共使用 120 个镜像辅助进程。对 QEMU 的 96 次和辅助进程的 240 次内核读回均符合上表。QEMU 观测峰值为 1,139,568,640 字节、42 个任务，辅助进程为 21,704,704 字节、9 个任务，各宿主 cgroup 的 OOM 计数均为 0。各场来宾验收、驱动和宿主独审均通过。最后一台虚拟机及其辅助进程已退出，原宿主锁已释放，活动验收实例为 0。[十二场原生结果索引](../integration/rootful/reacceptance/evidence/2026-12-04-final-b652ce0-native-index.json) · [逐场宿主限额与峰值](../integration/rootful/reacceptance/evidence/2026-12-04-final-b652ce0-host-limits.json)

## 命令与原件

AutoDL 使用 Go 1.22.2。对冻结源码运行 `gofmt -l` 和 `go build ./...`。以下四条命令的目标均为 `./... ./integration/testdata/trusted-executor ./integration/testdata/executor-apparmor`，全部退出 0。

| 命令 | 结果 |
| --- | --- |
| `go vet` | 全仓及两个固定夹具通过 |
| `go test -json -count=1` | 普通正确性，含子测试计数 |
| `go test -race -json -count=1` | race 正确性，含子测试计数 |
| `go test -json -tags=mydocker_rootful -run=^$` | 编译一次性来宾所用的带标签测试 |

各原生场景的数据包保存实际执行的命令、来宾输出、源码冻结清单和宿主资源读数。归档目录内执行 `sha256sum -c --quiet SHA256SUMS` 可核对各原件。

本轮原始输入、资源配置与预先登记的场景保存在 `~/Documents/mydocker-acceptance/m5-20261201/final-b652ce0e0e/`。旧版的通过与失败保存在[06d4272b 验收记录](m5-final-06d4272.md)。本轮未执行 benchmark 或 profiling。M6 的性能与发布基线在 M5 完整签署后启动。
