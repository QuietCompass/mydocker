# M5 专用节点验收 · 3aaf77d

**M5 已在专用节点信任边界内验收通过（Verified）。** 冻结运行时 `3aaf77d7`，重建仓库对应 `682e08e`。同版完成 16 项正式场景、6 项隔离与存储网络补验，以及另外 7 场独立验证。节点为受管命令独占分配执行身份，内核、管理员及按摘要批准的运行时受信。完整原件保留在验收目录，仓库收录逐场结果、命令、退出状态和原件摘要。[29 项通过与历次未成功尝试](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-series.json)

本轮复验关注一个公开接口可见的故障。在上一版本 `3d1961e` 上，删除相邻 Sandbox 后，原命令仍存活，公开 Wait 却将它标成 `unknown`，输入也被标成已关闭。试具在发送下一个字节前停止。相同场景的另一次运行成功，往返数据与终态均有原件。[上一版两轮对照](m5-final-3d1961e.md#相邻-sandbox-删除后的在运行命令)

## 送验源码与信任边界

本地提交为 `3aaf77d7fd15a43763247c3b5b8fb53dc0f1e6f5`，重建仓库的提交为 `682e08e166513d7b4c5d101c3c10452e986f9e57`，Git tree 为 `a99e6c9185fa2cd94b758af67882954edcd08ea8`。从 GitHub 重新取回的 1,664 个文件与送往 AutoDL 的清单逐项匹配。原生验收使用同一源码清单和既有本地限额。[GitHub 冻结源码](https://github.com/QuietCompass/mydocker/tree/682e08e166513d7b4c5d101c3c10452e986f9e57) · [重取校验](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-source.json)

验收沿用专用节点的信任边界。内核、节点管理员和明确批准的受信运行时属于可信计算基。命令及其后代使用受管身份并受进程、文件、设备、网络、输出和配额策略约束。具体检查以本版原件为准。[专用节点的既有约定](m5-final-3d1961e.md#适用的信任边界)

## 运行时修改

PID1 核对原 AppArmor 对象时，如果只读路径查找返回 `EAGAIN`，最多使用同一父目录 FD、路径和解析约束打开四次。成功后继续核对原对象。策略写入只有一次打开机会；已加载策略没有返回 revision 时仍会失败。公开错误会标明失败的命令动作，监督进程身份检查的错误会区分控制帧发送前后。上轮只有 errno，没有具体系统调用，因此无法追溯证明它由哪一次读取引起。[执行器 ABI](features/external-executor-runtime-abi.md)

## 普通测试与竞态检测

AutoDL 单核环境使用 Go 1.22.2 完成格式检查、构建、vet、标签编译、普通与竞态测试。16 条命令全部退出 0；普通和 race 各通过 11,670 项，各有 12 个环境依赖用例跳过。原始 Go 事件还分别确认了受限只读打开遇到瞬态错误、已加载策略 revision 读取失败、命令输出查询和确认帧失败时保留原错误的回归断言。[完整命令与跳过记录](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-ordinary.json) · [具名断言、用例源码和两种模式的原始事件](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-unit-contracts.json)

五条定向命令随后在一次性 KVM 以普通模式覆盖了这 12 个具名用例，全部退出 0，含子用例共记录 27 项通过。这里保留 AutoDL 两种模式的各 12 项跳过，来宾没有以 race 模式重跑这些用例。[逐条命令、来宾身份和宿主读数](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-guest-go-contracts.json)

## 删除相邻 Sandbox 后的命令

两台独立来宾使用同一份固定命令。删除 Violet 后，Amber 的原 pidfd、启动时间和 cgroup 仍相符。两场都在原会话中收到字节 42，输出游标从 1 推进至 2，关闭输入后取得两个流的 EOF 和退出码 37，随后完成清理。两场的来宾、驱动和独立审计均退出 0。第二台试图采集限定在原服务线程上的系统调用，来宾 `perf` 未能记录所选事件。因此本轮可以验证公开行为，无法据此将旧故障归因到单一系统调用。[公开回执、启动身份与可选观测结果](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-peer-command.json)

此前有一台来宾在运行测试前中止。宿主目录默认 ACL 令测试所用 SSH 密钥副本权限为 `0664`，OpenSSH 拒绝使用。核对原来宾身份后正常关机，十个助手均已退出。后续目录通过实际独占创建验证权限为 `0600`。首轮驱动的退出码 1 单独保留。

## 命令的文件描述符与进程数

在软硬 `RLIMIT_NOFILE` 均为 1,024 的命令中，试具复制了 1,021 个自有描述符，内核返回 `EMFILE`，随后 1,021 个全部关闭。另一台来宾的 Attempt 在 `pids.current` 到达 `pids.max=27` 时收到 `EAGAIN`，内核限制事件计数从 0 增至 1。两场的后续命令都以 0 退出，各自核对了 11 份原始收据。[两场原始限额、实际返回及后续清理](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-command-limits.json)

前两次 FD 试具准备均在来宾启动前失败。第一次是辅助程序的 Go 导入未使用。修正后，第二次在 256 MiB 构建助手里编译测试时触发了一次 cgroup OOM kill。最后一轮把两份试具及测试 ELF 在 AutoDL 预编译，宿主助手在原限额内核验并封装，文件描述符和进程数测量均在新来宾执行。专用编译助手和运行中的 Attempt 有独立的 OOM 记录。

## 命令流中的描述符归还

一次完整 Stream 在取消重放、两路 EOF 和 11 对创建、释放收据上均通过。受信 shim 取得的 7 个原始描述符都能与成功的 `close` 逐项配对，5 个由取得它们的线程关闭，2 个由经内核证实共享文件表的另一线程关闭。来宾记录 170,826 条系统调用事件及 7 条线程或进程创建事件，丢失为零。原有保守读取器和带创建关系的独立读取器得到相同的 7 项结果。[可直接重放的结果](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-stream.json) · [原件、线程关系和离线重放说明](../integration/rootful/reacceptance/README.md)

首次准备时，宿主校验拒绝了源码检出的符号链接，助手在获准构建前已停止。改用已登记的真实源码路径后，第二轮完整通过公开操作，但只能确认 3 个原描述符的关闭，另 4 项跨越了一次无法唯一绑定的线程创建。该轮原件保留原判。第三轮在新来宾额外记录线程创建关系，对该轮的 7 项关闭完成核验。[各轮原判及实际关闭记录](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-stream-replay.json)

## 故障恢复与保留的资源

| 故障 | 同一版本的公开结果 |
| --- | --- |
| 创建中断 | 两次相同 Create 均报告失败。8 项回滚待办和 10 份未接管收据完整保留。daemon 重开时在发布管理接口之前停止。 |
| 删除中断 | 首次 Delete 后 11 项资源仅余原 Attempt cgroup。使用同一 operation 重试完成最后一项清理，再次重放得到同一结果。 |
| 持久化与响应丢失 | FileStore 只读时操作未发布。恢复可写后 Stop 已提交，客户端未收到响应。新 daemon 对相同 operation 重放了已提交的结果。 |
| Attempt OOM | 原 cgroup 的 `oom_kill` 增加一次，公开 Wait 返回 SIGKILL 和 `oom=true`。重开后的终态一致，11 项资源均已核实释放。 |
| daemon 崩溃 | 实际向 daemon 发送 SIGKILL 后，在同一来宾 boot 内重开服务。原应用仍在运行，Start 与 11 份在线收据保持一致，随后 Wait 取得退出码 0，删除完成。 |
| supervisor 丢失 | 原 supervisor 和子进程消失，Sandbox keeper 仍活着。重开前后的 Wait 均保持待定，Delete 返回 `failed_precondition`。现场保留了 7 份 Attempt 与 6 份 Sandbox 收据。 |

以上六场的来宾、驱动和独立审计全部退出 0。创建中断和 supervisor 丢失两场通过的是保留可诊断状态及拒绝不安全操作的契约。另一次正常 Workspace 重试中，两个 holder 分别完成释放，两次 Attempt 各自的 11 项资源均已核实缺席。六项隔离观察、六项故障和 Workspace 重试的复核记录给出原始回包与归档摘要。[逐场故障与隔离复核](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-fault-isolation.json)

## Workspace、交互与控制端口

双盘 I/O 场在创建后、运行中和 daemon 重开后，分别核对了两块设备和七类 I/O 来源，最后核对原挂载、文件和租约。另一场在可写 Workspace 使用期间重启了来宾。第二次启动拒绝了旧进程身份，保留原租约和文件。在四轮端口与 Workspace 生灭后，四个不同的 project 均已退役，活动 project 数归零。独立的控制端口场在删除后实查自有链路和规则表，两者均为零。

前台 PTY 实际读回调整后的 41 行、93 列，前台命令退出 23 时后台命令仍在运行。5 秒命令时限只终止该命令，另一命令自然退出 37，原 Attempt 仍在运行。30 秒 Attempt 时限则由原监督进程和公开接口共同确认 SIGKILL。[16 项正式场与 6 项补充场的命令、退出码和原件摘要](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-native-matrix.json)

Workspace 和 Attempt 可写层分别在 16 MiB 字节配额与 128 个 inode 的上限处收到 `EDQUOT`，删除后原项目用量和限额均归零。只读 Workspace 导出场从同一文件连续读回 16 和 24 字节，完整摘要、两个游标和两路 EOF 均能复核。网络场使用来宾内的四个合成目的地。允许一个目的地的两个端口时，8 项请求中 2 项收到预期响应，清空允许列表后为 0 项。[配额、导出与网络逐项观察](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-native-matrix.json)

## 生命周期与一小时慢读

标准百轮场逐次核对 100 个 Attempt 的 Start 重放、退出码 23、输出和清理。每次创建下一个 Attempt 前，均确认前一个的进程、PID 和 mount namespace 引用及原 cgroup 已释放。14 个检查点的首尾进程 FD 数均为 13。最终保留 303 个终态操作，未发现仍活动的自有资源。

高输出慢读场在同一 Attempt 连续跑了八轮，累计保持 3,609.946 秒。共记录 3,600 次查询、72 个压力窗口和 17 个检查点。八轮均能取消和重放。最终公开 Delete 后，11 项原资源逐项核实缺席。Executor 与包装进程各 89 次 FD 枚举全部完整。首条命令运行中的十个采样点均观测到原输出管道，清理后的两份进程清单均确认该命令的标准流已移除。[逐个 Attempt 与慢读观测](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-soak-controls.json)

慢读时两次核对了原 Executor 和命令进程。两者均以 UID/GID 26000 运行，五组 capability 全零、没有附加组，NoNewPrivs 与 AppArmor 强制策略生效。Executor 有两层 seccomp 过滤器，命令有三层。首次离线策略复核因对同一检出的符号链接和真实目录做了路径字符串比较而退出 1。改为核验目录身份、冻结提交及 Git tree 后，使用原来宾归档复核通过。[离线复核原判与修正记录](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-soak-replay.json)

独立的第二台来宾在 100 次相同的生命周期中增加了 16 个 Go 堆观测点。诊断场也保留 303 个终态操作，最终均无活动的受管进程或资源。运行 daemon 的测试进程在初始、百轮完成和关闭后，经 GC 仍存活的堆分别为 773,840、15,910,960 和 935,392 字节。最后显式向系统归还空闲页前后，RSS 分别为 47,724 和 34,036 KiB。FileStore 此时仍保留 5,367,956 字节历史。标准场和插桩诊断采用了不同来宾，两者均只解释所观测的百轮窗口。[逐点堆、RSS、FD 与持久历史](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-lifecycle-memory.json)

## 本地资源上限

每次只运行一台一次性 KVM，来宾为 1 vCPU、1 GiB 内存。宿主 cgroup 将 QEMU 限为 1 核、1,536 MiB、128 个任务，助手限为半核、256 MiB、32 个任务。两者 swap 均为 0。底层物理盘的读和写各限 10 MiB/s、256 IOPS。22 个登记场景共关闭 22 台虚拟机、230 个助手，完成 46 次离线磁盘检查。每场完成后都重新取得原互斥锁，活动 runner 为零。这 22 场的 VM 最高内存读数为 1,127,833,600 字节，任务数最高 45。助手分别为 12,775,424 字节和 9 个任务。独立补验及前述失败的构建助手各有自己的记录。[限额与峰值读数](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-host-limits.json) · [关机与磁盘核验](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-native-closure.json)

## 适用范围

通过范围包括本版专用节点在受管执行身份内运行仓库或模型生成的命令及其后代。跨进程关闭的结论限于具有所有者收据并实际核验的对象。管理员和受信特权进程可以在受管命令树之外独立持有内核引用，`ClosedReferenceDomain` 保持 `false`。Gateway 的凭据代换、预览鉴权和域名策略属于外部服务。跨租户隔离、无限期无泄漏和生产 SLO 均超出本次测量范围。下一里程碑是 M6 性能与发布基线。[路线图](roadmap.md) · [上一版及其失败原件](m5-final-3d1961e.md)
