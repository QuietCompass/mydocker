# M5 专用节点验收 · 3d1961e

本版 16 项正式场景已全部通过，包括故障恢复、100 次 Attempt 生命周期及一小时慢读。独立百轮堆诊断也已完成。双 Sandbox 补验第二轮中，公开 Wait 将仍存活的原命令标成 `unknown`，因此本版 M5 总体验收仍开放。上一冻结版本的裁定与原件单独保留。[本版正式矩阵](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-native-matrix.json) · [上一版报告](m5-final-327915b.md)

本轮验收的本地提交为 `3d1961e049c95dbf0d63d8624c041192ecf02ffe`，重建仓库中的对应提交为 `6e3723905d791de4eafc3f0e7618d2ba8ef762b3`。两者的 Git tree 均为 `3b7ae5d518c8d14358b33ab1430774f43104f45f`。从独立 Git bundle 恢复到空仓库，再与普通测试的源码包、原生来宾冻结清单逐文件比较，1,648 个文件的 SHA-256 全部一致。[GitHub 上的冻结源码](https://github.com/QuietCompass/mydocker/tree/6e3723905d791de4eafc3f0e7618d2ba8ef762b3) · [恢复核验](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-source.json)

## 适用的信任边界

本轮按项目确认的专用 Linux 节点验收。内核、管理员、mydockerd、shim 和管理员按摘要登记的 Executor 受信。未知仓库内容、模型生成的命令以及这些命令创建的子进程处于隔离边界内。管理员为执行器单独保留 UID/GID 池，daemon 持久登记分配；节点上的其他服务须遵守该身份划分。Gateway 持有控制通道凭据并负责应用层的凭证代换和预览授权。本报告分别记录节点实际强制的限制和 Gateway 的部署责任。[执行器身份租约](features/executor-security.md#executor-admission-identity-and-filestore-v17-development) · [Gateway 与 Executor 的责任](features/coding-agent-workloads.md#agent-runtime-gateway)

运行时按原 pidfd、收据、挂载和配额项目判定能否释放资源。管理员在受管树外另行保留的文件或挂载属于宿主管理职责。`ClosedReferenceDomain` 保持其原有含义，成功清理只能证明相应收据和受管对象的状态。[命令树的环境约定](features/executor-command-tree.md#supported-environment-and-remaining-reference-boundaries)

原生试具会为每个 Attempt 生成控制通道令牌，写入登记镜像的 Executor 私有配置。Executor 读取该配置，命令子进程受到单独的访问策略约束。Gateway 的上游服务凭证由客户端持有；这里对合成凭证的观察范围限定在测试列出的对象。Workspace 文件导出使用认证命令从受管挂载读取指定文件，公开 Workspace API 提供创建、查询、列举和删除。[OCI 试具](../cmd/mydockerd/public_executor_native_fixture_linux_amd64_test.go) · [Workspace 与凭证契约](features/coding-agent-workloads.md)

## Workspace 退役

本版修改了卸载 Attempt overlay 前的检查。actor 向原 Workspace 数据来源重读 holder 的归还记录，核对清理 operation、pin intent 和 boot。对于已经封存的挂载，还会逐项匹配原 mount intent、挂载回执以及 pin 回执。证据缺失或不匹配时，清理在卸载前停止。[实现与回滚契约](features/storage-quotas.md)

通过公开 API 创建一个 Workspace 后，读写和只读两个 Attempt 依次使用同一份数据。两次删除各自重放成功，最终删除 Workspace 时核对了两条独立的 holder 归还记录。原生、宿主驱动和独立审计退出码均为 0，15 个镜像助手及虚拟机全部退出。[Workspace 归还记录、原件摘要与宿主限额](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-workspace-return.json)

## 普通验证与流描述符

AutoDL 使用 Go 1.22.2 单核运行格式检查、构建、vet、rootful 标签编译、普通和 race 测试。16 条命令均退出 0。普通和 race 各通过 11,654 项、跳过 12 项、失败 0 项。五条定向命令随后在一次性 KVM 中以普通模式补跑了这 12 个具名用例，全部通过。在普通与 race 原始记录中另定位了 78 个与准入、权限、命令流、故障和资源归属相关的顶层测试，含子测试两种模式各通过 336 项。[全仓结果](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-ordinary.json) · [来宾补验](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-guest-go-contracts.json) · [逐项测试与适用范围](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-unit-contracts.json)

两台专用来宾各完成了一次真实的公开命令流。第一轮采集器报告丢失事件，七个借入的描述符都保留为未确认。第二轮使用同版二进制和相同宿主上限，记录 173,116 条事件，丢失为零。按原监督进程、其线程共享的文件表和每次返回的槽位逐个核对，七个借用的描述符均在同组另一线程成功关闭。该轮取消重放、两个流的 EOF 及 11 对创建与释放收据均通过。[两轮结果及离线重放依据](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-stream-borrow-closure.json)

## 原生验收环境

本地压测和故障测试只在一次性 KVM 中串行执行。来宾为 1 vCPU、1 GiB 内存。宿主 QEMU 上限为 1 核、1.5 GiB 内存和 128 个任务，镜像助手上限为 0.5 核、256 MiB 和 32 个任务。两者均禁用 swap，所在物理盘读、写各限 10 MiB/s 和 256 IOPS。每场按内核读回值核验，关机后核对资源所属并交回同一把独占锁。[资源配置与核验记录](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-workspace-return.json)

16 台正式来宾与 160 个镜像助手均已退出。QEMU 的 124 次内核读数中，最高内存峰值为 1,135,955,968 字节，最高任务数为 44。助手的 320 次读数中，两项最高值分别为 19,243,008 字节和 12 个任务。全部读数的 swap 使用和宿主 cgroup OOM 计数均为零。[各场实际限额、峰值和时间范围](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-host-limits.json)

## 故障恢复和正式压力

| 场景 | 本版观察 |
| --- | --- |
| Workspace 与端口 | 读写重试、双盘 I/O、真实重启后的 Workspace 保留、四轮端口与 Workspace 分配和释放 |
| 创建、删除与持久化故障 | 创建中断保留原收据；删除的释放进度从 10 项恢复至 11 项，重放使用相同 operation；FileStore 已落盘但响应丢失后可恢复 |
| OOM 与进程崩溃 | 原 Wait 保留 OOM 终态；daemon 进程崩溃后可以重连。prepared-rootfs 的原 supervisor 丢失时，keeper 仍存活，终态缺席，删除返回 `failed_precondition` 并保留 7 份 Attempt 与 6 份 Sandbox 收据 |
| 交互、时限与控制端口 | PTY、后台命令、命令级和 Attempt 级时限分别通过；控制端口场删除后基于原所有权检查的接口数和规则表数均为零 |
| 100 次生命周期 | 100 次 Start 重放及逐次清理，14 个检查点，最终 303 个终态操作，结束时原受管进程及活动资源均已清空 |
| 一小时慢读 | 八轮累计保持 3,610.386 秒，3,600 次状态查询、72 个压力窗口和 17 个检查点；八轮均可取消、重放和清理，公开 Delete 后 11 项原资源逐项确认缺席 |

每个正式场景的原生、宿主驱动及独立审计退出码均为 0。跨重启场的第一次运行在第一 boot 完成后被过期的试具版本和摘要拦下。监督进程故障场的第一次运行在注入故障前因来宾认证失败，驱动首次关机也失败，随后用核实过身份的原来宾正常关机并收齐助手。两场都保留失败记录，修正验收工具后分别在全新来宾上按原断言通过。[逐场命令、boot、原件摘要及观察结果](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-native-matrix.json) · [失败原件及最终关闭核验](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-native-closure.json)

慢读场中，Executor 与命令在两次原进程读回时均为 UID/GID 26000，五组 capability 全零，无附加组，NoNewPrivs 已启用。两者分别有两层及三层 seccomp 过滤器，AppArmor 为强制模式，设备与 devpts 匹配本次 Create 收据。89 个时点都确认了原控制与日志管道。Executor 的 89 份文件描述符清单均完整，包装进程的 89 份清单有 3 份在枚举与识别之间各差一个描述符。要求全表完整的离线检查退出 1；从同一原件逐个复核已识别对象后，首条命令的十次观测均找到其输出管道，清理后的两份完整清单均确认原命令的标准流已移除。三个缺项的身份仍未知。[策略、设备及逐次清单的复核范围](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-soak-controls.json)

第二台来宾在同一版本重复 100 次生命周期，追加 16 个 Go 堆诊断点。两场均确认 303 个终态操作，结束时均未发现仍活跃的受管资源。诊断场观测的是运行 daemon 的测试进程。初始、完成百轮以及关闭后，GC 存活堆分别为 779,296、15,927,720 和 936,144 字节。最后一次显式归还空闲页前后，RSS 从 47,508 降至 34,340 KiB，此时 FileStore 仍有 5,368,036 字节持久历史。标准场的进程 FD 数在首尾均为 13。[两场逐点堆、RSS、FD 与持久历史](../integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-lifecycle-memory.json)

## 存储、文件导出与出站网络

公开 Workspace 和 Attempt 可写层分别设置 ext4 project quota。两个项目各自触及字节上限和 inode 上限时，四次均由内核返回 `EDQUOT`。公开删除后，原项目的用量与限额归零。在另一台来宾中，认证命令从只读 Workspace 的指定文件导出 40 个字节，按两个游标读回 16 和 24 字节，SHA-256 与原文件一致，两个流均取得 EOF。[项目计账、归还与导出文件逐帧摘要](../integration/rootful/reacceptance/evidence/2026-12-06-3d1961e-workspace-network.json)

网络场在来宾内设置四个合成目标，每个目标都先确认 TCP 和 UDP 服务可达。公开 OCI Sandbox 只授权一个目标的两个端口时，八个请求中两项取得匹配响应；使用空授权列表时，八个请求均未取得响应。服务端计数与两轮结果一致，各场均正常退役。[请求、响应、内核规则与原资源收据](../integration/rootful/reacceptance/evidence/2026-12-06-3d1961e-workspace-network.json)


## 相邻 Sandbox 删除后的在运行命令

两个独立来宾使用同一份试具。第一轮在删除相邻 Sandbox 后确认原命令仍能接收一个字节，得到退出码 37 并完成清理。来宾退出 0。宿主校验器使用了错误的游标字段名，退出 1。按协议字段 `next_cursor` 和 `has_more` 重读原包，复核退出 0。

第二轮是真实的运行时失败。原命令先返回 11 字节就绪输出。删除相邻 Sandbox 后，保留的原 pidfd、启动时间、可执行文件及 cgroup 身份仍一致，公开 Wait 却返回 `unknown` 和 `resource temporarily unavailable`，报告输入已关闭。两路输出都没有 EOF 或退出记录。试具在发送下一个字节前停止。来宾与宿主驱动均退出 1，原虚拟机与十个助手正常退出，宿主关闭审计退出 0。原记录没有具体系统调用，无法单凭该错误确定故障点。[两轮公开读回、原件摘要及退出状态](../integration/rootful/reacceptance/evidence/2026-12-06-3d1961e-peer-command.json)

另一个双 Sandbox 场景取得了各自的文件标记、UID 26000/26001 及各自的 11 份在线收据。Violet 命令正常退出 0，完成收尾。Amber 在试具释放输入前已经返回 `unknown`，之后也未得到退出码，进程树清理因无法证明静止而停止。错误文本与上面的第二轮相同，两份原件均未记录具体系统调用。来宾与驱动退出 1。虚拟机和十个助手全部退出，关闭审计退出 0。余下四个旧版补充场在新版本冻结后停止排队。[双活文件与命令终态原件](../integration/rootful/reacceptance/evidence/2026-12-06-3d1961e-owned-roots.json)
