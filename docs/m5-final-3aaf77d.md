# M5 专用节点验收 · 3aaf77d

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

## 验收进度

本版原生隔离、故障恢复与压力结果仍在采集。上一版的 16 项正式场与另一次百轮堆诊断均已封存，见[上一版逐项结果](m5-final-3d1961e.md)。
