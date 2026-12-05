# M5 专用节点验收 · 3aaf77d

本轮复验关注一个公开接口可见的故障。在上一版本 `3d1961e` 上，删除相邻 Sandbox 后，原命令仍存活，公开 Wait 却将它标成 `unknown`，输入也被标成已关闭。试具在发送下一个字节前停止。相同场景的另一次运行成功，往返数据与终态均有原件。[上一版两轮对照](m5-final-3d1961e.md#相邻-sandbox-删除后的在运行命令)

## 送验源码与信任边界

本地提交为 `3aaf77d7fd15a43763247c3b5b8fb53dc0f1e6f5`，重建仓库的提交为 `682e08e166513d7b4c5d101c3c10452e986f9e57`，Git tree 为 `a99e6c9185fa2cd94b758af67882954edcd08ea8`。从 GitHub 重新取回的 1,664 个文件与送往 AutoDL 的清单逐项匹配。原生验收使用同一源码清单和既有本地限额。[GitHub 冻结源码](https://github.com/QuietCompass/mydocker/tree/682e08e166513d7b4c5d101c3c10452e986f9e57) · [重取校验](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-source.json)

验收沿用专用节点的信任边界。内核、节点管理员和明确批准的受信运行时属于可信计算基。命令及其后代使用受管身份并受进程、文件、设备、网络、输出和配额策略约束。具体检查以本版原件为准。[专用节点的既有约定](m5-final-3d1961e.md#适用的信任边界)

## 运行时修改

PID1 核对原 AppArmor 对象时，如果只读路径查找返回 `EAGAIN`，最多使用同一父目录 FD、路径和解析约束打开四次。成功后继续核对原对象。策略写入只有一次打开机会；已加载策略没有返回 revision 时仍会失败。公开错误会标明失败的命令动作，监督进程身份检查的错误会区分控制帧发送前后。上轮只有 errno，没有具体系统调用，因此无法追溯证明它由哪一次读取引起。[执行器 ABI](features/external-executor-runtime-abi.md)

## 普通测试与竞态检测

AutoDL 单核环境使用 Go 1.22.2 完成格式检查、构建、vet、标签编译、普通与竞态测试。16 条命令全部退出 0；普通和 race 各通过 11,670 项，各有 12 个环境依赖用例跳过。原始 Go 事件还分别确认了受限只读打开遇到瞬态错误、已加载策略 revision 读取失败、命令输出查询和确认帧失败时保留原错误的回归断言。[完整命令与跳过记录](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-ordinary.json) · [具名断言、用例源码和两种模式的原始事件](../integration/rootful/reacceptance/evidence/2026-12-06-3aaf77d-unit-contracts.json)

## 验收进度

本版原生隔离、故障恢复与压力结果仍在采集。上一版的 16 项正式场与另一次百轮堆诊断均已封存，见[上一版逐项结果](m5-final-3d1961e.md)。
