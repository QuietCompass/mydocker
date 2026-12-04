# M5 有界顺序生命周期压力门

`TestRootfulM5LifecycleStressAcceptance` 验证一个稳定 Sandbox 中连续 32 个
`restricted-v1` prepared-rootfs Attempt。该门已在 R6 候选
`652d1d12cb33f5aa174bcedec655f79d341e2fd9` 的独立 KVM 通过并正常关闭，见
[本轮记录](../m5-reacceptance-20261023.md#第六轮完整结果与-2026-10-29-复核)。
2026-10-29 的资源受限复验另在 `1cd2a639b8f9c74c0fd591eae7d60d24b97685da`
完成同一 32 次场景、逐次原身份释放和正常关闭。原生测试、postflight 与归档均退出 0；
首次封存校验因 Python `-I` 的模块导入失败，原 driver 退出 1 保留。
使用原冻结校验器的绝对路径导入后，只读复核原证据退出 0，没有重跑 native。
完整记录见[受限本地复验](../m5-reacceptance-20261023.md#受限本地压力复验与校验器修复)。
各结论只绑定各自 revision；不表示完整 M5 或长期压力门已通过。

每次 Attempt 通过公共 API 创建和启动，以非 root 身份运行固定 `/bin/sh` 命令，
输出唯一编号后自然 exit 23。测试要求准确输出、终态没有 unknown condition，
随后使用原 operation ID 重放 Start：返回的原响应、持久 operation 和输出必须不变。
重放不创建新的 Attempt，不重新执行 workload。

在启动下一 Attempt 前，测试删除当前 Container，并验证原 init 的强进程身份已
消失、PID/mount namespace 没有任何进程/线程/FD 引用或 host nsfs mount pin、Attempt cgroup 已删除，且
owner 目录只包含精确的原始 immutable history。每次清理事实和对应的原始身份、
namespace、Start/重放响应、终态及输出分别存入 `attempt-00.json` 至
`attempt-31.json`，同时保存每轮释放时的完整 host mountinfo。Sandbox keeper 的进程和不可变原件必须始终保持不变。

第 4、8、16、24、32 次结束后记录五个 checkpoint，并优雅停止、重开同一测试进程内
的 daemon 实例。checkpoint 包含 retained owner 数、普通文件数和字节数、测试进程
FD 数、goroutine 数、原始 `/proc/self/status` 和 Sandbox 的子 cgroup 名称。
每个 checkpoint 只允许 `keeper` 子 cgroup，并要求 owner 数为已完成 Attempts + 1。
retained history 随次数增长是当前持久化设计的预期行为，不能计为 active leak；
FD、RSS 和 goroutine 数据包含测试器及 daemon，只保留为诊断趋势，未设性能阈值。

最后经公共 API 停止和删除 Sandbox，检查全部 33 个 owner 的原始文件、强进程身份、
专用 cgroup root、host mount 表、API/control sockets 和终态事件。namespace 检查有
明确时间边界：每个 Attempt 的 namespace 在 Delete 后、下一次 Create 前检查；
已释放的 nsfs inode 可能被后续无关 namespace 复用，因此最终不把旧 inode 数值
再次当作当前身份。最终只重新检查持续持有到 Sandbox 删除时的 keeper namespaces；
所有历史原件和强进程证据仍逐个检查。纯假 proc 夹具覆盖 inode 复用与 keeper 真泄漏。

任何断言或失败清理错误都使测试失败；已有 `t.Errorf` 时不发布成功 cleanup 文件。
失败清理使用新的 deadline、实际 daemon Stop/Wait 和公共 API，并保留错误及最终可读
state 原件，不递归删除 cgroup、mount 或 runtime 目录来掩盖残留。

在默认关闭的 `linux && amd64 && mydocker_rootful` build tag 下，必须通过已有 rootful
预检，使用专用可销毁的 fresh QEMU Q35 VM、空 cgroup root、root-owned 路径和明确
disposable attestation。基础工作根最长 8 字节，同时在首次 mutation 前检查实际 API
与最长 owner control socket 的 Linux 长度限制。本门额外要求：

| 参数 | 要求 |
| --- | --- |
| `MYDOCKER_ROOTFUL_M5_STRESS` | 精确为 `1` |
| `MYDOCKER_ROOTFUL_M5_STRESS_COMMIT` | 冻结候选的 40 位 commit |
| `MYDOCKER_ROOTFUL_M5_STRESS_RUN_ID` | 本次唯一 run ID |
| `MYDOCKER_ROOTFUL_M5_STRESS_VM_UUID` | 非零 UUID，与实际 QEMU Q35 DMI 匹配 |

证据保存在专用工作根的 `m5stress/`，runtime 为 `r5z/`；两者必须在运行前不存在。
run ID 保存于 environment 原件，不用于复用已运行目录。

```bash
# 仅在完成预检的一次性 VM 中运行一次：
go test -tags=mydocker_rootful ./cmd/mydockerd \
  -run '^TestRootfulM5LifecycleStressAcceptance$' -count=1 -timeout=20m -v

# 普通开发机上的纯夹具与空集编译：
go test -tags=mydocker_rootful ./cmd/mydockerd -run '^TestM5Stress' -count=1
go test -race -tags=mydocker_rootful ./cmd/mydockerd -run '^TestM5Stress' -count=1
go test -tags=mydocker_rootful ./cmd/mydockerd -run '^$' -count=1
```

32 次是固定 correctness/stress 输入，不是吞吐或稳定性承诺；15 分钟场景 deadline
只是防止测试无限阻塞，20 分钟测试进程上限给失败清理留出时间。该门不包含 OS
进程 crash、reboot、长时间或并发压力、高输出/慢消费者、storage/Workspace/I/O quota、
完整 network 或 Executor。它不修改现有 benchmark 边界、不产生性能结论，不单独
证明内存/FD 永不增长或长期运行无泄漏。

## 100 次顺序生命周期门

`lifecycle-stress-100` 使用独立测试 `TestRootfulM5LifecycleStress100Acceptance`。
在上述专用 Q35 VM 预检通过后，额外设置 `MYDOCKER_ROOTFUL_M5_STRESS_100=1`，并提供同表的
commit、run ID 和 VM UUID。每次从空的 `m5stress100/` 与 `r5h/` 启动。原 32 次开关、测试、
scope、目录和 checkpoint 均保持原契约。两者使用同一套逐 Attempt 原件、释放检查和操作重放。

100 次使用 `attempt-00.json` 至 `attempt-99.json`，每次 Delete 后保留 host mountinfo。
第 4 次、8 的整数倍直至 96、以及第 100 次采样并重开 daemon，共 14 次。
最终复核一个 keeper 与 100 个 Attempt 的历史，并检查 303 个公共操作的成功终结事件。
场景 deadline 为 60 分钟，Go 测试上限 65 分钟，分别用于中止挂起操作和留出失败收尾时间。
每轮只运行一个 Attempt，覆盖同一 Sandbox 的顺序复用。长期运行、并发、不同轮次的独立 VM
重复性和资源增长速率均需各自的验证。

```bash
# 仅在通过预检的独立 VM 内运行，保存原始结果
MYDOCKER_ROOTFUL_M5_STRESS_100=1 go test -tags=mydocker_rootful ./cmd/mydockerd \
  -run '^TestRootfulM5LifecycleStress100Acceptance$' -count=1 -timeout=65m -v
```

限额 harness 的 `stress100` 角色从候选的 `low-impact-v1` 读取并核验实际限额，
普通 `init` 只建立原十个角色。显式 `init stress100` 建立本轮配置，原生步骤还要求
`--enable-native`。归档验证对照同一候选、VM/boot、100 份退出与重放记录、100 份
释放时挂载表、14 个 checkpoint、303 个终态事件、最终 Store 与 postflight。校验器逐次从
Sandbox 与 Attempt ID 计算预期 cgroup 路径，读回该轮 mountinfo，对照原 PID/mount
namespace 的类型与 inode 检查 nsfs 引用，同时核验最终进程扫描。

2026-12-01 的限定场景已在 `07a15994` 通过。逐次清理、14 个检查点、303 个终态操作及实际宿主限额见[原生结果](../m5-reacceptance-20261023.md#100-次顺序生命周期压力)。
