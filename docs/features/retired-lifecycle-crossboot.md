# 已退役生命周期的两次 boot 验收

`m5-retired-lifecycle-cross-boot-v1` 使用一台独立 Q35/KVM 来宾、同一块 ext4 系统盘、
同一份冻结候选和同一个受限 QEMU 进程。本门已在 `3ee8e280` 的真实来宾中通过。
两个 boot ID、原始归档、测试结果及宿主释放记录见[原生验收](../m5-reacceptance-20261023.md#已退役-attempt-的跨-boot-恢复)。

第一阶段通过生产 daemon 的公共 API 运行一个 restricted 非 root shell，核对准确输出、
自然 exit 23 和原 Start 响应。由原 owner 删除 Container、停止并删除 Sandbox，
复核操作终态、原 keeper/init 的强身份、nsfs 与 cgroup 清理。保存最终 Store、
两个 owner 完整 immutable history 的 inode 与摘要、原强进程身份及公共结果。

宿主在重启前独立收到第一阶段 Go JSON stream、零残留 postflight 和完整退役证据原字节。
只有原 QEMU 的 CPU、内存、swap、pids、设备 I/O 限额仍有效并绑定原启动身份时，
才通过已 pin 的 SSH 通道向具有目标 Q35 UUID、原 boot ID 和原摘要的来宾请求一次
`systemctl reboot`。再次连接时必须看到相同 DMI/磁盘身份和不同 boot ID。

第二阶段先复核源、二进制、原件摘要、挂载环境和空 cgroup 预检。新 boot 中逐一使用生产
`ProcessEvidencePresent` 和 `RestoreProcessHandle` 观察旧 keeper/init，必须证明原身份缺席，
且两者均无法恢复 pidfd。原 Store 在首次打开前须有相同 inode 与字节，原 owner 文件清单、
inode 与字节须一直相同。公开 GetOperation 和原 Start 精确重放，已删除 Sandbox/Container
的 Get 均返回 `not_found`。FileStore 的更新事务可以原子重发相同状态字节，故重放后
比对 Store 摘要。另在新 boot 的独立状态目录正常运行、验证并清理一个新的受限 Attempt，
同样要求原作用域零残留。保留第二阶段的 Go 流、原 pidfd 拒认结果、公共读回、新 owner
原件及最终 postflight。

## 执行和范围

限额 harness 用 `init crossboot` 单独建立关闭的角色，`native crossboot` 需显式传入
`--enable-native`。测试名为 `TestRootfulM5RetiredBootAcceptance`。驱动用
`MYDOCKER_ROOTFUL_M5_CROSSBOOT=1`、`MYDOCKER_CROSSBOOT_PHASE=before|after` 和冻结的
commit、run/VM 身份选择当前阶段；第二阶段额外要求由宿主观测的第一阶段 SHA-256。
普通开发环境可执行 `python3 -m unittest discover -s integration/rootful/reacceptance -p 'test_crossboot.py'`。

**运行中 Attempt** 的跨 boot 留存、公开 Unknown/隔离阶段、后续合法 owner 清理需单独验收。
现有真实 daemon crash 门在同一 boot 中检查原 wrapper 仍可重连。生产恢复只有获得
原 wrapper/pidfd/cgroup 等完整同源证明才能清除身份未知条件。`10fab2bb` 的 `runningboot` 角色已在独立 KVM 验证原终态缺席时的恢复。
[本轮原件与保留状态](../../integration/rootful/reacceptance/evidence/2026-12-02-running-crossboot.json)。quota、
Workspace 和存活 Executor 会话同样需要各自的跨 boot 协议和原生证据。

## 运行中 Attempt 的双 boot 门

`TestRootfulM5RunningBootAcceptance` 使用同一套本地硬限额、原 QEMU、原盘和同一个
prepared-rootfs。第一阶段在非 root 的 restricted profile 下启动固定的 `/bin/sleep 7200`。
公共 Wait 须返回原 Attempt 仍在运行。关闭 daemon 后，分别核对 keeper、init 和 sleep
的强身份、原程序 inode 和实际 cgroup 成员，保存 FileStore 和两组原始启动文件。
宿主取得第一阶段通过的 Go 流、原件摘要以及实际进程和磁盘清单后，再由原来宾
确认三份进程身份和终态文件缺席，并执行一次正常的系统重启。

第二阶段在新的 boot ID 下重开相同 FileStore。三个旧进程身份均须缺席且无法恢复
pidfd。公共 Wait 须保持 Running、未捕获退出结果，并显式携带 ProcessIdentityUnknown。
GetSandbox 须保留原 Container 和 Attempt，GetOperation 须读回同一成功 Start；
尝试删除仍为 Running 的 Container 须得到 failed_precondition。收尾核对空 cgroup、
原运行时进程缺席、无监听中的原控制 socket，并逐项记录盘上尚存的原 owner 节点。
此时保留一项身份未知的 Attempt，供后续有充分证据时处理。验收不手工删除持久状态，
也不推断来宾关机时的 workload exit code。

系统重启请求与实际关机间可能产生合法的终态文件。第二阶段打开 daemon 之前先核对
该文件；若存在，保留原始字节、SHA-256、大小，并核验 checksum、owner、原 wrapper
及关机前从原 pidfd/控制连接取得的 child 身份。对于已验证的后写终态，另外保存公开
Wait 与原件的逐字段比较，包含退出码、signal、OOM 及原计时字段。即使公开恢复结果
与原件吻合，该轮仍不能计为「缺失终态时保留 Unknown」的正例。损坏或不匹配的原件
会导致验收失败并留下原始诊断。正常系统关机与断电的行为边界分别记录。

该角色只接受冻结的 `low-impact-v1`。独立选择 `init runningboot`，按同目录说明完成
创建、预检、准备，并显式执行 `--enable-native native runningboot`。
第一阶段传入 `MYDOCKER_ROOTFUL_M5_RUNNINGBOOT=1` 及 `MYDOCKER_RUNNINGBOOT_PHASE=before`；
第二阶段由已验证的宿主提供同一 run/VM 身份、不同 boot 和第一阶段的 SHA-256。
两阶段的原始 Go 流、postflight 和原盘归档均需通过才可登记正例。

## 公开 OCI 的活动 Workspace 保留

`TestNativePublicExecutorWorkspaceCrossBootBefore` 使用单独的一次性来宾和同一块测试数据盘的两个 ext4 分区。仅设置 `MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=workspace-crossboot-before` 才会选择该阶段。前置准备、第二次启动和独立核验由两阶段驱动执行。角色沿用公开 OCI 重启用例的 11 项原始收据、原 actor、keeper、PID1、应用进程、Running、公开 Wait 尚未满足以及 Start operation 的检查。

第一阶段在同一 Sandbox 创建配额 Workspace，将其以 RW 附挂给固定的受信 E。应用把自己的 incarnation 写入 `/workspace/executor-io-readback`，同步后重新打开并读回。夹具通过原存储 actor、真实 mountinfo、已校验的状态、配额 ready 记录以及数据目录中的实际文件核对同一来源。Workspace 租约拥有独立的 pin 和 mount 收据。第一代 daemon 正常退出后，来宾监督进程保留原 actor。宿主收取第一阶段原件后，监督进程再次确认活动身份、原租约和数据，再重启同一来宾。

第二阶段用原 GPT、分区 UUID 及 ext4 UUID 识别数据盘，以只读且禁止 journal replay 的方式挂载。新 daemon 使用原 ELF 和包含 Workspace provider 参数的原 argv，必须在发布 API listener 前因原 actor 丢失而退出。启动前后分别核对原状态、Workspace/Attempt 绑定、历史 ready 字节、项目号、目录 inode 与 generation，以及同一 marker 的身份和字节。第二阶段的独立测试把首次启动原件中的四组强身份传入生产 ProcessEvidencePresent 和 RestoreProcessHandle，并保存四个拒绝结果。旧 PID 槽的数值变化另作为诊断记录。该门证明保守拒绝和原件保留。跨启动后的实际挂载、终态、公共删除与配额归还需要独立证据。
