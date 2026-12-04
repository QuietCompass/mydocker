# Same-boot OS daemon SIGKILL 验收

2026-12-02，`1b30ff73` 在受限的独立 Q35/KVM 来宾通过此门。两次原 daemon 均由
pidfd 发送 SIGKILL，并由实际 WaitStatus 确认。重启 daemon 后，两次原 Attempt 均
自然退出 23，最终公开删除与宿主资源清理通过。[该轮证据](../../integration/rootful/reacceptance/evidence/2026-12-02-daemon-oscrash.json)

`TestRootfulM5OSCrashAcceptance` 运行实际构建的 `mydockerd` 子进程，通过公共
`pkg/client` 创建一个 Sandbox 和两个顺序 Attempt。每个受信、非 root 的 probe
先输出含 NUL/非 UTF-8 的 stdout/stderr 前缀，然后等待 root-owned release nonce。
测试在此时通过 clone-time pidfd 对 daemon 发 SIGKILL，并要求唯一 `Wait` 的实际
结果为 signal 9。它没有向 workload 发信号或再次调用 Start。

准备阶段通过同一 Container、Attempt 和 cursor 的公共日志 GET 等候两路完整前缀。
写入端提交帧时会短暂持有排他锁，读端可返回带 request ID 的 HTTP 503。
只有服务端明确标记可重试的 `unavailable` 才在原 deadline 内读取同一页；
每页最多接收 32 次连续拒绝。缺文件、错误身份、其他错误和前缀不符立即结束验收。
原始测试输出记录首次拒绝的 request ID、cursor、错误文本以及每个 Attempt 的拒绝总数。
读取成功后才消费该页。原始输出页和 SHA-256 校验继续适用。

重新启动同一 production daemon 路径、state 和 runtime 后，测试要求原 keeper、
init、workload、namespace、完整配置和 launch 原件、原 Start operation 及日志前缀
保持不变；exact-Attempt wait 必须仍为 Running、没有 unknown condition。
只有上述读回全部通过后才发布 release，要求原 workload 自然 exit 23，完整二进制
输出及 footer 完成。删除第一 Attempt 后在同一 Sandbox 重复第二 Attempt，最终经
公共 API 删除，检查强进程身份、namespace 引用、专用 cgroup、host mount、控制
socket 和精确 immutable stopped history。最后一个 daemon 须优雅 exit 0。

每次 daemon launch 分别保留 stdout/stderr、结构化 argv、二进制 SHA-256、强进程
身份与 clone-time pidfd 声明；每次退出记录实际 WaitStatus、requested signal、
exit code 和错误。已发出的终止请求不能在超时后改成其他信号：KILL 的未完成 Wait
在失败清理时继续等待原 KILL；确认回收后用新的 deadline 重启并经公共 API 清理。
任何清理失败都会保留为测试错误，不能把残留当作成功。

只允许在经过 README/rootful 工作流预检、专用且可销毁的 fresh QEMU Q35 VM 内运行。
先设置既有 rootful 环境参数，再设置这些额外参数：

| 参数 | 含义 |
| --- | --- |
| `MYDOCKER_ROOTFUL_M5_OSCRASH=1` | 显式启用此门 |
| `MYDOCKER_ROOTFUL_M5_OSCRASH_COMMIT` | 当前独立候选的 40 位 commit |
| `MYDOCKER_ROOTFUL_M5_OSCRASH_RUN_ID` | 本次唯一 run ID |
| `MYDOCKER_ROOTFUL_M5_OSCRASH_ENVIRONMENT_ID` | 本次环境声明 |
| `MYDOCKER_ROOTFUL_M5_OSCRASH_VM_UUID` | 与实际 DMI 完全匹配的非零 UUID |
| `MYDOCKER_ROOTFUL_M5_OSCRASH_DAEMON` | 本候选构建的 root-owned 生产 daemon 绝对路径 |

VM 内唯一正式执行命令：

```bash
go test -tags=mydocker_rootful ./cmd/mydockerd \
  -run '^TestRootfulM5OSCrashAcceptance$' -count=1 -timeout=15m -v
```

普通开发机只运行纯回归与空集编译：

```bash
go test ./cmd/mydockerd -run '^TestOSCrash' -count=1 -timeout=60s
go test -race ./cmd/mydockerd -run '^TestOSCrash' -count=1 -timeout=60s
go test -tags=mydocker_rootful ./cmd/mydockerd -run '^$' -count=1
go vet -tags=mydocker_rootful ./cmd/mydockerd
```

纯回归只启动受信的本测试二进制子进程，检查真实 SIGKILL/Wait、超时后请求不变、
延迟退出后的原 Wait 结果、missing ProcessState 的失败关闭；不做 namespace、mount、
cgroup 或特权操作。若内核未提供 clone-time pidfd，启动直接失败并立即清理尚未被
Wait 回收的独占子进程；该降级仅供错误清理，不能产生本门通过结论。

此门不覆盖跨 boot、首次 discovery 的日志封口窗口、setup/persistence/shim crash、
Workspace/storage/I/O 配额、完整 Executor 安全或长期 stress。它不生成 benchmark。

## 公开 OCI Executor 的同 boot daemon 崩溃

`TestNativePublicExecutorOSCrash` 使用一个固定的受信 OCI Executor 和原 storage actor。
在通过一次性 Q35 来宾预检后，将 `MYDOCKER_PUBLIC_EXECUTOR_SCENARIO` 设为 `oscrash`，
并给测试程序传入 `-test.run '^TestNativePublicExecutorOSCrash$' -test.count=1 -test.parallel=1`。
来宾需要在干净的生产候选源码中以 `-buildvcs=true` 构建
`/opt/m5-public-executor/bin/mydockerd`。测试检查其 Go 主包、操作系统、架构和版本记录。
外置测试覆盖文件只供 `go test -c` 编译验收程序。生产 daemon、shim 和受信应用均使用原候选源码。

公开 Start 和就绪日志成功后，测试通过两条独立连接查询原 Sandbox 内的应用，并分别在
daemon 崩溃前和恢复后保存查询结果。其间只对第一代 daemon 的原 pidfd 发送 SIGKILL。
唯一 Wait 确认实际 signal 9 后，仍持有原身份的 actor 客户端须在 daemon 停机窗口内
成功验证原配置。第二代 daemon 采用相同的二进制、参数和持久存储。两代强进程身份须不同，
boot 相同。恢复后的公开 Start operation、原 Running 进程、11 项已采纳资源、Sandbox
keeper、网络 namespace、公开日志流及应用 incarnation 均须与崩溃前读回一致。
随后公开 SIGTERM、精确 Attempt Wait、Delete 分别验证捕获 exit 0、11 项原资源均已消失、
专用 cgroup 与挂载已回收。第二个 daemon 的真实 Wait 必须为优雅 exit 0。

每次运行独立留存 `daemon-{1,2}-{start,wait}.json`、两代标准输出和错误输出、
`oscrash-{before,after}-{actor,operation,summary,present}.json`、
停机窗口内的 actor 配置验证记录及最终的公开 Wait 和资源读回。失败时保留原始阶段、
已产生的文件、私有 journal 阶段和原始 stderr。本门仅验收同一 boot、原 actor 存活的恢复。

## 公开 OCI 活动 Attempt 失去旧 boot 的 actor

专用双 boot 测试角色运行一个固定 OCI Executor。第一阶段的
`TestNativePublicExecutorCrossBootBefore` 从生产候选启动实际 daemon，原 actor 的父进程为
来宾内独立监督者。测试读取应用 ready、认证 discovery、精确 Attempt 的 pending Wait、
原 Start operation 和 11 件原始资源。第一代 daemon 优雅退出并移除公共 socket 后，
原 actor 仍需通过配置认证。测试正常返回，由来宾监督者持有原 actor 和唯一 Wait。

主机保全第一阶段原件的摘要，并在同一受限 QEMU 上确认重启请求。发起 systemd reboot
前再次读回原 actor、keeper、PID1、固定 E 的强身份和原 cgroup。第二阶段在相同 VM UUID、
不同 boot、相同原盘上只读挂载现有文件系统，比较旧 actor/进程与 cgroup 的身份。再次启动
同配置的生产 daemon 一次，要求其明确因原 actor 无法恢复而退出，且公共 socket 全程未发布、
旧元数据和资源未被该次启动改变。系统关机阶段产生的终态和 journal 记录独立保留。
此门验证旧 actor 丢失时的拒绝恢复。跨 boot 接管及真实替代资源操作不属于测试步骤。

## 同 boot 的 prepared-rootfs Attempt supervisor 丢失

`TestRootfulM5SupervisorLossAcceptance` 专门检查一个运行中 Attempt 的原
`mydocker-shim` PID 1 消失之后，生产 daemon 在同一次来宾启动内能确认哪些事实。
已有三个独立的通过记录。prepared-rootfs 的同 boot daemon SIGKILL 门保住了两个
Attempt 的原 wrapper，正常 reopen 门中的两个工作负载均自然退出 23，
Running 跨 boot 门观察到 keeper、wrapper 和用户进程三个旧身份全部失效。
[daemon SIGKILL](../../integration/rootful/reacceptance/evidence/2026-12-02-daemon-oscrash.json) ·
[正常 reopen](../../integration/rootful/reacceptance/evidence/2026-12-03-prepared-reconnect.json) ·
[Running 跨 boot](../../integration/rootful/reacceptance/evidence/2026-12-02-running-crossboot.json)

新门沿用独立 Running 来宾的固定非 root `/bin/sleep 7200`。完成一次正常 daemon
重开后，先检查公共 Wait 仍 pending，持久 launch/config 的 owner 和摘要保持一致，
控制连接返回原 workload 子进程的身份，Attempt cgroup 中只有原 wrapper 与固定程序。通过
原 pidfd 检查安装的 shim inode 以及内核中 namespace PID 1 的身份，核对
6 项 Sandbox 回执和 7 项 Attempt 回执。当 daemon 仍在服务时，测试对原 wrapper
的 pidfd 发送一次 SIGKILL。它持有原 workload 与 keeper 的不同 pidfd，分别
验证原 workload 已消失，keeper 仍存活。两次进程消失观测只支持存在性判断。

故障后先记录当前 daemon 的 Wait，再主动重开 daemon。两个时点均要求相同
Container/Attempt 的 Wait 未满足，原 pending outcome 无退出码或信号。重开后
还须有 `ProcessIdentityUnknown / DaemonRecoveryEvidenceMissing`。原 Start
operation、Sandbox 活动占用、此前的 13 项回执、四个 immutable 文件和空
Attempt cgroup 的设备号及 inode 全部保留。公开 Delete 必须返回
`failed_precondition`。本门预期原 owner 没有 workload terminal；如发现该文件，
先保全原始字节，再将该轮记为当前场景未命中。

独立角色在固定的空 Q35/KVM 来宾中运行。沿用原 rootful gate、prepared rootfs、
短 work root、空委派 cgroup 与 shim 路径。在来宾设置
`MYDOCKER_ROOTFUL_M5_SUPERVISOR_LOSS=1`，以及
`MYDOCKER_SUPERVISOR_LOSS_COMMIT`、`MYDOCKER_SUPERVISOR_LOSS_RUN_ID`、
`MYDOCKER_SUPERVISOR_LOSS_VM_UUID`。宿主驱动应将 commit、run ID、来宾 DMI、
实际 boot 与源码清单逐项核对。运行入口如下。

```sh
mydockerd.test -test.run '^TestRootfulM5SupervisorLossAcceptance$' -test.count=1 -test.parallel=1 -test.v -test.timeout=8m
```

收集 `$MYDOCKER_ROOTFUL_WORK_ROOT/m5super` 内的故障前后原始记录、两份 Wait、
重开/拒删后的 state 及 `result.json`。验后预期原 keeper、活动资源占用及历史
仍留在本来宾。应先保全原件，再由独立宿主驱动正常关闭此专用来宾，核对原机、
磁盘、helper 和验收锁。这一角色与要求来宾内零残留的普通 teardown 分开调度。

冻结工具将本门登记为单独的可选 `supervisorloss` 角色。默认角色表保持原样。
专用宿主运行单套驱动的 `--role supervisorloss --enable-native`。在实际 Go 用例
结束后，独立来宾 postflight 从 procfs 复读原 keeper 的启动时钟、cgroup、
shim inode 与控制监听 FD，检查已故 wrapper 和子进程的原身份缺席，复读
原空 Attempt cgroup、两个 owner 下的四个文件及未产生 terminal 的事实。
宿主将同一份 raw archive 里的公开 Wait、拒删、两份 v19 state、故障送达记录
以及 postflight 连接到同一 UUID、boot、commit、run ID，另行核对正常关机。

### 原 supervisor 故障场景中的资源读数和时间边界

`supervisorloss` 在同一 Sandbox 上记录故障前的原 keeper 和 Attempt PID1，以及恢复后保留的原 keeper。每次读取在原 pidfd 的两次强身份检查之间完成。原件 `supervisor-measurements.json` 包含 `/proc/<pid>/status` 和完整 FD 编号。独审从中读出各进程自己的 VmRSS（KiB）、线程数和 FD 数。RSS 含共享页，不能相加为系统增量成本。该样本仅代表一次运行、一个 Sandbox 和一个活动 Attempt。keeper 属于 Sandbox，PID1 属于该 Attempt。

同一来宾 Go 测试进程在向原 pidfd 请求信号前启动单调时钟，保存 API/内核观察点的纳秒偏移。原件区分信号调用返回、观测到 PID1 退出、观测到子进程退出并复验 keeper、先前服务的 Wait、daemon Stop 和 Start、公开 ListSandboxes 成功、恢复后 Wait 验证完成，以及对拒删和资源保留的最终验证。这里的恢复成功指公开 Wait 未满足并保留原 Attempt 的身份未知状态，Delete 按约定被拒绝。两个相邻观察点之间可能包含轮询、证据写入和调度时间。整例运行时长和宿主事件使用各自的时钟。只有原有正确性断言、原件及独立核验同时通过，才报告这次运行的观察跨度。
