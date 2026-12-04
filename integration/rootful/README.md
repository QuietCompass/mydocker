# M3/M4A/M4B/M4C 与 M5 增量 rootful 一次性主机验收

**M3 验证状态：Verified（M3 rootful 正确性范围，2026-08-25）。** 普通安全 gate、
单元测试、race、带 `mydocker_rootful` tag 的编译检查和 `go vet` 已通过；完整 tagged
lifecycle 也已在任务专用、执行后可销毁的 KVM 来宾机中真实运行并通过。该状态不表示
可在普通宿主机运行测试，不表示 hostile-workload 隔离、跨 kernel 兼容性、长期 stress
或性能已经验证。

**M4A/M4B 验证状态：Verified（指定 revision 的正确性范围）。**
`TestRootfulM4BProductionImageLifecycle` 与 M4A/M4B evaluator 证据已于 2026-09-03
在全新、任务专用且运行后封存的 KVM 子盘中通过。这个结论仅绑定
commit `1531ed4d130803e7fb08240ad3eb4e00da51f1ce`；它不是后续 revision 的自动
认证，也不表示 `Measured`、性能基线、hostile-workload 隔离或生产可用。

**M4C 验证状态：Verified（指定 revision 的正确性范围，2026-09-07）。**
下面的记录同时绑定全新 correctness VM 的完整网络套件与另一全新 evaluation VM 的
cold/warm 调试证据。只有这两个门、清理、正常停机和总证据封存全部通过，才能把
对应 revision 标为 M4C `Verified`；它不代表性能基线或 hostile-workload 安全。

**M5 restricted-v1 首个增量：Verified（指定 revision，2026-09-07）；完整 M5 仍 In progress。** 套件
`TestRootfulM5RestrictedSecurityAcceptance` 先完成既有 rootful opt-in、专用路径、cgroup
与 clone-time pidfd preflight，再确认 amd64、未受 seccomp 的特权 tracer、CAP_SYS_ADMIN
及 kernel config 的 seccomp/filter/checkpoint-restore 支持。固定静态 probe 只在该 VM
内编译与执行；普通主机仅运行 tag 编译/vet、fake 测试和不执行代码的 probe 编译检查。

本增量覆盖实际 UID/GID、空 groups/capabilities、NNP、固定 rlimits、唯一 seccomp filter、
stdin EOF、PID1 敏感 proc 访问拒绝、代表性危险 syscall 拒绝、fork/exec 继承、短命令、
旧 nil security、daemon reopen/信号/后代清理，以及缺失 executable 的 unknown outcome
与精确 replay。它不替代完整 M5 的 LSM/设备、Workspace、PTY、配额、长期 stress 或
外部 Executor/Gateway 组合验收，也不产生性能结论。

首轮在 init 就绪前失败，第二轮误判 Go runtime 自建 pipe，第三轮完成首个场景的
受限执行和拒绝检查后，因测试错误要求删除全部历史诊断文件而失败。三轮失败均保留
原始证据并正常停机，不算通过。第四轮的首场景及短命令/清理通过，随后测试将真实
RemoteError 误认成本地校验错误；该轮失败已保留。修正错误与重放断言并补充真实 UDS
客户端纯回归后，第五轮在全新 VM 通过完整套件、严格证据门及封存，详见下方正式记录。
具体 revision、根因与修复见
[任务验收记录](../../docs/agent-execution-readiness-plan.md#当前记录)。

对应工具链位于独立的 `/home/steven/Documents/mydocker-acceptance/m5-security/`，
每轮分别冻结 `toolkit`、`toolkit-r2`、`toolkit-r3` 等目录，
使用新的 clean candidate 与 fresh KVM 子盘；只读复用固定 golden/base/runner/Go/module
assets，不复用 M4C 的可写 child disk。所有原始状态、日志、命令、退出码与清理快照要
保留并绑定 manifest；只有本轮门、正常停机和 evidence seal 均完成后才更新本段状态。

## M5 Attempt wall-time 套件

`TestRootfulM5WallTimeAcceptance` 是默认关闭的正确性套件，scope 为
`M5-attempt-wall-time-v1-increment`。生产入口已接通，普通测试、纯编码夹具、race、
tagged 空集编译和静态检查通过。下述 `db5c7c8` 已在全新 VM 通过本套件并封存，
仅该 revision 的明确三场景范围达到 Verified；不代表完整 M5。
完整策略、版本迁移和执行边界见
[Attempt 墙钟执行预算](../../docs/features/attempt-wall-time.md)。

三个串行场景均使用独立 Sandbox/Container/Attempt、prepared-rootfs、
`restricted-v1` UID/GID 65532 和 45000 ms 的 Attempt 预算：

| 子测试 | 成功条件 |
| --- | --- |
| `natural_exit_before_deadline` | stdout 8193、stderr 4097 个固定二进制字节；收到唯一 release nonce 后自然 exit 23，结果 `not_reached`。 |
| `timeout_descendants_while_daemon_closed` | main、background child 和 PID1 收养的 grandchild 均已确认；daemon 实例关闭后原 PID1 仍 armed，原 deadline 到期回收全树，终态在 daemon 重开前出现，结果 `reached`。 |
| `quota_flood_timeout_and_finalization` | 两个流各写 8 MiB，共享 131072-byte encoded spool 配额；先保存活跃 `truncated_unsealed`，再到期回收全树并得到 `final_truncated` 和精确丢弃计数。 |

三个场景都验证原 Start operation 的精确重放、Stopped 后 daemon 实例重开、
原始日志和终态绑定、逆序删除及资源清理。Start 重放返回原响应快照；当前状态另由
Get/Wait 查询。成功路径不调用 Kill API。这里的 daemon Stop/Start 在同一个 Go test
进程中进行，不代表 OS 进程 crash。45000 ms、Go test timeout 和 probe watchdog 均为
正确性输入或等待预算，不是性能样本。

普通主机可以运行下列纯夹具；它们只检查真实编码、注入 fdinfo、合成 probe facts、
普通临时文件和注入进程身份，不执行特权测试体、probe、procfs 实验或真实 timerfd：

```sh
go test -count=1 -tags=mydocker_rootful \
  -run '^TestRootfulM5WallTime(WireFixtures|TimerReadbackFixtures|ProbeFactFixtures)$' \
  ./cmd/mydockerd
```

真实套件须在全新、任务专用 QEMU Q35/KVM 来宾机中运行。既有 rootful opt-in、
专用路径、marker、cgroup 与 M5 安全 preflight 之外，还要求
`MYDOCKER_ROOTFUL_M5_WALL_TIME=1` 和本轮唯一的
`MYDOCKER_WALL_TIME_{RUN_ID,CANDIDATE_COMMIT,ENVIRONMENT_ID,VM_UUID}`。
外层工具还检查 `CONFIG_TIME_NS=y` 和 `CONFIG_TIMERFD=y`；这些配置只证明前置能力，
不能代替实际 timerfd 读回。不得仅设置环境变量就在普通宿主机执行特权体。

工具草案位于独立的
`/home/steven/Documents/mydocker-acceptance/m5-output/toolkit-walltime-r1/`。
它固定 WorkRoot `/mto`、证据根 `/mto/m5t-run-$RUN_ID`、runtime `/mto/r5t/{n,d,q}`
和 cgroup `/sys/fs/cgroup/mydocker-rootful-test-wall-time`。正式运行须先完成独立工具
审查、冻结 clean candidate 与全部工具、普通候选门，再创建 fresh child disk。

原件须包括完整两棵证据/runtime 树、五份 state15 快照与最终 state、原 init config6、
launch/owner、deadline anchor、terminal3、private observation2、原进程及 namespace
身份、同 BOOTTIME 时钟域下的 fdinfo before/after bracket、nonce、双流原始日志、
配额控制记录、公共 Wait/分页和全部 operation/event。keeper 保留其自身旧 schema；
非配额输出仍使用 legacy footer2。每个 init 保留 config/launch/deadline/terminal/log
五份历史文件，keeper 保留 config/launch；不把这些诊断文件当作清理残留。

后代 executable 的 `/proc/PID/exe` link 是实际 namespace 视图下的路径，不能要求它
等于宿主 rootfs 路径。套件保存顶层 `probe-installed.json` 的 `{path,stat,sha256}`，
并在首次 `O_EXCL` 写 FD 仍打开时取得原身份，重开只读 FD 并核对原 inode/内容；
关闭写 FD 后才允许启动，避免 `ETXTBSY`，保留同 inode 的只读 FD 直到套件结束。
每条 `live-descendants.json` 增加 `executable={installed,before,after}`；两次读回各为
`{link,stat,sha256}`，原 stat 是 Linux `syscall.Stat_t` 全字段，SHA 来自同一打开 FD。
安装与实际 exe 必须有相同 Dev/Ino/Mode/Uid/Gid/Size/Nlink 和内容摘要；读取中 mtime/
ctime 变化亦拒绝，atime 仅作诊断。两次 link 必须相同并绑定原 ProcessEvidence，且
夹在生产 pidfd Verify 之间；原 cgroup、boot/start、PID/mount/time namespace、nonce
和 terminal child 身份门全部保留。任何读取、Verify 或 Close 失败不发布成功证明。
首个真实 wall-time VM run（R2）在后代身份捕获处失败；该归档未保存实际 child exe
link。路径归因来自代码中的 host-path 等式与已封存 reconnect 的实际 `/bin` 读回，
不能声称直接从本轮原件读到了不同 exe 值。失败原件保留，本次窄修及普通反例不能
改写旧 run，也不是新的 rootful Verified 结论。后续独立工具须验证新增原件，
不能只放宽 executable 路径字符串。

外层必须核对完整候选源码、构建、环境、原始 archive、全部测试 pass 且无 skip/fail、
进程/cgroup/mount/namespace/UDS/fixture 清理，以及 VM 正常停机和最终封存。
真实 Go 编码 witness 要保存生成器、实际编译源码清单及前后 hash、输出和退出状态，
并与候选逐项匹配；合成的内核身份不算内核执行证据。
此增量不覆盖 suspend、跨 boot、逐 syscall 故障、Running reconnect、旧 nil 组合、
stress 或完整 Agent 组合门；`m5_complete`、`hostile_workload_ready` 和
`performance_claim` 均保持 false。


## M5 Attempt wall-time 2026-09-08 正式验收记录

结论：`M5-attempt-wall-time-v1-increment` 在 commit
`db5c7c8eda94b5bb89fb470597ef59e60f3d89b9` 达到 **Verified（仅限本增量）**。
run 为 `m5t-r3-db5c7c8-20260908t122244z`，environment 为
`ubuntu-2404-kvm-m5t-db5c7c8-20260908t122244z`；单台全新 Ubuntu 24.04 KVM，
Linux `6.8.0-138-generic`、Go `1.22.2`、4 vCPU、4096 MiB，guest 构建 CGO=0。
VM UUID 为 `b6345e56-f64d-4467-ba51-4fe86c1b0813`，boot ID 为
`2895b6e7-beaf-4ee4-a474-b216aafbeb53`。WorkRoot `/mto`，三个独立 Sandbox/Container/
Attempt 与六个 keeper/init owner，使用受信 prepared-rootfs、restricted 非 root probe。

| 场景 | 实际 child 结果 | 时限结果 | 核对内容 |
| --- | --- | --- | --- |
| natural_exit_before_deadline | exit 23 | not_reached | 原 nonce release、Start 重放、双流输出 |
| timeout_descendants_while_daemon_closed | SIGKILL | reached | daemon 实例关闭后原 deadline 持续有效；直接、后台、被收养后代全部回收 |
| quota_flood_timeout_and_finalization | SIGKILL | reached | 共享输出配额截断、继续排空、到期回收和一次最终封口 |

三个场景均验证原 anchor/config/owner、同 BOOTTIME 域 timerfd 读回、实际终态与正面
全树 ECHILD，并在 Stopped 后重开 daemon，重放原 Start、读取原状态与日志完成结果，
再清理。45000 ms 是固定测试输入，仅 q 配置 131072 bytes 输出配额；二者不是测量值。
七个实际存活 probe 后代的 exe link 均为 `/bin/mydocker-m5-wall-time-probe`，与
原安装路径 `/mto/rootfs/bin/mydocker-m5-wall-time-probe` 文本不同，但原安装文件及
两次 proc FD 读回的 Dev/Ino/权限/owner/大小/link count/摘要一致，且绑定原 pidfd 身份。

十项完整候选门全部 exit 0（host CGO=1，以实际运行 race）。rootful 顶层及三个子场景
均 pass、0 skip/fail；243 份 inner archive 文件与完整外层原件均经独立工具检查。
rootful、fixture removal、cleanup、证据 gate、VM 正常停机及最终封存全部 exit 0。
七项运行时 residue 清单为空；精确 runner 已退出、ExitCode=0、PID=0，子盘保留，
golden/base 摘要未变。root 另逐份核对最终 378 项证据 manifest，并检查了真实 exe
文件身份、实际终态、清理和已停止的 runner。原工作树仅纳入已验收代码和本次文档，
618 个 Go/module 文件与候选一致，保留原 Git index，没有 push。

| 封存项 | SHA-256 |
| --- | --- |
| acceptance-summary.json | `2dd39887c653bc679017bc4e154a419282aeb8f18025ec823f4a38e443d658e0` |
| evidence-files.sha256 | `39e25bf36b9a79a3e29d82e00bfae38507ade275c2802848e9f4b07b5eeb86be` |
| m5-wall-time-gate.json | `9cc090e60ab534938b46949e724f8223ddda73788c26ba18f1f524df086907b4` |
| retained raw archive | `f83ed354ce5ac9227055753430f1cd5033ec464d6f0205810be9cb30042651b5` |
| complete candidate source manifest | `1a46ed99bee09d7b223d7f47b4e9ca8624253fa5b7adabf7698c65b5664887bd` |
| frozen toolkit-walltime-r2 manifest | `237a2d48fdd97732ae3b197076b1ba95d4b1e9e7ad9d563a7d1d7a144fb78d4e` |

证据位于仓库外
`mydocker-acceptance/m5-output/evidence/db5c7c8eda94b5bb89fb470597ef59e60f3d89b9/m5t-r3-db5c7c8-20260908t122244z`。
先前 R1 因 host 关闭 CGO 导致 race 尚未执行即失败；R2 的 VM 在后代身份捕获失败，
未保存 actual child exe link。归因依据是旧 host-path 等式及已有 reconnect 原件；R3
改为原 inode/摘要绑定后才得到上述实际读回。两轮失败原件、旧候选及旧工具均保留，
R2 的失败清理 SIGTERM、未删除 probe 和未执行场景不计作成功。

本结果不是完整 M5、生产安全或性能结论。daemon Stop/Start 在同一 Go 测试进程内，
不覆盖 OS process crash、reboot、suspend、运行中重连、image/Workspace 时限组合、
旧 nil 全组合、真实逐 syscall fault 或长期 stress。完整 Agent Runtime/Executor、
PTY/stdin、LSM 边界、磁盘/inode 配额及故障/压力门仍需完成，之后才能进入 M6。


## M5 同 boot supervisor reconnect 套件

`TestRootfulM5ReconnectAcceptance` 是默认关闭的独立正确性套件，指定 revision 已在
下方正式记录中的 fresh KVM 通过并封存。
scope 为 `M5-same-boot-supervisor-reconnect-v1-increment`。它不继承下方旧日志验收的
Verified 结论；`m5_complete`、`hostile_workload_ready`、`performance_claim` 始终为 false。
本节不覆盖 daemon crash、主机 reboot、首次 Discover 恰遇日志封口 unavailable、旧数据
迁移矩阵、完整故障/stress 或性能。普通主机仅允许 tagged 编译、vet 和静态 probe 编译，
不得执行 privileged test body。

两项串行子测试固定为 `first_attempt_natural_exit_after_reopen` 与
`next_attempt_natural_exit_after_reopen`。同一个 `sandbox-m5r` 顺序执行
`container-m5r-a` / `attempt-m5r-a` 和 `container-m5r-b` / `attempt-m5r-b`，均使用
prepared-rootfs 与 `restricted-v1` 的 UID/GID 65532。每个 Attempt 只调用一次 Start，
先产生包含 NUL/non-UTF8 的 stdout/stderr 完整前缀，再等待其独有 release nonce。
套件复用生产 `runDaemon` harness，在测试进程中正常关闭一份 daemon 实例并重新构建
其 FileStore/provider/watchers；它不是 OS 进程 crash 实验。daemon 经正常 Stop/Start 和
独立 500 ms UDS 就绪 probe 后，套件要求原 Container spec、
公开强身份、init/keeper/workload 的 boot/PID/starttime/executable/cgroup、namespace 及
config/launch 字节均未改变，公开 Wait 仍为 Running/pending 且没有 unknown condition。
此时宿主测试才向 root:root、0755 的 `/m5-reconnect-control` 发布唯一 0444 release 文件：
先完整写入并同步 staging，再以禁止替换的 hardlink 原子发布，避免读到半写 nonce。
受限 workload 只能读取该文件，收到精确 nonce 后继续输出并自然 exit 23。
25 ms 的观测轮询和 probe 的文件轮询不用于推断重接完成；唯一退出触发是已验证重接后的
明确握手。成功路径不调用 Kill，也不使用 Start replay 重放 workload。

每个 Attempt 的 exact-Attempt Wait 和日志 completion 分别验证；分页重新合并全部
原始 bytes，并与 footer 的 cursor、sequence、byte counters 和最终 exit 23 绑定。
两次 Attempt 之间只删除前一个 Container，独立检查其 init/child、PID/mount namespace
引用及 cgroup 已消失，Sandbox keeper 保持同一实例。最终通过公共 API 删除 Sandbox，
只允许 keeper + 两个 init 的精确不可变历史文件，拒绝残留 control socket/gate/streams、
进程、namespace 引用与子 cgroup；测试不直接删除 daemon 私有资源。

正式执行必须使用全新、任务专用 Ubuntu 24.04 QEMU Q35/KVM 子盘，提供下列额外参数，
并保留原有三重 opt-in、marker、rootfs/shim/work/cgroup 路径和完整 M5 只读 preflight。
`COMMIT` 是实际冻结候选的 40 位小写 Git SHA；host 工具链仍必须独立绑定源码 manifest、
构建产物和候选，套件内的声明不能代替这一证明。`VM_UUID` 必须与当前 DMI UUID 相同
（仅比较时忽略大小写，证据保留原始文本），全零 VM UUID 明确拒绝；VM boot ID 必须
合法且进程观测保持同 boot。

```sh
export MYDOCKER_ROOTFUL_TEST=1
export MYDOCKER_ALLOW_PRIVILEGED_TEST=1
export MYDOCKER_DISPOSABLE_ENVIRONMENT=I_UNDERSTAND_MYDOCKER_MUTATES_THIS_DISPOSABLE_VM
export MYDOCKER_ROOTFUL_M5_RECONNECT=1
export MYDOCKER_ROOTFUL_M5_RECONNECT_COMMIT="$CANDIDATE_COMMIT"
export MYDOCKER_ROOTFUL_M5_RECONNECT_RUN_ID="$RUN_ID"
export MYDOCKER_ROOTFUL_M5_RECONNECT_ENVIRONMENT_ID="$ENVIRONMENT_ID"
export MYDOCKER_ROOTFUL_M5_RECONNECT_VM_UUID="$VM_UUID"
# 其余 MYDOCKER_ROOTFUL_{WORK_ROOT,CGROUP_ROOT,ROOTFS,SHIM} 必须来自本轮专用配置。
go test -json -v -count=1 -timeout=12m -tags=mydocker_rootful \
  ./cmd/mydockerd -run '^TestRootfulM5ReconnectAcceptance$'
```

`RUN_ID` 为 1–48 个小写字母/数字/连字符（首字符不是连字符），environment ID 上限 96；
WorkRoot 应选择短路径，例如 `/mrc`。新增路径 `WorkRoot/r5r`、
`WorkRoot/m5r-$RUN_ID`、prepared-rootfs 中的 probe 与控制目录必须全部不存在。
UNIX socket 长度在首次 mkdir 前检查。首次 mkdir 前还须在 30 秒只读预算内完整扫描
`/proc` 的数字 PID cmdline，保留原始 hex 与逐项 argv hex；仅 ENOENT/ESRCH 的已消失
进程可略过，其他读取/close/大小上限/非完整 NUL framing 错误均拒绝。匹配只看精确
`argv[0]=/bin/mydocker-m5-reconnect-probe`，任何 mode 均拒绝残留；其他进程仅在参数中
提及该路径不会误匹配。每项最多 1 MiB，总原始 bytes 最多 32 MiB、PID 最多 65536。

完整 host mountinfo 读回也发生在首次 mkdir 前，并在两次相同当前线程 mount namespace
身份之间读取 EOF（上限 16 MiB），严格解析所有记录、重复 mount ID、分隔和 octal 路径
转义。最终删除并正常关闭 daemon 后重新完成全 `/proc` 与 host mountinfo 检查：禁止
work/rootfs/cgroup 专用路径内的 mount target 或 bind source，以及在任意 host 路径上
以已记录 keeper/Attempt namespace inode 为 root/source 的 nsfs mount；最终 host mount
namespace 必须等于初始值。只对本轮路径与精确 namespace 做拒绝，不宣称整个 host
mount table 为空，也不把仅仅 `cgroup.procs` 为空当作全主机 probe absence。

suite 使用 8 分钟场景总 context、45 秒公共请求
预算、2 分钟 probe 构建预算和 probe 自身 4 分钟握手截止时间；它们是 correctness 等待
预算，不是启动延迟或恢复性能门。

归档应完整保留 `WorkRoot/m5r-$RUN_ID` 与 `WorkRoot/r5r`，包括原始 state envelope
及 lock、environment 原始 DMI/boot、probe 源码/静态二进制及哈希、两组 created/Start/
pending Wait、重开前后强身份、原 Start operation、完整分页/双流 raw、release nonce、
terminal/deleted/final/cleanup state 快照、`{preflight,cleanup}-process-inventory.json`、
`{preflight,cleanup}-host-mountinfo.txt` / `-host-mountns.txt`、
`cleanup-owned-namespaces.json`，以及三个 owner 的真实 config/launch、两个
terminal 和带 footer 的 workload.log。测试删除的 probe/release/control 仅为自身创建且
inode 未变的可信 fixture；保留的源码、编译二进制、release 内容 SHA 和 nonce 可供核验。
final inventory 在残留断言之前保存；只有完整扫描、精确 probe absence、host mount/nsfs
absence 和原有清理检查全部通过后才写带对应 true 字段的 cleanup JSON。
最终外层 gate 必须独立读取原始记录，验证父测试及两子测试全部 pass、无 skip/fail、
真实环境/候选绑定、清理和正常 VM 停机；单个成功 marker 或 cleanup JSON 不能自证通过。
实际 R2 工具链、候选和运行结果见下方正式记录；重新运行仍须建立本轮独立证据。

## M5 supervisor reconnect 2026-09-08 正式验收记录

Verified 仅绑定 commit `fd7808fd0460d64d89dd7fb328a8e3d9f491030a`，scope 为
`M5-same-boot-supervisor-reconnect-v1-increment`。同一 Sandbox 中两个顺序 Attempts
在 daemon 实例重开后保持原强身份，继续自然退出 23；双流原始日志和完成证明、
原 Start operation、逆序删除与最终清理均通过，无 fail/skip。

- run：`m5r-r2-fd7808f-20260908t074344z`。
- environment：`ubuntu-2404-kvm-m5r-fd7808f-20260908t074344z`；Ubuntu 24.04 amd64
  KVM、Go 1.22.2、4 vCPU / 4096 MiB、ext4 / cgroup v2。
- VM UUID：`61efd16b-2717-496f-8f53-db760104c401`；boot ID：
  `91c8602d-1e16-4dc7-92d0-2502a36cd8b9`。
- evidence：`/home/steven/Documents/mydocker-acceptance/m5-reconnect/evidence/fd7808fd0460d64d89dd7fb328a8e3d9f491030a/m5r-r2-fd7808f-20260908t074344z`。
- acceptance summary SHA256：`e715e8c3e64a7d4319f634b848c53731b58cbed49c97b5ccdd391529494ebc5b`。
- evidence manifest SHA256：`4e0a9f1cf07c778b2d3983b5e5e615b4719d7ea311c45dd7e7646345a7f23f7e`。
- gate SHA256：`5e19510a1065a6a765d33abef8d9ae8d99d3effe44d7e057f1f197191629b6b9`。
- raw archive SHA256：`15d3f4bc09485103985a80a67e784d77deca5404055df7843a9caeda68fdbe21`。
- normally stopped child SHA256：`b8b0f1a60df8533ea33c69519fad2b4983c85d8cba1ad29455ae439cc2b0b1f1`。

十项普通 clean-candidate 门、guest prepare、真实 suite、cleanup、独立 host gate、
正常停机和最终封存全部 exit 0。R2 inner 的 12 个纯契约测试、outer 的 9 个测试
通过；另一次只读复核重算两份最终 manifest 共 269 项，所有路径无写权限，实时
runner 为 `Running=false, ExitCode=0, Pid=0`。运行时原始文件、源码、二进制和工具
摘要绑定同一候选；没有把 Python synthetic fixture 当成真实 VM 证据。

重开的是同一 Go 测试进程中的 `runDaemon` 实例，不是 OS 进程 crash 或 reboot。
host 独立验证 state/config/launch/terminal/log framing、页/游标/计数、操作历史和
已保存库存；exe 的 SameFile inode、release 文件发布 inode/时序、逐进程 namespace
symlink 扫描原件没有独立归档，这三项只由源码绑定的成功 suite 断言支持，summary
保留对应 `independently_archived=false`。不能从静态 tar 单独推导历史 fsync 成功。

R1 `m5r-r1-fd7808f-20260908t071823z` 的 guest suite/cleanup 也 exit 0，但冻结
checker 错把 helper 生成的 `a/b-natural-wait.json` 写成 `a/b-natural.json`，host
gate 因而拒绝。其 269 个文件正常停机后以 `host_gate_rejected` 独立只读保留。
R2 只修正文件名和对应正反 fixture，没有修改原候选、R1 checker 或 R1 原件。
完整失败摘要和先失败后通过的回归记录见[任务记录](../../docs/agent-execution-readiness-plan.md#恢复后的验证记录)。

该增量不覆盖首次 discovery 的封口 unavailable、真实 daemon/shim crash、跨 boot、
长期压力、敌对资源上限、PTY、output quota 或性能；`m5_complete=false`、
`hostile_workload_ready=false`、`performance_claim=false`。M5 其余门和 M6 仍未完成。

## M5 log-completion 2026-09-08 正式验收记录

Verified 仅绑定 commit `72221d97f0b78bcb53a23e0408d26fb43a8e1460`，run
`m5o-r2-72221d9-20260908t013750z`，environment
`ubuntu-24.04-kvm-m5o-r2-72221d9-20260908`。冻结 R2 工具链在独立 Ubuntu 24.04 KVM
子盘中使用固定 Go 1.22.2，完成显式 read-only preflight 后运行
`TestRootfulM5LogCompletionAcceptance`；四个子测试、五个 Attempts 全部通过，
fail/skip 均为 0。23 项 pure verifier fixtures、十项普通候选门、prepare、真实 suite、
归档/cleanup、严格 host gate、正常停机与封存均 exit 0；封存后完整 evidence manifest
与 summary 的 `sha256sum --check --quiet` 均 exit 0。

场景覆盖二进制多帧非零退出与 daemon reopen、显式零输出、SIGTERM 后子孙进程的
管道排空，以及 Created cancel 和未知 exec 继续 unsealed。主机独立解析真实日志帧、
footer、terminal、状态与公开 Wait/completion/raw bytes，核验五份状态、十个历史 owner、
八份输出观察、十六份 raw stream 和六份 Wait。六项活动资源清理读回均为空。

证据根为
`/home/steven/Documents/mydocker-acceptance/m5-output/evidence/72221d97f0b78bcb53a23e0408d26fb43a8e1460/m5o-r2-72221d9-20260908t013750z`。

| 证据 | SHA-256 |
| --- | --- |
| acceptance-summary.json | `b82cecd7f15ad846f3d6fa136fb972cfae122c630474b79f4dc88bfe57466aec` |
| evidence-files.sha256 | `cc46b1f256c1c26a82d1555a682de9c06cfa04a7d474f65d21a76e2f4fcc5a91` |
| gates/m5-output-gate.json | `967792ce7d304911a91c18deb989ecd0841da9ec4e512d53202287ce3db25dfa` |
| candidate Git bundle | `dd4e09b97d3ad5a9359be0f48d4176ee9a8dc72bb8d9fd86d8205040d8224898` |
| 正常停机后的 child disk | `daded411365545ee0b17c3179cd1e44b1ee856f16a3738c0b7f5d6a13d5e8ebc` |

scope 固定为 `M5-log-completion-v1-increment`；`m5_complete`、`hostile_code_ready`、
`performance_claim_eligible` 均为 false。本轮仅覆盖 prepared-rootfs + restricted-v1，
不替代 PTY、Workspace、总输出 quota、完整 crash/fault/stress 或性能基线。

首轮 `m5o-72221d9-20260907t081935z` 的真实 suite/cleanup 虽通过，host gate 因遗漏
signal 场景主动 daemon restart 所产生的既有 `identity-unknown` state operation 而拒绝。
R2 只增加这一精确状态变化的 fingerprint、原 Start pair、事件及后续 Kill 绑定检查，
没有修改候选源码或放行其他 reconciliation。旧 run 的失败证据仍独立只读保留；
这一规则修正及本轮通过不表示 supervisor reconnect 已完成。

## M5 restricted-v1 2026-09-07 正式验收记录

Verified 仅绑定 commit `17a09bbadb523578553baae2789bf1c0a96562f7`，run
`m5s-17a09bb-20260907t060600z`，environment
`ubuntu-24.04-kvm-m5s-17a09bb-20260907`。在固定 Ubuntu 24.04 KVM golden/base、
Linux 来宾内核与 Go 1.22.2 工具链上，完成显式 preflight 后运行 4 个子测试、5 个场景；
fail/skip 均为 0。九项普通 gate、prepare、rootful 测试、归档与 cleanup、严格 host gate、
正常停机和封存全部 exit 0；封存后的完整 manifest 复核 exit 0。

证据根为
`/home/steven/Documents/mydocker-acceptance/m5-security/evidence/17a09bbadb523578553baae2789bf1c0a96562f7/m5s-17a09bb-20260907t060600z`。

| 证据 | SHA-256 |
| --- | --- |
| acceptance-summary.json | `bf86c5a69fa54ef4c6800e766721e4afed114e177fa6b5a685ad7e4e0a35cf88` |
| evidence-files.sha256 | `c4da7b2d67a2dd86c1c6138f542d5f1d2d94e9197fd475ba95e2ae00455227fb` |
| gates/m5-security-gate.json | `2162e6673ba379f77d150893310b8f38e4ae60f651cf0e94edafe917c91a541d` |
| candidate Git bundle | `a6f52e006229982e4f1bdef87df5444200b16aa187477756608464b2c80bda62` |
| 正常停机后的保留 child disk | `5ed12e23d07af08770665a47e2103373b231c56cb70ed8ad1be7858a41e2e2a9` |

实际场景涵盖策略/拒绝/后代继承、短命令与 nil 兼容、daemon 重开后的信号和后代清理、
缺失 executable 的 unknown outcome 与完整错误精确重放。清理保留 owner-bound 历史
诊断和日志，但没有活动 shim、cgroup、mount 或控制端点残留。环境资产、kernel/config、
source/build digest、完整命令与各层退出码由 manifest 绑定。

summary scope 为 `M5-restricted-v1-increment`；`m5_complete`、`hostile_code_ready`、
`performance_claim_eligible` 均为 false。该候选不含私有 devpts 增量，也不覆盖完整 LSM、
Workspace、流/PTY、quota 或长期 crash/stress。前四轮失败保持独立封存，不能并入通过
场景或性能样本。

包含私有 devpts 接线的 `ed85f3ab691cfe15b4013aadc5bad37c7030c53c` 已在另一台
fresh VM 中通过相同固定安全套件，run `m5s-ed85f3a-20260907t062215z`。全部普通门、
4 个子测试/5 个场景、清理、严格 gate、正常停机与封存均通过，无 fail/skip。
summary SHA-256 为 `63639b4e7f28221375bda5a9db5d4ef4bac069351db2837708ec7296bcf959cc`，
manifest 为 `ea6c7563c45312992e9b4a0641014deb9c1652c02f63be4406e9fe0237e2b30d`，
gate 为 `e308eacc1167e38d9501907c76707cc3bd34b8f9823f68bd3476a752134dd5d3`。
该回归证据位于上述 `m5-security/evidence/` 下的对应 commit/run 目录；它仍只覆盖
`restricted-v1`，不能替代独立 devpts 验收。

## M5 private-devpts 2026-09-07 正式验收记录

Verified 仅绑定 `e67a4a3fdb9d2050576fe03eddf510ae9edf3f63`，run
`m5d-e67a4a3-20260907t074021z`，environment
`ubuntu-24.04-kvm-m5d-e67a4a3-20260907`。新 snapshot/mount v2 修复了 upper 0700
导致非 root workload 无法遍历可见根目录的问题，旧 v1 不原地变更。十项普通候选门、
prepare、完整 rootful suite、归档/cleanup、严格 host gate、正常停机与封存全部 exit 0；
封存后完整 manifest 复核 exit 0。

三个子测试、五个 Attempts 均通过，fail/skip 为 0：独立 devpts 实例各自达到 32 对
上限、回收后再分配、真实 stdin/winsize/SIGWINCH/Ctrl-C 终端原语、daemon reopen 与
exact replay、nil view 兼容、未知 exec 与 Created cancel，以及精确资源清理。实际根目录
权限读回、image/owner/config/bundle/namespace/ACK 均经过绑定校验。注入 mount/link/
readback/close/ACK 失败仍属于纯测试；本轮不声称完成全部真实 crash/fault/stress 矩阵。

证据根为 `/home/steven/Documents/mydocker-acceptance/m5-devpts/evidence/` 下上述
commit/run 目录。

| 证据 | SHA-256 |
| --- | --- |
| acceptance-summary.json | `954bd6e6a39490cc6c18d0f36daa52f22b6a8a1d9794cd5bae1142c85aa45613` |
| evidence-files.sha256 | `41ccfc62043cc20d0b2e84e0159388d26ee933fc2690147f7c8ec4883b3f272f` |
| gates/m5-devpts-gate.json | `3fb90a5aaf45249ba4a126be0aba9d69ccb40b47435aaa8cfca867d3e1da6b3a` |
| candidate Git bundle | `19ed4f7b79aca90eafa485b36767a34a303cabaf5a60731e225f61ebc025ac09` |
| 正常停机后的 child disk | `dc478889b390f8cfe2f485a1a2a273ba53ac34e69cabb62edb209404c0f6d68a` |

scope 为 `M5-private-devpts-v1-increment`，`m5_complete`、`hostile_code_ready`、
`performance_claim_eligible` 均为 false。该候选不含后续日志完成增量，不代表外部 Executor
PTY 协议、Workspace、LSM 命令边界或完整 M5 已通过；restricted-v1 的完整安全矩阵仍由
前述明确 revision 的独立记录承载，后续组合候选须重新进行相应回归。

## M5 private-devpts 2026-09-07 首轮失败记录

候选 `ed85f3ab691cfe15b4013aadc5bad37c7030c53c`，run
`m5d-ed85f3a-20260907t063517z`，environment
`ubuntu-24.04-kvm-m5d-ed85f3a-20260907`。十项非特权候选门和 VM prepare 均 exit 0；
专属 `TestRootfulM5PrivateDevptsAcceptance` exit 1。首个子测试取得 Created 的实际
挂载/ACK 证明，但 workload bootstrap 降权后读取 `/proc/16/status` 被权限拒绝，
终态为 `start_unknown`。该子测试失败，另外两个子测试未运行，没有 skip 或通过结论。

六项活动资源读回为空，cleanup status 为 0；三个诊断根完整归档，正常停机 exit 0。
这些事实不能代替完整 suite 的 cleanup/正确性证明。失败封存器的 8 组纯 fixture、
check-only 和封存后复核均 exit 0；证据树只读，没有 PASS gate。

证据位于 `/home/steven/Documents/mydocker-acceptance/m5-devpts/evidence/` 下的上述
commit/run 目录。`failed-summary.json` SHA-256 为
`b6d13849f0867f5a4ca1e525ea141f2f2a682b12c311968e7daeac9794e50101`，
`failed-evidence-files.sha256` 为
`07b1a2d80d4da37c87a0c4c283dd2af1252106b52bb5eefb7d328ddc075dc048`。

封存文件仅记录权限诊断，`root_cause_established=false`。随后的源码/内核审查发现
snapshot upper 的 0700 会成为 OverlayFS 可见根权限；正在实施带版本的根目录访问
策略并准备新候选重跑。不得改写本轮证据或把另一次 restricted-v1 安全回归当作 A 通过。

## M4C 2026-09-07 正式验收记录

| 字段 | 值 |
| --- | --- |
| candidate commit | `3dabc377a70dfc147e58ddac9a1b7ce05b47d84c` |
| run ID | `m4c-3dabc37-20260907t033345z` |
| `acceptance-summary.json` SHA-256 | `21c0e878a8264ac484c888ebfb671499130b2656087fdc5725efa4b1c1868f2f` |
| evidence files manifest SHA-256 | `d22581e0925df707d7c504fb33c163cd017b77d8dd524a9a1186cc16173369fb` |
| M4C rootful gate SHA-256 | `9a88b442baede8294873aa0923f30169b61994103cfbdd3449b2bf3c10333d20` |
| M4C evaluation gate SHA-256 | `d408beac14678bb514a81fa78507b86f90214548262755d470db10caff7456b7` |

环境为两块独立 fresh KVM child disk，Ubuntu 24.04.4、Linux `6.8.0-138-generic`、
Go 1.22.2、4 vCPU、4096 MiB、unified cgroup v2；两台 VM 的四个构建产物哈希相同，
buildinfo 均绑定上述 revision 且 `vcs.modified=false`。源码在独立 checkout 冻结，
开发工作树与其原有 index 保持独立。九项 clean-clone 构建/测试/race/vet 门均退出 0。

`go test -json -v -count=1 -timeout=45m -tags=mydocker_rootful ./cmd/mydockerd
-run '^TestRootfulM4CProductionNetworkAcceptance$'` 在显式 guest preflight 后退出 0，
六个子场景全部通过且无 skip：网络策略与顺序 Attempt 身份/daemon reopen/撤销、默认
拒绝、八路并发唯一分配与端口冲突、foreign replacement 拒绝、十二次创建/清理，以及
晚期 firewall 失败的逆序回滚与精确重放。正确性测试耗时仅是诊断信息。

独立 evaluator 的 cold/warm 命令、daemon shutdown 和清理校验均退出 0；两份 raw-v8
分别包含 7/11 个完整 operation，warm 含一个 warmup Attempt。每份只有一个正式样本，
`summary.baseline_eligible=false`、`evidence_quality="debug"`，不属于 `Measured`，
没有性能结论。原始文件为 `fetched/evaluation/m4c-evaluation/raw/network-{cold,warm}.jsonl`，
其 SHA-256 分别为 `3f3c7337edec4735c40392897861e6555c073cf101e6e0d5fb433dd8a6efdd56`
和 `232be90ba2977f88e40808b9089a1fc07d7855513abcc27f8ffc2f8aca572011`。

冻结 toolkit 的三个校验缺口由一同封存的补充脚本关闭：evaluation 启动前独立 TCP/TCP6
端口占用检查；逐 caller duration、生命周期和终态事件检查；两类 phase 必需清理快照的
存在性、普通文件类型与零字节检查。26/10/7 项相应 fixture 及真实证据校验均退出 0。
脚本、输入、报告和退出状态位于本 run 的 `host/supplemental-*`，全部纳入总 manifest；
解释与边界见 `host/acceptance-supplements.md`。原场景的 `linux-nftables-inet` label
是冻结标识，实际候选使用 `bridge`/`inet` 双 family table。

两个 runner 正常退出 0，保留子盘结构/backing 检查通过，golden/base 身份不变。
五轮失败记录和现场保留在各自 run，未合并成成功样本。总证据根为：

```text
/home/steven/Documents/mydocker-acceptance/m4c/evidence/3dabc377a70dfc147e58ddac9a1b7ce05b47d84c/m4c-3dabc37-20260907t033345z
```

复制证据后先核对上表 summary/manifest/gate 哈希，再运行
`sha256sum --check --quiet evidence-files.sha256`。此验收不会自动覆盖后续 M5 revision，
也未验证 hostile workload、长期 stress、跨 kernel 矩阵或生产 SLO。

## M4A/M4B 2026-09-03 正式验收记录

本记录的唯一证据身份如下：

| 字段 | 值 |
| --- | --- |
| candidate commit | `1531ed4d130803e7fb08240ad3eb4e00da51f1ce` |
| run ID | `m4ab-1531ed4-20260903t1442z` |
| `acceptance-summary.json` SHA-256 | `2922620762f50201904d6ff126072993369c31a6741f5e7e5b37a2ebaabae8ff` |
| evidence files manifest SHA-256 | `25a17fb78e8cefeba9d5eef5c87ed2f69d9d840e22f4e28a80e74bbfd3da44b1` |
| M4A gate SHA-256 | `7bc6a9cd870d6e12ba0c0979640d3f96cc29eb664e2541f88581459cce2b80c3` |
| M4B rootful gate SHA-256 | `bd6fc0d83f23ef76d17260533c800ae634c284acf79a07f791946273cb421ffc` |
| M4B evaluation gate SHA-256 | `7a2daaa233c22bc2d2a344649302ede4053d3a99ca3708842857394b95eb4ac1` |

验收使用全新 child disk，将 candidate bundle、候选门、M4A 真实存储路径、
M4B 真实 OverlayFS/image-to-process 路径和 evaluation 原始记录分类封存；
summary 的 `status` 为 `verified`、`scope` 为 `M4A+M4B`、`skip_count` 为 `0`。
correctness suite 的 duration 仅用于诊断；独立 evaluator 的原始样本已通过各自的
资格门，不能将二者混为一类。后者每个场景只有一个正式样本，尚未建立稳定、可重复的
M6 baseline，不能据此生成 P50/P95/P99、throughput、overhead 或性能改善结论。

证据未存入源码仓库；本次本地封存根位于：

```text
/home/steven/Documents/mydocker-acceptance/m4ab/evidence/1531ed4d130803e7fb08240ad3eb4e00da51f1ce/m4ab-1531ed4-20260903t1442z
```

下列路径相对于该根；复制归档后，应先按上表核对 summary/manifest/gate hash，再用
`sha256sum --check --quiet evidence-files.sha256` 核验文件清单。不能只凭目录名或
`baseline` 标签接受证据。

| 原始证据 | schema 与封印字段 | 样本边界 |
| --- | --- | --- |
| `fetched/baseline/m4a/raw/m4a-{cold,warm}.jsonl` | raw-v5；末行 `summary.baseline_eligible: true`、`summary.evidence_quality: "baseline"` | 各 `formal_samples: 1` |
| `fetched/baseline/m4b-evaluation/raw/lifecycle-{cold,warm}.jsonl` | raw-v6；末行 `summary.baseline_eligible: true`、`summary.evidence_quality: "baseline"` | 各 `formal_samples: 1` |
| `fetched/baseline/m4b-evaluation/raw/filesystem-*.jsonl` | raw-v7；末行 `comparison.eligible: true`、`comparison.evidence_quality: "baseline"` | 10 个场景各 `completed_formal_samples: 1` |

以上记录均包含可用的 `environment.managed_storage`，其 `source` 为
`daemon_config_mountinfo_statx_sysfs_v1`，绑定 daemon 观测的 image root 与 OCI layout
存储事实。Filesystem comparison 还明确保留外部 reference 与 OverlayFS 控制面不完全
相同、snapshot timing 仅为 provider 边界等限制；cold 场景的 cache 状态由操作者
preflight 声明。这些限制与单样本规模都必须随原始证据保留。

本目录说明 `cmd/mydockerd` 中带 `linux && mydocker_rootful` build tag 的真实内核
验收套件。它组合生产 `FileStore -> Engine -> slim/cgroupv2/isolation -> mydocker-shim`、
HTTP/JSON UDS 与 `pkg/client`，不是 fake provider 测试，也不是普通开发机测试。
M4B 场景还组合生产 image/content/unpack、snapshot、OverlayFS mount 与 bundle provider，
并且只给 daemon 配置 image root 和一个不透明 OCI layout ID，不配置 prepared-rootfs
fallback。
M4C 场景组合生产 network catalog、FileStore allocation、Linux rtnetlink、receipt-bound
network namespace、operator-managed bridge、隔离 veth port 与 nftables；它通过
`--network-config` 加载真实 daemon 配置，并继续只通过 UDS 和 `pkg/client` 发起生命周期
操作。bridge、全局 forwarding 与 IPv6 sysctl 是 operator authority，daemon 不创建、修改
或删除它们。
套件 rootfs 和 workload 必须由测试操作者完全控制；当前所有路径都没有完整的
UID/GID、capability drop、`no_new_privs`、seccomp/LSM hostile-workload 安全 profile，
本套件不能用于执行不受信代码或证明多租户隔离。

## M3：2026-08-25 验收记录

最终验收使用 Ubuntu 24.04.4 LTS 官方 cloud image、Linux
`6.8.0-137-generic` x86_64、KVM、unified cgroup v2（`cpu memory pids`）与 Go `1.22.2`。
下载镜像的 SHA-256 为
`6e40c07ae715f744f84af0bec76415cc1987dd115b4b8de437818561f01a3733`，与 Canonical
发布的校验值一致。源码在传入来宾机后逐文件校验；最终复跑直接使用生产
`openProductionRuntime` 和 `newProductionServer`，没有测试专用 provider 或诊断
service 包装。

下文所列命令以 exit `0` 完成，三个子场景全部 `PASS`：

- `none_exit_pid1`：真实 namespace、prepared-rootfs self-bind/`pivot_root`、新 `/proc`
  中的 PID 1、workload exit `23`、日志/events 与 cgroup 清理；
- `loopback_daemon_reopen_signal`：hostname/DNS、loopback readback、500m CPU、64 MiB
  memory、64 pids 的 controller 读回、keeper/Attempt sibling membership、daemon
  关闭后从同一 FileStore 重开，以及作用时身份校验后的 `SIGTERM`；
- `memory_oom_attribution`：128 MiB `memory.max` 下的固定内存压力 workload，公共终态的
  `SIGKILL + oom=true` 与同一 Attempt `memory.events.local` 的 `oom`/OOM-kill 增量一致。

测试返回后，专用 cgroup root 的 `cgroup.procs` 为空且没有 child cgroup，工作根下没有
残留 mount 或 `mydocker-shim` 进程。运行耗时只属于测试日志中的诊断信息，本记录不把它
作为 benchmark 样本，也不提供 P50/P95/P99 或性能结论。

## 安全边界

只能在专门创建、测试后直接销毁的一次性 rootful Linux VM 中运行。不要在工作站、共享
主机、CI runner 宿主机、容器宿主机或有其他 workload 的 cgroup hierarchy 中用 `sudo`
试跑。测试会创建 namespace、mount、进程与 cgroup，并执行 `pivot_root`；M4B 还会创建真实
OverlayFS mount、内容存储、解包 chain、每 Attempt snapshot 和 bundle；M4C 会创建
veth、network namespace 内地址/route 和 owner-bound nftables table，并要求 operator 事先管理
bridge 与 sysctl。

即使使用 build tag，以下条件全部满足前测试也不会产生副作用：

- 两个独立 opt-in 都精确等于 `1`；
- disposable 声明与固定文本完全相同；
- effective UID 为 0；
- `isolation.ValidatePrivilegedTest`、`isolation.PreflightSystem` 与生产进程工厂的
  `clone3(CLONE_INTO_CGROUP|CLONE_PIDFD)` 无子进程探针通过；
- cgroup root 是 `/sys/fs/cgroup` 下、名称以 `mydocker-rootful-test-` 开头的空专用 cgroup，
  没有 member process 或 child cgroup，并可见 `cpu`、`memory`、`pids` controllers；
- work root、prepared rootfs 和 shim 都是 root-owned、非 symlink、非 group/world writable
  的专属路径；
- work root 的绝对路径不超过 8 bytes。这个限制用于保证 64-byte owner token 后面的
  shim control socket 仍能放入 Linux `sockaddr_un`；建议使用 `/mrt`；
- work root 下的 M3 保留运行时目录 `rn`、`rl`、`ro` 均尚不存在；M4B 还要求自己的
  `rb` runtime root 与 `ib` image root 尚不存在。套件拒绝覆盖或递归清理旧运行；
- work root 内存在内容精确匹配的 `.mydocker-rootful-test-root` marker；
- rootfs 与 shim 都严格位于 work root 下。rootfs 是本测试独占的可写副本，至少包含
  `/bin/sh`、`/bin/sleep` 和非 symlink 的普通文件 `/etc/resolv.conf`。

任何 gate、路径、UID 或 read-only preflight 失败都发生在首次 `mkdir`、daemon 启动和
内核副作用之前。普通 `go test ./...` 不包含 tagged 场景。

## 一次性 VM 准备

以下只是一次性 VM 内的示意步骤；cgroup delegation 的具体父层级应由该 VM 的启动方式
负责，不能原样复制到普通宿主机：

```bash
install -d -o root -g root -m 0700 /mrt
printf 'mydocker disposable rootful test root\n' > /mrt/.mydocker-rootful-test-root
chmod 0600 /mrt/.mydocker-rootful-test-root

# 将独占的最小 rootfs 解包到 /mrt/rootfs；不要指向宿主机 /。
# /mrt/rootfs/bin/sh、/mrt/rootfs/bin/sleep 必须可执行，
# /mrt/rootfs/etc/resolv.conf 必须是 root-owned 普通文件。

install -d -o root -g root -m 0755 /mrt/bin
CGO_ENABLED=0 go build -o /mrt/bin/mydocker-shim ./cmd/mydocker-shim
chown root:root /mrt/bin/mydocker-shim
chmod 0755 /mrt/bin/mydocker-shim

# 由 VM 管理脚本在已启用 cpu/memory/pids delegation 的父 cgroup 下创建；
# 每次验收使用一个全新的空目录：
mkdir /sys/fs/cgroup/mydocker-rootful-test-one
```

执行前确认专用 cgroup 的 `cgroup.procs` 为空、没有 child directory，且
`cgroup.controllers` 包含 `cpu memory pids`。

```bash
export MYDOCKER_ROOTFUL_TEST=1
export MYDOCKER_ALLOW_PRIVILEGED_TEST=1
export MYDOCKER_DISPOSABLE_ENVIRONMENT=I_UNDERSTAND_MYDOCKER_MUTATES_THIS_DISPOSABLE_VM
export MYDOCKER_ROOTFUL_WORK_ROOT=/mrt
export MYDOCKER_ROOTFUL_CGROUP_ROOT=/sys/fs/cgroup/mydocker-rootful-test-one
export MYDOCKER_ROOTFUL_ROOTFS=/mrt/rootfs
export MYDOCKER_ROOTFUL_SHIM=/mrt/bin/mydocker-shim

go test -v -count=1 -tags=mydocker_rootful ./cmd/mydockerd \
  -run '^TestRootfulM3ProductionLifecycle$'
```

M4B 应在新的 VM 或重新创建的全新 `/mrt` 和专用 cgroup root 中单独执行。M3/M4B
都会保留证据和固定 runtime 目录，因此不要在同一 work root 上顺序执行两个命令：

```bash
go test -v -count=1 -tags=mydocker_rootful ./cmd/mydockerd \
  -run '^TestRootfulM4BProductionImageLifecycle$'
```

M4B 的 OCI layout 与静态 workload 由测试在所有授权、路径、UID、内核、cgroup 和
`clone3` preflight 通过后才创建。构建固定使用当前来宾机的本地 Go toolchain、
`CGO_ENABLED=0`、`-trimpath`、空 build ID 与 evidence root 内的独立 Go cache；验收不从
registry 或网络下载 workload。`MYDOCKER_ROOTFUL_ROOTFS` 仍是共享安全 gate 的必要输入，
但 M4B daemon 参数和 Container 请求都不会消费它。

## M4C 一次性 VM 网络准备

M4C 必须使用新的 VM 或新的 child disk，不能复用 M4A/M4B 已封存的来宾机。除前述公共
gate 外，operator 必须在运行测试前准备下列固定测试拓扑。以下命令只能在即将销毁的验收
来宾机中以 root 执行；不要复制到工作站、共享宿主机或现有容器节点：

```bash
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.disable_ipv6=1
sysctl -w net.ipv6.conf.default.disable_ipv6=1

ip link add mdbr0 type bridge
ip link set dev mdbr0 alias mydocker-m4c-rootful-operator
ip address add 198.18.64.1/24 dev mdbr0
ip link set dev mdbr0 up
sysctl -w net.ipv6.conf.mdbr0.disable_ipv6=1
```

将下列严格 JSON 保存为 `/mrt/m4c-network.json`，owner 必须为 root、mode 必须为 `0600`，
文件及其所有路径组件都不得经过 symlink。`198.18.0.0/15` 是文档和测试用途的 benchmark
地址范围；本场景不会把它当作真实生产网络。control 与 preview 都显式绑定 operator
bridge gateway，但 control 只允许 host-local OUTPUT，preview 才允许经过 PREROUTING 的
外部访问；地址 allowlist 与精确 `protocol + host port` allowlist 必须同时存在，任一缺失
都会在副作用前拒绝；空的 Sandbox egress allowlist 始终表示 default-deny：

```json
{
  "schema_version": 1,
  "networks": [
    {
      "network_id": "m4c-rootful",
      "ipv4_cidr": "198.18.64.0/24",
      "gateway": "198.18.64.1",
      "bridge_name": "mdbr0",
      "bridge_owner_alias": "mydocker-m4c-rootful-operator",
      "firewall_table": "mdm4c",
      "control_publish_addresses": ["198.18.64.1"],
      "control_publish_ports": [
        {"protocol": "tcp", "port": 28080},
        {"protocol": "tcp", "port": 28082},
        {"protocol": "udp", "port": 28083}
      ],
      "preview_publish_addresses": ["198.18.64.1"],
      "preview_publish_ports": [
        {"protocol": "tcp", "port": 28081},
        {"protocol": "udp", "port": 28084}
      ],
      "allowed_egress": [
        {"ipv4_address": "198.19.0.2", "protocol": "tcp", "port": 28443},
        {"ipv4_address": "198.19.0.2", "protocol": "udp", "port": 28444}
      ]
    }
  ]
}
```

这五个 `protocol + host port` binding 必须专用于该来宾机中的本次 run。operator 在启动
daemon 前还要只读确认这些地址/端口没有现有 TCP listener 或 UDP bind；FileStore 的原子
binding conflict 只覆盖同一 daemon 状态中的映射，不是跨进程、跨 crash 的宿主 listener
lease。

在公共环境变量之外增加：

```bash
export MYDOCKER_ROOTFUL_NETWORK_CONFIG=/mrt/m4c-network.json

go test -v -count=1 -tags=mydocker_rootful ./cmd/mydockerd \
  -run '^TestRootfulM4CProductionNetworkAcceptance$'
```

network 专属 preflight 在任何测试 mutation 前只读验证：EUID、公共三重 opt-in、专用路径、
cgroup/`clone3`、`ip_forward=1`、全局和 bridge IPv6 disabled、bridge 的 type/up/alias/唯一
gateway prefix、本机 publish 地址与精确 port allowlist、对应 TCP host listener/UDP bind 不存在、
nftables 可读性，以及不存在旧的 M4C owner alias、table、runtime root 和测试 sink link。
该 listener 检查只是紧邻 mutation 前的 `/proc/net/{tcp,udp}{,6}` 只读快照，不是无竞争租约。
测试不会设置 sysctl、创建/删除 `mdbr0`，也不会删除未知 bridge 或 nftables 对象。

所有 preflight 通过后，测试才创建匿名的 test-only sink network namespace 和
`m4csinkh0` veth。它把允许地址、一个 private 地址、一个 link-local 地址和一个 metadata
地址分别做成真实可达的 TCP 与 UDP socket 目标，因此 deny 结论不是由目标本来不存在
造成的。测试结束时
只按精确 type/name/alias 删除这个测试 sink；身份不一致时拒绝删除并要求销毁 VM。

## M4C 场景与证据

`production network acceptance` 依次验证：

1. bridge Sandbox 在公共状态中得到唯一 IPv4 和 gateway；容器内 probe 读回独立 network
   namespace、UP 的 loopback、`eth0` 地址、default route 和固定 DNS 对应的托管
   `/etc/resolv.conf`，宿主侧独立读回 veth、bridge master、isolated port 与 owner nftables
   table。
2. TCP 与 UDP control endpoint 都只能从宿主本地 OUTPUT 访问；两种 transport 的 preview
   endpoint 都可从独立 sink namespace 通过显式 `198.18.64.1` 访问。sink 不能通过 ingress
   访问任一 control，也不能绕过 DNAT 直接访问 Sandbox IP 上的任一 control/preview
   container port。
3. allowlist 中精确授权的 TCP 与 UDP egress socket 都可达；同样真实存在的未授权 private、
   link-local、metadata TCP/UDP socket 均不可达且服务端接收计数保持为零。另一个空 allowlist
   Sandbox 连两个 operator-configured endpoint 也不可达且计数不变。
4. 同一 Sandbox 的两个连续 Attempts 读回相同 network namespace、IP 和 gateway；第二个
   Attempt Running 时关闭并从同一 FileStore 重开 daemon，reconcile 后身份以及 TCP/UDP
   endpoint 仍然一致。
5. 每个 Attempt 停止后以及删除 Sandbox 后，宿主 TCP/UDP control、宿主及外部 TCP/UDP
   preview 都立即不可达，owner veth/table 和 cgroup 都为零残留。
6. 八个并发 Sandbox 必须获得唯一 IP；相同 host binding 的 contender 必须得到可重放的
   durable conflict，且不能扰动已有 owner。
7. 通过只包装 production `HostOps.EnsureFirewall` 的 test-only fault seam，在真实 IP 分配、
   veth、bridge attach 和 namespace 配置完成后、nftables mutation 前注入 no-effect 失败；
   完整反向 rollback、终态精确 replay、fault 仅调用一次和零残留都必须成立。
8. 将 stopped Sandbox 的 owned veth 替换为同名 foreign dummy 后，delete 必须报错并保留
   foreign object；测试移除自己创建的精确 dummy 后，同一个 delete operation 才能恢复完成。
9. 十二次有界 bridge acquire/stop/delete churn 后，每次及最终都必须没有 owner link/table；
   该循环是 correctness/stress 证据，不是 latency、throughput 或 percentile benchmark。

M4C 测试客户端的单个公共 API 请求期限为 `30s`；八个并发 Sandbox 分配与端口冲突场景
共享一个 `2min` 的场景 context。它们是 correctness 测试防止无限挂起的预算，不是启动
延迟要求或 benchmark 通过门。并发创建数固定为八个，唯一 IP、持久冲突、精确 replay 和
清理断言仍须完整执行；客户端 transport retry 保持为零，UDS readiness probe 独立受
`500ms` context 限制。请求或场景超时仍判为失败，必须保留原 operation ID、持久 state
和最终残留 inventory 证据；没有收到成功响应不能证明创建没有副作用或已经完成回滚。

运行产生的 `m4c-run-*` 目录应连同测试输出、state、daemon 日志和来宾环境清单一起封存。
成功后 operator-managed `mdbr0` 仍应存在且保持原 alias/address/up 状态；它不属于 daemon
cleanup。若失败后出现未知 host identity，不要用泛化递归清理掩盖结果，保留证据并销毁 VM。
正式 evidence verifier 必须解析 `go test -json`，要求顶层 M4C 测试和全部子测试均出现
`Action=pass`，并拒绝任何 `Action=skip`；未设置 opt-in 时的安全 `SKIP + exit 0` 只能算
普通开发机门禁检查，绝不能算正式通过。

## M3 场景与证据

套件按顺序执行三个场景：

1. `network=none`：完整 Sandbox/Container 生命周期；prepared-rootfs pivot；workload 从
   `/proc/1/stat` 证明 namespace 内 PID 1；捕获 exit code 23；校验日志、每个正式
   operation 的 successful `complete` event，以及 Attempt/keeper/Sandbox cgroup 清理。
2. `network=loopback`：配置 `203.0.113.53` 测试 DNS 与 500m CPU、64 MiB memory、
   64 pids limits；workload 从新 rootfs 内读取 hostname 与托管 `/etc/resolv.conf`；测试
   直接读回 `cpu.max`、`memory.max`、`pids.max`，并验证 keeper/Attempt sibling cgroup
   均有 member；优雅关闭 daemon 后用同一 FileStore/runtime root/UDS 配置重新打开；
   验证 Running Attempt 与 start operation 被恢复；通过公共 API 发送 SIGTERM，验证
   signal outcome、完整事件和 leaf-to-parent cgroup 清理。loopback 的 up 状态由生产
   provider 在配置后执行 ioctl readback，任一不一致都会使 Sandbox 创建失败。
3. `memory OOM attribution`：所有 read-only gate 通过后，用当前本机 Go toolchain 在独占
   rootfs 中构建一个 test-only、静态、固定 4 MiB 分块并逐页触碰的内存压力 workload；
   将 Attempt 的 `memory.max` 固定为 128 MiB，要求 workload 先写出启动 marker，随后
   终态同时满足 `captured`、`SIGKILL`、`oom=true`。删除 cgroup 前，套件再通过生产
   cgroup manager 读取同一 Attempt 的 `memory.events.local`，要求 `oom` 与至少一个
   OOM-kill counter 增长，并验证 limits、完整事件和资源清理。helper 只在所有 gate 后
   构建，使用 run evidence 目录内的独立 Go cache，且仅在 inode 身份未变化时从 rootfs
   移除。普通 64 MiB 场景或任意 exit code 仍不能当作 OOM 证据。

## M4B 场景与证据

`image-backed lifecycle` 依次验证：

1. 通过公共 `ImportImage` 从 daemon 配置的不透明 layout ID 导入单层 OCI Image，并校验
   manifest digest、diff ID/chain ID、`available` 状态和 storage inventory；再分别通过
   reference `GetImage` 与 digest `EnsureImage` 做解析和完整性读回。
2. 创建 `network=none` Sandbox，并用 `image_digest` 和 nil argv 创建 Container。OCI config
   提供静态 probe 的 Entrypoint、工作目录和结构化环境变量；测试不传 `rootfs`，也不配置
   prepared-rootfs catalog，因而不能降级到 M3 路径。
3. 在 workload 仍 Running 时，独立检查一个已发布 snapshot、一个精确 mountinfo 中的
   `overlay` target、一个可通过 schema/checksum 校验的 realized bundle。probe 写入 rootfs
   后，marker 必须同时出现在 live merged target 和 snapshot upper，且绝不能出现在 immutable
   unpacked lower；bundle 必须绑定同一 manifest/chain/mount、Attempt、namespace/cgroup ID，
   并包含由 OCI config 合并出的 argv、working directory 和 environment。
4. 通过公共 API 发送 `SIGTERM`，检查 captured signal、日志中的 image-config 环境变量和
   新 `/proc` 的 PID 1 证据，然后删除 Container。删除返回后，mountinfo 不得再包含原 target，
   snapshot、mount target/intent、bundle published/staging 目录必须没有 Attempt 残留；同一
   Image 随后仍须通过 `EnsureImage`，证明 Attempt cleanup 没有误删共享 immutable 内容。
5. 停止并删除 Sandbox，要求 import/create/start/kill/delete/stop 的正式 operation 都具有
   successful `complete` event，并验证 Attempt、keeper 和 Sandbox cgroup 全部消失。

M3 每次执行会在 work root 下保留一个 `m3-run-*` 证据目录，M4B 则保留一个
`m4b-run-*` 目录，便于检查 state、OCI layout、content、unpacked chain、日志和运行记录；
套件不会用递归删除掩盖失败。成功结束时专用 cgroup root 必须没有 child cgroup。若失败
后仍有未知 mount/process/cgroup 状态，应保留日志并销毁整个 VM，不要把手工递归清理命令
迁移到普通主机工作流。

仅编译 tagged harness、绝不运行特权场景，可在普通主机使用：

```bash
go test -run '^$' -tags=mydocker_rootful ./cmd/mydockerd
go test -run '^TestLoadRootfulTestEnvironmentFailsClosed$' ./cmd/mydockerd
go vet -tags=mydocker_rootful ./cmd/mydockerd
```


## M5 Workspace source 2026-09-08 正式验收记录

**Verified 只绑定 ext4 持久源后端增量**，不代表完整 Workspace、M5 或 Agent 执行能力
完成。源码 commit 为 `4f7f4cf48cfb7bf41746de5688a58d6c4ed4b1af`，scope 为
`M5-workspace-ext4-source-backend-v1`。源快照、candidate bundle、guest 源码与构建信息
和封存证据逐项绑定；原开发分支与索引保留，未在普通开发机执行 rootful 实验。

- run：`m5w-src-r2-4f7f4cf-20260908t025634z`。
- environment：`ubuntu-24.04-kvm-m5w-r2-4f7f4cf-20260908t025634z`；Ubuntu 24.04 amd64，
  Go 1.22.2，4 vCPU / 4096 MiB 的全新专用 KVM，guest ext4 / cgroup v2。
- DMI VM UUID：`c8bca03b-4b82-4382-9615-080260aae8d1`。
- evidence：`/home/steven/Documents/mydocker-acceptance/m5-workspace/evidence/4f7f4cf48cfb7bf41746de5688a58d6c4ed4b1af/m5w-src-r2-4f7f4cf-20260908t025634z`。
- summary SHA256：`9a64a05b5358109f1f81d266dce890e061e29f9a6c29bdd97d99fe0acf4e9257`。
- manifest SHA256：`682e687e63bd187acd0388d8b39f4f058d47002efc5bebb2fc9149352f1a9bf9`。
- gate SHA256：`dd015bf446cf40279a7d1027ad0808e5091a666e4376e4305e8ce90de2bf8011`。
- retained child SHA256：`97d85c0099258ac09211972ed1d2dfaeff0a228d061682be8daa1a2411bf32c5`。

冻结工具的 8 组 inner、39 项 outer 非特权契约检查通过；clean clone 的依赖、构建、
全仓 test/race/vet、rootful tag 编译、两个 opt-in 门禁测试、tag vet 和 diff check 十项
均退出 0。guest 在任何特权操作前独立核对 UID/GID、三重 opt-in、固定 QEMU/DMI UUID、
原 boot、专用空路径与 marker、实际 ext4 ioctl 和项目 read-only preflight。

固定顶层 `TestRootfulM5WorkspaceSourceAcceptance` 下三个同步子场景全部通过，无 skip：

1. `identity_nonroot_content_reopen`：真实 UUID/inode/generation 读回，UID 1000 / GID 1001
   且无附加组的 helper 写入含 NUL 和非 UTF-8 字节的 payload；关闭重开 backend 和 state，
   验证数据、源身份和 immutable metadata 不变，并验证原 operation 重放。
2. `foreign_rename_symlink_rejected`：实际 rename 和 symlink 替换 data 后，原源 backend
   各入口拒绝；原数据及 foreign 数据均保留，恢复自己拥有的测试目录后精确清理。
3. `delete_authority_reopen_replay`：创建 300 个文件与一个悬空 symlink，以独立持久
   delete authority 删除；backend/state 重开和 terminal replay 不转移源身份或删除权限。

三个场景都显式删除 Workspace metadata/source，保留精确 delete journal；foreign
control 文件作为证据保留。父 Sandbox 只是明确标注的 metadata fixture，没有创建
Container/Attempt 或 Sandbox 内核资源。全 run tree 作为 bounded tar 保留，并独立核对
严格 JSON、Go 编码摘要、状态图、源身份、删除 authority、payload 和完整文件集合。

suite、清理、host gate、正常停机、最终封存及两份 manifest 的只读复核均退出 0。
七份 residual 清单均为空：mount、cgroup members、子 cgroup、shim、socket/pipe、
runtime active artifacts、source test/helper 进程；完整进程库存覆盖未进入 cgroup 的
writer helper。runner 停止后的实时 inspect 为 `Running=false, ExitCode=0`，原始证据
只读保留。此处没有 benchmark 样本，不使用 Go test elapsed 推导性能结论。

首轮 run `m5w-src-4f7f4cf-20260908t022505z` 的 suite 和清理退出 0，但原 host gate
退出 1：`serial source subtests overlap`。Go 1.22.2 会在父测试结束时集中输出子 PASS，
原工具错误地将 PASS 输出时间当作子测试结束边界；独立 inner 检查另发现空附加组的
nil slice 可编码为 `null`。两点均由非特权真实 Go fixture 复现。R2 保持原 suite/source
和 guest 脚本不变，只修验收器：serial 依据冻结同步 `t.Run` 源码及禁止 pause/cont，
要求唯一且固定的 RUN/PASS 各自顺序及父/package 终态；groups 必须显式为 `[]` 或
`null`，缺失、非空及其他类型仍拒绝。首轮失败没有覆盖，正常停机并只读封存：

- failure summary SHA256：`8a935c051f20fb332943a446496316757d7f61458ff057ddbbe16628a8d3c6ae`。
- failed manifest SHA256：`98539a74d79cc6722e5c59760062c83784a19342190a394cceb6982b5244c4e0`。

明确未验证：后续新增的 source Discovery/service、公共 Workspace API、强 namespace
pin、RW/RO attachment、borrowed mount helper、跨 Attempt 数据保留、guest reboot、
恶意磁盘布局/配额和长期压力。bundle/config v4、rootfs ACK v3 及新增 quiescence 属于
之后的开发工作树，也不在本 revision 的真实验收结论内。

## M5 Workspace 公共 attachment 验收增量

`TestRootfulM5WorkspaceAcceptance` 的固定 scope 是
`M5-workspace-attachment-v1-increment`。它通过实际 daemon、公共 UDS API、ext4 source
backend、namespace pin、image-backed OverlayFS 和 `restricted-v1` workload 验证一条
组合链路。下面先定义套件边界；后续正式记录将通过结论绑定到具体 revision 和 run，
不把之前 source-only revision 的证据扩展到新代码。

固定顺序为三个同步子场景、一个 Sandbox、一个 Workspace 和两个 Attempts：

1. `rw_persistence_and_daemon_reopen`：UID/GID 65532、无附加组的固定受信 probe
   在 `/workspace` 写入 8193 字节的二进制数据；验证 Create/Start 重放、运行期间 daemon
   重开、精确 Attempt wait 和原始日志完成。删除 Attempt 后重开 source backend，要求
   数据和源身份仍相同，而 Attempt mount、namespace pin 和 cgroup 已释放。
2. `next_attempt_readonly_and_reopen`：同一 Workspace 接到独立的新 Attempt/rootfs，
   Created 时重开 daemon，再启动 probe；验证前次 rootfs upper 不复用、持久数据不变，
   且 open-write、truncate、rename、link、create 五项真实 syscall 都返回 `EROFS`。
3. `exact_final_cleanup`：通过公共 API 删除 Workspace、停止并删除 Sandbox，再重开
   daemon 验证 terminal replay。要求两个 released leases 分别持有 mount-absent 和
   pin-absent checkpoint，并保留十四份精确 pin 历史及一份 source 删除 journal；没有
   active source、Attempt snapshot、bundle、overlay、shim、namespace 或 cgroup 残留。

仅在新建、专用且可销毁的 Ubuntu amd64 KVM 中运行。除本文件的公共三重 opt-in 和
read-only preflight 外，operator 必须预先准备 `/mwa/s5w` 私有 ext4 source root 和
`/mwa/p5w` 独立 private ext4 mountpoint，均 root-owned `0700` 且为空。配置还显式绑定
candidate commit、run/environment ID、实际 QEMU DMI UUID 和同一次 boot。suite 不创建或
修复这两个 operator root，也不改变宿主全局 mount propagation。

最终完整 mount inventory 只允许准备阶段已有、各身份字段完全相同的 `/mwa/p5w`
基础挂载；这是 operator 环境资源，保留到 VM 正常关闭。它下面的 nsfs pin 或其他子
mount 均不允许残留。不要把这一例外描述成整个工作根没有任何 mount。

正式证据须包括 `go test -json`、原始 v12 state、v4 bundle/config、v3 rootfs request/ACK、
实际 mountinfo/statx、backend journals、二进制 payload、公共日志分页与 completion，
以及 suite 后和 VM 停机封存前的完整 inventory。必须拒绝 skip、缺失场景、额外 Attempt
或不完整清理；Go 1.22 的延迟子测试 PASS 输出不能被解释为并发或性能采样。

本增量显式保持 `m5_complete=false`、`hostile_workload_ready=false` 和
`performance_claim=false`。guest reboot、完整 fault matrix、磁盘配额、恶意 workload、
流/PTY、长期 stress 及 M6 benchmark 不在这三个场景内。

## M5 Workspace attachment 2026-09-08 正式验收记录

commit `ba232f64de2ac5a59b010fe5b6618a12212b4361` 在全新、专用且可销毁的 KVM
通过 `M5-workspace-attachment-v1-increment` 正确性门，并正常停机、只读封存。
原开发分支和索引保持不变；该候选在独立工作树冻结，没有推送远程。

- run：`m5w-att-r6-ba232f6-20260908t065551z`。
- environment：`ubuntu-24.04-kvm-m5w-att-ba232f6-20260908t065551z`；Ubuntu 24.04
  amd64、Go 1.22.2、4 vCPU / 4096 MiB、ext4 / cgroup v2。
- VM UUID：`092c2216-1c4d-4cb5-8419-62dda90059f7`；boot ID：
  `e1656f17-b7a6-4e00-a581-65aa1f421b1e`。
- evidence：`/home/steven/Documents/mydocker-acceptance/m5-workspace/evidence/ba232f64de2ac5a59b010fe5b6618a12212b4361/m5w-att-r6-ba232f6-20260908t065551z`。
- summary SHA256：`d2a0a53a7399325c42fd507e57e68929c0e273d46c2896a2fcdd948863f281eb`。
- manifest SHA256：`e84b58dce5c597f3c31b7a1a2ef717b9ec37ed08203509b89b4b51483068c40a`。
- gate SHA256：`607ccfb4ee389fee2d8213b0894d1cf4386f1157772855a79c17a5df0190b71a`。
- raw archive SHA256：`73898ef52efe148d397f18f7c2717e0702f807eea59307745f4ca06f9a9493fb`。
- retained child SHA256：`c58e17a65254252dc8c67ff283a832f6f160a99337f2fc73991b2d0674dd4a03`。

clean clone 的依赖、构建、全仓 test/race/vet、rootful tag 编译、两个 opt-in 门禁、
tag vet 和 diff check 共十项候选检查均退出 0。host 工具的 inner 17 组、runtime 47
项和 outer 82 项普通契约检查通过；这些不代替真实套件。guest 构建三个静态运行程序
和独立 evaluator，核对 candidate/bundle、固定工具链和依赖摘要；只有在 VM/DMI/boot、
三重 opt-in、cgroup 和全新路径的只读 preflight 通过后才准备专用资源。

上节三个同步子场景全部通过，无失败或 skip。真实公共 API 创建一个 Sandbox、一个
Workspace 和两个顺序 Attempts：受限 UID/GID 65532 的 RW probe 写入 8193 字节；
删除该 Attempt 后源数据和身份保留；新 RO Attempt 使用独立 rootfs/snapshot，五项
写入类 syscall 均为 `EROFS`，前一 Attempt 私有 upper 文件不出现。Create/Start 与
最终删除操作重放、两次 daemon 重开、原始日志和 completion 都经过实际检查。
这里的 daemon 重开是同一 Go 测试进程中关闭并重建 daemon 实例，不是 OS crash 或 reboot；
RW 重开保持该 revision 的明确恢复 condition，不能据此宣称积极 Running 重连已完成。

最终 state 没有 active Sandbox、Workspace 或 Container/Attempt；两个 Released leases
保留 typed mount/pin absence，十四份 pin 历史和一份 source 删除 journal 均被核验。
shim/probe、cgroup members/children、runtime active artifacts、socket/pipe 和运行时
mount 无残留；完整工作根 mount inventory 仅保留身份未变的 operator `/mwa/p5w`
基础挂载，直到 VM 正常关闭。namespace 缺失、源删除、snapshot/bundle 清理和二进制
数据都由原始 state、journals、mount/statx、进程库存及公共响应交叉验证。

suite、cleanup、独立 host gate、正常停机与最终封存均退出 0；停机后实时 runner 为
`Running=false, ExitCode=0, Pid=0`。另一次只读复核重算两份 manifest 共 336 项，确认
所有证据路径无写权限。R1/R2/R4 的失败和 R3/R5 的运行前中止分别保留，没有覆盖；
修复原因与摘要见[任务记录](../../docs/agent-execution-readiness-plan.md#恢复后的验证记录)。

本结论仅为上述增量 `Verified`。完整 Workspace quota/fault/reboot、长期监督、敌对
命令与 Executor 边界、交互、stress 和 Agent 组合门未完成；`m5_complete=false`、
`hostile_workload_ready=false`、`performance_claim=false`。没有 benchmark 或性能结论。

## M5 output quota 2026-09-08 正式验收记录

commit `715fee8b38a8a7ce05e6c11c0fb145e49868cc7c` 在新建、专用且可销毁的 KVM
通过 `M5-output-quota-v1-increment` 正确性门，正常停机并只读封存。
这次仅运行 `TestRootfulM5OutputQuotaAcceptance`，不是整体 M5 或 Agent readiness 验收。

- run：`m5q-r2-715fee8-20260908t090641z`。
- environment：`ubuntu-2404-kvm-m5q-715fee8-20260908t090641z`；Ubuntu 24.04 amd64、
  kernel `6.8.0-138-generic`、Go 1.22.2、4 vCPU / 4096 MiB、ext4 / cgroup v2。
- VM UUID：`d33f63a2-7ac5-4ac8-bccf-b77972b9b804`；boot ID：
  `a52c7296-fdae-4b76-a930-cffdc4266f45`。
- evidence：`/home/steven/Documents/mydocker-acceptance/m5-output/evidence/715fee8b38a8a7ce05e6c11c0fb145e49868cc7c/m5q-r2-715fee8-20260908t090641z`。
- summary SHA256：`87ad6371aef4085f550cc6964a0f6ae21daff7366582cf8b28e4a0b7270c2fea`。
- manifest SHA256：`7222e890b9e9362b544cbcef12794decfd4278965650c72b133d87cc75911eed`。
- gate SHA256：`9d1e857f2da00b8c7ef160ae7d264dfcf8ff96cc39426eb9e86f9783058c9d79`。
- retained archive SHA256：`833fa27187becddb88f53b4554bc26d8ade0c0f3565fb7b961f4ba41ac5c42c2`。
- retained child SHA256：`609db029249150b603988b841881ee0b09fffd05d9b867feb3e5809913724cef`。
- frozen toolkit manifest SHA256：`c22301e061a17a1c9a5add14dad6449ea87871c5400da08ec56be942c7c7eaa2`。

全 clean candidate 的依赖校验、构建、普通 test/race/vet、rootful tag 空集编译、
只读环境门、三项普通 tagged fixtures、tag vet 与 diff check 共十项门均 exit 0。
所有特权动作仅在通过身份、三重 opt-in 与只读 preflight 的 fresh VM 中执行。
固定 prepared-rootfs、`restricted-v1`、UID/GID 65532，共两个独立 Sandbox、两个
Container/Attempt、四个 keeper/init owner，每个 Attempt 的完整编码 spool 上限为
131072 字节；stdout/stderr 共享同一预算。

两个串行场景均通过，无 fail/skip：

1. `binary_complete_and_stopped_reopen` 写 stdout 8193、stderr 4097 字节，包含
   NUL 和非 UTF-8 数据。先观察 `unsealed`，固定 nonce release 后自然退出 23，
   再验证 `final_complete`、精确 Wait 与公共分页逐字节等于原始 spool。
2. `shared_quota_truncate_drain_and_stopped_reopen` 依次向 stdout/stderr 各写
   8 MiB。达到预算后保留原始前缀和持久截断记录，继续排空并丢弃后续字节；实际
   完成写入的 probe 保持 Running，先取得 `truncated_unsealed` 与非精确丢弃下界，
   nonce release 后自然退出 23，再验证 `final_truncated` 与最终精确双流丢弃计数。

两个场景都在 Attempt 已 Stopped 后关闭并重建同一测试进程中的 daemon 实例，要求
原 owner/config/terminal、原编码输出及公共最终分页/完成事实保持不变。它不验证
Running 重连或 mydockerd OS 进程 crash。最终公共 Delete、Sandbox Stop/Delete 及
重放通过；原 state、receipt/release、namespace FD/reference、进程、mount、cgroup、
socket/pipe 和 runtime inventory 交叉证明本轮受管活动资源已清理。

suite、guest cleanup、独立 host gate、正常停机和最终封存全部 exit 0。封存后的
另一轮只读检查重算两份 manifest 共 276 项，297 个路径均无写权限，实时 runner 为
`Running=false, ExitCode=0, Pid=0`。82 个已审源码/功能文档文件按原父版本匹配后
接回开发树，其他 516 个原路径、HEAD、分支与索引保留；全部 560 个 Go/module 文件
逐字节等于验收候选。接回后 gofmt、全仓 `go test -count=1 ./...`、`go vet ./...`、
rootful tag 空集编译与 `git diff --check` 均 exit 0，未重跑特权套件体。

R1 的同候选两个 VM 场景和 cleanup 通过，但冻结 host checker 拒绝合法的未执行
rollback 计划，仍以 `host_gate_rejected` 封存。R2 另修正 Sandbox 实际释放顺序、
原 ErrorEnvelope 形状及 Container delete 的私有 host_binding；四项均基于冻结
源码和未改 R1 原件，并经独立普通正反检查。旧工具和失败记录没有改写。
HTTP 412/404 由冻结 suite 的真实 HTTP 断言证明，保留的错误原件只有 envelope，
不能声称另有可独立重算的 raw HTTP status。静态归档也不是 fsync/pidfd/原子发布的
syscall trace；相关结论使用冻结执行代码、完整测试事件和相互绑定的原始事实。

未运行 nil legacy 的组合门、Running reconnect、OS crash/reboot、I/O fault、长期
stress、PTY、完整敌对命令隔离或 benchmark。`m5_complete=false`、
`hostile_workload_ready=false`、`performance_claim=false`；Workspace/upper 的硬磁盘、
inode、I/O、执行时限、所有历史总量与完整 Agent 组合门仍需各自闭合。
