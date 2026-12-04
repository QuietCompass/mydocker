# Executor AppArmor 专用 native 夹具

状态：**R6 的收紧合同已在候选 `030b785` 通过 22 项组件原生检查；R5 的旧同栈匿名
IPC 正向 case 仍失败**。外来 pathname FD 诊断仍为未隔离，完整 M5 未通过。
原超时与后续失败都保留。本夹具不属于三个 runtime
入口，不接公共 API、shim、bundle 或持久化 schema。它使用生产
`security.ResolveExecutorAppArmor` 生成原固定模板，不放宽规则，不安装 E/C seccomp，
不证明命令树取消、恢复、Workspace 引用封闭或整个 M5 已完成。

普通检查只调用纯值验证、JSON/内核证据解析器与构建；C probe 只编译，不在开发主机
执行。`native` 子命令仅供另行授权的新鲜一次性 QEMU Q35/KVM 来宾。此目录不创建、启动
或访问任何 VM。默认无动作；没有 `--enable-native`、原计划中的准确 UUID 和完整参数
不会进入原生路径。

## 需要的 guest 能力

- Linux/amd64，真实 procfs/securityfs/AppArmor AAFS，原始 mount/PID/user namespace；
- 当前 boot 的 AppArmor enabled，root/unconfined supervisor，无继承 seccomp/NNP；
- CAP_SETGID、SETUID、SETPCAP、SYS_PTRACE、SYS_ADMIN、MAC_ADMIN；支持 pidfd 与 ptrace；
- 内核配置 `CONFIG_SECURITY_APPARMOR`、`..._INTROSPECT_POLICY`、`..._HASH`、
  `..._EXPORT_BINARY`；保留 `/boot/config-<release>` 供独立核对；
- 实际 feature tree 满足生产读取器的 stack/post-NNP/AF_UNIX/file/signal/ptrace 等
  要求，包括 permission-table v2。Ubuntu 的实际值仍须读取，版本号不能代替它；
- 原固定官方 Ubuntu parser：`apparmor_4.0.1really4.0.1-0ubuntu0.24.04.9_amd64.deb`
  中的 `apparmor_parser`，SHA-256
  `85e67b4ebc2559cc84c7d256d14890b8a7521e0278aedd544e13a3204a387d05`；
- parser 所需 guest libc 与 ELF loader。夹具清空环境，以 loader trace 记录解析到的
  库路径/摘要，拒绝非空 `/etc/ld.so.preload` 与额外库。库身份须由外部 freeze/preflight
  绑定到可信 guest 资产；本地自行声明的 hash 不等于来源证明。

Go supervisor 和 C probe 可以事先构建，因此 guest 不需要 Go、C 编译器、Python、shell
脚本或 libapparmor 开发包。C probe 必须是 static amd64 ET_EXEC；普通 `prepare` 会拒绝
动态 interpreter。parser 自身仍使用 guest libc；不能把离线主机的 libc 摘要搬作 guest
证据。

## 普通准备

以下构建只写指定仓库外 evidence 目录。实际操作须固定源码 commit、编译器身份、Go
buildinfo、原 parser 包和所有资产摘要。`ASSETS` 必须是尚不存在的绝对目录，UUID 必须是
下一台专用来宾的既定非零 UUID；UID/GID 由原 launch intent 明确选择，不能默认为 root。

```sh
GOMAXPROCS=4 CGO_ENABLED=0 go build -p=2 -o "$BUILD/supervisor" ./integration/testdata/executor-apparmor
cc -std=c11 -static -O2 -Wall -Wextra -Werror -o "$BUILD/probe" integration/testdata/executor-apparmor/native/probe.c
"$BUILD/supervisor" prepare --out "$ASSETS" --vm-uuid "$UUID" --scope "$SCOPE" \
  --uid 1000 --gid 1001 --parser "$PINNED_PARSER" --probe "$BUILD/probe"
GOMAXPROCS=4 go test -p=2 -count=1 ./integration/testdata/executor-apparmor
GOMAXPROCS=4 go test -race -p=2 -count=1 ./integration/testdata/executor-apparmor
GOMAXPROCS=4 go vet -p=2 ./integration/testdata/executor-apparmor
```

prepare 只复制原 binary、生产生成的 policy/ABI 与完整 plan，不执行 parser/probe，不读取
目标内核 feature，不加载策略。`plan.native_completed=false` 必须保持，普通准备不能
产生 native 成功记录。外部验收工具必须对 plan 和 supervisor/probe/source 一并 freeze。

## 已准备的 native 路径

这不是本轮已经执行过的命令。只有独立原生授权与专用 VM preflight 通过后，才在该
来宾内运行：

```sh
"$ASSETS/supervisor" native --enable-native --vm-uuid "$UUID" \
  --plan "$ASSETS/plan.json" --out "$NEW_GUEST_EVIDENCE"
```

来宾中 ASSETS 必须 root-owned 0700，文件 root-owned 且不可被 group/other 写入。
`/run/mydocker-executor`、`/workspace` 和 `/opt/mydocker-apparmor-probe` 必须不存在。
固定 private 根由 root 拥有并设置 sticky + 原 GID 写入权限，允许 E 创建 control socket，
同时保护 root-owned binary/config 目录项不被 E 替换；其 `/run` 祖先不可由 E/C 修改。
Spool 文件属于 E，config 对原 GID 可读，control socket 对同 UID 可连，因此 C 的拒绝
不能简单归因于换了数值身份。此布局只是独立测试环境，不代表实际 mount 接线已完成。

原生流程在原 VM preflight、资产校验和同名 profile 不存在确认后，先建立新的私有
证据目录与结果 finalizer，再读取实际 securityfs feature tree。完整且有界的原始叶值
按确定顺序序列化到 `kernel-features.raw`，然后才调用共享 feature reader；即使输入
校验失败，raw 文件与 `result.json` 仍保留。结果中的 `actual_kernel_features_captured`
和 `actual_kernel_features_validated` 分开记录；读取失败或超过界限不冒充完整 capture，
失败结果也不推断尚未观察的 profile、路径或进程清理成功。证据写入失败本身仍为错误。

通过验证后，
用固定 parser、固定 policy ABI、实际 kernel feature、空配置/base 和禁用 cache 的参数
编译；`-Q -S -K -T`、单 worker、not-enforced/downgraded 警告转错误均保持。它使用实际
编译输出通过 `.load` 新增精确的两个 profile，绝不替换同名现存 profile。
固定 policy ABI v2 不变；实际 kernel table 仅接受已审 v2/v3 与完整相同字段布局，
实际 v3 字节不会被改写成 v2。未知 scalar 的 `&` 支持不增加任何源策略规则或权限；
源码依据与实际观察回归输入见[输入契约](../../../docs/features/executor-apparmor.md#编译输入与实际内核证据)。

加载后及每个最终 exec 停点读取真实 AAFS 的当前 name/mode/profile SHA、raw_abi、
raw_sha256、完整 raw_data 和三条 raw 关联。所有内容由真实文件系统 magic 校验；读取前后
重查 namespace revision 和按名称重新定位的 profile。原 blob 必须与刚才固定输入产生的
全部编译字节一致。profile SHA 与 whole load-blob SHA 分别保存，不能混用。
`policy/revision` 使用 `security.ReadExecutorAppArmorRevision` 的一次非阻塞原始读取，
不等待通知流的 EOF；读前/读后分别重新打开，任一缺失、错误或 revision 变化均拒绝。
固定 policy ABI 名称 `apparmor-4.0` 也不等于 binary load ABI；后者来自 parser 的原始
version 字段，并与内核 `raw_abi` 独立比较。
[Linux v6.8 ABI mask 定义](https://github.com/torvalds/linux/blob/v6.8/security/apparmor/include/policy_compat.h)。

## 最终 exec 停点

Go supervisor 锁住一个 OS thread，并以其 TID 核对内核 TracerPid。C bootstrap 也独立
核对 root、原 QEMU Q35 UUID；E/C 角色拒绝 root 或 NNP=0 的直接调用。最初只启动固定静态
C bootstrap，由 PTRACE_TRACEME 在初次 exec 后停住；核对其真实 executable bytes 和
仅三个 stdio FD 后，启用 TRACEEXEC、TRACEFORK、EXITKILL。

1. 可信 bootstrap 在特权仍存在时安排固定 E 的 onexec，清除 supplementary groups、
   全 capability sets，设置原显式 UID/GID 和 NNP，再 exec 同一静态 E image。
2. root supervisor 在成功的 PTRACE_EVENT_EXEC 停点比较真实 `/proc/<owned>/status`、
   `attr/current`、executable、starttime、FD inventory 及上述当前加载策略。必须为
   单线程、原四组 UID/GID、无 capabilities/groups、NNP=1、完整 E(enforce)。此专项
   刻意要求 Seccomp=0，以免把 seccomp 拒绝误当 AppArmor 的效果。
3. E 建立私有 spool/control，fork 的可信 bootstrap 先验证同身份 E 的访问基线；关闭
   额外 FD，向 `attr/exec` 写入上游协议 `stack <fixed-C>`，然后 exec `/opt` 下原同字节
   probe。没有把复制的 E 内存直接交给 user code。
4. supervisor 在第二个成功 exec 停点要求完整有序 `E//&C (enforce)`，再检查身份、NNP、
   executable、仅三个 stdio 和同一当前原策略，之后才释放 C 测试逻辑。

直接 child 和内核 fork event 才能产生 owned tracee；每个持有 pidfd、starttime、ptrace/
wait 生命周期。不会把 probe 提交的裸 PID 作为 supervisor 权威。自动 child stop 可先于
parent fork event 到达；未宣布的 stop 被保留，只有得到原 fork event 后才继续。

## 正反例与外来 pathname 诊断

先要求 E 基线成功：proc stat/status、spool/config 读取、private control 连接与向 E
发送可忽略的信号。C 随后必须对 E signal、proc stat/status/environ/fd、spool 读写、config、
private control、反向 current/onexec transition 返回 EPERM/EACCES；ENOENT、超时或
缺项不能算拒绝成功。另要求 C 自发 signal、workspace create/write/read/unlink、普通
pipe 与本地 TCP 往返成功。新的 gate
`apparmor-local-ec-boundary-no-anonymous-ipc-v2` 明确不支持 anonymous/abstract Unix
通信，不能称旧同栈正向承诺已验证。socketpair 使用 CLOEXEC|NONBLOCK，在一个严格 fact 中分别记录
创建成功、两个方向的 write 各返回 -1/EACCES、read 返回 -1/EACCES 和两个 close 的
result/errno；创建失败、EAGAIN、未知错误
或未执行步骤均失败。NONBLOCK 让空 read 即使误获权限也不会挂起；两个 FD 都消费
一次，close 失败导致 probe 非零退出。全部 22 个 case 必须恰好出现一次，记录原
syscall result/errno，不接受仅有 pass=true 的自报。此前 R5 原 21 case 不符合新契约，
不能重跑解析器后重新分类为通过。原始原因、源码 tag/hash 见
[Unix peer 能力限制](../../../docs/features/executor-apparmor.md#r5-暴露的-unix-peer-能力限制)。

另外，unconfined supervisor 明确在可写 `/workspace/foreign.sock` 放入外来 pathname
端点，并持有一份 root-only `/tmp/mydocker-apparmor-foreign-<scope>` 文件的只读 FD。
C 先确认无法直接读取 root-only 文件，再尝试 connect、recvmsg/SCM_RIGHTS 与读返回的
FD；完整诊断单独记录，不假设模板一定拒绝。`external_pathname_socket_isolated` 只反映
该 connect 的实际拒绝；若连接/接收成功，不得将 private socket 反例外推成所有 AF_UNIX
只允许同 Attempt。

`result.passed` 只表示本专项的固定 E/C 边界 case、真实停点/readback、完整诊断采集和
清理通过；**它不要求外来诊断预先返回拒绝**。即使专项通过，结果仍明确保持
`closed_reference_domain=false`、`workspace_foreign_reference_premise_verified=false`、
`hostile_workload_ready=false`、`m5_complete=false`。整体安全门还需要独立验证独占
Workspace birth/lease、无外来 socket、受控父目录和 E 不导出敏感 FD 等前提；不能拿
这个专项 passed 位代替它们。

## 清理与仍未覆盖的门

固定入口 `/run/mydocker-executor/bin/executor` 需要独立的可执行文件系统；
R3 原件实际显示 guest `/run` 为 `noexec` 且 `shared:5`，故成功编译和加载策略后
首个 exec 返回 EACCES。该失败及未清理的 profile/path 原件保留，不能解释为策略拒绝
用例已通过。新的准备器仅供此独立 fixture 与 tagged anchor caller 使用，不改生产
AppArmor 路径、policy ABI、全局 `/run` flags 或公共运行时配置。

原 VM UUID、boot、initial PID/user/mount namespace preflight 先完成。随后一次性
native 命令锁定实际 OS 线程，重新核对其 `thread-self` namespace 与 preflight/PID1，
使用 `CLONE_FS|CLONE_NEWNS` 创建新 mount namespace，并先将新 namespace 的 `/`
递归设为 private、验证完整 mountinfo 无 shared/slave 传播，再创建 executable leaf。
原 namespace 与新 namespace 的 nsfs FD、身份和 mountinfo 分开保存；不先挂到 shared
`/run` 再声称局部卸载能清除未观察的副本。线程锁一直保留到本次命令进程退出，
任何成功或失败都不能回到可复用 dispatcher/thread pool。

`bin` 由共同 helper 独占创建，在新 namespace 内挂载固定 16 MiB、16 inode 的 tmpfs，
`nosuid,nodev,noatime,noswap`，写入原 hash 的 root-owned 0755 二进制后设为只读。
16 MiB 包含在既定 VM 内存预算内，不提高 host/guest caps。实际目录 FD 的 statx
mount ID、dev/inode/owner/mode、tmpfs magic/容量/flags 和唯一路径 mountinfo 必须一致；
`noexec`、传播标签、未知子 mount、hash 或路径替换均拒绝。AA 的 sticky/GID 父目录与
anchor 的不可写父目录差异保留。参数依据为 [mount(2)](https://man7.org/linux/man-pages/man2/mount.2.html)
及 [内核 tmpfs 契约](https://docs.kernel.org/filesystems/tmpfs.html)。

只有原子进程明确回收后，helper 才重新验证原件、关闭 mounted FD、执行一次普通
`Unmount(..., 0)`，核对 mount 消失和底层原空目录，再删除叶目录。未知或 busy 留作
失败，不 force/lazy detach、不重新尝试、不删除替代对象。部分准备失败仅回滚已确认
的原件；原目录或 mount 身份尚未建立时保留失败。leaf 与 namespace FD 的 Close 错误
必须在最终 result 写入前合并；叶挂载清理、FD 关闭和 trace/profile 清理分别记录。
普通反例只注入操作，不在开发主机调用 unshare/mount。新的原生挂载路径仍须新 VM 验收。

正常和测试失败路径都尽力通过原 pidfd 终止自有 tracee，消耗 wait/fork 事件并要求
ECHILD。随后先关闭 foreign listener、等待 accept/send worker 完成、关闭 source FD，
显式删除其 socket/source，并保留全部 Close 错误。只有所有 tracee 已回收且当前两份
profile 仍匹配原 blob/revision，才移除本轮 profile 与固定测试路径。清理后重新读取真实
AAFS profile inventory，要求两个原 profile 目录与所有原测试路径的 lstat 均返回 ENOENT；
原路径、errno 和 OS 错误文本进入结果，不能只凭 RemoveAll 返回 nil 宣告清理成功。遇到未知 tracee、无法回收、策略变化或中途 setup 失败时，不
以猜测继续删除策略；保留失败证据和可能的原生残留，废弃该一次性 VM，不修补重跑。
EXITKILL 是最后的 tracer 消失保护，不能替代显式 cleanup 成功事实。

listener、worker 或原 file FD 的关闭若有错误，保留 socket/source 路径并停止后续
profile/path 清理。证据读取、策略写入、stdio、pidfd 与临时 file 的 Close 错误都保留
为验收错误；已消费的 FD 所有权不会在失败后再次关闭。

首轮受限 native 超时与正常关机原件见[重新验收记录](../../../docs/m5-reacceptance-20261023.md)，
没有把正常关机替代 native cleanup 通过。尚未覆盖实际 E/C seccomp 组合、真实容器 mount/network、
持久恢复、加载/替换竞争注入、管理员替换策略、取消整棵命令树和任意 hostile code。
后续取消树实现可以评估受控 cgroup，或经完整 fork/race/tree/recovery 证明的 E 标签
可信 group leader + 新版本禁止 C setsid/setpgid 的 filter；本片没有选择或实现其中之一。

## Tagged anchor PID1 调用者

额外的 `mydocker_rootful && linux && amd64` 构建可选择 `anchor-prepare` 与
`anchor-native`；普通 fixture 保留原两个命令，不包含这些分派。两个 tagged 产物分别
来自 `./cmd/mydocker-shim` 和本 fixture，以 `CGO_ENABLED=0 go build -tags=mydocker_rootful
-trimpath` 编译。它们是同一现有 shim 及独立评测 fixture，不新增运行时程序。

`anchor-prepare --out <新绝对目录> --vm-uuid <新Q35 UUID> --parser <固定parser> --shim
<tagged static shim>` 是无特权准备：按 VM UUID 生成完整现有 resource binding，从其
wrapper digest 派生唯一 profile scope，复用旧 prepare 冻结 compiler/assets。
`anchor-native --enable-native --plan <冻结plan.json> --out <新绝对目录> --vm-uuid <同UUID>`
仅能在另行审查/授权的一次性 VM 内运行。此路径目前仅编译和 pure 测试通过，尚未运行。
不得在开发主机、AutoDL 普通验证或已发生失败的 VM 中尝试。

VM harness 必须先在 cgroup root 委派 cpu/memory/pids；fixture 不修改 root controllers。
它只在新 `mydocker-anchor-native-<UUID>/sandbox-<digest>/attempt-<digest>` 子树施加并读回
半核 quota、256 MiB memory、零 swap、64 pids，外层 VM caps 仍独立必需。profile source
和 compiler 路径与原专项一致，但不会调用会给父目录 group-write 的 socket probe 路径准备器。
固定三个 case 验证 fork 前缺原件拒绝、正常 release 和原 anchor Abort，保留实际 host/NSpid
映射、clone pidfd、final-exec snapshot、WNOWAIT/zombie、显式 retirement refusal 和最后
reap/FD closure。只有明确确认原件清理才移除 profile/cgroup/path；失败保留真实状态。

controller 只以原 PID1 pidfd 发 TERM 处理超时，不升级强杀；未确认 wait 时不能清理。
被验的生产 anchor `Abort` 仍对其自己的原 pidfd 使用 SIGKILL，不能扩展到数字 PID/PGID。
所有结果仍标明 M5 与 closed-reference-domain 未完成。当前 native 依赖的实际 AppArmor
features 解析修复另行进行，不能用本片的 ordinary/race/build 结果替代原生证据。
源码契约与 r2 原件摘要见 [Executor 安全边界](../../../docs/features/executor-security.md)。

后续 r3 诊断增量保留 controller 初始 namespace、PID1 namespace 和 final exec 的实际
五 namespace/cgroup 原行，harness 可以独立比较。anchor 路径复用本 fixture 的
capture-before-validation 原 feature 文件机制；被拒绝的原文不会消失。对应普通验证及
最新 feature 文法依赖见同一功能文档 r3 节；这些仍不是 anchor native 执行结果。
