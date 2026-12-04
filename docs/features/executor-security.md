# Executor 与 command 的固定 seccomp 编译契约

状态：固定策略编译、原 direct-child anchor 与本文末尾的私有 shim anchor birth
组件已实现。固定 C R4 和常驻 E 下固定 pipe/PTY 会话 R2 已分别通过受限原生组件门，
包括实际 E/C filter 安装和 exec-stop 读回；完整任意命令组合仍未验证。
公共执行 profile、API/FileStore/bundle 的 Executor 授权与状态接线仍未实现。
既有 `restricted-v1` 行为不变；这些组件不证明 E 与不可信 command（C）已经隔离。
外部可信 Executor 夹具的范围仍见[参考实现](trusted-executor-reference.md)；
完整要求见 [Coding Agent 工作负载契约](coding-agent-workloads.md)。

## 外部 Executor 的批准产物绑定（接线开发中）

领域值新增可选 `ProcessSpec.Executor.artifact_id`，只选择管理员批准的产物。
它不接受客户端提供 executable hash、ABI 或 identity lease 来取得执行权限。
`ExecutorBinding` v1 绑定 immutable Image digest、干净绝对 executable path、
executable SHA-256、完整 Process SHA-256、`executor-birth-v1` ABI、
`executor-ec-v2` filter family、UID/GID 和持久 identity lease ID。
两个 SHA-256 字段使用 64 位小写十六进制；Image digest 保持 `sha256:` 前缀。

完整 Process 摘要包含 argv、environment、cwd、termination、restricted identity
及 artifact selector。批准同一可执行文件不意味着批准任意 loader environment
或程序参数。Executor 必须显式给出 argv、cwd 和 restricted identity，不能从
Image 默认值取得这些受信输入；命令 C 的独立 argv/environment 不属于 E 的启动模板。
`ValidateFor` 只校验规范意图的关联，不能代替管理员目录准入、作用时 executable
测量、原 lease 校验或实际 root/E/A/C 所有权。

未选择 Executor 的旧 Process 序列化字节、Image 缺省 argv 与 Clone 行为保持不变。
这些值目前仅供完整生产接线开发使用；公共 API、FileStore 迁移、catalog/UID lease、
bundle/config 和 outside owner 必须共同完成后才可开放，不能据此声明可运行外部 E。
本增量在 AutoDL Go 1.22.2 完成 domain ordinary/race，各 92 pass、0 skip/fail，
gofmt 和 vet 退出 0；未运行原生或全仓验证。原始记录位于
`m5-executor-admission/verification-domain-autodl-20261030-r1`，不构成完整 M5 通过。

## 固定输入与版本

`internal/security.ResolveExecutorFilters("executor-ec-v1")` 仅在 Linux/amd64 编译
固定策略。空 selector、`restricted-v1`、单独的 `executor-command-v1`、未知版本和其他
ABI 均返回错误。返回值 `ExecutorFilterPolicy` 的全部字段都属于证据：

- `schema_version: 1`；
- `profile: executor-ec-v1` 与 `command_profile: executor-command-v1`；
- `os: linux` 与 `architecture: amd64`；
- `executor` 与 `command` 两份完整 `SeccompPolicy`，各自带 audit architecture、
  flags、default action、逐条完整 BPF 指令和 instruction SHA-256。

策略没有 UID、capability、LSM 或进程身份字段，因此不能替代完整 execution security
意图。`Validate` 重建本地固定策略并逐字段比较，不信任输入中的 SHA-256。
`EvidenceDigest` 先验证，再对完整规范 JSON 计算摘要；它表示预期输入，不表示内核状态。
`Clone` 与 `InstallationStack` 隔离指令切片，调用者修改副本不改变原证据。

`ValidateExecutorFilterJSON` 自行实施最大 1 MiB、严格 UTF-8、单 JSON 文档、拒绝未知
字段/重复字段/大小写别名的验证，并要求所有规范字段完整出现，包括指令中为零的
`jt`、`jf` 和 `k`。缺失与 `null` 不能借助 Go 的零值解码获得授权。字段顺序和空白
不影响结果。参数中的 expected policy 也必须与本地固定策略相同，不能用改写后的
policy 自证。当前没有公开 API、FileStore 或 bundle schema 接受这个结构；未来接线
必须另行定义版本、旧 nil 语义、恢复行为与可信来源，不能通过反序列化直接启用它。
改变这些固定程序或语义需要新 profile/version，不能重定义现有名称。

## E 与 C 程序

E 使用独立程序保留 `restricted-v1` 原有的 syscall 边界，只有以下三个新增分支：

| 调用 | E 的精确允许条件 | C 叠加后的结果 |
| --- | --- | --- |
| `pidfd_send_signal` | FD 高 32 位为零、低 32 位不带符号位；signal 恰为 HUP、INT、KILL、TERM；siginfo 为 null，flags 为零 | `EPERM` |
| `seccomp` | mode 恰为 `SECCOMP_SET_MODE_FILTER`，flags 恰为 `TSYNC`，filter 指针非 null | `EPERM` |
| `prctl` 的 `PR_SET_CHILD_SUBREAPER` | value 恰为 1，后续三个参数全为零；所有 scalar 高位均检查 | `EPERM` |

其他 `prctl` 仍只有原固定允许项；没有增加 ptrace、跨进程内存、`pidfd_open`、
`pidfd_getfd`、namespace、capability 或 UID/GID 管理权限。保留原 native amd64
architecture 检查，其他 ABI 和 x32 路径返回 `KILL_PROCESS`。未知 syscall 保持拒绝。

C 是**原样的 `restricted-v1` seccomp 程序**，不是另一个放宽后的 allowlist。E fork
出的可信 child 应先继承 E，再添加 C；C 中的拒绝不能被继承的 E 允许覆盖。
seccomp 的继承、叠加动作优先级和不解引用参数指针的边界见
[Linux seccomp 文档](https://docs.kernel.org/userspace-api/seccomp_filter.html)。

必须区分参数过滤与目标授权：此程序无法证明一个 FD 是原 command 的 pidfd，也无法
读取非 null filter 指针所指向的 BPF。E 只能由可信基础设施运行；后续 verifier 仍须
检查最终内核程序。C 仍保留 `restricted-v1` 原有的 `kill`、`tkill`、`tgkill` 等调用，
因此同 UID 的 E/C 不能仅靠本片被称为信任隔离；control socket、spool、`/proc`、signal
与文件访问隔离仍需要独立且实际生效的 LSM 等边界。

## 组合与后续验证边界

`InstallationStack(role, optionalStorageGuard)` 只返回固定的安装顺序副本：

- E：可选原 `deny_project_mutation_v1` storage guard，然后 E；
- C：可选 guard，然后继承的 E，最后追加 C。

这个列表不是重复安装继承程序的指令。storage guard 独立验证，nil 表示没有提出该
额外意图，不能由此推断存储配额已经启用。所有 flags 仍绑定 `TSYNC`；C 安装之后不再
允许增加过滤器。当前固定字节为：

| 程序 | 指令数 | little-endian `sock_filter` 字节 SHA-256 |
| --- | ---: | --- |
| E | 559 | `064f449e6eb7c143c6b0f47aa116fcf02294b99afe2e69807e4cfb6ae931ba44` |
| C / 原 restricted-v1 | 450 | `f3c1b8e782e0f2c52305ae1f8397f6578ceed97715333f6672ca0c58c9caeea9` |

未来可信 launch 与特权 verifier 需要把 guard/E/C 程序、顺序、真实进程身份、NNP、
全部 UID/GID/capability/rlimit 与 LSM 标签及实际策略证据绑定到同一份 launch intent。
必须在最终受控 exec 停点逐条读取内核程序，并独立确认内核 filter 索引语义；仅有
`Seccomp: 2`、filter count、摘要或 child 自报不能替代它。失败不能降级为原
`restricted-v1` 或继续运行。此片没有对应安装或恢复路径，因此也没有部分安装重试
或迁移承诺。

## 当前验证与未完成项

普通测试用已有 classic-BPF 解释器运行独立的 `seccomp_data`，覆盖参数高低字、错误
ABI、E 控制操作与 C 拒绝、0–1023 范围其他 syscall 的行为一致性、guard/E/C 安装
可行顺序、完整证据篡改、严格 JSON 与 byte golden。测试不向宿主安装 seccomp。

下面私有 anchor 组件补充了固定可信 E 的出生与 exec-stop 读回代码，但其原生组合
尚未验收。真实 C 启动、完整 LSM/NNP 组合、command 专属资源、整棵命令树取消/回收、
断线与 crash/reboot 恢复仍未完成。必须在专用新 VM 中完成这些门后才能宣称 hostile command 支持；
整体 M5 仍为 **In progress**，本片不启动 M6 度量。

固定 AppArmor 源策略与只读输入比较的后续窄片见
[Executor AppArmor 契约](executor-apparmor.md)。其离线编译通过不代表实际 E/C 安全边界已生效。

## v2：command 引用传递限制（内部编译器）

新固定 selector `executor-ec-v2` 配对 `executor-command-v2`，仍使用相同的完整
`ExecutorFilterPolicy` schema 1。selector 区分不可变策略，不自动迁移或改写 v1；
`restricted-v1`、v1 的 E/C 指令和完整 evidence digest 保持原值。v2 的 E 原样保留 v1
E；v2 C 在原 C 前加入下表限制，原 C 仍为完整 fallback。结构验证、JSON 全字段比较、
未知 ABI/x32 拒绝和可选 guard → E → C 顺序不变。它没有新增 public security selector、
state/bundle/config 字段、内核安装方法或运行期授权。

| C 入口 | v2 固定行为 |
| --- | --- |
| `socket` | 只允许原有 AF_INET/AF_INET6；拒绝 AF_UNIX 和其他 family，family 高 32 位须零 |
| `socketpair` | 仅 AF_UNIX、SOCK_STREAM、protocol=0；type 恰为 STREAM 与四种 `{0,CLOEXEC,NONBLOCK,CLOEXEC\|NONBLOCK}` 组合，三个 scalar 高 32 位均须零 |
| `sendmsg/recvmsg/sendmmsg/recvmmsg` | 全部返回 EPERM；不尝试从用户指针证明没有 SCM_RIGHTS |
| `io_uring_setup/enter/register`；`io_setup/destroy/submit/cancel/getevents/pgetevents` | 明确返回 EPERM；它们在 v1 已由 default deny 拒绝，v2 不增加异步 I/O 权限 |
| `sendfile/splice/tee/vmsplice` | 全部返回 EPERM；vmsplice 在 v1 已拒绝 |
| `sendto` | 拒绝 flags 含 MSG_ZEROCOPY 或非零高 32 位；其他原复制发送语义不变 |
| `setsockopt` | 拒绝 SOL_SOCKET/SO_ZEROCOPY；level/optname 高 32 位须零，其他选项仍按原策略处理 |
| `setsid/setpgid` | 全部返回 EPERM；其余 fork/clone 约束与 v1 相同 |

Linux 6.8 的 `__sys_socketpair` 仅认可 CLOEXEC/NONBLOCK 两个 type flag；Unix stream pair
出生即为 connected，`unix_stream_connect` 对已连接 stream 返回 EISCONN。因此内部
stream pair 与可重新选择外部 peer 的 datagram pair 必须分开，flags 不隐式补齐。
这仅解释编译器的选择，实际 FD 初始库存和继承仍须独立核查。
**seccomp allow 不等于组合 LSM 允许。** 当前固定 AppArmor 模板已明确不支持 C 的
anonymous/abstract Unix 通信，包括该 stream socketpair 的 read/write；创建仍可成功。
v2 的既有 BPF 字节不因此改写，pipe 与 TCP 继续按各自规则处理。详见
[R5 暴露的能力限制](executor-apparmor.md#r5-暴露的-unix-peer-能力限制)。
来源：[net/socket.c](https://github.com/torvalds/linux/blob/v6.8/net/socket.c)、
[net/unix/af_unix.c](https://github.com/torvalds/linux/blob/v6.8/net/unix/af_unix.c)。

Unix SCM 消息队列可持有传递中的 file 引用，不能只看发送进程是否退出。
classic seccomp BPF 不解引用 `msghdr`/控制数据，因此本版拒绝完整 msg/mmsg 入口；
普通 read/write、readv/writev 和复制型网络 I/O 保留。该选择会使依赖 ancillary data、
recvmmsg 或 FD 传递的程序得到明确 EPERM，不以 v1 或未知备用入口重试来恢复权限。
来源：[Unix SCM 实现](https://github.com/torvalds/linux/blob/v6.8/net/unix/af_unix.c)、
[seccomp 过滤边界](https://docs.kernel.org/6.8/userspace-api/seccomp_filter.html)。

禁 msg/mmsg 不足以覆盖 zero-copy：`sendto` 仍接收 MSG_ZEROCOPY，且 SO_ZEROCOPY
是启用入口；指针内是启用还是关闭不能由本片证明，故该 option 整项拒绝。
Linux 6.8 的 `__sys_sendto` 会清除 `MSG_INTERNAL_SENDMSG_FLAGS`，其中包括内部
`MSG_SPLICE_PAGES`；用户传入该标志不能直接启用内核 page-splice 发送路径。
splice/tee/vmsplice/sendfile 的 pipe/page 引用路径也明确关闭。AIO 的请求会取得 file
引用，io_uring 的资源注册还可保留文件和用户页，不能仅以“没有主动传 SCM_RIGHTS”放行。
来源：[MSG_ZEROCOPY](https://docs.kernel.org/6.8/networking/msg_zerocopy.html)、
[sendto 用户标志处理](https://github.com/torvalds/linux/blob/v6.8/net/socket.c#L2034-L2064)、
[splice 实现](https://github.com/torvalds/linux/blob/v6.8/fs/splice.c)、
[AIO 实现](https://github.com/torvalds/linux/blob/v6.8/fs/aio.c)、
[io_uring 资源注册](https://github.com/torvalds/linux/blob/v6.8/io_uring/rsrc.c)。

`copy_file_range` 保留原语义：Linux 6.8 的 generic copy 检查要求两端都是 regular file，
拒绝 pipe/socket；其私有 splice fallback 在未完成返回时释放 pipe buffers。此处没有
把它当作向外部 pipe/socket 传递引用，但这不证明任意 filesystem 后端或可达文件集合
已安全；这些仍由固定存储范围和原 FD 归属门负责。
来源：[文件 copy 检查](https://github.com/torvalds/linux/blob/v6.8/fs/read_write.c)、
[私有 splice 清理](https://github.com/torvalds/linux/blob/v6.8/fs/splice.c)。

**`closed_reference_domain=false`、`hostile_workload_ready=false`。** 禁止创建新的外部
Unix socket 不会使继承的 foreign socket 失效；禁止 setsid/setpgid 也不会创建可信
command anchor、阻止 C 攻击 E，或证明树已排空。生产接线仍须先具备实际 E/C LSM、
受信入口和环境、原 cgroup 内出生、敏感 FD 关闭、唯一 pidfd/Wait 所有权、anchor 与
最后回收顺序及完整 fork/cancel/crash 证明。PTY 的 setsid/controlling-terminal 准备须在
可信 bootstrap 阶段完成；安装 C 后的 shell job-control 兼容性不能假设。

E 本身仍能创建 Unix endpoint 和传 FD，必须证明其协议只传复制后的结构化字节，
不会导出 command 的 namespace/data/root/cwd 引用。bootstrap 不得继承外部 Unix
端点、已启用异步/zero-copy 的对象或未受管内核引用。host core_pattern/corepipe、
外部 proc/fanotify reader、持久 Workspace 中外来 peer、trusted borrow 与全部 E/C
进程/mmap 释放均为后续 admission/retirement 前置；仅 RLIMIT_CORE=0、cgroup 空或
这份编译结果不能替代它们。现有 AppArmor native 夹具也不安装本 v2 程序。

本片只增加纯解释器反例：入口拒绝、scalar 高位、socketpair 四个允许组合、zero-copy
旁路、ABI/x32、0–1023 其他 syscall 保持原行为、完整 v1 evidence golden、v2 严格 JSON
和 guard/E/C 顺序。2026-10-29 在 AutoDL 的独立 UID 1002 私有目录完成 security 包
普通测试、race 和 vet，全部退出 0；普通与 race 各 42 个顶层测试、688 个含子测试，
无 skip/fail。另以 `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c` 编译不支持
ABI 的拒绝路径，退出 0，生成的 ARM64 二进制未执行。使用 Go 1.22.2、单个实际允许
CPU、`GOMAXPROCS=1` 和 `GOFLAGS=-p=1 -mod=readonly`；没有额外独立内存硬上限，
也没有运行 rootful/native 或在宿主安装过滤器。

测试绑定基于 `03b2009a5278bf7ffddb18e94cdaa4b365597cb3` 的 883 文件冻结工作树，
**不把该父 commit 当作已包含 v2 的候选**。输入 manifest SHA-256 为
`9857845bbdeea0ec277b75e513696a2d38c0b10a32a25188c5353adee992eeeb`，原 archive SHA-256 为
`d9cb85b231de355960c1ac52ac9afee64a75294def6f8327b52f517a8741f503`；远端输入前后完全一致。
原命令、输出和状态保存在
`m5-executor-rebuild/verification-executor-v2-20261029-e4e6a91842-r2/`。
验证后仅补本文结果说明，全部 Go 输入保持同一摘要。编译器检查不替代受控 exec-stop
的实际内核读回与封闭引用域验证，完整 M5 仍未通过。

v2 C 固定为 557 条指令，little-endian `sock_filter` 字节 SHA-256 为
`7ee39fd11ed328e61b3e837f4d12d6aeea3c0dc2bb8e1e0c2976b01c45f82b66`；完整 v2 policy
evidence SHA-256 为 `9315843d8e6140772d359dc7f81f8312846e2c22330f710dcb86c795c2e03eef`。
两者由不同的固定 golden 校验，不能只重新计算 caller 提供的摘要后接受变更。

## 原 direct-child anchor 的观察与最后回收

`internal/isolation.CommandAnchor` 新增 Linux/amd64 原语及显式普通子进程参考调用。
它只接收调用方独占、尚未调用 Wait 的 clone-time pidfd，要求孩子是 live 的独立
session/group leader，核对原 parent PID/start ticks、boot、caller PID namespace、
child PID/start ticks/PPID/PGID/SID，以及受信 executable 的 device/inode。
capture 的非破坏 `waitid(P_PIDFD)` 还须确认当前调用方有 direct-child wait 权限。
捕获失败不转移 pidfd/wait ownership；成功后只有组件可以 wait/reap。

`ObserveExit` 使用 `WEXITED|WNOHANG|WNOWAIT`，返回无退出事件或原 terminal result，
不关闭 pidfd、不回收 zombie。每次读取前后重查原身份；zombie 不依赖已经消失的
`/proc/PID/exe`，重复 terminal observation 必须完全相同。`ReapAfter` 必须先有真实
terminal observation，再执行调用方的 retirement check，随后重新校验原身份，最后
只通过原 P_PIDFD 执行一次 consuming wait 并关闭 pidfd。check 错误或身份漂移阻止
reap；consuming wait 的错误/不一致保留 unknown owner，不自动重试。Linux close
错误保留为失败，绝不对可能已复用的 FD 再 close。`Released` 仅表示该直接孩子的
reap 与 descriptor close 成功，不能当作 command 树清空或所有引用释放证明。

等待的两个阶段必须分开：Linux `WNOWAIT` 路径保留 zombie；最终 release 才解除
task 的 PID/PGID/SID 关联。仅持有已被他人 reap 的 pidfd 不能代替这项 wait 所有权。
调用方必须从出生到最后 reap 排除竞争 waiter、SIGCHLD auto-reap 和 ptrace reaper。
本片没有 numeric PID/PGID signal、组枚举、group kill 或磁盘 PID reopen 接口。
真实使用还要求可信 procfs mount/namespace、不可变且保留原身份的可执行文件，以及
调用方提供的 pidfd 确实来自原 clone；观察到相同数字不能替代这些来源约束。
来源：[Linux 6.8 wait/release](https://github.com/torvalds/linux/blob/v6.8/kernel/exit.c)、
[PID 释放](https://github.com/torvalds/linux/blob/v6.8/kernel/pid.c)、
[waitid 契约](https://man7.org/linux/man-pages/man2/waitid.2.html)。

identity 是 schema 1 的原始诊断值，可写入受信记录，但没有 restore constructor，
不作为持久恢复授权，也不迁移现有 command schema。参考测试在 gate 释放前以文件
和目录 fsync 保存它；没有把该临时诊断文件伪装为 crash-safe command ledger。
参考调用见 [trusted Executor](trusted-executor-reference.md#显式-anchor-参考测试)。

原 anchor 原语本身不负责 trusted bootstrap。下节新增的私有 birth 组件仍未生产接线
或通过原生组合验收；真实 C 出生/标签、完整外部引用与 corepipe 策略、全部 descendant
reaping 和 retirement check 仍是公开入口的前置。
现有 trusted-executor service 的 `cmd.Wait` 路径完全保留；不能将普通 command 本身
的退出或本组件 callback 返回 nil 当作这些前置已经完成。
**`closed_reference_domain=false`、`hostile_workload_ready=false`，完整 M5 未通过。**


2026-10-29 的 anchor r2 验证使用 AutoDL UID/GID 1002、Go 1.22.2、单个实际允许
CPU 0、`GOMAXPROCS=1`、`GOFLAGS=-p=1 -mod=readonly`。定向
`go test -count=1 -json -timeout=120s -run '^TestCommandAnchor' ./internal/isolation`
及对应 `-race` 各 7 个顶层、32 个含子测试通过；显式 reference 普通/race 各 1 个
真实受信普通子进程场景通过；`go vet ./internal/isolation ./integration/testdata/trusted-executor`
退出 0。五条命令均退出 0，无失败/跳过；原始输出与实际 source-before/after 哈希均已取回
核对。未运行全包/全仓测试、压力或 privileged/native 安全门；这些定向结果不能替代它们。
没有额外独立 memory hard cap，本地没有执行 Go 构建/测试或进程探测。

冻结 886 文件基于 `fab9332f911889def132c7936b2640f0ab4f58b1` 加本片 WIP；该父 commit
本身不含 anchor，不作为被测 anchor revision。archive SHA-256 为
`00241c9229c79f0a3bdc0848f833cfa49e12917d2b99c179b2e1341cf6b501c9`，manifest SHA-256 为
`15a629e9e8c1b755bd20c61b71dadf7cfd3e04d0b12afd2d8c84dac7894e36aa`。
结果位于 `m5-executor-rebuild/verification-executor-anchor-20261029-6e6ebb864b-r2/`；
验证后只补文档，全部 Go 输入仍与冻结 manifest 相同。此前通过的 r1 原样保留，r2 另外
收紧了 capture 非破坏 wait probe 后已经成为 zombie 的竞态拒绝，并增加对应反例。

## 私有 shim anchor birth 组件

`StartCommandAnchor` 是已受信 Attempt **root PID1** 的内部调用路径，不由 daemon
临时 setns 代理，也不由 `NewRuntimeChildRunner` 自动选择。普通 public restricted
workload 与 trusted-executor service 的旧 `cmd.Wait` 路径保持原状。shim 新增内部
`bootstrap-command-anchor` / `trusted-command-anchor` 模式，运行时程序仍只有原三个；
本片不创建第四个 runtime 程序，不解析或执行任意 C argv。

私有 schema 1 sealed payload 明确分开 `resource_binding` 和 `execution_profile`：
前者复用完整原 `WorkloadBootstrapPayload` / `RuntimeConfig` / `WrapperEvidence`，
保留资源身份；后者必须显式包含固定 `executor-ec-v2` 与原 scope 的 AppArmor 策略。
UID/GID 必须与原 credential source 相同，scope 必须等于完整 resource config 摘要。
资源 config 的 `restricted-v1` **不是 E 授权**，其 argv、environment、working directory
不会执行。真正生产 E 授权、持久状态/versioning/migration 仍需后续统一接线；本私有
协议不可被当作已经开放的公共 launch schema。

出生前在同一个 locked OS thread 上完成全部 preflight：要求实际 root PID1 和
procfs self→1、原 rootful UID map、实际 TID 的必需 capabilities/NNP/seccomp；
其中含用于跨 UID `prlimit` 读回的 `CAP_SYS_RESOURCE`，以及读取降身份进程 proc FD
所需的 DAC read/override capability。[prlimit 权限契约](https://man7.org/linux/man-pages/man2/getrlimit.2.html)。
`/proc/thread-self` 的 namespace、root、cgroup 必须与受信 PID1 leader 一致，
`pid_for_children` 也必须等于实际 PID namespace，拒绝 borrowed mount/root view。
保留五个原 nsfs FD、原 root FD 与 exact Attempt cgroup2 FD，并在 fork 前及两个
exec stop 复核当前/原 FD 身份。真实 child 使用 clone-time pidfd、`Setsid` 与
`UseCgroupFD` 直接在该 cgroup 内出生，继承该锁定线程的 namespace；没有先出生后迁移。

固定 `/run/mydocker-executor/bin/executor` 必须是原静态 shim **同一 inode**，所有
祖先由 root 拥有且不可由 group/other 写入。这里复用固定 AA v1 已授权的 trusted-entry
路径，不改变其策略文本。AA 输入由受信 caller 的原 compiler invocation 提供完整
compiled bytes、source/ABI/output 摘要和实际 kernel feature bytes；这些值不是 compiler
provenance 的自证，caller 仍须保有真实编译过程。组件自行只读实际 securityfs features，
核对原 AppArmor namespace、两个实际 profile 的 name/enforce/raw blob/ABI/hash，并用
AAFS revision 与完整当前 lookup 前后包围读回。revision 是通知流，必须调用共用
`ReadExecutorAppArmorRevision`，以 nonblocking 原始 FD 做一次有界 syscall read；不经过
Go poller 或等待 EOF。本组件通用 EOF reader 显式拒绝 revision 路径。它不调用 parser、
加载或卸载 profile，也不依赖 evaluation harness。原 namespace 接口名与含义依据
[Linux v6.8 apparmorfs.c](https://github.com/torvalds/linux/blob/v6.8/security/apparmor/apparmorfs.c)。

第一 exec stop 只允许原 0–6 FD 且逐个核对 inode：三个私有 stdio pipe、受信程序、
sealed payload、failure pipe 与 bootstrap gate。第一门只在原对象验证后释放。bootstrap
再次核对 inherited namespace/cgroup，确认 SID/PGID=PID，启用并读回 subreaper，
设置固定 E on-exec label，然后通过共用 credential reduction 降身份/caps/limits/NNP，
安装且读回固定 E filter，最后只 exec 固定 trusted anchor。现有 workload 的最终 filter
仍是原 `restricted-v1`；该共用提取不改变旧调用的动作序列或 bytecode。

第二 exec stop 独立读回全部 UID/GID、capabilities、NNP、固定 rlimits、完整单份 E BPF
及无额外 filter、完整 E enforce label、恰好 0/1/2 FD 与三个原私有 pipe inode。
这些是 child **实际状态**，不会用 fork 前计划值代替。只有通过后才 detach；之后私有
stdin hold gate 仍未释放，才由 `AdoptCommandAnchor` 接管原 direct-child wait，且
启动路径不再调用 `cmd.Wait`/`Wait4`。ready byte 只是固定角色握手，不替代前述内核证明。

当前 anchor 角色仅 ready/hold/release，完全 childless。`Release` 只通过一次性私有门
请求退出；`ObserveExit` 保留 WNOWAIT zombie；`ReapAfter` 等待原 owner 的明确 retirement
callback 后才做唯一 destructive wait，并关闭原 descriptor。callback 不得重入 session。
`Abort` 只对复核过的原 pidfd 发 SIGKILL；一旦尝试 retirement 就不再信号，避免 close/reap
失败后的 FD 复用歧义。出生失败保留实际 fork-attempt/exec/readback/adoption/reap/close
效果；未确认的清理保留原 waiter/FD，不把未知状态变成 absence。没有 numeric PGID kill。

这些代码仍不能表示完整命令树：无 C bootstrap/exec、命令表/输出协议、全部 fork 观察、
跨进程引用封闭、corepipe 策略、持久恢复或公共生产 admission。当前声明仍为
**`closed_reference_domain=false`、`hostile_workload_ready=false`，M5 未完成。**
Go bootstrap 在真实 E/seccomp/AA 下所需 syscall 与该整体路径必须另在专用一次性 VM
验证；普通 fake tests 或静态编译不能宣称它已经原生可运行。

### 私有 birth 的普通验证（2026-10-29）

r4 在 AutoDL UID/GID 1002、Go 1.22.2、实际允许 CPU 0 上串行执行，
`GOMAXPROCS=1`、`GOFLAGS=-p=1 -mod=readonly`、离线依赖；没有额外私有 memory cap。
`go test -count=1 -json -timeout=120s ./internal/security` 及对应 race 各 48 个顶层、
875 个含子测试通过，无 fail/skip。shim 的
`go test -count=1 -json -timeout=120s -run '^Test(Anchor|WorkloadBootstrap|RestrictedTrace)' ./internal/shim`
及对应 race 各 28 个顶层、208 个含子测试通过，无 fail，明确跳过 6 个 memfd seal
用例：AutoDL 内核不支持所需 `MFD_NOEXEC_SEAL`/完整 executable seals，未降低 flag。
`go vet ./internal/security ./internal/shim ./cmd/mydocker-shim`、cmd 的 `-run '^$'` 空集
编译、`CGO_ENABLED=0 go build -trimpath ... ./cmd/mydocker-shim` 均退出 0。静态产物
只读确认 ELF64/amd64 且无 PT_INTERP，没有执行该产物、privileged/native 入口或压力测试；
本地未运行 Go 构建/测试。

冻结输入以 `5cfa55187c1683be308d6374a4666dd7ac083a91` 加本片 WIP 为准，包含 894 个
文件、834 个 Go 输入。父 commit 只含原 anchor 和共用 revision 修复，不能冒充本片已测
源码。archive SHA-256 为 `37c80187a623bdb15d8b7092e794ca13ef549d48d8cd09a1cc8a2dee7378a43f`，
manifest 为 `d9d52b8e2b51e2d15f4dd592eb1c69d18aaa28a3dafbd437f3590a94e8a1339e`。
完整 source-before/after 与冻结 manifest 一致，全部输出原字节已取回校验；验证后只补本节
文档，全部 834 个 Go 输入保持相同。结果位于
`m5-executor-rebuild/verification-executor-bootstrap-20261029-d37bef898d-r4/verification-summary.json`，
SHA-256 `0dc0c1994db21465a405540e73b36dfcecfc41cc4f2e9834d5703f91af790e04`。

r1 只打包未执行；r2 的新 JSON 反例因替换未命中而失败，已修并加入 no-op 检查，原输出保留。
r3 普通验证通过但尚含独立发现的 revision/ReadAll 阻塞缺陷，不能作为最终候选。
r4 曾在 scp 完成前误启动 driver，得到脚本尚不存在/exit 2；没有 driver 或 Go 执行，
该 transport 记录也独立保留。确认上传完成后只运行了一次上述正式 r4 验证。

### 固定 anchor 的 stdin 释放门修复（2026-10-30）

后续独立审查发现，初版固定 hold 角色把 fd0 传给仅接受继承 fd>=3 的
`WaitLaunchRelease`，因此即便前面真实 E admission 全通过，也会在 ready 后拒绝释放。
此前普通 r4 没有覆盖这个角色的实际 fd0 路径；其通过记录不证明原生路径可运行。
现改为私有 stdin gate reader，与旧入口共用 exact-byte-plus-EOF、消费后关闭一次的逻辑，
但旧 `WaitLaunchRelease` 的 fd>=3 契约不变。纯注入用例检查 fd0 实际选择、父进程 EOF、
错误字节、多余字节、携数据前缀的 read 错误和 Close 错误；没有改动测试进程的标准输入。

该修复包含于 AutoDL 单核 r2 冻结输入：base `3af80c7` 加当时 WIP，900 文件/840 Go。
`go test -count=1 -json -timeout=120s -run '^Test(Anchor|WorkloadBootstrap|RestrictedTrace|WaitLaunchRelease)' ./internal/shim`
及对应 `-race` 各 217 个含子测试 pass、6 个原 memfd seal skip、0 fail；其中 stdin 门
7 个含子测试与原 `WaitLaunchRelease` 2 个测试全部通过。普通和 tagged `go vet`、三个
static build 均退出 0；没有运行 native 或本地 Go。全部 Go 输入冻结前后保持相同。
原始记录为 `m5-executor-rebuild/verification-executor-native-caller-20261030-093c14725d-r2/verification-summary.json`，
SHA-256 `86f43c1a4e4e942a89658904040fdb6e2f0fda63a10f6b92715fd81fefcb200a`。
该记录同时验证尚未独立提交的 tagged caller/诊断代码；不能把 base commit 冒充已测新源码。

### 默认关闭的真实 PID1 验收调用者（2026-10-30）

`mydocker_rootful && linux && amd64` 构建新增测试专用 `native-anchor-pid1` 角色；普通
shim 不编入这个角色。它仍位于同一个 `mydocker-shim` 程序中，没有第四个运行时程序、
公共 selector 或 FileStore/API schema。现有 `executor-apparmor` acceptance fixture 的
tagged extension 复用原 prepare、固定 parser、原 feature/compiler 输入和 loaded-policy
readback；固定资源配置只提供原 owner/Sandbox/Attempt/credentials 绑定，单独显式选择
E/C v2 与匹配 scope 的 AppArmor 原件。资源配置的 dummy argv 永远不执行。

fixture 在通过全新的 Q35 VM UUID/initial namespace/root/LSM preflight 后，创建受保护
的 root:root 0755 `/run/mydocker-executor/bin/executor`，内容为同一份 tagged static shim。
它创建独立 cgroup subtree，在全部三级 cgroup 读回 `cpu.max=50000 100000`、
`memory.max=268435456`、`memory.swap.max=0`、`pids.max=64`。这是未来 native 场景的
固定约束，不是 AutoDL 普通验证的实测限制，也不代替外层 VM 的硬限制。

每个 case 用 clone-time pidfd + cgroupfd + NEWPID/NEWNS/NEWUTS/NEWIPC/NEWNET 出生
真实 root PID1。controller 保留 host status/NSpid 和 pidfd fdinfo；PID1 比对实际五个新
namespace、原 user/cgroup/time namespace，私有化 mount propagation 并安装新 procfs。
它从独立 gate 和完整 sealed test payload 获取绑定，再调用真实 `StartCommandAnchor`。
父 PID1 与 anchor 的两次 exec 使用同一个受保护 shim inode。host 只等待自己的 PID1，
anchor 的 ptrace→detach→Adopt→WNOWAIT→最终 reap 始终由内部唯一 owner 管理。

固定三种 case 为：缺失原 compiler blob 时 fork 前拒绝并关闭已获取 FD；ready 后正常
release/exit 0；原 pidfd `Abort`。后两者保留 zombie，先用明确拒绝的 retirement callback
证明未 reap，再用相同原 identity/exit 执行最终回收。record 保留原 terminal/status、
拒绝 retirement 的观察、原 file object 数和实际 closed object 数；close 错误不重试。
controller 超时只关闭自有 gate、向自己的原 PID1 pidfd 发 TERM 并有界等待；未确认时保留
失败/资源，不能声称 cleanup。生产 `Abort` 的原 pidfd SIGKILL 契约保持不变。

生产 birth 的诊断现保存有界 final-exec 原始 status/label、实际 FD inode/type/owner/link
集合，以及真实 `PTRACE_SECCOMP_GET_FILTER` index 0 bytes/SHA 和 index 1 absence。
partial read error 原样保留，不能填入计划中的 E bytes 或通过布尔。原来独立的
`VerifyExecutorAnchorProcess`、label/FD/identity 校验仍是放行条件；快照不是新授权来源。

只有固定 childless role 的原始等待与 FD 回收得到确认，才继续移除 cgroup、匹配原件的
profile 和专属路径。cgroup 空或 PID1 退出不表示外部引用封闭、命令树已排空或恢复已完成。
该调用者尚未原生运行；当前 AppArmor feature 解析问题仍需独立修复/验收。所有记录保持
`closed_reference_domain=false`、`m5_complete=false`，也不改变公共 runner 不支持 E/C 的状态。

上述 r2 同时验证此片：security ordinary/race 各 49 顶层、881 含子测试 pass；shim 各
31 顶层、217 含子测试 pass，6 个原 seal skip；tagged-only pure input/FD ownership/
resource/output tests ordinary/race 各 4 顶层、16 含子测试 pass，无 fail/skip。
两个 vet、默认与 tagged GoFiles 边界检查、默认 shim/tagged shim/tagged fixture 三个
`CGO_ENABLED=0 -trimpath` build 均退出 0。三个 ELF 都为 amd64、无 PT_INTERP，未执行。
默认 shim 不含 `native-anchor-pid1` 字面量或 tagged 文件；两个 tagged 产物包含该入口。
全部 13 action 的命令、输出、退出码和 SHA 保存在上述 summary 同目录。

r2 archive SHA-256 为 `4a69361c03b02e993a3acead96039f958b790355e199f5956c3d87148b3bc179`，
manifest 为 `8a163912979a3f1fb0820471dc814d73433cf4f871ff544ec2b2184eb8e5becc`。
测试后仅补文档、分拆提交，全部 840 Go 字节仍相同。r1 只本地冻结并创建远端空目录；
独立审查发现 stdin gate 和 native fd4 重复关闭问题后停止，未上传/运行 Go，保留 not-run
原件。修复后的 native gate 委托旧接口消费 fd4 一次，成功后才由另一 owner 消费 sealed fd3；
纯 ownership 测试覆盖 gate close/input close 失败，未在宿主关闭任何未知 FD。

### Namespace/cgroup 与 feature 原文诊断补充（2026-10-30）

后续 snapshot 增加 final exec 原 child 的五项 namespace inode 与完整 cgroup 原行。
namespace 通过真实 nsfs FD 的 fstatfs、fstat regular type 与 inode 取得，关闭仅一次；
它不是计划 inode 或 proc symlink 文本。独立观察保留实际得到的 partial facts/error，
没有读取到的前缀不会虚构。`Evidence` 深拷贝 namespace map。tagged PID1 record 同时
保存 sealed input 中 controller 实际采集的八项初始 namespace，供 harness 独立比较
controller→PID1→final exec 与原 cgroup；生产独立 validator 和保留原 FD 不变。

此片依赖已合入的真实 Ubuntu 6.8 feature 文法修复；anchor fixture 复用现有
`captureNativeFeatures`，先独立保存完整有界 `kernel-features.raw`，再验证，分别保留
captured/validated/SHA。拒绝后不丢原文、不用合成 ABI 替代原件，也不表示原生已经通过。

新 r3 冻结 base `2db80cc8b87b11c1a4a533dc492951b4fd1ac2ab` 加诊断 WIP，共 905 文件、
843 Go；同样在 AutoDL 单个实际允许 CPU、Go 1.22.2、GOMAXPROCS=1/-p=1 离线串行验证，
没有额外私有 memory cap。本地无 Go/native。原 fixture ordinary/race 各 17 pass，
security 各 895 pass，shim targeted 各 226 pass/6 个原 seal skip；tagged pure input/
ownership/resource/output/features 各 17 pass，无 fail。普通/tagged vet、GoFiles 边界和
三个 static build 全 0，三个产物均未执行。完整 15 action 原字节已取回，源码前后完全相同；
测试后只补文档，全部 843 Go 输入保持原 hash。

原件目录 `m5-executor-rebuild/verification-executor-native-caller-20261030-645a091e49-r3/`，
`verification-summary.json` SHA-256 为
`a224210a24faa9d245171c67c19fc4b9e089bfc7032b063c5907be763dea1b20`；archive 为
`f4360a8d74420ab8e173e256b5eab282784f77a73e9a1b419c0781acd92e4580`，manifest 为
`13308541227b4d7dba78bd15a00d1e18f24687c647b9d78de051b8078cde39e2`。

### 固定 C 的真实出生组件（内部，2026-10-30）

`RunFixedCommand` 是真实 root PID1 调用的私有同步组件：受信 E 在已安装 E 的状态下
实际 fork 同一 static shim 的固定 C bootstrap，再由原 root tracer 完成 admission。
它只执行内置 `fixed-C\n` 输出后退出的无后代角色，不接受用户 argv/env、没有公开
selector、第四个 runtime 程序或公开 Running 状态。旧 childless anchor、restricted-v1、
固定 E/C v2 BPF 和 AppArmor 模板字节保持不变。生产路径不导入 evaluation/testdata。

资源绑定仍来自原 `WorkloadBootstrapPayload`；执行授权来自独立明确的
`AnchorExecutionProfile` 和 compiler/loaded-policy 原件。旧 restricted-v1 配置只提供
资源身份，不授予 E/C 权限。新增 pipe 帧是 version 1 的一次性私有协议：有界 canonical
JSON、原 sealed payload SHA 和随机 nonce，拒绝重复/未知字段、别名、跨会话和乱序控制。
它不落入 FileStore/API schema，没有 migration/reopen 含义；进程或 ACK 丢失后拒绝恢复，
不能从持久裸 PID、fd 数字或目录内容重建 authority。

实际顺序是：

1. root 保留原资源和固定 C 文件；校验受保护祖先、root:root 非组/其它可写文件、完整
   static ELF 与当前 shim 相同字节。该组件依赖受信 root 在会话期间不修改原件；它没有
   宣称 `/opt/mydocker-fixed-command` 是只读挂载或持有 lease。held/path 的 inode、mode、
   owner、size、mtime/ctime 持续读回，并在 final exec 再从原 FD 计算 SHA；这些漂移检查
   不替代受信 root 前提。E/C UID 无法写该路径或祖先。
2. 复用既有 anchor 的原资源 preflight、clone-time pidfd、E final exec 读回和 ready。
   E 为 C 另建三条 stdio pipe、sealed input 和私有 bootstrap gate；原 E/root 控制 pipe
   从不交给 C。E 的 `SysProcAttr` 仅请求 clone-time pidfd，保持 E 的 SID/PGID、namespace、
   cgroup、credentials 和 E filter；不请求 clone3/cgroupfd、ptrace、Pdeathsig、Setsid
   或再次降凭据。`Start` 初始 exec 失败保留 fork-attempted/unknown，不能推断未 fork，
   也不能在标准库已经可能 wait 后再消费一次。
3. E 只发布 PID/fd slot 和原 stdio inode；保持原 C pidfd、未等待/未关闭，阻塞等待 root。
   root 只能通过原 E pidfd 的 `pidfd_getfd` 复制这个 slot，并绑定实际 fdinfo PID、非终态、
   parent、start ticks、SID/PGID、五个 namespace、cgroup 和原执行文件。复制不等于绑定：
   任何失败都不向该未知 live pidfd 发信号，不重试可能已经复用的 slot。
4. root 在绑定前后都读回原件，`PTRACE_SEIZE` 同时设 TRACEEXEC/EXITKILL，interrupt 并核验
   实际 tracer TID。copy-ACK 和 bootstrap-release 是两条独立精确控制；仅 ACK、EOF、
   错误字节、短写或 Close 错误都不放行。root 的 Wait4 只接收该 tracee 的事件，E 尚未 wait。
5. C bootstrap 在 E 下消费 gate/sealed input，写 `stack C` 的 on-exec 请求。
   `ApplyExecutorCommand` 验证实际继承的 UID/GID、NNP、零 caps、rlimits 和一个 filter，
   只增加 C；不重装 E、重降凭据或改 limits，TSYNC 正 TID 返回也失败。final exec 后
   C 不需要读自己的 `/proc/[pid]`，全部实际 label/filter/FD/ns/cgroup 由 root tracee reader
   验证。两个实际 BPF 按目标 Linux 6.8 `get_nth_filter` 的 oldest-first 次序核对：index 0
   E、index 1 C、index 2 ENOENT；诊断保存实际指令、原文和 SHA，不能以 count/计划字节代替。
   该顺序依据 [Linux 6.8 seccomp 实现](https://github.com/torvalds/linux/blob/v6.8/kernel/seccomp.c#L1977-L2034)。
6. 最终检查仍有效才 detach，随后独立交还 E wait ownership。E 用原 pidfd 的 WNOHANG/
   WNOWAIT 报终态；root 看到原 zombie 和未变 E parent 后才允许一次最终 reap。E 的 consuming
   wait/Close 均在调用前记为已尝试，错误不重试。root 另从保留副本读到 reaped 的 Pid=-1，
   消费副本一次，再允许 E 正常退出并通过原 anchor 的 WNOWAIT/最终 reap 回收。

root/E 死亡、提前退出、丢 ACK、EOF、错误 stop、Close 或 consuming wait 不确定都留下
unknown；它不是 absent、已收养、quota 可回收或整树排空。root 仅向已绑定原 C pidfd 发
abort，不按数字 PID/PGID kill；仍附着 tracee 时不会把原 tracer OS thread 归还 Go pool，
当前 caller 是必定退出的一次性 PID1。copy-ACK、bootstrap release、final detach 各有单独
观察，不能用一个 passed 布尔代替。当前最小 tracer 要求下一事件就是 final EXEC；额外
SIGURG/SIGCHLD 等 signal-delivery stop 会明确拒绝而不是无条件吞信号，原生可用性仍需实测。

默认关闭 `mydocker_rootful` 构建提供 `native-fixed-command-pid1` 和 fixture 的
`fixed-command-prepare`/`fixed-command-native` 真实调用链，复用原 VM UUID、namespace、
private mount、exec leaf、cgroup 限额、compiler 和 loaded-policy preflight。普通构建不含
native 分派；非 Linux amd64 的私有角色直接拒绝。该 native caller 目前尚未执行。
固定 C 不使用 Unix socket。AppArmor R6 已通过收紧后的独立合同；该夹具未安装 E/C
seccomp，不能代替本片组合验收。固定 C 没有放宽或重新解释 AA peer 规则。

受信 Executor 仍应是普通 workload。后续可复用参考实现的 structured argv/cwd、
`validateEnvironment`/`commandEnvironment`（拒 NUL/重复 key、显式 unset/set 后排序）、
非阻塞 PTY master/TIOCGPTPEER/F_DUPFD_CLOEXEC、resize readback 和“先保留 n>0，只有唯一
waiter 确认退出后才解释 EIO/EOF”的输出语义。不能复用其 Setsid/Setctty 出生、直接
`Cmd.Wait`、无原 pidfd 的 Kill fallback 或忽略 Close 错误；这些会破坏 E SID/PGID、
WNOWAIT/最终 reap 和原件所有权。HTTP/PTY 业务协议不搬入 shim，本片仍只有固定 pipe C。

真实 arbitrary C、后代/core pipe/stdio 引用闭合、长期监督、public schema、恢复和 quota
退役接线均未完成。所有记录继续保持 `closed_reference_domain=false`、`m5_complete=false`。

本片另保留目标 AutoDL Go 1.22.2 的实际工具链源码，未用开发机的新 Go 推断 FD 行为。
`syscall/exec_linux.go:136–147` 交付 caller 的 clone pidfd；`syscall/exec_unix.go:253–255`
把独立 Process handle 设为 0，`os/exec_unix.go:85–91` 的 `Release` 仅置 Pid=-1 并取消
finalizer，不关闭 caller 的 pidfd。因此 E 先捕获原 PID，再 Release 标准库 Process
wrapper，保留原 pidfd 给此协议的唯一 waiter。该版本初始 exec 失败会在
`syscall/exec_unix.go:227–243` 内 Wait4；本片把 Start 尝试与成功出生分开，错误后不根据
PidFD 变量中的数字 signal、reap 或 retry。收到有效 E failure 帧可保存 C 的实际
fork-attempted；未收到帧则保持 unknown，未观察到 attempt 不意味着没有出生。

E 自行创建 sealed memfd 是另一项尚待 native 观察的前提。精确 Ubuntu
`6.8.0-138.138` 的 [memfd.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/mm/memfd.c?h=Ubuntu-6.8.0-138.138)
和 [shmem.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/mm/shmem.c?h=Ubuntu-6.8.0-138.138)
显示普通 memfd 使用内部 `shm_mnt`，其 superblock 带 `SB_NOUSER`；AppArmor
[include/lib.h](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/security/apparmor/include/lib.h?h=Ubuntu-6.8.0-138.138)
的 `path_mediated_fs` 因此为 false。结合同源 `lsm.c` 的 chmod 路径和 `file.c` 的普通
file permission 分派，静态推论是这类 memfd 不需要另加路径 allowance。它没有使用
`shmem_kernel_file_setup` 的 S_PRIVATE，也不等于所有 LSM、exec、seccomp、DAC 或 seal
检查被跳过。未来 native 必须实际观察 E 的 MemfdCreate→chmod/write/seals→C 原 seal
读回；本轮没有据此新增任何 file rule。

上述工具链/内核原件和 URL/SHA 位于
`m5-fixed-command-birth/research-fixed-command-20261030/`，与普通验证记录独立。

本片普通验证在 AutoDL UID/GID 1002、Go 1.22.2、实际允许 CPU 0 上串行完成；
`GOMAXPROCS=1`、`GOFLAGS='-p=1 -mod=readonly'`、driver umask 077/Go child umask 022，
每轮源目录和 TMPDIR 独立 0700，没有额外私有 memory cap。r1 初稿的 18 action 全 0
原件保留；上述绑定前禁止 abort、Start 失败的 slot 处理和文件内容漂移检查属于后续 r2，
不能由 r1 的通过代替。r2 冻结 base `b5c67965a250878e194b6038430eb4467ba2df9a` 加 WIP，
982 文件/917 Go；远端 gofmt 后所有输入逐 SHA 在整个矩阵前后保持一致。

r2 `go test -count=1 -json -timeout=120s -run '^Test(ExecutorCommand|FixedCommand)'`
在 security/shim 两包及对应 `-race` 各 63 个含子测试 pass、0 fail/skip；security 全包
ordinary/race 各 915 pass；shim anchor/bootstrap/restricted/release/fixed 定向各 269 pass、
6 个既有 memfd seal skip（AutoDL 5.15 对 non-executable/executable-mode seal 返回 EINVAL）；
fixture 全包各 96 pass；tagged `^Test(NativeAnchor|NativeFixedCommand|FixedCommand)`
ordinary/race 各 62 pass。普通/tagged `go vet`、GoFiles 分界、default/tagged shim 与
tagged fixture 三个 `CGO_ENABLED=0 -trimpath` build 均退出 0。三个真实 ELF 均为 amd64、
无 PT_INTERP，未执行；default shim 不含 native fixed-C 分派。非 amd64 拒绝 stub 只经
源审，本轮未单独交叉编译。没有本地 Go、native、stress 或完整 `./...` 回归。

完整命令/退出码/原输出为
`m5-fixed-command-birth/verification-fixed-command-20261030-r2-9e45f2cbca/`；
`verification-summary.json` SHA-256 为
`525dca192d32a7987fe9b388bfb64ee2840b5f1cabd11afacbb03a1fffe5d534`，结果 archive 为
`eb7462a1520a8dd4692fcc06073c0135eae10189691217ecff6c3fbd4da78804`，输入 archive 为
`2eec58725111e2e4995efe10d1923eb4e3d909055a6f718e1eee65e44636abd8`。
r2 封存时全部 917 Go 文件与其格式化后原 hash 相同；后续诊断读取小修另列 r3，
不由 r2 结果代替。


后续只把失败证据读取与 action 授权分离：即使原 E 已写入 unknown 帧后终止，root 仍可
在原 deadline 内读取私有 pipe 中的一帧，保存合法 nonce/digest 的 fork-attempted/error。
pre-live 失败和既有 unknown 始终保留，任何缓冲 success 都不能覆盖它们或放行动作；
错会话、畸形输入、EOF、部分读取和 timeout 不能形成新的 attempt 事实。该增量使用同一
真实 receive helper 的纯反例，未修改 gate 顺序、策略或 native 调用链。

r3 使用同一 AutoDL 单核/私有目录协议，重新完成同一 18-action 矩阵且全部退出 0。
982 文件/917 Go；相对 r2 只有 `fixed_command_birth`、`fixed_command_protocol` 和
`fixed_command_pure` 三个 Go 文件改变。新增 targeted ordinary/race 各 73 pass，shim
定向各 279 pass/6 个相同 seal skip，tagged pure/race 各 72 pass；security 各 915 和
fixture 各 96 pass。普通/tagged vet、GoFiles 与三个 static build 均 0，仍未执行任何
产物/native，本地未运行 Go。r1/r2 原件保留，不与 r3 拼接成完整 `./...` 或 native 通过。

r3 原件目录为
`m5-fixed-command-birth/verification-fixed-command-20261030-r3-6773dbf1fa/`；
summary SHA-256 `85f20861d3e6680d1ef9823283c17a866d31a5ba7184fc50e63526e8f681b9f8`，
结果 archive `5991dfef00937f816f724645849181063186bc97dbc0a86417e9f99ffefe5dbc`，
输入 archive `d2179f5583d4d0ad28e3919caf11ad8daef70e10403749c56655fd5abaf472cc`。
格式化后的完整源 manifest SHA-256 为
`703bdc9e100626dc3f5371380fa94f7435ed7941c362b099da57d03a647afddc`；所有 Go 字节在
矩阵期间和最后提交前保持该 hash，测试后只补文档。目标 Go/Ubuntu 内核原件 manifest
SHA-256 为 `1e98f23fd9351e9793e9a856aeee5b9484861e51c70c25e99c5727f569c83488`。

合并候选 `4aa62d8` 后续已通过受限普通 R8 完整矩阵：全仓 ordinary/race 各
8742 pass、3 skip，tagged pure fixture 普通/race 各 5 pass；固定 C 原生尚未通过。
具体环境、命令、skip 原因和原件 hash 见
[R8 重新验收记录](../m5-reacceptance-20261023.md#合并候选普通-r8完整受限矩阵通过)。

### 首次 anchor 原生门：namespace PID1 的父身份解析修复

2026-10-30 的固定 C R1 验收先执行既有三项 anchor 前置门。`missing-original`
按预期在 fork 前拒绝；`release` 已到达实际 E final exec，UID/GID、caps、NNP、E BPF、
AppArmor label、namespace/cgroup 读回通过，但随后 `AdoptCommandAnchor` 返回
`parent stat is invalid`，尚未 ready。因此 abort case 和 fixed-C 用例均未开始；原
native/teardown 都失败。VM 正常关闭是独立事实，不把组件失败改成通过。

原 `anchor-result.json` 的 PID1 status 明确为 `Pid: 1`、`PPid: 0`、`NSpgid: 0`、
`NSsid: 0`；没有保存父 `/proc/1/stat` 原文，事后只读诊断的 matching processes 也为空。
不能虚构这份原文。精确 Ubuntu `6.8.0-138.138` 的
[fs/proc/array.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/fs/proc/array.c?h=Ubuntu-6.8.0-138.138)
在 status 的 215–220 行和 stat 的 533–535 行均使用对应 namespace 的
`task_pgrp_nr_ns` / `task_session_nr_ns`，stat 在 594–596 行输出这些字段。
父 PID1 从外层继承、在本 namespace 不可见的 process group/session 可合法显示 0；
原共享 parser 却要求这两个字段为正，导致已验证的 child 在父身份读取阶段被拒。

修复只把共享 stat 语法解析改为允许 parent/PGID/SID 非负，PID 和 start ticks 仍须为正。
父身份仍绑定原 PID/start；实际 anchor child 仍必须满足原 direct parent、
`PGID == SID == PID > 0`、boot/namespace、clone-time pidfd 与 executable 原件校验。
纯反例覆盖 PID1 `parent/group/session=0` 的完整 observe→最后一次 reap/close，以及
child group/session 为零时在出生和后续观察均拒绝且不消费原件。没有改策略字节、
command 准入、清理门或未知状态语义；新的 native 通过结论仍须另行取得。

该最小修复的 AutoDL R1 普通验证绑定 base `3512a8b98beb003c489ee3667badb5ce882560c2`
上的 990 文件/925 Go 输入：gofmt、CommandAnchor 定向普通/race、isolation 全包
普通/race、相关 shim 普通/race 和 vet 共 8 项实际退出均为 0。三组测试分别为
37/360/279 pass（普通和 race 各一次），shim 各保留 6 个既有 memfd seal skip。
使用 UID/GID 1002、Go 1.22.2、一个实际允许 CPU、私有 0700 短目录、GOMAXPROCS=1
和 `-p=1`，没有额外硬内存上限；没有本地 Go 或 native 执行。原件位于
`m5-anchor-parent-stat/verification-anchor-parent-stat-20261030-r1-6fb3c2bb2f/`；
验证摘要 SHA-256 `3c95687c24d8fd1a0695240d880d0ad0bc0961d342401bb1b59062355a74921f`，
格式化后输入 SHA-256 `b232f6d802550ac4a5f6c810da9da8d7d0e05a3b869e0f11ec63df3ded74451e`。
验证后的最终提交只追加此文档记录，全部 Go 字节与被测输入一致。R1 原生失败保留，
普通通过不能代替下一新候选的 native 验收。

### Fixed-C R2 终态失败与有界诊断

`eaedb307` 的独立受限 VM R2 已实际通过 childless anchor 的 missing-original、release、
abort 三项；随后真正执行 fixed C，完成原 pidfd 复制、三阶段 gate、两层 BPF/stacked
label 的 final-exec 实读及 ptrace detach，但 root 拒绝 `fixed C terminal facts differ`。
原 native/teardown/driver 均为 exit 1，正常 VM 关闭单独确认；本轮不是 fixed-C 通过。
原记录未保存被拒绝的 terminal 帧，`exit` 字段的零值是未认可的初始化值，不能当作
内核 waitid 结果；C 的 stdout/stderr 当时仍在 E 原 pipe 中，不能由现有结果猜测原因。

私有诊断增量仅保留该缺失观察。root 对严格解码、nonce/digest 相同的 terminal 帧先
保存完整 canonical JSON，再作原终态认可；已有 Unknown 或 E-live 错误仍拒绝后续动作。
外部拿到的 `terminal_frame` 是观察，不表示 terminal、reap 或 closure 已获认可。
私有协议不持久化、不兼容跨 revision 恢复，只供同一版本原 root/E 使用。

E 仅在它自己的原 pidfd `WNOHANG|WNOWAIT` 返回终态、PID/UID 匹配，且当前固定可信
无后代 C 契约成立后，对原 stdout/stderr 的 `os.File` 各做一次 raw nonblocking read。
`SyscallConn.Control` 固定原对象，先检查 `O_NONBLOCK`，最多取 1025 字节，不调用
Go poller等待、不重复读、不另开 FD、不新增 consuming wait 或提前 close。bytes 使用
base64 JSON 保存，保留非 UTF-8/零字节；EOF 仅对应实际成功的零字节读取，EAGAIN、EINTR
和达到上限分别留原错误/上限事实，均不充当 EOF。前缀在原最终 reap 后的原 drain 阶段
复用，总输出仍限定 1024 字节，close 的位置和 `fixed-C\n` 精确输出门不变。
诊断不是一般后代排空机制；非 terminal 帧不得携带诊断，不放宽固定 E/C/AppArmor
字节、终态 predicate、Unknown 或 fixture cleanup 门。原生失败仍须另轮真实验证。

本诊断增量的 AutoDL 普通 R1 封存于
`m5-fixed-command-diagnostic/verification-fixed-command-diagnostic-20261030-r1-8941b46895/`。
992 输入/927 Go：gofmt、fixed command 普通/race 各 78 pass、相关 shim 普通/race
各 304 pass（各 6 项既有 memfd 环境 skip）、fixture 普通/race 各 97 pass、shim command
30 pass、vet、tagged 空跑/vet、default/tagged 静态构建，共 13 项实际 exit 0，driver 0。
验证 summary SHA-256 为
`507472ac1d8ed4c6792dd19c85e1cffafd42e49ab0da0c73e41c2ec28b09a026`，
source-after 为 `b8ef2efed3b7eaa1952c22cb1ff13f1939b1a2b4ec340420e212cfb73aaf0a67`。
源码以格式化后清单逐文件核对；最后只追加本验证段，所有 927 Go 输入不变。
Go 仅在 AutoDL UID/GID 1002、单允许 CPU、GOMAXPROCS=1、`-p=1`、私有 0700 目录
运行，没有额外私有 memory hard cap；未运行 native、namespace/LSM mutation 或本地 Go。
这不替代完整 `./...` 或新候选原生门。

### Fixed-C R3 的入口环境与 Go secure execution

`fce3250` 的独立受限 R3 再次通过三项 childless anchor，并实际执行 fixed C 到两层
filter/stacked-label final exec 和 E wait handoff。新增原始 terminal 帧明确记录
`PID=13, UID=65532, Code=1, Status=1`；唯 status 与固定成功 predicate 不同。C stdout
原采样为零字节 EOF，stderr 原采样 47 字节为
`fixed component: invalid fixed C terminal role\n`，未达到采样上限、无 read error。
root 保持 Unknown，未认可 terminal/reap；native/teardown/driver 均 exit 1。
原 VM/container 正常退出 0、原锁释放与实际限额分别审计，不替代组件通过。
R3 summary SHA 为 `2c46118c65a814587de4a5618e44c7fd29de42d30472706ec6be9a58ee48f9b3`；
terminal 诊断 SHA 为 `9253a24dba2506b1fd87b60f34d7f447607a973c6dcc2edcb8bdc3bf587565fc`。

目标 AutoDL 工具链实际 `go1.22.2` 的 `runtime/security_unix.go:25–35` 在 AT_SECURE
时强制或追加 `GOTRACEBACK=none`；`proc.go:800–804` 在 main 前执行 goenvs、secure。
[Go 1.22.2 一手源码](https://go.googlesource.com/go/+/refs/tags/go1.22.2/src/runtime/security_unix.go)
与本轮工具链字节一致。精确 Ubuntu-6.8.0-138.138
[AppArmor domain.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/security/apparmor/domain.c?h=Ubuntu-6.8.0-138.138)
的 profile_onexec 在无 AA_X_UNSAFE 时要求 secure exec，bprm hook 写 secureexec。
原入口却精确比较仅 GODEBUG/GOMAXPROCS 两项。这是源码证明的兼容缺陷，吻合实际
入口拒绝；R3 未直接保留 auxv/Go main 环境，不能把推导写成已实测第三项。
精确源码/hash/provenance 位于
`m5-fixed-command-r3-freeze/research-fixed-command-secure-env-20261030/`。

修复只为最终 C 提供固定三项环境：GODEBUG=asyncpreemptoff=1、GOMAXPROCS=1、
GOTRACEBACK=none，入口按原顺序精确比较同三项。这使安全模式的 Go 环境处理不再
改变 C 的预期输入；不接受任何额外变量、重复或顺序变更。E 与特权/bootstrap 仍用
原两项环境，没有修改它们的字节/准入合同。digest、root UID、环境错误分开报告；
环境错误只记录项数，不输出未知变量名/值。固定 policy、terminal 成功值、原 PIDFD
wait/close 和失败清理门均不变；该兼容修复仍须新候选原生验证。

本环境修复的 AutoDL R1 位于
`m5-fixed-command-secure-env/verification-fixed-command-secure-env-20261030-r1-dd630a1b60/`。
993 输入/928 Go，13 项实际 exit 0、driver 0：gofmt；fixed command 普通/race 各
89 pass；相关 shim 各 315 pass、6 项既有 memfd 环境 skip；fixture 各 97 pass；
shim command 30 pass；vet；tagged 空跑/vet；default/tagged 静态构建。
summary SHA `92105c0db4541cb458d01dff8fb9b6d4b51f1551ace55584fa6ebb70d8e24567`，
source-after SHA `d6357654761ed56a7eae27e1e27c9a4ba1abd9ff3c10025153a9bc9722f6f6dd`。
实际使用 AutoDL UID/GID1002、单允许 CPU/GOMAXPROCS1/`-p=1`、私有0700目录，无额外
私有 memory hard cap；未运行 native 或本地 Go。格式化后全部输入逐 SHA 核对，最终
只追加本验证段，928 Go 字节保持被测原件。本轮没有全仓 `./...` 或原生通过声明。


### 固定 C R4 原生范围

`6ea886c4f9fd4cbda7521def159fd117f61dbc2c` 已在受限 fresh KVM 完成固定 C
release：真实 final exec/readback、原 pidfd、受控 ptrace、E 的唯一 wait/pipe 关闭、
root 的 E 回收及完整私有 mount/profile/cgroup 清理均通过。固定 C 实际退出 0，
stdout 为 `fixed-C\n`，stderr 为空；14 个 guest command 与 native/teardown/driver
全部退出 0。原 guest、宿主资源上限和关闭事实已独立复核，详见
[M5 R4 记录](../m5-reacceptance-20261023.md#fixed-c-r4固定无后代命令组件原生通过)。
这一验证仍限固定受信无后代角色，不扩大至任意命令树、PTY、长期 E、外部 FD 关闭域
或公开 hostile-workload 能力。


## Executor admission identity and FileStore v17 development

The explicit `Process.Executor` selector chooses only an administrator artifact ID.
The internal catalog fixes the OCI image digest, static executable SHA-256,
`executor-birth-v1` ABI, `executor-ec-v2` filter family and the complete argv,
environment, working directory and termination intent. Requested UID/GID must
belong to the administrator's dedicated pool. Catalog validation is not a live
ELF measurement or proof that external users obey the dedicated-node boundary.
The actor must independently measure the original static executable and establish
confinement immediately before execution. Image defaults cannot add a different
launch environment after approval.

FileStore v17 introduces an ordered, mandatory non-null `executor_identity_leases`
collection. Each immutable lease binds original Sandbox create owner, UID and GID.
Reservation is atomic and idempotent for the exact original lease; either numeric
identity colliding with another lease fails. A Sandbox incarnation may not change
its identity by reserving another pair. Leases survive deletion, unknown cleanup
and daemon restart; this initial profile deliberately offers no recycling or
release operation. Exhaustion is an explicit admission failure. A process scan,
empty cgroup or missing PID never makes an identity reusable. The pool must be
reserved for this dedicated node outside the runtime as an operator precondition.

The original Container/Attempt and original Linux create operation retain the same
internal `ExecutorBinding`, including its complete canonical Process digest and
lease ID. Binding replacement or removal is rejected by CAS. Store graph validation
requires the original Sandbox incarnation, lease numbers and pair/create binding
to agree. Persisted fields grant no authority to recreate lost pidfds, namespace
pins or v5 quota activation.

Historical v1-v16 files retain their exact checksum projections, opaque replay
bytes and nil Executor semantics. They reject new selector/binding/lease vocabulary,
including explicit null and alias spellings. Migration creates an empty lease
collection and never selects an Executor or upgrades an existing I/O intent.
Current v17 files reject absent/null collections, duplicate IDs, UID/GID collisions
and selector-only Attempts. The default current-schema I/O tests use the current
version; a separate real v16-to-v17 reopen test preserves the original v2 I/O join.

These are internal development boundaries. Public admission, real storage actor
composition, external Executor execution and their native/fault gates remain
incomplete; this change must not be advertised as full M5 or hostile readiness.

The final private-state/catalog validation is AutoDL R7 in
`m5-executor-admission/verification-state-autodl-20261030-r7/`:
`gofmt`, Go version, `go test -json -count=1 ./internal/state ./internal/executor`,
the same packages with `-race`, `go vet` for both packages, and
`go test -run=^$ ./...` all exited 0. Ordinary and race each recorded 760 passing
tests and no skips. The 1146-file final input was matched against the returned
formatted/tested source; only this validation paragraph was appended afterward.
Root review SHA-256 is
`ecbe4c313e2121ce14643a04570ce43d0f41286ff4a6f7db7dfb28bda298b1e4`;
raw archive SHA-256 is
`243cbad67fe53a0474fcbdbbf770e72e2903322379c25263b39015fa858958a7`.
R1-R6 failures remain separate: schema/current-version fixture assumptions,
a fixture target kind and internal nil/empty clone comparison were corrected
without rewriting their raw outputs. R4 state-only checks passed before catalog
and binding-graph coverage was added. The runner used UID/GID 1002, one allowed
CPU, GOMAXPROCS=1 and -p=1; it had no private memory hard cap. No local Go,
privileged integration or native test was run for this increment. The repository
empty test invocation establishes compilation only, not full-repository correctness.


### Atomic internal Executor create admission

The Linux lifecycle coordinator now accepts the engine-resolved binding only for
a new image-backed Executor create. Within one Store transaction it validates the
complete Process and the current owned Ready Sandbox, derives the original
Sandbox lease, reserves it and writes the same immutable binding into the first
operation revision and Container/Attempt record. A later failure, including a
missing Workspace, rolls back the entire transaction. Concurrent Sandboxes
requesting the same numeric identity cannot both commit. Exact transport retries
and FileStore reopen consume the original binding without another catalog lookup
or allocation. The internal binding is excluded from the client fingerprint;
the public selector and complete requested launch remain in that fingerprint.
These metadata operations perform no process, mount, namespace or quota effect.

AutoDL lifecycle admission R2 ran gofmt, version, lifecycle ordinary/race/vet and
full-repository empty test compilation: all six commands exited 0. Ordinary and
race each passed 156 tests with no skips. Root independently checked all 1148
final input files and 41 returned evidence files; review SHA-256
`a81a751e67bed4759c33a68c14858344dbc12ccbcf5157bada26053e53df4ccb`,
archive `23fb98e39b3ce8d5ac0a0b5b29482b86f4e23b68ef3656ccd7f1411f57364a68`.
R1 remains failed: a new test mistook an empty Sandbox filter for all pairs,
another used forbidden /tmp FileStore ancestry, and the old v11 migration fixture
assumed the current envelope remained v16. The corrected fixture constructs real
ordered v11 checksum bytes without the new empty lease field; production path
and migration checks were not relaxed. The runner used the same one-CPU AutoDL
profile as above, without a private memory hard cap. No native/local Go ran.
Public engine catalog admission, actor routing and native recovery remain pending.


### Newborn-first receipt profile

An explicit `executor-newborn-v1` Init receipt selects a separate ordered profile:
Attempt cgroup, gate, streams, newborn Init, PID namespace, mount namespace,
original mount-namespace pin, Snapshot, Overlay, Bundle and final Rootfs. Optional
I/O admission follows Rootfs. The original seven- and ten-receipt profiles retain
their order. The actor-owned rows must share the same canonical incarnation,
birth digest, Sandbox and Attempt, with consistent pending/adopted status.
These metadata joins do not replace original live-process and retained-FD checks.
`mount_namespace_pin` has its own `unpin_mount_namespace` inverse and cannot be
released through the Workspace-pin, Rootfs or Snapshot actions.

AutoDL profile R1 ran gofmt, version, ownership/provider ordinary and race tests,
vet and repository empty-test compilation: six commands and driver exited 0.
Ordinary and race each passed 266 tests without skips. Root checked all 1150
final input files and 40 raw evidence files. Review SHA-256 is
`3175edd2225fb984e5381cdb738eb9e7bfc3a3ff78dcabfed46e67ea7a73771d`;
archive is `d9d02531cdfea279b3e40f672c05243f71257d2ae92cd7c10898dfef09dfb72e`.
Only this paragraph was added after testing. This private ownership/provider
increment does not yet route state checkpoints, engine stages or actual actor
cleanup. The runner used one AutoDL CPU with GOMAXPROCS=1/-p=1 and no private
memory hard cap. No local Go or native test was run; M5 remains incomplete.


### Durable newborn checkpoints and I/O adoption

The admitted create uses `executor_newborn`, `executor_namespaces` and
`executor_namespace_pin` before `snapshot_prepare`. State and lifecycle stage
orders preserve the old image ordering while permitting this explicit branch.
Before the fourth receipt exists, the stored binding already limits progress to
the next newborn effect. A bound create cannot select old Init/Snapshot ordering,
skip the pin, erase its inverse or join another Sandbox/Attempt's actor metadata.
Unbound operations cannot use these stages or acquire actor receipts. Historical
FileStore v1-v16 reject the new stages, pins and actor profiles in acquisitions,
inventories, releases, inverse descriptors and events; reopening never creates
live authority from their serialized values.

The managed-image I/O validator now locates the selected profile's final slot:
old image profiles retain ten base receipts plus I/O; Executor profiles require
eleven plus I/O. Original Init/cgroup/Rootfs digest joins and pre-effect intent
remain mandatory. Final adoption atomically transfers all twelve receipts to the
pair and preserves the original intent on FileStore reopen.

AutoDL stages R1 ran gofmt, version, state/lifecycle/operation ordinary and race,
vet and full-repository empty-test compilation. All six commands and driver exited
0; ordinary/race each passed 977 tests with zero skips. Every partial checkpoint
was reopened through real checksummed v17 files; the twelve-receipt final adoption
was committed through a real FileStore transaction and reopened. Root checked all
1153 input files and 44 returned evidence files. Review SHA-256:
`f3bc6a16447e463f0acdad649cfd0dc902e05f9ee7f589f71fbf188829b3edf2`;
archive `dff579d009e8f7923429c17ba6907c61340663379aeb47620113fee58541d4f2`.
Only this documentation was appended after testing. Tests used one AutoDL CPU
with GOMAXPROCS=1/-p=1 and no private memory hard cap. No local Go or native test
ran for this increment. Public actor effects and native recovery remain pending.
### Permanent identity exclusion across legacy metadata

At every atomic commit and v17 file reopen, an existing non-Executor Attempt
with explicit security UID or GID matching a permanent Executor lease is rejected,
including Stopped and uncertain retained Attempts. This applies in either creation
order: reserving a lease cannot capture a legacy Attempt's identity, and a later
legacy create cannot consume a reserved identity. A rejected transaction preserves
all preceding records, operations, events and lease history.

A Workspace may use reserved numbers only when both UID and GID match the same
lease and its current Sandbox's complete retained, adopted receipt owner matches
the lease's original Sandbox incarnation. The comparison includes the original
create operation and generation; equal public Sandbox IDs are insufficient. This
permits data cleanup for the original stopped Sandbox. A foreign Sandbox, a
single-axis match or a replacement incarnation fails. Workspace ownership already
prevents deletion of its Sandbox while the Workspace remains.

No new wire fields or schema version are introduced. Historical v1-v16 files have
no Executor leases and retain their existing checksum/migration behavior. A v17
file that previously persisted one of these contradictory graphs now fails closed
without rewriting or allocating replacement identities. Deleted metadata and
opaque operation replay remain history; they never release a lease or authorize
a new live record. Legacy requests with no conflicting lease keep their existing
behavior and JSON. This metadata rule does not prove external host users obey the
managed pool, constrain root/no-security legacy workloads, or replace the dedicated
node's engine admission and actor/kernel confinement checks.

AutoDL lease-exclusion R1 used the private `1001a68` base and 1151 frozen input
files. All eight commands exited 0: gofmt, version, the exclusion-targeted
ordinary/race tests, full state/lifecycle ordinary/race, their vet, and full-repo
empty test compilation. Targets recorded 69 pass each; complete state/lifecycle
recorded 957 pass each, without skips or failures. The 1078 final Go files match
the formatted/tested input; only this paragraph was appended after verification.
Raw results are in `m5-executor-lease-exclusion/verification-executor-lease-exclusion-20261030-r1-3b470b44/`;
audit SHA-256 `7d488a69b2f95b2698844bb83778f1bafccc9e6d918f272f895d6fe87c8f5c79`,
archive `b2e8210bf6387ff3d0ba1dd531f98a5ce05de479aeab9ba145bbb41844d46880`.
The runner used one AutoDL CPU, GOMAXPROCS=1 and -p=1, without a private memory
hard cap. No native or local Go ran; empty compilation is not full-repo testing.

## Executor 解析权威的 bundle/runtime v8

Bundle/Input、RuntimeConfig 和 InitSpec 传递完整 `ExecutorBinding` 与
`executor_binding_sha256`。绑定校验覆盖管理员 artifact ID、镜像 digest、可执行路径及
内容摘要、最终完整 Process（包括镜像合并后的 argv/environment/cwd/termination）、
固定 ABI/filter family 和不可替换的 UID/GID identity lease。绑定本身不是内核效果证据；
实际可执行文件、租约、AppArmor 与 actor 原件仍由执行前的 owner 核验。

Bundle/runtime schema 8 只接受 image-backed `restricted-v1` + `private-devpts-v1`
的完整 binding，并保留所有原 Workspace、output quota、wall time、I/O 字段。最终
最后的 Executor binder 沿已有构建顺序先校验前序 feature 和完整 binding，保留尚未生成的
WrapperEvidence 为空；随后 launcher 计算完整最终 evidence 并调用完整 Validate，未完成
的文档不能 Load/Decode。checksum/runtime evidence 包含原完整 v8；用于旧 feature validator 的临时投影既不发布、
也不持久化。`RuntimeConfig.InitSpec` 深拷贝完整 selector/binding，wrapper 不得把
selector 单独解释成已解析权限。AppArmor 子 namespace、compiled policy、私有 shim 与
storage actor 的 sealed finalization proof 独立绑定最终 config digest，不反向进入 config
造成 scope 自哈希。

旧 schema 1–7 的 nil 形式保留原字节与摘要；旧文档出现 top-level `executor`、
`executor_binding_sha256` 或 `process.executor`（包括显式 null、大小写 alias）会拒绝，
不会在恢复时补绑定或升级版本。v8 reopen 只验证完整 immutable intent；没有 runtime
原件就不能重新制造 actor proof、启动或恢复执行。这一 schema 片本身不宣称公共 Executor
Create/Start、目录隔离或长期资源闭合已经交付，实际消费者另由完整公共链路接入。

本片普通验证基于 `af21081e30031155dcd86420df0f4507e7f497c6` 的独立分支。
AutoDL R1 原件保留：定向与完整 shim 测试因新 Executor 夹具沿用旧空 cwd 而失败；
domain 正确拒绝未给显式 cwd 的 Executor。bundle 及 vet/空编译不因此替代失败。
R2 仅补该夹具、真实 final-evidence 构建顺序和对应说明，完整复验：
`verification-executor-config-v8-20261030-r2-c580f3ff` 的 1145 个冻结输入，10 项命令
与 driver 全部退出 0。定向 `^TestExecutor(Config|Bundle)` ordinary/race 各 56 pass，
bundle/shim 全包 ordinary/race 各 1317 pass、0 fail、6 skip；六项为 AutoDL 内核
不支持非可执行 memfd seals 的既有环境跳过，不记作 native 通过。两包 vet、全仓
`-run '^$'` 和四相关包 tagged 空集/vet 成功，两项空集均没有测试体。

运行采用 Go 1.22.2、实际单 CPU affinity、GOMAXPROCS=1、`-p=1`、私有 0700
source/temp 和 driver077/Go022；未设置 native opt-in，未本地 Go，远端没有独立
memory cap。Archive SHA256
`365baad5e15adb94a997b03f3ef7c8ae39e8448c639bfad7d9e3158953622633`，
全部 raw command/status/stream/source 审计 SHA256
`32a88c69ad4ccf29f312029353e870a2cdd12eafb0ffa441c2ca22f7b4118846`。
最终 Go 与该轮格式化后输入逐字相等；本验证记录随后追加。本片没有启用新的
公共 launch 或改变 bootstrap 白名单，完整消费者接线需另行普通和原生验收。
### Filesystem actor request contract (private development)

`provider.ExecutorNewbornRequest` binds the original create fingerprint, full
Process and resolved Executor artifact/identity binding, Cgroup/Gate/Streams,
adopted Sandbox namespaces and storage/resource intent before the actor's PID1
birth. Its schema-1 digest differs from final RuntimeConfig/WrapperEvidence.
`ExecutorActorReference` names only that same live actor incarnation and birth;
matching persisted values cannot reconstruct process, pin or source ownership.
Separate Namespace, Pin, Snapshot, Overlay and Finalize requests retain this
original reference and validate their expected dependency kinds and profiles.

Finalize consumes the independent Bundle Builder receipt without requiring or
adding actor attributes. It checks receipt structure/owner/provider/kind and
bounded exact configuration transport bytes. Actual acceptance still requires
the actor/PID1 to validate the complete canonical configuration, original Builder
bytes, Executor binding, Overlay/Pin/PID/mount joins and original AA proof; this
provider validation cannot stand in for any of those effect gates. The newborn
Init receipt remains immutable and does not acquire final WrapperEvidence.

These concrete request types are being consumed by the filesystem actor client
and source continuation. This small contract does not change the public API,
legacy provider interface enums, FileStore versions or quota admission, and does
not claim that actor server/finalization or engine integration is complete.
Unknown/reopened actor history remains non-activatable; only authenticated
reconnection to the same still-live original actor may retry a stage.

Actor request R4 ran provider ordinary/race/vet plus gofmt and Go version on one
AutoDL CPU: all five commands and the SSH driver exited 0; ordinary and race
each passed 129 tests with no skip/failure. All four final provider Go files
match returned formatted bytes. The 1175-file input and 35 raw files are bound
by audit SHA-256 `94ae1cd22edc08dbbe26ffadb16debd798ee262562add8e710839027c73bc4f9`;
archive SHA-256 is `42d606af0c4df0527f1cc0dfc4725008b9b9794bed9e195423aebe8c8452baf3`.
Actor R1/R2 fixture failures and the broader R3 observations remain separate;
R4 specifically corrects R3's overstrict actor-attribute requirement on Bundle.
No local Go, native test or new public storage admission was exercised.


### Dedicated node catalog startup and first-create boundary (private increment)

`mydockerd --executor-config` accepts a bounded strict administrator catalog for
`executor-dedicated-node-v1`, with managed OCI storage and no prepared-rootfs
mappings. The loader retains every absolute path component, refuses symlinks,
foreign/writable ancestry, special files and hard links, and rechecks both original
FDs and their current names after reading. A read, identity or Close error prevents
publication. Omitting the flag keeps the legacy wire and configuration behavior.

Before storage discovery, activation or engine recovery, the current catalog is
compared with every retained pair, full original Sandbox incarnation and permanent
identity lease. A dedicated node rejects all non-Executor Attempts, including
stopped records, regardless of their numeric IDs. Existing binding drift or missing
catalog fails closed. Deleted metadata does not return its lease to the pool.

First-create admission shares the lifecycle request fingerprint, then uses the
actual Filesystem.ResolveProcess result. Its full canonical Process must equal
the explicit request, including environment order; image defaults cannot silently
change an approved launch. Only then is Catalog.Resolve called. An existing exact
transport operation consumes its original immutable binding without consulting
changed image defaults or catalog approval; a mismatched or expired operation
cannot become a new allocation.

This increment deliberately has no actor availability toggle or placeholder
provider. Until the actual birth-first actor dispatcher is installed, even valid
new Executor approval is rejected before lifecycle Begin, permanent reservation
or any host effect. Retained bound pairs are rejected before production startup
and recovery can enter the legacy acquisition pipeline. Historical terminal replay
returns only stored response facts and is not runtime authority. This private
configuration work is not a declaration that public Executor execution is usable.

AutoDL node-catalog R1 froze 1156 sources and ran eight commands. Its targeted
ordinary and race each failed the actual same-size file rewrite counterexample:
stat-only verification can miss changed bytes when timestamps do not advance.
Those failures remain archived. The complete engine/lifecycle/executor ordinary
and race each passed 490 tests with no skips; vet and full-repository empty
compilation passed. R1 audit SHA-256 is
`84045c118d3a271ac6b76081947db0d438b860ef7702e44cdf461f9ddd4f87b2`.

R2 changes only the catalog loader and its tests. It preserves bounded bytes from
the original final FD and verifies them again with offset-independent pread before
the final metadata/name checks. Restored mtime, truncation, append, late Close and
unchanged shared OFD offset are covered. Six R2 commands passed, including
targeted ordinary/race with 27 pass each and no skips, cmd/mydockerd vet and empty
compilation. All other Go bytes equal R1's formatted input. R2 audit SHA-256 is
`5a8165a446a67aa4129115ea99a463b576ff101adaefef9e8fd9da5eec232325`; archive
`17e1c7f03d12f2f3286c19102a38f77f1bae07f6ba0ad72835ef28781636b56c`.
Both rounds used one AutoDL CPU, GOMAXPROCS=1 and -p=1, without a private memory
hard cap. No local Go/native ran. This is combined targeted/package evidence,
not a new full-repository ordinary gate or a working actor execution claim. The
real birth-first dispatcher must enforce its private-devpts rootfs profile before
Begin when replacing the present unconditional unavailable barrier.

### Verified image defaults for the actor bundle

`Filesystem.ResolveExecutorImage` reads the actual immutable image/config after
catalog admission, checks the manifest and config size/digest, and closes the
original config reader before returning canonical bundle defaults. The resulting
full Process must still match the approved Executor binding. This path creates
no Snapshot, mount, Bundle or process. Its transport includes exact defaults
bytes and SHA-256; the actor must decode them strictly and compare its own birth
before building. A late reader Close error returns no defaults and preserves any
earlier digest error; the existing ResolveProcess path shares this correction.

The 1188-source AutoDL image R1 ran gofmt, Go version, filesystem/provider
ordinary/race/vet and whole-repository empty compilation: all six commands and
driver exited 0. Ordinary and race each passed 311 tests without skips. Same-size
config tampering, changed size, unapproved image environment, binding/view/context
rejection and late original-reader Close failures are covered. Root review SHA-256
is `38da7ebe2beb8b3738ba16c76549cb9583fba0b8a2a96bf17368b140483fa9cb`;
archive is `bb99dad62fece9c6f2e0e8264db4dae166ba060b425f857a364c7e6583a8d6b8`.
All final Go bytes equal returned formatted input. One AutoDL CPU was used with
GOMAXPROCS=1 and -p=1, without a private memory cap. No local Go or native test ran;
the empty compilation does not imply a full ordinary suite or completed actor.

### Actor 获取关闭与资源清理的分离

私有 `ExecutorCancelRequest` 必须来自同一 Store 视图中的原 active Create、
`rollback` 阶段、不可替换的 rollback cause、完整原 receipt prefix 和 revision。
只有尚未 checkpoint Init 的三项公共前缀允许缺少 actor reference；真实客户端
仍须认证原 actor incarnation，不能用响应中的字符串自我认证。
`ExecutorAcquisitionClosedObservation` 仅说明该原 actor 已持久关闭后续获取并
收拢在途 continuation，不包含资源 absent、项目 retired 或引用释放布尔值。
各 receipt 仍由实际 owner 独立清理与观察。已完成 closure 的重读只允许 revision
单调增加且其余原请求完全相同；它不能重新执行未知 effect 或重写原 closure journal。

2026-10-30 私有 dispatcher 普通验证 R2 的取消协议定向普通/race 各 41 PASS；
R3 的 filesystem/provider 全包普通/race 各 370 PASS，相关 vet 和全仓空编译为 0。
R1 的未使用 import 编译失败、R2 的新 fixture 枚举编译失败，以及 R3 的 Executor
fixture 缺少新 resolver 方法的失败均保留原件；这些结果不是完整 dispatcher
或原生 Actor 通过，生产尚未具备完整 owner 时仍拒绝新建及恢复。

私有 dispatcher 的取消边界与清理顺序：Create 回滚先在同 target 锁内持久化 cause 与
started inverses，再向同活 actor 交原 birth、完整 receipt prefix、operation 与 revision。
返回的 acquisition-closed 只封住后续发布，不能替代任何资源 absent/配额 Retire；原 actor
缺失或 prepared source 尚不能关闭时拒绝继续，不能转旧 Snapshot Cancel 或旧 inverse
registry。前三个公共 checkpoint 尚未齐全时，原 daemon 资源仍按其原 owner 清理；第三个
checkpoint 以后包含 newborn 响应丢失窗口，必须由原 actor 确认。

新 profile 的实际依赖顺序先要求 Init producer 关闭 E/C、runtime 投影并回到非 quota
cleanup root 后 sole-wait；之后才处理 Workspace release、Rootfs/Bundle、Overlay、Pin、
namespace closure 结果、Snapshot、Streams/Gate、原 cgroup，I/O lifetime 始终最后释放。
Pin producer 必须先消费全部额外 PID/MNT、process dup 和 IO source FD；后续 namespace
Remove 只读取同一原件已经持久的关闭结果，不重复关闭。这里的 engine 排序不生成任何
内核证明；当前 actor 未实现全部 Finalize/runtime/cleanup 方法，尚不能满足 production
完整 ExecutorActor 接口，公开 admission 不因此开放。旧非 Executor 创建与 LIFO 保持。

进程身份的 action-time 验证在 lifecycle 已持有 Store 事务时执行。它只消费该 daemon
此前创建或完整恢复时登记的原 Init receipt，并向该 receipt 的实际 owner 重新观察；
此路径不得再次打开 Store View。登记冲突比较完整原 receipt 的规范摘要，只忽略单向
Adopted 标记，不能替换 actor profile、scope 或 incarnation。一般 discovery 仍执行完整
持久图 join。原 actor 缺失、已登记 actor 词汇损坏或实际 observation 摘要变化均拒绝，
不回退到旧 process provider。R5 真实递归 Store 锁中断原件保留，修复验收另行记录。

每个新的 Executor 获取阶段在同一个 Store View 读取 pair、原 Create operation/revision、
当前完整 receipt prefix、Sandbox 与永久 lease。它与最初 create binding 和完整已批准
ExecutorBinding 对齐，再把该整体快照交给 effect 前的完整等式校验。Checkpoint 的正常
LastObservation 更新只能由这个新阶段快照吸收；旧快照仍失效。取消、终态、换 Attempt、
换 binding 或 prefix 改变不会通过刷新变成另一份 effect 权限。R6 的四项实际失败来自
旧的缓存 pair，独立保留，不将新回归结果回填到旧运行。

私有 dispatcher R7 `947b7685` 使用 1281 个冻结输入，8 条命令与 SSH driver 均实际
退出 0：stage/identity/fence 定向普通与 race 各 28 PASS，完整 engine 普通与 race
各 295 PASS，affected vet 与全仓空编译成功且空集没有测试体。R6 完整 provider
普通/race 各 197 PASS；其他既有 filesystem/storagequota/slim 结果按各轮原件保留。
R7 的源前后、每条 argv/status/stream hash 均独立核验，audit SHA256
`a058c6475ee1bc2ed84be6b5c7a30d8758ec5490603ac8a85eaf7ab1c55fd6f4`。R5 的进程组
TERM 中断与未知子退出、R6 ordinary/race 各四项阶段快照失败均不重分类为通过。

这批代码接入实际 engine 的 birth-first 分支、完整 Bundle/config 验证、原件选择和
取消/逆序调用契约，并提供只读 ImageResolver 避免专用节点必须构造旧可变 storage
provider。完整 StorageActorClient 尚不满足 Finalize、runtime observation/control、
资源清理和 I/O/Workspace 的全部实际接口；mydockerd 的正式 actor 启动/重连接线也
尚未开放。当前无真实完整 owner 时仍在 admission/recovery 前拒绝；不能把上述注入
provider 普通验证解释成 Executor 公共原生链已可用。测试未启动 native opt-in、
未本地主机 Go、未启动 VM；下一步继续真实 owner/daemon 接线后再独立原生验收。
