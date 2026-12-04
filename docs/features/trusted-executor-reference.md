# 外部可信 Executor：pipe、PTY 与有界后台参考夹具

本片位于 `integration/testdata/trusted-executor`，是独立、可构建的 Linux 普通 workload
参考程序。它不属于 `cmd/` 的三个 runtime 入口，不导入 `internal/`，不扩展 mydocker v1
或 shim control，不修改固定 `restricted-v1`。测试只运行受信普通进程；受控后代仅用于
失败关闭与回收反例，没有 namespace、mount、cgroup 或 LSM 操作。当前尚无 image-backed 原生组合验收，
不能用于模型生成命令、敌对仓库或多租户执行，也不使 M5 完成。

schema 2 实际支持 `start`、`wait`、`list`、`attach`、`write_stdin`、`close_stdin`、
`resize_pty`、`signal`、`cancel` 和 `clean`。pipe 与 PTY 均执行真实直接子进程；最多一个
前台 command 可与显式后台 command 共存，总 active 数由 `max_active` 限制。后台只是
受信直接子进程的独立生命周期，不授权 double-fork、daemonize 或遗留后代。Signal/Cancel
在直接子进程模式只针对仍持有 pidfd 的子进程。该模式的 command deadline、进程树取消/清理、文件服务、持久恢复
和 E/C 安全域仍未实现或广告。未来 Gateway 的 mydocker 生命周期操作只能使用 `pkg/client`；
本片的测试直接访问独立 Executor 协议，不模拟已经存在的 Gateway 产品。

## 受信运行时的命令级 deadline

固定 OCI 参考应用可以在只读配置中声明 `max_command_deadline_ms`，单位为毫秒。
schema 2 的旧配置缺省值为 0，保留原发现响应、请求和 spool 格式。正整数上限为
3,600,000，仅 `-runtime-abi` 启动模式接受此配置。客户端先在经认证的
`GET /v1/info` 读取上限，再在 Start 的 `start.deadline_ms` 指定 1 到该上限的整数。
省略或 JSON null 表示没有命令时限。旧应用会拒绝新增字段。旧 incarnation 的
请求和 spool 不迁移，外部 Executor ABI、daemon Attempt 状态格式和资源策略沿用原有版本。

E 收到该 command 唯一 runtime Start ACK 后，启动一次相对单调计时器。准备和 Start
RPC 用时在计时区间之外。相同 sequence 与内容逐字节返回原始 Start 响应，不续期；
以相同 sequence 改变期限会冲突。计时器到期与显式 cancel、原始终态观测、session
关闭在同一把应用锁下仲裁。到期只向该 runtime command ID 发一次 typed cancel；
真实的调用可能等待控制通道，deadline 是请求取消的时间边界。每个定期限命令最多持有
一个计时器，command 数、活跃数、mutation 槽位及宿主限额不变。

`wait` 或 `list` 返回 `deadline_ms` 与 `deadline_state`。已调度为 `armed`。
到期后收到 `delivered=true` 回执记为 `expired_delivered`，收到
`delivered=false` 记为 `expired_no_delivery`，回执未知记为 `expired_unknown`
并保留 `deadline_error`。应用随后仍以唯一原 anchor 的 Wait、输出 EOF 和
闭场结果分别发布 exit code 或 signal。自然退出与取消交错时，原 exit code 仍可见。
到期后的额外显式 Cancel 返回 `deadline_cancel_requested`，不消耗新 sequence。
先观察到终态会撤销计时器并记 `terminal_observed`，先丢失观测记 `observation_lost`。

| 事件 | 对 command 和 session 的影响 |
| --- | --- |
| HTTP 断开、WaitMS 到期 | 结束本次观察，既有计时器和 command 继续。 |
| 显式取消本轮命令 | 调用方提交该 CommandID 的 `cancel` mutation；先接纳时记 `command_cancel`，另行查询原始 Wait。一个包含多条命令的“turn”没有自动取消 RPC。 |
| 命令到期 | E 使用原 command ID 请求取消，其他命令和 Attempt 继续运行。 |
| Session 关闭 | 应用收到关闭信号后停止新命令，撤销未触发的计时器并记 `session_close`；按原协议逐项收证后退出 E。 |
| Attempt wall-time | 由独立的 Attempt 级 runtime 策略执行，证据来自 Attempt。 |

这些观测保存在当前 E 的内存和结果原件中。E 崩溃时，未确认的执行与 delivery 保持
unknown。它们不能作为跨进程恢复的信号授权。专用原生入口
`TestNativePublicExecutorCommandDeadline` 使用 `MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=command-deadline`。
它在一个活跃槽中顺序执行两个固定 pipe 子进程，分别检查命令到期的信号和自然退出码 37，
前后核对同一 Running Attempt、原 PID 身份、11 项回执和应用 incarnation，再按公开生命周期
停止并删除。两次 Start 的重放、完整输出和实际 Wait 保存于
`command-deadline-commands.json`，前后 Running 观测保存在独立文件。原生结果待运行。

## 配置与启动

显式构建 testdata（常规 `./...` 会忽略此目录）：

```sh
go test -count=1 ./integration/testdata/trusted-executor
go test -race -count=1 ./integration/testdata/trusted-executor
go vet ./integration/testdata/trusted-executor
CGO_ENABLED=0 go build -trimpath -o /tmp/mydocker-trusted-executor ./integration/testdata/trusted-executor
```

程序只接受 `-config /absolute/private/config.json`，文件必须为普通文件、无 group/other
权限且不超过 64 KiB。示例中的路径、身份和 token 必须由操作者替换：

```json
{
  "schema_version": 2,
  "sandbox_id": "trusted-sandbox",
  "attempt_id": "trusted-attempt",
  "token": "replace-with-a-random-private-32-byte-or-longer-token",
  "spool_root": "/absolute/fresh/executor-spool",
  "spool_limit_bytes": 1048576,
  "max_commands": 16,
  "max_active": 2,
  "max_mutations": 128,
  "base_environment": [],
  "drain_timeout_ms": 2000
}
```

`spool_root` 必须尚不存在，其父目录由可信操作者准备。实例独占创建该 `0700` 目录，
已有目录一律拒绝；每次启动随机生成新的 incarnation，绝不从旧 spool 收养进程。
监听仅绑定 `127.0.0.1:0`，stdout 输出实际 address 与 owner；不输出 token。这里没有
把该 loopback listener 接到 Sandbox 网络 publication。路径配置和 command 都属于可信
输入，cwd/argv 的绝对路径检查不是 filesystem sandbox，spool 与 child 之间也没有 LSM 隔离。

## 协议与重放

所有请求均使用 `Authorization: Bearer <token>`，包括 `GET /v1/info`。
info 返回 schema、完整 owner 与实际操作集合。`POST /v1/control` 接收严格 JSON，
字段名只接受规范的小写 ASCII 字母、数字与下划线，拒绝大小写/Unicode case-fold 别名、
未知或重复字段、尾随数据、超过 64 KiB 的 body 和不属于当前操作的字段。
同时最多接纳 32 个 handler，多余请求在读取 body 前返回背压；这不是 hostile 网络负载防护声明。
协议错误使用 JSON `code`；调用方必须检查它，不能把 HTTP 200 当作操作成功。

schema 2 是独立 fixture 的新版本：旧 schema 1 配置/请求明确拒绝，不原地升级旧 incarnation
或 spool，也不改变 mydocker v1 API。`max_active` 必须为 1–16 且不超过 `max_commands`；
达到 active 限额，或已有前台命令又请求前台命令，会在消耗 CommandID 前返回 busy。任一
unknown command 都会阻止所有新 Start。

每个 control 请求都有 `schema_version: 2`、`owner`（SandboxID、AttemptID、incarnation）、
`action`、`sequence` 和操作需要的 `command_id`。mutation sequence 从 1 全局连续递增，
read sequence 为 0。每次通过验证且被容量门接纳的 mutation 保存 fingerprint 和首个
响应的原始字节，包括 busy、失败启动、输入 backpressure 等拒绝响应。相同 sequence
与 fingerprint 返回原响应；不同内容冲突。容量不足/不连续/非法输入在接纳前拒绝，
不消耗 sequence。没有自动重试或重放历史淘汰。Start、WriteStdin、CloseStdin、Signal 和 ResizePTY 重放不会再次执行副作用；
Clean 与未确认 delivery 的 Cancel 可继续同一个已接纳的幂等 intent，规则如下。

`CommandID` 在真正开始准备前消费。Start 失败、执行完毕或 Clean 后都不能复用；被 busy
拒绝的 Start 没有创建 command。Clean 只删除该 command 的已创建输出文件和目录，
保留 bounded tombstone 与重放历史。它拒绝 running/unknown，检查可观察的原目录与文件
inode，不能用它取消进程。没有面向攻击者的 rename/mount 竞态安全声明。

每个 command 至多接纳一个有效 Clean intent，其 sequence 发布为 `cleanup_sequence`。
首次清理成功返回 `ok` 与 cleaned；若删除因文件替换、权限或目录非空失败，返回
`cleanup_pending`，并以 `cleanup_error` 明确当前错误，绝不声称已清理。此时已完成的
关闭/删除步骤会被记录；仍未删除的对象在每次继续前重新校验身份，foreign 内容从不删除。
调用方修复外部原因后，**重放同一个 sequence/fingerprint** 可继续该 intent；包括成功后，
响应仍逐字节保持首次 `cleanup_pending`，必须另行 List/Wait 查看当前 state 与
`cleanup_error`。同 command 使用新 sequence 的 Clean 返回 `cleanup_replay_required`，
不接纳、不消费 sequence。重复失败/继续均不新增重放记录，因此最后一个保留槽也能承载
任意多次有界单步重试；不存在后台无限重试。关闭实例后，重放只读原响应，不再执行删除。

Start payload 包含 `argv[]`、`working_directory`、`env_set[]`、`env_unset[]` 与
`output_limit_bytes`，并显式选择 `io_mode: pipe|pty` 与 `background`。PTY 必须提供
`rows`/`columns`（1–4096），pipe 拒绝窗口字段。argv[0]/cwd 是绝对规范路径，不拆分或拼接 shell 字符串。环境从
固定 `base_environment` 开始，删除 unset 再替换 set，拒绝重复/冲突名；**绝不继承
Executor 自身环境**。显式 shell 可由调用方以 interpreter 和 `-c` argv 提交。

control 连接取消不会终止已接纳 mutation 或 workload。客户端丢失 Start 响应时可对同一
incarnation/sequence 重试，得到原响应，再 Wait 查询当前状态；首个 Start 响应不会因为
之后完成或 Clean 而变化。旧 incarnation 仅返回 mismatch，不能重发为新实例的 Start。
实例崩溃后的未确认执行/输入是 unknown；本片没有磁盘 command ledger、跨进程终态证明
或 PID 恢复协议。磁盘中留下的 spool 仅用于诊断，不是恢复授权。

## 输入、进程与输出边界

`write_stdin` 每条最多 16 KiB，队列最多 16 条数据，另有最多一条正在写入，以及一个仅供
EOF 使用的额外槽。ACK **只表示
接收到有界队列**，不表示写入 pipe 或 child 消费。FIFO worker 在状态锁外写入，避免
child 等输出与输入线程互相阻塞。backpressure 表示零字节接收；要重新尝试需新 sequence。
pipe 模式的 `close_stdin` 使用专用槽，数据队列已满也能排在已接收数据之后产生真实 pipe EOF，之后的
新 write 被拒绝。它的重放返回原 ACK，不会再次排入 EOF。
queued/written/lost 计数区分排队、实际 write 返回和退出后未写字节；即使 written 也不能
证明 child 已消费。重放容量为每个尚需 pipe EOF 的 CloseStdin、每个 running child 尚未
接纳的 Cancel intent，以及每个未接纳 Clean intent 保留槽位；新 pipe command 预留三槽，
新 PTY command 预留两槽。达到命令/历史硬上限后不接受新工作。

Start 用 clone-time pidfd 保留 direct-child authority，唯一 goroutine 调用 `cmd.Wait`。
若 Start 已成功却缺少 pidfd，只做独占未回收 direct child 的 emergency cleanup，并保留
start_unknown 与占用槽，不将这一执行窗口伪装成确定的未执行失败。
Start ACK 只证明普通 `os/exec.Start` 成功，没有复用生产 shim 的 security exec readback。
退出后关闭输入并等待 pipe stdout/stderr EOF 或 PTY 结束；超过配置 drain 窗口就关闭读端并发布 unknown，
保留 active 容量且拒绝 Clean/所有后续 Start，不把可能保留管道的后代当作已清理。正常 signal
或非零 exit 是原样结果，只有无法取得/解释 Wait 证据才是 unknown。

`signal` 只接受 SIGHUP/SIGINT/SIGTERM，由 direct-child pidfd 投递；重复请求不重发信号。
`cancel` 是同一 direct child 的 SIGKILL intent：`cancel_sequence`、`cancel_delivered` 与
`cancel_error` 分别记录请求、投递和错误，actual Wait 的 exit/signal 独立保存，不能把
每次 SIGKILL 都归因为 cancel。成功投递后拒绝新增 stdin 并关闭本方 input descriptor。
失败返回 `cancel_pending`；同 sequence/fingerprint 可继续，原响应永不改写，List/Wait
展示最新事实。新 sequence 重复该 intent 返回不接纳的 `cancel_replay_required`。
实例关闭后这些重放不产生副作用。没有 PGID kill、数字 PID fallback、OOM 或整树归因。

PTY 通过 `/dev/ptmx` 创建 master，并用 `TIOCGPTPEER` 获得精确 slave，验证 slave
属于 devpts；没有在宿主执行 mount。parent master/input/drain 保持 O_NONBLOCK，
借用 syscall descriptor 不调用会清除该标志的 File.Fd；各副本使用 Go runtime poller，
因此 Close 可中断等待读写，不能把一个阻塞 syscall 当作已完成的 timeout。继承给 child
的 slave 保持 blocking。子进程建立新 session 与 controlling terminal，
三个 stdio 都接 slave；仅一个 `pty` channel 保存从 master 观察的合并字节，不能再拆分
stdout/stderr，也不声称绕过 terminal line discipline。窗口变更读回 kernel geometry，
不表示 child 已处理 SIGWINCH。master 的 EIO 只有在直接子进程 Wait 已返回后才作为
terminal EOF；此前继续有界轮询，以允许仍运行的 child 关闭后重开 slave。

PTY **不支持 pipe 式输入半关闭**，`close_stdin` 明确返回 `unsupported_mode`，info 也只
把该操作列为 pipe 模式能力。调用方可经 WriteStdin 发送 terminal 控制字节，但 VEOF 的
意义依赖 ICANON 和当前输入位置；raw 模式的 Ctrl-D 只是字节，不能当作 EOF 证明。
关闭 master 会影响终端双方，也不能代替半关闭。该限制仍是完整 M5 PTY EOF 契约的待办。
参见 [Linux termios 语义](https://man7.org/linux/man-pages/man3/termios.3.html)。

stdout/stderr 各有 sequence，两个 drain goroutine 进入同一 append 锁的顺序构成全局
观测 cursor，不宣称是两个 Unix pipe 的因果顺序。frame 为 checksum JSONL，bytes 使用
JSON base64 编码；owner、command、cursor、channel、sequence 与 payload 一起校验。
Attach 按 `after` 与 1–64 的 limit 分页，返回 next cursor 和 has_more，逐帧校验后返回。
超过 retained cursor 返回明确 resume_gap；Clean 后返回 gone。

配额按实际 JSON/base64/newline 文件字节计量，同时有 command budget 和整个实例所有
未 Clean 输出的总 budget。这是独立 command spool，不能冒充 mydocker Attempt 输出
配额。只保留一个有序前缀；超限后仍持续排空并累计各路 observed/retained/dropped bytes，
永不静默摘要。EOF、truncated、output_error、Wait 事实分别报告。Wait、双路 EOF、文件
Sync 均完成且没有截断/存储错误时 output_complete 才为 true；RawSHA256 是当次完成时
保留 JSONL 字节的摘要，不是不可变或跨重启 footer。零输出有空 cursor、零计数和空文件
SHA256。存储失败不冒充配额截断。

SIGINT/SIGTERM 关闭 HTTP 服务并在一个总 deadline 内通过仍持有的 pidfd 终止、等待
整个 admitted registry 中已知的所有 direct children，保留
所有 spool。**它不提供 command 树取消**；受信 command 必须自行回收后代。可以运行保持在其
直接子进程内的受信后台服务，不能把会 daemonize、逃离或遗留后代的服务纳入支持范围。未知管道/进程结果以错误退出，不能据此宣称全树清空。

## 当前验证与后续依赖

外部 Executor 的镜像配置可显式设置 `"listen_address":"0.0.0.0:8765"`，
使服务监听 Sandbox 自身网络命名空间中的 TCP 8765。验收客户端使用 M4C 在
来宾机上配置的私有端口映射。此地址只用于 runtime ABI 模式。省略时，
两种启动模式都使用 `127.0.0.1:0`。运行时核对完整镜像配置摘要和输出配额并
确认后，服务才开始处理 HTTP 请求；认证仍由应用执行。

专用来宾验收 `TestNativePublicExecutorBridgeControl` 在同一台 VM 内仅配置
`198.18.64.1:28080` 到该 Sandbox TCP 8765 的 control 映射。客户端从公开
Attempt stdout 取得就绪进程的身份，从来宾机的本地端口用原 token 请求 `GET /v1/info`，
并核对响应来自同一应用 incarnation。运行中读取原地址分配、veth、bridge attachment、
namespace 配置和防火墙的五份收据。来宾机只授权这个映射，preview 和 egress 清单为空；
防火墙的只读核验比对内核已安装的规则与这份意图。Sandbox 删除后核对地址与端口释放、
原 veth 和两张 nftables 表消失，同时确认 operator bridge 保留原身份。
该用例的实际运行结果以独立来宾归档为准。

使用 `-runtime-abi` 的固定 OCI 样例在只读配置中指定
`spool_root=/run/mydocker-executor/spool/application`。受信应用在建目录前校验这个
精确位置和父目录的租约身份，再以 0700 独占创建 `application`。结束后，actor
等待原运行实例关闭，并核对原 source 与有界文件图后清理。流验收从同一目录的
`<command>/output.jsonl` 读取实际文件，与客户端获得的记录逐帧比对。

普通测试使用当前 test executable 的显式 child 模式，覆盖真实二进制输入/输出、EOF、
exit 23、零输出、顺序执行、busy、HTTP 认证/严格 JSON、响应丢失与并发重放、环境与 cwd、
全局/单 command 配额、无消费者洪泛排空、stdin backpressure、pidfd shutdown、存储失败、
损坏帧及 foreign/replaced 文件保留，还验证满数据队列的最后 EOF 槽、最后 Clean 槽的
重复故障/部分清理继续、重放响应不变、关闭后零清理副作用，以及 JSON 字段别名拒绝。schema 2 增加真实 controlling PTY、raw
字节输入与合并输出、窗口 readback、PTY 半关闭拒绝、后台与前台共存、active 限额、
直接子进程 signal/cancel、取消 delivery 故障继续、cancel/自然退出竞态和全部后台关闭。补充回归验证resize前后
parent FD 仍可poll、slave保留时Close唤醒真实EAGAIN读写等待；独立普通helper作为subreaper，
验证parent已退出但真实后代保留slave时，drain有界返回unknown、Clean/新Start拒绝，
随后测试显式释放并实际Wait回收后代。该测试的subreaper不在生产fixture中启用。
它们是 correctness 证据，没有性能指标或原生组合结论。

下一片需要独立 Executor policy 与可信入口 admission；当前 restricted-v1 不允许
pidfd_send_signal，不能直接把本程序放入该 profile 后声称上述功能可用。E/C LSM 双域、
命令树归属/取消、image-backed PTY/control 认证、Executor crash 矩阵与 Workspace/I/O/
disk quota 组合仍须分别实现和验收。生产 runtime 与外部 command schema 继续分离。

## 显式 anchor 参考测试

Linux/amd64 的 `TestCommandAnchorReference` 是独立、默认跳过的普通子进程参考调用；
它的测试代码调用 `internal/isolation.CommandAnchor`，不改生产 fixture 的 imports、
启动参数、schema、Wait 或 signal 行为。显式命令为：

```sh
MYDOCKER_COMMAND_ANCHOR_REFERENCE=1 go test -count=1 -run '^TestCommandAnchorReference$' ./integration/testdata/trusted-executor
```

测试仅运行编译进 test executable 的受信、无后代 helper，用 `setsid` 建立自己的
普通 session/PGID，以 clone-time pidfd 捕获原身份。在 gate 释放前 fsync 原身份诊断
记录，helper 接收一字节后 exit 23；测试两次通过 `WNOWAIT` 观察同一结果，确认
retirement 拒绝时原 zombie 仍存在，然后最后 P_PIDFD reap/close，核对 ECHILD/EBADF。
成功 adopt 后绝不调用 `cmd.Wait`；只有未转移 ownership 的捕获失败清理使用它。
测试超时不当作 exit，清理只面向仍持有的原直接子进程。

没有 namespace/mount/cgroup/LSM/seccomp 变更，也不是 stress 或原生安全验收。
无后代 helper 的已知行为不能推广到任意 command。可序列化 identity 不支持恢复；
生产 trusted bootstrap 与闭合引用域仍需完整前置，见
[anchor 原语边界](executor-security.md#原-direct-child-anchor-的观察与最后回收)。

## 暂停分页、断开重连与显式取消

普通 Linux 用例 `TestHTTPPausedConsumerReattachesAfterBoundedFlood` 通过实际 TCP 上的
已认证 `/v1/control` 调用 reference E。客户读取一个 `ready\n` frame 后关闭空闲连接，
记住已收到的 cursor。子进程收到一个 stdin 字节才开始输出，分别向 stdout、stderr
写入固定的 1 MiB 二进制数据，随后等待输入。此间消费者暂停 attach，命令继续被排空。
另一个 HTTP transport 在看到完整 observed bytes 和截断后发送并重放同一显式 Cancel，
核对直接子进程的实际 SIGKILL、两个输出 EOF，以及相同的 Cancel 回执。

重连后从已确认的 cursor 每次读取一个 frame，逐字节核对保留的前缀、frame 摘要、
顺序、最终 cursor 和 retained/dropped 守恒。实际编码 spool 受 16 KiB 上限约束；
超出 retained cursor 的请求须返回 `resume_gap`，最后 Clean 释放命令目录。暂停与恢复
由输入与输出的可观察状态控制。本用例不测 RSS 或套接字吞吐，作用域是同一存活
reference E 的固定直接子进程。当前 `pkg/client` 提供 Container Logs/Wait/Kill 等接口，
外部 reference E 的命令 attach、stdin、Cancel 与 PTY 使用独立协议。

```bash
go test -count=1 -run '^TestHTTPPausedConsumerReattachesAfterBoundedFlood$' ./integration/testdata/trusted-executor
go test -race -count=1 -run '^TestHTTPPausedConsumerReattachesAfterBoundedFlood$' ./integration/testdata/trusted-executor
```
