# Attempt 墙钟执行预算

状态：指定 revision `db5c7c8` 的三个 prepared-rootfs 正确性场景已 Verified，
见[正式记录](../../integration/rootful/README.md#m5-attempt-wall-time-2026-09-08-正式验收记录)。
不可变策略和 v6 传递之上已接入 PID1 绝对
`CLOCK_BOOTTIME` timer、持久起点、后代终止、唯一 Wait 所有权和实际终态结果；
普通故障/并发测试和独立源码审查已通过；两处临时执行拒绝门现已移除，真实
`LinuxShimLauncher.EnsureInit` 与 shim `runInit` 接通完整策略及 PID1 controller。
本增量已在全新 VM 通过并封存；capability discovery 尚无 wall-time 项，
其余组合和完整 M5 仍未完成。

## 意图与固定语义

`SandboxSpec.Resources.Limits.wall_time_limit_ms` 是可选 int64 毫秒数，范围为
1000–604800000（含两端，即 1 秒至 7 天）。这些数值是准入策略，不是定时精度或
性能测量。省略/nil 保留历史行为；显式 null、零、负数、浮点数、整数溢出、范围外
数值、未知字段、重复键、大小写别名及尾随 JSON 均拒绝。

它属于整个 Container Attempt 的限制，规范来源是 Sandbox，创建 Attempt 时复制
到 immutable resolved limits。它不是调度 request、cgroup 参数或 Executor command
时限。外部 runtime 仍可在 Attempt 内独立实现命令调度、命令取消与日志转写；不能
用外部 HTTP 请求的 context 或 daemon 的存活时间代替 Attempt 的预算。

显式预算必须绑定最终 Process 的 `restricted-v1` 和有效非零 numeric UID/GID。
prepared-rootfs 与 image-backed 两条路径都验证该约束；镜像进程合并后还会再次验证。
不隐式给旧进程加安全策略，不改变 OCI User 的既有拒绝规则。

`internal/walltime.Resolve(N)` 生成完整固定策略：

| 字段 | 固定值或含义 |
| --- | --- |
| `schema_version` | 1 |
| `profile` | `attempt-boottime-v1` |
| `limit_milliseconds` | N |
| `clock` | `boottime` |
| `start_boundary` | `gate_consumed_before_fork` |
| `end_boundary` | `namespace_children_reaped` |
| `expiry_action` | `kill_attempt_descendants` |

完整 policy 的 typed JSON SHA-256 与原 N 同时绑定。每个字段必须存在且非 null，
不能只凭一个 digest 表示正确策略，更不能据此声称计时器已武装或后代已清理。
`ValidatePolicyJSON` 在严格解码前限制输入为 16 KiB。

执行控制器使用 Linux `CLOCK_BOOTTIME`，预算包含系统 suspend 和进程暂停时间；
外部 command deadline 仍属于 Executor。daemon 正常关闭、重开或 transport retry
不会修改原 anchor。它不是硬实时保证：内核调度、冻结和不可中断的内核操作可能
推迟信号执行；到期之后预算仍被消费，不能再授权新的 workload。

## 真实执行与恢复

PID1 在 pivot 前保留原 owner 目录、time namespace nsfs 与 BootID 描述符。
Start gate 消费后先读实际 BOOTTIME，再通过同目录锁内的 `CommitFresh` 持久发布
唯一 `deadline.json`；只有该调用明确返回 created=true 才能继续。合法既有 anchor
只供读取，不能凭相同 t0、两次 Load 或重试操作推断首次启动权。存储失败、关闭
失败和迟到取消均不得返回可用授权。记录绑定完整原 config evidence、owner、
Sandbox/Container/Attempt、固定 policy/hash、BootID 与 time namespace device/inode。

首次 fork 前以 `TFD_TIMER_ABSTIME` 武装一个非周期 BOOTTIME timerfd，所有内部
描述符均 CLOEXEC，独立 eventfd 用于唤醒/关闭监督。实际同 FD 的 gettime 与完整
fdinfo 分别由原时钟域的 before/after 读数包围，校验 remaining 与原绝对 deadline、
CLOCK_BOOTTIME、ABSTIME 与零 interval；不用毫秒容差或将 remaining 当绝对时间。
其格式依据 [Linux 6.8 timerfd](https://github.com/torvalds/linux/blob/v6.8/fs/timerfd.c)。
起点到持久化/武装的时间也
计入 N；若此时已经到期，后续 fork 被拒绝。prefork、初始 helper、ptrace continue、
bootstrap release、最终 exec 校验、detach、诊断排空及 Running 发表均检查同一个
不可清除的 expiry/error latch。执行动作不持有监督锁，timer 可以在动作进行中终止
后代；动作后的检查拒绝迟到成功。timer 线程不调用 Wait，也不杀 PID1 自身。

直接 child 及其收养后代仍只有一个 Wait 所有者。正常路径和 abort 路径均要求
完整 PID namespace 的正面 ECHILD；仅直接 child 的 ECHILD 或退出不够。到期/计时
故障后持续终止后代，清理 Wait 不受执行取消标记阻断。尚未确认全树清空时不能
生成终态证据、封口或重新启动。正面 ECHILD 之后立即固定结束读数，随后 join
监督线程及已注册的时钟读回，再检查 timer/clock/anchor FD 的 Close，之后才排空
stdout/stderr。真实 timer/clock 错误即使与结束并发也保留为 unknown；结束之后才
完成的成功读数不扩展已固定的区间。eventfd Wake 失败时独立内存通知仍使唯一
monitor 转入终止循环，正常结束通知本身不算到期。
日志 drain/fsync 不延长执行预算；原 child exit/signal/OOM 与输出封口规则保持独立。

公开 `Outcome.wall_time` 只有三个真实结果字段：schema_version=1、原
limit_milliseconds、state（not_reached/reached/unknown）。计时或相关关闭失败只能
是 unknown，不能伪装自然完成。timed private terminal v3 另外保存完整 anchor、
结束读数、ChildrenReaped 与 failure/expiry 证据；结果必须精确由该证据派生。
原 child_exit 及其实际退出码不改成虚构 timeout exit code。正常 Wait+双流 drain
完成后先 durable terminal，再进行一次原输出 finalization；seal 失败不重写结果。

恢复旧 terminal 只读验证完整 config/原 anchor/terminal，不重新武装或重新 seal。
anchor 已存在但 terminal 缺失时拒绝第二次执行。live 观测经强 process 身份及实际
BootID/time namespace 前后读回、原配置/anchor 校验；cross-boot 不把旧易失时钟
对象或旧 policy 解释成当前 armed。旧仅有 Part1 policy 的数据也不能臆造执行事实。

## 版本和旧数据

API v1 增加显式可选字段，旧 nil 请求与响应 bytes 不变；旧客户端或旧服务的严格
未知字段拒绝继续有效。Sandbox 的规范请求 fingerprint 包含非 nil 意图。Container
请求 fingerprint 保持原契约：resolved limits 来自父 Sandbox；新增字段进入最终
spec/create binding，不改写原客户端请求。原 operation 重试、旧 Attempt、已发布
bundle/config 不能替换或去掉 N。

FileStore v14 只增加真实 limits 词汇，没有新集合、计时器记录、默认 deadline、
Outcome 占位或虚构时钟证据。v1–v13 严格拒绝新字段（包括 null），连历史 opaque
Sandbox/Container replay 的规范 limits 位置也检查；不会匹配无关 labels。历史
checksum 按原词汇投影验证，迁移保留原 fingerprint、owner、create binding 和
opaque response bytes。v14 中 timed Container replay 必须有有效 restricted process。
损坏或不一致文件拒绝且不重写，旧 Attempt 不被补上预算。

时限结果引入的 FileStore v15 仅增加实际 Outcome.wall_time 词汇，无新占位集合。
当前开发树 v16 另加入 IO policy/intent，保留此处 nil/旧时限结果语义，见 [I/O 限制](io-limits.md)。
v1–v14 的 live pair、opaque pair replay 与 engine observation event 的真实 Outcome
位置拒绝新词（包括 null/alias）。旧 nil outcome、opaque response 原字节、checksum
和 fingerprint 保留；非 nil 结果的 N 必须匹配原 Attempt.Spec。Pending outcome
禁止结果。private observation 仅 timed init 选择 v2，keeper/untimed 仍是 v1。


只有非 nil wall-time 选择 bundle/config v6。它可组合现有 restricted policy、可选
private-devpts、Workspace 与 output quota，完整验证原 security/view/source/owner
绑定再验证 wall-time；配额若存在，仍是独立完整 policy。历史 v1–v5 的所有 bytes、
checksum 和 wrapper evidence 保留；这些旧版本即使遇到新字段 null 也拒绝。
config6 只适用于 init，不适用于 Sandbox keeper。

生产构建顺序是 security → rootfs view → Workspace → output quota → wall-time。
`InitProcessRequest.WallTimeLimitMilliseconds` 经 provider/slim 独立复制到 InitLaunch，
参与 bootstrap evidence 和最终 RuntimeConfig evidence；bundle 的 resolved limits
保存同一值。config6 的 bootstrap codec 已完整支持并验证所有既有组合，实际执行
入口已接通。EnsureInit 在原 launch intent 中持久绑定 N/policy/hash，改变或移除 N
的重试在 host effects 前失败；launcher 不创建或重置 child-owned deadline/spool。
runInit 先验证完整原 config，再以 retained owner FD 和原 config 构造 controller，
将同一 controller 传给既有 logged wrapper。普通测试只注入现有构造/服务边界，
不会启动 PID1、namespace 或 timer；生产路径固定使用真实 factories，不增加
运行时程序或可由调用者选择的后备实现。cgroup provider 只写 CPU/memory/pids，原 effective-limits
receipt 不增加时间执行事实。

## 验证与下一步

普通测试覆盖范围、完整 JSON、pointer clone、两条实际 engine/provider init 路径、
同 operation 重试、旧版本新词汇拒绝、v1–v13 migration、v14 reopen、v6 publication/
reopen/replay/removal、cgroup 写入与 receipt 不变，以及实际 launcher/runInit 的持久策略、controller 传递与早期无副作用拒绝。
bootstrap 测试只运行纯 codec，不启动子进程、ptrace 或安全 syscalls。

v1–v5 bundle/config 共十组固定 byte/hash golden 来自修改前的
`22b7f8b8ca63a21f88e1c661a27bce3d836955c2` Go 编码输出；没有用新实现重算旧期望值。
普通测试包含既有 quota、Workspace 和 legacy 回归。Part2 的确定性注入覆盖实际
clock/timer 参数、完整 readback、partial Close、原 anchor 重试、到期与发表并发、
ECHILD/双流 drain/terminal/一次封口顺序及原配置/时钟域恢复校验。该阶段仅对特权测试做带 tag 空集编译
与静态检查；最终候选另执行了下述一次性 VM 验收。

新增默认关闭的 `TestRootfulM5WallTimeAcceptance`，固定三个串行场景：自然完成、
daemon 实例关闭期间到期回收后代、配额截断与到期回收组合。每个场景另核原 Start
重放、Stopped 重开与清理。三个普通 tagged 夹具验证真实 codec、注入 timerfd 读回
及合成 probe facts；这些普通夹具不运行真实特权体。完整套件已在指定候选的
全新 VM 执行，具体环境、原件和 scope 见
[rootful 套件合同](../../integration/rootful/README.md#m5-attempt-wall-time-套件)。

上述增量已在 `db5c7c8` 的全新一次性 VM 中通过，包含三个终态、Stopped 后
重开与清理；原 R1/R2 失败证据保留。后续仍需 image/Workspace 真实组合、
暂停/跨 boot、真实计时异常、完整 syscall fault 和长期压力的独立验证。
当前不把 fake 时钟、编码测试、仅 policy 的历史数据或已完成的 output quota 验收
冒充 wall-time 的真实执行证据。


本次 Part2 主实现的最终普通检查：`go test -count=1 ./...`、11 个相关包的
`go test -race -count=1`、`go vet ./...`、全仓 `-tags=mydocker_rootful -run '^$'`
空集编译、shim/daemon tagged vet 与 `git diff --check` 均退出 0。
并发 peer 的 timer-read/Finish 和 Wake-failure 两个确定性反例先保存红结果，再修复
为 race 通过；当时 fdinfo/gettime 校验仅由注入测试验证。后续指定候选的 VM
套件已核对实际同域读回，范围以正式记录为准。
原始 argv、stdout/stderr、退出状态和独立文件清单保存在外部
`m5-output/diagnostics/walltime-execution-4isl2ilb`。这些普通检查不是能力发布或
真实 wall-time enforcement 验收，也不替代后续同 revision 的一次性 VM 门。


解除临时拒绝门的独立窄改另有入口回归：三个 actual EnsureInit 组合路径先产生完整
持久 config/launch，再被注入 cgroup 读回边界截停；原 N 重试保持原文件字节及 inode，
改变/移除 N、无 restricted 身份、错误 owner 和取消均在执行副作用前拒绝。
runInit 使用私有依赖注入核对原 config、retained owner FD、同一 controller 交付、
nil controller 分派及关闭错误传播；测试中的 controller 哨兵不代表实际 timer。
七包 ordinary、六包 race、相关 vet、全仓 tagged 空编译及 cmd tagged vet 均退出 0。
本次窄改与移除前文件原件、diff 和原始验证日志独立保存在
`m5-output/diagnostics/walltime-launch-enable-089yfnuq`，没有运行特权体或发布 capability。

## 外部 Executor 的执行边界

PID 1 对外部 Executor 使用同一份 Attempt 起点、策略和绝对 BOOTTIME 计时器。
启动入口校验时限监督与原 InitSpec 的绑定，E fork、初始跟踪、放行 bootstrap、
detach 和就绪，以及 A/C 运行时准入都读取该会话的取消状态。时限撤回后，
已持有的原子进程句柄仍用于实际终止、回收和诊断。

外部 Executor 的子进程由身份已核对的原等待者逐一回收。E 最终被回收后，PID 1
执行非消耗性的 `waitid(P_ALL, WNOWAIT | WNOHANG | WEXITED | __WALL)`。
只有 ECHILD 才记录执行结束并停止计时，随后再排空终态输出和控制/诊断流。启动前的
空进程树检查也使用这一探测。任一未知子进程都会保留计时器和未闭合状态。
若 E 尚未交给 wrapper，启动者仍是唯一的等待所有者。预先失败的 fork 和跟踪
中断须分别核对原进程和文件描述符的实际回收结果。对于已经收养的 E，启动者
中止原 pidfd，核对终态、消费一次 wait，确认 ECHILD 后再排空控制输出。
任意未确认的跟踪、wait 或 Close 均会保留未完成状态。带时限的构造要求请求与
解析后策略一致，启动者必须拿到与同一 Attempt 绑定的监督会话。该组合需要在
有实际 PID 1、E/A/C 和 BOOTTIME 的一次性来宾机中验收。

### 外部 Executor 的公开创建与观察

配置原 storage actor 的专用节点可将 Sandbox 时限复制到不可变的 Attempt 和
出生请求。传输重试保留同一个限额。PID1 使用切换根文件系统前保留的原始时钟
和目录；actor 在控制调用时核对实际 time namespace、timer anchor 和完整配置。
engine 收到响应后，再与持久化 Create 的最终 rootfs、wrapper 摘要、Attempt
及其时限策略比对。缺少或改变计时证据时，调用返回错误。外部镜像的时限到期、
命令树全部回收和最终清理仍需同一冻结候选的原生证据。

外部 OCI Executor 的 Attempt 时限额外保留帧边界 EOF、PID1 实际信号与原 E 唯一 Wait 的分别核对。已有 unknown 终态直接按原始记录读回。详见[外部 Executor 的可选 wall-time](external-executor-runtime-abi.md#storage-actor-与可选的-wall-time)。
