# Coding Agent 工作负载与执行契约

## 状态

**Proposed；调研快照日期为 2026-09-03。** 本文从 Codex、Claude Code、Gemini CLI、
OpenHands 与 E2B 的公开一手资料反推 Coding Agent 工作负载对节点执行面的要求，再将
这些要求映射到 mydocker 2.0。本文不表示相关 API、进程或安全能力已经实现，也不构成
对任一产品协议的兼容性承诺。

当前事实仍以仓库状态为准：M3 在精简 provider 范围内为 `Verified`；M4A/M4B 只在
commit `1531ed4d130803e7fb08240ad3eb4e00da51f1ce` 的一次性 KVM 正确性范围内为
`Verified`，不是 `Measured`；M4C 在 `3dabc37` 通过正式 rootful/evaluation
验收。M5 的 restricted-v1 固定安全增量、private-devpts 与原始日志完成增量已分别
在指定 revision 通过套件并封存，见 [正式验收记录](../../integration/rootful/README.md)。
冻结运行时 `3aaf77d7` 已通过专用节点 M5 验收，覆盖受信 Executor 执行不受信命令时的隔离、Workspace、命令流、故障恢复与长期压力。M6 尚未开始。[同版能力与验收范围](../m5-final-3aaf77d.md)

## 1. 目的与术语

Coding Agent 不只需要“启动一个容器并等待退出”。一次开发任务通常在同一工作区内
连续执行搜索、编译、测试、包管理、Git、交互式工具和后台开发服务器；客户端还可能
断线、恢复或取消某一次工具调用。因此，本文要回答三个问题：

1. 哪些事实必须由 mydocker 可靠提供和强制执行；
2. 哪些 Agent 语义应留在独立中间层，避免污染通用容器执行引擎；
3. 如何在不破坏当前 `Sandbox`/`Container Attempt` 不变量的前提下分阶段接入。

本文使用以下术语，避免与未来集群组件混淆：

- **Coding Agent**：应用层推理循环，负责计划、工具选择和结果解释。
- **Agent Runtime Gateway**：拟议的 Agent 与执行基础设施中间层。它管理会话、命令、
  工作区、策略和 observation；它不是 `mydockerd` 的 package 或新 runtime 二进制。
- **Sandbox Executor**：由 Gateway 随外部构建的 OCI 镜像带入 Sandbox 的普通 workload
  进程，提供 command/PTY/file 等协议。它不是 `mydocker-shim`，也不成为生命周期权威。
- **`mydocker-agent`**：路线图中未来 mycluster 的节点 agent。该名称只用于集群组件，
  不指 Coding Agent 或 Agent Runtime Gateway。

## 2. 上层工作负载证据

下表只总结与节点执行契约有关的公开行为；具体版本会变化，所以设计依赖共同模式，
而不绑定某个产品的私有协议。

| 系统 | 一手资料中可观察的执行模型 | 对底层的稳定启示 |
| --- | --- | --- |
| Codex | command 接受 argv、cwd、timeout；显式 process handle 支持 PTY、stdin、resize、kill 和增量 stdout/stderr；本地执行有 workspace 与网络约束 | 命令身份、双 I/O 模式、取消和流式结果必须是一等契约，网络默认值不能靠 shell 约定 |
| Claude Code | Bash 及其子进程受文件系统/网络 sandbox 约束；工作目录和临时目录具有明确写边界，超出 sandbox 需要独立权限决策 | 权限决策与内核强制执行要分层；所有后代必须继承同一执行边界 |
| Gemini CLI | shell 返回 stdout、stderr、exit code 与后台 PID，交互模式使用 PTY；容器模式围绕项目工作区和可选镜像运行 | 同一任务需要前台、后台和交互进程，工作区不能等同于临时 rootfs |
| OpenHands | Sandbox 内运行 Action Executor；后端以 Action/Observation 协议驱动 shell、文件与其他工具，并在送给 Agent 前格式化结果 | Agent 语义适配和 observation 投影属于中间层，容器引擎不应理解 prompt 或工具 schema |
| E2B | Sandbox 内的 `envd` 提供 process start/list/connect、stdout/stderr、stdin、signal、PTY、文件操作/watch/transfer；节点层另管隔离、网络与 snapshot | 长期 Sandbox 加内置 executor 是成熟的分层方式；控制协议与内核生命周期应保持独立 |

这些系统共同表现出以下工作负载特征：

- 一个 Agent task 通常对应一个较长寿命的隔离工作区，而不是一条 shell 命令；
- 同一工作区内会出现多条顺序命令、后台服务以及偶发的交互式进程；
- pipe 模式需要区分 stdout/stderr，PTY 模式需要输入、窗口尺寸和信号；
- transport timeout、命令 deadline、无输出提示、Agent turn 取消和 Sandbox TTL 是不同
  事件，不能折叠成一个 `timeout`；
- 输出可能包含任意字节、ANSI 控制序列、重复进度和极大日志；Agent 需要精简
  observation，但审计和诊断仍需要可定位的原始证据；
- 工作区文件和后台进程可能跨多次工具调用继续存在；对话恢复不自动等于进程或内存
  恢复；
- 模型生成的命令与仓库内容都可能不可信，网络、secret、宿主文件和 Unix socket 是
  独立攻击面；
- 本地开发服务器需要受控端口访问，而控制通道不能因此变成公开入口。

## 3. 三层职责边界

```mermaid
flowchart LR
    Agent[Coding Agent<br/>计划 / 工具选择 / 解释] --> Gateway[Agent Runtime Gateway<br/>会话 / 命令 / 策略 / observation]
    Gateway -->|版本化 pkg/client API| Daemon[mydockerd<br/>节点生命周期权威]
    Daemon --> Shim[mydocker-shim<br/>Attempt PID 1 / 进程树]
    Shim --> Executor[Sandbox Executor<br/>一个长期 workload]
    Gateway <-->|认证的控制通道| Executor
    Executor --> Commands[命令 / PTY / 文件操作 / 后台服务]
    Gateway --> Evidence[(原始输出引用 / artifact / diff)]
    Gateway --> Compact[降噪后的 Agent Observation]
```

### Coding Agent

Coding Agent 拥有目标、计划、工具调用、审批请求、失败解释和是否重试。它只消费有界、
结构化 observation，不持有容器 PID、mount、cgroup 或 daemon 状态。

### Agent Runtime Gateway

Gateway 拥有应用语义：

- `AgentSession`、`CommandID` 与上层 turn/tool-call 的映射；
- Git clone/checkout/worktree、setup、依赖缓存和 artifact/diff 索引；
- shell 字符串或产品工具 schema 到结构化 command request 的翻译；
- command queue、后台任务、PTY、stdin/resize、deadline 和重试策略；
- approval、域名/HTTP 方法策略、secret 选择、凭证代理和输出脱敏；
- ANSI/progress 折叠、重复行合并、head/tail 预览、结构化测试摘要与 token budget；
- Agent 事件历史、checkpoint 与 UI/WebSocket 协议。

Gateway 只能经版本化 `pkg/client` 操作 mydocker 资源，不能读取或修改 mydocker 私有
状态、宿主 PID、cgroup、mount、network namespace 或 shim artifact。

### mydocker

mydocker 拥有可验证的节点事实和内核机制：

- Sandbox/Attempt 生命周期、operation 幂等、持久恢复和逆序回滚；
- image-to-process、namespace、mount、cgroup v2、网络 attachment 与安全 profile；
- Attempt 根进程和整棵后代进程树的监督、信号、退出、OOM 与资源使用事实；
- Attempt 根进程 stdout/stderr 的顺序、cursor、EOF/gap/truncation 事实和有界 spool；
- workspace、端口或 policy 等底层资源的 owner receipt 和强制执行。

mydocker 不理解 prompt、token、turn、Git branch、测试框架、日志“重要性”、域名审批或
secret 名称。首版中的 command-level raw stream/terminal result 由受信 Executor/Gateway
协议持有；mydocker 只对整个 Attempt 的 stream/outcome 权威。只有未来引入 native
`ExecSession` 后，命令级 stream 和 outcome 才能成为 mydocker 事实。语义摘要不能替代
任一层的原始证据。

## 4. 首选接入模型

### 一个长期 Executor 对应一个 active Attempt

首版应让 Sandbox Executor 成为该 Agent session 唯一的长期 workload：

```text
Gateway: CreateSandbox
-> CreateContainer(executor image digest, structured ProcessSpec)
-> StartContainer
-> wait for executor readiness
-> submit many Command requests to executor
-> collect raw command frames and structured results
-> Kill/DeleteContainer when the session ends
-> Stop/DeleteSandbox after artifacts are exported
```

Executor 在同一个 Attempt cgroup 和 namespace 边界内 fork 子进程。它可以保持 shell 状态、
后台 dev server 和文件 watcher；mydocker 仍只监督一个 immutable Attempt 及其完整后代树。
这保留了当前 D3“每个 Ready Sandbox 最多一个 active Attempt”的不变量，也不要求
`mydockerd` 理解每一种 Agent 工具。

Gateway 与 Executor 的控制通道必须经过身份验证并与精确 Sandbox/Attempt 绑定。M4C
候选实现提供与 preview 分离、仅从 host-local OUTPUT 转发的 owner-bound control
publication 原语，但不实现应用层认证或 Executor 协议；Gateway 仍须在其上建立认证通道。
control 不能通过公开 wildcard proxy 暴露。另一种未来选择是通用的 runtime-native exec 通道，但它
必须作为独立设计引入，不能让 Gateway 直接连接 `mydocker-shim` 的私有协议。

### 为什么不把每条命令映射为 Attempt

“一条命令一个 Attempt”可作为非交互、无后台任务的临时适配，但不能作为完整模型：

- 每个 M4B Attempt 拥有自己的 writable snapshot；删除后无法自然保留 shell/文件状态；
- 当前只允许一个 active Attempt，后台 dev server 会阻塞下一条命令；
- 每条命令都会重复 Container create/start/cleanup 路径；
- transport retry、命令 retry 和 workload retry 容易混淆；
- 命令级输出与 Attempt 级 exit/OOM 不能可靠等同。

长期若需要 runtime-native 的逐命令审计、资源限制、OOM 归因或恢复，可在 M5 后另行设计
`ExecSession`。其身份、状态、stream 和 cleanup 必须显式持久化；不得通过裸 PID 或
静默放宽多活 Attempt 不变量实现。

## 5. Gateway/Executor 最小契约

以下是中间层协议的概念模型，不是现有 mydocker v1 API：

```text
CommandRequest {
  command_id
  argv[] XOR shell { path, script }
  cwd
  env_set[]
  env_unset[]
  io_mode = pipe | pty
  pty_rows / pty_cols
  deadline
  background
}

StreamFrame {
  command_id
  sequence
  channel = stdout | stderr | pty
  payload_bytes
  eof
}

CommandResult {
  command_id
  exit_code | signal
  timed_out
  canceled
  oom_killed
  sandbox_denied
  output_complete
  final_sequence
}
```

最低操作集合是 `Start`、`Attach(from_sequence)`、`Wait`、`List`、`WriteStdin`、
`CloseStdin`、`ResizePTY`、`Signal`、`Cancel` 和 `Clean`。每个 mutation 都要有稳定请求
身份和 retry 语义；同一个 `CommandID` 使用不同 fingerprint 必须冲突。显式 shell
script 由 Gateway/Executor 选择固定 interpreter 并转换成 argv；mydocker 不负责把 shell
字符串拆开再拼回。

必须明确四类终止边界：

- **transport timeout/disconnect**：客户端没有收到响应，不自动说明命令已停止；
- **command deadline**：Executor 依据命令策略终止精确进程树；
- **turn interrupt**：Gateway 决定只取消当前 command、保留后台命令，或结束 session；
- **Sandbox TTL/session close**：Gateway 请求 mydocker 回收整个 Attempt/Sandbox。

## 6. mydocker 底层需求

优先级表示对 Agent workload 的必要性，不改变当前路线图顺序。所有项目在实现和验收前
均为 Proposed。

| ID | 优先级 | mydocker 需要提供或保证 | 归属建议 |
| --- | --- | --- | --- |
| AR-01 | P0 | 可查询的 capability/version，Gateway 不靠探测猜测 stream、PTY、network 或 workspace 能力 | M5 API |
| AR-02 | P0 | Attempt 根进程及所有后代始终位于同一 owner-bound cgroup；Kill/Delete 收敛整棵树，后台子进程不能逃逸 | M5 supervision/security |
| AR-03 | P0 | Attempt stdout/stderr 原始字节带 per-stream sequence 与全局观测 cursor，支持从 cursor 重连；EOF 必须在最后一帧之后，gap/corruption 显式失败 | M5 stream |
| AR-04 | P0 | Attempt output 使用有界 spool、总量 quota 与明确 backpressure/drop 规则；达到上限返回 truncation/dropped-byte 事实，绝不静默摘要 | M5 stream/reliability |
| AR-05 | P0 | Sandbox/Attempt durable wait/watch 与取消竞态语义；HTTP 断线不等于 workload cancel，终态可在 daemon 重启后再次查询 | M5 API/recovery |
| AR-06 | P0 | pipe 与 PTY 所需的内核/mount 条件，包括受控 `devpts`、窗口 resize、stdin EOF 和 signal；若由 Executor 实现，mydocker 仍要允许并隔离这些原语 | M5 execution profile |
| AR-07 | P0 | 明确的 hostile-code profile：非 root UID/GID、capability drop/bounding、`no_new_privs`、seccomp/LSM、受控 `/proc`/`/dev`/mount 和禁止宿主 Unix socket | M5 security gate |
| AR-08 | P0 | CPU/memory/pids 之外补齐 wall-time、FD、disk/inode、I/O 和 output-spool 的限制/观测；request 与 limit 继续分开 | M5/M6 |
| AR-09 | P1 | 显式 Workspace 资源或 mount contract：单一受控 RW 根、声明式 RO 输入、tmpfs/cache、quota、原子写及路径逃逸防护 | M5 filesystem |
| AR-10 | P1 | Workspace 跨 Attempt 保留时使用新的 owner-bound 资源；不得复用或转让旧 Attempt 的 upper/work 目录 | M5 lifecycle/filesystem |
| AR-11 | P1 | M4C 的 Sandbox 网络提供 owner-bound control endpoint、显式 preview port、默认拒绝的 egress attachment，并拒绝 host-network 模式 | M4C |
| AR-12 | P1 | 网络策略在 L3/L4 层阻止绕过 Gateway proxy，并拒绝 loopback/link-local/private/metadata 等未授权目标；域名/L7 决策留给 Gateway | M4C/M5 security |
| AR-13 | P1 | 初始 Agent profile 不把 plaintext secret 交给 workload，优先使用短期 identity 或 Gateway egress proxy marker；未来 process-scoped 交付必须另行定义持久日志与 byte-exact 的冲突 | M5 security |
| AR-14 | P2 | filesystem-only checkpoint/clone 使用不可变引用和明确 crash-consistency；没有内存快照时不得称为“保内存 pause/resume” | 2.0 后续候选 |
| AR-15 | P2 | runtime-native `ExecSession` 仅在长期 Executor 方案经度量后再决定；若实现，必须有持久身份、幂等操作、重连与资源清理 | 2.0 后续候选 |

### 流与日志

底层的目标不是“永不丢字节”这一不可界定承诺，而是：在已声明 quota 内保持 byte-exact
和顺序可重放；超过 quota 或 retention window 时，以可机器识别的 gap/truncation、已保留
范围和计数结束，不能把缺失伪装成空输出。

首版中 mydocker 保存 Attempt raw stream，Executor/Gateway 保存每条 command 的 raw stream；
两者都必须先形成可定位的原始引用，再由 Gateway 派生 observation：

```text
RawOutputRef = immutable identity + cursor range + digest
AgentObservation = preview + omitted-byte/count facts + RawOutputRef
```

当前已有 Attempt 级的独立 raw output completion 查询：Gateway 先确认
`logs.completion` revision `1`，再调用
`GET /v1/containers/{container_id}/logs/completion?attempt_id={attempt_id}` 或
`pkg/client.GetLogCompletion`。响应 `unsealed` 不带完成证明；`complete` 的 completion 对象
显式包含 `final_cursor`、`stdout_sequence`、`stderr_sequence`、`stdout_bytes`、`stderr_bytes`。
sequence 是各路帧数，bytes 是原始 payload 字节数；零输出是空 cursor 与四个零计数。
这些事实来自 owner/config/terminal 绑定的 schema 2 footer，查询完整扫描并同步现有只读
log 和其私有目录后才返回证明，不注册 owner、创建 artifact、改写字节或创建 operation。
原 schema 1 数据帧与分页 cursor 不变；旧 reader 遇到新 footer 明确拒绝。

封口要求本次真实 child Wait、双路 drain 与退出结果验证成功，先持久 terminal、再结束
seal 尝试、最后发布 terminal。历史 terminal、nil sealer 与失败启动不会补推 seal；Seal
错误也不等于永久 unsealed，完整 footer 可在后续查询中重新确认 durability。独立封口失败
目前只是 live wrapper 诊断，Delete 的 SIGKILL 可能使其丢失。完整协议与故障边界见
[Attempt raw output completion](daemon-recovery-observability-api.md#attempt-raw-output-completion)。
这一接线已在 `72221d97` 的独立 KVM 通过四个真实场景和严格证据门，见
[日志完成验收记录](../../integration/rootful/README.md#m5-log-completion-2026-09-08-正式验收记录)。

该查询与 `WaitContainer`、exit 成败、pipe EOF、分页 `has_more=false` 分别独立。
长期 Executor 中某条 command 结束，不会封口整个 Attempt；command stream 的完成、输入、
重连和 raw reference 仍由 Executor/Gateway 的独立协议承担。Attempt footer 也不提供实时
watch、PTY、总量 quota、retention 或 dropped-byte 事实。

ANSI 清理、进度条折叠、重复行合并、测试摘要、secret redaction 和 LLM 总结只作用于
`AgentObservation`。它们不得改写 mydocker 的 raw frames 或 terminal outcome。这样才能
同时减少上下文噪音，并保留复盘、审计与错误诊断能力。

建议 Gateway 先实现确定性的 observation pipeline，再考虑可选 LLM 摘要：

```text
ordered raw frames
-> channel-aware byte decoding（原始 bytes 另存）
-> terminal control/ANSI normalization
-> carriage-return progress collapse
-> repeated-line run-length encoding
-> known compiler/test diagnostic extraction
-> token-budgeted head + salient diagnostics + tail
-> attach omission counts, terminal result, RawOutputRef and digest
```

派生结果至少包含 command identity、pipe/PTY mode、exit/signal/OOM/deadline/cancel、保留
与省略的 bytes/lines、是否 clipped、raw digest 和可授权下载的 `RawOutputRef`。清洗器
失败时应返回有界 raw preview 和明确降级原因，不能返回空 observation。可选 LLM 摘要
只能消费该确定性结果，并保留它引用的原始范围；它不能成为唯一错误证据。

长期 Executor 方案只能对整个 Attempt 的 cgroup OOM 提供 mydocker 权威归因。若
Executor 在同一 Attempt 内同时运行多条命令，某条命令的独立 CPU/memory limit、OOM
归因和强制 cleanup 仍是中间层的受限能力。只有设计 owner-bound command 子 cgroup 或
runtime-native `ExecSession` 后，才能对命令级资源事实作同等强度的声明；不得从一个
Attempt 的 `memory.events` 猜测是哪条并发命令导致 OOM。

### Workspace 与文件

当前 M4B per-Attempt snapshot 可以承载单个长期 Executor session 的临时可写 rootfs，
但不能被描述为可跨 Attempt 的持久工作区。完整设计需要区分：

- immutable image rootfs；
- Attempt-owned writable layer；
- Sandbox/session-owned Workspace；
- 可丢弃 cache/tmpfs；
- 只读输入与可下载 artifact；
- secret delivery，且它不属于上述任何可 snapshot 数据。

公共 API 只能引用 opaque Workspace/volume identity，不能接收任意宿主路径。文件 API
最好由 Sandbox Executor 在 workspace root 内提供；mydocker 负责 mount、quota、owner
receipt 和 teardown。路径实现需防止 symlink、bind mount、rename 和并发检查窗口逃逸，
不能只做字符串前缀判断。

Workspace 的持久源后端管理独立状态、RO/RW 租约、失败创建回滚和 ext4 源身份。[Workspace 后端契约](image-filesystem.md#m5-workspace-的持久源后端)

`ba232f64` 通过公开 API 验证了 RW/RO 挂载、跨 Attempt 保留和删除。`bac6377c` 单独验证了稳定 Workspace 配额源在 daemon 重开后可核验并退役。带外部 OCI Executor 的挂载和恢复按各自候选记录。[挂载验收](../../integration/rootful/README.md#m5-workspace-attachment-2026-09-08-正式验收记录) · [本轮验收](../m5-reacceptance-20261023.md#2026-12-01-验收)

### 网络、端口与 secret

Gateway 决定“这个 Agent task 被允许访问哪些服务”，mydocker 强制执行可表达的节点
策略。推荐的数据路径是：

```text
Sandbox process
-> mydocker L3/L4 egress attachment（只允许受管 proxy/DNS 等必要目标）
-> Gateway egress proxy（域名、HTTP 方法、credential marker/header transform）
-> approved destination
```

域名模式、审批 UX、HTTP header 注入和 secret vault 不属于内核 runtime。M4C 候选实现
以精确 IPv4/protocol/port allowlist 和默认拒绝阻止未授权 L3/L4 egress，并拒绝 host-network
模式；禁止宿主 Unix socket、限制 mount/device 与隔离不受管接口仍属于 M5 安全 profile，
不能由 IP firewall 推断。preview port 必须显式 publish；protocol/auth/TTL/readiness 与
应用层 revoke 由 Gateway/proxy 持有，并与 Executor control 使用不同授权面。

模型生成代码和未知依赖不得直接获得长期云凭证。优先使用短期 workload identity 或
出站 proxy 中的 marker 替换；若未来将值注入进程，必须限制可见范围、清理 `/proc`
横向读取路径，并先选择下面明确的 evidence/脱敏策略，不能同时作出互相矛盾的保证。

如果进程可以读取并打印 plaintext secret，就无法同时保证“原始输出 byte-exact 持久化”
与“secret 绝不落入日志”。因此初始 Agent profile 应禁止 plaintext secret 进入 Sandbox；
只有 marker/短期 identity 进入，真实值在受管 egress proxy 内完成代换。未来若增加进程级
secret，必须选择并显式标记 encrypted restricted evidence 或 pre-persistence redaction，
后者不能再称为原始 byte-exact stream。

Sandbox Executor 本身属于受信基础设施代码，Executor 生成的 command child 属于不可信
workload。安全 profile 需要让 child 无法 ptrace/signal Executor、读取其环境或访问控制
socket；否则 Executor 不能作为 secret 或 policy 边界。E2B 的公开架构使用 Firecracker
microVM，而 mydocker 2.0 当前是 rootful namespace/container 边界，两者不能宣称同等
hostile multi-tenant 隔离强度。

M5 按专用节点验收。管理员控制内核、运行时程序和 Executor catalog，在节点上独占保留执行身份池；仓库内容及其启动的命令和后代按不受信代码处理。本版在该部署条件下实测了进程权限、Workspace 与配额、控制通道、资源退役及故障恢复。[本轮验收](../m5-final-3aaf77d.md) · [身份池与准入](executor-security.md#executor-admission-identity-and-filestore-v17-development)

## 7. 当前实现差距

公开 OCI 验收已在 `77508f12` 上通过固定可信 Executor 的创建、启动、就绪日志、
停止、等待和清理。随后候选 `3302a04e` 的退出码为 0，删除阶段的原 PID1 身份
核验失败。修复后的 `4bc3e36c` 再次完成全流程并确认全部 11 项原资源缺席。
`e4971b87` 上，同一可信 Executor 已验证前台 PTY、后台 pipe、命令时限、按游标重连及八轮慢消费者；`06d4272b` 上，两个独立 Attempt 先后以读写、只读模式访问同一配额 Workspace。daemon 的 `sandbox.wait` 通过原创建 operation ID 绑定 Sandbox。命令级输入、调整窗口和取消由 Executor 协议处理。
[公开 OCI 验收记录](../m5-reacceptance-20261023.md#2026-12-01-验收)

下表记录 10 月重建时的能力差距。外部可信 Executor 后续接线和固定夹具的协议
见[运行时 ABI](external-executor-runtime-abi.md)与[参考实现](trusted-executor-reference.md)。
通用运行时 API 管理 Sandbox、Container、Attempt 和独立 Workspace，命令的生命周期由受信 Executor 管理。

| 领域 | 十月重建时已核实的能力 | Agent workload 缺口 |
| --- | --- | --- |
| 生命周期 | Sandbox/Container/Attempt、operation 幂等、daemon recovery；每 Sandbox 一个 active Attempt | 无 AgentSession/Command/Exec 身份；长期 Executor 是设计方案，尚未实现 |
| ProcessSpec | 结构化 argv、ordered env、cwd、termination policy | 无 env unset、PTY、stdin、resize、command deadline、后台 process handle |
| 流 | Attempt stdout/stderr 具有 owner-bound 分页、独立 completion 和共享编码输出配额；截断后继续排空并显式报告 | `stdin` 引用字段不等于已实现输入；无实时输出 follow、command EOF、stdin 或 PTY 协议，长期慢消费者压力未闭合 |
| 日志 | checksum frame、sequence/cursor、重启后分页与显式 resume gap；精确 terminal/footer 绑定和同步重确认已通过指定 revision 的真实组合验收 | 每次读取仍扫描文件，长期 retention/backpressure 和持久 seal 失败诊断未完成 |
| 文件系统 | M4B 每 Attempt 独享 snapshot、OverlayFS root 与 bundle；Workspace 持久源及 RW/RO attachment、跨 Attempt 保留、重开和最终清理已分别通过指定 revision 验收 | disk/inode quota 仍在独立工作树开发；无通用 volume/secret，完整 crash/reboot、exhaustion 和组合压力门未完成 |
| 网络 | M3 `none/loopback`；M4C 候选实现单 bridge/veth/IPAM、host-local control、显式 preview 与 default-deny exact egress | M4C 指定 revision 已通过正式 KVM 正确性验收；无 preview auth/TTL、L7/domain proxy、host-socket 禁止或完整 hostile-workload 防绕过 |
| 资源 | cgroup v2 CPU/memory/pids，request/limit 分离，OOM 证据；restricted-v1 固定 FD 上限；Attempt wall-time 与 output quota 已通过各自指定 revision 的窄范围验收 | 无 I/O、完整 disk/inode 强制和公开 stats；不能由分项验收推定所有资源耗尽行为有界 |
| 安全 | namespace/cgroup/mount 基础与强进程身份；M5 restricted-v1 已在指定 revision 通过真实内核验收 | nil security 仍是旧 root 语义；完整 proc/dev/LSM、命令间信任边界及资源门未完成，不可运行敌对代码 |
| API 能力 | UDS v1、`pkg/client`、paged logs/events、build identity；按实际依赖声明 capabilities，exact Attempt wait、事件有界 watch、legacy/quota completion | 无 Sandbox wait、command exec、实时输出 follow、stdin 或 command 级 durable cancel；事件 watch 不等于命令或日志流 |

特别地，`StreamReferences.Stdin` 的 schema 占位不能被写成 stdin 已可用；当前 provider 只
创建 stdout/stderr 日志。HTTP request context 取消或 handler deadline 也不能被写成
workload cancel；命令是否仍运行必须通过持久 operation/terminal fact 判断。

## 8. 路线图映射

M4A/M4B 与 M4C 已分别完成指定 revision 的特权正确性验收；这些历史门不会自动覆盖后续 M5 修改。
本文不改变“先闭合 M4C 正式门，再进入 M5/M6”的当前顺序，也不引入 scheduler、heartbeat、
etcd 或多节点网络。

### M4C：网络底座已通过指定 revision 的正式验收

- 已实现 veth/bridge/IPAM，以及 host-local control publication 与 preview publication
  的不同所有权/转发语义；
- 已实现显式 exact egress allowlist 和默认拒绝的 L3/L4 强制；
- 域名匹配、HTTP 方法和 secret proxy 仍由 Gateway 实现；
- `3dabc37` 已通过真实 network namespace/firewall 的 correctness、rollback、有限
  recovery 与独立 evaluator 调试证据门；覆盖范围见正式验收记录，长期恢复与性能仍未完成。

### M5：增加 Coding Agent readiness gate

- 先固定“长期 Executor in one Attempt”并保持一个 active Attempt；
- daemon 已提供 capability discovery、exact Attempt wait、事件有界 watch、日志完成证明和输出配额。新增 `sandbox.wait` 可用原 Create 操作 ID 读取同一 Sandbox 的持久 Stopped 状态，协议与删除后语义见[Sandbox 终态等待](daemon-recovery-observability-api.md#等待原-sandbox-停止)。
- 固定可信 Executor 提供命令级分页、stdin、PTY、resize 和 cancel 协议。公开组合验收分别核对断线后的原游标、EOF、命令时限、取消送达和终态。[受信 Executor 协议](trusted-executor-reference.md)
- Workspace 资源与挂载已通过指定 revision 验收，继续配额及完整故障恢复，禁止复用 Attempt upperdir；
- 完成 hostile-code profile、资源耗尽防护和 daemon/executor/client 崩溃矩阵。

### M6：建立 Agent workload 基线

M6 才测量 cold Sandbox、Executor readiness、warm command、time-to-first-output、取消收敛、
重连追帧、output spool、workspace I/O 和端口路径。任何优化都必须在相同 commit 环境、
镜像、工作区、网络策略、输出规模和缓存状态下比较。

Gateway 的“送给模型的字节/token 减少量”、摘要质量和 secret redaction 属于中间层指标，
不能写成 mydocker runtime 性能。当前没有任何这些场景的实测数字。

## 9. 验收门

节点侧 M5 已在专用节点契约下完成。下列目标还包括由 Gateway 交付的预览鉴权、凭据代换和域名策略，这些项目须由部署该服务的一方另行验证。[节点场景、原件及范围](../m5-final-3aaf77d.md)

### 正确性

- pipe 模式保持各 stream 内顺序和已记录的跨 stream 观测顺序，但不伪造两个 Unix pipe
  的因果顺序；最终 exit 事实位于最后一帧/EOF 之后；PTY 支持输入、resize、EOF 与信号；
- 后台 dev server 存活时可以执行后续前台命令，结束 session 后整棵进程树收敛；
- 从任意已确认 cursor 重连不重复、不乱序；过旧或超前 cursor 返回明确 gap；
- command deadline、turn cancel、transport disconnect 和 Sandbox close 具有不同测试；
- workspace mount、atomic file replace、artifact export 和 path/symlink escape 测试通过；
- egress deny、private/metadata address、DNS 变化、preview auth 和 control-port 隔离通过。

### 安全

- fork bomb、内存/OOM、pids、磁盘/inode、FD 和日志洪泛均由各自边界限制并正确归因；
- hostile repo 无法读宿主 home、daemon socket、其他 Sandbox、shim artifact 或宿主进程
  环境；
- workload 非 root、capability/NNP/seccomp/LSM 与 `/proc`/`/dev` 策略具有内核 readback；
- 初始 proxy/identity 模式下 plaintext secret 不进入 Sandbox，因而不出现在 state、
  snapshot、raw/derived log、core dump 或公开 inspect 响应；未来注入模式需单独验收；
- 所有 privileged 测试只在一次性、预检通过的专用 VM 中运行。

### 恢复与压力

- daemon、Gateway client、Executor 和用户子进程分别崩溃时，状态与错误原因不被折叠；
- slow consumer、输出上限、日志损坏和 stream reconnect 不会使 workload 永久阻塞；
- repeated session/command/port/workspace 生命周期后，owner-verified 资源无持续增长；
- operation replay、cancel race 和部分 setup/teardown 失败保持幂等与逆序回滚。

### 度量

建议增加下列逻辑场景名；名称不是已实现 harness 或结果：

```text
agent-executor-cold-ready
agent-command-pipe-warm
agent-command-pty-interactive
agent-background-and-foreground
agent-stream-reconnect
agent-output-backpressure
agent-cancel-race
agent-workspace-retry
agent-egress-deny-preview-port
agent-hostile-resource-exhaustion
```

同一进程内使用单调 duration。Gateway、daemon 和 Executor 的跨进程 wall-clock 时间戳
只能用于因果诊断，不能直接相减形成 benchmark 样本。

## 10. 研究来源

以下均为项目或厂商的一手资料；它们用于提取 workload 形状，而不是声明 mydocker
兼容这些产品：

- [Codex App Server：command/process execution](https://learn.chatgpt.com/docs/app-server)
- [Codex agent approvals、sandbox 与网络安全](https://learn.chatgpt.com/docs/agent-approvals-security)
- [Claude Code sandboxed Bash](https://code.claude.com/docs/en/sandboxing)
- [Gemini CLI shell tool](https://geminicli.com/docs/tools/shell/)
- [Gemini CLI sandbox](https://geminicli.com/docs/cli/sandbox/)
- [OpenHands Runtime Architecture](https://github.com/OpenHands/docs/blob/main/openhands/usage/architecture/runtime.mdx)
- [OpenHands Terminal Tool](https://github.com/OpenHands/software-agent-sdk/blob/main/openhands-tools/openhands/tools/terminal/definition.py)
- [E2B Infrastructure Architecture](https://github.com/e2b-dev/infra/blob/main/docs/ARCHITECTURE.md)

## 11. 关键决策摘要

| ID | 决策 | 结果 |
| --- | --- | --- |
| A1 | Coding Agent、Gateway、mydocker 三层分离 | runtime 保持通用，Agent 产品协议可独立演化 |
| A2 | 首版一个长期 Executor 对应一个 active Attempt | 保留现有 Sandbox/Attempt 不变量，同时支持多条命令和后台进程 |
| A3 | 每层先保留 byte-level 原始证据，Gateway 再生成有界 observation | mydocker 对 Attempt stream 权威，Executor/Gateway 对 command stream 权威；日志降噪不破坏审计 |
| A4 | policy decision 与 enforcement 分离 | Gateway 决定授权，mydocker 在内核/网络边界拒绝绕过 |
| A5 | Workspace 是显式资源，不复用 Attempt upperdir | 生命周期、quota、snapshot 和 cleanup 所有权保持可证明 |
| A6 | hostile-code profile 是上线门，不是后续加分项 | 当前受信 workload 状态不能包装成安全的 Agent sandbox |
| A7 | native `ExecSession` 与内存 pause/clone 延后到证据支持后 | 不为追赶竞品提前破坏 2.0 正确性边界 |

### 受管控制端口与稳定 Workspace 的四轮复用验收

`TestNativePublicPortWorkspaceCycles` 位于一次性 KVM 的独立 opt-in 场景
`port-workspace-cycles`。同一个生产 daemon、UDS、FileStore 与存储 actor 串行处理四个
不同的 Sandbox 和 Workspace。每轮分配同一个来宾私有 TCP 控制映射
`198.18.64.1:28080 → 8765`。公开 Sandbox 状态、原分配记录、生产 provider 的五类
收据读回、原 veth 和两张 nftables 表共同验证这个映射。停止与删除后，公开查询返回缺席，
十一份 Sandbox 收据与本轮 Delete 的释放逐一匹配，原 bridge 身份保持相同。这项用例只检查映射的分配和撤销。

Workspace 每轮独立申请 32 MiB 和 1024 个 inode，记录原 project ID 与 ext4 配额。
删除后，该 project 的八个限额、使用量和宽限字段均应为零，原数据目录应消失，历史
删除记录应保留。九个采样点分别给出活动 Sandbox、分配、Workspace、挂载租约、
活动与退役配额，以及运行 daemon 的测试进程 FD 数与 RSS。此用例不创建 Attempt 或
挂载租约。FD/RSS 作为原始趋势记录。这四轮的范围限于这两个资源的顺序复用；应用连通、
Workspace RW→RO 和命令并发分别由独立场景验收。

在 `ec69c3d1` 上，四轮分别取得 ext4 project 50010 至 50013；每轮结束时原端口、veth、两张规则表和活动配额均已回收。九个采样点的 daemon 文件描述符数均为 26，最终有 20 个已完成的操作。另在 `5d404ff` 上，受信客户端通过该私有端口读取了预期 Executor 的身份。[四轮端口及配额原件](../../integration/rootful/reacceptance/evidence/2026-12-03-public-port-workspace-cycles-r1.json) · [控制端口原件](../../integration/rootful/reacceptance/evidence/2026-12-03-public-executor-bridge-control-r1.json)
