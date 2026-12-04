# 评测契约

**状态：** M3、M4A image-import、M4B image-backed lifecycle 和 M4C network-lifecycle
评测契约已实现并通过纯 fake 非特权测试；M4A/M4B 已封存真实初始原始样本，尚未形成
稳定、可重复的性能基线。M4C 已封存指定 revision 的 cold/warm raw-v8 调试样本，
其 `baseline_eligible=false`，没有性能结论。
`mydocker-eval` 只通过版本化公共 API 工作，
现支持 cold/warm prepared-rootfs
生命周期、受控 OCI image import/ensure、由 immutable manifest digest 驱动的 M4B
生命周期，以及只在 schema-v5 中开放的单 bridge M4C 生命周期；它保留调用方单调时钟
跨度、daemon stage-event、输入 digest、环境/cache 声明、失败与逐行 JSONL 原始证据。生产
`LinuxShimLauncher` 已通过一次性
KVM 的 M3 rootful 正确性验收，但该 tagged correctness suite 不是 `mydocker-eval`
benchmark，也没有产生可提交的性能样本、profile 或性能结论。M3 catalog 只复用共享
prepared-rootfs，而不创建每 Attempt snapshot。因此现有 harness 命令和已签入场景是
已测试的接口/证据生成契约；正式 baseline 仍必须填写真实环境、通过
provenance/完整性门并单独执行。commit
`1531ed4d130803e7fb08240ad3eb4e00da51f1ce` 的 M4A/M4B 已在一次性 KVM run
`m4ab-1531ed4-20260903t1442z` 通过正确性验收并封存相应 raw 证据：image-import 与
image-backed lifecycle 的 summary 均为 `baseline_eligible: true`，filesystem 的
`comparison.eligible` 也为 `true`，证据等级均为 `baseline`。这些是通过各自资格门的
初始原始样本；每个场景只有一个正式样本，不能据此宣称 M6 已完成、状态已达
`Measured` 或产生性能结论。证据位置与具体字段见
[正式验收记录](../integration/rootful/README.md#m4am4b-2026-09-03-正式验收记录)。
M4C 的五轮失败记录已保留；`3dabc37` 的完整 rootful 门通过后，独立 evaluation VM
也通过并封存，见 [M4C 正式记录](../integration/rootful/README.md#m4c-2026-09-07-正式验收记录)。不得把 fake harness 契约测试或
correctness suite 的 duration 解释为性能样本。

M5 开发工作树新增独立 `logs.completion` 查询；它可能同步现有日志和父目录以验证当前
持久性，因此不是零 I/O 的内存状态读取。当前 evaluator 未调用该端点，既有 lifecycle
样本的终点也不能解释为“调用方已取回全部原始输出”。shim 在终态发布前尝试写入输出
footer 的成本属于该 revision 的运行行为，不得拿旧 revision 的时间戳推导新增开销。
输出完成的四个 rootful correctness 场景已于 2026-09-08 在 `72221d97` 独立验收并封存，
见 [正式记录](../integration/rootful/README.md#m5-log-completion-2026-09-08-正式验收记录)；
它们不能混入现有 benchmark 样本；未来
Agent 场景若要度量尾部输出，须另行定义取帧、completion 和终态三个边界及原始证据。

Workspace 持久源的三个真实 ext4 场景已在 `4f7f4cf` 的独立 KVM 正确性门通过并
封存，见 [正式记录](../integration/rootful/README.md#m5-workspace-source-2026-09-08-正式验收记录)。
它们没有创建 Container/Attempt，不验证完整 Workspace attachment，也不是 Workspace
I/O benchmark；Go test 的 elapsed 字段和事件输出时间不能充当性能样本或并行性证明。

Workspace 公共挂载的三个场景在 `ba232f64` 新 KVM 的 correctness 门及封存均通过，
见 [挂载正式记录](../integration/rootful/README.md#m5-workspace-attachment-2026-09-08-正式验收记录)。
其 RW/RO、跨 Attempt 保留、daemon 重开和清理证据没有建立 Workspace I/O 基线，也
没有覆盖 reboot、长期 stress 或 hostile resource bounds；不得混入 M6 benchmark。

输出配额的两个真实场景在 `715fee8b` 的新 KVM correctness 门通过并封存，见
[正式记录](../integration/rootful/README.md#m5-output-quota-2026-09-08-正式验收记录)。
该门验证共享 131072 字节编码预算、截断排空、自然退出及 Stopped 重开；固定写入量
和文件字节数是正确性检查输入/结果，不能解释为吞吐、开销或性能样本。既有 evaluator
没有使用新 quota 端点，也未改变其采样边界；Agent output-spool 的 M6 基线仍待建立。

Attempt wall-time 的三个默认关闭 correctness 场景已在 `db5c7c8` 的全新 KVM
通过并封存；仍以默认关闭的 opt-in 运行，见
[正式记录](../integration/rootful/README.md#m5-attempt-wall-time-2026-09-08-正式验收记录)。
45000 ms 是测试选择的执行预算；同 BOOTTIME 域的 timerfd bracket 用于核对原 deadline，
不能据此报告定时精度、性能分位数或 daemon 恢复时间。此套件不改现有 evaluator 的
场景或采样边界，也不生成 benchmark 样本。

新增默认关闭的 [M5 有界顺序生命周期压力门](../docs/features/lifecycle-stress-acceptance.md)
固定执行 32 次 prepared-rootfs restricted Attempt、原 Start transport replay 和五次
同测试进程内 daemon 重开，在每次删除后、下一次创建前检查强进程/namespace/cgroup
清理。第 4、8、16、24、32 次的 checkpoint 将 retained history 数/字节与 active
cgroup 分开，并保存包含 daemon 的测试进程 FD/goroutine/raw status 趋势。该门已在
R6 候选 `652d1d12cb33f5aa174bcedec655f79d341e2fd9` 的独立 VM 通过并封存，
见[本轮记录](../docs/m5-reacceptance-20261023.md#第六轮完整结果与-2026-10-29-复核)。
这些观察没有统计性能资格，固定次数与超时不是 throughput、
RSS/FD 上界或长期无泄漏声明。已释放 namespace 的 inode 可能复用，其清理证明按
逐 Attempt 的释放边界保存，不在末尾用历史 inode 数值推断当前资源身份。本增量不
改变 evaluator 采样边界、raw schema 或 baseline eligibility，不得混入 benchmark。

2026-10-29 用户要求本机为其他任务保留资源：后续本地压力验收只允许逐台运行的、
显式冻结并实际读回 CPU/内存/swap/pids/I/O 硬上限的独立 VM。普通验证优先迁至 AutoDL；
其目录权限不满足安全路径契约时，保留失败并使用本地同样受限的隔离环境接续。
资源上限和新环境的原始证据必须随 run 保存；不能在超时、OOM 或限流后自动提高
预算并覆盖失败，也不能将新环境与既有 4 vCPU/4 GiB KVM 结果作性能因果比较。

本文档是项目关于正确性、可靠性、测量和性能证据的主要契约。架构定义见
[`docs/architecture.md`](../docs/architecture.md)，功能验收条件见
[`docs/features/`](../docs/features/)。

## 1. 目的

未来 `evaluation/` 将承载：

- correctness 场景和集成测试；
- 可确定复现的故障与恢复场景；
- 持续 stress 和资源泄漏观察；
- 可复现的性能 benchmark；
- 用于解释已测瓶颈的 profiling 产物；
- 人类可读的摘要和机器可读的原始结果。

当前实现位于 [`cmd/mydocker-eval`](cmd/mydocker-eval)，已签入的严格输入位于
[`scenarios/`](scenarios/)。尚未产生真实实验时不创建或提交伪造的 `results/`、
workload 或 profile 产物；M1/M2/M3 的组件正确性测试仍位于对应 Go package。

证据形成顺序是：

```text
定义语义
-> 验证正确性
-> 建立可重复的 baseline
-> 检查方差
-> profile 已观察到的瓶颈
-> 形成假设
-> 进行一项受控修改
-> 重新运行相同 benchmark
-> 记录结论和局限
```

正确性和可靠性的优先级高于好看的性能数字。

### 当前 M3/M4A/M4B/M4C harness 的用法与边界

在隔离的一次性 Linux/VM 中完成 runtime preflight、启动可用的 `mydockerd`，并将场景中
所有 `replace-*` 与 `unknown` 环境字段替换为本次实验的真实事实后，调用示例如下：
这些是正式 baseline 的前置条件。仓库默认关闭的
[M3 rootful 套件](../integration/rootful/README.md)已在一次性 KVM 中通过
none/PID1/exit、loopback/restart/signal 和 OOM correctness 场景；该结果只解锁 M3
正确性门，不会自动生成 `mydocker-eval` raw JSONL，也不会把测试耗时升级为 benchmark。
M4A/M4B 的指定 commit 也已通过独立的一次性 KVM correctness/evaluation gate；其
summary、manifest 与三个 gate hash 见
[正式验收记录](../integration/rootful/README.md#m4am4b-2026-09-03-正式验收记录)。该 run
允许将对应 revision 标为正确性 `Verified`，但不改变下述 baseline eligibility 规则。

```text
go run ./evaluation/cmd/mydocker-eval \
  --socket /run/mydocker/mydockerd.sock \
  --scenario evaluation/scenarios/prepared-rootfs-loopback-cold.json \
  --experiment-id <stable-experiment-id> \
  --output <new-result.jsonl>
```

M4A 导入场景使用 `oci-image-import-*.template.json`。它们是必须先填写的输入模板，
不是可直接运行的 fixture，更不是性能结果。运行前至少要把 `layout_id` 换成 daemon
配置的 opaque OCI Layout ID，把 `manifest_digest` 换成该 layout 中实际选定的
`sha256:` digest，并根据独立 preflight 填写环境和 cache 事实。例如：

```text
cp evaluation/scenarios/oci-image-import-cold.template.json /tmp/mydocker-image-cold.json
# 编辑 /tmp/mydocker-image-cold.json 中全部 replace-* / unknown 字段和 manifest digest。
go run ./evaluation/cmd/mydocker-eval \
  --socket /run/mydocker/mydockerd.sock \
  --scenario /tmp/mydocker-image-cold.json \
  --experiment-id <stable-experiment-id> \
  --output <new-result.jsonl>
```

Cold image-import 固定为一个 fresh managed storage root 中的一个正式样本，并要求
`content`/`unpacked_chain` 都声明为 `absent-verified-before-run`；导入会改变持久状态，
所以不能在同一 root 中循环伪装多个 cold 样本。Warm image-import 要求运行前两者都已
验证为 `present-verified-before-run`，先执行一次保留原始证据但不计入正式样本的 import，
再执行正式样本。每个成功 import 后都调用只读 `EnsureImage(manifest digest)`；它不会被
混入 import caller latency。

M4B 生命周期使用 `oci-image-lifecycle-*.template.json`。运行前必须先通过 M4A 把目标
manifest 导入同一 daemon 的受管存储，再将模板中的 `image_digest` 替换为该 Image 的
完整 immutable `sha256:` manifest digest，并填写全部 `replace-*` 环境事实。模板中的
digest 占位符故意不是合法 digest；未替换的模板会在任何 API、副作用或输出创建之前被
拒绝，因此明确不具备 baseline 资格。例如：

```text
cp evaluation/scenarios/oci-image-lifecycle-cold.template.json /tmp/mydocker-m4b-cold.json
# 替换 manifest digest 与全部 replace-*；独立确认 Image/content/unpacked 和 page cache。
go run ./evaluation/cmd/mydocker-eval \
  --socket /run/mydocker/mydockerd.sock \
  --scenario /tmp/mydocker-m4b-cold.json \
  --experiment-id <stable-experiment-id> \
  --output <new-result.jsonl>
```

M4B cold 固定为一次 page-cache drop 后的一个新 Sandbox 和一个新 Attempt；harness 不会
替操作者执行破坏性的 drop-cache。M4B warm 先创建一个 Ready Sandbox，完成并删除一个
不计入正式样本的 warmup Attempt，再为每个正式样本生成全新的 Container/Attempt ID。
文件系统侧只允许复用 immutable content、unpacked chain 和已声明的 page cache；每个
Attempt 仍必须产生新的 snapshot、OverlayFS mount 与 bundle，不得复用 warmup 的可写层。

M4C 网络生命周期使用 `network-lifecycle-bridge-*.template.json`。运行前必须替换
network ID、Sandbox 地址、control/preview 宿主地址，以及环境、虚拟化、firewall backend
和网络配置摘要占位符；control/preview 的 protocol/host port 还必须分别位于 operator
catalog 的精确 port allowlist，publish 地址和端口只配置一侧会在副作用前拒绝。egress
endpoint 也必须是本次受控环境中明确授权的精确地址。它
故意使用 prepared rootfs，使网络 setup/teardown 证据不依赖 M4A 导入或 M4B snapshot
cache。schema-v5 是 evaluator 唯一允许 `bridge` 的输入；M3 schema-v1 与 M4B schema-v3
继续只允许 `none`/`loopback`。示例：

正式环境还必须在启动 daemon 前独立确认这些 publish 地址/端口专用且没有现有宿主
listener；FileStore 内的原子 mapping conflict 不是跨 daemon crash 的 socket lease。

```text
cp evaluation/scenarios/network-lifecycle-bridge-cold.template.json /tmp/mydocker-m4c-cold.json
# 替换全部 replace-*，并确认 daemon 的只读网络配置与模板中的网络身份一致。
go run ./evaluation/cmd/mydocker-eval \
  --socket /run/mydocker/mydockerd.sock \
  --scenario /tmp/mydocker-m4c-cold.json \
  --experiment-id <stable-experiment-id> \
  --output <new-result.jsonl>
```

M4C cold 的 caller E2E 边界仍是新 Sandbox 创建前到 workload Running，并为每个样本创建
和清理一个新的 Sandbox。M4C warm 只创建一个稳定 Sandbox；它的六个网络 setup stage
属于 `sample_index: -1` 的 setup，不得混入 `warm.create_container_to_running`。一个完整但
不计入正式样本的 warmup Attempt 之后，每个正式 Attempt 都使用新的 Container/Attempt
identity。该场景保留网络 setup、生命周期和失败的原始时长，但当前模板固定声明
`raw-debug-evidence`；这些时长不是性能 baseline 或性能结论。

`--output` 文件以 `0600`、不可覆盖方式新建；每条记录立即编码。末行
`run_summary` 封印本次流的语义完整性，随后仍必须成功同步文件和父目录并关闭两者，
命令才会以零状态退出。Summary 无法在自身内部证明发生在它之后的 `fsync`、目录同步、
关闭或进程退出成功；持久发布必须结合外层采集状态和命令退出状态判断。`--output -`
是非持久流，flush、关闭和持久性由下游接收方负责。

#### 输入 schema 与原始证据 schema

场景输入和输出记录使用两个互不混用的版本空间：

| 对象 | 当前版本 | 契约 |
| --- | --- | --- |
| M3 Scenario 输入 | `schema_version: 1` | prepared-rootfs 生命周期；严格 JSON，原有场景保持兼容 |
| M4A Scenario 输入 | `schema_version: 2` | `kind: "image_import"`；必须给出 daemon layout ID 和 immutable manifest digest，且不得夹带生命周期字段 |
| M4B Scenario 输入 | `schema_version: 3` | `kind: "image_lifecycle"`；必须给出 immutable manifest digest、Sandbox、显式 process 与 kill policy，禁止 `rootfs`/`image_import` 字段 |
| M4B Filesystem Scenario 输入 | `schema_version: 4` | `kind: "filesystem_benchmark"`；独立的 evaluator-owned fixture/workload 契约 |
| M4C Scenario 输入 | `schema_version: 5` | `kind: "network_lifecycle"`；prepared rootfs、一个显式 bridge attachment 和固定 requested address；不得夹带 image 字段 |
| M3 Raw JSONL | `schema_version: 2` | 原有 prepared-rootfs 输出保持不变 |
| M4A Raw JSONL | `schema_version: 5` | 每行增加必需的 `image_input` 和 daemon-observed managed-storage provenance；raw-v3 保留为旧版已分配编号 |
| M4B Raw JSONL | `schema_version: 6` | 每行携带只含 immutable manifest digest 的 `image_input`、managed-storage provenance 和 Container create filesystem stage events；raw-v4 保留为旧版已分配编号 |
| M4B Filesystem Raw JSONL | `schema_version: 7` | 保存独立 filesystem benchmark 的 fixture/workload 与环境证据 |
| M4C Raw JSONL | `schema_version: 8` | 每行携带完整 path-free `network_input`；另有 `network_observation` 保存 Ready 地址/网关/策略，并保留 Sandbox create 的六个 M4C setup stage、失败和通用环境/构建证据 |

FileStore envelope、API Event 等持久化/传输 schema 另有各自版本；它们与上述两个数字
相同或不同都不表示可以互换。每条当前 raw-v2/raw-v5/raw-v6/raw-v7/raw-v8 记录的 `scenario` 都包含 `name`、`version`
和 `digest_sha256`。该 SHA-256 基于严格解码后的完整 typed Scenario，再进行确定性
JSON 编码；它不是原始文件字节的 hash。纯空白和 object key 顺序不改变 digest，argv、
资源、环境声明或其他任一语义字段变化都会改变 digest。只比较场景名称和版本不足以
证明输入相同。

#### 样本、warmup 与增量事件证据

当前 harness 只允许 `concurrency: 1`，`samples` 范围为 `1..100`。M3 cold 场景必须省略
`warmup_attempts` 或将其置零；warm 场景必须显式设置 `warmup_attempts: 1..100`。
Warm 场景先创建一个 Ready Sandbox，再对每个 warmup 执行完整但不计入正式样本的
`CreateContainer -> StartContainer -> KillContainer -> DeleteContainer` Attempt；只有这些
warmup 全部成功并清理后，才开始同一 Sandbox 内的正式 Attempt。Warmup 的 caller/event
原始证据仍会保留，并以 `classification: "warmup"` 区分，但不会增加 summary 的
`formal_samples`。

M4A cold image-import 进一步限制为 `samples: 1`、无 warmup；这使“导入前 content 与
unpacked chain 不存在”的声明不会在第一次持久导入后失真。M4A warm image-import 固定
`warmup_attempts: 1`，warmup 与正式样本都执行
`ImportImage -> EnsureImage`；只有 `ImportImage` 创建 durable operation，`EnsureImage`
是单独记录 caller span 的只读完整性检查。

M4B schema-v3 cold 同样限制为 `samples: 1`、无 warmup，但这里的 `cold` 只表示在已验证
Image/content/unpacked 存在的前提下，于运行前独立完成一次 page-cache drop；它绝不表示
镜像缺失，也不把导入混入 lifecycle latency。M4B warm 固定
`warmup_attempts: 1`。warmup 和每个正式样本都执行完整
`CreateContainer -> StartContainer -> KillContainer -> DeleteContainer`，每次使用新的
Container/Attempt ID。Ready Sandbox 会按 warm Attempt 指标边界复用；文件系统资源中只有
immutable content/unpacked 与 page cache 可以复用，snapshot/mount/bundle 每次都必须新建。

M4C schema-v5 cold 允许顺序创建全新的 Sandbox；每个 Sandbox 必须请求一个固定地址，并
在 Ready 前完成 `reserve_ip -> create_link -> attach_bridge -> configure_network ->
configure_firewall -> verify_network`。Warm 固定 `warmup_attempts: 1`，网络 setup 只发生在
共享 Sandbox 的 setup 阶段，随后 warmup 与正式 Attempt 均不得重新建立或重新归属网络。
这里的 cold/warm 只描述 Sandbox 网络边界；OCI content、unpacked、snapshot 和 page cache
都使用显式的 not-applicable/not-controlled 词汇，不能据此比较 M4A/M4B 文件系统性能。

Harness 在任何场景副作用之前捕获 event stream 起点，随后在 cold 的每个正式样本、
warm 的 Sandbox setup、每个 warmup Attempt、每个正式 Attempt 和最终 cleanup 后增量分页
读取事件，结束前再执行一次最终 drain。它只写出该起点之后且属于本次 operation ID 的
事件；`events.capture_start`/`events.collect` 有自己的 caller span，但 drain 发生在正式
E2E 样本边界之外，不能计入启动延迟。`samples`/`warmup_attempts` 的上限和逐阶段 drain
缩短了 retention 窗口，但不能把丢失证据解释为成功。FileStore 默认只保留最近
`8192` 个 event；若读取返回
`resume_gap`，该运行必须失败并保留已有证据，不能用空 token 重置后仍宣称完整。空 token
只适合显式开始新的观察窗口。

每个成功样本同时保留逐 API `caller_span` 和一个不可拆分的 E2E `caller_span`：

- cold 使用 `cold.create_sandbox_to_running`，从发送 `CreateSandbox` 前到
  `StartContainer` 响应明确投影 `Running`；
- warm 使用 `warm.create_container_to_running`，从已有 Ready Sandbox 中发送
  `CreateContainer` 前到明确投影 `Running`；
- E2E 记录的 `operation_ids` 按请求顺序关联组成该跨度的多个 durable operation；
  daemon stage-event duration 仍单独记录，不能与调用方时间相减或混为一项。

当前各 raw schema 的 caller span `duration_ns` 在实现中是 `*int64`：字段缺失表示没有可用测量，
显式 `0` 表示两个有效、相等的同进程时钟边界确实测得 `0 ns`。任一边界为 Go 零值或
结束边界早于开始边界时，harness 会写出没有 duration、`success: false` 的 caller span，
并以非零状态失败；不得把无效时钟转换为零样本。Caller span 和 `run_summary` 的
`success` 同样使用指针，以便失败时显式写出 `false`。`stage_event` 不写顶层
`success`，尤其不能把 pending stage 误解为成功；其语义来自嵌套 Event 的 `stage` 和
`result`。

嵌套 Event 的 `duration_ns` 也是可选证据。Harness 原样保留缺失字段，不得将其变成
零样本；新 intent 的同进程 provider stage/complete duration 可作为 daemon 侧分解，
resume、recovery 与纯 persistence bookkeeping 可以没有 duration。Exact replay 不产生
新测量。

FileStore schema-v3 会在完整校验后，把旧 schema-v1/v2 文件中由早期 writer 固定写出的
`duration_ns: 0` 迁移为缺失，再以 event schema-v2 原子重写，因此 daemon API 不会把
该占位值投影成零样本。脱离 FileStore 迁移链保存的旧 API/JSONL 原始证据仍无法事后
区分“未测量”和“实测零”；除非 provenance 能证明来自新语义，否则必须排除出基准。

Sandbox/Container ID 和 create operation ID 都在第一次发送前产生。Create 或 Start
返回失败并不能证明服务端没有部分持久化，因此 harness 仍会用已知资源 ID 依次尝试
Kill/Delete/Stop；这些清理各自使用新的幂等 operation ID。若原 operation 尚 active，
清理可能返回冲突；该失败会保留在 JSONL 且命令非零退出，不能把它解释为清理完成。

每条记录携带同一份运行前环境快照。Harness 构造客户端后，必须先成功调用只读
`GET /v1/info`，再创建输出文件、捕获 event 起点或发送任何生命周期请求；Info 传输或
schema 校验失败时不会留下缺少 daemon 身份的 raw 流，也不会触发 workload 副作用。
`daemon_build.source` 固定为 `daemon_binary_go_build_info`，内容只来自正在运行的
`mydockerd` 二进制 `debug.ReadBuildInfo`，不会读取 daemon 启动目录的 Git。
`unavailable: true` 及有界 `unavailable_reason` 是可记录的真实结果，此时实验仍可作为
debug evidence 运行。

`evaluator_build_commit` 和 `evaluator_build` 同样只来自正在运行的 evaluator 二进制的
Go build info；`operator_worktree`（包括 `head`、branch、status 和有界摘要）只描述启动
命令所在的操作者 Git 上下文，绝不回填任一 binary revision。其余快照包括 kernel、
cgroup v2 路径与 controllers、CPU、memory、结果文件所在 storage、显式 cache 声明、
concurrency、实验开始时间和 timezone。Harness 只读采集 Git/procfs/sysfs；无法读取或
可靠推断的字段写为 `unknown`，不会以空值冒充事实。

Cache/content/snapshot 字段是场景声明而非 harness 独立验证。签入场景的
`environment.labels.result_kind` 为 `raw-debug-evidence`；其中的 `unknown`/`replace-*`
必须在正式实验前按真实 preflight 证据更新。Baseline gate 会统一检查 environment ID、
cache 五项、labels 的 key/value、`background_noise` 的明确 `none` vocabulary，以及 cold
的 `warmup: none` 或单次 warm 场景的完整 warmup vocabulary；任一未解析值只产生同一个
有界原因 `scenario_environment_placeholder`。若场景保留 `result_kind`，正式基线还必须
将它显式声明为 `raw-baseline-evidence`；签入的 `raw-debug-evidence` 会单独产生有界原因
`scenario_declares_debug_evidence`。修改该 label 也不能绕过其他事实检查。

M4A schema-v2 会额外校验 cache 词汇与分类一致：cold 的 content/unpacked 必须都是
`absent-verified-before-run`，warm 必须都是 `present-verified-before-run`，snapshot 必须是
`not-created-image-import-only`。这些仍是操作者依据受管存储 preflight 作出的声明，
`EnsureImage` 只能确认导入后 Image/content/unpacked 的整体可用性，不能证明导入前每个
底层 blob 是否不存在。`EnsureImage` 现在暴露 path-free content/unpacked inventory，
harness 用它记录导入后的 dedup ratio 和 disk usage；它仍不会扫描 daemon 私有目录，
也不会把导入后的清单伪装成导入前 cache 状态证明。

M4B schema-v3 要求 `content`、`unpacked_chain` 和 `immutable_layers` 全部为
`present-verified-before-run`，`snapshot` 固定为 `new-per-attempt-no-reuse`。Cold 的
`page_cache` 必须为 `dropped-verified-before-run`；warm 必须为
`warmed-by-one-complete-attempt`，并使用
`one-complete-image-attempt-before-formal-samples` warmup 词汇。上述 cache 值仍是操作者
preflight 声明；harness 能通过新 Attempt identity 和 daemon stage 证据拒绝明显的跨
Attempt 复用，但不能只靠 JSONL 独立检查宿主 mount 或 page cache，真实隔离仍属于 rootful
correctness 验收。

#### 已发送 operation 与末行 summary

每个已经发送的公共 mutation operation 都必须在本次拥有的事件流中恰好出现一个
`stage: "complete"`；请求返回错误或响应丢失也不能把它从完整性统计中删除。对于 API
返回成功的 operation，terminal `result` 只能是 `succeeded` 或 `noop`。缺少 complete 以
`unavailable` 失败；成功 API 对应非成功 terminal result，或同一 operation 出现重复
complete，则作为内部证据冲突失败。任何事件分页、resume 或完整性错误都会使
`event_evidence_complete` 为 `false`。

M4A 对成功的 `ImportImage` 还有更强的证据门：同一 operation 必须恰好出现一个
`image_import`、`digest_verification` 和 `layer_unpack` event，且三个 event 都必须携带
daemon 同进程计算的 `duration_ns`。缺少阶段或 duration 以 `unavailable` 失败；重复阶段
属于内部证据冲突。Harness 原样写出这些 event，不使用客户端时间戳减去 daemon
`occurred_at`。调用方 span 的逻辑指标名固定为 `image_import_api_latency`，成功后的
只读检查固定为 `image_ensure_api_latency`。

M4B 对成功的 image-backed `CreateContainer` 也有独立证据门：同一 Container/Attempt
operation 必须按顺序各出现一次 `snapshot_prepare`、`overlay_mount` 和
`bundle_prepare`，每个 event 都必须携带 daemon 同进程 `duration_ns`，并且 event 的
target/resources 必须绑定该次全新的 Container/Attempt。缺失阶段或 duration 以
`unavailable` 失败；重复、乱序或 identity 冲突作为内部证据冲突失败。其他 lifecycle
operation 仍按通用唯一 `complete` 规则验收；harness 只保存 daemon 原始 event，不用跨
进程 wall clock 推导阶段耗时。

M4C 对成功的 bridge `CreateSandbox` 要求上述六个网络 stage 各出现一次、顺序固定并携带
daemon 同进程 `duration_ns`；stage 与 terminal event 必须绑定同一 Sandbox create
operation。成功响应还必须通过公共 v1 校验，回显同一不可变 Sandbox spec，并明确投影
Ready bridge/network attachment。任一阶段缺失、重复、乱序、无 duration 或身份不匹配都
使 `event_evidence_complete` 为 `false`，但已经完成的 lifecycle 事实仍单独保留。

成功写出的最后一行固定为 `record_type: "run_summary"`、`phase: "run.complete"`，其中：

- `completed` 表示 JSONL 已到达语义封印点，不表示随后持久发布已经成功；
- `lifecycle_success` 表示场景 setup、warmup、正式样本和 cleanup 均无 lifecycle 错误，
  且完成的正式样本数等于 `samples`；
- `event_evidence_complete` 独立表示事件收集/完整性无错误，且每个已发送 operation 都有
  上述唯一 terminal complete；
- `expected_operations`/`completed_operations` 分别统计所有已发送、要求 terminal
  证据的 operation 及已确认数量；
- `formal_samples` 只统计完成的正式样本，不含 warmup；若早期 event 错误阻止后续正式
  样本执行，即使已执行部分的 API 成功，`lifecycle_success` 仍为 `false`；
- 顶层 `success` 表示 lifecycle、事件和 summary 写入前错误的组合结果；
- `baseline_eligible`、`evidence_quality` 和有界 `ineligibility_reasons` 给出机器可读的
  证据等级。

因此，所有 API 生命周期成功但缺少一个 complete event 时，`lifecycle_success` 可以为
`true`，而 `event_evidence_complete` 必须为 `false`；两者不能合并成一个模糊状态。
Baseline 资格要求 daemon/evaluator 两个二进制的 VCS revision 都是真实、非 `unknown`
且完全相同，并且两侧 `vcs.modified` 都可判定且为 `false`。revision 不可用、revision
不一致、daemon 或 evaluator 任一 modified 为 `true` 都会产生各自有界原因；正常为空的
Go `Main.Sum` 或 build tags 不构成永久拒绝条件。场景环境仍有占位声明、运行失败或 event
证据不完整时也会增加对应原因。只有 reasons 为空时才写
`baseline_eligible: true`、`evidence_quality: "baseline"`，否则保持 `debug`。Summary 只能
证明上述语义事实；文件 `fsync`/close、目录同步和命令退出状态仍由外层持久发布流程负责。

## 2. 评测分类

| 分类 | 回答的问题 | 典型边界 | 不能替代 |
| --- | --- | --- | --- |
| Unit Test | 单个纯函数或小组件是否遵守契约？ | 进程内函数或 package | 内核集成或 E2E 行为 |
| Integration Test | 真实组件与 Linux 资源能否协同工作？ | 隔离主机上的公开/组件 API | 持续可靠性或性能 |
| Failure Test | 受控故障是否产生正确的 rollback、retry 和 recovery？ | 注入阶段到完成 reconciliation | 一般负载测试 |
| Stress Test | 重复或并发使用下是否保持稳定且有界？ | warm-up、baseline、持续操作、等待清理、最终观察 | 精确延迟比较 |
| Benchmark | 已定义场景有多快、占用多少资源？ | 明确的调用方可见或阶段指标 | 正确性证明 |
| Profiling | 已测时间或资源消耗发生在哪里？ | 启用 profiling 的固定 benchmark | 普通 benchmark 结果 |
| Observability Validation | event、log、metric、trace 是否保持承诺的语义？ | 已知操作到发出/查询到记录 | 受控 benchmark harness |

不得混用这些职责。Unit/Integration Test 断言语义结果；Benchmark 记录样本和
失败，但只能在场景正确性通过后执行。普通测试不得包含不稳定的毫秒级延迟门槛。

## 3. mydocker 指标定义

### 生命周期延迟

每个生命周期结果必须声明属于以下两个不可互换的计时族之一：

- **调用方可见 API 延迟：** 同一个 harness 进程使用单调时钟，从第一次请求
  发送前一刻开始，到收到响应或观察到关闭该边界的 Running 确认为止；
- **daemon 操作耗时：** daemon 使用自己的单调时钟，从请求被接受开始，到
  daemon 收到并确认目标状态为止。

下列边界图如果以“请求被接受”开始，描述的是 daemon 操作耗时。同一操作可以
用另一个指标名报告包含传输、排队和响应时间的调用方可见延迟。Daemon 阶段耗时
使用 daemon 时钟；不得用 supervisor 时间戳减去 daemon 或客户端时间戳。
Tracing 可以分解因果跨度，但不能消除时钟限制。

#### Sandbox 冷创建延迟

```text
CreateSandbox 请求被接受
-> Sandbox Ready 得到确认
```

包括父 cgroup、keeper/supervisor 准备、UTS/IPC/network namespace、
hostname/DNS 输入、网络配置、必要持久化和 Ready 验证。不包括 Container
bundle/rootfs 和用户进程启动。

#### Container 创建延迟

```text
CreateContainer 请求被接受
-> Container Attempt Created 得到确认
```

包括本地 `EnsureImage` 可用性检查、snapshot/单一 OverlayFS rootfs 准备、子 cgroup、
init/start gate 准备和必要持久化。不包括 `ImportImage` 或可选 `PullImage` 等显式
acquisition operation，也不包括释放 start gate 以及确认用户 workload 进入 Running。

成功样本必须以已验证的 content blob 和 unpacked chain 可用为前置条件，并记录它们、
page cache 和 immutable-layer cache 的状态。内容缺失或损坏属于失败样本，必须保留对应
错误；不能把隐式导入/pull 混入 `CreateContainer` latency。

#### Container 启动延迟

```text
StartContainer 请求被接受
-> Container Running 得到确认
```

测量释放 start gate 并正向确认 Running。若响应在 workload 得到确认前就已写出，
该响应不能关闭样本边界。

#### 完整冷 workload 启动延迟

```text
请求新的 Sandbox
+ 请求新的 Container Attempt
-> workload Running 得到确认
```

该调用方可见 E2E 跨度由 harness 持有：在第一次发送 `CreateSandbox` 前一刻
开始，在同一进程收到或观察到 Running 确认时结束。Daemon 操作/阶段耗时单独
报告。结果必须声明已验证 content/unpacked chain、page cache、rootfs/snapshot 和网络
的 cold/warm 状态；`cold` 不能表示“镜像缺失”，也不能保持隐含。

#### Sandbox 内 warm Attempt 重启延迟

```text
已有 Ready Sandbox
+ 请求新的 Container Attempt
-> workload Running 得到确认
```

前一个 Attempt 已终止，并按场景完成清理。Harness 在发送新的
`CreateContainer` 前一刻开始，在观察到 Running 确认时停止。Sandbox network、
UTS/IPC namespace、父 cgroup 和 keeper 保持不变。Daemon 耗时单独报告；若不
说明边界差异，不得与完整冷启动直接比较。

### 生命周期吞吐

#### 完整 workload 生命周期吞吐

单位时间内完成且成功的以下完整生命周期数量：

```text
CreateSandbox
-> CreateContainer
-> StartContainer
-> Stop/Kill 并观察退出
-> DeleteContainer
-> Stop/RemoveSandbox
```

#### Attempt-only 生命周期吞吐

在预先创建的 Ready Sandbox 内，单位时间完成且成功的 Attempt 循环数量：

```text
CreateContainer
-> StartContainer
-> Stop/Kill 并观察退出
-> DeleteContainer
```

吞吐结果必须报告并发度、持续时间、成功操作、失败操作、重试策略和清理完成情况。
只有高请求速率但未完成清理，不能算作已完成生命周期吞吐。

### 资源开销

计划观察：

- daemon 基础 RSS 和其他已声明的内存指标；
- 每个 Sandbox supervisor/shim 的增量内存；
- 每个 Container Attempt 的增量内存；
- daemon 和 supervisor 的 open FD 数；
- goroutine 数；
- 自有 cgroup 数；
- 自有 mount 数；
- 自有 network namespace/interface/rule 数；
- zombie process 数；
- 持久和临时 metadata record 数。

单资源开销应使用多个资源规模，并报告推导方式（例如回归或 delta），不能只做一次
噪声很大的减法。必须明确内存指标（`RSS`、`PSS`、cgroup current 或其他定义）
和纳入哪些进程；同时记录 cache warm-up 和异步清理等待时间。

### 镜像与文件系统

#### 准备阶段指标

以下名称是 benchmark 原始结果 schema 中的逻辑指标，不是已承诺的
Prometheus metric 名。每个 duration 样本必须记录单位、计时族、精确边界、
operation ID 关联和 cold/warm 状态：

| 逻辑指标 | 精确边界或计算 | 默认证据渠道 |
| --- | --- | --- |
| `image_import_duration` | daemon 接受 `ImportImage` 到经校验的 content、unpacked chain 和 Image 记录原子可用；它是总操作耗时，其中的 digest/unpack 子阶段另报 | harness 收集 daemon 单调操作耗时；另报调用方 `image_import_api_latency` |
| `digest_verification_duration` | 开始流式读取 manifest/config/layer blob 并计算 descriptor digest，到大小/digest 全部确认；解压后 diffID 验证归入 unpack 阶段 | harness 收集同一 daemon 进程发出的阶段 duration |
| `layer_unpack_duration` | 从读取已验证的压缩 layer 到按顺序应用、校验 diffID 并原子发布不可变 unpacked chain | harness 收集 daemon 阶段 duration |
| `snapshot_prepare_duration` | `Snapshotter.Prepare` 开始到 lower/upper/work 资源与持久意图就绪；不包含真实 OverlayFS mount | harness 收集 daemon 阶段 duration |
| `overlay_mount_duration` | 发起受管 OverlayFS mount 到 mountinfo/所有权验证通过 | harness 收集 daemon 阶段 duration |
| `bundle_prepare_duration` | 已验证 rootfs mount 就绪到 bundle/config 原子发布并可供低层 runtime 消费 | harness 收集 daemon 阶段 duration |
| `content_dedup_ratio` | 对固定镜像集合计算 `1 - unique_stored_blob_bytes / logical_referenced_blob_bytes`；必须声明压缩/表观字节口径，逻辑字节为零时样本无效 | harness 在受控导入前后根据 content inventory 计算 |
| `unpacked_disk_usage` | 固定 unpacked chain 发布后的 apparent 与 allocated bytes；分别报告，并声明共享层去重口径 | harness 采集受管路径的资源 inventory |

当前 M4A harness 已实现 `image_import_api_latency` caller span，并原样保存 import operation
的 `complete` event 以及 `image_import`、`digest_verification`、`layer_unpack` 三个阶段的
daemon duration。它不会把总 operation duration 与子阶段相加。成功 `EnsureImage` 后，
harness 写入独立 `image_inventory` raw record：`content_dedup_ratio` 固定按
`1 - compressed unique descriptor bytes / compressed logical descriptor bytes` 计算；
`unpacked_disk_usage` 原样保留 final-chain unique-inode apparent/allocated bytes 与 inode
数。inventory 不含宿主路径，也不替代 cache preflight。

M4B schema-v3 evaluator 已通过公共 `CreateContainer(image_digest)` 路径收集
`snapshot_prepare`、`overlay_mount` 与 `bundle_prepare` 原始 event，并在 raw-v6 中保留
它们的 operation、Container/Attempt identity、cold/warm 分类和 daemon duration。除纯
fake 非特权契约测试外，指定 commit 的 2026-09-03 一次性 KVM run 已运行真实 OverlayFS
场景并封存 raw-v6/raw-v7：raw-v6 summary 的 `baseline_eligible` 为 `true`，raw-v7 的
`comparison.eligible` 为 `true`，证据等级均为 `baseline`。它们均只完成每场景一个正式
样本，尚未建立稳定、可重复的 cold/warm 性能基线，不支持性能或改善结论。

M4C schema-v5 evaluator 通过公共 `CreateSandbox` 路径保存
`reserve_ip`、`create_link`、`attach_bridge`、`configure_network`、
`configure_firewall`、`verify_network` 原始 event，并在 raw-v8 的每一行重复完整、path-free
的 `network_input`；成功的公共 Ready 投影另写为 `network_observation`，保留分配地址、
网关和回显的 control/preview/egress 策略。除 fake 非特权契约测试外，`3dabc37` 已通过
真实 bridge/veth/route/firewall correctness 门，并在独立 evaluation VM 中运行、封存
cold/warm raw-v8 及外层命令状态、清单与 checksum。每份只有一个正式调试样本，
`baseline_eligible=false`，不能从这些时长得出性能结论；完整证据见
[M4C 正式记录](../integration/rootful/README.md#m4c-2026-09-07-正式验收记录)。

当前环境采集将 evaluator 输出存储与 daemon 观测的受管存储分开记录。
`managed_storage` 通过 `daemon_config_mountinfo_statx_sysfs_v1` 保存 `--image-root`
和已配置 OCI layout 的文件系统、设备、mount options 与 super-options hash，且不公开
宿主路径。M4A 要求该有效 provenance 覆盖当前 layout，M4B image-backed lifecycle 要求
有效的受管存储 identity；缺失、无效或不满足覆盖条件时，才会增加
`managed_storage_environment_unavailable` 并保持 baseline-ineligible。指定 M4A/M4B
封存 run 已满足这些条件；资格门通过仍不替代重复实验、方差检查或 M6 的完整发布门。

`image_import_duration` 包含它的 digest verification 和 layer unpack 子阶段，
因此总操作与子阶段不得当作独立样本相加。Snapshot、mount 和 bundle 是
Container create 中的后续阶段，不得与 image import 隐式合并。Harness 不能用
客户端时钟减去 daemon 事件时间戳；它应当保留 daemon 在同一进程中
计算的 monotonic duration。

`cold`/`warm` 不能只记为一个模糊布尔值。镜像/文件系统样本至少分别记录
content blob 存在性、unpacked chain 存在性、snapshot 新建或同一 operation 幂等恢复、
mount 状态和 page-cache 策略。每个新 Attempt 必须创建独享的 writable snapshot、
merged mount 和 bundle；跨 Attempt 只能复用不可变 content/unpacked layers 与允许的
缓存。只有这些维度相同时，才能直接比较对应阶段。

#### Benchmark harness 与 Prometheus 的职责

| 渠道 | 职责 | 不应承载 |
| --- | --- | --- |
| Benchmark harness | 保留上述全部逻辑指标的逐样本原始值、失败、阶段关联、content/snapshot/cache 状态及资源 inventory；计算 dedup 与 disk usage | 在未同时保留场景、环境和原始样本时作出性能结论 |
| Prometheus | 运行期低基数的 operation total/error，以及经基数测试的粗粒度 duration histogram；label 只能使用有限的 operation/stage/outcome 集合 | 单样本 ID、image digest、path、完整 error、cache key、dedup inventory 或精确磁盘扫描 |

正式 benchmark 的规范证据源是 harness 原始结果，不是 Prometheus 抓取值。
Prometheus 可以验证线上可观测性和辅助定位异常，但不要求将上述每个阶段
和高基数上下文都转成常驻时序列。

#### 文件系统工作负载

计划测量：

- 完整 rootfs copy 准备延迟；
- OverlayFS snapshot 准备延迟；
- cold 与 warm snapshot 准备延迟；
- 按声明方法计算的 allocated/apparent disk usage；
- native 与 OverlayFS 顺序写；
- native 与 OverlayFS 随机写；
- native 与 OverlayFS metadata-heavy workload。

对比必须固定 source content digest、filesystem、mount option、storage device、
cache/drop 策略、workload、文件大小/数量、sync 策略、并发度和采样方法。
Page cache 状态和破坏性 cache-control 操作只能在隔离 benchmark 主机上执行，
并且需要明确授权。

### 可靠性

计划验证或测量：

- 依据已获取资源清单验证 rollback 正确性；
- 具有明确起止边界的 rollback duration；
- 等待既定异步时间后的 cleanup completeness；
- 重复生命周期下的资源增长；
- daemon restart reconciliation 结果和耗时；
- operation retry/idempotency 结果；
- exit outcome 保留情况；
- 重复副作用数量和 `unknown`/`orphan` condition 数量。

可靠性统计必须包含失败。若不同时报告 rollback 是否正确，单独的 rollback
duration 没有意义。

### Coding Agent 工作负载（Proposed）

Coding Agent 场景采用“Agent Runtime Gateway -> mydocker -> 长期 Sandbox Executor
Attempt”的分层模型，详细契约见
[Coding Agent 工作负载与执行契约](../docs/features/coding-agent-workloads.md)。以下均是
未来逻辑指标，不表示 harness、stream/PTY API 或结果已经存在：

| 逻辑指标 | 精确边界 | 必须同时保留的正确性事实 |
| --- | --- | --- |
| `agent_executor_ready_latency` | Gateway 首次发送 `CreateSandbox` 前，到同一 Gateway 进程确认 Executor control endpoint ready | Sandbox/Attempt IDs、image digest、network/workspace/security profile、cold/warm 维度 |
| `agent_command_start_latency` | 同一 Gateway 进程向已 ready Executor 发送结构化 command 前，到该 command 的执行身份和 started fact 可查询 | pipe/PTY、cwd、background、resource policy；不以收到首个输出代替 started |
| `agent_command_first_output_latency` | command 已接受，到 Gateway 收到首个非空 raw frame | stream、sequence、连接与 cache 状态；无输出命令记为不适用 |
| `agent_command_terminal_latency` | command 已接受，到最后一个 raw frame/EOF 之后收到可验证 terminal result | exit/signal/OOM/deadline/cancel、final sequence、output completeness |
| `agent_stream_reconnect_latency` | Gateway 以已确认 cursor 发起 attach，到追平调用时已提交的 target cursor | first available/target/next cursor、gap、重复与乱序检查 |
| `agent_cancel_convergence_latency` | 同一 Gateway 进程发出 durable cancel，到目标进程树确认静止且 terminal reason 持久 | 请求 phase、TERM/grace/KILL 路径、后代/cgroup 空状态 |
| `agent_output_spool_usage` | 固定 output workload 完成或达到 quota 后的 raw logical/stored bytes、allocated bytes 和 inode | quota、retention、truncation/dropped-byte、slow-consumer 策略 |
| `agent_workspace_io` | 固定 workspace tree 和操作序列下的 read/write/rename/metadata workload | filesystem/mount options、tree digest、sync/cache 策略、quota |

这些调用方 E2E 样本由同一 Gateway/harness 进程的单调时钟持有。Daemon、Executor 和
Gateway 各自的内部阶段可以作为因果证据保存，但跨进程 wall-clock timestamps 不得直接
相减。transport timeout、command deadline、idle/no-output wait、readiness timeout 和
Sandbox TTL 必须分别记录。

mydocker evaluator 只评测 Attempt raw byte stream、gap/truncation、terminal outcome、
资源 enforcement 和恢复；独立 Gateway harness 才评测 command-level raw stream 与上述
Agent E2E 边界。ANSI/progress 折叠、重复行合并、secret redaction、摘要质量以及送给
模型的字节或 token 减少量属于 Gateway 指标，不能混入 runtime benchmark 或
Prometheus label。

## 4. 未来 mycluster 指标（`mydocker-cluster` 分支）

在 cluster 分支存在前，所有 cluster 测量都保持 `Planned`。

Cluster 时钟契约：

- 组件内部的 queue、scheduler、controller 和 agent 耗时使用该组件自己的单调
  时钟，绝不减去另一个进程的时间戳；
- 当协议具有 acknowledgement 时，RPC/delivery round-trip 使用调用方单调时钟；
- 跨组件 E2E/阶段指标由单个实验 observer 提交 Task、观察具有因果标识的里程碑
  event，并用同一个单调时钟标记 event 到达时间；这些跨度包含观察/event delivery
  开销；
- 不得相减来自不同进程或节点的内嵌 wall-clock 时间戳。Distributed trace 用于
  因果分解；跨节点耗时归因必须有记录在案的时钟同步和误差方法。

### 调度和控制面

- scheduler throughput：单位时间持久化的决策数；
- scheduling queue latency：Task eligible/enqueued 到 scheduler evaluation 开始；
- scheduler execution P50/P95/P99：evaluation 开始到决策生成或持久化，必须声明
  精确终点；
- Assignment delivery latency：使用带 acknowledgement 的 distributor caller span，
  或单 observer 的 persisted-event 到 agent-observed-event span，并明确所选边界；
- reconciliation throughput 和重试次数；
- controller 与 scheduler CPU/memory；
- heartbeat/Lease CPU、带宽和 state-store 开销；
- 相同输入下 Spread 与 Bin-Packing 的利用率和决策成本。

### 端到端

```text
SubmitTask 被接受
-> desired state 已持久化
-> 已调度
-> Assignment 已送达
-> agent 开始 reconcile
-> image digest 可用（预加载检查或可选 acquisition）
-> Sandbox Ready
-> snapshot/rootfs/bundle 已准备
-> Container Running
-> controller 观察到 Running 状态
```

端到端评测工具遵循上述单一观察者规则：从发送 `Submit` 前一刻到
观察到相关 `Running` 状态。必须同时报告观察者跨度和组件内部耗时，
绝不能相减远端时间戳。control-plane、image acquisition、snapshot preparation 和
runtime startup 延迟必须分别报告；节点本地阶段也必须与调度、状态存储/RPC、投递
和状态观测延迟分开。SubmitTask-to-Running 可以保留为总边界，但不能把可选 image
pull 隐藏在这一个不透明数字中。

### 故障与恢复

- 故障检测延迟：同一观察者从故障注入到观察到检测事件，
  或使用已命名的组件内部边界；
- 重新调度延迟：检测/决策边界到替换 Assignment；
- 节点本地替换启动延迟；
- 总恢复时间/MTTR：故障边界到已声明的恢复观察点；
- 重复存活的 Task/Attempt 数；
- 期望/实际状态不一致的数量和持续时间；
- 每种故障场景下的 Task 成功率。

每次 cluster 实验都必须记录 mydocker runtime base commit。Simulated-agent 结果要
明确标记，并与真实节点 E2E 结果分开。

## 5. 标准场景

当前签入并通过纯 fake correctness 测试的输入是
`prepared-rootfs-loopback-cold.json` 与 `prepared-rootfs-loopback-warm.json`；
两者的 `environment.labels.result_kind` 都是 `raw-debug-evidence`。这表示
场景/harness 代码存在，不表示真实 kernel 场景已运行或测量，更不表示已经建立
baseline。独立的 `lifecycle-stress-100` 顺序 correctness 压力配置已实现，
使用一台预检通过的低影响 VM、一个稳定 Sandbox、100 次顺序的 restricted Attempt，
逐次检查释放、原 ID Start 重放，并在 14 个 checkpoint 采样和重开 daemon。
运行须保留同一批的 100 份逐次原件、14 份采样和最终退出/资源核验。较短的 32 次门有
独立的 scope 与既有证据。此处记录配置契约，原生结果须按具体 commit、环境和 run
另行记录，长期、跨 VM 重复与性能结论各自需要证据。见
[顺序压力门](../docs/features/lifecycle-stress-acceptance.md#100-次顺序生命周期门)。
下列名称及其数字后缀仍是未来配置。

### mydocker

```text
cold-sandbox-start
warm-attempt-restart
oci-layout-import
layer-unpack-cold-warm
content-dedup
snapshot-stage-breakdown
concurrent-start-1
concurrent-start-10
concurrent-start-50
concurrent-start-100
lifecycle-stress-1000
lifecycle-stress-10000
overlayfs-vs-copy
native-vs-overlayfs
rollback-failure-matrix
daemon-restart-recovery
network-lifecycle-bridge-cold
network-lifecycle-bridge-warm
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

每个已实现场景都要定义前置条件、公开 API 顺序、workload、成功条件、清理条件、
timeout 语义、并发度、cold/warm 状态和记录指标。数字后缀只是请求的迭代/并发
配置，不证明项目已完成该规模测试。

### 未来 mycluster（`mydocker-cluster` 分支）

```text
scheduler-10-nodes
scheduler-100-nodes
scheduler-500-simulated-nodes
tasks-100
tasks-1000
tasks-10000
spread-vs-binpack
agent-crash
controller-restart
rpc-delay
packet-loss
duplicate-rpc
```

Cluster 场景还必须定义 simulated/real node、Task arrival distribution、resource
distribution、scheduler policy、Lease 配置、故障时机和收敛条件。

## 6. 实验环境清单

每次正式 benchmark 必须记录：

```text
experiment_id
scenario name and version
scenario digest_sha256
evaluator binary build commit and build settings
operator worktree head, branch, status and diff references
daemon binary Go/VCS build identity from GET /v1/info, including unavailable reason
runtime base commit (cluster experiments)
Go version
build flags, tags, CGO/race/profiling settings
Linux distribution
kernel version and boot parameters relevant to the scenario
CPU model, topology, core count, frequency/governor policy
memory capacity and relevant limits
filesystem type and mount options
storage device/model and relevant cache policy
cgroup mode, delegated root and enabled controllers
network mode, NIC/virtualization and relevant firewall backend
rootfs/image digest
OCI Image Layout digest/checksum and source byte accounting
content present/missing state and unpacked-chain state
snapshot/mount reuse state and page-cache state
Sandbox configuration
Container/Task resource requests and limits
daemon, supervisor and cluster configuration
concurrency
sample count
warm-up count and duration
cold/warm definition and cache state
profiling enabled or disabled
timing family and clock/observation source
background workload/noise controls
start time and timezone
raw result location and checksum/reference
```

清单必须记录对主机做过的实质修改以及如何恢复。缺少关键环境字段的运行只能降级为
调试记录，不能支持正式性能结论。

## 7. 结果格式与状态

当前 lifecycle harness 分别接受 M3 scenario-v1、M4A scenario-v2、M4B scenario-v3 和
M4C scenario-v5；filesystem benchmark 使用独立 scenario-v4。它们分别使用当前
raw-v2/raw-v5/raw-v6/raw-v8 与 filesystem raw-v7，旧 raw-v3/raw-v4 编号不被重定义；
每次正式实验还必须保存：

```text
人类可读摘要（README.md 或 summary.md）
+
机器可读原始观察（当前为 result.jsonl）
+
环境清单或其引用
```

原始观察必须保留成功、失败、重试、timeout 和样本顺序；摘要引用原始数据，不能
替代原始数据。JSONL 末行 `run_summary` 是机器可读的语义完整性封印，但不能替代
外层 `fsync`/close、命令退出状态或结果文件 checksum。

结果至少包含：

- 实验、场景和环境标识；
- scenario SHA-256、evaluator binary build commit、operator worktree head/脏状态，
  以及 `GET /v1/info` 返回的 daemon binary identity 或明确 unavailable reason；
- 指标名、采集渠道（harness、daemon stage event 或 Prometheus）、计时族、
  精确边界/时钟、单位和样本数；
- warm-up 样本排除规则；
- 最小值/最大值和适用的中心统计量；
- 当样本量和指标适用时的 P50/P95/P99；
- 错误、失败数/失败率和重试数；
- 带解释的离群值处理；
- 结论、局限和是否具备可比性。

不得创建虚假样例结果。Roadmap 跟踪只使用 `Not started`、`In progress`、
`Implemented`、`Measured` 和 `Verified`；设计文本可以使用 `Proposed` 或
`Planned`。`Implemented`、`Measured` 和 `Verified` 不是同义词。

## 8. Benchmark 工作流

```text
1. 定义有版本的场景和指标边界。
2. 验证该场景的语义正确性和清理行为。
3. 记录完整环境清单。
4. 按场景执行 warm-up。
5. 建立重复 baseline 并保留原始观察。
6. 检查方差、失败和环境噪声。
7. 只 profile 已证实的瓶颈。
8. 形成一个可证伪的优化假设。
9. 进行一项受控修改。
10. 在相同条件下重新构建并运行相同场景。
11. 比较 effect size、分布、错误和资源行为。
12. 记录结论、无结果和局限。
```

若优化过程中正确性发生变化，接受 benchmark 数据前必须重新验证。更快但错误或
泄漏的生命周期属于回归。

## 9. 性能对比规则

Before/after 运行应尽可能固定：

- machine/VM placement 和 host contention；
- kernel 及 boot/runtime 配置；
- Go version、dependency、build flag、tag 和 binary mode；
- image/rootfs digest 和 filesystem/storage 设置；
- workload、输入数据、生命周期顺序和正确性检查；
- daemon/Sandbox/resource/network 配置；
- concurrency、sample count、warm-up 和 cold/warm 定义；
- profiling/race/debug 设置；
- observation 工具和指标计算版本。

安全可行时，应通过交错或重复 block 等顺序减少时间偏差。若某字段无法固定，必须
列出差异，并避免把变化仅归因于代码。不同分支或环境的数字不同，不能自动称为性能
提升。

在可比较的原始数据和计算可用前，不得报告优化百分比。若使用 confidence 或
uncertainty 方法，必须说明方法。

## 10. 噪声与统计原则

- 不得从单个样本得出正式结论。
- warm-up 观察与正式样本分开。
- 明确区分 cold 和 warm 场景。
- 适用时报告分布或分位数，而不只报告平均值。
- 保留并统计失败或 timeout 样本。
- 没有预先定义并解释的规则及 raw/filtered 双视图，不得删除不利离群值。
- 方差变化时检查机器负载、频率变化、storage/network 噪声、GC 和后台活动。
- 可能存在顺序效应时，随机化或交替安排对比顺序。
- 根据稳定性或不确定性选择 sample count 和 duration，而不是根据期望结果选择。
- 只有稳定受控环境和历史方差存在后，才能定义性能回归门槛。
- 初期普通 CI 不使用易抖动的 wall-clock threshold 作为 hard gate。

## 11. 性能剖析（Profiling）

未来可能使用：

```text
Go pprof
Linux perf
strace
/proc observations
/usr/bin/time or equivalent resource accounting
```

工具可用不代表可以在普通主机上使用。`perf`、`strace`、namespace/mount/cgroup
检查和 workload profiling 都必须遵循环境 preflight 与数据/安全规则。

Benchmark 先于 profiling。Profile 必须记录精确 benchmark 场景、commit、binary、
duration、sampling 配置和开销。启用 profiling 的 latency/throughput 不得与普通
build 直接比较。Profile 用来支持解释；只有重新运行普通 benchmark 后，才能证明
改动产生了提升。

默认不提交大型原始 profile。审查敏感路径和数据后，只提交必要命令/配置、小型必要
产物、摘要和可复现说明。

## 12. 资源泄漏 Stress 方法

标准方法：

```text
preflight 并清理已知测试资源
-> warm up 以初始化有界 cache
-> 记录 baseline inventory
-> 执行重复或并发生命周期操作
-> 验证操作结果
-> 等待已声明时间以完成异步清理
-> 只触发已记录且安全的 reconciliation/GC 动作
-> 记录最终 inventory
-> 比较趋势并检查自有残留资源
```

Inventory 包括：

- mount 和 mount namespace；
- veth/interface、route、firewall rule 和 IP allocation；
- cgroup 和 populated 状态；
- daemon/supervisor/workload process 和 zombie；
- open FD 和 goroutine；
- daemon/supervisor RSS 或其他已声明内存指标；
- 持久 operation/Sandbox/Attempt/snapshot record；
- keeper/shim process 数。

M5 的 `supervisorloss` 正确性场景在同一来宾测试进程内记录一次原 PID1 故障的单调观察跨度，并分别采样该 Sandbox 的 keeper 与该 Attempt 的 PID1 的 RSS、线程与 FD。原件需与固定进程身份、公开 Wait、拒删和保留资源共同核对；每个阶段的含义见[原 supervisor 故障场景](../docs/features/daemon-oscrash-acceptance.md#原-supervisor-故障场景中的资源读数和时间边界)。单例样本用于解释这次恢复，基线或百分位需要另外定义重复实验。

不得简单要求所有计数立即回到零增长。必须分类：

- 有意保留的有界 cache/pool；
- 已记录且最终收敛的延迟清理；
- 具有保留策略的有界历史；
- 与泄漏一致的持续增长或可确认归属的残留。

应随迭代次数或时间设置多个检查点。只有最终 delta 无法区分 warm-up 与持续泄漏。

## 13. 故障注入

故障必须确定、可复现、可关闭、限定到已命名实验，并与正常生产默认路径隔离。
优先使用 interface wrapper、test double 或明确的 test-only build。记录注入点、
触发次数、预期效果以及故障是否实际发生。

### mydocker 故障集合

- rootfs/content/snapshot 配置失败；
- mount 或 bundle 持久化失败；
- network/IPAM/link/route/firewall 配置失败；
- cgroup 创建、控制或挂接失败；
- child/init 进程创建或 start gate 失败；
- 进程收到 `SIGKILL` 或 supervisor 丢失；
- daemon 在每个持久化阶段崩溃；
- metadata 部分写入或写入失败；
- 响应丢失和重复生命周期请求；
- teardown/rollback 逆操作失败。

每个场景都要验证 phase、durable intent、返回/可观察 error、rollback 顺序、残留
资源、restart reconciliation 和 retry outcome。

### 未来 cluster 故障集合

- agent 崩溃和重启；
- controller/scheduler 重启；
- RPC 超时、响应丢失和重复 RPC；
- 丢包、延迟和临时节点网络分区；
- Lease 过期/节点故障以及旧节点返回；
- 过期的 Assignment/status generation。

Cluster 故障必须分别报告检测、重新调度、节点本地启动、controller
观测、总恢复时间、重复存活工作负载和不一致状态。

## 14. 简历与外部表述规则

只有同时满足以下条件，指标才能用于简历、release 或公开性能表述：

- 功能已实现，且 correctness 场景通过；
- benchmark 场景可重复且有版本；
- environment、commit、build、输入和配置均已记录；
- 机器可读原始观察仍可访问；
- before/after 条件可比，或差异已披露；
- profile/hypothesis 能解释受控改动为何应影响该指标；
- profiling 后的普通 benchmark 确认了效果；
- failure behavior、variance 和 limitation 均已报告。

不得预填 `[X]`、`[Y]` 或 `[Z%]` 等占位符。没有与明确范围相匹配的证据时，
不得把项目描述为高性能、低延迟、生产级、高可用或零泄漏。测量出现前，只能说明
指标或场景处于 `Proposed`/`Planned`。

### 八轮固定命令的慢消费者压力

`TestNativePublicExecutorStreamStress` 是默认关闭的公开 OCI 正确性压力门。一次专用来宾
在同一个 Attempt、同一个 E 下顺序完成八次固定生产、暂停消费、从游标续读、真实取消与清理。
每轮保存输出字节守恒、真实磁盘长度、原进程 FD/RSS、cgroup 当前任务与内存、原命令
子组和清理状态。初始、暂停、清理共 17 个检查点，有界历史与原物理资源分别核对。
门的输入、证据名及判据见[公开 Executor](../docs/features/external-executor-runtime-abi.md#同一-executor-的八轮慢消费者压力)。

### Public Executor lifecycle in a disposable Linux/amd64 VM

`TestNativePublicExecutorLifecycle` exercises one image-supplied reference Executor
through the production daemon socket. Its public requests import the generated OCI
layout, create a loopback Sandbox, create and start the approved Executor, request
SIGTERM through KillContainer, wait for clean application exit, then delete the
Container and Sandbox. An authenticated client of the same actor reads each adopted
receipt before Start and after Delete. The test also checks the guest's remaining
mounts and dedicated cgroup. It does not measure latency or throughput.

Build the tagged daemon test, the static shim and the unchanged static external E
from the same revision and module cache. Use the rootful disposable-VM workflow
and its `MYDOCKER_ROOTFUL_*`, `MYDOCKER_ALLOW_PRIVILEGED_TEST` and
`MYDOCKER_DISPOSABLE_ENVIRONMENT` inputs. The VM must have working AppArmor,
its selected parser/ELF interpreter/libc, securityfs, cgroup v2, private mount
propagation and two dedicated additional ext4 filesystems. Mount their roots
at `/m5e` and `/m5q` with mode 0700 and allow execution. The latter needs
ext4 project accounting and enforcement. Both start empty apart from lost+found.
Install the static E at `/opt/m5e/trusted-executor` and the static shim at the
rootful suite's trusted path. Supply `/opt/m5e/fixture.json` as a root-owned
0400 or 0600 file with these fields:

```json
{"schema":1,"candidate":"<40 lowercase git hex>","vm_uuid":"<lowercase DMI UUID>","boot_id":"<kernel boot UUID>","plain":"<m5e major:minor>","quota":"<m5q major:minor>","executor_sha256":"<hex>","shim_sha256":"<hex>","parser_path":"<absolute parser>","parser_sha256":"<hex>","interpreter_path":"<ELF PT_INTERP path>","interpreter_sha256":"<hex>","libc_path":"<absolute libc>","libc_sha256":"<hex>"}
```

Inside that disposable guest, run the prebuilt binary:

```sh
MYDOCKER_PUBLIC_EXECUTOR_NATIVE=disposable-kvm-public-executor-v1 \
  ./mydockerd.test -test.v -test.count=1 -test.timeout=6m \
  -test.run='^TestNativePublicExecutorLifecycle$'
```

Retain stdout/stderr and `/m5e/evidence` before discarding the VM. A manifest reports
the last stage reached, candidate, boot, VM identity and outcome. Preflight can
fail before an evidence directory exists. Preserve the guest test output in that
case. The generated OCI contains a fresh private application token and is not
part of the evidence export.

For the separate public Workspace and I/O correctness case, supply two dedicated guest data disks with independent serials, each containing one ext4 partition. Mount the plain partition at `/m5e` and the project-quota partition at `/m5q`. In the same disposable guest, select `MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=workspace-io` and `-test.run='^TestNativePublicExecutorWorkspaceIO$'` with the opt-ins above. Preserve the raw full mount tables, signed intent, seven sources, cgroup readbacks, E incarnation and file digest across reconnect, released lease and project retirement under `/m5e/evidence`. The case uses one Attempt and a small normal file. It does not measure throughput.

`crossboot` 是独立的已退役生命周期恢复验收。宿主在两阶段之间保存第一阶段原件，
核对同一个受限 QEMU 进程和系统盘，要求相同 VM UUID、不同 boot ID、逐阶段 Go 成功流、
旧强进程身份拒认、原公共结果精确重放，以及两轮公共清理后实际无残留。
当前没有该候选的原生运行结果。运行中 Attempt 跨 boot、quota/Workspace、长期压力与
M6 度量分别验收。[两阶段流程与证据](../docs/features/retired-lifecycle-crossboot.md)

### 固定工作负载流验收的串行复验清单

以下各项可使用同一个冻结 revision，角色之间分别启动新的 VM。普通 correctness 先显式运行
`./integration/testdata/trusted-executor` 中的 `TestHTTPPausedConsumerReattachesAfterBoundedFlood`、
`TestDirectCancelRaceNeverInventsExitCause`、`TestPTYBytesResizeAndCloseStdinRefusal` 和
`TestHTTPResponseLossKeepsOriginalCommand`，并分别保留 ordinary / race 的原始结果。
`go test ./...` 会跳过 `testdata` 目录。

| 顺序 | 已有原生入口 | 应核对的结果 |
| --- | --- | --- |
| 1 | `logs` / `TestRootfulM5LogCompletionAcceptance` | 公共 Container 历史分页、输出完成状态与清理 |
| 2 | `output` / `TestRootfulM5OutputQuotaAcceptance` | 准确二进制或截断的共享输出，128 KiB encoded spool、继续排空、停止后重开 |
| 3 | `reconnect` / `TestRootfulM5ReconnectAcceptance` | Running 期间 daemon 重开、原 keeper/init、输出前后缀、重连与自然退出 |
| 4 | `devpts` / `TestRootfulM5PrivateDevptsAcceptance` | 私有 devpts 的内核挂载与清理证据 |
| 5 | 固定会话组件 `executor-session-prepare`、`executor-session-native` | 同 E 下 pipe Cancel、PTY 命令继续、40×100 resize、实际 Wait、EOF/FD 和原 `/dev` 恢复 |

前四项复用 [rootful 角色与阶段命令](../integration/rootful/reacceptance/README.md)。使用
`low-impact-v1` 配置，每个角色依次结束 native、collect、正常关机、close 和 verify 后才
开始下一角色。第五项复用 session R2 的独立 component driver/原件校验器，须对目标
revision 重新冻结来源、构建出的 supervisor/shim 和计划。以上各次保留宿主互斥锁、真实
CPU/内存/swap/pids/I/O 限额读回、候选、UUID、boot ID、逐阶段退出码、原始归档和清理证据。

已核对原 R6 候选 `652d1d12` 的四个独立角色结果，依表顺序分别通过 5、3、3、4 个含子用例；
四份归档及各自 UUID 由[原验收记录](../docs/m5-reacceptance-20261023.md)给出。
固定会话原生 R2 的候选为 `cde69297`，归档 SHA-256 为
`a432ae9c4c0f2cb3a67d98b2c1374490ac966e5135d7ceea62ac2a2709719a88`；
[原生会话记录](../docs/features/executor-session.md#session-native-r2-result)说明原
E/A/C、两条固定命令与清理范围。这些结果分别按历史候选保留。公开 OCI Executor
对命令层慢读、断线续读、Cancel 竞争、PTY 的组合验收，以及高输出下的内存上界
仍需相应原生证据。阈值内的 spool 大小和一次关闭后的宿主 RSS 均不足以证明内存增长上界。
