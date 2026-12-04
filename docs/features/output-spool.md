# Attempt 输出文件配额

状态：M5 增量在指定 commit `715fee8b38a8a7ce05e6c11c0fb145e49868cc7c`
达到 Verified（两个固定正确性场景）。2026-09-08 的新 KVM 验证正常二进制输出、
共享配额截断后继续排空、自然退出 23、Stopped 后 daemon 实例重开和最终清理；
独立证据门、正常停机与封存均通过，见
[正式记录](../../integration/rootful/README.md#m5-output-quota-2026-09-08-正式验收记录)。

固定策略、API/domain、FileStore v13、bundle/config v5、原始 Store、双流消费与
finalization、独立 quota 读取接口以及实际 EnsureInit/runInit 链路已接通。
完整 config/launch 在 fork 前持久化；原配额 authority 的策略头在 start gate 前持久化。
当前工作树的 capability discovery 已增加 `logs.quota.page` 和 `logs.quota.completion`
revision `1`，仅在实际 quota 读取依赖就绪时声明；此新增协商契约通过普通测试，未扩展上述
指定 commit 的真实执行验收范围。
此验收不覆盖 Running 重连、nil legacy 的组合门、OS crash、reboot、I/O fault、
长期 stress、完整 hostile-workload 边界或 M5/M6 完成。

2026-12-02 在候选 `88562fa8` 上复验相同的两个 prepared-rootfs 场景。正常输出场景
完整保存了 8,193 字节 stdout 和 4,097 字节 stderr。超额场景的两路各写入 8,388,608
字节。共享预算先保留了 65,168 字节 stdout，随后继续排空两路，精确计数为丢弃
8,323,440 字节 stdout、8,388,608 字节 stderr。两个 Attempt 均自然退出 23。
Stopped 后重开 daemon，两种终态的完成记录和已保留字节均与原记录一致。[12 月原始结果索引](../../integration/rootful/reacceptance/evidence/2026-12-02-output-quota.json)

## 固定策略和计量边界

Sandbox `spec.resources.limits.output_spool_limit_bytes` 是可选 int64；它不是调度 request，
也不是 cgroup 参数。缺省/nil 保留原来的无总量配额日志行为。显式 null、零、负数、
非整数、数值溢出以及范围之外的值均拒绝。首版允许 131072 至 1073741824 字节，
这些是资源策略常量，不是性能测量或硬件容量推断。

`internal/outputquota.Resolve(N)` 返回完整 `encoded-spool-v1` 策略：

- `max_spool_bytes=N` 限制整份编码后的 `workload.log`，stdout/stderr 共享预算。
- `control_reserve_bytes=65536` 包含在 N 内；数据记录的编码总长度最多 N−65536。
- 最多三个控制记录，每个含 framing/commit 在内最多 16384 字节。
- 每个数据记录 payload 最多 32768 字节。
- `overflow=truncate-and-drain`，不支持覆盖、隐式轮转、摘要替换或按需扩大预算。

策略包含明确 schema version、全部固定字段及 typed JSON SHA-256；缺字段、null、
未知字段、大小写别名、重复键和尾随 JSON 均拒绝。bundle 和 runtime config 将数值
意图与完整策略、digest 一起验证；只提供一个 digest 不能代表有效或已执行的策略。

当前数据帧实际开销是 `156 + len(container_id) + len(attempt_id)` 字节。每个 ID
最多 128 字节，因此一字节分片可以使编码文件达到 payload 的 413 倍。按 payload
计数无法提供文件边界，本协议必须在写入前按完整编码长度核算，并检查加法溢出。

N 不是磁盘分区、Workspace、snapshot 或所有历史 Attempt 的总配额。文件系统块取整、
固定 config/launch/terminal 元数据和 terminal 原子提交临时文件须另列有界控制预算；
若需要保证磁盘耗尽时仍能发布控制记录，必须先建立真实空间保留，不能把内存中的
预算算术宣称为物理预留。跨 Attempts 保留历史的总量、retention 和全局 admission
仍需独立实现，不能依赖上层及时轮询或 Delete 时删除原始证据来维持单次输出上限。

## 版本、传递和恢复

API 数值经 daemon 无别名投影进入 Sandbox，创建 Attempt 时复制为 immutable
resolved limits。更改配额改变原 Sandbox 请求 fingerprint，以及派生 Container 的
spec identity；配额不能在原 operation replay、旧 Attempt 或已发布 config 上重绑定。
Container 的 client request fingerprint 仍保留现有规范：resolved limits 来自父
Sandbox，不能偷偷加入未由该请求提供的新字段。

FileStore v13 写入可选配额，不增加空集合或给历史 Attempt 默认补数值。v1–v12 的
完整记录和 opaque Sandbox/Container operation responses 不得出现新 quota 字段，
包括 null；旧 schema checksum 按原字段投影验证，保留原始 replay bytes、fingerprint
及创建所有权。有效旧文件可迁移到 v13；不一致或损坏的文件拒绝且不重写。

非 nil 配额选择 bundle/config v5，可组合既有 v1 受信执行、v2 restricted policy、
v3 devpts 或 v4 Workspace 语义；配额不提供 UID/capability/LSM 隔离，也不改变旧
OCI User 策略。nil 始终保留原 v1–v4 bytes、checksum 和 wrapper evidence。
新版本完整验证原有 security/view/Workspace 字段，再验证 output 配额；旧版本遇到
新 quota vocabulary 必须拒绝。quota config 只适用于 init，不适用于 keeper。

`InitProcessRequest.OutputSpoolLimitBytes` 经 slim 的独立复制进入 InitLaunch，参与
bootstrap evidence 和最终 wrapper config digest。实际 bundle 的 resolved limits
保存同一数值及完整策略。cgroup provider 仍只写 CPU/memory/pids controller，原
`effective_limits` receipt 只包含其真实读回，不增加“output 已执行”字段。

`EnsureInit` 使用既有 immutable config/launch journal 重放，不打开或重置由 init
持有的日志文件。同一 owner 重试必须保留原数值、完整策略与 wrapper evidence；
修改或去掉配额在进入宿主进程操作前拒绝。已有日志仍由 init 的显式配额 opener
验证和恢复预算，不按“新 launcher 实例”重新给配额。

### 按原 owner 目录打开日志

持有原 Attempt owner 目录描述符的 init 可以用 `logstore.OpenAt` 打开一个
日志文件名。调用方负责确认并持有该目录的来源。入口通过原描述符检查同一
有效 UID 和 `0700` 权限，再用 `openat2` 在同一挂载内取得日志。已有文件须为
同一 UID 的 `0600` 单硬链接普通文件。创建、名称读回和父目录同步都使用同一
目录描述符。目录改名后，原位置的新目录和日志独立于这次打开。

`OpenAt` 借用调用方的目录描述符，成功返回的 writer 持有独占日志文件。
它与按路径打开的 writer 共享文件锁、恢复、配额和封存格式。重开有配额的日志时，
调用方仍须提供原 Attempt 的完整 `QuotaBinding`。

## 日志执行与完成的组合契约

以下是已接入 core/shim 的执行契约；普通文件与注入测试不构成真实 VM 效果证明。

保留能够完整提交的原始字节前缀。预算边界只够一部分 payload 时，可写下能够完整
编码的前缀；连一字节数据帧也容不下时不能写空帧。首次实际丢弃后永久停止两路数据
追加，提交一次绑定原 owner/config/policy 的截断记录，然后继续排空并丢弃两条管道。
恰好占满且没有额外字节不等于已发生截断。配额耗尽不是 `io.Writer` 错误，不能因此
中止管道复制；真实 write/Sync/Close 错误仍须保留为故障，不能冒充正常 quota。

计数须区分 retained payload、retained frame、encoded data 和 dropped bytes。丢弃
期间只用固定内存计数，不能为每个字节或分片追加事件/诊断。计数溢出必须明确失去
精确性，不能回绕。daemon 重开不重置同一 shim 的预算；shim 崩溃缺少最终证明时，
无法确定的 dropped 总数不得写成零。

新日志控制格式不能由旧 schema 2 footer 伪装。真实 child Wait、退出 identity、双路
drain 都成立后，继续使用 terminal 持久→一次 finalization 尝试结束→发布 terminal
的顺序。未丢字节的终结才可报告完整输出；截断后即使 exit 0/23、所有后代退出、
双路 EOF，也只能报告截断后的终结事实，不能投影成旧 `complete`。历史 terminal
不补推 finalization，Created 取消和未知 exec 不捏造完整输出。

正常 workload 也可能在 Start 的 gate release 后立即退出，此时 supervisor finalization
暂时不可观测会保留 active Start。公共 Wait/终态 watcher 不推进这个客户端 operation；
调用方须依原 operation 的重试契约取得 Start 响应，不能把已封存日志或终态读取当成
Start 成功。本轮 M5 验收的有界 503 重放和失败清理规则见
[重新验收记录](../m5-reacceptance-20261023.md#第五轮结果与第六轮-start-夹具)，
它不改变生产客户端或引擎的 deadline/状态契约。

策略头、截断或 finalization 的 partial tail 不得作为普通可删除数据尾部恢复；
坏 checksum、身份或策略漂移、尾随数据、Sync/Close 不确定均保持显式错误，不通过
重开清空预算。nil 旧日志的 schema 1/2 读取和尾部恢复规则保持不变。

独立 core 当前采用 `QuotaBinding{Owner,Identity,WrapperEvidenceSHA256,Policy,PolicySHA256}`
显式打开绑定日志。schema 3 控制记录使用现有 48-byte prefix、MDLG/schema/严格 JSON、
40-byte commit 和 prepared→Sync→commit→Sync；策略头固定 offset 0，允许顺序为
`policy,data*,[truncated],final`。三条控制最多合计 48 KiB，64 KiB 控制预算中的剩余
16 KiB 不借给数据。cursor/sequence 只数实际保留的数据帧。

截断标记保存完整 retained inventory、此前 raw 编码前缀长度/摘要和首个 dropped
stream/bytes；其同步完成后消费才能返回配额丢弃成功。marker 后 writer 重开或丢弃
计数饱和将 `dropped_counts_exact` 置 false，不能将持久 marker 的下界当最终总数。
`FinalizeOutput` 的结果明确区分 legacy SealRecord 与 quota final，不能互相转换。
Reader 的 quota header/marker 也需同 FD/父目录同步和 Close 成功；没有原 terminal
权威的观察不得返回 Final。尚未观察到 marker 不等于全部字节完整。

固定缓冲消费不能依赖 HTTP consumer 的速度；daemon 断线仍排空，Cancel 不等待
Store 预算锁。分页应同时约束帧数、payload/编码分配及并发请求。Go context 不保证
打断已经进入内核的阻塞 fsync；故障下无法确认 drain/finalization 时必须保留不完整
事实，不能对磁盘阻塞作不存在的硬时限或完整性承诺。

本增量只保存 Attempt 根 stdout/stderr。上层 Gateway 的日志转写和摘要不能替换 raw
bytes；Executor 内部 command/PTY 完成与本 Attempt 日志边界分别定义。后续公共
quota/truncation revision 必须先完成实际执行与独立读取校验，不能提前发布 capability。

## 独立 quota 只读接口

显式配额 Attempt 使用以下两个 GET 端点，公共响应 `schema_version=1` 与磁盘控制
schema 3 分别版本化，不改变旧的 logs/completion schema。

- `/v1/containers/{id}/logs/quota?attempt_id=...&after=...&limit=...`
  对应 `Client.QuotaLogs`，limit 为 1–100（服务端省略时为现有默认页大小）。
- `/v1/containers/{id}/logs/quota/completion?attempt_id=...`
  对应 `Client.GetQuotaLogCompletion`，不收集 payload。

Gateway 可通过 `/v1/capabilities` 中的 `logs.quota.page` / `logs.quota.completion`
revision `1` 识别这两个协议。daemon 仅在精确 output authority 查询、quota snapshot locator
和可信 artifact root 都已配置时同时声明二者；依赖门与实际读取共用，不打开具体日志或
探测 workload。单独的 legacy completion locator 不满足 quota 声明条件。服务端若收到
上述任一声明却缺少完整 quota 读取边界，将返回 `internal`，不会发布误导性 discovery。
能力声明不是特定 Attempt 的策略或输出状态；nil 策略、身份漂移、缺失或损坏 artifact
仍按下述读取契约拒绝，也不承诺 stream attach、背压、长期 retention 或安全验收。

二者共享 `status`，含策略 profile、数值 N、整文件 `encoded_spool_bytes` 与
`retained` 的 opaque cursor、两路 sequence/payload bytes、encoded data bytes。
分页同时返回非 null 的 frames、明确 next_cursor 和 has_more；它们来自同一份完整
文件扫描。cursor/sequence 只数数据帧；`has_more=false` 只表示这个快照已无更多
保留帧，不代表 EOF、Wait satisfied 或没有损失。

| state | 可确认事实 | dropped |
| --- | --- | --- |
| `unsealed` | 有完整校验的策略/保留数据，尚未观测到持久截断或匹配 final | 必须省略，不能解释为丢失 0 字节 |
| `truncated_unsealed` | 已有持久首 drop marker，尚无匹配终态 final | 两路持久下界，`counts_exact=false` |
| `final_complete` | 原 child_exit terminal 匹配 final，真实终结且无损失 | 明确 0/0 与 `counts_exact=true` |
| `final_truncated` | 原 child_exit terminal 匹配已截断 final | 最终下界与独立 exact 标志；重开 writer/饱和时仍可 false |

`truncated_unsealed` 不声称进程仍活着，只表示没有确认输出终结。无 marker 只能说
尚未观测 loss，不能捏造最终 0。丢弃字段名称为 `stdout_bytes_lower_bound`、
`stderr_bytes_lower_bound`、`counts_exact`；前两者只在 exact=true 时等于总量。
四态与生命周期 Wait 独立，非零退出和 signal 终结均不得改写输出完整性。

所有必要的零数值、空 cursor、false 与非 null 集合必须显式出现；未知、重复、
大小写别名、缺失、null、溢出、矛盾状态/计数/游标都拒绝。服务和客户端都校验
exact Container/Attempt；首帧 global cursor/stream sequence 推导页前两流数量，逐帧
校验各流递增和总量；已返回 payload bytes 与未返回帧数的 1–32768 字节可行区间
必须共同满足 retained inventory，不能仅依靠独立 frame checksum。
页数最多 100、单 payload 最多 32 KiB；客户端只按现有
transport-loss 规则重发同一只读 URL，不向旧端点 fallback，不创建 operation。
原 `/logs` 和 `/logs/completion` 遇显式 quota 一律 `FailedPrecondition`，field 为
`logs.quota`；nil 旧路径/响应保持原样，quota 端点遇 nil 策略亦明确拒绝。

每个 daemon Service 最多同时允许 4 个 quota 扫描/响应投影；满额立即返回
`Unavailable`，不建立无界等待队列。这是实现资源边界，不是吞吐或时延承诺。
读取门不持有 state 事务或 Store 预算锁；现有 HTTP 连接/响应超时仍独立适用。
每次 data page 最多分配 100×32 KiB 的原始 payload，JSON/base64、公共复制及
固定大小的 config/terminal 读取另占有限空间；不因 N 最大为 1 GiB 而加载整日志。

生产 reader 用一次 state View 取得 immutable create binding 和 adopted receipts，再从
原 owner 的固定 `shim.json` 读取完整 RuntimeConfig，派生 `WithOutputQuota`。state resolved N、config N、完整固定
policy/digest、owner/Container/Attempt/Sandbox、原 wrapper digest 必须一致。
不从日志头推测策略，也不走 registry discovery/registration。没有 adopted init、
配置或日志缺失、partial tail、损坏、身份漂移均不能成功返回 unsealed。
任一 state View 已有 captured outcome 时，原 terminal 文件缺失同样是错误；只有
尚未捕获终态的 Created/Running 才可在 terminal 尚不存在时返回 unsealed。

普通 init 的 adopted receipt 记录 wrapper 摘要。Executor 在 bundle 和 rootfs 就绪前已
记录 newborn init。读取其输出时，daemon 在同一事务取得原 admission、newborn、image
bundle 与最终 rootfs receipt，复算两个 actor receipt 的校验和，核对 owner、Sandbox、
Attempt、actor incarnation、birth 和 bundle 来源，再采用最终 rootfs 所记录的 wrapper
摘要。daemon 重新计算 v8 配置的 wrapper 摘要和整份原文件的 SHA-256，并与该 receipt
及 admission 比对。后续读取的两次状态查询覆盖这组原件。缺少原 `shim.json` 的旧
Executor 读取失败。读请求不从日志头或后续请求补建文件。

`OpenQuotaReader` 先执行带 context 的不收帧校验；随后的 `ReadQuotaSnapshot` 在
同一只读 FD 的共享提交锁内完整扫描，并将 retained/status/page 绑定在同一快照。
读取同步该 FD 和可信 parent directory，再复核 inode/长度；关闭/取消失败会清零
全部结果。limit=0 只校验计数，不收帧。ctx 可在每个读取/路径/同步前检查，不能
打断已经进入内核的 fsync。没有匹配 terminal 不返回 final；若非 child_exit terminal
对应日志中存在 final，则是矛盾错误，不能隐藏为 unsealed。

读取结束后再次比较 config/terminal 的完整原始 bytes、inode、固定 owner 父目录和
日志 inode；第二次 state View 拒绝 Delete/ID 复用/原 owner 或 receipt 变化，允许
普通 phase 进展。随后再做一次 artifact fence，连第二次 state 查询期间的文件替换
也拒绝。已捕获的 exit/signal 与 terminal 矛盾返回错误。观察不 append、不 repair、
不创建文件/owner、不补 seal，也不替代恢复或 Wait。

## 验证边界

普通测试覆盖固定策略范围和完整 JSON、双向 pointer clone、v1–v12 文件迁移与新词汇
拒绝、v13 reopen、v1–v4 wire golden、v5 bundle/config 的重放及变异拒绝、真实 init
配置构建与 cgroup receipt 不变。实际 `EnsureInit` 的非特权注入测试先检查完整
config/launch intent 已持久，再在 cgroup 查询边界停止，不 fork、不打开 namespace。
重建 launcher 后重试保留已截断临时 spool 的 bytes/inode，改配额或取消不会绕过
原意图；nil 和 security/view/Workspace 组合配置分别覆盖。新增普通测试覆盖真实临时
spool 四态、非 UTF-8/NUL 分页、writer/daemon reader 重开、旧端点拒绝、严格 DTO、
UDS/client transport retry、状态与 artifact 竞态、取消/Close 注入和有限读取准入。非特权测试不创建
namespace/mount、不执行 workload probe；真实 quota 洪泛、慢消费者、Cancel、终结
和清理必须在后续全新一次性 VM 单独验收。
