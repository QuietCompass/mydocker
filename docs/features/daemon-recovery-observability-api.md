# Daemon、恢复、可观测性与本地 API

## 状态

**M3 Verified（精简 provider 范围）；M4A/M4B 在指定 revision 上已通过正式正确性验收；
M4C 在指定 revision 达到 Verified（正确性范围）。** 当前已有 FileStore、engine、shim 协议、带版本的 HTTP/JSON UDS
API、`pkg/client`、JSON CLI、operation/event/log 查询、启动恢复、终态 watcher、
kill-deadline watcher 和只调用公共 API 的评测工具，并具有纯 Go/注入依赖测试。
FileStore 已实现有界 operation/event retention、原子 compaction 和显式 resume gap。

2026-08-25 的一次性 KVM 套件已通过生产 `LinuxShimLauncher`、公共 UDS API、真实
rootful lifecycle、daemon reopen、信号和 OOM 验收。这仍不是生产可用声明：M3 的共享
prepared-rootfs 不是每 Attempt snapshot，固定 identity/envelope 上限尚无在线 rollover，
workload 也没有 hostile-code 安全 profile。M4A Image API/content/unpack 与 M4B
snapshot/mount/bundle 已在 commit `1531ed4d130803e7fb08240ad3eb4e00da51f1ce`
通过 2026-09-03 一次性 KVM 正确性验收；该结论不是 `Measured`。M4C 已接入 schema-v8
network 状态、生产 `--network-config`、Linux provider 和恢复，并在 `3dabc37` 通过它自身的全新 KVM
rootful/evaluation 正式验收。metrics、stats、tracing 和
真正的流式接口仍是后续 Proposed/Planned 能力。

## 目的

让 `mydockerd` 成为生命周期、持久状态、恢复和可观测操作的长驻单节点权威。
提供带版本的本地 API，在不暴露运行时内部实现的前提下，既服务当前 CLI，也服务
未来的节点 agent。

## 范围

- CLI 作为通过 Unix domain socket（UDS）访问服务的客户端；
- 已实现带版本的 Sandbox、Container、Image、operation、分页 log 和 event API；stats
  和真正的流式 watch 属于后续里程碑；
- 请求/操作身份、generation、event 排序和类型化结果；
- 结构化日志、低基数指标和预留的链路追踪上下文；
- 回滚、setup/teardown 对称性以及 daemon 重启后的调谐；
- 每个 Sandbox 独享的 shim/supervisor 或 keeper、可靠的进程身份、退出状态持久化，
  以及对归本系统所有的孤儿资源进行清理。

远程多租户 API、身份认证、scheduler/control-plane 服务、CRI 和生产 SLO 不在 M3
范围内。当前传输已固定为受权限控制的 Unix socket 上的 HTTP/JSON v1。

服务端的 handler deadline 与响应写入预算独立。handler 默认 30 秒，通过 context
协作取消；不可中断的文件系统调用可能在此后才返回。响应默认有单独的 30 秒写入预算，
从首次提交 header/body 开始，只设置一次，避免 handler 超时错误与已过期的 socket
write deadline 竞争并退化成 EOF。协议解析阶段仍保留原写入期限，以限制进入 handler
前产生的 HTTP 错误响应；进入 handler 后才清除此期限。v1 JSON API 显式拒绝
`Expect` handshake，不读取其 body，避免底层自动 `100 Continue` 绕过响应预算。
读入 header/body 和 idle 连接仍保留独立边界。
这不延长已取消的生命周期授权，不保证强制中断宿主调用，也不保证断开客户端能收到
响应。遇到 transport loss 或 deadline 时，mutation 仍只能沿原 operation ID 和完整
相同请求重试；不能换 ID 发起新的副作用。

## Executor selector（完整接线开发中）

公共 `CreateContainer.process` 与 `Container.spec.process` 可携带
`"executor":{"artifact_id":"管理员批准的 ID"}`。它只选择目录项，不是可执行文件、
identity lease 或 admission 的证明。请求必须同时给出 immutable `image_digest`、
完整显式 argv、干净绝对 cwd 和 `restricted-v1` 的数值 UID/GID；不允许 prepared-rootfs，
也不能由镜像 Entrypoint/Cmd/cwd 默认值补全 E 的受信启动输入。镜像 environment 仍按
现有规则合并，最终完整 launch 必须另由管理员目录及 binding 核验。完整准入需在
持久 reservation/host effect 前验证真实 resolved Process 与显式请求规范字节相同；
镜像额外 Env 或顺序变化不得被默默批准，API 本身不合并或生成 binding。

现有 `security.uid/gid` 请求保留，API 不分配身份；管理员 pool 与永久 Sandbox lease
的准入属于 engine/catalog 的事务。客户端不能提供 executable hash、ABI、lease ID、
内部 binding 或其 digest。selector 的缺失/null/重复/大小写别名与未知字段严格区分：
省略保持 legacy direct-process 语义，显式 null 不得降级成省略。
`pkg/client` 在 Create 成功时核对原 selector、image 及完整 Process 意图；被替换或丢失的
响应属于不可重试的语义错误。transport loss 仍只重发原 operation 和完全相同请求。

本轮是未发布 `/v1` 的可选字段增量，没有新增请求 `schema_version`；旧闭合解码器会
拒绝新字段，不可过滤字段后向旧 daemon 重试。省略 selector 的 JSON 字节和 OCI 默认值
行为不变。内部历史版本的拒绝/迁移仍由 FileStore 与 bundle/runtime 的各自版本门承担，
API 不把旧记录升级成已批准 Executor。该开发分支的表示层不等于完整公开执行能力；
目录、永久身份事务、实际 owner 和恢复链共同完成前，不宣称外部 E 可运行或 M5 通过。


本表示层在 AutoDL Go 1.22.2、单 CPU affinity/GOMAXPROCS=1/`-p=1` 完成普通验证。
R1 `verification-public-executor-api-20261030-r1-2107262a` 原失败保留：client 新夹具
缺少与 create Operation 对应的 LastObservation，定向 ordinary/race 各 37 pass、
10 fail；额外 server 全包还受临时目录导致的 UDS 107 字节长度门影响，全包普通为
777 pass/42 fail/2 skip，race 为 781 pass/38 fail/2 skip。vet 与全仓空集编译为 0；
R1 原始审计 SHA256 `eaf1379ff16847f23ffcd830a3887a1a1ea92f188ba5b61d4ed875a18c8e0837`。

R2 `verification-public-executor-api-20261030-r2-8029c3b4` 只给 client 测试夹具补
一行原 operation observation，所有生产 Go 与 R1 格式化后被测源逐字相同。TMPDIR
改为 `/tmp`，由 testing.TempDir 自建 0700 私有目录；源码及 GOTMPDIR 仍私有，未修改
共享 `/tmp` 权限或生产路径门。8 个命令及 driver 全 0：定向 ordinary/race 各 47 pass，
完整 api/runtime/v1、daemon、client、server、strictjson ordinary/race 各 864 pass、
0 fail、2 skip；两个 skip 分别是无额外 supplementary GID 与直接调用的 subprocess
helper，不记作该未运行分支通过。五包 vet 及全仓空集编译退出 0，后者零测试体。
1150 个冻结输入的前后校验一致，最终 Go 与 R2 被测源相同，文档说明随后追加；
archive SHA256 `e27b1792e96adfb0aa0cd1cbd0c0c97af2637e715cb4559d66491249180bfec2`，
完整源码/命令/状态/流审计 SHA256
`866152e9993e182b357e60d19042204484e1038102001645f5e164c86cc9244a`。
未运行本地 Go、native 或新的全仓 ordinary/race；远端无独立 memory cap。本结果只验证
公开 selector 表示与转换，不是外部 E 的真实生命周期或完整 M5 通过。

## 核心对象与流程

### 权威边界

CLI 校验表示层输入并调用 `mydockerd`。它不会 fork 分离运行的工作负载，不会持有
等待该工作负载的 goroutine，不会编辑状态文件，也不会操作主机
namespace/cgroup/网络。

`mydockerd` 监听 `/run/mydocker` 下受权限控制的 UDS，校验 API 版本、请求
以及客户端生成的 operation ID，串行化资源操作、持久化意图、调用 engine 服务，
并返回类型化状态/错误。

当前 daemon 以 rootful 模式运行。M5 的显式降权/capability/seccomp 固定增量已在指定
revision 验收，但省略 security 仍保留 legacy root 语义。因此能向该 UDS 成功发起生命周期请求的主体，实际上能够要求
daemon 在宿主 user namespace 中执行 root workload；UDS 访问权必须按 root-equivalent
权限管理。当前 `0660` socket 的 group 不能分配给普通不受信用户，本 API 也不是安全的
本地多用户边界。

UDS 发布不依赖进程级 `umask`。server 以 `O_NOFOLLOW` 打开配置路径的父目录，验证该路径
仍指向同一真实目录 inode、目录属于当前 euid，且 mode 不允许 group/other 写入；随后从
启动前清理一直到 listener 关闭，对这个目录 inode 持有非阻塞 `flock`。这是一把父目录
级的全生命周期租约：使用同一实现的 daemon 在该目录中的发布和清理会被串行化，第二个
listener 必须等租约释放后才能启动。

server 先在父目录下创建权限为 `0700` 的私有 staging 目录并 bind。若父目录带 setgid，
staging 会保留 setgid 位，socket 的预期 GID 取父目录 GID；否则预期 GID 取 daemon 的
effective GID。socket 通过父目录 descriptor 收紧为配置 mode（`mydockerd` 当前为
`0660`），并验证 socket 类型、精确 mode、euid、预期 GID 和 inode，再用 Linux
`renameat2(RENAME_NOREPLACE)` 原子发布。宽松 `umask` 产生的临时 mode 因而不会出现在
公共路径，并发出现的 socket、普通文件或 symlink 也不会被覆盖。

启动时清理 stale socket、发布失败回滚和 listener 关闭都不采用“先检查再 unlink”。
server 会先把公共名称原子移动到新建的私有 quarantine，再通过 descriptor 比较 inode；
只有仍是预期 inode 时才在 quarantine 内 unlink。若 inode 已被替换，则用
`RENAME_NOREPLACE` 恢复它；如果公共名称又被占用，也会把替换 inode 保留在 quarantine
并失败关闭，旧 listener 绝不会删除新 socket。

当前只支持 Linux pathname UDS，不支持 abstract socket。正式绝对路径与实际生成的
staging bind 路径分别按字节校验 `sun_path`：都不得超过 `107` 字节。正式路径恰为
`107` 字节本身合法，但若同一父目录下的 staging 路径超限，启动仍会失败并清理 staging；
正式路径超过上限则在创建 staging 前失败。原子发布后 server 还会通过正式路径自连接，
只有该路径确实可达 listener 时才报告启动成功。

engine 协调：

- `SandboxService`：管理稳定环境的生命周期；
- `ContainerService`：管理初始的一对一 Container/Attempt 生命周期；
- 已实现的 `ImageService`：管理镜像引用到 digest 的映射、导入、查询、删除、可用性
  检查和 path-free storage inventory；
- 当前精简 provider、M4A content/unpack、M4B snapshot/mount/bundle、M4C network，
  以及后续 runtime 接口；
- 已实现的 state、operation/event、log 数据流，以及后续 stats/metric 数据流。

配置 bridge network 时，`--network-config` 必须指向 daemon UID 控制的严格 schema-v1
catalog。启用 control/preview publication 时，分别要求地址权限与精确
`protocol + host port` 权限同时存在；只配置其中一侧即在副作用前拒绝，两侧都为空则禁用。
同一 FileStore 中的 host binding 冲突由状态事务原子
拒绝，但 daemon 不提供跨 crash 的宿主 socket listener lease；operator 必须使用专用、
已确认无现有 listener 的 publish 地址/端口。

### 当前本地 API 与后续扩展

以下 Sandbox/Container 调用、`GetOperation`、分页 `EventsAfter` 和按 Container/Attempt
绑定的 `LogsAfter` 已由 HTTP/JSON UDS v1、公共客户端和 CLI 实现；只读 daemon Info
当前由 UDS v1 和公共客户端实现。本节声明传输/服务契约；真实 rootful workload 的
生产组合验收与 M4C 指定 revision 的正式门另见 [rootful 记录](../../integration/rootful/README.md)。

Daemon 信息：

```text
GET /v1/info
```

该端点只读且不创建 operation。响应中的 `daemon_build.source` 固定说明身份来自正在运行
的 daemon binary Go build info；production `mydockerd` 仅调用自身
`debug.ReadBuildInfo`，不读取当前工作目录 Git。无法获得完整 VCS revision 或
`vcs.modified` 时会显式返回 `unavailable: true` 和有界 reason；正常为空的 module sum
或 build tags 不会伪装成身份缺失。公共 Go client 提供 typed `Info` 方法，评测 harness
必须在创建输出或发送生命周期请求前先读取并严格校验该响应；当前 CLI 暂无 `info`
子命令。

Sandbox 服务：

```text
CreateSandbox
StopSandbox
DeleteSandbox
GetSandbox
ListSandboxes
```

当前 v1 Sandbox wire 中，M4C 在首个正式 release tag 前把未发布候选字段
`port_mappings` 收敛为 `control_port_mappings`、`preview_port_mappings` 和
`egress_allowlist`。严格解码会拒绝旧 generic 字段，FileStore v6/v7 也不会猜测其权限。
这是 release 前的破坏性候选变更；正式发布后，任何同类不兼容调整都必须提升 API/state
版本并提供显式迁移，不能继续在 v1/v8 下改义。

Container 服务：

```text
CreateContainer
StartContainer
KillContainer
DeleteContainer
GetContainer
ListContainers
```

### 首个 restricted-v1 execution security 契约与迁移

首个固定安全增量已在 `17a09bbadb523578553baae2789bf1c0a96562f7` 通过真实 runtime
验收，见 [正式记录](../../integration/rootful/README.md#m5-restricted-v1-2026-09-07-正式验收记录)；
该结论不表示完整 Agent workload 已就绪。Container 的
`process.security` 是可省略的结构化值：

```json
{"profile":"restricted-v1","uid":65532,"gid":65532}
```

唯一支持的 profile 为 `restricted-v1`；UID/GID 必须是 `1..4294967294` 的 JSON 整数。
root、缺失数值、名称、负数、分数、溢出及 Linux 的全一 sentinel 均被拒绝。profile 固定
空 supplementary groups、清空全部 capability sets、`no_new_privs`、内建 seccomp，以及
soft/hard 相同的 `NOFILE=1024`、`FSIZE=1 GiB`、`CORE=0`。API 不接受自由 capabilities、
BPF、宿主 policy 路径或独立可调 rlimits；未来可调资源约束仍须以
`SandboxSpec.Resources` 为规范来源，再复制 resolved 值到 Attempt。`FSIZE` 限制单个
文件，不能表示总 disk/inode quota。

省略 security 或使用 `null` 都保留旧的不受限语义，绝不自动补 profile 或非 root ID。
安全值贯穿请求/响应投影和 immutable ProcessSpec，其每个字段参与 create fingerprint、
原始 create binding 和 failed-create rollback proof 的 spec identity。相同 operation ID
不能复用不同 UID/GID/profile；查询、已有 operation replay、Kill/Delete 和经过身份验证的
恢复不得因旧 nil 而被重新解释或阻断。首增量继续明确拒绝所有非空 OCI Image `User`，
后续 numeric/name 兼容另行设计，不能静默丢弃镜像身份。

FileStore schema v9 允许新增 security vocabulary。v1–v8 先验证历史 checksum，再验证
原始字段词汇并迁移；旧版本即使包含显式 `security: null` 也被拒绝，且拒绝时不重写状态。
检测同时覆盖当前 Container 记录和 operation replay response 内的 Container，避免
`omitempty` 或 opaque JSON 隐去新增字段。历史 process、fingerprint、binding、proof 和
replay response 保持原义；迁移不会把旧对象标记为已加固。v9 中 replay response 的显式
security 也必须通过同一策略验证。

RuntimeConfig 与 bundle 的安全版本、最终 workload exec 的肯定证据及实际内核策略读回
由 runtime 增量共同闭合；API 接受或持久化 profile 不能单独证明执行成功。

### 不可变 rootfs view 契约与 v10 迁移

M5 private-devpts 增量已将 `rootfs_view` 接入 bundle v3、runtime config v3、版本化
rootfs preparation/ACK、mount readback 与恢复/清理路径；首轮 VM 在降权后的根路径
遍历失败，修复后的 `e67a4a3` 已通过完整 A 门；原始[devpts 失败记录](../../integration/rootful/README.md#m5-private-devpts-2026-09-07-首轮失败记录)。
API 接受该字段不证明
devpts 已挂载，不增加 capability 声明，也不改变 Attempt 主进程的 pipe stdio。

CreateContainer 输入与返回的 ContainerSpec 可携带：

```json
{"rootfs_view":{"profile":"private-devpts-v1"}}
```

唯一 profile 为 `private-devpts-v1`；不接受任意 mount options、target、设备号或 PTY 数量。
非 nil view 仅允许 image-backed 且 Process.Security 明确为合法 `restricted-v1` 的 Attempt；
共享 prepared-rootfs、nil security、root numeric ID 与未知 profile 组合均在持久 intent/宿主
副作用前拒绝。省略或 `null` 保持原 rootfs 行为，不对既有对象自动增添挂载。view 与 security
是两份独立输入，既有 restricted-v1 policy/digest 不因选择 view 而改变。

领域类型为 `AttemptRootfsViewSpec`，由 ContainerSpec 持有并参与 Clone、请求与响应投影、
create fingerprint、原始 create binding 和 failed-create rollback proof 的 spec identity。
同 operation ID 的不同 view 被拒绝；重放使用原始值，不重新选择默认 profile。
旧 `NewContainerAttempt` 保持签名与 nil 语义；新
`NewContainerAttemptWithRootfsView` 供 lifecycle 显式传递 view，不改写历史调用方。

FileStore 新写入 schema v10。v1–v9 先按原字段集合验证 checksum，再检查准确的
`container_attempt.container.spec.rootfs_view` 字段词汇；当前记录和 operation response
中该位置的显式 null 也会被拒绝，且不会改写文件。迁移只得到 nil view，保留历史 security、
fingerprint、binding、proof 与 opaque response；无关的 JSON 原始值、数组、labels 或同名
用户字段不会被误判为新能力。v10 对该位置的非 nil replay view 同样验证 profile、Image
来源和显式 security 前提，避免 opaque response 绕过正常领域校验。

普通测试覆盖全部旧版本、严格 wire、组合拒绝、双份 fingerprint、clone、exact replay、
FileStore reopen 与失败回滚 proof。实际固定配置及 mount evidence/ACK 方案见
[Attempt 挂载任务设计](../agent-mounts-workspace-plan.md#3-不可变-view-与版本迁移)；
代码及普通测试不构成 A/devpts、PTY、完整 M5 或 Agent readiness 的完成声明。

### Capability discovery 与 exact Attempt durable wait

M5 新增独立只读 `GET /v1/capabilities`，响应 schema 为 `1`，包括 `api_versions` 与
`capabilities: [{name, revision}]`。当前 daemon 在 query/log 依赖实际接入时分别声明
`attempt.wait`、`events.page`、`events.watch`、`logs.page` 的 revision `1`；只有精确 output authority 查询和
可信 artifact root 都已接入时，才独立声明 `logs.completion` revision `1`。quota reader、精确
output authority 查询与可信 artifact root 同时就绪时，另声明 `logs.quota.page` 和
`logs.quota.completion` revision `1`；这个判断与实际 quota 读取共用依赖门，legacy completion
locator 单独存在不会发布 quota 能力。服务端拒绝声明任一 quota 能力却未实现完整
quota 读取边界的 service。discovery 不查询具体 Attempt 或打开日志，也不替代请求时的
策略、身份及 artifact 校验。缺失能力视为不可用；客户端允许合法的新 capability 名称或
revision，但 Gateway 只能使用自己明确理解的组合。
这些条目仅表示各自协议支持，不表示某个 Attempt 配置了 quota、输出已完成、安全验收、
Agent readiness、PTY 或 Workspace；`logs.page` 和 `logs.completion` 不暗含 quota 支持。
原 `/v1/info` 与 `/logs` JSON 字节形状保持不变；旧 service 未接入新增 optional boundary 时，
新增 endpoint 返回 `unavailable`，原 endpoint 继续使用原契约。

`GET /v1/containers/{container_id}/wait?attempt_id={attempt_id}&wait_ms={milliseconds}`
返回 `{container, satisfied}`。两个 identity 都必须精确匹配 canonical aggregate；`wait_ms`
必须显式传入 canonical 十进制整数，范围 `0..10000`，其中 `0` 只读取即时快照。
`pkg/client.WaitContainer(ctx, containerID, attemptID, waitMilliseconds)` 对应一次有界读取；
调用方可以在自己的 context 预算内继续等待同一个 identity。

`satisfied` 当且仅当持久 phase 为 `stopped`；unknown 与 not-applicable outcome 原样保留，
不转换为 exit 0。仍为 running 的未知身份/暂时无法观测条件不满足等待。daemon 每次短暂停顿
后重新读取原子 Container/Attempt aggregate，默认间隔 `50 ms`；预算结束时返回最后一次
权威快照及 `satisfied=false`。该间隔是观察策略，不是性能或终态收敛保证。
等待不持有生命周期锁或跨暂停的 Store transaction，不触发 provider 观察、Kill 或 retry。

`wait_ms` 是每次 HTTP 请求尝试的预算；transport retry 会重新开始该预算，客户端配置的
HTTP timeout 也按每次尝试计算。包含重试的总调用时长须由调用方 context deadline 限制。
等待预算与 transport/handler deadline 独立。调用者 context 取消、HTTP 断线或更短的配置
deadline 只结束观察，保留相应 canceled/deadline 错误，不能冒充普通的未满足快照，也不终止
workload；执行取消仍须显式调用带 operation ID 的 Kill。Attempt 不匹配为 failed_precondition，
已删除为 not_found，读取失败返回相应错误；删除/缺失从不等价于已知 exit。
HTTP canceled envelope 沿用既有 mapper 的 `retryable=true`，只表示允许以同一 identity
重新观察。`pkg/client` 不根据该标志自动重试远端错误；它仅按配置重试 transport failure，
且调用方 context 已取消时停止重试。

capability discovery 与 wait 不创建 operation、持久 subscription 或新状态字段，因此不改变 FileStore schema、
fingerprint、shim/config 或日志格式。daemon 重启后，保留 aggregate 的终态可再次读取；删除后
不保证通过 wait 找回历史结果，调用方应在删除前保存需要的终态与原始输出。
普通测试覆盖实际 UDS/client 路由、严格参数和旧 wire、取消/断线、确定性预算、并发读者、
身份替换/删除、未知终态，以及 FileStore 多次重开后查询不改写文件。

wait 满足不证明 raw output 已完成。当前 log page 的空帧与 `has_more=false` 只描述一次
同步快照的页末。无配额日志的 final cursor/seal 查询见下一节；显式配额 Attempt 使用
[独立 quota 分页和完成接口](output-spool.md#独立-quota-只读接口)，区分未封口、截断下界
和最终完成。该增量已在指定 revision 通过两个真实场景；全局 retained range、在线
retention 和原始输出的实时 follow 仍待完成。

### 等待原 Sandbox 停止

`sandbox.wait` revision 1 对应 `GET /v1/sandboxes/{sandbox_id}/wait?create_operation_id={original}&wait_ms={milliseconds}` 与
`pkg/client.WaitSandbox(ctx, sandboxID, createOperationID, waitMilliseconds)`。调用方从第一次创建此 Sandbox 的请求保留 operation ID。
相同 spec 的第二次 Create 可以成功返回 no-op；其 operation ID 不能用作原始 Create ID。删除后重建允许复用同一 Sandbox ID 和 generation 1。

每次读取都在同一权威 Store 视图核对原创建身份和当下 phase。正式 Linux Sandbox 的已采用资源收据携带原 Create owner，
Stop 保留这些收据，即使创建事件已被压缩也可观察。尚无收据时，通过保留的真正 Create 意图事件确认该对象；
若旧数据或事件保留窗口不足以证明来源，则返回 `failed_precondition`。匹配到同名替代对象也返回 `failed_precondition`。
没有当前对象返回 `not_found`；历史 Stop 或 Delete 回执不能使等待成功。

响应固定为 `{sandbox, create_operation_id, satisfied}`。只有原对象已持久进入 `stopped` 才有 `satisfied=true`。
`wait_ms=0` 立即读取；到达 0–10000 毫秒预算后仍非终态则返回最近一次重新读取的快照及 `false`。
context 截止、HTTP 断开和主动取消只结束读取。公开 Stop 成功后、Delete 前可重开 daemon 并再次查询。
该接口不写 FileStore 或注册订阅，原存储、既有 API 与 capability schema 继续使用原版本。仅配置原对象身份查询的 daemon 宣告此能力。

### 有界 durable event watch

新增只读 `GET /v1/events/watch?after={resume_token}&limit={limit}&wait_ms={milliseconds}`，
对应 `pkg/client.WatchEvents(ctx, after, limit, waitMilliseconds)`；`events.watch` revision `1`
只在事件查询依赖接入时声明。旧 `/v1/events` 及其响应形状不变。缺少可选 watch
service 的 server 返回 `unavailable`；声明能力却没有对应 service 时拒绝 discovery。

watch 复用 `EventListResponse{events,next_resume_token,has_more}` 与原事件游标。
HTTP `limit` 可省略，默认 `100`，显式值须为 `1..500` 的规范十进制整数；client 要求合法 limit。
`wait_ms` 必须显式为 `0..10000` 的规范十进制整数。仅接受 `after/limit/wait_ms`，
重复或未知参数、请求 body 被拒绝，不创建 operation。空 `after` 从最早保留事件开始；
非空游标过期或超出最新持久事件时返回 `resume_gap`，不会静默重置到当前页。

首次读取已有事件就立即返回；否则以现有 `50 ms` 观察间隔进行可取消的短暂停顿，
在预算边界再次读取。每次读取最多 `limit+1` 条，额外一条仅决定 `has_more`，
返回游标只指向实际交付的最后一条。预算结束仍无新事件时返回空页及原游标；空页、
`has_more=false` 和一次请求结束都不表示事件流 EOF、workload 成功或日志封口。
等待中 retention 若淘汰了请求位置，下一次读取立即返回 `resume_gap`。

这是每个 HTTP 请求的一次有界 long-poll，不是 SSE、持久 subscription 或后台 watcher。
暂停期间不持有生命周期锁或 Store transaction，也不观察/发送 workload 信号。
context 取消、断线或 transport deadline 只结束观察；即使并发读取到事件，也不会把
已取消的请求包装为成功。transport retry 保持原游标并重置单次请求预算，调用方须用
context 限制含重试的总时长。客户端只在处理完返回页后保存新游标，daemon 重开后可用
该游标继续读取保留的持久事件；状态丢失或已超 retention 不会被描述为无损重连。

该增量复用原事件 schema、checksum、retention 和错误，不改变 FileStore/bundle/shim
版本，不执行状态迁移。普通测试覆盖确定性预算、最后一次读取、取消优先、lookahead、
真实 retention 跨等待失效、FileStore 重开及完整 UDS/client 读取不改写状态。
它不提供 Sandbox 终态 wait、输出 follow、命令交互或完整 crash/reboot 验收。

### Attempt raw output completion

当前实现 `GET /v1/containers/{container_id}/logs/completion?attempt_id={attempt_id}`，对应
`pkg/client.GetLogCompletion(ctx, containerID, attemptID)`。两个 selector 必须精确指向当前
canonical Container/Attempt；请求不接受 body、owner、宿主路径、分页 cursor 或 operation ID。
未知或重复 query 参数被拒绝。响应 schema 为 `1`，状态只有 `unsealed` 与 `complete`。
`unsealed` 必须省略 `completion`，表示本次没有完成证明，不承诺之后一定能够封口。

`complete` 必须带齐以下五个字段；显式 null、缺字段和未知字段均被拒绝。零输出的完整
响应为：

```json
{
  "schema_version": 1,
  "container_id": "container-a",
  "attempt_id": "attempt-a",
  "state": "complete",
  "completion": {
    "final_cursor": "",
    "stdout_sequence": 0,
    "stderr_sequence": 0,
    "stdout_bytes": 0,
    "stderr_bytes": 0
  }
}
```

`final_cursor` 使用已有的 opaque log cursor；零输出时为空字符串。两个 sequence 是各
stream 的最终帧序号，也是帧数；两个 bytes 是各 stream 的原始 payload 字节总数。
sequence 之和与 final cursor 的全局位置一致，计数运算检查溢出。它们不表示 command
数量、耗时或跨 Unix pipe 的因果顺序，也不增加 truncation、retention 或 quota 的承诺。

生产 shim 只为本次真实 `Wait` 无错误、退出结果校验成功且 `WaitError` 为空的 `child_exit`
生成封口资格。该 Wait 包含直接子进程退出、后代收敛及 reap 到 `ECHILD`、stdout/stderr
两路 drain 和相关 descriptor 关闭。随后先持久化精确 terminal，再尝试一次 seal，待尝试
结束后才对 Inspect/Signal 发布 terminal；finalization 期间这些控制观察返回 `unavailable`。
terminal 持久化失败可以重试原记录；历史恢复的 terminal 不会凭 reason 字段获得新的 Wait
资格。旧 nil sealer、`start_failed`、`start_unknown` 和 `launch_aborted` 均不推断日志完成。

seal 是同一个 `workload.log` 中唯一的 schema `2` footer，绑定原 owner、Container/Attempt、
wrapper evidence 和精确 terminal checksum。logstore 自行扫描并计算数据前缀摘要、长度、
最终 cursor 和两路计数；普通 schema `1` 数据帧字节保持不变。新 reader 验证 footer 后仍按
原帧分页，不把 footer 暴露为输出；旧 reader/writer 遇到新 footer 明确拒绝 unsupported
schema。封口成功或尝试已经开始后禁止 append；完整或可识别的部分 footer 不得被 Close
或 reopen 当作普通 append 尾部截断。

查询从持久原始 create binding、host owner 和 adopted init receipt 获取权限，直接派生
固定 runtime root 下的 owner 路径，并校验 `shim.json`、terminal 与 footer 的精确绑定。
它不通过日志发现来注册 owner，不创建 artifact、补写 footer、改写任何文件字节或创建
lifecycle operation。只有完整 footer 与 terminal 匹配时，才在同一只读 log descriptor 的
commit 读锁内完整验证数据、同步文件，再同步捕获的私有父目录，复查路径/大小并成功释放
锁及关闭全部 descriptor。这是对本次观察时 durability 的重新确认；它确实调用文件和目录
同步，不能描述为没有任何同步副作用。锁冲突、解析、同步、Close 或取消失败都不返回完成
证明；context 在扫描和返回边界检查，但不能保证中断正在内核中执行的同步调用。

查询前后都检查不可变 incarnation 和 owner authority；正常 phase/outcome 推进不冒充新的
Attempt。错误 Attempt 为 `failed_precondition`，active Delete 阻止查询，已删除为 `not_found`；
读期间 authority 替换不能返回旧证明。`complete` 与成功 exit、持久 `stopped`、Wait 满足、
pipe EOF 或分页 `has_more=false` 分别独立判断：非零 exit 也可拥有完整输出，terminal/封口
可以先于 daemon 的 stopped checkpoint 可见，页末则不能代替 footer。

Seal 返回错误不意味着永久 `unsealed`：例如完整 footer 已写入、最后同步失败，后续查询
仍可通过严格读回和重新同步证明当下完成；部分或损坏 footer 则返回错误。独立 seal failure
目前只保存在活着的 wrapper 内存诊断中，不覆盖原退出结果，也没有持久诊断保证；Delete
发送 SIGKILL 时可能丢失该诊断。真实 rootful 的 Wait/drain/terminal/seal/API 组合已在
`72221d97f0b78bcb53a23e0408d26fb43a8e1460` 的全新 KVM 通过：二进制多帧与重开、
零输出、SIGTERM 后后代排空、Created cancel 与未知 exec。严格 host gate、资源清理、
正常停机及证据封存也已通过，见
[正式记录](../../integration/rootful/README.md#m5-log-completion-2026-09-08-正式验收记录)。
这不覆盖总量 quota、实时 follow/PTY、完整崩溃矩阵或 Agent readiness。

2026-12-02，候选 `9ea90941` 在同一 boot 内重开 daemon 后，已完成的二进制
Attempt 保留相同的原始字节、分页帧与完成证明。零输出正常退出的 Attempt 生成了
计数全零的 footer。创建后取消的 Attempt 没有 terminal 或 footer。另一 Attempt
因可执行文件缺失而记录 `start_unknown`，保留诊断输出，重开后仍返回 `unsealed`。
这组读回对应未配置输出配额的 prepared-rootfs Attempt。[12 月日志验收索引](../../integration/rootful/reacceptance/evidence/2026-12-02-log-completion.json)

### 分页与后续观测

当前分页观测：

```text
LogsAfter
EventsAfter
WatchEvents (bounded long-poll)
GetOperation
```

后续流式观测（Proposed）：

```text
StreamLogs
StreamStats
```

Coding Agent workload 还需要从 cursor follow、明确 EOF/gap/truncation、stdin half-close、
PTY resize 和显式 cancel。capability discovery、exact Attempt 的有界 durable wait、
有界 event watch 与独立 raw output completion 见前文；实时输出 follow、stdin 和 PTY 控制仍未由当前 v1 实现。
`StreamReferences.Stdin` 的 schema 占位不表示 provider 已经创建 stdin，HTTP
request context 取消也不等价于终止 workload。Agent Runtime Gateway 必须先查询能力，
不能通过发出试探请求把“不支持”误判成短暂失败。完整需求见
[Coding Agent 工作负载与执行契约](coding-agent-workloads.md)。

M4A 已实现的 Image 服务：

```text
ImportImage
EnsureImage
GetImage
ListImages
RemoveImage
```

这些操作只消费 OCI image；不会隐式提供 `BuildImage`、`CommitContainer`、
`PushImage`。可选的未来 `PullImage` 必须按 digest 获取，并保持与本地导入相同的
内容验证契约。详细边界见
[image-filesystem.md](image-filesystem.md)。`run` 仍然由多个生命周期调用组合而成。
按 reference 删除若在绑定 operation 时已经不存在，会返回持久 `noop`，并用
`image_reference` resource target 保存原 selector；这使相同 operation ID 的重试不会
在未来跟随一个新建映射。已解析或按 digest 删除仍以 `image` digest 为 target。

API 从首次实现起即带版本。版本化不仅针对路径字符串，还覆盖字段含义、state enum、
重试/幂等行为、error code 和流式恢复语义。

所有 JSON 边界都采用同一严格语义：请求/响应必须先受调用方字节上限约束，只允许一个
完整 JSON 值，原始字节必须是合法 UTF-8，任何深度的 object 都不得出现解码后同名键
（包括转义后等价的键）。对于解码到固定 struct wire schema 的 object，每个字段名还
必须与声明的 JSON 名称精确匹配大小写；例如只声明 `mode` 时，`Mode` 或 `MODE` 都会被
拒绝，不能利用标准库的大小写不敏感匹配覆盖规范字段。未知字段同样会被拒绝。

map 的 object key 不套用 struct 字段规则，仍保持 JSON 的大小写敏感语义：`"Role"` 与
`"role"` 是两个不同且可以同时存在的键，只有完全相同的重复键才会被拒绝；若 map 的
value 本身解码到 struct，则 value 内继续递归执行精确 wire 字段规则。server 请求、CLI
输入和 `pkg/client` 响应使用同一解码器；客户端收到完整但字段别名、重复键或非法 UTF-8
的响应时将其视为不可重试的协议错误，而不是可信的远端结果或可自动重发的传输中断。

初期，`CreateContainer` 创建一个 API/持久化 Container 聚合体和恰好一个
面向内核的 Attempt，并返回两者的 ID。Container 查询、列表项、log、stats
和 event 均暴露这两个身份。工作负载在终态之后重试时会发起新的
`CreateContainer`；同一创建请求的传输重试则复用原始 operation ID，
并在完整 replay window 内返回或恢复同一对资源；窗口外返回 `operation_expired`。

公开 `CreateSandbox` 的响应丢失回归使用临时 UDS、真实 FileStore 和计数测试
provider。中继读完 daemon 返回的 HTTP 201 后关闭下游连接，首次调用只收到 EOF。
重开 daemon 与原 FileStore 后，客户端用相同的 operation ID 和请求正文字节重试，
两个请求各有独立的 request ID。测试对照两次操作结果、持久化 Sandbox、事件序列
和六项原始 provider 资源，并核对重放前后的状态文件内容。
见 [UDS 生命周期集成测试](../../internal/engine/v1_uds_lifecycle_integration_test.go)。

### 身份与收敛

- `request_id` 关联一次传输尝试。
- 客户端在首次发送前创建 `operation_id`；响应丢失后的传输重试继续使用同一 ID。
  完整响应只在声明的 replay window 内可重放；窗口外仍记住该 identity，但不再返回结果。
- 服务端将 operation ID 的作用域限定在其 API 权威范围内，并将其绑定到 operation
  type、target 和 canonical request fingerprint；不匹配时返回类型化错误。
- 初始 API 的 create 为不可变 spec 分配 `generation = 1`。
- 只有在该 create spec 完成 reconciliation 后，`observed_generation` 才推进到 `1`。
- 生命周期 phase 变化不会递增 spec generation；未来显式的 update API 必须使用
  expected-generation 前置条件。
- `event_sequence` 对持久化排序作用域内的 event 进行排序。
- tracing 实现后，trace context 在 CLI/agent、daemon、engine 和 supervisor 之间传播。

一个操作可以发出多个 stage event，其中包含 operation type、stage、result、
有界 reason class、wall-clock timestamp，以及在有效情况下使用的 monotonic duration。
`duration_ns` 缺失表示未在同一进程调用内测量，不能归一化为零；显式 `0` 表示实测零。
Provider action 分别计时，`persist_intent`/恢复 bookkeeping 留空；只有新接受 intent 的
complete event 带本次调用总跨度，resume/recovery 留空，exact replay 保留原事件。
当前 event schema-v2 将该时长建模为可选字段；FileStore schema-v9 加载旧 v1/v2/v3
snapshot 时，把历史 writer 的占位零迁移为缺失，再原子发布当前格式。schema-v4 是
M4A 的 Image 集合边界，v5 接受 M4B filesystem 生命周期词汇，v6/v7 依次加入 M4C
allocation 与 create-rollback proof，v8 才接受分离的 control/preview/egress 策略，v9 加入
固定 execution-security 意图；旧 security=nil 不会在迁移时被隐式加固。

### M3 operation/event 保留与 resume gap

保留策略按确定性的 store-local 顺序和数量工作，不使用 wall-clock TTL。生产默认值是：

| 项目 | 默认上限 | 行为 |
| --- | ---: | --- |
| 完整终态 operation | `1024` | 保留完整 canonical terminal response，供同 ID 精确重放 |
| 全部 operation identity | `65536` | active/full record 与 retired tombstone 的总数；active 永不淘汰 |
| event suffix | `8192` | 始终保留全局 sequence 连续的最新后缀 |
| FileStore envelope | `64 MiB` | 启动前以 fstat 拒绝 oversized 文件，读取再受 LimitReader 约束；commit 编码也受同一上限 |

终态 record 离开完整 replay window 时，FileStore 在同一候选事务中将其转换为固定大小的
tombstone。tombstone 保存 operation ID 的 SHA-256、type、target、request fingerprint、
reason、终态顺序和可用的末次 event sequence，但不保存响应。之后任何相同 ID（即使请求
内容不同）都返回 `operation_expired`（HTTP `410`、CLI exit `4`），不会退化为 not-found、
binding-mismatch 或新 intent；客户端不得自动换新 ID 重做未知是否已经产生效果的操作。

event API 使用 opaque resume token。空 token 是显式 reset，从当前最早保留 event 开始；
非空 token 若位于连续 suffix 之前或超过最新已提交 sequence，返回 `resume_gap`
（HTTP `410`、CLI exit `4`）。客户端可以选择记录数据缺口/无效 future cursor 并以空
token 重新观察，但不能把该错误当作“没有新事件”。

compaction、event base sequence、terminal order、tombstone 与资源状态一起进入同一个
copy-on-write FileStore snapshot，只有原子替换和目录持久化成功后才可见。旧 FileStore
schema-v1–v7 snapshot 经各自 checksum、结构、版本词汇与不变量完整校验后，才原子
迁移到 schema-v8；其中旧 event 的 `duration_ns: 0` 占位值转为缺失，event schema
独立升级为 v2。v6/v7 若含旧 generic port mapping 或显式新策略字段会失败关闭，避免
迁移时隐式授予 control/preview/egress 权限。
达到 `65536` identity 时，新 intent 在任何
宿主机副作用前返回非 retryable `resource_exhausted`（HTTP `507`、CLI exit `5`）；达到
`64 MiB` 时整个 candidate commit 也原子拒绝。当前没有在线 rollover/归档，所以这些
上限消除了无界增长，却也构成明确的 daemon 生命周期边界。

### Supervisor 与进程身份

当前拓扑使用同一个 `mydocker-shim` 可执行文件的两类进程：每个 Sandbox 一个 keeper
保留共享 namespace，每个 Attempt 一个 init/PID 1 wrapper 监管 workload、捕获退出状态
并提供 daemon 重启后的重新校验证据。shim 协议、owner-bound config/artifact、终态读取、
deferred-rootfs ACK、namespace reattach，以及生产 process factory 的
启动/readiness/crash-rediscovery/作用时控制闭环已经编码并有非特权测试；M3 rootful
套件还验证了 Running Attempt 在 daemon 关闭后由同一持久状态重开并继续接受经校验的
信号。M5 更完整的无缝重连和长期故障矩阵仍未验收。最终进程拓扑不能仅依赖 daemon 或
用户进程持续存活。

在可用时使用 pidfd；否则使用包含进程启动信息和所有权、且经过同等强度验证的身份。
仅凭持久化的整数 PID，不能授权发送 signal、加入 namespace、接管或删除。

### M3 工作负载日志持久性与定位

当前 M3 日志文件按 `ContainerID + AttemptID` 绑定帧身份，shim 持有唯一 append
writer 锁。首次创建文件后，writer 在成功返回前同步私有父目录；每个已确认 append
先同步带校验和的 prepared frame，再写入并同步固定 commit marker，只有两个 barrier
均成功才发布 cursor。reader 与 append 通过独立的短 OFD byte-range lock 捕获已提交
文件边界，shim 的 lifetime writer lock 仍保持独占且不阻塞 daemon 读。首个同步失败
只会留下没有 commit marker 的尾部；任一 barrier 失败后 writer 保持提交锁并禁止后续
append，普通数据 append 的正常 Close 会先截断到 confirmed size 并同步，修复失败则不释放 descriptor。
writer reopen 仅截断并同步不完整最终数据帧；schema 2 footer 的保留规则见上述 completion 契约，
完整损坏、身份变化或顺序变化均失败关闭。

daemon 不复开 writer，也不从 API 接受日志路径。`CreateContainer` 成功响应前把精确
Attempt 身份注册到经校验的 Container-create owner key；locator 仅从 daemon 启动时
配置且固定身份的 private runtime root 和 owner token 派生
`owners/<owner-token>/workload.log`。daemon 重启丢失进程内注册时，只从同一 root 下
权限、所有者、单链接和字段均通过校验的 init shim config 恢复该映射，并要求 config
中的所有 artifact path 与内部派生值完全相同。

daemon reader 不获取 shim 的 lifetime writer 锁，也不把 path 或 fd 暴露给 service/API。
它为每次读取重新执行 no-follow 打开、path-to-descriptor identity 校验和固定文件大小
快照扫描，随后关闭描述符；scanner 从头流式验证 cursor、sequence、identity 和 checksum，
只保留 `after` 之后至 page limit 的 payload，并复用至多一个单帧 scratch buffer；writer
内存只保留最后 cursor、分 stream sequence 和 confirmed size，不随完整日志历史增长。
并发 append 的不完整最终帧只在该次只读快照中忽略且不会被 reader 截断，下一次读取
重新打开后可见新的已提交帧。完整 corruption 作为有界
`internal` Log API 错误返回，响应只包含 Container/Attempt、stream、cursor、sequence、
payload 和 checksum。

日志 cursor 也采用 fail-closed resume 语义：`after` 等于最新已提交 cursor 时返回正常
空页；语法错误、非 canonical 编码或跨 Attempt 身份返回 `invalid_argument`；编码合法但
超过最新已提交 cursor（包括 daemon 重启后重新发现的空日志）返回 `resume_gap`
（HTTP `410`、CLI exit `4`），不能伪装成“当前没有新日志”。

面向 Coding Agent 的后续 stream 不能直接把分页轮询改名为 attach。它需要定义慢消费者
反压、retention gap、最后一帧与 EOF/terminal event 的顺序，以及断线后从已确认 cursor
恢复。已有单 Attempt 编码输出配额保留原始字节前缀和显式丢弃事实，详见
[输出配额](output-spool.md)；这不等于实时 attach、所有历史日志总量或长期压力已闭合。
ANSI 清理、重复进度
折叠、head/tail、secret redaction 和 LLM 摘要属于 Gateway 的 observation 投影，不能
改写权威日志或 Attempt outcome。

`DeleteContainer` 在 mutation 前捕获权威 `ContainerID + AttemptID`；成功及其 terminal
replay 仅幂等清除这个精确的进程内 log owner/source 映射，避免已删除 Attempt 持续占用
registry。注册自带单调的进程内 revision，Delete 只清除 mutation 前捕获且仍未变化的
revision，因此并发 terminal replay 不会误删后来复用相同 ID 的新 owner；同一
`ContainerID + AttemptID` 在后续新 create owner 下安全重新注册。

## 关键设计

- 在产生无法安全重新发现的副作用之前，先持久化状态转换意图和操作身份。
- setup 与 teardown 共用显式资源步骤和幂等逆操作。
- 单一回滚栈记录资源获取顺序；回滚按逆序执行。
- 错误按 operation/stage 和有界 reason class 类型化；持久 event 保留有界分类与证据。
  daemon JSON 诊断日志覆盖启停/故障，以及最终映射为 API `internal` 的请求失败。
  内部失败保留原始 cause 的有界单行文本与有效 request/operation ID；无效关联字段
  省略，不影响失败记录。公共错误响应继续隐藏 private cause，不记录请求 body 或
  其他 headers。该接线不是完整逐 stage trace，也不把内部日志变成 benchmark 样本。
  私有 storage actor RPC 在同一条单请求连接上复核原进程身份，并按 incarnation、
  序号 0 和请求对应的 `<action>-result` 核对回复。仅含 `failure` 的有效终帧
  将最多 4096 字节的原因送入私有诊断；成功载荷仍须验证 nonce 和各阶段的资源证据。
  同时携带结果和失败、身份或阶段不符时只报告协议错误。丢失或截断回复保留实际传输
  错误。I/O 持久化检查点前后的失败都不能证明操作无副作用，也不授权重试。
- 生命周期 API 定义重试语义；传输重试绝不会静默重复外部副作用。
- active operation 永不因保留策略淘汰；完整终态 record 按上述窗口保留 fingerprint、
  stage、result 和 response，窗口外转为拒绝 ID 复用的 tombstone。
- 状态记录使用 schema 版本和原子更新语义。
- event stream 已定义全局排序、opaque resume token、连续 suffix 和显式 gap 行为。
- log 持久化足够的 Attempt 身份和 stream position，以支持 daemon 重连。
- 只有在证明本地所有权并检查持久化意图后，才能执行孤儿资源清理。

## 故障与恢复

### 已有状态库的启动发现与激活

生产 daemon 使用 `OpenFileStoreForStartup` 打开状态。已有库先保留原状态文件的
readable FD、完整字节/身份以及原目录和稳定锁；发现期间不创建目录或锁文件，不
同步、改写或迁移。严格验证历史 schema 和原 checksum 后，只在内存中计算兼容转换
与 retention 投影。`View` 提供将要激活的同一份投影，`Update` 在激活前明确拒绝，
不会调用事务回调；原磁盘字节仍独立保留，不能用解码后相等替代原件相同。

这些原件跨越后续组件构造、preflight、engine/Workspace/host/supervisor 发现，以及
storage recovery 前的完整 content/unpack/Image/operation 发现与末次 filesystem
发现。镜像发现保留同一原库存，在 filesystem 回调后再次复核，不能接纳随后出现的
合法新条目或同字节替换件。`ActivateDiscovered` 再验证原状态原件，才
同步或持久化已验证的投影并开放同一 FileStore 的写入。它保持原目录和锁的句柄，
不关闭再重开，也不在激活时另算一份不同的 retention 图。失败关闭该启动句柄；
已发生的持久化效果不能当作撤销，必须按返回错误重新打开和验证。

启动迁移使用独立提交路径，保留新临时文件的原 inode/字节及同 inode 的重复 FD，
在写入、同步、关闭和发布前后核对原件。失败时只关闭自有 FD，保留临时文件；
不删除同名替换件，也不把残留临时文件当作可提升的状态。首次建库发布使用
`RENAME_NOREPLACE`，不会覆盖在检查后出现的状态文件。

`FileStore` 含 mutex，禁止按值复制；指针别名表示同一个存储实例，`Close` 关闭该
实例。旧 `NewFileStore` 保留其原初始化、迁移和同步语义。生产首次启动单独处理无
状态且无历史锁的情形；已有锁而状态丢失会失败，不能自动当成新库重新初始化。
首次建库和已有库激活都先同步原稳定锁文件及其所在父目录，之后才发布或改写
状态，避免仅确认状态目录而遗漏其外部锁文件的目录项。真正新库虽已经初始化，
仍以未激活状态等待同一恢复检查；初始化失败留下的历史锁不自动删除。

状态激活后，daemon 消费此前保留的同一镜像发现句柄，先完成 content/unpack 清理和
原 import 恢复，再执行 filesystem 恢复。任何初始未知库存均在状态激活与清理前
报错；中途变化停止后续动作并保留已经发生的真实结果。详细原库存、句柄与未知项
处理约定见[镜像恢复检查](image-filesystem.md#m5-存储恢复前的完整只读检查)。

该顺序已接入真实 daemon，包括未配置 Workspace 的路径。已有 image/filesystem 布局
先统一检查全部固定目录，再经各组件 `Open*` 打开；不创建缺失目录，也不提前 Sync。
原目录 FD 和 Snapshot/mount/bundle 库存摘要跨越 host 与完整恢复发现，确认原件后
才同步原目录、激活状态、恢复镜像及 filesystem。晚期合法替换也不能更新原摘要。
首次空根仍单独初始化；不完整旧布局、初始化中断与丢失的临时布局不会自动补建，
其有证据的重建协议仍待完成，详见[启动布局](image-filesystem.md#m5-存储恢复前的完整只读检查)。
不能据此宣称完整 daemon 打开阶段没有副作用。配额 allocator 与所有原 state、
Workspace/Snapshot 库存的双向校验、公开 storage policy 和 mount/launch guard
仍需后续接线，见[存储配额](storage-quotas.md)。

当前 `mydockerd` 在绑定 UDS 前运行一次启动 recovery：加载持久化 Sandbox、Attempt 和
active operation，先经 provider 观察/计划，再执行可恢复阶段。上线后 terminal watcher
投影自然退出，独立 kill-deadline watcher 只扫描 active Kill 并恢复已持久的 escalation
deadline；这不是持续运行的全量 `Reconcile`。这些路径已有注入 provider 测试；M4C 的
`3dabc37` 还通过真实网络、daemon reopen 和 rollback/replay 套件，但没有覆盖 M5
supervisor 无缝重连或全部崩溃矩阵。M3 与 M4B 的历史证据仍分别绑定各自 revision。

### 同 boot 原 Attempt 的监督重连增量

当前增量允许完整只读 discovery 后，继续观察同一 boot 中仍运行的原 init
wrapper。engine 在 Container target lock 下重新比对原 Attempt、revision、完整
host receipt 和 strong process identity；slim 在有 owner/peer/request 绑定的控制响应
前后重验原 boot ID、进程启动身份、可执行文件、cgroup 和 wrapper evidence，任何
读取或 handle close 错误都不能产生成功观察。Container 或所属 Sandbox 的未知资源、
cleanup condition 或 active operation 会阻止本分支接管。

已有 Running 且没有旧恢复条件时，不新增 operation，不改变 Attempt、streams、
owner 或 gate，也不重新启动 workload。只有明确观察到原 workload 仍为 Running，
才可清除历史 `ProcessIdentityUnknown/DaemonRestart` 条件；清除使用原 state operation
与 response schema，并在同一 Store 事务中检查完整原 aggregate、revision、精确旧
condition、active target 和 action-time process identity。请求 fingerprint 绑定原
aggregate 和正向观察证据，精确重放不会再清除后来的 condition。没有 API、FileStore、
config 或日志版本升级，原有历史响应字节不变。

如果已实际退出，继续走原 terminal/OOM 校验和两阶段 Stop 持久化，不先伪造 Running。
成功重连之后，terminal watcher 遇到 shim 的 terminal/footer finalization unavailable
时保持观察重试；只有 wrapper 发布真实终态才记录 Stopped。封口失败仍可保留真实退出
事实，但不会生成 `logs.completion=complete`；完成证明仍独立核对原日志 footer、
terminal/config/owner 和本次同步成功。

本增量不自动解除其他 unknown。尤其 daemon **首次** discovery 正处于 finalization
窗口时，既有临时观察失败会保留 unknown，不能把它当作积极重连或 EOF；该窗口的后续
自动收敛尚需独立设计。跨 boot、wrapper 丢失、全故障矩阵和长期 supervisor 拓扑也未由
此增量闭合。非特权注入与临时 FileStore/terminal/log 文件组合测试之外，指定 revision
`fd7808fd` 已在 fresh KVM 通过两个顺序 Attempt 的原进程、namespace、pidfd、日志及
自然退出验收并封存，见[正式记录](../../integration/rootful/README.md#m5-supervisor-reconnect-2026-09-08-正式验收记录)。
Verified 只绑定同一次开机、同一 Go 测试进程内的 daemon 实例重开；OS 进程 crash、
跨 boot、首次 discovery 的封口窗口与完整 M5 可靠性仍未验收。

守护进程停止时先排空 API，再取消并等待后台 watcher；`--shutdown-timeout` 分别限制
这两个阶段。只有两者都确认静止后才显式关闭 `FileStore`。任一阶段超时都会返回失败，
且不会在仍可能执行 provider 作用或 checkpoint 的 goroutine 旁边把状态存储误判为已
安全关闭。

目标恢复流程仍要求先只读检查进程身份、namespace、cgroup、mount、snapshot、link、
IPAM 和 runtime 状态，再创建调谐计划。

对于每个资源，它可以：

- 确认期望状态/实际状态一致，并推进 `observed_generation`；
- 恢复一个幂等的 setup/teardown 阶段；
- 回滚未完成的创建；
- 接管身份得到强验证的运行中资源；
- 从 supervisor 捕获此前未持久化的退出结果；
- 附加需要运维人员安全处置的失败/未知清理 condition。

系统不会把证据缺失当作成功。通过原子存储/schema 校验检测部分写入的元数据。
响应丢失通过 operation lookup 和幂等重试处理。回滚失败保持可见，并由调谐流程重试。

supervisor 崩溃、daemon 崩溃和主机重启具有不同的目标恢复预期。重启可能销毁 `/run`
和所有进程，但持久状态仍然存在；daemon 必须报告已确认的终态结果，或附加
显式的 `lost` condition，并按策略清理归本系统所有的持久资源，而不能声称
工作负载仍在运行。

## 可观测性与评测点

### 结构化日志

日志可以包含 request、operation、Sandbox、Container/Attempt、trace/span、stage、
generation、有界 reason class 和详细 error 字段。具体 ID 和诊断上下文应记录在此。

### 指标（Proposed）

在实现之前，名称保持 **Proposed** 状态：

```text
sandbox_create_duration_seconds
container_create_duration_seconds
container_start_duration_seconds
lifecycle_operations_total
lifecycle_failures_total
container_running
container_exits_total
container_oom_total
rollback_total
rollback_failures_total
```

label 仅限 operation、stage、result、signal class 和 reason class 等有界值。禁止将
Sandbox ID、Container/Attempt ID、Task ID、operation ID、image digest 和完整错误
字符串用作 label。详细身份应记录在 log/trace 中。

指标提供聚合趋势；由于抓取时机和聚合会改变语义，它们不是精确基准测试样本的唯一
来源。评测工具使用自己的单调时钟测量调用方可见的 API 延迟。Proposed 耗时指标只
使用 daemon 明确提供的同进程 operation/stage duration；缺失样本不补零，两类数据
分别报告。

### 必测场景

- 重复请求和响应丢失时的幂等性；
- 每个 persistence/setup/rollback 阶段发生故障；
- 每个生命周期阶段中 daemon 重启；
- supervisor 退出、用户进程收到 `SIGKILL`，以及退出状态持久化；
- 不产生错误所有权判断的孤儿资源检测；
- event sequence/resume 和日志重连行为；
- metric label-cardinality 校验；
- 完整的 cold start 和 warm start 阶段分解。

指标定义和实验规则见
[evaluation/README.md](../../evaluation/README.md)。

## 未来集群兼容性

`mydocker-agent` 通过 UDS 或经过审慎版本化的节点本地传输，使用同一个带版本
的本地 API。它提供稳定的、由客户端生成的 operation ID、规范的 Sandbox
`Resources`、镜像摘要和 trace context；在创建本地资源前调用 `EnsureImage`，并观测
Sandbox 和 Container/Attempt 的 status/event。cluster generation 只通过显式的带版本字段
转换，不与本地不可变 spec generation 混淆。agent 绝不导入 `internal/runtime`、
向 PID 发送 signal，或直接修改元数据/cgroup。

Assignment 的 at-least-once delivery 依赖本地幂等性。若集群 API 演进需要新的
本地语义，必须先在 `mydocker-2.0` 中完成设计、实现和验证。运行时阶段延迟
与 Assignment 延迟、controller 延迟仍需分别报告。

## Workspace 公共接入增量（开发中）

开发工作树新增以下 `/v1` HTTP/JSON over UDS 端点及对应 `pkg/client`
`CreateWorkspace/GetWorkspace/ListWorkspaces/DeleteWorkspace` 方法：

| 方法与路径 | 行为 |
| --- | --- |
| `POST /v1/sandboxes/{sandbox_id}/workspaces` | 在 Ready Sandbox 下创建独立持久数据资源 |
| `GET /v1/sandboxes/{sandbox_id}/workspaces` | 只读列出该 Sandbox 的 Workspace，按 ID 排序 |
| `GET /v1/workspaces/{workspace_id}` | 查询权威元数据，不打开数据源或获取 attachment |
| `DELETE /v1/workspaces/{workspace_id}` | 在租约允许时显式删除持久数据；请求体为 `{}` |

Create 的请求体为
`{"workspace_id":"workspace-demo","spec":{"uid":1000,"gid":1001}}`。
父 Sandbox 只来自路由，JSON body 不接受 `sandbox_id`。UID/GID 必须为显式非 root
数值，不能为 syscall sentinel；第一版每 Sandbox 至多一个 Workspace。响应只包含
`id/sandbox_id/spec/generation/phase`，其中 generation 固定为 1，phase 为
`creating/ready/deleting`。Create 成功只返回 Ready；Delete 成功只返回精确 terminal
operation。每次变更仍要求客户端在首次发送前生成 operation ID，同一传输重试保持
原 ID 和原 body；历史删除重放不会触碰后来新建的同 ID 数据。

Container Create 可添加
`"workspace":{"workspace_id":"workspace-demo","mode":"rw"}`，或显式 `ro`。
该字段要求 `image_digest` 与显式 `restricted-v1`，数据 UID/GID 必须与执行身份一致；
目标固定为 `/workspace`，RO 仍占独占 lease。未设置时保留旧字段编码和历史默认行为。
本接口不接受 host path、mount target、任意 mount options 或内部所有权字段。
Workspace operation/event 扩展公开 resource kind 为 `workspace`，但仅允许 create/delete；
源身份、pin/mount receipt、cleanup authority 及内部 operation response/event details
由 daemon 投影排除，详细错误只进入私有诊断。新增 wire 字段是 additive `/v1` 扩展；
持久 schema v11/v12 的兼容与 unknown 恢复规则见
[Workspace 任务设计](../agent-mounts-workspace-plan.md)。

生产 daemon 用成对的 `--workspace-root`、`--workspace-pin-root` 显式启用，并要求
`--image-root`。数据根为 operator 预先准备的私有 ext4 目录；pin 根还必须是 root-owned
`0700` 的独立 private ext4 mountpoint。两个根须与彼此及 runtime/image/state/socket/
prepared-rootfs/OCI source 路径分离，不能由 workload 选择。构造器打开并独占持锁，
不会创建这两个根或修改宿主 mount propagation；关闭只释放描述符，保留资源供恢复。

配置 filesystem provider 后，engine 在恢复任何生命周期事实之前，先对全部
snapshot、mount、bundle（包括无 receipt 的孤立条目）执行只读库存检查。没有
Workspace flags 也必须完成 engine discovery；未知 host observation 不得绕过此门。
daemon 在 image/content/unpack 恢复前再次检查 filesystem；Provider.Recover 也自行
检查。构造器已有的固定目录创建/同步不属于此只读承诺，具体行为与范围见
[存储恢复检查](image-filesystem.md#m5-存储恢复前的完整只读检查)。

Snapshot 的新稳定创建协议区分可执行 published 与合法 pending/deleting。普通
inspection 对后两者保持 Unknown；仅当同一 Store 快照已经存在该目标的 active
Delete，或带原 RollbackCause 的 active create rollback，engine 才使用清理专用观察，
由 provider 比较删除日志中的完整原 published receipt。无 Snapshot receipt 的 image
创建，在 cgroup/gate/streams 三份原 receipt 已 checkpoint 的窗口失败时，先持久化
rollback fence，再从原 create binding 还原 Snapshot 请求，执行精确取消，之后才
进行 LIFO 清理。取消错误保留原 rollback，不伪造获取 receipt；真实缺失不要求重新
验证 Image，已存在或 pending 则仍须核验原 image/chain/Attempt。FileStore 15 与公共
wire 不变；这条路径的普通 FileStore 重开测试不等于真实 daemon OS crash 验收。

若 state 仍保留 Workspace、任何 lease 或 active C1 operation，漏传配置会在
image/filesystem 构造与恢复前失败。完整配置启动时，engine 首先在一次 Store View
中复制资源、operation 和全部 lease；真实 source Service 对该图执行完整只读发现，
枚举整个 source root 并双向核对原 owner/request。即使 Workspace 状态为空，也不能
漏过孤立 live/partial 对象；完整的历史删除 journal 经真实 absence 检查后保留。
源库存原控制字节、文件及目录身份和状态快照都须复核，再检查所有
attachment/host receipt/supervisor。engine 保留首次源检查返回的验证函数，在这些回调
结束后、发布进程身份前复核原库存与状态，拒绝晚期替换，不重选有效基线。只有这些读回完成且
不存在 unknown，才允许 image/filesystem/source 恢复；最终 engine reconcile 会重新
发现当前状态。C1 profile 因已由实际 source verifier 核验才交给 source Service，
不能通过 profile 名称直接跳过。任一 `EffectsStarted && Kernel == nil` 的旧 lease
（包括历史 Released）仍明确 unknown，不凭历史摘要生成新的 absence。

普通测试覆盖严格 JSON、响应身份绑定、operation 重试、只读历史/日志投影、同 Store
生命周期与 UDS 组合，以及缺配置和未知读回阻止启动恢复；这些测试的 source/host
读回为注入值。新公共接入、RW/RO attachment、跨 Attempt 保留与最终清理另已在
`ba232f64` 的 fresh KVM 验收并封存，见[挂载正式记录](../../integration/rootful/README.md#m5-workspace-attachment-2026-09-08-正式验收记录)；
它不扩展旧 `4f7f4cf` 源后端证据的范围。没有新增 Workspace capability 或同名 CLI
子命令，quota/fault/reboot 等剩余门仍不允许把 M5 标为完成。

## 验收条件

仅在满足以下条件时，此功能才达到 **Verified** 状态：

- CLI 可以退出，同时 daemon/supervisor 正确持有分离运行的生命周期；
- API 版本、类型化错误、operation ID 和重试契约具备自动化测试；
- 首次响应丢失重试、请求 fingerprint 不匹配、保留和 operation lookup 具备自动化测试；
- immutable generation/observed-generation 能够持久化并完成 reconciliation，
  且不会因生命周期 operation 而递增；
- event ordering/resume 和结构化日志身份经过测试；
- 重启后的调谐覆盖每个持久化生命周期阶段；
- exit code、signal、OOM 和孤儿资源状态在 daemon 重连后仍然保留；
- 回滚的主故障/次生故障保持可观测且可重试；
- Proposed 指标通过有界 label 审查和正确性测试；
- 公共 API 基准测试样本符合文档规定的 cold/warm 边界。

## 未决问题

- 达到 operation identity/envelope 硬上限后的在线 rollover、归档、导出/导入和运维流程。
- 生产 `LinuxShimLauncher` 的 keeper/init 进程拓扑、namespace join 和重连协议。
- 最低内核版本和 pidfd 回退策略。
- workload log 的长期保留/删除、反压，以及后续 stream 协议；当前只有有界分页读取。
- stats、低基数 metrics 和 tracing 的具体实现与版本化 API。
- M4A/M4B/M4C 已实现对象的显式 retention/GC、在线迁移与长期特权恢复矩阵。
- UDS 授权和未来的本地多用户策略。


### I/O 准入后的终态恢复

`managed-oci-io-v1` 的 live seal/source gate 仍只允许经原件验证的活跃 init，
Start 不接受 Terminal、unknown 或丢失 seal。恢复库存对 I/O receipt 的存在性另作
生命周期判断：完整原 IOIntent/receipt/init/cgroup 绑定及原 cgroup 的实际身份必须
成立；只有已持久化 captured 终态，或从原 init 强身份得到的完整 captured 终态，
才允许把仍在的 I/O 控制器记为 lifetime present。该判断前后重查原 cgroup，并拒绝
期间变化的持久化 aggregate；它不宣称终态进程仍具有可用的 live seal 或 source graph。

Running 的终态仍由原恢复路径再次观测并持久化。unknown outcome、观察不可用、
Created、替换 cgroup 或原快照变化均不能使用该分支；删除仍须等原 cgroup 真实消失
后才确认 I/O lifetime 结束，不写回 unlimited，也不重建 seal。普通回归通过真实
FileStore、daemon、公共 UDS/client 覆盖 terminal commit 两侧的重开与最终删除，
provider 仍为协议双重，不是原生限流证据；本轮状态以重新验收记录为准。

The pre-release `/v1` operation/event vocabulary includes `executor_newborn`,
`executor_namespaces` and `executor_namespace_pin` for the admitted birth-first
profile. These are progress observations, not new public authority or permission
to execute. Projection strips private receipt details; public WatchEvents retains
normal cursor and replay semantics. Older closed-vocabulary clients reject these
new stages explicitly. Existing stage spelling and nil-selector payloads are
unchanged. State/lifecycle admission and stage ordering are validated separately.

The dedicated stage increment was checked against the exact operation constants
from `c851dcd` on the private API selector base `d05cbb7`. AutoDL stage R1
completed eight commands with exit 0: formatting, Go version, targeted ordinary
and race (12 pass each), full API/daemon/client ordinary and race (612 pass each,
no skips), their vet and full-repository empty test compilation. The 1152 source
files matched the final formatted input before this evidence paragraph was added.
Audit SHA-256: `66816dc997a93fa8dea3e74debb71bb4a430ef344c43fbcdaa07693f01b66777`;
archive SHA-256: `78c9703d2573f3305064b0f4e89a46b4270e86eb6d3f86c21b0ee4025c6e9b7c`.
The private one-CPU AutoDL runner used GOMAXPROCS=1 and -p=1, without a private
memory hard cap. No local Go or native experiment ran. Empty compilation does
not establish full-repository correctness or actual Executor admission.

## Executor actor recovery before the first Attempt

On startup the daemon sends the empty Executor Store view to the original
actor over its private Unix socket. Each request authenticates the live peer
with its pidfd, boot identity, process start time, PID namespace and executable.
The actor checks its original socket inode and holds the acquisition lock while
it samples the following resources twice.

- The original journal contains precisely the actor birth and matching operator
  configuration. The acquisition slot and Attempt map are empty.
- The original quota manager still owns its recorded filesystem, mount epoch
  and configuration. Its complete ordered allocation list matches the retired
  history observed at actor birth, including the original directory and
  retirement checkpoints.
- The Snapshot and Bundle stores match their original empty inventories. Both
  checks include valid staging transactions as well as published objects.
- The original controller still names the held private pins directory. A fresh
  directory cursor must reach the end without reading an entry.

The daemon retains the first witness by value. After the other recovery checks,
it authenticates a fresh connection to the original actor, repeats discovery
and compares the complete witness. A changed inode, history or inventory
blocks startup. An empty Store cannot adopt a nonempty actor history.

## Recovery of finalized Executor Attempts

For completed creates the daemon checks the persisted create replay, adopted
receipts, original admission and process identity. It then joins each Attempt
to its current Store pair or to a completed delete with a release for every
original receipt. Deleted pairs retain the create operation as their owner.
Start and kill replays must describe that same Attempt and create specification.

The actor checks every claimed resource using its normal read-only Inspect path,
including the original cgroup. For a live Attempt it reads the original wrapper,
gate, PID and namespace handles, AppArmor owner and application spool. A running
Store pair can have an already terminal wrapper, allowing reconciliation to
consume the authenticated terminal observation. For a deleted Attempt it
checks the real runtime closure, restored bare pin directory, removed resources,
absent AppArmor and spool names, and the original quota retirement checkpoint.

The inventory includes every actor journal scope, every pin owner, all layout
inodes and every Snapshot and Bundle publication or staging object. Ledger
records outside the claimed project IDs must exactly match the ordered retired
history captured before the first Attempt. A second authenticated observation
must match the first after the remaining startup checks.

This protocol covers finalized Executor creates with the eleven-resource
profile and no Workspace. In-progress acquisitions, partial removals, separate
I/O admission receipts, unknown effects and missing actor originals block
startup. Both recovery protocols require the original actor in the same boot.

### 同一 boot 中重开公开 OCI Executor 的 daemon

独立的 `TestNativePublicExecutorRunningReconnect` 使用单盘 public Executor KVM 夹具，
另需显式选择 `MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=reconnect`。按原生产入口导入固定 E
镜像、建立 Sandbox 和 Attempt，通过公共 Start 进入 Running。测试保留原 storage actor、
Sandbox keeper 和 E，优雅停止 daemon 后在同一来宾重开原 Store、socket 与配置。

重开前后分别通过公共 Get 核对相同目标、已验证的进程身份和输出流，读回 Store 中
全部十一项采用的资源 receipt，并由原 actor 逐一检查其物理存在和 evidence digest。
原 PID1 的实时 Inspect 必须仍给出相同 child handle / digest 与 wrapper evidence。
测试使用公开 quota logs 中 E 自报的监听地址和 incarnation，按 keeper/netns 原件
验证 boot、pidfd 和 nsfs 身份，再于该 Sandbox 的回环网络新建一次连接，实际进行
认证只读 `GET /v1/info`。重开前后须获得同一 E incarnation 和协议能力；
验证原件分别存于 `reconnect-before-summary.json`、`reconnect-after-summary.json`、
两份 `*-present.json` 和同阶段 Store 证据中。

最后经公共 Kill 请求原 E 优雅退出，Wait 必须返回正常 exit 0，Delete 后逐项验证
十一项物理缺席，清理 Sandbox 并检查原 cgroup 和挂载树。此门覆盖同一 boot、同一
存活 actor 下无 Workspace、无 I/O 限额的普通 OCI Attempt。它与原 graceful、
I/O / Workspace 重开以及已退役生命周期的跨 boot 验收分别运行。当前记录夹具契约，
原生结果须绑定实际候选、VM UUID、boot ID 及完整原始归档。


2026-12-03，`e786d47f` 的两个顺序 prepared-rootfs Attempt 在 daemon 实例重开后保留
原 Start、进程身份与二进制日志，两次自然退出 23，最终自有活动资源清空。
[受限 KVM 重连记录](../../integration/rootful/reacceptance/evidence/2026-12-03-prepared-reconnect.json)
