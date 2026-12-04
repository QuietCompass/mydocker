# Sandbox 网络

## 状态

**M3 精简网络：Verified；M4C Sandbox 网络：Verified（指定 revision 的正确性范围）。** M3 已实现
`network=none/loopback`、Sandbox hostname/DNS 的版本化 API、校验、持久意图、provider
编排与恢复路径；生产 launcher 也已实现 network namespace、loopback readback 和托管
`/etc/resolv.conf` 的相应动作。安全 gate、普通测试/race、带 tag 的编译/vet，以及
2026-08-25 的[真实 rootful 生命周期](../../integration/rootful/README.md)均通过；后者
验证 none、loopback 内核 readback、workload 读取 hostname/DNS 和 daemon reopen。

### M4C 当前实现

M4C 链路已在指定 revision 通过正式正确性验收。公共 API 与 domain 模型支持单 attachment 的 `bridge` 意图、
可选 IPv4 地址，并把有界 TCP/UDP 策略明确拆成 `control_port_mappings`、
`preview_port_mappings` 与 `egress_allowlist`；公开状态不会泄露宿主 bridge、link、CIDR、
规则名或路径。control 仅建立匹配 operator 授权本机地址的 host-local OUTPUT DNAT；
preview 才建立受 `fib daddr type local` 约束的 PREROUTING/OUTPUT DNAT 与 connection-tracked
forward；egress 只允许 Sandbox 请求与 operator catalog 的精确 IPv4/protocol/port 交集，
空列表保持 default-deny。

每个 Sandbox 的 firewall 由同名 `bridge` 与 `inet` 两个 family table 组成，在一个
nftables batch 中原子创建或删除。`bridge` 的 `source_guard` chain 位于 prerouting
priority `-300`，早于 br_netfilter 的 priority `0`；这里的 `iifname` 是真实 host veth。
它只允许分配 IP 与 peer MAC 同时匹配的 IPv4，以及 Ethernet/IPv4 格式、sender IP/MAC
都匹配的 ARP request/reply，其余来自该 veth 的帧拒绝。ARP header 的 hardware/protocol
类型、地址宽度和 opcode 均先校验，不能用另一种 payload 布局冒充 sender 字段。
IPv6 与未支持的协议没有放行规则。

后续 `inet` input/forward 的 egress 规则使用 bridge master 的 `iifname` 和精确 source IP；
source guard 提供从真实 veth 到 IP 的绑定，因此不能伪造另一个地址绕过 default-deny。
每个 Sandbox 的拒绝规则仅覆盖自己的 source IP，多个 Sandbox 不会因共享 bridge 而相互
拦截。这里不使用 `sdifname`：Linux 的该字段只表示 L3 master/VRF slave，并不表示 bridge
port。实现也不写 packet mark，不依赖 bridge conntrack，不修改全局 firewall/sysctl。
hook 顺序与 ARP 格式依据
[Linux bridge hook 定义](https://codebrowser.dev/linux/linux/include/uapi/linux/netfilter_bridge.h.html)
和 [ARP header 定义](https://codebrowser.dev/linux/linux/include/uapi/linux/if_arp.h.html)。

这里的 host-local 只是网络来源边界，不是调用进程认证：任一本机进程若能连接该地址/
端口，都可能到达 control service。operator/Gateway 仍必须使用专用地址/端口并在应用层
认证，不能把 OUTPUT-only DNAT 描述为只授权某个 daemon、用户或 UDS caller。

operator catalog 对 publication 使用两维授权：启用 control 时必须同时提供
`control_publish_addresses` 与 `control_publish_ports`，preview 必须同时提供显式地址权限
（`preview_publish_addresses` 或显式 `allow_wildcard_preview`）与
`preview_publish_ports`；两侧都为空才表示禁用相应 publication。端口条目是精确的
`protocol + port`；仅配置地址或仅配置端口，或者 Sandbox intent 超出任一 allowlist，
都会在 IPAM/HostOps 副作用前被拒绝。

FileStore 当前 schema v8 原子保存 `network_allocations` 和三类策略，并覆盖地址与 host
binding 冲突、配置摘要漂移、不可变分配、带依赖证明的安全释放及 tombstoned allocation
恢复。v1–v5 可迁移为空 network allocation；v6/v7 只有在不含旧 generic
`port_mappings` 或新策略字段时才可迁移，避免把旧数据猜成 control/preview 权限。

Sandbox bridge 创建采用“六个基础资源加五个网络资源”的十一 receipt profile，按
`reserve_ip -> create_link -> attach_bridge -> configure_network -> configure_firewall ->
verify_network` 逐步 checkpoint。lifecycle 和 engine 已支持原子发布 Ready 状态、响应丢失
重试、daemon 恢复、配置漂移拒绝及严格逆序清理；`internal/network` 已实现不可变配置
catalog、事务型 IPv4/host-port 分配、owner/dependency-bound provider core 和 typed
`HostOps` 边界。Linux 实现使用类型化 rtnetlink 与 nftables，不拼接 shell；只管理
owner-bound veth、namespace 内配置及每 Sandbox 精确 nftables table pair，不创建、修改或删除
operator-managed bridge、全局 forwarding 或 host/namespace-global IPv6 sysctl。slim 只在复核 process/cgroup/
namespace receipt 后向一个回调提供短生命、`CLOEXEC` 的 network namespace FD。

M4C 的 IPv4-only 策略明确作用于 Sandbox 自有 `eth0`。配置 IPv4 之前，专用 helper
先复核该 veth 的 ifindex、alias 和 MAC，再写并读回固定
`/proc/sys/net/ipv6/conf/eth0/disable_ipv6=1`；读取仅接受 canonical `0/1`，路径所有
symlink/magic-link 均拒绝且 descriptor 必须来自 procfs。每次配置、验证、恢复观察都
重新读取该 switch，并要求 peer 没有 IPv6 地址，不能从空地址列表推断已经禁用。
只有 DOWN、无地址/路由的精确 owned peer 可以初始化开关；已配置 peer 的开关漂移
仍是 unknown，不接管或自动修复。清理不重新启用 IPv6，删除 veth 自然删除此设置。
现有 configuration evidence 的 `ipv6_disabled` 表示真实 peer switch，不表示
namespace `all/default/lo`。新的 netns 不继承宿主 `all/default` 设置；host preflight
仍只读检查 operator 的宿主策略。namespace loopback 可以保留 `::1`，其无对外路径，
bridge source guard 继续拒绝从 veth 发出的 IPv6 帧。

helper 只能在 slim 外层 strong-owner callback 内借用 FD；它校验 nsfs/type/正数
device/inode 并持有私有 CLOEXEC duplicate，自身不声称证明 process owner。目标不能
是 helper 原始 netns；进入、动作前后和恢复均检查身份。所有 `setns` 仅发生在新建并
锁定的专用 OS thread 上，成功进入后即使恢复成功也销毁该线程；独立 cleanup 不受
调用方 cancel 影响，entry/readback/restore/close 错误保留并失败关闭。生产代码不使用
裸 PID、`nsenter` 或 daemon 普通线程切换 namespace。


veth 创建成功后，Linux adapter 先读回双方名称、类型、MAC 和互相指向的 ifindex，
再显式设置并复核 host/peer alias；不依赖 Linux 6.8 会忽略的创建请求 alias 属性。
只有当前成功 `LinkAdd` 调用持有的固定 namespace FD/ifindex 证明允许初始化空 alias
或撤销这次创建；恢复路径看到未标记的旧接口仍返回 unknown，不凭名称接管。
配置按 peer IPv6 disable/readback → IPv4 address → peer UP → default route 执行，使 gateway 的 connected route
先存在。精确的 DOWN/address/local-route 中间态可以逆序清理，但不是 Ready；删除
静态默认路由仅把 `ENOENT/ESRCH` 当作不存在，最终仍须读回地址/路由全部消失。

生产 `mydockerd --network-config` 已安全加载 owner-controlled schema-v1 catalog，并把
network provider、五个逆操作、preflight 与 reconcile 接入 UDS 绑定前启动顺序。默认关闭的
rootful production suite 与 `mydocker-eval` schema-v5/raw-v8 cold/warm network-lifecycle
场景已在 `3dabc37` 的独立 fresh KVM 中通过并封存，完整证据见
[M4C 正式记录](../../integration/rootful/README.md#m4c-2026-09-07-正式验收记录)。
该 revision 为 `Verified`（正确性范围）；cold/warm raw-v8 均为非 baseline 调试证据，
不属于 `Measured`，没有性能结论，也不自动覆盖后续 M5 改动。

## 目的

为每个 Sandbox 提供稳定且可恢复的节点本地网络身份。网络创建和拆除必须支持原子
状态、并发安全、幂等重试、逆序回滚、daemon 重启协调以及可度量的阶段边界。

网络属于 Sandbox，而不属于单次 Container Attempt。连续 Attempts 加入同一个 Sandbox
network namespace，并复用 hostname/DNS；M4C 候选实现还保持 IP、route、veth/bridge
身份和精确网络策略。停止某个 Attempt 不能顺便删除 Sandbox 网络资源。

## 范围与非目标

当前 M3 已实现的精简范围包括：

- 由 namespace keeper 持有的 Sandbox network namespace；
- `network=none` 与 `network=loopback` 两种模式；
- Sandbox hostname 和托管 DNS 输入，并在 Attempt 的 mount 视图中提供
  `/etc/resolv.conf`；
- 通过公共 API、持久状态和 daemon recovery 编排这些资源。

M3 不分配地址，不创建 veth/bridge、route、IPAM reservation、port mapping 或 firewall
rule。M4C 的整体范围如下；实现、非特权测试及指定 revision 的正式 rootful/evaluation
验收已完成：

- 由 namespace keeper/supervisor 持有的 Sandbox network namespace；
- 一个网络接入点所需的 owner-bound veth pair 和 operator-managed Linux bridge；
- 节点本地 IPAM、地址/路由/loopback/DNS 输入；
- 分离的 control/preview publication、default-deny egress 和有边界、有所有权身份的 firewall 抽象；
- goroutine/进程并发下的分配安全、幂等 setup/teardown 和持久分配意图；
- 部分失败的逆序回滚、daemon 重启恢复、正确性/压力/故障评测。

初始范围不包括 CNI 兼容性、多节点 VXLAN/overlay 网络、节点 CIDR 分配、服务发现、
服务负载均衡或集群网络控制面。未来的集群可以把节点 CIDR/网络配置作为输入，但
mydocker 不自行决定跨节点地址规划。

当前 API 仍命名为 v1，但 generic `port_mappings` 到分离字段的调整发生在首个 release
tag 之前，属于未发布候选协议的破坏性收敛：旧 wire 字段由严格 JSON 解码直接拒绝，
FileStore v6/v7 按前述规则失败关闭。首个正式 release 之后不得再在同一 API/schema
版本下重定义这些权限；任何不兼容变更都必须提升版本并定义迁移。

## 核心对象与所有权

Sandbox 拥有：

- 由 keeper/supervisor（而非用户进程 PID）持有的 network namespace；
- 恰好一个 bridge 网络接入记录（当前 API 不支持多个 attachment）；
- 已分配 IP、路由、DNS 输入、bridge/veth 身份和 control/preview/egress 策略；
- 持久化的分配意图、资源 owner 和观测到的接入状态。

接入记录至少能关联完整 Sandbox ID、网络身份、主机/容器端接口、IP reservation、
route 和 firewall rule。受内核名称长度限制的接口/规则名称必须抗冲突，并持久映射回
完整资源 ID；截短名称本身不能作为所有权证明。

namespace 生命周期不依赖工作负载进程。Sandbox keeper/supervisor 持有稳定句柄，
Attempt 只加入该 namespace。停止或替换用户进程不能顺便删除网络身份。

## 设置与拆除流程

M4C 已实现的节点本地设置流程：

```text
reserve IP atomically
-> create host/container veth pair
-> attach host peer to managed Linux bridge
-> move peer through an owner-verified namespace handle
-> configure address, loopback, routes and DNS inputs
-> add control/preview/egress rules through a bounded firewall abstraction
-> verify attachment
-> persist Sandbox Ready network status
```

每一步都记录已获取资源并注册逆操作。若 setup 部分失败，按依赖逆序执行：

```text
remove owned control/preview/egress rules
-> remove owned routes
-> detach/delete owned links
-> remove namespace attachment/handle when no longer needed
-> release IP only after no owned attachment can still use it
```

原始错误与每一个回滚错误分别输出。每个逆操作在前一步只完成一部分时也必须安全；
重复 setup/teardown 不产生第二个 IP、重复规则或误删其他资源。

## IPAM 契约

IPAM 必须：

- 校验 CIDR、保留地址、网关与申请地址，拒绝越界、网络/广播地址及策略禁止值；
- 在 goroutine 和 daemon 进程之间串行化冲突操作；
- 在返回 reservation 前原子持久化，截断文件不能成为唯一分配事实；
- 使用 `(Sandbox ID, network ID)` 作为稳定分配身份，使同一意图重试返回同一地址；
- 对 reservation 提供确定性的 reserve/get/release 幂等语义；
- 只有在能证明该 Sandbox 的所有 owned attachment 已不可使用地址时才释放；
- 区分期望 reservation、观测到的内核配置和等待清理的异常状态。

并发创建/删除按网络与 Sandbox 资源串行化。一次 reservation 已持久化但后续 veth
创建失败时，它保持可恢复的 operation 状态，直到逆序回滚确认释放成功；系统不能
先忘记记录，再假定地址已经空闲。

## Link、路由、DNS 与网络策略

- bridge、link、route、firewall 和 IPAM 操作暴露结构化、幂等的内部 API，绝不通过
  重新拼装 shell 字符串表达网络意图。
- veth 两端、bridge membership、namespace 内地址/loopback/route 都必须经过创建后
  验证；“系统调用未报错”不自动等于 Sandbox 网络 Ready。
- IPv4 route 读回覆盖所有表，并检查顶层或任一 nexthop 的目标接口；涉及该 peer 的
  multipath route 被拒绝，无关接口的 route 不参与身份判断。仅合法 `0.0.0.0/0`
  与省略目的前缀等价；自动 connected/local/broadcast route 的 preferred source
  必须等于分配地址，静态默认 route 必须没有 preferred source。当前 netlink 解码后
  暴露的 priority、TOS、输入接口、realm、flags、封装、via、multipath 和 route metrics
  均须为空或默认值；任何差异都不能凭同前缀视作 owned。该检查不声称验证了依赖解码器
  未暴露的原始 netlink 属性。
- DNS 输入属于 Sandbox 稳定环境。M3 已实现 owner-bound 托管文件及绑定动作；该输入
  不依赖某次 Attempt 永久拥有 prepared-rootfs source。真实 mount 与 daemon restart
  已由 M3 rootful 套件覆盖。M4C 创建时把同一不可变 DNS 输入与地址、route 和 attachment
  一并校验；当前没有公开的在线网络或 DNS update API。
- firewall 变更使用精确且归本系统所有的 rule identity；绝不通过含糊的字符串匹配、
  端口号或不完整 comment 删除规则。
- control/preview host binding 冲突在产生部分规则前检测或以可回滚事务处理；冲突必须返回类型化错误，
  不能静默覆盖已有映射。
- setup 与 teardown 对称，持久记录覆盖每个已获取资源，而不是只记录最终成功状态。

同一 `FileStore` 内的 control/preview binding 冲突会在一个原子状态事务中拒绝；这不是
宿主 socket listener lease。当前实现不会跨 daemon crash 持有或探测一个独立的 listener
reservation，也不能证明其他进程没有随后 bind 同一地址/端口。operator 必须为每个 daemon
分配专用、已确认无现有 listener 的 publish 地址与端口集合，并把它们同时写入上述地址/
端口 allowlist；不得把 state 内无冲突解释为整台主机端口独占证明。

Coding Agent workload 要求把“可以联网”拆成三种不同策略：只对节点控制面可达
的 Sandbox Executor 控制端口、经鉴权/TTL 暴露的用户 preview port，以及默认拒绝的
outbound egress。M4C 已提供 owner-bound 的 L3/L4 地址、端口、协议和防绕过原语，并
禁止 host network 和未声明的 private/link-local/metadata 目标。宿主 Unix socket 由
M5 mount/security profile 禁止，不能指望 IP firewall 覆盖。
域名/HTTP 方法、审批、签名 preview URL、header transform 和 secret substitution 属于
外部 Gateway/proxy；mydocker 只允许 workload 到受管 proxy/DNS 等精确目标，从网络层
阻止直接 IP 或替代路径绕过。具体分层见
[Coding Agent 工作负载与执行契约](coding-agent-workloads.md)。

2.0 不实现多节点 VXLAN。未来的节点 CIDR 由集群作为输入提供，而不是由本地 runtime
分配。所有权和幂等语义稳定后，未来的 CNI adapter 可以把请求转换到本地网络服务；
当前不作任何 CNI 兼容性声明。

## 主机数据边界

M4C 不引入隐式固定的 `/var/lib/mydocker/network` 目录。Sandbox intent/status、
network allocation、operation、rollback/release 与 owner receipts 都原子保存在调用方通过
`--state` 指定的 schema-v8 `FileStore`；临时 keeper/config/namespace 身份材料仍位于
`--runtime-root`。operator catalog 来自单独的 `--network-config` 绝对路径，该文件采用
schema v1，必须由 daemon UID 拥有、不得 group/world writable、不得含 special mode，
加载时逐路径组件拒绝 symlink，并限制为 `1 MiB`、最多 `64` 个 network。
启用 publication 时还要求地址权限与精确 `protocol + port` 权限成对存在；只列地址或
只列端口都会拒绝整个 catalog，两侧都为空则明确禁用该类 publication。

runtime root 可以在主机重启后消失，因此恢复不会信任裸 PID、同名接口或同名 nftables
table。slim 必须先以 process/cgroup/namespace receipt 重新证明 network namespace，
network provider 再把持久 receipt、Sandbox intent 与 exact live identity 比较。只有这些
证据一致时才接管或清理；否则报告 conflict/unknown 并失败关闭。

firewall readback 要求两个 family 同时存在，且 table flags、base-chain 属性、按序规则、
owner UserData 与表达式都精确匹配。DNAT 明确设置内核会补齐的 max register 和
`PROTO_SPECIFIED`，避免把等价的内核 dump 误判为外来规则。单边残留、旧候选版本的单
`inet` table 或规则漂移都返回 unknown，不猜测补建、接管或删除；当前尚未发布的 M4C
候选不提供在线转换，验收使用干净环境重建。持久 API/state schema 未因内部规则形状改变。

## 故障与恢复

网络故障矩阵在确定性边界注入 IPAM 持久化、namespace handle、link create/move、
bridge attach、address、route、DNS 和 firewall 错误。每个阶段都验证：

- 当前 operation 只回滚自己已经获取且能证明所有权的资源；
- setup/teardown 重试不会产生重复地址、link、route 或 rule；
- teardown 的某一步失败时，后续恢复仍保留足够的 owner/intent；
- IP 只在最后一个可能使用它的 owned attachment 已确认消失后释放；
- 原始失败与回滚失败不会互相覆盖。

daemon 重启后，已实现的调谐流程将持久分配/接入意图与 namespace handles、links、bridge
membership、addresses、routes、firewall rules 和 IPAM 状态比较。只有能够证明归
mydocker 所有的资源才可被接管或删除。对于未知主机资源，系统报告 conflict/unknown，
不能为了达到期望拓扑而猜测删除。

创建回滚或 active delete 发现 allocation record 已成为 tombstone 时，不会重新 reserve
或改写 reservation。只有原 create/delete authority、Sandbox intent、network namespace
receipt 与后续 host receipt 能形成唯一一致证明时，provider 才重建只用于精确 cleanup 的
allocation authority；正常 acquisition 不使用这条路径。

逆序回滚可能已经终止 keeper，最终逐 receipt 重验因此不能再借用其 namespace FD。
只有 allocation 已缺失，且持久 release/rollback authority 已证明 acquired network
dependents 完成清理时，provider 才派生非持久、只读的 `allocationReleased` 标记。
allocation inverse 已删除记录但尚未写入成功 checkpoint 的恢复窗口仍由原有
`ValidateNetworkAllocationAbsenceAuthority` 校验；标记本身不证明资源缺失，也不授权
创建、接管或删除。此时 namespace observation 必须通过完整校验并明确报告 verified
owner authority absent；它不表示内核 namespace 对象不可能仍被外部 FD 持有。
host adapter 还必须完整读取宿主 link inventory，确认保留的 host 名称、两端完整 alias
及两端预期 MAC 都未出现，并独立确认 owner 的两个 nft family tables 均缺失，才能将
link/attachment/configuration 报告为 absent。名字或 MAC 命中只拒绝缺失结论，绝不
授权删除。仍存活且 receipt 一致的 namespace 继续走原 FD/readback 路径；身份漂移、
未验证 observation、读取失败、部分 nft 状态和取消均不能转成 absent，借用 FD 后的
错误也不会触发替代检查。engine 的最终逐 receipt 验证门保持不变。

keeper/supervisor 重启或丢失时，恢复行为必须区分“namespace 仍由可信句柄持有”、
“namespace 已消失可安全重建”和“身份无法证明”三类情况。未进行强身份验证前不得
通过持久化裸 PID 进入 namespace。

## 可观测性与评测点

M4C schema-v5 evaluator 实现单路、顺序 cold/warm 生命周期的调用方跨度、六个 network
setup stage、网络状态与 operation/event 完整性。它不实现并发 benchmark 或 daemon
重启耗时场景。八路分配/冲突、daemon reopen、策略包测试和有界 churn 由独立 rootful
正确性套件验证；长期压力资源增长与恢复度量仍属于 M5/M6。

当前模板和 raw-v8 输出分类为 `raw-debug-evidence`，不是 baseline。正式运行必须固定
kernel、network namespace/bridge/firewall 后端、CIDR、端口集合、构建、
并发度、工作负载、样本数和 profiling 状态。压力测试要区分延迟清理、有界缓存和持续
泄漏；benchmark 不能代替网络行为正确性测试。

真实 rootful workload 还从自己的 veth 发送两帧合法 raw UDP：伪造 source IP 到拒绝目标，
以及用分配 IP 加伪造 source MAC 到允许目标。日志证明两个帧均已提交，独立 sink 的精确
接收计数证明没有策略逃逸；`sendto` 成功本身不证明报文被拒绝。纯测试另以独立构造的
Ethernet/IPv4/ARP/IPv6 字节检验编译后的表达式、ARP sender 偏移和两个 Sandbox 的互不干扰。
host residue inventory 同时检查 ownership alias 与疑似 `mh` 名称，且 nftables key 包含
family；名称前缀只用于发现残留，不作为删除权限。
workload 同时要求自己的 eth0 `disable_ipv6` 实际值为 `1` 且无 IPv6 地址，再发布唯一
readback marker。非特权 fault tests 覆盖写成功但读回 `0`、不可读/非 canonical switch、
peer/namespace FD 身份漂移、提前 cancel 与 entry/restore/close 失败；所有 sysctl open
参数测试均限定 eth0，不触及 host 或 namespace `all/default/lo`。

M3 的 `prepared-rootfs+loopback` cold/warm 评测场景已经实现，但它只记录公共 API 调用、
daemon events 和精简网络标签；它不是 veth/bridge/IPAM/port 的 M4C 基线，也不把
M3 rootful 正确性套件的通过结果转换成性能 baseline。

Sandbox ID、完整接口身份、IP、operation ID 和详细错误进入 structured logs/traces，
不能成为无界 Prometheus labels。准确的基准测试契约和结果元数据见
[evaluation/README.md](../../evaluation/README.md)。

## 未来集群兼容性

集群可以提供未来的节点 CIDR、network ID 或网络配置，并引用 Sandbox 的稳定 IP；
本地 daemon 仍是 Sandbox namespace、节点 IP 分配、link/route/firewall 状态和清理的
权威来源。

集群 scheduler/controller/agent 不得直接创建 link、进入 namespace 或编辑
IPAM/firewall 状态。多节点数据面、service networking、CNI 集成和节点 CIDR 控制属于
未来集群分支；它们只能通过版本化本地 API 与 mydocker 的网络边界交互。

## 验收条件

仅在满足以下条件时，M4C 完整网络功能才达到 **Verified** 状态：

- namespace 由可信 keeper/supervisor 持有，不依赖某个用户进程 PID；
- Sandbox 能承受连续 Attempt 替换，并保持规定的 IP、route、DNS 和 port identity；
- 无效 CIDR/地址、端口冲突和无法证明的 owner 输入会被拒绝；
- 在已测试的 goroutine/进程并发和重试场景中，IPAM 不重复分配或丢失 reservation；
- link/bridge/address/route/firewall 任一注入故障后，逆序 rollback 和再次 teardown 均
  保持幂等；
- daemon 重启后能够安全调谐归本系统所有的 namespace、link、route、rule 和 IPAM
  资源，且不删除未知主机资源；
- setup、concurrency、correctness、teardown、recovery 和 stress 场景可以产生可复现
  的原始结果；
- 压力测试能够区分延迟清理、有界缓存和持续性资源泄漏。

## 未决问题

- 当前固定单 attachment、IPv4、Linux bridge 和 nftables；多 attachment、IPv6 与后端
  升级需要新的版本化契约，不能在现有字段下静默改变含义。
- operator-managed bridge 不得连接未纳入当前策略模型的非受管 L2 uplink；生产部署的
  bridge 端口治理与节点重启后的 namespace 重建仍需 M5 设计和验收。
- 当前 network/DNS spec 不可变；在线更新、端点轮换和撤销的 generation/原子切换语义
  尚未定义。
- 未来 cluster 提供节点 CIDR 和可选 CNI adapter 时的版本化输入边界。
