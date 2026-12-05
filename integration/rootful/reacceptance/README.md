# 单套件 fresh KVM 重新验收工具

本工具保存可复用的验收源码，配置、SSH 私钥副本、候选 bundle、VM 子盘和原始证据均放在
仓库外的专用 0700 evidence root。它只报告单套件的 correctness 复验；所有 summary 均保留
`m5_complete=false`、`hostile_workload_ready=false` 和 `performance_claim=false`。
现有组件通过不能替代 M5 剩余安全、配额、reboot、fault 与完整组合验收。

每个 role 必须有不同 UUID、child disk、run ID、容器名与 SSH 端口；每台 VM 只执行一个
rootful 顶层套件，不复用已产生 runtime/evidence 的 VM。role 为 `security`、`devpts`、
`logs`、`output`、`walltime`、`reconnect`、`workspace`、`source`、`oscrash`、`stress`。
其中 source 是独立 ext4 源后端，workspace 是公共 attachment；二者不是同一验收。

## 环境与安全门

host 工具必须由普通用户执行，通过固定 digest 的 Docker QEMU runner 创建/检查 child。
runner 使用 Q35/KVM、4 vCPU、4096 MiB guest RAM、只读 root、cap-drop ALL、NNP、QEMU
sandbox、仅 `/dev/kvm` 设备和 restrict user networking。只有本轮 child 可写，golden 与
Ubuntu backing base 只读；不挂载宿主 `/`、Docker socket 或源码，不运行宿主 sudo、mount、
namespace、cgroup 或 rootful Go 测试。

operator JSON 必须显式提供以下字段；所有路径使用绝对路径，所有 SHA 都从受信资产核对。

```json
{
  "schema_version": 1,
  "evidence_root": "/absolute/new/acceptance-root",
  "source_repo": "/absolute/clean/candidate",
  "runner_image": "mydocker-qemu-runner@sha256:<64 lowercase hex>",
  "ssh_key_source": "/absolute/existing/ssh_key",
  "ssh_host_key_sha256": "SHA256:<trusted golden ed25519 fingerprint>",
  "run_date": "20261023",
  "first_ssh_port": 22320,
  "assets": {
    "golden": {"path": "/absolute/golden.qcow2", "sha256": "<64 lowercase hex>"},
    "base": {"path": "/absolute/ubuntu-24.04-server-cloudimg-amd64.img", "sha256": "<64 lowercase hex>"},
    "go": {"path": "/absolute/go1.22.2.linux-amd64.tar.gz", "sha256": "<64 lowercase hex>"},
    "modules": {"path": "/absolute/gomodcache-m4c-go1.22.tar.gz", "sha256": "<64 lowercase hex>"}
  }
}
```

此版本保持现有三层 qcow2 backing 文件名及 Go 1.22.2/module cache 的固定已验证摘要。
换资产不是替换路径即视为兼容，必须重新审查这些环境约束。init 仅复制 SSH key 为独立
0600 文件，不修改原 key。生成的每份 role config 均为 `native_enabled=false`。新建来宾时，harness
跳过在 DMI 两种字节序下以 `ec2` 开头的 UUID。Ubuntu cloud-init 曾因这类 UUID
在受限本地网络等待 EC2 元数据，导致 SSH 就绪超时。已有运行继续使用其冻结 UUID。

只读 guest preflight 验证 UID/GID 0、精确非零 DMI UUID、QEMU Q35/KVM、boot ID、amd64、
Seccomp=0、CAP_SYS_ADMIN、cpu/memory/pids 已委派的 cgroup v2、所需 kernel 配置、static
BusyBox、ext4 根、全新 `/mrt` 与专用 cgroup 以及完整 NUL cmdline 进程库存。读取失败即拒绝。
原生套件仍会独立运行项目自己的 clone3/pidfd、路径、marker 和领域 preflight。
Python 安全判断在隔离模式 `-I` 下运行，入口拒绝 `-O`；不要直接在开发宿主执行 guest 脚本。

## 显式低影响资源配置

schema-v1 operator 可增加以下完整字段；省略时保持历史配置，不为旧证据补写限额。
不得在已创建 role config 或 freeze 后增加、删除或修改它。此配置改变环境，不可将
结果与此前 4 vCPU / 4 GiB guest 的运行作性能比较。

```json
"resource_profile": {
  "name": "low-impact-v1",
  "filesystem_device": "/dev/nvme0n1p2",
  "filesystem_major_minor": "259:6",
  "whole_disk_device": "/dev/nvme0n1",
  "whole_disk_major_minor": "259:4"
}
```

设备字段是必须独立核对的声明；每阶段从实际 block node、sysfs 父子关系、`st_dev`、
findmnt 的 ext4 来源重新验证。全部资产、evidence root 和 child 必须位于该分区；
不接受别名、device mapper、其他设备或静默降级。`io.max` 的 key 使用已证明包含该分区
的整盘 `259:4`。Linux blkcg 的设备配置拒绝 partition，所以不把 `259:6` 的伪限额
当成覆盖；该整盘上本 runner 的 child/backing I/O 合并计数。
[内核设备校验](https://github.com/torvalds/linux/blob/v6.17/block/blk-cgroup.c#L732-L755)。

| 对象 | 固定额度 |
| --- | --- |
| VM Docker cgroup | `cpu.max=100000 100000`，CpuShares=128，memory=1536 MiB，swap=0，pids=128 |
| QEMU guest | 1 vCPU、1024 MiB |
| Guest 构建/测试 | `GOMAXPROCS=1`、`GOFLAGS=-p=1`，只对该 profile 设置 |
| 每个 qemu-img helper | `cpu.max=50000 100000`，CpuShares=128，memory=256 MiB，swap=0，pids=32 |
| VM 与各 helper 的整盘 I/O | 每方向 10485760 B/s，每方向 256 IOPS |

Docker memory-swap 与 memory 设为同一字节数，实际必须读到 `memory.swap.max=0`。
CpuShares 是软权重；不同 runtime 的转换不能猜，记录真实 `cpu.weight` 并要求在
1–99，CPU 硬门始终是精确的 quota/period。内核允许 `io.max` 短暂 burst，因此这不是
“任意瞬间绝不超过”承诺。[内核 io.max 语义](https://docs.kernel.org/admin-guide/cgroup-v2.html#io-interface-files)。

新 profile 要求先 freeze 后 create/start。启动后、stage/prepare/native 前、prepare/native
返回后分别检查 Docker immutable ID/owner、PID/starttime/pidfd、真实宿主 cgroup2 挂载与
成员关系、父控制器委派、cpu/memory/swap/pids/io 限额；保存祖先、cpu.stat、memory.events、
pids.events 和 io.stat 原文。任何缺失、权限不足、身份漂移或不匹配都拒绝继续。
还读取实际 QEMU executable 和三个 image/backing FD，逐一核对原文件 dev/inode 与
O_DIRECT，不能只相信 `cache=none` 参数。每次 observation，包括失败时已完成的
内核读取、实际 FD 集与缺失原文件列表，都单独保存到 host/resource-observations。
只有 start 阶段在全部身份、存储和限额门通过且再次读回限额仍有效时，才允许对
“尚缺 image FD”在固定 90 秒窗口内只读重试；每次尝试保存于
host/resource-start-attempts。重试固定第一轮 container/PID/starttime/cgroup/executable，
超时、身份变化、O_DIRECT 或限额失败仍终止；stage/prepare/native 均不重试。
最终要求整盘 read/write bytes 与 IOPS 相对
原 start 均有实际增长，且无其他 device 的已观测 I/O；该事实只证明观察到的 I/O 归属，
不是实测速率或整机 I/O 完全覆盖。初始 io.stat 的合法 device-only idle 行按零计数，
结束样本仍须四项齐全且均有正增量；其他 device 的任何非零 counter 仍拒绝。

qemu-img 先在已配置限额的独立容器内等待 release，真实 cgroup 读回通过后才运行；
工具完成后继续等待，第二次读回后正常退出。初始门失败只允许 abort；包括 detached
launch 的不确定返回也按预先保存的唯一 name/owner 检查、等待和记录真实闭合。
不强杀、不删除失败容器、不以 HostConfig 代替 kernel readback。helper 与 VM 串行；
所有固定镜像或 acceptance label 的其他活动容器均使新 profile 拒绝继续。调用者仍须
持有整个单次验收生命周期的唯一外部锁，不能只在创建阶段加锁。

硬额度作用于 VM/helper cgroup，包含 guest 内的构建、测试、证据压缩。宿主的摘要计算、
bundle、配置写入、SSH/Docker 控制进程及共享 ext4 journal 不在该额度声明内。遇到 1 GiB
guest 内存不足或原有 deadline 超时，应保留失败及 OOM/status/console 原件，再正常关闭；
不得自动扩容、增加 CPU 或修改原生套件 deadline。2026-10-29 的固定候选已完成实际
控制器、O_DIRECT、charge 与 32 次原生压力复验；首次校验器导入失败及只读复核结果
分别保留，见[本轮记录](../../../docs/m5-reacceptance-20261023.md#受限本地压力复验与校验器修复)。

## 分阶段命令

先完成源码 review、适用 ordinary/race/vet/tagged 编译，提交到本地 clean candidate 后才能
freeze。freeze 严格核对 HEAD、clean status、完整 tracked 文件摘要和工具自身源码，保存
完整 bundle。它不会提交、push 或改动候选。示例中 `H` 是本目录 harness.py 的绝对路径，
`C` 是专用 operator JSON，`SHA` 是已复核的 40 位提交。

```sh
python3 "$H" --config "$C" init
python3 "$H" --config "$C" host-preflight
python3 "$H" --config "$C" --commit "$SHA" freeze
python3 "$H" --config "$C" create security
python3 "$H" --config "$C" start security
python3 "$H" --config "$C" pin security
python3 "$H" --config "$C" guest-preflight security
python3 "$H" --config "$C" stage security
python3 "$H" --config "$C" prepare security
python3 "$H" --config "$C" --enable-native native security
python3 "$H" --config "$C" collect security
python3 "$H" --config "$C" stop security
# runner 正常退出后再调用；不使用 docker stop/kill。
python3 "$H" --config "$C" close security
python3 "$H" --config "$C" verify security
```

历史配置的 create/start/pin/guest-preflight 可在 candidate 冻结前准备全新 VM；
`low-impact-v1` 连同辅助容器在 create 前就必须冻结。stage/prepare/native
都要求冻结清单；native 另要求显式 `--enable-native`，每 role 只有一次机会。prepare
仅在精确 VM 安装离线工具链、检出 bundle、核对源码、构建三程序和 tagged 空集编译。
原生根 `/mrt`、marker、prepared-rootfs、cgroup 和 Workspace 私有 pin bind 在 native
preflight 通过后才创建。stress 的 32 Attempt 循环仍是正确性压力，不产生 benchmark。

准备好的 VM 执行期间不要改源码、freeze 或工具。guest 保存完整 source-before/after、
Go JSON、三份 binary 摘要/buildinfo、原生调用和只读 postflight。host 收回原始 archive，
拒绝空集、skip、fail、错误 package/test、缺少顶层/子测试 terminal pass、截断 JSON、
缺失 cleanup、源码漂移或不同 boot；单独抓取的关键文件必须与 archive 原字节一致。
只有正常停机、runner ExitCode=0/Pid=0、三层磁盘链和 base hash 闭合后才发布 result。
这些复验工具没有重建旧工具全部 schema 语义 checker，因此不宣称继承旧组件的完整独立
checker 结论；runtime 原件保留供独立复核。

资源观察器和结果校验器均从 harness 自身目录按绝对路径加载，支持 `python3 -B -I`，
不依赖当前工作目录或 `PYTHONPATH`。纯反例同时检查隔离模式、同名外部模块和空结果拒绝。

失败时同样执行 collect、stop、close，保留原命令、stdout/stderr、退出状态与 child。
失败 VM 不修补重跑，不覆盖失败证据，不为清理门强杀 guest。若 prepare 失败或 `/mrt`
未创建，collect 保存实际存在/缺失路径清单，仅归档存在的本轮路径；目录或结果缺失
永远不能通过 verify，原 archive 状态、console 和 child 都保留。
下一轮使用新的 evidence root/run date/端口或单独经审查的新轮配置，不能删除原一次性 marker。

普通工具验证：

```sh
python3 -B -I integration/rootful/reacceptance/test_validate.py
python3 -B -I integration/rootful/reacceptance/test_resource_limits.py
bash -n integration/rootful/reacceptance/guest-phase.sh
```

独立的第十一种角色 `stress100` 只接受冻结的 `low-impact-v1` 配置。使用 `init stress100` 显式建立该轮，native 阶段仍需 `--enable-native`。证据与 32 次 `stress` 分别归档。见[100 次顺序生命周期门](../../../docs/features/lifecycle-stress-acceptance.md#100-次顺序生命周期门)。

`crossboot` 通过显式 `init crossboot` 建立，且与 `--enable-native native crossboot`
同时要求冻结的 `low-impact-v1`。该角色允许原 QEMU 来宾完成一次 guest reboot；
两个 boot 的原始 Go 运行及残留扫描均须通过。见[两阶段流程](../../../docs/features/retired-lifecycle-crossboot.md)。

`runningboot` 需单独执行 `init runningboot`，并显式传入 `--enable-native native runningboot`。
它检查重启前仍在运行的固定、受限 Attempt 与重启后保留的身份未知状态。
[运行中 Attempt 双 boot 门](../../../docs/features/retired-lifecycle-crossboot.md#运行中-attempt-的双-boot-门)列出了两阶段的原件和收尾边界。

### 固定 Executor 的策略与设备原件

在与原来宾匹配的源码树中，可将同一次公开 Executor 压测的持久 Create、Running 收据、策略输入与内核采样逐项核对。需要 Linux/amd64、Go 和本地 module cache。以下命令只读取原归档，调用纯策略生成器，不加载 AppArmor、安装 seccomp 或启动来宾。

```sh
python3 -BI integration/rootful/reacceptance/executor_policy_binding.py \
  integration/rootful/reacceptance/evidence/2026-12-04-final-b652ce0-native-index.json \
  public-executor-stream-soak/r3 \
  ~/Documents/mydocker-acceptance/m5-20261201/public-executor-stream-soak/r3/evidence.tar.gz
```

核对项包括 actor 身份派生的 AppArmor namespace、按原 wrapper 生成的策略与内核 enforcing 标签、三个预期 seccomp 程序摘要与实际过滤器层数，以及两个进程共用的原 mount namespace。核验器分别记录 executor 与 command 两段原文的 SHA-256 和各自拒绝控制目录及其后代的原始规则，并交叉核对 actor 的旧根目标 `/run/mydocker-executor/control/oldroot`。保存的分段摘要来自按冻结源码生成的文本。固定命令的两份设备观测须逐字段匹配 Running 的私有 devpts 收据。结果保留内核策略二进制和进程外引用的取证范围。[冻结版复核原件](evidence/2026-12-04-b652ce0-policy-device-binding.json)

## 固定 Stream 场景中的描述符关闭

专用节点保存的 `borrow-scope.json` 和 `borrow-events.json` 可以在普通用户环境中重放。
在仓库根目录运行下列命令，`raw` 指向该次运行的 `node-audit` 目录。

```sh
python3 -BI integration/rootful/reacceptance/borrow_closure.py \
  "$raw/borrow-scope.json" "$raw/borrow-events.json" \
  --check integration/rootful/reacceptance/evidence/2026-12-05-3d1961e-stream-borrow-closure.json
python3 -BI integration/rootful/reacceptance/test_borrow_closure.py
```

核验器按每次成功获取分别检查原进程内的槽位、系统调用先后、覆盖、复用和关闭返回值。
跨线程归属要求两个线程在全来宾文件表核查前都已出现，从核查直至关闭没有表归属不明的变化。
丢事件、关闭与获取重叠或已知槽位被其他操作占用会保留为 `unknown`。
归档的七项结果针对该命名进程的原始槽位，外部持有者和对象最后一个引用属于另外的验收范围。

带有 `sched_process_fork` 原件的场次还可以单独重放线程创建关系。`result` 指向该场封存的 `result.json`。

```sh
python3 -BI integration/rootful/reacceptance/borrow_lineage.py \
  "$raw/borrow-scope.json" "$raw/borrow-events.json" --check "$result"
python3 -BI integration/rootful/reacceptance/test_borrow_lineage.py
```

读取器沿用上述槽位关闭判据。它另外核对内核创建事件中的父、子 TID，父线程当时发起的普通 `clone`、
`CLONE_THREAD | CLONE_FILES` 标志，以及同一子线程的首次返回。两个身份都来自来宾初始 PID
namespace 的同一条创建事件。父端返回值可以采用调用者自己的 PID namespace 编号。
`--check` 验证原始 scope 和事件的 SHA-256，并逐项比较窗口、每次关闭和已确认的创建关系。
后一次场景的创建关系仅用于该次重放。
