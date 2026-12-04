# Executor AppArmor 策略输入与只读比较

状态：**Implemented，仅限固定源策略、输入验证、有界字节比较和 revision 只读快照**。本片没有安装或删除
AppArmor profile，没有接入公共 API、bundle、FileStore、实际 Executor 启动或
command 启动。`internal/security` 本片只提供输入/比较及 revision 快照函数；后续私有 shim
anchor 组件已新增真实 kernel-only readback 和 E final-exec verifier，尚未原生验收或公共接线，
见 [anchor birth 边界](executor-security.md#私有-shim-anchor-birth-组件)。源码中的 `Read`/`Compare`
接收调用者提供的 reader；它们不会把一个任意 reader 或 caller 提交的摘要变成内核证据。
整体 M5 与 hostile-command 安全门仍未通过。

## 输入与固定边界

`ResolveExecutorAppArmor(scope, uid, gid)` 只接受 Linux/amd64，要求 E/C 使用同一对
显式非 root UID/GID，拒绝 0 与保留值 `UINT32_MAX`。数值身份进入完整输入摘要，仍须
由未来 verifier 检查实际进程的所有 UID/GID；AppArmor 本身不负责切换数值身份。
`scope` 是 64 位小写十六进制 owner tag，只用于避免不同 launch 的 profile 名混淆；
它不是 ownership proof，也不得替代原 Attempt/operation 身份。

固定模板 `executor-apparmor-v1` 生成两份同 namespace profile：

- E：`mydocker-executor-v1-<scope>`；
- C：E 名称追加 `-command`；
- command 实际 label：完整 `E//&C`，不是单独 C。

名称设计确保同 namespace 的内核字典排序为 E、C。未来 caller 必须在可信的原
AppArmor namespace 中观察；有外来 namespace 前缀、缺失 component、反序或附加
component 的文本均不符合本片契约。源码无任意路径插值、规则 include、自动 exec
attachment、complain 模式或 unconfined exec fallback。

E 只可 stack 固定 C。C 不允许任何 `change_profile`/`change_hat`；普通子程序只使用
继承 exec。NNP 后保留 E 再 stack C 的设计依据是 Linux v6.8 的 profile 集合子集
检查，不能把一份看似更严的独立 C 当作 NNP 兼容的普通 profile 替换。
[内核 transition 实现](https://github.com/torvalds/linux/blob/v6.8/security/apparmor/domain.c)
与[标签排序/子集实现](https://github.com/torvalds/linux/blob/v6.8/security/apparmor/label.c)。

固定私有路径为 `/run/mydocker-executor`，包含只读可信 binary/config、
`control.sock` 与可写 `spool/`。E/C 的工作区路径固定为 `/workspace`。模板还提供
`/tmp`、`/home`、`/var/tmp` 的非特权读写与继承执行，以及明确的系统 binary/library、
配置、内核公开统计和受控 PTY/device 文件访问。它不是任意 rootfs/mount 布局的通用
策略。任意 Workspace target、额外 writable volume 或不同 trusted-entry 路径均需
另行设计，不能以自定义 source 绕过校验。

C 显式拒绝 E 私有根的读写/链接/映射/执行，拒绝 per-process `/proc/[0-9]*/**`、
ptrace read/trace 与向 bare E 发 signal。**C 不支持 abstract/anonymous Unix 通信**，
包括同 command 的 socketpair 字节通信；保留 create/bind/listen/metadata 权限不表示
send/receive/connect/accept 可用。没有 bare E、单 C、完整 compound 或 wildcard 的
Unix peer 通信授权。普通 pipe 与 TCP 的权限保持。pathname Unix socket 由文件规则保护，
因此控制端点必须放在原固定私有路径。E 的父目录必须由可信 runtime 预先建立且不可
由 command 替换；原有 loopback TCP 参考 listener 不满足这里的控制端点契约。
AppArmor 的文件 socket 与 abstract/anonymous socket 使用不同规则。
[上游 v4.0.1 策略手册](https://gitlab.com/apparmor/apparmor/-/blob/v4.0.1/parser/apparmor.d.pod)。

signal 的发送与接收两端都需要允许。C 只向完整 compound C peer 发信号；E 向 C 管理
信号仍受独立 E seccomp 限制，C 接收 E 的 HUP/INT/KILL/TERM。两份 profile 允许可信
host unconfined tracer 的 readby/tracedby 和接收 host 信号，以支持外层 verifier；
这不是抵御可信主机管理员的边界。

## 编译输入与实际内核证据

固定 policy feature ABI 是上游 AppArmor v4.0.1 的完整 `abi/4.0` 字节，SHA-256 为
`e510bb8f6788b45e48de2f859a6f94a7b8416cbac5a1051814cfce925fa911bd`。
`ExecutorAppArmorFeatureABI()` 返回独立副本。它描述策略开发所用 feature ABI，
**不能冒充目标内核 feature 观测**。

`ReadExecutorAppArmorFeatures` 有界读取最多 64 KiB 的 libapparmor brace 文档，拒绝
重复 key/value、混合 scalar/object、缺失括号、路径注入、异常字节及过深/过大输入。
它要求 stack、change-onexec、post-NNP-subset、AF_UNIX、ptrace、signal、file、
INET family、policy v9，以及明确支持的 kernel permission-table v2 或 v3；两者都必须
保持已核对的完整 13 项字段与顺序。未知版本（包括 v4）、旧版本或字段变化均拒绝，
不会用 `>=2` 代替显式支持集合。固定 **policy feature ABI 仍是上述 v2 原字节**，
实际 kernel feature 的 v3 字节单独保留，不能归一化成 v2。未知额外 feature 不构成
额外授权；缺少 required feature 仍报错，不自动降级。
目标 Ubuntu 是否满足这些要求必须实际读取；仅有 kernel 版本或 CONFIG 不够。

2026-10-29 的独立只读 VM 观察到 Ubuntu `6.8.0-138-generic` 的完整树，其中
`namespaces/userns_create` 为 `pciu&`，kernel `permstable32_version` 为 `0x000003`。
feature 名称保留原先的窄 ASCII 字母表，scalar 仅补充该已观察的 `&`；控制字节、转义、
Unicode、路径注入和未审查的标点仍拒绝。它不会把未知 scalar 当作 required capability。
完整原始叶值、FD filesystem magic 和来宾身份保存在外部观察证据；仓库保存按既有
brace 顺序重建的完整回归输入及[来源与源码摘要](../../internal/security/testdata/apparmor-kernel-features-ubuntu-6.8.0-138.provenance.json)。
这是新只读观察，不能倒填到此前失败的 native run。

精确的 [Ubuntu-6.8.0-138.138 feature 定义](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/security/apparmor/apparmorfs.c?h=Ubuntu-6.8.0-138.138)
包含该 scalar 和 table v3；同版本的 [policy decoder](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/security/apparmor/policy_unpack.c?h=Ubuntu-6.8.0-138.138)
在 `unpack_pdb` 中为 table v2 补充零化的 ACCEPT2 表，保留旧格式兼容。
[libapparmor v4.0.1 feature 读取](https://gitlab.com/apparmor/apparmor/-/blob/v4.0.1/libraries/libapparmor/src/features.c)
保留 ASCII scalar 字节；其固定 [ABI 4.0](https://gitlab.com/apparmor/apparmor/-/blob/v4.0.1/profiles/apparmor.d/abi/4.0)
仍声明 table v2。这些源码依据支持显式识别两种已审 kernel 格式；它们不替代当前
固定 parser、实际 feature 输入的编译、加载和 enforcement 验收。

未来可信 compiler 调用必须记录并绑定 parser 可执行文件和依赖身份、完整源字节、
固定 policy feature ABI、实际 kernel feature 原始字节、所有编译参数与原 binary
output。应固定空/明确 parser config、独立 base、禁用 cache，并启用
`--warn=rule-not-enforced`、`--warn=rule-downgraded` 与 `--Werror`。本片不启动 parser，
也不把生产代码依赖到下面的外部验收脚本。

此前源策略仅在普通用户下解包官方 Ubuntu
`apparmor_4.0.1really4.0.1-0ubuntu0.24.04.9_amd64.deb` 及其 libapparmor；没有安装软件
包或加载 profile。parser SHA-256 为
`85e67b4ebc2559cc84c7d256d14890b8a7521e0278aedd544e13a3204a387d05`。
显式 `-Q -S -K -T -j 1 --max-jobs 1` 的离线编译使用固定 ABI 作为**合成 kernel
feature 夹具**。scope 为 64 个 `1` 的 source SHA-256 为
`c5faeba2079e851d52ba01ed219a3b825f80b472dcb0efbeb8d4de2551e9d878`，输出为 32946 字节，
SHA-256 为 `13a1198976d81c157c6313c500b4abe6b5e3af22d64e5519bbd8ae709677e91a`；重复
编译相同。移除 AF_UNIX 或 stack 的反例均退出 1、零 output。这只证明指定 parser
与输入的编译行为，不是实际内核 enforcement 证据。

初稿的显式 Unix bare-E deny 在 parser 的旧内核兼容副本中不能表达，`--Werror` 因此
拒绝编译；随后旧候选采用完整 compound peer allowlist。这个离线结果未证明同栈
匿名 IPC 可用，R5 原生失败后该规则已删除。以上旧 source/output 摘要仍只绑定旧候选，
不能充当新策略的编译或验收证据。私有 pathname socket 的显式文件拒绝、required
AF_UNIX 检查与降级错误门保持，不能用泛化 network 规则代替它。

## R5 暴露的 Unix peer 能力限制

2026-10-30 的 R5 固定候选 `f712fa1bb0e6743e9d6d18b2b88bcde2542961ac`
通过真实 E 与 E+C exec 停点和策略 readback；原 21 个 case 中 20 通过，
`compound-unix-peer` 返回合并 result=-1/errno=13，native 退出 1。原 dmesg/journal
有同一 C PID 的 `file_perm` 网络拒绝，请求 send/receive，peer 分别为单 E 与单 C。
探针没有独立保存 socketpair/write/read 返回值；由调用顺序和内核路径推断首个 write
被拒绝，不把推断补成当时实测。该失败不会因后续修改支持范围而改为通过。

精确 [Ubuntu-6.8.0-138.138 af_unix.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/security/apparmor/af_unix.c?h=Ubuntu-6.8.0-138.138)
的 `profile_peer_perm` 逐个 peer profile 调用 `match_label`，后者只匹配各自 hname；
这里没有完整 compound 匹配。原文件 SHA-256 为
`c4bcb236091d1d778506149c35e78eb0deb62eae99182e4954f3890b26b5c0e0`。
同 namespace、相同 socket 条件下，允许 E+C 需要分别允许 E 与 C，因而无法同时拒绝
bare E。给 `&` 加转义、反转顺序或改成单 E allow 都不能满足原边界。
[AppArmor v4.0.1 parser](https://gitlab.com/apparmor/apparmor/-/raw/v4.0.1/parser/af_unix.cc)
只把 label 交给 AARE 转换；`&` 是字面字符，见
[parser_regex.c](https://gitlab.com/apparmor/apparmor/-/raw/v4.0.1/parser/parser_regex.c)。
两文件 SHA-256 分别为 `f2d9090b30f165d49ccb166595365f873957bb1c942aca1c1f4afffc922d6fd2`
与 `82f523f60e656e3f591775249037d5823169ab8f4eea0d517728b32549df2f11`。

signal 使用不同路径：[同 tag ipc.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/security/apparmor/ipc.c?h=Ubuntu-6.8.0-138.138)
调用完整 `aa_label_match`；
[label.c](https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/security/apparmor/label.c?h=Ubuntu-6.8.0-138.138)
先试完整栈，再试各分量。因此原完整栈 signal 规则不变。对应原件 SHA-256 为
`0e5a226856205f66c908afb5974c4ac653ac30c9dc723119e2ff642457e50e22`、
`6a796eb5f56e8a81aec0c30bf45cb4d96bd09363115a585f21b06c670d74a2a0`。

这是未公开的 v1 模板在验收前的明确功能收紧，source/evidence 摘要随之改变；
旧输入不能通过新模板的严格 `Validate`，不迁移、替换或重新解释旧记录。
固定 ABI、完整 E+C label、E/C seccomp 字节和公共 schema 不变。未来支持匿名 IPC
需要另行设计并验证引用/peer 隔离，不能通过放行单 E 实现。
外部可信 Executor 当前使用 TCP4 控制、pipe/PTY 数据；anchor gate 与 stdio 使用
pipe。这里没有把受信参考程序升级为 hostile-code 安全实现。

新的独立 fixture gate 为 `apparmor-local-ec-boundary-no-anonymous-ipc-v2`：
socketpair 创建须成功，两个方向的 write 与有界非阻塞 read 须各自返回 EACCES；EAGAIN、缺项或
其他失败不算策略拒绝。另保留 pipe/TCP 正向与外来 pathname FD 诊断。
新 gate 已在下述 R6 fresh VM 通过 22 项原生检查；这不验证原同栈 IPC 承诺，
也不能把 private-path 拒绝外推为所有 AF_UNIX 隔离。

2026-10-30 在 AutoDL 的 UID/GID 1002 私有目录，对基于 f712 的 973 文件冻结 WIP
完成 gofmt、security/shim/两个 Executor testdata 包的 ordinary、race、vet，tagged
空跑/vet、AA tagged 纯测试及 Go/C 静态构建和 ELF 检查，共 12 项均退出 0。
ordinary/race 各 1801 PASS、7 SKIP、0 FAIL；六个 shim skip 因 AutoDL 5.15 内核
缺少非执行 memfd seal，另一个是未启用的 native anchor 参考测试，不记 native pass。
tagged 空跑零 test body，AA tagged 纯测试 101 PASS。使用 Go 1.22.2、单个实际 CPU、
GOMAXPROCS=1、-p=1 与短私有临时目录，没有单独内存硬上限；没有本地主机 Go、
native 或 probe 执行，也没有重跑全仓 `./...`。

本轮 `cc -std=c11 -static -O2 -Wall -Wextra -Werror` 新构建 probe，确认 amd64
ET_EXEC 且无 PT_INTERP。C source SHA-256 为
`830e09fec8a47b03ca214234270bec3a2f935b95abed49ebdd5a6403e6002f10`，产物为
`fa3e3e387e3cbd20ebacacc131359e90ff30d3475ff17753ce24c8ab76db2333`；保留 gcc/cc1/ld、
静态库与启动对象摘要，不能复用 R5 的旧 probe。原始证据位于外部
`verification-unix-contract-autodl-20261030-r1`；freeze SHA-256
`0574a924c3102c48649a95eb9ef5c8196faa7ea7a241485f679af92161a3dd92`，取回 archive
SHA-256 `cee2b828ca320122268036d3b07317f839046b400e85744e5200712922d0e176`。
验证后仅取回 gofmt 与追加本段结果说明；行为源码须与被测格式化字节一致。

## 只读比较的责任边界

`ReadExecutorAppArmorLabel` 最多读取 4096 字节，只接受与原输入角色相符的完整
`label (enforce)\n`。`CompareExecutorAppArmorRawData` 最多比较 1 MiB 的非空 raw blob，
要求实际全部字节与原可信编译结果相同，同时校验原结果自身摘要。它不解析 binary
来推断源策略，不证明 parser 来源，不接受只有 hash 而没有完整 expected bytes。
所有 reader 都由调用者持有，组件不关闭它们；读错误与完整-looking prefix 同时发生
也必须失败。

Linux/amd64 的 `ReadExecutorAppArmorRevision` 是专门的原生只读入口，自己打开和
关闭固定 AAFS `policy/revision` FD，校验实际 filesystem magic 和 regular-file 类型。
它使用 `O_NONBLOCK` 与单次 `unix.Read`，只接受完整、规范的非负 signed-long 加换行；
没有当前事件、读取中断、截断、格式错误和 Close 错误均返回失败。
该文件是通知流，读完当前 revision 后继续等待 EOF 会等待下一次策略变化，因此不能
套用 `ReadAll`，也不能经 Go 的文件 poller 将 EAGAIN 转成等待。
[Linux 6.8 revision 实现](https://github.com/torvalds/linux/blob/v6.8/security/apparmor/apparmorfs.c#L504-L530)。
可信 verifier 在完整策略观察前后分别新开一次 FD 比较两份快照；它仍须独立验证原
AppArmor namespace，revision 单独不能成为策略权限或 exec 放行证据。

调用者还必须在真实 final-exec 停点用原 pidfd/strong identity 保持进程，验证 procfs /
securityfs / AAFS 来源与 namespace，并核对当前 profile enforce mode、raw ABI、
当前 profile/raw-data 关联及 namespace revision，在读取后重查。持有一个旧 raw-data
FD 不代表当前加载策略没有被替换。内核 profile `sha256` 与 whole load blob
`raw_sha256` 是不同摘要，不能混用。
[内核 hash 实现](https://github.com/torvalds/linux/blob/v6.8/security/apparmor/crypto.c)
与[raw-data 读取实现](https://github.com/torvalds/linux/blob/v6.8/security/apparmor/apparmorfs.c)。

本片的原始 reader 可以在普通测试中由 bytes.Reader 提供，因此调用成功**绝不单独
授权释放 user exec**。仍需核查同一可信 launch intent 下的全部 UID/GID、capability、
NNP、rlimit、seccomp stack、FD、可执行文件和所选命令树隔离机制的原身份。

## 尚待接线与验收

AppArmor stack 不清空 E fork 时复制的内存，也不保证所有旧 FD 自动失效。可信
bootstrap 必须关闭控制/token/spool/namespace/cgroup 等敏感 FD，清理 environment，
经过独立 exec 后才进入 C，并在最后 user exec 前通过外层 verifier。
[上游 stack-on-exec 契约](https://gitlab.com/apparmor/apparmor/-/blob/v4.0.1/libraries/libapparmor/doc/aa_stack_profile.pod)。

root-owned immutable private parents、同 owner Workspace 中无外来 host socket、可信
入口与配置、真实 reader 的强身份、policy load/replace/remove 生命周期、缺失能力的
启动拒绝、最终 exec 停点和整棵命令树回收都不是本片已经具备的行为。
clone3 没有新增权限。后续可以评估可信 cgroup 接线，或经完整 fork/race/tree/recovery
证明的 E 标签 group leader 与新版本禁 setsid/setpgid 的 C filter；本片不选择或实现它们。
本片也没有改变公共 schema 或承诺旧状态迁移。

真实 VM 门仍须补齐 ptrace/FD 逃逸、政策替换竞争、compiler 与 ABI 不匹配、崩溃恢复
和持有进程时禁止移除 profile。限制 per-process proc 和固定 writable 路径带来的
程序兼容性也必须实测并记录；R6 的窄组件通过不把 profile 整体标记为 Verified。

独立的 [native 夹具](../../integration/testdata/executor-apparmor/README.md) 已准备生产模板
生成、真实 feature/blob/最终 exec-stop 读取、同身份 E/C 正反例与外来 pathname socket /
SCM_RIGHTS 诊断。2026-10-29 的首轮受限 VM 在原生阶段超时，未取得 native 通过；
具体失败和后续修复见[重新验收记录](../m5-reacceptance-20261023.md)。其专项 passed 不代表
封闭引用域；Workspace birth/lease、无外来 socket 和 E 不导出 FD 等前提须另行证明。

后续 R3 已观察真实 kernel features、固定 parser 编译结果及两个 enforce profile 的
原 blob；但固定 `/run` 入口因 guest 的 `noexec` 返回 EACCES，trace 与清理仍失败。
新增修复限定在上述 native fixture：通过原 initial-namespace preflight 后，专用命令
在持锁线程创建独立、全树 private 的 mount namespace，再在固定 bin 叶建立有界
root-owned、只读、nosuid/nodev 可执行 tmpfs；不改变生产 policy 或全局 `/run`。
完整准备、原 mount 身份读回、普通卸载和 FD 关闭契约见 fixture README。
新挂载代码的 ordinary tests 不能替代新的原生门，也不能据此宣布封闭引用域。

2026-10-30 的 R6 使用候选 `030b785e4d214b03b98d7fa4528c2a074ac4ad7d`，在唯一
受限新 VM 中完成真实 E/C exec-stop、label/原 blob 读回、22 项正反例和完整清理。
新匿名 Unix 探针逐项检查创建、双向写、读和 Close；pipe/TCP 正例均通过。
E/C/foreign peer 均 exit 0 且 reap，native/teardown/driver/supervisor 均退出 0。
外来 pathname socket 仍能传入可读 FD，保留 `external_pathname_socket_isolated=false`。
资源上限、source manifest、原 VM/boot、清理与 archive 摘要见
[R6 记录](../m5-reacceptance-20261023.md#apparmor-r6收紧-unix-合同后的独立原生通过)。
