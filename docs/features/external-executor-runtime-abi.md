# External Executor runtime ABI: first connected implementation

This implementation provides both sides of `executor-birth-v1`: the external reference
application consumes `pkg/executorabi`, and the root PID1 shim implements the
original-object controller and typed `ChildRunner`. The first ABI revision passed
ordinary tests. Subsequent revisions exercised public OCI Create, Start, Wait
and Delete, including command I/O, time limits and Workspace teardown. Each
native result names its revision and workload. Hostile-workload qualification
and full M5 acceptance remain open. [Current acceptance matrix](../m5-reacceptance-20261023.md#2026-12-01-验收)
The shim dispatches the external Executor bootstrap, guard bootstrap, trusted
guard and command bootstrap on its initial OS thread. Each handler verifies
the sealed input for that role before launching its approved image process.

## Actual ownership and callers

`pkg/executorabi` uses only the standard library. Its canonical bounded frames
reject unknown, aliased, missing, duplicate and action-incompatible data. The
adapter consumes inherited control pipes and the root-generated opaque payload;
it neither decodes internal RuntimeConfig nor accepts authority from a pathname.
The actual external E seals the unchanged payload and forks A, retaining the
clone-time pidfd and sole original parent wait. Root copies the offered originals
through that E's original pidfd, verifies the actual A exec-stop, and only then
acknowledges the birth. A remains C's parent and command group anchor.

E checks its direct guard's clone-time pidfd with a zero-timeout poll. At birth
and at wait handoff the guard must still be live. Once E owns the wait, only
POLLIN alone can mark a guard ready for a terminal observation. The parent
rechecks the original PID, parent, process group, session and start ticks; it
requires the kernel's matching wait result and retains one consuming wait.
Poll errors, unexpected events and inconsistent identities leave the command
Unknown. The fixed executor-ec-v1 and executor-ec-v2 filters both reject a
zero-signal pidfd probe. The adapter uses the existing read-only poll permission.

When a nested parent action fails, the Unknown reply echoes the original
nonce and payload digest only if they match the retained command. It carries
the observed fork-attempt flag and the failing action. A PID1 Start failure
and an E-parent failure have separate diagnostics. Neither authorizes replay
or cleanup. The stream R2 archive predates these diagnostics and records
`operation not permitted` without a failing syscall.

An authenticated PID1 failure identifies the application action, including
`poll` and `output-ack`. A guard identity check also records whether it failed
before sending the frame or after the write. Subsequent calls retain the first
failure. A read-only AppArmor path lookup that receives a transient
`EAGAIN` can make up to four attempts on the same held directory with identical
resolution flags. Every successful open still requires the original object
checks. A policy load has a single open attempt, and a missing revision from
a loaded policy remains an error.

The reference application's `-runtime-abi` branch calls this adapter for actual
structured argv/environment/cwd, pipe/PTY, input, resize, output acknowledgments,
cancel, freeze and finish. HTTP, authentication, command identity, reconnect and
the encoded output spool remain in the application. The old direct-child fixture
branch retains its separate behavior; it is not used as an isolation authority.

The shim controller reuses the command-tree owner: stopped C placement, original
pidfds, freeze/inventory/signal/wait, and final EOF are distinct observations.
Partial writes preserve the unwritten suffix. One bounded output window remains
owned until the exact sequence ACK; output completion is not a child wait, and
pipe closure is not a descendant wait. Natural terminal and cancellation race
without converting a request into a fictional delivered signal.

`NewRuntimeChildRunnerWithExecutorOriginals` takes the complete v8 configuration,
`ExecutorLaunchOriginals`, actual borrowed AA parent/child FDs, original static
shim FD, `ExecutorArtifactOwner`, and actual final rootfs view. It duplicates and
validates the originals; the returned cleanup closure cannot release a live or
unknown session. `NewInit` requires this package-private admission contract and
rechecks it before consuming Release. The legacy runner explicitly refuses an
Executor binding. No public ExecSession selector was added.

A fresh public Executor Create requires the original static shim's other-execute
bit before the daemon reserves an Attempt, an identity lease or a create operation.
The storage actor checks that it runs the configured shim inode when it records
its birth. The daemon checks that birth mode and authenticates the live actor's
boot, process, executable inode and digest through its existing peer check.
A root-owned `0500` shim therefore rejects this request with
`failed_precondition` on `process.executor`. Standalone Workspace operations and
ordinary workloads retain their own admission rules. Transport replay uses the
existing binding. PID1 still checks the original inherited FD, static ELF,
digest, mode and its own executable at finalization.

Before the actor receives a newborn request, the daemon acquires the Attempt
cgroup, start gate and streams in that order. If the isolation provider reports
a definite no-effect Streams failure, rollback removes the original start gate
and then the original cgroup. The test
`TestV1ExecutorPrebirthCreateRollsBackOriginalPrefix` exercises this boundary
through public OCI Create and the FileStore with a counted provider double.
It checks each receipt against the provider original, the two successful inverse
records and the retained Stopped Attempt. An exact retry returns the recorded
failure, and a different request with the same operation ID returns a conflict.
The test closes the UDS stack and reads the same rollback proof from the reopened
FileStore. Later actor-owned acquisition stages have separate recovery evidence.

`PrepareExecutorArtifact` binds the original static shim into a fixed, precreated
empty root-owned image target before pivot. `SealFinalView` joins the same held
root after pivot and records the complete real mount inventory before rootfs/I/O
observation. Normal cleanup requires the same session's actual E/A/C terminal and
FD ownership chain, removes the original projection once, and checks exact
baseline restoration. A serialized receipt or caller boolean cannot release it.

Storage enforcement installs the existing project-mutation guard before the
unchanged E v2 filter. C verifies inherited layers and appends only the unchanged
C v2 filter. Final readback verifies all actual layers, labels and original FDs.
The old fixed/session roles, v1/v2 filter bytes and legacy nil-selector behavior
are preserved. The new private guard/bootstrap payload has its own version.

## Integration requirements at the first ABI revision

Filesystem actor finalization, public admission and a public native suite
were open at this revision. The following requirements guided later integration.

- The actual actor/main consumers of the R6 Scope, application-spool and new AA
  interfaces described below, followed by their common native qualification.
- The actor's reversible root transition and original-leaf content deletion.
  Qualified child-namespace onexec and this external E's complete runtime syscall
  path remain native requirements; old fixed-role results do not cover them.
- Complete pre-birth partial rollback and external E-adopted descendant handling.
  A lost E, protocol EOF or uncertain birth stays Unknown with retained owners;
  no saved PID, empty cgroup or single E exit authorizes quota retirement.
- Workspace/public cleanup and expiration composition. The typed runner explicitly
  rejects any declared/effective wall-time policy; it does not weaken the legacy
  timer contract. No separate Workspace admission claim is made here.

The wider reference domain remains unproven; `closed_reference_domain` and full
M5 qualification remain false. The fixed private probe's prior native results
are not evidence for this actual external application.

## R5 ordinary verification

R5 frozen inputs are preserved beside this worktree in
`verification-external-abi-20261030-r5-5b27a4e799`. Base commit was
`cf08983b6b8eb5a70090cb12c1a5d656e3ce422e`; the tested candidate is the complete
1182-file manifest (1108 Go files), not that base commit alone. All 39 changed Go
files in this slice exactly match the returned formatted manifest. Only this
document and its README link were added afterward.

On AutoDL, Go 1.22.2 ran on one actual allowed CPU with GOMAXPROCS=1 and `-p=1`,
in a fresh private source directory. No private remote memory cap is claimed.
The following six actions and the outer driver all exited 0:

1. gofmt of the 39 changed Go files.
2. Selected ABI/reference/security/shim ordinary tests: 347 pass, 0 fail, 1 skip.
3. The same selection with race: 347 pass, 0 fail, 1 skip.
4. vet of those four packages.
5. Empty-test compilation of those packages and `cmd/mydocker-shim`.
6. The same empty compilation with `mydocker_rootful`.

The one skip was the existing
`TestAnchorSealedTransportPreservesSharedWorkloadContract`, whose memfd transport
is unavailable in this ordinary environment. Raw commands and JSON events are
in the evidence directory. The result archive SHA-256 is
`1bc1d9d69e569b558ce006f2fca77a438532fca6b181a354bd5c4a1f5dffb06e`;
source-after manifest SHA-256 is
`a86675d225628aee19a91c1607eccac7ad3efe82f2e6537fa191f9c14b6ee72c`.

Earlier R2/R3/R4 failed ordinary attempts remain preserved: respectively a statx
mask type mismatch, a value/pointer clone mismatch, and a wall-time field-name
error. Those runs did not execute shim tests and are not reported as passes.
R5 changes from formatted R4 were exactly the field-name correction. No local
Go, native execution, LSM installation, mount experiment or stress was run.

## R6: actual scope and independent application spool

R6 builds on the R5 implementation commit `0a2949f057812e224aabf591d3f5999f5b4f517f`
and domain policy `d799f8621fbf39199582f6e92713046bfb80dd37` (local cherry-pick
`acfb0df`). It completes the following ordinary-tested caller paths:

- Root derives the hello Scope from its complete actual RuntimeConfig. Only
  hello may carry it. The adapter retains a value copy; the application replaces
  immutable fixture IDs before creating its incarnation or listener. C and E
  command requests cannot supply a replacement Scope.
- The actor-facing sequence is `PrepareExecutorArtifact(rootfsFD, shimFD9, SHA)`,
  `owner.PrepareApplicationSpool(spoolFD10, approvedPolicy, UID, GID)`, the actual
  reversible pivot, then `owner.SealFinalView()` before final rootfs/I/O observation
  and SealIO. The typed runner retains this same owner. Descriptor 10 is PID1-only;
  the existing final exec FD scrub never passes it, config/control FDs or oldroot
  FDs to E/A/C.
- The spool method requires a fresh empty source with the leased UID/GID and mode
  0700, an empty root0700 image target at `/run/mydocker-executor/spool`, the actual
  root0444 `/run/mydocker-executor/application.json` bytes matching ConfigSHA256,
  and the original root0700 `control` directory. Source and projection carry both
  mount IDs and complete file identity. The spool is writable, nosuid, nodev and
  noexec; the shim projection remains readonly, nosuid, nodev and executable.
- Both projections share one owner and whole-view ledger. Final seal preserves
  the complete protected oldroot subtree. Normal Close removes the spool first,
  then the shim projection, checks both exact intermediate/final mount tables,
  and consumes all original FDs once. Partial mount, observation, unmount or Close
  errors remain sticky; a caller cannot retry effects or supply a cleanup boolean.
- The application hashes the exact config bytes it read, echoes its actual
  parsed global encoded budget, command/active/mutation bounds, and waits for root
  ACK before HTTP handlers run. Root retains the original readiness frame and
  compares the entire echo with approved metadata before emitting any endpoint
  bytes. Nil policy, missing source receipt, different identity or budget is now
  an actual typed-runner/launch rejection, not merely a documented future gate.

Application command spools remain distinct from Attempt root stdout/stderr and
from Attempt/Workspace project quotas. Their budget is not a shared sum of two
copies. The reference closes output file descriptors during finish but keeps the
bounded application/command/output.jsonl files; after original E/PID1 terminal,
the outside leaf owner must safely enumerate and delete those original objects.
PID1 unmount is not evidence that the files were deleted.

The new `executor-apparmor-external-v1` template has schema 2 and distinct profile
names. It permits the fixed application config read and explicitly denies
`/run/mydocker-executor/control{,/**}` in both E/A and C profiles. C additionally
retains the denial of the entire private root, including config and spool. The
old AA template and both seccomp families retain their original bytes. The new
profile still requires actual qualified-label, direct-path and proc-reopen
denial probes in the common fresh VM; ordinary tests do not prove those facts.

R6 evidence is `verification-external-abi-20261030-r6-5e15d3127f`: 1193 input files,
1117 Go files, base `acfb0df`, and 22 changed Go files. gofmt, selected tests,
the same race tests, vet, ordinary empty compilation and tagged empty compilation
all exited 0, as did the driver. Ordinary/race each reported 462 pass, 0 fail and
the same one pre-existing memfd environment skip as R5. The selection includes
the old AA fixed-source/golden contracts as well as new scope/spool/error cases.
All Go bytes in the delivery match the returned formatted source manifest;
only documentation was updated afterward. Archive SHA-256:
`c4a67fa6001c13aa0e979eaa851218eba2523638cd31611438916154898eede9`.
Source-after manifest SHA-256:
`c00c8e18ff57e438e1006b159feca8304f94fc9f0f8576adf78ef8db8347b2f6`.
The same AutoDL single-CPU ordinary constraints applied; no native tests or
local Go ran. E-loss adoption, complete BOOTTIME expiration and public/native
qualification remained unfinished at R6. The later timed runner binds the same
Attempt clock through launch and joins its end to namespace ECHILD.
The [Attempt wall-time contract](attempt-wall-time.md) tracks native qualification.

## Actor-owned init control and output

After the actor has prepared the view, PID1 can call
`OpenExecutorInitRuntime` with its verified Streams owner directory, the
typed runner and the real rootfs preparer. It verifies the original config
digest and runner binding before opening the Attempt log. The terminal and
control socket use the retained directory descriptor. The log opens relative
to that descriptor, including the parent sync for new logs. Renaming the
host's directory cannot redirect these artifacts. The socket is bound after
the output, timer and start gate are initialized.

The actor sends its exact PrepareRootfs request to the returned wrapper and
retains the resulting evidence. Serving control has one lifetime. Closing an
active or unconfirmed Attempt keeps the control socket and output open.
Successful closure joins all accepted requests and retires the start gate.
The actor retains separate ownership of the original runner and mounts.

The filesystem actor accepts the original Builder publication for Finalize
while holding the same acquisition lock as cancellation. For the private-devpts
profile with application spool and plain storage, PID1 verifies the inherited
AppArmor and static-shim originals, derives the private owner directory from the
inherited spool leaf, and reads the Gate and Streams original inodes. It builds
the actual shim/spool projections, pivots to its quota overlay, and installs
its original proc, bounded devices and private DNS bind. The final RuntimeConfig
and the typed rootfs acknowledgement come from the same wrapper that serves
Inspect, Release and Signal. The actor retains its initial pidfd and sequenced
control pipe.

Before appending `finalize-ready`, the actor publishes the exact compact
RuntimeConfig bytes from `bundle-complete` as `owners/<owner-token>/shim.json`.
It checks the original directory, syncs the private 0600 file, links it once
without replacing any earlier name, syncs the directory, and reads back the
named inode and bytes. The rootfs receipt's `configuration_sha256` covers the
whole file, including its embedded `wrapper_evidence_sha256`. The latter binds
the wrapper fields under the RuntimeConfig evidence contract. The child ACK
must identify the same configuration before publication.

Finalize replay, live rootfs inspection, wrapper control and finalized cleanup
verify the named file against the retained original. A conflicting name or an
uncertain publication leaves finalization unconfirmed. Failure after link keeps
the file for diagnosis. Normal retirement closes the actor's read-only reference
and retains the historical configuration alongside the output and terminal
records. Older Attempts without this original have no automatic backfill. Their
existing journal records, receipts and gate history remain available.

A finalized PID1 keeps the image, DNS, artifact and runner originals. A scoped
close command drains active wrapper handlers and checks gated or terminal state
before ordinary unmount and reverse pivot. PID1 closes its management-root references while the original namespace pin keeps
the management mounts alive. The host checks the terminal or gated observation,
acknowledgement, pipe EOFs, sole wait and original close results before
removing the overlay, scratch and proc through that frozen pin. Normal unpin
and namespace-handle closure precede Snapshot retirement.
Workspace, I/O and wall-time each require their own additional original-owner
path. The plain-storage Finalize gate rejects those policies before its first
effect. Native integration and stress evidence are tracked by acceptance.

### Storage actor 与可选的 wall-time

带 wall-time 的 PID1 在切换根文件系统前打开原 boot ID、time namespace 和
Attempt 目录。boot ID 必须与出生记录一致。切换后，PID1 再次检查目录原件和
当前 time namespace，并读取 CLOCK_BOOTTIME。控制端点绑定成功后由 init 接管
这些描述符。只有实际释放启动门时才持久化起点并创建绝对定时器。重复绑定、
时钟域变化、目录替换或缺少任一原件均返回错误。

R1 的公开 Wait 将 30 秒 Attempt 时限记为 `reached`，原终态为 `wait_failed/EOF`。
原盘保留了 `children_reaped` 与绝对时钟锚点，当时的 ChildExit 缺少 signal 和
exit code。已有终态按原校验和读取，后续代码不会为历史记录补写退出原因。

对新的受信 E，PID1 在原时限届满后记录内核是否接受了实际信号调用。空目标集、最后
一次 BOOTTIME 读回过线或监督失败，均不提供这项证据。若随后恰在两条协议帧之间读到
EOF，且没有未回复请求，唯一 Wait 路径会核对同一 E 的退出与 consuming wait、原
anchor、全部命令和描述符的回收，以及最终 ECHILD。条件齐全时，终态保存内核原始
exit code 或 signal，另用 diagnostic 记录应用协议中断，保留未封口的输出。
普通断线、半帧和其他协议错误保留 Unknown。无法确认资源回收时保留原始 owner。

正常退出时，PID1 对完整的 `finish` 回 ACK 后，E 仍可能处于退出途中。PID1 在原有
5 秒收尾期限内轮询 E 出生时取得的 pidfd，每次探测立即返回，两次探测之间释放
出生记录的锁，允许并发的授权信号进入。收到单独的 `POLLIN` 后，PID1 核对原进程
身份，并用 `waitid(P_PIDFD, WNOWAIT)` 读取终态。异常 poll 事件、身份变化或可读
却没有匹配的终态都会使收尾失败。唯一的 consuming wait 仍须核对同一终态和各命令
的回收记录，输出管道仍须取得实际 EOF。

专用公开验收在收到 Wait 后先保存 `deadline-at-wait.json`，即使公开结果为
Unknown 也可核对原 actor 观测。正例还要求实际 SIGKILL、满 30 秒的原绝对锚点、
无监督故障、ECHILD 和公开 quota logs 的 `unsealed` 状态。命令级 deadline
独立使用参考应用协议。

### mydockerd 的显式 actor 接线

专用节点上，`--executor-config` 选择 Executor catalog。
`--executor-actor-config` 与 `--executor-actor-config-sha256` 一起选择已在运行的
`mydocker-shim storage-actor`。两者使用同一份 root 所有的规范配置。
守护进程在打开状态库前核对原 Unix peer、actor 出生记录、配置文件摘要，以及
双方的 runtime、cgroup、shim、content 和 unpack 路径。独立的 quota、bundle、
控制和 AppArmor 工作目录必须与其他 provider 的数据根分开。

这个 actor 从应用 spool 的原目录描述符建立 PID1 的输出和控制端点。因此选择它的
catalog 必须为每个 artifact 配置经批准的应用 spool。未提供 actor 参数的
catalog 仍可用于校验节点身份；执行请求在缺少实际 actor 时返回 FailedPrecondition。

已配置 I/O 的 PID1 视图按 rootfs v4 绑定策略摘要。wrapper 用原始 DNS 源、
bind 目标和上级 Attempt 目录生成 ACK；宿主还要逐字段比对 DNS 原件。完整 I/O
准入仍需在原 cgroup 上持久化独立 intent、读回实际设备控制并验证启动门。

receipt 调用失败时，daemon 日志包含原 actor 的操作名和有界错误描述。收到错误
不会确认任何资源或授权回滚。阶段或 incarnation 不匹配、同时包含失败与 payload
的帧单独报协议错误。公开 API 继续使用已有的错误分类。

If the original PID1 closes its control pipe during the first birth exchange,
the actor keeps the EOF and up to 2 KiB from its original bootstrap stderr.
The diagnostic read ends at the caller deadline or one second, whichever comes
first. A failure frame contributes its message only when the binding, sequence,
protocol version and newborn failure action match. The Attempt remains Unknown.
Namespace type checks use a short-lived duplicate of each fixed Sandbox descriptor. PID1 retains the original through the joined re-exec.
The first PID1 stage polls the inherited begin pipe with a bounded context and leaves stdin and stdout nonblocking across exec. The joined process uses the standard Go streams initialized at exec for subsequent read and write deadlines.

## 跨挂载命名空间的 shim 与应用 spool

公开 OCI 场景的 actor 持有静态 shim 和应用 spool 的原始 FD。Attempt PID1 有独立
mount namespace。Linux 6.8 对普通文件的 bind 要求源 mount 属于调用线程的
mount namespace。父进程在自己命名空间内对两个已核对的原 FD 分别执行非递归
`open_tree`，在分离的 mount 上设置 private、nosuid、nodev。shim 副本另设只读，
spool 副本另设 noexec。父进程先比较内核返回的两份文件身份、独立 mount ID 和
有效标志，再将两个分离的 mount 与原始文件一同交给 PID1。
[Linux v6.8 mount 实现](https://github.com/torvalds/linux/blob/v6.8/fs/namespace.c)

私有 birth v3 将两个 mount 的非复用 ID 写入密封输入。受信 PID1 在 namespace
reexec 后保护 FD 11、12，并在 newborn v4 应答中回传实际核对的 ID。Finalize
在核对原 inode 和实际标志后，只对原目标 FD 执行 `move_mount`。随后从保留的
父目录重开固定目标，逐项比较普通和非复用 mount ID、文件身份与完整 mountinfo。
两次投射完成后关闭树 FD，再执行 pivot。提前取消会按逆序关闭树 FD。旧 birth
v1/v2 和已有历史应答仍可按各自格式读取。新的 mount ID 只作原件核对，
重启不会根据已记录的 ID 重建挂载权限。

R9 的原始 PID1 stderr 停在 `prepare-artifact: invalid argument`，当轮仅记录到函数边界。
后续复验将保留各文件操作的失败位置。

### 启动时核对 Attempt cgroup

外部 Executor 的私有 birth v4 在 FD 13 携带 actor 创建 PID1 时实际传入 clone
的同一个 Attempt cgroup v2 目录。v5 newborn ACK 回报内核观察到的目录身份。
封存的 v1–v3 birth 保留原解码与 ACK 规则；公开文件状态和 HTTP schema 保持原版本。
PID1 在可信 namespace reexec 后设置并回读 FD_CLOEXEC，将目录设备、inode、
两类 mount ID、模式和所有者与出生原件比对。启动时将线程的 `/proc/thread-self/cgroup`
成员身份与已绑定的完整路径比对；clone 使用同一目录 FD。目标镜像可以没有 sysfs。
应用和后代程序沿用既有描述符白名单。PID1 在会话、runner 和角色各自的关闭阶段
释放对应的原件。R12 的私有终态记录了在镜像内打开宿主 cgroup 路径返回 ENOENT。
原生公开 Start 失败后，夹具可从同一已采纳 init 回执读取经过校验的私有终态，
在 `start-terminal.json` 中记录原因、至多 2048 字节的诊断及原件摘要。

### 镜像中的 DNS 目标及生成文件

R10 已完成静态 shim 与应用 spool 的投射和正向 pivot。原始 PID1 日志记录了
`prepare-dns` 对裸镜像文件的拒绝，当轮没有保存各字段的实际 statx 数值。
固定 OCI 层中的 `etc` 为 root:root 0755，`etc/resolv.conf` 为 root:root 0644。
在跨文件系统、`xino=off` 的 OverlayFS 上，普通文件可以与根目录报告不同的
`st_dev`。准备时对原 FD 要求 OverlayFS 类型，目录仍需匹配根设备。普通文件按
其实际设备与 inode 保存，必须同时匹配两个挂载 ID，并维持原属主、类型和
不可由组或其他用户写入的条件。固定父目录、无符号链接与禁止跨 mount 的
`openat2` 检查覆盖完整路径。[Linux OverlayFS 文档](https://www.kernel.org/doc/html/v6.8/filesystems/overlayfs.html#overlay-objects)

生成内容仍通过原 runtimeDir 创建、同步并按 inode 删除。PID1 在 pivot 前从
初始根打开该目录在本 mount namespace 中的只读 FD，并核对两个实持目录的
ext4 UUID、generation、inode、设备、权限、普通与非复用 mount ID。
原始 FD 的内核名称仅供查找。bind 前从该别名打开固定的 DNS 文件，核对原设备、
inode、generation、UID/GID、完整模式及其所属 mount。最终目标按原契约重新打开并
密封为 ro、nosuid、nodev、noexec。别名 FD 在准备完成后立即关闭。

外部 Executor 的 PID1 准备 rootfs ACK、保留 PTY 及复核 PTY 时，先后核验同一
DNS 源、target、两类 mount ID、inode 和 ext4 generation。读取完整 mountinfo
期间持有已核对的 target FD。Linux 对已 unlink 的 bind 源可能在根字段附加
`//deleted`；仓库中早先的原生样本
`internal/isolation/testdata/io-mountinfo-r3/failure-init-mountinfo.raw` 第二行
记录了这一拼写。只有固定的 `/etc/resolv.conf`、相符的 ext4 设备、mount ID、
原始源文件名及 ro/nosuid/nodev/noexec 私有 bind 可以匹配此行。根字段始终按
原字节比对。挂载表中的其余根和设备拓扑沿用原检查。若解析失败，私有诊断给出
该行有界的 mount ID、根和目标，便于核对本轮原件。

受管 Workspace 的 PID1 在创建固定的 `/workspace` 后会再次读取完整挂载表。
这次读回也持有原 resolver target FD，并在读回前后核对源、目标、两类 mount ID
和 ext4 generation。只有原 overlay 直属的唯一 DNS bind 可以使用生成的
`//deleted` 根。ACK 继续绑定完整挂载表原字节的摘要、原 mount namespace、
原 overlay 和空的未挂载目标。普通 Workspace 的挂载表解析沿用通用路径规则。

### 公开命令输出、断线续读与取消

`TestNativePublicExecutorStream` 在单独的一次性 KVM 中通过原 Sandbox
网络命名空间连接已启动的 E。公开生命周期、十一项资源原件和应用发现沿用同一个
OCI 镜像验收入口。通过认证的命令请求只启动镜像中固定的非特权
`/bin/trusted-executor -fixture-stream-burst`。此测试命令先写入六字节就绪帧，
收到一个标准输入字节后，分别写入 1 MiB 的二进制 stdout 和 stderr，并等待取消。
配置为该命令保留至多 16 KiB 的编码输出，应用全局上限为 1 MiB。

原 PID1 在命令最终 exec 停顿和取消时冻结命令树后，都从自己的 procfs 视角
读取成员的 `attr/current`。外部 Executor 的预期字节取自该次出生已核验的
AppArmor namespace 原件，含 namespace 前缀、原 Executor 与 command 的有序
堆叠、enforce 模式与行尾。固定的无独立 AppArmor namespace 会话沿用其原标签表示。
原命令身份和出生模式必须一致。成员标签核验失败时，捕获保留 Unknown 并停止发送信号。

验收方读取首帧后关闭连接，暂停取页，等待 E 统计两路实际输出和截断。它在新连接上
取消原命令，逐字节验证取消响应重放，等待实际 signal 9 和两路 EOF。
它从首帧游标恢复分页，逐帧比对所有者、序号、摘要与原始载荷，将收到的编码页
和原 spool 文件逐字节比对，核对 retained/dropped 字节数和超界游标返回的 gap。
Clean 后从同一父目录描述符观察原命令目录消失，再验证显式 gone；最终仍需通过
原 Attempt 和 Sandbox 的停止、删除与资源核对。测试默认跳过，实际通过以该次
来宾、源码和原始证据为准。该场景覆盖一条命令的一次有界输出突发。

单轮流、交互、命令时限、八轮流压力共用同一个命令响应检查。HTTP 200 响应的应用
状态码、所有者、序号、协议版本或编码与预期不符时，来宾把该次已读到的完整
响应体原样写入 `/m5e/evidence/command-failure-response.body` 并结束该项检查。
可保存的响应体下限为 1 字节，上限为 16 KiB。响应包含本次
认证令牌时也会放弃保存。原生测试日志保留预期动作、命令 ID、序号、响应字节数
和取证结果。失败取证只读已收字节，每次变更是否成功仍以原响应和实际终态判定。

公开 E 就绪检查通过 QuotaLogs 读取最多 32 帧。仅当客户端已核对请求 ID、HTTP 503
及服务端标记为可重试的 `unavailable` 时，夹具才在原 30 秒 deadline 内重读。
Container、Attempt、游标和页大小保持一致，每页最多接受 32 次连续拒绝。测试输出
记录第一次拒绝的请求 ID、游标、错误及拒绝总数。成功页继续执行原有配额状态、
消息长度和外部 E 身份核验。该读取契约覆盖写入期间可能出现的日志提交竞争。

### 同一 Executor 的八轮慢消费者压力

独立入口 `TestNativePublicExecutorStreamStress` 复用上述单命令的生产者、校验和与公共 OCI
生命周期。专用来宾须通过原公共 OCI preflight，并显式指定
`MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=stream-stress`。镜像应用与 catalog 均声明 8 个
命令身份、1 个活动命令和 34 次变更预算。八轮实际使用 32 个互异的变更序号，
重复的取消复用原序号。单命令 encoded spool 上限为 16 KiB，
应用总上限为 1 MiB。来宾每轮运行同一个固定良性生产者，两条流各输出 1 MiB，
其中 stdout 额外包含六个就绪字节。

每轮读取首帧后关闭读取连接，生产者在读者暂停时写满有界 spool。新连接复核
`Running`、完整的产出计数和实际磁盘长度，随后取消原命令、精确重放，
按 cursor 在新连接逐页读回原字节，核对 prefix、EOF、真实 SIGKILL 及超出末尾的
`resume_gap`。显式 Clean 后目录必须缺席，Attach 必须返回 `gone`。List 保存
前面各轮的原清理记录。截至第八轮，允许出现的历史是八条 `cleaned` 命令。

每轮在暂停与清理后采样，加上执行前的基线，共 17 份 `pressure-*.json`。
来宾读回原 PID1 与 E 的 PID namespace、本地 PID、父子关系、启动 tick 及可执行文件
身份，重算 supervisor 给出的 E birth 摘要，两条原 pidfd 须一直存活。每次保存二者的
FD、RSS、Attempt cgroup 的 device/inode、内存与 task 计数、控制文件、命令子组、
私有 procfs 内含 zombie 的进程清单，以及实际 spool。清理后的私有 namespace 仅余
原 PID1 和 E，命令子组与输出目录均缺席，两个原进程也须释放上一命令的 spool 文件
及 cgroup 对象。RSS、FD 数和 `nr_dying_descendants` 进入原始趋势，不规定任意增长
阈值。最后重新确认同一公开 Running 身份与十一项原件，再执行 SIGTERM、Wait、
Delete 和公共 Sandbox 收尾。

各轮的 `paused-reader-NN-proof.json`、`paused-reader-NN-output.jsonl`、
`history-NN.json` 与 `pressure-NN-{paused,clean}.json` 单独落盘，后续失败时已完成
轮次可审阅。正确性与有界资源验收须以真实原生结果和独立宿主限额读回为准。

固定的慢读 burst 在发布 `ready\n` 前将自身的 SIGTERM disposition 设为忽略。独立后台 pipe 命令在发布
`BACKGROUND\n` 前作相同设置，供会话关闭和命令时限检查原 SIGKILL；读完输入后显式 EOF 仍正常退出 37。
原命令树先 TERM、解冻并等待，再向仍活的原成员升级。固定子程序用该行为覆盖升级分支，原 waiter 提供实际终态。
R5 原 stdout 只记录 `wait.satisfied` 后的组合断言失败，旧归档未保留该次命令终态或信号。

单轮及八轮夹具分别保留每个固定命令的 `<label>-responses.json`。每项包含动作、序号、原回复长度、
SHA-256 与字节的 Base64 编码。固定四个位置记录首次取消、相同请求的重放、最后一次 wait 和最后一次
带命令快照且在 16 KiB 内的响应。每次只使用客户端已读取、匹配原 owner、command 和请求序号的完整响应，排除含 bearer 的
正文。每个位置最多 16 KiB，失败也写出截至当时取得的样本，无额外请求。较大的成功单帧 attach 单独验证原 spool 字节，无需重复保存为控制回复。R5 原盘第二帧有 11,844 字节数据，
编码后为 16,083 字节。从实际帧、owner 和响应必填字段可推得单页超过原 16 KiB 客户端预算；
该次原生未到恢复分页。固定单帧 attach 分别限制原编码帧（含换行）和 HTTP JSON 其余部分，各为 16 KiB。
发现、错误与终态仍沿用 16 KiB 回复预算。完整成功仍要求原全套断言。

### 公开 OCI 的后台 pipe 与前台 PTY

`TestNativePublicExecutorInteractive` 仅在专用 role 的
`MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=interactive` 下执行。镜像只增加同一受信二进制的
两个固定工作模式。该镜像与 catalog 均批准最多两个 command、两个同时活动和 16 次变更，
应用 spool 沿用 1 MiB。原有 smoke、stream 和 reconnect 仍为一个活动 command、八次变更。

夹具从公开 Logs 读取应用 owner，在同一 Sandbox netns 的独立 HTTP 连接上启动后台
pipe 和前台 PTY。后台子进程从原 stdin 读到字节 42 后输出确认，并继续等待输入。
前台子进程复用普通 PTY 正例，从真实控制终端读取二进制输入，报告实际的
`TIOCGWINSZ` 行列并自然退出 23。测试要求 24×80 变成 41×93、resize 重放响应字节相等、
PTY 拒绝 pipe 式 stdin 半关闭、单一 PTY 输出流字节与摘要匹配、Wait 已完成且有 EOF。
前台退出后，后台 Wait 仍为 running。独立连接之间的断开均保留后台 command。

随后公共 `KillContainer(SIGTERM)` 停止外部应用。此时应用走既有 shutdown 路径，
冻结命令准入、取消剩余后台 command、等待原始命令终态与 EOF，并向原 runtime
提交 finish。专用镜像在这些操作成功后复核两个 command 的记录。后台须为实际
SIGKILL 退出、pipe 两路 EOF 且没有外部 cancel 序号；前台须保留原退出码 23、
PTY EOF 和窗口尺寸。只有这些断言通过，E 才退出 0。来宾保存交互响应原件
`interactive-commands.json`、Running 身份和 discovery 的 `interactive-summary.json`、
原 init terminal 的 `interactive-shutdown.json`，并继续公共 Wait、删除与十一项资源缺席核对。

这里的会话关闭入口是停止 E。命令级 deadline 和面向客户端的单独 session-close
操作仍需各自的协议与验收。当前段落描述测试契约，原生结果以受限来宾归档为准。

### 无 I/O 策略的 Attempt cgroup 回收

公开 Delete 在持久化操作下逆序释放十项 Executor 私有资源。最后一项
`attempt_cgroup` 使用独立的原对象回收请求。原 actor 核对 Create 的 cgroup
收据、Delete 的指纹、PID1 已完成的唯一 wait、私有资源闭场次序及已附加
Workspace 的投影释放证明。cgroup v2 manager 随后核对 birth 时保存的 boot、
Sandbox 父目录与 Attempt 叶目录的设备、inode、普通和唯一 mount ID、类型及
权限。它在经验证的父目录 FD 下删除空的原叶目录，复核名字消失并记录独立的
意图与完成回执。相同操作的重放只读取原父目录中的实际状态。原对象不匹配、
仍有成员或子 cgroup、无法确认销毁时，操作保留为未完成。

PID1 回复最终 ACK 且原协议管道和诊断管道都到达 EOF 后，actor 等待创建时保留的
pidfd 可读，再核对原 PID1 身份、非消费式 wait 结果与退出码。管道会在内核公布终态前关闭，
因此 EOF 本身不足以启动回收。只有原身份、退出结果及当前回收步骤都吻合时才执行唯一一次消费式
wait。等待超时、描述符异常或缺少原终态时，保留未完成的资源记录。

有 I/O admission 的 Attempt 继续由其持久化 I/O 意图与原 cgroup 联合授权。
Create 回滚要求已关闭的原 acquisition fence 及其每一项已取得的前置资源；
未取得原 cgroup 身份时保留资源。Daemon 重新连接存活的原 actor 时，还须核对
已删除 Attempt 的两条 cgroup 日志记录与原 Delete 和已采用的收据一致。

专用的一次性来宾测试 `TestNativePublicExecutorDeleteRetry` 使用普通 OCI Executor
和公开 UDS。固定的测试构造器认证原 actor，首次发往最后一项 cgroup 的请求在转发前
返回无副作用错误。测试保全同一 FileStore 的三个校验快照与原 actor 的逐项回执。
第一次 Delete 后，十项私有资源应已确认缺席，原 cgroup 应仍以 Create 的证据摘要存在。
重试相同 operation 后仅转发原 cgroup，已确认的十条释放证明保持完全一致；
第三次公开调用返回相同终态且不产生新请求。随后核对十一项缺席并清理 Sandbox。
生产 daemon 始终使用原 actor 构造器。来宾验收结果须以该角色独立归档为准。

### 同一 boot 的已完成 Create 与 Start 历史

daemon 重开前，原 actor 需将公开 OCI Create 的已采纳回执逐一与仍然持有的资源连起来。
成功的 Create 会保留获取阶段登记的逆操作。11 个基础回执中，9 个有直接逆操作，
PID 和 mount namespace 的生命周期通过原 init 回执核对；显式 I/O 准入另有自己的逆操作。
恢复读取器验证逆操作的顺序、资源身份、owner、动作和元数据，以及所有记录均未开始执行。
回滚原因、尝试次数、失败记录、已执行动作、缺项、交叉或重复的回执都会使这次重开失败。

普通成功 Start 的持久响应含原 Container/Attempt。原宿主所有权绑定保存在成功 Create
的响应中。恢复时需验证 Start 的请求 fingerprint、原 Container 和 Attempt、进程身份、
流以及完整创建规格；若历史响应也带有宿主绑定，必须与原 Create 的绑定一致。上述检查在
原 actor 独立观察和公共 UDS 发布前进行，不会执行逆操作或向任何进程发送信号。

## Public Create with a missing projection target

The opt-in `TestNativePublicExecutorSetupRetained` uses the public lifecycle
guest, an approved OCI image and the usual external executable. Its layer omits
the empty file at `/run/mydocker-executor/bin/executor`, which PID1 needs when
it projects the original shim. The fixture requires the original private PID1
message identifying that file and ENOENT, and a correlated public HTTP 500.

The public Create stops with ten unadopted receipts through Bundle. Eight
pending inverses cover these acquisitions, including both namespace receipts
under the original init. Failure after the actor's finalization intent leaves
the Attempt creating. One exact Create replay must preserve the receipts,
pending inverses, original cgroup, snapshot upper and actor journal. After a
graceful daemon stop, normal startup must reject the incomplete operation
before publishing its socket. Independent reads compare the original cgroup
and upper with their live device, inode and both mount IDs across all three
observations. This gate measures retention after an uncertain partial effect.
An observed reverse-order cleanup requires its own evidence.

Run this scenario only in the dedicated disposable public Executor guest with
`MYDOCKER_PUBLIC_EXECUTOR_SCENARIO=setup-retained` and the normal native opt-in.
Guest poweroff discards the retained kernel objects. The ordinary
`TestPublicSetupRetainedDiagnostic` checks the private evidence decoder.


### Idle application and the next control reply

PID1 waits for the next application request on the original read pipe. Each
acknowledgement or rejection starts a fresh write deadline on the original reply
pipe, bounded by five seconds and the current request's remaining budget. Time
spent idle between requests does not expire the next reply. A failed or partial
write still ends the original protocol and cannot confirm shutdown or cleanup.

对于应用就绪后仍未执行任何命令的外部 E，原进程的 SIGKILL、同一 Attempt 的
局部 OOM 增量以及应用输出完整性分别取证。单 E 的独立来宾用例仍采用 128 MiB
Attempt 和一次 160 MiB 固定计算，同时保存 actor 终态、重新读取的原终态文件
及公开 QuotaLogs 的 `unsealed` 结果。原始证据和兼容条件见
[隔离与资源控制](isolation-resources.md)。

## Executor Delete with an attached Workspace

Delete retires the adopted init before unmounting the Workspace. On both the
first invocation and a retry, the engine reads this Delete's durable init
release and verifies its full resource against the original Create, stopped
Attempt inventory and the acquisition receipt embedded in the Workspace pin
intent. Its evidence digest must match the provider's verified `removed` or
`already_absent` observation. A missing or different release stops cleanup. The Workspace backend
then independently verifies its fenced lease, original namespace and empty
Attempt cgroup before retiring the mount and pin in order. Create rollback
continues to use its fenced actor to quiesce init.

### Recovering a captured stopped Executor

The shim's immutable terminal records the child's wait and clock facts. The
daemon attributes Attempt OOM separately using the original Create baseline and
`memory.events.local`. When reopening a stopped Executor with a captured
outcome, the daemon supplies that owner-bound baseline to the original actor.
The actor reads the current counters through its held cgroup directory, verifies
the managed name and directory identity before and after the read, and applies
the same monotonic counter-delta rules as the engine. The resulting complete
outcome digest must match the FileStore. Exit code or signal, both timestamps,
running duration and any wall-time result all participate in this comparison.

A private v1 claim retains the exact whole-outcome comparison. This includes
historical captured results with no baseline and results whose wrapper already
records OOM. The engine preserves an already explicit wrapper classification.
A known Store OOM can be recovered from an unknown wrapper OOM only when the
private v2 claim supplies a validated baseline from the original Create.
Missing evidence for a difference, a foreign owner or receipt, regressed
counters, conflicting wait facts, or an older actor unable to verify v2 cause
startup recovery to fail before API publication. FileStore v19 and the immutable
terminal record formats are unchanged.
