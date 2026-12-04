# Persistent Executor session increment

This increment starts from `6fb86dcb904be8441fb451893853a0adbf65e129`, after the
fixed-command R4 native gate. R4 remains a separate, unchanged component. The
implementation combines the next mechanics into one callable
lifecycle and one later opt-in native matrix; it is not another claim that M5
or the hostile-workload execution profile is complete.

## Implemented internal boundary

The process graph is Attempt root PID1 → persistent E → per-command A → fixed C.
E remains alive across two concurrently live commands. Each A is a trusted
session/group leader with E's unchanged filter and AppArmor label. C inherits
that group and adds the unchanged C supplement and stacked label. E never
joins either command group. Root owns ptrace events only until the actual
final-exec checks and detach; E alone consumes A waits and A alone consumes C
waits. Clone-time pidfds remain with their real parents until root has copied
and validated the originals. No numeric process-group signal is used.

The first complete caller supports fixed childless pipe and PTY programs,
bounded input/output, actual resize readback, cancel, natural exit, and explicit
session close. Cancelling one command must leave the other command and the same
E alive. WNOWAIT, actual terminal identity, the sole consuming wait, pipe/PTY
drain, descriptor Close, A termination and E termination are separate facts.
`FreezeAdmission` receives a strict ACK from the original E and irreversibly
rejects additional command births while allowing existing owners to complete.
The session has a two-command lifetime maximum; closing zero, one or two born
slots still requires every original to finish and close. The native concurrent
case independently requires both actual slots, so quota composition need not
launch an otherwise unnecessary second command to close its E.
PTY obtains its controlling terminal in A, never by granting C setsid/setpgid.
PTY has no pipe half-close, and normal shell job-control groups are unsupported.
The command evidence retains the actual strict resize ACK as `last_resize_frame`.
The initial PTY spec remains 24×80; the native caller requires a separate actual
40×100 ACK. Missing, replayed or mismatched ACKs cannot become resize evidence.

The private session protocol has its own exact version, session nonce, command
identity/nonce and sealed-input digest. It does not add optional fields to the
R4 protocol. Unknown/duplicate fields, noncanonical bytes, slot/nonce confusion,
EOF, lost ACK, partial birth, ambiguous wait or Close permanently taint the
owner; they cannot be retried as successful release. This is live process state,
not a durable PID-reopen schema. Process loss preserves unknown. Nil/legacy
RuntimeConfig, public APIs, FileStore and all existing profile bytes are unchanged.

Existing E permits exactly PR_SET_CHILD_SUBREAPER(1,0,0,0), but not GET_CHILD_SUBREAPER.
The inherited A path therefore cannot reuse the root-before-E GET operation.
Its set result is recorded; a later controlled orphan case must independently
verify real adoption and wait ownership. No prctl or BPF widening is proposed.

## Integration boundary

`StartExecutorSession` and its concrete command/control methods are the actual
root PID1 caller used by the tagged native entry. They reuse the retained
namespace/cgroup/AppArmor and E birth checks. The existing shim executable gains
fixed trusted roles; no fourth runtime binary is added. The application-level
HTTP protocol, authentication, queue, stream spool and reconnect remain in an
external Sandbox Executor, as required by `coding-agent-workloads.md`.

Start also requires E's actual bound `ready` frame after E has parsed and checked
the sealed resource/profile binding. The outer quota owner may prepare its real
overlay only after this succeeds. A pipe-only session needs no devpts receipt.
Its fixed `w` input exclusively creates `/workspace/data/quota-fixed-command`
with mode 0600, writes 4096 bytes of `0x5a`, synchronizes and reads back the same
original descriptor, and checks the original identity before its single Close.
Only a successful Close permits `quota-write-read-close:4096` output. The
separate quota owner supplies the original mounted `/workspace`, its distinct
0755 root metadata contract and 0700 data directory owned by UID/GID 65532;
this input cannot create a mount, pick a pathname or authorize quota retirement.
The live session is bounded by 60 seconds total and five seconds per control
exchange. Unknown frames retain only observed facts and never authorize retries.

After this lifecycle is validated, public admission needs one coherent change:
an explicit trusted Executor artifact/profile selection, image/binary/protocol
binding, versioned effective policy carried through Bundle/RuntimeConfig, and
the real `NewRuntimeChildRunner`/Wrapper caller. `restricted-v1` cannot authorize
E, and a schema selector without that actual caller would be a placeholder.
The external image must use the same bounded command ABI through a reusable
library or documented transport; runtime code must never import the reference
fixture. The Gateway continues to use `pkg/client` for the Attempt and the
authenticated owner-bound publication for command operations, not shim control.

Reference semantics reusable in that application are structured environment
materialization (`protocol.go:286/301`), bounded replay/input and spool state,
nonblocking master plus exact TIOCGPTPEER slave, and output n>0-before-error.
Its direct `Cmd.Wait`, C-side Setsid/Setctty, numeric kill fallback and ignored
Close errors cannot be reused as ownership authority.

## Descendants and final reference closure

General command trees require a root-owned command workload cgroup excluding A.
The original stopped C is moved and read back before user execution; descendants
inherit it. Freeze closes the fork race before collecting original pidfds and
signalling members. A must remain alive as subreaper until every direct/adopted
child has a verified wait outcome. If A dies unexpectedly, root PID1 may only
reap an adopted process after binding its retained birth/original identity;
orphan PID alone is insufficient. An empty cgroup is an observation, not proof
of process release, output EOF, or absence of external references.

Before hostile-ready admission or public quota retirement, the independent
closure gate still has to cover: final process/mm release (including mmap),
cwd/root and namespace handles, owned overlay aliases and pins, inherited and
exported descriptors, SCM/pathname Unix endpoints, io_uring/AIO, fanotify or
other kernel-held files, proc/pidfd access, core_pattern/core-pipe helpers, and
stdio/PTY peers. The present fixed programs and restrictive syscalls do not
substitute for those observed boundaries. No closed-reference assertion is
introduced by this increment.

## Verification scope

Ordinary injection tests cover canonical binding, cross-command replay and
descriptor-set confusion, release ordering, early exit and late cancel,
one consuming wait, sticky unknown, bounded ordinary-pipe output and Close
errors. Actual clone-pidfd copying, PTY allocation/resize and both real parent
edges remain native requirements. Ordinary/race/vet and
default/tagged build checks run only on the coordinated AutoDL single CPU.

The future fresh-VM caller runs both commands in one E incarnation, records
actual E/A/C identities, final filter/label/FD/namespace/cgroup readbacks and
all terminal frames, cancels one command while proving the other continues,
then naturally finishes the other and closes the session. R4 cases remain
regression prerequisites. Native stays disabled until root reviews the complete
source and frozen harness, with the existing one-CPU/1536-MiB host envelope.

## Ordinary verification, 2026-10-30

All Go commands ran on AutoDL as UID/GID 1002, using Go 1.22.2, one actually
allowed CPU, `GOMAXPROCS=1`, `GOFLAGS=-p=1 -mod=readonly`, private 0700 source
directories, driver umask 077 and Go subprocess umask 022. Shared `/tmp` was
not chmod'ed; Go made its own private temporary directories. No private memory
cap is claimed. No local Go, privileged/native test or pressure test ran.

The R2 frozen input contained 1012 files / 946 Go files. Its 18 commands all
exited zero: targeted session ordinary/race each 100 passed; full shim,
isolation and security ordinary/race each 2223 passed with six existing memfd
feature skips; fixture ordinary/race each 97 passed; command tests 30 passed;
tagged session pure tests 114 and tagged fixture pure tests 131 passed.
Vet, tagged empty-run compilation/vet, default/tagged build-file inventory and
three static builds also passed. The native dispatch file was absent from the
default build and present only with `mydocker_rootful`.

R3 changed five Go files to retain actual A terminal/C and A closed frames,
E terminal identity and bounded failure diagnostics, plus their strict tests.
All 14 final commands exited zero: targeted ordinary/race each 104 passed;
related shim ordinary/race each 419 passed with the same six existing skips;
tagged fixture pure ordinary/race each 135 passed; command tests 30 passed;
vet, tagged empty-run compilation/vet and all three static builds passed.
The six skips concern existing non-executable/executable-mode memfd seal tests
on the remote kernel; they do not represent a skipped native session pass.
R2 and R3 remain distinct inputs and are not presented as one full-suite run.

Raw R3 results are in the adjacent
`verification-persistent-executor-20261030-r3-88fb1591fc` directory. Its
`retrieval-summary.json` SHA256 is
`4119917e6079dff1655feea74f07a7c8567e0dee84e8d9e9205847b65c0385a0`;
`source-after.json` is
`e67abf82108487072370ff17330123c4ebeafc8c637bc1f17e2fdf240203b48c`;
the exact results archive is
`62248422e542cbd1a9726b7a8f799ac4c7f25168b946ef4541c3eaa3ffd52976`.
The `f7c6847d` component source differs from that tested R3 input only in this
documentation.
R2's first local result-count aggregation failed because multiline `go list`
output contained scalar JSON lines. That failed audit attempt is preserved;
the corrected dictionary-only event parser did not change raw results or source.


The separate resize diagnostic correction preserves `f7c6847d` as history.
R4 changed five Go files, retaining the actual strict ACK without overwriting
the initial spec and requiring that raw ACK in the native fixture predicate.
All 11 commands exited zero: session ordinary/race each 112 passed and tagged
fixture pure ordinary/race each 138 passed, with no failures or skips. Gofmt,
vet, tagged empty-run compilation/vet and the three static builds also passed.
No native process was executed; ELF inspection only confirmed static builds.

Raw R4 results are in
`verification-persistent-executor-20261030-r4-e2a61a73df` adjacent to this tree.
Its `retrieval-summary.json` SHA256 is
`dda575852f48f1658b8dae01b3d2204a3110463e5ef1b637ce1734ba33f41cc1`;
`source-after.json` is
`8c8473eb9fa5f903d3759ad3cc47ae7b1abcdd8d8cd5ccac7cbd4df4a962c6c3`;
the exact results archive is
`e8cdf883f2eb959da379ca190e8bb2ed3e3fc71d369852599a3a7322ed4cf183`.
All 946 Go files match the R4 tested bytes; only this documentation changed
following verification. This correction does not change policy bytes or public
admission and does not constitute native session acceptance.

## Session native R1 preparation failure and fixture repair

The `a011101f8624614bea3d8b195f96fb46d0fe7b96` session R1 VM failed before
E birth: `fork_attempted=false`, no `executor_session` result, and the PID1
error was `rootfs view /dev mount differs from its private descriptor`.
The saved pre-setup mountinfo contains the guest devtmpfs `/dev` and its existing
submounts. The tagged fixture mounted another tmpfs over that tree, while the
unchanged strict observer requires a unique private `/dev`/`/dev/pts` view.
R1 did not save post-setup mountinfo or the failed descriptor observations;
therefore the exact rejected comparison is not claimed as observed evidence.
The guest native/teardown and host driver/supervisor all failed. The original VM
subsequently powered off normally; this does not prove runtime cleanup.

The repair is confined to the default-disabled tagged fixture. Within its
already private original mount namespace, it retains the real namespace and
`/dev` directory originals, creates an exclusive root-owned 0700 staging
directory, and uses `MS_MOVE` through held descriptors to relocate the complete
old device tree. Every moved mount ID, parent relationship, target and remaining
raw field is compared with the original full inventory. The new private tmpfs
and devpts use explicit `nosuid,noexec,relatime`. Before strict observation, the
fixture preserves the actual bounded mountinfo and `/dev`, `/dev/pts`, ptmx
O_PATH/statx/fstat/statfs observations, including partial failures.

Only after the original session has closed may the fixture normally unmount its
new devpts/tmpfs and move the same original tree back. The uncovered mountpoint,
namespace and staging originals are checked before this move; the complete
original raw baseline must return byte for byte. Staging removal and every
retained or temporary descriptor Close are separately accounted for. A failed
move/restore or Close is not retried or promoted to cleanup. Failed preparation
retains its actual effects for disposable-VM closure, and descriptor closing
alone does not claim mount restoration. Pure injection covers each preparation
and restoration operation, namespace/object/inventory substitution, partial
raw observations and one-time Close errors. Production rootfs observation,
E/C policies, public admission and the frozen R1 evidence remain unchanged.
This repair still requires a new, independently authorized native run.

The repair's AutoDL ordinary R1 froze 1075 inputs / 1009 Go files. All 13
commands and the driver exited zero: tagged session targeted ordinary/race
207 passes each, unchanged strict rootfs ordinary/race 32 passes each,
tagged fixture ordinary/race 147 passes each; no failures or skips. Gofmt,
default vet, tagged empty-run compilation/vet and three static builds passed.
Only the coordinated remote single CPU was used (Go 1.22.2, UID/GID 1002,
private source directory, driver umask 077, Go umask 022); no private memory cap
is claimed. No local Go/native run or privileged mutation was executed.

Evidence is in `verification-session-dev-tree-20261030-r1-95032a2a9b` beside
the independent repair checkout. Retrieval summary SHA256:
`4088f67323aa45d27a117766392ed28f00075b5718ddfb860a3936a56a2d18aa`;
source-after manifest:
`5cf2f9a69cdb628a00bf2b42810c3c0138282dd8f0d10071386b2eee3bd024e7`;
raw archive:
`fbc5a9de7930ae8a0aa57cad0c4525d91bae50140149548adacdff45b18a24bb`.
The final source differs from the tested input only by this verification prose;
all Go bytes remain exactly the tested formatted bytes. This is a targeted
fixture repair verification, not a full integrated ordinary or native pass.

## Session native R2 result

The repaired fixture passed at integrated commit
`cde692976e0744b7e4b125294693ce82e893b0a0` in one fresh, capped local KVM.
All 13 guest commands, native/teardown and driver/supervisor exited zero.
The same E survived cancellation of the first pipe C, while the second PTY C
confirmed a real 40×100 resize and subsequently exited zero. E/A/C original
identities, sole waits, stream/control/diagnostic EOF and descriptor closure
were independently checked. The original `/dev` tree was restored exactly;
its 23 retained handles closed, and the private staging directory was removed.
The actual E policy has 559 instructions (SHA256 `064f449e…31ba44`), and the
C supplement has 557 (`7ee39fd1…5f82b66`): this is `executor-ec-v2`, whose E
bytes intentionally equal v1. The AppArmor policy remains its separate v1.

The VM and all five image helpers closed normally, without OOM, after seven
actual resource checks. UUID, boot, full hashes, command outcomes and raw
archive references are recorded in the
[R2 acceptance record](../m5-reacceptance-20261023.md#持久执行会话-r2固定-pipepty-组件通过).
The earlier R1 remains failed. This result covers fixed childless commands;
arbitrary descendants, public production admission, external reference closure,
crash/reboot combinations and complete M5 remain unverified.

The separate [command-tree increment](executor-command-tree.md) extends these
live owners with a root-only workload cgroup and individual descendant waits.
Its default-closed native caller and remaining environment/reference boundaries
do not change this childless session acceptance scope.

## 外部执行器的控制连接与终态

外部执行器 E 为每条命令启动监护进程 A。A 在放行命令进程 C 前，将两根输出管道的
读取端或 PTY master 提供给 PID 1。PID 1 从 A 的原 pidfd 复制描述符，核对 C 的
stdio 与访问模式。PTY 还要求通过该 master 打开的 peer 对应 C 在私有 devpts 中的
原 slave。正常运行期间只有 A 读取输出，stdin 的写端由 A 单独持有。C 和 A 正常
结束且 A 确认输出 EOF 后，PID 1 关闭备用读取端。

E 的控制连接结束时，PID 1 在有界等待内向原 pidfd 确认 E 的内核退出状态。若协议
在最终确认前中断，公共 Attempt 结果保留等待错误，输出可能有缺口。即使 E 的
退出码为零，已经进入 A 用户态缓冲区但未获确认的字节也无法恢复。诊断快照分别
记录 E 的内核退出、备用读取端的字节数和有界前缀、EOF，以及每个已受理命令。

对已经完成准入的命令，PID 1 按原命令 cgroup 冻结成员，核对 A 的 pidfd、启动身份
及实际收养关系，回收原成员，再读取备用输出至 EOF。只有确认进程树已退出且失去
slave 时才把 PTY 的 EIO 计为 EOF。所有命令资源已关闭后，PID 1 对 E 完成唯一
一次消耗性等待，并用非消耗性等待确认已经没有子进程。runner 和挂载所有者只能
消费同一会话内存中的关闭结果。准入不完整、身份变化或关闭错误会保留未确认状态。
此路径需要专用来宾机验证实际退出和 PTY 行为。

## 外部 Executor 的宿主机控制

Finalize 后，actor 通过原 PID 1 的继承管道执行 Observe、Release 和 Signal。
每个外层请求都绑定本次连接 nonce、原 Create receipt、actor 实例及完整请求摘要。
actor 在控制前后复核原 pidfd、启动身份、可执行文件、cgroup 和实际 rootfs 回执。
Create 收尾阶段可以用未接管的原 receipt 确认 Prepared 和 cgroup 成员。
Start 与 Kill 使用已接管的资源清单，核对原件时只去掉 adoption 标记，返回的
attachment 仍绑定调用时的完整清单。

Start 在原 owner 目录内同步 Gate 的 `closed → consuming → released` 状态。
第一次释放前须持久化 consuming。重试时读取 wrapper 的实际状态，已经开始或
结束的 workload 使用原结果，仍处于 Prepared 时使用同一个 release 请求 ID。
每次状态更新在持有旧文件的情况下交换目录项，核对两侧对象并同步原目录后
才确认新状态。任一结果不确定会保留待处理状态。

Signal 沿用 Kill operation 与 step 的请求 ID。wrapper 保留首次投递时间，actor
将送达回执里的 child 身份与该 Attempt 的 Running 或 Terminal 观察匹配。
父 actor 开始退役后停止接受新的释放和信号操作。原 PID 1 已回收、pivot 已关闭
且没有未确认操作时，只读 Observe 可以返回关闭前保存的 Prepared 或 Terminal
回执。该回执在内部传输上单独标识为历史观察。
