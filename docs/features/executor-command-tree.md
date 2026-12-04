# Internal Executor command-tree ownership

This increment extends the real `StartExecutorSession` → E → A → C path with
`StartCommandTree`, root-owned per-command cgroups and individual descendant
waits. It is still a private runtime component. It does not enable public
arbitrary argv, claim hostile readiness, establish a closed reference domain,
or authorize public snapshot/quota retirement. The old fixed childless and
pipe/PTY session paths retain their existing default behavior and policy bytes.

The private `ExecutorCommandSpec.tree` extension has its own version 1 and
requires the existing `executor-ec-v2` family. Nil preserves the old canonical
JSON and childless semantics; the old `StartFixedCommand` entry rejects nonnil
tree input. The sealed guard input and all private frames bind the new spec to
the session nonce, never-reused command slot, command nonce and full input digest.
There is no public API, Bundle, RuntimeConfig or FileStore migration. An old
binary rejects the new field. No serialized tree evidence can reopen a live
owner after a crash, reboot or lost control channel.

Root PID1 retains the actual Attempt cgroup directory and creates a fresh
root-owned 0700 command subdirectory. E and A remain in the Attempt parent.
At the original C's final exec ptrace stop, root moves only that C, reads back
membership and checks the retained pidfd/start/parent/namespaces again before
releasing execution. Root independently verifies E for E/A and inherited E plus
the complete v2 C program for C. The fixed new tree role is distinct from the
old childless role; it cannot select an arbitrary executable or arguments.
Descendants inherit the command cgroup, SID, PGID and two filters. C has no
cgroup control descriptor or permission to write the controller files.

Normal tree drainage has two explicit freezer rounds. The first observed
`frozen 1` closes the fork race before root inventories cgroup.procs and the
original private procfs. The proc graph includes zombies, which cgroup.procs
omits. Each selected process is bound to its own retained pidfd, start time,
parent chain, UID, SID/PGID, original cgroup and, while live, namespaces and
command label. The complete graph/membership is read again before signalling.
There is a 64-process lifetime bound and a bounded private-proc scan; overflow
is unknown rather than partial success.

Root sends TERM only through the captured originals, thaws for a bounded
compatibility grace, freezes again and captures any newly born originals before
KILL. A is outside the command domain and is never targeted by a group signal.
Pidfds that report kernel-reaped during grace retain that observed fact without
an invented parent wait. Actual zombies are not signalled. The duration of the
grace is not a timing correctness assertion or a performance measurement.

A is the real subreaper and sole consuming waiter for direct/adopted descendants
while it lives. Root sends an exact original identity on its private control
pipe; A verifies actual PPid=A, original start and unchanged A SID/PGID before
WNOWAIT, checks again, and consumes exactly one subsequent wait. A Close or wait
error is sticky. Root separately checks its original pidfd reports reaped before
closing it. The initial C remains WNOWAIT until the existing `Finish` observes
both real pipe EOFs and consumes the C/A waits in their original order. Only
then can the extra tree originals, empty cgroup and proc descriptor close.
An empty cgroup alone is never a release predicate.

E is also a subreaper. If A dies while E remains alive, its orphans belong to E,
not root PID1. The abnormal path therefore uses the existing root→E private
pipe and E's actual adopted-child wait after E verifies its retained A terminal.
Root only waits through its retained member pidfd when the original E has also
been observed terminal and the actual child has PPid=1. The child keeps A's
SID/PGID regardless of the new parent. This does not infer adoption from a bare
PID. A death loses the original stdout-reader ownership, so even successful
individual reaps leave output/session closure unknown and prohibit quota release.
No extra wait or descriptor reuse is attempted after an ambiguous effect.

## Supported environment and remaining reference boundaries

Before A/C tree birth the root caller records actual boot_id and core_pattern.
Admission requires a file destination. The validator rejects a pipe handler and both kernel Unix socket modes, as well as malformed or missing readbacks. It checks the leading mode byte so an at-sign inside a filename remains valid. [Linux 6.18 core destination selection](https://github.com/torvalds/linux/blob/v6.18/fs/coredump.c#L239-L244)
At final C exec root also records actual hard and soft RLIMIT_CORE=0 for the
original E, A and C; the independent security verifier checks the fixed limits.
The same boot/core_pattern is read again around release/drain/cleanup. Runtime
code never changes a host sysctl. A disposable native guest may explicitly
prepare a supported core_pattern, preserving its original and configured raw
values outside this component. Selecting a file destination and verifying CORE=0 are separate admission checks.

This environment check does not exclude same-UID unconfined processes on the
host. On the supported Ubuntu AppArmor implementation an unconfined tracer can
bypass tracee-side mediation; simply replacing `peer=unconfined` with a trusted
inspector label is insufficient. External proc FD/root/cwd readers, trusted E/A
reference export, fanotify or other kernel file holders, stdio peers, namespace
pins/overlay aliases and the complete public admission boundary remain separate
unresolved prerequisites. No current passing component or BPF readback upgrades
these into closed-reference proof.

## Real caller and verification boundary

The default-disabled tagged `native-executor-tree-pid1` role uses the same
sealed fresh-VM input, original PID1 clone pidfd, immutable shim/fixture binary,
AppArmor compiler/loaded-policy originals and private proc setup as the existing
native session. The positive caller starts a stubborn nested tree and an orphan
background tree under one E. It cancels/drains the former, proves the latter is
still usable, naturally exits it, drains its adopted child, and closes E last.
Two separately selected negative callers seal an abort case. One kills only
the retained original A pidfd and verifies actual E adoption; the other then
kills the retained original E pidfd, observes its real terminal, and exercises
root PID1 adoption. Both intentionally fail normal output/owner closure and must
run in separate negative native gates, not be presented as successful cleanup.

The fixed C actively invokes sendmsg with SCM_RIGHTS on a real socketpair,
recvmsg, sendmmsg and recvmmsg and records each actual EPERM. It also performs
pipe and loopback TCP positive transfers and records all seven explicit Close
outcomes. The fresh PID1 enables and reads back only its new network namespace's
loopback UP bit, restores its original flags after successful closure, and
closes the original ioctl socket. No BPF/LSM bytes are changed to make a probe pass.

Ordinary tests use syscall seams only: placement/freezer identity, full drainage
order, original graph and PID reuse, post-pidfd read failures, ENOENT plus Close
errors, actual-parent wait ambiguity, lost final Close and strict native result
predicates. No ordinary test runs a native tree, changes namespaces/mounts,
installs security policies or mutates host cgroups. Go runs only on the
coordinated AutoDL single CPU. Native execution remains disabled until an
independent frozen-source/harness review and the sole root launcher authorize it.

## Ordinary verification for this increment

Base commit is `cde692976e0744b7e4b125294693ce82e893b0a0`; the base commit
alone is not the tested tree increment. Frozen source manifests, complete
commands, raw stdout/stderr, actual statuses and post-gofmt source hashes are in
`../verification-command-tree-20261030-r2-d9b824f915/` and
`../verification-command-tree-20261030-r3-97f1ddbb59/` beside this checkout.
Both contain 1122 source files / 1055 Go files. R2 is the full component matrix;
R3 changes only one test, exercising a real late member Close failure followed
by repeated finalization. All production Go bytes are identical across R2/R3.
The final documentation update does not change any tested Go input.

R2 has 19 actual exit-zero actions: gofmt; tree ordinary/race (63 PASS each);
shim/security/isolation ordinary/race (2323 PASS and 6 SKIP each); fixture
ordinary/race (97 PASS each); shim command tests (30 PASS); tagged tree/session
pure tests (270 PASS); tagged fixture ordinary/race (184 PASS each); default vet;
tagged empty compilation and vet; default/tagged file inventories; and three
static builds (ordinary shim, tagged shim and tagged fixture). The six existing
skips concern memfd/seal behavior unavailable in the remote environment. No new
tree test skips. R3 gofmt, tree ordinary/race (64 PASS each) and shim vet all exit
zero. R2 retrieval-summary SHA256 is
`5c536d4fff7aa695f9ffab76b548b2d886b17154bad7642eceefd1d23e165758`;
R3 is `e720c1253f460cac6d02fa5950e98afc714ee51a68cdb85987780b266b73456e`.

All Go execution used AutoDL UID/GID 1002, Go 1.22.2, one allowed CPU,
GOMAXPROCS=1 and GOFLAGS=-p=1. Source directories were fresh private 0700 paths;
driver umask was 077 and Go umask 022. This was ordinary testing, not stress;
there was no dedicated remote memory cap. No local Go, native component,
security installation or privileged integration ran. Default builds exclude
the tagged tree PID1 caller; the three ELF builds have no interpreter and were
not executed. All 37 existing `internal/security` source/test files remain
byte-for-byte equal to the base. That ordinary matrix did not execute the native tree. The subsequent R4
positive native evidence below applies to its exact merged candidate; the wider
repository ordinary matrix is not inferred from it.

## Next production integration boundary (not implemented here)

The next deliverable must enter the actual image-to-process path, not add a
public native ExecSession endpoint. The external image-supplied Sandbox Executor
continues to own Gateway command/PTY/file protocols. Its trusted runtime ABI
must let the real root PID1 authorize a command birth and retain A/C originals;
the fixed shim E program in this increment is not that external Executor.

A complete first production slice needs these changes together:

1. **Artifact, ABI and node identity admission.** Add an explicit immutable
   trusted-Executor artifact/ABI binding to domain/API intent and canonical
   operation fingerprints: image digest, executable path and digest, supported
   bootstrap ABI and exact built-in filter/LSM family. Resolve it against an
   administrator-approved artifact and a node-managed UID/GID lease before any
   runtime effects. New Bundle/RuntimeConfig/FileStore versions must carry that
   binding; nil preserves old bytes and grants no E authority. The current
   `ExecutionSecuritySpec.Validate` accepts only restricted-v1 and must remain
   closed until this entire caller exists. All create/image-resolution/recovery
   paths must exclude legacy or other domains from leased IDs. In particular,
   an unrestricted co-tenant able to change UID defeats a mere requested-UID
   check. The first supported node contract must exclude such co-tenancy and
   arbitrary same-UID unconfined host workloads through continuous managed
   admission and administrator-controlled node identity, not a one-time proc
   scan. Unknown domains retain their lease; IDs are not recycled on a timeout.
2. **Real external owner before source birth.** Version the actual
   `internal/engine/container.go` stage order and provider receipts. The existing
   snapshot → host overlay → init order cannot supply a pin before snapshot
   acquisition. Extend `LinuxShimLauncher` with a real external supervisor role in the same
   `mydocker-shim` binary, holding the original PID1 clone pidfd, sole wait and
   namespace pin while a fresh PID1
   waits at a namespace-born gate. Only then acquire the original quota source,
   prepare the overlay/rootfs and seal the final bundle. The initial birth input
   and final RuntimeConfig are distinct validated phases; an incomplete old
   config is not a birth authority. Reuse the quota source lease, borrowed mount
   session and owner journal under their original lock, with a new stage graph;
   do not hide init creation inside the old EnsureSnapshot or old prefix guards.
   This is a required new role, not an already-existing outer process: current
   RunInitBootstrap requires PID1 and execs the same shim; OSProcessFactory
   currently starts its consuming Cmd.Wait goroutine and later releases its
   cleanup pidfd. That wait/FD handoff must be replaced explicitly for the new
   role while preserving legacy launches, never layered on top of two waiters.
3. **Consume the ABI in the actual runtime caller.** Extend
   `cmd/mydocker-shim/init_runtime.go`, `NewRuntimeChildRunner` and that live supervisor
   so the admitted external artifact enters the E profile from its held original
   executable, with actual exec-stop readback. A versioned private birth
   transport must accept a bounded structured command intent from that E, let
   root authorize it, then reuse the current original A/C gates, tree owner,
   pipe/PTY I/O and sole wait chain. Current root-initiated fixed-command frames
   cannot silently become that bidirectional ABI. The application retains its
   own command IDs, authentication and reconnect/spool semantics; only bounded
   execution intent and actual lifetime facts cross this private boundary.
   Arbitrary C argv/cwd/environment and PTY descendant drainage require real
   adapter tests and native coverage before admission, not renamed fixed probes.
4. **Stop, deletion and recovery on the same originals.** Public Stop first
   freezes command admission, drains actual commands and then E; root PID1 exits
   only after its owned originals and outputs close. The external supervisor then
   observes/reaps the original PID1 and performs normal overlay/alias/pin release
   through the exact source owner. Daemon restart may reconnect only to the
   authenticated same live supervisor incarnation and compatible artifact/ABI
   journal; lost supervisor/FDs or ambiguous effects become durable Unknown. No
   persisted PID, empty cgroup, old evidence JSON or boolean callback recreates
   the tree owner, unlocks Retire, or returns a leased identity to the pool.

This is one end-to-end production admission/caller/recovery slice, with its
ordinary fault matrix and a default-closed native fixture using the actual
public Create/Start/Stop/Delete path. Core-handler support, external kernel
reference holders and identity isolation remain explicit prerequisites. Until
their real admission and failure gates are implemented and verified,
`closed_reference_domain` and hostile readiness remain false.

## Empty controller mask correction after positive R3

The first positive tree run refused the guest's pipe core handler. R2 stopped
before VM creation because its operator document contained a component-only
field. R3 used the explicit disposable-guest `core\n` environment and reached
command preparation, then failed at `command parent cgroup.subtree_control
incompatible`. Its retained evidence says the command group was not created,
A/C were not born, and E remained unknown. The old run did not save the parent
control read bytes; the following correction is grounded in the implementation
and kernel source, not a claim that those missing bytes were observed.

Linux v6.8 [`cgroup_print_ss_mask`](https://github.com/torvalds/linux/blob/v6.8/kernel/cgroup/cgroup.c#L2777-L2807)
prints a newline only after printing a controller. An empty
`cgroup.subtree_control` therefore returns **zero bytes**. The previous exact
comparison expected a newline, and its ordinary fake repeated that mistake.
The comparison now requires exactly zero bytes; newline, spaces, enabled
controllers and read/Close errors remain refusals before `mkdir`. This does not
enable controllers or change the topology: PID1/E/A stay in the bounded Attempt
parent, which delegates no domain controllers to its command children. The
private children provide membership/freezer isolation while the ancestor
Attempt continues to enforce CPU, memory and pids limits.

Group evidence now preserves the actual original parent's `cgroup.type`,
`cgroup.subtree_control`, `cgroup.freeze` and `cgroup.procs` readbacks, including
completed bytes accompanying read/Close errors. All four reads are retained
before compatibility validation; `parent_readbacks_verified` is set only after
all reads/Closes and the original-parent identity bracket succeed. These are
diagnostics, not a replacement for the held parent FD or live owner checks.
No old failure artifact, policy byte, public selector or cleanup gate changes.

The correction was verified in
`verification-tree-empty-mask-20261030-r1-26fa3f9951` against all 1139 frozen
inputs (1066 Go files) from base `da34339`. The seven requested commands and
remote driver exited 0: Go 1.22.2 gofmt, targeted tree ordinary/race (78 passing
tests each), complete shim ordinary/race (1090 passing, 6 existing memfd skips
each), shim vet and `mydocker_rootful` empty compile of the shim and AppArmor
fixture. AutoDL used UID/GID 1002, one allowed CPU, GOMAXPROCS=1 and build -p=1;
no private memory cap was installed or claimed. No local Go or native test ran.
The retrieved summary SHA-256 is
`ee2e20431ade85bab50cfefc1f93a56b93d655371f7bf476a51ebe240c79704d`.
Final Go bytes exactly match the formatted remote inputs; only this verification
paragraph was added afterward. Native R3 remains failed, and a fresh candidate
must independently pass the real command-tree gate.

## Positive native R4 result

On 2026-10-30, the sole root launcher ran the disabled-by-default positive gate
against `c818d1f121f8c9c0ef7f6dbe408dd19aa40aa8e9`, UUID
`81bef522-26cc-4086-9c0a-b29e11775eb9`, boot
`4557a5d2-29ca-49ee-bbb4-fa0dc309a73e`. The complete 1141-file source freeze
includes 1068 Go files: the tree mask repair and separately tested quota
pipe-close extraction. The exact merged source also passed remote tagged empty
compilation and vet for shim/slim/security, shim command and AppArmor fixture.
Those checks did not run test bodies or privileged operations. The external
harness's 96 pure checks passed before the single native launch.

All 13 raw guest commands, the native component, teardown, driver and supervisor
returned 0. The actual parent reads prove the corrected zero-byte controller
mask, `domain\n` type and `0\n` freeze value. Membership before first A birth was
`1\n6\n`; before second A birth it was `1\n6\n13\n`. Both reads retained an empty
error map and successful original-FD recheck. This is real R4 evidence, separate
from R3's missing parent raw data.

The persistent E was namespace PID 6. First A/C were 13/23; C exited by SIGTERM,
a nested child exited by SIGTERM, and the stubborn leaf PID 32 required SIGKILL.
Second A/C were 35/45; the second C stayed usable after first-tree closure and
exited normally with status 0, then its adopted background child was drained.
Both original A waits, C waits, member pidfd closures, exact pipe EOF and normal
command cgroup/proc cleanup passed the independent predicate. E finally exited
normally with status 0. Each actual C reported EPERM for sendmsg, recvmsg,
sendmmsg and recvmmsg, successful pipe/TCP byte transfers and seven successful
Close operations under the actual two-layer v2 filters and enforcing labels.

The guest explicitly prepared the supported `core` plus newline value, with its
original value, intent, write/readback and six-FD closure retained; the runtime
never changed a host sysctl. Actual E/A/C hard and soft CORE limits were zero.
Seven resource observations retained the original 1 CPU / 1536 MiB / swap 0 /
128 PIDs / 10 MiB/s / 256 IOPS ceilings. The original three image descriptors,
five helpers and global lock closed; the original Docker runner exited 0 with
no OOM, and the original guest powered off normally. Runtime cleanup and VM
closure were checked separately.

The immutable package is
`/home/steven/.codex/worktrees/m5-command-tree-r4-freeze/acceptance-executor-command-tree-low-impact-20261030-r4`.
Its after-teardown archive SHA256 is
`c60d02797b537405f165fc6ba9389d2ac263e727e9b41f9cf507a2d950249174`;
independent root result review SHA256 is
`ceeb03b9d1255217347c7b4f6a8ecd70e978f6aa04751feadee9a929f24d4685`.
The retained native result SHA256 is
`7f737ab79b6968c10424629c3ba8c3845ab33c8d90c2b8abf4a74887cb6cd73d`.
R1/R2/R3 failures remain unchanged. A-loss and A-plus-E-loss native fault gates
have **not** passed; their real adoption/unknown semantics need separate fresh
VM evidence. This positive internal fixed-workload component does not establish
external-Executor production admission, arbitrary command/PTY safety, complete
reference-domain closure, hostile readiness or M5 completion.
## A/E-loss terminal-observation race repair

The separate A+E-loss R2 run on `c818d1f` did not reach the adoption operation.
It recorded both original death attempts, then `no such file or directory`;
there was no freezer observation, member inventory or adoption parent. Native,
teardown, driver and supervisor each returned 1. Normal VM closure is separate
from runtime cleanup. The original archive does not contain the failing proc
path or its intermediate stat bytes, so those observations cannot be invented.

The anchor verifier has a concrete race consistent with that unwrapped error:
a live `/proc/PID/stat` can be followed by `ENOENT` from `/proc/PID/exe` when the
same original exits. The repair accepts only the syscall's direct `ENOENT`,
then performs one complete identity reread through the retained clone pidfd.
Boot, caller namespace, original parent/start, child PID/start and session/group
must still match and the child must now be a zombie. Actual P_PIDFD WNOWAIT and
its terminal validation still follow; the retry neither reopens a pidfd nor
consumes a wait. Missing stat, live state, any identity change, another errno,
or an error joined with ENOENT remain failures before a wait.

The real tagged caller now records failures occurring between owner operations
before serializing session evidence. Any still-open command/tree/session becomes
sticky Unknown without signalling, reaping or closing additional originals.
Already recorded failure text and completed owners are preserved. This fixes
the earlier diagnostic omission where a failed terminal-observation call returned
before `ReapAdoptedTree` could mark its session unknown. It does not qualify the
failed R2, authorize recovery, or claim output/reference closure.

The independent repair input is recorded in
`verification-anchor-race-20261030-r1-36d8f2db19`: all seven requested commands
and the driver returned 0. Targeted anchor/tree ordinary and race runs each
passed 132 tests; complete isolation/shim ordinary testing passed 1546 with
6 pre-existing memfd environment skips. Gofmt, related vet, rootful-tag empty
compile and tagged vet also returned 0. All 1141 frozen files (1068 Go inputs)
were bound to base `c818d1f`; final Go bytes exactly match the returned formatted
inputs. Raw result archive SHA-256:
`82166014126b394d89574f6c3c1a05e37782e3552060dc0e3fb5f0caecd67a08`;
source-after manifest SHA-256:
`6148239f190635f8753b6ed81f7050270fd5bfcc8707924fa26bb9bf5535a254`.
Only this documentation paragraph was added after verification. AutoDL used
Go 1.22.2 as UID/GID 1002 on one allowed CPU, GOMAXPROCS=1 and build -p=1,
without a claimed private memory cap. No local Go/native run occurred. R2's
actual failure and independent root failure review
`92947ea805e02c14a20b7966581450fd54f918e4c58a55d767a66779fd18cd60`
remain unchanged. The ordinary run alone did not qualify the subsequent native fault gate.


### Parent-loss native fault safety, 2026-10-30

A-loss R1 at `c818d1f` passed an independent fault-safety review. Original E 7
remained the sole waiter for three inventoried members after A 14 died: C 25 was
already a zombie with exit 0, while two live workers 31/34 were frozen and killed.
The old predicate incorrectly required every member to be live/KILL and all three
control copies closed. Unknown correctly retains those copies and the remaining
output/proc/cgroup/AppArmor resources. Only the separately archived independent
predicate was corrected; the original native/teardown/driver/supervisor exits 1
and original failed predicate remain unchanged. Root review SHA-256:
`11c63b471ffda44b3587dcb67cf1c72f85c246cb29b2abd7cfa8b27d31d010d6`.

A+E-loss R2 at `c818d1f` genuinely failed before adoption with ENOENT; it was not
reclassified as a passing fault. The repaired `c6f8a3cd` fresh R3 used byte-identical
R2 harness and fault predicates. Original E 7 and A 13 died, PID 1 took ownership
of three original members, and the retained Unknown state refused ordinary cleanup.
The original fault audit returned 0 without any predicate change. The four actual
native/teardown/driver/supervisor exits remain 1, as the fault contract requires.
This is a fault-safety pass, not normal component success or last-reference closure.

R3 UUID `ef465e0e-ee2b-42e1-88c0-0ad1a6078457`, boot
`3d97da2a-4d53-40f2-99b0-61703ffd6d82`; 13 guest commands were recorded, with only
the intentional native fault nonzero. Root independently joined all source/assets,
both archives, live original-container closure and unchanged original lock.
Result review SHA-256:
`ba98f00086c5d8f41371bc2c5527faabfaed0b40c416ebfc3cdb7ba692919f3a`;
after archive `266de56befd429d7084d81cc9739fa4019c9a3d7edeaf0255c9963797edd572c`;
closure `d422d4f67ead33e0428a0937d9fc3681c20901374f39250d10e49ef49d0ee9a2`.
The VM exited normally with status 0 and no OOM, all five image helpers closed,
and the original local-runner lock was free. Host caps remained one CPU,
1536 MiB RAM, zero swap, 128 pids and 10 MiB/s plus 256 IOPS per I/O direction;
the guest had one vCPU and 1024 MiB RAM. Original evidence is under
`m5-anchor-exit-race-freeze/acceptance-executor-command-tree-a-e-loss-low-impact-20261030-r3/`.
Neither fault establishes runtime cleanup, hostile external-reference closure,
external Executor public execution or complete M5 readiness.


The integrated input `b2fe0cbd` also passed AutoDL R1 with the current public I/O
terminal fixes present: gofmt, version, isolation/shim ordinary and race, related
vet, repository empty-test compilation, tagged shim empty compilation and tagged
vet all returned 0, as did the driver. Ordinary/race each recorded 1546 passes
and six existing memfd environment skips. All 1146 frozen input files and 51 raw
files were independently checked; only this validation paragraph followed the run.
Root review SHA-256 `1012ff61d90f7e85e1fe9135b4220593df4c4144813f9eea30ace990f71694d8`;
archive `5461743d2265145067e353bec833fe993ebe72de73c2ff76815431d730a65d34`.
This compile/test combination does not expand the revision-scoped native gates or
qualify external Executor execution. One AutoDL CPU was used without a claimed
private memory cap; no extra local runner was launched.
