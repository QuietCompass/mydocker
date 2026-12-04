# Production Executor AppArmor namespace owner

The filesystem actor owns one fresh AppArmor child policy namespace per Attempt.
This implementation is separate from the default-disabled native fixture. The
public v8 selector remains unavailable until the actual actor, PID1 finalization,
external Executor and command-tree caller are connected and verified together.
It does not establish a closed reference domain or complete M5.

`security.NewExecutorAppArmorNamespaceOwner(parent, name)` duplicates the actual
root policy directory, compares it with the fixed kernel root-view policy entry,
and creates a new `mydocker-<64 lower-case hex>` child. An existing name is never
adopted. The owner retains parent, namespace-directory and child AAFS descriptors.
All later effects compare their actual objects and current paths through these
originals. Serialized inode numbers and names cannot restore an owner.

The actor calls `BirthFiles` for the fixed newborn slots 7 and 8, closing both
returned duplicates after its actual fork. This is an irreversible possible-birth
boundary, even if fork later fails. Before sending the newborn begin frame, it
calls `BindRuntimePIDFD` with the actual clone-time pidfd. The owner retains its
own duplicate and verifies the actual actor PPid/start, root credentials, new
PID namespace with namespace PID1, and the child's actual inherited 7/8 objects.
The gate still precedes Sandbox namespace entry and reexec, so this check does
not pretend the child's mount namespace has already been made private.

After final RuntimeConfig evidence exists, `Load` uses a retained
`ExecutorAppArmorCompiler`. Its administrator inputs are the approved parser,
ELF interpreter and sole libc dependency paths/SHA-256 values plus an existing
root-owned 0700 private work directory. The actual interpreter and parser execute
through retained FD paths; config, pinned policy ABI, observed kernel features
and complete unchanged policy source are sealed memfds. The invocation uses no
ambient parser configuration, cache, include directory, preload or environment.
All output is bounded; warnings, short writes, original metadata/hash drift or
Close errors fail. The libc lookup directory is administrator-protected, with
original metadata/hash checks before and after; trusted root must not mutate
these approved inputs concurrently. This is not a claim that hashing locks files.

Exactly one actual write loads the compiled blob into the held child's `.load`.
The child revision must advance exactly once. Readback requires exactly two
expected profiles, enforce mode, original directory objects, canonical kernel
hashes/ABI and complete `raw_data` equality, bracketed by unchanged child revision
and inventory. The global root revision is not weakened: sibling child namespace
loads simply do not change this child's revision. The supported Ubuntu kernel's
policy replacement path increments the selected namespace revision before its
profile loop; profile replacement can reuse directory objects, so inode checks
alone would be insufficient.

`Evidence` and `CompiledBytes` provide detached finalization data.
`VerifyExecutorAppArmorNamespace` is the PID1-side reader through inherited actual
parent/child originals; it performs the same complete readback and closes only
its own duplicates. `ExecutorLaunchOriginals` will bind this proof separately to
final RuntimeConfig and approved Executor digests, avoiding a config hash cycle.
Qualified root-view label expectations are `:namespace:E (enforce)` and
`:namespace:E//&C (enforce)`; the onexec intent uses `:namespace://E`. Existing
unqualified policy bytes and BPF programs remain unchanged. Qualified transition
behavior still requires its own real native observation; a formatted label is
not evidence that a transition occurred.

`CloseBeforeBirth` removes only a never-borrowed, never-loaded original with its
untouched empty revision. Normal `Close` is available only after the actual actor
has completed session shutdown and its sole PID1 wait. It independently requires
the retained clone pidfd to report fully reaped and ESRCH, the held PID namespace,
and unchanged complete child policy originals. It then removes this child once
and consumes its own FDs once. A removal or Close error remains sticky; no retry
can close a reused FD. A caller must taint the owner on lost session authority;
unknown policy/runtime state forbids removal. PID1 exit is not a quota-retirement
or reference-domain proof.

Before namespace creation, failed preflight consumes only local duplicated FDs.
After a possible namespace creation effect, the partial owner and error remain
reachable for the actor's Unknown record. It cannot infer that a same-name path
or empty directory is safe to delete. No restart path reconstructs these FDs.

Ordinary verification uses private syscall seams and pure input/label/metadata
checks. It never creates an AppArmor namespace, invokes the parser, installs a
policy or starts a native role. First frozen input evidence is beside this tree
in `verification-aa-owner-20261030-r1-40d6bfa687`: five commands returned 0,
targeted ordinary/race each passed 16 tests, with no skips. A separate R2 in
`verification-aa-owner-20261030-r2-db0817397f` verifies the later early-error
sticky correction, full live `CompiledBytes` readback and one-shot `BirthFiles`
refusal. Its gofmt, targeted ordinary/race, security vet and empty compile all
returned 0; targeted runs each passed 22 tests without skips. The 1156 frozen
files (1082 Go files, including unfinished unrelated public ABI inputs that this
security-only matrix does not qualify) were bound to base `842baa5`. All seven
AA Go files in this component exactly match the returned formatted inputs.
The result archive SHA-256 is
`337bd86ccd5cd8ac4571e931acaf09db5cf6476e8b3fa7cbf64c406865afc882`;
the source-after manifest SHA-256 is
`89017b2d9ce58b71eddb838f12e1fff203c2f9b291adbecb40cf54f1d33a3d2f`.
Only this documentation paragraph was added afterward. No private remote memory
cap is claimed. These pure/ordinary checks do not establish native qualified
label transitions, policy loading or the not-yet-connected production caller.

The compiler checks the identities and ELF metadata of the parser, amd64
dynamic loader and libc. The parser may list libc alone or both libc and that
same loader by SONAME. Libc may reference the same loader. The loader must
have no further dependencies. Each ELF rejects alternate search paths and
dynamic audit or filter inputs. During compilation the original loader runs
from its descriptor, with the original libc descriptor preloaded and a fresh
empty library directory.

### 新建子命名空间的首次 revision 观察

创建者在同一个新建、尚未加载策略的 AAFS 子目录上核对目录原件，两次独立打开
revision 并以一次非阻塞读取夹住空 profiles 清单。Linux 6.8 为每个新描述符
初始化上次读数为零；当前修订仍为零时，内核返回 EAGAIN。只有这次原始 read
可以保留为“尚无通知”。打开失败、关闭失败、清单非空和其他错误均中止操作。
加载后必须取得真实的修订行；从尚无通知开始的首次加载必须实际读到 1。
出生回执检查已绑定的原 PID1、未加载的子命名空间和上述空清单。Finalize
才装入策略并检查完整的强制执行状态。[Linux 6.8 AppArmor revision 实现](https://github.com/torvalds/linux/blob/v6.8/security/apparmor/apparmorfs.c#L504-L545)
