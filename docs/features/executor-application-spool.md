# Executor application spool admission

For cancellation before PID 1 receives the spool, the actor checks the original
directory's link count and reads back its absence through the held parent.
It records completed removal after the parent sync and both descriptor closes.
A failed readback or close leaves the removal intent open for diagnosis.

If the original gated PID 1 received the source, cancellation waits for its
acknowledgement, both control and diagnostic EOFs, its sole consuming wait and
all original descriptor closes. Only this same newborn's live owner may then
remove its verified empty source. A finalized runtime uses a separate lifecycle.

`ExecutorApplicationSpoolPolicy` is optional resolved metadata in the approved
Executor binding. It fixes profile `executor-application-spool-v1`, the SHA-256
of the complete immutable application configuration, encoded-byte capacity,
command tombstone capacity, concurrent commands and mutation capacity. This
metadata is not a directory capability or evidence that output was persisted.

The bounds match the reference application's configuration: encoded bytes
1024–67108864, commands 1–256, active commands 1–16 and no greater than commands,
and mutations 4–4096. Mutation capacity need not exceed command capacity.
The image configuration is at `/run/mydocker-executor/application.json`; the
independent source is projected at `/run/mydocker-executor/spool`. The actual
application must use a fresh `application` child of that source.

Omission retains historical binding bytes. Explicit null, incomplete policy,
unknown fields and noncanonical digests fail closed. Binding hashes include the
complete policy, and clones detach it. Existing schema-17 state and config-v8
can carry the optional policy without migrating a historical nil value; an older
strict reader rejects an unknown policy rather than silently discarding it.

Attempt stdout/stderr keeps its separate `encoded-spool-v1` budget. Two budgets
of N bytes are not a shared N-byte budget. Actual execution still requires an
original source FD, configuration-file identity/hash, root-verified readiness
echo, protected projection and symmetric cleanup. These are separate runtime
work; this metadata does not enable the public Executor path.

The node catalog copies the policy into each resolved binding. Startup compares
its complete value with retained state, so equal independent allocations are
accepted while budget/configuration rotation or omission is rejected. The real
FileStore reopen and runtime-config binder tests retain this binding without
changing the separate root-output budget.

AutoDL R5 froze 1225 inputs. Its nine commands and driver exited 0: seven core
packages had 2688 pass and 6 existing environment skips in both ordinary and race;
the changed daemon schema/startup fixture tests had 19 pass in each mode. Core
and daemon vet, plus full-repository empty compilation, also passed. Archive:
`c29e2740145e223fde9e39b418525d1af8946eada11574c3593522bd97c34531`.
Independent raw/source review:
`0a2d307dc0bb95b072b37491cbf157624a5d1443149bded89b15b1687e8b01ff`.

R1/R2 exposed stale schema-16 and invalid schema-14 test fixtures; R3 preserved
28 storage test failure events because AutoDL's `/root` is mode 0711 and cannot
be read by its non-root account. R4's fresh private source under `/tmp` instead
failed the real FileStore's writable-ancestor rule. Neither shared permissions
nor production safety checks were weakened. R5 returns to the original private
source and verifies the affected core and daemon fixtures; full daemon storage
tests still require the bounded local ordinary environment. All failed runs are
retained. No native, stress, performance or complete M5 result is claimed.

The actor's newborn request now deeply clones this policy before retaining its
birth. A caller changing a budget or configuration hash cannot mutate the
original actor request; the changed request instead has a different birth hash.
Dispatcher R6 independently exercised the exact two provider files: complete
provider ordinary/race each passed 197 tests, with affected vet and empty
compilation passing. Its four engine snapshot failures remain separate.

The actual private source owner creates a fixed `application-spool` leaf through
the original Streams owner's directory FD, journals before each publication,
changes only that new leaf to the leased UID/GID and 0700, and synchronizes both
leaf and parent. It retains complete inode/generation and both mount identities.
The one offered birth duplicate contains only the leaf; after an offer, sender
Close cannot re-enable pre-birth deletion. Partial errors remain sticky.

The separate bounded graph reader recognizes only `application/<command>/output.jsonl`,
at most the approved command count and total encoded bytes. It retains each
original FD, refuses links, special/foreign objects and excess entries, and
rechecks all held/named identities before inverse effects. This filesystem
primitive does not prove absent writers. Public post-birth removal still needs
the same actual child's runtime-closed ACK, sole wait, output EOF and FD closure;
that gate is not supplied by a serialized receipt or boolean in this slice.

Source-owner R2 froze 1302 files; six commands and the driver exited 0. Targeted
ordinary/race each had 31 pass with no skip; slim/provider vet and full empty
compilation also passed. Tests use real private files/FD operations with explicit
synthetic root/lease/ext4 metadata, so they are ordinary evidence only. R1's
fixture-mode failure is retained; R2 changes only its private test directory to
the required 0700. Archive:
`8327c161419402b1cd2dff37509eb4fa86805c8f418463698dc6f2d2526c9918`;
independent review:
`313d748ce2825eb22c9ac29461d3a297fcc53a32b8118e4d701d9f72d285e330`.

The storage actor retains the source owner on the Attempt. When the approved
binding requests an application spool, its private birth input uses version 2
and transfers the leaf at slot 10 to trusted PID1. The joined role marks root
originals close-on-exec, observes the actual leaf and replies with a version 3
newborn observation. The sender checks the receipt, policy, lease, generation
and both mount IDs before publishing the original newborn receipt. Any uncertain
birth retains the owner. A legacy birth with no application policy retains its
original descriptor table, version 1 input and version 2 observation.
The runtime still needs to consume this owner at Finalize and close it after
actual process and projection teardown.
