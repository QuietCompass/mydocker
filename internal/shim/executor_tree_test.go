//go:build linux && amd64

package shim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
)

// TestExecutorTreeSpecPreservesChildlessBytes checks nil/legacy compatibility
// and refuses a tree through the old childless entry before touching resources.
func TestExecutorTreeSpecPreservesChildlessBytes(t *testing.T) {
	raw, err := json.Marshal(ExecutorCommandSpec{IOMode: "pipe"})
	if err != nil || string(raw) != `{"io_mode":"pipe","rows":0,"columns":0}` {
		t.Fatalf("legacy bytes %s %v", raw, err)
	}
	spec := ExecutorCommandTreeSpec{Version: 1, Profile: security.ExecutorECV2, Scenario: "nested"}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*ExecutorCommandTreeSpec){"v0": func(s *ExecutorCommandTreeSpec) { s.Version = 0 }, "v1filter": func(s *ExecutorCommandTreeSpec) { s.Profile = security.ExecutorECV1 }, "arbitrary": func(s *ExecutorCommandTreeSpec) { s.Scenario = "shell" }} {
		t.Run(name, func(t *testing.T) {
			bad := spec
			mutate(&bad)
			if bad.Validate() == nil {
				t.Fatal("accepted")
			}
		})
	}
	owner := &ExecutorSession{}
	if _, err := owner.StartFixedCommand(ExecutorCommandSpec{IOMode: "pipe", Tree: &spec}); err == nil {
		t.Fatal("childless entry accepted tree")
	}
	if err := (ExecutorCommandSpec{IOMode: "pty", Rows: 24, Columns: 80, Tree: &spec}).Validate(); err == nil {
		t.Fatal("tree PTY accepted")
	}
}

// TestExecutorTreeGraphBindsFrozenProcessesAndZombies covers a live nested
// branch, real A adoption, original A death and escaped/foreign/reused identities.
func TestExecutorTreeGraphBindsFrozenProcessesAndZombies(t *testing.T) {
	base := map[int]executorTreeProcessStat{5: {PID: 5, Parent: 2, Group: 5, Session: 5, Start: 50, State: 'S'}, 6: {PID: 6, Parent: 5, Group: 5, Session: 5, Start: 60, State: 'S'}, 7: {PID: 7, Parent: 6, Group: 5, Session: 5, Start: 70, State: 'S'}, 8: {PID: 8, Parent: 5, Group: 5, Session: 5, Start: 80, State: 'Z'}}
	clone := func() map[int]executorTreeProcessStat {
		v := map[int]executorTreeProcessStat{}
		for k, row := range base {
			v[k] = row
		}
		return v
	}
	if got, err := validateExecutorTreeGraph(base, []int{6, 7}, 6, 5, 60, 50, false, 0); err != nil || !reflect.DeepEqual(got, []int{6, 7, 8}) {
		t.Fatalf("%v %v", got, err)
	}
	cases := map[string]func(map[int]executorTreeProcessStat){
		"c-reuse":                 func(r map[int]executorTreeProcessStat) { v := r[6]; v.Start++; r[6] = v },
		"a-reuse":                 func(r map[int]executorTreeProcessStat) { v := r[5]; v.Start++; r[5] = v },
		"changed-sid":             func(r map[int]executorTreeProcessStat) { v := r[7]; v.Session = 7; r[7] = v },
		"foreign-parent":          func(r map[int]executorTreeProcessStat) { v := r[7]; v.Parent = 42; r[7] = v },
		"adoption-before-a-death": func(r map[int]executorTreeProcessStat) { v := r[8]; v.Parent = 1; r[8] = v },
		"cycle":                   func(r map[int]executorTreeProcessStat) { v := r[7]; v.Parent = 7; r[7] = v },
		"live-outside-domain":     func(r map[int]executorTreeProcessStat) { v := r[8]; v.State = 'S'; r[8] = v },
		"foreign-in-domain":       func(r map[int]executorTreeProcessStat) { v := r[7]; v.Group = 9; v.Session = 9; r[7] = v },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			rows := clone()
			mutate(rows)
			if _, err := validateExecutorTreeGraph(rows, []int{6, 7}, 6, 5, 60, 50, false, 0); err == nil {
				t.Fatal("bad graph admitted")
			}
		})
	}
	for _, live := range [][]int{{5, 6, 7}, {6, 7, 7}, {1, 6, 7}, {6}, {6, 7, 99}} {
		if _, err := validateExecutorTreeGraph(base, live, 6, 5, 60, 50, false, 0); err == nil {
			t.Fatalf("members %v accepted", live)
		}
	}
	adopted := clone()
	for pid, row := range adopted {
		if pid == 5 {
			row.State = 'Z'
		} else {
			row.Parent = 1
		}
		adopted[pid] = row
	}
	if _, err := validateExecutorTreeGraph(adopted, []int{6, 7}, 6, 5, 60, 50, true, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := validateExecutorTreeGraph(adopted, []int{6, 7}, 6, 5, 60, 50, false, 0); err == nil {
		t.Fatal("guard death omitted")
	}
}

// TestExecutorTreeKernelParsersRejectMissingOrAmbiguousFields prevents absent
// counters, duplicated PIDs or noncanonical numbers becoming a zero success.
func TestExecutorTreeKernelParsersRejectMissingOrAmbiguousFields(t *testing.T) {
	for _, raw := range []string{"1\n", "2\n2\n", "02\n", "2", "2\n\n", "-2\n"} {
		if _, err := executorTreePIDs([]byte(raw)); err == nil {
			t.Fatalf("PIDs %q accepted", raw)
		}
	}
	for _, raw := range []string{"", "a 0", "a 0\na 1\n", "a 00\n", "a  1\n", "a -1\n"} {
		if _, err := executorTreeCounters([]byte(raw)); err == nil {
			t.Fatalf("counters %q accepted", raw)
		}
	}
	if err := validateExecutorTreeUID([]byte("Uid:\t65532\t65532\t65532\t65532\n"), 65532); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", "Uid: 0 0 0 0\n", "Uid: 65532 65532\n", "Uid: 65532 65532 65532 65532\nUid: 65532 65532 65532 65532\n"} {
		if validateExecutorTreeUID([]byte(raw), 65532) == nil {
			t.Fatal("bad UID accepted")
		}
	}
}

// TestExecutorTreeCoreEnvironmentRejectsPipeAndUnknown preserves a real raw
// unsupported environment rather than treating CORE0 as a pipe-helper barrier.
func TestExecutorTreeCoreEnvironmentRejectsPipeAndUnknown(t *testing.T) {
	boot := []byte("11111111-2222-3333-4444-555555555555\n")
	if err := validateExecutorTreeCoreEnvironment(boot, []byte("core.%p\n")); err != nil {
		t.Fatal(err)
	}
	for _, pattern := range []string{"", "\n", "|/usr/share/apport\n", "core", "core\nother\n", "core\x00\n", strings.Repeat("x", 4096) + "\n"} {
		if validateExecutorTreeCoreEnvironment(boot, []byte(pattern)) == nil {
			t.Fatalf("core pattern %q accepted", pattern)
		}
	}
	for _, raw := range []string{"", "00000000-0000-0000-0000-000000000000\n", "11111111-2222-3333-4444-555555555555"} {
		if validateExecutorTreeCoreEnvironment([]byte(raw), []byte("core\n")) == nil {
			t.Fatal("invalid boot accepted")
		}
	}
}

// TestExecutorTreeCoreEnvironmentRejectsSocketReceiver checks both kernel
// socket modes at command admission and permits an at-sign inside a file name.
func TestExecutorTreeCoreEnvironmentRejectsSocketReceiver(t *testing.T) {
	boot := []byte("11111111-2222-3333-4444-555555555555\n")
	for _, pattern := range []string{"@/unused.sock\n", "@@/unused.sock\n"} {
		if err := validateExecutorTreeCoreEnvironment(boot, []byte(pattern)); err == nil {
			t.Errorf("external core receiver %q accepted", pattern)
		}
	}
	if err := validateExecutorTreeCoreEnvironment(boot, []byte("/cores/core@%p\n")); err != nil {
		t.Fatalf("file pattern with internal at-sign: %v", err)
	}
}

// fakeExecutorTreeParent makes consuming wait count and terminal identity
// changes deterministic without any native fork, waitid or process signal.
type fakeExecutorTreeParent struct {
	value            executorTreeProcessStat
	exit             isolation.CommandAnchorExit
	statErr, waitErr error
	probes, reaps    int
	changeAfterProbe bool
}

// stat returns the selected immutable child or an injected reuse after WNOWAIT.
func (f *fakeExecutorTreeParent) stat(int) (executorTreeProcessStat, error) {
	v := f.value
	if f.changeAfterProbe && f.probes > 0 {
		v.Start++
	}
	return v, f.statErr
}

// wait records a single destructive/non-destructive effect independently.
func (f *fakeExecutorTreeParent) wait(_ int, reap bool) (isolation.CommandAnchorExit, error) {
	if reap {
		f.reaps++
	} else {
		f.probes++
	}
	return f.exit, f.waitErr
}

// treeParentFixture provides a real-shaped adopted zombie for sole-wait tests.
func treeParentFixture() *fakeExecutorTreeParent {
	return &fakeExecutorTreeParent{value: executorTreeProcessStat{PID: 8, Parent: 5, Group: 5, Session: 5, Start: 80, State: 'Z'}, exit: isolation.CommandAnchorExit{PID: 8, UID: 65532, Code: 2, Status: 9}}
}

// TestExecutorTreeParentWaitRequiresOriginalAdoption exercises wrong live/parent/
// start/UID/status and post-probe reuse before any destructive wait is possible.
func TestExecutorTreeParentWaitRequiresOriginalAdoption(t *testing.T) {
	id := ExecutorTreeMemberIdentity{Version: 1, PID: 8, Start: 80}
	cases := map[string]func(*fakeExecutorTreeParent){"live": func(f *fakeExecutorTreeParent) { f.value.State = 'S' }, "foreign-parent": func(f *fakeExecutorTreeParent) { f.value.Parent = 6 }, "root-adopted": func(f *fakeExecutorTreeParent) { f.value.Parent = 1 }, "start": func(f *fakeExecutorTreeParent) { f.value.Start++ }, "group": func(f *fakeExecutorTreeParent) { f.value.Group++ }, "uid": func(f *fakeExecutorTreeParent) { f.exit.UID++ }, "wrong-pid": func(f *fakeExecutorTreeParent) { f.exit.PID++ }, "nonterminal": func(f *fakeExecutorTreeParent) { f.exit.Code = 5 }, "reused-after-probe": func(f *fakeExecutorTreeParent) { f.changeAfterProbe = true }, "stat-error": func(f *fakeExecutorTreeParent) { f.statErr = errors.New("read") }, "wait-error": func(f *fakeExecutorTreeParent) { f.waitErr = errors.New("wait") }}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := treeParentFixture()
			mutate(f)
			owner, err := observeExecutorTreeParentWait(f, id, 5, 5, 6, 65532)
			if err == nil || !owner.unknown || f.reaps != 0 {
				t.Fatalf("owner=%+v err=%v reaps=%d", owner, err, f.reaps)
			}
		})
	}
	for _, pid := range []int{0, 1, 5, 6} {
		bad := id
		bad.PID = pid
		f := treeParentFixture()
		if _, err := observeExecutorTreeParentWait(f, bad, 5, 5, 6, 65532); err == nil || f.probes != 0 {
			t.Fatal("invalid/main wait target used")
		}
	}
}

// TestExecutorTreeParentFinalWaitIsConsumedOnce preserves wait errors and
// mismatches as unknown, never authorizing a second attempt or fabricated reap.
func TestExecutorTreeParentFinalWaitIsConsumedOnce(t *testing.T) {
	for _, failure := range []string{"", "wait-error", "wrong-exit", "pre-reap-reuse"} {
		t.Run(failure, func(t *testing.T) {
			f := treeParentFixture()
			owner, err := observeExecutorTreeParentWait(f, ExecutorTreeMemberIdentity{Version: 1, PID: 8, Start: 80}, 5, 5, 6, 65532)
			if err != nil {
				t.Fatal(err)
			}
			expected := owner.exit
			switch failure {
			case "wait-error":
				f.waitErr = errors.New("ambiguous")
			case "wrong-exit":
				f.exit.Status = 15
			case "pre-reap-reuse":
				f.value.Start++
			}
			err = reapExecutorTreeParentWait(f, owner, 5, 5, expected)
			if (err == nil) != (failure == "") {
				t.Fatalf("error %v", err)
			}
			attempts := f.reaps
			if reapExecutorTreeParentWait(f, owner, 5, 5, expected) == nil || f.reaps != attempts {
				t.Fatal("second destructive wait")
			}
			if failure == "" && !owner.reaped {
				t.Fatal("actual success missing")
			}
			if failure != "" && !owner.unknown {
				t.Fatal("failure not sticky")
			}
		})
	}
}

// fakeExecutorTreeGroup supplies cgroup operations with explicit effect order,
// source replacement and Close ambiguity for ordinary fault-only tests.
type fakeExecutorTreeGroup struct {
	identityValue   executorTreeGroupIdentity
	parentValue     executorTreeGroupIdentity
	reads           map[string]string
	parentReads     map[string]string
	parentReadDrift bool
	log             []string
	failAt          string
	closed          int
	removed         bool
	replacement     bool
}

// newTreeGroupFake supplies empty actual control values for a root-only domain.
func newTreeGroupFake() *fakeExecutorTreeGroup {
	return &fakeExecutorTreeGroup{identityValue: executorTreeGroupIdentity{Device: 1, Inode: 20, MountID: 3, Mode: unix.S_IFDIR | 0700}, parentValue: executorTreeGroupIdentity{Device: 1, Inode: 10, MountID: 3, Mode: unix.S_IFDIR | 0755}, reads: map[string]string{"cgroup.type": "domain\n", "cgroup.subtree_control": "", "cgroup.freeze": "0\n", "cgroup.procs": "", "cgroup.stat": "nr_descendants 0\nnr_dying_descendants 0\n", "cgroup.events": "populated 0\nfrozen 0\n"}}
}

// effect records the attempted operation before returning its injected result.
func (f *fakeExecutorTreeGroup) effect(name string) error {
	f.log = append(f.log, name)
	if f.failAt == name {
		return errors.New(name + " failed")
	}
	return nil
}

// owner models a strong original root identity check, never a PID lookup.
func (f *fakeExecutorTreeGroup) owner() error { return f.effect("owner") }

// identity permits temporary entry replacement without changing the held FD.
func (f *fakeExecutorTreeGroup) identity(fd int) (executorTreeGroupIdentity, error) {
	err := f.effect("identity")
	if fd == 3 {
		if f.parentReadDrift {
			for _, operation := range f.log {
				if operation == "read:cgroup.procs" {
					changed := f.parentValue
					changed.Inode++
					return changed, err
				}
			}
		}
		return f.parentValue, err
	}
	v := f.identityValue
	if fd == 5 && f.replacement {
		v.Inode++
	}
	return v, err
}

// mkdir records the one exclusive directory creation attempt.
func (f *fakeExecutorTreeGroup) mkdir(int, string) error { return f.effect("mkdir") }

// open returns the original retained or temporary entry descriptor.
func (f *fakeExecutorTreeGroup) open(int, string) (int, error) {
	err := f.effect("open")
	count := 0
	for _, entry := range f.log {
		if entry == "open" {
			count++
		}
	}
	if count == 1 {
		return 4, err
	}
	return 5, err
}

// read returns one actual kernel-shaped control document or a bounded read error.
func (f *fakeExecutorTreeGroup) read(fd int, name string) ([]byte, error) {
	if fd == 3 && f.parentReads != nil {
		if raw, ok := f.parentReads[name]; ok {
			return []byte(raw), f.effect("read:" + name)
		}
	}
	return []byte(f.reads[name]), f.effect("read:" + name)
}

// write records placement/freezer writes and updates only their modeled facts.
func (f *fakeExecutorTreeGroup) write(_ int, name, value string) error {
	if err := f.effect("write:" + name); err != nil {
		return err
	}
	f.reads[name] = value
	if name == "cgroup.freeze" {
		populated := "0"
		if f.reads["cgroup.procs"] != "" {
			populated = "1"
		}
		f.reads["cgroup.events"] = "populated " + populated + "\nfrozen " + strings.TrimSpace(value) + "\n"
	}
	return nil
}

// remove records normal removal without inventing successful child cleanup.
func (f *fakeExecutorTreeGroup) remove(int, string) error {
	err := f.effect("remove")
	f.removed = err == nil
	return err
}

// close counts descriptor consumption even when Close reports an error.
func (f *fakeExecutorTreeGroup) close(int) error { f.closed++; return f.effect("close") }

// pause exposes bounded cancellation without any sleeps in ordinary tests.
func (f *fakeExecutorTreeGroup) pause(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.effect("pause")
}

// treeGroupFixture obtains the tested original through the real constructor.
func treeGroupFixture(t *testing.T) (*executorTreeGroup, *fakeExecutorTreeGroup) {
	t.Helper()
	f := newTreeGroupFake()
	group, err := createExecutorTreeGroup(f, 3, "/attempt", "command-"+strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	return group, f
}

// TestExecutorTreePlacementFreezerAndCloseFaults binds every mutation to the
// original, refuses A/E placement, rejects replacement and consumes Close once.
func TestExecutorTreePlacementFreezerAndCloseFaults(t *testing.T) {
	group, f := treeGroupFixture(t)
	checks := []string{}
	if err := group.placeStopped(6, 5, 2, func() error { checks = append(checks, "before"); return nil }, func() error { checks = append(checks, "after"); return nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(checks, []string{"before", "after"}) || !group.evidence.Placed {
		t.Fatal("placement ordering")
	}
	if err := group.setFrozen(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if members, _, err := group.members(); err != nil || !reflect.DeepEqual(members, []int{6}) {
		t.Fatalf("%v %v", members, err)
	}
	f.reads["cgroup.freeze"] = "0\n"
	if _, _, err := group.members(); err == nil || !group.evidence.Unknown {
		t.Fatal("cached frozen accepted")
	}
	f.failAt = "close"
	if group.close() == nil {
		t.Fatal("close failure hidden")
	}
	count := f.closed
	if group.close() == nil || f.closed != count {
		t.Fatal("close retried")
	}
	for _, pid := range []int{1, 2, 5} {
		g, ops := treeGroupFixture(t)
		before := len(ops.log)
		if g.placeStopped(pid, 5, 2, func() error { return nil }, func() error { return nil }) == nil || len(ops.log) != before {
			t.Fatal("owner placed")
		}
	}
	g, ops := treeGroupFixture(t)
	ops.replacement = true
	if g.verify() == nil || !g.evidence.Unknown {
		t.Fatal("foreign entry accepted")
	}
}

// TestExecutorTreeFreezerCountersAndRemovalAreIndependent rejects missing
// frozen/populated fields, nonempty groups and failed removal without Close reuse.
func TestExecutorTreeFreezerCountersAndRemovalAreIndependent(t *testing.T) {
	for _, raw := range []string{"frozen 1\nother 0\n", "populated 0\nother 1\n", "populated 2\nfrozen 1\n"} {
		t.Run(fmt.Sprintf("raw-%x", raw), func(t *testing.T) {
			g, f := treeGroupFixture(t)
			g.frozen = true
			f.reads["cgroup.freeze"] = "1\n"
			f.reads["cgroup.events"] = raw
			if _, _, err := g.members(); err == nil {
				t.Fatal("unknown freezer accepted")
			}
		})
	}
	g, f := treeGroupFixture(t)
	g.frozen = true
	f.reads["cgroup.freeze"] = "1\n"
	f.reads["cgroup.events"] = "populated 0\nfrozen 1\n"
	f.failAt = "remove"
	if g.removeEmpty() == nil || g.evidence.Removed || !g.evidence.Unknown {
		t.Fatal("remove failure promoted")
	}
}

// TestExecutorTreeProbeRequiresActualDenialsAndCloses checks every measured
// syscall/positive/Close field without invoking any of those native operations.
func TestExecutorTreeProbeRequiresActualDenialsAndCloses(t *testing.T) {
	good := executorTreeProbeFacts{SendmsgErrno: 1, RecvmsgErrno: 1, SendmmsgErrno: 1, RecvmmsgErrno: 1, PipeWrite: 1, PipeRead: 1, TCPWrite: 1, TCPRead: 1, Owned: 7, Closed: 7}
	if err := validateExecutorTreeProbe(good); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < reflect.TypeOf(good).NumField(); index++ {
		bad := good
		reflect.ValueOf(&bad).Elem().Field(index).SetInt(0)
		if validateExecutorTreeProbe(bad) == nil {
			t.Fatalf("field %d omitted", index)
		}
	}
}

// TestExecutorTreeFrameCanonicalIdentity rejects malformed optional tree keys
// and keeps the original childless frame bytes unchanged on nil extension.
func TestExecutorTreeFrameCanonicalIdentity(t *testing.T) {
	key := executorSessionKey{Session: strings.Repeat("a", 64), Command: 1, Nonce: strings.Repeat("b", 64), Digest: strings.Repeat("c", 64)}
	old := newExecutorSessionFrame(key, "observe")
	raw, _ := json.Marshal(old)
	if bytes.Contains(raw, []byte("tree_member")) {
		t.Fatal("nil field changed old wire")
	}
	frame := newExecutorSessionFrame(key, "tree-observe")
	frame.TreeMember = &ExecutorTreeMemberIdentity{Version: 1, PID: 8, Start: 80}
	var encoded bytes.Buffer
	if err := writeExecutorSessionFrame(&encoded, frame); err != nil {
		t.Fatal(err)
	}
	decoded, err := readExecutorSessionFrame(&encoded)
	if err != nil || !reflect.DeepEqual(decoded, frame) {
		t.Fatal(err)
	}
	frame.TreeMember.Start = 0
	if validateExecutorSessionFrame(frame) == nil {
		t.Fatal("missing start accepted")
	}
	if executorSessionExact(decoded, newExecutorSessionFrame(key, "observe")) == nil {
		t.Fatal("tree action became old observation")
	}
}

// TestExecutorTreeFinishCannotForgetLateCloseFailure preserves a failed final
// stage across repeated Finish/Observe/Drain calls without another side effect.
func TestExecutorTreeFinishCannotForgetLateCloseFailure(t *testing.T) {
	session := &ExecutorSession{commands: map[uint32]*ExecutorSessionCommand{}}
	command := &ExecutorSessionCommand{session: session, evidence: ExecutorCommandEvidence{CommandClosed: true, GuardClosed: true, Unknown: true, Error: "original close failed"}}
	tree := &executorCommandTree{command: command, evidence: ExecutorCommandTreeEvidence{MembersDrained: true, Unknown: true, Error: "original close failed"}, finalAttempted: true, finalErr: errors.New("original close failed")}
	command.tree = tree
	for i := 0; i < 2; i++ {
		if command.Finish() == nil {
			t.Fatal("late close failure became successful Finish")
		}
		if _, err := command.Observe(); err == nil {
			t.Fatal("late close failure disappeared from Observe")
		}
		if command.DrainTree(true) == nil {
			t.Fatal("late close failure became drained success")
		}
	}
	if tree.closeAfterCommand() == nil || tree.evidence.Closed {
		t.Fatal("ambiguous close retried/promoted")
	}
	cleanSession := &ExecutorSession{}
	clean := &ExecutorSessionCommand{session: cleanSession, evidence: ExecutorCommandEvidence{GuardClosed: true}}
	clean.tree = &executorCommandTree{evidence: ExecutorCommandTreeEvidence{Closed: true}}
	if err := clean.Finish(); err != nil {
		t.Fatal(err)
	}
}

// TestExecutorTreeLateMemberCloseFailureRemainsSticky drives the real final
// close transition into an owned-FD error, then proves retries perform no effects.
func TestExecutorTreeLateMemberCloseFailureRemainsSticky(t *testing.T) {
	inventory, proc, group := treeInventoryFixture(t)
	if err := inventory.capture(); err != nil {
		t.Fatal(err)
	}
	command := inventory.command
	command.evidence.CommandClosed = true
	command.evidence.GuardClosed = true
	tree := &executorCommandTree{command: command, group: inventory.group, inventory: inventory, evidence: ExecutorCommandTreeEvidence{MembersDrained: true}}
	command.tree = tree
	for fd := range proc.fdPID {
		proc.fdPID[fd] = -1
	}
	proc.failAt = "close"
	first := tree.closeAfterCommand()
	if first == nil || !tree.finalAttempted || tree.finalErr != first || !tree.evidence.Unknown || tree.evidence.Closed {
		t.Fatal("actual late Close failure was not retained")
	}
	closed := 0
	for _, count := range proc.closes {
		closed += count
	}
	if closed != 1 {
		t.Fatalf("first failure consumed %d descriptors", closed)
	}
	procEffects, groupEffects := len(proc.log), len(group.log)
	for i := 0; i < 2; i++ {
		if tree.closeAfterCommand() != first || command.Finish() == nil {
			t.Fatal("final Close error became successful or changed identity")
		}
		if len(proc.log) != procEffects || len(group.log) != groupEffects {
			t.Fatal("late Close failure retried an ownership effect")
		}
	}
}

// TestExecutorTreeEAdoptionKeepsGroupSeparateFromParent verifies that actual E
// subreaping changes PPid only; A's retained SID/PGID must stay unchanged.
func TestExecutorTreeEAdoptionKeepsGroupSeparateFromParent(t *testing.T) {
	f := treeParentFixture()
	f.value.Parent = 2
	id := ExecutorTreeMemberIdentity{Version: 1, PID: 8, Start: 80}
	owner, err := observeExecutorTreeParentWait(f, id, 2, 5, 5, 65532)
	if err != nil {
		t.Fatal(err)
	}
	if err := reapExecutorTreeParentWait(f, owner, 2, 5, owner.exit); err != nil || f.reaps != 1 {
		t.Fatalf("E adopted wait: %v %d", err, f.reaps)
	}
	f = treeParentFixture()
	f.value.Parent = 2
	if _, err := observeExecutorTreeParentWait(f, id, 1, 5, 5, 65532); err == nil || f.probes != 0 {
		t.Fatal("root waited while original E remained parent")
	}
	rows := map[int]executorTreeProcessStat{5: {PID: 5, Parent: 2, Group: 5, Session: 5, Start: 50, State: 'Z'}, 6: {PID: 6, Parent: 2, Group: 5, Session: 5, Start: 60, State: 'Z'}}
	if _, err := validateExecutorTreeGraph(rows, nil, 6, 5, 60, 50, true, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := validateExecutorTreeGraph(rows, nil, 6, 5, 60, 50, true, 1); err == nil {
		t.Fatal("E adoption inferred root")
	}
}

// fakeExecutorTreeProc binds deterministic FD objects to distinct process
// incarnations so capture/failure/reuse tests never touch the host procfs.
type fakeExecutorTreeProc struct {
	rows        map[int]executorTreeProcessStat
	fdPID       map[int]int
	next        int
	path, label string
	ns          map[string]uint64
	failAt      string
	log         []string
	closes      map[int]int
	signals     []int
	strayError  error
}

// effect records read/copy/signal boundaries for fail-closed ordering checks.
func (f *fakeExecutorTreeProc) effect(name string) error {
	f.log = append(f.log, name)
	if f.failAt == name {
		return errors.New(name + " failure")
	}
	return nil
}

// verify supplies the held namespace/root identity check in the pure seam.
func (f *fakeExecutorTreeProc) verify() error { return f.effect("verify") }

// adopter models an observed live A; explicit adoption is tested separately.
func (f *fakeExecutorTreeProc) adopter(lost bool) (int, error) {
	if lost {
		return 2, f.effect("adopter")
	}
	return 0, f.effect("adopter")
}

// list returns canonical process directories plus an optional disappearing PID.
func (f *fakeExecutorTreeProc) list() ([]int, error) {
	ids := []int{}
	for id := range f.rows {
		ids = append(ids, id)
	}
	if f.strayError != nil {
		ids = append(ids, 99)
	}
	return ids, f.effect("list")
}

// treeProcStatBytes generates a proc-shaped start field used by the real parser.
func treeProcStatBytes(row executorTreeProcessStat) []byte {
	fields := []string{string(row.State), fmt.Sprint(row.Parent), fmt.Sprint(row.Group), fmt.Sprint(row.Session)}
	for len(fields) < 19 {
		fields = append(fields, "0")
	}
	fields = append(fields, fmt.Sprint(row.Start))
	return []byte(fmt.Sprintf("%d (tree) %s\n", row.PID, strings.Join(fields, " ")))
}

// read emits actual-shaped per-task documents and preserves combined errors.
func (f *fakeExecutorTreeProc) read(pid int, name string) ([]byte, error) {
	if pid == 99 {
		return nil, f.strayError
	}
	if err := f.effect("read:" + name); err != nil {
		return nil, err
	}
	switch name {
	case "stat":
		return treeProcStatBytes(f.rows[pid]), nil
	case "status":
		return []byte("Uid:\t65532\t65532\t65532\t65532\n"), nil
	case "cgroup":
		return []byte("0::" + f.path + "\n"), nil
	case "attr/current":
		return []byte(f.label), nil
	}
	return nil, errors.New("unexpected leaf")
}

// pidfd allocates a new distinct original for each actual frozen capture.
func (f *fakeExecutorTreeProc) pidfd(pid int) (int, error) {
	if err := f.effect("pidfd"); err != nil {
		return -1, err
	}
	f.next++
	f.fdPID[f.next] = pid
	return f.next, nil
}

// bound reports only the held FD's selected original or observed kernel -1.
func (f *fakeExecutorTreeProc) bound(fd int) (int, string, error) {
	return f.fdPID[fd], fmt.Sprintf("Pid:\t%d\n", f.fdPID[fd]), f.effect("bound")
}

// signal records the exact original FD and never interprets it as a numeric PID.
func (f *fakeExecutorTreeProc) signal(fd int, _ unix.Signal) error {
	f.signals = append(f.signals, fd)
	return f.effect("signal")
}

// close counts actual FD consumption even when the first Close fails.
func (f *fakeExecutorTreeProc) close(fd int) error { f.closes[fd]++; return f.effect("close") }

// namespace returns the actual-shaped bound five-namespace inventory.
func (f *fakeExecutorTreeProc) namespace(_ int, name string) (uint64, error) {
	return f.ns[name], f.effect("namespace")
}

// treeInventoryFixture wires the actual capture/signal/close implementation to
// proc/cgroup seams with the same explicit policy and original parent graph.
func treeInventoryFixture(t *testing.T) (*executorTreeInventory, *fakeExecutorTreeProc, *fakeExecutorTreeGroup) {
	t.Helper()
	group, cgroup := treeGroupFixture(t)
	group.frozen = true
	group.evidence.Placed = true
	cgroup.reads["cgroup.procs"] = "6\n7\n"
	cgroup.reads["cgroup.freeze"] = "1\n"
	cgroup.reads["cgroup.events"] = "populated 1\nfrozen 1\n"
	payload := anchorBootstrapFixture(t)
	payload.ResourceBinding.Config.EffectiveSecurity.UID = 65532
	session := &ExecutorSession{anchor: &CommandAnchorBirth{payload: payload}}
	command := &ExecutorSessionCommand{session: session, guard: &executorSessionOriginal{pid: 5, start: 50}, child: &executorSessionOriginal{pid: 6, start: 60}}
	proc := &fakeExecutorTreeProc{rows: map[int]executorTreeProcessStat{5: {PID: 5, Parent: 2, Group: 5, Session: 5, Start: 50, State: 'S'}, 6: {PID: 6, Parent: 5, Group: 5, Session: 5, Start: 60, State: 'S'}, 7: {PID: 7, Parent: 6, Group: 5, Session: 5, Start: 70, State: 'S'}}, fdPID: map[int]int{}, next: 100, path: group.evidence.Path, label: payload.ExecutionProfile.AppArmor.CommandLabel + " (enforce)\n", ns: map[string]uint64{}, closes: map[int]int{}}
	for _, ns := range payload.Namespaces {
		proc.ns[string(ns.Type)] = ns.Inode
	}
	inventory := &executorTreeInventory{ops: proc, command: command, group: group}
	return inventory, proc, cgroup
}

// TestExecutorTreeCaptureOriginalAppArmorView exercises both fixed and scoped
// command trees. A changed namespace, role, stack or mode prevents any signal.
func TestExecutorTreeCaptureOriginalAppArmorView(t *testing.T) {
	policy, err := security.ResolveExecutorAppArmorExternal(strings.Repeat("a", 64), 65532, 65532)
	if err != nil {
		t.Fatal(err)
	}
	original := security.ExecutorAppArmorNamespaceOriginal{Version: 1, Namespace: "mydocker-" + strings.Repeat("b", 64), Policy: policy}
	qualified, err := original.QualifiedLabel("command")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		external bool
		original bool
		label    string
		ok       bool
	}{
		{"external", true, true, qualified, true},
		{"external-unqualified", true, true, policy.CommandLabel + " (enforce)\n", false},
		{"wrong-namespace", true, true, strings.Replace(qualified, original.Namespace, "mydocker-"+strings.Repeat("c", 64), 1), false},
		{"wrong-role", true, true, strings.Replace(qualified, policy.CommandLabel, policy.ExecutorProfile, 1), false},
		{"reversed-stack", true, true, strings.Replace(qualified, policy.CommandLabel, policy.CommandProfile+"//&"+policy.ExecutorProfile, 1), false},
		{"complain", true, true, strings.Replace(qualified, " (enforce)", " (complain)", 1), false},
		{"missing-birth", true, false, "", false},
		{"unexpected-birth", false, true, qualified, false},
		{"fixed", false, false, "", true},
		{"qualified-fixed", false, false, qualified, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inventory, proc, _ := treeInventoryFixture(t)
			anchor := inventory.command.session.anchor
			inventory.command.key.External = tc.external
			if tc.original {
				anchor.payload.ExecutionProfile.AppArmor = policy
				anchor.externalExecutor = &externalExecutorBirth{originals: ExecutorLaunchOriginals{AppArmor: original}}
			}
			if tc.label != "" {
				proc.label = tc.label
			}
			err := inventory.capture()
			if (err == nil) != tc.ok || inventory.unknown == tc.ok {
				t.Fatalf("capture=%v unknown=%t", err, inventory.unknown)
			}
			if tc.ok {
				if len(inventory.members) != 2 {
					t.Fatal("original members missing")
				}
				for _, member := range inventory.members {
					if member.evidence.LabelRaw != proc.label {
						t.Fatal("captured label differs from original procfs bytes")
					}
				}
			} else if inventory.signal(unix.SIGTERM) == nil || len(proc.signals) != 0 {
				t.Fatal("uncertain capture signalled a member")
			}
		})
	}
}

// TestExecutorTreeCaptureRetainsPostOpenFailures exercises the actual inventory
// rather than only its parser: each post-pidfd failure retains and taints ownership.
func TestExecutorTreeCaptureRetainsPostOpenFailures(t *testing.T) {
	for _, failure := range []string{"bound", "read:status", "read:cgroup", "read:attr/current", "namespace"} {
		t.Run(failure, func(t *testing.T) {
			inventory, proc, _ := treeInventoryFixture(t)
			proc.failAt = failure
			if inventory.capture() == nil || !inventory.unknown || len(inventory.members) != 1 {
				t.Fatalf("capture did not retain unknown original: %+v", inventory)
			}
			if inventory.signal(unix.SIGKILL) == nil || len(proc.signals) != 0 {
				t.Fatal("unknown capture signalled")
			}
			member := inventory.members[executorTreeIdentityKey(ExecutorTreeMemberIdentity{Version: 1, PID: 6, Start: 60})]
			if member == nil || member.fd < 3 || len(proc.closes) != 0 {
				t.Fatal("post-open owner lost")
			}
		})
	}
}

// TestExecutorTreeCaptureDoesNotSwallowCloseError distinguishes a directory
// absent before acquisition from ENOENT joined with a consumed-FD Close failure.
func TestExecutorTreeCaptureDoesNotSwallowCloseError(t *testing.T) {
	for _, closeError := range []bool{false, true} {
		inventory, proc, _ := treeInventoryFixture(t)
		proc.strayError = unix.ENOENT
		if closeError {
			proc.strayError = errors.Join(unix.ENOENT, errors.New("original directory Close failed"))
		}
		err := inventory.capture()
		if (err != nil) != closeError {
			t.Fatalf("joined close=%v err=%v", closeError, err)
		}
		if closeError && (!inventory.unknown || inventory.signal(unix.SIGTERM) == nil || len(proc.signals) != 0) {
			t.Fatal("close failure did not quarantine")
		}
	}
}

// TestExecutorTreeRecapturePreservesPIDReuseAndKernelReap keeps both original
// incarnations and never gives a kernel-reaped descriptor a fabricated wait.
func TestExecutorTreeRecapturePreservesPIDReuseAndKernelReap(t *testing.T) {
	inventory, proc, _ := treeInventoryFixture(t)
	if err := inventory.capture(); err != nil {
		t.Fatal(err)
	}
	old := inventory.members["7:70"]
	proc.fdPID[old.fd] = -1
	row := proc.rows[7]
	row.Start = 71
	proc.rows[7] = row
	if err := inventory.capture(); err != nil {
		t.Fatal(err)
	}
	if len(inventory.members) != 3 || !old.evidence.KernelReaped || old.evidence.Exit.PID != 0 || inventory.members["7:71"] == nil {
		t.Fatal("PID incarnation conflated")
	}
	if err := inventory.signal(unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for _, fd := range proc.signals {
		if fd == old.fd {
			t.Fatal("reaped original signalled")
		}
	}
	proc.failAt = "close"
	if inventory.closeMember(old) == nil || !old.evidence.CloseAttempted || !old.evidence.Unknown {
		t.Fatal("Close ambiguity lost")
	}
	count := proc.closes[102]
	if inventory.closeMember(old) == nil || proc.closes[102] != count {
		t.Fatal("Close retried")
	}
}

// TestExecutorTreeSignalRequiresCurrentOriginal rejects rebound pidfds before
// signal and separately skips actual zombies without pretending they were waited.
func TestExecutorTreeSignalRequiresCurrentOriginal(t *testing.T) {
	inventory, proc, _ := treeInventoryFixture(t)
	if err := inventory.capture(); err != nil {
		t.Fatal(err)
	}
	for fd := range proc.fdPID {
		proc.fdPID[fd] = 99
	}
	if inventory.signal(unix.SIGKILL) == nil || len(proc.signals) != 0 || !inventory.unknown {
		t.Fatal("rebound pidfd signalled")
	}
	inventory, proc, _ = treeInventoryFixture(t)
	if err := inventory.capture(); err != nil {
		t.Fatal(err)
	}
	for id, row := range proc.rows {
		row.State = 'Z'
		proc.rows[id] = row
	}
	if err := inventory.signal(unix.SIGKILL); err != nil || len(proc.signals) != 0 {
		t.Fatalf("zombies signalled: %v %v", proc.signals, err)
	}
}

// fakeExecutorTreeDrain records the actual production sequence without sleeps
// or kernel effects; faults stop precisely at one preselected phase.
type fakeExecutorTreeDrain struct {
	calls []string
	fail  int
}

// step retains each attempt before a deterministic one-shot failure.
func (f *fakeExecutorTreeDrain) step(name string) error {
	f.calls = append(f.calls, name)
	if f.fail == len(f.calls) {
		return errors.New("phase " + name)
	}
	return nil
}

// freeze distinguishes both acknowledged freeze rounds from the grace thaw.
func (f *fakeExecutorTreeDrain) freeze(_ context.Context, value bool) error {
	return f.step(fmt.Sprintf("freeze:%v", value))
}

// captureOriginals records each complete original-pidfd inventory boundary.
func (f *fakeExecutorTreeDrain) captureOriginals() error { return f.step("capture") }

// signalOriginals keeps TERM and KILL separate observed attempts.
func (f *fakeExecutorTreeDrain) signalOriginals(signal unix.Signal) error {
	return f.step(fmt.Sprintf("signal:%d", signal))
}

// grace does not use wall time in ordinary fault tests.
func (f *fakeExecutorTreeDrain) grace(context.Context) error { return f.step("grace") }

// drainMembers models actual per-original parent waits, not a boolean oracle.
func (f *fakeExecutorTreeDrain) drainMembers(context.Context) error { return f.step("waits") }

// observeDrain models the separately fallible original terminal/EOF exchange.
func (f *fakeExecutorTreeDrain) observeDrain(context.Context) error { return f.step("terminal-eof") }

// empty adds the final original frozen membership read after waits and EOF.
func (f *fakeExecutorTreeDrain) empty() error { return f.step("empty") }

// TestExecutorTreeDrainFaultSequence refuses every partial phase, including
// second-round fork capture, late EOF, and final membership readback failures.
func TestExecutorTreeDrainFaultSequence(t *testing.T) {
	expected := []string{"freeze:true", "capture", "signal:15", "freeze:false", "grace", "freeze:true", "capture", "signal:9", "waits", "terminal-eof", "empty"}
	for fault := 0; fault <= len(expected); fault++ {
		t.Run(fmt.Sprintf("fault-%d", fault), func(t *testing.T) {
			f := &fakeExecutorTreeDrain{fail: fault}
			evidence := ExecutorCommandTreeEvidence{}
			err := drainExecutorTree(context.Background(), f, &evidence)
			if (err == nil) != (fault == 0) {
				t.Fatalf("%v", err)
			}
			count := len(expected)
			if fault > 0 {
				count = fault
			}
			if !reflect.DeepEqual(f.calls, expected[:count]) {
				t.Fatalf("effects %v", f.calls)
			}
			if evidence.MembersDrained != (fault == 0) || evidence.Unknown != (fault != 0) {
				t.Fatal("partial drainage promoted")
			}
			before := len(f.calls)
			if drainExecutorTree(context.Background(), f, &evidence) == nil || len(f.calls) != before {
				t.Fatal("drain retried")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &fakeExecutorTreeDrain{}
	if drainExecutorTree(ctx, f, &ExecutorCommandTreeEvidence{}) == nil || len(f.calls) != 0 {
		t.Fatal("cancelled context mutated")
	}
}

// TestExecutorTreeParentEmptyMaskRequiresExactKernelBytes keeps the existing
// no-delegation topology while distinguishing zero-byte output from whitespace
// and enabled controllers. Every refusal precedes command mkdir or placement.
func TestExecutorTreeParentEmptyMaskRequiresExactKernelBytes(t *testing.T) {
	for _, mask := range []string{"", "\n", " ", "\t\n", "cpu\n", "cpu memory pids\n", "\x00"} {
		t.Run(fmt.Sprintf("bytes-%x", []byte(mask)), func(t *testing.T) {
			ops := newTreeGroupFake()
			ops.parentReads = map[string]string{"cgroup.subtree_control": mask, "cgroup.procs": "1\n6\n"}
			group, err := createExecutorTreeGroup(ops, 3, "/attempt", "command-"+strings.Repeat("a", 64))
			if got := group.evidence.ParentReadbacks; len(got) != 4 || got["cgroup.subtree_control"] != mask || got["cgroup.procs"] != "1\n6\n" || len(group.evidence.ParentReadErrors) != 0 {
				t.Fatalf("lost original parent bytes: %#v", group.evidence)
			}
			if mask == "" {
				if err != nil || !group.evidence.Created || !group.evidence.ParentReadbacksVerified {
					t.Fatalf("canonical empty mask refused: %v", err)
				}
				return
			}
			if err == nil || group.evidence.Created || !group.evidence.Unknown || group.evidence.ParentReadbacksVerified {
				t.Fatalf("nonempty mask accepted: %q %v", mask, err)
			}
			for _, effect := range ops.log {
				if effect == "mkdir" || strings.HasPrefix(effect, "write:") {
					t.Fatalf("effect after rejected parent: %v", ops.log)
				}
			}
		})
	}
}

// TestExecutorTreeParentReadAndCloseErrorsPreserveFactsWithoutEffects covers
// each original control read, including a Close error attached to complete data.
func TestExecutorTreeParentReadAndCloseErrorsPreserveFactsWithoutEffects(t *testing.T) {
	for _, name := range []string{"cgroup.type", "cgroup.subtree_control", "cgroup.freeze", "cgroup.procs"} {
		t.Run(name, func(t *testing.T) {
			ops := newTreeGroupFake()
			ops.failAt = "read:" + name
			group, err := createExecutorTreeGroup(ops, 3, "/attempt", "command-"+strings.Repeat("a", 64))
			if err == nil || group.evidence.Created || group.evidence.ParentReadbacksVerified || len(group.evidence.ParentReadbacks) != 4 || group.evidence.ParentReadErrors[name] == "" || !group.evidence.Unknown {
				t.Fatalf("read ambiguity escaped: %#v %v", group.evidence, err)
			}
			for _, effect := range ops.log {
				if effect == "mkdir" || strings.HasPrefix(effect, "write:") {
					t.Fatalf("mutated after read ambiguity: %v", ops.log)
				}
			}
		})
	}
}

// TestExecutorTreeParentReadbackIdentityAndSnapshot bind diagnostics to the
// original parent and ensure exported snapshots cannot rewrite retained facts.
func TestExecutorTreeParentReadbackIdentityAndSnapshot(t *testing.T) {
	ops := newTreeGroupFake()
	ops.parentReadDrift = true
	group, err := createExecutorTreeGroup(ops, 3, "/attempt", "command-"+strings.Repeat("a", 64))
	if err == nil || group.evidence.Created || group.evidence.ParentReadbacksVerified {
		t.Fatalf("changed parent accepted: %v", err)
	}
	for _, effect := range ops.log {
		if effect == "mkdir" {
			t.Fatal("created beneath changed parent")
		}
	}
	group, _ = treeGroupFixture(t)
	tree := &executorCommandTree{group: group}
	evidence := tree.snapshot()
	evidence.Group.ParentReadbacks["cgroup.subtree_control"] = "cpu\n"
	evidence.Group.ParentReadErrors["cgroup.type"] = "invented"
	if group.evidence.ParentReadbacks["cgroup.subtree_control"] != "" || len(group.evidence.ParentReadErrors) != 0 {
		t.Fatal("diagnostic snapshot changed owner")
	}
}

// TestExecutorTreeCallerFailurePreservesUnknown covers errors between native
// owner operations: no successful parent/pipe/tree closure is inferred or retried.
func TestExecutorTreeCallerFailurePreservesUnknown(t *testing.T) {
	session := &ExecutorSession{commands: map[uint32]*ExecutorSessionCommand{}}
	command := &ExecutorSessionCommand{session: session, tree: &executorCommandTree{}}
	session.commands[1] = command
	failure := errors.New("original E executable read unknown")
	session.recordTreeCallerFailure(failure)
	if !session.evidence.Unknown || !command.evidence.Unknown || !command.tree.evidence.Unknown || session.evidence.Error != failure.Error() || command.evidence.Error != failure.Error() {
		t.Fatal("caller error lost")
	}
	if command.evidence.GuardClosed || command.evidence.CommandClosed || command.tree.evidence.Closed || session.evidence.Closed {
		t.Fatal("caller error invented closure")
	}
	session.recordTreeCallerFailure(errors.New("later failure"))
	if session.evidence.Error != failure.Error() || command.tree.evidence.Error != failure.Error() {
		t.Fatal("earliest unknown overwritten")
	}
	if err := command.Finish(); err == nil {
		t.Fatal("unknown command finalized")
	}
}

// TestExecutorTreeCallerFailureDoesNotRewriteClosedCommand keeps already
// completed originals intact while the surrounding session records a new error.
func TestExecutorTreeCallerFailureDoesNotRewriteClosedCommand(t *testing.T) {
	command := &ExecutorSessionCommand{evidence: ExecutorCommandEvidence{GuardClosed: true, CommandClosed: true}, tree: &executorCommandTree{evidence: ExecutorCommandTreeEvidence{Closed: true}}}
	session := &ExecutorSession{commands: map[uint32]*ExecutorSessionCommand{1: command}}
	session.recordTreeCallerFailure(errors.New("other owner failed"))
	if !session.evidence.Unknown || command.evidence.Unknown || command.tree.evidence.Unknown || !command.evidence.GuardClosed || !command.tree.evidence.Closed {
		t.Fatal("closed original was rewritten")
	}
}
