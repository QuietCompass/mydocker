//go:build linux && amd64

package main

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeFixtureNamespaceOps models only deterministic namespace/thread effects;
// no test method calls LockOSThread, unshare, mount, procfs or kernel FD syscalls.
type fakeFixtureNamespaceOps struct {
	calls           []string
	fail            string
	thread          int
	locked          bool
	unshared        bool
	private         bool
	sameNamespace   bool
	foreignOriginal bool
	foreignHeld     bool
	sharedAfter     bool
	extraPrivate    bool
	closed          []int
	objects         map[int]fixtureNamespaceObject
}

// newFakeFixtureNamespace initializes independent original and private identities.
func newFakeFixtureNamespace() *fakeFixtureNamespaceOps {
	return &fakeFixtureNamespaceOps{thread: 77, objects: map[int]fixtureNamespaceObject{10: {Device: 7, Inode: 100, Mode: unix.S_IFREG | 0444, Filesystem: unix.NSFS_MAGIC}, 11: {Device: 7, Inode: 101, Mode: unix.S_IFREG | 0444, Filesystem: unix.NSFS_MAGIC}}}
}

// call records ordering and injects a failure at a named observation/mutation.
func (ops *fakeFixtureNamespaceOps) call(name string) error {
	ops.calls = append(ops.calls, name)
	if ops.fail == name {
		return errors.New("injected " + name)
	}
	return nil
}

// LockThread records a permanent one-shot lock; no unlock operation exists.
func (ops *fakeFixtureNamespaceOps) LockThread() { ops.locked = true; _ = ops.call("lock") }

// ThreadID permits deterministic migration rejection without real threads.
func (ops *fakeFixtureNamespaceOps) ThreadID() int { return ops.thread }

// Readlink supplies actual-view strings independently of the preflight input.
func (ops *fakeFixtureNamespaceOps) Readlink(path string) (string, error) {
	if err := ops.call("link:" + path); err != nil {
		return "", err
	}
	if strings.HasSuffix(path, "/pid") {
		return "pid:[20]", nil
	}
	if strings.HasSuffix(path, "/user") {
		return "user:[30]", nil
	}
	if path == "/proc/1/ns/mnt" {
		return "mnt:[100]", nil
	}
	if ops.foreignOriginal {
		return "mnt:[999]", nil
	}
	if ops.unshared && !ops.sameNamespace {
		return "mnt:[101]", nil
	}
	return "mnt:[100]", nil
}

// OpenNamespace transfers a fake FD even on metadata failure, exercising cleanup.
func (ops *fakeFixtureNamespaceOps) OpenNamespace(string) (int, fixtureNamespaceObject, error) {
	fd, name := 10, "open-original"
	if ops.unshared {
		fd, name = 11, "open-private"
	}
	value := ops.objects[fd]
	if ops.sameNamespace && ops.unshared {
		value = ops.objects[10]
		ops.objects[11] = value
	}
	return fd, value, ops.call(name)
}

// NamespaceFD lets tests substitute a held original after successful capture.
func (ops *fakeFixtureNamespaceOps) NamespaceFD(fd int) (fixtureNamespaceObject, error) {
	err := ops.call("fstat")
	value := ops.objects[fd]
	if ops.foreignHeld {
		value.Inode++
	}
	return value, err
}

// MountInfo retains original shared state until the fake private operation.
func (ops *fakeFixtureNamespaceOps) MountInfo() ([]byte, error) {
	name, extra := "mountinfo-original", " shared:5"
	if ops.private {
		name = "mountinfo-private"
		extra = ""
	}
	if ops.sharedAfter && ops.private {
		extra = " master:7"
	}
	raw := "1 1 0:1 / / rw" + extra + " - tmpfs tmpfs rw\n"
	if ops.extraPrivate {
		raw += "2 1 0:2 / /leftover rw - tmpfs tmpfs rw\n"
	}
	return []byte(raw), ops.call(name)
}

// Unshare models successful independent birth or a reported syscall failure.
func (ops *fakeFixtureNamespaceOps) Unshare(flags int) error {
	if flags != unix.CLONE_FS|unix.CLONE_NEWNS {
		return errors.New("wrong unshare flags")
	}
	if err := ops.call("unshare"); err != nil {
		return err
	}
	ops.unshared = true
	return nil
}

// MakePrivate records that propagation is never changed before independent birth.
func (ops *fakeFixtureNamespaceOps) MakePrivate() error {
	if !ops.unshared {
		return errors.New("private called before unshare")
	}
	if err := ops.call("private"); err != nil {
		return err
	}
	ops.private = true
	return nil
}

// Close consumes each fake descriptor once and can report a consumed-close error.
func (ops *fakeFixtureNamespaceOps) Close(fd int) error {
	ops.closed = append(ops.closed, fd)
	return ops.call("close:" + map[int]string{10: "original", 11: "private"}[fd])
}

// fixtureNamespaceInitial supplies earlier VM facts independently of observations.
func fixtureNamespaceInitial() map[string]string {
	return map[string]string{"mnt_namespace": "mnt:[100]", "pid_namespace": "pid:[20]", "user_namespace": "user:[30]"}
}

// TestFixturePrivateNamespaceOrdering proves original checks precede independent
// FS/mount birth and private propagation, while no close returns the locked thread.
func TestFixturePrivateNamespaceOrdering(t *testing.T) {
	ops := newFakeFixtureNamespace()
	owner, err := enterFixturePrivateMountNamespaceWith(fixtureNamespaceInitial(), ops)
	if err != nil {
		t.Fatal(err)
	}
	if !ops.locked || !owner.Facts().PrivateVerified || owner.Facts().Private.Inode == owner.Facts().Original.Inode {
		t.Fatal("missing independent private namespace")
	}
	positions := map[string]int{}
	for index, name := range ops.calls {
		if _, present := positions[name]; !present {
			positions[name] = index
		}
	}
	for _, pair := range [][2]string{{"lock", "open-original"}, {"open-original", "mountinfo-original"}, {"mountinfo-original", "unshare"}, {"unshare", "open-private"}, {"open-private", "private"}, {"private", "mountinfo-private"}} {
		if positions[pair[0]] >= positions[pair[1]] {
			t.Fatal("unsafe ordering", ops.calls)
		}
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ops.closed, []int{11, 10}) || !owner.Facts().Closed || !owner.Facts().ThreadLocked || !owner.Facts().BaselineRestored || owner.Facts().FinalMountInfo != owner.Facts().PrivateMountInfo {
		t.Fatal("close changed thread binding or order")
	}
	if err := owner.Close(); err != nil || len(ops.closed) != 2 {
		t.Fatal("namespace descriptor was closed twice")
	}
	if owner.Verify() == nil {
		t.Fatal("closed original reused")
	}
}

// TestFixturePrivateNamespacePartialClose preserves an original FD close error
// after unshare/private failure and never retries either consumed descriptor.
func TestFixturePrivateNamespacePartialClose(t *testing.T) {
	ops := newFakeFixtureNamespace()
	ops.fail = "private"
	owner, err := enterFixturePrivateMountNamespaceWith(fixtureNamespaceInitial(), ops)
	if err == nil || !owner.Facts().Unshared || owner.Facts().PrivateVerified {
		t.Fatal("partial namespace effects lost")
	}
	ops.fail = "close:original"
	if owner.Close() == nil || !owner.Facts().PrivateFDClosed || owner.Facts().OriginalFDClosed || owner.Facts().Closed || owner.Facts().BaselineRestored || !strings.Contains(owner.Facts().Error, "injected private") || !strings.Contains(owner.Facts().Error, "injected close:original") {
		t.Fatal("original close failure or earlier failure was overwritten")
	}
	if owner.Close() == nil || !reflect.DeepEqual(ops.closed, []int{11, 10}) || !ops.locked {
		t.Fatal("partial namespace cleanup retried or unlocked")
	}
}

// TestFixturePrivateNamespaceFullBaseline refuses a still-private extra mount;
// propagation alone is insufficient to prove all owned mounts were removed.
func TestFixturePrivateNamespaceFullBaseline(t *testing.T) {
	ops := newFakeFixtureNamespace()
	owner, err := enterFixturePrivateMountNamespaceWith(fixtureNamespaceInitial(), ops)
	if err != nil {
		t.Fatal(err)
	}
	ops.extraPrivate = true
	if owner.Close() == nil || owner.Facts().BaselineRestored || owner.Facts().Closed || !owner.Facts().PrivateFDClosed || !owner.Facts().OriginalFDClosed || !strings.Contains(owner.Facts().FinalMountInfo, "/leftover") {
		t.Fatal("private but incomplete cleanup was accepted")
	}
}

// TestFixturePrivateNamespaceTerminatingEntrypoints binds the irreversible
// locked-thread helper to one-shot fixture dispatchers without executing them.
func TestFixturePrivateNamespaceTerminatingEntrypoints(t *testing.T) {
	for _, item := range []struct{ path, function string }{{"main.go", "main"}, {"anchor_native_linux_amd64.go", "init"}} {
		file, err := parser.ParseFile(token.NewFileSet(), item.path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Name.Name != item.function {
				continue
			}
			found = true
			statement, ok := function.Body.List[len(function.Body.List)-1].(*ast.ExprStmt)
			if !ok {
				t.Fatal("fixture dispatcher may return its locked thread", item.path)
			}
			call, ok := statement.X.(*ast.CallExpr)
			if !ok {
				t.Fatal("fixture dispatcher is not terminating", item.path)
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Exit" {
				t.Fatal("fixture dispatcher is not exiting", item.path)
			}
			name, ok := selector.X.(*ast.Ident)
			if !ok || name.Name != "os" {
				t.Fatal("fixture dispatcher must terminate the process", item.path)
			}
		}
		if !found {
			t.Fatal("fixture dispatcher missing", item.path)
		}
	}
}

// TestFixturePrivateNamespaceFailuresNeverMutateOriginalOrUnlock covers each
// partial phase and keeps held FDs consumable once after an observed error.
func TestFixturePrivateNamespaceFailuresNeverMutateOriginalOrUnlock(t *testing.T) {
	for _, scenario := range []string{"foreign original", "open-original", "mountinfo-original", "fstat", "unshare", "same namespace", "open-private", "private", "mountinfo-private", "shared after"} {
		t.Run(scenario, func(t *testing.T) {
			ops := newFakeFixtureNamespace()
			ops.fail = scenario
			switch scenario {
			case "foreign original":
				ops.foreignOriginal = true
			case "same namespace":
				ops.sameNamespace = true
			case "shared after":
				ops.sharedAfter = true
			}
			owner, err := enterFixturePrivateMountNamespaceWith(fixtureNamespaceInitial(), ops)
			if err == nil || owner == nil || !owner.Facts().ThreadLocked || owner.Facts().Error == "" {
				t.Fatal("partial failure or permanent lock lost")
			}
			if scenario == "foreign original" || scenario == "open-original" || scenario == "mountinfo-original" || scenario == "fstat" {
				if ops.unshared || ops.private {
					t.Fatal("mutation after failed original observation")
				}
			}
			if scenario == "same namespace" || scenario == "unshare" {
				if ops.private {
					t.Fatal("propagation changed without independent namespace")
				}
			}
			if err := owner.Close(); err != nil {
				t.Fatal(err)
			}
			before := append([]int(nil), ops.closed...)
			if err := owner.Close(); err != nil || !reflect.DeepEqual(before, ops.closed) {
				t.Fatal("cleanup consumed descriptors again")
			}
		})
	}
}

// TestFixturePrivateNamespaceCloseAndViewErrorsRemainUnknown verifies a consumed
// Close error is cached and wrong-thread/held-inode/propagation drift cannot pass.
func TestFixturePrivateNamespaceCloseAndViewErrorsRemainUnknown(t *testing.T) {
	for _, scenario := range []string{"thread drift", "held drift", "shared drift", "close error"} {
		t.Run(scenario, func(t *testing.T) {
			ops := newFakeFixtureNamespace()
			owner, err := enterFixturePrivateMountNamespaceWith(fixtureNamespaceInitial(), ops)
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "thread drift":
				ops.thread++
			case "held drift":
				ops.foreignHeld = true
			case "shared drift":
				ops.sharedAfter = true
			case "close error":
				ops.fail = "close:private"
			}
			if scenario != "close error" && owner.Verify() == nil {
				t.Fatal("namespace drift accepted")
			}
			if scenario == "thread drift" {
				if owner.Close() == nil || len(ops.closed) != 0 {
					t.Fatal("wrong thread consumed original descriptors")
				}
				ops.thread--
			}
			err = owner.Close()
			before := len(ops.closed)
			if scenario == "close error" {
				if err == nil || owner.Facts().Closed || owner.Facts().PrivateFDClosed || !owner.Facts().OriginalFDClosed {
					t.Fatal("close error became success")
				}
			}
			if (owner.Close() == nil) != (err == nil) || len(ops.closed) != before {
				t.Fatal("consumed close error retried")
			}
		})
	}
}

// TestFixtureMountInfoRejectsPropagationAndMalformedInputs uses only raw strings
// to ensure one safe root line cannot hide another shared/slave mount.
func TestFixtureMountInfoRejectsPropagationAndMalformedInputs(t *testing.T) {
	valid := []byte("1 1 0:1 / / rw - tmpfs tmpfs rw\n2 1 0:2 / /run rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n")
	if err := validateFixtureMountInfo(valid, true); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", string(valid[:len(valid)-1]), strings.Replace(string(valid), " /run rw,", " /run rw shared:5 ", 1), strings.Replace(string(valid), " /run rw,", " /run rw master:5 ", 1), strings.Replace(string(valid), " /run rw,", " /run rw propagate_from:5 ", 1), strings.Replace(string(valid), "2 1 0:2", "1 1 0:2", 1), strings.Replace(string(valid), "0:2", "bad", 1), "1 1 0:1 / /run rw - tmpfs tmpfs rw\n"} {
		if validateFixtureMountInfo([]byte(bad), true) == nil {
			t.Fatalf("unsafe mountinfo accepted: %q", bad)
		}
	}
	shared := []byte("1 1 0:1 / / rw shared:5 - tmpfs tmpfs rw\n")
	if validateFixtureMountInfo(shared, false) != nil {
		t.Fatal("original shared tree cannot be recorded")
	}
}
