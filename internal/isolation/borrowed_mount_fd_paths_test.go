package isolation

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// fakeFDPathOps extends the real borrowed-session fault model with only retained
// task-directory operations. It never performs mount, setns, chroot or fchdir.
type fakeFDPathOps struct {
	*fakeBorrowedMountOps
	start                             uint64
	wrongTask, badFDProc, changedTask bool
	closeBeforeRestore                bool
	restoreNoop                       bool
}

// readMountProcTask returns the current synthetic helper's immutable stat identity
// and exposes separate first-read and post-effect faults, including Close loss.
func (ops *fakeFDPathOps) readMountProcTask(_ context.Context, fd int) (int, uint64, error) {
	if err := ops.fault("resolver-stat"); err != nil {
		return 0, 0, err
	}
	if ops.roles[fd] != "proc" {
		return 0, 0, ErrUnsafeIdentity
	}
	tid, start := ops.tid, ops.start
	if ops.wrongTask {
		tid++
	}
	if ops.changedTask && ops.counts["resolver-stat"] > 1 {
		start++
	}
	return tid, start, nil
}

// openMountProcFDs models the fixed no-follow fd directory within original procfs.
func (ops *fakeFDPathOps) openMountProcFDs(task int) (int, error) {
	if err := ops.fault("resolver-open"); err != nil {
		return -1, err
	}
	if ops.roles[task] != "proc" {
		return -1, ErrUnsafeIdentity
	}
	magic := int64(borrowedProcFSMagic)
	if ops.badFDProc {
		magic++
	}
	fd := ops.directory(FileInfo{Mode: 0040500, Dev: 3, Ino: 902}, "resolver-directory", magic)
	ops.mountIDs[fd] = 9010
	return fd, nil
}

// openMountProcFD resolves exactly the independently held duplicate from the
// original synthetic task file table and gives each temporary open one Close.
func (ops *fakeFDPathOps) openMountProcFD(directory, source int) (int, error) {
	if err := ops.fault("resolver-link"); err != nil {
		return -1, err
	}
	if ops.roles[directory] != "resolver-directory" {
		return -1, ErrUnsafeIdentity
	}
	fd, err := ops.fakeBorrowedMountOps.Dup(source)
	if err == nil {
		ops.roles[fd] = "resolver-link"
	}
	return fd, err
}

// changeMountCWD models only the private helper's cwd and allows an uncertain
// syscall to mutate first and then report failure, requiring unconditional restore.
func (ops *fakeFDPathOps) changeMountCWD(fd int) error {
	if !(ops.restoreNoop && ops.roles[fd] != "proc") {
		ops.cwd = ops.fdStats[fd]
	}
	name := "resolver-enter"
	if ops.roles[fd] != "proc" {
		name = "resolver-restore"
	}
	return ops.fault(name)
}

// Close records whether any resolver-owned reference was consumed before the
// mandatory restoration attempt, while preserving the original close fault seam.
func (ops *fakeFDPathOps) Close(fd int) error {
	role := ops.roles[fd]
	if ops.counts["resolver-enter"] > 0 && ops.counts["resolver-restore"] == 0 && (role == "resolver-directory" || role == "source-dup" || role == "target-dup") {
		ops.closeBeforeRestore = true
	}
	return ops.fakeBorrowedMountOps.Close(fd)
}

// TestBorrowedFDPathsExactActionAndRestore exercises the actual session and
// resolver end to end with original proc retained and absolute proc forbidden.
func TestBorrowedFDPathsExactActionAndRestore(t *testing.T) {
	base, namespace := newFakeBorrowedMountOps()
	ops := &fakeFDPathOps{fakeBorrowedMountOps: base, start: 1234}
	originalRoot, originalCWD := ops.root, ops.cwd
	locker := &fakeThreadLocker{}
	calls := 0
	var retained *BorrowedMountSession
	err := runBorrowedMountNamespaceSession(context.Background(), ops, locker, namespace, MountNamespaceIdentity{2, 987}, func(ctx context.Context, session *BorrowedMountSession) error {
		retained = session
		a := ops.directory(FileInfo{Mode: 0040700, Dev: 8, Ino: 801}, "source", 0xef53)
		b := ops.directory(FileInfo{Mode: 0040700, Dev: 8, Ino: 802}, "target", 0xef53)
		defer ops.Close(a)
		defer ops.Close(b)
		if err := session.WithProcFDPaths(ctx, []int{a, b}, func(paths []string) error {
			calls++
			if !session.fdPathsActive || !session.helper.fsPrivate || ops.cwd != ops.fdStats[session.procFD] || ops.root != session.rootIdentity.FileInfo {
				t.Fatal("resolver escaped private original task cwd")
			}
			if len(paths) != 2 || paths[0] == paths[1] || paths[0] == fmt.Sprintf("fd/%d", a) || paths[1] == fmt.Sprintf("fd/%d", b) {
				t.Fatalf("names do not use private original duplicates: %v", paths)
			}
			for _, p := range paths {
				var fd int
				if _, err := fmt.Sscanf(p, "fd/%d", &fd); err != nil || ops.fdStats[fd].Dev != 8 {
					t.Fatalf("unbound relative path %q", p)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if session.fdPathsActive || ops.cwd != session.rootIdentity.FileInfo {
			t.Fatal("caller resumed before cwd restoration")
		}
		if _, err := session.ReadMountInfo(ctx); err != nil {
			return err
		}
		return nil
	})
	if err != nil || calls != 1 || ops.root != originalRoot || ops.cwd != originalCWD {
		t.Fatalf("result %v calls%d root%+v cwd%+v", err, calls, ops.root, ops.cwd)
	}
	if ops.closeBeforeRestore {
		t.Fatal("owned references closed before cwd restore")
	}
	if locker.unlocks != 0 {
		t.Fatal("private filesystem thread returned to pool")
	}
	if retained.WithProcFDPaths(context.Background(), []int{4}, func([]string) error { return nil }) == nil {
		t.Fatal("expired resolver reused")
	}
	for fd, role := range ops.roles {
		_, stillOpen := ops.fdStats[fd]
		if role != "caller" && stillOpen {
			t.Fatalf("owned descriptor %d %s remained open", fd, role)
		}
	}
}

// TestBorrowedFDPathsUncertaintyIsSticky proves every pre/post effect observation,
// callback and descriptor failure prevents a second effect even if swallowed.
func TestBorrowedFDPathsUncertaintyIsSticky(t *testing.T) {
	cases := []string{"initial-namespace-close", "initial-root-close", "initial-cwd-close", "stat-before-close", "wrong-task", "fd-open", "fd-magic", "dup", "link-open", "link-close", "enter-uncertain", "callback-error", "callback-panic", "reenter-observe", "reenter-resolver", "late-stat-close", "changed-start", "changed-original", "changed-duplicate", "late-restore", "restore-noop", "changed-root", "changed-cwd", "post-cwd-close", "private-duplicate-close", "resolver-directory-close", "cancel-action"}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			base, namespace := newFakeBorrowedMountOps()
			ops := &fakeFDPathOps{fakeBorrowedMountOps: base, start: 1234}
			locker := &fakeThreadLocker{}
			fault := errors.New("original fault " + name)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			err := runBorrowedMountNamespaceSession(ctx, ops, locker, namespace, MountNamespaceIdentity{2, 987}, func(ctx context.Context, session *BorrowedMountSession) error {
				a := ops.directory(FileInfo{Mode: 0040700, Dev: 8, Ino: 801}, "source", 0xef53)
				defer ops.Close(a)
				switch name {
				case "initial-namespace-close":
					ops.faults[fmt.Sprintf("close-ns-readback:%d", ops.counts["close-ns-readback"]+1)] = fault
				case "initial-root-close":
					ops.faults[fmt.Sprintf("close-root:%d", ops.counts["close-root"]+1)] = fault
				case "initial-cwd-close":
					ops.faults[fmt.Sprintf("close-cwd:%d", ops.counts["close-cwd"]+1)] = fault
				case "stat-before-close":
					ops.faults["resolver-stat:1"] = fault
				case "wrong-task":
					ops.wrongTask = true
				case "fd-open":
					ops.faults["resolver-open"] = fault
				case "fd-magic":
					ops.badFDProc = true
				case "dup":
					ops.faults[fmt.Sprintf("dup:%d", ops.counts["dup"]+1)] = fault
				case "link-open":
					ops.faults["resolver-link"] = fault
				case "link-close":
					ops.faults["close-resolver-link"] = fault
				case "enter-uncertain":
					ops.faults["resolver-enter"] = fault
				case "late-stat-close":
					ops.faults["resolver-stat:2"] = fault
				case "changed-start":
					ops.changedTask = true
				case "late-restore":
					ops.faults["resolver-restore"] = fault
				case "restore-noop":
					ops.restoreNoop = true
				case "private-duplicate-close":
					ops.faults["close-source-dup"] = fault
				case "resolver-directory-close":
					ops.faults["close-resolver-directory"] = fault
				}
				first := session.WithProcFDPaths(ctx, []int{a}, func(paths []string) error {
					calls++
					switch name {
					case "callback-error":
						return fault
					case "callback-panic":
						panic(fault)
					case "reenter-observe":
						_, _ = session.Observe(ctx)
					case "reenter-resolver":
						_ = session.WithProcFDPaths(ctx, []int{a}, func([]string) error { t.Fatal("nested effect"); return nil })
					case "changed-original":
						id := ops.fdStats[a]
						id.Ino++
						ops.fdStats[a] = id
					case "changed-duplicate":
						var fd int
						fmt.Sscanf(paths[0], "fd/%d", &fd)
						id := ops.fdStats[fd]
						id.Ino++
						ops.fdStats[fd] = id
					case "changed-root":
						ops.root.Ino++
					case "changed-cwd":
						ops.cwd.Ino++
					case "post-cwd-close":
						ops.faults[fmt.Sprintf("close-cwd:%d", ops.counts["close-cwd"]+1)] = fault
					case "cancel-action":
						cancel()
					}
					return nil
				})
				if first == nil {
					t.Fatal("unknown resolver returned success")
				}
				if strings.HasPrefix(name, "initial-") && (calls != 0 || !errors.Is(first, fault)) {
					t.Fatal("initial observation Close loss failed to block the effect")
				}
				if session.fdPathsErr == nil {
					t.Fatal("uncertainty not retained")
				}
				if session.fdPathsActive {
					t.Fatal("temporary cwd action remained active")
				}
				second := session.WithProcFDPaths(context.Background(), []int{a}, func([]string) error { t.Fatal("effect retried after uncertainty"); return nil })
				if second == nil {
					t.Fatal("second use accepted")
				}
				if _, err := session.ReadMountInfo(context.Background()); err == nil {
					t.Fatal("uncertain session emitted inventory")
				}
				return nil // The actual outer owner must still reject a swallowed inner error.
			})
			if err == nil {
				t.Fatal("outer session hid resolver uncertainty")
			}
			if ops.closeBeforeRestore {
				t.Fatal("owned references closed before restore attempt")
			}
			if calls > 1 || locker.unlocks != 0 {
				t.Fatalf("calls%d thread unlocks%d", calls, locker.unlocks)
			}
			for fd, role := range ops.roles {
				_, stillOpen := ops.fdStats[fd]
				if role != "caller" && stillOpen {
					t.Fatalf("descriptor %d %s not consumed", fd, role)
				}
			}
		})
	}
}

// TestBorrowedFDPathsRejectsInvalidAndSharedContext checks misuse before an
// effect without manufacturing a namespace capability or a private fs_struct.
func TestBorrowedFDPathsRejectsInvalidAndSharedContext(t *testing.T) {
	for _, name := range []string{"nil-action", "empty", "duplicate", "stdio", "shared-fs", "wrong-thread"} {
		t.Run(name, func(t *testing.T) {
			base, namespace := newFakeBorrowedMountOps()
			ops := &fakeFDPathOps{fakeBorrowedMountOps: base, start: 1234}
			_ = runBorrowedMountNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, namespace, MountNamespaceIdentity{2, 987}, func(ctx context.Context, session *BorrowedMountSession) error {
				a := ops.directory(FileInfo{Mode: 0040700, Dev: 8, Ino: 801}, "source", 0xef53)
				defer ops.Close(a)
				fds := []int{a}
				action := func([]string) error { t.Fatal("invalid use performed effect"); return nil }
				switch name {
				case "nil-action":
					action = nil
				case "empty":
					fds = nil
				case "duplicate":
					fds = append(fds, a)
				case "stdio":
					fds = []int{0}
				case "shared-fs":
					session.helper.fsPrivate = false
				case "wrong-thread":
					ops.tid++
					defer func() { ops.tid-- }()
				}
				if err := session.WithProcFDPaths(ctx, fds, action); err == nil {
					t.Fatal("invalid use accepted")
				}
				return nil
			})
		})
	}
}

// TestBorrowedFDPathsRestoresBeforeClosing asserts ordering against the actual
// successful session call, not a second handcrafted cleanup implementation.
func TestBorrowedFDPathsRestoresBeforeClosing(t *testing.T) {
	base, ns := newFakeBorrowedMountOps()
	ops := &fakeFDPathOps{fakeBorrowedMountOps: base, start: 3}
	err := runBorrowedMountNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, ns, MountNamespaceIdentity{2, 987}, func(ctx context.Context, s *BorrowedMountSession) error {
		fd := ops.directory(FileInfo{Mode: 0040700, Dev: 8, Ino: 8}, "source", 0xef53)
		defer ops.Close(fd)
		original := s.rootIdentity.FileInfo
		if err := s.WithProcFDPaths(ctx, []int{fd}, func([]string) error { return nil }); err != nil {
			return err
		}
		if !reflect.DeepEqual(ops.cwd, original) || ops.counts["resolver-restore"] != 1 || ops.counts["close-source-dup"] != 1 || ops.counts["close-resolver-directory"] != 1 {
			t.Fatal("resolver did not restore and consume all temporary references")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
