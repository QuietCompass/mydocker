package isolation

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// TestBorrowedNetworkSessionRestoresAndDisposes proves borrowed descriptors
// remain caller-owned while the private duplicate and original helper FD close.
func TestBorrowedNetworkSessionRestoresAndDisposes(t *testing.T) {
	ops := newFakeOps()
	original := ops.currentNS[NamespaceNetwork]
	fd := ops.allocateNamespaceFD(NamespaceNetwork, 987)
	locker := &fakeThreadLocker{}
	called := false
	err := runBorrowedNetworkNamespaceSession(context.Background(), ops, locker, fd, func(context.Context) error {
		called = true
		if ops.currentNS[NamespaceNetwork] != 987 || !locker.locked {
			t.Error("action did not run in target on a locked helper")
		}
		return nil
	})
	if err != nil || !called || ops.currentNS[NamespaceNetwork] != original || locker.locks != 1 || locker.unlocks != 0 {
		t.Fatalf("session = %v; action=%t namespace=%d locker=%+v", err, called, ops.currentNS[NamespaceNetwork], locker)
	}
	if len(ops.fdStats) != 5 || ops.fdStats[fd].Ino != 987 {
		t.Fatalf("private descriptors leaked or caller fd closed: %+v", ops.fdStats)
	}
}

// TestBorrowedNetworkSessionRejectsUnsafeDescriptors verifies type/nsfs and
// positive device/inode evidence before any entry or caller action.
func TestBorrowedNetworkSessionRejectsUnsafeDescriptors(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fakeOps, int)
	}{
		{"wrong filesystem", func(ops *fakeOps, fd int) { ops.fdFS[fd] = FileSystemInfo{Type: 1} }},
		{"wrong type", func(ops *fakeOps, fd int) { ops.fdLinks[fd] = "mnt:[987]" }},
		{"zero device", func(ops *fakeOps, fd int) { stat := ops.fdStats[fd]; stat.Dev = 0; ops.fdStats[fd] = stat }},
		{"zero inode", func(ops *fakeOps, fd int) { stat := ops.fdStats[fd]; stat.Ino = 0; ops.fdStats[fd] = stat }},
		{"original namespace", func(ops *fakeOps, fd int) {
			stat := ops.fdStats[fd]
			stat.Ino = ops.currentNS[NamespaceNetwork]
			ops.fdStats[fd] = stat
			ops.fdLinks[fd] = fmt.Sprintf("net:[%d]", stat.Ino)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ops := newFakeOps()
			fd := ops.allocateNamespaceFD(NamespaceNetwork, 987)
			test.mutate(ops, fd)
			called := false
			err := runBorrowedNetworkNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, fd, func(context.Context) error { called = true; return nil })
			if err == nil || called || len(ops.mutations) != 0 {
				t.Fatalf("unsafe descriptor = %v; action=%t mutations=%v", err, called, ops.mutations)
			}
		})
	}
}

// TestBorrowedNetworkSessionRejectsReplacement verifies the duplicate is
// compared before entry and borrowed/current descriptors again after action.
func TestBorrowedNetworkSessionRejectsReplacement(t *testing.T) {
	t.Run("duplicate before entry", func(t *testing.T) {
		ops := &replacedBorrowedOps{fakeOps: newFakeOps()}
		fd := ops.allocateNamespaceFD(NamespaceNetwork, 987)
		err := runBorrowedNetworkNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, fd, func(context.Context) error { t.Error("unsafe action"); return nil })
		if !errors.Is(err, ErrUnsafeIdentity) || len(ops.mutations) != 0 {
			t.Fatalf("replaced duplicate = %v, mutations=%v", err, ops.mutations)
		}
	})
	for _, replaceCurrent := range []bool{false, true} {
		t.Run(fmt.Sprintf("after action current=%t", replaceCurrent), func(t *testing.T) {
			ops := newFakeOps()
			original := ops.currentNS[NamespaceNetwork]
			fd := ops.allocateNamespaceFD(NamespaceNetwork, 987)
			locker := &fakeThreadLocker{}
			err := runBorrowedNetworkNamespaceSession(context.Background(), ops, locker, fd, func(context.Context) error {
				if replaceCurrent {
					ops.currentNS[NamespaceNetwork] = 988
				} else {
					stat := ops.fdStats[fd]
					stat.Dev++
					ops.fdStats[fd] = stat
				}
				return nil
			})
			if !errors.Is(err, ErrUnsafeIdentity) || ops.currentNS[NamespaceNetwork] != original || locker.unlocks != 0 {
				t.Fatalf("replacement = %v namespace=%d locker=%+v", err, ops.currentNS[NamespaceNetwork], locker)
			}
		})
	}
}

// replacedBorrowedOps models descriptor-number replacement at Dup without
// exposing any real namespace syscall to this fault test.
type replacedBorrowedOps struct{ *fakeOps }

// Dup replaces only the returned descriptor's device to force pre-entry refusal.
func (ops *replacedBorrowedOps) Dup(fd int) (int, error) {
	duplicate, err := ops.fakeOps.Dup(fd)
	if err == nil {
		stat := ops.fdStats[duplicate]
		stat.Dev++
		ops.fdStats[duplicate] = stat
	}
	return duplicate, err
}

// TestBorrowedNetworkSessionRetainsFailures proves entry/action/restore/close
// failures and cancellation cannot release an unverified helper thread.
func TestBorrowedNetworkSessionRetainsFailures(t *testing.T) {
	t.Run("entry failure restores", func(t *testing.T) {
		ops := newFakeOps()
		fd := ops.allocateNamespaceFD(NamespaceNetwork, 987)
		entryErr := errors.New("entry failed")
		ops.setnsFailAt[1] = entryErr
		locker := &fakeThreadLocker{}
		err := runBorrowedNetworkNamespaceSession(context.Background(), ops, locker, fd, func(context.Context) error { t.Error("action after failed entry"); return nil })
		if !errors.Is(err, entryErr) || ops.setnsCalls != 2 || locker.unlocks != 0 {
			t.Fatalf("entry failure = %v calls=%d locker=%+v", err, ops.setnsCalls, locker)
		}
	})
	t.Run("action restore close all retained", func(t *testing.T) {
		ops := newFakeOps()
		fd := ops.allocateNamespaceFD(NamespaceNetwork, 987)
		actionErr, restoreErr, closeErr := errors.New("action failed"), errors.New("restore failed"), errors.New("duplicate close failed")
		ops.setnsFailAt[2] = restoreErr
		ops.fail[fmt.Sprintf("close:%d", ops.nextFD)] = closeErr
		locker := &fakeThreadLocker{}
		err := runBorrowedNetworkNamespaceSession(context.Background(), ops, locker, fd, func(context.Context) error { return actionErr })
		if !errors.Is(err, actionErr) || !errors.Is(err, restoreErr) || !errors.Is(err, closeErr) || locker.unlocks != 0 {
			t.Fatalf("aggregated failure = %v locker=%+v", err, locker)
		}
	})
	for _, cancelEarly := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel early=%t", cancelEarly), func(t *testing.T) {
			ops := newFakeOps()
			original := ops.currentNS[NamespaceNetwork]
			fd := ops.allocateNamespaceFD(NamespaceNetwork, 987)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if cancelEarly {
				cancel()
			}
			called := false
			err := runBorrowedNetworkNamespaceSession(ctx, ops, &fakeThreadLocker{}, fd, func(context.Context) error { called = true; cancel(); return nil })
			if !errors.Is(err, context.Canceled) || called == cancelEarly || ops.currentNS[NamespaceNetwork] != original {
				t.Fatalf("cancel = %v action=%t namespace=%d", err, called, ops.currentNS[NamespaceNetwork])
			}
			if cancelEarly && len(ops.calls) != 0 {
				t.Fatalf("cancelled session touched ops: %v", ops.calls)
			}
		})
	}
}
