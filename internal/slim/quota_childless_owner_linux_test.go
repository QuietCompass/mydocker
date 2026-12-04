//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/mount"
	"mydocker/internal/snapshot"
)

// fakeQuotaChildAnchor models only the exact original direct-child wait/close
// protocol. Every process, mount and namespace syscall remains disabled.
type fakeQuotaChildAnchor struct {
	identity            isolation.CommandAnchorIdentity
	exit                isolation.CommandAnchorExit
	observeErr, reapErr error
	reaps               int
	released            bool
}

// Identity returns immutable fake kernel birth facts for the fixed child.
func (a *fakeQuotaChildAnchor) Identity() isolation.CommandAnchorIdentity { return a.identity }

// ObserveExit models one WNOWAIT terminal observation without consuming it.
func (a *fakeQuotaChildAnchor) ObserveExit(context.Context) (isolation.CommandAnchorExit, bool, error) {
	return a.exit, true, a.observeErr
}

// ReapAfter enforces predecessor verification before its single consuming effect.
func (a *fakeQuotaChildAnchor) ReapAfter(ctx context.Context, check func(isolation.CommandAnchorIdentity, isolation.CommandAnchorExit) error) error {
	if err := check(a.identity, a.exit); err != nil {
		return err
	}
	a.reaps++
	if a.reapErr != nil {
		return a.reapErr
	}
	a.released = true
	return nil
}

// Released reports only the modeled exact wait and Close result.
func (a *fakeQuotaChildAnchor) Released() bool { return a.released }

// childlessOwnerFixture joins real ordinary journal/pipe files with fake kernel
// pin/child/cgroup facts. Its fixture root never runs mount, fork, quota or setns.
func childlessOwnerFixture(t *testing.T) (*quotaPinFixture, *quotaChildlessOwner, *fakeQuotaChildAnchor) {
	t.Helper()
	f := newQuotaPinFixture(t)
	pin := f.create()
	groupPath := filepath.Join(f.scratch, "cgroup")
	if err := os.Mkdir(groupPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(groupPath, "cgroup.procs"), []byte("42\n"), 0600); err != nil {
		t.Fatal(err)
	}
	group, err := os.Open(groupPath)
	if err != nil {
		t.Fatal(err)
	}
	var raw unix.Stat_t
	if err := unix.Fstat(int(group.Fd()), &raw); err != nil {
		t.Fatal(err)
	}
	originalIdentity := pin.ops.identity
	pin.ops.identity = func(file *os.File) (quotaPinIdentity, error) {
		var s unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &s); err != nil {
			return quotaPinIdentity{}, err
		}
		if s.Ino == raw.Ino {
			return f.intent.Cgroup, nil
		}
		return originalIdentity(file)
	}
	openRoot := pin.ops.openRoot
	pin.ops.openRoot = func(path string) (*os.File, error) {
		if strings.HasPrefix(path, "/sys/fs/cgroup/") {
			return os.Open(groupPath)
		}
		return openRoot(path)
	}
	pin.ops.link = func(file, root *os.File, name string) error {
		if err := os.Link(file.Name(), fmt.Sprintf("/proc/self/fd/%d/%s", root.Fd(), name)); err != nil {
			return err
		}
		return os.Remove(file.Name())
	}
	anchor := &fakeQuotaChildAnchor{identity: isolation.CommandAnchorIdentity{SchemaVersion: 1, BootID: f.intent.Init.BootID, PID: f.intent.Init.PID, Start: f.intent.Init.StartTime}, exit: isolation.CommandAnchorExit{PID: f.intent.Init.PID, Code: 1, Status: 0}}
	child := &quotaChildlessProcess{anchor: anchor, pidfd: 99, process: &os.Process{Pid: 42}, ready: "QUOTA_PIN_CHILD_READY\n", close: func(file *os.File) error { return file.Close() }, releaseProcess: func(*os.Process) error { return nil }}
	readerDone := make(chan struct{})
	close(readerDone)
	child.readerDone = readerDone
	for _, slot := range []**os.File{&child.input, &child.output, &child.stderr} {
		file, err := os.CreateTemp(f.scratch, "owned-pipe-")
		if err != nil {
			t.Fatal(err)
		}
		*slot = file
		t.Cleanup(func() { _ = file.Close() })
	}
	owner, err := newQuotaChildlessOwner(context.Background(), pin, child, group)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(groupPath, "cgroup.procs"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.close() })
	owner.ops.mountinfo = func() ([]byte, error) {
		raw := fmt.Sprintf("10 1 0:77 / %s rw - ext4 /dev/pin rw\n", f.root)
		if f.mounted {
			raw += fmt.Sprintf("20 10 0:2 mnt:[777] %s rw,nosuid,nodev,noexec - nsfs nsfs rw\n", filepath.Join(f.root, quotaPinLeaf))
		}
		return []byte(raw), nil
	}
	owner.ops.unmount = func(path string, flags int) error {
		if path != filepath.Join(f.root, quotaPinLeaf) || flags != 0 {
			t.Fatal("unpin flags/path")
		}
		f.mounted = false
		return nil
	}
	owner.ops.unmountOverlay = func(context.Context, *isolation.BorrowedMountSession, snapshot.QuotaNamespaceExposure, snapshot.QuotaNamespaceCompletion) (mount.QuotaNamespaceUnmount, error) {
		return mount.QuotaNamespaceUnmount{PreparedSHA256: "prepared", CompleteSHA256: "complete", Before: "original", After: "bare"}, nil
	}
	return f, owner, anchor
}

// TestChildlessOwnerActualStopConsumesOriginals checks normal wait followed by
// each explicit FD closure and rejects every unknown without a second reap.
func TestChildlessOwnerActualStopConsumesOriginals(t *testing.T) {
	for _, fault := range []string{"success", "input-close", "observe", "signal-terminal", "reap", "output-close", "stderr-close", "process-close", "group-read"} {
		t.Run(fault, func(t *testing.T) {
			f, owner, anchor := childlessOwnerFixture(t)
			failure := errors.New("owned reference close unknown")
			input, output, stderr := owner.child.input, owner.child.output, owner.child.stderr
			closes := map[*os.File]int{}
			owner.child.close = func(file *os.File) error {
				closes[file]++
				err := file.Close()
				if fault == "input-close" && file == input || fault == "output-close" && file == output || fault == "stderr-close" && file == stderr {
					return errors.Join(err, failure)
				}
				return err
			}
			switch fault {
			case "observe":
				anchor.observeErr = failure
			case "signal-terminal":
				anchor.exit.Code = 3
				anchor.exit.Status = 11
			case "reap":
				anchor.reapErr = failure
			case "process-close":
				owner.child.releaseProcess = func(*os.Process) error { return failure }
			case "group-read":
				if err := os.WriteFile(filepath.Join(f.scratch, "cgroup", "cgroup.procs"), []byte("99\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := owner.stopChild(context.Background())
			if fault == "success" {
				if err != nil || len(owner.journal.records) != 2 || anchor.reaps != 1 || owner.child.process != nil || owner.child.output != nil || owner.child.stderr != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || len(owner.journal.records) != 1 || owner.uncertain == nil {
				t.Fatal("unknown child closed", err)
			}
			reaps := anchor.reaps
			if err := owner.stopChild(context.Background()); err == nil || anchor.reaps != reaps {
				t.Fatal("unknown child retried")
			}
			for _, count := range closes {
				if count != 1 {
					t.Fatal("repeated original FD close")
				}
			}
		})
	}
}

// prepareChildlessTeardownFixture reaches the fixed teardown phase with real
// durable ordinary records and synthetic completed mount facts, never native IO.
func prepareChildlessTeardownFixture(t *testing.T) (*quotaPinFixture, *quotaChildlessOwner) {
	t.Helper()
	f, owner, _ := childlessOwnerFixture(t)
	if err := owner.stopChild(context.Background()); err != nil {
		t.Fatal(err)
	}
	owner.complete = snapshot.QuotaNamespaceCompletion{Checksum: "complete"}
	owner.prepared = snapshot.QuotaNamespaceExposure{Checksum: "prepared"}
	if err := owner.journal.append(context.Background(), "overlay-created", struct{ Fixture string }{"ordinary-fake-mount"}); err != nil {
		t.Fatal(err)
	}
	owner.cleanup.OperationID = "childless-delete"
	if err := owner.pin.freezeOwned(context.Background(), owner, owner.cleanup.OperationID); err != nil {
		t.Fatal(err)
	}
	if err := owner.journal.append(context.Background(), "cleanup-prepared", owner.cleanup); err != nil {
		t.Fatal(err)
	}
	return f, owner
}

// TestChildlessTeardownUnknownStopsBeforeLaterEffects verifies ordinary unmount,
// restoration, pin FD closes, unpin, bare-leaf identity and journal response loss.
func TestChildlessTeardownUnknownStopsBeforeLaterEffects(t *testing.T) {
	for _, fault := range []string{"success", "reopened", "overlay-busy", "restore", "pin-close", "unmounted-record", "unpin-prepared-record", "unpin", "unpin-response", "host-drift", "bare-replaced", "bare-close", "released-record"} {
		t.Run(fault, func(t *testing.T) {
			f, owner := prepareChildlessTeardownFixture(t)
			failure := errors.New("teardown response unknown")
			overlayCalls, unpinCalls := 0, 0
			originalOverlay := owner.ops.unmountOverlay
			owner.ops.unmountOverlay = func(ctx context.Context, s *isolation.BorrowedMountSession, p snapshot.QuotaNamespaceExposure, c snapshot.QuotaNamespaceCompletion) (mount.QuotaNamespaceUnmount, error) {
				overlayCalls++
				if fault == "overlay-busy" {
					return mount.QuotaNamespaceUnmount{}, unix.EBUSY
				}
				return originalOverlay(ctx, s, p, c)
			}
			originalUnmount := owner.ops.unmount
			owner.ops.unmount = func(path string, flags int) error {
				unpinCalls++
				if fault == "unpin" {
					return unix.EBUSY
				}
				err := originalUnmount(path, flags)
				if fault == "unpin-response" {
					return errors.Join(err, failure)
				}
				return err
			}
			originalSession := owner.pin.ops.session
			owner.pin.ops.session = func(ctx context.Context, file *os.File, intent quotaNamespaceIntent, prepare bool, action func(context.Context, *isolation.BorrowedMountSession) error) error {
				err := originalSession(ctx, file, intent, prepare, action)
				if fault == "restore" {
					return errors.Join(err, failure)
				}
				return err
			}
			originalClose := owner.pin.ops.close
			owner.pin.ops.close = func(file *os.File) error {
				err := originalClose(file)
				if fault == "pin-close" && file.Name() == "quota-pin-"+quotaPinLeaf || fault == "bare-close" && !f.mounted && file.Name() == "quota-pin-"+quotaPinLeaf {
					return errors.Join(err, failure)
				}
				return err
			}
			originalLink := owner.pin.ops.link
			owner.pin.ops.link = func(file, root *os.File, name string) error {
				err := originalLink(file, root, name)
				if fault == "unmounted-record" && name == "record-04.json" || fault == "unpin-prepared-record" && name == "record-05.json" || fault == "released-record" && name == "record-06.json" {
					return errors.Join(err, failure)
				}
				return err
			}
			originalID := owner.pin.ops.identity
			owner.pin.ops.identity = func(file *os.File) (quotaPinIdentity, error) {
				id, err := originalID(file)
				if fault == "bare-replaced" && !f.mounted && file.Name() == "quota-pin-"+quotaPinLeaf {
					id.Inode++
				}
				return id, err
			}
			originalRaw := owner.ops.mountinfo
			reads := 0
			owner.ops.mountinfo = func() ([]byte, error) {
				reads++
				raw, err := originalRaw()
				if fault == "host-drift" && reads == 2 {
					raw = append(raw, []byte("99 10 0:99 / /foreign rw - tmpfs none rw\n")...)
				}
				return raw, err
			}
			if fault == "reopened" {
				owner.pin.reopened = true
			}
			err := owner.teardown(context.Background())
			if fault == "success" {
				if err != nil || overlayCalls != 1 || unpinCalls != 1 || len(owner.journal.records) != 7 || f.mounted {
					t.Fatal(err, overlayCalls, unpinCalls)
				}
				return
			}
			if err == nil || len(owner.journal.records) == 7 {
				t.Fatal("unknown teardown released", err)
			}
			beforeOverlay, beforeUnpin := overlayCalls, unpinCalls
			if err := owner.teardown(context.Background()); err == nil || overlayCalls != beforeOverlay || unpinCalls != beforeUnpin {
				t.Fatal("unknown teardown retried")
			}
		})
	}
}

// TestChildlessPinOwnerCannotBeBypassed rejects the former raw borrow/freeze
// entry points after adoption and never upgrades a reopened pin into an owner.
func TestChildlessPinOwnerCannotBeBypassed(t *testing.T) {
	_, owner, _ := childlessOwnerFixture(t)
	called := false
	if err := owner.pin.borrow(context.Background(), func(context.Context, *isolation.BorrowedMountSession) error { called = true; return nil }); err == nil || called {
		t.Fatal("raw borrow bypassed owner")
	}
	if err := owner.pin.freeze(context.Background(), "foreign-freeze"); err == nil {
		t.Fatal("raw freeze bypassed owner")
	}
	owner.pin.reopened = true
	if _, err := createQuotaChildlessJournal(context.Background(), owner.pin); err == nil {
		t.Fatal("reopened pin retrofitted")
	}
}

// TestChildlessJournalCloseUncertaintyIsPermanent proves Close consumes its
// original FD once and no later verify or append can revive the instance.
func TestChildlessJournalCloseUncertaintyIsPermanent(t *testing.T) {
	_, owner, _ := childlessOwnerFixture(t)
	file := owner.journal.root
	calls := 0
	closeFn := owner.pin.ops.close
	owner.pin.ops.close = func(f *os.File) error {
		if f == file {
			calls++
			return errors.Join(closeFn(f), errors.New("unknown root close"))
		}
		return closeFn(f)
	}
	if owner.journal.close() == nil || owner.journal.close() == nil || calls != 1 {
		t.Fatal("root close uncertainty retried")
	}
	if err := owner.journal.verify(context.Background()); err == nil {
		t.Fatal("closed owner journal verified")
	}
}
