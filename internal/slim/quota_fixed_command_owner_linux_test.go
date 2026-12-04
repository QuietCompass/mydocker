//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/mount"
	"mydocker/internal/snapshot"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixedOwnerTeardownFixture supplies already-closed process facts solely to
// isolate normal unmount/unpin fault paths. Durable journals and FD lifetimes are
// real ordinary files; this fixture does not exercise or grant live constructor admission.
func fixedOwnerTeardownFixture(t *testing.T) (*quotaPinFixture, *quotaFixedCommandOwner) {
	t.Helper()
	f := newQuotaPinFixture(t)
	_ = fixedQuotaRuntimeResource(t, f)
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
	journal, err := createQuotaFixedCommandJournal(context.Background(), pin)
	if err != nil {
		t.Fatal(err)
	}
	anchor := &fakeQuotaChildAnchor{identity: isolation.CommandAnchorIdentity{PID: 42, Start: 55}, exit: isolation.CommandAnchorExit{PID: 42, Code: 1, Status: 0}, released: true}
	child := &quotaFixedCommandProcess{anchor: anchor, pidfd: -1, started: true, frozen: true, stopped: true, diagnosticEOF: true}
	owner := &quotaFixedCommandOwner{pin: pin, journal: journal, child: child, group: group}
	pin.fixed = owner
	for _, phase := range []string{"birth", "overlay-created", "rootfs-prepared", "rootfs-ready", "command-started", "command-written", "cleanup-prepared", "admission-frozen", "process-closed"} {
		if err := journal.append(context.Background(), phase, struct{ Fixture string }{"pure-fixed-owner-facts"}); err != nil {
			t.Fatal(err)
		}
	}
	owner.cleanup.OperationID = "fixed-command-delete"
	if err := pin.freezeFixedOwned(context.Background(), owner, owner.cleanup.OperationID); err != nil {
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
	return f, owner
}

// TestFixedCommandTeardownUnknownStopsBeforeLaterEffects preserves each uncertain
// normal unmount, restore, pin close and publication without a second effect.
func TestFixedCommandTeardownUnknownStopsBeforeLaterEffects(t *testing.T) {
	for _, fault := range []string{"success", "reopened", "overlay-busy", "restore", "pin-close", "unmounted-record", "unpin-prepared-record", "unpin", "unpin-response", "host-drift", "bare-replaced", "bare-close", "released-record"} {
		t.Run(fault, func(t *testing.T) {
			f, owner := fixedOwnerTeardownFixture(t)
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
				if fault == "unmounted-record" && name == "record-09.json" || fault == "unpin-prepared-record" && name == "record-10.json" || fault == "released-record" && name == "record-11.json" {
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
				if err != nil || overlayCalls != 1 || unpinCalls != 1 || len(owner.journal.records) != 12 || f.mounted {
					t.Fatal(err, overlayCalls, unpinCalls)
				}
				return
			}
			if err == nil || len(owner.journal.records) == 12 {
				t.Fatal("unknown teardown released", err)
			}
			beforeOverlay, beforeUnpin := overlayCalls, unpinCalls
			if err := owner.teardown(context.Background()); err == nil || overlayCalls != beforeOverlay || unpinCalls != beforeUnpin {
				t.Fatal("unknown teardown retried")
			}
		})
	}
}

// TestFixedCommandPinPrincipalCannotBeReused tests concrete owner separation and
// read-only reopen before any effectful borrower callback can execute.
func TestFixedCommandPinPrincipalCannotBeReused(t *testing.T) {
	f, owner := fixedOwnerTeardownFixture(t)
	called := false
	callback := func(context.Context, *isolation.BorrowedMountSession) error { called = true; return nil }
	if err := owner.pin.borrow(context.Background(), callback); err == nil || called {
		t.Fatal("raw borrower bypassed fixed owner")
	}
	if err := owner.pin.borrowOwned(context.Background(), &quotaChildlessOwner{}, callback); err == nil || called {
		t.Fatal("childless borrower upgraded to live E owner")
	}
	if err := owner.pin.freeze(context.Background(), "foreign"); err == nil {
		t.Fatal("raw freeze bypassed fixed principal")
	}
	if _, err := createQuotaChildlessJournal(context.Background(), owner.pin); err == nil {
		t.Fatal("second owner adopted original pin")
	}
	if err := owner.close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, false, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.close()
	if err := reopened.borrow(context.Background(), callback); err == nil || called {
		t.Fatal("reopened borrowed fixed source")
	}
	if err := reopened.freeze(context.Background(), owner.cleanup.OperationID); err == nil {
		t.Fatal("reopened fixed history acquired freeze")
	}
	if _, err := createQuotaFixedCommandJournal(context.Background(), reopened); err == nil {
		t.Fatal("reopened fixed owner reconstructed")
	}
}

// TestFixedCommandJournalUnknownPermanentlyFences records makes publication and
// temporary Close failures sticky, including a subsequent call with no fault.
func TestFixedCommandJournalUnknownPermanentlyFences(t *testing.T) {
	for _, fault := range []string{"sync", "link-response", "read-close", "writer-close", "inventory-close", "journal-close"} {
		t.Run(fault, func(t *testing.T) {
			f := newQuotaPinFixture(t)
			pin := f.create()
			pin.ops.link = func(file, root *os.File, name string) error {
				if err := os.Link(file.Name(), fmt.Sprintf("/proc/self/fd/%d/%s", root.Fd(), name)); err != nil {
					return err
				}
				return os.Remove(file.Name())
			}
			journal, err := createQuotaFixedCommandJournal(context.Background(), pin)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.close()
			failure := errors.New("fixed journal response lost")
			hit := false
			originalSync, originalLink, originalClose := pin.ops.sync, pin.ops.link, pin.ops.close
			pin.ops.sync = func(file *os.File) error {
				if !hit && fault == "sync" {
					hit = true
					return failure
				}
				return originalSync(file)
			}
			pin.ops.link = func(file, root *os.File, name string) error {
				err := originalLink(file, root, name)
				if !hit && fault == "link-response" {
					hit = true
					return errors.Join(err, failure)
				}
				return err
			}
			closes := 0
			originalJournalRoot := journal.root
			pin.ops.close = func(file *os.File) error {
				err := originalClose(file)
				if file == originalJournalRoot {
					closes++
				}
				if !hit && (fault == "read-close" && file.Name() == "fixed-command-owner-record" || fault == "writer-close" && strings.HasPrefix(filepath.Base(file.Name()), "temporary-") || fault == "inventory-close" && file.Name() == "fixed-command-owner-inventory" || fault == "journal-close" && file == originalJournalRoot) {
					hit = true
					return errors.Join(err, failure)
				}
				return err
			}
			if fault == "journal-close" {
				if err := journal.close(); err == nil {
					t.Fatal("close uncertainty lost")
				}
			} else if err := journal.append(context.Background(), "birth", struct{ Fixture bool }{true}); err == nil {
				t.Fatal("publication uncertainty passed")
			}
			if !hit {
				t.Fatal("fixture missed actual operation")
			}
			pin.ops.sync = originalSync
			pin.ops.link = originalLink
			if err := journal.verify(context.Background()); err == nil {
				t.Fatal("unknown journal verified again")
			}
			if err := journal.append(context.Background(), "birth", nil); err == nil {
				t.Fatal("unknown journal acquired new effect")
			}
			if fault == "journal-close" {
				if err := journal.close(); err == nil || closes != 1 {
					t.Fatal("unknown root close retried")
				}
			}
		})
	}
}
