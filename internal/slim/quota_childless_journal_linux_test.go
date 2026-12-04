//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// TestChildlessJournalTemporaryCloseBlocksNextPhase covers the last deferred
// writer Close after successful publication: durable bytes do not revive owner.
func TestChildlessJournalTemporaryCloseBlocksNextPhase(t *testing.T) {
	_, owner, anchor := childlessOwnerFixture(t)
	closeFn := owner.pin.ops.close
	fired := 0
	failure := errors.New("writer Close response lost")
	owner.pin.ops.close = func(file *os.File) error {
		err := closeFn(file)
		if strings.HasPrefix(filepath.Base(file.Name()), "temporary-") {
			fired++
			return errors.Join(err, failure)
		}
		return err
	}
	if err := owner.stopChild(context.Background()); !errors.Is(err, failure) || fired != 1 || anchor.reaps != 1 || len(owner.journal.records) != 2 {
		t.Fatal("post-publication Close ignored", fired, err)
	}
	owner.pin.ops.close = closeFn
	if err := owner.journal.append(context.Background(), "overlay-created", struct{}{}); err == nil {
		t.Fatal("writer unknown revived")
	}
	if err := owner.stopChild(context.Background()); err == nil || anchor.reaps != 1 {
		t.Fatal("writer unknown repeated child wait")
	}
}

// TestChildlessJournalOriginalReadUncertaintyIsPermanent rejects FIFO, truncate,
// named-root replacement and temporary read Close uncertainty before another phase.
func TestChildlessJournalOriginalReadUncertaintyIsPermanent(t *testing.T) {
	for _, fault := range []string{"fifo", "truncate", "root-replaced", "read-close"} {
		t.Run(fault, func(t *testing.T) {
			f, owner, _ := childlessOwnerFixture(t)
			path := filepath.Join(f.root, quotaChildlessDirectory, quotaChildlessRecordName(0))
			closeFn := owner.pin.ops.close
			switch fault {
			case "fifo":
				original, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer original.Close()
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "truncate":
				if err := os.Truncate(path, 0); err != nil {
					t.Fatal(err)
				}
			case "root-replaced":
				root := filepath.Join(f.root, quotaChildlessDirectory)
				if err := os.Rename(root, filepath.Join(f.scratch, "old-owner")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
			case "read-close":
				owner.pin.ops.close = func(file *os.File) error {
					err := closeFn(file)
					if file.Name() == "childless-owner-record" {
						return errors.Join(err, errors.New("read FD close unknown"))
					}
					return err
				}
			}
			if err := owner.journal.verify(context.Background()); err == nil || owner.journal.uncertain == nil {
				t.Fatal("journal uncertainty accepted")
			}
			owner.pin.ops.close = closeFn
			if err := owner.journal.append(context.Background(), "child-closed", struct{}{}); err == nil {
				t.Fatal("uncertain journal advanced")
			}
		})
	}
}

// TestChildlessJournalRealReopenCannotAdoptOwner closes actual controller FDs,
// opens the same surviving pin read-only and proves no birth/borrow can resume.
func TestChildlessJournalRealReopenCannotAdoptOwner(t *testing.T) {
	f, owner, _ := childlessOwnerFixture(t)
	if err := owner.close(); err != nil {
		t.Fatal(err)
	}
	pin, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, false, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.close()
	if !pin.reopened {
		t.Fatal("existing pin mistaken for fresh")
	}
	if err := pin.freeze(context.Background(), "reopened-delete"); err == nil {
		t.Fatal("reopened childless pin appended freeze")
	}
	if _, err := createQuotaChildlessJournal(context.Background(), pin); err == nil {
		t.Fatal("existing journal adopted")
	}
	called := false
	if err := pin.borrow(context.Background(), func(context.Context, *isolation.BorrowedMountSession) error { called = true; return nil }); err == nil || called {
		t.Fatal("reopened pin granted references")
	}
}
