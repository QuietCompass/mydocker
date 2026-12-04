//go:build linux && amd64

package storagequota

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestManagerLostLedgerCannotReuseReservations reproduces history loss before
// any data directory exists; neither explicit initialization nor reopen may reset IDs.
func TestManagerLostLedgerCannotReuseReservations(t *testing.T) {
	f := newManagerFixture(t)
	m := f.initialize()
	if _, err := m.Reserve(context.Background(), f.intent("old", WorkspaceData)); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	ownerPath := filepath.Join(f.path, ownerMarkerName)
	owner, err := os.ReadFile(ownerPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.path, journalName)); err != nil {
		t.Fatal(err)
	}
	for _, initialize := range []bool{false, true} {
		if got, err := f.open(initialize); !errors.Is(err, ErrUnknown) || got != nil {
			t.Fatalf("lost history created authority: manager=%v error=%v", got, err)
		}
	}
	retained, err := os.ReadFile(ownerPath)
	if err != nil || !bytes.Equal(retained, owner) {
		t.Fatal("lost-history failure changed original owner marker", err)
	}
	if _, err := os.Stat(filepath.Join(f.path, journalName)); !os.IsNotExist(err) {
		t.Fatal("lost ledger recreated", err)
	}
	if f.countKernel(0x80000702) != 0 || f.countKernel(0x80000802) != 0 {
		t.Fatal("lost history queried or modified project records")
	}
}

// TestManagerReopenRequiresOriginalBootAndUniqueMount rejects a new instance's
// changed epoch before promoting a complete successor or accessing any quota ID.
func TestManagerReopenRequiresOriginalBootAndUniqueMount(t *testing.T) {
	for _, kind := range []string{"device", "mount", "unique-mount", "boot"} {
		t.Run(kind, func(t *testing.T) {
			f := newManagerFixture(t)
			m := f.initialize()
			first, err := m.Reserve(context.Background(), f.intent("first", WorkspaceData))
			if err != nil {
				t.Fatal(err)
			}
			m.files.rename = func(*os.File, bool) error { return unix.EIO }
			pending := f.intent("pending", AttemptUpperWork)
			if _, err := m.Reserve(context.Background(), pending); !errors.Is(err, ErrReopenRequired) {
				t.Fatal(err)
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			before := make(map[string][]byte)
			for _, name := range []string{ownerMarkerName, journalName, nextJournalName} {
				before[name], err = os.ReadFile(filepath.Join(f.path, name))
				if err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "device":
				f.readAdjust = func(id *directoryIdentity) { id.Device++ }
			case "mount":
				f.readAdjust = func(id *directoryIdentity) { id.MountID++ }
			case "unique-mount":
				f.epochAdjust = func(epoch *quotaMountEpoch) { epoch.UniqueMountID++ }
			case "boot":
				f.epochAdjust = func(epoch *quotaMountEpoch) { epoch.BootID = "12345678-abcd-1234-abcd-123456789abc" }
			}
			if got, err := f.open(false); !errors.Is(err, ErrConflict) || got != nil {
				t.Fatalf("adopted changed epoch: %v %v", got, err)
			}
			for name, want := range before {
				got, err := os.ReadFile(filepath.Join(f.path, name))
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("changed epoch mutated %s: %v", name, err)
				}
			}
			if f.countKernel(0x80000702) != 0 || f.countKernel(0x80000802) != 0 {
				t.Fatal("changed epoch accessed project quota")
			}
			f.readAdjust, f.epochAdjust = nil, nil
			m, err = f.open(false)
			if err != nil {
				t.Fatal(err)
			}
			original, err := m.Reserve(context.Background(), f.intent("first", WorkspaceData))
			if err != nil || original != first {
				t.Fatalf("original epoch lost first reservation: %+v %v", original, err)
			}
			replay, err := m.Reserve(context.Background(), pending)
			if err != nil || replay.ProjectID != first.ProjectID+1 {
				t.Fatalf("original epoch lost pending reservation: %+v %v", replay, err)
			}
		})
	}
}

// TestManagerInitialMarkerFaultsRetainUncertainAuthority checks immutable owner
// write/sync failures and recoverable complete initial intent without reinitializing.
func TestManagerInitialMarkerFaultsRetainUncertainAuthority(t *testing.T) {
	for _, fault := range []string{"owner-partial", "owner-root-sync", "initial-rename"} {
		t.Run(fault, func(t *testing.T) {
			f := newManagerFixture(t)
			base := nativeJournalIO()
			fired := false
			f.files.write = func(file *os.File, payload []byte) (int, error) {
				if !fired && fault == "owner-partial" && file.Name() == ownerMarkerName {
					fired = true
					n, err := base.write(file, payload[:len(payload)/2])
					return n, errors.Join(err, unix.EIO)
				}
				return base.write(file, payload)
			}
			f.files.sync = func(file *os.File) error {
				if !fired && fault == "owner-root-sync" && file.Name() == f.path {
					fired = true
					return unix.EIO
				}
				return base.sync(file)
			}
			f.files.rename = func(root *os.File, initial bool) error {
				if !fired && fault == "initial-rename" && initial {
					fired = true
					return unix.EIO
				}
				return base.rename(root, initial)
			}
			if m, err := f.open(true); !errors.Is(err, unix.EIO) || m != nil || !fired {
				t.Fatalf("initial fault not surfaced: %v %v fired=%v", m, err, fired)
			}
			owner, err := os.ReadFile(filepath.Join(f.path, ownerMarkerName))
			if err != nil || len(owner) == 0 {
				t.Fatal("uncertain owner was removed", err)
			}
			f.files = base
			m, err := f.open(true)
			if fault == "initial-rename" {
				if err != nil {
					t.Fatal("complete original initial intent failed recovery", err)
				}
				r, err := m.Reserve(context.Background(), f.intent("recovered", WorkspaceData))
				if err != nil || r.ProjectID != f.config.FirstProjectID {
					t.Fatal("initial intent did not preserve range", err)
				}
			} else if !errors.Is(err, ErrUnknown) || m != nil {
				t.Fatalf("marker-only state guessed to be fresh: %v %v", m, err)
			}
			retained, err := os.ReadFile(filepath.Join(f.path, ownerMarkerName))
			if err != nil || !bytes.Equal(owner, retained) {
				t.Fatal("recovery replaced original owner", err)
			}
		})
	}
}

// TestManagerMissingMarkerOrOrphanedHistoryRefusesRecovery checks independent
// ownership and refuses to treat a noninitial orphan successor as fresh state.
func TestManagerMissingMarkerOrOrphanedHistoryRefusesRecovery(t *testing.T) {
	for _, kind := range []string{"missing-marker", "orphan-noninitial", "live-marker-loss", "live-unique-mount"} {
		t.Run(kind, func(t *testing.T) {
			f := newManagerFixture(t)
			m := f.initialize()
			r, err := m.Reserve(context.Background(), f.intent("old", WorkspaceData))
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(kind, "live-") {
				if kind == "live-marker-loss" {
					if err := os.Remove(filepath.Join(f.path, ownerMarkerName)); err != nil {
						t.Fatal(err)
					}
				} else {
					f.epochAdjust = func(epoch *quotaMountEpoch) { epoch.UniqueMountID++ }
				}
				if got, err := m.PrepareLimits(context.Background(), r); !errors.Is(err, ErrUnknown) || got != (LimitObservation{}) {
					t.Fatalf("live authority change accepted: %+v %v", got, err)
				}
			} else {
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
				if kind == "missing-marker" {
					err = os.Remove(filepath.Join(f.path, ownerMarkerName))
				} else {
					err = os.Rename(filepath.Join(f.path, journalName), filepath.Join(f.path, nextJournalName))
				}
				if err != nil {
					t.Fatal(err)
				}
				if got, err := f.open(true); !errors.Is(err, ErrUnknown) || got != nil {
					t.Fatalf("missing authority accepted: %v %v", got, err)
				}
			}
			if f.countKernel(0x80000702) != 0 || f.countKernel(0x80000802) != 0 {
				t.Fatal("unverified authority accessed project quota")
			}
		})
	}
}

// TestJournalOpenedErrorsRemainUnknown preserves ENOENT/EIO diagnostics without
// allowing an already-opened file's failure to masquerade as an absent new slot.
func TestJournalOpenedErrorsRemainUnknown(t *testing.T) {
	for _, fault := range []string{"close-enoent", "close-eio", "named-enoent"} {
		t.Run(fault, func(t *testing.T) {
			f := newManagerFixture(t)
			m := f.initialize()
			ops := nativeJournalIO()
			want := error(unix.ENOENT)
			if fault == "close-eio" {
				want = unix.EIO
			}
			if strings.HasPrefix(fault, "close-") {
				ops.close = func(file *os.File) error { return errors.Join(file.Close(), want) }
			} else {
				ops.sync = func(file *os.File) error {
					if file.Name() == journalName {
						return os.Remove(filepath.Join(f.path, journalName))
					}
					return file.Sync()
				}
			}
			got, err := readJournal(m.root, journalName, ops, fault == "named-enoent")
			if !errors.Is(err, ErrUnknown) || !errors.Is(err, want) || journalAbsent(err) || got.Checksum != "" {
				t.Fatalf("opened failure became absence or lost errno: %+v %v", got, err)
			}
		})
	}
}

// TestManagerPartialKernelLimitsNeverOverwriteMixedState verifies an uncertain
// SET cannot authorize overwriting a project whose two limits no longer match.
func TestManagerPartialKernelLimitsNeverOverwriteMixedState(t *testing.T) {
	f := newManagerFixture(t)
	m := f.initialize()
	r, err := m.Reserve(context.Background(), f.intent("mixed", AttemptUpperWork))
	if err != nil {
		t.Fatal(err)
	}
	base := m.abi.quota
	fired := false
	m.abi.quota = func(fd int, command, id uint32, payload []byte) (uintptr, error) {
		if !fired && command == 0x80000802 {
			fired = true
			if _, err := base(fd, command, id, payload); err != nil {
				return 0, err
			}
			record := f.records[id]
			binary.LittleEndian.PutUint64(record[24:32], 0)
			f.records[id] = record
			return 0, unix.EIO
		}
		return base(fd, command, id, payload)
	}
	if got, err := m.PrepareLimits(context.Background(), r); !errors.Is(err, unix.EIO) || got != (LimitObservation{}) {
		t.Fatalf("partial SET not reported: %+v %v", got, err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err = f.open(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareLimits(context.Background(), r); err == nil || f.countKernel(0x80000802) != 1 {
		t.Fatalf("mixed limits repaired on reopen: %v", err)
	}
	entries, err := m.List(context.Background())
	if err != nil || entries[0].State != AllocationReserved {
		t.Fatal("failed readback published limits-prepared", err)
	}
}

// TestJournalRejectsResignedIllegalSuccessors verifies that a valid checksum and
// individually valid graph cannot replace original intent or skip linked history.
func TestJournalRejectsResignedIllegalSuccessors(t *testing.T) {
	for _, kind := range []string{"wrong-parent", "changed-prior", "two-appends"} {
		t.Run(kind, func(t *testing.T) {
			f := newManagerFixture(t)
			m := f.initialize()
			if _, err := m.Reserve(context.Background(), f.intent("first", WorkspaceData)); err != nil {
				t.Fatal(err)
			}
			next := m.journal
			next.Allocations = append(append([]Allocation{}, next.Allocations...), Allocation{ProjectID: uint32(next.NextProjectID), Intent: f.intent("second", WorkspaceData), State: AllocationReserved})
			next.NextProjectID++
			next.Revision++
			next.ParentChecksum = m.journal.Checksum
			switch kind {
			case "wrong-parent":
				next.ParentChecksum = strings.Repeat("cd", 32)
			case "changed-prior":
				next.Allocations[0].Intent.Policy.Inodes++
			case "two-appends":
				next.Allocations = append(next.Allocations, Allocation{ProjectID: uint32(next.NextProjectID), Intent: f.intent("third", WorkspaceData), State: AllocationReserved})
				next.NextProjectID++
				next.Revision++
			}
			sealed, err := sealJournal(next)
			if err != nil {
				t.Fatal("invalid counterexample", err)
			}
			if err := writeNextJournal(m.root, sealed, m.files); err != nil {
				t.Fatal(err)
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			if got, err := f.open(false); !errors.Is(err, ErrUnknown) || got != nil {
				t.Fatalf("illegal successor adopted: %v %v", got, err)
			}
		})
	}
}

// TestJournalCompleteWireRequired checks omitted/null/alias/duplicate epoch fields
// against a correctly checksummed document so typed zero values cannot hide omissions.
func TestJournalCompleteWireRequired(t *testing.T) {
	for _, kind := range []string{"omitted-generation", "null-generation", "omitted-epoch", "null-epoch", "alias-epoch", "duplicate-epoch", "unknown-field"} {
		t.Run(kind, func(t *testing.T) {
			f := newManagerFixture(t)
			f.readAdjust = func(id *directoryIdentity) { id.Generation = 0 }
			m := f.initialize()
			payload, err := json.Marshal(m.journal)
			if err != nil {
				t.Fatal(err)
			}
			wire := string(payload) + "\n"
			epoch, err := json.Marshal(m.epoch)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "omitted-generation":
				wire = strings.Replace(wire, `,"generation":0`, "", 1)
			case "null-generation":
				wire = strings.Replace(wire, `"generation":0`, `"generation":null`, 1)
			case "omitted-epoch":
				wire = strings.Replace(wire, `"epoch":`+string(epoch)+",", "", 1)
			case "null-epoch":
				wire = strings.Replace(wire, `"epoch":`+string(epoch), `"epoch":null`, 1)
			case "alias-epoch":
				wire = strings.Replace(wire, `"epoch":`, `"Epoch":`, 1)
			case "duplicate-epoch":
				wire = strings.Replace(wire, `"epoch":`, `"epoch":`+string(epoch)+`,"epoch":`, 1)
			case "unknown-field":
				wire = strings.Replace(wire, `"revision":`, `"unexpected":true,"revision":`, 1)
			}
			if wire == string(payload)+"\n" {
				t.Fatal("counterexample did not change wire")
			}
			if err := os.WriteFile(filepath.Join(f.path, journalName), []byte(wire), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readJournal(m.root, journalName, m.files, false); !errors.Is(err, ErrUnknown) {
				t.Fatalf("incomplete/ambiguous wire accepted: %v", err)
			}
		})
	}
}
