//go:build linux && amd64

package storagequota

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/operation"
)

// retirementTestProof models evidence already verified by the upper creator.
// These synthetic digests do not claim actual lifecycle cleanup or FD absence;
// quota usage and identities remain injected throughout ordinary tests.
func retirementTestProof(t *testing.T, reservation Reservation, binding DirectoryBinding, rollback bool) RetirementProof {
	t.Helper()
	proof := RetirementProof{SchemaVersion: 1, CleanupOperationID: "delete-" + reservation.Intent.OperationID, CleanupOperationType: operation.TypeDelete, CleanupTarget: reservation.Intent.Target, Directories: binding, ReferencesReleasedSHA256: strings.Repeat("34", 32), DirectoriesRemovedSHA256: strings.Repeat("56", 32)}
	var err error
	proof.CleanupFingerprint, err = operation.CanonicalRequestFingerprint(map[string]string{"delete": reservation.Intent.Target.ID})
	if err != nil {
		t.Fatal(err)
	}
	if rollback {
		proof.CleanupOperationID = reservation.Intent.OperationID
		proof.CleanupOperationType = operation.TypeCreate
		proof.CleanupFingerprint = reservation.Intent.RequestFingerprint
	}
	if err := proof.ValidateFor(reservation); err != nil {
		t.Fatal(err)
	}
	return proof
}

// retirementTestFixture reaches a real durable preparation stage through public
// manager methods; only Linux quota/identity calls and caller cleanup are fake.
func retirementTestFixture(t *testing.T, state AllocationState, scope Scope) (*managerFixture, *Manager, Reservation, RetirementProof) {
	t.Helper()
	if state == AllocationDirectoriesBound || state == AllocationDirectoriesPrepared {
		h := newDirectoryFixture(t, scope)
		if state == AllocationDirectoriesBound {
			h.failSet = 1
		}
		_, err := h.prepare()
		if (state == AllocationDirectoriesBound) != (err != nil) {
			t.Fatalf("reach directory stage: %v", err)
		}
		if h.m.journal.Allocations[0].State != state {
			t.Fatal("wrong original directory checkpoint")
		}
		// Model the trusted creator's subsequent removal/drain using injected
		// accounting; this is not an actual filesystem quota experiment.
		record := h.f.records[h.r.ProjectID]
		binary.LittleEndian.PutUint64(record[16:24], 0)
		binary.LittleEndian.PutUint64(record[40:48], 0)
		h.f.records[h.r.ProjectID] = record
		return h.f, h.m, h.r, retirementTestProof(t, h.r, h.binding, false)
	}
	f := newManagerFixture(t)
	m := f.initialize()
	r, err := m.Reserve(context.Background(), f.intent("retirement", scope))
	if err != nil {
		t.Fatal(err)
	}
	if state == AllocationLimitsPrepared {
		if _, err := m.PrepareLimits(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	return f, m, r, retirementTestProof(t, r, DirectoryBinding{}, state == AllocationReserved)
}

// retirementTestReopen preserves the original fake kernel while reopening the
// actual no-follow journal and filesystem-root flock after an interrupted call.
func retirementTestReopen(t *testing.T, f *managerFixture, m *Manager) *Manager {
	t.Helper()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := f.open(false)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

// TestRetirementAllStagesNeverRecycle verifies both scopes and all original
// stages, exact proof replay, retained tombstones, forward revisions and ID use.
func TestRetirementAllStagesNeverRecycle(t *testing.T) {
	for _, scope := range []Scope{WorkspaceData, AttemptUpperWork} {
		for _, state := range []AllocationState{AllocationReserved, AllocationLimitsPrepared, AllocationDirectoriesBound, AllocationDirectoriesPrepared} {
			t.Run(string(scope)+"/"+string(state), func(t *testing.T) {
				f, m, r, proof := retirementTestFixture(t, state, scope)
				revision, nextID := m.journal.Revision, m.journal.NextProjectID
				beforeSets := f.countKernel(0x80000802)
				base := m.abi.quota
				m.abi.quota = func(fd int, cmd, id uint32, payload []byte) (uintptr, error) {
					if cmd == 0x80000802 {
						head, err := readJournal(m.root, journalName, m.files, false)
						if err != nil || head.Allocations[0].State != AllocationRetiring || head.Allocations[0].Retirement.Proof != proof {
							t.Fatalf("clear before original durable retirement: %+v %v", head, err)
						}
						if !zeroBytes(payload[:64]) || binary.LittleEndian.Uint32(payload[64:68]) != 5 {
							t.Fatal("retirement changed more than exact limit fields")
						}
					}
					return base(fd, cmd, id, payload)
				}
				authority, err := m.Retire(context.Background(), r, proof)
				if err != nil || authority.Validate() != nil || authority.Reservation != r || authority.Retirement.FromState != state || authority.Retirement.Proof != proof {
					t.Fatalf("retirement authority: %+v %v", authority, err)
				}
				wantSets := beforeSets + 1
				if state == AllocationReserved {
					wantSets--
				}
				if m.journal.Revision != revision+2 || m.journal.NextProjectID != nextID || f.countKernel(0x80000802) != wantSets {
					t.Fatal("retirement skipped steps, recycled ID, or repeated SET")
				}
				m = retirementTestReopen(t, f, m)
				replay, err := m.Retire(context.Background(), r, proof)
				if err != nil || replay != authority || f.countKernel(0x80000802) != wantSets {
					t.Fatalf("retired replay: %+v %v", replay, err)
				}
				changed := proof
				changed.DirectoriesRemovedSHA256 = strings.Repeat("78", 32)
				if got, err := m.Retire(context.Background(), r, changed); !errors.Is(err, ErrConflict) || got != (RetirementAuthority{}) {
					t.Fatal("changed cleanup proof replaced tombstone")
				}
				original, err := m.Reserve(context.Background(), r.Intent)
				if err != nil || original != r {
					t.Fatal("original operation no longer retains consumed reservation")
				}
				if _, err := m.PrepareLimits(context.Background(), r); !errors.Is(err, ErrConflict) || f.countKernel(0x80000802) != wantSets {
					t.Fatal("retired reservation acquired preparation authority")
				}
				newR, err := m.Reserve(context.Background(), f.intent("next", scope))
				if err != nil || newR.ProjectID != r.ProjectID+1 {
					t.Fatal("retired ID was recycled")
				}
				items, err := m.List(context.Background())
				if err != nil || len(items) != 2 || items[0].State != AllocationRetired || items[0].Directories != proof.Directories {
					t.Fatal("retired original history disappeared")
				}
			})
		}
	}
}

// TestRetirementChargedUsageAndConsumedEntrypoints models open-unlinked bytes
// or inodes despite caller path-removal evidence; neither can bypass zero quota.
// All three preparation entry points refuse both consumed states before GET/SET.
func TestRetirementChargedUsageAndConsumedEntrypoints(t *testing.T) {
	for _, offset := range []int{16, 40} {
		t.Run(fmt.Sprint(offset), func(t *testing.T) {
			h := newDirectoryFixture(t, WorkspaceData)
			proof := retirementTestProof(t, h.r, DirectoryBinding{}, true)
			record := h.f.records[h.r.ProjectID]
			binary.LittleEndian.PutUint64(record[offset:offset+8], 1)
			h.f.records[h.r.ProjectID] = record
			sets := h.f.countKernel(0x80000802)
			if got, err := h.m.Retire(context.Background(), h.r, proof); err == nil || got != (RetirementAuthority{}) || h.f.countKernel(0x80000802) != sets || h.m.journal.Allocations[0].State != AllocationRetiring {
				t.Fatalf("live charges cleared: %+v %v", got, err)
			}
			for _, stage := range []AllocationState{AllocationRetiring, AllocationRetired} {
				reads := h.f.countKernel(0x80000702)
				if _, err := h.m.PrepareLimits(context.Background(), h.r); !errors.Is(err, ErrConflict) {
					t.Fatal("consumed limits accepted")
				}
				if _, err := h.prepare(); !errors.Is(err, ErrConflict) {
					t.Fatal("consumed directory binding accepted")
				}
				if _, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves); !errors.Is(err, ErrConflict) {
					t.Fatal("consumed fresh capture accepted")
				}
				if h.f.countKernel(0x80000702) != reads || h.f.countKernel(0x80000802) != sets {
					t.Fatal("consumed preparation reached GET/SET")
				}
				if stage == AllocationRetiring {
					binary.LittleEndian.PutUint64(record[offset:offset+8], 0)
					h.f.records[h.r.ProjectID] = record
					h.reopen()
					if _, err := h.m.Retire(context.Background(), h.r, proof); err != nil {
						t.Fatal(err)
					}
					sets++
				}
			}
		})
	}
}

// TestRetirementPreparedZeroAndForeignQuotaFailClosed distinguishes unknown
// pre-retirement limit loss from an authorized clearing replay after retiring.
func TestRetirementPreparedZeroAndForeignQuotaFailClosed(t *testing.T) {
	for _, kind := range []string{"empty", "hard", "soft", "timer"} {
		t.Run(kind, func(t *testing.T) {
			f, m, r, proof := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
			record := f.records[r.ProjectID]
			switch kind {
			case "empty":
				clear(record[:64])
			case "hard":
				binary.LittleEndian.PutUint64(record[:8], 1)
			case "soft":
				binary.LittleEndian.PutUint64(record[8:16], 1)
			case "timer":
				binary.LittleEndian.PutUint64(record[48:56], 1)
			}
			f.records[r.ProjectID] = record
			head := m.journal.Checksum
			sets := f.countKernel(0x80000802)
			if got, err := m.Retire(context.Background(), r, proof); err == nil || got != (RetirementAuthority{}) || head != m.journal.Checksum || sets != f.countKernel(0x80000802) {
				t.Fatal("unknown pre-retirement limits adopted")
			}
		})
	}
}

// TestRetirementRetiredNeverClearsAgain rejects externally restored exact
// limits and new charges instead of repairing them under the old cleanup proof.
func TestRetirementRetiredNeverClearsAgain(t *testing.T) {
	for _, kind := range []string{"original-limits", "bytes", "inodes"} {
		t.Run(kind, func(t *testing.T) {
			f, m, r, proof := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
			original := f.records[r.ProjectID]
			if _, err := m.Retire(context.Background(), r, proof); err != nil {
				t.Fatal(err)
			}
			record := f.records[r.ProjectID]
			switch kind {
			case "original-limits":
				record = original
			case "bytes":
				binary.LittleEndian.PutUint64(record[16:24], 1)
			case "inodes":
				binary.LittleEndian.PutUint64(record[40:48], 1)
			}
			f.records[r.ProjectID] = record
			sets := f.countKernel(0x80000802)
			head := m.journal.Checksum
			if got, err := m.Retire(context.Background(), r, proof); err == nil || got != (RetirementAuthority{}) || f.countKernel(0x80000802) != sets || m.journal.Checksum != head {
				t.Fatal("retired tombstone cleared a later quota incarnation")
			}
		})
	}
}

// TestRetirementProofMismatchHasNoQuotaEffects rejects independently altered
// create/cleanup identity, hashes, graph or full reservation before GET/SET.
func TestRetirementProofMismatchHasNoQuotaEffects(t *testing.T) {
	changes := map[string]func(*Reservation, *RetirementProof){
		"schema": func(_ *Reservation, p *RetirementProof) { p.SchemaVersion++ },
		"operation": func(_ *Reservation, p *RetirementProof) {
			p.CleanupOperationID = "other-operation"
			p.CleanupOperationType = operation.TypeCreate
		},
		"create-fingerprint": func(r *Reservation, p *RetirementProof) {
			p.CleanupOperationID = r.Intent.OperationID
			p.CleanupOperationType = operation.TypeCreate
		},
		"type":        func(_ *Reservation, p *RetirementProof) { p.CleanupOperationType = operation.TypeStop },
		"delete-id":   func(r *Reservation, p *RetirementProof) { p.CleanupOperationID = r.Intent.OperationID },
		"target":      func(_ *Reservation, p *RetirementProof) { p.CleanupTarget.ID = "other-target" },
		"refs":        func(_ *Reservation, p *RetirementProof) { p.ReferencesReleasedSHA256 = strings.Repeat("0", 64) },
		"removed":     func(_ *Reservation, p *RetirementProof) { p.DirectoriesRemovedSHA256 = "" },
		"graph":       func(_ *Reservation, p *RetirementProof) { p.Directories.SchemaVersion = 1 },
		"reservation": func(r *Reservation, _ *RetirementProof) { r.ProjectID++ },
		"epoch":       func(r *Reservation, _ *RetirementProof) { r.Epoch.UniqueMountID++ },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f, m, r, proof := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
			head, reads, sets := m.journal.Checksum, f.countKernel(0x80000702), f.countKernel(0x80000802)
			change(&r, &proof)
			if got, err := m.Retire(context.Background(), r, proof); err == nil || got != (RetirementAuthority{}) || m.journal.Checksum != head || f.countKernel(0x80000702) != reads || f.countKernel(0x80000802) != sets {
				t.Fatal("mismatched proof reached quota or persisted state")
			}
		})
	}
}

// TestRetirementPersistenceFaults preserves every uncertain successor, fences the
// original instance, and resumes only complete original retiring/retired records.
func TestRetirementPersistenceFaults(t *testing.T) {
	for _, target := range []AllocationState{AllocationRetiring, AllocationRetired} {
		for _, fault := range []string{"short-write", "write-error", "file-sync", "file-close", "rename-before", "rename-after", "root-sync"} {
			t.Run(string(target)+"/"+fault, func(t *testing.T) {
				f, m, r, proof := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
				base := m.files
				var phase AllocationState
				fired, renamed := false, false
				m.files.write = func(file *os.File, payload []byte) (int, error) {
					var j allocationJournal
					if err := json.Unmarshal(payload, &j); err != nil {
						t.Fatal(err)
					}
					phase = j.Allocations[0].State
					if phase == target && !fired && (fault == "short-write" || fault == "write-error") {
						fired = true
						n, err := base.write(file, payload[:len(payload)/2])
						if fault == "write-error" {
							err = errors.Join(err, unix.EIO)
						}
						return n, err
					}
					return base.write(file, payload)
				}
				m.files.sync = func(file *os.File) error {
					if phase == target && !fired && ((fault == "file-sync" && file.Name() == nextJournalName) || (fault == "root-sync" && file == m.root && renamed)) {
						fired = true
						return unix.EIO
					}
					return base.sync(file)
				}
				m.files.close = func(file *os.File) error {
					err := base.close(file)
					if phase == target && !fired && fault == "file-close" && file.Name() == nextJournalName {
						fired = true
						return errors.Join(err, unix.EIO)
					}
					return err
				}
				m.files.rename = func(file *os.File, initial bool) error {
					if phase == target && !fired && fault == "rename-before" {
						fired = true
						return unix.EIO
					}
					err := base.rename(file, initial)
					renamed = true
					if phase == target && !fired && fault == "rename-after" {
						fired = true
						return errors.Join(err, unix.EIO)
					}
					return err
				}
				sets := f.countKernel(0x80000802)
				got, err := m.Retire(context.Background(), r, proof)
				if !fired || !errors.Is(err, ErrReopenRequired) || got != (RetirementAuthority{}) {
					t.Fatalf("fault escaped: fired=%t got=%+v err=%v", fired, got, err)
				}
				if target == AllocationRetiring && f.countKernel(0x80000802) != sets {
					t.Fatal("clear preceded durable retiring")
				}
				if _, err := m.Retire(context.Background(), r, proof); !errors.Is(err, ErrReopenRequired) {
					t.Fatal("poisoned instance retried mutation")
				}
				partial := fault == "short-write" || fault == "write-error"
				if partial {
					path := filepath.Join(f.path, nextJournalName)
					before, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					if err := m.Close(); err != nil {
						t.Fatal(err)
					}
					if _, err := f.open(false); err == nil {
						t.Fatal("partial successor was repaired")
					}
					after, err := os.ReadFile(path)
					if err != nil || !bytes.Equal(before, after) {
						t.Fatal("partial evidence changed")
					}
					return
				}
				m = retirementTestReopen(t, f, m)
				if got, err := m.Retire(context.Background(), r, proof); err != nil || got.Validate() != nil {
					t.Fatalf("complete original retry failed: %+v %v", got, err)
				}
				if f.countKernel(0x80000802) != sets+1 {
					t.Fatal("clear repeated across original successor replay")
				}
			})
		}
	}
}

// TestRetirementKernelFaults keeps failures at every injected quota/config/sync
// boundary observable and retries without resetting cleared limits or reusing IDs.
func TestRetirementKernelFaults(t *testing.T) {
	f, m, r, proof := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
	start := len(f.kernel.events)
	if _, err := m.Retire(context.Background(), r, proof); err != nil {
		t.Fatal(err)
	}
	count := len(f.kernel.events) - start
	for at := 1; at <= count; at++ {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			f, m, r, proof := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
			f.kernel.failAt = len(f.kernel.events) + at
			if got, err := m.Retire(context.Background(), r, proof); err == nil || got != (RetirementAuthority{}) {
				t.Fatalf("fault %d escaped", at)
			}
			f.kernel.failAt = 0
			m = retirementTestReopen(t, f, m)
			if got, err := m.Retire(context.Background(), r, proof); err != nil || got.Validate() != nil {
				t.Fatalf("fault %d retry: %+v %v", at, got, err)
			}
			if f.countKernel(0x80000802) > 3 {
				t.Fatal("unexpected repeated clear")
			}
		})
	}
}

// TestRetirementUncertainClearReplaysWithoutSet preserves the durable retiring
// fence when SET applied but returned EIO; the all-zero retry performs no SET.
func TestRetirementUncertainClearReplaysWithoutSet(t *testing.T) {
	f, m, r, proof := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
	base := m.abi.quota
	m.abi.quota = func(fd int, cmd, id uint32, payload []byte) (uintptr, error) {
		result, err := base(fd, cmd, id, payload)
		if cmd == 0x80000802 {
			return result, errors.Join(err, unix.EIO)
		}
		return result, err
	}
	if got, err := m.Retire(context.Background(), r, proof); err == nil || got != (RetirementAuthority{}) || m.journal.Allocations[0].State != AllocationRetiring {
		t.Fatal("uncertain clear lost original fence")
	}
	sets := f.countKernel(0x80000802)
	m = retirementTestReopen(t, f, m)
	if _, err := m.Retire(context.Background(), r, proof); err != nil || f.countKernel(0x80000802) != sets {
		t.Fatalf("clear replay reset limits: %v", err)
	}
}

// TestRetirementReadbackFencesWholeLedger changes retained metadata during the
// final zero readback; both first completion and retired replay return no proof.
func TestRetirementReadbackFencesWholeLedger(t *testing.T) {
	for _, replay := range []bool{false, true} {
		t.Run(fmt.Sprint(replay), func(t *testing.T) {
			f, m, r, proof := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
			if replay {
				if _, err := m.Retire(context.Background(), r, proof); err != nil {
					t.Fatal(err)
				}
			}
			base := m.abi.quota
			fired := false
			m.abi.quota = func(fd int, cmd, id uint32, payload []byte) (uintptr, error) {
				result, err := base(fd, cmd, id, payload)
				if cmd == 0x80000702 && m.journal.Allocations[0].State == AllocationRetired && !fired {
					fired = true
					if err := os.WriteFile(filepath.Join(f.path, ownerMarkerName), []byte("partial\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return result, err
			}
			if got, err := m.Retire(context.Background(), r, proof); !fired || err == nil || got != (RetirementAuthority{}) {
				t.Fatal("changed full ledger escaped terminal readback")
			}
		})
	}
}

// TestRetirementReservedAfterUncertainPreparation binds the original create
// rollback when SET took effect before PrepareLimits could checkpoint success.
// Retirement reads that exact quota instead of assigning a new ID or resetting it.
func TestRetirementReservedAfterUncertainPreparation(t *testing.T) {
	f, m, r, proof := retirementTestFixture(t, AllocationReserved, AttemptUpperWork)
	base := m.abi.quota
	m.abi.quota = func(fd int, cmd, id uint32, payload []byte) (uintptr, error) {
		result, err := base(fd, cmd, id, payload)
		if cmd == 0x80000802 {
			return result, errors.Join(err, unix.EIO)
		}
		return result, err
	}
	if _, err := m.PrepareLimits(context.Background(), r); err == nil || m.journal.Allocations[0].State != AllocationReserved {
		t.Fatal("uncertain initial SET was reported prepared")
	}
	m = retirementTestReopen(t, f, m)
	if got, err := m.Retire(context.Background(), r, proof); err != nil || got.Retirement.FromState != AllocationReserved || f.countKernel(0x80000802) != 2 {
		t.Fatalf("reserved original rollback failed: %+v %v", got, err)
	}
}
