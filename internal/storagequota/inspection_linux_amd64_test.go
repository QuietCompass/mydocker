//go:build linux && amd64

package storagequota

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestAllocationInspectionAllStages returns exact durable records at every
// stage without assigning preparation rights or invoking usage/sync operations.
func TestAllocationInspectionAllStages(t *testing.T) {
	for _, state := range []AllocationState{AllocationReserved, AllocationLimitsPrepared, AllocationDirectoriesBound, AllocationDirectoriesPrepared, AllocationRetiring, AllocationRetired} {
		t.Run(string(state), func(t *testing.T) {
			start := state
			if state == AllocationRetiring || state == AllocationRetired {
				start = AllocationLimitsPrepared
			}
			f, m, r, proof := retirementTestFixture(t, start, AttemptUpperWork)
			if state == AllocationRetiring || state == AllocationRetired {
				if state == AllocationRetiring {
					raw := f.records[r.ProjectID]
					binary.LittleEndian.PutUint64(raw[16:24], 1)
					f.records[r.ProjectID] = raw
				}
				_, err := m.Retire(context.Background(), r, proof)
				if (state == AllocationRetiring) != (err != nil) {
					t.Fatalf("retirement stage: %v", err)
				}
			}
			want := m.journal.Allocations[0]
			forbidFreshEffects(t, m)
			got, err := m.InspectAllocation(context.Background(), r)
			if err != nil || got != want || got.State != state {
				t.Fatalf("original record changed: %+v %v", got, err)
			}
			wrong := r
			wrong.ProjectID++
			if got, err := m.InspectAllocation(context.Background(), wrong); err == nil || got != (Allocation{}) {
				t.Fatalf("ID-only match accepted: %+v %v", got, err)
			}
		})
	}
}

// TestAllocationInspectionFinalFences fails closed on changes after the first
// journal read and on owned Close errors, without repairing a conflicting ledger.
func TestAllocationInspectionFinalFences(t *testing.T) {
	for _, fault := range []string{"head", "next", "marker", "epoch", "close", "cancellation"} {
		t.Run(fault, func(t *testing.T) {
			f, m, r, _ := retirementTestFixture(t, AllocationReserved, WorkspaceData)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			fired := false
			closeFile := m.files.close
			m.files.close = func(file *os.File) error {
				err := closeFile(file)
				if file.Name() != journalName || fired {
					return err
				}
				fired = true
				switch fault {
				case "head", "next", "marker":
					name := journalName
					if fault == "next" {
						name = nextJournalName
					}
					if fault == "marker" {
						name = ownerMarkerName
					}
					if err := os.WriteFile(filepath.Join(f.path, name), []byte("{}\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				case "epoch":
					base := m.readEpoch
					m.readEpoch = func(file *os.File) (quotaMountEpoch, error) {
						epoch, err := base(file)
						epoch.UniqueMountID++
						return epoch, err
					}
				case "close":
					return errors.Join(err, unix.EIO)
				case "cancellation":
					cancel()
				}
				return err
			}
			forbidFreshEffects(t, m)
			got, err := m.InspectAllocation(ctx, r)
			if !fired || err == nil || got != (Allocation{}) {
				t.Fatalf("late fault escaped: fired=%t %+v %v", fired, got, err)
			}
		})
	}
}

// TestDirectoryPreparationInspectionThreeStages checks complete original fresh
// data, a partially applied fixed label set and mutable published data through
// the read-only barrier, without claiming quota usage or enforcement readback.
func TestDirectoryPreparationInspectionThreeStages(t *testing.T) {
	for _, scope := range []Scope{WorkspaceData, AttemptUpperWork} {
		for _, state := range []AllocationState{AllocationLimitsPrepared, AllocationDirectoriesBound, AllocationDirectoriesPrepared} {
			t.Run(string(scope)+"/"+string(state), func(t *testing.T) {
				h := newDirectoryFixture(t, scope)
				if state != AllocationLimitsPrepared {
					if state == AllocationDirectoriesBound {
						h.failSet = len(h.leaves)
					}
					_, err := h.prepare()
					if (state == AllocationDirectoriesBound) != (err != nil) {
						t.Fatalf("prepare fixture: %v", err)
					}
				}
				if state == AllocationDirectoriesPrepared {
					if err := os.WriteFile(filepath.Join(h.leaves[0].Name(), "data"), []byte("mutable"), 0o600); err != nil {
						t.Fatal(err)
					}
					h.identityAdjust = func(id *directoryIdentity) {
						if id.Inode == h.binding.Leaves[0].Identity.Inode {
							id.UID = 65532
							id.GID = 65532
							id.Mode = unix.S_IFDIR | 0o755
						}
					}
				}
				forbidFreshEffects(t, h.m)
				got, err := h.m.InspectDirectoryPreparation(context.Background(), h.r, h.binding, h.parent, h.leaves)
				if err != nil || got != state {
					t.Fatalf("stage readback: %s %v", got, err)
				}
				for _, file := range append([]*os.File{h.parent}, h.leaves...) {
					if _, err := file.Stat(); err != nil {
						t.Fatalf("borrowed FD closed: %v", err)
					}
				}
			})
		}
	}
}

// TestDirectoryPreparationInspectionRejectsConflictingGraphs preserves invalid
// labels and late graph changes instead of using discovery to finish preparation.
func TestDirectoryPreparationInspectionRejectsConflictingGraphs(t *testing.T) {
	for _, fault := range []string{"wrong-binding", "partial-label", "prepared-cleared", "bound-data", "bound-mode", "late-name", "late-generation", "late-ledger", "close"} {
		t.Run(fault, func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			h.failSet = 2
			if fault == "prepared-cleared" {
				h.failSet = 0
			}
			_, err := h.prepare()
			if (fault != "prepared-cleared") != (err != nil) {
				t.Fatalf("prepare fixture: %v", err)
			}
			binding := h.binding
			switch fault {
			case "wrong-binding":
				binding.FreshJournalSHA256 = binding.ParentOwnerSHA256
			case "partial-label":
				h.attrs[binding.Leaves[1].Identity.Inode] = projectAttributes{Flags: binding.Leaves[1].InitialFlags, ProjectID: h.r.ProjectID}
			case "prepared-cleared":
				h.attrs[binding.Leaves[0].Identity.Inode] = projectAttributes{Flags: binding.Leaves[0].InitialFlags}
			case "bound-data":
				if err := os.WriteFile(filepath.Join(h.leaves[0].Name(), "data"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			case "bound-mode":
				h.identityAdjust = func(id *directoryIdentity) {
					if id.Inode == binding.Leaves[0].Identity.Inode {
						id.Mode = unix.S_IFDIR | 0o755
					}
				}
			}
			calls, fired := 0, false
			ioctl := h.m.abi.ioctl
			h.m.abi.ioctl = func(fd int, command uint32, data []byte) (uintptr, error) {
				result, err := ioctl(fd, command, data)
				var st unix.Stat_t
				if err != nil || unix.Fstat(fd, &st) != nil || st.Ino != binding.Leaves[1].Identity.Inode {
					return result, err
				}
				calls++
				if calls == 1 {
					switch fault {
					case "late-name":
						fired = true
						path := h.leaves[0].Name()
						if err := os.Rename(path, path+"-old"); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(path, 0o700); err != nil {
							t.Fatal(err)
						}
					case "late-generation":
						fired = true
						h.identityAdjust = func(id *directoryIdentity) {
							if id.Inode == binding.Leaves[0].Identity.Inode {
								id.Generation++
							}
						}
					case "late-ledger":
						fired = true
						if err := os.WriteFile(filepath.Join(h.f.path, journalName), []byte("{}\n"), 0o600); err != nil {
							t.Fatal(err)
						}
					}
				}
				return result, err
			}
			closeFile := h.m.files.close
			h.m.files.close = func(file *os.File) error {
				err := closeFile(file)
				if fault == "close" && file.Name() == "upper" {
					fired = true
					return errors.Join(err, unix.EIO)
				}
				return err
			}
			forbidFreshEffects(t, h.m)
			got, err := h.m.InspectDirectoryPreparation(context.Background(), h.r, binding, h.parent, h.leaves)
			if err == nil || got != "" {
				t.Fatalf("invalid graph accepted: %s %v", got, err)
			}
			if (fault == "late-name" || fault == "late-generation" || fault == "late-ledger" || fault == "close") && !fired {
				t.Fatal("fault seam not reached")
			}
		})
	}
}

// TestFreshAndDirectoryInspectionConsumedStates allows ledger observation while
// refusing both fresh recapture and preparation-graph authority after retirement.
func TestFreshAndDirectoryInspectionConsumedStates(t *testing.T) {
	for _, state := range []AllocationState{AllocationReserved, AllocationDirectoriesBound, AllocationDirectoriesPrepared, AllocationRetiring, AllocationRetired} {
		t.Run(string(state), func(t *testing.T) {
			h := newDirectoryFixture(t, WorkspaceData)
			if state == AllocationReserved {
				var err error
				h.r, err = h.m.Reserve(context.Background(), h.f.intent("other-reserved", WorkspaceData))
				if err != nil {
					t.Fatal(err)
				}
			}
			if state == AllocationDirectoriesBound || state == AllocationDirectoriesPrepared {
				if state == AllocationDirectoriesBound {
					h.failSet = 1
				}
				_, err := h.prepare()
				if (state == AllocationDirectoriesBound) != (err != nil) {
					t.Fatalf("prepare: %v", err)
				}
			}
			if state == AllocationRetiring || state == AllocationRetired {
				if state == AllocationRetiring {
					raw := h.f.records[h.r.ProjectID]
					binary.LittleEndian.PutUint64(raw[16:24], 1)
					h.f.records[h.r.ProjectID] = raw
				}
				_, err := h.m.Retire(context.Background(), h.r, retirementTestProof(t, h.r, DirectoryBinding{}, true))
				if (state == AllocationRetiring) != (err != nil) {
					t.Fatalf("retire: %v", err)
				}
			}
			forbidFreshEffects(t, h.m)
			got, err := h.m.ReadFreshPrefix(context.Background(), h.r, h.parent, h.leaves)
			if state == AllocationReserved {
				if err != nil {
					t.Fatalf("reserved prefix rejected: %v", err)
				}
			} else if !errors.Is(err, ErrConflict) || got != (FreshDirectoryPrefixObservation{}) {
				t.Fatalf("consumed prefix accepted: %+v %v", got, err)
			}
			if state == AllocationReserved || state == AllocationRetiring || state == AllocationRetired {
				if got, err := h.m.InspectDirectoryPreparation(context.Background(), h.r, h.binding, h.parent, h.leaves); !errors.Is(err, ErrConflict) || got != "" {
					t.Fatalf("invalid discovery stage accepted: %s %v", got, err)
				}
			}
		})
	}
}

// TestDirectoryPreparationInspectionFinalParentRead rejects parent attribute or
// unique-mount drift injected at the last leaf read of the second graph pass.
// This specifically follows prepared-label reads, before returning any stage.
func TestDirectoryPreparationInspectionFinalParentRead(t *testing.T) {
	for _, state := range []AllocationState{AllocationDirectoriesBound, AllocationDirectoriesPrepared} {
		for _, fault := range []string{"flags", "unique-mount"} {
			t.Run(string(state)+"/"+fault, func(t *testing.T) {
				h := newDirectoryFixture(t, AttemptUpperWork)
				if state == AllocationDirectoriesBound {
					h.failSet = 2
				}
				if _, err := h.prepare(); (state == AllocationDirectoriesBound) != (err != nil) {
					t.Fatalf("prepare: %v", err)
				}
				at := 2
				if state == AllocationDirectoriesPrepared {
					at = 4
				}
				calls, fired := 0, false
				ioctl := h.m.abi.ioctl
				h.m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
					result, err := ioctl(fd, command, payload)
					var stat unix.Stat_t
					if err != nil || unix.Fstat(fd, &stat) != nil || stat.Ino != h.binding.Leaves[1].Identity.Inode {
						return result, err
					}
					calls++
					if calls == at {
						fired = true
						if fault == "flags" {
							h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: 0x20}
						} else {
							base := h.m.readEpoch
							h.m.readEpoch = func(file *os.File) (quotaMountEpoch, error) {
								epoch, err := base(file)
								if file == h.parent {
									epoch.UniqueMountID++
								}
								return epoch, err
							}
						}
					}
					return result, err
				}
				forbidFreshEffects(t, h.m)
				got, err := h.m.InspectDirectoryPreparation(context.Background(), h.r, h.binding, h.parent, h.leaves)
				if !fired || err == nil || got != "" {
					t.Fatalf("late parent drift escaped: fired=%t stage=%s err=%v", fired, got, err)
				}
			})
		}
	}
}
