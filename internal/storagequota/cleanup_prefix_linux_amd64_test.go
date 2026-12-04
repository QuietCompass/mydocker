//go:build linux && amd64

package storagequota

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// cleanupPrefixObserver keeps both real public observation entry points under
// the same tests, without allowing a discovery test to activate implicitly.
type cleanupPrefixObserver interface {
	InspectCleanupPrefix(context.Context, Reservation, CleanupDirectoryGraph, *os.File, []*os.File) error
}

// cleanupPrefixFixture retains synthetic original creator facts independently
// of current labels; all actual directories and deletion operations are ordinary
// temporary files, while every ext4 identity and quota operation remains injected.
type cleanupPrefixFixture struct {
	f        *discoveryObservationFixture
	m        *Manager
	observer cleanupPrefixObserver
	graph    CleanupDirectoryGraph
	before   map[string]string
}

// newCleanupPrefixFixture moves synthetic creator controls outside the private
// parent, constructs original birth facts from the fixture's prelabel contract,
// and selects an active head or a retained read-only head/pending-next observer.
func newCleanupPrefixFixture(t *testing.T, scope Scope, state AllocationState, mode string) *cleanupPrefixFixture {
	t.Helper()
	f := newDiscoveryObservationFixture(t, scope, state, mode == "pending")
	h, m := f.h, f.d.state.manager
	for _, name := range []string{"owner.json", "fresh.json"} {
		if err := os.Rename(filepath.Join(h.parent.Name(), name), filepath.Join(h.f.path, "creator-"+name)); err != nil {
			t.Fatal(err)
		}
	}
	graph := CleanupDirectoryGraph{SchemaVersion: 1, Layout: CleanupExternalControlsV1, FromState: state, Directories: f.want.Directories, Parent: f.original, BirthCount: uint32(1 + len(h.leaves))}
	for i, leaf := range h.leaves {
		id, err := m.readIdentity(leaf)
		if err != nil {
			t.Fatal(err)
		}
		graph.Leaves[i] = FreshDirectoryFacts{FilesystemUUID: id.FilesystemUUID, Identity: h.binding.Leaves[i].Identity, Device: id.Device, MountID: id.MountID, UID: id.UID, GID: id.GID, Mode: id.Mode, Flags: h.binding.Leaves[i].InitialFlags}
	}
	result := &cleanupPrefixFixture{f: f, m: m, observer: f.d, graph: graph}
	if mode == "active" {
		m.files = nativeJournalIO()
		active, err := f.d.Activate(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		result.m, result.observer = active, active
		forbidFreshEffects(t, active)
		t.Cleanup(func() {
			if err := active.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	if err := graph.ValidateFor(h.r); err != nil {
		t.Fatal(err)
	}
	result.before = discoveryTestInventoryBytes(t, h.f.path)
	return result
}

// inspect invokes the selected public observer with the unchanged original
// graph and only the currently retained fixed prefix of creator descriptors.
func (f *cleanupPrefixFixture) inspect(ctx context.Context) error {
	return f.observer.InspectCleanupPrefix(ctx, f.f.h.r, f.graph, f.f.h.parent, f.f.h.leaves)
}

// removeLastLeaf performs a real rmdir and closes the exact removed descriptor
// before the next inspection; the fixture's immutable birth graph is preserved.
func (f *cleanupPrefixFixture) removeLastLeaf(t *testing.T) {
	t.Helper()
	h := f.f.h
	i := len(h.leaves) - 1
	leaf := h.leaves[i]
	if err := os.Remove(leaf.Name()); err != nil {
		t.Fatal(err)
	}
	if err := leaf.Close(); err != nil {
		t.Fatal(err)
	}
	h.leaves = h.leaves[:i]
}

// assertReadOnly checks actual raw allocator controls, descriptor ownership and
// directory label write counters after the observer; no timing is interpreted.
func (f *cleanupPrefixFixture) assertReadOnly(t *testing.T, sets int) {
	t.Helper()
	if !reflect.DeepEqual(f.before, discoveryTestInventoryBytes(t, f.f.h.f.path)) {
		t.Fatal("cleanup observer changed original ledger bytes/presence")
	}
	if f.f.h.setAttempts != sets {
		t.Fatal("cleanup observer changed directory labels")
	}
	for _, file := range append([]*os.File{f.f.h.parent}, f.f.h.leaves...) {
		if _, err := file.Stat(); err != nil {
			t.Fatalf("observer consumed borrowed FD: %v", err)
		}
	}
}

// TestCleanupPrefixActualReverseDeletion covers both fixed scopes, all original
// preparation stages, every legal original birth count, and actual reverse
// rmdir progress through parent-only. Head and original pending-next stay intact.
func TestCleanupPrefixActualReverseDeletion(t *testing.T) {
	for _, mode := range []string{"active", "head", "pending"} {
		for _, scope := range []Scope{WorkspaceData, AttemptUpperWork} {
			for _, state := range []AllocationState{AllocationReserved, AllocationLimitsPrepared, AllocationDirectoriesBound, AllocationDirectoriesPrepared} {
				first := 1
				if state == AllocationDirectoriesBound || state == AllocationDirectoriesPrepared {
					first = directoryCount(scope) + 1
				}
				for births := first; births <= directoryCount(scope)+1; births++ {
					t.Run(fmt.Sprintf("%s/%s/%s/births=%d", mode, scope, state, births), func(t *testing.T) {
						f := newCleanupPrefixFixture(t, scope, state, mode)
						for len(f.f.h.leaves) >= births {
							f.removeLastLeaf(t)
						}
						f.graph.BirthCount = uint32(births)
						for i := births - 1; i < len(f.graph.Leaves); i++ {
							f.graph.Leaves[i] = FreshDirectoryFacts{}
						}
						original, sets := f.graph, f.f.h.setAttempts
						for {
							if err := f.inspect(context.Background()); err != nil {
								t.Fatalf("remaining=%d: %v", len(f.f.h.leaves), err)
							}
							if f.graph != original {
								t.Fatal("inspection shortened original graph")
							}
							f.assertReadOnly(t, sets)
							if len(f.f.h.leaves) == 0 {
								break
							}
							f.removeLastLeaf(t)
						}
					})
				}
			}
		}
	}
}

// TestCleanupPrefixZeroBirthIsLedgerOnly verifies that no borrowed directory is
// accepted for an unborn graph and that a once-born removed parent cannot be
// silently reinterpreted as absent; only the creator can prove named absence.
func TestCleanupPrefixZeroBirthIsLedgerOnly(t *testing.T) {
	for _, mode := range []string{"active", "head", "pending"} {
		for _, state := range []AllocationState{AllocationReserved, AllocationLimitsPrepared} {
			t.Run(mode+"/"+string(state), func(t *testing.T) {
				f := newCleanupPrefixFixture(t, AttemptUpperWork, state, mode)
				graph := CleanupDirectoryGraph{SchemaVersion: 1, Layout: CleanupExternalControlsV1, FromState: state}
				if err := f.observer.InspectCleanupPrefix(context.Background(), f.f.h.r, graph, nil, nil); err != nil {
					t.Fatal(err)
				}
				if err := f.observer.InspectCleanupPrefix(context.Background(), f.f.h.r, graph, f.f.h.parent, nil); err == nil {
					t.Fatal("unborn graph accepted actual parent")
				}
				if err := f.observer.InspectCleanupPrefix(context.Background(), f.f.h.r, f.graph, nil, nil); err == nil {
					t.Fatal("original birth accepted missing parent proof")
				}
			})
		}
	}
}

// TestCleanupPrefixGraphContract rejects corrupted original facts and shortened
// ledger bindings before they can be used for any live observation or cleanup.
func TestCleanupPrefixGraphContract(t *testing.T) {
	f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, "active")
	for _, fault := range []string{"schema", "layout", "birth-count", "missing-work-birth", "uuid", "device", "mount", "inode", "same-inode", "mode", "uid", "gid", "project", "flags", "binding-parent", "binding-leaf", "binding-flags", "missing-binding", "retiring", "retired", "unbound-binding"} {
		t.Run(fault, func(t *testing.T) {
			graph := f.graph
			switch fault {
			case "schema":
				graph.SchemaVersion++
			case "layout":
				graph.Layout = "allow-unknown-control-files"
			case "birth-count":
				graph.BirthCount++
			case "missing-work-birth":
				graph.Leaves[1] = FreshDirectoryFacts{}
			case "uuid":
				graph.Leaves[0].FilesystemUUID = strings.Repeat("ff", 16)
			case "device":
				graph.Leaves[0].Device++
			case "mount":
				graph.Leaves[0].MountID++
			case "inode":
				graph.Leaves[0].Identity.Inode = f.f.h.r.Root.Inode
			case "same-inode":
				graph.Leaves[1].Identity.Inode = graph.Leaves[0].Identity.Inode
			case "mode":
				graph.Leaves[0].Mode = unix.S_IFDIR | 0o755
			case "uid":
				graph.Leaves[0].UID++
			case "gid":
				graph.Leaves[0].GID++
			case "project":
				graph.Leaves[0].ProjectID = f.f.h.r.ProjectID
			case "flags":
				graph.Leaves[0].Flags |= projectInherit
			case "binding-parent":
				graph.Directories.Parent.Generation++
			case "binding-leaf":
				graph.Directories.Leaves[1].Identity.Generation++
			case "binding-flags":
				graph.Directories.Leaves[1].InitialFlags = 0
			case "missing-binding":
				graph.Directories = DirectoryBinding{}
			case "retiring":
				graph.FromState = AllocationRetiring
			case "retired":
				graph.FromState = AllocationRetired
			case "unbound-binding":
				graph.FromState = AllocationLimitsPrepared
			}
			if err := graph.ValidateFor(f.f.h.r); err == nil {
				t.Fatal("corrupt original graph accepted")
			}
		})
	}
}

// TestCleanupPrefixRejectsRemainingDrift validates the original upper after work
// really disappears, rejecting replacements, nonempty or extra entries, original
// identity/epoch drift and label changes instead of adopting or repairing them.
func TestCleanupPrefixRejectsRemainingDrift(t *testing.T) {
	for _, mode := range []string{"active", "pending"} {
		for _, fault := range []string{"replace-upper", "symlink-upper", "extra-parent", "extra-leaf", "work-reappears", "parent-flags", "generation", "uuid", "device", "mount", "unique-mount", "uid", "gid", "mode", "prepared-label", "wrong-stage", "wrong-original-generation", "closed-leaf", "nil-leaf", "nil-context", "canceled"} {
			t.Run(mode+"/"+fault, func(t *testing.T) {
				f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, mode)
				f.removeLastLeaf(t)
				h := f.f.h
				if err := f.inspect(context.Background()); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				sets := h.setAttempts
				switch fault {
				case "replace-upper", "symlink-upper":
					path := h.leaves[0].Name()
					if err := os.Rename(path, filepath.Join(h.f.path, "old-upper")); err != nil {
						t.Fatal(err)
					}
					var err error
					if fault == "replace-upper" {
						err = os.Mkdir(path, 0o700)
					} else {
						err = os.Symlink(filepath.Join(h.f.path, "old-upper"), path)
					}
					if err != nil {
						t.Fatal(err)
					}
				case "extra-parent":
					if err := os.WriteFile(filepath.Join(h.parent.Name(), "owner.json"), []byte("foreign control"), 0o600); err != nil {
						t.Fatal(err)
					}
				case "extra-leaf":
					if err := os.WriteFile(filepath.Join(h.leaves[0].Name(), "payload"), []byte("data"), 0o600); err != nil {
						t.Fatal(err)
					}
				case "work-reappears":
					if err := os.Mkdir(filepath.Join(h.parent.Name(), "work"), 0o700); err != nil {
						t.Fatal(err)
					}
				case "parent-flags":
					h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: 0x20}
				case "prepared-label":
					h.attrs[h.binding.Leaves[0].Identity.Inode] = projectAttributes{Flags: h.binding.Leaves[0].InitialFlags}
				case "wrong-stage":
					f.graph.FromState = AllocationDirectoriesBound
				case "wrong-original-generation":
					f.graph.Leaves[0].Identity.Generation++
					f.graph.Directories.Leaves[0].Identity.Generation++
				case "unique-mount":
					h.f.epochAdjust = func(epoch *quotaMountEpoch) { epoch.UniqueMountID++ }
				case "closed-leaf", "nil-leaf":
					leaves := append([]*os.File{}, h.leaves...)
					leaves[0] = nil
					if fault == "closed-leaf" {
						file, err := os.Open(t.TempDir())
						if err != nil {
							t.Fatal(err)
						}
						if err := file.Close(); err != nil {
							t.Fatal(err)
						}
						leaves[0] = file
					}
					if err := f.observer.InspectCleanupPrefix(ctx, h.r, f.graph, h.parent, leaves); err == nil {
						t.Fatal("invalid borrowed descriptor accepted")
					}
					f.assertReadOnly(t, sets)
					return
				case "nil-context":
					ctx = nil
				case "canceled":
					cancel()
				default:
					h.identityAdjust = func(id *directoryIdentity) {
						if id.Inode != h.binding.Leaves[0].Identity.Inode {
							return
						}
						switch fault {
						case "generation":
							id.Generation++
						case "uuid":
							id.FilesystemUUID = strings.Repeat("ff", 16)
						case "device":
							id.Device++
						case "mount":
							id.MountID++
						case "uid":
							id.UID++
						case "gid":
							id.GID++
						case "mode":
							id.Mode = unix.S_IFDIR | 0o755
						}
					}
				}
				if err := f.inspect(ctx); err == nil {
					t.Fatal("drift accepted")
				}
				f.assertReadOnly(t, sets)
			})
		}
	}
}

// TestCleanupPrefixBoundLabelsRemainWhole permits each bound leaf's exact
// initial or exact labeled attributes, but rejects partial label transitions.
func TestCleanupPrefixBoundLabelsRemainWhole(t *testing.T) {
	for _, state := range []AllocationState{AllocationLimitsPrepared, AllocationDirectoriesBound, AllocationDirectoriesPrepared} {
		for _, labels := range []string{"initial", "labeled", "flags-only", "project-only", "foreign-flags", "foreign-project"} {
			t.Run(string(state)+"/"+labels, func(t *testing.T) {
				f := newCleanupPrefixFixture(t, AttemptUpperWork, state, "pending")
				f.removeLastLeaf(t)
				h := f.f.h
				attrs := projectAttributes{Flags: h.binding.Leaves[0].InitialFlags}
				switch labels {
				case "labeled":
					attrs.Flags |= projectInherit
					attrs.ProjectID = h.r.ProjectID
				case "flags-only":
					attrs.Flags |= projectInherit
				case "project-only":
					attrs.ProjectID = h.r.ProjectID
				case "foreign-flags":
					attrs.Flags = 0
				case "foreign-project":
					attrs.Flags |= projectInherit
					attrs.ProjectID = h.r.ProjectID + 1
				}
				h.attrs[h.binding.Leaves[0].Identity.Inode] = attrs
				allowed := labels == "initial" && state != AllocationDirectoriesPrepared || labels == "labeled" && state != AllocationLimitsPrepared
				if err := f.inspect(context.Background()); (err == nil) != allowed {
					t.Fatalf("allowed=%t err=%v", allowed, err)
				}
			})
		}
	}
}

// TestCleanupPrefixLateFenceDrift changes original graph or controls only after
// two complete directory passes, during the final configuration read. Both real
// guards must reject without quota reads/writes, synchronization or promotion.
func TestCleanupPrefixLateFenceDrift(t *testing.T) {
	for _, mode := range []string{"active", "pending"} {
		for _, fault := range []string{"upper-label", "upper-replacement", "parent-flags", "owner-replacement", "head-missing", "next-replacement", "root-replacement", "canceled"} {
			t.Run(mode+"/"+fault, func(t *testing.T) {
				f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, mode)
				f.removeLastLeaf(t)
				h, m := f.f.h, f.m
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				base := m.abi.ioctl
				parentReads, fired := 0, false
				m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
					n, err := base(fd, command, payload)
					if command != getProjectAttrs {
						return n, err
					}
					if fd == int(h.parent.Fd()) {
						parentReads++
					}
					if fired || fd != int(m.root.Fd()) || parentReads < 4 {
						return n, err
					}
					fired = true
					switch fault {
					case "upper-label":
						h.attrs[h.binding.Leaves[0].Identity.Inode] = projectAttributes{Flags: h.binding.Leaves[0].InitialFlags}
					case "upper-replacement":
						path := h.leaves[0].Name()
						if err := os.Rename(path, filepath.Join(h.f.path, "old-upper")); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(path, 0o700); err != nil {
							t.Fatal(err)
						}
					case "parent-flags":
						h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: 0x20}
					case "owner-replacement", "next-replacement":
						name := ownerMarkerName
						if fault == "next-replacement" {
							name = nextJournalName
						}
						path := filepath.Join(h.f.path, name)
						if original, ok := f.before[name]; ok {
							if err := os.Rename(path, path+".original"); err != nil {
								t.Fatal(err)
							}
							if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
								t.Fatal(err)
							}
						} else if err := os.WriteFile(path, []byte(f.before[journalName]), 0o600); err != nil {
							t.Fatal(err)
						}
					case "head-missing":
						if err := os.Rename(filepath.Join(h.f.path, journalName), filepath.Join(h.f.path, "old-head")); err != nil {
							t.Fatal(err)
						}
					case "root-replacement":
						if err := os.Rename(h.f.path, h.f.path+".original"); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(h.f.path, 0o700); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if err := os.RemoveAll(h.f.path + ".original"); err != nil {
								t.Error(err)
							}
						})
					case "canceled":
						cancel()
					}
					return n, err
				}
				if err := f.inspect(ctx); !fired || err == nil {
					t.Fatalf("late drift escaped: fired=%t parent-reads=%d err=%v", fired, parentReads, err)
				}
			})
		}
	}
}

// TestCleanupPrefixOwnedCloseFailure propagates actual owned descriptor Close
// errors from both graph enumeration and final manager-root validation, while
// every creator descriptor remains open and original allocator files unchanged.
func TestCleanupPrefixOwnedCloseFailure(t *testing.T) {
	for _, mode := range []string{"active", "pending"} {
		for _, target := range []string{"upper", "quota-empty-directory", "quota-cleanup-parent-entries", "root-after-graph"} {
			t.Run(mode+"/"+target, func(t *testing.T) {
				f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, mode)
				f.removeLastLeaf(t)
				h, m := f.f.h, f.m
				seenGraph, fired := false, false
				baseIOCTL := m.abi.ioctl
				m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
					n, err := baseIOCTL(fd, command, payload)
					if fd == int(h.parent.Fd()) && command == getProjectAttrs {
						seenGraph = true
					}
					return n, err
				}
				baseClose := m.files.close
				m.files.close = func(file *os.File) error {
					match := file.Name() == target || target == "root-after-graph" && seenGraph && file.Name() == m.root.Name()
					err := baseClose(file)
					if match && !fired {
						fired = true
						return errors.Join(err, unix.EIO)
					}
					return err
				}
				err := f.inspect(context.Background())
				m.files.close = baseClose
				if !fired || !errors.Is(err, unix.EIO) {
					t.Fatalf("Close error escaped: fired=%t err=%v", fired, err)
				}
				f.assertReadOnly(t, h.setAttempts)
			})
		}
	}
}

// TestCleanupPrefixDiscoveryConsumed rejects reads after Close or explicit
// Activate, including a copied handle, without stealing the active manager root.
func TestCleanupPrefixDiscoveryConsumed(t *testing.T) {
	for _, action := range []string{"close", "activate"} {
		t.Run(action, func(t *testing.T) {
			f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, "pending")
			copy := *f.f.d
			if action == "close" {
				if err := f.f.d.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				f.m.files = nativeJournalIO()
				active, err := f.f.d.Activate(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := active.Close(); err != nil {
						t.Error(err)
					}
				})
				if err := copy.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := active.root.Stat(); err != nil {
					t.Fatal("copied discovery closed active root")
				}
			}
			for _, d := range []*ManagerDiscovery{f.f.d, &copy} {
				if err := d.InspectCleanupPrefix(context.Background(), f.f.h.r, f.graph, f.f.h.parent, f.f.h.leaves); !errors.Is(err, ErrReopenRequired) {
					t.Fatalf("consumed discovery accepted: %v", err)
				}
			}
		})
	}
}

// TestCleanupPrefixRejectsDeletionHole preserves the immutable work slot when
// upper is removed out of order; passing work as the first FD cannot rename its
// original identity or disguise the missing upper behind the same leaf count.
func TestCleanupPrefixRejectsDeletionHole(t *testing.T) {
	for _, mode := range []string{"active", "pending"} {
		t.Run(mode, func(t *testing.T) {
			f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, mode)
			h := f.f.h
			if err := os.Remove(h.leaves[0].Name()); err != nil {
				t.Fatal(err)
			}
			for _, leaves := range [][]*os.File{h.leaves, {h.leaves[1]}, nil} {
				if err := f.observer.InspectCleanupPrefix(context.Background(), h.r, f.graph, h.parent, leaves); err == nil {
					t.Fatal("deletion hole was accepted as an original prefix")
				}
			}
		})
	}
}

// TestCleanupPrefixActivePostCloseReplacement verifies the last temporary
// control-reader Close cannot install same-byte replacement controls after their
// readback. A baseline counts actual owner/head closes to select that boundary.
func TestCleanupPrefixActivePostCloseReplacement(t *testing.T) {
	for _, name := range []string{ownerMarkerName, journalName} {
		t.Run(name, func(t *testing.T) {
			baseline := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, "active")
			baseClose, total := baseline.m.files.close, 0
			baseline.m.files.close = func(file *os.File) error {
				if file.Name() == name {
					total++
				}
				return baseClose(file)
			}
			if err := baseline.inspect(context.Background()); err != nil {
				t.Fatal(err)
			}
			baseline.m.files.close = baseClose
			if total == 0 {
				t.Fatal("baseline never closed selected control")
			}
			f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, "active")
			baseClose = f.m.files.close
			count, fired := 0, false
			f.m.files.close = func(file *os.File) error {
				err := baseClose(file)
				if file.Name() != name {
					return err
				}
				count++
				if count != total {
					return err
				}
				fired = true
				path := filepath.Join(f.f.h.f.path, name)
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(f.before[name]), 0o600); err != nil {
					t.Fatal(err)
				}
				return err
			}
			err := f.inspect(context.Background())
			f.m.files.close = baseClose
			if !fired || err == nil {
				t.Fatalf("final Close replacement escaped: fired=%t count=%d total=%d err=%v", fired, count, total, err)
			}
		})
	}
}

// TestCleanupPrefixRejectsConsumedLedger uses the existing explicitly synthetic
// retirement-proof fixture to create actual Retiring/Retired ledger records.
// Retained data then forbids cleanup inspection from reviving preparation rights;
// this test neither claims real reference release nor runs native quota cleanup.
func TestCleanupPrefixRejectsConsumedLedger(t *testing.T) {
	for _, state := range []AllocationState{AllocationRetiring, AllocationRetired} {
		t.Run(string(state), func(t *testing.T) {
			f := newCleanupPrefixFixture(t, AttemptUpperWork, AllocationDirectoriesPrepared, "active")
			h := f.f.h
			if err := f.m.Close(); err != nil {
				t.Fatal(err)
			}
			m, err := h.f.open(false)
			if err != nil {
				t.Fatal(err)
			}
			h.configure(m)
			raw := h.f.records[h.r.ProjectID]
			binary.LittleEndian.PutUint64(raw[16:24], 0)
			binary.LittleEndian.PutUint64(raw[40:48], 0)
			if state == AllocationRetiring {
				binary.LittleEndian.PutUint64(raw[16:24], 1)
			}
			h.f.records[h.r.ProjectID] = raw
			_, err = m.Retire(context.Background(), h.r, retirementTestProof(t, h.r, h.binding, false))
			if (state == AllocationRetiring) != (err != nil) {
				t.Fatalf("retirement fixture: %v", err)
			}
			if m.journal.Allocations[0].State != state {
				t.Fatal("retirement fixture did not reach requested state")
			}
			forbidFreshEffects(t, m)
			if err := m.InspectCleanupPrefix(context.Background(), h.r, f.graph, h.parent, h.leaves); !errors.Is(err, ErrConflict) {
				t.Fatalf("consumed ledger accepted original live graph: %v", err)
			}
			d, err := discoveryTestOpen(t, h.f, m, context.Background(), nativeJournalIO())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			})
			forbidFreshEffects(t, d.state.manager)
			if err := d.InspectCleanupPrefix(context.Background(), h.r, f.graph, h.parent, h.leaves); !errors.Is(err, ErrConflict) {
				t.Fatalf("captured consumed ledger accepted live graph: %v", err)
			}
		})
	}
}
