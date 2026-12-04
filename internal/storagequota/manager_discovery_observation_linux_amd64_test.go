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
	"time"

	"golang.org/x/sys/unix"
)

// discoveryObservationFixture keeps the actual creator-owned temporary graph,
// original pending/head ledger and fake kernel separate from its read-only handle.
type discoveryObservationFixture struct {
	h        *directoryFixture
	d        *ManagerDiscovery
	original FreshDirectoryFacts
	want     Allocation
	before   map[string]string
}

// newDiscoveryObservationFixture uses real Manager transitions and an injected
// pre-rename failure to retain each legitimate pending next. Directory identity,
// project accounting and birth records model a trusted creator, not a VM run.
func newDiscoveryObservationFixture(t *testing.T, scope Scope, state AllocationState, pending bool) *discoveryObservationFixture {
	t.Helper()
	ctx := context.Background()
	f := newManagerFixture(t)
	m := f.initialize()
	h := &directoryFixture{f: f, m: m, attrs: make(map[uint64]projectAttributes)}
	stopAt := func(stage AllocationState) {
		if pending && state == stage {
			m.files.rename = func(*os.File, bool) error { return unix.EIO }
		}
	}
	stopAt(AllocationReserved)
	intent := f.intent("discovery-observer", scope)
	r, err := m.Reserve(ctx, intent)
	if pending && state == AllocationReserved {
		if !errors.Is(err, ErrReopenRequired) {
			t.Fatalf("reserved next was not left pending: %v", err)
		}
		journal, readErr := readJournal(m.root, nextJournalName, nativeJournalIO(), false)
		if readErr != nil {
			t.Fatal(readErr)
		}
		r = m.reservation(journal.Allocations[0])
	} else if err != nil {
		t.Fatal(err)
	}
	h.r = r
	path := filepath.Join(f.path, "original-observer-parent")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	h.parent, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, file := range append([]*os.File{h.parent}, h.leaves...) {
			if err := file.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	h.binding = DirectoryBinding{SchemaVersion: 1, Parent: DirectoryIdentity{Inode: directoryTestInode(t, h.parent), Generation: 123}}
	for i := 0; i < directoryCount(scope); i++ {
		path := filepath.Join(h.parent.Name(), directoryLeafName(scope, i))
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		leaf, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		h.leaves = append(h.leaves, leaf)
		inode := directoryTestInode(t, leaf)
		h.binding.Leaves[i] = FreshDirectory{Identity: DirectoryIdentity{Inode: inode, Generation: 123}, InitialFlags: 0xe0}
		h.attrs[inode] = projectAttributes{Flags: 0xe0}
	}
	// These real files contain explicitly synthetic creator evidence; the
	// observer checks only the caller-supplied graph, not upstream provenance.
	h.binding.ParentOwnerSHA256 = directoryTestRecord(t, path, "owner.json", r)
	h.binding.FreshJournalSHA256 = directoryTestRecord(t, path, "fresh.json", h.binding.Leaves)
	h.configure(m)
	original, err := m.readFreshDirectoryFacts(ctx, h.parent)
	if err != nil {
		t.Fatal(err)
	}
	if state != AllocationReserved {
		stopAt(AllocationLimitsPrepared)
		_, err := m.PrepareLimits(ctx, r)
		if pending && state == AllocationLimitsPrepared {
			if !errors.Is(err, ErrReopenRequired) {
				t.Fatalf("limits next was not left pending: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if state == AllocationDirectoriesBound || state == AllocationDirectoriesPrepared {
		if pending {
			rename := nativeJournalIO().rename
			m.files.rename = func(root *os.File, initial bool) error {
				journal, err := readJournal(root, nextJournalName, nativeJournalIO(), false)
				if err != nil {
					return err
				}
				if journal.Allocations[0].State == state {
					return unix.EIO
				}
				return rename(root, initial)
			}
		} else if state == AllocationDirectoriesBound {
			h.failSet = len(h.leaves)
		}
		_, err := h.prepare()
		if (pending || state == AllocationDirectoriesBound) != (err != nil) {
			t.Fatalf("directory stage did not stop as requested: %v", err)
		}
	}
	name := journalName
	if pending {
		name = nextJournalName
	}
	journal, err := readJournal(m.root, name, nativeJournalIO(), false)
	if err != nil || journal.Allocations[0].State != state {
		t.Fatalf("wrong original stage: %+v %v", journal, err)
	}
	before := discoveryTestInventoryBytes(t, f.path)
	d, err := discoveryTestOpen(t, f, m, ctx, nativeJournalIO())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	forbidFreshEffects(t, d.state.manager)
	return &discoveryObservationFixture{h: h, d: d, original: original, want: journal.Allocations[0], before: before}
}

// assertUnchanged verifies original raw controls and their retained named inodes
// without relying on the observer result or any normalization of pending history.
func (f *discoveryObservationFixture) assertUnchanged(t *testing.T) {
	t.Helper()
	if got := discoveryTestInventoryBytes(t, f.h.f.path); !reflect.DeepEqual(f.before, got) {
		t.Fatal("observation changed original control bytes/presence")
	}
	if err := f.d.state.inventory.verifyControls(f.d.state.manager); err != nil {
		t.Fatal(err)
	}
	m := f.d.state.manager
	if m.journal.SchemaVersion != 0 || m.ownerChecksum != "" {
		t.Fatal("observer installed an active Manager ledger")
	}
	for _, file := range append([]*os.File{m.root, f.h.parent}, f.h.leaves...) {
		if _, err := file.Stat(); err != nil {
			t.Fatalf("observation closed a retained/borrowed FD: %v", err)
		}
	}
}

// TestDiscoveryObserverOriginalStages covers both scopes and every live stage
// in durable head and legitimate unpromoted next, forbidding all effects/GETQUOTA.
func TestDiscoveryObserverOriginalStages(t *testing.T) {
	for _, scope := range []Scope{WorkspaceData, AttemptUpperWork} {
		for _, state := range []AllocationState{AllocationReserved, AllocationLimitsPrepared, AllocationDirectoriesBound, AllocationDirectoriesPrepared} {
			for _, pending := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/pending=%t", scope, state, pending), func(t *testing.T) {
					f := newDiscoveryObservationFixture(t, scope, state, pending)
					h, d := f.h, f.d
					got, err := d.InspectAllocation(context.Background(), h.r)
					if err != nil || got != f.want {
						t.Fatalf("original allocation: %+v %v", got, err)
					}
					got.Intent.OwnerToken = strings.Repeat("ff", 32)
					again, err := d.InspectAllocation(context.Background(), h.r)
					if err != nil || again != f.want {
						t.Fatal("returned record mutated original ledger")
					}
					if err := d.InspectControlParent(context.Background(), h.r, f.original, h.parent); err != nil {
						t.Fatal(err)
					}
					fresh, err := d.ReadFreshPrefix(context.Background(), h.r, h.parent, h.leaves)
					if state == AllocationReserved || state == AllocationLimitsPrepared {
						if err != nil || fresh.Parent != f.original || fresh.Reservation != h.r || fresh.LeafCount != uint32(len(h.leaves)) {
							t.Fatalf("fresh: %+v %v", fresh, err)
						}
					} else if !errors.Is(err, ErrConflict) || fresh != (FreshDirectoryPrefixObservation{}) {
						t.Fatalf("bound reservation recaptured births: %+v %v", fresh, err)
					}
					if state == AllocationDirectoriesPrepared {
						if err := os.WriteFile(filepath.Join(h.leaves[0].Name(), "mutable-data"), []byte("written"), 0o600); err != nil {
							t.Fatal(err)
						}
						h.identityAdjust = func(id *directoryIdentity) {
							if id.Inode == h.binding.Leaves[0].Identity.Inode {
								id.UID, id.GID, id.Mode = 65532, 65532, unix.S_IFDIR|0o755
							}
						}
					}
					stage, err := d.InspectDirectoryPreparation(context.Background(), h.r, h.binding, h.parent, h.leaves)
					if state == AllocationReserved {
						if !errors.Is(err, ErrConflict) || stage != "" {
							t.Fatalf("reserved graph considered prepared: %s %v", stage, err)
						}
					} else if err != nil || stage != state {
						t.Fatalf("preparation stage: %s %v", stage, err)
					}
					f.assertUnchanged(t)
				})
			}
		}
	}
}

// TestDiscoveryObserverPrefixSequence proves parent-only and fixed upper/work
// observations consume the same captured reservation, never an activated head.
func TestDiscoveryObserverPrefixSequence(t *testing.T) {
	for _, state := range []AllocationState{AllocationReserved, AllocationLimitsPrepared} {
		for count := 0; count <= 2; count++ {
			t.Run(fmt.Sprintf("%s/%d", state, count), func(t *testing.T) {
				f := newDiscoveryObservationFixture(t, AttemptUpperWork, state, true)
				h := f.h
				for _, leaf := range h.leaves[count:] {
					if err := errors.Join(leaf.Close(), os.Remove(leaf.Name())); err != nil {
						t.Fatal(err)
					}
				}
				h.leaves = h.leaves[:count]
				first, err := f.d.ReadFreshPrefix(context.Background(), h.r, h.parent, h.leaves)
				if err != nil || first.Parent != f.original || first.LeafCount != uint32(count) {
					t.Fatalf("prefix: %+v %v", first, err)
				}
				for i := count; i < len(first.Leaves); i++ {
					if first.Leaves[i] != (FreshDirectoryFacts{}) {
						t.Fatal("unborn leaf gained facts")
					}
				}
				for len(h.leaves) < 2 {
					addFreshPrefixLeaf(t, h)
				}
				full, err := f.d.ReadFreshPrefix(context.Background(), h.r, h.parent, h.leaves)
				if err != nil || full.Parent != first.Parent || full.LeafCount != 2 {
					t.Fatalf("later original prefix: %+v %v", full, err)
				}
				for i := 0; i < count; i++ {
					if full.Leaves[i] != first.Leaves[i] {
						t.Fatal("earlier birth changed")
					}
				}
				f.assertUnchanged(t)
			})
		}
	}
}

// assertObserverErrors exercises each public result shape after a common fence
// failure, ensuring no partial allocation, prefix or preparation stage escapes.
func assertObserverErrors(t *testing.T, f *discoveryObservationFixture, ctx context.Context) {
	t.Helper()
	h, d := f.h, f.d
	if got, err := d.InspectAllocation(ctx, h.r); err == nil || got != (Allocation{}) {
		t.Fatalf("allocation escaped failed fence: %+v %v", got, err)
	}
	if got, err := d.ReadFreshPrefix(ctx, h.r, h.parent, h.leaves); err == nil || got != (FreshDirectoryPrefixObservation{}) {
		t.Fatalf("prefix escaped failed fence: %+v %v", got, err)
	}
	if err := d.InspectControlParent(ctx, h.r, f.original, h.parent); err == nil {
		t.Fatal("parent escaped failed fence")
	}
	if got, err := d.InspectDirectoryPreparation(ctx, h.r, h.binding, h.parent, h.leaves); err == nil || got != "" {
		t.Fatalf("preparation escaped failed fence: %s %v", got, err)
	}
}

// TestDiscoveryObserverRejectsOriginalInventoryDrift changes each original slot
// with same-byte foreign inodes, changes next presence/epoch, and rejects full
// reservation mismatches while keeping every read free of persistent effects.
func TestDiscoveryObserverRejectsOriginalInventoryDrift(t *testing.T) {
	for _, fault := range []string{"owner-inode", "head-inode", "next-inode", "next-absent", "epoch", "reservation", "nil-context", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			f := newDiscoveryObservationFixture(t, AttemptUpperWork, AllocationLimitsPrepared, true)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "owner-inode", "head-inode", "next-inode":
				name := map[string]string{"owner-inode": ownerMarkerName, "head-inode": journalName, "next-inode": nextJournalName}[fault]
				path := filepath.Join(f.h.f.path, name)
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(f.before[name]), 0o600); err != nil {
					t.Fatal(err)
				}
			case "next-absent":
				if err := os.Remove(filepath.Join(f.h.f.path, nextJournalName)); err != nil {
					t.Fatal(err)
				}
			case "epoch":
				f.h.f.epochAdjust = func(epoch *quotaMountEpoch) { epoch.UniqueMountID++ }
			case "reservation":
				f.h.r.Intent = f.h.f.intent("different-exact-request", AttemptUpperWork)
			case "nil-context":
				ctx = nil
			case "canceled":
				cancel()
			}
			before := discoveryTestInventoryBytes(t, f.h.f.path)
			assertObserverErrors(t, f, ctx)
			if !reflect.DeepEqual(before, discoveryTestInventoryBytes(t, f.h.f.path)) {
				t.Fatal("rejected observation changed inventory")
			}
		})
	}
}

// observeOne chooses an actual public observation and returns its error only
// after checking that failures erase the corresponding typed result completely.
func observeOne(t *testing.T, f *discoveryObservationFixture, method string, ctx context.Context) error {
	t.Helper()
	h, d := f.h, f.d
	switch method {
	case "allocation":
		got, err := d.InspectAllocation(ctx, h.r)
		if err != nil && got != (Allocation{}) {
			t.Fatal("failed allocation returned facts")
		}
		return err
	case "prefix":
		got, err := d.ReadFreshPrefix(ctx, h.r, h.parent, h.leaves)
		if err != nil && got != (FreshDirectoryPrefixObservation{}) {
			t.Fatal("failed prefix returned facts")
		}
		return err
	case "parent":
		return d.InspectControlParent(ctx, h.r, f.original, h.parent)
	case "directories":
		got, err := d.InspectDirectoryPreparation(ctx, h.r, h.binding, h.parent, h.leaves)
		if err != nil && got != "" {
			t.Fatal("failed preparation returned stage")
		}
		return err
	default:
		t.Fatal("unknown fixture observer")
		return unix.EINVAL
	}
}

// TestDiscoveryObserverLateInventoryAndClose rejects faults after a successful
// baseline read, including replaced controls from directory/config read callbacks
// and owned Close failures. The original captured next is never promoted.
func TestDiscoveryObserverLateInventoryAndClose(t *testing.T) {
	for _, method := range []string{"allocation", "prefix", "parent", "directories"} {
		for _, fault := range []string{"owner", "head", "next", "close", "cancellation"} {
			t.Run(method+"/"+fault, func(t *testing.T) {
				f := newDiscoveryObservationFixture(t, AttemptUpperWork, AllocationLimitsPrepared, true)
				if err := observeOne(t, f, method, context.Background()); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				m := f.d.state.manager
				baseClose := m.files.close
				baseIOCTL := m.abi.ioctl
				fired := false
				inject := func() error {
					if fired {
						return nil
					}
					fired = true
					switch fault {
					case "owner", "head", "next":
						name := map[string]string{"owner": ownerMarkerName, "head": journalName, "next": nextJournalName}[fault]
						path := filepath.Join(f.h.f.path, name)
						if err := os.Rename(path, path+".original"); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(path, []byte(f.before[name]), 0o600); err != nil {
							t.Fatal(err)
						}
					case "close":
						return unix.EIO
					case "cancellation":
						cancel()
					}
					return nil
				}
				if method == "allocation" {
					// The last config GET of the first complete inventory check
					// is after its earlier controls, outside any file operation.
					reads := 0
					m.abi.ioctl = func(fd int, cmd uint32, payload []byte) (uintptr, error) {
						n, err := baseIOCTL(fd, cmd, payload)
						if fd == int(m.root.Fd()) && cmd == getProjectAttrs {
							reads++
							if reads == 4 && fault != "close" {
								err = errors.Join(err, inject())
							}
						}
						return n, err
					}
					if fault == "close" {
						m.files.close = func(file *os.File) error {
							err := baseClose(file)
							return errors.Join(err, inject())
						}
					}
				} else {
					// Trigger after the parent has actually been read, not in
					// the discovery constructor or initial root-only preflight.
					seenParent := false
					m.abi.ioctl = func(fd int, cmd uint32, payload []byte) (uintptr, error) {
						n, err := baseIOCTL(fd, cmd, payload)
						if fd == int(f.h.parent.Fd()) && cmd == getProjectAttrs {
							seenParent = true
							if fault != "close" {
								err = errors.Join(err, inject())
							}
						}
						return n, err
					}
					m.files.close = func(file *os.File) error {
						err := baseClose(file)
						if seenParent && fault == "close" {
							err = errors.Join(err, inject())
						}
						return err
					}
				}
				err := observeOne(t, f, method, ctx)
				if !fired || err == nil {
					t.Fatalf("late %s escaped: fired=%t err=%v", fault, fired, err)
				}
				if fault == "close" && !errors.Is(err, unix.EIO) {
					t.Fatalf("Close errno lost: %v", err)
				}
				if fault == "cancellation" && !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation lost: %v", err)
				}
				m.files.close = baseClose
				if _, err := os.Stat(filepath.Join(f.h.f.path, nextJournalName)); err != nil {
					t.Fatal("original pending name promoted/removed")
				}
			})
		}
	}
}

// TestDiscoveryObserverDirectoryDrift preserves invalid original attributes or
// names instead of repairing them, including changes to upper during work reads.
func TestDiscoveryObserverDirectoryDrift(t *testing.T) {
	for _, fault := range []string{"prefix-late-upper", "limits-late-upper", "bound-replaced-upper", "prepared-label", "parent-flags", "foreign-original", "named-close"} {
		t.Run(fault, func(t *testing.T) {
			state, method := AllocationLimitsPrepared, "directories"
			switch fault {
			case "prefix-late-upper":
				method = "prefix"
			case "bound-replaced-upper":
				state = AllocationDirectoriesBound
			case "prepared-label":
				state = AllocationDirectoriesPrepared
			case "parent-flags", "foreign-original":
				method = "parent"
			}
			f := newDiscoveryObservationFixture(t, AttemptUpperWork, state, true)
			h, m := f.h, f.d.state.manager
			fired := false
			if fault == "foreign-original" {
				f.original.Identity.Generation++
				fired = true
			} else if fault == "named-close" {
				closeFile := m.files.close
				m.files.close = func(file *os.File) error {
					err := closeFile(file)
					if file.Name() == "upper" {
						fired = true
						return errors.Join(err, unix.EIO)
					}
					return err
				}
			} else {
				base := m.abi.ioctl
				workReads := 0
				m.abi.ioctl = func(fd int, cmd uint32, payload []byte) (uintptr, error) {
					n, err := base(fd, cmd, payload)
					if cmd != getProjectAttrs || fired {
						return n, err
					}
					if fault == "parent-flags" && fd == int(h.parent.Fd()) {
						fired = true
						h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: 0x20}
					} else if fd == int(h.leaves[1].Fd()) {
						workReads++
						wantReads := 4
						if fault == "bound-replaced-upper" {
							wantReads = 2
						}
						if workReads != wantReads {
							return n, err
						}
						fired = true
						inode := h.binding.Leaves[0].Identity.Inode
						if fault == "bound-replaced-upper" {
							path := h.leaves[0].Name()
							if err := os.Rename(path, path+".original"); err != nil {
								t.Fatal(err)
							}
							if err := os.Mkdir(path, 0o700); err != nil {
								t.Fatal(err)
							}
						} else {
							h.attrs[inode] = projectAttributes{Flags: 0xc0}
						}
					}
					return n, err
				}
			}
			if err := observeOne(t, f, method, context.Background()); !fired || err == nil {
				t.Fatalf("directory drift escaped: fired=%t err=%v", fired, err)
			}
			if !reflect.DeepEqual(f.before, discoveryTestInventoryBytes(t, h.f.path)) {
				t.Fatal("directory observation changed ledger")
			}
		})
	}
}

// TestDiscoveryObserverConsumedAndBorrowedDescriptors rejects reads after Close
// or activation, preserves the active Manager's ownership and catches invalid
// borrowed FDs without closing any other creator descriptor.
func TestDiscoveryObserverConsumedAndBorrowedDescriptors(t *testing.T) {
	for _, action := range []string{"close", "activate", "nil", "bad-parent", "bad-leaf"} {
		t.Run(action, func(t *testing.T) {
			f := newDiscoveryObservationFixture(t, AttemptUpperWork, AllocationLimitsPrepared, true)
			m := f.d.state.manager
			root := m.root
			copyHandle := *f.d
			switch action {
			case "close":
				if err := f.d.Close(); err != nil {
					t.Fatal(err)
				}
			case "activate":
				// Explicit activation is tested separately from the no-write
				// observations, so restore only ordinary file persistence.
				m.files = nativeJournalIO()
				active, err := f.d.Activate(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := active.Close(); err != nil {
						t.Error(err)
					}
				})
				if active.root != root {
					t.Fatal("activation lost original root FD")
				}
			case "nil":
				f.d = nil
			case "bad-parent", "bad-leaf":
				invalid, err := os.Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if err := invalid.Close(); err != nil {
					t.Fatal(err)
				}
				if action == "bad-parent" {
					if err := f.d.InspectControlParent(context.Background(), f.h.r, f.original, invalid); err == nil {
						t.Fatal("invalid borrowed parent accepted")
					}
					if got, err := f.d.ReadFreshPrefix(context.Background(), f.h.r, invalid, f.h.leaves); err == nil || got != (FreshDirectoryPrefixObservation{}) {
						t.Fatal("invalid prefix parent accepted")
					}
				} else {
					leaves := []*os.File{f.h.leaves[0], invalid}
					if got, err := f.d.InspectDirectoryPreparation(context.Background(), f.h.r, f.h.binding, f.h.parent, leaves); err == nil || got != "" {
						t.Fatal("invalid borrowed leaf accepted")
					}
				}
				f.assertUnchanged(t)
				return
			}
			assertObserverErrors(t, f, context.Background())
			if action != "nil" {
				f.d = &copyHandle
				assertObserverErrors(t, f, context.Background())
			}
			if action == "activate" {
				if err := copyHandle.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := root.Stat(); err != nil {
					t.Fatal("old observer closed active root")
				}
			}
			for _, file := range append([]*os.File{f.h.parent}, f.h.leaves...) {
				if _, err := file.Stat(); err != nil {
					t.Fatal("observer consumed creator FD")
				}
			}
		})
	}
}

// TestDiscoveryObserverTombstonesRemainConsumed reads retiring/retired records
// but never permits recapturing their original directory preparation authority.
// Cleanup and accounting are explicitly injected, not a real removal claim.
func TestDiscoveryObserverTombstonesRemainConsumed(t *testing.T) {
	for _, state := range []AllocationState{AllocationRetiring, AllocationRetired} {
		t.Run(string(state), func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			original, err := h.m.ReadFreshPrefix(context.Background(), h.r, h.parent, h.leaves)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.prepare(); err != nil {
				t.Fatal(err)
			}
			raw := h.f.records[h.r.ProjectID]
			binary.LittleEndian.PutUint64(raw[16:24], 0)
			binary.LittleEndian.PutUint64(raw[40:48], 0)
			if state == AllocationRetiring {
				binary.LittleEndian.PutUint64(raw[16:24], 1)
			}
			h.f.records[h.r.ProjectID] = raw
			proof := retirementTestProof(t, h.r, h.binding, false)
			_, err = h.m.Retire(context.Background(), h.r, proof)
			if (state == AllocationRetiring) != (err != nil) {
				t.Fatalf("retire fixture: %v", err)
			}
			want := h.m.journal.Allocations[0]
			before := discoveryTestInventoryBytes(t, h.f.path)
			d, err := discoveryTestOpen(t, h.f, h.m, context.Background(), nativeJournalIO())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			})
			forbidFreshEffects(t, d.state.manager)
			got, err := d.InspectAllocation(context.Background(), h.r)
			if err != nil || got != want || got.State != state {
				t.Fatalf("tombstone observation: %+v %v", got, err)
			}
			f := &discoveryObservationFixture{h: h, d: d, original: original.Parent, want: want, before: before}
			for _, method := range []string{"prefix", "parent", "directories"} {
				if err := observeOne(t, f, method, context.Background()); !errors.Is(err, ErrConflict) {
					t.Fatalf("consumed %s authority accepted: %v", method, err)
				}
			}
			f.assertUnchanged(t)
		})
	}
}

// TestDiscoveryObserverSerializesOwnership proves Close cannot consume the root
// or borrowed directories inside a live observation. Channel synchronization is
// deterministic; the timeout is only a failure bound, not a latency assertion.
func TestDiscoveryObserverSerializesOwnership(t *testing.T) {
	f := newDiscoveryObservationFixture(t, AttemptUpperWork, AllocationLimitsPrepared, true)
	m := f.d.state.manager
	base := m.abi.ioctl
	entered, release := make(chan struct{}), make(chan struct{})
	fired := false
	m.abi.ioctl = func(fd int, cmd uint32, payload []byte) (uintptr, error) {
		n, err := base(fd, cmd, payload)
		if fd == int(f.h.parent.Fd()) && cmd == getProjectAttrs && !fired {
			fired = true
			close(entered)
			<-release
		}
		return n, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		facts FreshDirectoryPrefixObservation
		err   error
	}
	done := make(chan result, 1)
	go func() {
		facts, err := f.d.ReadFreshPrefix(ctx, f.h.r, f.h.parent, f.h.leaves)
		done <- result{facts: facts, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("observation never reached controlled directory read")
	}
	if f.d.state.mu.TryLock() {
		f.d.state.mu.Unlock()
		close(release)
		t.Fatal("observation released discovery ownership before its final fence")
	}
	for _, file := range append([]*os.File{m.root}, f.h.leaves...) {
		if _, err := file.Stat(); err != nil {
			close(release)
			t.Fatal("live observation lost original descriptor")
		}
	}
	closed := make(chan error, 1)
	go func() { closed <- f.d.Close() }()
	cancel()
	close(release)
	select {
	case got := <-done:
		if !errors.Is(got.err, context.Canceled) || got.facts != (FreshDirectoryPrefixObservation{}) {
			t.Fatalf("canceled concurrent observation: %+v %v", got.facts, got.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("canceled observation failed to release descriptors")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close failed after observation completed")
	}
	assertObserverErrors(t, f, context.Background())
	if !reflect.DeepEqual(f.before, discoveryTestInventoryBytes(t, f.h.f.path)) {
		t.Fatal("observation/Close changed original pending inventory")
	}
}
