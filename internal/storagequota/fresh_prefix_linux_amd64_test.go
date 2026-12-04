//go:build linux && amd64

package storagequota

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// newFreshPrefixFixture trims only ordinary fixture leaves to model a creator
// stopped after a selected mkdir. All ext4/quota/epoch observations are injected;
// preexisting fixture control files are deliberately outside leaf inventory.
func newFreshPrefixFixture(t *testing.T, scope Scope, count int) *directoryFixture {
	t.Helper()
	h := newDirectoryFixture(t, scope)
	for _, leaf := range h.leaves[count:] {
		if err := errors.Join(leaf.Close(), os.Remove(leaf.Name())); err != nil {
			t.Fatal(err)
		}
	}
	h.leaves = h.leaves[:count]
	return h
}

// addFreshPrefixLeaf models the sole trusted creator publishing its next empty
// fixed leaf in a temporary directory; this never calls the manager's setters.
func addFreshPrefixLeaf(t *testing.T, h *directoryFixture) {
	t.Helper()
	index := len(h.leaves)
	path := filepath.Join(h.parent.Name(), directoryLeafName(h.r.Intent.Policy.Scope, index))
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	leaf, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	h.leaves = append(h.leaves, leaf)
	inode := directoryTestInode(t, leaf)
	h.attrs[inode] = projectAttributes{Flags: 0xe0}
	h.binding.Leaves[index] = FreshDirectory{Identity: DirectoryIdentity{Inode: inode, Generation: 123}, InitialFlags: 0xe0}
}

// TestFreshPrefixBirthSequenceAndReplay preserves each original fact across
// parent-only, upper/data and work births, while keeping the old full-set API
// strict and forbidding writes, quota usage reads and synchronization.
func TestFreshPrefixBirthSequenceAndReplay(t *testing.T) {
	for _, scope := range []Scope{WorkspaceData, AttemptUpperWork} {
		t.Run(string(scope), func(t *testing.T) {
			h := newFreshPrefixFixture(t, scope, 0)
			h.identityAdjust = func(identity *directoryIdentity) { identity.Generation = 0 }
			head, err := os.ReadFile(filepath.Join(h.f.path, journalName))
			if err != nil {
				t.Fatal(err)
			}
			forbidFreshEffects(t, h.m)
			var original FreshDirectoryPrefixObservation
			for count := 0; count <= directoryCount(scope); count++ {
				if count != 0 {
					addFreshPrefixLeaf(t, h)
				}
				got, err := h.m.ReadFreshPrefix(context.Background(), h.r, h.parent, h.leaves)
				if err != nil || got.Reservation != h.r || got.LeafCount != uint32(count) {
					t.Fatalf("birth %d: %+v %v", count, got, err)
				}
				if count != 0 && got.Parent != original.Parent {
					t.Fatal("original parent facts changed")
				}
				for i := 0; i < count-1; i++ {
					if got.Leaves[i] != original.Leaves[i] {
						t.Fatal("earlier original birth facts changed")
					}
				}
				for i, fact := range got.Leaves {
					if i >= count {
						if fact != (FreshDirectoryFacts{}) {
							t.Fatal("unborn leaf gained facts")
						}
						continue
					}
					if fact.Identity.Inode != directoryTestInode(t, h.leaves[i]) || fact.Identity.Generation != 0 || fact.ProjectID != 0 || fact.Flags != 0xe0 || fact.Mode != unix.S_IFDIR|0o700 || fact.UID != uint32(os.Geteuid()) || fact.GID != uint32(os.Getegid()) || fact.FilesystemUUID != h.r.Root.FilesystemUUID || fact.Device != h.r.Epoch.Device || fact.MountID != h.r.Epoch.MountID {
						t.Fatalf("incomplete facts: %+v", fact)
					}
				}
				replay, err := h.m.ReadFreshPrefix(context.Background(), h.r, h.parent, h.leaves)
				if err != nil || replay != got {
					t.Fatalf("original replay: %+v %v", replay, err)
				}
				full, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
				if count < directoryCount(scope) {
					if err == nil || full != (FreshDirectoryObservation{}) {
						t.Fatal("legacy complete-set API accepted a prefix")
					}
				} else if err != nil || full.Parent != got.Parent || full.Leaves != got.Leaves {
					t.Fatalf("complete prefix differs from old full-set facts: %v", err)
				}
				original = got
			}
			after, err := os.ReadFile(filepath.Join(h.f.path, journalName))
			if err != nil || !bytes.Equal(head, after) {
				t.Fatalf("capture changed original ledger: %v", err)
			}
		})
	}
}

// TestFreshPrefixRejectsGapsAndChangedGraph rejects wrong fixed names, foreign
// suffix entries, nonempty leaves and nondefault inode attributes without effects.
func TestFreshPrefixRejectsGapsAndChangedGraph(t *testing.T) {
	cases := map[string]func(*testing.T, *directoryFixture){
		"unobserved-work": func(t *testing.T, h *directoryFixture) {
			if err := os.Mkdir(filepath.Join(h.parent.Name(), "work"), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"suffix-file": func(t *testing.T, h *directoryFixture) {
			if err := os.WriteFile(filepath.Join(h.parent.Name(), "work"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"suffix-symlink": func(t *testing.T, h *directoryFixture) {
			if err := os.Symlink("missing", filepath.Join(h.parent.Name(), "work")); err != nil {
				t.Fatal(err)
			}
		},
		"wrong-first-name": func(t *testing.T, h *directoryFixture) {
			if err := os.Rename(h.leaves[0].Name(), filepath.Join(h.parent.Name(), "foreign")); err != nil {
				t.Fatal(err)
			}
		},
		"replacement": func(t *testing.T, h *directoryFixture) {
			path := h.leaves[0].Name()
			if err := os.Rename(path, path+"-old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"data": func(t *testing.T, h *directoryFixture) {
			if err := os.WriteFile(filepath.Join(h.leaves[0].Name(), "payload"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"uid": func(_ *testing.T, h *directoryFixture) { h.identityAdjust = func(id *directoryIdentity) { id.UID++ } },
		"mode": func(_ *testing.T, h *directoryFixture) {
			h.identityAdjust = func(id *directoryIdentity) { id.Mode = unix.S_IFDIR | 0o755 }
		},
		"filesystem": func(_ *testing.T, h *directoryFixture) {
			h.identityAdjust = func(id *directoryIdentity) { id.FilesystemUUID = "ffffffffffffffffffffffffffffffff" }
		},
		"mount": func(_ *testing.T, h *directoryFixture) {
			h.identityAdjust = func(id *directoryIdentity) { id.MountID++ }
		},
		"project": func(_ *testing.T, h *directoryFixture) {
			h.attrs[h.binding.Leaves[0].Identity.Inode] = projectAttributes{ProjectID: 3}
		},
		"parent-flags": func(_ *testing.T, h *directoryFixture) {
			h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: projectInherit}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := newFreshPrefixFixture(t, AttemptUpperWork, 1)
			mutate(t, h)
			forbidFreshEffects(t, h.m)
			if got, err := h.m.ReadFreshPrefix(context.Background(), h.r, h.parent, h.leaves); err == nil || got != (FreshDirectoryPrefixObservation{}) {
				t.Fatalf("invalid prefix accepted: %+v %v", got, err)
			}
		})
	}
}

// TestFreshPrefixLateMutationAndCloseFailure covers both full passes, owned
// descriptor Close failures and a final ledger fence, with borrowed FDs intact.
func TestFreshPrefixLateMutationAndCloseFailure(t *testing.T) {
	for _, fault := range []string{"parent-flags", "generation", "late-work", "named-close", "empty-close", "ledger", "cancellation", "attribute-error"} {
		t.Run(fault, func(t *testing.T) {
			h := newFreshPrefixFixture(t, AttemptUpperWork, 1)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls, fired := 0, false
			ioctl := h.m.abi.ioctl
			h.m.abi.ioctl = func(fd int, command uint32, data []byte) (uintptr, error) {
				result, err := ioctl(fd, command, data)
				var st unix.Stat_t
				if err != nil || unix.Fstat(fd, &st) != nil || st.Ino != h.binding.Leaves[0].Identity.Inode {
					return result, err
				}
				calls++
				if calls == 3 {
					switch fault {
					case "parent-flags":
						fired = true
						h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: 0x20}
					case "generation":
						fired = true
						h.identityAdjust = func(id *directoryIdentity) {
							if id.Inode == h.binding.Leaves[0].Identity.Inode {
								id.Generation++
							}
						}
					case "late-work":
						fired = true
						if err := os.Mkdir(filepath.Join(h.parent.Name(), "work"), 0o700); err != nil {
							t.Fatal(err)
						}
					case "ledger":
						fired = true
						if err := os.WriteFile(filepath.Join(h.f.path, journalName), []byte("{}\n"), 0o600); err != nil {
							t.Fatal(err)
						}
					case "cancellation":
						fired = true
						cancel()
					case "attribute-error":
						fired = true
						return 0, unix.EIO
					}
				}
				return result, err
			}
			closeFile := h.m.files.close
			h.m.files.close = func(file *os.File) error {
				err := closeFile(file)
				if !fired && ((fault == "named-close" && file.Name() == "upper") || (fault == "empty-close" && file.Name() == "quota-empty-directory")) {
					fired = true
					return errors.Join(err, unix.EIO)
				}
				return err
			}
			forbidFreshEffects(t, h.m)
			got, err := h.m.ReadFreshPrefix(ctx, h.r, h.parent, h.leaves)
			if !fired || err == nil || got != (FreshDirectoryPrefixObservation{}) {
				t.Fatalf("late failure escaped: fired=%t %+v %v", fired, got, err)
			}
			for _, file := range append([]*os.File{h.parent}, h.leaves...) {
				if _, err := file.Stat(); err != nil {
					t.Fatalf("borrowed FD closed: %v", err)
				}
			}
		})
	}
}

// TestFreshPrefixInvalidInputsAndParentOnlyEpoch rejects gaps, closed borrowed
// FDs, altered epoch and mismatched reservation even when no leaf exists yet.
func TestFreshPrefixInvalidInputsAndParentOnlyEpoch(t *testing.T) {
	for _, name := range []string{"nil-context", "nil-parent", "closed-parent", "nil-leaf", "count", "reservation", "epoch", "root-parent", "parent-has-upper"} {
		t.Run(name, func(t *testing.T) {
			h := newFreshPrefixFixture(t, AttemptUpperWork, 0)
			ctx, parent, leaves, reservation := context.Background(), h.parent, h.leaves, h.r
			switch name {
			case "nil-context":
				ctx = nil
			case "nil-parent":
				parent = nil
			case "closed-parent":
				var err error
				parent, err = os.Open(h.parent.Name())
				if err != nil {
					t.Fatal(err)
				}
				if err := parent.Close(); err != nil {
					t.Fatal(err)
				}
			case "nil-leaf":
				leaves = []*os.File{nil}
			case "count":
				leaves = []*os.File{h.parent, h.parent, h.parent}
			case "reservation":
				reservation.ProjectID++
			case "epoch":
				base := h.m.readEpoch
				h.m.readEpoch = func(file *os.File) (quotaMountEpoch, error) {
					epoch, err := base(file)
					if file == h.parent {
						epoch.UniqueMountID++
					}
					return epoch, err
				}
			case "root-parent":
				parent = h.m.root
			case "parent-has-upper":
				if err := os.Mkdir(filepath.Join(h.parent.Name(), "upper"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			forbidFreshEffects(t, h.m)
			if got, err := h.m.ReadFreshPrefix(ctx, reservation, parent, leaves); err == nil || got != (FreshDirectoryPrefixObservation{}) {
				t.Fatalf("invalid %s accepted: %+v %v", name, got, err)
			}
		})
	}
}

// TestFreshPrefixTwoLeafOrder requires both supplied original handles to occupy
// their fixed names, so neither reordering nor repeated descriptors makes a prefix.
func TestFreshPrefixTwoLeafOrder(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		t.Run(fmt.Sprint(duplicate), func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			leaves := []*os.File{h.leaves[1], h.leaves[0]}
			if duplicate {
				leaves[1] = leaves[0]
			}
			forbidFreshEffects(t, h.m)
			if got, err := h.m.ReadFreshPrefix(context.Background(), h.r, h.parent, leaves); err == nil || got != (FreshDirectoryPrefixObservation{}) {
				t.Fatalf("wrong fixed order accepted: %+v %v", got, err)
			}
		})
	}
}
