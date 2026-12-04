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

// forbidFreshEffects replaces every quota allocation/write/sync and journal
// mutation with a failing test seam after fixture setup. Read-only configuration
// queries and closing the manager's own newly opened descriptors remain allowed.
func forbidFreshEffects(t *testing.T, m *Manager) {
	t.Helper()
	quota := m.abi.quota
	m.abi.quota = func(fd int, command, id uint32, payload []byte) (uintptr, error) {
		if command == quotaGetRecord || command == quotaSetRecord || command == quotaSync {
			t.Errorf("fresh read invoked quota mutation-capable command %#x", command)
			return 0, unix.EPERM
		}
		return quota(fd, command, id, payload)
	}
	ioctl := m.abi.ioctl
	m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
		if command != getProjectAttrs {
			t.Errorf("fresh read invoked project write %#x", command)
			return 0, unix.EPERM
		}
		return ioctl(fd, command, payload)
	}
	m.abi.fsync = func(int) error { t.Error("fresh read fsync"); return unix.EPERM }
	m.abi.syncfs = func(int) error { t.Error("fresh read syncfs"); return unix.EPERM }
	m.files.sync = func(*os.File) error { t.Error("fresh read file sync"); return unix.EPERM }
	m.files.write = func(*os.File, []byte) (int, error) { t.Error("fresh read journal write"); return 0, unix.EPERM }
	m.files.rename = func(*os.File, bool) error { t.Error("fresh read journal rename"); return unix.EPERM }
}

// TestFreshDirectoryReadPreservesCompleteBirthFacts verifies both fixed layouts,
// explicit zero generation, all initial flags and no allocation or sync effects.
func TestFreshDirectoryReadPreservesCompleteBirthFacts(t *testing.T) {
	for _, scope := range []Scope{WorkspaceData, AttemptUpperWork} {
		t.Run(string(scope), func(t *testing.T) {
			h := newDirectoryFixture(t, scope)
			h.identityAdjust = func(identity *directoryIdentity) { identity.Generation = 0 }
			head, err := os.ReadFile(filepath.Join(h.f.path, journalName))
			if err != nil {
				t.Fatal(err)
			}
			forbidFreshEffects(t, h.m)
			observation, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
			if err != nil {
				t.Fatal(err)
			}
			if observation.Reservation != h.r || observation.Parent.Identity.Inode != h.binding.Parent.Inode || observation.Parent.Identity.Generation != 0 {
				t.Fatalf("original reservation/parent changed: %+v", observation)
			}
			for i, leaf := range h.leaves {
				facts := observation.Leaves[i]
				if facts.Identity.Inode != directoryTestInode(t, leaf) || facts.Identity.Generation != 0 || facts.ProjectID != 0 || facts.Flags != 0xe0 || facts.FilesystemUUID != h.r.Root.FilesystemUUID || facts.Device != h.r.Epoch.Device || facts.MountID != h.r.Epoch.MountID || facts.UID != uint32(os.Geteuid()) || facts.GID != uint32(os.Getegid()) || facts.Mode != unix.S_IFDIR|0o700 {
					t.Fatalf("incomplete original facts: %+v", facts)
				}
				if _, err := leaf.Stat(); err != nil {
					t.Fatalf("borrowed descriptor was closed: %v", err)
				}
			}
			if scope == WorkspaceData && observation.Leaves[1] != (FreshDirectoryFacts{}) {
				t.Fatal("Workspace observation invented a second leaf")
			}
			if err := observation.directoryBinding().ValidateFor(h.r); err == nil {
				t.Fatal("raw observation became a complete durable journal binding")
			}
			after, err := os.ReadFile(filepath.Join(h.f.path, journalName))
			if err != nil || !bytes.Equal(head, after) {
				t.Fatalf("fresh capture changed journal: %v", err)
			}
		})
	}
}

// TestFreshDirectoryReadReservedAndBoundStates permits birth observation before
// limits, then refuses recapture once a durable binding or labeling already exists.
func TestFreshDirectoryReadReservedAndBoundStates(t *testing.T) {
	h := newDirectoryFixture(t, WorkspaceData)
	r, err := h.m.Reserve(context.Background(), h.f.intent("reserved-read", WorkspaceData))
	if err != nil {
		t.Fatal(err)
	}
	gets, sets := h.f.countKernel(quotaGetRecord), h.f.countKernel(quotaSetRecord)
	if result, err := h.m.ReadFreshDirectories(context.Background(), r, h.parent, h.leaves); err != nil || result.Reservation != r {
		t.Fatalf("reserved capture: %+v %v", result, err)
	}
	if h.f.countKernel(quotaGetRecord) != gets || h.f.countKernel(quotaSetRecord) != sets {
		t.Fatal("reserved capture allocated a quota record")
	}
	h.failSet = 1
	if _, err := h.prepare(); err == nil {
		t.Fatal("expected injected first label failure")
	}
	if result, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves); !errors.Is(err, ErrConflict) || result != (FreshDirectoryObservation{}) {
		t.Fatalf("bound capture: %+v %v", result, err)
	}
	h.failSet = 0
	if _, err := h.prepare(); err != nil {
		t.Fatal(err)
	}
	if result, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves); !errors.Is(err, ErrConflict) || result != (FreshDirectoryObservation{}) {
		t.Fatalf("prepared capture: %+v %v", result, err)
	}
}

// TestFreshDirectoryReadRejectsInvalidOriginalGraph checks real payloads and
// ownership/mount observations without repairing or sampling them as new authority.
func TestFreshDirectoryReadRejectsInvalidOriginalGraph(t *testing.T) {
	cases := map[string]func(*testing.T, *directoryFixture){
		"nonempty": func(t *testing.T, h *directoryFixture) {
			if err := os.WriteFile(filepath.Join(h.leaves[0].Name(), "foreign"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"uid": func(_ *testing.T, h *directoryFixture) { h.identityAdjust = func(id *directoryIdentity) { id.UID++ } },
		"gid": func(_ *testing.T, h *directoryFixture) { h.identityAdjust = func(id *directoryIdentity) { id.GID++ } },
		"mode": func(_ *testing.T, h *directoryFixture) {
			h.identityAdjust = func(id *directoryIdentity) { id.Mode = unix.S_IFDIR | 0o755 }
		},
		"filesystem": func(_ *testing.T, h *directoryFixture) {
			h.identityAdjust = func(id *directoryIdentity) { id.FilesystemUUID = "ffffffffffffffffffffffffffffffff" }
		},
		"device": func(_ *testing.T, h *directoryFixture) {
			h.identityAdjust = func(id *directoryIdentity) { id.Device++ }
		},
		"mount": func(_ *testing.T, h *directoryFixture) {
			h.identityAdjust = func(id *directoryIdentity) { id.MountID++ }
		},
		"parent-inherits": func(_ *testing.T, h *directoryFixture) {
			h.attrs[h.binding.Parent.Inode] = projectAttributes{Flags: projectInherit}
		},
		"foreign-project": func(_ *testing.T, h *directoryFixture) {
			h.attrs[h.binding.Leaves[0].Identity.Inode] = projectAttributes{ProjectID: 42}
		},
		"inherit": func(_ *testing.T, h *directoryFixture) {
			h.attrs[h.binding.Leaves[0].Identity.Inode] = projectAttributes{Flags: projectInherit}
		},
		"unsupported-flags": func(_ *testing.T, h *directoryFixture) {
			h.attrs[h.binding.Leaves[0].Identity.Inode] = projectAttributes{Flags: 0x10}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := newDirectoryFixture(t, AttemptUpperWork)
			mutate(t, h)
			forbidFreshEffects(t, h.m)
			result, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
			if err == nil || result != (FreshDirectoryObservation{}) {
				t.Fatalf("invalid original graph accepted: %+v %v", result, err)
			}
		})
	}
}

// TestFreshDirectoryReadPropagatesEveryAttributeReadFailure checks both full
// passes, the verification reads, and nonzero raw syscall returns with zero proof.
func TestFreshDirectoryReadPropagatesEveryAttributeReadFailure(t *testing.T) {
	for _, raw := range []bool{false, true} {
		for fail := 1; fail <= 4; fail++ {
			t.Run(fmt.Sprintf("raw-%t-read-%d", raw, fail), func(t *testing.T) {
				h := newDirectoryFixture(t, WorkspaceData)
				ioctl, calls := h.m.abi.ioctl, 0
				h.m.abi.ioctl = func(fd int, command uint32, payload []byte) (uintptr, error) {
					var stat unix.Stat_t
					if err := unix.Fstat(fd, &stat); err != nil {
						return 0, err
					}
					if stat.Ino == h.binding.Leaves[0].Identity.Inode {
						calls++
						if calls == fail {
							if raw {
								return 1, nil
							}
							return 0, unix.EIO
						}
					}
					return ioctl(fd, command, payload)
				}
				forbidFreshEffects(t, h.m)
				result, err := h.m.ReadFreshDirectories(context.Background(), h.r, h.parent, h.leaves)
				if err == nil || result != (FreshDirectoryObservation{}) || calls != fail {
					t.Fatalf("attribute failure returned evidence: calls=%d result=%+v err=%v", calls, result, err)
				}
			})
		}
	}
}

// TestFreshDirectoryReadRejectsInvalidCallInputs covers canceled/nil contexts,
// borrowed closed/nil descriptors, wrong cardinality and mismatched reservation.
func TestFreshDirectoryReadRejectsInvalidCallInputs(t *testing.T) {
	h := newDirectoryFixture(t, WorkspaceData)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	closed, err := os.Open(h.leaves[0].Name())
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	other := h.r
	other.ProjectID++
	for _, entry := range []struct {
		name   string
		ctx    context.Context
		r      Reservation
		parent *os.File
		leaves []*os.File
	}{
		{"nil-context", nil, h.r, h.parent, h.leaves},
		{"canceled", canceled, h.r, h.parent, h.leaves},
		{"nil-parent", context.Background(), h.r, nil, h.leaves},
		{"nil-leaf", context.Background(), h.r, h.parent, []*os.File{nil}},
		{"closed-leaf", context.Background(), h.r, h.parent, []*os.File{closed}},
		{"missing-leaf", context.Background(), h.r, h.parent, nil},
		{"other-reservation", context.Background(), other, h.parent, h.leaves},
	} {
		t.Run(entry.name, func(t *testing.T) {
			result, err := h.m.ReadFreshDirectories(entry.ctx, entry.r, entry.parent, entry.leaves)
			if err == nil || result != (FreshDirectoryObservation{}) {
				t.Fatalf("invalid input accepted: %+v %v", result, err)
			}
		})
	}
}
