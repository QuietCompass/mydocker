//go:build linux && amd64

package main

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// leafFixture models mount ownership without performing any namespace or mount syscall.
type leafFixture struct {
	t           *testing.T
	calls       []string
	counts      map[string]int
	fail        string
	private     bool
	directory   bool
	mounted     bool
	sealed      bool
	replacement bool
	raw         []byte
	mutate      func(*execLeafIdentity)
	rowChange   func(string) string
}

// newLeafFixture starts with an already-owned private namespace and no target path.
func newLeafFixture(t *testing.T) *leafFixture {
	return &leafFixture{t: t, counts: map[string]int{}, private: true}
}

// step retains exact ordering and exposes one deterministic injected boundary failure.
func (f *leafFixture) step(name string) error {
	f.calls = append(f.calls, name)
	f.counts[name]++
	if f.fail == name || f.fail == fmt.Sprintf("%s#%d", name, f.counts[name]) {
		return errors.New("injected " + f.fail)
	}
	return nil
}

// Verify forbids every leaf mutation until private namespace ownership is observed.
func (f *leafFixture) Verify() error {
	if err := f.step("namespace"); err != nil {
		return err
	}
	if !f.private {
		return errors.New("namespace still shared")
	}
	return nil
}

// identity returns a stable descriptor original, optionally with a bad filesystem fact.
func (f *leafFixture) identity(mounted, replacement bool) execLeafIdentity {
	i := execLeafIdentity{Device: 25, Inode: 99, MountID: 11, UniqueMountID: 111, Mode: unix.S_IFDIR | 0755, Magic: unix.TMPFS_MAGIC, Flags: unix.ST_NOEXEC | unix.ST_NOSUID | unix.ST_NODEV, Bytes: 1 << 30, Inodes: 4096}
	if mounted {
		i.Device = 44
		i.Inode = 1
		i.MountID = 22
		i.UniqueMountID = 222
		i.Flags = unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOATIME
		i.Bytes = execLeafBytes
		i.Inodes = execLeafInodes
		if f.sealed {
			i.Flags |= unix.ST_RDONLY
		}
		if f.mutate != nil {
			f.mutate(&i)
		}
	}
	if replacement {
		i.MountID++
		i.UniqueMountID++
	}
	return i
}

// ops builds inert operations and asserts the actual fixed syscall arguments.
func (f *leafFixture) ops() execLeafOps {
	return execLeafOps{
		mkdir: func() error {
			if err := f.step("mkdir"); err != nil {
				return err
			}
			if f.directory {
				return errors.New("exists")
			}
			f.directory = true
			return nil
		},
		remove: func() error {
			if err := f.step("remove"); err != nil {
				return err
			}
			if f.mounted {
				return errors.New("busy")
			}
			f.directory = false
			return nil
		},
		open: func() (execLeafFile, error) {
			if err := f.step("open"); err != nil {
				return nil, err
			}
			if !f.directory {
				return nil, errors.New("absent")
			}
			return &leafFixtureFile{f: f, mounted: f.mounted, replacement: f.replacement}, nil
		},
		mount: func(source, target, kind string, flags uintptr, data string) error {
			if target != execLeafPath {
				f.t.Fatal("unowned mount target", target)
			}
			if flags&unix.MS_REMOUNT != 0 {
				if err := f.step("seal"); err != nil {
					return err
				}
				if source != "" || kind != "" || data != "" || flags != unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOATIME {
					f.t.Fatal("seal flags changed")
				}
				f.sealed = true
				return nil
			}
			if err := f.step("mount"); err != nil {
				return err
			}
			if !f.private || source != "tmpfs" || kind != "tmpfs" || flags != unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOATIME || data != "size=16777216,nr_inodes=16,mode=0755,uid=0,gid=0,huge=never,noswap" {
				f.t.Fatal("mount dimensions or private-before-mount changed")
			}
			f.mounted = true
			return nil
		},
		unmount: func(path string, flags int) error {
			if err := f.step("unmount"); err != nil {
				return err
			}
			if path != execLeafPath || flags != 0 {
				f.t.Fatal("non-normal unmount")
			}
			f.mounted = false
			return nil
		},
		mountinfo: func() ([]byte, error) {
			if err := f.step("mountinfo"); err != nil {
				return nil, err
			}
			raw := "1 99 253:1 / / rw - ext4 /dev/vda1 rw\n11 1 0:25 / /run rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
			if f.mounted {
				access := "rw"
				if f.sealed {
					access = "ro"
				}
				raw += fmt.Sprintf("22 11 0:44 / %s %s,nosuid,nodev,noatime - tmpfs tmpfs %s,size=16384k,nr_inodes=16,noswap\n", execLeafPath, access, access)
			}
			if f.rowChange != nil {
				raw = f.rowChange(raw)
			}
			return []byte(raw), nil
		},
	}
}

// leafFixtureFile binds each mock FD to its original mount even after path replacement.
type leafFixtureFile struct {
	f           *leafFixture
	mounted     bool
	replacement bool
	closed      bool
}

// Identity models descriptor-specific identity and rejects post-close use.
func (h *leafFixtureFile) Identity() (execLeafIdentity, error) {
	if h.closed {
		return execLeafIdentity{}, errors.New("closed")
	}
	if err := h.f.step("identity"); err != nil {
		return execLeafIdentity{}, err
	}
	return h.f.identity(h.mounted, h.replacement), nil
}

// WriteBinary stores bytes only in the newly mounted writable fixture filesystem.
func (h *leafFixtureFile) WriteBinary(raw []byte) error {
	if err := h.f.step("write"); err != nil {
		return err
	}
	if !h.mounted || h.f.sealed {
		return errors.New("not writable")
	}
	h.f.raw = append([]byte(nil), raw...)
	return nil
}

// BinarySHA256 exposes the original bytes to the actual verifier.
func (h *leafFixtureFile) BinarySHA256() (string, error) {
	if err := h.f.step("hash"); err != nil {
		return "", err
	}
	return hashBytes(h.f.raw), nil
}

// Close records a single consumed FD and surfaces close errors without reuse.
func (h *leafFixtureFile) Close() error {
	if h.closed {
		h.f.t.Fatal("descriptor closed twice")
	}
	h.closed = true
	return h.f.step("close")
}

// TestExecLeafPrivateReadOnlyLifetime verifies publication, process gate and one normal unmount.
func TestExecLeafPrivateReadOnlyLifetime(t *testing.T) {
	f := newLeafFixture(t)
	raw := []byte("fixed original executable")
	leaf, err := prepareExecLeafWithOps(raw, hashBytes(raw), f, f.ops())
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.Facts().Sealed || !f.mounted || !f.sealed || leaf.Verify() != nil {
		t.Fatal("not sealed")
	}
	before := append([]string(nil), f.calls...)
	if leaf.Close(false) == nil || !reflect.DeepEqual(before, f.calls) {
		t.Fatal("unreaped cleanup mutated state")
	}
	if err = leaf.Close(true); err != nil {
		t.Fatal(err)
	}
	if err = leaf.Close(true); err != nil || f.counts["unmount"] != 1 || f.mounted || f.directory {
		t.Fatal("cleanup/replay differs", err)
	}
	facts := leaf.Facts()
	if !facts.Unmounted || !facts.DirectoryRemoved || !facts.HandlesClosed || leaf.Verify() == nil {
		t.Fatal("closed leaf reused")
	}
}

// TestExecLeafRejectsUnownedOrInvalidInput prevents mutation before the private namespace gate.
func TestExecLeafRejectsUnownedOrInvalidInput(t *testing.T) {
	for _, scenario := range []string{"shared", "empty", "hash", "oversize"} {
		t.Run(scenario, func(t *testing.T) {
			f := newLeafFixture(t)
			raw := []byte("binary")
			expected := hashBytes(raw)
			switch scenario {
			case "shared":
				f.private = false
			case "empty":
				raw = nil
				expected = hashBytes(raw)
			case "hash":
				expected = strings.Repeat("0", 64)
			case "oversize":
				raw = make([]byte, execLeafBytes+1)
				expected = hashBytes(raw)
			}
			if _, err := prepareExecLeafWithOps(raw, expected, f, f.ops()); err == nil || f.counts["mkdir"] != 0 {
				t.Fatal("invalid input mutated target", err)
			}
		})
	}
}

// TestExecLeafRejectsActualMountDifferences rejects noexec, missing bounds and propagation.
func TestExecLeafRejectsActualMountDifferences(t *testing.T) {
	for _, scenario := range []string{"noexec", "nosuid", "nodev", "size", "inodes", "owner", "magic", "unique", "unique-bare", "mount-bare", "propagation", "duplicate", "child"} {
		t.Run(scenario, func(t *testing.T) {
			f := newLeafFixture(t)
			f.mutate = func(i *execLeafIdentity) {
				switch scenario {
				case "noexec":
					i.Flags |= unix.ST_NOEXEC
				case "nosuid":
					i.Flags &^= unix.ST_NOSUID
				case "nodev":
					i.Flags &^= unix.ST_NODEV
				case "size":
					i.Bytes++
				case "inodes":
					i.Inodes++
				case "owner":
					i.UID = 1
				case "magic":
					i.Magic = unix.EXT4_SUPER_MAGIC
				case "unique":
					i.UniqueMountID = 0
				case "unique-bare":
					i.UniqueMountID = 111
				case "mount-bare":
					i.MountID = 11
				}
			}
			f.rowChange = func(s string) string {
				if !f.mounted {
					return s
				}
				switch scenario {
				case "propagation":
					return strings.Replace(s, "noatime -", "noatime shared:5 -", 1)
				case "duplicate":
					return s + s
				case "child":
					return s + "23 22 0:45 / " + execLeafPath + "/foreign rw - tmpfs tmpfs rw\n"
				}
				return s
			}
			raw := []byte("binary")
			leaf, err := prepareExecLeafWithOps(raw, hashBytes(raw), f, f.ops())
			if err == nil || leaf.Facts().Sealed || f.counts["write"] != 0 || f.counts["unmount"] != 0 {
				t.Fatal("untrusted mount progressed or was guessed away", err)
			}
		})
	}
}

// TestExecLeafFailureRollbackRetainsCause covers each pre-publication mutation boundary.
func TestExecLeafFailureRollbackRetainsCause(t *testing.T) {
	for _, boundary := range []string{"mkdir", "open#1", "identity#1", "mount", "open#2", "write", "seal", "hash"} {
		t.Run(boundary, func(t *testing.T) {
			f := newLeafFixture(t)
			f.fail = boundary
			raw := []byte("binary")
			leaf, err := prepareExecLeafWithOps(raw, hashBytes(raw), f, f.ops())
			if err == nil || !strings.Contains(err.Error(), "injected "+boundary) {
				t.Fatal("original error lost", err)
			}
			if f.counts["unmount"] > 1 {
				t.Fatal("unmount retried")
			}
			if leaf != nil && leaf.Verify() == nil {
				t.Fatal("failed preparation remained usable")
			}
		})
	}
}

// TestExecLeafCleanupRefusesReplacementAndCachesBusy protects a different mount from removal.
func TestExecLeafCleanupRefusesReplacementAndCachesBusy(t *testing.T) {
	for _, scenario := range []string{"path", "hash", "namespace", "busy", "close"} {
		t.Run(scenario, func(t *testing.T) {
			f := newLeafFixture(t)
			raw := []byte("binary")
			leaf, err := prepareExecLeafWithOps(raw, hashBytes(raw), f, f.ops())
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "path":
				f.replacement = true
			case "hash":
				f.raw = []byte("replacement")
			case "namespace":
				f.private = false
			case "busy":
				f.fail = "unmount"
			case "close":
				f.fail = fmt.Sprintf("close#%d", f.counts["close"]+2)
			}
			err = leaf.Close(true)
			if err == nil || f.counts["remove"] != 0 {
				t.Fatal("unsafe cleanup passed", err)
			}
			count := f.counts["unmount"]
			again := leaf.Close(true)
			if again != err || f.counts["unmount"] != count || count > 1 {
				t.Fatal("failed unmount repeated")
			}
		})
	}
}

// TestExecLeafOriginalMountRowsRemainExact rejects changes outside the owned leaf.
func TestExecLeafOriginalMountRowsRemainExact(t *testing.T) {
	for _, scenario := range []string{"run-flags", "run-propagation", "run-id", "root-flags"} {
		t.Run(scenario, func(t *testing.T) {
			f := newLeafFixture(t)
			f.rowChange = func(s string) string {
				if !f.mounted {
					return s
				}
				switch scenario {
				case "run-flags":
					return strings.Replace(s, "/run rw,nosuid,nodev,noexec", "/run rw,nosuid,nodev", 1)
				case "run-propagation":
					return strings.Replace(s, "noexec - tmpfs", "noexec shared:5 - tmpfs", 1)
				case "run-id":
					return strings.Replace(s, "11 1 0:25", "33 1 0:25", 1)
				default:
					return strings.Replace(s, "/ / rw - ext4", "/ / ro - ext4", 1)
				}
			}
			raw := []byte("binary")
			leaf, err := prepareExecLeafWithOps(raw, hashBytes(raw), f, f.ops())
			if err == nil || leaf.Facts().Sealed || f.counts["write"] != 0 || f.counts["unmount"] != 0 {
				t.Fatal("original mount rows changed", err)
			}
		})
	}
}

// TestExecLeafUniqueMountAndRestoredBaselineBindCleanup rejects reused mount IDs
// and records a real unmount separately from a changed surrounding mount tree.
func TestExecLeafUniqueMountAndRestoredBaselineBindCleanup(t *testing.T) {
	for _, scenario := range []string{"unique-drift", "post-unmount-baseline"} {
		t.Run(scenario, func(t *testing.T) {
			f := newLeafFixture(t)
			raw := []byte("binary")
			leaf, err := prepareExecLeafWithOps(raw, hashBytes(raw), f, f.ops())
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "unique-drift" {
				f.mutate = func(i *execLeafIdentity) { i.UniqueMountID++ }
			} else {
				f.rowChange = func(s string) string {
					if f.mounted {
						return s
					}
					return strings.Replace(s, "/ / rw - ext4", "/ / ro - ext4", 1)
				}
			}
			if err = leaf.Close(true); err == nil || f.counts["remove"] != 0 {
				t.Fatal("changed cleanup baseline accepted", err)
			}
			if scenario == "unique-drift" && f.counts["unmount"] != 0 {
				t.Fatal("unique mount identity ignored")
			}
			if scenario == "post-unmount-baseline" && (!leaf.Facts().Unmounted || f.counts["unmount"] != 1) {
				t.Fatal("actual unmount fact lost")
			}
		})
	}
}

// TestExecLeafRemountCannotReplaceOriginalIdentity retains the pre-remount
// object instead of overwriting it with a plausible-looking replacement.
func TestExecLeafRemountCannotReplaceOriginalIdentity(t *testing.T) {
	for _, field := range []string{"mount", "unique", "inode", "bytes", "inodes"} {
		t.Run(field, func(t *testing.T) {
			f := newLeafFixture(t)
			f.mutate = func(i *execLeafIdentity) {
				if !f.sealed {
					return
				}
				switch field {
				case "mount":
					i.MountID++
				case "unique":
					i.UniqueMountID++
				case "inode":
					i.Inode++
				case "bytes":
					i.Bytes++
				case "inodes":
					i.Inodes++
				}
			}
			raw := []byte("binary")
			leaf, err := prepareExecLeafWithOps(raw, hashBytes(raw), f, f.ops())
			if err == nil || !strings.Contains(err.Error(), "across readonly remount") || leaf.Facts().Sealed || leaf.Facts().Mounted.UniqueMountID != 222 || f.counts["unmount"] != 0 {
				t.Fatal("remount replaced original identity", err)
			}
		})
	}
}
