//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// storageActorScratchFixture replaces only namespace/mount syscalls, while
// exercising the production preparation/removal order with actual owned FDs.
type storageActorScratchFixture struct {
	ops                              storageActorScratchOps
	ids                              map[*os.File]quotaPinIdentity
	before, anchor, parent, target   quotaPinIdentity
	mounted                          bool
	mounts, mkdirs, unmounts, closes int
	events                           []string
	beforeRows, afterRows            string
}

// newStorageActorScratchFixture owns ordinary temporary files; it never mounts,
// enters a namespace, changes cwd or alters the host's /tmp anchor.
func newStorageActorScratchFixture(t *testing.T) *storageActorScratchFixture {
	t.Helper()
	root := t.TempDir()
	f := &storageActorScratchFixture{ids: map[*os.File]quotaPinIdentity{}}
	f.before = quotaPinIdentity{Device: unix.Mkdev(8, 1), Inode: 10, Mode: unix.S_IFDIR | 01777, MountID: 20, UniqueMountID: 120, Magic: unix.EXT4_SUPER_MAGIC}
	f.anchor = quotaPinIdentity{Device: unix.Mkdev(0, 30), Inode: 1, Mode: unix.S_IFDIR | 0700, MountID: 21, UniqueMountID: 121, Magic: unix.TMPFS_MAGIC}
	f.parent = f.anchor
	f.parent.Inode = 2
	f.target = f.anchor
	f.target.Inode = 3
	f.beforeRows = "20 1 8:1 / / rw - ext4 /dev/vda rw\n"
	f.afterRows = f.beforeRows + "21 20 0:30 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4096k,nr_inodes=64,mode=700\n"
	newFile := func(id quotaPinIdentity) (*os.File, error) {
		file, err := os.CreateTemp(root, "owned-")
		if err == nil {
			f.ids[file] = id
			t.Cleanup(func() {
				if err := file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
					t.Error(err)
				}
			})
		}
		return file, err
	}
	f.ops = storageActorScratchOps{
		namespaces: func() (map[string]uint64, error) { return map[string]uint64{"mnt": 222}, nil },
		mounts: func() ([]byte, error) {
			if f.mounted {
				return []byte(f.afterRows), nil
			}
			return []byte(f.beforeRows), nil
		},
		open: func(path string) (*os.File, error) {
			if path != storageActorScratchAnchor {
				return nil, errors.New("foreign anchor")
			}
			f.events = append(f.events, "open")
			if f.mounted {
				return newFile(f.anchor)
			}
			return newFile(f.before)
		},
		identity: func(file *os.File) (quotaPinIdentity, error) {
			if _, err := file.Stat(); err != nil {
				return quotaPinIdentity{}, err
			}
			return f.ids[file], nil
		},
		mount: func(file *os.File) error {
			if f.ids[file] != f.before || f.mounted {
				return errors.New("not original unmounted anchor")
			}
			f.events = append(f.events, "mount")
			f.mounts++
			f.mounted = true
			return nil
		},
		unmount: func() error {
			if !f.mounted {
				return errors.New("not mounted")
			}
			f.events = append(f.events, "unmount")
			f.unmounts++
			f.mounted = false
			return nil
		},
		mkdir: func(parent *os.File, name string) error {
			if !f.mounted {
				return errors.New("mkdir before tmpfs")
			}
			if name == "mydocker-executor" && f.ids[parent] != f.anchor || name == "rootfs" && f.ids[parent] != f.parent {
				return errors.New("wrong mkdir original")
			}
			f.events = append(f.events, "mkdir")
			f.mkdirs++
			return nil
		},
		child: func(parent *os.File, name string) (*os.File, error) {
			if name == "mydocker-executor" && f.ids[parent] == f.anchor {
				return newFile(f.parent)
			}
			if name == "rootfs" && f.ids[parent] == f.parent {
				return newFile(f.target)
			}
			return nil, errors.New("foreign child")
		},
		capacity: func(*os.File) (uint64, uint64, error) {
			return storageActorScratchBytes, storageActorScratchInodes, nil
		},
		close: func(file *os.File) error { f.events = append(f.events, "close"); f.closes++; return file.Close() },
	}
	return f
}

// TestStorageActorScratchLifecycle proves mkdir follows verified tmpfs, all
// temporary originals close, and normal removal restores the complete inventory.
func TestStorageActorScratchLifecycle(t *testing.T) {
	f := newStorageActorScratchFixture(t)
	value, err := prepareStorageActorScratch(context.Background(), 111, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	if f.mounts != 1 || f.mkdirs != 2 || f.closes != 4 || !f.mounted || value.BeforeMountInfo != f.beforeRows || value.MountInfo != f.afterRows {
		t.Fatalf("preparation frontier differs: %+v", f)
	}
	f.events = nil
	if err := removeStorageActorScratch(context.Background(), 222, value, f.ops); err != nil {
		t.Fatal(err)
	}
	if f.unmounts != 1 || f.mounted || f.closes != 8 || strings.Join(f.events, ",") != "open,close,close,close,unmount,open,close" {
		t.Fatalf("removal order differs: %v", f.events)
	}
	if err := removeStorageActorScratch(context.Background(), 222, value, f.ops); err == nil || f.unmounts != 1 {
		t.Fatal("removed scratch authorized another effect")
	}
}

// TestStorageActorScratchPreparationFaults refuses the wrong namespace, dirty
// inventory, wrong filesystem/limits and every temporary Close loss. No failed
// readback authorizes mkdir or publishes a usable observation.
func TestStorageActorScratchPreparationFaults(t *testing.T) {
	for _, scenario := range []string{"host-namespace", "shared", "old-tmp-mount", "old-nested", "wrong-filesystem", "wrong-capacity", "missing-flag", "unrelated-row", "close-before", "close-anchor", "close-parent", "close-target"} {
		t.Run(scenario, func(t *testing.T) {
			f := newStorageActorScratchFixture(t)
			switch scenario {
			case "host-namespace":
				f.ops.namespaces = func() (map[string]uint64, error) { return map[string]uint64{"mnt": 111}, nil }
			case "shared":
				f.beforeRows = strings.Replace(f.beforeRows, " rw - ", " rw shared:1 - ", 1)
			case "old-tmp-mount":
				f.beforeRows += "19 20 0:29 / /tmp rw - tmpfs tmpfs rw\n"
			case "old-nested":
				f.beforeRows += "19 20 0:29 / /tmp/nested rw - tmpfs tmpfs rw\n"
			case "wrong-filesystem":
				f.anchor.Magic = unix.EXT4_SUPER_MAGIC
			case "wrong-capacity":
				f.ops.capacity = func(*os.File) (uint64, uint64, error) {
					return storageActorScratchBytes + 4096, storageActorScratchInodes, nil
				}
			case "missing-flag":
				f.afterRows = strings.Replace(f.afterRows, ",noexec", "", 1)
			case "unrelated-row":
				f.afterRows = strings.Replace(f.afterRows, "ext4 /dev/vda rw", "ext4 /dev/other rw", 1)
			default:
				want := map[string]quotaPinIdentity{"close-before": f.before, "close-anchor": f.anchor, "close-parent": f.parent, "close-target": f.target}[scenario]
				closeOriginal := f.ops.close
				f.ops.close = func(file *os.File) error {
					err := closeOriginal(file)
					if f.ids[file] == want {
						return errors.Join(err, errors.New("actual Close response lost"))
					}
					return err
				}
			}
			value, err := prepareStorageActorScratch(context.Background(), 111, f.ops)
			if err == nil {
				t.Fatal("uncertain scratch returned success")
			}
			if f.mounts != 0 && !value.MountAttempted {
				t.Fatal("lost actual mount attempt frontier")
			}
			if strings.HasPrefix(scenario, "close-") && (value.Target.Inode == 0 || !value.TargetMkdirAttempted || value.BeforeMountInfo == "" || value.MountInfo == "") {
				t.Fatal("lost actual completed observations after Close response loss")
			}
			if !strings.HasPrefix(scenario, "close-") && f.mkdirs != 0 {
				t.Fatal("mkdir occurred before verified tmpfs")
			}
			if f.unmounts != 0 {
				t.Fatal("failure guessed cleanup")
			}
		})
	}
}

// TestStorageActorScratchRemovalFaults demonstrates that changed originals,
// extra mounts, prior FD Close loss and late restoration failures remain unknown;
// removal never substitutes lazy unmount, force, or a second attempt.
func TestStorageActorScratchRemovalFaults(t *testing.T) {
	for _, scenario := range []string{"namespace", "nested-overlay", "target-inode", "close-before-unmount", "busy", "restore-inode", "restore-inventory", "late-close"} {
		t.Run(scenario, func(t *testing.T) {
			f := newStorageActorScratchFixture(t)
			value, err := prepareStorageActorScratch(context.Background(), 111, f.ops)
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "namespace":
				f.ops.namespaces = func() (map[string]uint64, error) { return map[string]uint64{"mnt": 333}, nil }
			case "nested-overlay":
				f.afterRows += "25 21 0:35 / /tmp/mydocker-executor/rootfs rw - overlay overlay rw\n"
			case "target-inode":
				f.target.Inode++
			case "close-before-unmount", "late-close":
				closeOriginal := f.ops.close
				f.ops.close = func(file *os.File) error {
					err := closeOriginal(file)
					if scenario == "close-before-unmount" && f.ids[file] == f.target || scenario == "late-close" && f.ids[file] == f.before {
						return errors.Join(err, errors.New("actual Close response lost"))
					}
					return err
				}
			case "busy":
				f.ops.unmount = func() error { f.unmounts++; return unix.EBUSY }
			case "restore-inode":
				f.before.Inode++
			case "restore-inventory":
				f.beforeRows += "40 20 0:40 / /new rw - tmpfs tmpfs rw\n"
			}
			if err := removeStorageActorScratch(context.Background(), 222, value, f.ops); err == nil {
				t.Fatal("uncertain removal succeeded")
			}
			if scenario == "namespace" || scenario == "nested-overlay" || scenario == "target-inode" || scenario == "close-before-unmount" {
				if f.unmounts != 0 {
					t.Fatal("effect preceded full validation/Close")
				}
			} else if f.unmounts != 1 {
				t.Fatal("normal unmount was not attempted exactly once")
			}
		})
	}
}

// TestStorageActorBareTargetRetainsOnlyOriginal checks actual FD ownership for
// reverse-pivot's target. Replacement and temporary Close loss return a partial
// owned FD plus error, never a new target that may authorize a mount.
func TestStorageActorBareTargetRetainsOnlyOriginal(t *testing.T) {
	for _, scenario := range []string{"success", "target-replaced", "parent-replaced", "temporary-close"} {
		t.Run(scenario, func(t *testing.T) {
			f := newStorageActorScratchFixture(t)
			value, err := prepareStorageActorScratch(context.Background(), 111, f.ops)
			if err != nil {
				t.Fatal(err)
			}
			ops := f.ops
			if scenario == "target-replaced" || scenario == "parent-replaced" {
				actual := ops.identity
				ops.identity = func(file *os.File) (quotaPinIdentity, error) {
					id, err := actual(file)
					if scenario == "target-replaced" && id.Inode == value.Target.Inode || scenario == "parent-replaced" && id.Inode == value.Parent.Inode {
						id.UniqueMountID++
					}
					return id, err
				}
			}
			if scenario == "temporary-close" {
				actual := ops.close
				ops.close = func(file *os.File) error { return errors.Join(actual(file), errors.New("temporary Close unknown")) }
			}
			target, err := retainStorageActorBareTarget(value, ops)
			if target == nil {
				t.Fatal("lost partial target ownership")
			}
			if _, statErr := target.Stat(); statErr != nil {
				t.Fatal("retained target was closed", statErr)
			}
			if (err == nil) != (scenario == "success") {
				t.Fatal("unexpected retained target outcome", scenario, err)
			}
			if err := target.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
