//go:build linux && amd64

package shim

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// artifactFake gives each synthetic file object its own logical identity. No
// test owns a numeric kernel descriptor, performs a mount or closes host files.
type artifactFake struct {
	root, source   *os.File
	objects        map[*os.File]ExecutorArtifactObject
	names          map[*os.File]string
	calls          map[string]int
	mounted, pivot bool
	fail           string
}

// object constructs complete deterministic mount identities for pure seams.
func artifactTestObject(inode, mount, unique uint64, mode uint32) ExecutorArtifactObject {
	return ExecutorArtifactObject{Object: isolation.RootfsViewObjectIdentity{MountID: mount, DeviceMinor: 1, Inode: inode, Mode: mode, FilesystemMagic: unix.TMPFS_MAGIC}, UniqueMountID: unique}
}

// newArtifactFake supplies the precreated image slot and original executable
// without opening any actual executable or privileged filesystem interface.
func newArtifactFake() *artifactFake {
	fake := &artifactFake{objects: map[*os.File]ExecutorArtifactObject{}, names: map[*os.File]string{}, calls: map[string]int{}}
	fake.root = fake.file("root", artifactTestObject(10, 1, 101, unix.S_IFDIR|0755))
	fake.source = fake.file("source", artifactTestObject(90, 9, 109, unix.S_IFREG|0500))
	return fake
}

// file records a new in-memory owner token without using os.NewFile or an FD.
func (fake *artifactFake) file(name string, object ExecutorArtifactObject) *os.File {
	file := &os.File{}
	fake.names[file] = name
	fake.objects[file] = object
	return file
}

// effect records the exact attempted seam before injecting a sticky failure.
func (fake *artifactFake) effect(name string) error {
	fake.calls[name]++
	if fake.fail == name {
		return errors.New("injected " + name)
	}
	return nil
}

// raw emits the actual fake topology at each pre/post-pivot observation.
func (fake *artifactFake) raw() string {
	raw := "1 0 0:1 / / rw,relatime - tmpfs tmpfs rw\n"
	if fake.mounted {
		target := "/rootfs" + commandAnchorExecutable
		if fake.pivot {
			target = commandAnchorExecutable
		}
		raw += "20 1 0:1 /shim " + target + " ro,nosuid,nodev,relatime - tmpfs tmpfs rw\n"
	}
	return raw
}

// ops mirrors the actual bind/readback/close/unmount ordering while making all
// kernel effects deterministic and unable to touch the local development host.
func (fake *artifactFake) ops() executorArtifactOps {
	return executorArtifactOps{
		duplicate: func(file *os.File) (*os.File, error) {
			return fake.file(fake.names[file], fake.objects[file]), fake.effect("dup")
		},
		namespace: func() (*os.File, uint64, error) {
			return fake.file("ns", artifactTestObject(100, 11, 111, unix.S_IFREG|0444)), 100, fake.effect("namespace")
		},
		child: func(parent *os.File, name string, directory bool) (*os.File, error) {
			if err := fake.effect("open-" + name); err != nil {
				return nil, err
			}
			if directory {
				ino := map[string]uint64{"run": 11, "mydocker-executor": 12, "bin": 13}[name]
				return fake.file(name, artifactTestObject(ino, 1, 101, unix.S_IFDIR|0755)), nil
			}
			if fake.mounted {
				return fake.file("projection", artifactTestObject(90, 20, 120, unix.S_IFREG|0500)), nil
			}
			return fake.file("bare", artifactTestObject(14, 1, 101, unix.S_IFREG|0500)), nil
		},
		object: func(file *os.File) (ExecutorArtifactObject, error) { return fake.objects[file], fake.effect("object") },
		stat: func(file *os.File) (unix.Stat_t, error) {
			v := fake.objects[file].Object
			size := int64(0)
			if fake.names[file] == "source" {
				size = 100
			}
			return unix.Stat_t{Dev: 1, Ino: v.Inode, Mode: v.Mode, Uid: v.UID, Gid: v.GID, Size: size}, fake.effect("stat")
		},
		readlink:  func(*os.File) (string, error) { return "/rootfs" + commandAnchorExecutable, fake.effect("readlink") },
		inventory: func() (string, error) { return fake.raw(), fake.effect("inventory") },
		attach: func(_ *os.File, _ *os.File, spool bool) (ExecutorArtifactObject, error) {
			if spool {
				return ExecutorArtifactObject{}, errors.New("unexpected spool tree")
			}
			fake.mounted = true
			return artifactTestObject(90, 20, 120, unix.S_IFREG|0500), fake.effect("bind")
		},
		readonly: func(*os.File) error { return fake.effect("readonly") },
		unmount: func(*os.File) error {
			if err := fake.effect("unmount"); err != nil {
				return err
			}
			fake.mounted = false
			return nil
		},
		currentRoot: func(*os.File) error {
			if !fake.pivot {
				return errors.New("not pivoted")
			}
			return fake.effect("current-root")
		},
		verifySource: func(file *os.File, _ string) (unix.Stat_t, error) {
			v := fake.objects[file].Object
			return unix.Stat_t{Dev: 1, Ino: v.Inode, Mode: v.Mode, Size: 100}, fake.effect("verify-source")
		},
		close: func(file *os.File) error { return fake.effect("close-" + fake.names[file]) },
	}
}

// TestExecutorArtifactPrePivotRollbackAndFinalSeal binds the same source,
// proves projection/whole-table restoration and consumes each owned FD once.
func TestExecutorArtifactPrePivotRollbackAndFinalSeal(t *testing.T) {
	for _, pivot := range []bool{false, true} {
		fake := newArtifactFake()
		owner, err := prepareExecutorArtifact(fake.root, fake.source, strings.Repeat("a", 64), fake.ops())
		if err != nil {
			t.Fatal(err)
		}
		if pivot {
			fake.pivot = true
			if err := owner.SealFinalView(); err != nil {
				t.Fatal(err)
			}
			if err := owner.Verify(); err != nil {
				t.Fatal(err)
			}
		}
		if err := owner.CloseBeforeBirth(); err != nil {
			t.Fatal(err)
		}
		if fake.calls["unmount"] != 1 || fake.mounted || !owner.Evidence().Closed || !owner.Evidence().BaselineRestored || owner.Evidence().OwnedFDs != owner.Evidence().ClosedFDs {
			t.Fatal("closure not actual", owner.Evidence())
		}
		before := fake.calls["unmount"]
		if err := owner.CloseBeforeBirth(); err != nil || fake.calls["unmount"] != before {
			t.Fatal("cleanup repeated", err)
		}
	}
}

// TestExecutorArtifactPartialEffectsRetainEvidence checks that late remount or
// verification failures preserve their real bind frontier and cannot roll back
// or retry an unknown mount by manufacturing successful cleanup evidence.
func TestExecutorArtifactPartialEffectsRetainEvidence(t *testing.T) {
	for _, fault := range []string{"bind", "readonly", "close-ns"} {
		t.Run(fault, func(t *testing.T) {
			fake := newArtifactFake()
			fake.fail = fault
			owner, err := prepareExecutorArtifact(fake.root, fake.source, strings.Repeat("a", 64), fake.ops())
			if err == nil || owner == nil || !owner.Evidence().BindAttempted || owner.Evidence().Error == "" || owner.Evidence().Prepared {
				t.Fatal("partial effects erased", err)
			}
			before := fake.calls["bind"]
			fake.fail = ""
			if owner.CloseBeforeBirth() == nil || fake.calls["bind"] != before || fake.calls["unmount"] != 0 {
				t.Fatal("unknown state repaired or unmounted")
			}
		})
	}
}

// TestExecutorArtifactCloseErrorCannotRetryUnmount makes the projection close
// fail before normal unmount and proves that late calls keep the first error.
func TestExecutorArtifactCloseErrorCannotRetryUnmount(t *testing.T) {
	fake := newArtifactFake()
	owner, err := prepareExecutorArtifact(fake.root, fake.source, strings.Repeat("a", 64), fake.ops())
	if err != nil {
		t.Fatal(err)
	}
	normalClose := owner.ops.close
	owner.ops.close = func(file *os.File) error {
		if file == owner.projection {
			fake.calls["close-owned-projection"]++
			return errors.New("owned projection close failed")
		}
		return normalClose(file)
	}
	if owner.CloseBeforeBirth() == nil {
		t.Fatal("close error accepted")
	}
	first := fake.calls["close-owned-projection"]
	owner.ops.close = normalClose
	if owner.CloseBeforeBirth() == nil || fake.calls["close-owned-projection"] != first || fake.calls["unmount"] != 0 || owner.Evidence().Closed {
		t.Fatal("failed Close retried or forgotten")
	}
}

// TestExecutorArtifactProjectionRejectsMountDrift separately checks exact
// mount-parent/flags/identity and rejects stacked or propagated projection rows.
func TestExecutorArtifactProjectionRejectsMountDrift(t *testing.T) {
	fake := newArtifactFake()
	fake.mounted = true
	raw := fake.raw()
	object := artifactTestObject(90, 20, 120, unix.S_IFREG|0500)
	target := "/rootfs" + commandAnchorExecutable
	for name, bad := range map[string]string{"parent": strings.Replace(raw, "20 1 ", "20 2 ", 1), "writable": strings.Replace(raw, "ro,nosuid", "rw,nosuid", 1), "noexec": strings.Replace(raw, "nodev,relatime", "nodev,noexec,relatime", 1), "stack": raw + strings.Replace(strings.Split(raw, "\n")[1], "20 1 ", "21 1 ", 1) + "\n", "propagation": strings.Replace(raw, " - tmpfs", " shared:8 - tmpfs", 1), "device": strings.Replace(raw, "20 1 0:1", "20 1 0:2", 1)} {
		if _, err := executorArtifactProjection(bad, target, object, 1, true); err == nil {
			t.Fatal("changed projection accepted", name)
		}
	}
}

// TestExecutorArtifactUsesRetainedAnchorClosure refuses diagnostic snapshot
// booleans and requires the original in-memory birth owner to have closed.
func TestExecutorArtifactUsesRetainedAnchorClosure(t *testing.T) {
	for _, actualClosed := range []bool{false, true} {
		fake := newArtifactFake()
		owner, err := prepareExecutorArtifact(fake.root, fake.source, strings.Repeat("a", 64), fake.ops())
		if err != nil {
			t.Fatal(err)
		}
		fake.pivot = true
		if err := owner.SealFinalView(); err != nil {
			t.Fatal(err)
		}
		session := &ExecutorSession{anchor: &CommandAnchorBirth{evidence: CommandAnchorBirthEvidence{Reaped: actualClosed, Closed: actualClosed}}, evidence: ExecutorSessionEvidence{Closed: true, Executor: CommandAnchorBirthEvidence{Reaped: !actualClosed, Closed: !actualClosed}}}
		if err := owner.bindSession(session); err != nil {
			t.Fatal(err)
		}
		err = owner.Close()
		if actualClosed {
			if err != nil || !owner.Evidence().Closed {
				t.Fatal("original closure rejected", err)
			}
		} else if err == nil || fake.calls["unmount"] != 0 {
			t.Fatal("serialized closure authorized unmount")
		}
	}
}

// TestExecutorProjectionOriginals checks the file identity, sealed independent
// mount and kernel restrictions for both detached, nonrecursive projections.
func TestExecutorProjectionOriginals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		spool bool
		mode  uint32
		flags int64
	}{
		{"static", false, unix.S_IFREG | 0555, unix.ST_RDONLY | unix.ST_NOSUID | unix.ST_NODEV},
		{"spool", true, unix.S_IFDIR | 0700, unix.ST_NOEXEC | unix.ST_NOSUID | unix.ST_NODEV},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := artifactTestObject(93, 3, 103, tc.mode)
			obj := src
			obj.Object.MountID = 7
			obj.UniqueMountID = 107
			if err := verifyExecutorProjectionTree(src, obj, 107, tc.flags, tc.spool); err != nil {
				t.Fatal(err)
			}
			for _, cause := range []string{"original-mount", "other-mount", "inode", "filesystem", "uid", "device", "kind", "readonly", "noexec", "nosuid", "nodev"} {
				t.Run(cause, func(t *testing.T) {
					got, flags := obj, tc.flags
					switch cause {
					case "original-mount":
						got = src
					case "other-mount":
						got.UniqueMountID++
					case "inode":
						got.Object.Inode++
					case "filesystem":
						got.Object.FilesystemMagic++
					case "uid":
						got.Object.UID++
					case "device":
						got.Object.DeviceMinor++
					case "kind":
						got.Object.Mode ^= unix.S_IFDIR
					case "readonly":
						flags ^= unix.ST_RDONLY
					case "noexec":
						flags ^= unix.ST_NOEXEC
					case "nosuid":
						flags ^= unix.ST_NOSUID
					case "nodev":
						flags ^= unix.ST_NODEV
					}
					if verifyExecutorProjectionTree(src, got, 107, flags, tc.spool) == nil {
						t.Fatal("accepted a different original or mount policy")
					}
				})
			}
		})
	}
}

// TestExecutorProjectionNamedReadback requires the fixed image slot to name
// exactly the moved mount even if another mount projects the same inode.
func TestExecutorProjectionNamedReadback(t *testing.T) {
	f := newArtifactFake()
	ops := f.ops()
	attach := ops.attach
	ops.attach = func(source, target *os.File, spool bool) (ExecutorArtifactObject, error) {
		id, err := attach(source, target, spool)
		id.UniqueMountID++
		return id, err
	}
	owner, err := prepareExecutorArtifact(f.root, f.source, strings.Repeat("a", 64), ops)
	if err == nil || owner == nil || !owner.Evidence().BindAttempted || owner.Evidence().ReadonlyAttempted || owner.CloseBeforeBirth() == nil {
		t.Fatal("unproved mounted identity completed preparation")
	}
}
