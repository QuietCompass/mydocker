//go:build linux && amd64

package shim

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
)

// applicationSpoolFake extends only the pure artifact seam; no real mounts,
// namespace transitions, numeric FD closes or application execution take place.
type applicationSpoolFake struct {
	*artifactFake
	original     *os.File
	spoolMounted bool
}

// newApplicationSpoolFake gives the independent leaf a distinct original mount
// and a leased nonroot identity, without sharing the Attempt output owner tree.
func newApplicationSpoolFake() *applicationSpoolFake {
	fake := &applicationSpoolFake{artifactFake: newArtifactFake()}
	object := artifactTestObject(200, 10, 110, unix.S_IFDIR|0700)
	object.Object.UID = 65532
	object.Object.GID = 65532
	fake.original = fake.file("application-source", object)
	return fake
}

// policy supplies exact reference-app bounds independently from root stdout.
func (fake *applicationSpoolFake) policy() domain.ExecutorApplicationSpoolPolicy {
	return domain.ExecutorApplicationSpoolPolicy{Profile: "executor-application-spool-v1", ConfigSHA256: strings.Repeat("b", 64), EncodedBytes: 1024, MaxCommands: 2, MaxActive: 1, MaxMutations: 4}
}

// raw preserves a protected oldroot subtree in the final view, so both normal
// unmounts must keep it byte-for-byte rather than treating it as ignorable data.
func (fake *applicationSpoolFake) raw() string {
	raw := fake.artifactFake.raw()
	if fake.pivot {
		raw += "40 1 0:4 / /run/mydocker-executor/control/oldroot rw,relatime - ext4 /dev/original rw\n"
	}
	if fake.spoolMounted {
		path := "/rootfs" + executorApplicationSpoolPath
		if fake.pivot {
			path = executorApplicationSpoolPath
		}
		raw += "30 1 0:1 /application-spool " + path + " rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw\n"
	}
	return raw
}

// ops binds each new syscall seam to logical originals and effect counters.
func (fake *applicationSpoolFake) ops() executorArtifactOps {
	ops := fake.artifactFake.ops()
	child := ops.child
	attach := ops.attach
	readlink := ops.readlink
	ops.child = func(parent *os.File, name string, directory bool) (*os.File, error) {
		if name != "spool" && name != "application.json" && name != "control" {
			return child(parent, name, directory)
		}
		if err := fake.effect("open-" + name); err != nil {
			return nil, err
		}
		if name == "application.json" {
			return fake.file("application-config", artifactTestObject(202, 1, 101, unix.S_IFREG|0444)), nil
		}
		if name == "control" {
			return fake.file("application-control", artifactTestObject(203, 1, 101, unix.S_IFDIR|0700)), nil
		}
		if !fake.spoolMounted {
			return fake.file("application-bare", artifactTestObject(201, 1, 101, unix.S_IFDIR|0700)), nil
		}
		object := fake.objects[fake.original]
		object.Object.MountID = 30
		object.UniqueMountID = 130
		return fake.file("application-projection", object), nil
	}
	ops.attach = func(source, target *os.File, spool bool) (ExecutorArtifactObject, error) {
		if fake.names[source] != "application-source" {
			return attach(source, target, spool)
		}
		fake.spoolMounted = true
		if !spool {
			return ExecutorArtifactObject{}, errors.New("spool was selected as executable")
		}
		obj := fake.objects[fake.original]
		obj.Object.MountID = 30
		obj.UniqueMountID = 130
		return obj, fake.effect("spool-bind")
	}
	ops.readlink = func(file *os.File) (string, error) {
		if fake.names[file] == "application-bare" {
			return "/rootfs" + executorApplicationSpoolPath, fake.effect("spool-readlink")
		}
		return readlink(file)
	}
	ops.inventory = func() (string, error) { return fake.raw(), fake.effect("inventory") }
	ops.emptyDirectory = func(file *os.File) error { return fake.effect("empty-" + fake.names[file]) }
	ops.verifyConfig = func(file *os.File, want string) (unix.Stat_t, error) {
		object := fake.objects[file].Object
		if want != fake.policy().ConfigSHA256 {
			return unix.Stat_t{}, errors.New("config hash differs")
		}
		return unix.Stat_t{Dev: 1, Ino: object.Inode, Mode: object.Mode, Uid: object.UID, Gid: object.GID, Size: 100}, fake.effect("verify-config")
	}
	ops.restrictSpool = func(*os.File) error { return fake.effect("spool-restrict") }
	ops.unmountSpool = func(*os.File) error {
		if err := fake.effect("spool-unmount"); err != nil {
			return err
		}
		fake.spoolMounted = false
		return nil
	}
	return ops
}

// TestExecutorArtifactApplicationSpoolSymmetricOriginals covers real ordering
// and both pre-pivot rollback/final cleanup while preserving the oldroot graph.
func TestExecutorArtifactApplicationSpoolSymmetricOriginals(t *testing.T) {
	for _, pivot := range []bool{false, true} {
		fake := newApplicationSpoolFake()
		owner, err := prepareExecutorArtifact(fake.root, fake.source, strings.Repeat("a", 64), fake.ops())
		if err != nil {
			t.Fatal(err)
		}
		if err := owner.PrepareApplicationSpool(fake.original, fake.policy(), 65532, 65532); err != nil {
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
		got := owner.Evidence()
		spool := got.ApplicationSpool
		if !got.Closed || got.OwnedFDs != got.ClosedFDs || spool == nil || !spool.Prepared || !spool.ProjectionClosed || !spool.Unmounted || !spool.BareRestored || fake.calls["spool-unmount"] != 1 || fake.calls["unmount"] != 1 || fake.spoolMounted || fake.mounted {
			t.Fatalf("incomplete actual closure: %#v", got)
		}
		if pivot && !strings.Contains(fake.raw(), "control/oldroot") {
			t.Fatal("oldroot inventory was discarded")
		}
		if err := owner.CloseBeforeBirth(); err != nil || fake.calls["spool-unmount"] != 1 || fake.calls["unmount"] != 1 {
			t.Fatal("cleanup repeated", err)
		}
	}
}

// TestExecutorArtifactApplicationSpoolPartialAndLateCloseTaint preserves each
// actual effect frontier and forbids retries or executable unmount after a
// possibly completed spool operation or failed original descriptor close.
func TestExecutorArtifactApplicationSpoolPartialAndLateCloseTaint(t *testing.T) {
	for _, fault := range []string{"verify-config", "spool-bind", "spool-restrict", "close-application-projection", "spool-unmount"} {
		t.Run(fault, func(t *testing.T) {
			fake := newApplicationSpoolFake()
			owner, err := prepareExecutorArtifact(fake.root, fake.source, strings.Repeat("a", 64), fake.ops())
			if err != nil {
				t.Fatal(err)
			}
			late := fault == "close-application-projection" || fault == "spool-unmount"
			if !late {
				fake.fail = fault
			}
			err = owner.PrepareApplicationSpool(fake.original, fake.policy(), 65532, 65532)
			if late {
				if err != nil {
					t.Fatal(err)
				}
				if fault == "close-application-projection" {
					baseClose := owner.ops.close
					owner.ops.close = func(file *os.File) error {
						if file == owner.spool.projection {
							fake.calls[fault]++
							return errors.New("owned spool projection Close failed")
						}
						return baseClose(file)
					}
				} else {
					fake.fail = fault
				}
				err = owner.CloseBeforeBirth()
			}
			if err == nil || owner.Evidence().Closed {
				t.Fatal("ambiguous effect passed")
			}
			count := fake.calls[fault]
			fake.fail = ""
			if owner.CloseBeforeBirth() == nil || fake.calls[fault] != count || fake.calls["unmount"] != 0 {
				t.Fatal("unknown spool repaired/retried")
			}
		})
	}
}

// TestExecutorArtifactApplicationSpoolRejectsOtherSourceAndFlags prevents an
// image replacement or writable executable mount from masquerading as a spool.
func TestExecutorArtifactApplicationSpoolRejectsOtherSourceAndFlags(t *testing.T) {
	fake := newApplicationSpoolFake()
	object := fake.objects[fake.original]
	object.Object.UID = 0
	fake.objects[fake.original] = object
	owner, err := prepareExecutorArtifact(fake.root, fake.source, strings.Repeat("a", 64), fake.ops())
	if err != nil {
		t.Fatal(err)
	}
	if owner.PrepareApplicationSpool(fake.original, fake.policy(), 65532, 65532) == nil || fake.calls["spool-bind"] != 0 {
		t.Fatal("foreign source reached bind")
	}
	fake = newApplicationSpoolFake()
	fake.mounted = true
	fake.spoolMounted = true
	raw := fake.raw()
	projection := fake.objects[fake.original]
	projection.Object.MountID = 30
	projection.UniqueMountID = 130
	for _, bad := range []string{strings.Replace(raw, ",noexec", "", 1), strings.Replace(raw, "30 1 ", "30 9 ", 1), strings.Replace(raw, "rw,nosuid,nodev,noexec", "ro,nosuid,nodev,noexec", 1)} {
		if _, err := executorOwnedProjection(bad, "/rootfs"+executorApplicationSpoolPath, projection, 1, true, true); err == nil {
			t.Fatal("incorrect spool mount admitted")
		}
	}
}

// TestExecutorArtifactSpoolReceiptMatchesFullApprovedPolicy checks the final
// config join after an owner has independently verified its kernel originals.
// A nil legacy metadata value remains legal metadata but cannot launch this app.
func TestExecutorArtifactSpoolReceiptMatchesFullApprovedPolicy(t *testing.T) {
	config := externalBootstrapFixture(t).Config
	policy, err := executorApplicationPolicy(config.Executor.ApplicationSpool)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"valid", "missing policy", "missing original", "UID", "GID", "bytes", "hash", "closed", "unmount attempted", "unprepared"} {
		t.Run(kind, func(t *testing.T) {
			copy := config
			copy.Executor = config.Executor.Clone()
			spool := ExecutorApplicationSpoolReceipt{Policy: policy, UID: config.Executor.UID, GID: config.Executor.GID, Prepared: true}
			receipt := ExecutorArtifactReceipt{ApplicationSpool: &spool}
			switch kind {
			case "missing policy":
				copy.Executor.ApplicationSpool = nil
			case "missing original":
				receipt.ApplicationSpool = nil
			case "UID":
				spool.UID++
			case "GID":
				spool.GID++
			case "bytes":
				spool.Policy.EncodedBytes++
			case "hash":
				spool.Policy.ConfigSHA256 = strings.Repeat("f", 64)
			case "closed":
				spool.ProjectionClosed = true
			case "unmount attempted":
				spool.UnmountAttempted = true
			case "unprepared":
				spool.Prepared = false
			}
			err := validateExecutorApplicationSpoolReceipt(copy, receipt)
			if (kind == "valid") != (err == nil) {
				t.Fatal("receipt gate", kind, err)
			}
		})
	}
}
