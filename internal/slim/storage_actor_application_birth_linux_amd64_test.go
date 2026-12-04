//go:build linux && amd64

package slim

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// TestStorageActorApplicationBirthJoinsOriginals exercises the real source
// constructor and duplicate over an ordinary directory with injected ext4 and
// lease facts, then verifies the sender, child acknowledgement and old format.
func TestStorageActorApplicationBirthJoinsOriginals(t *testing.T) {
	f := newStorageActorSpoolFixture(t)
	owner, err := f.create(t)
	if err != nil {
		t.Fatal(err)
	}
	leaf, record, err := owner.BirthFile()
	if err != nil {
		t.Fatal(err)
	}
	defer leaf.Close()
	in := storageActorBirthInput{SchemaVersion: 2, Incarnation: f.reference.Incarnation, Request: f.birth, ApplicationSpool: &record}
	ack := storageActorNewbornObservation{SchemaVersion: 3, ApplicationSpool: &record.Leaf}
	if err := errors.Join(in.validateApplicationSpool(), in.verifyApplicationSpoolFD(leaf, f.ops.identity), in.verifyApplicationSpoolAck(ack)); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"legacy", "missing", "owner", "streams", "budget", "lease", "parent", "alias", "mode"} {
		t.Run(change, func(t *testing.T) {
			altered := in
			data := record
			data.Streams = record.Streams.Clone()
			altered.ApplicationSpool = &data
			switch change {
			case "legacy":
				altered.SchemaVersion = 1
			case "missing":
				altered.ApplicationSpool = nil
			case "owner":
				data.Reference.BirthSHA256 = ""
			case "streams":
				data.Streams.Attributes["purpose"] = "other"
			case "budget":
				data.Policy.MaxActive++
			case "lease":
				data.GID++
			case "parent":
				data.Parent.UID++
			case "alias":
				data.Leaf.UniqueMountID++
			case "mode":
				data.Leaf.Mode |= 0004
			}
			if altered.validateApplicationSpool() == nil {
				t.Fatal("different birth data accepted")
			}
		})
	}
	changed := record.Leaf
	changed.Generation++
	if in.verifyApplicationSpoolAck(storageActorNewbornObservation{SchemaVersion: 3, ApplicationSpool: &changed}) == nil ||
		in.verifyApplicationSpoolAck(storageActorNewbornObservation{SchemaVersion: 2, ApplicationSpool: &record.Leaf}) == nil ||
		in.verifyApplicationSpoolFD(f.parent, f.ops.identity) == nil || in.verifyApplicationSpoolFD(nil, f.ops.identity) == nil {
		t.Fatal("missing or unrelated original accepted")
	}
	legacy := in
	legacy.SchemaVersion = 1
	legacy.Request = in.Request.Clone()
	legacy.Request.Executor.ApplicationSpool = nil
	legacy.ApplicationSpool = nil
	if legacy.validateApplicationSpool() != nil || legacy.verifyApplicationSpoolFD(nil, f.ops.identity) != nil || legacy.verifyApplicationSpoolAck(storageActorNewbornObservation{SchemaVersion: 2}) != nil || legacy.verifyApplicationSpoolFD(leaf, f.ops.identity) == nil || legacy.verifyApplicationSpoolAck(ack) == nil {
		t.Fatal("historical slot presence contract changed")
	}
}

// TestStorageActorRoleOriginalBecomesCloseOnExec uses a real temporary file
// without starting a child and checks setup, idempotency and a consumed FD.
func TestStorageActorRoleOriginalBecomesCloseOnExec(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "role-original")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_SETFD, 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := protectStorageActorRoleFD(file); err != nil {
			t.Fatal(err)
		}
		flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("FD %d still inheritable, error %v", file.Fd(), err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if protectStorageActorRoleFD(file) == nil {
		t.Fatal("closed role original accepted")
	}
}

// TestStorageActorProjectionBirthVersions requires distinct actor-created mounts
// echoed by the joined PID1 and preserves the previous sealed-input encoding.
func TestStorageActorProjectionBirthVersions(t *testing.T) {
	f := newStorageActorSpoolFixture(t)
	owner, err := f.create(t)
	if err != nil {
		t.Fatal(err)
	}
	leaf, rec, err := owner.BirthFile()
	if err != nil {
		t.Fatal(err)
	}
	defer leaf.Close()
	ids := [2]uint64{510, 511}
	in := storageActorBirthInput{SchemaVersion: 3, Incarnation: f.reference.Incarnation, Request: f.birth, ApplicationSpool: &rec, ProjectionMounts: &ids}
	ack := storageActorNewbornObservation{SchemaVersion: 4, ApplicationSpool: &rec.Leaf, ProjectionMounts: &ids}
	if err := errors.Join(in.validateApplicationSpool(), in.verifyApplicationSpoolAck(ack)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*[2]uint64{nil, {0, 511}, {510, 0}, {510, 510}} {
		copy := in
		copy.ProjectionMounts = bad
		if copy.validateApplicationSpool() == nil {
			t.Fatal("invalid projection IDs accepted")
		}
	}
	for _, bad := range []*[2]uint64{nil, {511, 510}, {510, 515}} {
		copy := ack
		copy.ProjectionMounts = bad
		if in.verifyApplicationSpoolAck(copy) == nil {
			t.Fatal("inexact projection ACK accepted")
		}
	}
	in.SchemaVersion = 2
	if in.validateApplicationSpool() == nil {
		t.Fatal("historical schema accepted new slots")
	}
	in.ProjectionMounts = nil
	if in.validateApplicationSpool() != nil || in.verifyApplicationSpoolAck(ack) == nil {
		t.Fatal("historical scope changed")
	}
}

// TestStorageActorCgroupBirthAck requires the new private birth to return the
// original clone directory. Earlier immutable births may not gain the new slot.
func TestStorageActorCgroupBirthAck(t *testing.T) {
	f := newStorageActorSpoolFixture(t)
	owner, err := f.create(t)
	if err != nil {
		t.Fatal(err)
	}
	leaf, record, err := owner.BirthFile()
	if err != nil {
		t.Fatal(err)
	}
	defer leaf.Close()
	ids := [2]uint64{510, 511}
	group := quotaPinIdentity{Device: 6, Inode: 55, MountID: 31, UniqueMountID: 901, Magic: unix.CGROUP2_SUPER_MAGIC, Mode: unix.S_IFDIR | 0755}
	in := storageActorBirthInput{SchemaVersion: 4, Incarnation: f.reference.Incarnation, Request: f.birth, ApplicationSpool: &record, ProjectionMounts: &ids, Cgroup: group}
	ack := storageActorNewbornObservation{SchemaVersion: 5, ApplicationSpool: &record.Leaf, ProjectionMounts: &ids, CgroupOriginal: &group}
	if err := errors.Join(in.validateApplicationSpool(), in.verifyApplicationSpoolAck(ack)); err != nil {
		t.Fatal(err)
	}
	other := group
	other.UniqueMountID++
	for _, bad := range []*quotaPinIdentity{nil, &other} {
		changed := ack
		changed.CgroupOriginal = bad
		if in.verifyApplicationSpoolAck(changed) == nil {
			t.Fatal("missing or foreign clone directory accepted")
		}
	}
	in.SchemaVersion = 3
	if in.verifyApplicationSpoolAck(ack) == nil {
		t.Fatal("historical birth admitted an extra cgroup slot")
	}
}
