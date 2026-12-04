//go:build linux

package mount

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"mydocker/internal/strictjson"
)

// RootAccessProfile fixes an upper root of 0755 behind an owned 0700 parent, with a distinct 0700 work directory.
const RootAccessProfile = "traversable-root-v1"

// RootDirectoryIdentity is source authority supplied by a verified snapshot, never discovered from an arbitrary permissive directory.
type RootDirectoryIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// RootAccessProof binds the only new root-access policy to its exact private parent and writable sibling directory identities.
type RootAccessProof struct {
	Profile string                `json:"profile"`
	Parent  RootDirectoryIdentity `json:"parent"`
	Upper   RootDirectoryIdentity `json:"upper"`
	Work    RootDirectoryIdentity `json:"work"`
}

// Clone returns an independent proof and preserves nil as the schema-1 policy discriminator.
func (proof *RootAccessProof) Clone() *RootAccessProof {
	if proof == nil {
		return nil
	}
	copy := *proof
	return &copy
}

// Validate rejects incomplete, overlapping or cross-filesystem source authority before any mount can be attempted.
func (proof RootAccessProof) Validate() error {
	if proof.Profile != RootAccessProfile || proof.Parent.Device == 0 || proof.Parent.Inode == 0 || proof.Upper.Inode == 0 || proof.Work.Inode == 0 || proof.Parent.Device != proof.Upper.Device || proof.Parent.Device != proof.Work.Device || proof.Parent.Inode == proof.Upper.Inode || proof.Parent.Inode == proof.Work.Inode || proof.Upper.Inode == proof.Work.Inode {
		return errors.New("root access policy or source identities differ")
	}
	return nil
}

// equalRootAccess compares explicit immutable policies without allowing nil to acquire new authority.
func equalRootAccess(left, right *RootAccessProof) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

// schemaForSpec selects the on-disk contract from explicit source authority; old specs always retain schema 1.
func schemaForSpec(spec OverlaySpec) uint32 {
	if spec.Quota != nil {
		return spec.Quota.SchemaVersion
	}
	if spec.RootAccess != nil {
		return RootAccessSchemaVersion
	}
	return SchemaVersion
}

// MountedRootIdentity captures inode, full type/mode and UID from the same descriptor as its statx mount identity.
// Production is rootful, so the expected effective daemon UID is zero; injected unprivileged tests retain their own UID.
type MountedRootIdentity struct {
	MountIdentity MountIdentity `json:"mount_identity"`
	Inode         uint64        `json:"inode"`
	Mode          uint32        `json:"mode"`
	UID           uint32        `json:"uid"`
}

// Validate requires the fixed traversable root policy and a complete current-namespace mount identity.
func (identity MountedRootIdentity) Validate() error {
	if err := identity.MountIdentity.Validate(); err != nil {
		return err
	}
	if identity.Inode == 0 || identity.Mode != unix.S_IFDIR|0o755 || identity.UID != uint32(os.Geteuid()) {
		return errors.New("mounted root inode, exact mode or daemon UID differs")
	}
	return nil
}

// UnmarshalJSON requires explicit zero-valued UID and device fields, rather than accepting omitted observations as a valid kernel readback.
func (identity *MountedRootIdentity) UnmarshalJSON(payload []byte) error {
	type wireIdentity MountedRootIdentity
	var decoded wireIdentity
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	if err := requireRootAccessFields(payload, "mount_identity", "inode", "mode", "uid"); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	if err := requireRootAccessFields(fields["mount_identity"], "mount_id", "device_major", "device_minor"); err != nil {
		return err
	}
	*identity = MountedRootIdentity(decoded)
	return nil
}

// RootAccessHostOps is mandatory only for new root-access mounts; old HostOps implementations remain usable for schema-1 records.
type RootAccessHostOps interface {
	ReadMountedRootIdentity(context.Context, string) (MountedRootIdentity, error)
}

// rootAccessObservation is included in new mount evidence only after exact source and actual mounted-root readback succeed.
type rootAccessObservation struct {
	Source RootAccessProof     `json:"source"`
	Root   MountedRootIdentity `json:"root"`
}

// ReadMountedRootIdentity reads one no-follow retained directory, then reopens its path to reject replacement while preserving all close failures.
func (LinuxHostOps) ReadMountedRootIdentity(ctx context.Context, target string) (identity MountedRootIdentity, resultErr error) {
	if err := contextError(ctx); err != nil {
		return identity, err
	}
	if err := validateMountPath("mounted root", target); err != nil {
		return identity, err
	}
	file, err := openDirectoryNoSymlink(target)
	if err != nil {
		return identity, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			identity = MountedRootIdentity{}
		}
	}()
	identity, err = readRootIdentityFD(file)
	if err != nil {
		return MountedRootIdentity{}, err
	}
	reopened, err := openDirectoryNoSymlink(target)
	if err != nil {
		return MountedRootIdentity{}, err
	}
	again, readErr := readRootIdentityFD(reopened)
	if err := errors.Join(readErr, reopened.Close()); err != nil {
		return MountedRootIdentity{}, err
	}
	if identity != again {
		return MountedRootIdentity{}, errors.New("mounted root path changed during descriptor readback")
	}
	if err := contextError(ctx); err != nil {
		return MountedRootIdentity{}, err
	}
	return identity, nil
}

// readRootIdentityFD obtains all root observations with one statx on the held descriptor; absent kernel fields never become zero defaults.
func readRootIdentityFD(file *os.File) (MountedRootIdentity, error) {
	var stat unix.Statx_t
	mask := unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_INO | unix.STATX_MNT_ID
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT, mask, &stat); err != nil {
		return MountedRootIdentity{}, err
	}
	if stat.Mask&uint32(mask) != uint32(mask) {
		return MountedRootIdentity{}, errors.New("statx omitted required mounted-root identity fields")
	}
	identity := MountedRootIdentity{MountIdentity: MountIdentity{MountID: stat.Mnt_id, DeviceMajor: stat.Dev_major, DeviceMinor: stat.Dev_minor}, Inode: stat.Ino, Mode: uint32(stat.Mode), UID: stat.Uid}
	if err := identity.Validate(); err != nil {
		return MountedRootIdentity{}, err
	}
	return identity, nil
}

// validateRootAccessSources verifies the exact fixed sibling layout through one held parent and rechecks that parent path without adopting replacement directories.
func validateRootAccessSources(spec OverlaySpec) (resultErr error) {
	if err := spec.Validate(); err != nil {
		return err
	}
	if spec.RootAccess == nil {
		return errors.New("root access source proof is missing")
	}
	directory := filepath.Dir(spec.UpperDir)
	parent, err := openDirectoryNoSymlink(directory)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	if err := verifyRootSourceFD(parent, spec.RootAccess.Parent, 0o700); err != nil {
		return err
	}
	for _, item := range []struct {
		name     string
		identity RootDirectoryIdentity
		mode     uint32
	}{{"upper", spec.RootAccess.Upper, 0o755}, {"work", spec.RootAccess.Work, 0o700}} {
		fd, err := unix.Openat(int(parent.Fd()), item.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		file := os.NewFile(uintptr(fd), item.name)
		if err := errors.Join(verifyRootSourceFD(file, item.identity, item.mode), file.Close()); err != nil {
			return fmt.Errorf("root access %s: %w", item.name, err)
		}
	}
	reopened, err := openDirectoryNoSymlink(directory)
	if err != nil {
		return err
	}
	return errors.Join(verifyRootSourceFD(reopened, spec.RootAccess.Parent, 0o700), reopened.Close())
}

// verifyRootSourceFD checks fixed permission, owner and device/inode from one held source descriptor.
func verifyRootSourceFD(file *os.File, expected RootDirectoryIdentity, mode uint32) error {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	if stat.Mode != unix.S_IFDIR|mode || stat.Uid != uint32(os.Geteuid()) || uint64(stat.Dev) != expected.Device || stat.Ino != expected.Inode {
		return errors.New("root access source mode, owner or inode differs")
	}
	return nil
}

// UnmarshalJSON rejects null authority even before version pairing; missing root_access remains the exact historical representation.
func (spec *OverlaySpec) UnmarshalJSON(payload []byte) error {
	type wireSpec OverlaySpec
	var decoded wireSpec
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	if err := rejectNullRootField(payload, "root_access"); err != nil {
		return err
	}
	if err := rejectNullRootField(payload, "quota"); err != nil {
		return err
	}
	*spec = OverlaySpec(decoded)
	return nil
}

// UnmarshalJSON preserves legacy wire omission while rejecting new proof vocabulary under a schema-1 record.
func (record *Record) UnmarshalJSON(payload []byte) error {
	type wireRecord Record
	var decoded wireRecord
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	if _, present := fields["root_identity"]; present && decoded.SchemaVersion == SchemaVersion {
		return errors.New("legacy mount record contains root_identity vocabulary")
	}
	if err := rejectNullRootField(payload, "root_identity"); err != nil {
		return err
	}
	value := Record(decoded)
	if err := value.Validate(); err != nil {
		return err
	}
	*record = value
	return nil
}

// rejectNullRootField distinguishes omission of a legacy extension from an explicit null authority claim.
func rejectNullRootField(payload []byte, name string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	if raw, present := fields[name]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return fmt.Errorf("%s must not be null", name)
	}
	return nil
}

// requireRootAccessFields requires explicit observations including legitimate zero-valued kernel fields.
func requireRootAccessFields(payload []byte, names ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	for _, name := range names {
		raw, present := fields[name]
		if !present || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return fmt.Errorf("mounted-root observation requires %s", name)
		}
	}
	return nil
}
