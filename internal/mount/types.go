//go:build linux

package mount

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"

	"mydocker/internal/ownership"
	"mydocker/internal/snapshot"
)

const (
	// SchemaVersion preserves the legacy private-upper mount intent and record contract.
	SchemaVersion uint32 = 1
	// RootAccessSchemaVersion binds traversable snapshot roots to source and mounted-root identities.
	RootAccessSchemaVersion uint32 = 2
	// QuotaSchemaVersion additionally binds the complete Snapshot publication.
	QuotaSchemaVersion uint32 = 3
	// ExposureQuotaSchemaVersion binds the mandatory v4 Snapshot exposure protocol.
	ExposureQuotaSchemaVersion uint32 = 4
	maximumLowerDirs                  = 128
	maximumMountData                  = 64 << 10
)

// Status classifies a target by combining persisted owner intent with live mountinfo evidence.
type Status string

const (
	// StatusAbsent means no live mount exists for a proven target.
	StatusAbsent Status = "absent"
	// StatusMountedOwned means exactly one live mount matches the persisted owner and OverlayFS intent.
	StatusMountedOwned Status = "mounted_owned"
	// StatusUnknown means the live target, intent, or mount properties cannot be proven safe to control.
	StatusUnknown Status = "unknown"
	// StatusBusy means a matching owned mount rejected a prior normal unmount with EBUSY.
	StatusBusy Status = "busy"
)

// Valid reports whether status belongs to the bounded M4B mount observation set.
func (status Status) Valid() bool {
	switch status {
	case StatusAbsent, StatusMountedOwned, StatusUnknown, StatusBusy:
		return true
	default:
		return false
	}
}

// OverlaySpec is the structured OverlayFS input produced by Snapshotter.
// LowerDirs preserve their declared order; no field is interpreted as a shell fragment.
type OverlaySpec struct {
	LowerDirs  []string                           `json:"lower_dirs"`
	UpperDir   string                             `json:"upper_dir"`
	WorkDir    string                             `json:"work_dir"`
	RootAccess *RootAccessProof                   `json:"root_access,omitempty"`
	Quota      *snapshot.QuotaPublicationOriginal `json:"quota,omitempty"`
}

// Clone returns a specification whose lower-directory slice cannot alias caller state.
func (spec OverlaySpec) Clone() OverlaySpec {
	clone := spec
	clone.LowerDirs = append([]string(nil), spec.LowerDirs...)
	clone.RootAccess = spec.RootAccess.Clone()
	if spec.Quota != nil {
		value := *spec.Quota
		clone.Quota = &value
	}
	return clone
}

// Validate rejects incomplete or syntactically ambiguous OverlayFS path input.
// Manager methods additionally open every directory without following symlinks.
func (spec OverlaySpec) Validate() error {
	if err := validateQuotaSpec(spec); err != nil {
		return err
	}
	if spec.RootAccess != nil {
		if err := spec.RootAccess.Validate(); err != nil {
			return err
		}
		if filepath.Base(spec.UpperDir) != "upper" || spec.WorkDir != filepath.Join(filepath.Dir(spec.UpperDir), "work") {
			return errors.New("root access requires fixed sibling upper/work below one private parent")
		}
	}
	if len(spec.LowerDirs) == 0 || len(spec.LowerDirs) > maximumLowerDirs {
		return fmt.Errorf("overlay lower directories must contain between 1 and %d entries", maximumLowerDirs)
	}
	seen := make(map[string]struct{}, len(spec.LowerDirs)+2)
	for index, path := range spec.LowerDirs {
		if err := validateMountPath(fmt.Sprintf("lower directory %d", index), path); err != nil {
			return err
		}
		if _, duplicate := seen[path]; duplicate {
			return fmt.Errorf("%w: overlay directory %q is repeated", ErrUnsafePath, path)
		}
		seen[path] = struct{}{}
	}
	if err := validateMountPath("upper directory", spec.UpperDir); err != nil {
		return err
	}
	if err := validateMountPath("work directory", spec.WorkDir); err != nil {
		return err
	}
	if _, duplicate := seen[spec.UpperDir]; duplicate {
		return fmt.Errorf("%w: upper directory overlaps a lower directory", ErrUnsafePath)
	}
	seen[spec.UpperDir] = struct{}{}
	if _, duplicate := seen[spec.WorkDir]; duplicate {
		return fmt.Errorf("%w: work directory overlaps another overlay directory", ErrUnsafePath)
	}
	return nil
}

// Equal reports whether two specifications have identical ordered filesystem identities.
func (spec OverlaySpec) Equal(other OverlaySpec) bool {
	if (spec.Quota == nil) != (other.Quota == nil) || spec.Quota != nil && *spec.Quota != *other.Quota {
		return false
	}
	if !equalRootAccess(spec.RootAccess, other.RootAccess) || spec.UpperDir != other.UpperDir || spec.WorkDir != other.WorkDir || len(spec.LowerDirs) != len(other.LowerDirs) {
		return false
	}
	for index := range spec.LowerDirs {
		if spec.LowerDirs[index] != other.LowerDirs[index] {
			return false
		}
	}
	return true
}

// Record is the engine-facing proof of one successfully verified owned rootfs mount.
// Target is diagnostic runtime data, not authority for a later destructive operation.
type Record struct {
	SchemaVersion  uint32               `json:"schema_version"`
	TargetID       string               `json:"target_id"`
	Target         string               `json:"target"`
	Owner          ownership.OwnerKey   `json:"owner"`
	Spec           OverlaySpec          `json:"spec"`
	EvidenceSHA256 string               `json:"evidence_sha256"`
	Reused         bool                 `json:"-"`
	RootIdentity   *MountedRootIdentity `json:"root_identity,omitempty"`
}

// Clone isolates source and mounted-root proof pointers so callers cannot change retained evidence through returned records.
func (record Record) Clone() Record {
	clone := record
	clone.Spec = record.Spec.Clone()
	if record.RootIdentity != nil {
		root := *record.RootIdentity
		clone.RootIdentity = &root
	}
	return clone
}

// Validate checks the bounded record identity; cleanup still requires a fresh Inspect result.
func (record Record) Validate() error {
	if record.SchemaVersion != schemaForSpec(record.Spec) {
		return fmt.Errorf("unsupported mount record schema version %d", record.SchemaVersion)
	}
	if err := validateTargetID(record.TargetID); err != nil {
		return err
	}
	if err := validateMountPath("record target", record.Target); err != nil {
		return err
	}
	if err := record.Owner.Validate(); err != nil {
		return fmt.Errorf("record owner: %w", err)
	}
	if err := record.Spec.Validate(); err != nil {
		return err
	}
	if record.Spec.RootAccess == nil {
		if record.RootIdentity != nil {
			return errors.New("legacy mount record contains root identity")
		}
	} else if record.RootIdentity == nil || record.RootIdentity.Validate() != nil {
		return errors.New("traversable mount record lacks exact root identity")
	}
	if !validEvidenceDigest(record.EvidenceSHA256) {
		return errors.New("mount record evidence must be a lowercase SHA-256 digest")
	}
	return nil
}

// Inspection reports the safe classification of one target at observation time.
type Inspection struct {
	Owner    ownership.OwnerKey `json:"owner"`
	TargetID string             `json:"target_id,omitempty"`
	Target   string             `json:"target,omitempty"`
	Status   Status             `json:"status"`
	Record   *Record            `json:"record,omitempty"`
	Detail   string             `json:"detail,omitempty"`
}

// UnmountResult preserves the before/after evidence for one idempotent cleanup attempt.
type UnmountResult struct {
	TargetID string `json:"target_id"`
	Before   Status `json:"before"`
	After    Status `json:"after"`
}

// MountIdentity is the kernel identity of one live mount in the current mount namespace.
// MountID distinguishes successive mounts at the same path, while the device pair cross-checks
// mountinfo against statx without treating either textual paths or OverlayFS options as authority.
type MountIdentity struct {
	MountID     uint64 `json:"mount_id"`
	DeviceMajor uint32 `json:"device_major"`
	DeviceMinor uint32 `json:"device_minor"`
}

// Validate rejects zero or otherwise incomplete kernel mount identities.
func (identity MountIdentity) Validate() error {
	if identity.MountID == 0 {
		return errors.New("mount identity requires a positive mount ID")
	}
	return nil
}

// HostOps is the injectable boundary around Linux mount syscalls and mountinfo observation.
// Production uses LinuxHostOps; tests provide a deterministic in-memory implementation.
type HostOps interface {
	// Mount applies one structured filesystem mount without invoking a shell.
	Mount(source, target, filesystemType string, flags uintptr, data string) error
	// Unmount requests a normal non-lazy unmount; callers always pass flags zero.
	Unmount(target string, flags int) error
	// ReadMountInfo returns one coherent /proc/self/mountinfo snapshot for verification.
	ReadMountInfo(ctx context.Context) ([]byte, error)
	// ReadMountIdentity resolves the live directory at target with statx for mountinfo cross-checks.
	ReadMountIdentity(ctx context.Context, target string) (MountIdentity, error)
}

// validateTargetID rejects traversal, separators, whitespace, and unbounded target identifiers.
func validateTargetID(targetID string) error {
	if targetID == "" || len(targetID) > 128 || targetID == "." || targetID == ".." || strings.ContainsAny(targetID, `/\\`) {
		return fmt.Errorf("%w: target ID must be a bounded opaque identifier", ErrUnsafePath)
	}
	for _, character := range targetID {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return fmt.Errorf("%w: target ID contains whitespace or control characters", ErrUnsafePath)
		}
	}
	return nil
}

// validateMountPath applies the lexical half of the managed directory policy.
func validateMountPath(field, path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) {
		return fmt.Errorf("%w: %s must be a clean absolute non-root path", ErrUnsafePath, field)
	}
	if strings.ContainsAny(path, ",:\x00\n\r\t") {
		return fmt.Errorf("%w: %s contains an OverlayFS delimiter or control byte", ErrUnsafePath, field)
	}
	return nil
}

// validEvidenceDigest recognizes the canonical hexadecimal representation used by ownership evidence.
func validEvidenceDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}
