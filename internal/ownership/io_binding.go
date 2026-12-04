package ownership

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
)

// IOObjectIdentity records one already-retained inode and both mount IDs.
// Persisted numbers never replace an action-time original descriptor.
type IOObjectIdentity struct {
	Device        uint64 `json:"device"`
	Inode         uint64 `json:"inode"`
	MountID       uint64 `json:"mount_id"`
	UniqueMountID uint64 `json:"unique_mount_id"`
	Mode          uint32 `json:"mode"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
}

// Validate requires complete live identity while permitting observed zero UID/GID.
func (identity IOObjectIdentity) Validate() error {
	if identity.Device == 0 || identity.Inode == 0 || identity.MountID == 0 || identity.UniqueMountID == 0 || identity.Mode == 0 {
		return errors.New("I/O original object identity is incomplete")
	}
	return nil
}

// IODNSOrigin binds the actual private runtime inode created before pivot to
// its read-only bind target after pivot. Source and target mounts are distinct;
// the filesystem object and generation must remain the original ones.
type IODNSOrigin struct {
	RuntimeDirectory IOObjectIdentity `json:"runtime_directory"`
	Source           IOObjectIdentity `json:"source"`
	Target           IOObjectIdentity `json:"target"`
	Generation       uint32           `json:"generation"`
}

// Validate rejects a parent-device inference or a substituted DNS target.
func (origin IODNSOrigin) Validate() error {
	for _, identity := range []IOObjectIdentity{origin.RuntimeDirectory, origin.Source, origin.Target} {
		if err := identity.Validate(); err != nil {
			return err
		}
	}
	if origin.RuntimeDirectory.Mode != 0o40700 || origin.RuntimeDirectory.UID != 0 || origin.Source.Mode != 0o100600 || origin.Source.UID != 0 || origin.Source != (IOObjectIdentity{Device: origin.Target.Device, Inode: origin.Target.Inode, MountID: origin.Source.MountID, UniqueMountID: origin.Source.UniqueMountID, Mode: origin.Target.Mode, UID: origin.Target.UID, GID: origin.Target.GID}) || origin.Source.Device != origin.RuntimeDirectory.Device || origin.Source.MountID != origin.RuntimeDirectory.MountID || origin.Source.UniqueMountID != origin.RuntimeDirectory.UniqueMountID || origin.Source.MountID == origin.Target.MountID || origin.Source.UniqueMountID == origin.Target.UniqueMountID {
		return errors.New("I/O DNS does not bind the original private runtime file")
	}
	return nil
}

// IOSourceIdentity records the exact managed storage root and current physical
// backing disk. Generation zero is an explicit valid observation.
type IOSourceIdentity struct {
	Role           string           `json:"role"`
	Object         IOObjectIdentity `json:"object"`
	FilesystemUUID string           `json:"filesystem_uuid"`
	Generation     uint32           `json:"generation"`
	MountSHA256    string           `json:"mount_sha256"`
	DiskMajor      uint32           `json:"disk_major"`
	DiskMinor      uint32           `json:"disk_minor"`
	DiskSequence   uint64           `json:"disk_sequence"`
	SysfsDevice    uint64           `json:"sysfs_device"`
	SysfsInode     uint64           `json:"sysfs_inode"`
	SysfsPath      string           `json:"sysfs_path"`
}

// Validate admits only fixed storage roles and complete same-boot disk facts.
func (source IOSourceIdentity) Validate() error {
	switch source.Role {
	case "lower", "upper", "work", "workspace", "runtime", "executor", "spool":
	default:
		return errors.New("unknown managed I/O source role")
	}
	if err := source.Object.Validate(); err != nil {
		return err
	}
	if !isLowerHex(source.FilesystemUUID, 32) || !validDigest(source.MountSHA256) || source.DiskMajor == 0 || source.DiskMajor > 4095 || source.DiskMinor > 1048575 || source.DiskSequence == 0 || source.SysfsDevice == 0 || source.SysfsInode == 0 || !strings.HasPrefix(source.SysfsPath, "/sys/devices/") || strings.Contains(source.SysfsPath, "/virtual/") || source.Object.Mode&0o170000 != 0o40000 {
		return errors.New("managed I/O source lacks complete ext4/physical disk identity")
	}
	return nil
}

// IOIntent is the immutable pre-effect record of a final managed rootfs. The
// owning create operation persists it before any controller write. It contains
// no writable FD and cannot itself authorize a reopen or a retry.
type IOIntent struct {
	SchemaVersion           uint32                     `json:"schema_version"`
	Owner                   OwnerKey                   `json:"owner"`
	SandboxID               domain.SandboxID           `json:"sandbox_id"`
	AttemptID               domain.AttemptID           `json:"attempt_id"`
	Policy                  domain.IOPolicy            `json:"policy"`
	PolicySHA256            string                     `json:"policy_sha256"`
	BootID                  string                     `json:"boot_id"`
	InitReceiptSHA256       string                     `json:"init_receipt_sha256"`
	CgroupReceiptSHA256     string                     `json:"cgroup_receipt_sha256"`
	RootfsReceiptSHA256     string                     `json:"rootfs_receipt_sha256"`
	RootfsPreparationSHA256 string                     `json:"rootfs_preparation_sha256"`
	Cgroup                  IOObjectIdentity           `json:"cgroup"`
	HostMountNamespace      WorkspaceNamespaceIdentity `json:"host_mount_namespace"`
	OverlayRoot             IOObjectIdentity           `json:"overlay_root"`
	Root                    IOObjectIdentity           `json:"root"`
	MountNamespace          WorkspaceNamespaceIdentity `json:"mount_namespace"`
	MountInfo               string                     `json:"mountinfo"`
	MountInfoSHA256         string                     `json:"mountinfo_sha256"`
	DNS                     IODNSOrigin                `json:"dns"`
	Actor                   *IOActorBinding            `json:"actor,omitempty"`
	RuntimeJoin             *IORuntimeJoin             `json:"runtime_join,omitempty"`
	WorkspaceBindingSHA256  string                     `json:"workspace_binding_sha256"`
	Sources                 []IOSourceIdentity         `json:"sources"`
}

// Validate checks full fixed-profile coverage, preserving raw mount inventory
// as evidence rather than treating its checksum as live kernel authority.
func (intent IOIntent) Validate() error {
	if (intent.SchemaVersion < 1 || intent.SchemaVersion > 3) || intent.Owner.Target.Kind != operation.TargetContainer || !workspaceBootID(intent.BootID) || len(intent.Sources) < 4 || len(intent.Sources) > 7 || len(intent.MountInfo) == 0 || len(intent.MountInfo) > 1<<20 || !validDigest(intent.MountInfoSHA256) {
		return errors.New("managed I/O intent lacks the complete fixed source profile")
	}
	if (intent.SchemaVersion == 2) != (intent.RuntimeJoin != nil) || (intent.SchemaVersion == 3) != (intent.Actor != nil) {
		return errors.New("I/O runtime original join differs from explicit intent version")
	}
	if intent.Actor != nil {
		if err := intent.Actor.Validate(); err != nil {
			return err
		}
		if intent.OverlayRoot != intent.Root {
			return errors.New("actor root differs from original namespace overlay after pivot")
		}
	} else if intent.OverlayRoot.MountID == intent.Root.MountID || intent.OverlayRoot.UniqueMountID == intent.Root.UniqueMountID {
		return errors.New("historical I/O overlay requires a separate private root mount")
	}
	if intent.RuntimeJoin != nil {
		if err := intent.RuntimeJoin.Validate(); err != nil {
			return err
		}
		if intent.RuntimeJoin.Original != intent.DNS.RuntimeDirectory {
			return errors.New("I/O runtime join does not retain the DNS original")
		}
	}
	actualMountHash := sha256.Sum256([]byte(intent.MountInfo))
	if hex.EncodeToString(actualMountHash[:]) != intent.MountInfoSHA256 {
		return errors.New("I/O mount inventory digest differs from raw evidence")
	}
	for _, err := range []error{intent.Owner.Validate(), intent.SandboxID.Validate(), intent.AttemptID.Validate(), intent.Policy.Validate(), intent.Cgroup.Validate(), intent.HostMountNamespace.Validate(), intent.OverlayRoot.Validate(), intent.Root.Validate(), intent.MountNamespace.Validate(), intent.DNS.Validate()} {
		if err != nil {
			return err
		}
	}
	if intent.HostMountNamespace == intent.MountNamespace || intent.OverlayRoot.Device != intent.Root.Device || intent.OverlayRoot.Inode != intent.Root.Inode || intent.OverlayRoot.Mode != 0o40755 || intent.Root.Mode != 0o40755 || intent.OverlayRoot.UID != 0 || intent.Root.UID != 0 {
		return errors.New("I/O original host overlay and private root are not separately bound")
	}
	digest, err := intent.Policy.EvidenceDigest()
	if err != nil || digest != intent.PolicySHA256 {
		return errors.New("I/O intent policy digest differs")
	}
	for _, digest := range []string{intent.InitReceiptSHA256, intent.CgroupReceiptSHA256, intent.RootfsReceiptSHA256, intent.RootfsPreparationSHA256} {
		if !validDigest(digest) {
			return errors.New("I/O intent omits an original receipt binding")
		}
	}
	seen := map[string]bool{}
	for index, source := range intent.Sources {
		if err := source.Validate(); err != nil {
			return err
		}
		if seen[source.Role] || index > 0 && intent.Sources[index-1].Role >= source.Role {
			return errors.New("I/O sources must be complete, unique and canonical")
		}
		seen[source.Role] = true
		if source.Role == "runtime" {
			if intent.SchemaVersion != 2 && source.Object != intent.DNS.RuntimeDirectory {
				return errors.New("historical DNS runtime directory is not the observed I/O source")
			}
			if intent.Actor != nil && (source.Generation != intent.Actor.RuntimeGeneration || source.FilesystemUUID != intent.Actor.RuntimeUUID) {
				return errors.New("actor retained runtime and host ext4 differ")
			}
			if intent.RuntimeJoin != nil && (source.Object != intent.RuntimeJoin.HostAlias || source.FilesystemUUID != intent.RuntimeJoin.FilesystemUUID || source.Generation != intent.RuntimeJoin.Generation) {
				return errors.New("I/O runtime alias differs from its actual held-FD join")
			}
		}
	}
	for _, role := range []string{"lower", "upper", "work", "runtime"} {
		if !seen[role] {
			return fmt.Errorf("I/O intent omits %s", role)
		}
	}
	if seen["executor"] != (intent.Actor != nil) || seen["spool"] != (intent.Actor != nil) {
		return errors.New("I/O static shim or application spool differs from selected profile")
	}
	if seen["workspace"] != (intent.WorkspaceBindingSHA256 != "") || intent.WorkspaceBindingSHA256 != "" && !validDigest(intent.WorkspaceBindingSHA256) {
		return errors.New("I/O Workspace source differs from its exclusive binding")
	}
	return nil
}

// ValidateActorWorkspaceBinding joins the immutable exclusive lease to the
// actual ext4 directory captured as the seventh device source. Callers first
// validate the complete intent, including its unique, sorted source roles.
func (intent IOIntent) ValidateActorWorkspaceBinding(binding *WorkspaceAttachmentBinding) error {
	if intent.Actor == nil {
		return errors.New("Executor I/O lacks an actor")
	}
	if binding == nil {
		if intent.WorkspaceBindingSHA256 != "" {
			return errors.New("unrequested Workspace I/O source")
		}
		return nil
	}
	digest, err := binding.EvidenceDigest()
	if err != nil || binding.Source.SchemaVersion != 2 || digest != intent.WorkspaceBindingSHA256 || binding.Owner != intent.Owner || binding.AttemptID != intent.AttemptID || binding.SandboxID != intent.SandboxID {
		return errors.New("I/O claim differs from original quota Workspace lease")
	}
	for _, src := range intent.Sources {
		if src.Role == "workspace" && src.Object.Inode == binding.Source.Data.Inode && src.Generation == binding.Source.Data.Generation && src.FilesystemUUID == binding.Source.FilesystemUUID && src.Object.UID == binding.Source.UID && src.Object.GID == binding.Source.GID {
			return nil
		}
	}
	return errors.New("Workspace I/O lacks original quota data directory")
}

// Clone isolates the source inventory from mutable caller slices.
func (intent IOIntent) Clone() IOIntent {
	intent.Sources = append([]IOSourceIdentity(nil), intent.Sources...)
	if intent.Actor != nil {
		v := *intent.Actor
		intent.Actor = &v
	}
	if intent.RuntimeJoin != nil {
		value := *intent.RuntimeJoin
		intent.RuntimeJoin = &value
	}
	return intent
}

// EvidenceDigest binds the one-shot pre-effect plan without granting permission
// to write it again after an unknown or partially applied outcome.
func (intent IOIntent) EvidenceDigest() (string, error) {
	if err := intent.Validate(); err != nil {
		return "", err
	}
	if intent.SchemaVersion == 3 {
		// The actor version binds the exact 64-bit device, mount and inode numbers.
		raw, err := json.Marshal(intent)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:]), nil
	}
	return EvidenceDigest(intent)
}

// UnmarshalJSON rejects omitted zero observations and unknown/null vocabulary.
func (identity *IOObjectIdentity) UnmarshalJSON(raw []byte) error {
	type wire IOObjectIdentity
	var value wire
	if err := decodeWorkspaceKernelJSON(raw, &value); err != nil {
		return err
	}
	*identity = IOObjectIdentity(value)
	return identity.Validate()
}

// UnmarshalJSON preserves the full source/target DNS evidence on reload.
func (origin *IODNSOrigin) UnmarshalJSON(raw []byte) error {
	type wire IODNSOrigin
	var value wire
	if err := decodeWorkspaceKernelJSON(raw, &value); err != nil {
		return err
	}
	*origin = IODNSOrigin(value)
	return origin.Validate()
}

// UnmarshalJSON requires actual generation and diskseq fields even when zero
// is permitted for generation; no deserialization creates a live lease.
func (source *IOSourceIdentity) UnmarshalJSON(raw []byte) error {
	type wire IOSourceIdentity
	var value wire
	if err := decodeWorkspaceKernelJSON(raw, &value); err != nil {
		return err
	}
	*source = IOSourceIdentity(value)
	return source.Validate()
}

// UnmarshalJSON bounds the complete intent and rejects incomplete stored plans.
func (intent *IOIntent) UnmarshalJSON(raw []byte) error {
	if len(raw) > 2<<20 {
		return errors.New("I/O intent exceeds its evidence bound")
	}
	type wire IOIntent
	var value wire
	if err := decodeWorkspaceKernelJSON(raw, &value); err != nil {
		return err
	}
	*intent = IOIntent(value)
	return intent.Validate()
}

// isLowerHex checks an exact diagnostic UUID representation without accepting
// an all-empty, aliased or upper-case identity.
func isLowerHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	nonzero := false
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

// OriginalReceiptDigest binds the complete original acquisition while ignoring
// only the one-way adoption marker used by the authoritative resource inventory.
func OriginalReceiptDigest(receipt Receipt) (string, error) {
	if err := receipt.Validate(); err != nil {
		return "", err
	}
	receipt = receipt.Clone()
	receipt.Adopted = false
	return EvidenceDigest(receipt)
}
