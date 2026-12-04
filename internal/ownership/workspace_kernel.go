package ownership

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/strictjson"
)

// WorkspaceNamespaceIdentity identifies a namespace only within the explicitly bound boot; it is never durable authority without its pin intent.
type WorkspaceNamespaceIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// Validate requires both kernel identity components before a caller may compare namespace descriptors.
func (identity WorkspaceNamespaceIdentity) Validate() error {
	if identity.Device == 0 || identity.Inode == 0 {
		return errors.New("workspace namespace identity is incomplete")
	}
	return nil
}

// WorkspacePathIdentity records one already opened directory or pin root in a specific live mount namespace, never a path to create later.
type WorkspacePathIdentity struct {
	Device  uint64 `json:"device"`
	Inode   uint64 `json:"inode"`
	MountID uint64 `json:"mount_id"`
}

// Validate rejects an incomplete live directory identity; backends separately enforce fixed modes and owner permissions.
func (identity WorkspacePathIdentity) Validate() error {
	if identity.Device == 0 || identity.Inode == 0 || identity.MountID == 0 {
		return errors.New("workspace path identity is incomplete")
	}
	return nil
}

// WorkspacePinIntent authorizes one namespace-pin attempt before any backend mutation; future parent or leaf inode values belong to the backend's subsequent journal.
type WorkspacePinIntent struct {
	SchemaVersion               uint32                     `json:"schema_version"`
	BindingSHA256               string                     `json:"binding_sha256"`
	Owner                       OwnerKey                   `json:"owner"`
	AttemptID                   domain.AttemptID           `json:"attempt_id"`
	BootID                      string                     `json:"boot_id"`
	HostMountNamespace          WorkspaceNamespaceIdentity `json:"host_mount_namespace"`
	TargetMountNamespace        WorkspaceNamespaceIdentity `json:"target_mount_namespace"`
	InitReceiptSHA256           string                     `json:"init_receipt_sha256"`
	MountNamespaceReceiptSHA256 string                     `json:"mount_namespace_receipt_sha256"`
	PinRoot                     WorkspacePathIdentity      `json:"pin_root"`
	PinKey                      string                     `json:"pin_key"`
}

// Validate checks complete pre-effect scope without pretending that a pin mount or its not-yet-created leaf already exists.
func (intent WorkspacePinIntent) Validate() error {
	if intent.SchemaVersion != 1 || !validDigest(intent.BindingSHA256) || !validDigest(intent.InitReceiptSHA256) || !validDigest(intent.MountNamespaceReceiptSHA256) || !workspaceBootID(intent.BootID) || intent.PinKey != "workspace-pin-"+intent.BindingSHA256 {
		return errors.New("workspace pin intent is incomplete")
	}
	if err := intent.Owner.Validate(); err != nil {
		return err
	}
	if intent.Owner.Target.Kind != operation.TargetContainer {
		return errors.New("workspace pin requires Container create owner")
	}
	if err := intent.AttemptID.Validate(); err != nil {
		return err
	}
	if err := intent.HostMountNamespace.Validate(); err != nil {
		return err
	}
	if err := intent.TargetMountNamespace.Validate(); err != nil {
		return err
	}
	if intent.HostMountNamespace == intent.TargetMountNamespace {
		return errors.New("workspace target namespace is the host namespace")
	}
	return intent.PinRoot.Validate()
}

// EvidenceDigest binds all validated pin intent fields; the digest authorizes no kernel presence by itself.
func (intent WorkspacePinIntent) EvidenceDigest() (string, error) {
	if err := intent.Validate(); err != nil {
		return "", err
	}
	return EvidenceDigest(intent)
}

// WorkspaceMountIntent is durable permission for one fixed attachment after a real namespace pin and rootfs readback exist.
type WorkspaceMountIntent struct {
	SchemaVersion       uint32                `json:"schema_version"`
	BindingSHA256       string                `json:"binding_sha256"`
	PinIntentSHA256     string                `json:"pin_intent_sha256"`
	PinReceiptSHA256    string                `json:"pin_receipt_sha256"`
	SourceSHA256        string                `json:"source_sha256"`
	RootfsReceiptSHA256 string                `json:"rootfs_receipt_sha256"`
	Root                WorkspacePathIdentity `json:"root"`
	TargetDirectory     WorkspacePathIdentity `json:"target_directory"`
	Target              string                `json:"target"`
	Mode                domain.WorkspaceMode  `json:"mode"`
}

// Validate confines mounting to a fully bound source, pin and already opened fixed target; backend readback must still enforce nosuid/nodev and the requested read-only bit.
func (intent WorkspaceMountIntent) Validate() error {
	if intent.SchemaVersion != 1 || intent.Target != domain.WorkspaceTarget || (intent.Mode != domain.WorkspaceReadOnly && intent.Mode != domain.WorkspaceReadWrite) {
		return errors.New("workspace mount intent target or mode differs")
	}
	for _, digest := range []string{intent.BindingSHA256, intent.PinIntentSHA256, intent.PinReceiptSHA256, intent.SourceSHA256, intent.RootfsReceiptSHA256} {
		if !validDigest(digest) {
			return errors.New("workspace mount intent lacks complete provenance")
		}
	}
	if err := intent.Root.Validate(); err != nil {
		return err
	}
	if err := intent.TargetDirectory.Validate(); err != nil {
		return err
	}
	if intent.Root == intent.TargetDirectory {
		return errors.New("workspace target cannot be rootfs root")
	}
	return nil
}

// EvidenceDigest fixes the complete authorized attachment before the backend can perform mount operations.
func (intent WorkspaceMountIntent) EvidenceDigest() (string, error) {
	if err := intent.Validate(); err != nil {
		return "", err
	}
	return EvidenceDigest(intent)
}

// WorkspaceAttachmentCleanupIntent freezes the active cleanup operation and acquisition high-watermark before any inverse, including a legitimate never-authorized mount.
type WorkspaceAttachmentCleanupIntent struct {
	SchemaVersion     uint32                `json:"schema_version"`
	BindingSHA256     string                `json:"binding_sha256"`
	Owner             OwnerKey              `json:"owner"`
	AttemptID         domain.AttemptID      `json:"attempt_id"`
	OperationID       operation.OperationID `json:"operation_id"`
	StartRevision     uint64                `json:"start_revision"`
	PinIntentSHA256   string                `json:"pin_intent_sha256"`
	MountIntentSHA256 string                `json:"mount_intent_sha256"`
}

// Validate requires an immutable cleanup fence; an empty mount intent digest is an explicit program-order fact and is checked against the durable journal.
func (intent WorkspaceAttachmentCleanupIntent) Validate() error {
	if intent.SchemaVersion != 1 || intent.StartRevision == 0 || !validDigest(intent.BindingSHA256) || !validDigest(intent.PinIntentSHA256) || (intent.MountIntentSHA256 != "" && !validDigest(intent.MountIntentSHA256)) {
		return errors.New("workspace cleanup intent is incomplete")
	}
	if err := intent.Owner.Validate(); err != nil {
		return err
	}
	if intent.Owner.Target.Kind != operation.TargetContainer {
		return errors.New("workspace cleanup requires original Container owner")
	}
	if err := intent.AttemptID.Validate(); err != nil {
		return err
	}
	return intent.OperationID.Validate()
}

// EvidenceDigest binds later independent absence observations to the exact original cleanup decision and CAS revision.
func (intent WorkspaceAttachmentCleanupIntent) EvidenceDigest() (string, error) {
	if err := intent.Validate(); err != nil {
		return "", err
	}
	return EvidenceDigest(intent)
}

const (
	// WorkspaceMountNeverAuthorized records a durable closed acquisition path, not an observed empty mount table.
	WorkspaceMountNeverAuthorized = "never_authorized"
	// WorkspaceMountNamespaceReadback records complete readback while holding the exact original namespace.
	WorkspaceMountNamespaceReadback = "namespace_readback"
	// WorkspacePinInventoryReadback records fresh closed-scope pin inventory in the same boot as the durable mount absence.
	WorkspacePinInventoryReadback = "inventory_readback"
	// WorkspaceKernelBootChanged requires an independently observed new boot plus fresh source and conflict checks.
	WorkspaceKernelBootChanged = "boot_changed"
)

// WorkspaceMountAbsenceProof persists mount cleanup before the last namespace pin may be removed; explicit booleans distinguish kernel readback from a never-authorized program path.
type WorkspaceMountAbsenceProof struct {
	SchemaVersion        uint32                     `json:"schema_version"`
	CleanupIntentSHA256  string                     `json:"cleanup_intent_sha256"`
	Method               string                     `json:"method"`
	ObservationBootID    string                     `json:"observation_boot_id"`
	HostMountNamespace   WorkspaceNamespaceIdentity `json:"host_mount_namespace"`
	TargetMountNamespace WorkspaceNamespaceIdentity `json:"target_mount_namespace"`
	SourceSHA256         string                     `json:"source_sha256"`
	SourceVerified       bool                       `json:"source_verified"`
	MountTableComplete   bool                       `json:"mount_table_complete"`
	TargetAbsent         bool                       `json:"target_absent"`
	SourceMountsAbsent   bool                       `json:"source_mounts_absent"`
	EvidenceSHA256       string                     `json:"evidence_sha256"`
}

// Validate requires explicit observation facts and keeps the never-authorized branch from fabricating namespace readback.
func (proof WorkspaceMountAbsenceProof) Validate() error {
	if proof.SchemaVersion != 1 || !validDigest(proof.CleanupIntentSHA256) || !validDigest(proof.SourceSHA256) || !validDigest(proof.EvidenceSHA256) || !workspaceBootID(proof.ObservationBootID) || !proof.SourceVerified {
		return errors.New("workspace mount absence is incomplete")
	}
	if err := proof.HostMountNamespace.Validate(); err != nil {
		return err
	}
	if err := proof.TargetMountNamespace.Validate(); err != nil {
		return err
	}
	switch proof.Method {
	case WorkspaceMountNeverAuthorized:
		if proof.MountTableComplete || proof.TargetAbsent || proof.SourceMountsAbsent {
			return errors.New("never-authorized mount cannot invent readback")
		}
	case WorkspaceMountNamespaceReadback, WorkspaceKernelBootChanged:
		if !proof.MountTableComplete || !proof.TargetAbsent || !proof.SourceMountsAbsent {
			return errors.New("workspace mount absence lacks complete readback")
		}
	default:
		return errors.New("workspace mount absence method is unsupported")
	}
	return nil
}

// EvidenceDigest identifies the complete typed mount proof, rather than its opaque backend diagnostic digest alone.
func (proof WorkspaceMountAbsenceProof) EvidenceDigest() (string, error) {
	if err := proof.Validate(); err != nil {
		return "", err
	}
	return EvidenceDigest(proof)
}

// WorkspacePinAbsenceProof closes the precise pin, helper and descriptor scope only after the mount proof is durable.
type WorkspacePinAbsenceProof struct {
	SchemaVersion       uint32                     `json:"schema_version"`
	CleanupIntentSHA256 string                     `json:"cleanup_intent_sha256"`
	MountAbsenceSHA256  string                     `json:"mount_absence_sha256"`
	Method              string                     `json:"method"`
	ObservationBootID   string                     `json:"observation_boot_id"`
	HostMountNamespace  WorkspaceNamespaceIdentity `json:"host_mount_namespace"`
	PinRoot             WorkspacePathIdentity      `json:"pin_root"`
	PinKey              string                     `json:"pin_key"`
	SourceSHA256        string                     `json:"source_sha256"`
	SourceVerified      bool                       `json:"source_verified"`
	InventoryComplete   bool                       `json:"inventory_complete"`
	PinMountAbsent      bool                       `json:"pin_mount_absent"`
	TargetEntryAbsent   bool                       `json:"target_entry_absent"`
	HelpersClosed       bool                       `json:"helpers_closed"`
	ReferencesClosed    bool                       `json:"references_closed"`
	EvidenceSHA256      string                     `json:"evidence_sha256"`
}

// Validate rejects partial pin inventory and open helper/descriptor lifetimes; backends must produce these facts from actual effect journals and readback.
func (proof WorkspacePinAbsenceProof) Validate() error {
	if proof.SchemaVersion != 1 || !validDigest(proof.CleanupIntentSHA256) || !validDigest(proof.MountAbsenceSHA256) || !validDigest(proof.SourceSHA256) || !validDigest(proof.EvidenceSHA256) || !workspaceBootID(proof.ObservationBootID) || !proof.SourceVerified || !proof.InventoryComplete || !proof.PinMountAbsent || !proof.TargetEntryAbsent || !proof.HelpersClosed || !proof.ReferencesClosed {
		return errors.New("workspace pin absence is incomplete")
	}
	if proof.Method != WorkspacePinInventoryReadback && proof.Method != WorkspaceKernelBootChanged {
		return errors.New("workspace pin absence method is unsupported")
	}
	if !strings.HasPrefix(proof.PinKey, "workspace-pin-") || !validDigest(strings.TrimPrefix(proof.PinKey, "workspace-pin-")) {
		return errors.New("workspace pin absence key differs")
	}
	if err := proof.HostMountNamespace.Validate(); err != nil {
		return err
	}
	return proof.PinRoot.Validate()
}

// EvidenceDigest identifies the full closed-scope pin observation for terminal release binding.
func (proof WorkspacePinAbsenceProof) EvidenceDigest() (string, error) {
	if err := proof.Validate(); err != nil {
		return "", err
	}
	return EvidenceDigest(proof)
}

// workspaceBootID accepts only the canonical full boot UUID and never conflates unknown or zero-filled text with a new boot.
func workspaceBootID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	compact := strings.ReplaceAll(value, "-", "")
	raw, err := hex.DecodeString(compact)
	return err == nil && len(raw) == 16 && hex.EncodeToString(raw) == compact && compact != strings.Repeat("0", 32)
}

// decodeWorkspaceKernelJSON preserves mandatory zero-valued observations and rejects explicit null even for optional objects, before semantic validation.
func decodeWorkspaceKernelJSON(raw []byte, destination any) error {
	if err := strictjson.Decode(raw, destination); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if fields == nil {
		return errors.New("workspace kernel JSON must be an object")
	}
	shape := reflect.TypeOf(destination).Elem()
	for index := 0; index < shape.NumField(); index++ {
		field := shape.Field(index)
		tag := strings.Split(field.Tag.Get("json"), ",")
		value, present := fields[tag[0]]
		optional := len(tag) > 1 && tag[1] == "omitempty"
		if (!optional && !present) || (present && bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
			return fmt.Errorf("workspace kernel field %s must be explicit and non-null", tag[0])
		}
	}
	return nil
}

// UnmarshalJSON rejects ambiguous or incomplete WorkspacePinIntent bytes before they can become durable authority.
func (value *WorkspacePinIntent) UnmarshalJSON(raw []byte) error {
	type wire WorkspacePinIntent
	var decoded wire
	if err := decodeWorkspaceKernelJSON(raw, &decoded); err != nil {
		return err
	}
	*value = WorkspacePinIntent(decoded)
	return value.Validate()
}

// UnmarshalJSON rejects ambiguous or incomplete WorkspaceMountIntent bytes before they can become durable authority.
func (value *WorkspaceMountIntent) UnmarshalJSON(raw []byte) error {
	type wire WorkspaceMountIntent
	var decoded wire
	if err := decodeWorkspaceKernelJSON(raw, &decoded); err != nil {
		return err
	}
	*value = WorkspaceMountIntent(decoded)
	return value.Validate()
}

// UnmarshalJSON rejects ambiguous or incomplete WorkspaceAttachmentCleanupIntent bytes before they can become durable authority.
func (value *WorkspaceAttachmentCleanupIntent) UnmarshalJSON(raw []byte) error {
	type wire WorkspaceAttachmentCleanupIntent
	var decoded wire
	if err := decodeWorkspaceKernelJSON(raw, &decoded); err != nil {
		return err
	}
	*value = WorkspaceAttachmentCleanupIntent(decoded)
	return value.Validate()
}

// UnmarshalJSON rejects ambiguous or incomplete WorkspaceMountAbsenceProof bytes before they can become durable authority.
func (value *WorkspaceMountAbsenceProof) UnmarshalJSON(raw []byte) error {
	type wire WorkspaceMountAbsenceProof
	var decoded wire
	if err := decodeWorkspaceKernelJSON(raw, &decoded); err != nil {
		return err
	}
	*value = WorkspaceMountAbsenceProof(decoded)
	return value.Validate()
}

// UnmarshalJSON rejects ambiguous or incomplete WorkspacePinAbsenceProof bytes before they can become durable authority.
func (value *WorkspacePinAbsenceProof) UnmarshalJSON(raw []byte) error {
	type wire WorkspacePinAbsenceProof
	var decoded wire
	if err := decodeWorkspaceKernelJSON(raw, &decoded); err != nil {
		return err
	}
	*value = WorkspacePinAbsenceProof(decoded)
	return value.Validate()
}
