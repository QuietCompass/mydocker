package ownership

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/strictjson"
)

// WorkspaceDirectoryIdentity binds a directory to a verified filesystem object, never merely its pathname.
type WorkspaceDirectoryIdentity struct {
	Inode      uint64 `json:"inode"`
	Generation uint32 `json:"generation"`
}

// WorkspaceSourceAuthority is the immutable backend readback for root-created private parent/data storage; data contents are deliberately not hashed.
type WorkspaceSourceAuthority struct {
	SchemaVersion  uint32                     `json:"schema_version"`
	WorkspaceID    domain.WorkspaceID         `json:"workspace_id"`
	Owner          OwnerKey                   `json:"owner"`
	UID            uint32                     `json:"uid"`
	GID            uint32                     `json:"gid"`
	StorageRoot    WorkspaceDirectoryIdentity `json:"storage_root"`
	Parent         WorkspaceDirectoryIdentity `json:"parent"`
	Data           WorkspaceDirectoryIdentity `json:"data"`
	FilesystemUUID string                     `json:"filesystem_uuid"`
	FilesystemType string                     `json:"filesystem_type"`
	QuotaSHA256    string                     `json:"quota_sha256,omitempty"`
}

// Validate requires exact same-filesystem, distinct directories and an independent Workspace create owner; backend callers must verify fixed modes and live identity before supplying authority.
func (source WorkspaceSourceAuthority) Validate() error {
	if err := source.Owner.Validate(); err != nil {
		return err
	}
	if err := source.WorkspaceID.Validate(); err != nil {
		return err
	}
	if (source.SchemaVersion != 1 && source.SchemaVersion != 2) || (source.SchemaVersion == 1 && source.QuotaSHA256 != "") || (source.SchemaVersion == 2 && !validDigest(source.QuotaSHA256)) || source.Owner.Target != (operation.Target{Kind: operation.TargetWorkspace, ID: string(source.WorkspaceID)}) || source.Owner.Generation != domain.InitialGeneration {
		return errors.New("workspace source schema or owner differs")
	}
	if source.UID == 0 || source.UID == ^uint32(0) || source.GID == 0 || source.GID == ^uint32(0) || source.FilesystemType != "ext4" {
		return errors.New("workspace source requires explicit non-root IDs and ext4 storage")
	}
	decodedUUID, err := hex.DecodeString(source.FilesystemUUID)
	if err != nil || len(decodedUUID) != 16 || hex.EncodeToString(decodedUUID) != source.FilesystemUUID {
		return errors.New("workspace source requires canonical full filesystem UUID")
	}
	if source.StorageRoot.Inode == 0 || source.Parent.Inode == 0 || source.Data.Inode == 0 || source.StorageRoot.Inode == source.Parent.Inode || source.StorageRoot.Inode == source.Data.Inode || source.Parent.Inode == source.Data.Inode {
		return errors.New("workspace source directories must be distinct verified stable inodes")
	}

	return nil
}

// UnmarshalJSON preserves the v1 byte vocabulary and requires an explicit,
// canonical quota commitment whenever the source was created under a project.
func (source *WorkspaceSourceAuthority) UnmarshalJSON(raw []byte) error {
	type wire WorkspaceSourceAuthority
	var decoded wire
	if err := strictjson.Decode(raw, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	_, present := fields["quota_sha256"]
	if present != (decoded.SchemaVersion == 2) || (present && !validDigest(decoded.QuotaSHA256)) {
		return errors.New("workspace quota source commitment differs from schema")
	}
	*source = WorkspaceSourceAuthority(decoded)
	return nil
}

// EvidenceDigest binds the complete validated source identity and fixed backend contract for attachment and deletion callers.
func (source WorkspaceSourceAuthority) EvidenceDigest() (string, error) {
	if err := source.Validate(); err != nil {
		return "", err
	}
	return EvidenceDigest(source)
}

// WorkspaceDeleteAuthority carries the coordinator's durable lease-free deleting fence; callers cannot substitute a later same-ID Workspace.
type WorkspaceDeleteAuthority struct {
	WorkspaceID       domain.WorkspaceID    `json:"workspace_id"`
	Owner             OwnerKey              `json:"owner"`
	DeleteOperationID operation.OperationID `json:"delete_operation_id"`
	StateRevision     uint64                `json:"state_revision"`
	SourceSHA256      string                `json:"source_sha256,omitempty"`
}

// Validate rejects missing deletion fences; an empty source digest is permitted only for cleanup of unconfirmed creating intent and must be checked by the coordinator.
func (authority WorkspaceDeleteAuthority) Validate() error {
	if err := authority.Owner.Validate(); err != nil {
		return err
	}
	if err := authority.WorkspaceID.Validate(); err != nil {
		return err
	}
	if err := authority.DeleteOperationID.Validate(); err != nil {
		return err
	}
	if authority.Owner.Target != (operation.Target{Kind: operation.TargetWorkspace, ID: string(authority.WorkspaceID)}) || authority.StateRevision == 0 || (authority.SourceSHA256 != "" && !validDigest(authority.SourceSHA256)) {
		return errors.New("workspace delete authority is incomplete")
	}
	return nil
}

// WorkspaceSourceAbsenceProof preserves the exact deletion authority alongside the backend's fresh, complete source/staging absence readback digest.
type WorkspaceSourceAbsenceProof struct {
	Authority      WorkspaceDeleteAuthority `json:"authority"`
	EvidenceSHA256 string                   `json:"evidence_sha256"`
}

// Validate checks self-contained proof shape; equality with the current deleting record remains mandatory at final state commit.
func (proof WorkspaceSourceAbsenceProof) Validate() error {
	if err := proof.Authority.Validate(); err != nil {
		return err
	}
	if !validDigest(proof.EvidenceSHA256) {
		return errors.New("workspace absence evidence is missing")
	}
	return nil
}

// UnmarshalJSON requires the raw inode-generation field even when its valid uint32 value is zero; device numbers cannot enter persistent identity.
func (identity *WorkspaceDirectoryIdentity) UnmarshalJSON(raw []byte) error {
	type wire WorkspaceDirectoryIdentity
	var value wire
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for _, name := range []string{"inode", "generation"} {
		data, present := fields[name]
		if !present || bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
			return errors.New("workspace directory identity requires explicit inode and generation")
		}
	}
	*identity = WorkspaceDirectoryIdentity(value)
	return nil
}
