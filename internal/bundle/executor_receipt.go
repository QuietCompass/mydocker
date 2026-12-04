package bundle

import (
	"errors"

	"mydocker/internal/ownership"
)

// ExecutorReceipt projects an actual validated v8 Builder publication into the
// existing filesystem Bundle receipt vocabulary. It has no actor incarnation
// fields and grants no authority to resolve its opaque source ID on the host.
// The filesystem actor retains the real Builder/namespace originals separately.
func ExecutorReceipt(owner ownership.OwnerKey, value Bundle) (ownership.Receipt, error) {
	if err := owner.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	if err := value.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	if value.SchemaVersion != ExecutorSchemaVersion || value.RootFS.SnapshotKey != owner.Token {
		return ownership.Receipt{}, errors.New("executor Bundle owner differs from actual publication")
	}
	attrs := map[string]string{"attempt_id": string(value.Owner.AttemptID), "target_id": owner.Token, "snapshot_key": value.RootFS.SnapshotKey, "image_digest": value.ImageDigest, "chain_id": value.ChainID, "rootfs_source_id": "m4b-" + owner.Token}
	if value.RootfsView != nil {
		attrs["rootfs_view_profile"] = value.RootfsView.Profile
	}
	if value.Workspace != nil {
		digest, err := value.Workspace.EvidenceDigest()
		if err != nil {
			return ownership.Receipt{}, err
		}
		attrs["workspace_binding_sha256"] = digest
	}
	const localID = "filesystem-bundle"
	digest, err := ownership.EvidenceDigest(struct {
		SchemaVersion uint32             `json:"schema_version"`
		Owner         ownership.OwnerKey `json:"owner"`
		Kind          ownership.Kind     `json:"kind"`
		LocalID       string             `json:"local_id"`
		Attributes    map[string]string  `json:"attributes"`
		Component     any                `json:"component"`
	}{ownership.SchemaVersion, owner, ownership.KindBundle, localID, attrs, value})
	if err != nil {
		return ownership.Receipt{}, err
	}
	receipt := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderFilesystem, Kind: ownership.KindBundle, LocalID: localID, Owner: owner, EvidenceSHA256: digest, Attributes: attrs}
	return receipt, receipt.Validate()
}
