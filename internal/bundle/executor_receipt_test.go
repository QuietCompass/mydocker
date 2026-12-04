//go:build linux

package bundle

import (
	"reflect"
	"testing"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// TestExecutorReceiptKeepsIndependentFilesystemContract checks the complete
// existing receipt digest recipe and rejects a different allocation owner;
// no actor incarnation or host-path authority is appended to the receipt.
func TestExecutorReceiptKeepsIndependentFilesystemContract(t *testing.T) {
	owner, err := ownership.NewOwnerKey("op-executor-bundle", operation.Target{Kind: operation.TargetContainer, ID: "receipt-container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	input := executorBundleInput(t, wallTimeHistoricalBundleInput(t, 3))
	input.RootFS.SnapshotKey = owner.Token
	value, err := bundleFromInput(input)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := ExecutorReceipt(owner, value)
	if err != nil {
		t.Fatal(err)
	}
	attrs := map[string]string{"attempt_id": string(value.Owner.AttemptID), "target_id": owner.Token, "snapshot_key": owner.Token, "image_digest": value.ImageDigest, "chain_id": value.ChainID, "rootfs_source_id": "m4b-" + owner.Token, "rootfs_view_profile": value.RootfsView.Profile}
	if receipt.LocalID != "filesystem-bundle" || receipt.Provider != ownership.ProviderFilesystem || receipt.Kind != ownership.KindBundle || receipt.Owner != owner || receipt.Adopted || !reflect.DeepEqual(receipt.Attributes, attrs) {
		t.Fatal("receipt vocabulary changed")
	}
	// This is the pre-existing filesystem receipt envelope, independently
	// instantiated so a change in the helper cannot silently break its consumers.
	digest, err := ownership.EvidenceDigest(struct {
		SchemaVersion uint32             `json:"schema_version"`
		Owner         ownership.OwnerKey `json:"owner"`
		Kind          ownership.Kind     `json:"kind"`
		LocalID       string             `json:"local_id"`
		Attributes    map[string]string  `json:"attributes"`
		Component     any                `json:"component"`
	}{ownership.SchemaVersion, owner, ownership.KindBundle, "filesystem-bundle", attrs, value})
	if err != nil || digest != receipt.EvidenceSHA256 {
		t.Fatal("independent complete component recipe differs", err)
	}
	other, err := ownership.NewOwnerKey("op-other-bundle", owner.Target, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExecutorReceipt(other, value); err == nil {
		t.Fatal("foreign owner recaptured Bundle")
	}
	value.ChecksumSHA256 = ""
	if _, err := ExecutorReceipt(owner, value); err == nil {
		t.Fatal("invalid complete Bundle received a receipt")
	}
}
