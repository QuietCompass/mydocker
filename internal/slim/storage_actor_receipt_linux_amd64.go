//go:build linux && amd64

package slim

import (
	"errors"
	"reflect"

	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
)

// newStorageActorReceipt binds one actual stage observation to the immutable
// actor birth. The full component remains in the same actor journal; the public
// receipt contains only a digest, never a reopenable source path or FD number.
func newStorageActorReceipt(reference providerapi.ExecutorActorReference, provider ownership.Provider, kind ownership.Kind, profile string, attributes map[string]string, component any) (ownership.Receipt, error) {
	if reference.SchemaVersion != 1 || reference.Owner.Validate() != nil || !validDigest(reference.Incarnation) || !validDigest(reference.BirthSHA256) || profile == "" {
		return ownership.Receipt{}, errors.New("actor receipt original binding incomplete")
	}
	componentSHA, err := ownership.EvidenceDigest(component)
	if err != nil {
		return ownership.Receipt{}, err
	}
	metadata := map[string]string{"profile": profile, "actor_incarnation": reference.Incarnation, "actor_birth_sha256": reference.BirthSHA256, "sandbox_id": string(reference.SandboxID), "attempt_id": string(reference.AttemptID), "component_sha256": componentSHA}
	for key, value := range attributes {
		if _, exists := metadata[key]; exists {
			return ownership.Receipt{}, errors.New("actor receipt cannot replace original binding")
		}
		metadata[key] = value
	}
	receipt := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: provider, Kind: kind, LocalID: "executor-" + string(kind), Owner: reference.Owner, Attributes: metadata}
	receipt.EvidenceSHA256, err = storageActorReceiptDigest(receipt)
	if err != nil {
		return ownership.Receipt{}, err
	}
	return receipt, receipt.Validate()
}

// storageActorReceiptDigest seals both provider and actual component digest in
// the new actor profile; legacy Linux/filesystem digest recipes are unchanged.
func storageActorReceiptDigest(receipt ownership.Receipt) (string, error) {
	return ownership.ExecutorActorReceiptDigest(receipt)
}

// requireStorageActorReceipt rejects any altered receipt, including a newly
// recomputed checksum, against the original held by the actual stage owner.
func requireStorageActorReceipt(actual, original ownership.Receipt) error {
	if actual.Validate() != nil || original.Validate() != nil || !reflect.DeepEqual(actual, original) {
		return errors.New("actor stage receipt differs from its durable original")
	}
	digest, err := storageActorReceiptDigest(actual)
	if err != nil || digest != actual.EvidenceSHA256 {
		return errors.Join(errors.New("actor stage receipt checksum differs"), err)
	}
	return nil
}
