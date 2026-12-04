package provider

import (
	"errors"
	"reflect"

	"mydocker/internal/ownership"
)

// NewIOAdmissionReceipt records the complete already-verified intent binding;
// it grants neither replay writes nor release before the original cgroup absent.
func NewIOAdmissionReceipt(intent ownership.IOIntent) (ownership.Receipt, error) {
	digest, err := intent.EvidenceDigest()
	if err != nil {
		return ownership.Receipt{}, err
	}
	evidence, err := ownership.EvidenceDigest(struct {
		Schema string `json:"schema"`
		Intent string `json:"intent_sha256"`
	}{"managed_io_admission_v1", digest})
	if err != nil {
		return ownership.Receipt{}, err
	}
	receipt := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Provider: ownership.ProviderLinux, Kind: ownership.KindIOAdmission, Owner: intent.Owner, LocalID: "io-admission-" + digest[:24], EvidenceSHA256: evidence, Attributes: map[string]string{"attempt_id": string(intent.AttemptID), "sandbox_id": string(intent.SandboxID), "io_intent_sha256": digest, "io_policy_sha256": intent.PolicySHA256}}
	return receipt, receipt.Validate()
}

// ValidateIOAdmissionReceipt compares all original fields, ignoring only the
// documented one-way inventory adoption flag.
func ValidateIOAdmissionReceipt(receipt ownership.Receipt, intent ownership.IOIntent) error {
	expected, err := NewIOAdmissionReceipt(intent)
	if err != nil {
		return err
	}
	expected.Adopted = receipt.Adopted
	if !reflect.DeepEqual(receipt, expected) {
		return errors.New("I/O receipt differs from exact durable source/effect intent")
	}
	return nil
}
