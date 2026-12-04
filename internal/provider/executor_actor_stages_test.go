package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
)

// executorActorStageReceipt supplies structural metadata for request validation;
// the real actor must still match its complete original journal and held FDs.
func executorActorStageReceipt(t *testing.T, reference ExecutorActorReference, provider ownership.Provider, kind ownership.Kind, profile string) ownership.Receipt {
	t.Helper()
	receipt := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Owner: reference.Owner, Provider: provider, Kind: kind, LocalID: "executor-" + string(kind), EvidenceSHA256: strings.Repeat("e", 64), Attributes: map[string]string{"profile": profile, "actor_incarnation": reference.Incarnation, "actor_birth_sha256": reference.BirthSHA256, "sandbox_id": string(reference.SandboxID), "attempt_id": string(reference.AttemptID)}}
	if err := receipt.Validate(); err != nil {
		t.Fatal(err)
	}
	return receipt
}

// TestExecutorActorStageRequestsKeepDistinctBirthAndEffect binds each actual
// stage contract independently, then changes a still-valid birth reference to
// show that no later phase can overwrite the original create fingerprint.
func TestExecutorActorStageRequestsKeepDistinctBirthAndEffect(t *testing.T) {
	birth := executorNewbornFixture(t)
	digest, err := birth.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	reference := ExecutorActorReference{SchemaVersion: 1, Incarnation: strings.Repeat("a", 64), Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, BirthSHA256: digest}
	process := executorActorStageReceipt(t, reference, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1")
	pid := executorActorStageReceipt(t, reference, ownership.ProviderLinux, ownership.KindPIDNamespace, "executor-namespace-v1")
	mount := executorActorStageReceipt(t, reference, ownership.ProviderLinux, ownership.KindMountNamespace, "executor-namespace-v1")
	pin := executorActorStageReceipt(t, reference, ownership.ProviderLinux, ownership.KindMountNamespacePin, "executor-namespace-v1")
	snapshot := executorActorStageReceipt(t, reference, ownership.ProviderFilesystem, ownership.KindSnapshot, "namespace-executor-v1")
	bundle := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Owner: birth.Owner, Provider: ownership.ProviderFilesystem, Kind: ownership.KindBundle, LocalID: "bundle", EvidenceSHA256: strings.Repeat("e", 64), Attributes: map[string]string{"bundle_checksum": strings.Repeat("f", 64)}}
	if err := bundle.Validate(); err != nil {
		t.Fatal(err)
	}
	configuration := []byte(`{"schema_version":8}`)
	sum := sha256.Sum256(configuration)
	tests := map[string]func(ExecutorActorReference) error{
		"pid": func(ref ExecutorActorReference) error {
			return (ExecutorNamespaceRequest{ref, process, isolation.NamespacePID}).ValidateFor(reference.Incarnation, birth)
		},
		"mount": func(ref ExecutorActorReference) error {
			return (ExecutorNamespaceRequest{ref, process, isolation.NamespaceMount}).ValidateFor(reference.Incarnation, birth)
		},
		"pin": func(ref ExecutorActorReference) error {
			return (ExecutorPinRequest{ref, process, pid, mount}).ValidateFor(reference.Incarnation, birth)
		},
		"snapshot": func(ref ExecutorActorReference) error {
			return (ExecutorSnapshotRequest{ref, pin}).ValidateFor(reference.Incarnation, birth)
		},
		"overlay": func(ref ExecutorActorReference) error {
			return (ExecutorOverlayRequest{ref, snapshot}).ValidateFor(reference.Incarnation, birth)
		},
		"finalize": func(ref ExecutorActorReference) error {
			return (ExecutorFinalizeRequest{ref, bundle, configuration, hex.EncodeToString(sum[:])}).ValidateFor(reference.Incarnation, birth)
		},
	}
	for name, validate := range tests {
		t.Run(name, func(t *testing.T) {
			if err := validate(reference); err != nil {
				t.Fatal(err)
			}
			changed := reference
			changed.BirthSHA256 = strings.Repeat("f", 64)
			if err := validate(changed); err == nil {
				t.Fatal("phase substituted another create fingerprint")
			}
		})
	}
	if err := (ExecutorNamespaceRequest{reference, process, isolation.NamespaceUTS}).ValidateFor(reference.Incarnation, birth); err == nil {
		t.Fatal("Attempt requested Sandbox namespace authority")
	}
	if err := (ExecutorPinRequest{reference, process, mount, pid}).ValidateFor(reference.Incarnation, birth); err == nil {
		t.Fatal("crossed PID/mount receipts admitted")
	}
	if err := (ExecutorSnapshotRequest{reference, mount}).ValidateFor(reference.Incarnation, birth); err == nil {
		t.Fatal("namespace receipt substituted for actual pin")
	}
	if err := (ExecutorOverlayRequest{reference, pin}).ValidateFor(reference.Incarnation, birth); err == nil {
		t.Fatal("pin substituted for prepared source")
	}
	changed := append([]byte(nil), configuration...)
	changed[len(changed)-2] = '9'
	if err := (ExecutorFinalizeRequest{reference, bundle, changed, hex.EncodeToString(sum[:])}).ValidateFor(reference.Incarnation, birth); err == nil {
		t.Fatal("final bytes changed after builder digest")
	}
}

// TestExecutorActorFinalizeKeepsIndependentBuilderReceipt requires a real
// Builder-shaped dependency without actor metadata. Mutations cannot substitute
// another provider/kind/owner or an adopted receipt, even with valid wire bytes.
func TestExecutorActorFinalizeKeepsIndependentBuilderReceipt(t *testing.T) {
	birth := executorNewbornFixture(t)
	digest, err := birth.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	reference := ExecutorActorReference{SchemaVersion: 1, Incarnation: strings.Repeat("a", 64), Owner: birth.Owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, BirthSHA256: digest}
	config := []byte(`{"schema_version":8}`)
	sum := sha256.Sum256(config)
	good := ExecutorFinalizeRequest{Reference: reference, Bundle: ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Owner: birth.Owner, Provider: ownership.ProviderFilesystem, Kind: ownership.KindBundle, LocalID: "bundle", EvidenceSHA256: strings.Repeat("b", 64)}, Configuration: config, ConfigurationSHA256: hex.EncodeToString(sum[:])}
	if err := good.ValidateFor(reference.Incarnation, birth); err != nil {
		t.Fatal("independent Builder receipt rejected", err)
	}
	for _, scenario := range []string{"provider", "kind", "owner", "adopted", "digest", "trailing", "oversize"} {
		t.Run(scenario, func(t *testing.T) {
			candidate := good
			candidate.Bundle = good.Bundle.Clone()
			candidate.Configuration = append([]byte(nil), good.Configuration...)
			switch scenario {
			case "provider":
				candidate.Bundle.Provider = ownership.ProviderLinux
			case "kind":
				candidate.Bundle.Kind = ownership.KindOverlayMount
			case "owner":
				candidate.Bundle.Owner = birth.SandboxNamespaces.UTS.Owner
			case "adopted":
				candidate.Bundle.Adopted = true
			case "digest":
				candidate.ConfigurationSHA256 = strings.Repeat("c", 64)
			case "trailing":
				candidate.Configuration = append(candidate.Configuration, ' ')
				sum := sha256.Sum256(candidate.Configuration)
				candidate.ConfigurationSHA256 = hex.EncodeToString(sum[:])
			case "oversize":
				candidate.Configuration = []byte(`"` + strings.Repeat("x", 1<<20) + `"`)
				sum := sha256.Sum256(candidate.Configuration)
				candidate.ConfigurationSHA256 = hex.EncodeToString(sum[:])
			}
			if err := candidate.ValidateFor(reference.Incarnation, birth); err == nil {
				t.Fatal("crossed final Builder/config transport admitted")
			}
		})
	}
}
