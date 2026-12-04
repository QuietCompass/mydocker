package ownership

import (
	"fmt"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/rollback"
)

// testReceipt constructs one valid pending host acquisition for ownership contract tests.
func testReceipt(t *testing.T) Receipt {
	t.Helper()
	owner, err := NewOwnerKey("op-owner", operation.Target{Kind: operation.TargetSandbox, ID: "sandbox-owner"}, domain.InitialGeneration)
	if err != nil {
		t.Fatalf("NewOwnerKey() error = %v", err)
	}
	evidence, err := EvidenceDigest(map[string]any{"pid": 42, "kind": "keeper"})
	if err != nil {
		t.Fatalf("EvidenceDigest() error = %v", err)
	}
	return Receipt{
		SchemaVersion: SchemaVersion, Provider: ProviderLinux, Kind: KindKeeperProcess,
		LocalID: "keeper-42", Owner: owner, EvidenceSHA256: evidence,
		Attributes: map[string]string{"pid": "42"},
	}
}

// TestOwnerKeyIsDeterministicAndBound verifies tokens are stable and change with any ownership field.
func TestOwnerKeyIsDeterministicAndBound(t *testing.T) {
	target := operation.Target{Kind: operation.TargetSandbox, ID: "sandbox-owner"}
	first, err := NewOwnerKey("op-owner", target, 1)
	if err != nil {
		t.Fatalf("NewOwnerKey() error = %v", err)
	}
	second, _ := NewOwnerKey("op-owner", target, 1)
	changed, _ := NewOwnerKey("op-other", target, 1)
	if first != second || first.Token == changed.Token {
		t.Fatalf("owner tokens = (%#v, %#v, %#v)", first, second, changed)
	}
	invalid := first
	invalid.Generation = 2
	if err := invalid.Validate(); err == nil {
		t.Fatal("OwnerKey.Validate() accepted a token bound to another generation")
	}
}

// TestReceiptAdoptionAndClone verifies ownership transfer is explicit and caller attributes cannot alias state.
func TestReceiptAdoptionAndClone(t *testing.T) {
	receipt := testReceipt(t)
	if err := receipt.Validate(); err != nil {
		t.Fatalf("Receipt.Validate() error = %v", err)
	}
	adopted, err := receipt.Adopt()
	if err != nil || !adopted.Adopted || receipt.Adopted {
		t.Fatalf("Receipt.Adopt() = (%#v, %v)", adopted, err)
	}
	clone := receipt.Clone()
	clone.Attributes["pid"] = "99"
	if reflect.DeepEqual(clone.Attributes, receipt.Attributes) {
		t.Fatal("Receipt.Clone() retained attribute alias")
	}
}

// TestReleaseBindsAbsenceEvidenceToDelete verifies cleanup proof retains the immutable acquisition identity.
func TestReleaseBindsAbsenceEvidenceToDelete(t *testing.T) {
	receipt, err := testReceipt(t).Adopt()
	if err != nil {
		t.Fatalf("Receipt.Adopt() setup error = %v", err)
	}
	release, err := NewRelease("op-delete-owner", receipt, map[string]any{"presence": "absent", "verified": true})
	if err != nil {
		t.Fatalf("NewRelease() error = %v", err)
	}
	clone := release.Clone()
	clone.Resource.Attributes["pid"] = "99"
	if reflect.DeepEqual(clone.Resource.Attributes, release.Resource.Attributes) {
		t.Fatal("Release.Clone() retained nested receipt aliases")
	}
	wrongOperation := release
	wrongOperation.CleanupOperationID = ""
	if err := wrongOperation.Validate(); err == nil {
		t.Fatal("Release.Validate() accepted an empty cleanup operation")
	}
	pending := release
	pending.Resource.Adopted = false
	if err := pending.Validate(); err == nil {
		t.Fatal("Release.Validate() accepted a pending acquisition receipt")
	}
	tampered := release
	tampered.EvidenceSHA256 = "bad"
	if err := tampered.Validate(); err == nil {
		t.Fatal("Release.Validate() accepted malformed absence evidence")
	}
}

// TestReceiptJournalProfilesRequireCompleteDependencyOrder verifies partial and reordered M2 inventories fail closed.
func TestReceiptJournalProfilesRequireCompleteDependencyOrder(t *testing.T) {
	base := testReceipt(t)
	base.Owner, _ = NewOwnerKey("op-profile", operation.Target{Kind: operation.TargetSandbox, ID: "sandbox-profile"}, domain.InitialGeneration)
	kinds := []Kind{KindSandboxCgroup, KindKeeperCgroup, KindKeeperProcess, KindUTSNamespace, KindIPCNamespace, KindNetworkNamespace}
	receipts := make([]Receipt, len(kinds))
	for index, kind := range kinds {
		receipt := base.Clone()
		receipt.Provider = ProviderLinux
		if kind == KindSandboxCgroup || kind == KindKeeperCgroup {
			receipt.Provider = ProviderCgroupV2
		}
		receipt.Kind = kind
		receipt.LocalID = fmt.Sprintf("profile-%d", index)
		receipts[index] = receipt
	}
	if err := ValidateReceiptJournalProfile(operation.TargetSandbox, receipts); err != nil {
		t.Fatalf("ValidateReceiptJournalProfile(complete) error = %v", err)
	}
	if err := ValidateReceiptJournalProfile(operation.TargetSandbox, receipts[:2]); err == nil {
		t.Fatal("ValidateReceiptJournalProfile() accepted a partial profile")
	}
	if err := ValidateReceiptJournalPrefix(operation.TargetSandbox, receipts[:2]); err != nil {
		t.Fatalf("ValidateReceiptJournalPrefix(valid prefix) error = %v", err)
	}
	reordered := append([]Receipt(nil), receipts...)
	reordered[2], reordered[3] = reordered[3], reordered[2]
	if err := ValidateReceiptJournalProfile(operation.TargetSandbox, reordered); err == nil {
		t.Fatal("ValidateReceiptJournalProfile() accepted reordered dependencies")
	}
	if err := ValidateReceiptJournalPrefix(operation.TargetSandbox, reordered[:3]); err == nil {
		t.Fatal("ValidateReceiptJournalPrefix() accepted reordered dependencies")
	}
}

// TestBridgeSandboxReceiptProfileSelectsAtSeventhEntry verifies the legacy
// six-resource profile remains valid while a seventh allocation receipt
// irreversibly selects the ordered eleven-resource M4C bridge profile.
func TestBridgeSandboxReceiptProfileSelectsAtSeventhEntry(t *testing.T) {
	base := testReceipt(t)
	base.Owner, _ = NewOwnerKey("op-bridge-profile", operation.Target{Kind: operation.TargetSandbox, ID: "sandbox-bridge-profile"}, domain.InitialGeneration)
	entries := []struct {
		provider Provider
		kind     Kind
	}{
		{ProviderCgroupV2, KindSandboxCgroup},
		{ProviderCgroupV2, KindKeeperCgroup},
		{ProviderLinux, KindKeeperProcess},
		{ProviderLinux, KindUTSNamespace},
		{ProviderLinux, KindIPCNamespace},
		{ProviderLinux, KindNetworkNamespace},
		{ProviderNetwork, KindNetworkAllocation},
		{ProviderNetwork, KindNetworkLink},
		{ProviderNetwork, KindBridgeAttachment},
		{ProviderNetwork, KindNetworkConfiguration},
		{ProviderNetwork, KindFirewallRules},
	}
	receipts := make([]Receipt, 0, len(entries))
	for index, entry := range entries {
		receipt := base.Clone()
		receipt.Provider = entry.provider
		receipt.Kind = entry.kind
		receipt.LocalID = fmt.Sprintf("bridge-profile-%d", index)
		receipts = append(receipts, receipt)
	}

	if err := ValidateReceiptJournalProfile(operation.TargetSandbox, receipts[:6]); err != nil {
		t.Fatalf("ValidateReceiptJournalProfile(legacy six) error = %v", err)
	}
	for length := 0; length <= len(receipts); length++ {
		if err := ValidateReceiptJournalPrefix(operation.TargetSandbox, receipts[:length]); err != nil {
			t.Fatalf("ValidateReceiptJournalPrefix(bridge length %d) error = %v", length, err)
		}
	}
	if err := ValidateReceiptJournalProfile(operation.TargetSandbox, receipts); err != nil {
		t.Fatalf("ValidateReceiptJournalProfile(bridge eleven) error = %v", err)
	}

	wrongBranch := append([]Receipt(nil), receipts[:7]...)
	wrongBranch[6] = receipts[7]
	if err := ValidateReceiptJournalPrefix(operation.TargetSandbox, wrongBranch); err == nil {
		t.Fatal("ValidateReceiptJournalPrefix() accepted a seventh link receipt without allocation")
	}
	partialComplete := receipts[:10]
	if err := ValidateReceiptJournalProfile(operation.TargetSandbox, partialComplete); err == nil {
		t.Fatal("ValidateReceiptJournalProfile() accepted a partial bridge profile")
	}
	mixedAdoption := append([]Receipt(nil), receipts...)
	mixedAdoption[0].Adopted = true
	if err := ValidateReceiptJournalPrefix(operation.TargetSandbox, mixedAdoption); err == nil {
		t.Fatal("ValidateReceiptJournalPrefix() accepted mixed pending and adopted receipts")
	}
	adopted := make([]Receipt, len(receipts))
	for index, receipt := range receipts {
		var err error
		adopted[index], err = receipt.Adopt()
		if err != nil {
			t.Fatalf("Receipt.Adopt(%d) error = %v", index, err)
		}
	}
	if err := ValidateReceiptJournalProfile(operation.TargetSandbox, adopted); err != nil {
		t.Fatalf("ValidateReceiptJournalProfile(adopted bridge) error = %v", err)
	}
}

// TestNetworkProviderKindsRequireTheirExactInverseActions verifies durable
// network cleanup descriptors cannot cross resource roles or providers.
func TestNetworkProviderKindsRequireTheirExactInverseActions(t *testing.T) {
	base := testReceipt(t)
	base.Owner, _ = NewOwnerKey("op-network-actions", operation.Target{Kind: operation.TargetSandbox, ID: "sandbox-network-actions"}, domain.InitialGeneration)
	routes := []struct {
		kind   Kind
		action Action
	}{
		{kind: KindNetworkAllocation, action: ActionReleaseNetworkAllocation},
		{kind: KindNetworkLink, action: ActionDeleteNetworkLink},
		{kind: KindBridgeAttachment, action: ActionDetachBridge},
		{kind: KindNetworkConfiguration, action: ActionRemoveNetworkConfiguration},
		{kind: KindFirewallRules, action: ActionRemoveFirewallRules},
	}
	for index, route := range routes {
		receipt := base.Clone()
		receipt.Provider = ProviderNetwork
		receipt.Kind = route.kind
		receipt.LocalID = fmt.Sprintf("network-action-%d", index)
		if !route.action.Valid() || !route.action.ValidFor(receipt.Provider, receipt.Kind) {
			t.Fatalf("action %q is not valid for %s/%s", route.action, receipt.Provider, receipt.Kind)
		}
		descriptor, err := InverseDescriptor(receipt, route.action)
		if err != nil {
			t.Fatalf("InverseDescriptor(%s) error = %v", route.action, err)
		}
		restored, action, err := ReceiptFromDescriptor(descriptor)
		if err != nil || action != route.action || !reflect.DeepEqual(restored, receipt) {
			t.Fatalf("ReceiptFromDescriptor(%s) = (%#v, %q, %v)", route.action, restored, action, err)
		}
		wrongAction := routes[(index+1)%len(routes)].action
		if _, err := InverseDescriptor(receipt, wrongAction); err == nil {
			t.Fatalf("InverseDescriptor(%s/%s) accepted wrong action %s", receipt.Provider, receipt.Kind, wrongAction)
		}
	}
}

// TestImageContainerReceiptProfileRequiresFinalBundleAfterNamespaces verifies
// the M4B journal cannot publish a bundle with placeholder Attempt namespace
// identities or move rootfs preparation ahead of that bundle.
func TestImageContainerReceiptProfileRequiresFinalBundleAfterNamespaces(t *testing.T) {
	owner, err := NewOwnerKey("op-image-profile", operation.Target{Kind: operation.TargetContainer, ID: "container-image-profile"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	kinds := []Kind{
		KindAttemptCgroup, KindStartGate, KindStreams, KindSnapshot, KindOverlayMount,
		KindInitProcess, KindPIDNamespace, KindMountNamespace, KindBundle, KindRootfsMount,
	}
	receipts := make([]Receipt, 0, len(kinds))
	for index, kind := range kinds {
		provider := ProviderLinux
		switch kind {
		case KindAttemptCgroup:
			provider = ProviderCgroupV2
		case KindSnapshot, KindOverlayMount, KindBundle:
			provider = ProviderFilesystem
		}
		evidence, digestErr := EvidenceDigest(struct {
			Index int  `json:"index"`
			Kind  Kind `json:"kind"`
		}{index, kind})
		if digestErr != nil {
			t.Fatal(digestErr)
		}
		receipts = append(receipts, Receipt{
			SchemaVersion: SchemaVersion, Provider: provider, Kind: kind,
			LocalID: fmt.Sprintf("image-profile-%d", index), Owner: owner, EvidenceSHA256: evidence,
		})
	}
	if err := ValidateReceiptJournalProfile(operation.TargetContainer, receipts); err != nil {
		t.Fatalf("ValidateReceiptJournalProfile(image) error = %v", err)
	}
	for length := 0; length <= len(receipts); length++ {
		if err := ValidateReceiptJournalPrefix(operation.TargetContainer, receipts[:length]); err != nil {
			t.Fatalf("ValidateReceiptJournalPrefix(image length %d) error = %v", length, err)
		}
	}
	reordered := append([]Receipt(nil), receipts...)
	reordered[5], reordered[8] = reordered[8], reordered[5]
	if err := ValidateReceiptJournalProfile(operation.TargetContainer, reordered); err == nil {
		t.Fatal("image profile accepted bundle publication before init namespace capture")
	}
}

// TestInverseDescriptorRoundTrip verifies rollback metadata cannot change action, target, or receipt identity unnoticed.
func TestInverseDescriptorRoundTrip(t *testing.T) {
	receipt := testReceipt(t)
	descriptor, err := InverseDescriptor(receipt, ActionStopProcess)
	if err != nil {
		t.Fatalf("InverseDescriptor() error = %v", err)
	}
	restored, action, err := ReceiptFromDescriptor(descriptor)
	if err != nil || action != ActionStopProcess || !reflect.DeepEqual(restored, receipt) {
		t.Fatalf("ReceiptFromDescriptor() = (%#v, %q, %v)", restored, action, err)
	}
	tampered := descriptor.Clone()
	tampered.Target = "different"
	if _, _, err := ReceiptFromDescriptor(tampered); err == nil {
		t.Fatal("ReceiptFromDescriptor() accepted a tampered target")
	}
	adopted, _ := receipt.Adopt()
	if _, err := InverseDescriptor(adopted, ActionStopProcess); err == nil {
		t.Fatal("InverseDescriptor() armed rollback for an adopted resource")
	}
	if _, err := InverseDescriptor(receipt, ActionRemoveCgroup); err == nil {
		t.Fatal("InverseDescriptor() accepted an action implemented by another provider")
	}
}

// TestReceiptValidationRejectsUnsafeDiscoveryData verifies paths and unsupported identifiers fail before persistence.
func TestReceiptValidationRejectsUnsafeDiscoveryData(t *testing.T) {
	tests := map[string]func(*Receipt){
		"path local ID":   func(receipt *Receipt) { receipt.LocalID = "../../host" },
		"future provider": func(receipt *Receipt) { receipt.Provider = "future" },
		"future kind":     func(receipt *Receipt) { receipt.Kind = "future" },
		"provider mismatch": func(receipt *Receipt) {
			receipt.Provider = ProviderCgroupV2
		},
		"bad digest":    func(receipt *Receipt) { receipt.EvidenceSHA256 = "bad" },
		"nul attribute": func(receipt *Receipt) { receipt.Attributes["pid"] = "4\x002" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			receipt := testReceipt(t)
			mutate(&receipt)
			if err := receipt.Validate(); err == nil {
				t.Fatal("Receipt.Validate() error = nil, want rejection")
			}
		})
	}
	if _, _, err := ReceiptFromDescriptor(rollbackLikeInvalidDescriptor()); err == nil {
		t.Fatal("ReceiptFromDescriptor() accepted malformed descriptor")
	}
}

// rollbackLikeInvalidDescriptor returns a deliberately incomplete descriptor without importing host paths.
func rollbackLikeInvalidDescriptor() rollback.Descriptor {
	return rollback.Descriptor{}
}
