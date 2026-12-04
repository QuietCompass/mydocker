package ownership

import (
	"fmt"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
)

// executorJournalFixture models only durable metadata for the documented
// newborn-before-source order; its synthetic digests grant no kernel authority.
func executorJournalFixture(t *testing.T) []Receipt {
	t.Helper()
	owner, err := NewOwnerKey("create-executor", operation.Target{Kind: operation.TargetContainer, ID: "executor"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	kinds := []Kind{KindAttemptCgroup, KindStartGate, KindStreams, KindInitProcess, KindPIDNamespace, KindMountNamespace, KindMountNamespacePin, KindSnapshot, KindOverlayMount, KindBundle, KindRootfsMount, KindIOAdmission}
	var result []Receipt
	for index, kind := range kinds {
		provider := ProviderLinux
		if kind == KindAttemptCgroup {
			provider = ProviderCgroupV2
		}
		if kind == KindSnapshot || kind == KindOverlayMount || kind == KindBundle {
			provider = ProviderFilesystem
		}
		attrs := map[string]string{}
		if index >= 3 && kind != KindBundle && kind != KindIOAdmission {
			attrs = map[string]string{"actor_incarnation": strings.Repeat("a", 64), "actor_birth_sha256": strings.Repeat("b", 64), "sandbox_id": "sandbox", "attempt_id": "attempt", "profile": "namespace-executor-v1"}
			switch kind {
			case KindInitProcess:
				attrs["profile"] = "executor-newborn-v1"
			case KindPIDNamespace, KindMountNamespace, KindMountNamespacePin:
				attrs["profile"] = "executor-namespace-v1"
			}
		}
		evidence, err := EvidenceDigest(struct {
			Index int
			Kind  Kind
		}{index, kind})
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, Receipt{SchemaVersion: SchemaVersion, Provider: provider, Kind: kind, Owner: owner, LocalID: fmt.Sprintf("executor-%d", index), EvidenceSHA256: evidence, Attributes: attrs})
	}
	return result
}

// TestExecutorJournalRequiresNewbornAndPinBeforeSource checks all partial
// checkpoints, both complete variants, and rejection of every earlier prefix.
func TestExecutorJournalRequiresNewbornAndPinBeforeSource(t *testing.T) {
	receipts := executorJournalFixture(t)
	for length := 0; length <= len(receipts); length++ {
		if err := ValidateReceiptJournalPrefix(operation.TargetContainer, receipts[:length]); err != nil {
			t.Fatalf("prefix %d: %v", length, err)
		}
		err := ValidateReceiptJournalProfile(operation.TargetContainer, receipts[:length])
		if (length == 11 || length == 12) != (err == nil) {
			t.Fatalf("complete %d: %v", length, err)
		}
	}
	for index := range receipts {
		receipts[index].Adopted = true
	}
	if err := ValidateReceiptJournalProfile(operation.TargetContainer, receipts); err != nil {
		t.Fatal(err)
	}
}

// TestExecutorJournalRejectsMixedOrDowngradedAuthority verifies order, common
// actor/birth identity and immutable adoption cannot be substituted or erased.
func TestExecutorJournalRejectsMixedOrDowngradedAuthority(t *testing.T) {
	for _, name := range []string{"snapshot-before-pin", "missing-pin", "legacy-init", "namespace-profile", "mixed-adoption", "actor", "birth", "sandbox", "attempt", "bad-actor", "bad-birth", "missing-sandbox", "missing-attempt", "foreign-provider", "foreign-owner"} {
		t.Run(name, func(t *testing.T) {
			r := executorJournalFixture(t)
			switch name {
			case "snapshot-before-pin":
				r[6], r[7] = r[7], r[6]
			case "missing-pin":
				r = append(r[:6], r[7:]...)
			case "legacy-init":
				delete(r[3].Attributes, "profile")
			case "namespace-profile":
				r[5].Attributes["profile"] = "namespace-executor-v1"
			case "mixed-adoption":
				r[5].Adopted = true
			case "actor":
				r[10].Attributes["actor_incarnation"] = strings.Repeat("c", 64)
			case "birth":
				r[7].Attributes["actor_birth_sha256"] = strings.Repeat("c", 64)
			case "sandbox":
				r[6].Attributes["sandbox_id"] = "foreign"
			case "attempt":
				r[8].Attributes["attempt_id"] = "foreign"
			case "bad-actor":
				r[3].Attributes["actor_incarnation"] = "alias"
			case "bad-birth":
				r[3].Attributes["actor_birth_sha256"] = strings.Repeat("B", 64)
			case "missing-sandbox":
				delete(r[3].Attributes, "sandbox_id")
			case "missing-attempt":
				delete(r[3].Attributes, "attempt_id")
			case "foreign-provider":
				r[6].Provider = ProviderFilesystem
			case "foreign-owner":
				r[6].Owner.OperationID = "other-create"
			}
			if err := ValidateReceiptJournalProfile(operation.TargetContainer, r); err == nil {
				t.Fatal("accepted mixed Executor journal")
			}
		})
	}
}

// TestExecutorPinInverseCannotBorrowWorkspaceAuthority verifies the new pin's
// inverse is exact to its owner/kind rather than a Workspace or Snapshot token.
func TestExecutorPinInverseCannotBorrowWorkspaceAuthority(t *testing.T) {
	pin := executorJournalFixture(t)[6]
	descriptor, err := InverseDescriptor(pin, ActionUnpinMountNamespace)
	if err != nil {
		t.Fatal(err)
	}
	got, action, err := ReceiptFromDescriptor(descriptor)
	if err != nil || action != ActionUnpinMountNamespace || got.EvidenceSHA256 != pin.EvidenceSHA256 || got.Owner != pin.Owner {
		t.Fatalf("inverse roundtrip: %v", err)
	}
	for _, wrong := range []Action{ActionUnpinWorkspaceNamespace, ActionUnmountRoot, ActionRemoveSnapshot} {
		if _, err := InverseDescriptor(pin, wrong); err == nil {
			t.Fatalf("pin accepted inverse %s", wrong)
		}
	}
}
