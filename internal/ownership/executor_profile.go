package ownership

import (
	"errors"
	"fmt"

	"mydocker/internal/domain"
)

// ExecutorActorReceiptDigest computes the actor issuer's checksum over the
// provider, owner, original component digest and stage attributes. Adoption
// preserves this checksum. Filesystem bundle receipts have their own issuer.
func ExecutorActorReceiptDigest(receipt Receipt) (string, error) {
	receipt.EvidenceSHA256 = ""
	receipt.Adopted = false
	return EvidenceDigest(receipt)
}

// IsExecutorReceiptJournal identifies the explicit newborn-first branch. It is
// a routing discriminator only; callers must validate the full journal and join
// its binding to durable admission and the original live actor before effects.
func IsExecutorReceiptJournal(receipts []Receipt) bool {
	return len(receipts) > 3 && receipts[3].Kind == KindInitProcess && receipts[3].Attributes["profile"] == "executor-newborn-v1"
}

// executorReceiptProfile orders newborn namespaces and the owned pin before any
// quota Snapshot/Overlay source. Optional I/O is appended only after final rootfs.
func executorReceiptProfile(io bool) []profileExpectation {
	profile := []profileExpectation{{ProviderCgroupV2, KindAttemptCgroup}, {ProviderLinux, KindStartGate}, {ProviderLinux, KindStreams}, {ProviderLinux, KindInitProcess}, {ProviderLinux, KindPIDNamespace}, {ProviderLinux, KindMountNamespace}, {ProviderLinux, KindMountNamespacePin}, {ProviderFilesystem, KindSnapshot}, {ProviderFilesystem, KindOverlayMount}, {ProviderFilesystem, KindBundle}, {ProviderLinux, KindRootfsMount}}
	if io {
		profile = append(profile, profileExpectation{ProviderLinux, KindIOAdmission})
	}
	return profile
}

// validateExecutorReceiptJoins preserves one actor incarnation and birth across
// all actor-owned receipts. Bundles and I/O have their own original-join contracts;
// these attributes are metadata, never a replacement for retained process/FDs.
func validateExecutorReceiptJoins(receipts []Receipt) error {
	if !IsExecutorReceiptJournal(receipts) {
		return nil
	}
	birth := receipts[3]
	if !validDigest(birth.Attributes["actor_incarnation"]) || !validDigest(birth.Attributes["actor_birth_sha256"]) {
		return errors.New("Executor receipt lacks canonical actor/birth identity")
	}
	if err := (domain.SandboxID(birth.Attributes["sandbox_id"])).Validate(); err != nil {
		return err
	}
	if err := (domain.AttemptID(birth.Attributes["attempt_id"])).Validate(); err != nil {
		return err
	}
	for index, receipt := range receipts {
		if receipt.Adopted != birth.Adopted {
			return errors.New("Executor journal mixes pending and adopted receipts")
		}
		if index < 3 || receipt.Kind == KindBundle || receipt.Kind == KindIOAdmission {
			continue
		}
		profile := "namespace-executor-v1"
		switch receipt.Kind {
		case KindInitProcess:
			profile = "executor-newborn-v1"
		case KindPIDNamespace, KindMountNamespace, KindMountNamespacePin:
			profile = "executor-namespace-v1"
		}
		if receipt.Attributes["profile"] != profile {
			return fmt.Errorf("Executor receipt %d has wrong profile", index)
		}
		for _, key := range []string{"actor_incarnation", "actor_birth_sha256", "sandbox_id", "attempt_id"} {
			if receipt.Attributes[key] != birth.Attributes[key] {
				return fmt.Errorf("Executor receipt %d changed %s", index, key)
			}
		}
	}
	return nil
}
