package storagequota_test

import (
	"testing"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/storagequota"
)

// TestAllocationIntentUsesLifecycleOwnerEncoding crosses the actual ownership
// boundary without creating a production dependency cycle through domain.
func TestAllocationIntentUsesLifecycleOwnerEncoding(t *testing.T) {
	for _, scope := range []storagequota.Scope{storagequota.WorkspaceData, storagequota.AttemptUpperWork} {
		t.Run(string(scope), func(t *testing.T) {
			target := operation.Target{Kind: operation.TargetWorkspace, ID: "workspace-one"}
			attempt := ""
			if scope == storagequota.AttemptUpperWork {
				target = operation.Target{Kind: operation.TargetContainer, ID: "container-one"}
				attempt = "attempt-one"
			}
			owner, err := ownership.NewOwnerKey("operation-one", target, 1)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := storagequota.Resolve(scope, storagequota.Limits{AllocatedBytes: 16777216, Inodes: 128})
			if err != nil {
				t.Fatal(err)
			}
			fingerprint, err := operation.CanonicalRequestFingerprint(map[string]string{"source": "original-create"})
			if err != nil {
				t.Fatal(err)
			}
			intent := storagequota.AllocationIntent{OperationID: owner.OperationID, Target: owner.Target, Generation: uint64(owner.Generation), OwnerToken: owner.Token, RequestFingerprint: fingerprint, SandboxID: "sandbox-one", AttemptID: attempt, Policy: policy}
			if err := intent.Validate(); err != nil {
				t.Fatal("real lifecycle owner rejected", err)
			}
			for _, change := range []func(*storagequota.AllocationIntent){
				func(value *storagequota.AllocationIntent) { value.OperationID = "operation-other" },
				func(value *storagequota.AllocationIntent) { value.Target.ID = "resource-other" },
				func(value *storagequota.AllocationIntent) { value.Generation++ },
				func(value *storagequota.AllocationIntent) { value.OwnerToken = "" },
				func(value *storagequota.AllocationIntent) { value.RequestFingerprint = operation.RequestFingerprint{} },
				func(value *storagequota.AllocationIntent) { value.SandboxID = "" },
			} {
				changed := intent
				change(&changed)
				if err := changed.Validate(); err == nil {
					t.Fatalf("incomplete or altered original owner accepted: %+v", changed)
				}
			}
		})
	}
}
