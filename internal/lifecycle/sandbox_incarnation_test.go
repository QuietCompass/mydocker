package lifecycle

import (
	"context"
	"errors"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/state"
)

// TestSandboxIncarnationRequiresOriginatingCreate checks abstract/receipt-free records. A later same-spec
// Create no-op never substitutes for the original birth, even when that birth is outside event retention.
func TestSandboxIncarnationRequiresOriginatingCreate(t *testing.T) {
	for _, compact := range []bool{false, true} {
		policy := state.DefaultRetentionPolicy()
		if compact {
			policy.EventLimit = 1
		}
		store, err := state.NewMemoryStoreWithRetention(policy)
		if err != nil {
			t.Fatal(err)
		}
		c := testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
		ctx := context.Background()
		request := SandboxCreateRequest{OperationID: "actual", SandboxID: "wait", Spec: testSandboxSpec()}
		begun, err := c.BeginSandboxCreate(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		creating, identity, err := c.GetSandboxIncarnation(ctx, "wait")
		if err != nil || creating.Status.Phase != domain.SandboxCreating || identity != "actual" {
			t.Fatalf("creating: %v %s %v", creating.Status.Phase, identity, err)
		}
		_, err = c.ConfirmSandboxCreate(ctx, SandboxConfirmRequest{OperationID: request.OperationID, SandboxID: request.SandboxID, Fingerprint: begun.Fingerprint, Verification: testVerification(VerificationSandboxReady, nil)})
		if err != nil {
			t.Fatal(err)
		}
		request.OperationID = "alias"
		if _, err = c.BeginSandboxCreate(ctx, request); err != nil {
			t.Fatal(err)
		}
		ready, identity, err := c.GetSandboxIncarnation(ctx, "wait")
		if compact {
			var e *domain.Error
			if !errors.As(err, &e) || e.Code != domain.CodeFailedPrecondition || identity != "" {
				t.Fatalf("historical birth lost: %s %v", identity, err)
			}
		} else if err != nil || identity != "actual" || ready.Status.Phase != domain.SandboxReady {
			t.Fatalf("ready: %v %s %v", ready.Status.Phase, identity, err)
		}
	}
}
