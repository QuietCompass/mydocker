package lifecycle

import (
	"context"
	"errors"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// TestContainerSecurityFingerprintBindingAndReplay covers both fingerprint
// implementations through the persisted create binding, immutable retries, and
// terminal replay without requiring any host execution.
func TestContainerSecurityFingerprintBindingAndReplay(t *testing.T) {
	coordinator, store := testCoordinator(t)
	sandbox := createReadySandbox(t, coordinator, "sandbox-security")
	request := ContainerCreateRequest{
		OperationID: "op-security", SandboxID: sandbox.ID, ContainerID: "container-security", AttemptID: "attempt-security",
		RootFS: "prepared-security", Process: domain.ProcessSpec{Argv: []string{"/bin/work"},
			Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65531}},
	}
	begin, err := coordinator.BeginContainerCreate(context.Background(), request)
	if err != nil {
		t.Fatalf("BeginContainerCreate(security) = %v", err)
	}
	if err := store.View(context.Background(), func(reader state.Reader) error {
		record, err := reader.GetContainerAttempt(request.ContainerID)
		if err != nil {
			return err
		}
		if record.CreateBinding == nil || record.CreateBinding.RequestFingerprint != begin.Fingerprint {
			t.Fatal("state reconstruction did not bind the lifecycle security fingerprint")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*domain.ProcessSpec){
		"uid":        func(process *domain.ProcessSpec) { process.Security.UID++ },
		"gid":        func(process *domain.ProcessSpec) { process.Security.GID++ },
		"profile":    func(process *domain.ProcessSpec) { process.Security.Profile = "restricted-v2" },
		"legacy nil": func(process *domain.ProcessSpec) { process.Security = nil },
	} {
		t.Run(name, func(t *testing.T) {
			changed := request
			changed.Process = request.Process.Clone()
			mutate(&changed.Process)
			if _, err := coordinator.BeginContainerCreate(context.Background(), changed); !errors.Is(err, operation.ErrBindingMismatch) {
				t.Fatalf("changed security replay = %v, want binding mismatch", err)
			}
		})
	}
	if _, err := coordinator.ConfirmContainerCreate(context.Background(), ContainerConfirmRequest{
		OperationID: request.OperationID, ContainerID: request.ContainerID, Fingerprint: begin.Fingerprint,
		Verification: testVerification(VerificationAttemptCreated, nil),
	}); err != nil {
		t.Fatalf("ConfirmContainerCreate(security) = %v", err)
	}
	replay, err := coordinator.BeginContainerCreate(context.Background(), request)
	if err != nil || replay.Resolution != operation.ResolutionReplay || replay.ContainerAttempt == nil {
		t.Fatalf("terminal replay = %#v, %v", replay, err)
	}
	if *replay.ContainerAttempt.Container.Spec.Process.Security != *request.Process.Security {
		t.Fatal("terminal replay lost the security intent")
	}
	replay.ContainerAttempt.Container.Spec.Process.Security.UID = 1
	fresh, err := coordinator.GetContainer(context.Background(), request.ContainerID)
	if err != nil || fresh.Container.Spec.Process.Security.UID != 65532 {
		t.Fatalf("replay aliases stored policy: %#v, %v", fresh, err)
	}
}

// TestLegacyContainerFingerprintWireDoesNotAcquireSecurity pins the exact
// canonical pre-security payload so a future default cannot invalidate old retries.
func TestLegacyContainerFingerprintWireDoesNotAcquireSecurity(t *testing.T) {
	semantic := containerCreateSemantic{
		SandboxID: "sandbox-legacy", ContainerID: "container-legacy", AttemptID: "attempt-legacy",
		RootFS: "prepared-legacy", Process: domain.ProcessSpec{Argv: []string{"/bin/work"}},
	}
	canonical, err := operation.CanonicalRequestJSON(semantic)
	want := `{"attempt_id":"attempt-legacy","container_id":"container-legacy","process":{"argv":["/bin/work"],"termination":{}},"rootfs":"prepared-legacy","sandbox_id":"sandbox-legacy"}`
	if err != nil || string(canonical) != want {
		t.Fatalf("legacy canonical request = %s, %v; want %s", canonical, err, want)
	}
}
