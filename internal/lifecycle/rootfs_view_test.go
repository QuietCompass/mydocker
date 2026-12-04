package lifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// TestRootfsViewCreateBindingAndReplay keeps both fingerprint implementations, exact replay, and aggregate clone boundaries bound to immutable view intent.
func TestRootfsViewCreateBindingAndReplay(t *testing.T) {
	coordinator, store := testCoordinator(t)
	sandbox := createReadySandbox(t, coordinator, "sandbox-view")
	request := ContainerCreateRequest{OperationID: "op-view", SandboxID: sandbox.ID, ContainerID: "container-view", AttemptID: "attempt-view", ImageDigest: "sha256:" + strings.Repeat("a", 64), Process: domain.ProcessSpec{Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1, GID: 2}}, RootfsView: &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}}
	begin, err := coordinator.BeginContainerCreate(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.View(context.Background(), func(reader state.Reader) error {
		record, err := reader.GetContainerAttempt(request.ContainerID)
		if err == nil && (record.CreateBinding == nil || record.CreateBinding.RequestFingerprint != begin.Fingerprint) {
			t.Fatal("state/lifecycle fingerprints differ")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"", "private-devpts-v2"} {
		changed := request
		if profile == "" {
			changed.RootfsView = nil
		} else {
			changed.RootfsView = &domain.AttemptRootfsViewSpec{Profile: profile}
		}
		if _, err := coordinator.BeginContainerCreate(context.Background(), changed); !errors.Is(err, operation.ErrBindingMismatch) {
			t.Fatalf("changed view replay=%v", err)
		}
	}
	if _, err := coordinator.ConfirmContainerCreate(context.Background(), ContainerConfirmRequest{OperationID: request.OperationID, ContainerID: request.ContainerID, Fingerprint: begin.Fingerprint, Verification: testVerification(VerificationAttemptCreated, nil)}); err != nil {
		t.Fatal(err)
	}
	replay, err := coordinator.BeginContainerCreate(context.Background(), request)
	if err != nil || replay.Resolution != operation.ResolutionReplay {
		t.Fatalf("replay=%#v %v", replay, err)
	}
	if replay.ContainerAttempt.Container.Spec.RootfsView.Profile != "private-devpts-v1" {
		t.Fatal("replay lost view")
	}
	replay.ContainerAttempt.Container.Spec.RootfsView.Profile = "mutated"
	request.RootfsView.Profile = "changed caller"
	stored, err := coordinator.GetContainer(context.Background(), request.ContainerID)
	if err != nil || stored.Container.Spec.RootfsView.Profile != "private-devpts-v1" {
		t.Fatalf("aliased view=%#v %v", stored, err)
	}
}

// TestRootfsViewNilKeepsHistoricalSecurityFingerprint pins the pre-view security request bytes so migration never selects new mounts implicitly.
func TestRootfsViewNilKeepsHistoricalSecurityFingerprint(t *testing.T) {
	semantic := containerCreateSemantic{SandboxID: "sandbox", ContainerID: "container", AttemptID: "attempt", RootFS: "prepared", Process: domain.ProcessSpec{Argv: []string{"/bin/work"}, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1, GID: 2}}}
	canonical, err := operation.CanonicalRequestJSON(semantic)
	want := `{"attempt_id":"attempt","container_id":"container","process":{"argv":["/bin/work"],"security":{"gid":2,"profile":"restricted-v1","uid":1},"termination":{}},"rootfs":"prepared","sandbox_id":"sandbox"}`
	if err != nil || string(canonical) != want {
		t.Fatalf("legacy security fingerprint wire=%s %v", canonical, err)
	}
}
