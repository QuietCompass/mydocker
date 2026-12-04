package engine

import (
	"context"
	"errors"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
	"mydocker/internal/state"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/walltime"
)

// TestExecutorWallTimeAdmissionPreservesOriginalBudget follows public creation
// to the birth boundary and proves exact transport retry preserves that budget.
func TestExecutorWallTimeAdmissionPreservesOriginalBudget(t *testing.T) {
	limit := int64(30000)
	resources := domain.Resources{Limits: domain.ResourceLimits{
		Storage:                   &storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128},
		WallTimeLimitMilliseconds: &limit,
	}}
	engine, _, req, _ := executorNodeResourceFixture(t, state.NewMemoryStore(), []string{"A=1", "B=2"}, resources)
	actor := &executorBirthBoundaryActor{failure: errors.New("original birth reply unavailable")}
	engine.providers.Executor = actor
	for round := 0; round < 2; round++ {
		if _, err := engine.CreateContainer(context.Background(), req); !errors.Is(err, actor.failure) {
			t.Fatalf("create round %d failed before original timed birth: %v", round, err)
		}
	}
	if len(actor.births) != 2 {
		t.Fatalf("observed %d birth requests", len(actor.births))
	}
	first, err := actor.births[0].EvidenceDigest()
	second, retryErr := actor.births[1].EvidenceDigest()
	birth := actor.births[0]
	if err != nil || retryErr != nil || first != second || birth.WallTimeLimitMilliseconds == nil || *birth.WallTimeLimitMilliseconds != limit ||
		birth.Limits.WallTimeLimitMilliseconds == nil || *birth.Limits.WallTimeLimitMilliseconds != limit {
		t.Fatal("original timed birth or retry budget differs", err, retryErr)
	}
}

// TestExecutorObservationMatchesOriginalPublication checks the post-RPC join
// independently of the actor’s live clock, scope and terminal evidence checks.
func TestExecutorObservationMatchesOriginalPublication(t *testing.T) {
	limit := int64(30000)
	pair := domain.ContainerAttempt{Container: domain.Container{ID: "container", SandboxID: "sandbox"}, Attempt: domain.Attempt{ID: "attempt"}}
	wrapper := strings.Repeat("a", 64)
	rootfs := strings.Repeat("b", 64)
	value := shim.Observation{SandboxID: "sandbox", ContainerID: "container", AttemptID: "attempt", WrapperEvidence: wrapper, Rootfs: &shim.RootfsPreparation{EvidenceSHA256: rootfs}}
	final := ownership.Receipt{Attributes: map[string]string{"wrapper_evidence_sha256": wrapper, "rootfs_evidence_sha256": rootfs}}
	if err := validateExecutorObservedPolicy(pair, final, value); err != nil {
		t.Fatal(err)
	}
	pair.Container.Spec.Limits.WallTimeLimitMilliseconds = &limit
	if err := validateExecutorObservedPolicy(pair, final, value); err == nil {
		t.Fatal("timed attempt accepted an omitted clock")
	}
	policy, err := walltime.Resolve(limit)
	if err != nil {
		t.Fatal(err)
	}
	value.WallTime = &shim.WallTimeObservation{Binding: shim.WallTimeAnchorBinding{Policy: policy}}
	if err := validateExecutorObservedPolicy(pair, final, value); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*shim.Observation){
		"attempt":        func(v *shim.Observation) { v.AttemptID = "other" },
		"wrapper":        func(v *shim.Observation) { v.WrapperEvidence = rootfs },
		"mount":          func(v *shim.Observation) { v.Rootfs.EvidenceSHA256 = wrapper },
		"missing-rootfs": func(v *shim.Observation) { v.Rootfs = nil },
		"limit":          func(v *shim.Observation) { v.WallTime.Binding.Policy.LimitMilliseconds++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := value.Clone()
			change(&changed)
			if err := validateExecutorObservedPolicy(pair, final, changed); err == nil {
				t.Fatal("changed observation accepted")
			}
		})
	}
	pair.Container.Spec.Limits.WallTimeLimitMilliseconds = nil
	if err := validateExecutorObservedPolicy(pair, final, value); err == nil {
		t.Fatal("untimed attempt adopted a clock")
	}
}
