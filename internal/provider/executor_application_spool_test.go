package provider

import (
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
)

// TestExecutorNewbornCloneOwnsApplicationBudget verifies the actor's retained
// birth survives a caller changing its approved policy after handoff. Replay
// still rejects that changed caller intent by the complete original digest.
func TestExecutorNewbornCloneOwnsApplicationBudget(t *testing.T) {
	caller := executorNewbornFixture(t)
	caller.Executor.ApplicationSpool = &domain.ExecutorApplicationSpoolPolicy{
		Profile: domain.ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("c", 64),
		EncodedBytes: 4096, MaxCommands: 8, MaxActive: 2, MaxMutations: 16,
	}
	originalSHA, err := caller.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	retained := caller.Clone()
	if !reflect.DeepEqual(caller, retained) || caller.Executor.ApplicationSpool == retained.Executor.ApplicationSpool {
		t.Fatal("actor birth did not independently own its approved application policy")
	}
	caller.Executor.ApplicationSpool.EncodedBytes++
	caller.Executor.ApplicationSpool.ConfigSHA256 = strings.Repeat("d", 64)
	retainedSHA, err := retained.EvidenceDigest()
	if err != nil || retainedSHA != originalSHA {
		t.Fatal("caller mutation changed retained actor birth", err)
	}
	changedSHA, err := caller.EvidenceDigest()
	if err != nil || changedSHA == originalSHA {
		t.Fatal("changed caller budget reused original birth digest", err)
	}
	second := retained.Clone()
	second.Executor.ApplicationSpool.MaxCommands++
	if retained.Executor.ApplicationSpool.MaxCommands != 8 {
		t.Fatal("replayed birth aliases the retained command budget")
	}
}
