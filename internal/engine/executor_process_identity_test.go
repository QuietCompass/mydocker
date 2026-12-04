package engine

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// executorNoNestedView turns accidental Store reentry into a deterministic test
// error instead of waiting for a transaction mutex or an arbitrary timeout.
type executorNoNestedView struct {
	state.Store
	views int
}

// View rejects every nested metadata lookup in lifecycle's verification call.
func (store *executorNoNestedView) View(context.Context, func(state.Reader) error) error {
	store.views++
	return errors.New("nested Store view while lifecycle transaction owns the lock")
}

// executorRegisteredActor supplies only actual receipt inspection for this pure
// routing test. Unused embedded methods cannot simulate effects or acquisition.
type executorRegisteredActor struct {
	ExecutorActor
	request     provider.OwnedReceiptRequest
	observation provider.ResourceObservation
	calls       int
}

// InspectResource captures the whole original received without loading state.
func (actor *executorRegisteredActor) InspectResource(_ context.Context, request provider.OwnedReceiptRequest) (provider.ResourceObservation, error) {
	actor.calls++
	actor.request = request
	return actor.observation, nil
}

// TestExecutorRegisteredIdentityNeverReentersStore covers both old and actor
// routes from lifecycle's transaction-owned verifier using a rejecting Store.
func TestExecutorRegisteredIdentityNeverReentersStore(t *testing.T) {
	for _, external := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "actor"}[external], func(t *testing.T) {
			host := newFakeHost()
			engine, store := testEngine(t, host)
			owner, err := ownership.NewOwnerKey("registered-create", operation.Target{Kind: operation.TargetContainer, ID: "registered-container"}, domain.InitialGeneration)
			if err != nil {
				t.Fatal(err)
			}
			original, err := host.ensure(owner, ownership.KindInitProcess)
			if err != nil {
				t.Fatal(err)
			}
			actor := &executorRegisteredActor{observation: provider.ResourceObservation{Presence: provider.PresencePresent, Verified: true, EvidenceSHA256: original.EvidenceSHA256}}
			if external {
				original.Attributes = map[string]string{"profile": "executor-newborn-v1", "actor_incarnation": strings.Repeat("a", 64), "actor_birth_sha256": strings.Repeat("b", 64), "sandbox_id": "sandbox", "attempt_id": "attempt"}
				engine.providers.Executor = actor
			}
			if err := engine.registerProcessIdentity(original); err != nil {
				t.Fatal(err)
			}
			guard := &executorNoNestedView{Store: store}
			engine.store = guard
			identity := domain.ProcessIdentity{Verified: true, Handle: processIdentityHandle(original), Evidence: original.EvidenceSHA256}
			if err := store.Update(context.Background(), func(state.Tx) error {
				return engine.Verify(context.Background(), owner.Target, identity)
			}); err != nil || guard.views != 0 {
				t.Fatal("transactional verifier reread Store", err, guard.views)
			}
			if external && (actor.calls != 1 || !reflect.DeepEqual(actor.request.Receipt, original)) {
				t.Fatal("actor lost exact original")
			}
			adopted := original.Clone()
			adopted.Adopted = true
			if err := engine.registerProcessIdentity(adopted); err != nil {
				t.Fatal("one-way adoption changed original", err)
			}
			changed := original.Clone()
			changed.Attributes = map[string]string{"profile": "changed"}
			if err := engine.registerProcessIdentity(changed); err == nil {
				t.Fatal("registration replaced original route")
			}
			if external {
				actor.observation.EvidenceSHA256 = strings.Repeat("f", 64)
				if err := engine.Verify(context.Background(), owner.Target, identity); err == nil {
					t.Fatal("different live original accepted")
				}
				engine.providers.Executor = nil
				if err := engine.Verify(context.Background(), owner.Target, identity); err == nil {
					t.Fatal("lost actor fell through to legacy")
				}
			}
			if guard.views != 0 {
				t.Fatal("failure path reentered Store")
			}
		})
	}
}

// TestExecutorRegisteredPartialActorNeverFallsBack prevents an actor attribute
// fragment from selecting legacy inspection even without a configured catalog.
func TestExecutorRegisteredPartialActorNeverFallsBack(t *testing.T) {
	for _, attrs := range []map[string]string{{"actor_incarnation": "original"}, {"actor_birth_sha256": "original"}, {"profile": "executor-namespace-v1"}} {
		host := newFakeHost()
		engine, _ := testEngine(t, host)
		owner, err := ownership.NewOwnerKey("partial-create", operation.Target{Kind: operation.TargetContainer, ID: "partial-container"}, domain.InitialGeneration)
		if err != nil {
			t.Fatal(err)
		}
		original, err := host.ensure(owner, ownership.KindInitProcess)
		if err != nil {
			t.Fatal(err)
		}
		original.Attributes = attrs
		if err := engine.registerProcessIdentity(original); err != nil {
			t.Fatal(err)
		}
		if err := engine.Verify(context.Background(), owner.Target, domain.ProcessIdentity{Verified: true, Handle: processIdentityHandle(original), Evidence: original.EvidenceSHA256}); err == nil {
			t.Fatal("partial actor vocabulary fell through")
		}
	}
}
