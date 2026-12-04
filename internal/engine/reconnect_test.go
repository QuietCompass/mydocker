package engine

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// reconnectRecord captures the exact CAS unit, including immutable receipts,
// without crossing a provider or retaining a Store callback.
func reconnectRecord(t *testing.T, store state.Store, id domain.ContainerID) state.ContainerAttemptRecord {
	t.Helper()
	var record state.ContainerAttemptRecord
	if err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		record, err = reader.GetContainerAttempt(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return record
}

// seedRestartCondition reproduces the historical daemon-restart state operation
// through the real coordinator instead of editing raw persistence fixtures.
func seedRestartCondition(t *testing.T, engine *Engine, id domain.ContainerID, reason string) {
	t.Helper()
	_, err := engine.lifecycle.ReconcileCondition(context.Background(), lifecycle.ReconcileConditionRequest{OperationID: operation.OperationID("op-seed-" + string(id)), Target: operation.Target{Kind: operation.TargetContainer, ID: string(id)}, Condition: &domain.Condition{Type: domain.ConditionProcessIdentityUnknown, Reason: reason, Message: "historical recovery condition"}, Evidence: "historical exact observation", ObservedAt: fixedClock{}.Now()})
	if err != nil {
		t.Fatal(err)
	}
}

// setReconnectExit supplies a natural child wait fact; no lifecycle action,
// signal, process launch or privileged kernel operation occurs here.
func setReconnectExit(host *fakeHost, code int32) {
	now := fixedClock{}.Now()
	host.mu.Lock()
	defer host.mu.Unlock()
	host.attempt = AttemptObservation{Terminal: true, Evidence: "natural-reconnect-exit", Outcome: domain.ExitOutcome(code, domain.EvidenceFalse, now, now.Add(time.Second), time.Second)}
}

// TestFileStoreReconnectThenNaturalExit preserves the original Attempt, owner,
// identity and streams across reopen, and records its later exit automatically.
func TestFileStoreReconnectThenNaturalExit(t *testing.T) {
	ctx := context.Background()
	host := newFakeHost()
	path := filepath.Join(secureEngineStateDirectory(t), "state.json")
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewWithClock(store, testProviders(t, host), fixedClock{})
	if err != nil {
		t.Fatal(err)
	}
	createRunningEngineContainer(t, first, "reconnect-natural")
	id := domain.ContainerID("container-reconnect-natural")
	before := reconnectRecord(t, store, id)
	created := cloneKindCounts(host.created)
	releases := host.releaseCalls
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	})
	restarted, err := NewWithClock(reopened, testProviders(t, host), fixedClock{})
	if err != nil {
		t.Fatal(err)
	}
	report, err := restarted.Reconcile(ctx)
	if err != nil || len(report.Recorded) != 0 {
		t.Fatalf("reconnect recorded %v: %v", report.Recorded, err)
	}
	if got := reconnectRecord(t, reopened, id); !reflect.DeepEqual(got.ContainerAttempt, before.ContainerAttempt) || !reflect.DeepEqual(got.HostResources, before.HostResources) {
		t.Fatal("reconnect changed the original execution authority")
	}
	setReconnectExit(host, 23)
	recorded, err := restarted.SynchronizeTerminals(ctx)
	if err != nil || len(recorded) != 1 {
		t.Fatalf("natural terminal: %v %v", recorded, err)
	}
	after := reconnectRecord(t, reopened, id)
	if after.ContainerAttempt.Attempt.Phase != domain.AttemptStopped || after.ContainerAttempt.Attempt.Outcome.ExitCode == nil || *after.ContainerAttempt.Attempt.Outcome.ExitCode != 23 {
		t.Fatalf("terminal projection: %+v", after.ContainerAttempt.Attempt)
	}
	if after.ContainerAttempt.Attempt.ID != before.ContainerAttempt.Attempt.ID || !reflect.DeepEqual(after.HostResources, before.HostResources) || !reflect.DeepEqual(after.ContainerAttempt.Attempt.Streams, before.ContainerAttempt.Attempt.Streams) {
		t.Fatal("natural exit changed ownership, Attempt or stream references")
	}
	if _, err := restarted.SynchronizeTerminals(ctx); err != nil {
		t.Fatal(err)
	}
	if host.releaseCalls != releases || host.signalDeliveries != 0 || !reflect.DeepEqual(created, host.created) {
		t.Fatal("reconnect or natural exit launched, retried, signalled or reacquired a workload")
	}
}

// TestLegacyRestartReconnectIsGuardedAndReplayable proves exact old-condition
// recovery persists once, replays the same fingerprint, and allows later exit.
func TestLegacyRestartReconnectIsGuardedAndReplayable(t *testing.T) {
	ctx := context.Background()
	host := newFakeHost()
	engine, store := testEngine(t, host)
	createRunningEngineContainer(t, engine, "reconnect-legacy")
	id := domain.ContainerID("container-reconnect-legacy")
	seedRestartCondition(t, engine, id, "DaemonRestart")
	expected := reconnectRecord(t, store, id)
	request := lifecycle.ReconnectAttemptRequest{Expected: expected, Verification: lifecycle.Verification{Kind: lifecycle.VerificationAttemptRunning, Verified: true, Evidence: host.attempt.Evidence, ObservedAt: fixedClock{}.Now(), ProcessIdentity: expected.ContainerAttempt.Attempt.ProcessIdentity}}
	report, err := engine.Reconcile(ctx)
	if err != nil || len(report.Recorded) != 1 {
		t.Fatalf("legacy reconnect: %v %v", report.Recorded, err)
	}
	request.OperationID = report.Recorded[0]
	beforeEvents := engineEventCount(t, store)
	result, err := engine.lifecycle.ReconnectAttempt(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if hasEngineCondition(result.ContainerAttempt.Attempt.Conditions, domain.ConditionProcessIdentityUnknown) || engineEventCount(t, store) != beforeEvents {
		t.Fatal("exact replay mutated or retained legacy condition")
	}
	request.Verification.ObservedAt = request.Verification.ObservedAt.Add(time.Hour)
	replay, err := engine.lifecycle.ReconnectAttempt(ctx, request)
	if err != nil || !reflect.DeepEqual(replay.Operation.Response, result.Operation.Response) {
		t.Fatalf("timestamp-independent replay: %v", err)
	}
	repeated, err := engine.Reconcile(ctx)
	if err != nil || len(repeated.Recorded) != 0 || engineEventCount(t, store) != beforeEvents {
		t.Fatalf("repeat reconnect created another operation: %v %v", repeated.Recorded, err)
	}
	setReconnectExit(host, 0)
	if recorded, err := engine.SynchronizeTerminals(ctx); err != nil || len(recorded) != 1 {
		t.Fatalf("legacy natural exit: %v %v", recorded, err)
	}
}

// TestReconnectRejectsNonPositiveAndLateObservations keeps the exact restart
// condition when a callback is stale, ambiguous, canceled or lacks owned process evidence.
func TestReconnectRejectsNonPositiveAndLateObservations(t *testing.T) {
	for _, name := range []string{"prepared", "starting", "invalid", "absent", "observation failure", "cancel", "late revision", "other unknown"} {
		t.Run(name, func(t *testing.T) {
			host := newFakeHost()
			engine, store := testEngine(t, host)
			suffix := "reconnect-" + strings.ReplaceAll(name, " ", "-")
			createRunningEngineContainer(t, engine, suffix)
			id := domain.ContainerID("container-" + suffix)
			seedRestartCondition(t, engine, id, "DaemonRestart")
			plan, err := engine.Discover(context.Background())
			if err != nil || len(plan.Running) != 1 {
				t.Fatalf("discover: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch name {
			case "prepared":
				host.attempt = AttemptObservation{Prepared: true, Evidence: "prepared"}
			case "starting":
				host.attempt = AttemptObservation{Starting: true, Evidence: "starting"}
			case "invalid":
				host.attempt = AttemptObservation{Running: true}
			case "absent":
				host.present[ownership.KindInitProcess] = false
			case "observation failure":
				host.observeErr = errors.New("identity or close failure")
			case "cancel":
				cancel()
			case "late revision", "other unknown":
				condition := domain.Condition{Type: domain.ConditionFailure, Reason: "concurrent fact"}
				if name == "other unknown" {
					condition = domain.Condition{Type: domain.ConditionProcessIdentityUnknown, Reason: "UnverifiedOwner"}
				}
				_, err := engine.lifecycle.ReconcileCondition(ctx, lifecycle.ReconcileConditionRequest{OperationID: operation.OperationID("op-late-" + suffix), Target: operation.Target{Kind: operation.TargetContainer, ID: string(id)}, Condition: &condition, Evidence: "concurrent observation", ObservedAt: fixedClock{}.Now()})
				if err != nil {
					t.Fatal(err)
				}
			}
			before := reconnectRecord(t, store, id)
			events := engineEventCount(t, store)
			if ids, err := engine.reconnectRunningAttempt(ctx, plan.Running[0]); err == nil || len(ids) != 0 {
				t.Fatalf("unsafe reconnect returned %v %v", ids, err)
			}
			after := reconnectRecord(t, store, id)
			if !reflect.DeepEqual(before, after) || engineEventCount(t, store) != events {
				t.Fatal("failed reconnect changed metadata")
			}
		})
	}
}

// TestReconnectKeepsOtherUnknownAndDependencyFailures proves neither a healthy
// shim nor a terminal fact overrides a different unknown or failed host inventory.
func TestReconnectKeepsOtherUnknownAndDependencyFailures(t *testing.T) {
	for _, reason := range []string{"UnverifiedOwner", "SupervisorObservationUnavailable", "sandbox resource absent", "container resource absent"} {
		t.Run(reason, func(t *testing.T) {
			host := newFakeHost()
			engine, store := testEngine(t, host)
			createRunningEngineContainer(t, engine, "reconnect-blocked")
			id := domain.ContainerID("container-reconnect-blocked")
			if strings.Contains(reason, "resource absent") {
				seedRestartCondition(t, engine, id, "DaemonRestart")
				kind := ownership.KindRootfsMount
				if strings.HasPrefix(reason, "sandbox") {
					kind = ownership.KindKeeperProcess
				}
				host.present[kind] = false
			} else {
				seedRestartCondition(t, engine, id, reason)
			}
			if _, err := engine.Reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			pair := reconnectRecord(t, store, id).ContainerAttempt
			if !hasEngineCondition(pair.Attempt.Conditions, domain.ConditionProcessIdentityUnknown) || pair.Attempt.Phase != domain.AttemptRunning {
				t.Fatal("failed authority was cleared")
			}
		})
	}
}

// TestFirstDiscoveryDuringFinalizationStaysUnknown pins the deliberate boundary:
// an unavailable first observation is not positive reconnect or output completion.
func TestFirstDiscoveryDuringFinalizationStaysUnknown(t *testing.T) {
	host := newFakeHost()
	engine, store := testEngine(t, host)
	createRunningEngineContainer(t, engine, "reconnect-first-seal")
	host.observeUnavailable = true
	if _, err := engine.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	host.observeUnavailable = false
	setReconnectExit(host, 23)
	if ids, err := engine.SynchronizeTerminals(context.Background()); err != nil || len(ids) != 0 {
		t.Fatalf("unproven reconnect watched terminal: %v %v", ids, err)
	}
	pair := reconnectRecord(t, store, "container-reconnect-first-seal").ContainerAttempt
	if pair.Attempt.Phase != domain.AttemptRunning || !hasEngineCondition(pair.Attempt.Conditions, domain.ConditionProcessIdentityUnknown) {
		t.Fatal("first unavailable observation was treated as reconnect")
	}
}
