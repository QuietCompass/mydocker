package engine

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// bridgeSandboxRequest returns one stable single-attachment M4C create intent.
func bridgeSandboxRequest(operationID operation.OperationID, sandboxID domain.SandboxID) lifecycle.SandboxCreateRequest {
	return lifecycle.SandboxCreateRequest{
		OperationID: operationID,
		SandboxID:   sandboxID,
		Spec: domain.SandboxSpec{
			Hostname: "bridge-sandbox",
			Network: domain.NetworkIntent{
				Mode: domain.NetworkModeBridge, Attachments: []string{"network-blue"}, RequestedAddress: "10.42.0.8",
				ControlPortMappings: []domain.PortMapping{{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 8080, ContainerPort: 80}},
				PreviewPortMappings: []domain.PortMapping{{Protocol: "tcp", HostPort: 8081, ContainerPort: 81}},
				EgressAllowlist:     []domain.EgressEndpoint{{IPv4Address: "192.0.2.53", Protocol: "udp", Port: 53}},
			},
		},
	}
}

// TestEngineCreatesAndRemovesBridgeSandbox verifies the complete eleven-receipt
// profile, public ready status, durable stage order, and dependency-reverse teardown.
func TestEngineCreatesAndRemovesBridgeSandbox(t *testing.T) {
	host := newFakeHost()
	runtime, store := testEngine(t, host)
	request := bridgeSandboxRequest("op-m4c-create", "sandbox-m4c")
	result, err := runtime.CreateSandbox(context.Background(), request)
	if err != nil {
		t.Fatalf("CreateSandbox() error = %v", err)
	}
	if result.Sandbox == nil || result.Sandbox.Status.Phase != domain.SandboxReady {
		t.Fatalf("CreateSandbox() Sandbox = %#v, want Ready", result.Sandbox)
	}
	wantStatus := domain.NetworkStatus{
		Mode: domain.NetworkModeBridge, Ready: true,
		Attachments: []domain.NetworkAttachmentStatus{{
			NetworkID: "network-blue", Address: "10.42.0.8", Gateway: "10.42.0.1",
			ControlPortMappings: append([]domain.PortMapping(nil), request.Spec.Network.ControlPortMappings...),
			PreviewPortMappings: append([]domain.PortMapping(nil), request.Spec.Network.PreviewPortMappings...),
			EgressAllowlist:     append([]domain.EgressEndpoint(nil), request.Spec.Network.EgressAllowlist...), Ready: true,
		}},
	}
	if !reflect.DeepEqual(result.Sandbox.Status.Network, wantStatus) {
		t.Fatalf("CreateSandbox() network = %#v, want %#v", result.Sandbox.Status.Network, wantStatus)
	}
	inventory, err := runtime.sandboxInventory(context.Background(), request.SandboxID)
	if err != nil {
		t.Fatalf("sandboxInventory() error = %v", err)
	}
	if len(inventory) != bridgeSandboxReceiptCount {
		t.Fatalf("Sandbox receipt count = %d, want %d", len(inventory), bridgeSandboxReceiptCount)
	}
	for _, receipt := range inventory {
		if !receipt.Adopted {
			t.Fatalf("receipt %s remained pending after Ready", receipt.Kind)
		}
	}
	if err := ownership.ValidateReceiptJournalProfile(operation.TargetSandbox, inventory); err != nil {
		t.Fatalf("ValidateReceiptJournalProfile() error = %v", err)
	}
	plan, err := runtime.Discover(context.Background())
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}
	networkDiscoveries := 0
	for _, discovery := range plan.Receipts {
		if discovery.Receipt.Provider == ownership.ProviderNetwork {
			networkDiscoveries++
			if !discovery.Receipt.Adopted || discovery.Observation.Presence != provider.PresencePresent {
				t.Fatalf("network discovery = %#v, want adopted present receipt", discovery)
			}
		}
	}
	if networkDiscoveries != 5 {
		t.Fatalf("adopted network discoveries = %d, want 5", networkDiscoveries)
	}

	var networkStages []operation.Stage
	if err := store.View(context.Background(), func(reader state.Reader) error {
		events, listErr := reader.EventsAfter(0, 0)
		if listErr != nil {
			return listErr
		}
		for _, event := range events {
			if event.OperationID != request.OperationID {
				continue
			}
			switch event.Stage {
			case operation.StageReserveIP, operation.StageCreateLink, operation.StageAttachBridge,
				operation.StageConfigureNetwork, operation.StageConfigureFirewall, operation.StageVerifyNetwork:
				networkStages = append(networkStages, event.Stage)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("read operation events: %v", err)
	}
	wantStages := []operation.Stage{
		operation.StageReserveIP, operation.StageCreateLink, operation.StageAttachBridge,
		operation.StageConfigureNetwork, operation.StageConfigureFirewall, operation.StageVerifyNetwork,
	}
	if !reflect.DeepEqual(networkStages, wantStages) {
		t.Fatalf("network stages = %v, want %v", networkStages, wantStages)
	}

	if _, err := runtime.StopSandbox(context.Background(), lifecycle.SandboxActionRequest{OperationID: "op-m4c-stop", SandboxID: request.SandboxID}); err != nil {
		t.Fatalf("StopSandbox() error = %v", err)
	}
	if _, err := runtime.RemoveSandbox(context.Background(), lifecycle.SandboxActionRequest{OperationID: "op-m4c-remove", SandboxID: request.SandboxID}); err != nil {
		t.Fatalf("RemoveSandbox() error = %v", err)
	}
	host.mu.Lock()
	cleanupOrder := append([]ownership.Kind(nil), host.cleanupOrder...)
	host.mu.Unlock()
	wantCleanup := []ownership.Kind{
		ownership.KindFirewallRules, ownership.KindNetworkConfiguration, ownership.KindBridgeAttachment,
		ownership.KindNetworkLink, ownership.KindNetworkAllocation, ownership.KindKeeperProcess,
		ownership.KindNetworkNamespace, ownership.KindIPCNamespace, ownership.KindUTSNamespace,
		ownership.KindKeeperCgroup, ownership.KindSandboxCgroup,
	}
	if !reflect.DeepEqual(cleanupOrder, wantCleanup) {
		t.Fatalf("Sandbox cleanup order = %v, want %v", cleanupOrder, wantCleanup)
	}
}

// TestBridgePreflightFailsBeforeHostEffects verifies missing wiring, resolution
// errors, and missing capabilities all close the operation before acquisition.
func TestBridgePreflightFailsBeforeHostEffects(t *testing.T) {
	tests := []struct {
		name          string
		id            string
		wantResolve   int
		wantPreflight int
		configure     func(*fakeHost, *Providers)
	}{
		{name: "missing provider", id: "missing-provider", configure: func(_ *fakeHost, providers *Providers) { providers.Network = nil }},
		{name: "resolution failure", id: "resolution-failure", wantResolve: 1, configure: func(host *fakeHost, _ *Providers) { host.failNetworkResolve = true }},
		{name: "capability failure", id: "capability-failure", wantResolve: 1, wantPreflight: 1, configure: func(host *fakeHost, _ *Providers) { host.failNetworkPreflight = true }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host := newFakeHost()
			store := state.NewMemoryStore()
			host.networkStore = store
			providers := testProviders(t, host)
			test.configure(host, &providers)
			runtime, err := NewWithClock(store, providers, fixedClock{})
			if err != nil {
				t.Fatalf("NewWithClock() error = %v", err)
			}
			if _, err := runtime.CreateSandbox(context.Background(), bridgeSandboxRequest(operation.OperationID("op-m4c-preflight-"+test.id), domain.SandboxID("sandbox-m4c-preflight-"+test.id))); err == nil {
				t.Fatal("CreateSandbox() error = nil, want fail-closed preflight")
			}
			host.mu.Lock()
			created := cloneKindCounts(host.created)
			resolveCalls, preflightCalls := host.networkResolveCalls, host.networkPreflightCalls
			host.mu.Unlock()
			if len(created) != 0 {
				t.Fatalf("host effects after failed preflight = %v, want none", created)
			}
			if resolveCalls != test.wantResolve || preflightCalls != test.wantPreflight {
				t.Fatalf("read-only bridge calls = resolve:%d preflight:%d, want %d/%d", resolveCalls, preflightCalls, test.wantResolve, test.wantPreflight)
			}
		})
	}
}

// TestBridgeNoEffectFailuresRollbackInReverse verifies every M4C acquisition
// boundary rolls back only its previously checkpointed dependency prefix.
func TestBridgeNoEffectFailuresRollbackInReverse(t *testing.T) {
	networkKinds := []ownership.Kind{
		ownership.KindNetworkAllocation, ownership.KindNetworkLink, ownership.KindBridgeAttachment,
		ownership.KindNetworkConfiguration, ownership.KindFirewallRules,
	}
	for failedIndex, failedKind := range networkKinds {
		t.Run(string(failedKind), func(t *testing.T) {
			host := newFakeHost()
			host.failBeforeEnsureKind = failedKind
			runtime, _ := testEngine(t, host)
			request := bridgeSandboxRequest(operation.OperationID("op-no-effect-"+string(failedKind)), domain.SandboxID("sandbox-no-effect-"+string(failedKind)))
			if _, err := runtime.CreateSandbox(context.Background(), request); err == nil {
				t.Fatal("CreateSandbox() error = nil, want injected failure")
			}
			host.mu.Lock()
			cleanup := append([]ownership.Kind(nil), host.cleanupOrder...)
			host.mu.Unlock()
			want := make([]ownership.Kind, 0, failedIndex+4)
			for index := failedIndex - 1; index >= 0; index-- {
				want = append(want, networkKinds[index])
			}
			want = append(want, ownership.KindKeeperProcess, ownership.KindKeeperCgroup, ownership.KindSandboxCgroup)
			if !reflect.DeepEqual(cleanup, want) {
				t.Fatalf("rollback order = %v, want %v", cleanup, want)
			}
		})
	}
}

// TestBridgeAllocationConflictBecomesTerminal verifies a proven no-effect
// reservation collision rolls back the passive prefix and replays as conflict.
func TestBridgeAllocationConflictBecomesTerminal(t *testing.T) {
	host := newFakeHost()
	host.networkAllocationError = state.ErrNetworkAllocationConflict
	runtime, _ := testEngine(t, host)
	request := bridgeSandboxRequest("op-m4c-allocation-conflict", "sandbox-m4c-allocation-conflict")
	_, err := runtime.CreateSandbox(context.Background(), request)
	var failure *lifecycle.OperationFailureError
	if !errors.As(err, &failure) || failure.Reason != operation.ReasonConflict {
		t.Fatalf("CreateSandbox() error = %v, want durable conflict", err)
	}
	progress, progressErr := runtime.lifecycle.GetOperationProgress(context.Background(), request.OperationID)
	if progressErr != nil || progress.Operation.State != operation.StateFailed || progress.Operation.Result != operation.ResultFailed {
		t.Fatalf("conflicted operation = (%#v, %v), want terminal failed", progress.Operation, progressErr)
	}
	host.mu.Lock()
	cleanup := append([]ownership.Kind(nil), host.cleanupOrder...)
	host.mu.Unlock()
	wantCleanup := []ownership.Kind{ownership.KindKeeperProcess, ownership.KindKeeperCgroup, ownership.KindSandboxCgroup}
	if !reflect.DeepEqual(cleanup, wantCleanup) {
		t.Fatalf("conflict rollback order = %v, want %v", cleanup, wantCleanup)
	}
	_, replayErr := runtime.CreateSandbox(context.Background(), request)
	if !errors.As(replayErr, &failure) || failure.Reason != operation.ReasonConflict {
		t.Fatalf("CreateSandbox(replay) error = %v, want durable conflict", replayErr)
	}
}

// TestBridgeResponseLossRetriesEachEffectExactlyOnce verifies Ensure replay
// rediscovers an uncheckpointed physical resource without duplicating it.
func TestBridgeResponseLossRetriesEachEffectExactlyOnce(t *testing.T) {
	for _, failedKind := range []ownership.Kind{
		ownership.KindNetworkAllocation, ownership.KindNetworkLink, ownership.KindBridgeAttachment,
		ownership.KindNetworkConfiguration, ownership.KindFirewallRules,
	} {
		t.Run(string(failedKind), func(t *testing.T) {
			host := newFakeHost()
			host.failAfterEnsureKind = failedKind
			runtime, _ := testEngine(t, host)
			request := bridgeSandboxRequest(operation.OperationID("op-response-loss-"+string(failedKind)), domain.SandboxID("sandbox-response-loss-"+string(failedKind)))
			if _, err := runtime.CreateSandbox(context.Background(), request); err == nil {
				t.Fatal("first CreateSandbox() error = nil, want injected response loss")
			}
			result, err := runtime.CreateSandbox(context.Background(), request)
			if err != nil || result.Sandbox == nil || result.Sandbox.Status.Phase != domain.SandboxReady {
				t.Fatalf("retried CreateSandbox() = (%#v, %v), want Ready", result.Sandbox, err)
			}
			host.mu.Lock()
			created := host.created[failedKind]
			host.mu.Unlock()
			if created != 1 {
				t.Fatalf("physical %s creations = %d, want 1", failedKind, created)
			}
		})
	}
}

// TestBridgeRecoveryRejectsResolvedConfigurationDrift verifies a daemon
// restart or exact retry cannot continue an already allocated attachment under
// a different private configuration digest, while restoring the digest allows
// the uncheckpointed Ensure response to be safely rediscovered.
func TestBridgeRecoveryRejectsResolvedConfigurationDrift(t *testing.T) {
	host := newFakeHost()
	host.failAfterEnsureKind = ownership.KindNetworkLink
	runtime, _ := testEngine(t, host)
	request := bridgeSandboxRequest("op-m4c-config-drift", "sandbox-m4c-config-drift")
	if _, err := runtime.CreateSandbox(context.Background(), request); err == nil {
		t.Fatal("first CreateSandbox() error = nil, want injected link response loss")
	}
	host.mu.Lock()
	host.networkConfigRevision = "2"
	host.mu.Unlock()
	if _, err := runtime.CreateSandbox(context.Background(), request); err == nil {
		t.Fatal("CreateSandbox(config drift) error = nil, want fail-closed rejection")
	}
	progress, err := runtime.lifecycle.GetOperationProgress(context.Background(), request.OperationID)
	if err != nil {
		t.Fatalf("GetOperationProgress() error = %v", err)
	}
	if !progress.Operation.State.Active() || len(progress.Receipts) != 7 {
		t.Fatalf("drifted operation = %#v with %d receipts, want active allocation prefix", progress.Operation, len(progress.Receipts))
	}
	host.mu.Lock()
	cleanupCount := len(host.cleanupOrder)
	host.networkConfigRevision = "1"
	host.mu.Unlock()
	if cleanupCount != 0 {
		t.Fatalf("cleanup calls during unresolved response window = %d, want zero", cleanupCount)
	}
	result, err := runtime.CreateSandbox(context.Background(), request)
	if err != nil || result.Sandbox == nil || result.Sandbox.Status.Phase != domain.SandboxReady {
		t.Fatalf("CreateSandbox(restored config) = (%#v, %v), want Ready", result.Sandbox, err)
	}
	host.mu.Lock()
	linkCreations := host.created[ownership.KindNetworkLink]
	host.mu.Unlock()
	if linkCreations != 1 {
		t.Fatalf("network link physical creations = %d, want 1", linkCreations)
	}
}

// TestBridgeNetworkIDDriftFailsBeforeNewSandboxEffects verifies one stable
// public network ID cannot select a new private topology while any allocation
// created under the original digest remains durable.
func TestBridgeNetworkIDDriftFailsBeforeNewSandboxEffects(t *testing.T) {
	host := newFakeHost()
	runtime, _ := testEngine(t, host)
	first := bridgeSandboxRequest("op-m4c-network-digest-first", "sandbox-m4c-network-digest-first")
	if _, err := runtime.CreateSandbox(context.Background(), first); err != nil {
		t.Fatalf("CreateSandbox(first) error = %v", err)
	}
	host.mu.Lock()
	before := cloneKindCounts(host.created)
	host.networkConfigRevision = "2"
	host.mu.Unlock()
	second := bridgeSandboxRequest("op-m4c-network-digest-second", "sandbox-m4c-network-digest-second")
	if _, err := runtime.CreateSandbox(context.Background(), second); err == nil {
		t.Fatal("CreateSandbox(second config) error = nil, want drift rejection")
	}
	progress, err := runtime.lifecycle.GetOperationProgress(context.Background(), second.OperationID)
	if err != nil || progress.Operation.State != operation.StateFailed || progress.Operation.Reason != operation.ReasonPrecondition {
		t.Fatalf("drifted create operation = (%#v, %v), want terminal precondition", progress.Operation, err)
	}
	host.mu.Lock()
	after := cloneKindCounts(host.created)
	host.mu.Unlock()
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("host effects after network-ID drift = %v, before %v", after, before)
	}
}

// TestBridgeVerificationDriftPreventsReady verifies readback that differs from
// immutable intent triggers complete reverse rollback instead of publication.
func TestBridgeVerificationDriftPreventsReady(t *testing.T) {
	host := newFakeHost()
	host.networkStatusOverride = &domain.NetworkStatus{
		Mode: domain.NetworkModeBridge, Ready: true,
		Attachments: []domain.NetworkAttachmentStatus{{
			NetworkID: "network-blue", Address: "10.42.0.9", Gateway: "10.42.0.1", Ready: true,
		}},
	}
	runtime, _ := testEngine(t, host)
	request := bridgeSandboxRequest("op-m4c-drift", "sandbox-m4c-drift")
	if _, err := runtime.CreateSandbox(context.Background(), request); err == nil {
		t.Fatal("CreateSandbox() error = nil, want verification drift rejection")
	}
	if _, err := runtime.Coordinator().GetSandbox(context.Background(), request.SandboxID); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("GetSandbox() error = %v, want rolled-back absence", err)
	}
	host.mu.Lock()
	cleanup := append([]ownership.Kind(nil), host.cleanupOrder...)
	host.mu.Unlock()
	wantPrefix := []ownership.Kind{
		ownership.KindFirewallRules, ownership.KindNetworkConfiguration, ownership.KindBridgeAttachment,
		ownership.KindNetworkLink, ownership.KindNetworkAllocation,
	}
	if len(cleanup) < len(wantPrefix) || !reflect.DeepEqual(cleanup[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("verification rollback prefix = %v, want %v", cleanup, wantPrefix)
	}
}

// TestBridgeCreateResumesAfterDaemonRestart verifies active network acquisition
// recovery replays the retained intent and does not duplicate the lost-response effect.
func TestBridgeCreateResumesAfterDaemonRestart(t *testing.T) {
	host := newFakeHost()
	host.failAfterEnsureKind = ownership.KindBridgeAttachment
	first, store := testEngine(t, host)
	request := bridgeSandboxRequest("op-m4c-restart", "sandbox-m4c-restart")
	if _, err := first.CreateSandbox(context.Background(), request); err == nil {
		t.Fatal("CreateSandbox() error = nil, want injected response loss")
	}
	restarted, err := NewWithClock(store, testProviders(t, host), fixedClock{})
	if err != nil {
		t.Fatalf("NewWithClock(restarted) error = %v", err)
	}
	report, err := restarted.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if !reflect.DeepEqual(report.Reconciled, []operation.OperationID{request.OperationID}) {
		t.Fatalf("Reconcile().Reconciled = %v, want %v", report.Reconciled, []operation.OperationID{request.OperationID})
	}
	sandbox, err := restarted.Coordinator().GetSandbox(context.Background(), request.SandboxID)
	if err != nil || sandbox.Status.Phase != domain.SandboxReady || !sandbox.Status.Network.Ready {
		t.Fatalf("GetSandbox() = (%#v, %v), want bridge Ready", sandbox, err)
	}
	host.mu.Lock()
	created := host.created[ownership.KindBridgeAttachment]
	host.mu.Unlock()
	if created != 1 {
		t.Fatalf("bridge attachment physical creations = %d, want 1", created)
	}
}

// TestLegacySandboxNeverCallsNetworkProvider verifies none and loopback keep the
// historical six-receipt path even when a network provider is available.
func TestLegacySandboxNeverCallsNetworkProvider(t *testing.T) {
	for _, mode := range []string{domain.NetworkModeNone, domain.NetworkModeLoopback} {
		t.Run(mode, func(t *testing.T) {
			host := newFakeHost()
			runtime, _ := testEngine(t, host)
			request := lifecycle.SandboxCreateRequest{
				OperationID: operation.OperationID("op-legacy-network-" + mode), SandboxID: domain.SandboxID("sandbox-legacy-network-" + mode),
				Spec: domain.SandboxSpec{Network: domain.NetworkIntent{Mode: mode}},
			}
			if _, err := runtime.CreateSandbox(context.Background(), request); err != nil {
				t.Fatalf("CreateSandbox() error = %v", err)
			}
			host.mu.Lock()
			resolveCalls, preflightCalls, verifyCalls := host.networkResolveCalls, host.networkPreflightCalls, host.networkVerifyCalls
			host.mu.Unlock()
			if resolveCalls != 0 || preflightCalls != 0 || verifyCalls != 0 {
				t.Fatalf("legacy network calls = resolve:%d preflight:%d verify:%d, want zero", resolveCalls, preflightCalls, verifyCalls)
			}
		})
	}
}

// TestNetworkReceiptWithoutProviderFailsClosed verifies recovery and deletion
// never reinterpret a retained network receipt through another host provider.
func TestNetworkReceiptWithoutProviderFailsClosed(t *testing.T) {
	host := newFakeHost()
	runtime, store := testEngine(t, host)
	request := bridgeSandboxRequest("op-m4c-provider-loss", "sandbox-m4c-provider-loss")
	if _, err := runtime.CreateSandbox(context.Background(), request); err != nil {
		t.Fatalf("CreateSandbox() error = %v", err)
	}
	providers := testProviders(t, host)
	providers.Network = nil
	restarted, err := NewWithClock(store, providers, fixedClock{})
	if err != nil {
		t.Fatalf("NewWithClock() error = %v", err)
	}
	if _, err := restarted.Discover(context.Background()); err == nil {
		t.Fatal("Discover() error = nil, want missing network-provider failure")
	}
}
