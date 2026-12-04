package network

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
)

// fakeResource is the minimal owner/config identity retained by fakeHost for idempotent readback.
type fakeResource struct {
	Owner        ownership.OwnerKey
	Kind         ownership.Kind
	NetworkID    providerapi.OpaqueID
	ConfigDigest string
	Evidence     HostEvidence
}

// fakeHost provides deterministic non-privileged HostOps behavior and explicit fault injection.
type fakeHost struct {
	mu              sync.Mutex
	capabilities    providerapi.NetworkCapabilities
	capabilityCalls int
	ensureCalls     map[string]int
	resources       map[string]fakeResource
	failures        map[string]error
	drift           map[ownership.Kind]bool
	cleanupPartial  map[ownership.Kind]bool
	removalOrder    []ownership.Kind
}

// newFakeHost returns a fully capable empty host backend.
func newFakeHost() *fakeHost {
	return &fakeHost{
		capabilities: providerapi.NetworkCapabilities{Rootful: true, IPv4: true, Veth: true, Bridge: true, NFTables: true},
		ensureCalls:  make(map[string]int), resources: make(map[string]fakeResource), failures: make(map[string]error),
		drift:          make(map[ownership.Kind]bool),
		cleanupPartial: make(map[ownership.Kind]bool),
	}
}

// InspectCapabilities records only a read-only capability query.
func (host *fakeHost) InspectCapabilities(_ context.Context, _ providerapi.NetworkRequirements) (providerapi.NetworkCapabilities, error) {
	host.mu.Lock()
	defer host.mu.Unlock()
	host.capabilityCalls++
	if err := host.failures["capabilities"]; err != nil {
		return providerapi.NetworkCapabilities{}, err
	}
	return host.capabilities, nil
}

// EnsureLink creates or rediscovers one deterministic fake link.
func (host *fakeHost) EnsureLink(_ context.Context, spec LinkSpec) (HostEvidence, error) {
	return host.ensure("link", ownership.KindNetworkLink, spec.Scope, spec.LocalID)
}

// EnsureBridgeAttachment creates or rediscovers one deterministic fake bridge attachment.
func (host *fakeHost) EnsureBridgeAttachment(_ context.Context, spec BridgeAttachmentSpec) (HostEvidence, error) {
	return host.ensure("attachment", ownership.KindBridgeAttachment, spec.Scope, spec.LocalID)
}

// EnsureNetworkConfiguration creates or rediscovers deterministic fake address and route state.
func (host *fakeHost) EnsureNetworkConfiguration(_ context.Context, spec NetworkConfigurationSpec) (HostEvidence, error) {
	return host.ensure("configuration", ownership.KindNetworkConfiguration, spec.Scope, spec.LocalID)
}

// EnsureFirewall creates or rediscovers one deterministic fake firewall ruleset.
func (host *fakeHost) EnsureFirewall(_ context.Context, spec FirewallSpec) (HostEvidence, error) {
	return host.ensure("firewall", ownership.KindFirewallRules, spec.Scope, spec.LocalID)
}

// VerifyNetwork returns exact live facts only after all four fake host effects exist.
func (host *fakeHost) VerifyNetwork(_ context.Context, spec VerificationSpec) (VerificationResult, error) {
	host.mu.Lock()
	defer host.mu.Unlock()
	if err := host.failures["verify"]; err != nil {
		return VerificationResult{}, err
	}
	for _, kind := range []ownership.Kind{ownership.KindNetworkLink, ownership.KindBridgeAttachment, ownership.KindNetworkConfiguration, ownership.KindFirewallRules} {
		id := localID(spec.Scope.Owner, spec.Scope.Network.NetworkID, kind)
		if _, found := host.resources[id]; !found {
			return VerificationResult{}, errors.New("fake verification dependency is absent")
		}
	}
	return VerificationResult{
		Address: spec.Scope.Address, Gateway: spec.Scope.Network.Gateway, Ready: true,
		ControlPortMappings: append([]domain.PortMapping(nil), spec.Scope.ControlPortMappings...),
		PreviewPortMappings: append([]domain.PortMapping(nil), spec.Scope.PreviewPortMappings...),
		EgressAllowlist:     append([]domain.EgressEndpoint(nil), spec.Scope.EgressAllowlist...),
		Evidence:            fakeEvidence("verification", spec.Scope.Owner.Token),
	}, nil
}

// InspectResource compares owner/config identity and reports drift without authorizing mutation.
func (host *fakeHost) InspectResource(_ context.Context, spec ResourceSpec) (HostObservation, error) {
	return host.inspectResource(spec, false)
}

// InspectResourceForCleanup additionally authorizes an injected safe partial
// inverse while retaining the original exact fake ownership evidence.
func (host *fakeHost) InspectResourceForCleanup(_ context.Context, spec ResourceSpec) (HostObservation, error) {
	return host.inspectResource(spec, true)
}

// inspectResource implements exact normal and cleanup-only fake observations.
func (host *fakeHost) inspectResource(spec ResourceSpec, cleanup bool) (HostObservation, error) {
	host.mu.Lock()
	defer host.mu.Unlock()
	if err := host.failures["inspect"]; err != nil {
		return HostObservation{}, err
	}
	resource, found := host.resources[spec.Receipt.LocalID]
	if !found {
		return HostObservation{Presence: providerapi.PresenceAbsent}, nil
	}
	if resource.Owner != spec.Scope.Owner || resource.Kind != spec.Receipt.Kind || resource.NetworkID != spec.Scope.Network.NetworkID || resource.ConfigDigest != spec.Scope.Network.ConfigurationSHA256 {
		return HostObservation{Presence: providerapi.PresenceUnknown, Reason: "fake resource identity differs"}, nil
	}
	if host.cleanupPartial[resource.Kind] && !cleanup {
		return HostObservation{Presence: providerapi.PresenceUnknown, Reason: "fake resource has a safe partial inverse"}, nil
	}
	evidence := resource.Evidence
	if host.drift[resource.Kind] {
		evidence = fakeEvidence("drift", resource.Evidence.SHA256)
	}
	return HostObservation{Presence: providerapi.PresencePresent, Evidence: evidence}, nil
}

// RemoveResource deletes only a fake resource matching its validated owner-bound spec.
func (host *fakeHost) RemoveResource(_ context.Context, spec ResourceSpec) error {
	host.mu.Lock()
	defer host.mu.Unlock()
	if err := host.failures["remove_"+string(spec.Receipt.Kind)]; err != nil {
		return err
	}
	resource, found := host.resources[spec.Receipt.LocalID]
	if !found {
		return nil
	}
	if resource.Owner != spec.Scope.Owner || resource.Kind != spec.Receipt.Kind || resource.ConfigDigest != spec.Scope.Network.ConfigurationSHA256 {
		return errors.New("fake remove refused identity drift")
	}
	delete(host.resources, spec.Receipt.LocalID)
	delete(host.cleanupPartial, spec.Receipt.Kind)
	host.removalOrder = append(host.removalOrder, spec.Receipt.Kind)
	return nil
}

// ensure implements idempotent fake acquisition and preserves injected error dispositions.
func (host *fakeHost) ensure(stage string, kind ownership.Kind, scope HostScope, resourceLocalID string) (HostEvidence, error) {
	host.mu.Lock()
	defer host.mu.Unlock()
	host.ensureCalls[stage]++
	if err := host.failures[stage]; err != nil {
		return HostEvidence{}, err
	}
	if current, found := host.resources[resourceLocalID]; found {
		if current.Owner != scope.Owner || current.Kind != kind || current.ConfigDigest != scope.Network.ConfigurationSHA256 {
			return HostEvidence{}, errors.New("fake ensure detected identity drift")
		}
		return current.Evidence, nil
	}
	evidence := fakeEvidence(string(kind), scope.Owner.Token, string(scope.Network.NetworkID), scope.Network.ConfigurationSHA256, scope.Address.String())
	host.resources[resourceLocalID] = fakeResource{
		Owner: scope.Owner, Kind: kind, NetworkID: scope.Network.NetworkID,
		ConfigDigest: scope.Network.ConfigurationSHA256, Evidence: evidence,
	}
	return evidence, nil
}

// fakeEvidence hashes deterministic path-free test facts into the HostOps evidence contract.
func fakeEvidence(parts ...string) HostEvidence {
	digest, err := ownership.EvidenceDigest(parts)
	if err != nil {
		panic(err)
	}
	return HostEvidence{SHA256: digest}
}

// preparedSandbox retains the state authority and current operation revision used by provider tests.
type preparedSandbox struct {
	store     state.Store
	owner     ownership.OwnerKey
	sandboxID domain.SandboxID
	intent    domain.NetworkIntent
	namespace ownership.Receipt
}

// allocationConflictStore injects a conflict at the final state Put boundary
// while delegating every other transaction method to a real Store.
type allocationConflictStore struct {
	state.Store
}

// Update wraps the real transaction so final allocation persistence reports a competing commit.
func (store allocationConflictStore) Update(ctx context.Context, callback func(state.Tx) error) error {
	return store.Store.Update(ctx, func(tx state.Tx) error {
		return callback(allocationConflictTx{Tx: tx})
	})
}

// allocationConflictTx overrides only allocation Put and promotes the rest of state.Tx unchanged.
type allocationConflictTx struct {
	state.Tx
}

// PutNetworkAllocation simulates another serialized writer winning after the provider's pre-scan.
func (tx allocationConflictTx) PutNetworkAllocation(state.NetworkAllocationRecord, state.Revision) (state.NetworkAllocationRecord, error) {
	return state.NetworkAllocationRecord{}, state.ErrNetworkAllocationConflict
}

// resolveAuditStore records transaction attempts so tests can prove catalog
// policy rejection occurs before IPAM state access.
type resolveAuditStore struct {
	state.Store
	viewCalls   int
	updateCalls int
}

// View records an unexpected read transaction before delegating to the store.
func (store *resolveAuditStore) View(ctx context.Context, callback func(state.Reader) error) error {
	store.viewCalls++
	return store.Store.View(ctx, callback)
}

// Update records an unexpected write transaction before delegating to the store.
func (store *resolveAuditStore) Update(ctx context.Context, callback func(state.Tx) error) error {
	store.updateCalls++
	return store.Store.Update(ctx, callback)
}

// prepareSandbox persists one bridge Sandbox and advances its create operation to the six-receipt pending namespace prefix.
func prepareSandbox(t *testing.T, store state.Store, sandboxID string, intent domain.NetworkIntent) preparedSandbox {
	t.Helper()
	sandbox, err := domain.NewSandbox(domain.SandboxID(sandboxID), domain.SandboxSpec{Network: intent.Clone()})
	if err != nil {
		t.Fatalf("NewSandbox() error = %v", err)
	}
	op := operation.Operation{
		SchemaVersion: operation.SchemaVersion, ID: operation.OperationID("op-" + sandboxID), Type: operation.TypeCreate,
		Target:      operation.Target{Kind: operation.TargetSandbox, ID: sandboxID},
		Fingerprint: operation.RequestFingerprint{Version: operation.CurrentFingerprintVersion, SHA256: strings.Repeat("a", 64)},
		State:       operation.StateRunning, Stage: operation.StagePersistIntent, Result: operation.ResultPending, Reason: operation.ReasonNone,
	}
	owner, err := ownership.NewOwnerKey(op.ID, op.Target, domain.InitialGeneration)
	if err != nil {
		t.Fatalf("NewOwnerKey() error = %v", err)
	}
	current := state.NewOperationRecord(op)
	current.HostProfile = state.HostProfileLinuxM2
	err = store.Update(context.Background(), func(tx state.Tx) error {
		if _, putErr := tx.PutSandbox(state.NewSandboxRecord(sandbox), 0); putErr != nil {
			return putErr
		}
		var putErr error
		current, putErr = tx.PutOperation(current, 0)
		return putErr
	})
	if err != nil {
		t.Fatalf("persist bridge intent error = %v", err)
	}
	kinds := []ownership.Kind{
		ownership.KindSandboxCgroup, ownership.KindKeeperCgroup, ownership.KindKeeperProcess,
		ownership.KindUTSNamespace, ownership.KindIPCNamespace, ownership.KindNetworkNamespace,
	}
	var namespace ownership.Receipt
	for index, kind := range kinds {
		receipt := passiveReceipt(t, owner, kind, index)
		current = appendOperationReceipt(t, store, current, receipt)
		if kind == ownership.KindNetworkNamespace {
			namespace = receipt.Clone()
		}
	}
	return preparedSandbox{store: store, owner: owner, sandboxID: sandbox.ID, intent: intent.Clone(), namespace: namespace}
}

// passiveReceipt constructs one valid pending legacy Sandbox prefix receipt.
func passiveReceipt(t *testing.T, owner ownership.OwnerKey, kind ownership.Kind, index int) ownership.Receipt {
	t.Helper()
	providerName := ownership.ProviderLinux
	if kind == ownership.KindSandboxCgroup || kind == ownership.KindKeeperCgroup {
		providerName = ownership.ProviderCgroupV2
	}
	digest, err := ownership.EvidenceDigest(struct {
		Kind  ownership.Kind `json:"kind"`
		Index int            `json:"index"`
	}{kind, index})
	if err != nil {
		t.Fatalf("EvidenceDigest(passive receipt) error = %v", err)
	}
	return ownership.Receipt{
		SchemaVersion: ownership.SchemaVersion, Provider: providerName, Kind: kind,
		LocalID: fmt.Sprintf("test-%s-%d", kind, index), Owner: owner, EvidenceSHA256: digest,
	}
}

// appendOperationReceipt persists one dependency-ordered receipt and its required inverse with exact operation CAS.
func appendOperationReceipt(t *testing.T, store state.Store, current state.OperationRecord, receipt ownership.Receipt) state.OperationRecord {
	t.Helper()
	next := current.Clone()
	next.Receipts = append(next.Receipts, receipt.Clone())
	if action, required := inverseAction(receipt.Kind); required {
		descriptor, err := ownership.InverseDescriptor(receipt, action)
		if err != nil {
			t.Fatalf("InverseDescriptor(%s) error = %v", receipt.Kind, err)
		}
		next.Rollback = append(next.Rollback, rollback.Record{Descriptor: descriptor})
	}
	next.Operation.Stage = receiptStage(receipt.Kind)
	var stored state.OperationRecord
	err := store.Update(context.Background(), func(tx state.Tx) error {
		var putErr error
		stored, putErr = tx.PutOperation(next, current.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("checkpoint %s error = %v", receipt.Kind, err)
	}
	return stored
}

// checkpointReceipt reloads the current operation revision before appending one provider result.
func (sandbox preparedSandbox) checkpointReceipt(t *testing.T, receipt ownership.Receipt) {
	t.Helper()
	var current state.OperationRecord
	err := sandbox.store.View(context.Background(), func(reader state.Reader) error {
		var getErr error
		current, getErr = reader.GetOperation(sandbox.owner.OperationID)
		return getErr
	})
	if err != nil {
		t.Fatalf("load operation for checkpoint error = %v", err)
	}
	appendOperationReceipt(t, sandbox.store, current, receipt)
}

// beginRollback persists the primary failure and rollback stage before any inverse is attempted.
func (sandbox preparedSandbox) beginRollback(t *testing.T) {
	t.Helper()
	var current state.OperationRecord
	err := sandbox.store.View(context.Background(), func(reader state.Reader) error {
		var getErr error
		current, getErr = reader.GetOperation(sandbox.owner.OperationID)
		return getErr
	})
	if err != nil {
		t.Fatalf("load operation for rollback error = %v", err)
	}
	next := current.Clone()
	next.Operation.Stage = operation.StageRollback
	cause, err := rollback.NewCause(operation.ReasonInternal, "injected create failure for reverse cleanup")
	if err != nil {
		t.Fatalf("NewCause() error = %v", err)
	}
	next.RollbackCause = &cause
	err = sandbox.store.Update(context.Background(), func(tx state.Tx) error {
		_, putErr := tx.PutOperation(next, current.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("begin rollback error = %v", err)
	}
}

// markRollback persists the started marker and optional success proof for one exact receipt inverse.
func (sandbox preparedSandbox) markRollback(t *testing.T, receipt ownership.Receipt, succeeded bool) {
	t.Helper()
	var current state.OperationRecord
	err := sandbox.store.View(context.Background(), func(reader state.Reader) error {
		var getErr error
		current, getErr = reader.GetOperation(sandbox.owner.OperationID)
		return getErr
	})
	if err != nil {
		t.Fatalf("load operation rollback progress error = %v", err)
	}
	next := current.Clone()
	found := false
	for index := range next.Rollback {
		owned, _, parseErr := ownership.ReceiptFromDescriptor(next.Rollback[index].Descriptor)
		if parseErr != nil {
			t.Fatalf("ReceiptFromDescriptor() error = %v", parseErr)
		}
		if owned.Kind != receipt.Kind || owned.EvidenceSHA256 != receipt.EvidenceSHA256 {
			continue
		}
		next.Rollback[index].Started = true
		next.Rollback[index].Succeeded = succeeded
		found = true
		break
	}
	if !found {
		t.Fatalf("rollback descriptor for %s was not found", receipt.Kind)
	}
	err = sandbox.store.Update(context.Background(), func(tx state.Tx) error {
		_, putErr := tx.PutOperation(next, current.Revision)
		return putErr
	})
	if err != nil {
		t.Fatalf("persist rollback progress for %s error = %v", receipt.Kind, err)
	}
}

// inverseAction returns the bounded cleanup action required for each actionable test receipt.
func inverseAction(kind ownership.Kind) (ownership.Action, bool) {
	switch kind {
	case ownership.KindSandboxCgroup, ownership.KindKeeperCgroup:
		return ownership.ActionRemoveCgroup, true
	case ownership.KindKeeperProcess:
		return ownership.ActionStopProcess, true
	case ownership.KindNetworkAllocation:
		return ownership.ActionReleaseNetworkAllocation, true
	case ownership.KindNetworkLink:
		return ownership.ActionDeleteNetworkLink, true
	case ownership.KindBridgeAttachment:
		return ownership.ActionDetachBridge, true
	case ownership.KindNetworkConfiguration:
		return ownership.ActionRemoveNetworkConfiguration, true
	case ownership.KindFirewallRules:
		return ownership.ActionRemoveFirewallRules, true
	default:
		return "", false
	}
}

// receiptStage maps each fixture receipt to its earliest legal durable checkpoint.
func receiptStage(kind ownership.Kind) operation.Stage {
	switch kind {
	case ownership.KindSandboxCgroup, ownership.KindKeeperCgroup:
		return operation.StagePrepareCgroup
	case ownership.KindKeeperProcess:
		return operation.StageCreateProcess
	case ownership.KindUTSNamespace, ownership.KindIPCNamespace, ownership.KindNetworkNamespace:
		return operation.StagePrepareNamespaces
	case ownership.KindNetworkAllocation:
		return operation.StageReserveIP
	case ownership.KindNetworkLink:
		return operation.StageCreateLink
	case ownership.KindBridgeAttachment:
		return operation.StageAttachBridge
	case ownership.KindNetworkConfiguration:
		return operation.StageConfigureNetwork
	case ownership.KindFirewallRules:
		return operation.StageConfigureFirewall
	default:
		return operation.StageComplete
	}
}

// testConfig returns a small deterministic IPv4 catalog entry suitable for exhaustive pool tests.
func testConfig(networkID, cidr, gateway, bridge, table string, reserved ...string) Config {
	return Config{
		NetworkID: providerapi.OpaqueID(networkID), IPv4CIDR: cidr, Gateway: gateway,
		ReservedAddresses: append([]string(nil), reserved...), BridgeName: bridge,
		BridgeOwnerAlias: "mydocker-m4c-" + networkID, FirewallTable: table,
	}
}

// resolveFixture resolves the prepared Sandbox intent and fails the test on unexpected catalog errors.
func resolveFixture(t *testing.T, provider *Provider, sandbox preparedSandbox) providerapi.ResolvedNetworkIntent {
	t.Helper()
	resolved, err := provider.ResolveIntent(context.Background(), providerapi.ResolveNetworkIntentRequest{SandboxID: sandbox.sandboxID, Intent: sandbox.intent.Clone()})
	if err != nil {
		t.Fatalf("ResolveIntent() error = %v", err)
	}
	return resolved
}

// ensureAllocationFixture reserves and checkpoints the prepared Sandbox allocation.
func ensureAllocationFixture(t *testing.T, provider *Provider, sandbox preparedSandbox, resolved providerapi.ResolvedNetworkIntent) ownership.Receipt {
	t.Helper()
	receipt, err := provider.EnsureAllocation(context.Background(), providerapi.NetworkAllocationRequest{
		Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace.Clone(), Intent: sandbox.intent.Clone(), Network: resolved,
	})
	if err != nil {
		t.Fatalf("EnsureAllocation() error = %v", err)
	}
	sandbox.checkpointReceipt(t, receipt)
	return receipt
}

// fullNetworkFixture retains every request and receipt needed for end-to-end verification and cleanup.
type fullNetworkFixture struct {
	Sandbox       preparedSandbox
	Resolved      providerapi.ResolvedNetworkIntent
	Allocation    ownership.Receipt
	Link          ownership.Receipt
	Attachment    ownership.Receipt
	Configuration ownership.Receipt
	Firewall      ownership.Receipt
}

// acquireFullNetwork executes and checkpoints the five M4C acquisition effects in dependency order.
func acquireFullNetwork(t *testing.T, provider *Provider, sandbox preparedSandbox) fullNetworkFixture {
	t.Helper()
	resolved := resolveFixture(t, provider, sandbox)
	allocation := ensureAllocationFixture(t, provider, sandbox, resolved)
	linkRequest := providerapi.NetworkLinkRequest{
		Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace.Clone(), Intent: sandbox.intent.Clone(), Network: resolved, Allocation: allocation.Clone(),
	}
	link, err := provider.EnsureLink(context.Background(), linkRequest)
	if err != nil {
		t.Fatalf("EnsureLink() error = %v", err)
	}
	sandbox.checkpointReceipt(t, link)
	attachment, err := provider.EnsureBridgeAttachment(context.Background(), providerapi.BridgeAttachmentRequest{
		Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace.Clone(), Intent: sandbox.intent.Clone(), Network: resolved,
		Allocation: allocation.Clone(), Link: link.Clone(),
	})
	if err != nil {
		t.Fatalf("EnsureBridgeAttachment() error = %v", err)
	}
	sandbox.checkpointReceipt(t, attachment)
	configuration, err := provider.EnsureNetworkConfiguration(context.Background(), providerapi.NetworkConfigurationRequest{
		Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace.Clone(), Intent: sandbox.intent.Clone(), Network: resolved,
		Allocation: allocation.Clone(), Link: link.Clone(), Attachment: attachment.Clone(),
	})
	if err != nil {
		t.Fatalf("EnsureNetworkConfiguration() error = %v", err)
	}
	sandbox.checkpointReceipt(t, configuration)
	firewall, err := provider.EnsureFirewall(context.Background(), providerapi.FirewallRequest{
		Owner: sandbox.owner, SandboxID: sandbox.sandboxID, Namespace: sandbox.namespace.Clone(), Intent: sandbox.intent.Clone(), Network: resolved,
		Allocation: allocation.Clone(), Link: link.Clone(), Attachment: attachment.Clone(), Configuration: configuration.Clone(),
	})
	if err != nil {
		t.Fatalf("EnsureFirewall() error = %v", err)
	}
	sandbox.checkpointReceipt(t, firewall)
	return fullNetworkFixture{
		Sandbox: sandbox, Resolved: resolved, Allocation: allocation, Link: link,
		Attachment: attachment, Configuration: configuration, Firewall: firewall,
	}
}
