package main

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/engine"
	"mydocker/internal/operation"
	"mydocker/internal/provider"
	"mydocker/internal/state"
	workspacepkg "mydocker/internal/workspace"
)

// TestWorkspaceConfigRequiresDisjointExplicitRoots verifies flags cannot quietly select shared runtime/image/control storage or enable half a backend.
func TestWorkspaceConfigRequiresDisjointExplicitRoots(t *testing.T) {
	root := t.TempDir()
	base, err := parseDaemonConfig(validDaemonArguments(root))
	if err != nil {
		t.Fatal(err)
	}
	base.imageRoot = filepath.Join(root, "image-store")
	base.workspaceRoot = filepath.Join(root, "workspace-data")
	base.workspacePinRoot = filepath.Join(root, "workspace-pins")
	if err := validateWorkspaceConfig(base); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*daemonConfig)
	}{
		{"missing-source", func(c *daemonConfig) { c.workspaceRoot = "" }},
		{"missing-pin", func(c *daemonConfig) { c.workspacePinRoot = "" }},
		{"missing-image", func(c *daemonConfig) { c.imageRoot = "" }},
		{"relative", func(c *daemonConfig) { c.workspaceRoot = "relative" }},
		{"noncanonical", func(c *daemonConfig) { c.workspaceRoot = root + "/x/../data" }},
		{"root", func(c *daemonConfig) { c.workspaceRoot = "/" }},
		{"same", func(c *daemonConfig) { c.workspacePinRoot = c.workspaceRoot }},
		{"nested", func(c *daemonConfig) { c.workspacePinRoot = filepath.Join(c.workspaceRoot, "pins") }},
		{"runtime", func(c *daemonConfig) { c.workspaceRoot = filepath.Join(c.runtimeRoot, "workspace") }},
		{"image", func(c *daemonConfig) { c.workspacePinRoot = c.imageRoot }},
		{"state", func(c *daemonConfig) { c.workspaceRoot = filepath.Dir(c.statePath) }},
		{"socket", func(c *daemonConfig) { c.workspacePinRoot = filepath.Dir(c.socketPath) }},
		{"shim", func(c *daemonConfig) { c.workspaceRoot = filepath.Dir(c.shimPath) }},
		{"prepared", func(c *daemonConfig) { c.workspaceRoot = filepath.Join(root, "images") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := base
			test.change(&config)
			if err := validateWorkspaceConfig(config); err == nil {
				t.Fatal("unsafe Workspace configuration accepted")
			}
		})
	}
	args := append(validDaemonArguments(root), "--image-root", base.imageRoot, "--workspace-root", base.workspaceRoot, "--workspace-pin-root", base.workspacePinRoot)
	parsed, err := parseDaemonConfig(args)
	if err != nil || parsed.workspaceRoot != base.workspaceRoot || parsed.workspacePinRoot != base.workspacePinRoot {
		t.Fatalf("parsed Workspace flags: %+v, %v", parsed, err)
	}
	if !workspacePathsOverlap("/", "/data") || workspacePathsOverlap("/data", "/data-sibling") {
		t.Fatal("path component comparison is incorrect")
	}
}

// workspaceStartupStore exposes a fixed read-only graph and fails the test if startup attempts a state update before the barrier.
type workspaceStartupStore struct {
	state.Store
	reader workspaceStartupReader
	views  int
}

// View supplies one deterministic snapshot while counting the configuration check independently of all recovery callbacks.
func (store *workspaceStartupStore) View(ctx context.Context, read func(state.Reader) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	store.views++
	return read(store.reader)
}

// workspaceStartupReader provides only the graph inventory consumed by the pre-mutation configuration check.
type workspaceStartupReader struct {
	state.Reader
	workspaces []state.WorkspaceRecord
	leases     []state.WorkspaceAttachmentRecord
	operations []state.OperationRecord
}

// ListWorkspaces returns retained resource presence without manufacturing source identity or mount evidence.
func (reader workspaceStartupReader) ListWorkspaces(_ domain.SandboxID) ([]state.WorkspaceRecord, error) {
	return reader.workspaces, nil
}

// ListWorkspaceAttachments includes released journals so missing configuration cannot discard retained cleanup authority.
func (reader workspaceStartupReader) ListWorkspaceAttachments() ([]state.WorkspaceAttachmentRecord, error) {
	return reader.leases, nil
}

// ListOperations exposes active profile ownership even in a fixture with no remaining resource record.
func (reader workspaceStartupReader) ListOperations() ([]state.OperationRecord, error) {
	return reader.operations, nil
}

// workspaceStartupEngine records the actual production helper's read-only and mutation dispatch boundaries without touching Linux resources.
type workspaceStartupEngine struct {
	order        *[]string
	plan         engine.RecoveryPlan
	discoverErr  error
	reconcileErr error
}

// Discover returns only supplied observations and can fail before any recovery callback is permitted.
func (runtime *workspaceStartupEngine) Discover(context.Context) (engine.RecoveryPlan, error) {
	*runtime.order = append(*runtime.order, "discover")
	return runtime.plan, runtime.discoverErr
}

// Reconcile records final engine dispatch, whose own fresh discovery is covered by engine recovery tests.
func (runtime *workspaceStartupEngine) Reconcile(context.Context) (engine.RecoveryReport, error) {
	*runtime.order = append(*runtime.order, "engine")
	return engine.RecoveryReport{}, runtime.reconcileErr
}

// workspaceStartupSources models only the source mutation boundary after the engine's complete discovery.
type workspaceStartupSources struct {
	order *[]string
	err   error
}

// Reconcile records source recovery after all discovery and component storage checks have succeeded.
func (sources *workspaceStartupSources) Reconcile(context.Context) (workspacepkg.SourceRecoveryReport, error) {
	*sources.order = append(*sources.order, "source")
	return workspacepkg.SourceRecoveryReport{}, sources.err
}

// TestWorkspaceStartupWithoutConfigurationBlocksAllRecovery proves omission of the new flags cannot allow image/filesystem recovery before retained data or lease rejection.
func TestWorkspaceStartupWithoutConfigurationBlocksAllRecovery(t *testing.T) {
	for _, test := range []struct {
		name   string
		reader workspaceStartupReader
	}{
		{"workspace", workspaceStartupReader{workspaces: []state.WorkspaceRecord{{}}}},
		{"released-lease", workspaceStartupReader{leases: []state.WorkspaceAttachmentRecord{{State: state.WorkspaceLeaseReleased}}}},
		{"active-c1", workspaceStartupReader{operations: []state.OperationRecord{{HostProfile: state.HostProfileWorkspaceC1, Operation: operation.Operation{State: operation.StateRunning}}}}},
		{"wrong-profile-workspace", workspaceStartupReader{operations: []state.OperationRecord{{HostProfile: state.HostProfileLinuxM2, Operation: operation.Operation{State: operation.StateRunning, Target: operation.Target{Kind: operation.TargetWorkspace}}}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &workspaceStartupStore{reader: test.reader}
			var order []string
			runtime := &workspaceStartupEngine{order: &order}
			err := reconcileManagedRuntime(context.Background(), store, runtime, nil, func(context.Context) error { order = append(order, "storage"); return nil })
			if err == nil || len(order) != 0 || store.views != 1 {
				t.Fatalf("missing configuration: error=%v, calls=%v, views=%d", err, order, store.views)
			}
		})
	}
}

// TestWorkspaceStartupGlobalBarrierOrdersAndStopsEffects requires discovery
// with or without Workspace configuration and stops at every unknown fact or
// recovery failure without manufacturing source or kernel authority.
func TestWorkspaceStartupGlobalBarrierOrdersAndStopsEffects(t *testing.T) {
	fault := errors.New("injected recovery fault")
	for _, test := range []struct {
		name                               string
		configured                         bool
		plan                               engine.RecoveryPlan
		discovery, storage, source, engine error
		want                               []string
		fail                               bool
	}{
		{name: "legacy", want: []string{"discover", "storage", "engine"}},
		{name: "legacy-discovery-error", discovery: fault, want: []string{"discover"}, fail: true},
		{name: "legacy-unknown-issue", plan: engine.RecoveryPlan{Issues: []engine.RecoveryIssue{{Presence: provider.PresenceUnknown}}}, want: []string{"discover"}, fail: true},
		{name: "legacy-unknown-receipt", plan: engine.RecoveryPlan{Receipts: []engine.ReceiptDiscovery{{Observation: provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "unavailable"}}}}, want: []string{"discover"}, fail: true},
		{name: "workspace", configured: true, want: []string{"discover", "storage", "source", "engine"}},
		{name: "discovery-error", configured: true, discovery: fault, want: []string{"discover"}, fail: true},
		{name: "unknown-issue", configured: true, plan: engine.RecoveryPlan{Issues: []engine.RecoveryIssue{{Presence: provider.PresenceUnknown}}}, want: []string{"discover"}, fail: true},
		{name: "invalid-issue", configured: true, plan: engine.RecoveryPlan{Issues: []engine.RecoveryIssue{{Presence: "invented"}}}, want: []string{"discover"}, fail: true},
		{name: "unknown-receipt", configured: true, plan: engine.RecoveryPlan{Receipts: []engine.ReceiptDiscovery{{Observation: provider.ResourceObservation{Presence: provider.PresenceUnknown, Reason: "unavailable"}}}}, want: []string{"discover"}, fail: true},
		{name: "unverified-receipt", configured: true, plan: engine.RecoveryPlan{Receipts: []engine.ReceiptDiscovery{{Observation: provider.ResourceObservation{Presence: provider.PresenceAbsent}}}}, want: []string{"discover"}, fail: true},
		{name: "known-absence", configured: true, plan: engine.RecoveryPlan{Issues: []engine.RecoveryIssue{{Presence: provider.PresenceAbsent}}}, want: []string{"discover", "storage", "source", "engine"}},
		{name: "storage-error", configured: true, storage: fault, want: []string{"discover", "storage"}, fail: true},
		{name: "source-error", configured: true, source: fault, want: []string{"discover", "storage", "source"}, fail: true},
		{name: "engine-error", configured: true, engine: fault, want: []string{"discover", "storage", "source", "engine"}, fail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var order []string
			store := &workspaceStartupStore{}
			runtime := &workspaceStartupEngine{order: &order, plan: test.plan, discoverErr: test.discovery, reconcileErr: test.engine}
			var source workspaceSourceReconciler
			if test.configured {
				source = &workspaceStartupSources{order: &order, err: test.source}
			}
			err := reconcileManagedRuntime(context.Background(), store, runtime, source, func(context.Context) error { order = append(order, "storage"); return test.storage })
			if (err != nil) != test.fail || !reflect.DeepEqual(order, test.want) {
				t.Fatalf("recovery error=%v, calls=%v; want fail=%v, calls=%v", err, order, test.fail, test.want)
			}
		})
	}
}

// TestWorkspaceStartupCanceledContextHasNoRecoveryEffects proves a canceled startup cannot bypass the read-only state configuration gate.
func TestWorkspaceStartupCanceledContextHasNoRecoveryEffects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var order []string
	err := reconcileManagedRuntime(ctx, &workspaceStartupStore{}, &workspaceStartupEngine{order: &order}, nil, func(context.Context) error { order = append(order, "storage"); return nil })
	if !errors.Is(err, context.Canceled) || len(order) != 0 {
		t.Fatalf("canceled recovery: %v, %v", err, order)
	}
}
