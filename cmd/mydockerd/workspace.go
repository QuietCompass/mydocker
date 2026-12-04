package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"mydocker/internal/engine"
	"mydocker/internal/operation"
	"mydocker/internal/provider"
	"mydocker/internal/slim"
	"mydocker/internal/state"
	workspacepkg "mydocker/internal/workspace"
)

// validateWorkspaceConfig rejects incomplete or overlapping operator-owned roots without opening files or creating resources.
func validateWorkspaceConfig(config daemonConfig) error {
	if config.workspaceRoot == "" && config.workspacePinRoot == "" {
		return nil
	}
	if config.workspaceRoot == "" || config.workspacePinRoot == "" || config.imageRoot == "" {
		return errors.New("workspace-root and workspace-pin-root require each other and image-root")
	}
	for _, entry := range []struct{ name, path string }{{"workspace-root", config.workspaceRoot}, {"workspace-pin-root", config.workspacePinRoot}} {
		if err := validateConfiguredPath(entry.name, entry.path); err != nil {
			return err
		}
	}
	if workspacePathsOverlap(config.workspaceRoot, config.workspacePinRoot) {
		return errors.New("workspace source and pin roots must be disjoint")
	}
	otherRoots := []string{config.runtimeRoot, config.imageRoot, filepath.Dir(config.statePath), filepath.Dir(config.socketPath), config.shimPath, config.cgroupRoot, config.networkConfigPath}
	for _, source := range config.preparedRootFS {
		otherRoots = append(otherRoots, source.AllowedRoot)
	}
	for _, source := range config.ociLayouts {
		otherRoots = append(otherRoots, source)
	}
	for _, managed := range otherRoots {
		if managed != "" && (workspacePathsOverlap(config.workspaceRoot, managed) || workspacePathsOverlap(config.workspacePinRoot, managed)) {
			return errors.New("workspace roots must be disjoint from runtime, image, source and control paths")
		}
	}
	return nil
}

// workspacePathsOverlap compares canonical component boundaries and permits sibling directories with similar prefixes.
func workspacePathsOverlap(left, right string) bool {
	separator := string(filepath.Separator)
	return left == right || strings.HasPrefix(left, strings.TrimSuffix(right, separator)+separator) || strings.HasPrefix(right, strings.TrimSuffix(left, separator)+separator)
}

// requireWorkspaceStartupConfiguration checks retained data, all lease journals and active source intents before any other storage constructor or recovery may write; disabled configuration is never inferred from missing flags alone.
func requireWorkspaceStartupConfiguration(ctx context.Context, store state.Store, configured bool) error {
	if store == nil {
		return errors.New("Workspace startup requires the authoritative state store")
	}
	return store.View(ctx, func(reader state.Reader) error {
		workspaces, err := reader.ListWorkspaces("")
		if err != nil {
			return err
		}
		leases, err := reader.ListWorkspaceAttachments()
		if err != nil {
			return err
		}
		operations, err := reader.ListOperations()
		if err != nil {
			return err
		}
		required := len(workspaces) != 0 || len(leases) != 0
		for _, record := range operations {
			if record.Operation.State.Active() && (record.HostProfile == state.HostProfileWorkspaceC1 || record.Operation.Target.Kind == operation.TargetWorkspace) {
				required = true
			}
		}
		if required && !configured {
			return errors.New("retained Workspace state requires the original workspace-root and workspace-pin-root configuration")
		}
		return nil
	})
}

// openWorkspaceRuntime opens only explicitly configured, pre-existing storage roots; constructor failure releases every lock without deleting data or changing mount propagation.
func openWorkspaceRuntime(ctx context.Context, store state.Store, config daemonConfig, isolation *slim.IsolationProvider, actor engine.ExecutorActor) (_ *workspacepkg.FileStore, _ *workspacepkg.Service, _ *workspacepkg.AttachmentStore, resultErr error) {
	if ctx == nil {
		return nil, nil, nil, errors.New("Workspace startup context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	if err := validateWorkspaceConfig(config); err != nil {
		return nil, nil, nil, err
	}
	if config.workspaceRoot == "" {
		return nil, nil, nil, nil
	}
	if isolation == nil {
		return nil, nil, nil, errors.New("Workspace startup requires the strong isolation provider")
	}
	sources, err := workspacepkg.NewFileStore(config.workspaceRoot)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open Workspace sources: %w", err)
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, sources.Close())
		}
	}()
	var service *workspacepkg.Service
	backend, ok := actor.(interface {
		workspacepkg.QuotaSourceBackend
		WorkspaceSourceConfigured(context.Context) (bool, error)
	})
	if ok {
		enabled, configErr := backend.WorkspaceSourceConfigured(ctx)
		if configErr != nil {
			return nil, nil, nil, configErr
		}
		if enabled {
			service, err = workspacepkg.NewServiceWithQuotaSources(store, sources, backend)
		}
	}
	if service == nil && err == nil {
		service, err = workspacepkg.NewService(store, sources)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	attachments, err := workspacepkg.NewAttachmentStore(ctx, workspacepkg.AttachmentStoreConfig{PinRoot: config.workspacePinRoot, Sources: sources, Namespaces: isolation, Quiescence: isolation})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open Workspace attachments: %w", err)
	}
	return sources, service, attachments, nil
}

// workspaceRecoveryEngine is the actual engine discovery/reconcile boundary exposed to deterministic startup-order tests.
type workspaceRecoveryEngine interface {
	Discover(context.Context) (engine.RecoveryPlan, error)
	Reconcile(context.Context) (engine.RecoveryReport, error)
}

// workspaceSourceReconciler resumes only independently discovered C1 source operations after the daemon-wide barrier has succeeded.
type workspaceSourceReconciler interface {
	Reconcile(context.Context) (workspacepkg.SourceRecoveryReport, error)
}

// reconcileManagedRuntime checks source configuration and the full engine
// discovery gate before any storage recovery, including without Workspace flags.
func reconcileManagedRuntime(ctx context.Context, store state.Store, runtime workspaceRecoveryEngine, sources workspaceSourceReconciler, recoverStorage func(context.Context) error) error {
	if runtime == nil || recoverStorage == nil {
		return errors.New("runtime recovery requires engine and storage recovery")
	}
	if err := requireWorkspaceStartupConfiguration(ctx, store, sources != nil); err != nil {
		return err
	}
	if sources != nil {
		return reconcileWorkspaceRuntime(ctx, runtime, sources, recoverStorage)
	}
	if err := discoverManagedRuntime(ctx, runtime); err != nil {
		return err
	}
	if err := recoverStorage(ctx); err != nil {
		return err
	}
	_, err := runtime.Reconcile(ctx)
	return err
}

// reconcileWorkspaceRuntime prevents any storage recovery before all sources, attachment journals, host receipts and supervisors have known read-only observations, then requires a fresh engine discovery during final reconciliation.
func reconcileWorkspaceRuntime(ctx context.Context, runtime workspaceRecoveryEngine, sources workspaceSourceReconciler, recoverStorage func(context.Context) error) error {
	if runtime == nil || sources == nil || recoverStorage == nil {
		return errors.New("Workspace recovery requires engine, sources and storage recovery")
	}
	if err := discoverManagedRuntime(ctx, runtime); err != nil {
		return err
	}
	if err := recoverStorage(ctx); err != nil {
		return err
	}
	if _, err := sources.Reconcile(ctx); err != nil {
		return fmt.Errorf("recover Workspace sources: %w", err)
	}
	if _, err := runtime.Reconcile(ctx); err != nil {
		return err
	}
	return nil
}

// discoverManagedRuntime validates all engine observations without checkpointing
// uncertain facts. Both Workspace and image-only startup use the same gate.
func discoverManagedRuntime(ctx context.Context, runtime workspaceRecoveryEngine) error {
	plan, err := runtime.Discover(ctx)
	if err != nil {
		return fmt.Errorf("discover managed runtime: %w", err)
	}
	for _, issue := range plan.Issues {
		if !issue.Presence.Valid() || issue.Presence == provider.PresenceUnknown {
			return errors.New("runtime discovery retained unknown host evidence")
		}
	}
	for _, receipt := range plan.Receipts {
		if err := receipt.Observation.Validate(); err != nil {
			return fmt.Errorf("invalid runtime observation: %w", err)
		}
		if receipt.Observation.Presence == provider.PresenceUnknown {
			return errors.New("runtime discovery retained an unknown receipt")
		}
	}
	return nil
}
