//go:build linux && amd64

package main

import (
	"context"
	"errors"
	"path/filepath"

	"mydocker/internal/engine"
	"mydocker/internal/slim"
)

// openProductionExecutor authenticates the administrator's live actor before
// the daemon opens durable state or initializes any storage. Legacy and
// catalog-only configurations keep their original nil dispatcher.
func openProductionExecutor(ctx context.Context, config daemonConfig) (engine.ExecutorActor, error) {
	if err := validateExecutorConfig(config); err != nil {
		return nil, err
	}
	if config.executorActorConfigPath == "" {
		return nil, nil
	}
	if err := config.executorCatalog.ValidateApplicationSpools(); err != nil {
		return nil, err
	}
	operator, err := slim.LoadStorageActorConfig(config.executorActorConfigPath, config.executorActorConfigSHA256)
	if err != nil {
		return nil, err
	}
	if err := validateExecutorActorRoots(config, operator); err != nil {
		return nil, err
	}
	client, err := slim.OpenStorageActorClient(ctx, operator.ControllerRoot)
	if err != nil {
		return nil, err
	}
	if err := client.VerifyConfiguration(ctx, config.executorActorConfigSHA256); err != nil {
		return nil, err
	}
	return client, nil
}

// validateExecutorActorRoots joins shared image, runtime, cgroup and shim
// paths to daemon configuration. Actor-private allocations and bundles must
// remain outside directories independently inventoried by other providers.
func validateExecutorActorRoots(config daemonConfig, operator slim.StorageActorConfig) error {
	if operator.RuntimeRoot != config.runtimeRoot || operator.CgroupRoot != config.cgroupRoot ||
		operator.StaticShimPath != config.shimPath || operator.ContentRoot != filepath.Join(config.imageRoot, "content") ||
		operator.UnpackRoot != filepath.Join(config.imageRoot, "unpacked") {
		return errors.New("Executor actor and daemon use different runtime, cgroup, shim or image roots")
	}
	protected := []string{config.runtimeRoot, config.imageRoot, config.workspaceRoot, config.workspacePinRoot, config.cgroupRoot, config.statePath, config.socketPath, config.shimPath, config.executorConfigPath, config.executorActorConfigPath, config.networkConfigPath}
	for _, path := range config.ociLayouts {
		protected = append(protected, path)
	}
	for _, private := range []string{operator.ControllerRoot, operator.QuotaRoot, operator.BundleRoot, operator.AppArmorCompiler.WorkDirectory} {
		for _, path := range protected {
			if path != "" && workspacePathsOverlap(private, path) {
				return errors.New("Executor actor private root overlaps another daemon store or original")
			}
		}
	}
	return nil
}
