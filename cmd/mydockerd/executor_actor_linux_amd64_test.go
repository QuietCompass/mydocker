//go:build linux && amd64

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/engine"
	"mydocker/internal/slim"
)

// TestExecutorActorRoots checks all shared roots and distinguishes sibling
// stores from subtrees inventoried by another provider without host effects.
func TestExecutorActorRoots(t *testing.T) {
	node := daemonConfig{runtimeRoot: "/run/node", imageRoot: "/srv/image", cgroupRoot: "/sys/fs/cgroup/node", shimPath: "/opt/shim", statePath: "/var/node/state", workspaceRoot: "/srv/workspace"}
	actor := slim.StorageActorConfig{RuntimeRoot: node.runtimeRoot, CgroupRoot: node.cgroupRoot, StaticShimPath: node.shimPath, ContentRoot: "/srv/image/content", UnpackRoot: "/srv/image/unpacked", QuotaRoot: "/srv/quota", ControllerRoot: "/srv/actor", BundleRoot: "/srv/actor-bundles"}
	actor.AppArmorCompiler.WorkDirectory = "/srv/compiler"
	if err := validateExecutorActorRoots(node, actor); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*slim.StorageActorConfig){
		func(v *slim.StorageActorConfig) { v.RuntimeRoot = "/run/other" },
		func(v *slim.StorageActorConfig) { v.CgroupRoot = "/sys/fs/cgroup/other" },
		func(v *slim.StorageActorConfig) { v.StaticShimPath = "/opt/other" },
		func(v *slim.StorageActorConfig) { v.ContentRoot = "/srv/image/unpacked" },
		func(v *slim.StorageActorConfig) { v.UnpackRoot = "/srv/image/content" },
		func(v *slim.StorageActorConfig) { v.BundleRoot = "/srv/image/bundles" },
		func(v *slim.StorageActorConfig) { v.ControllerRoot = "/srv/workspace" },
		func(v *slim.StorageActorConfig) { v.QuotaRoot = "/var/node" },
	} {
		other := actor
		change(&other)
		if err := validateExecutorActorRoots(node, other); err == nil {
			t.Fatal("overlap or changed shared owner accepted", other)
		}
	}
}

// TestProductionExecutorFactoryPrecedesState verifies a missing or failed actor
// opener cannot initialize the durable store or fall back to another client.
func TestProductionExecutorFactoryPrecedesState(t *testing.T) {
	config := daemonConfig{statePath: filepath.Join(t.TempDir(), "state.json")}
	if _, err := openProductionRuntimeWithFactories(context.Background(), config, defaultProductionNetworkHostFactory, nil); err == nil || !strings.Contains(err.Error(), "Executor actor factory") {
		t.Fatal("missing actor factory", err)
	}
	stop := errors.New("test actor authentication failed")
	calls := 0
	_, err := openProductionRuntimeWithFactories(context.Background(), config, defaultProductionNetworkHostFactory, func(ctx context.Context, received daemonConfig) (engine.ExecutorActor, error) {
		calls++
		if ctx.Err() != nil || received.statePath != config.statePath {
			t.Fatal("actor factory received a different runtime configuration")
		}
		return nil, stop
	})
	if calls != 1 || !errors.Is(err, stop) {
		t.Fatal("actor factory error was lost", calls, err)
	}
	entries, err := os.ReadDir(filepath.Dir(config.statePath))
	if err != nil || len(entries) != 0 {
		t.Fatal("durable state was opened before the actor", entries, err)
	}
}
