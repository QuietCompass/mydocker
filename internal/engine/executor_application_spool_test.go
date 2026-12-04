package engine

import (
	"bytes"
	"context"
	"mydocker/internal/domain"
	executorpkg "mydocker/internal/executor"
	"mydocker/internal/state"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExecutorStartupApplicationBudgetUsesValueIdentity persists a real
// admitted create, reopens it, and compares fresh catalog clones by value. A
// changed budget or config digest cannot silently reapprove retained authority.
func TestExecutorStartupApplicationBudgetUsesValueIdentity(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(secureEngineStateDirectory(t), "state.json")
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	engine, _, request, _ := executorNodeFixture(t, store, []string{"A=1", "B=2"})
	config := executorpkg.Config{SchemaVersion: 1, Profile: "executor-dedicated-node-v1", IdentityPool: executorpkg.IdentityPool{UIDMin: 20000, UIDMax: 20010, GIDMin: 21000, GIDMax: 21010}, Artifacts: []executorpkg.Artifact{{ID: "reference", ImageDigest: request.ImageDigest, ExecutableSHA256: strings.Repeat("b", 64), ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily, Argv: request.Process.Argv, Environment: request.Process.Environment, WorkingDirectory: request.Process.WorkingDirectory, ApplicationSpool: &domain.ExecutorApplicationSpoolPolicy{Profile: domain.ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("c", 64), EncodedBytes: 4096, MaxCommands: 8, MaxActive: 2, MaxMutations: 16}}}}
	engine.executorCatalog, err = executorpkg.NewCatalog(config)
	if err != nil {
		t.Fatal(err)
	}
	request.ExecutorBinding, err = engine.resolveFreshExecutor(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.lifecycle.BeginContainerCreate(ctx, request); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := ValidateExecutorStartup(ctx, store, engine.executorCatalog); err != nil {
		t.Fatal("equal detached policy rejected", err)
	}
	for _, change := range []string{"budget", "config", "omit"} {
		altered := config
		altered.Artifacts = append([]executorpkg.Artifact(nil), config.Artifacts...)
		altered.Artifacts[0].ApplicationSpool = config.Artifacts[0].ApplicationSpool.Clone()
		switch change {
		case "budget":
			altered.Artifacts[0].ApplicationSpool.EncodedBytes++
		case "config":
			altered.Artifacts[0].ApplicationSpool.ConfigSHA256 = strings.Repeat("d", 64)
		case "omit":
			altered.Artifacts[0].ApplicationSpool = nil
		}
		catalog, err := executorpkg.NewCatalog(altered)
		if err != nil {
			t.Fatal(err)
		}
		if ValidateExecutorStartup(ctx, store, catalog) == nil {
			t.Fatal("changed approval accepted", change)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("read-only startup changed state", err)
	}
}
