//go:build linux && amd64

package shim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/storagepolicy"
)

// TestExecutorInitRuntimeRejectsUnboundRunner checks the public constructor
// rejects an ordinary child runner before it can create any Attempt artifacts.
func TestExecutorInitRuntimeRejectsUnboundRunner(t *testing.T) {
	config := executorHistoricalConfig(t, 7)
	config.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
	config, err := BindRuntimeExecutor(config, executorConfigBinding(t, config))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256})
	if err != nil {
		t.Fatal(err)
	}
	config, err = BindRuntimeExecutorStorage(config, policy)
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	directory := privateTempDir(t)
	owner, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if _, err := OpenExecutorInitRuntime(context.Background(), config, owner, &fakeRunner{}, &fakeRootfsPreparer{}, nil); err == nil {
		t.Fatal("unbound runner admitted")
	}
	names, err := os.ReadDir(directory)
	if err != nil || len(names) != 0 {
		t.Fatal(names, err)
	}
}

// TestExecutorInitRuntimeServesOriginalAttempt exercises the real log, terminal
// and socket after the original directory is renamed. It uses a fake workload
// to check that Close retains an active child and joins the server after exit.
func TestExecutorInitRuntimeServesOriginalAttempt(t *testing.T) {
	dir := privateTempDir(t)
	original := filepath.Join(dir, "original")
	moved := filepath.Join(dir, "moved")
	if err := os.Mkdir(original, 0700); err != nil {
		t.Fatal(err)
	}
	owner, err := os.Open(original)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := os.Rename(original, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(original, 0700); err != nil {
		t.Fatal(err)
	}
	spec := testInitSpec(t, "op-runtime-owner", "container-runtime-owner", "attempt-runtime-owner")
	config := RuntimeConfig{SchemaVersion: SchemaVersion, Mode: ModeInit, Owner: spec.Owner, SandboxID: spec.SandboxID, ContainerID: spec.ContainerID, AttemptID: spec.AttemptID, WrapperEvidence: spec.WrapperEvidence, Process: spec.Process, ControlSocket: filepath.Join(original, "control.sock"), TerminalPath: filepath.Join(original, "terminal.json"), LogPath: filepath.Join(original, "workload.log")}
	child := newFakeChild()
	runtime, err := bindExecutorInitArtifacts(context.Background(), config, owner, &fakeRunner{child: child}, &fakeRootfsPreparer{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- runtime.Serve(ctx) }()
	socket := runtime.server.path
	inspect := ControlRequest{SchemaVersion: SchemaVersion, RequestID: "request-runtime-owner", Owner: spec.Owner, Action: ActionInspect}
	resp, err := DoControl(ctx, socket, inspect)
	if err != nil || resp.Error != nil || resp.Observation == nil || resp.Observation.State != StatePrepared {
		t.Fatal(resp, err)
	}
	w := runtime.Wrapper()
	if _, err := w.PrepareRootfs(testRootfsRequest()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Release(); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Close(); err == nil {
		t.Fatal("closed an active Attempt")
	}
	child.exit <- successfulExit(child.identity, 0, domain.EvidenceFalse)
	waitForState(t, w, StateTerminal)
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Release(); !IsCode(err, CodeUnavailable) {
		t.Fatal(err)
	}
	if _, err := w.PrepareRootfs(testRootfsRequest()); !IsCode(err, CodeUnavailable) {
		t.Fatal(err)
	}
	if err := runtime.Serve(ctx); err == nil {
		t.Fatal("retired runtime served twice")
	}
	for _, name := range []string{"terminal.json", "workload.log"} {
		info, err := os.Stat(filepath.Join(moved, name))
		if err != nil || info.Size() == 0 {
			t.Fatal(name, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(moved, "control.sock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	names, err := os.ReadDir(original)
	if err != nil || len(names) != 0 {
		t.Fatal(names, err)
	}
}

// TestExecutorInitClockRetainsOriginalDirectoryAndDomain verifies the pre-pivot
// controller still uses the original clock and anchor after a directory rename.
// Replacement, changed clock and an already-consumed timer cannot bind an init.
func TestExecutorInitClockRetainsOriginalDirectoryAndDomain(t *testing.T) {
	store, owner, directory := anchorStoreFixture(t, &anchorTestOps{})
	kernel := clockKernelFixture(t)
	clock, err := newWallTimeClock(kernel.ops())
	if err != nil {
		t.Fatal(err)
	}
	defer clock.Close()
	binding := store.binding.Clone()
	binding.Clock = clock.identity
	store.binding = binding.Clone()
	timer := &WallTimeController{binding: binding, store: store, clock: clock}
	config := RuntimeConfig{Owner: binding.Owner, SandboxID: binding.SandboxID, ContainerID: binding.ContainerID, AttemptID: binding.AttemptID, WrapperEvidence: binding.WrapperEvidenceSHA256, EffectiveWallTime: &binding.Policy}
	ctx := context.Background()
	if err := verifyExecutorInitClock(ctx, timer, config, owner); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(filepath.Dir(directory), "clock-moved")
	if err := os.Rename(directory, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	replacement, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	if err := verifyExecutorInitClock(ctx, timer, config, replacement); err == nil {
		t.Fatal("accepted replacement anchor directory")
	}
	if err := verifyExecutorInitClock(ctx, timer, config, owner); err != nil {
		t.Fatal(err)
	}
	if err := verifyExecutorInitClock(ctx, nil, config, owner); err == nil {
		t.Fatal("missing timer accepted")
	}
	if err := verifyExecutorInitClock(ctx, timer, RuntimeConfig{}, owner); err == nil {
		t.Fatal("timer accepted without policy")
	}
	kernel.pid = 2
	if err := verifyExecutorInitClock(ctx, timer, config, owner); err == nil {
		t.Fatal("changed clock domain accepted")
	}
	kernel.pid = 1
	timer.started = true
	if err := verifyExecutorInitClock(ctx, timer, config, owner); err == nil {
		t.Fatal("consumed timer accepted")
	}
}
