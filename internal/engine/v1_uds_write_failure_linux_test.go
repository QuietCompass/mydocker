//go:build linux

package engine_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/engine"
	"mydocker/pkg/client"
)

// TestV1UDSCreateAfterFileSizeFailureReopens exercises a real Linux EFBIG
// before the first intent rename. A separate test process owns the temporary
// file-size limit so parallel tests and the parent retain their original limits.
func TestV1UDSCreateAfterFileSizeFailureReopens(t *testing.T) {
	const marker = "MYDOCKER_TEST_FILE_SIZE_CHILD"
	if os.Getenv(marker) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestV1UDSCreateAfterFileSizeFailureReopens$")
		cmd.Env = append(os.Environ(), marker+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated write-failure check: %v\n%s", err, out)
		}
		return
	}

	ctx := context.Background()
	paths := newV1LifecyclePaths(t)
	host := engine.NewIntegrationFakeHost()
	first := startV1LifecycleStack(t, paths, host)
	before, err := os.ReadFile(paths.statePath)
	if err != nil || len(before) == 0 {
		t.Fatalf("read initial state: size=%d, err=%v", len(before), err)
	}
	dir := filepath.Dir(paths.statePath)
	entriesBefore, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := os.CreateTemp(t.TempDir(), "probe-")
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	const op = "op-uds-size-fault"
	req := v1.CreateSandboxRequest{SandboxID: "size-fault", Spec: v1.SandboxSpec{Hostname: "size-fault", Network: v1.NetworkIntent{Mode: "none"}}}
	var original unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &original); err != nil {
		t.Fatal(err)
	}
	limited := original
	limited.Cur = 0
	signal.Ignore(unix.SIGXFSZ)
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &limited); err != nil {
		t.Fatal(err)
	}
	_, probeErr := probe.Write([]byte{1})
	_, failed := first.api.CreateSandbox(ctx, op, req)
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &original); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(probeErr, unix.EFBIG) {
		t.Fatalf("expected kernel EFBIG, got %v", probeErr)
	}
	var remote *client.RemoteError
	if !errors.As(failed, &remote) || remote.Code() != v1.CodeInternal {
		t.Fatalf("unexpected public error after file-size fault: %v", failed)
	}
	after, err := os.ReadFile(paths.statePath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("pre-rename failure changed original state: %v", err)
	}
	entriesAfter, err := os.ReadDir(dir)
	if err != nil || !reflect.DeepEqual(entriesBefore, entriesAfter) {
		t.Fatalf("state directory changed after failed write: %v -> %v, %v", entriesBefore, entriesAfter, err)
	}
	if events := readAllLifecycleEvents(t, first.api); len(events) != 0 {
		t.Fatalf("unexpected durable events: %v", events)
	}
	if got := engine.SnapshotIntegrationHost(host); got != (engine.IntegrationHostSnapshot{}) {
		t.Fatalf("pre-intent provider effects: %+v", got)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second := startV1LifecycleStack(t, paths, host)
	_, missing := second.api.GetOperation(ctx, op)
	if !errors.As(missing, &remote) || remote.Code() != v1.CodeNotFound {
		t.Fatalf("unexpected operation after reopen: %v", missing)
	}
	made, err := second.api.CreateSandbox(ctx, op, req)
	if err != nil || made.Sandbox.Status.Phase != "ready" || made.Operation == nil || made.Operation.State != "succeeded" {
		t.Fatalf("retry failed: %+v, %v", made, err)
	}
	events := readAllLifecycleEvents(t, second.api)
	replay, err := second.api.CreateSandbox(ctx, op, req)
	if err != nil || !reflect.DeepEqual(made.Sandbox, replay.Sandbox) || !reflect.DeepEqual(made.Operation, replay.Operation) || !reflect.DeepEqual(events, readAllLifecycleEvents(t, second.api)) {
		t.Fatalf("same-operation replay changed the committed result: %+v, %v", replay, err)
	}
	if got := engine.SnapshotIntegrationHost(host); got != (engine.IntegrationHostSnapshot{Created: 6, Present: 6}) {
		t.Fatalf("retry/replay provider effects: %+v", got)
	}
}
