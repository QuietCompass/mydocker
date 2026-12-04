package engine_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/engine"
	"mydocker/pkg/client"
)

// TestV1SandboxWaitSurvivesReopenAndRejectsRecreatedID exercises the production UDS, FileStore and
// verified owner receipts. Stop leaves a durable snapshot; Delete and a later generation-one Create cannot satisfy the old selector.
func TestV1SandboxWaitSurvivesReopenAndRejectsRecreatedID(t *testing.T) {
	ctx := context.Background()
	paths := newV1LifecyclePaths(t)
	host := engine.NewIntegrationFakeHost()
	stack := startV1LifecycleStack(t, paths, host)
	capabilities, err := stack.api.Capabilities(ctx)
	if err != nil || !slices.Contains(capabilities.Capabilities, v1.Capability{Name: v1.CapabilitySandboxWait, Revision: 1}) {
		t.Fatalf("Sandbox wait missing from UDS capabilities: %+v, error %v", capabilities, err)
	}
	const id = "sandbox-wait"
	const original = "wait-original"
	request := v1.CreateSandboxRequest{SandboxID: id, Spec: v1.SandboxSpec{Hostname: id, Network: v1.NetworkIntent{Mode: "none"}}}
	requireError := func(err error, code v1.ErrorCode) {
		t.Helper()
		var remote *client.RemoteError
		if !errors.As(err, &remote) || remote.Envelope.Error.Code != code {
			t.Fatalf("got %v, want %s", err, code)
		}
	}
	if _, err := stack.api.CreateSandbox(ctx, original, request); err != nil {
		t.Fatal(err)
	}
	if pending, err := stack.api.WaitSandbox(ctx, id, original, 0); err != nil || pending.Satisfied || pending.Sandbox.Status.Phase != "ready" {
		t.Fatalf("pending=%+v %v", pending, err)
	}
	if _, err := stack.api.CreateSandbox(ctx, "noop-create", request); err != nil {
		t.Fatal(err)
	}
	_, err = stack.api.WaitSandbox(ctx, id, "noop-create", 0)
	requireError(err, v1.CodeFailedPrecondition)
	if _, err = stack.api.StopSandbox(ctx, "wait-stop", id); err != nil {
		t.Fatal(err)
	}
	if err = stack.Close(); err != nil {
		t.Fatal(err)
	}
	stack = startV1LifecycleStack(t, paths, host)
	before, err := os.ReadFile(paths.statePath)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := stack.api.WaitSandbox(ctx, id, original, 10000)
	if err != nil || !terminal.Satisfied || terminal.Sandbox.ID != id || terminal.CreateOperationID != original || terminal.Sandbox.Status.Phase != "stopped" {
		t.Fatalf("reopened wait=%+v %v", terminal, err)
	}
	after, err := os.ReadFile(paths.statePath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("readonly Wait changed durable bytes: %v", err)
	}
	if _, err = stack.api.DeleteSandbox(ctx, "wait-delete", id); err != nil {
		t.Fatal(err)
	}
	_, err = stack.api.WaitSandbox(ctx, id, original, 0)
	requireError(err, v1.CodeNotFound)
	if _, err = stack.api.CreateSandbox(ctx, "wait-replacement", request); err != nil {
		t.Fatal(err)
	}
	if _, err = stack.api.StopSandbox(ctx, "wait-replacement-stop", id); err != nil {
		t.Fatal(err)
	}
	_, err = stack.api.WaitSandbox(ctx, id, original, 0)
	requireError(err, v1.CodeFailedPrecondition)
	other, err := stack.api.WaitSandbox(ctx, id, "wait-replacement", 0)
	if err != nil || !other.Satisfied || other.Sandbox.Status.Generation != terminal.Sandbox.Status.Generation {
		t.Fatalf("replacement=%+v %v", other, err)
	}
}
