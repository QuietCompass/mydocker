package engine_test

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/daemon"
	"mydocker/internal/domain"
	"mydocker/internal/engine"
	"mydocker/internal/operation"
	"mydocker/internal/server"
	"mydocker/internal/state"
	"mydocker/pkg/client"
)

// startIOTerminalUDS opens real FileStore, recovery, daemon, server and client
// around the same protocol provider original. This is not a native I/O test.
func startIOTerminalUDS(t *testing.T, paths v1LifecyclePaths, host *engine.IntegrationIORecoveryHost) (*v1LifecycleStack, *engine.IntegrationIORecoveryHost, *engine.Engine) {
	t.Helper()
	store, err := state.NewFileStore(paths.statePath)
	if err != nil {
		t.Fatal(err)
	}
	stack := &v1LifecycleStack{store: store}
	t.Cleanup(func() {
		if err := stack.Close(); err != nil {
			t.Error(err)
		}
	})
	if host == nil {
		host = engine.NewIntegrationIORecoveryHost(t, store)
	}
	runtime := engine.IntegrationIORecoveryEngine(t, store, host)
	report, err := runtime.Reconcile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Plan.Issues) != 0 {
		t.Fatalf("original terminal recovery produced issues: %+v", report.Plan.Issues)
	}
	logs, err := daemon.NewRuntimeLogRegistry(paths.runtimeRoot)
	if err != nil {
		t.Fatal(err)
	}
	images := newIOTerminalImages(t, store)
	service, err := daemon.NewServiceWithImages(runtime, logs, images)
	if err != nil {
		t.Fatal(err)
	}
	stack.server, err = server.New(server.Config{SocketPath: paths.socketPath, HandlerTimeout: integrationRequestTimeout}, service)
	if err != nil {
		t.Fatal(err)
	}
	if err := stack.server.Start(); err != nil {
		t.Fatal(err)
	}
	stack.api, err = client.New(client.Config{SocketPath: paths.socketPath, Timeout: integrationRequestTimeout, DialTimeout: time.Second, TransportRetries: 1})
	if err != nil {
		t.Fatal(err)
	}
	return stack, host, runtime
}

// TestIOPublicTerminalRecoveryPreservesEnforcementLifetime verifies the actual
// public lifecycle and FileStore reopen on both sides of durable terminal commit.
// A Terminal live-seal refusal must not obstruct captured outcome recovery or
// deletion; it also cannot cause new I/O writes, launches, signals or lost history.
func TestIOPublicTerminalRecoveryPreservesEnforcementLifetime(t *testing.T) {
	for _, persisted := range []bool{false, true} {
		name := "exit-during-daemon-stop"
		if persisted {
			name = "already-stopped"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			paths := newV1LifecyclePaths(t)
			first, host, runtime := startIOTerminalUDS(t, paths, nil)
			policy := &v1.IOPolicy{Profile: "managed-oci-io-v1", ReadBytesPerSecond: v1.IOScalar{Value: 1024}, WriteBytesPerSecond: v1.IOScalar{Value: 2048}, ReadIOPS: v1.IOScalar{Value: 4}, WriteIOPS: v1.IOScalar{Value: 8}}
			if _, err := first.api.CreateSandbox(ctx, "io-recovery-sandbox", v1.CreateSandboxRequest{SandboxID: "sandbox-io-recovery", Spec: v1.SandboxSpec{Hostname: "io-recovery", Network: v1.NetworkIntent{Mode: "none"}, Resources: v1.Resources{Limits: v1.ResourceLimits{IO: policy}}}}); err != nil {
				t.Fatal(err)
			}
			request := v1.CreateContainerRequest{ContainerID: "container-io-recovery", AttemptID: "attempt-io-recovery", ImageDigest: "sha256:" + strings.Repeat("a", 64), Process: v1.ProcessSpec{Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}}, RootfsView: &v1.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}}
			if response, err := first.api.CreateContainer(ctx, "io-recovery-create", "sandbox-io-recovery", request); err != nil || response.Container.Status.Phase != "created" {
				t.Fatalf("Create=%+v, %v", response, err)
			}
			if response, err := first.api.StartContainer(ctx, "io-recovery-start", "container-io-recovery"); err != nil || response.Container.Status.Phase != "running" {
				t.Fatalf("Start=%+v, %v", response, err)
			}
			original := engine.IntegrationIORecoveryRecord(t, first.store)
			if original.IOIntent == nil || len(original.HostResources) != 11 {
				t.Fatal("original admitted lifetime was not persisted")
			}
			physical, writes := engine.SnapshotIntegrationIORecoveryHost(host)
			if writes != 1 {
				t.Fatal("admission did not perform exactly one effect")
			}
			if persisted {
				engine.SetIntegrationIORecoveryExit(host)
				recorded, err := runtime.SynchronizeTerminals(ctx)
				if err != nil || len(recorded) != 1 {
					t.Fatalf("terminal synchronization = %v, %v", recorded, err)
				}
				terminal, err := first.api.WaitContainer(ctx, "container-io-recovery", "attempt-io-recovery", 1000)
				if err != nil || terminal.Container.Status.Phase != "stopped" {
					t.Fatalf("Wait=%+v, %v", terminal, err)
				}
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			if !persisted {
				engine.SetIntegrationIORecoveryExit(host)
			}
			second, _, _ := startIOTerminalUDS(t, paths, host)
			terminal, err := second.api.GetContainer(ctx, "container-io-recovery")
			if err != nil || terminal.Container.Status.Phase != "stopped" || terminal.Container.Status.Outcome.ExitCode == nil || *terminal.Container.Status.Outcome.ExitCode != 23 {
				t.Fatalf("reopened Inspect=%+v, %v", terminal, err)
			}
			actual := engine.IntegrationIORecoveryRecord(t, second.store)
			if actual.ContainerAttempt.Attempt.Outcome.Presence != domain.OutcomeCaptured || !reflect.DeepEqual(actual.IOIntent, original.IOIntent) || !reflect.DeepEqual(actual.HostResources, original.HostResources) {
				t.Fatal("terminal reopen lost original outcome, I/O intent or receipts")
			}
			if current, currentWrites := engine.SnapshotIntegrationIORecoveryHost(host); current != physical || currentWrites != writes {
				t.Fatal("reopen reacquired resources, signalled, released gate or rewrote controls")
			}
			deleted, err := second.api.DeleteContainer(ctx, "io-recovery-delete", "container-io-recovery")
			if err != nil || deleted.Operation.Result != string(operation.ResultSucceeded) {
				t.Fatalf("Delete=%+v, %v", deleted, err)
			}
			if err := second.store.View(ctx, func(reader state.Reader) error {
				created, err := reader.GetOperation("io-recovery-create")
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(created.IOIntent, original.IOIntent) {
					t.Error("terminal deletion erased original admission history")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := second.api.StopSandbox(ctx, "io-recovery-stop-sandbox", "sandbox-io-recovery"); err != nil {
				t.Fatal(err)
			}
			if _, err := second.api.DeleteSandbox(ctx, "io-recovery-delete-sandbox", "sandbox-io-recovery"); err != nil {
				t.Fatal(err)
			}
			after, afterWrites := engine.SnapshotIntegrationIORecoveryHost(host)
			if after.Present != 0 || after.GateReleases != physical.GateReleases || after.SignalDeliveries != physical.SignalDeliveries || afterWrites != writes {
				t.Fatal("cleanup lost resources or changed enforcement effects")
			}
		})
	}
}
