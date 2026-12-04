package engine_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/daemon"
	"mydocker/internal/domain"
	"mydocker/internal/engine"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/server"
	"mydocker/internal/state"
	"mydocker/pkg/client"
)

const integrationRequestTimeout = 10 * time.Second

// v1LifecycleStack owns one real persistence, adapter, UDS, and client stack;
// only its host-provider boundary is replaced by IntegrationFakeHost.
type v1LifecycleStack struct {
	api       *client.Client
	server    *server.Server
	store     *state.FileStore
	closeOnce sync.Once
	closeErr  error
}

// Close drains transport before releasing the exclusive FileStore lease.
func (stack *v1LifecycleStack) Close() error {
	if stack == nil {
		return nil
	}
	stack.closeOnce.Do(func() {
		if stack.api != nil {
			stack.api.CloseIdleConnections()
		}
		var serverErr error
		if stack.server != nil {
			ctx, cancel := context.WithTimeout(context.Background(), integrationRequestTimeout)
			serverErr = stack.server.Shutdown(ctx)
			cancel()
		}
		var storeErr error
		if stack.store != nil {
			storeErr = stack.store.Close()
		}
		stack.closeErr = errors.Join(serverErr, storeErr)
	})
	return stack.closeErr
}

// TestV1UDSLifecycleSurvivesFileStoreRestart exercises the public protocol and
// durable lifecycle as one non-privileged stack. It deliberately uses opaque
// executable/rootfs values: the injected provider never executes or mounts them.
func TestV1UDSLifecycleSurvivesFileStoreRestart(t *testing.T) {
	paths := newV1LifecyclePaths(t)
	host := engine.NewIntegrationFakeHost()
	ctx := context.Background()

	first := startV1LifecycleStack(t, paths, host)
	sandboxRequest := v1.CreateSandboxRequest{
		SandboxID: "sandbox-stack-one",
		Spec: v1.SandboxSpec{
			Hostname: "sandbox-stack-one", DNS: []string{"1.1.1.1"},
			Network: v1.NetworkIntent{Mode: "none"}, Labels: map[string]string{"suite": "v1-uds"},
		},
	}
	containerRequest := v1.CreateContainerRequest{
		ContainerID: "container-stack-one", AttemptID: "attempt-stack-one",
		Process: v1.ProcessSpec{Argv: []string{"/bin/not-executed-by-fake-provider"}},
		RootFS:  "prepared-rootfs-stack-one",
	}
	if response, err := first.api.CreateSandbox(ctx, "op-stack-create-sandbox", sandboxRequest); err != nil || response.Sandbox.Status.Phase != "ready" {
		t.Fatalf("CreateSandbox() = (%#v, %v), want ready", response, err)
	}
	if response, err := first.api.CreateContainer(ctx, "op-stack-create-container", sandboxRequest.SandboxID, containerRequest); err != nil || response.Container.Status.Phase != "created" {
		t.Fatalf("CreateContainer() = (%#v, %v), want created", response, err)
	}
	if response, err := first.api.StartContainer(ctx, "op-stack-start-container", containerRequest.ContainerID); err != nil || response.Container.Status.Phase != "running" {
		t.Fatalf("StartContainer() = (%#v, %v), want running", response, err)
	}
	killPolicy := v1.TerminationPolicy{Signal: "SIGTERM", EscalationSignal: "SIGKILL"}
	if response, err := first.api.KillContainer(ctx, "op-stack-kill-container", containerRequest.ContainerID, killPolicy); err != nil || response.Container.Status.Phase != "stopped" {
		t.Fatalf("KillContainer() = (%#v, %v), want stopped", response, err)
	}
	beforeRestart := readAllLifecycleEvents(t, first.api)
	physicalBeforeRestart := engine.SnapshotIntegrationHost(host)
	if physicalBeforeRestart != (engine.IntegrationHostSnapshot{Created: 13, Present: 13, GateReleases: 1, SignalDeliveries: 1}) {
		t.Fatalf("provider snapshot before restart = %#v, want one complete fake acquisition/start/kill", physicalBeforeRestart)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first lifecycle stack: %v", err)
	}

	second := startV1LifecycleStack(t, paths, host)
	if got := readAllLifecycleEvents(t, second.api); !reflect.DeepEqual(got, beforeRestart) {
		t.Fatalf("events changed during FileStore reopen and reconciliation:\n got %#v\nwant %#v", got, beforeRestart)
	}
	assertSandboxReplay(t, second.api, sandboxRequest)
	assertContainerReplays(t, second.api, sandboxRequest.SandboxID, containerRequest, killPolicy)
	if got := readAllLifecycleEvents(t, second.api); !reflect.DeepEqual(got, beforeRestart) {
		t.Fatalf("exact operation replay appended events:\n got %#v\nwant %#v", got, beforeRestart)
	}
	if got := engine.SnapshotIntegrationHost(host); got != physicalBeforeRestart {
		t.Fatalf("exact operation replay changed provider effects: got %#v want %#v", got, physicalBeforeRestart)
	}

	deleteContainer, err := second.api.DeleteContainer(ctx, "op-stack-delete-container", containerRequest.ContainerID)
	if err != nil || deleteContainer.Operation.Result != string(operation.ResultSucceeded) {
		t.Fatalf("DeleteContainer() = (%#v, %v), want succeeded", deleteContainer, err)
	}
	if response, err := second.api.StopSandbox(ctx, "op-stack-stop-sandbox", sandboxRequest.SandboxID); err != nil || response.Sandbox.Status.Phase != "stopped" {
		t.Fatalf("StopSandbox() = (%#v, %v), want stopped", response, err)
	}
	deleteSandbox, err := second.api.DeleteSandbox(ctx, "op-stack-delete-sandbox", sandboxRequest.SandboxID)
	if err != nil || deleteSandbox.Operation.Result != string(operation.ResultSucceeded) {
		t.Fatalf("DeleteSandbox() = (%#v, %v), want succeeded", deleteSandbox, err)
	}
	finalEvents := readAllLifecycleEvents(t, second.api)
	assertOwnedCompleteEvents(t, finalEvents, sandboxRequest.SandboxID, containerRequest.ContainerID, containerRequest.AttemptID)

	beforeDeleteReplay := append([]v1.Event(nil), finalEvents...)
	if replay, err := second.api.DeleteContainer(ctx, "op-stack-delete-container", containerRequest.ContainerID); err != nil || !reflect.DeepEqual(replay.Operation, deleteContainer.Operation) {
		t.Fatalf("DeleteContainer(replay) = (%#v, %v), want exact %#v", replay, err, deleteContainer)
	}
	if replay, err := second.api.DeleteSandbox(ctx, "op-stack-delete-sandbox", sandboxRequest.SandboxID); err != nil || !reflect.DeepEqual(replay.Operation, deleteSandbox.Operation) {
		t.Fatalf("DeleteSandbox(replay) = (%#v, %v), want exact %#v", replay, err, deleteSandbox)
	}
	if got := readAllLifecycleEvents(t, second.api); !reflect.DeepEqual(got, beforeDeleteReplay) {
		t.Fatalf("delete replay appended events: got %d want %d", len(got), len(beforeDeleteReplay))
	}
	if _, err := second.api.GetContainer(ctx, containerRequest.ContainerID); client.CodeOf(err) != v1.CodeNotFound {
		t.Fatalf("GetContainer(after delete) error = %v, want not_found", err)
	}
	if _, err := second.api.GetSandbox(ctx, sandboxRequest.SandboxID); client.CodeOf(err) != v1.CodeNotFound {
		t.Fatalf("GetSandbox(after delete) error = %v, want not_found", err)
	}
}

// TestV1UDSLostCreateResponseReplaysAfterFileStoreReopen observes the actual
// successful HTTP response at a private UDS relay, then disconnects the public
// client before any response byte reaches it. A new daemon replays the exact
// request against the reopened FileStore and the same counted provider.
func TestV1UDSLostCreateResponseReplaysAfterFileStoreReopen(t *testing.T) {
	paths := newV1LifecyclePaths(t)
	host := engine.NewIntegrationFakeHost()
	const opID = "op-lost-create"
	request := v1.CreateSandboxRequest{
		SandboxID: "sandbox-lost-create",
		Spec:      v1.SandboxSpec{Hostname: "sandbox-lost-create", Network: v1.NetworkIntent{Mode: "none"}},
	}
	first := startV1LifecycleStack(t, paths, host)
	lost := relayV1SandboxCreate(t, paths.socketPath, opID, request, true)
	original := lost.reply
	if original.Operation == nil || original.Operation.ID != opID || original.Operation.State != string(operation.StateSucceeded) ||
		original.Operation.Result != string(operation.ResultSucceeded) || original.Operation.Fingerprint.SHA256 == "" ||
		original.Sandbox.ID != request.SandboxID || original.Sandbox.Status.Phase != "ready" {
		t.Fatalf("original daemon success = %#v", original)
	}
	events := readAllLifecycleEvents(t, first.api)
	complete := 0
	for _, event := range events {
		if event.OperationID != opID {
			t.Fatalf("unexpected operation %s in original event journal", event.OperationID)
		}
		if event.Stage == string(operation.StageComplete) {
			complete++
		}
	}
	if complete != 1 {
		t.Fatalf("complete events for %s = %d, want one", opID, complete)
	}
	effects := engine.IntegrationHostSnapshot{Created: 6, Present: 6}
	if got := engine.SnapshotIntegrationHost(host); got != effects {
		t.Fatalf("provider after lost reply = %#v, want %#v", got, effects)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(paths.statePath)
	if err != nil {
		t.Fatal(err)
	}

	second := startV1LifecycleStack(t, paths, host)
	ctx := context.Background()
	history, err := second.api.GetOperation(ctx, opID)
	if err != nil || !reflect.DeepEqual(history.Operation, *original.Operation) {
		t.Fatalf("reopened operation = %#v, error %v", history, err)
	}
	current, err := second.api.GetSandbox(ctx, request.SandboxID)
	if err != nil || !reflect.DeepEqual(current.Sandbox, original.Sandbox) {
		t.Fatalf("reopened Sandbox = %#v, error %v", current, err)
	}
	replayed := relayV1SandboxCreate(t, paths.socketPath, opID, request, false)
	if replayed.requestID == lost.requestID || !bytes.Equal(replayed.body, lost.body) || !reflect.DeepEqual(replayed.reply, original) {
		t.Fatal("transport replay changed the request body or original result, or reused its request ID")
	}
	if got := readAllLifecycleEvents(t, second.api); !reflect.DeepEqual(got, events) {
		t.Fatal("reopen or replay changed the operation event journal")
	}
	if got := engine.SnapshotIntegrationHost(host); got != effects {
		t.Fatalf("provider after replay = %#v, want %#v", got, effects)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(paths.statePath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("persisted state differs after restart and replay: %v", err)
	}
}

// v1CreateExchange retains the wire request and the decoded reply observed at
// the relay before the test decides whether the client receives it.
type v1CreateExchange struct {
	requestID string
	body      []byte
	reply     v1.SandboxResponse
}

// relayV1SandboxCreate forwards one real client request to the production UDS.
// It reads the complete correlated daemon response before dropping it or
// relaying it to that client. Both peers and the one-shot listener are bounded.
func relayV1SandboxCreate(t *testing.T, backend, opID string, input v1.CreateSandboxRequest, drop bool) v1CreateExchange {
	t.Helper()
	relay := filepath.Join(filepath.Dir(backend), "relay.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: relay})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), integrationRequestTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	api, err := client.New(client.Config{SocketPath: relay, Timeout: integrationRequestTimeout, TransportRetries: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer api.CloseIdleConnections()
	type delivery struct {
		reply v1.SandboxResponse
		err   error
	}
	done := make(chan delivery, 1)
	go func() {
		reply, err := api.CreateSandbox(ctx, opID, input)
		done <- delivery{reply, err}
	}()

	downstream, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer downstream.Close()
	if err := downstream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	request, err := http.ReadRequest(bufio.NewReader(downstream))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(request.Body)
	if err = errors.Join(err, request.Body.Close()); err != nil {
		t.Fatal(err)
	}
	requestID := request.Header.Get(v1.HeaderRequestID)
	if request.Method != http.MethodPost || request.URL.RequestURI() != v1.BasePath+"/sandboxes" || request.Header.Get(v1.HeaderOperationID) != opID || requestID == "" || len(body) == 0 {
		t.Fatal("unexpected mutation route, IDs or body")
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	upstream, err := (&net.Dialer{}).DialContext(ctx, "unix", backend)
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	if err := upstream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := request.Write(upstream); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(upstream), request)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(response.Body)
	if err = errors.Join(err, response.Body.Close()); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusCreated || response.Header.Get(v1.HeaderOperationID) != opID || response.Header.Get(v1.HeaderRequestID) != requestID {
		t.Fatalf("expected correlated HTTP 201, got %s (%s)", response.Status, raw)
	}
	exchange := v1CreateExchange{requestID: requestID, body: body}
	if err := json.Unmarshal(raw, &exchange.reply); err != nil {
		t.Fatal(err)
	}
	if !drop {
		response.Body = io.NopCloser(bytes.NewReader(raw))
		if err := response.Write(downstream); err != nil {
			t.Fatal(err)
		}
	}
	if err := downstream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if drop {
		var transportErr *client.TransportError
		if !errors.As(got.err, &transportErr) || !errors.Is(got.err, io.EOF) || !reflect.DeepEqual(got.reply, v1.SandboxResponse{}) {
			t.Fatalf("client after lost response = %#v, error %v", got.reply, got.err)
		}
	} else if got.err != nil || !reflect.DeepEqual(got.reply, exchange.reply) {
		t.Fatalf("client replay = %#v, error %v", got.reply, got.err)
	}
	return exchange
}

// TestV1ExecutorPrebirthCreateRollsBackOriginalPrefix fails Streams before the
// double acquires anything for that stage. The public Create response, its
// replay and the reopened FileStore must agree on the original failed operation.
func TestV1ExecutorPrebirthCreateRollsBackOriginalPrefix(t *testing.T) {
	ctx := context.Background()
	paths := newV1LifecyclePaths(t)
	stack := openV1LifecycleStore(t, paths)
	runtime, image, checkProvider := engine.NewIntegrationExecutorStreamsFailure(t, stack.store)
	logs, err := daemon.NewRuntimeLogRegistry(paths.runtimeRoot)
	if err != nil {
		t.Fatal(err)
	}
	service, err := daemon.NewServiceWithImages(runtime, logs, publishedIntegrationImage(t, stack.store, image))
	if err != nil {
		t.Fatal(err)
	}
	serveV1Lifecycle(t, stack, paths, service)
	const sandboxID, containerID, opID = "rollback-sandbox", "rollback-container", "op-rollback-create"
	limits := v1.ResourceLimits{Storage: &v1.StorageLimits{AllocatedBytes: 16 << 20, Inodes: 128}}
	sandbox := v1.CreateSandboxRequest{SandboxID: sandboxID, Spec: v1.SandboxSpec{Hostname: sandboxID, Network: v1.NetworkIntent{Mode: "none"}, Resources: v1.Resources{Limits: limits}}}
	if _, err := stack.api.CreateSandbox(ctx, "op-rollback-sandbox", sandbox); err != nil {
		t.Fatal(err)
	}
	request := v1.CreateContainerRequest{
		ContainerID: containerID, AttemptID: "rollback-attempt", ImageDigest: image.Digest(),
		Process: v1.ProcessSpec{Argv: []string{"/opt/executor"}, WorkingDirectory: "/", Environment: []v1.EnvVar{{Name: "A", Value: "1"}, {Name: "B", Value: "2"}},
			Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 20000, GID: 21000}, Executor: &v1.ExecutorSpec{ArtifactID: "reference"}},
		RootfsView: &v1.AttemptRootfsViewSpec{Profile: "private-devpts-v1"},
	}
	create := func() v1.Operation {
		t.Helper()
		_, err := stack.api.CreateContainer(ctx, opID, sandboxID, request)
		var remote *client.RemoteError
		if !errors.As(err, &remote) || remote.StatusCode != http.StatusInternalServerError || remote.Code() != v1.CodeInternal || remote.Envelope.OperationID != opID || remote.Envelope.Error.Retryable {
			t.Fatalf("public Create failure: %v", err)
		}
		record, err := stack.api.GetOperation(ctx, opID)
		if err != nil || record.Operation.State != string(operation.StateFailed) || record.Operation.Result != string(operation.ResultFailed) || record.Operation.Stage != string(operation.StageComplete) {
			t.Fatalf("public failed Create: %#v, %v", record, err)
		}
		return record.Operation
	}
	original := create()
	verify := func(store *state.FileStore) {
		t.Helper()
		err := store.View(ctx, func(reader state.Reader) error {
			r, err := reader.GetOperation(opID)
			if err != nil {
				return err
			}
			p, err := reader.GetContainerAttempt(containerID)
			if err != nil {
				return err
			}
			fp := r.Operation.Fingerprint
			if fp.Version != original.Fingerprint.Version || fp.SHA256 != original.Fingerprint.SHA256 || r.ExecutorBinding == nil || !reflect.DeepEqual(r.ExecutorBinding, p.ExecutorBinding) || r.ExecutorBinding.ApplicationSpool == nil {
				return errors.New("public fingerprint or Executor admission differs")
			}
			proof := p.FailedCreateRollbackProof
			if p.ContainerAttempt.Attempt.Phase != domain.AttemptStopped || len(p.HostResources) != 0 || proof == nil ||
				proof.ActionableInverseCount != 2 || proof.RequestFingerprint != fp || proof.CreateOperationID != opID || string(proof.AttemptID) != request.AttemptID {
				return errors.New("failed Attempt lacks its original two-inverse proof")
			}
			if r.RollbackCause == nil || r.RollbackCause.Reason != operation.ReasonInternal || len(r.Rollback) != 2 || len(r.Receipts) != 2 {
				return errors.New("unexpected failed creation journal")
			}
			for i, inverse := range r.Rollback {
				receipt, _, err := ownership.ReceiptFromDescriptor(inverse.Descriptor)
				if err != nil || !inverse.Started || !inverse.Succeeded || inverse.Attempts != 0 || inverse.LastError != "" || !reflect.DeepEqual(receipt, r.Receipts[i]) {
					return errors.New("rollback descriptor is not a successful inverse for the original receipt")
				}
			}
			checkProvider(r.Receipts)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	verify(stack.store)
	events := readAllLifecycleEvents(t, stack.api)
	if replay := create(); !reflect.DeepEqual(replay, original) {
		t.Fatal("replay changed the original failed operation")
	}
	changed := request
	changed.Process.Argv = []string{"/opt/executor", "other"}
	if _, err := stack.api.CreateContainer(ctx, opID, sandboxID, changed); client.CodeOf(err) != v1.CodeConflict {
		t.Fatalf("same operation with a different fingerprint: %v", err)
	}
	if !reflect.DeepEqual(events, readAllLifecycleEvents(t, stack.api)) {
		t.Fatal("exact replay or changed request appended events")
	}
	if err := stack.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := state.NewFileStore(paths.statePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	}()
	verify(reopened)
}

// TestV1ExecutorDeleteRetriesOnlyTheOriginalCgroup keeps one daemon and owner
// alive across public Delete retries. The ten acknowledged releases must be
// durable before the cgroup call, and unknown observations cannot finish it.
func TestV1ExecutorDeleteRetriesOnlyTheOriginalCgroup(t *testing.T) {
	for _, name := range []string{"before-effect", "unknown-observation"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			paths := newV1LifecyclePaths(t)
			stack := openV1LifecycleStore(t, paths)
			uncertain := name == "unknown-observation"
			runtime, actor := engine.NewIntegrationExecutorDelete(t, stack.store, uncertain)
			logs, err := daemon.NewRuntimeLogRegistry(paths.runtimeRoot)
			if err != nil {
				t.Fatal(err)
			}
			service, err := daemon.NewService(runtime, logs)
			if err != nil {
				t.Fatal(err)
			}
			serveV1Lifecycle(t, stack, paths, service)
			const id, opID = "container-executor", "op-retry-delete"
			order := []ownership.Kind{ownership.KindInitProcess, ownership.KindRootfsMount, ownership.KindBundle, ownership.KindOverlayMount, ownership.KindMountNamespacePin, ownership.KindMountNamespace, ownership.KindPIDNamespace, ownership.KindSnapshot, ownership.KindStreams, ownership.KindStartGate, ownership.KindAttemptCgroup}
			originals := map[ownership.Kind]ownership.Receipt{}
			if err := stack.store.View(ctx, func(view state.Reader) error {
				pair, err := view.GetContainerAttempt(id)
				if err != nil {
					return err
				}
				if pair.ContainerAttempt.Attempt.Phase != domain.AttemptStopped || len(pair.HostResources) != len(order) {
					return errors.New("fixture did not retain a stopped eleven-resource Attempt")
				}
				for _, original := range pair.HostResources {
					originals[original.Kind] = original
				}
				_, err = view.GetOperation(opID)
				if !errors.Is(err, state.ErrNotFound) {
					return errors.New("delete operation already exists")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			read := func(completed bool) state.OperationRecord {
				t.Helper()
				var record state.OperationRecord
				if err := stack.store.View(ctx, func(view state.Reader) error {
					var err error
					record, err = view.GetOperation(opID)
					if err != nil {
						return err
					}
					pair, err := view.GetContainerAttempt(id)
					if completed {
						if !errors.Is(err, state.ErrNotFound) || record.Operation.State != operation.StateSucceeded || record.Operation.Stage != operation.StageComplete || len(record.Releases) != 11 {
							return errors.New("completed deletion lost its original releases")
						}
					} else if err != nil || pair.ContainerAttempt.Attempt.Phase != domain.AttemptStopped || !record.Operation.State.Active() || record.Operation.Stage != operation.StageTeardown || len(record.Releases) != 10 {
						return errors.New("interrupted deletion did not retain the stopped pair and ten releases")
					}
					for i, release := range record.Releases {
						if release.Validate() != nil || release.CleanupOperationID != opID || !reflect.DeepEqual(release.Resource, originals[order[i]]) {
							return errors.New("release changed its original receipt or order")
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				return record
			}
			if _, err := stack.api.DeleteContainer(ctx, opID, id); err == nil {
				t.Fatal("first cgroup failure returned public success")
			}
			first := read(false)
			calls, held := actor.DeleteReadback()
			if !reflect.DeepEqual(calls, order) || len(held) != 1 {
				t.Fatal("first call left unexpected resources or attempted extra cleanup", calls, held)
			}
			cgroup, err := held[0].Adopt()
			if err != nil || !reflect.DeepEqual(cgroup, originals[ownership.KindAttemptCgroup]) {
				t.Fatal("provider lost the original cgroup", err)
			}
			retried, err := stack.api.DeleteContainer(ctx, opID, id)
			calls, held = actor.DeleteReadback()
			if !reflect.DeepEqual(calls, append(append([]ownership.Kind(nil), order...), ownership.KindAttemptCgroup)) {
				t.Fatal("retry dispatched an already released resource", calls)
			}
			if uncertain {
				if err == nil || len(held) != 1 || !reflect.DeepEqual(read(false), first) {
					t.Fatal("uncertain observation advanced the operation", err)
				}
				return
			}
			if err != nil || len(held) != 0 || retried.Operation.ID != opID {
				t.Fatal("last original cgroup not released", err, held)
			}
			last := read(true)
			if last.Operation.Fingerprint != first.Operation.Fingerprint || !reflect.DeepEqual(last.Releases[:10], first.Releases) {
				t.Fatal("retry replaced the original fingerprint or release prefix")
			}
			replay, err := stack.api.DeleteContainer(ctx, opID, id)
			after, held := actor.DeleteReadback()
			if err != nil || !reflect.DeepEqual(replay, retried) || !reflect.DeepEqual(after, calls) || len(held) != 0 || !reflect.DeepEqual(read(true), last) {
				t.Fatal("completed response replay repeated an effect or changed the persisted result", err)
			}
		})
	}
}

// v1LifecyclePaths are private non-privileged filesystem locations for one test stack.
type v1LifecyclePaths struct {
	statePath   string
	runtimeRoot string
	socketPath  string
}

// newV1LifecyclePaths keeps durable state below trusted repository ancestors
// while using a separate short private socket directory. Checkout depth must not
// invalidate the lifecycle fixture through Linux's pathname socket limit.
func newV1LifecyclePaths(t *testing.T) v1LifecyclePaths {
	t.Helper()
	directory, err := os.MkdirTemp(".", ".v1-")
	if err != nil {
		t.Fatalf("MkdirTemp() error = %v", err)
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		_ = os.RemoveAll(directory)
		t.Fatalf("Abs() error = %v", err)
	}
	for _, child := range []string{"t", "r"} {
		if err := os.Mkdir(filepath.Join(absolute, child), 0o700); err != nil {
			_ = os.RemoveAll(absolute)
			t.Fatalf("Mkdir(%s) error = %v", child, err)
		}
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(absolute); err != nil {
			t.Errorf("RemoveAll(test paths) error = %v", err)
		}
	})
	socketDirectory, err := os.MkdirTemp("", "md-v1-")
	if err != nil {
		t.Fatalf("MkdirTemp(socket directory) error = %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(socketDirectory); err != nil {
			t.Errorf("RemoveAll(socket directory) error = %v", err)
		}
	})
	return v1LifecyclePaths{
		statePath:   filepath.Join(absolute, "t", "state.json"),
		runtimeRoot: filepath.Join(absolute, "r"),
		socketPath:  filepath.Join(socketDirectory, "d.sock"),
	}
}

// startV1LifecycleStack opens production persistence and serves the reconciled
// engine over a private UDS with the original injected provider.
func startV1LifecycleStack(t *testing.T, paths v1LifecyclePaths, host *engine.IntegrationFakeHost) *v1LifecycleStack {
	t.Helper()
	stack := openV1LifecycleStore(t, paths)
	store := stack.store
	runtime, err := engine.New(store, engine.IntegrationProviders(t, host))
	if err != nil {
		t.Fatalf("engine.New() error = %v", err)
	}
	if _, err := runtime.Reconcile(context.Background()); err != nil {
		t.Fatalf("Engine.Reconcile() error = %v", err)
	}
	logs, err := daemon.NewRuntimeLogRegistry(paths.runtimeRoot)
	if err != nil {
		t.Fatalf("NewRuntimeLogRegistry() error = %v", err)
	}
	service, err := daemon.NewService(runtime, logs)
	if err != nil {
		t.Fatalf("daemon.NewService() error = %v", err)
	}
	return serveV1Lifecycle(t, stack, paths, service)
}

// openV1LifecycleStore owns the exclusive FileStore lease until the test closes
// its UDS stack, including when service construction fails partway.
func openV1LifecycleStore(t *testing.T, paths v1LifecyclePaths) *v1LifecycleStack {
	t.Helper()
	store, err := state.NewFileStore(paths.statePath)
	if err != nil {
		t.Fatalf("NewFileStore() error = %v", err)
	}
	stack := &v1LifecycleStack{store: store}
	t.Cleanup(func() {
		if err := stack.Close(); err != nil {
			t.Errorf("close lifecycle stack: %v", err)
		}
	})
	return stack
}

// serveV1Lifecycle exposes the supplied real daemon adapter on a private socket
// and installs the public client in the stack that owns its shutdown.
func serveV1Lifecycle(t *testing.T, stack *v1LifecycleStack, paths v1LifecyclePaths, service *daemon.Service) *v1LifecycleStack {
	t.Helper()
	var err error
	stack.server, err = server.New(server.Config{
		SocketPath: paths.socketPath, HandlerTimeout: integrationRequestTimeout,
	}, service)
	if err != nil {
		t.Fatalf("server.New() error = %v", err)
	}
	if err := stack.server.Start(); err != nil {
		t.Fatalf("Server.Start() error = %v", err)
	}
	stack.api, err = client.New(client.Config{
		SocketPath: paths.socketPath, Timeout: integrationRequestTimeout,
		DialTimeout: time.Second, TransportRetries: 1,
	})
	if err != nil {
		t.Fatalf("client.New() error = %v", err)
	}
	return stack
}

// assertSandboxReplay verifies the original public result survived FileStore close/reopen.
func assertSandboxReplay(t *testing.T, api *client.Client, request v1.CreateSandboxRequest) {
	t.Helper()
	response, err := api.CreateSandbox(context.Background(), "op-stack-create-sandbox", request)
	if err != nil || response.Operation == nil || response.Operation.Result != string(operation.ResultSucceeded) || response.Sandbox.Status.Phase != "ready" {
		t.Fatalf("CreateSandbox(replay) = (%#v, %v), want original ready success", response, err)
	}
}

// assertContainerReplays verifies create, start, and kill responses are durable history without provider redelivery.
func assertContainerReplays(t *testing.T, api *client.Client, sandboxID string, request v1.CreateContainerRequest, policy v1.TerminationPolicy) {
	t.Helper()
	if response, err := api.CreateContainer(context.Background(), "op-stack-create-container", sandboxID, request); err != nil || response.Container.Status.Phase != "created" {
		t.Fatalf("CreateContainer(replay) = (%#v, %v), want created", response, err)
	}
	if response, err := api.StartContainer(context.Background(), "op-stack-start-container", request.ContainerID); err != nil || response.Container.Status.Phase != "running" {
		t.Fatalf("StartContainer(replay) = (%#v, %v), want historical running result", response, err)
	}
	if response, err := api.KillContainer(context.Background(), "op-stack-kill-container", request.ContainerID, policy); err != nil || response.Container.Status.Phase != "stopped" {
		t.Fatalf("KillContainer(replay) = (%#v, %v), want stopped", response, err)
	}
}

// readAllLifecycleEvents exercises the public resume endpoint and returns its complete bounded page.
func readAllLifecycleEvents(t *testing.T, api *client.Client) []v1.Event {
	t.Helper()
	response, err := api.Events(context.Background(), "", 500)
	if err != nil {
		t.Fatalf("Events() error = %v", err)
	}
	if response.HasMore {
		t.Fatalf("Events() unexpectedly required another page after %d events", len(response.Events))
	}
	if len(response.Events) != 0 && response.NextResumeToken != v1.NewResumeToken(response.Events[len(response.Events)-1].Sequence) {
		t.Fatalf("Events() resume token = %q, want final sequence %d", response.NextResumeToken, response.Events[len(response.Events)-1].Sequence)
	}
	return append([]v1.Event(nil), response.Events...)
}

// assertOwnedCompleteEvents requires one immutable successful completion per
// operation and the exact resource identities owned by that lifecycle target.
func assertOwnedCompleteEvents(t *testing.T, events []v1.Event, sandboxID, containerID, attemptID string) {
	t.Helper()
	sandboxResources := []v1.ResourceRef{{Kind: string(operation.TargetSandbox), ID: sandboxID}}
	containerResources := []v1.ResourceRef{
		{Kind: string(operation.TargetSandbox), ID: sandboxID},
		{Kind: string(operation.TargetContainer), ID: containerID},
		{Kind: string(operation.TargetAttempt), ID: attemptID},
	}
	expected := map[string]struct {
		target    v1.ResourceRef
		resources []v1.ResourceRef
	}{
		"op-stack-create-sandbox":   {target: sandboxResources[0], resources: sandboxResources},
		"op-stack-create-container": {target: containerResources[1], resources: containerResources},
		"op-stack-start-container":  {target: containerResources[1], resources: containerResources},
		"op-stack-kill-container":   {target: containerResources[1], resources: containerResources},
		"op-stack-delete-container": {target: containerResources[1], resources: containerResources},
		"op-stack-stop-sandbox":     {target: sandboxResources[0], resources: sandboxResources},
		"op-stack-delete-sandbox":   {target: sandboxResources[0], resources: sandboxResources},
	}
	complete := make(map[string]int, len(expected))
	for index, event := range events {
		if event.Sequence != uint64(index+1) {
			t.Fatalf("event sequence[%d] = %d, want %d", index, event.Sequence, index+1)
		}
		if event.Stage != string(operation.StageComplete) {
			continue
		}
		want, found := expected[event.OperationID]
		if !found {
			t.Fatalf("unexpected complete event for operation %q", event.OperationID)
		}
		complete[event.OperationID]++
		if event.Result != string(operation.ResultSucceeded) || event.Target != want.target || !reflect.DeepEqual(event.Resources, want.resources) {
			t.Fatalf("complete event %q = %#v, want succeeded target %#v resources %#v", event.OperationID, event, want.target, want.resources)
		}
	}
	for operationID := range expected {
		if complete[operationID] != 1 {
			t.Fatalf("operation %q complete event count = %d, want 1", operationID, complete[operationID])
		}
	}
}
