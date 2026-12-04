package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/snapshot"
	"mydocker/internal/unpack"
)

// snapshotResumeChains terminates one request at the first parent verification
// after upper.json exists. It uses a controlled context error, not a latency
// threshold; the immutable lower chain and all subsequent checks remain valid.
type snapshotResumeChains struct {
	chain        unpack.Chain
	upperRecord  string
	cancel       context.CancelFunc
	interruption error
	triggered    bool
}

// Verify interrupts only after the real snapshotter recorded the upper birth,
// leaving the same recoverable parent/upper prefix observed in native R2.
func (chains *snapshotResumeChains) Verify(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if id != chains.chain.ID {
		return unpack.ErrNotFound
	}
	if !chains.triggered && chains.upperRecord != "" {
		if _, err := os.Lstat(chains.upperRecord); err == nil {
			chains.triggered = true
			chains.cancel()
			return chains.interruption
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Get supplies the fixture's exact lower identity without bypassing request
// cancellation or granting ownership of any kernel resource.
func (chains *snapshotResumeChains) Get(ctx context.Context, id string) (unpack.Chain, error) {
	if err := ctx.Err(); err != nil {
		return unpack.Chain{}, err
	}
	if id != chains.chain.ID {
		return unpack.Chain{}, unpack.ErrNotFound
	}
	return chains.chain, nil
}

// snapshotResumeFilesystem runs real snapshot creation beneath the engine's
// real operation journal while all mount, process and cgroup providers are fake.
type snapshotResumeFilesystem struct {
	*fakeHost
	snapshots *snapshot.FileSnapshotter
	chains    *snapshotResumeChains
	root      string
	requests  []provider.SnapshotRequest
	prepared  snapshot.Snapshot
}

// EnsureSnapshot preserves the actual production owner-token key and returns
// a fake runtime receipt only after the real snapshotter successfully publishes.
func (backend *snapshotResumeFilesystem) EnsureSnapshot(ctx context.Context, request provider.SnapshotRequest) (ownership.Receipt, error) {
	if err := request.Validate(); err != nil {
		return ownership.Receipt{}, err
	}
	backend.requests = append(backend.requests, request)
	key := request.Owner.Token
	directory := fmt.Sprintf("%x", sha256.Sum256([]byte(key)))
	backend.chains.upperRecord = filepath.Join(backend.root, ".intents", directory, "upper.json")
	prepared, err := backend.snapshots.Prepare(ctx, key, backend.chains.chain.ID, request.AttemptID)
	if err != nil {
		return ownership.Receipt{}, err
	}
	backend.prepared = prepared
	receipt, err := backend.fakeHost.EnsureSnapshot(ctx, request)
	if err != nil {
		return ownership.Receipt{}, err
	}
	receipt.Attributes["snapshot_key"] = key
	backend.fakeHost.mu.Lock()
	backend.fakeHost.receipts[ownership.KindSnapshot] = receipt.Clone()
	backend.fakeHost.mu.Unlock()
	return receipt, nil
}

// snapshotResumeOriginal retains record bytes and inode identity across retry;
// a matching filename alone cannot prove that the first acquisition survived.
type snapshotResumeOriginal struct {
	info os.FileInfo
	raw  []byte
}

// captureSnapshotResumeOriginal observes one existing record or directory and
// never repairs a missing checkpoint to make the interrupted fixture complete.
func captureSnapshotResumeOriginal(t *testing.T, path string) snapshotResumeOriginal {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	value := snapshotResumeOriginal{info: info}
	if !info.IsDir() {
		value.raw, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	return value
}

// assertSnapshotResumeOriginal checks the original inode and immutable bytes
// at its current location, including a staging directory renamed to published.
func assertSnapshotResumeOriginal(t *testing.T, path string, original snapshotResumeOriginal) {
	t.Helper()
	current := captureSnapshotResumeOriginal(t, path)
	if !os.SameFile(original.info, current.info) || !bytes.Equal(original.raw, current.raw) {
		t.Fatalf("same-operation retry replaced original %s", path)
	}
}

// TestSnapshotContextInterruptionResumesOriginalUpper proves request cancellation
// and a late deadline error preserve a real parent/upper graph plus the engine's
// three-receipt prefix. An exact Create retry completes without new identities;
// a premature Delete remains a durable conflict, never cleanup authorization.
func TestSnapshotContextInterruptionResumesOriginalUpper(t *testing.T) {
	for _, interruption := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(interruption.Error(), func(t *testing.T) {
			host := newFakeHost()
			runtime, store := testEngine(t, host)
			request := m4bContainerRequest("upper-context", domain.ProcessSpec{})
			prepareM4BSandbox(t, runtime, host, request.SandboxID)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			root, lower := t.TempDir(), t.TempDir()
			for _, path := range []string{root, lower} {
				if err := os.Chmod(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			chains := &snapshotResumeChains{chain: unpack.Chain{ID: m4bTestImageDigest, RootFS: lower}, cancel: cancel, interruption: interruption}
			snapshots, err := snapshot.NewFileSnapshotter(root, chains)
			if err != nil {
				t.Fatal(err)
			}
			backend := &snapshotResumeFilesystem{fakeHost: host, snapshots: snapshots, chains: chains, root: root}
			runtime.providers.Filesystem = backend
			if _, err := runtime.CreateContainer(ctx, request); !errors.Is(err, interruption) || !chains.triggered || ctx.Err() == nil {
				t.Fatalf("upper boundary did not interrupt request: %v", err)
			}
			progress, err := runtime.Coordinator().GetOperationProgress(context.Background(), request.OperationID)
			if err != nil || progress.Operation.State != operation.StateRunning || progress.Operation.Stage != operation.StagePrepareStreams || len(progress.Receipts) != 3 || progress.RollbackCause != nil {
				t.Fatalf("interruption lost resumable operation: %+v %v", progress, err)
			}
			binding := reconnectRecord(t, store, request.ContainerID).CreateBinding
			if binding == nil {
				t.Fatal("interruption lost the original create binding")
			}
			staging, err := os.ReadDir(filepath.Join(root, ".staging"))
			if err != nil || len(staging) != 1 {
				t.Fatalf("interruption lost original stage: %v %v", staging, err)
			}
			stage := filepath.Join(root, ".staging", staging[0].Name())
			parent := captureSnapshotResumeOriginal(t, stage)
			upper := captureSnapshotResumeOriginal(t, filepath.Join(stage, "upper"))
			owner := captureSnapshotResumeOriginal(t, filepath.Join(stage, "owner.json"))
			control := filepath.Dir(chains.upperRecord)
			records := map[string]snapshotResumeOriginal{}
			for _, name := range []string{"intent.json", "parent.json", "upper.json"} {
				records[name] = captureSnapshotResumeOriginal(t, filepath.Join(control, name))
			}
			for _, path := range []string{filepath.Join(stage, "work"), filepath.Join(stage, "metadata.json"), filepath.Join(control, "work.json")} {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("interrupted create advanced beyond upper: %s: %v", path, err)
				}
			}
			if published, err := os.ReadDir(filepath.Join(root, "snapshots")); err != nil || len(published) != 0 {
				t.Fatalf("interrupted create published a partial snapshot: %v %v", published, err)
			}
			cleanup := lifecycle.ContainerActionRequest{OperationID: "op-premature-delete", ContainerID: request.ContainerID}
			if _, err := runtime.DeleteContainer(context.Background(), cleanup); err == nil || len(host.cleanupOrder) != 0 {
				t.Fatal("new Delete bypassed the active original Create")
			}
			rejected, err := runtime.Coordinator().GetOperationProgress(context.Background(), cleanup.OperationID)
			if err != nil || rejected.Operation.State != operation.StateFailed || rejected.Operation.Stage != operation.StageComplete || rejected.Operation.Reason != operation.ReasonConflict {
				t.Fatalf("premature Delete did not persist its conflict: %+v %v", rejected, err)
			}
			result, err := runtime.CreateContainer(context.Background(), request)
			if err != nil || result.Resolution != operation.ResolutionResume || result.Operation.State != operation.StateSucceeded || result.ContainerAttempt == nil || result.ContainerAttempt.Container.Status.Phase != domain.AttemptCreated {
				t.Fatalf("exact Create did not resume: %+v %v", result, err)
			}
			if len(backend.requests) != 2 || backend.requests[0] != backend.requests[1] || !reflect.DeepEqual(binding, reconnectRecord(t, store, request.ContainerID).CreateBinding) {
				t.Fatal("transport retry changed original Snapshot binding")
			}
			published := filepath.Dir(backend.prepared.UpperDir)
			assertSnapshotResumeOriginal(t, published, parent)
			assertSnapshotResumeOriginal(t, backend.prepared.UpperDir, upper)
			assertSnapshotResumeOriginal(t, filepath.Join(published, "owner.json"), owner)
			for name, original := range records {
				assertSnapshotResumeOriginal(t, filepath.Join(control, name), original)
			}
			for _, receipt := range progress.Receipts {
				if host.created[receipt.Kind] != 1 {
					t.Fatalf("retry reacquired retained %s", receipt.Kind)
				}
			}
			if replay, err := runtime.CreateContainer(context.Background(), request); err != nil || replay.Resolution != operation.ResolutionReplay || len(backend.requests) != 2 {
				t.Fatalf("completed replay acquired another snapshot: %+v %v", replay, err)
			}
			if _, err := runtime.DeleteContainer(context.Background(), cleanup); err == nil || len(host.cleanupOrder) != 0 {
				t.Fatal("a previously rejected Delete lost its durable conflict")
			}
		})
	}
}
