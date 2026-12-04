package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"mydocker/internal/content"
	"mydocker/internal/domain"
	executorpkg "mydocker/internal/executor"
	"mydocker/internal/filesystem"
	imageapi "mydocker/internal/image"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/provider"
	"mydocker/internal/state"
)

// executorImageInput provides a single immutable metadata fixture; the actual
// filesystem.Provider still reads, hashes, parses and merges its OCI config.
type executorImageInput struct {
	image domain.Image
	raw   []byte
	content.BlobReader
}

// EnsureWithInventory supplies only the requested fixture image, not fabricated
// native content or unpack proofs. This fixture tests process resolution only.
func (input *executorImageInput) EnsureWithInventory(_ context.Context, digest string) (domain.Image, imageapi.Inventory, error) {
	if digest != input.image.Digest() {
		return domain.Image{}, imageapi.Inventory{}, errors.New("wrong fixture image")
	}
	return input.image.Clone(), imageapi.Inventory{}, nil
}

// Open returns a fresh independent reader; actual ResolveProcess validates its
// bytes against the image's original descriptor before parsing defaults.
func (input *executorImageInput) Open(_ context.Context, digest content.Digest) (io.ReadCloser, error) {
	if string(digest) != input.image.Config.Digest {
		return nil, errors.New("wrong fixture config")
	}
	return io.NopCloser(bytes.NewReader(input.raw)), nil
}

// executorUnusedSnapshot excludes storage effects from a read-only resolution
// test; any accidental invocation fails immediately through its nil dependency.
type executorUnusedSnapshot struct{ filesystem.Snapshotter }

// executorUnusedMount excludes all native mount operations from this fixture.
type executorUnusedMount struct{ filesystem.MountManager }

// executorUnusedBundle excludes file publication from this pre-intent fixture.
type executorUnusedBundle struct{ filesystem.BundleBuilder }

// executorResolvingHost retains observable fake effect counters but routes
// ResolveProcess through the real production filesystem implementation.
type executorResolvingHost struct {
	*fakeHost
	resolver *filesystem.Provider
}

// ResolveProcess counts the read-only call and delegates its complete behavior.
func (host *executorResolvingHost) ResolveProcess(ctx context.Context, request provider.ImageProcessRequest) (domain.ProcessSpec, error) {
	host.mu.Lock()
	host.resolveProcessCalls++
	host.mu.Unlock()
	return host.resolver.ResolveProcess(ctx, request)
}

// ResolveExecutorImage delegates to the actual read-only image implementation;
// the fixture must satisfy the same complete interface as a production host.
func (host *executorResolvingHost) ResolveExecutorImage(ctx context.Context, request provider.ExecutorImageRequest) (provider.ExecutorImageResolution, error) {
	return host.resolver.ResolveExecutorImage(ctx, request)
}

// newExecutorImageResolver creates real parsed config bytes with a verified
// digest and explicitly unused effect backends, without native storage setup.
func newExecutorImageResolver(t *testing.T, env []string) (*filesystem.Provider, *executorImageInput) {
	t.Helper()
	diff := "sha256:" + strings.Repeat("d", 64)
	raw, err := json.Marshal(map[string]any{"architecture": "amd64", "os": "linux", "rootfs": map[string]any{"type": "layers", "diff_ids": []string{diff}}, "config": map[string]any{"Env": env, "Entrypoint": []string{"/image/default"}, "WorkingDir": "/image-default"}})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(raw)
	image := domain.Image{SchemaVersion: domain.SchemaVersion, Manifest: domain.ImageDescriptor{MediaType: imageapi.MediaTypeImageManifest, Digest: m4bTestImageDigest, Size: 123}, Config: domain.ImageDescriptor{MediaType: imageapi.MediaTypeImageConfig, Digest: "sha256:" + hex.EncodeToString(hash[:]), Size: int64(len(raw))}, Layers: []domain.ImageDescriptor{{MediaType: imageapi.MediaTypeLayerTar, Digest: "sha256:" + strings.Repeat("c", 64), Size: 512}}, DiffIDs: []string{diff}, ChainID: diff, OS: "linux", Architecture: "amd64", Availability: domain.ImageAvailabilityAvailable, CreatedAt: time.Unix(1, 0).UTC()}
	if err := image.Validate(); err != nil {
		t.Fatal(err)
	}
	input := &executorImageInput{image: image, raw: raw}
	resolver, err := filesystem.NewProvider(input, input, executorUnusedSnapshot{}, executorUnusedMount{}, executorUnusedBundle{})
	if err != nil {
		t.Fatal(err)
	}
	return resolver, input
}

// executorNodeCatalog fixes launch bytes for tests that use no application spool.
func executorNodeCatalog(t *testing.T, process domain.ProcessSpec, hash string) *executorpkg.Catalog {
	t.Helper()
	return executorNodeCatalogWithSpool(t, process, hash, nil)
}

// executorNodeCatalogWithSpool pins an optional application config along with
// the complete OCI process for tests of the dedicated public actor path.
func executorNodeCatalogWithSpool(t *testing.T, process domain.ProcessSpec, hash string, spool *domain.ExecutorApplicationSpoolPolicy) *executorpkg.Catalog {
	t.Helper()
	catalog, err := executorpkg.NewCatalog(executorpkg.Config{SchemaVersion: 1, Profile: "executor-dedicated-node-v1", IdentityPool: executorpkg.IdentityPool{UIDMin: 20000, UIDMax: 20010, GIDMin: 21000, GIDMax: 21010}, Artifacts: []executorpkg.Artifact{{ID: "reference", ImageDigest: m4bTestImageDigest, ExecutableSHA256: strings.Repeat(hash, 64), ABI: "executor-birth-v1", FilterFamily: "executor-ec-v2", Argv: process.Argv, Environment: process.Environment, WorkingDirectory: process.WorkingDirectory, ApplicationSpool: spool}}})
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

// executorNodeFixture obtains an actual adopted Ready Sandbox through the
// engine and then adds dedicated-node approval before testing Container input.
func executorNodeFixture(t *testing.T, store state.Store, env []string) (*Engine, *executorResolvingHost, lifecycle.ContainerCreateRequest, *executorImageInput) {
	return executorNodeResourceFixture(t, store, env, domain.Resources{})
}

// executorNodeResourceFixture obtains original Sandbox resources through the
// real create transaction; tests cannot inject a separate engine storage policy.
func executorNodeResourceFixture(t *testing.T, store state.Store, env []string, resources domain.Resources) (*Engine, *executorResolvingHost, lifecycle.ContainerCreateRequest, *executorImageInput) {
	t.Helper()
	host := newFakeHost()
	providers := testProviders(t, host)
	resolver, input := newExecutorImageResolver(t, env)
	resolvedHost := &executorResolvingHost{fakeHost: host, resolver: resolver}
	providers.Filesystem = resolvedHost
	engine, err := New(store, providers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.CreateSandbox(context.Background(), lifecycle.SandboxCreateRequest{OperationID: "sandbox-create", SandboxID: "sandbox-executor", Spec: domain.SandboxSpec{Hostname: "sandbox-executor", Network: domain.NetworkIntent{Mode: "none"}, Resources: resources}}); err != nil {
		t.Fatal(err)
	}
	process := domain.ProcessSpec{Argv: []string{"/opt/executor"}, WorkingDirectory: "/", Environment: []domain.EnvVar{{Name: "A", Value: "1"}, {Name: "B", Value: "2"}}, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 20000, GID: 21000}, Executor: &domain.ExecutorSpec{ArtifactID: "reference"}}
	engine.executorCatalog = executorNodeCatalog(t, process, "b")
	request := lifecycle.ContainerCreateRequest{OperationID: "container-create", SandboxID: "sandbox-executor", ContainerID: "container-executor", AttemptID: "attempt-executor", ImageDigest: m4bTestImageDigest, Process: process}
	request.RootfsView = &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}
	return engine, resolvedHost, request, input
}

// assertExecutorNoCreate checks that rejection occurred before durable intent,
// lease reservation or any Container provider effect, preserving Sandbox facts.
func assertExecutorNoCreate(t *testing.T, engine *Engine, host *executorResolvingHost, request lifecycle.ContainerCreateRequest, before int) {
	t.Helper()
	if len(host.callOrder) != before || len(host.snapshotRequests) != 0 || len(host.initRequests) != 0 {
		t.Fatal("rejected admission reached host effects")
	}
	if err := engine.store.View(context.Background(), func(view state.Reader) error {
		if _, err := view.GetOperation(request.OperationID); !errors.Is(err, state.ErrNotFound) {
			return errors.New("create operation was persisted")
		}
		if _, err := view.GetContainerAttempt(request.ContainerID); !errors.Is(err, state.ErrNotFound) {
			return errors.New("pair was persisted")
		}
		leases, err := view.ListExecutorIdentityLeases()
		if err != nil {
			return err
		}
		if len(leases) != 0 {
			return errors.New("lease was reserved")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestExecutorNodeFreshAdmission uses actual OCI merge semantics, including
// env order and verified config bytes, and proves even valid approval cannot
// enter the old runtime before an actual actor dispatcher is available.
func TestExecutorNodeFreshAdmission(t *testing.T) {
	for _, name := range []string{"valid-unavailable", "image-extra-env", "image-env-order", "config-digest", "catalog-launch", "outside-pool", "missing-selector", "no-catalog", "caller-binding"} {
		t.Run(name, func(t *testing.T) {
			env := []string{"A=1", "B=2"}
			if name == "image-extra-env" {
				env = append(env, "EXTRA=image")
			}
			if name == "image-env-order" {
				env = []string{"B=2", "A=1"}
			}
			engine, host, request, input := executorNodeFixture(t, state.NewMemoryStore(), env)
			before := len(host.callOrder)
			switch name {
			case "config-digest":
				input.raw = append(input.raw, ' ')
			case "catalog-launch":
				request.Process.Argv = append(request.Process.Argv, "unapproved")
			case "outside-pool":
				request.Process.Security.UID = 1000
			case "missing-selector":
				request.Process.Executor = nil
			case "no-catalog":
				engine.executorCatalog = nil
			case "caller-binding":
				request.ExecutorBinding = &domain.ExecutorBinding{}
			}
			_, err := engine.CreateContainer(context.Background(), request)
			if err == nil {
				t.Fatal("unavailable/invalid Executor succeeded")
			}
			if name == "valid-unavailable" && !strings.Contains(err.Error(), "actor dispatcher") {
				t.Fatalf("valid admission failed before runtime gate: %v", err)
			}
			if strings.HasPrefix(name, "image-") && !strings.Contains(err.Error(), "image defaults change") {
				t.Fatalf("real merge did not reject exact launch drift: %v", err)
			}
			assertExecutorNoCreate(t, engine, host, request, before)
		})
	}
}

// TestExecutorNodeRetryAndStartup uses an actual FileStore and lifecycle create
// transaction. Catalog rotation cannot rebind an existing transport retry, and
// both production construction and recovery stop before legacy provider calls.
func TestExecutorNodeRetryAndStartup(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(secureEngineStateDirectory(t), "state.json")
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	engine, host, request, _ := executorNodeFixture(t, store, []string{"A=1", "B=2"})
	original, err := engine.resolveFreshExecutor(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.ExecutorBinding = original
	if _, err := engine.lifecycle.BeginContainerCreate(ctx, request); err != nil {
		t.Fatal(err)
	}
	request.ExecutorBinding = nil
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	engine.store = store
	if err := ValidateExecutorStartup(ctx, store, engine.executorCatalog); err != nil {
		t.Fatal(err)
	}
	if err := ValidateExecutorStartup(ctx, store, nil); err == nil {
		t.Fatal("bound graph accepted missing catalog")
	}
	rotated := executorNodeCatalog(t, request.Process, "c")
	if err := ValidateExecutorStartup(ctx, store, rotated); err == nil {
		t.Fatal("startup accepted changed binding")
	}
	engine.executorCatalog = rotated
	before := host.resolveProcessCalls
	if _, err := engine.CreateContainer(ctx, request); err == nil || !strings.Contains(err.Error(), "actor dispatcher") {
		t.Fatalf("resume: %v", err)
	}
	if host.resolveProcessCalls != before {
		t.Fatal("transport retry consulted image/catalog again")
	}
	if err := store.View(ctx, func(view state.Reader) error {
		pair, err := view.GetContainerAttempt(request.ContainerID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(pair.ExecutorBinding, original) {
			return errors.New("retry replaced binding")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	engine.executorCatalog = executorNodeCatalog(t, request.Process, "b")
	if _, err := engine.Discover(ctx); err == nil {
		t.Fatal("bound graph entered old recovery")
	}
	if host.filesystemDiscoveryCalls != 0 {
		t.Fatal("recovery effect boundary reached")
	}
	if _, err := NewWithExecutorCatalog(ctx, store, engine.providers, engine.executorCatalog); err == nil {
		t.Fatal("bound graph accepted without actor dispatcher")
	}
	request.Process.Environment[0].Value = "changed"
	if _, err := engine.CreateContainer(ctx, request); err == nil || strings.Contains(err.Error(), "actor dispatcher") {
		t.Fatalf("mismatched retry not rejected by fingerprint: %v", err)
	}
}

// TestExecutorNodeRejectsLegacyGraph leaves ordinary nil-catalog behavior intact
// but rejects every retained legacy Attempt on a dedicated node, not just IDs
// numerically inside its managed pool.
func TestExecutorNodeRejectsLegacyGraph(t *testing.T) {
	engine, _, request, _ := executorNodeFixture(t, state.NewMemoryStore(), nil)
	catalog := engine.executorCatalog
	engine.executorCatalog = nil
	request.Process.Executor = nil
	if _, err := engine.lifecycle.BeginContainerCreate(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if err := ValidateExecutorStartup(context.Background(), engine.store, nil); err != nil {
		t.Fatal(err)
	}
	if err := ValidateExecutorStartup(context.Background(), engine.store, catalog); err == nil {
		t.Fatal("dedicated node accepted legacy graph")
	}
}

// TestExecutorNodeTerminalReplayPreservesOriginal bypasses mutable catalog
// approval only for an exact already-terminal operation. No new request gains
// authority from this historical response and no host callback is repeated.
func TestExecutorNodeTerminalReplayPreservesOriginal(t *testing.T) {
	engine, host, request, _ := executorNodeFixture(t, state.NewMemoryStore(), []string{"A=1", "B=2"})
	catalog := engine.executorCatalog
	engine.executorCatalog = nil
	request.Process.Executor = nil
	first, err := engine.CreateContainer(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	engine.executorCatalog = catalog
	before := len(host.callOrder)
	resolves := host.resolveProcessCalls
	replay, err := engine.CreateContainer(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if replay.Resolution != operation.ResolutionReplay || !reflect.DeepEqual(first.ContainerAttempt, replay.ContainerAttempt) {
		t.Fatal("terminal replay changed original response")
	}
	if len(host.callOrder) != before || host.resolveProcessCalls != resolves {
		t.Fatal("terminal replay repeated effects or image resolution")
	}
	request.OperationID = "new-legacy-operation"
	if _, err := engine.CreateContainer(context.Background(), request); err == nil {
		t.Fatal("terminal history authorized a new legacy request")
	}
}
