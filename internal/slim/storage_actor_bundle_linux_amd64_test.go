//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagepolicy"
)

// storageActorBundleFixture constructs typed intent and separately scoped fake
// receipts for pure projection tests. No PID, namespace or mount is asserted real.
func storageActorBundleFixture(t *testing.T) (providerapi.ExecutorNewbornRequest, providerapi.ExecutorBundleRequest, snapshot.QuotaNamespaceCompletion) {
	t.Helper()
	owner, err := ownership.NewOwnerKey("op-actor-bundle", operation.Target{Kind: operation.TargetContainer, ID: "actor-container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	sandbox, err := ownership.NewOwnerKey("op-actor-sandbox", operation.Target{Kind: operation.TargetSandbox, ID: "actor-sandbox"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	receipt := func(o ownership.OwnerKey, p ownership.Provider, k ownership.Kind, adopted bool) ownership.Receipt {
		return ownership.Receipt{SchemaVersion: 1, Owner: o, Provider: p, Kind: k, LocalID: "original-" + string(k), EvidenceSHA256: strings.Repeat("a", 64), Adopted: adopted}
	}
	process := domain.ProcessSpec{Argv: []string{"/opt/approved-executor"}, WorkingDirectory: "/", Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}, Executor: &domain.ExecutorSpec{ArtifactID: "approved"}}
	processSHA, err := domain.ExecutorProcessDigest(process)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(process)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := domain.ResolveResourceLimits(domain.Resources{})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128})
	if err != nil {
		t.Fatal(err)
	}
	image := "sha256:" + strings.Repeat("b", 64)
	limits.Storage = &policy
	birth := providerapi.ExecutorNewbornRequest{SchemaVersion: 1, Owner: owner, SandboxID: "actor-sandbox", AttemptID: "actor-attempt", ImageDigest: image, ParentChainID: "sha256:" + strings.Repeat("c", 64), Process: process, Executor: domain.ExecutorBinding{Version: 1, ArtifactID: "approved", ImageDigest: image, ExecutablePath: process.Argv[0], ExecutableSHA256: strings.Repeat("d", 64), ProcessSHA256: processSHA, ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily, UID: 65532, GID: 65532, IdentityLeaseID: "actor-lease"}, Limits: limits, RootfsView: &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}, CreateBinding: providerapi.SnapshotCreateBinding{SchemaVersion: 1, ContainerID: "actor-container", AttemptID: "actor-attempt", CreateOperationID: owner.OperationID, RequestFingerprint: fingerprint, SpecIdentitySHA256: strings.Repeat("e", 64)}, Cgroup: receipt(owner, ownership.ProviderCgroupV2, ownership.KindAttemptCgroup, false), Gate: receipt(owner, ownership.ProviderLinux, ownership.KindStartGate, false), Streams: receipt(owner, ownership.ProviderLinux, ownership.KindStreams, false), SandboxNamespaces: providerapi.SandboxNamespaces{UTS: receipt(sandbox, ownership.ProviderLinux, ownership.KindUTSNamespace, true), IPC: receipt(sandbox, ownership.ProviderLinux, ownership.KindIPCNamespace, true), Network: receipt(sandbox, ownership.ProviderLinux, ownership.KindNetworkNamespace, true)}, Storage: policy}
	birthSHA, err := birth.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	ref := providerapi.ExecutorActorReference{SchemaVersion: 1, Incarnation: strings.Repeat("f", 64), Owner: owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, BirthSHA256: birthSHA}
	stage := func(p ownership.Provider, k ownership.Kind, profile string, attrs map[string]string) ownership.Receipt {
		r, err := newStorageActorReceipt(ref, p, k, profile, attrs, struct{ Stage string }{string(k)})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	request := providerapi.ExecutorBundleRequest{Reference: ref, Pin: stage(ownership.ProviderLinux, ownership.KindMountNamespacePin, "executor-namespace-v1", nil), ImageDefaults: json.RawMessage(`{}`), Request: providerapi.BundleRequest{Owner: owner, SandboxID: birth.SandboxID, AttemptID: birth.AttemptID, ImageDigest: image, Snapshot: stage(ownership.ProviderFilesystem, ownership.KindSnapshot, "namespace-executor-v1", map[string]string{"image_digest": image, "snapshot_key": owner.Token}), Overlay: stage(ownership.ProviderFilesystem, ownership.KindOverlayMount, "namespace-executor-v1", map[string]string{"snapshot_key": owner.Token}), Cgroup: birth.Cgroup, PID: stage(ownership.ProviderLinux, ownership.KindPIDNamespace, "executor-namespace-v1", nil), Mount: stage(ownership.ProviderLinux, ownership.KindMountNamespace, "executor-namespace-v1", nil), SandboxNamespaces: birth.SandboxNamespaces, Process: birth.Process.Clone(), Limits: limits, RootfsView: birth.RootfsView.Clone()}}
	complete := snapshot.QuotaNamespaceCompletion{SchemaVersion: 1, Checksum: strings.Repeat("e", 64), Mount: snapshot.QuotaNamespaceMount{Target: storageActorRootfsTarget, Identity: snapshot.QuotaNamespaceFileIdentity{Magic: unix.OVERLAYFS_SUPER_MAGIC}}}
	if err := request.ValidateFor(ref.Incarnation, birth); err != nil {
		t.Fatal(err)
	}
	return birth, request, complete
}

// TestStorageActorBundleDefaultsRemainExact tests strict full defaults and the
// catalog-approved merged Process; permissive unknown/duplicate decoding and
// environment additions cannot silently acquire a new executable capability.
func TestStorageActorBundleDefaultsRemainExact(t *testing.T) {
	birth, request, complete := storageActorBundleFixture(t)
	input, err := storageActorBundleInput(birth, request, complete)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(input.Process, birth.Process) || input.RootFS.Path != storageActorRootfsTarget || input.RootFS.ManagedRoot != storageActorViewParent || input.Executor == nil || input.ExecutorBindingSHA256 == "" {
		t.Fatal("actor input lost original projection")
	}
	for _, raw := range []string{`{"unknown":true}`, `{"cmd":[],"cmd":[]}`, `{"environment":["EXTRA=unapproved"]}`, `{"cmd":null}`, `{ }`} {
		request.ImageDefaults = []byte(raw)
		if _, err := storageActorBundleInput(birth, request, complete); err == nil {
			t.Fatalf("accepted altered defaults %s", raw)
		}
	}
	request.ImageDefaults = []byte(`{}`)
	complete.Mount.Target = "/workspace"
	if _, err := storageActorBundleInput(birth, request, complete); err == nil {
		t.Fatal("historical target acquired actor managed-root authority")
	}
}

// storageActorBundleRows models read-only inventories with a deterministic
// changed second observation. It cannot provide a namespace-switch callback.
type storageActorBundleRows struct {
	raw   []byte
	after []byte
	calls int
}

// ReadMountInfo returns the full injected inventory for the production verifier.
func (rows *storageActorBundleRows) ReadMountInfo(context.Context) ([]byte, error) {
	rows.calls++
	if rows.calls > 1 && rows.after != nil {
		return rows.after, nil
	}
	return rows.raw, nil
}

// TestStorageActorBundleViewClosesBeforePublication exercises the actual path
// sequence and real ordinary FD closes, including each late Close error and a
// changed second inventory. No Builder publication can follow an uncertain view.
func TestStorageActorBundleViewClosesBeforePublication(t *testing.T) {
	for _, fault := range []string{"success", "anchor", "parent", "overlay", "inventory", "close-anchor", "close-parent", "close-overlay"} {
		t.Run(fault, func(t *testing.T) {
			scratchFixture := newStorageActorScratchFixture(t)
			scratch, err := prepareStorageActorScratch(context.Background(), 111, scratchFixture.ops)
			if err != nil {
				t.Fatal(err)
			}
			overlay := snapshot.QuotaNamespaceFileIdentity{Device: unix.Mkdev(0, 40), Inode: 5, MountID: 25, UniqueMountID: 125, Mode: unix.S_IFDIR | 0700, Magic: unix.OVERLAYFS_SUPER_MAGIC}
			line := "25 21 0:40 / /tmp/mydocker-executor/rootfs rw,nosuid,nodev - overlay overlay rw,lowerdir=fd/10,upperdir=fd/11,workdir=fd/12"
			complete := snapshot.QuotaNamespaceCompletion{Mount: snapshot.QuotaNamespaceMount{Target: storageActorRootfsTarget, Identity: overlay, MountInfo: line}}
			rows := &storageActorBundleRows{raw: []byte(scratch.MountInfo + line + "\n")}
			if fault == "inventory" {
				rows.after = append(append([]byte(nil), rows.raw...), []byte("40 20 0:50 / /unexpected rw - tmpfs tmpfs rw\n")...)
			}
			opened := []*os.File{}
			closed := []string{}
			names := map[*os.File]string{}
			ops := storageActorBundleViewOps{open: func(_ int, name string) (*os.File, error) {
				file, err := os.CreateTemp(t.TempDir(), "view-")
				if err == nil {
					opened = append(opened, file)
					names[file] = name
				}
				return file, err
			}, identity: func(file *os.File) (quotaPinIdentity, error) {
				id := scratch.Anchor
				if names[file] == "mydocker-executor" {
					id = scratch.Parent
				}
				if fault == "anchor" && names[file] == "tmp" || fault == "parent" && names[file] == "mydocker-executor" {
					id.Inode++
				}
				return id, nil
			}, overlay: func(*os.File) (snapshot.QuotaNamespaceFileIdentity, error) {
				id := overlay
				if fault == "overlay" {
					id.UniqueMountID++
				}
				return id, nil
			}, close: func(file *os.File) error {
				name := names[file]
				closed = append(closed, name)
				err := file.Close()
				if fault == "close-anchor" && name == "tmp" || fault == "close-parent" && name == "mydocker-executor" || fault == "close-overlay" && name == "rootfs" {
					err = errors.Join(err, errors.New("actual Close response lost"))
				}
				return err
			}}
			err = verifyStorageActorBundleViewWith(context.Background(), rows, 10, scratch, complete, ops)
			if (err == nil) != (fault == "success") {
				t.Fatalf("view fault result differs: %v", err)
			}
			if len(closed) != len(opened) {
				t.Fatal("temporary original leaked")
			}
			for i, file := range opened {
				// Stat exposes internal/poll's closing error on this Go version;
				// Read translates it to the public os.ErrClosed contract.
				if file.Fd() != ^uintptr(0) {
					t.Fatal("original descriptor remains available after Close")
				}
				if _, err := file.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
					t.Fatalf("original close was not consumed: %v", err)
				}
				if names[file] != closed[len(closed)-1-i] {
					t.Fatal("close order changed")
				}
			}
		})
	}
}

// TestStorageActorBundleInventoryRejectsCrossedRows independently changes the
// full target source/options, parent inventory, IDs and duplicate row count.
func TestStorageActorBundleInventoryRejectsCrossedRows(t *testing.T) {
	f := newStorageActorScratchFixture(t)
	scratch, err := prepareStorageActorScratch(context.Background(), 111, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	line := "25 21 0:40 / /tmp/mydocker-executor/rootfs rw,nosuid,nodev - overlay overlay rw,lowerdir=fd/10,upperdir=fd/11,workdir=fd/12"
	complete := snapshot.QuotaNamespaceCompletion{Mount: snapshot.QuotaNamespaceMount{Target: storageActorRootfsTarget, Identity: snapshot.QuotaNamespaceFileIdentity{Device: unix.Mkdev(0, 40), MountID: 25, Magic: unix.OVERLAYFS_SUPER_MAGIC}, MountInfo: line}}
	original := scratch.MountInfo + line + "\n"
	if err := validateStorageActorBundleInventory([]byte(original), scratch, complete); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{strings.Replace(original, "lowerdir=fd/10", "lowerdir=fd/90", 1), strings.Replace(original, "25 21", "26 21", 1), strings.Replace(original, "/ / rw - ext4", "/ / ro - ext4", 1), original + line + "\n", strings.Replace(original, ",nodev - overlay", " - overlay", 1)} {
		if err := validateStorageActorBundleInventory([]byte(raw), scratch, complete); err == nil {
			t.Fatal("changed full inventory passed")
		}
	}
}

// TestStorageActorBundleFailureDiagnostics preserves the real joined cause,
// scopes its stage and prevents a large kernel error from consuming the journal.
func TestStorageActorBundleFailureDiagnostics(t *testing.T) {
	cause := errors.Join(errors.New("view changed"), errors.New("close failed"))
	got := storageActorStageIncident("verify-published-view", cause)
	if got.Step != "verify-published-view" || got.Error != cause.Error() {
		t.Fatalf("bundle diagnostic lost the reported failure: %+v", got)
	}
	long := storageActorStageIncident("build-original-bundle", errors.New(strings.Repeat("x", 9000)))
	if len(long.Error) != 4096 || !strings.HasSuffix(long.Error, "...") {
		t.Fatal("unbounded or unmarked diagnostic")
	}
}
