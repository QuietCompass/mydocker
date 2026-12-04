//go:build linux

package mount

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
)

// testQuotaVerifier injects only kernel/allocator readback; mount control files,
// source identity checking, mutexes and strict decoding remain production code.
type testQuotaVerifier struct {
	calls  int
	err    error
	record func() error
}

// VerifyQuotaMount counts action-time verification without privileged syscalls.
func (verifier *testQuotaVerifier) VerifyQuotaMount(context.Context, OverlaySpec) error {
	verifier.calls++
	return verifier.err
}

// RecordQuotaMountExposure models only the Snapshot side of the pre-syscall
// transition; its real durable implementation is covered by Snapshot tests.
func (verifier *testQuotaVerifier) RecordQuotaMountExposure(context.Context, OverlaySpec) error {
	if verifier.record != nil {
		return verifier.record()
	}
	return verifier.err
}

// TestQuotaMountExposurePrecedesKernelEffect proves the effectful recorder runs
// under the real manager mutex before any mount syscall; persistence failure or
// cancellation grants no mount, and the legacy v3 profile cannot be acquired.
func TestQuotaMountExposurePrecedesKernelEffect(t *testing.T) {
	for _, fault := range []string{"success", "persistence", "cancel", "legacy"} {
		t.Run(fault, func(t *testing.T) {
			host := &rootAccessFakeHost{fakeHost: newFakeHost()}
			manager, _ := testManager(t, host)
			verifier := &testQuotaVerifier{}
			manager.quota = verifier
			spec, owner := quotaMountFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			verifier.record = func() error {
				calls++
				if len(host.mountCalls) != 0 {
					t.Fatal("exposure recorded after kernel effect")
				}
				if manager.mutex.TryLock() {
					manager.mutex.Unlock()
					t.Fatal("exposure lacked manager freeze")
				}
				if fault == "persistence" {
					return errors.New("durability failed")
				}
				if fault == "cancel" {
					cancel()
				}
				return nil
			}
			if fault == "legacy" {
				spec.Quota.SchemaVersion, spec.Quota.ExposureOriginSHA256, spec.Quota.Checksum = 3, "", ""
				raw, err := json.Marshal(spec.Quota)
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(raw)
				spec.Quota.Checksum = hex.EncodeToString(sum[:])
			}
			_, err := manager.MountRootfs(ctx, owner, "exposure-target", spec)
			if fault == "success" {
				if err != nil || calls != 1 || len(host.mountCalls) != 1 {
					t.Fatalf("missing ordered mount: %v", err)
				}
			} else if err == nil || len(host.mountCalls) != 0 || fault == "legacy" && calls != 0 {
				t.Fatalf("failed exposure acquired mount: %v", err)
			}
		})
	}
}

// quotaMountFixture binds actual temporary-directory inode identities into a
// synthetic original publication; it is not native ext4 enforcement evidence.
func quotaMountFixture(t *testing.T) (OverlaySpec, ownership.OwnerKey) {
	t.Helper()
	spec := rootAccessSpecFixture(t)
	owner, err := ownership.NewOwnerKey("quota-mount-create", operation.Target{Kind: operation.TargetContainer, ID: "quota-container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := storagequota.Resolve(storagequota.AttemptUpperWork, storagequota.Limits{AllocatedBytes: storagequota.MinAllocatedBytes, Inodes: storagequota.MinInodes})
	if err != nil {
		t.Fatal(err)
	}
	reservation := storagequota.Reservation{SchemaVersion: 3, Config: storagequota.ManagerConfig{ManagerID: strings.Repeat("a", 64), FirstProjectID: 100, LastProjectID: 101}, Root: storagequota.FilesystemRootIdentity{FilesystemUUID: strings.Repeat("b", 32), Inode: 2}, ProjectID: 100, Intent: storagequota.AllocationIntent{OperationID: owner.OperationID, Target: owner.Target, Generation: 1, OwnerToken: owner.Token, RequestFingerprint: operation.RequestFingerprint{Version: 1, SHA256: strings.Repeat("c", 64)}, SandboxID: "quota-sandbox", AttemptID: "quota-attempt", Policy: policy}}
	identity, err := quotaHostIdentity()
	if err != nil {
		t.Fatal(err)
	}
	reservation.Epoch.BootID, reservation.Epoch.Device, reservation.Epoch.MountID, reservation.Epoch.UniqueMountID = identity.BootID, spec.RootAccess.Parent.Device, 100, 200
	binding := storagequota.DirectoryBinding{SchemaVersion: 1, ParentOwnerSHA256: strings.Repeat("f", 64), FreshJournalSHA256: strings.Repeat("e", 64), Parent: storagequota.DirectoryIdentity{Inode: spec.RootAccess.Parent.Inode}, Leaves: [2]storagequota.FreshDirectory{{Identity: storagequota.DirectoryIdentity{Inode: spec.RootAccess.Upper.Inode}}, {Identity: storagequota.DirectoryIdentity{Inode: spec.RootAccess.Work.Inode}}}}
	spec.Quota = &snapshot.QuotaPublicationOriginal{SchemaVersion: 4, ExposureOriginSHA256: strings.Repeat("a", 64), IntentChecksum: strings.Repeat("f", 64), Authority: storagequota.DirectoryAuthority{SchemaVersion: 1, Reservation: reservation, Binding: binding}, RootAccess: snapshot.RootAccessProof{Profile: snapshot.RootAccessProfile, Parent: snapshot.DirectoryIdentity{Name: ".", Device: spec.RootAccess.Parent.Device, Inode: spec.RootAccess.Parent.Inode}, Upper: snapshot.DirectoryIdentity{Name: "upper", Device: spec.RootAccess.Upper.Device, Inode: spec.RootAccess.Upper.Inode}, Work: snapshot.DirectoryIdentity{Name: "work", Device: spec.RootAccess.Work.Device, Inode: spec.RootAccess.Work.Inode}}}
	payload, err := json.Marshal(spec.Quota)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	spec.Quota.Checksum = hex.EncodeToString(sum[:])
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	return spec, owner
}

// TestQuotaMountReplayDriftAndNormalCleanup checks publication-bound v4
// evidence across reopening and refuses missing live readback. Normal host
// unmount retains exposure originals and never grants global reference absence.
func TestQuotaMountReplayDriftAndNormalCleanup(t *testing.T) {
	host := &rootAccessFakeHost{fakeHost: newFakeHost()}
	manager, root := testManager(t, host)
	verifier := &testQuotaVerifier{}
	manager.quota = verifier
	spec, owner := quotaMountFixture(t)
	record, err := manager.MountRootfs(context.Background(), owner, "quota-target", spec)
	if err != nil || record.SchemaVersion != 4 || verifier.calls < 3 {
		t.Fatalf("quota mount: %+v %v readbacks=%d", record, err, verifier.calls)
	}
	original, err := os.ReadFile(filepath.Join(root, "intents", "quota-target.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	manager, err = NewManagerWithHostOpsAndQuota(root, host, verifier)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	replay, err := manager.MountRootfs(context.Background(), owner, "quota-target", spec)
	if err != nil || !replay.Reused || replay.EvidenceSHA256 != record.EvidenceSHA256 || len(host.mountCalls) != 1 {
		t.Fatalf("quota replay: %+v %v", replay, err)
	}
	after, err := os.ReadFile(filepath.Join(root, "intents", "quota-target.json"))
	if err != nil || string(original) != string(after) {
		t.Fatal("replay changed original intent", err)
	}
	if lease, err := manager.AcquireQuotaAbsence(context.Background(), owner, "quota-target", spec.Quota.Authority.Reservation.Epoch.BootID); err == nil || lease != nil {
		t.Fatal("mounted target granted absence")
	}
	verifier.err = errors.New("original quota readback lost")
	if _, err := manager.UnmountAll(context.Background(), owner); err == nil || len(host.unmountCalls) != 0 {
		t.Fatal("unverified quota mount was unmounted")
	}
	verifier.err = nil
	if _, err := manager.UnmountAll(context.Background(), owner); err != nil {
		t.Fatal(err)
	}
	if len(host.unmountCalls) != 1 || host.unmountCalls[0].flags != 0 {
		t.Fatal("cleanup used non-normal unmount")
	}
	if _, err := os.Stat(filepath.Join(root, "intents", "quota-target.json")); err != nil {
		t.Fatal("normal unmount discarded exposure original", err)
	}
	if lease, err := manager.AcquireQuotaAbsence(context.Background(), owner, "quota-target", spec.Quota.Authority.Reservation.Epoch.BootID); err == nil || lease != nil {
		t.Fatal("host unmount authorized quota retirement")
	}
	if _, err := manager.MountRootfs(context.Background(), owner, "quota-target", spec); err == nil || len(host.mountCalls) != 1 {
		t.Fatal("retained exposure was remounted")
	}
	lease, err := manager.AcquireQuotaAbsence(context.Background(), testOwner(t, "never-exposed"), "never-exposed", spec.Quota.Authority.Reservation.Epoch.BootID)
	if err != nil {
		t.Fatal(err)
	}
	if manager.mutex.TryLock() {
		manager.mutex.Unlock()
		t.Fatal("absence did not hold acquisition mutex")
	}
	if _, err := lease.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := lease.Verify(context.Background()); err == nil {
		t.Fatal("closed absence lease granted evidence")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if !manager.mutex.TryLock() {
		t.Fatal("close retained acquisition mutex")
	}
	manager.mutex.Unlock()
}

// TestQuotaMountRejectsUnboundAuthority prevents checksum, owner, publication,
// root identity and verifier failures before any host mount effect.
func TestQuotaMountRejectsUnboundAuthority(t *testing.T) {
	for _, fault := range []string{"no_verifier", "typed_nil_verifier", "readback", "checksum", "root_identity", "owner", "boot"} {
		t.Run(fault, func(t *testing.T) {
			host := &rootAccessFakeHost{fakeHost: newFakeHost()}
			manager, _ := testManager(t, host)
			verifier := &testQuotaVerifier{}
			manager.quota = verifier
			spec, owner := quotaMountFixture(t)
			switch fault {
			case "no_verifier":
				manager.quota = nil
			case "typed_nil_verifier":
				manager.quota = (*testQuotaVerifier)(nil)
			case "readback":
				verifier.err = errors.New("quota readback rejected")
			case "checksum":
				spec.Quota.Checksum = strings.Repeat("1", 64)
			case "root_identity":
				spec.RootAccess.Upper.Inode++
			case "owner":
				owner = testOwner(t, "foreign-quota")
			case "boot":
				spec.Quota.Authority.Reservation.Epoch.BootID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
			}
			if _, err := manager.MountRootfs(context.Background(), owner, "quota-target", spec); err == nil || len(host.mountCalls) != 0 {
				t.Fatal("unbound authority reached mount", err)
			}
		})
	}
}

// TestQuotaAbsenceRejectsCancelledOrWrongBoot keeps absence tied to one current
// host namespace and clears its freeze after every failed acquisition.
func TestQuotaAbsenceRejectsCancelledOrWrongBoot(t *testing.T) {
	manager, _ := testManager(t, newFakeHost())
	manager.quota = &testQuotaVerifier{}
	owner := testOwner(t, "quota-absent")
	identity, err := quotaHostIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, item := range []struct {
		ctx  context.Context
		boot string
	}{{ctx, identity.BootID}, {context.Background(), "ffffffff-ffff-ffff-ffff-ffffffffffff"}} {
		if lease, err := manager.AcquireQuotaAbsence(item.ctx, owner, "target", item.boot); err == nil || lease != nil {
			t.Fatal("invalid absence acquired")
		}
		if !manager.mutex.TryLock() {
			t.Fatal("failed absence leaked lock")
		}
		manager.mutex.Unlock()
	}
}
