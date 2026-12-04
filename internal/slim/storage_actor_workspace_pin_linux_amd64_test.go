//go:build linux && amd64

package slim

import (
	"context"
	"os"
	"strings"
	"testing"

	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/storagepolicy"
)

// TestStorageActorWorkspaceBorrowRejectsChangedLease covers the short-lived
// source handle and the full birth-bound plan using ordinary temporary files.
func TestStorageActorWorkspaceBorrowRejectsChangedLease(t *testing.T) {
	_, _, _, old := workspaceSlimFixture(t)
	birth, stage, _ := storageActorBundleFixture(t)
	b := old.Binding
	b.Source.SchemaVersion, b.Source.QuotaSHA256 = 2, strings.Repeat("b", 64)
	b.Owner, b.ContainerID, b.SandboxID, b.AttemptID = birth.Owner, domain.ContainerID(birth.Owner.Target.ID), birth.SandboxID, birth.AttemptID
	b.Fingerprint = birth.CreateBinding.RequestFingerprint
	birth.WorkspaceIntent = &domain.WorkspaceAttachmentSpec{WorkspaceID: b.WorkspaceID, Mode: b.Mode}
	policy, err := storagepolicy.Resolve(storagepolicy.WorkspaceData, storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128})
	if err != nil {
		t.Fatal(err)
	}
	birth.Limits.WorkspaceStorage = &policy
	birth.Cgroup, err = newCgroupReceipt(birth.Owner, ownership.KindAttemptCgroup, birth.SandboxID, birth.AttemptID, &cgroupv2.EffectiveLimits{})
	if err != nil {
		t.Fatal(err)
	}
	ref := stage.Reference
	ref.BirthSHA256, err = birth.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	plan := providerapi.WorkspacePinPlanRequest{Binding: b, Cgroup: birth.Cgroup.Clone()}
	plan.Init, err = newStorageActorReceipt(ref, ownership.ProviderLinux, ownership.KindInitProcess, "executor-newborn-v1", nil, "original init")
	if err != nil {
		t.Fatal(err)
	}
	plan.MountNamespace, err = newStorageActorReceipt(ref, ownership.ProviderLinux, ownership.KindMountNamespace, "executor-namespace-v1", nil, "original mount namespace")
	if err != nil {
		t.Fatal(err)
	}
	a := &storageActorAttempt{birth: birth, reference: ref, init: plan.Init.Clone(), namespaces: map[ownership.Kind]ownership.Receipt{ownership.KindMountNamespace: plan.MountNamespace.Clone()}}
	if err := workspaceActorOriginal(a, plan); err != nil {
		t.Fatal("original actor fixture", err)
	}
	changedReceipt := plan.Clone()
	changedReceipt.Init.Attributes["component_sha256"] = strings.Repeat("3", 64)
	changedReceipt.Init.EvidenceSHA256, err = storageActorReceiptDigest(changedReceipt.Init)
	if err != nil {
		t.Fatal(err)
	}
	if err := workspaceActorOriginal(a, changedReceipt); err == nil {
		t.Fatal("rechecksummed foreign init authorized a quota loan")
	}
	held, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	scope := &workspaceActorBorrow{attempt: a, plan: plan, data: held}
	ctx := context.WithValue(context.Background(), workspaceActorBorrowKey{}, scope)
	file, err := duplicateWorkspaceActorData(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	first, firstErr := held.Stat()
	second, secondErr := file.Stat()
	closeErr := file.Close()
	if firstErr != nil || secondErr != nil || closeErr != nil || !os.SameFile(first, second) {
		t.Fatal("borrow lost original data", firstErr, secondErr, closeErr)
	}
	changed := b
	changed.Mode = domain.WorkspaceReadOnly
	if _, err := duplicateWorkspaceActorData(ctx, changed); err == nil {
		t.Fatal("foreign lease borrowed data")
	}
	a.birth.AttemptID = "other-attempt"
	if _, err := duplicateWorkspaceActorData(ctx, b); err == nil {
		t.Fatal("changed birth borrowed data")
	}
	a.birth.AttemptID = b.AttemptID
	scope.data = nil
	if _, err := duplicateWorkspaceActorData(ctx, b); err == nil {
		t.Fatal("expired scope borrowed data")
	}
}

// TestStorageActorWorkspacePinRootIsDedicated checks optional source-only
// configuration and rejects overlapping or hidden operator pin roots.
func TestStorageActorWorkspacePinRootIsDedicated(t *testing.T) {
	c := storageActorOperatorFixture()
	c.WorkspaceRoot = c.QuotaRoot + "/workspaces"
	for _, value := range []string{"", "/srv/workspace-pins"} {
		c.WorkspacePinRoot = value
		if err := c.Validate(); err != nil {
			t.Fatal(value, err)
		}
	}
	for _, value := range []string{c.WorkspaceRoot, c.QuotaRoot + "/pins", c.ControllerRoot + "/pins", "/tmp/pins", "relative"} {
		c.WorkspacePinRoot = value
		if err := c.Validate(); err == nil {
			t.Fatal("accepted invalid Workspace pin root", value)
		}
	}
	c.WorkspacePinRoot, c.WorkspaceRoot = "/srv/workspace-pins", ""
	if err := c.Validate(); err == nil {
		t.Fatal("pin root lacks source owner")
	}
}
