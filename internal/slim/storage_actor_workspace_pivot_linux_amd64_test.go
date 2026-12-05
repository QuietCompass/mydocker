//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/workspace"
)

// TestActorWorkspaceSurvivesReversePivot verifies that the original mount row
// keeps every source and kernel field across the fixed public path relocation.
func TestActorWorkspaceSurvivesReversePivot(t *testing.T) {
	row := "29 20 8:1 /original/data /workspace rw,nodev,nosuid - ext4 /dev/vda1 rw"
	projection := shim.ExecutorWorkspaceProjection{SourceRoot: "/original/data", Tree: ownership.IOObjectIdentity{Device: unix.Mkdev(8, 1), Inode: 551, MountID: 29, UniqueMountID: 304, Mode: 0040700}}
	seal := &storageActorWorkspaceSeal{Projection: projection, Row: row}
	restored := storageActorPivotRows{}
	if err := addStorageActorWorkspaceRow(restored, seal, 20, true); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(restored[29], " "); got != strings.Replace(row, " /workspace ", " "+storageActorRootfsTarget+"/workspace ", 1) {
		t.Fatal("reverse pivot changed source or mount identity", got)
	}
	if err := addStorageActorWorkspaceRow(restored, seal, 20, true); err == nil {
		t.Fatal("duplicated Workspace identity")
	}
	if err := addStorageActorWorkspaceRow(storageActorPivotRows{}, seal, 21, false); err == nil {
		t.Fatal("Workspace accepted another overlay parent")
	}
}

// TestActorOverlayUnmountAfterWorkspace checks the two different complete mount
// tables at reverse pivot and after the original Workspace has been unpinned.
func TestActorOverlayUnmountAfterWorkspace(t *testing.T) {
	base := "20 1 0:42 / /tmp/mydocker-executor/rootfs rw - overlay overlay rw\n"
	row := "29 20 8:1 /original/data /workspace rw,nodev,nosuid - ext4 /dev/vda1 rw"
	projected := strings.Replace(row, " /workspace ", " "+storageActorRootfsTarget+"/workspace ", 1)
	a := &storageActorAttempt{retirement: &storageActorRetirement{}, workspaceSeal: &storageActorWorkspaceSeal{Row: row, Projection: shim.ExecutorWorkspaceProjection{SourceRoot: "/original/data", Tree: ownership.IOObjectIdentity{Device: unix.Mkdev(8, 1), Inode: 551, MountID: 29, UniqueMountID: 304, Mode: 0040700}}}}
	p := &a.retirement.pivot
	p.BeforeMountInfo = base
	p.RestoredMountInfo = base + projected + "\n"
	p.Overlay.MountID = 20
	if err := a.verifyOverlayUnmountInventory([]byte(base)); err == nil {
		t.Fatal("missing original lease retirement")
	}
	a.workspacePinAbsent = &ownership.WorkspacePinAbsenceProof{}
	if err := a.verifyOverlayUnmountInventory([]byte(base)); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{p.RestoredMountInfo, strings.Replace(base, "0:42", "0:43", 1)} {
		if err := a.verifyOverlayUnmountInventory([]byte(wrong)); err == nil {
			t.Fatal("unexpected live mount inventory")
		}
	}
	p.RestoredMountInfo = base
	if err := a.verifyOverlayUnmountInventory([]byte(base)); err == nil {
		t.Fatal("missing original reverse-pivot Workspace")
	}
}

// TestUnsealedWorkspaceRollbackNeedsOriginals requires a returned holder for
// a pin and equal complete mount tables if PID1 never sealed a Workspace row.
func TestUnsealedWorkspaceRollbackNeedsOriginals(t *testing.T) {
	base := "20 1 0:42 / /tmp/mydocker-executor/rootfs rw - overlay overlay rw\n"
	a := &storageActorAttempt{retirement: &storageActorRetirement{}}
	p := &a.retirement.pivot
	p.BeforeMountInfo, p.RestoredMountInfo, p.Overlay.MountID = base, base, 20
	if err := a.verifyWorkspaceReturn(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.verifyOverlayUnmountInventory([]byte(base)); err != nil {
		t.Fatal(err)
	}
	a.workspacePinAbsent = &ownership.WorkspacePinAbsenceProof{}
	if err := a.verifyWorkspaceReturn(context.Background()); err == nil {
		t.Fatal("pin receipt without the issuing data holder")
	}
	row := "29 20 8:1 /owned /tmp/mydocker-executor/rootfs/workspace rw - ext4 /dev/vda1 rw\n"
	p.RestoredMountInfo += row
	if err := a.verifyOverlayUnmountInventory([]byte(base)); err == nil {
		t.Fatal("unsealed row survived reverse pivot")
	}
}

// sealedWorkspaceReturnFixture builds the actor and source sides of one returned
// lease from the ordinary Workspace plan without borrowing a kernel namespace.
func sealedWorkspaceReturnFixture(t *testing.T) (*storageActorAttempt, workspace.QuotaWorkspaceReturn) {
	t.Helper()
	_, _, _, plan := workspaceSlimFixture(t)
	digest := func(value any) string {
		sum, err := ownership.EvidenceDigest(value)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	b := plan.Binding
	binding := digest(b)
	host := ownership.WorkspaceNamespaceIdentity{Device: 2, Inode: 11}
	target := ownership.WorkspaceNamespaceIdentity{Device: 2, Inode: 102}
	pin := provider.WorkspacePinRequest{Plan: plan, Intent: ownership.WorkspacePinIntent{
		SchemaVersion: 1, Owner: b.Owner, AttemptID: b.AttemptID, BindingSHA256: binding,
		BootID: "12345678-1234-4321-9876-000000000001", HostMountNamespace: host, TargetMountNamespace: target,
		PinKey: "workspace-pin-" + binding, PinRoot: ownership.WorkspacePathIdentity{Device: 7, Inode: 4, MountID: 12},
		InitReceiptSHA256: digest(plan.Init), MountNamespaceReceiptSHA256: digest(plan.MountNamespace),
	}}
	pinHash := digest(pin.Intent)
	pinReceipt := ownership.Receipt{SchemaVersion: ownership.SchemaVersion, Owner: b.Owner,
		Kind: ownership.KindWorkspaceNamespacePin, Provider: ownership.ProviderLinux, LocalID: pin.Intent.PinKey,
		EvidenceSHA256: strings.Repeat("e", 64), Attributes: map[string]string{
			"workspace_binding_sha256": binding, "workspace_id": string(b.WorkspaceID),
			"workspace_generation": strconv.FormatUint(uint64(b.WorkspaceGeneration), 10), "mode": string(b.Mode),
			"target": b.Target, "attempt_id": string(b.AttemptID), "pin_intent_sha256": pinHash,
		}}
	mount := provider.WorkspaceMountObservationRequest{Pin: pin, PinReceipt: pinReceipt, Intent: ownership.WorkspaceMountIntent{
		SchemaVersion: 1, BindingSHA256: binding, Mode: b.Mode, Target: b.Target,
		SourceSHA256: digest(b.Source), PinIntentSHA256: pinHash, PinReceiptSHA256: digest(pinReceipt),
		RootfsReceiptSHA256: strings.Repeat("d", 64), Root: ownership.WorkspacePathIdentity{Device: 4, Inode: 10, MountID: 8},
		TargetDirectory: ownership.WorkspacePathIdentity{Device: 4, Inode: 32, MountID: 8},
	}}
	mountReceipt := pinReceipt.Clone()
	mountReceipt.Kind = ownership.KindWorkspaceMount
	mountReceipt.Attributes["mount_intent_sha256"] = digest(mount.Intent)
	original := workspace.QuotaWorkspaceReturn{Intent: ownership.WorkspaceAttachmentCleanupIntent{
		SchemaVersion: 1, BindingSHA256: binding, Owner: b.Owner, AttemptID: b.AttemptID, OperationID: "delete-one",
		StartRevision: 4, PinIntentSHA256: pinHash, MountIntentSHA256: digest(mount.Intent),
	}}
	original.Mount = ownership.WorkspaceMountAbsenceProof{
		SchemaVersion: 1, CleanupIntentSHA256: digest(original.Intent), Method: ownership.WorkspaceMountNamespaceReadback,
		ObservationBootID: pin.Intent.BootID, HostMountNamespace: host, TargetMountNamespace: target, SourceSHA256: digest(b.Source),
		SourceVerified: true, MountTableComplete: true, TargetAbsent: true, SourceMountsAbsent: true, EvidenceSHA256: strings.Repeat("b", 64),
	}
	original.Pin = ownership.WorkspacePinAbsenceProof{
		SchemaVersion: 1, CleanupIntentSHA256: digest(original.Intent), MountAbsenceSHA256: digest(original.Mount),
		Method: ownership.WorkspacePinInventoryReadback, ObservationBootID: pin.Intent.BootID,
		HostMountNamespace: host, PinKey: pin.Intent.PinKey, PinRoot: pin.Intent.PinRoot, SourceSHA256: digest(b.Source),
		SourceVerified: true, InventoryComplete: true, PinMountAbsent: true, TargetEntryAbsent: true, HelpersClosed: true, ReferencesClosed: true,
		EvidenceSHA256: strings.Repeat("c", 64),
	}
	absent := original.Pin
	a := &storageActorAttempt{workspacePin: &pin, workspaceMount: &mount, workspacePinReceipt: &pinReceipt,
		workspaceMountReceipt: &mountReceipt, workspaceSeal: &storageActorWorkspaceSeal{Projection: shim.ExecutorWorkspaceProjection{BindingSHA256: binding}},
		workspacePinAbsent: &absent, retirement: &storageActorRetirement{}}
	a.retirement.cleanup.OperationID = original.Intent.OperationID
	return a, original
}

// TestSealedWorkspaceReturnBeforeOverlay distinguishes prior proof from a freshly
// registered holder and binds its return to this cleanup, sealed mount and pin.
func TestSealedWorkspaceReturnBeforeOverlay(t *testing.T) {
	a, original := sealedWorkspaceReturnFixture(t)
	if err := a.matchWorkspaceReturn(original); err != nil {
		t.Fatal(err)
	}
	if err := a.verifyWorkspaceReturn(context.Background()); err == nil {
		t.Fatal("cached pin proof substituted for the missing holder")
	}
	a.workspaceData = &workspace.QuotaWorkspaceData{}
	if err := a.verifyWorkspaceReturn(context.Background()); !errors.Is(err, workspace.ErrConflict) {
		t.Fatalf("unregistered holder returned %v", err)
	}

	for _, test := range []struct {
		name   string
		change func(*workspace.QuotaWorkspaceReturn)
	}{
		{"other delete", func(r *workspace.QuotaWorkspaceReturn) { r.Intent.OperationID = "other-delete" }},
		{"other pin intent", func(r *workspace.QuotaWorkspaceReturn) { r.Intent.PinIntentSHA256 = strings.Repeat("1", 64) }},
		{"other mount intent", func(r *workspace.QuotaWorkspaceReturn) { r.Intent.MountIntentSHA256 = strings.Repeat("2", 64) }},
		{"missing mount observation", func(r *workspace.QuotaWorkspaceReturn) { r.Mount.Method = ownership.WorkspaceMountNeverAuthorized }},
		{"other pin return", func(r *workspace.QuotaWorkspaceReturn) { r.Pin.EvidenceSHA256 = strings.Repeat("3", 64) }},
	} {
		changed := original
		test.change(&changed)
		if err := a.matchWorkspaceReturn(changed); err == nil {
			t.Errorf("accepted %s", test.name)
		}
	}
	a.workspaceMountReceipt = nil
	if err := a.matchWorkspaceReturn(original); err == nil {
		t.Fatal("sealed mount with missing receipt")
	}
	a.workspaceSeal, a.workspaceMount = nil, nil
	if err := a.matchWorkspaceReturn(original); err != nil {
		t.Fatalf("unsealed but authorized mount: %v", err)
	}
}
