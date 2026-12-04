//go:build linux

package filesystem

import (
	"context"
	"strings"
	"testing"

	"mydocker/internal/mount"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
)

// accessSnapshotResolver injects deterministic drift at the structured-source boundary without changing the underlying Get contract.
type accessSnapshotResolver struct {
	*fakeSnapshotter
	modify func(*snapshot.MountSpec)
}

// Mounts alters only the returned source description, modeling a missing or replaced access discriminator before any mount effect.
func (resolver accessSnapshotResolver) Mounts(ctx context.Context, key string) (snapshot.MountSpec, error) {
	spec, err := resolver.fakeSnapshotter.Mounts(ctx, key)
	if err == nil && resolver.modify != nil {
		resolver.modify(&spec)
	}
	return spec, err
}

// acquireV2SnapshotFixture installs an in-memory v2 publication before obtaining its owner receipt from the real provider boundary.
func acquireV2SnapshotFixture(t *testing.T, fixture *providerFixture) ownership.Receipt {
	t.Helper()
	fixture.acquireSnapshot(t)
	key := snapshotKey(fixture.owner)
	fixture.snapshots.mu.Lock()
	value := fixture.snapshots.entries[key]
	value.SchemaVersion = 2
	value.RootAccess = &snapshot.RootAccessProof{Profile: snapshot.RootAccessProfile, Parent: snapshot.DirectoryIdentity{Name: ".", Device: 7, Inode: 10}, Upper: value.UpperIdentity, Work: value.WorkIdentity}
	fixture.snapshots.entries[key] = value
	fixture.snapshots.mu.Unlock()
	return fixture.acquireSnapshot(t)
}

// TestProviderRootAccessBindsSnapshotMountReceiptAndBundle verifies the new authority reaches the real provider conversion and remains part of immutable mount/bundle evidence.
func TestProviderRootAccessBindsSnapshotMountReceiptAndBundle(t *testing.T) {
	fixture := newProviderFixture(t)
	snapshotReceipt := acquireV2SnapshotFixture(t, fixture)
	overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
	record := fixture.mounts.records[targetID(fixture.owner)].Clone()
	if record.SchemaVersion != 2 || record.Spec.RootAccess == nil || record.RootIdentity == nil || record.Spec.RootAccess.Profile != mount.RootAccessProfile || record.Spec.RootAccess.Parent.Inode != 10 || record.Spec.RootAccess.Upper.Inode != 11 || record.Spec.RootAccess.Work.Inode != 12 {
		t.Fatalf("lost source proof: %+v", record)
	}
	bundleReceipt := fixture.acquireBundle(t, snapshotReceipt, overlayReceipt)
	if bundleReceipt.EvidenceSHA256 == "" {
		t.Fatal("bundle lacks mount evidence")
	}
	scope := providerapi.OwnedReceiptRequest{Owner: fixture.owner, Receipt: overlayReceipt}
	observed, detached, err := fixture.provider.inspectOverlayMount(context.Background(), scope)
	if err != nil || observed.Presence != providerapi.PresencePresent || detached == nil {
		t.Fatalf("inspect=%+v %v", observed, err)
	}
	detached.RootIdentity.Inode++
	detached.Spec.RootAccess.Upper.Inode++
	observed, _, err = fixture.provider.inspectOverlayMount(context.Background(), scope)
	if err != nil || observed.Presence != providerapi.PresencePresent {
		t.Fatalf("caller altered stored proof: %+v %v", observed, err)
	}
	fixture.mounts.setInspectHook(func(inspection mount.Inspection) mount.Inspection {
		if inspection.Record != nil {
			inspection.Record.RootIdentity.Inode++
		}
		return inspection
	})
	observed, _, err = fixture.provider.inspectOverlayMount(context.Background(), scope)
	if err != nil || observed.Presence != providerapi.PresenceUnknown {
		t.Fatalf("changed root readback matched old receipt: %+v %v", observed, err)
	}
}

// TestProviderRootAccessSourceDriftFailsBeforeMount prevents omitted, changed or cross-version authority from reaching the mount side effect.
func TestProviderRootAccessSourceDriftFailsBeforeMount(t *testing.T) {
	for name, mutate := range map[string]func(*snapshot.MountSpec){
		"omitted":        func(spec *snapshot.MountSpec) { spec.RootAccess = nil },
		"profile":        func(spec *snapshot.MountSpec) { spec.RootAccess.Profile = "other" },
		"upper identity": func(spec *snapshot.MountSpec) { spec.RootAccess.Upper.Inode++ },
		"path":           func(spec *snapshot.MountSpec) { spec.UpperDir += "-other" },
		"attempt":        func(spec *snapshot.MountSpec) { spec.AttemptID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newProviderFixture(t)
			receipt := acquireV2SnapshotFixture(t, fixture)
			fixture.provider.snapshots = accessSnapshotResolver{fakeSnapshotter: fixture.snapshots, modify: mutate}
			before := len(fixture.log.snapshot())
			_, err := fixture.provider.EnsureOverlayMount(context.Background(), providerapi.OverlayMountRequest{Owner: fixture.owner, AttemptID: fixture.attemptID, Snapshot: receipt})
			if err == nil {
				t.Fatal("accepted changed source authority")
			}
			if strings.Contains(strings.Join(fixture.log.snapshot()[before:], ","), "mount.mount") {
				t.Fatal("source rejected after mount side effect")
			}
		})
	}
	fixture := newProviderFixture(t)
	receipt := acquireV2SnapshotFixture(t, fixture)
	fixture.provider.snapshots = accessSnapshotResolver{fakeSnapshotter: fixture.snapshots, modify: func(*snapshot.MountSpec) {
		fixture.snapshots.mu.Lock()
		defer fixture.snapshots.mu.Unlock()
		key := snapshotKey(fixture.owner)
		value := fixture.snapshots.entries[key]
		value.RootAccess = value.RootAccess.Clone()
		value.RootAccess.Parent.Inode++
		fixture.snapshots.entries[key] = value
	}}
	_, err := fixture.provider.EnsureOverlayMount(context.Background(), providerapi.OverlayMountRequest{Owner: fixture.owner, AttemptID: fixture.attemptID, Snapshot: receipt})
	if err == nil || len(fixture.mounts.records) != 0 {
		t.Fatalf("second Get failed to bind immutable receipt: %v", err)
	}
}
