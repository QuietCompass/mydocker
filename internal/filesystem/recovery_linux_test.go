//go:build linux

package filesystem

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"mydocker/internal/bundle"
	"mydocker/internal/mount"
)

// TestFilesystemDiscoveryBlocksAllCleanup checks each actual Provider gate
// using mutation-counting dependencies, including a bad final component after
// otherwise valid snapshot and mount discovery.
func TestFilesystemDiscoveryBlocksAllCleanup(t *testing.T) {
	for _, problem := range []string{"snapshot", "mount", "mount-invalid", "bundle"} {
		t.Run(problem, func(t *testing.T) {
			fixture := newProviderFixture(t)
			snapshotReceipt := fixture.acquireSnapshot(t)
			overlayReceipt := fixture.acquireOverlay(t, snapshotReceipt)
			fixture.acquireBundle(t, snapshotReceipt, overlayReceipt)
			switch problem {
			case "snapshot":
				fixture.snapshots.discoverErr = errors.New("unowned snapshot entry")
			case "mount":
				fixture.mounts.recoverOnly = []mount.Inspection{{Status: mount.StatusUnknown, Detail: "unknown child"}}
			case "mount-invalid":
				fixture.mounts.recoverOnly = []mount.Inspection{{Status: "invented"}}
			case "bundle":
				fixture.bundles.recoverOnly = &bundle.RecoveryReport{PreservedStaging: 1}
			}
			for _, operation := range []func(context.Context) (RecoveryReport, error){fixture.provider.Discover, fixture.provider.Recover} {
				start := len(fixture.log.snapshot())
				report, err := operation(context.Background())
				if err == nil || report.Snapshot.RemovedStaging != 0 || report.Bundle.RemovedStaging != 0 {
					t.Fatalf("unknown graph accepted: %+v %v", report, err)
				}
				for _, call := range fixture.log.snapshot()[start:] {
					if call != "snapshot.discover" && call != "mount.recover" && call != "bundle.discover" {
						t.Fatalf("effect during unknown discovery: %s", call)
					}
				}
			}
		})
	}
}

// TestFilesystemDiscoveryPreservesOwnedBusyAndAbsentMounts confirms startup
// discovery observes retaining mounts without interpreting them as a request to
// clean up; only unknown evidence should stop the recovery gate.
func TestFilesystemDiscoveryPreservesOwnedBusyAndAbsentMounts(t *testing.T) {
	for _, status := range []mount.Status{mount.StatusAbsent, mount.StatusMountedOwned, mount.StatusBusy} {
		t.Run(string(status), func(t *testing.T) {
			fixture := newProviderFixture(t)
			fixture.mounts.recoverOnly = []mount.Inspection{{Status: status}}
			start := len(fixture.log.snapshot())
			report, err := fixture.provider.Discover(context.Background())
			if err != nil || len(report.Mounts) != 1 || report.Mounts[0].Status != status {
				t.Fatalf("valid mount: %+v %v", report, err)
			}
			if got := fixture.log.snapshot()[start:]; !reflect.DeepEqual(got, []string{"snapshot.discover", "mount.recover", "bundle.discover"}) {
				t.Fatalf("unexpected actions: %v", got)
			}
		})
	}
}

// TestFilesystemDiscoveryRejectsNilAndCanceledInputs proves a typed nil
// provider and canceled contexts cannot be mistaken for successful discovery.
func TestFilesystemDiscoveryRejectsNilAndCanceledInputs(t *testing.T) {
	var missing *Provider
	if err := missing.DiscoverFilesystem(context.Background()); err == nil {
		t.Fatal("typed nil provider accepted")
	}
	fixture := newProviderFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := len(fixture.log.snapshot())
	if err := fixture.provider.DiscoverFilesystem(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
	if _, err := fixture.provider.Discover(nil); err == nil {
		t.Fatal("nil context accepted")
	}
	if len(fixture.log.snapshot()) != start {
		t.Fatal("invalid call reached a dependency")
	}
}
