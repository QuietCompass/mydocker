//go:build linux && amd64

package snapshot

import (
	"context"
	"reflect"
	"testing"

	"mydocker/internal/storagequota"
)

// TestPrivateQuotaSchemaAdmissionCannotAuthorizeAnotherProtocol keeps the
// original reservation constant while changing only protocol admission. A
// quota-bearing future schema must never acquire private cancellation rights.
func TestPrivateQuotaSchemaAdmissionCannotAuthorizeAnotherProtocol(t *testing.T) {
	f := newQuotaCreatorFixture(t)
	if _, err := f.snapshotter.PrepareQuota(context.Background(), f.request); err != nil {
		t.Fatal(err)
	}
	original, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil || !quotaRequestMatches(original, f.request) {
		t.Fatalf("original private quota control was not admitted: %v", err)
	}
	before := recoveryTree(t, f.snapshotter.intentRoot)
	for _, scenario := range []string{"nil", "unversioned", "legacy", "future", "profile", "no-reservation", "no-control"} {
		t.Run(scenario, func(t *testing.T) {
			copy := *original
			control := &copy
			switch scenario {
			case "nil":
				control = nil
			case "unversioned":
				control.Intent.SchemaVersion = 0
			case "legacy":
				control.Intent.SchemaVersion = 1
			case "future":
				control.Intent.SchemaVersion = 3
			case "profile":
				control.Intent.Profile = "published-quota-fixture"
			case "no-reservation":
				control.Intent.Quota = nil
			case "no-control":
				control.Quota = nil
			}
			if quotaRequestMatches(control, f.request) {
				t.Fatal("another protocol inherited private preparation/cancellation admission")
			}
			observations := 0
			f.manager.observe = func(string) { observations++ }
			if err := f.snapshotter.validateQuotaCreationWithObserver(context.Background(), control, f.manager); err == nil {
				t.Fatal("private discovery accepted another protocol")
			}
			if err := f.snapshotter.validateQuotaCleanupWithObserver(context.Background(), control, f.manager); err == nil {
				t.Fatal("private cleanup accepted another protocol")
			}
			if _, err := quotaOriginalCleanupGraph(control, storagequota.AllocationDirectoriesPrepared, storagequota.DirectoryBinding{}); err == nil {
				t.Fatal("another protocol derived a private cleanup graph")
			}
			if _, err := newQuotaRemovedRecord(control); err == nil {
				t.Fatal("another protocol derived private reference-release evidence")
			}
			if observations != 0 || !reflect.DeepEqual(before, recoveryTree(t, f.snapshotter.intentRoot)) {
				t.Fatal("rejected protocol caused observation or control mutation")
			}
		})
	}
}
