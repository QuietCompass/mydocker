//go:build mydocker_rootful && linux && amd64

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"mydocker/internal/shim"
)

// TestNativeAnchorCleanupPure refuses executable unmount for every missing
// original-child/reap/FD observation, including a passed flag without the facts.
func TestNativeAnchorCleanupPure(t *testing.T) {
	for _, scenario := range []string{"missing-original", "release", "abort"} {
		base := anchorCaseRecord{Case: scenario, PID1Reaped: true, PIDFDClosed: true, Result: shim.NativeAnchorRecord{Case: scenario, Passed: true, ProcMounted: true, ProcUnmounted: true, OwnedFiles: 8, ClosedFiles: 8, Birth: shim.CommandAnchorBirthEvidence{Closed: true}}}
		if scenario != "missing-original" {
			base.Result.Birth.ForkAttempted, base.Result.Birth.Forked, base.Result.Birth.Reaped = true, true, true
			base.Result.RetirementRefused = true
		}
		if !anchorCaseOriginalsReleased(base) {
			t.Fatal("complete original ownership was refused", scenario)
		}
		for _, mutate := range []func(*anchorCaseRecord){
			func(value *anchorCaseRecord) { value.PID1Reaped = false },
			func(value *anchorCaseRecord) { value.PIDFDClosed = false },
			func(value *anchorCaseRecord) { value.Result.Passed = false },
			func(value *anchorCaseRecord) { value.Result.Case = "foreign" },
			func(value *anchorCaseRecord) { value.Result.ProcUnmounted = false },
			func(value *anchorCaseRecord) { value.Result.Birth.Closed = false },
			func(value *anchorCaseRecord) { value.Result.ClosedFiles-- },
			func(value *anchorCaseRecord) { value.Result.Birth.Reaped = !value.Result.Birth.Reaped },
			func(value *anchorCaseRecord) { value.Result.Birth.ForkAttempted = !value.Result.Birth.ForkAttempted },
		} {
			changed := base
			mutate(&changed)
			if anchorCaseOriginalsReleased(changed) {
				t.Fatal("partial or contradictory closure accepted", scenario)
			}
		}
	}
}

// TestNativeAnchorFeaturesPure proves this caller reuses complete raw capture
// before semantic rejection, rather than dropping unknown kernel observations.
func TestNativeAnchorFeaturesPure(t *testing.T) {
	out := t.TempDir()
	raw := []byte("unknown {pciu&\n}\n")
	record := anchorNativeRecord{SchemaVersion: 1}
	_, err := captureAnchorNativeFeatures(out, &record, func() ([]byte, error) { return raw, nil })
	if err == nil || !record.FeaturesCaptured || record.FeaturesValidated || record.FeaturesSHA256 != hashBytes(raw) || record.Passed {
		t.Fatal("raw evidence mistaken for semantic/native success")
	}
	saved, readErr := os.ReadFile(filepath.Join(out, "kernel-features.raw"))
	if readErr != nil || !bytes.Equal(saved, raw) {
		t.Fatal("original rejected feature bytes lost", readErr)
	}
}

// TestNativeAnchorResourcePure proves the fixture deterministically binds the
// complete existing resource schema, while retaining an unused dummy argv.
func TestNativeAnchorResourcePure(t *testing.T) {
	const uuid = "12345678-1234-1234-1234-123456789abc"
	one, err := anchorFixtureResource(uuid)
	if err != nil {
		t.Fatal(err)
	}
	two, err := anchorFixtureResource(uuid)
	if err != nil || !reflect.DeepEqual(one, two) {
		t.Fatalf("unstable resource: %v", err)
	}
	if one.Validate() != nil || one.Config.Process.Argv[0] != "/this-resource-argv-is-never-executed" {
		t.Fatal("resource contract differs")
	}
	other, err := anchorFixtureResource("12345678-1234-1234-1234-123456789abd")
	if err != nil || other.Config.WrapperEvidence == one.Config.WrapperEvidence || other.Cgroup == one.Cgroup {
		t.Fatal("foreign VM reused resource ownership")
	}
	for _, bad := range []string{"", "not-a-vm", "00000000-0000-0000-0000-000000000000"} {
		if _, err := anchorFixtureResource(bad); err == nil {
			t.Fatal("bad VM accepted")
		}
	}
	for _, args := range [][]string{nil, {"native"}, {"anchor-native"}, {"anchor-native", "--vm-uuid", uuid, "--out", "/unused"}, {"anchor-prepare", "--vm-uuid", uuid, "--out", "/unused", "--enable-native"}} {
		if err := anchorEntry(args); err == nil {
			t.Fatal("partial native authorization accepted")
		}
	}
}

// TestNativeAnchorOutputPure verifies bounded original pipe evidence remains
// race-free even after a timeout leaves an unconfirmed writer; it runs no child.
func TestNativeAnchorOutputPure(t *testing.T) {
	var output anchorOutput
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		for i := 0; i < 100; i++ {
			if _, err := output.Write([]byte("x")); err != nil {
				t.Error(err)
			}
		}
	}()
	go func() {
		defer workers.Done()
		for i := 0; i < 100; i++ {
			_ = output.snapshot()
		}
	}()
	workers.Wait()
	if len(output.snapshot()) != 100 {
		t.Fatal("lost output")
	}
	if n, err := output.Write(make([]byte, 1<<20)); err == nil || n != 0 {
		t.Fatal("oversized output silently truncated")
	}
	if len(output.snapshot()) != 100 {
		t.Fatal("failed oversized write altered original bytes")
	}
}
