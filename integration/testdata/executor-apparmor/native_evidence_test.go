//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"mydocker/internal/security"
)

// TestNativeFeatureRejectionRetainsRawAndFailure verifies the early feature
// rejection path using temporary files only, without preflight, policy or probes.
func TestNativeFeatureRejectionRetainsRawAndFailure(t *testing.T) {
	out := filepath.Join(t.TempDir(), "native")
	record := nativeRecord{SchemaVersion: 1}
	finish, err := beginNativeEvidence(out, &record)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("unknown {pciu&\n}\n") // Bounded raw input still lacks required facilities.
	_, failure := captureNativeFeatures(out, &record, func() ([]byte, error) { return raw, nil })
	if failure == nil {
		t.Fatal("missing required features accepted")
	}
	if err := finish(failure); !errors.Is(err, failure) {
		t.Fatal("original rejection lost", err)
	}
	saved, err := os.ReadFile(filepath.Join(out, "kernel-features.raw"))
	if err != nil || !bytes.Equal(saved, raw) {
		t.Fatal("rejected raw feature document missing or changed", err)
	}
	resultRaw, err := os.ReadFile(filepath.Join(out, "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	var result nativeRecord
	if err := json.Unmarshal(resultRaw, &result); err != nil {
		t.Fatal(err)
	}
	if !result.FeaturesCaptured || result.FeaturesValidated || result.FeaturesSHA256 != hashBytes(raw) || result.Error != failure.Error() {
		t.Fatalf("raw capture confused with semantic acceptance: %+v", result)
	}
	if result.Passed || result.ProfilesRemoved || result.FixturePathsRemoved || result.ForeignPeerRemoved || result.Trace.AllReaped {
		t.Fatal("unknown native cleanup upgraded to success")
	}
	for path, mode := range map[string]os.FileMode{out: 0700, filepath.Join(out, "kernel-features.raw"): 0600, filepath.Join(out, "result.json"): 0600} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal("evidence permissions differ", path, err)
		}
	}
}

// TestNativeFeatureObservationErrorsRemainDistinct prevents partial/read errors,
// over-limit input or an existing evidence path from being called a full capture.
func TestNativeFeatureObservationErrorsRemainDistinct(t *testing.T) {
	for _, scenario := range []string{"read", "oversize", "existing"} {
		t.Run(scenario, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "native")
			record := nativeRecord{SchemaVersion: 1}
			finish, err := beginNativeEvidence(out, &record)
			if err != nil {
				t.Fatal(err)
			}
			want := errors.New("feature observation failed")
			raw := security.ExecutorAppArmorFeatureABI()
			var readErr error
			switch scenario {
			case "read":
				readErr = want
			case "oversize":
				raw = bytes.Repeat([]byte{'x'}, 64<<10+1)
			case "existing":
				if err := os.WriteFile(filepath.Join(out, "kernel-features.raw"), []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, failure := captureNativeFeatures(out, &record, func() ([]byte, error) { return raw, readErr })
			if failure == nil || record.FeaturesCaptured || record.FeaturesValidated {
				t.Fatal("failed observation incorrectly accepted", failure)
			}
			if err := finish(failure); !errors.Is(err, failure) {
				t.Fatal("failure not preserved", err)
			}
			if scenario == "read" && !errors.Is(failure, want) {
				t.Fatal("read error lost", failure)
			}
			if scenario == "existing" {
				unchanged, err := os.ReadFile(filepath.Join(out, "kernel-features.raw"))
				if err != nil || string(unchanged) != "original" {
					t.Fatal("previous evidence overwritten", err)
				}
			}
		})
	}
}

// TestNativeFeatureCaptureDoesNotImplyNativePass keeps successful feature parsing
// separate from the absent process, profile and resource teardown observations.
func TestNativeFeatureCaptureDoesNotImplyNativePass(t *testing.T) {
	out := filepath.Join(t.TempDir(), "native")
	record := nativeRecord{SchemaVersion: 1}
	finish, err := beginNativeEvidence(out, &record)
	if err != nil {
		t.Fatal(err)
	}
	raw := security.ExecutorAppArmorFeatureABI()
	actual, err := captureNativeFeatures(out, &record, func() ([]byte, error) { return raw, nil })
	if err != nil || !bytes.Equal(actual, raw) || !record.FeaturesCaptured || !record.FeaturesValidated {
		t.Fatal("complete observation was not retained", err)
	}
	if err := finish(nil); err != nil {
		t.Fatal(err)
	}
	if record.Passed {
		t.Fatal("feature parsing alone passed native acceptance")
	}
}

// TestNativeSuccessRequiresPrivateMountClosure keeps prior process/profile facts
// from hiding a new mount or namespace FD cleanup failure.
func TestNativeSuccessRequiresPrivateMountClosure(t *testing.T) {
	for _, missing := range []string{"namespace", "private", "baseline", "sealed", "unmounted", "directory", "fd", "none"} {
		t.Run(missing, func(t *testing.T) {
			record := nativeRecord{ProfilesRemoved: true, FixturePathsRemoved: true, ForeignPeerRemoved: true}
			record.Trace.AllReaped = true
			record.PrivateNamespace.Closed = true
			record.PrivateNamespace.PrivateVerified = true
			record.PrivateNamespace.BaselineRestored = true
			record.ExecLeaf = execLeafRecord{Sealed: true, Unmounted: true, DirectoryRemoved: true, HandlesClosed: true}
			switch missing {
			case "namespace":
				record.PrivateNamespace.Closed = false
			case "private":
				record.PrivateNamespace.PrivateVerified = false
			case "baseline":
				record.PrivateNamespace.BaselineRestored = false
			case "sealed":
				record.ExecLeaf.Sealed = false
			case "unmounted":
				record.ExecLeaf.Unmounted = false
			case "directory":
				record.ExecLeaf.DirectoryRemoved = false
			case "fd":
				record.ExecLeaf.HandlesClosed = false
			}
			finish, err := beginNativeEvidence(filepath.Join(t.TempDir(), "result"), &record)
			if err != nil {
				t.Fatal(err)
			}
			if err = finish(nil); err != nil {
				t.Fatal(err)
			}
			if record.Passed != (missing == "none") {
				t.Fatal("mount cleanup requirement differs", missing)
			}
		})
	}
}
