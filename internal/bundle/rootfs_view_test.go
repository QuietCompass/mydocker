//go:build linux

package bundle

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/rootfsview"
)

// privateViewBundleInput adds explicit view intent to the existing restricted
// image fixture without changing its security profile or namespace identities.
func privateViewBundleInput(input Input) Input {
	input = restrictedBundleInput(input)
	input.RootfsView = &domain.AttemptRootfsViewSpec{Profile: rootfsview.ProfilePrivateDevptsV1}
	return input
}

// TestPrivateViewBundleReplayRecoveryAndRemoval verifies the plan remains
// independent of caller mutations, persists across reopen, and rejects a replay
// that removes the original mount intent before exact-owner cleanup.
func TestPrivateViewBundleReplayRecoveryAndRemoval(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	input = privateViewBundleInput(input)
	result, err := builder.Build(context.Background(), input)
	if err != nil || result.Reused {
		t.Fatalf("build private view: %+v, %v", result, err)
	}
	value := result.Bundle
	if value.SchemaVersion != RootfsViewSchemaVersion || value.EffectiveRootfsView == nil || value.RootfsView == nil {
		t.Fatalf("missing v3 view: %+v", value)
	}
	digest, err := value.EffectiveRootfsView.EvidenceDigest()
	if err != nil || digest != value.RootfsViewSHA256 || len(digest) != 64 {
		t.Fatalf("view binding: %q, %v", digest, err)
	}
	securityDigest := value.SecurityPolicySHA256
	value.RootfsView.Profile = "changed"
	value.EffectiveRootfsView.PTYLimit = 1
	if input.RootfsView.Profile != rootfsview.ProfilePrivateDevptsV1 {
		t.Fatal("bundle aliases caller view")
	}
	if err := builder.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewBuilder(builder.root)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if report, err := reopened.Recover(context.Background()); err != nil || report.ValidatedBundles != 1 {
		t.Fatalf("recover private view: %+v, %v", report, err)
	}
	replay, err := reopened.Build(context.Background(), input)
	if err != nil || !replay.Reused || replay.Bundle.EffectiveRootfsView.PTYLimit != 32 || replay.Bundle.SecurityPolicySHA256 != securityDigest {
		t.Fatalf("replay private view: %+v, %v", replay, err)
	}
	changed := input
	changed.RootfsView = nil
	if _, err := reopened.Build(context.Background(), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("view removal replay: %v", err)
	}
	for repeat := 0; repeat < 2; repeat++ {
		if err := reopened.Remove(context.Background(), input.AttemptID, RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: replay.Bundle.ChecksumSHA256}); err != nil {
			t.Fatalf("view cleanup %d: %v", repeat, err)
		}
	}
}

// TestPrivateViewBundleRejectsResignedDrift proves a valid outer checksum
// cannot authorize changed effective mounts, a missing policy or schema downgrade.
func TestPrivateViewBundleRejectsResignedDrift(t *testing.T) {
	_, input := newTestBuilderAndInput(t)
	baseline, err := bundleFromInput(privateViewBundleInput(input))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*Bundle)
	}{
		{"missing intent", func(value *Bundle) { value.RootfsView = nil }},
		{"missing plan", func(value *Bundle) { value.EffectiveRootfsView = nil }},
		{"wrong revision", func(value *Bundle) { value.RootfsView.Profile = "private-devpts-v2" }},
		{"unbounded ptys", func(value *Bundle) { value.EffectiveRootfsView.PTYLimit = 0 }},
		{"foreign target", func(value *Bundle) { value.EffectiveRootfsView.MountTarget = "/host/pts" }},
		{"changed security", func(value *Bundle) { value.Process.Security = nil }},
		{"wrong digest", func(value *Bundle) { value.RootfsViewSHA256 = strings.Repeat("a", 64) }},
		{"downgrade", func(value *Bundle) { value.SchemaVersion = RestrictedSchemaVersion }},
	} {
		t.Run(test.name, func(t *testing.T) {
			value := cloneBundle(baseline)
			test.mutate(&value)
			value.ChecksumSHA256, err = bundleChecksum(value)
			if err != nil {
				t.Fatal(err)
			}
			if err := value.Validate(); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("resigned view drift accepted: %v", err)
			}
		})
	}
}

// TestBundleViewVersionVocabulary rejects explicit null in historical bundles
// and a missing false-valued option in a correctly checksummed v3 document.
func TestBundleViewVersionVocabulary(t *testing.T) {
	_, base := newTestBuilderAndInput(t)
	for _, input := range []Input{base, restrictedBundleInput(base)} {
		value, err := bundleFromInput(input)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"rootfs_view", "effective_rootfs_view", "rootfs_view_sha256"} {
			var raw map[string]json.RawMessage
			if err := json.Unmarshal([]byte(mustJSON(t, value)), &raw); err != nil {
				t.Fatal(err)
			}
			raw[field] = json.RawMessage("null")
			if _, err := decodeBundlePayload([]byte(mustJSON(t, raw))); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("v%d accepts %s null: %v", value.SchemaVersion, field, err)
			}
		}
	}
	value, err := bundleFromInput(privateViewBundleInput(base))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(mustJSON(t, value)), &raw); err != nil {
		t.Fatal(err)
	}
	var plan map[string]json.RawMessage
	if err := json.Unmarshal(raw["effective_rootfs_view"], &plan); err != nil {
		t.Fatal(err)
	}
	delete(plan, "mount_nodev")
	raw["effective_rootfs_view"] = json.RawMessage(mustJSON(t, plan))
	if _, err := decodeBundlePayload([]byte(mustJSON(t, raw))); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("omitted false flag accepted: %v", err)
	}
}
