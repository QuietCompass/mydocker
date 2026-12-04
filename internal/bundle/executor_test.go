//go:build linux

package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mydocker/internal/domain"
	"mydocker/internal/walltime"
	"reflect"
	"strings"
	"testing"
)

// executorBundleInput resolves authority against the production merged process,
// including image environment defaults rather than just the request override.
func executorBundleInput(t *testing.T, input Input) Input {
	t.Helper()
	input.Process = input.Process.Clone()
	input.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
	process, _, err := MergeProcess(input.Image, input.Process)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := domain.ExecutorProcessDigest(process)
	if err != nil {
		t.Fatal(err)
	}
	input.Executor = &domain.ExecutorBinding{Version: domain.ExecutorBindingVersion, ArtifactID: process.Executor.ArtifactID, ImageDigest: input.ImageDigest,
		ExecutablePath: process.Argv[0], ExecutableSHA256: strings.Repeat("a", 64), ProcessSHA256: digest, ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily,
		UID: process.Security.UID, GID: process.Security.GID, IdentityLeaseID: "lease-executor"}
	input.ExecutorBindingSHA256, err = input.Executor.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	return input
}

// TestExecutorBundleVersions preserves legacy bytes and requires full binding
// through each older optional-feature combination without implicit migration.
func TestExecutorBundleVersions(t *testing.T) {
	for version := 1; version <= 7; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			input := wallTimeHistoricalBundleInput(t, version)
			if version >= 6 {
				n := walltime.MinLimitMilliseconds
				input.Limits.WallTimeLimitMilliseconds = &n
			}
			if version == 7 {
				p := ioBundlePolicy()
				input.Limits.IO = &p
			}
			old, err := bundleFromInput(input)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(old)
			if old.SchemaVersion != uint32(version) || bytes.Contains(raw, []byte("executor")) {
				t.Fatal("old version changed")
			}
			same, err := bundleFromInput(input)
			after, _ := json.Marshal(same)
			if err != nil || !bytes.Equal(raw, after) {
				t.Fatal("nil changed old bytes", err)
			}
			for _, field := range []string{"executor", "executor_binding_sha256", "process.executor"} {
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(raw, &fields)
				if field == "process.executor" {
					var process map[string]json.RawMessage
					_ = json.Unmarshal(fields["process"], &process)
					process["executor"] = json.RawMessage("null")
					fields["process"], _ = json.Marshal(process)
				} else {
					fields[field] = json.RawMessage("null")
				}
				bad, _ := json.Marshal(fields)
				if _, err := decodeBundlePayload(bad); err == nil {
					t.Fatal("old raw accepted executor", field)
				}
			}
			if version < 3 {
				return
			}
			selected := executorBundleInput(t, input)
			got, err := bundleFromInput(selected)
			if err != nil {
				t.Fatal(err)
			}
			if got.SchemaVersion != ExecutorSchemaVersion || got.Executor == selected.Executor || got.Process.Executor == selected.Process.Executor {
				t.Fatal("authority absent or aliased")
			}
			projected := got.executorBase()
			projected.ChecksumSHA256 = old.ChecksumSHA256
			if !reflect.DeepEqual(projected, old) {
				t.Fatal("projection changed historical features")
			}
			encoded, _ := json.Marshal(got)
			loaded, err := decodeBundlePayload(encoded)
			if err != nil || !reflect.DeepEqual(loaded, got) {
				t.Fatal("v8 roundtrip lost full authority", err)
			}
			cloned := cloneBundle(got)
			cloned.Executor.IdentityLeaseID = "different"
			cloned.Process.Executor.ArtifactID = "different"
			if got.Executor.IdentityLeaseID != selected.Executor.IdentityLeaseID || got.Process.Executor.ArtifactID != selected.Process.Executor.ArtifactID {
				t.Fatal("clone aliases")
			}
		})
	}
}

// TestExecutorBundlePublicationReplay uses the real builder and reopened private
// files; altered merged inputs cannot reuse an immutable binding or publication.
func TestExecutorBundlePublicationReplay(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	input = executorBundleInput(t, privateViewBundleInput(input))
	result, err := builder.Build(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if err := builder.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewBuilder(builder.root)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	replay, err := reopened.Build(context.Background(), input)
	if err != nil || !replay.Reused || !reflect.DeepEqual(replay.Bundle, result.Bundle) {
		t.Fatal("exact replay lost authority", err)
	}
	loaded, err := reopened.Get(context.Background(), input.AttemptID)
	if err != nil || !reflect.DeepEqual(loaded, result.Bundle) {
		t.Fatal("Get lost full binding", err)
	}
	for name, mutate := range map[string]func(*Input){
		"image-env":        func(i *Input) { i.Image.Environment = []string{"PATH=/changed"} },
		"argv":             func(i *Input) { i.Process.Argv = append(i.Process.Argv, "different") },
		"missing-binding":  func(i *Input) { i.Executor = nil; i.ExecutorBindingSHA256 = "" },
		"missing-selector": func(i *Input) { i.Process.Executor = nil },
		"wrong-digest":     func(i *Input) { i.ExecutorBindingSHA256 = strings.Repeat("f", 64) },
		"different-lease": func(i *Input) {
			i.Executor.IdentityLeaseID = "new-lease"
			i.ExecutorBindingSHA256, _ = i.Executor.EvidenceDigest()
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := input
			changed.Process = input.Process.Clone()
			changed.Executor = input.Executor.Clone()
			mutate(&changed)
			if _, err := reopened.Build(context.Background(), changed); err == nil {
				t.Fatal("changed input reused publication")
			}
		})
	}
}

// TestExecutorBundleSemanticAndWireRefusals isolates semantic joins from the
// outer checksum and ensures raw parsing still validates all older policy bytes.
func TestExecutorBundleSemanticAndWireRefusals(t *testing.T) {
	input := executorBundleInput(t, wallTimeHistoricalBundleInput(t, 3))
	got, err := bundleFromInput(input)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Bundle){
		"image": func(b *Bundle) { b.ImageDigest = "sha256:" + strings.Repeat("b", 64) },
		"uid":   func(b *Bundle) { b.Executor.UID++; b.ExecutorBindingSHA256, _ = b.Executor.EvidenceDigest() },
		"process-digest": func(b *Bundle) {
			b.Executor.ProcessSHA256 = strings.Repeat("c", 64)
			b.ExecutorBindingSHA256, _ = b.Executor.EvidenceDigest()
		},
		"selector":    func(b *Bundle) { b.Process.Executor.ArtifactID = "other" },
		"view":        func(b *Bundle) { b.RootfsView = nil },
		"old-version": func(b *Bundle) { b.SchemaVersion = 3 },
		"binding":     func(b *Bundle) { b.Executor = nil },
	} {
		t.Run(name, func(t *testing.T) {
			bad := cloneBundle(got)
			mutate(&bad)
			bad.ChecksumSHA256, _ = bundleChecksum(bad)
			if bad.Validate() == nil {
				t.Fatal("re-signed semantic drift accepted")
			}
			raw, _ := json.Marshal(bad)
			if _, err := decodeBundlePayload(raw); err == nil {
				t.Fatal("wire drift accepted")
			}
		})
	}
	raw, _ := json.Marshal(got)
	for name, bad := range map[string][]byte{
		"alias":       bytes.Replace(raw, []byte(`"executor":`), []byte(`"Executor":`), 1),
		"duplicate":   append([]byte(`{"executor":null,`), raw[1:]...),
		"unknown":     append([]byte(`{"unknown":1,`), raw[1:]...),
		"nested-null": bytes.Replace(raw, []byte(`"identity_lease_id":"lease-executor"`), []byte(`"identity_lease_id":null`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(raw, bad) {
				t.Fatal("mutation did not apply")
			}
			if _, err := decodeBundlePayload(bad); err == nil {
				t.Fatal("malformed v8 accepted")
			}
		})
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	var policy map[string]json.RawMessage
	_ = json.Unmarshal(fields["effective_security"], &policy)
	delete(policy, "capabilities")
	fields["effective_security"], _ = json.Marshal(policy)
	bad, _ := json.Marshal(fields)
	if _, err := decodeBundlePayload(bad); err == nil {
		t.Fatal("incomplete old policy accepted")
	}
}
