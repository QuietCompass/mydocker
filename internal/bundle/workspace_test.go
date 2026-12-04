//go:build linux

package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// workspaceBundleInput supplies a synthetic immutable lease for pure bundle
// publication tests; it performs no ext4 identity or kernel attachment operation.
func workspaceBundleInput(t *testing.T, input Input, view bool) Input {
	t.Helper()
	input = restrictedBundleInput(input)
	if view {
		input = privateViewBundleInput(input)
	}
	owner, err := ownership.NewOwnerKey("create-container", operation.Target{Kind: operation.TargetContainer, ID: "container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	sourceOwner, err := ownership.NewOwnerKey("create-workspace", operation.Target{Kind: operation.TargetWorkspace, ID: "workspace"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := operation.CanonicalRequestFingerprint("synthetic workspace bundle request")
	if err != nil {
		t.Fatal(err)
	}
	input.Workspace = &ownership.WorkspaceAttachmentBinding{
		WorkspaceID: "workspace", WorkspaceGeneration: 1, SandboxID: "sandbox", ContainerID: "container",
		AttemptID: input.AttemptID, Owner: owner, Fingerprint: fingerprint, Mode: domain.WorkspaceReadWrite, Target: domain.WorkspaceTarget,
		Source: ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: "workspace", Owner: sourceOwner,
			UID: 1000, GID: 1000, StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 11},
			Parent: ownership.WorkspaceDirectoryIdentity{Inode: 12, Generation: ^uint32(0)},
			Data:   ownership.WorkspaceDirectoryIdentity{Inode: 13, Generation: 3}, FilesystemType: "ext4", FilesystemUUID: strings.Repeat("ab", 16)},
	}
	return input
}

// TestWorkspaceBundleReadOnlyAndLaunchValidation accepts an explicit RO lease
// while refusing a source with foreign data ownership before any publication.
func TestWorkspaceBundleReadOnlyAndLaunchValidation(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	input = workspaceBundleInput(t, input, false)
	input.Workspace.Mode = domain.WorkspaceReadOnly
	value, err := bundleFromInput(input)
	if err != nil || value.Workspace.Mode != domain.WorkspaceReadOnly {
		t.Fatalf("read-only lease: %+v, %v", value, err)
	}
	input.Workspace.Source.UID++
	if _, err := builder.Build(context.Background(), input); err == nil {
		t.Fatal("foreign data UID published")
	}
	entries, err := os.ReadDir(filepath.Join(builder.root, publishedDirectoryName))
	if err != nil || len(entries) != 0 {
		t.Fatalf("rejected input caused publication: %+v, %v", entries, err)
	}
}

// TestWorkspaceBundleReplayRecoveryAndRemoval verifies optional-view v4
// publication, detached input/results, exact restart replay and owner cleanup.
func TestWorkspaceBundleReplayRecoveryAndRemoval(t *testing.T) {
	for _, view := range []bool{false, true} {
		name := "without view"
		if view {
			name = "with view"
		}
		t.Run(name, func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			input = workspaceBundleInput(t, input, view)
			result, err := builder.Build(context.Background(), input)
			if err != nil || result.Reused || result.Bundle.SchemaVersion != WorkspaceSchemaVersion {
				t.Fatalf("workspace build: %+v, %v", result, err)
			}
			digest, err := input.Workspace.EvidenceDigest()
			if err != nil || result.Bundle.WorkspaceBindingSHA256 != digest || result.Bundle.Workspace == input.Workspace {
				t.Fatalf("workspace binding: %+v, %v", result.Bundle, err)
			}
			path := filepath.Join(builder.root, publishedDirectoryName, attemptKey(input.AttemptID), bundleFileName)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			result.Bundle.Workspace.Source.Data.Generation++
			if input.Workspace.Source.Data.Generation != 3 {
				t.Fatal("result aliases input lease")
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
				t.Fatalf("workspace recovery: %+v, %v", report, err)
			}
			replay, err := reopened.Build(context.Background(), input)
			if err != nil || !replay.Reused || replay.Bundle.Workspace.Source.Data.Generation != 3 {
				t.Fatalf("workspace replay: %+v, %v", replay, err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("exact replay rewrote immutable bytes: %v", err)
			}
			for _, mutate := range []func(*Input){
				func(changed *Input) { changed.Workspace = nil },
				func(changed *Input) { changed.Workspace.Source.Data.Generation++ },
				func(changed *Input) { changed.Workspace.Mode = domain.WorkspaceReadOnly },
				func(changed *Input) { changed.Workspace.Fingerprint.SHA256 = strings.Repeat("c", 64) },
			} {
				changed := input
				changed.Workspace = input.Workspace.Clone()
				mutate(&changed)
				if _, err := reopened.Build(context.Background(), changed); !errors.Is(err, ErrConflict) {
					t.Fatalf("changed lease replay: %v", err)
				}
			}
			for repeat := 0; repeat < 2; repeat++ {
				if err := reopened.Remove(context.Background(), input.AttemptID, RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: replay.Bundle.ChecksumSHA256}); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// TestWorkspaceBundleRejectsResignedMismatch proves rehashing an outer bundle
// cannot hide lease/Attempt/source identity drift or a partial independent view.
func TestWorkspaceBundleRejectsResignedMismatch(t *testing.T) {
	_, input := newTestBuilderAndInput(t)
	baseline, err := bundleFromInput(workspaceBundleInput(t, input, true))
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Bundle){
		"missing binding":     func(value *Bundle) { value.Workspace = nil },
		"missing digest":      func(value *Bundle) { value.WorkspaceBindingSHA256 = "" },
		"wrong attempt":       func(value *Bundle) { value.Workspace.AttemptID = "foreign" },
		"wrong uid":           func(value *Bundle) { value.Workspace.Source.UID++ },
		"wrong gid":           func(value *Bundle) { value.Workspace.Source.GID++ },
		"wrong target":        func(value *Bundle) { value.Workspace.Target = "/host" },
		"missing policy":      func(value *Bundle) { value.EffectiveSecurity = nil },
		"missing view intent": func(value *Bundle) { value.RootfsView = nil },
		"missing view plan":   func(value *Bundle) { value.EffectiveRootfsView = nil },
		"downgrade":           func(value *Bundle) { value.SchemaVersion = RootfsViewSchemaVersion },
		"unknown version":     func(value *Bundle) { value.SchemaVersion = 5 },
	} {
		t.Run(name, func(t *testing.T) {
			value := cloneBundle(baseline)
			mutate(&value)
			value.ChecksumSHA256, err = bundleChecksum(value)
			if err != nil {
				t.Fatal(err)
			}
			if err := value.Validate(); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("resigned invalid workspace accepted: %v", err)
			}
		})
	}
}

// TestWorkspaceBundleVersionVocabulary rejects old-version new fields and
// missing, null, duplicate or aliased lease vocabulary even at zero-valued leaves.
func TestWorkspaceBundleVersionVocabulary(t *testing.T) {
	_, input := newTestBuilderAndInput(t)
	for _, old := range []Input{input, restrictedBundleInput(input), privateViewBundleInput(input)} {
		value, err := bundleFromInput(old)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"workspace", "workspace_binding_sha256"} {
			for _, rawValue := range []string{"null", `""`} {
				var raw map[string]json.RawMessage
				if err := json.Unmarshal([]byte(mustJSON(t, value)), &raw); err != nil {
					t.Fatal(err)
				}
				raw[field] = json.RawMessage(rawValue)
				if _, err := decodeBundlePayload([]byte(mustJSON(t, raw))); !errors.Is(err, ErrCorrupt) {
					t.Fatalf("old version accepted %s: %v", field, err)
				}
			}
		}
	}
	value, err := bundleFromInput(workspaceBundleInput(t, input, false))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(mustJSON(t, value))
	for _, field := range []string{"workspace", "workspace_binding_sha256", "rootfs_view", "effective_rootfs_view", "rootfs_view_sha256"} {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(payload, &raw); err != nil {
			t.Fatal(err)
		}
		raw[field] = json.RawMessage("null")
		if _, err := decodeBundlePayload([]byte(mustJSON(t, raw))); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("v4 accepted null %s: %v", field, err)
		}
	}
	for _, replacement := range []string{`"generation":null`, `"Generation":0`, `"generation":0,"generation":0`, `"generation":0,"unknown":0`} {
		changed := bytes.Replace(payload, []byte(`"generation":0`), []byte(replacement), 1)
		if bytes.Equal(changed, payload) {
			t.Fatal("zero generation mutation did not apply")
		}
		if _, err := decodeBundlePayload(changed); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("incomplete/ambiguous source identity accepted: %v", err)
		}
	}
	missing := bytes.Replace(payload, []byte(`,"generation":0`), nil, 1)
	if _, err := decodeBundlePayload(missing); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("missing zero source generation accepted: %v", err)
	}
}
