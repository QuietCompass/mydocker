package shim

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// workspaceRuntimeBinding supplies synthetic persistent source identities for
// file-only config tests; it makes no claim of a kernel mount or namespace pin.
func workspaceRuntimeBinding(t *testing.T, config RuntimeConfig) *ownership.WorkspaceAttachmentBinding {
	t.Helper()
	owner, err := ownership.NewOwnerKey("create-workspace", operation.Target{Kind: operation.TargetWorkspace, ID: "workspace"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := operation.CanonicalRequestFingerprint("synthetic runtime workspace request")
	if err != nil {
		t.Fatal(err)
	}
	return &ownership.WorkspaceAttachmentBinding{
		WorkspaceID: "workspace", WorkspaceGeneration: 1, SandboxID: config.SandboxID, ContainerID: config.ContainerID,
		AttemptID: config.AttemptID, Owner: config.Owner, Fingerprint: fingerprint, Mode: domain.WorkspaceReadWrite, Target: domain.WorkspaceTarget,
		Source: ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: "workspace", Owner: owner,
			UID: config.Process.Security.UID, GID: config.Process.Security.GID, StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 11},
			Parent: ownership.WorkspaceDirectoryIdentity{Inode: 12, Generation: ^uint32(0)},
			Data:   ownership.WorkspaceDirectoryIdentity{Inode: 13, Generation: 3}, FilesystemType: "ext4", FilesystemUUID: strings.Repeat("ab", 16)},
	}
}

// workspaceRuntimeConfig produces a complete optional-view v4 launch using the
// public binding helpers in their production order, before wrapper publication.
func workspaceRuntimeConfig(t *testing.T, view bool) RuntimeConfig {
	t.Helper()
	config := viewRuntimeConfigFixture(t)
	if !view {
		config = securityConfigFixture(t)
		config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
		var err error
		config, err = BindRuntimeSecurity(config)
		if err != nil {
			t.Fatal(err)
		}
	}
	config, err := BindRuntimeWorkspace(config, workspaceRuntimeBinding(t, config), "sha256:"+strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// TestRuntimeWorkspaceBindingRejectsWrongLaunch accepts explicit RO access but
// refuses legacy init, foreign lease authority and a different devpts image.
func TestRuntimeWorkspaceBindingRejectsWrongLaunch(t *testing.T) {
	config := viewRuntimeConfigFixture(t)
	binding := workspaceRuntimeBinding(t, config)
	binding.Mode = domain.WorkspaceReadOnly
	bound, err := BindRuntimeWorkspace(config, binding, config.RootfsViewImageDigest)
	if err != nil || bound.Workspace.Mode != domain.WorkspaceReadOnly {
		t.Fatalf("read-only runtime lease: %+v, %v", bound, err)
	}
	if _, err := BindRuntimeWorkspace(config, binding, "sha256:"+strings.Repeat("b", 64)); err == nil {
		t.Fatal("workspace image differs from devpts image")
	}
	legacy := securityConfigFixture(t)
	if _, err := BindRuntimeWorkspace(legacy, binding, config.RootfsViewImageDigest); err == nil {
		t.Fatal("legacy init accepted a workspace")
	}
	binding.SandboxID = "foreign"
	if _, err := BindRuntimeWorkspace(config, binding, config.RootfsViewImageDigest); err == nil {
		t.Fatal("foreign Sandbox lease accepted")
	}
}

// TestRuntimeWorkspaceBindingLoadAndReplay verifies real private-file reload,
// exact evidence replay, input isolation, and rejection of binding reordering.
func TestRuntimeWorkspaceBindingLoadAndReplay(t *testing.T) {
	for _, view := range []bool{false, true} {
		config := workspaceRuntimeConfig(t, view)
		payload, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(filepath.Dir(config.ControlSocket), "workspace-config.json")
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		for repeat := 0; repeat < 2; repeat++ {
			loaded, err := LoadRuntimeConfig(path)
			if err != nil || !reflect.DeepEqual(loaded, config) {
				t.Fatalf("v4 reload: %+v, %v", loaded, err)
			}
			digest, err := RuntimeConfigEvidence(loaded)
			if err != nil || digest != config.WrapperEvidence {
				t.Fatalf("v4 replay evidence: %q, %v", digest, err)
			}
			loaded.Workspace.Source.Data.Generation++
			changed, err := RuntimeConfigEvidence(loaded)
			if err != nil || changed == config.WrapperEvidence || config.Workspace.Source.Data.Generation != 3 {
				t.Fatalf("lease mutation not detached and bound: %v", err)
			}
		}
		if _, err := BindRuntimeWorkspace(config, nil, ""); err == nil {
			t.Fatal("bound workspace could be removed")
		}
		if _, err := BindRuntimeWorkspace(config, config.Workspace, config.WorkspaceImageDigest); err == nil {
			t.Fatal("bound workspace could be overwritten")
		}
		if _, err := BindRuntimeSecurity(config); err == nil {
			t.Fatal("security rebound after workspace")
		}
		if _, err := BindRuntimeRootfsView(config, nil, ""); err == nil {
			t.Fatal("view binding reordered after workspace")
		}
	}
	config := viewRuntimeConfigFixture(t)
	binding := workspaceRuntimeBinding(t, config)
	bound, err := BindRuntimeWorkspace(config, binding, config.RootfsViewImageDigest)
	if err != nil {
		t.Fatal(err)
	}
	binding.Source.Data.Generation++
	if bound.Workspace.Source.Data.Generation != 3 || bound.Workspace == binding {
		t.Fatal("bound workspace aliases borrowed lease")
	}
}

// TestRuntimeWorkspaceNilPreservesHistoricalVersions proves the optional
// binding cannot upgrade or change any v1/v2/v3 bytes or their evidence hashes.
func TestRuntimeWorkspaceNilPreservesHistoricalVersions(t *testing.T) {
	legacy := securityConfigFixture(t)
	restricted := securityConfigFixture(t)
	restricted.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	restricted, err := BindRuntimeSecurity(restricted)
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range []RuntimeConfig{legacy, restricted, viewRuntimeConfigFixture(t)} {
		before, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := RuntimeConfigEvidence(config)
		if err != nil {
			t.Fatal(err)
		}
		unchanged, err := BindRuntimeWorkspace(config, nil, "")
		if err != nil || !reflect.DeepEqual(config, unchanged) {
			t.Fatalf("nil workspace changed v%d: %v", config.SchemaVersion, err)
		}
		after, err := json.Marshal(unchanged)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("v%d legacy bytes changed: %v", config.SchemaVersion, err)
		}
		replayed, err := RuntimeConfigEvidence(unchanged)
		if err != nil || replayed != digest {
			t.Fatalf("v%d legacy digest changed: %v", config.SchemaVersion, err)
		}
		if _, err := BindRuntimeWorkspace(config, nil, "sha256:"+strings.Repeat("a", 64)); err == nil {
			t.Fatal("nil binding accepted image evidence")
		}
		for _, field := range []string{"workspace", "workspace_binding_sha256", "workspace_image_digest"} {
			for _, replacement := range []json.RawMessage{json.RawMessage("null"), json.RawMessage(`""`)} {
				if _, err := DecodeRuntimeConfig(editRuntimePolicyField(t, before, []string{field}, replacement)); err == nil {
					t.Fatalf("v%d accepted raw %s", config.SchemaVersion, field)
				}
			}
		}
	}
}

// TestRuntimeWorkspaceRejectsResignedMismatch rejects changed launch identity,
// image disagreement and partial v4 policy/view even with fresh outer evidence.
func TestRuntimeWorkspaceRejectsResignedMismatch(t *testing.T) {
	baseline := workspaceRuntimeConfig(t, true)
	payload, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*RuntimeConfig){
		"missing binding":     func(value *RuntimeConfig) { value.Workspace = nil },
		"missing digest":      func(value *RuntimeConfig) { value.WorkspaceBindingSHA256 = "" },
		"missing image":       func(value *RuntimeConfig) { value.WorkspaceImageDigest = "" },
		"different image":     func(value *RuntimeConfig) { value.WorkspaceImageDigest = "sha256:" + strings.Repeat("b", 64) },
		"wrong sandbox":       func(value *RuntimeConfig) { value.Workspace.SandboxID = "foreign" },
		"wrong container":     func(value *RuntimeConfig) { value.ContainerID = "foreign" },
		"wrong attempt":       func(value *RuntimeConfig) { value.Workspace.AttemptID = "foreign" },
		"wrong owner":         func(value *RuntimeConfig) { value.Workspace.Owner.OperationID = "foreign" },
		"wrong uid":           func(value *RuntimeConfig) { value.Workspace.Source.UID++ },
		"wrong gid":           func(value *RuntimeConfig) { value.Workspace.Source.GID++ },
		"missing policy":      func(value *RuntimeConfig) { value.EffectiveSecurity = nil },
		"missing view intent": func(value *RuntimeConfig) { value.RootfsView = nil },
		"missing view plan":   func(value *RuntimeConfig) { value.EffectiveRootfsView = nil },
		"downgrade":           func(value *RuntimeConfig) { value.SchemaVersion = RootfsViewRuntimeConfigVersion },
		"unknown version":     func(value *RuntimeConfig) { value.SchemaVersion = 5 },
		"keeper":              func(value *RuntimeConfig) { value.Mode = ModeKeeper },
	} {
		t.Run(name, func(t *testing.T) {
			value, err := DecodeRuntimeConfig(payload)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&value)
			value.WrapperEvidence, err = RuntimeConfigEvidence(value)
			if err != nil {
				t.Fatal(err)
			}
			if err := value.Validate(); err == nil {
				t.Fatal("resigned mismatched workspace accepted")
			}
		})
	}
}

// TestRuntimeWorkspaceStrictVocabulary exercises the production decoder with
// missing/null binding leaves, duplicate keys, aliases and forbidden null views.
func TestRuntimeWorkspaceStrictVocabulary(t *testing.T) {
	for _, view := range []bool{false, true} {
		config := workspaceRuntimeConfig(t, view)
		payload, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range [][]string{{"workspace"}, {"workspace_binding_sha256"}, {"workspace_image_digest"},
			{"workspace", "fingerprint"}, {"workspace", "source", "storage_root", "generation"},
			{"effective_security", "capabilities", "permitted"}} {
			for _, raw := range []json.RawMessage{nil, json.RawMessage("null")} {
				if _, err := DecodeRuntimeConfig(editRuntimePolicyField(t, payload, path, raw)); err == nil {
					t.Fatalf("incomplete workspace accepted: %v", path)
				}
			}
		}
		for _, field := range []string{"rootfs_view", "effective_rootfs_view", "rootfs_view_sha256", "rootfs_view_image_digest"} {
			if _, err := DecodeRuntimeConfig(editRuntimePolicyField(t, payload, []string{field}, json.RawMessage("null"))); err == nil {
				t.Fatalf("v4 accepted null %s", field)
			}
		}
		for _, replacement := range []string{`"generation":0,"generation":0`, `"Generation":0`, `"generation":0,"unknown":0`} {
			changed := bytes.Replace(payload, []byte(`"generation":0`), []byte(replacement), 1)
			if bytes.Equal(changed, payload) {
				t.Fatal("zero-valued identity mutation did not apply")
			}
			if _, err := DecodeRuntimeConfig(changed); err == nil {
				t.Fatal("ambiguous workspace source accepted")
			}
		}
	}
}
