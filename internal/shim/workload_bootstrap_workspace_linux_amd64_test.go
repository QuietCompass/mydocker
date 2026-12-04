//go:build linux && amd64

package shim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"mydocker/internal/domain"
)

// workspaceBootstrapFixture binds the production v4 config to its exact cgroup
// identity without executing a child or changing any namespace or credentials.
func workspaceBootstrapFixture(t *testing.T, view bool, mode domain.WorkspaceMode) WorkloadBootstrapPayload {
	t.Helper()
	config := workspaceRuntimeConfig(t, view)
	config.Workspace.Mode = mode
	var err error
	config.WorkspaceBindingSHA256, err = config.Workspace.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	sandboxHash := sha256.Sum256([]byte(config.SandboxID))
	attemptHash := sha256.Sum256([]byte(config.AttemptID))
	return WorkloadBootstrapPayload{SchemaVersion: 1, Config: config,
		Cgroup: "/delegated/sandbox-" + hex.EncodeToString(sandboxHash[:]) + "/attempt-" + hex.EncodeToString(attemptHash[:])}
}

// TestWorkloadBootstrapCarriesCompleteWorkspaceConfig reproduces the first v4
// Start rejection at the production codec boundary for RW/RO and optional devpts;
// every lease, policy, view, owner and evidence byte must survive the round trip.
func TestWorkloadBootstrapCarriesCompleteWorkspaceConfig(t *testing.T) {
	for _, view := range []bool{false, true} {
		for _, mode := range []domain.WorkspaceMode{domain.WorkspaceReadWrite, domain.WorkspaceReadOnly} {
			t.Run(fmt.Sprintf("view=%t/%s", view, mode), func(t *testing.T) {
				payload := workspaceBootstrapFixture(t, view, mode)
				if err := payload.Config.Validate(); err != nil {
					t.Fatalf("invalid fixture config: %v", err)
				}
				encoded, digest, err := encodeWorkloadBootstrapPayload(payload)
				if err != nil {
					t.Fatalf("valid v4 config cannot reach restricted bootstrap: %v", err)
				}
				decoded, err := decodeWorkloadBootstrapPayload(encoded, digest)
				if err != nil || !reflect.DeepEqual(decoded, payload) {
					t.Fatalf("complete v4 bootstrap round trip differs: %+v, %v", decoded, err)
				}
			})
		}
	}
}

// TestWorkloadBootstrapWorkspaceRejectsResignedMismatch keeps security, lease,
// image and exact-Attempt checks mandatory even with a new outer config digest.
func TestWorkloadBootstrapWorkspaceRejectsResignedMismatch(t *testing.T) {
	for name, mutate := range map[string]func(*WorkloadBootstrapPayload){
		"missing workspace":          func(p *WorkloadBootstrapPayload) { p.Config.Workspace = nil },
		"missing security intent":    func(p *WorkloadBootstrapPayload) { p.Config.Process.Security = nil },
		"missing effective security": func(p *WorkloadBootstrapPayload) { p.Config.EffectiveSecurity = nil },
		"changed source generation":  func(p *WorkloadBootstrapPayload) { p.Config.Workspace.Source.Data.Generation++ },
		"changed lease attempt":      func(p *WorkloadBootstrapPayload) { p.Config.Workspace.AttemptID = "foreign" },
		"changed workspace image":    func(p *WorkloadBootstrapPayload) { p.Config.WorkspaceImageDigest = "" },
		"changed config owner":       func(p *WorkloadBootstrapPayload) { p.Config.Owner.OperationID = "foreign" },
		"missing view plan":          func(p *WorkloadBootstrapPayload) { p.Config.EffectiveRootfsView = nil },
		"keeper":                     func(p *WorkloadBootstrapPayload) { p.Config.Mode = ModeKeeper },
		"version downgrade":          func(p *WorkloadBootstrapPayload) { p.Config.SchemaVersion = RootfsViewRuntimeConfigVersion },
		"unknown version":            func(p *WorkloadBootstrapPayload) { p.Config.SchemaVersion = 999 },
		"foreign cgroup":             func(p *WorkloadBootstrapPayload) { p.Cgroup += "0" },
	} {
		t.Run(name, func(t *testing.T) {
			payload := workspaceBootstrapFixture(t, true, domain.WorkspaceReadWrite)
			mutate(&payload)
			var err error
			payload.Config.WrapperEvidence, err = RuntimeConfigEvidence(payload.Config)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := encodeWorkloadBootstrapPayload(payload); err == nil {
				t.Fatal("resigned mismatched workspace bootstrap was accepted")
			}
		})
	}
}

// TestWorkloadBootstrapWorkspaceRejectsRawOmissions covers values which typed
// decoding could erase, including explicit-zero source generation and view flags;
// rehashing the payload cannot bypass the nested strict vocabulary validator.
func TestWorkloadBootstrapWorkspaceRejectsRawOmissions(t *testing.T) {
	payload := workspaceBootstrapFixture(t, true, domain.WorkspaceReadOnly)
	encoded, _, err := encodeWorkloadBootstrapPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range [][]string{
		{"config", "workspace"},
		{"config", "workspace_binding_sha256"},
		{"config", "workspace_image_digest"},
		{"config", "workspace", "source", "storage_root", "generation"},
		{"config", "effective_security", "capabilities", "permitted"},
		{"config", "effective_rootfs_view", "mount_nodev"},
	} {
		for _, raw := range []json.RawMessage{nil, json.RawMessage("null")} {
			changed := editRuntimePolicyField(t, encoded, path, raw)
			hash := sha256.Sum256(changed)
			if _, err := decodeWorkloadBootstrapPayload(changed, hex.EncodeToString(hash[:])); err == nil {
				t.Fatalf("incomplete nested v4 accepted: %v = %s", path, raw)
			}
		}
	}
}
