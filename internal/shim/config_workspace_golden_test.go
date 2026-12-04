package shim

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
)

// TestWorkspaceHistoricalConfigWireGolden preserves actual v1/v2/v3 bytes and
// evidence captured through a pure Go overlay on clean 4f7f4cf48cfb7bf41746de5688a58d6c4ed4b1af.
// Its absolute paths are inert values and never create, open or mount resources.
func TestWorkspaceHistoricalConfigWireGolden(t *testing.T) {
	owner, err := ownership.NewOwnerKey("wire-operation", operation.Target{Kind: operation.TargetContainer, ID: "wire-container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	base := RuntimeConfig{SchemaVersion: SchemaVersion, Mode: ModeInit, Owner: owner, SandboxID: "wire-sandbox", ContainerID: "wire-container", AttemptID: "wire-attempt",
		WrapperEvidence: strings.Repeat("a", 64), ControlSocket: "/var/lib/mydocker/wire/control.sock", TerminalPath: "/var/lib/mydocker/wire/terminal.json", LogPath: "/var/lib/mydocker/wire/output.log",
		Process: domain.ProcessSpec{Argv: []string{"/bin/true"}, WorkingDirectory: "/"}}
	want := []struct{ payload, evidence string }{
		{"ec177f0d029a016c85c882f98f5215bb46f02f0d9a470e68d01ea465ae0b01da", "60fc7fba6c09555ef5aec37770c30e2a6ab603782c0a1617589963161ed8d433"},
		{"87f5183223845944206214e2e69d5bd52e3f64f27f0cd65ce5c2587b7da250ea", "b073df03f1d5123b0ed078e34ceadae8a62fccee7a919736c42a1f0bafa0f3f7"},
		{"f68f937c88abee6f1a23d4abac881618d785962dfd5b5cc7eb31016bc14f4815", "5fa9bc990abd4143e6bb087d6b50422f14444513392fe1c9120e95a6929c7b80"},
	}
	for index, golden := range want {
		version := uint32(index + 1)
		config := base
		if version >= RestrictedRuntimeConfigVersion {
			config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}
		}
		config, err = BindRuntimeSecurity(config)
		if err != nil {
			t.Fatal(err)
		}
		if version == RootfsViewRuntimeConfigVersion {
			config, err = BindRuntimeRootfsView(config, &domain.AttemptRootfsViewSpec{Profile: rootfsview.ProfilePrivateDevptsV1}, "sha256:"+strings.Repeat("a", 64))
			if err != nil {
				t.Fatal(err)
			}
		}
		config, err = BindRuntimeWorkspace(config, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(config)
		if err != nil || config.SchemaVersion != version || fmt.Sprintf("%x", sha256.Sum256(payload)) != golden.payload {
			t.Fatalf("historical config v%d bytes changed: %s, %v", version, payload, err)
		}
		evidence, err := RuntimeConfigEvidence(config)
		if err != nil || evidence != golden.evidence {
			t.Fatalf("historical config v%d evidence changed: %q, %v", version, evidence, err)
		}
		if _, err := DecodeRuntimeConfig(payload); err != nil {
			t.Fatalf("historical config v%d no longer decodes: %v", version, err)
		}
	}
}
