//go:build linux

package bundle

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/rootfsview"
)

// TestWorkspaceHistoricalBundleWireGolden compares complete JSON and checksum
// hashes with ordinary Go overlay output from clean 4f7f4cf48cfb7bf41746de5688a58d6c4ed4b1af.
// Fixed paths are serialization inputs only; no runtime or filesystem action runs.
func TestWorkspaceHistoricalBundleWireGolden(t *testing.T) {
	input := Input{
		AttemptID: "wire-attempt", ImageDigest: "sha256:" + strings.Repeat("a", 64), ChainID: "sha256:" + strings.Repeat("b", 64),
		RootFS:     RootFSIdentity{SnapshotKey: "wire-snapshot", ManagedRoot: "/var/lib/mydocker/mounts", Path: "/var/lib/mydocker/mounts/wire/rootfs", EvidenceSHA256: "sha256:" + strings.Repeat("c", 64)},
		Process:    domain.ProcessSpec{Argv: []string{"/bin/true"}, WorkingDirectory: "/"},
		Limits:     domain.ResolvedResourceLimits{CPUUnlimited: true, MemoryUnlimited: true, PidsLimit: 64},
		Namespaces: NamespaceInputs{SandboxUTS: "uts", SandboxIPC: "ipc", SandboxNetwork: "net", AttemptPID: "pid", AttemptMount: "mnt"},
		CgroupID:   "wire-cgroup",
	}
	want := []struct{ payload, checksum string }{
		{"368acfbe59d2400af93f16ea238220d72dc326a913a6814025c59a5e314f06cd", "sha256:093d2934c458a1bcfd71e4d93e89413ea9b4169c036b07e151347b8f2c462eb7"},
		{"c5d5532270cd7f7b01ea2a325877122045b9d67e1dc80cd985c7346b6d243c23", "sha256:2896785cd5b33d8c3a4fe241bb03b2c4908d9675980d1a8aa27e8326ca34f9b5"},
		{"0c379d77f01cdac2e398e0c1e5c4990cd98af940e67e87b99981cdd6736739a1", "sha256:b5210db6fb2c172538f4af3bb3b91ab656a470f000535fe2531e7105484b6345"},
	}
	for index, golden := range want {
		version := uint32(index + 1)
		if version >= RestrictedSchemaVersion {
			input.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}
		}
		if version == RootfsViewSchemaVersion {
			input.RootfsView = &domain.AttemptRootfsViewSpec{Profile: rootfsview.ProfilePrivateDevptsV1}
		}
		value, err := bundleFromInput(input)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(value)
		if err != nil || value.SchemaVersion != version || fmt.Sprintf("%x", sha256.Sum256(payload)) != golden.payload || value.ChecksumSHA256 != golden.checksum {
			t.Fatalf("historical bundle v%d bytes/checksum changed: %s, %v", version, payload, err)
		}
		if _, err := decodeBundlePayload(payload); err != nil {
			t.Fatalf("historical bundle v%d no longer decodes: %v", version, err)
		}
	}
}
