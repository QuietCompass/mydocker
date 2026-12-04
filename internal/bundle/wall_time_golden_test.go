//go:build linux

package bundle

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"mydocker/internal/domain"
	"mydocker/internal/outputquota"
	"mydocker/internal/rootfsview"
	"strings"
	"testing"
)

// wallTimeHistoricalBundleInput constructs fixed inert pre-v6 values shared
// with the actual clean-parent Go witness; no mount or filesystem action runs.
func wallTimeHistoricalBundleInput(t *testing.T, version int) Input {
	t.Helper()
	input := Input{AttemptID: "wall-wire-attempt", ImageDigest: "sha256:" + strings.Repeat("a", 64), ChainID: "sha256:" + strings.Repeat("b", 64), RootFS: RootFSIdentity{SnapshotKey: "wall-wire-snapshot", ManagedRoot: "/var/lib/mydocker/mounts", Path: "/var/lib/mydocker/mounts/wire/rootfs", EvidenceSHA256: "sha256:" + strings.Repeat("c", 64)}, Process: domain.ProcessSpec{Argv: []string{"/bin/true"}, WorkingDirectory: "/"}, Limits: domain.ResolvedResourceLimits{CPUUnlimited: true, MemoryUnlimited: true, PidsLimit: 64}, Namespaces: NamespaceInputs{SandboxUTS: "uts", SandboxIPC: "ipc", SandboxNetwork: "net", AttemptPID: "pid", AttemptMount: "mnt"}, CgroupID: "wall-wire-cgroup"}
	if version >= 2 {
		input.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}
	}
	if version >= 3 {
		input.RootfsView = &domain.AttemptRootfsViewSpec{Profile: rootfsview.ProfilePrivateDevptsV1}
	}
	if version >= 4 {
		input = workspaceBundleInput(t, input, true)
	}
	if version >= 5 {
		n := outputquota.MinSpoolBytes
		input.Limits.OutputSpoolLimitBytes = &n
	}
	return input
}

// TestWallTimeHistoricalBundleWireGolden compares complete legacy bytes and evidence against actual
// Go output from clean 22b7f8b8ca63a21f88e1c661a27bce3d836955c2. The witness
// uses the same fixed inert input helper and no new wall-time implementation.
func TestWallTimeHistoricalBundleWireGolden(t *testing.T) {
	want := []struct{ payload, evidence string }{{"ffde725e6fd4c9da0c9d44cd18b40a7b0a40524be7d882f80d014355bdb43a1d", "sha256:5513db115b0c6e1641a689f753a10e125fc1d6397a25612af3c2e3e086870cec"}, {"0bb12801cbff0c80ca283d5c8ca44f7ca89ebc7b7988ffce352c143f5dc6b0bf", "sha256:38c643076299962bc94e24939b1389b4f29f8993c952834d5617e087130c8056"}, {"deb79ceee841f2e19f0bf71df262daeb71a6266d0ca6645b4712f84b7885e56d", "sha256:ac62a55eac48fc7c5ead8b9d99d8fef628104caf79b14dea0ea4e115c2392f5a"}, {"5e6fed111765d0db16d529bfa75367fec7a3073fb7d947aa566c93cdee1e78e5", "sha256:4a32dbb4c22efeb31e7e781dd5e4ff48fb8712a0a87073fb9f49b8b70f90378a"}, {"5596580da66a62faf65fc75e4befca9bf3dda55022a8e2502405e42d9200bec5", "sha256:6eb25838a676502cecc76d08b8e291c538299ee569006fcb7a3d62892ed5cc14"}}
	for i, w := range want {
		version := i + 1
		c, err := bundleFromInput(wallTimeHistoricalBundleInput(t, version))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		evidence := c.ChecksumSHA256
		if int(c.SchemaVersion) != version || fmt.Sprintf("%x", sha256.Sum256(raw)) != w.payload || evidence != w.evidence {
			t.Fatalf("historical v%d bytes/evidence changed: %s %s", version, raw, evidence)
		}
		if _, err := decodeBundlePayload(raw); err != nil {
			t.Fatal(err)
		}
	}
}
