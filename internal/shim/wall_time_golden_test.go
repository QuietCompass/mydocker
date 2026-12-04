package shim

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/outputquota"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
	"strings"
	"testing"
)

// wallTimeHistoricalConfig constructs fixed inert v1-v5 values using only the
// pre-v6 binding API, shared with the actual clean-parent Go wire witness.
func wallTimeHistoricalConfig(t *testing.T, version int) RuntimeConfig {
	t.Helper()
	owner, err := ownership.NewOwnerKey("wall-wire-operation", operation.Target{Kind: operation.TargetContainer, ID: "wall-wire-container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	c := RuntimeConfig{SchemaVersion: SchemaVersion, Mode: ModeInit, Owner: owner, SandboxID: "wall-wire-sandbox", ContainerID: "wall-wire-container", AttemptID: "wall-wire-attempt", WrapperEvidence: strings.Repeat("a", 64), ControlSocket: "/var/lib/mydocker/wire/control.sock", TerminalPath: "/var/lib/mydocker/wire/terminal.json", LogPath: "/var/lib/mydocker/wire/workload.log", Process: domain.ProcessSpec{Argv: []string{"/bin/true"}, WorkingDirectory: "/"}}
	if version >= 2 {
		c.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}
	}
	c, err = BindRuntimeSecurity(c)
	if err != nil {
		t.Fatal(err)
	}
	if version >= 3 {
		c, err = BindRuntimeRootfsView(c, &domain.AttemptRootfsViewSpec{Profile: rootfsview.ProfilePrivateDevptsV1}, "sha256:"+strings.Repeat("a", 64))
		if err != nil {
			t.Fatal(err)
		}
	}
	if version >= 4 {
		c, err = BindRuntimeWorkspace(c, workspaceRuntimeBinding(t, c), "sha256:"+strings.Repeat("a", 64))
		if err != nil {
			t.Fatal(err)
		}
	}
	if version >= 5 {
		n := outputquota.MinSpoolBytes
		c, err = BindRuntimeOutputQuota(c, &n)
		if err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// TestWallTimeHistoricalConfigWireGolden compares complete legacy bytes and evidence against actual
// Go output from clean 22b7f8b8ca63a21f88e1c661a27bce3d836955c2. The witness
// uses the same fixed inert input helper and no new wall-time implementation.
func TestWallTimeHistoricalConfigWireGolden(t *testing.T) {
	want := []struct{ payload, evidence string }{{"b62b443e9e0abdca40b3ac56825f1b6740da864f2850d95c17d93f0e7b1d1225", "5265bbcd0fe0839143461b645a8f3888faf2757e6ef19d5cd1512396dc5b1d8b"}, {"a0054d92623da3419686d11bad83fd8a33e0dd49c800845450036161f58f51ab", "859c9f399561617d94688c26ed75a0e5277b68744edf0945be5a54f9cbb6fd1c"}, {"a1380ff6f91a02207f6ba6abb95ffa957b055d3f6cfc6d1d7eb40021ea445db2", "1a24b04e39951fe0030f6147bb5aad4be93d1894bc772b90f785726673b1c925"}, {"9bdd1018926005abe4b670cd05131d40835fd77509ee3d222fb7ca365fe01c91", "7201151e0cf1b4a5cf00d54e8a38f031aa55e345dcdfc33363f770d681fe8642"}, {"e416374d8cd21e76bd682a01ea7367605abadf3e64b7b02c6fdfe068e16a0616", "99c514147a554a2c623e46b9b526ddaa221b87fcb0cbf704f8b119ba9e076dd2"}}
	for i, w := range want {
		version := i + 1
		c := wallTimeHistoricalConfig(t, version)
		c, err := BindRuntimeWallTime(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		evidence, err := RuntimeConfigEvidence(c)
		if err != nil {
			t.Fatal(err)
		}
		if int(c.SchemaVersion) != version || fmt.Sprintf("%x", sha256.Sum256(raw)) != w.payload || evidence != w.evidence {
			t.Fatalf("historical v%d bytes/evidence changed: %s %s", version, raw, evidence)
		}
		if _, err := DecodeRuntimeConfig(raw); err != nil {
			t.Fatal(err)
		}
	}
}
