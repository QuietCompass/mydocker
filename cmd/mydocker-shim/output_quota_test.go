package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/logstore"
	"mydocker/internal/operation"
	"mydocker/internal/outputquota"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
)

// commandQuotaConfig creates exact config authority using the production binder,
// without a rootfs, runtime runner, namespace, cgroup or workload process.
func commandQuotaConfig(t *testing.T, quota bool) shim.RuntimeConfig {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	owner, err := ownership.NewOwnerKey("op-command-quota", operation.Target{Kind: operation.TargetContainer, ID: "container-command-quota"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	config := shim.RuntimeConfig{SchemaVersion: shim.SchemaVersion, Mode: shim.ModeInit, Owner: owner,
		SandboxID: "sandbox-command-quota", ContainerID: "container-command-quota", AttemptID: "attempt-command-quota",
		WrapperEvidence: strings.Repeat("a", 64), ControlSocket: filepath.Join(directory, "control.sock"),
		TerminalPath: filepath.Join(directory, "terminal.json"), LogPath: filepath.Join(directory, "workload.log"),
		Process: domain.ProcessSpec{Argv: []string{"/fake/workload"}}}
	if quota {
		n := outputquota.MinSpoolBytes
		config, err = shim.BindRuntimeOutputQuota(config, &n)
		if err != nil {
			t.Fatal(err)
		}
	}
	config.WrapperEvidence, err = shim.RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	return config
}

// TestInitOutputQuotaRejectsInvalidConfigBeforeEffects exercises the actual
// runInit authority check and open helper; invalid policy or wrapper evidence
// must fail before creating a spool or reaching any runtime operation.
func TestInitOutputQuotaRejectsInvalidConfigBeforeEffects(t *testing.T) {
	for _, stale := range []bool{false, true} {
		config := commandQuotaConfig(t, true)
		if stale {
			config.WrapperEvidence = strings.Repeat("a", 64)
		} else {
			config.EffectiveOutputQuota.MaxPayloadBytes++
			config.WrapperEvidence, _ = shim.RuntimeConfigEvidence(config)
		}
		if err := runInit(context.Background(), config); err == nil {
			t.Fatalf("invalid config did not fail at the immutable authority check: %v", err)
		}
		if logs, err := openInitLogStore(config); err == nil || logs != nil {
			t.Fatalf("invalid authority opened a log: %v", err)
		}
		if _, err := os.Lstat(config.LogPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid config created log: %v", err)
		}
	}
}

// TestInitOutputQuotaHeaderPrecedesGateAndPreservesEveryShortPrefix verifies the
// actual production opener commits policy first and never probes then falls back.
func TestInitOutputQuotaHeaderPrecedesGateAndPreservesEveryShortPrefix(t *testing.T) {
	config := commandQuotaConfig(t, true)
	binding, err := shim.RuntimeOutputQuotaBinding(config)
	if err != nil {
		t.Fatal(err)
	}
	logs, err := openInitLogStore(config)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := logstore.OpenReader(config.LogPath, binding.Identity, logstore.WithOutputQuota(*binding))
	if err != nil {
		t.Fatal(err)
	}
	observed, err := reader.QuotaObservation(context.Background(), nil)
	if err != nil || observed.Header.Binding != *binding || observed.Truncation != nil || observed.Final != nil {
		t.Fatalf("policy was not independently durable before a wrapper exists: %+v %v", observed, err)
	}
	if err := logs.Close(); err != nil {
		t.Fatal(err)
	}
	header, err := os.ReadFile(config.LogPath)
	if err != nil || len(header) <= 56 {
		t.Fatalf("missing encoded policy header: %d %v", len(header), err)
	}
	for cut := 1; cut < 56; cut++ {
		if err := os.WriteFile(config.LogPath, header[:cut], 0o600); err != nil {
			t.Fatal(err)
		}
		if reopened, err := openInitLogStore(config); err == nil || reopened != nil {
			t.Fatalf("accepted short bounded header: %d, %v", cut, err)
		}
		after, err := os.ReadFile(config.LogPath)
		if err != nil || !bytes.Equal(after, header[:cut]) {
			t.Fatalf("short header %d repaired or changed: %v", cut, err)
		}
	}
}

// TestInitNilOutputQuotaPreservesLegacyLogBytes compares the real init opener
// against direct historical Open, including data frames and the legacy footer.
func TestInitNilOutputQuotaPreservesLegacyLogBytes(t *testing.T) {
	config := commandQuotaConfig(t, false)
	actual, err := openInitLogStore(config)
	if err != nil {
		t.Fatal(err)
	}
	identity := logstore.Identity{ContainerID: config.ContainerID, AttemptID: config.AttemptID}
	legacyPath := filepath.Join(filepath.Dir(config.LogPath), "legacy.log")
	legacy, err := logstore.Open(legacyPath, identity)
	if err != nil {
		t.Fatal(err)
	}
	request := logstore.SealRequest{Owner: config.Owner, Identity: identity, WrapperEvidenceSHA256: config.WrapperEvidence, TerminalSHA256: strings.Repeat("b", 64)}
	for _, store := range []*logstore.Store{actual, legacy} {
		if _, err := store.Append(logstore.StreamStdout, []byte{'a', 0, 'b'}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Seal(request); err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
	a, err := os.ReadFile(config.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(legacyPath)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("nil quota changed v1/v2 bytes: %v", err)
	}
}

// commandQuotaRunner emits deterministic bytes through both production writers
// and returns a fake terminal child, never spawning or signaling a host process.
type commandQuotaRunner struct {
	stdout []byte
	stderr []byte
}

// Start exercises full-consume semantics when the shared budget discards bytes.
func (runner commandQuotaRunner) Start(_ domain.ProcessSpec, stdout, stderr io.Writer) (shim.Child, error) {
	for _, stream := range []struct {
		writer  io.Writer
		payload []byte
	}{{stdout, runner.stdout}, {stderr, runner.stderr}} {
		if n, err := stream.writer.Write(stream.payload); err != nil || n != len(stream.payload) {
			return nil, shim.NewPreExecChildStartError(errors.Join(fmt.Errorf("consumed %d of %d", n, len(stream.payload)), err))
		}
	}
	return commandOutputChild{identity: shim.ChildIdentity{Handle: "command-quota-fake-child", EvidenceSHA256: strings.Repeat("b", 64)}}, nil
}

// TestInitQuotaWiringFinalizesBothStreamsFromTheSameStore connects actual config
// opening, production writers and finalizer with injected rootfs/child evidence.
// It verifies complete and truncated results without claiming kernel execution.
func TestInitQuotaWiringFinalizesBothStreamsFromTheSameStore(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		t.Run(fmt.Sprint(truncated), func(t *testing.T) {
			config := commandQuotaConfig(t, true)
			binding, err := shim.RuntimeOutputQuotaBinding(config)
			if err != nil {
				t.Fatal(err)
			}
			logs, err := openInitLogStore(config)
			if err != nil {
				t.Fatal(err)
			}
			defer logs.Close()
			terminal, err := shim.NewFileTerminalStore(config.TerminalPath)
			if err != nil {
				t.Fatal(err)
			}
			runner := commandQuotaRunner{stdout: []byte{'o', 0, 'u', 't'}, stderr: []byte("stderr\n")}
			if truncated {
				runner.stdout = bytes.Repeat([]byte("output"), int(outputquota.MinSpoolBytes))
			}
			wrapper, err := newLoggedInitWrapper(config.InitSpec(), runner, terminal, commandOutputRootfs{}, logs)
			if err != nil {
				t.Fatal(err)
			}
			rootfs := shim.RootfsRequest{SourceID: "fixture-rootfs", Source: isolation.RootfsConfig{AllowedRoot: "/fixture", Rootfs: "/fixture/rootfs"},
				PIDNamespaceInode: 11, MountNamespaceInode: 12, ConfigurationSHA256: strings.Repeat("c", 64)}
			if _, err := wrapper.PrepareRootfs(rootfs); err != nil {
				t.Fatal(err)
			}
			if _, err := wrapper.Release(); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(2 * time.Second)
			for {
				observed, err := wrapper.Inspect()
				if err == nil && observed.State == shim.StateTerminal {
					break
				}
				if !time.Now().Before(deadline) {
					t.Fatalf("fake terminal did not publish: %+v %v", observed, err)
				}
				time.Sleep(time.Millisecond)
			}
			record, found, err := terminal.Load()
			if err != nil || !found || wrapper.OutputSealError() != nil {
				t.Fatalf("terminal/output: %t %v %v", found, err, wrapper.OutputSealError())
			}
			reader, err := logstore.OpenReader(config.LogPath, binding.Identity, logstore.WithOutputQuota(*binding))
			if err != nil {
				t.Fatal(err)
			}
			request := logstore.SealRequest{Owner: config.Owner, Identity: binding.Identity, WrapperEvidenceSHA256: config.WrapperEvidence, TerminalSHA256: record.ChecksumSHA256}
			observed, err := reader.QuotaObservation(context.Background(), &request)
			if err != nil || observed.Final == nil || !observed.Final.DroppedCountsExact {
				t.Fatalf("missing exact final: %+v %v", observed, err)
			}
			if truncated {
				if observed.Truncation == nil || observed.Final.State != "truncated" || observed.Final.StdoutDroppedBytes == 0 || observed.Final.StderrDroppedBytes != uint64(len(runner.stderr)) {
					t.Fatalf("shared budget loss not represented: %+v", observed)
				}
			} else if observed.Truncation != nil || observed.Final.State != "complete" || observed.Final.Inventory.StdoutBytes != uint64(len(runner.stdout)) || observed.Final.Inventory.StderrBytes != uint64(len(runner.stderr)) {
				t.Fatalf("complete output changed: %+v", observed)
			}
			if _, err := reader.Completion(context.Background(), request); !errors.Is(err, logstore.ErrQuotaRequired) {
				t.Fatalf("quota result converted to a legacy footer: %v", err)
			}
			stat, err := os.Stat(config.LogPath)
			if err != nil || stat.Size() > *config.OutputSpoolLimitBytes {
				t.Fatalf("encoded spool exceeded budget: %v %v", stat, err)
			}
		})
	}
}
