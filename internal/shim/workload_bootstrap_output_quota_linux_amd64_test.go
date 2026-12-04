//go:build linux && amd64

package shim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/outputquota"
)

// quotaBootstrapFixture binds the real v5 policy onto an otherwise complete
// bootstrap payload; it performs only pure config/codec operations.
func quotaBootstrapFixture(t *testing.T, payload WorkloadBootstrapPayload, n int64) WorkloadBootstrapPayload {
	t.Helper()
	var err error
	payload.Config, err = BindRuntimeOutputQuota(payload.Config, &n)
	if err != nil {
		t.Fatal(err)
	}
	payload.Config.WrapperEvidence, err = RuntimeConfigEvidence(payload.Config)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// TestWorkloadBootstrapCarriesCompleteOutputQuotaConfig reproduces the v5
// version gate for restricted/view/Workspace RW/RO configs at both policy limits.
func TestWorkloadBootstrapCarriesCompleteOutputQuotaConfig(t *testing.T) {
	for _, n := range []int64{outputquota.MinSpoolBytes, outputquota.MaxSpoolBytes} {
		payloads := []WorkloadBootstrapPayload{workloadBootstrapFixture(t)}
		view := workloadBootstrapFixture(t)
		var err error
		view.Config, err = BindRuntimeRootfsView(view.Config, &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}, "sha256:"+strings.Repeat("a", 64))
		if err != nil {
			t.Fatal(err)
		}
		payloads = append(payloads, view)
		for _, withView := range []bool{false, true} {
			for _, mode := range []domain.WorkspaceMode{domain.WorkspaceReadWrite, domain.WorkspaceReadOnly} {
				payloads = append(payloads, workspaceBootstrapFixture(t, withView, mode))
			}
		}
		for i, base := range payloads {
			t.Run(fmt.Sprintf("limit=%d/base=%d", n, i), func(t *testing.T) {
				payload := quotaBootstrapFixture(t, base, n)
				encoded, digest, err := encodeWorkloadBootstrapPayload(payload)
				if err != nil {
					t.Fatalf("complete restricted v5 cannot reach bootstrap: %v", err)
				}
				decoded, err := decodeWorkloadBootstrapPayload(encoded, digest)
				if err != nil || !reflect.DeepEqual(decoded, payload) {
					t.Fatalf("v5 complete config changed: %+v %v", decoded, err)
				}
			})
		}
	}
}

// TestWorkloadBootstrapQuotaRejectsResignedMismatch keeps v5 from bypassing
// security, Workspace, view, cgroup or complete output policy checks.
func TestWorkloadBootstrapQuotaRejectsResignedMismatch(t *testing.T) {
	for name, mutate := range map[string]func(*WorkloadBootstrapPayload){
		"intent":          func(p *WorkloadBootstrapPayload) { p.Config.OutputSpoolLimitBytes = nil },
		"policy":          func(p *WorkloadBootstrapPayload) { p.Config.EffectiveOutputQuota = nil },
		"policy drift":    func(p *WorkloadBootstrapPayload) { p.Config.EffectiveOutputQuota.MaxPayloadBytes++ },
		"digest":          func(p *WorkloadBootstrapPayload) { p.Config.OutputQuotaSHA256 = "" },
		"security intent": func(p *WorkloadBootstrapPayload) { p.Config.Process.Security = nil },
		"security policy": func(p *WorkloadBootstrapPayload) { p.Config.EffectiveSecurity = nil },
		"lease":           func(p *WorkloadBootstrapPayload) { p.Config.Workspace.AttemptID = "foreign" },
		"view":            func(p *WorkloadBootstrapPayload) { p.Config.EffectiveRootfsView = nil },
		"downgrade":       func(p *WorkloadBootstrapPayload) { p.Config.SchemaVersion = WorkspaceRuntimeConfigVersion },
		"future":          func(p *WorkloadBootstrapPayload) { p.Config.SchemaVersion++ },
		"cgroup":          func(p *WorkloadBootstrapPayload) { p.Cgroup += "0" },
		"keeper":          func(p *WorkloadBootstrapPayload) { p.Config.Mode = ModeKeeper },
	} {
		t.Run(name, func(t *testing.T) {
			payload := quotaBootstrapFixture(t, workspaceBootstrapFixture(t, true, domain.WorkspaceReadWrite), outputquota.MinSpoolBytes)
			mutate(&payload)
			payload.Config.WrapperEvidence, _ = RuntimeConfigEvidence(payload.Config)
			if _, _, err := encodeWorkloadBootstrapPayload(payload); err == nil {
				t.Fatal("resigned incomplete v5 bootstrap accepted")
			}
		})
	}
}

// TestWorkloadBootstrapQuotaRejectsRawOmissions verifies nested strict JSON is
// preserved through the bootstrap codec even when outer bytes are rehashed.
func TestWorkloadBootstrapQuotaRejectsRawOmissions(t *testing.T) {
	payload := quotaBootstrapFixture(t, workspaceBootstrapFixture(t, true, domain.WorkspaceReadOnly), outputquota.MinSpoolBytes)
	encoded, _, err := encodeWorkloadBootstrapPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	paths := [][]string{{"config", "output_spool_limit_bytes"}, {"config", "effective_output_quota"}, {"config", "output_quota_sha256"},
		{"config", "workspace", "source", "storage_root", "generation"}, {"config", "effective_security", "capabilities", "permitted"}, {"config", "effective_rootfs_view", "mount_nodev"}}
	for _, field := range []string{"schema_version", "profile", "max_spool_bytes", "control_reserve_bytes", "max_control_record_bytes", "max_control_records", "max_payload_bytes", "overflow"} {
		paths = append(paths, []string{"config", "effective_output_quota", field})
	}
	for _, path := range paths {
		for _, raw := range []json.RawMessage{nil, json.RawMessage("null")} {
			changed := editRuntimePolicyField(t, encoded, path, raw)
			digest := sha256.Sum256(changed)
			if _, err := decodeWorkloadBootstrapPayload(changed, hex.EncodeToString(digest[:])); err == nil {
				t.Fatalf("incomplete v5 bootstrap accepted %v = %s", path, raw)
			}
		}
	}
}

// TestOutputQuotaWithoutSecurityRetainsLegacyRunner ensures v5 is an output
// policy, not an implicit restricted profile; selecting the runner executes nothing.
func TestOutputQuotaWithoutSecurityRetainsLegacyRunner(t *testing.T) {
	config := outputQuotaConfigFixture(t, 1)
	n := outputquota.MinSpoolBytes
	var err error
	config, err = BindRuntimeOutputQuota(config, &n)
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, _ = RuntimeConfigEvidence(config)
	runner, closeRunner, err := NewRuntimeChildRunner(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := closeRunner(); err != nil {
		t.Fatal(err)
	}
	if _, ok := runner.(OSChildRunner); !ok {
		t.Fatalf("nil security changed trusted runner: %T", runner)
	}
	payload := workloadBootstrapFixture(t)
	payload.Config = config
	if _, _, err := encodeWorkloadBootstrapPayload(payload); err == nil {
		t.Fatal("nil security entered restricted bootstrap")
	}
}
