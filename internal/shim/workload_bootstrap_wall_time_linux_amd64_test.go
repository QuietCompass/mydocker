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
	"mydocker/internal/walltime"
)

// wallTimeBootstrapFixture applies only immutable v6 configuration; this helper
// never starts the bootstrap or invokes a security or clock syscall.
func wallTimeBootstrapFixture(t *testing.T, p WorkloadBootstrapPayload, n int64) WorkloadBootstrapPayload {
	t.Helper()
	var err error
	p.Config, err = BindRuntimeWallTime(p.Config, &n)
	if err != nil {
		t.Fatal(err)
	}
	p.Config.WrapperEvidence, err = RuntimeConfigEvidence(p.Config)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestWorkloadBootstrapCarriesCompleteWallTimeConfig preserves full v6 policy
// and all optional quota/view/Workspace modes through the real bootstrap codec.
func TestWorkloadBootstrapCarriesCompleteWallTimeConfig(t *testing.T) {
	for _, n := range []int64{walltime.MinLimitMilliseconds, walltime.MaxLimitMilliseconds} {
		bases := []WorkloadBootstrapPayload{workloadBootstrapFixture(t)}
		view := workloadBootstrapFixture(t)
		var err error
		view.Config, err = BindRuntimeRootfsView(view.Config, &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}, "sha256:"+strings.Repeat("a", 64))
		if err != nil {
			t.Fatal(err)
		}
		bases = append(bases, view)
		for _, withView := range []bool{false, true} {
			for _, mode := range []domain.WorkspaceMode{domain.WorkspaceReadWrite, domain.WorkspaceReadOnly} {
				bases = append(bases, workspaceBootstrapFixture(t, withView, mode))
			}
		}
		for i, base := range bases {
			for _, quota := range []bool{false, true} {
				t.Run(fmt.Sprintf("limit=%d/base=%d/quota=%v", n, i, quota), func(t *testing.T) {
					if quota {
						base = quotaBootstrapFixture(t, base, outputquota.MinSpoolBytes)
					}
					payload := wallTimeBootstrapFixture(t, base, n)
					encoded, digest, err := encodeWorkloadBootstrapPayload(payload)
					if err != nil {
						t.Fatal(err)
					}
					decoded, err := decodeWorkloadBootstrapPayload(encoded, digest)
					if err != nil || !reflect.DeepEqual(decoded, payload) {
						t.Fatalf("v6 changed: %+v %v", decoded, err)
					}
				})
			}
		}
	}
}

// TestWorkloadBootstrapWallTimeRejectsResignedMismatch keeps the v6 codec from
// bypassing original cgroup, security, quota, Workspace or complete time policy.
func TestWorkloadBootstrapWallTimeRejectsResignedMismatch(t *testing.T) {
	for name, mutate := range map[string]func(*WorkloadBootstrapPayload){
		"intent":    func(p *WorkloadBootstrapPayload) { p.Config.WallTimeLimitMilliseconds = nil },
		"policy":    func(p *WorkloadBootstrapPayload) { p.Config.EffectiveWallTime = nil },
		"clock":     func(p *WorkloadBootstrapPayload) { p.Config.EffectiveWallTime.Clock = "monotonic" },
		"digest":    func(p *WorkloadBootstrapPayload) { p.Config.WallTimeSHA256 = "" },
		"security":  func(p *WorkloadBootstrapPayload) { p.Config.Process.Security = nil },
		"root":      func(p *WorkloadBootstrapPayload) { p.Config.Process.Security.UID = 0 },
		"quota":     func(p *WorkloadBootstrapPayload) { p.Config.EffectiveOutputQuota = nil },
		"lease":     func(p *WorkloadBootstrapPayload) { p.Config.Workspace.AttemptID = "foreign" },
		"view":      func(p *WorkloadBootstrapPayload) { p.Config.EffectiveRootfsView = nil },
		"downgrade": func(p *WorkloadBootstrapPayload) { p.Config.SchemaVersion = OutputQuotaRuntimeConfigVersion },
		"future":    func(p *WorkloadBootstrapPayload) { p.Config.SchemaVersion++ },
		"cgroup":    func(p *WorkloadBootstrapPayload) { p.Cgroup += "0" },
		"keeper":    func(p *WorkloadBootstrapPayload) { p.Config.Mode = ModeKeeper },
	} {
		t.Run(name, func(t *testing.T) {
			p := wallTimeBootstrapFixture(t, quotaBootstrapFixture(t, workspaceBootstrapFixture(t, true, domain.WorkspaceReadWrite), outputquota.MinSpoolBytes), walltime.MinLimitMilliseconds)
			mutate(&p)
			p.Config.WrapperEvidence, _ = RuntimeConfigEvidence(p.Config)
			if _, _, err := encodeWorkloadBootstrapPayload(p); err == nil {
				t.Fatal("resigned invalid v6 accepted")
			}
		})
	}
}

// TestWorkloadBootstrapWallTimeRejectsRawOmissions verifies strict nested policy
// completeness even when a caller recomputes the enclosing bootstrap digest.
func TestWorkloadBootstrapWallTimeRejectsRawOmissions(t *testing.T) {
	p := wallTimeBootstrapFixture(t, quotaBootstrapFixture(t, workspaceBootstrapFixture(t, true, domain.WorkspaceReadOnly), outputquota.MinSpoolBytes), walltime.MinLimitMilliseconds)
	encoded, _, err := encodeWorkloadBootstrapPayload(p)
	if err != nil {
		t.Fatal(err)
	}
	paths := [][]string{{"config", "wall_time_limit_ms"}, {"config", "effective_wall_time"}, {"config", "wall_time_sha256"}, {"config", "workspace", "source", "storage_root", "generation"}, {"config", "effective_security", "capabilities", "permitted"}, {"config", "effective_rootfs_view", "mount_nodev"}, {"config", "effective_output_quota", "control_reserve_bytes"}}
	for _, key := range []string{"schema_version", "profile", "limit_milliseconds", "clock", "start_boundary", "end_boundary", "expiry_action"} {
		paths = append(paths, []string{"config", "effective_wall_time", key})
	}
	for _, path := range paths {
		for _, raw := range []json.RawMessage{nil, json.RawMessage("null")} {
			changed := editRuntimePolicyField(t, encoded, path, raw)
			digest := sha256.Sum256(changed)
			if _, err := decodeWorkloadBootstrapPayload(changed, hex.EncodeToString(digest[:])); err == nil {
				t.Fatalf("invalid v6 accepted %v=%s", path, raw)
			}
		}
	}
}
