//go:build linux && amd64

package shim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/outputquota"
	"mydocker/internal/security"
	"mydocker/internal/walltime"
)

// ioBootstrapFixture applies the production v7 binder and complete config digest
// to a valid restricted private-devpts payload; no process or cgroup is created.
func ioBootstrapFixture(t *testing.T, p WorkloadBootstrapPayload) WorkloadBootstrapPayload {
	t.Helper()
	p.Config.Process.WorkingDirectory = "/workspace"
	p.Config.Process.Environment = []domain.EnvVar{{Name: "VALUE", Value: "a=b c"}}
	policy := testIOPolicy()
	var err error
	p.Config, err = BindRuntimeIO(p.Config, &policy)
	if err != nil {
		t.Fatal(err)
	}
	p.Config.WrapperEvidence, err = RuntimeConfigEvidence(p.Config)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// ioCodecBootstrapSystem exercises the real byte decoder inside bootstrap while
// all irreversible FD/security/exec actions remain explicitly simulated.
type ioCodecBootstrapSystem struct {
	*fakeWorkloadBootstrapSystem
	raw     []byte
	applied security.Policy
}

// ReadPayload decodes the supplied exact bytes after the recorded release gate.
func (s *ioCodecBootstrapSystem) ReadPayload(fd int, digest string) (WorkloadBootstrapPayload, error) {
	if err := s.call(fmt.Sprintf("payload:%d", fd)); err != nil {
		return WorkloadBootstrapPayload{}, err
	}
	return decodeWorkloadBootstrapPayload(s.raw, digest)
}

// Apply records the exact final policy and retains the existing fake validation.
func (s *ioCodecBootstrapSystem) Apply(policy security.Policy) error {
	s.applied = policy.Clone()
	return s.fakeWorkloadBootstrapSystem.Apply(policy)
}

// TestWorkloadBootstrapIOCodecReachesExactExec binds full v7 bytes through the
// real decoder and bootstrap ordering to the final structured argv and security
// profile. A fake exec error is required: an ordinary test cannot claim exec-stop.
func TestWorkloadBootstrapIOCodecReachesExactExec(t *testing.T) {
	view := workloadBootstrapFixture(t)
	var err error
	view.Config, err = BindRuntimeRootfsView(view.Config, &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}, "sha256:"+strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	bases := []WorkloadBootstrapPayload{view, workspaceBootstrapFixture(t, true, domain.WorkspaceReadOnly), workspaceBootstrapFixture(t, true, domain.WorkspaceReadWrite)}
	for i, base := range bases {
		for _, quota := range []bool{false, true} {
			for _, wall := range []bool{false, true} {
				t.Run(fmt.Sprintf("base=%d/quota=%v/wall=%v", i, quota, wall), func(t *testing.T) {
					p := base
					if quota {
						p = quotaBootstrapFixture(t, p, outputquota.MinSpoolBytes)
					}
					if wall {
						p = wallTimeBootstrapFixture(t, p, walltime.MinLimitMilliseconds)
					}
					p = ioBootstrapFixture(t, p)
					raw, digest, err := encodeWorkloadBootstrapPayload(p)
					if err != nil {
						t.Fatal(err)
					}
					decoded, err := decodeWorkloadBootstrapPayload(raw, digest)
					if err != nil || !reflect.DeepEqual(decoded, p) {
						t.Fatal("full v7 payload changed", err)
					}
					s := &ioCodecBootstrapSystem{fakeWorkloadBootstrapSystem: newFakeWorkloadBootstrap(p), raw: raw}
					s.fail = "exec"
					if err := runWorkloadBootstrap(digest, s); !errors.Is(err, errFakeWorkloadBootstrap) {
						t.Fatal("did not reach simulated final exec", err)
					}
					want := []string{"cloexec:3", "cloexec:4", "cloexec:5", "cloexec:6", "close:3", "release:6", "payload:4", "close:4", "cgroup", "apply", "chdir", "exec"}
					if !reflect.DeepEqual(s.calls, want) || !reflect.DeepEqual(s.applied, *p.Config.EffectiveSecurity) || s.executable != p.Config.Process.Argv[0] || !reflect.DeepEqual(s.argv, p.Config.Process.Argv) {
						t.Fatal("v7 bootstrap changed final security, argv or ordering", s.calls)
					}
					env := make([]string, len(p.Config.Process.Environment))
					for j, v := range p.Config.Process.Environment {
						env[j] = v.Name + "=" + v.Value
					}
					if !reflect.DeepEqual(s.environ, env) || len(s.failures) != 1 || s.failures[0].PayloadSHA256 != digest {
						t.Fatal("v7 environment or failure binding changed")
					}
				})
			}
		}
	}
}

// TestWorkloadBootstrapIORejectsResignedMismatch keeps complete config/security,
// four-axis policy, exact cgroup and old optional bindings mandatory under v7.
func TestWorkloadBootstrapIORejectsResignedMismatch(t *testing.T) {
	for name, mutate := range map[string]func(*WorkloadBootstrapPayload){
		"missing io":       func(p *WorkloadBootstrapPayload) { p.Config.IO = nil },
		"missing digest":   func(p *WorkloadBootstrapPayload) { p.Config.IOPolicySHA256 = "" },
		"policy drift":     func(p *WorkloadBootstrapPayload) { p.Config.IO.ReadBytesPerSecond.Value++ },
		"missing security": func(p *WorkloadBootstrapPayload) { p.Config.EffectiveSecurity = nil },
		"root":             func(p *WorkloadBootstrapPayload) { p.Config.Process.Security.UID = 0 },
		"view":             func(p *WorkloadBootstrapPayload) { p.Config.EffectiveRootfsView = nil },
		"workspace":        func(p *WorkloadBootstrapPayload) { p.Config.Workspace.AttemptID = "foreign" },
		"quota":            func(p *WorkloadBootstrapPayload) { p.Config.EffectiveOutputQuota = nil },
		"walltime":         func(p *WorkloadBootstrapPayload) { p.Config.EffectiveWallTime = nil },
		"downgrade":        func(p *WorkloadBootstrapPayload) { p.Config.SchemaVersion = WallTimeRuntimeConfigVersion },
		"future":           func(p *WorkloadBootstrapPayload) { p.Config.SchemaVersion = IORuntimeConfigVersion + 1 },
		"keeper":           func(p *WorkloadBootstrapPayload) { p.Config.Mode = ModeKeeper },
		"cgroup":           func(p *WorkloadBootstrapPayload) { p.Cgroup += "0" },
	} {
		t.Run(name, func(t *testing.T) {
			p := ioBootstrapFixture(t, wallTimeBootstrapFixture(t, quotaBootstrapFixture(t, workspaceBootstrapFixture(t, true, domain.WorkspaceReadWrite), outputquota.MinSpoolBytes), walltime.MinLimitMilliseconds))
			mutate(&p)
			p.Config.WrapperEvidence, _ = RuntimeConfigEvidence(p.Config)
			if _, _, err := encodeWorkloadBootstrapPayload(p); err == nil {
				t.Fatal("resigned invalid v7 encoded")
			}
			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256(raw)
			s := &ioCodecBootstrapSystem{fakeWorkloadBootstrapSystem: newFakeWorkloadBootstrap(p), raw: raw}
			if err := runWorkloadBootstrap(hex.EncodeToString(hash[:]), s); err == nil {
				t.Fatal("invalid v7 bootstrap succeeded")
			}
			for _, call := range s.calls {
				if call == "apply" || call == "exec" {
					t.Fatal("invalid v7 reached security or exec", s.calls)
				}
			}
		})
	}
}

// TestWorkloadBootstrapIORejectsRawOmissions rejects missing/null zero-valued
// axes and policies even after a new outer byte digest; wrapper evidence and all
// historical schema restrictions are still independently checked.
func TestWorkloadBootstrapIORejectsRawOmissions(t *testing.T) {
	p := ioBootstrapFixture(t, workspaceBootstrapFixture(t, true, domain.WorkspaceReadOnly))
	raw, digest, err := encodeWorkloadBootstrapPayload(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeWorkloadBootstrapPayload(append(append([]byte(nil), raw...), ' '), digest); err == nil {
		t.Fatal("outer digest mismatch accepted")
	}
	paths := [][]string{{"config", "io"}, {"config", "io_policy_sha256"}, {"config", "io", "profile"}, {"config", "effective_security", "capabilities", "permitted"}, {"config", "effective_rootfs_view", "mount_nodev"}}
	for _, axis := range []string{"read_bytes_per_second", "write_bytes_per_second", "read_iops", "write_iops"} {
		paths = append(paths, []string{"config", "io", axis})
		for _, field := range []string{"unlimited", "value"} {
			paths = append(paths, []string{"config", "io", axis, field})
		}
	}
	for _, path := range paths {
		for _, value := range []json.RawMessage{nil, json.RawMessage("null")} {
			changed := editRuntimePolicyField(t, raw, path, value)
			sum := sha256.Sum256(changed)
			if _, err := decodeWorkloadBootstrapPayload(changed, hex.EncodeToString(sum[:])); err == nil {
				t.Fatal("v7 omitted/null field accepted", path, string(value))
			}
		}
	}
	changed := p
	changed.Config.Process.Argv = []string{"/bin/replaced"}
	if _, _, err := encodeWorkloadBootstrapPayload(changed); err == nil {
		t.Fatal("wrapper digest mismatch accepted")
	}
}
