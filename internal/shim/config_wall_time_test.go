package shim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mydocker/internal/domain"
	"mydocker/internal/outputquota"
	"mydocker/internal/walltime"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// wallTimeConfigBase constructs all existing versions with pure production
// binders. Version 5 also retains an actual independent encoded spool policy.
func wallTimeConfigBase(t *testing.T, version int) RuntimeConfig {
	t.Helper()
	if version < 5 {
		return outputQuotaConfigFixture(t, version)
	}
	c := workspaceRuntimeConfig(t, true)
	n := outputquota.MinSpoolBytes
	c, err := BindRuntimeOutputQuota(c, &n)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestWallTimeConfigVersionsAndReplay keeps all prior bytes on nil, forbids old
// raw vocabulary, and validates complete v6 intent after real private-file reopen.
func TestWallTimeConfigVersionsAndReplay(t *testing.T) {
	for version := 1; version <= 5; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			base := wallTimeConfigBase(t, version)
			before, _ := json.Marshal(base)
			digest, _ := RuntimeConfigEvidence(base)
			same, err := BindRuntimeWallTime(base, nil)
			if err != nil {
				t.Fatal(err)
			}
			after, _ := json.Marshal(same)
			afterDigest, _ := RuntimeConfigEvidence(same)
			if !bytes.Equal(before, after) || digest != afterDigest {
				t.Fatal("nil changed old config")
			}
			for _, key := range []string{"wall_time_limit_ms", "effective_wall_time", "wall_time_sha256"} {
				var raw map[string]json.RawMessage
				_ = json.Unmarshal(before, &raw)
				raw[key] = json.RawMessage("null")
				bad, _ := json.Marshal(raw)
				if _, err := DecodeRuntimeConfig(bad); err == nil {
					t.Fatalf("old v%d accepted %s", version, key)
				}
			}
			n := walltime.MinLimitMilliseconds
			if version == 1 {
				if _, err := BindRuntimeWallTime(base, &n); err == nil {
					t.Fatal("accepted legacy root process")
				}
				return
			}
			c, err := BindRuntimeWallTime(base, &n)
			if err != nil {
				t.Fatal(err)
			}
			n++
			if c.SchemaVersion != WallTimeRuntimeConfigVersion || *c.WallTimeLimitMilliseconds != walltime.MinLimitMilliseconds {
				t.Fatal("lost copied intent")
			}
			c.WrapperEvidence, err = RuntimeConfigEvidence(c)
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(c)
			path := filepath.Join(filepath.Dir(c.ControlSocket), "wall-time-config.json")
			if err := os.WriteFile(path, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				loaded, err := LoadRuntimeConfig(path)
				if err != nil || !reflect.DeepEqual(loaded, c) {
					t.Fatalf("reopen %+v %v", loaded, err)
				}
			}
			for _, limit := range []*int64{nil, &n} {
				if _, err := BindRuntimeWallTime(c, limit); err == nil {
					t.Fatal("rebound policy")
				}
			}
			if _, err := BindRuntimeOutputQuota(c, nil); err == nil {
				t.Fatal("rebound earlier quota layer")
			}
			if version == 5 && (c.OutputSpoolLimitBytes == nil || c.EffectiveOutputQuota == nil || !reflect.DeepEqual(c.Workspace, base.Workspace)) {
				t.Fatal("lost older features")
			}
			for _, key := range []string{"schema_version", "profile", "limit_milliseconds", "clock", "start_boundary", "end_boundary", "expiry_action"} {
				for _, null := range []bool{false, true} {
					var raw map[string]json.RawMessage
					_ = json.Unmarshal(encoded, &raw)
					var policy map[string]json.RawMessage
					_ = json.Unmarshal(raw["effective_wall_time"], &policy)
					if null {
						policy[key] = json.RawMessage("null")
					} else {
						delete(policy, key)
					}
					raw["effective_wall_time"], _ = json.Marshal(policy)
					bad, _ := json.Marshal(raw)
					if _, err := DecodeRuntimeConfig(bad); err == nil {
						t.Fatalf("accepted missing/null %s", key)
					}
				}
			}
			changed := c
			policy := c.EffectiveWallTime.Clone()
			changed.EffectiveWallTime = &policy
			policy.Clock = "monotonic"
			changed.WrapperEvidence, _ = RuntimeConfigEvidence(changed)
			if changed.Validate() == nil {
				t.Fatal("re-signed clock weakened policy")
			}
			changed = c
			changed.Process = c.Process.Clone()
			changed.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 0, GID: 1}
			changed.WrapperEvidence, _ = RuntimeConfigEvidence(changed)
			if changed.Validate() == nil {
				t.Fatal("re-signed root identity accepted")
			}
		})
	}
}
