package shim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/outputquota"
)

// outputQuotaConfigFixture provides legacy, security, view and Workspace launch
// configurations using production binders but no process or namespace actions.
func outputQuotaConfigFixture(t *testing.T, version int) RuntimeConfig {
	t.Helper()
	switch version {
	case 1:
		return securityConfigFixture(t)
	case 2:
		config := securityConfigFixture(t)
		config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
		bound, err := BindRuntimeSecurity(config)
		if err != nil {
			t.Fatal(err)
		}
		return bound
	case 3:
		return viewRuntimeConfigFixture(t)
	case 4:
		return workspaceRuntimeConfig(t, true)
	}
	t.Fatal("unexpected fixture version")
	return RuntimeConfig{}
}

// TestOutputQuotaRuntimeVersionsAndExactFileReplay retains nil byte/hash
// behavior and enforces complete v5 policy plus original intent after reopen.
func TestOutputQuotaRuntimeVersionsAndExactFileReplay(t *testing.T) {
	for version := 1; version <= 4; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			base := outputQuotaConfigFixture(t, version)
			before, _ := json.Marshal(base)
			beforeDigest, _ := RuntimeConfigEvidence(base)
			unchanged, err := BindRuntimeOutputQuota(base, nil)
			if err != nil {
				t.Fatal(err)
			}
			after, _ := json.Marshal(unchanged)
			afterDigest, _ := RuntimeConfigEvidence(unchanged)
			if !bytes.Equal(before, after) || beforeDigest != afterDigest {
				t.Fatal("nil changed historical intent")
			}
			for _, field := range []string{"output_spool_limit_bytes", "effective_output_quota", "output_quota_sha256"} {
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(before, &fields)
				fields[field] = json.RawMessage("null")
				bad, _ := json.Marshal(fields)
				if _, err := DecodeRuntimeConfig(bad); err == nil {
					t.Fatalf("v%d accepted %s null", version, field)
				}
			}
			n := outputquota.MinSpoolBytes
			config, err := BindRuntimeOutputQuota(base, &n)
			if err != nil {
				t.Fatal(err)
			}
			n++
			if *config.OutputSpoolLimitBytes != outputquota.MinSpoolBytes {
				t.Fatal("config aliases input")
			}
			config.WrapperEvidence, err = RuntimeConfigEvidence(config)
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(config)
			path := filepath.Join(filepath.Dir(config.ControlSocket), "quota-config.json")
			if err := os.WriteFile(path, encoded, 0o600); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				loaded, err := LoadRuntimeConfig(path)
				if err != nil || !reflect.DeepEqual(loaded, config) {
					t.Fatalf("reopen: %+v %v", loaded, err)
				}
			}
			if _, err := BindRuntimeOutputQuota(config, nil); err == nil {
				t.Fatal("quota removed by replay")
			}
			if _, err := BindRuntimeSecurity(config); err == nil {
				t.Fatal("security rebound after quota")
			}
			for _, field := range []string{"schema_version", "profile", "max_spool_bytes", "control_reserve_bytes", "max_control_record_bytes", "max_control_records", "max_payload_bytes", "overflow"} {
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(encoded, &fields)
				var policy map[string]json.RawMessage
				_ = json.Unmarshal(fields["effective_output_quota"], &policy)
				delete(policy, field)
				fields["effective_output_quota"], _ = json.Marshal(policy)
				bad, _ := json.Marshal(fields)
				if _, err := DecodeRuntimeConfig(bad); err == nil {
					t.Fatalf("accepted missing policy %s", field)
				}
			}
			bad := config
			policy := config.EffectiveOutputQuota.Clone()
			bad.EffectiveOutputQuota = &policy
			bad.EffectiveOutputQuota.MaxPayloadBytes++
			bad.WrapperEvidence, _ = RuntimeConfigEvidence(bad)
			if bad.Validate() == nil {
				t.Fatal("re-signed weakened policy accepted")
			}
		})
	}
}
