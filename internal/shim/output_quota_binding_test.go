package shim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/logstore"
	"mydocker/internal/outputquota"
)

// TestRuntimeOutputQuotaBindingUsesCompleteOriginalConfig verifies every base
// config retains nil bytes and that v5 supplies copied, exact log authority.
func TestRuntimeOutputQuotaBindingUsesCompleteOriginalConfig(t *testing.T) {
	for version := 1; version <= 4; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			config := outputQuotaConfigFixture(t, version)
			config.WrapperEvidence, _ = RuntimeConfigEvidence(config)
			before, _ := json.Marshal(config)
			binding, err := RuntimeOutputQuotaBinding(config)
			after, _ := json.Marshal(config)
			if err != nil || binding != nil || !bytes.Equal(before, after) {
				t.Fatalf("nil format or config changed: %+v %v", binding, err)
			}
			n := outputquota.MinSpoolBytes
			config, err = BindRuntimeOutputQuota(config, &n)
			if err != nil {
				t.Fatal(err)
			}
			config.WrapperEvidence, _ = RuntimeConfigEvidence(config)
			before, _ = json.Marshal(config)
			binding, err = RuntimeOutputQuotaBinding(config)
			after, _ = json.Marshal(config)
			want := logstore.QuotaBinding{Owner: config.Owner,
				Identity:              logstore.Identity{ContainerID: config.ContainerID, AttemptID: config.AttemptID},
				WrapperEvidenceSHA256: config.WrapperEvidence, Policy: *config.EffectiveOutputQuota, PolicySHA256: config.OutputQuotaSHA256}
			if err != nil || binding == nil || !reflect.DeepEqual(*binding, want) || !bytes.Equal(before, after) {
				t.Fatalf("exact binding differs: %+v %v", binding, err)
			}
			config.EffectiveOutputQuota.MaxSpoolBytes++
			if binding.Policy.MaxSpoolBytes != n {
				t.Fatal("binding aliases config policy")
			}
			binding.Policy.MaxPayloadBytes++
			if config.EffectiveOutputQuota.MaxPayloadBytes != outputquota.MaxPayloadBytes {
				t.Fatal("config aliases returned policy")
			}
		})
	}
}

// TestRuntimeOutputQuotaBindingRejectsInvalidOrResignedAuthority exercises full
// config validation independently of the correct-looking quota field subset.
func TestRuntimeOutputQuotaBindingRejectsInvalidOrResignedAuthority(t *testing.T) {
	for name, mutate := range map[string]func(*RuntimeConfig){
		"owner":        func(c *RuntimeConfig) { c.Owner.Target.ID = "foreign" },
		"attempt":      func(c *RuntimeConfig) { c.AttemptID = "foreign" },
		"policy":       func(c *RuntimeConfig) { c.EffectiveOutputQuota.MaxPayloadBytes++ },
		"intent":       func(c *RuntimeConfig) { *c.OutputSpoolLimitBytes++ },
		"quota digest": func(c *RuntimeConfig) { c.OutputQuotaSHA256 = strings.Repeat("a", 64) },
		"security":     func(c *RuntimeConfig) { c.EffectiveSecurity = nil },
		"view":         func(c *RuntimeConfig) { c.EffectiveRootfsView = nil },
		"workspace":    func(c *RuntimeConfig) { c.Workspace.Source.Data.Generation++ },
		"paths":        func(c *RuntimeConfig) { c.ControlSocket = c.LogPath },
		"keeper":       func(c *RuntimeConfig) { c.Mode = ModeKeeper },
		"old version":  func(c *RuntimeConfig) { c.SchemaVersion = WorkspaceRuntimeConfigVersion },
	} {
		t.Run(name, func(t *testing.T) {
			n := outputquota.MinSpoolBytes
			config, err := BindRuntimeOutputQuota(outputQuotaConfigFixture(t, 4), &n)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&config)
			config.WrapperEvidence, _ = RuntimeConfigEvidence(config)
			if binding, err := RuntimeOutputQuotaBinding(config); err == nil || binding != nil {
				t.Fatalf("resigned invalid config accepted: %+v %v", binding, err)
			}
		})
	}
	for _, quota := range []bool{false, true} {
		for _, stale := range []string{"", strings.Repeat("a", 64)} {
			config := outputQuotaConfigFixture(t, 1)
			if quota {
				n := outputquota.MinSpoolBytes
				var err error
				config, err = BindRuntimeOutputQuota(config, &n)
				if err != nil {
					t.Fatal(err)
				}
			}
			config.WrapperEvidence = stale
			if binding, err := RuntimeOutputQuotaBinding(config); err == nil || binding != nil || config.WrapperEvidence != stale {
				t.Fatal("missing or stale original wrapper digest was adopted or re-signed")
			}
		}
	}
}
