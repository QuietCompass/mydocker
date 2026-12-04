package shim

import (
	"encoding/json"
	"mydocker/internal/domain"
	"reflect"
	"strings"
	"testing"
)

// TestExecutorApplicationPolicyBindsRuntimeEvidence exercises the production
// v8 binder/decoder and InitSpec clone. A changed application budget cannot reuse
// the original wrapper evidence or accidentally change root-stream quota.
func TestExecutorApplicationPolicyBindsRuntimeEvidence(t *testing.T) {
	base := executorHistoricalConfig(t, 5)
	base.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
	binding := executorConfigBinding(t, base)
	binding.ApplicationSpool = &domain.ExecutorApplicationSpoolPolicy{Profile: domain.ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("c", 64), EncodedBytes: 4096, MaxCommands: 8, MaxActive: 2, MaxMutations: 16}
	config, err := BindRuntimeExecutor(base, binding)
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	binding.ApplicationSpool.EncodedBytes++
	if config.Executor.ApplicationSpool.EncodedBytes != 4096 {
		t.Fatal("runtime aliases catalog policy")
	}
	if !reflect.DeepEqual(config.OutputSpoolLimitBytes, base.OutputSpoolLimitBytes) || !reflect.DeepEqual(config.EffectiveOutputQuota, base.EffectiveOutputQuota) {
		t.Fatal("application budget changed root stream policy")
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := DecodeRuntimeConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	projection := loaded.InitSpec()
	projection.Executor.ApplicationSpool.MaxCommands++
	if loaded.Executor.ApplicationSpool.MaxCommands != 8 {
		t.Fatal("InitSpec aliases policy")
	}
	loaded.Executor.ApplicationSpool.MaxActive++
	raw, err = json.Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRuntimeConfig(raw); err == nil {
		t.Fatal("changed policy reused original wrapper evidence")
	}
}
