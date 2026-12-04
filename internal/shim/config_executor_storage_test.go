package shim

import (
	"encoding/json"
	"mydocker/internal/domain"
	"mydocker/internal/storagepolicy"
	"reflect"
	"testing"
)

// TestExecutorStorageConfigBindsOriginalPolicy verifies production binders and
// decoder retain complete intent, clone it for PID1 and reject drift or rebinds.
func TestExecutorStorageConfigBindsOriginalPolicy(t *testing.T) {
	base := executorHistoricalConfig(t, 7)
	base.Process.Executor = &domain.ExecutorSpec{ArtifactID: "approved-executor"}
	config, err := BindRuntimeExecutor(base, executorConfigBinding(t, base))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := RuntimeConfigEvidence(config)
	config, err = BindRuntimeExecutorStorage(config, policy)
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	if before == config.WrapperEvidence {
		t.Fatal("storage omitted from wrapper evidence")
	}
	raw, _ := json.Marshal(config)
	loaded, err := DecodeRuntimeConfig(raw)
	if err != nil || !reflect.DeepEqual(loaded, config) {
		t.Fatal("storage config roundtrip", err)
	}
	spec := config.InitSpec()
	spec.Storage.Inodes++
	if config.Storage.Inodes != 256 || spec.Validate() == nil {
		t.Fatal("PID1 projection aliases or allows drift")
	}
	if _, err := BindRuntimeExecutorStorage(config, policy); err == nil {
		t.Fatal("storage rebound")
	}
	for _, key := range []string{"storage", "storage_policy_sha256"} {
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(raw, &fields)
		fields[key] = json.RawMessage("null")
		bad, _ := json.Marshal(fields)
		if _, err := DecodeRuntimeConfig(bad); err == nil {
			t.Fatal("null field accepted", key)
		}
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	var storage map[string]json.RawMessage
	_ = json.Unmarshal(fields["storage"], &storage)
	delete(storage, "soft_limits")
	fields["storage"], _ = json.Marshal(storage)
	bad, _ := json.Marshal(fields)
	if _, err := DecodeRuntimeConfig(bad); err == nil {
		t.Fatal("missing false semantic accepted")
	}
	for version := 1; version <= 7; version++ {
		old := executorHistoricalConfig(t, version)
		oldRaw, _ := json.Marshal(old)
		var rawFields map[string]json.RawMessage
		_ = json.Unmarshal(oldRaw, &rawFields)
		rawFields["storage"] = json.RawMessage("null")
		bad, _ := json.Marshal(rawFields)
		if _, err := DecodeRuntimeConfig(bad); err == nil {
			t.Fatal("old config upgraded storage", version)
		}
	}
}
