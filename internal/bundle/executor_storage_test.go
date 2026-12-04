//go:build linux

package bundle

import (
	"context"
	"encoding/json"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/walltime"
	"reflect"
	"testing"
)

// TestExecutorStorageBundlePublication exercises the real immutable Builder,
// including same-input replay, changed policy refusal and reopened exact bytes.
func TestExecutorStorageBundlePublication(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	input = executorBundleInput(t, privateViewBundleInput(input))
	policy, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256})
	if err != nil {
		t.Fatal(err)
	}
	input.Limits.Storage = &policy
	first, err := builder.Build(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if first.Bundle.SchemaVersion != 8 || !reflect.DeepEqual(first.Bundle.Limits.Storage, &policy) {
		t.Fatal("published policy missing")
	}
	second, err := builder.Build(context.Background(), input)
	if err != nil || !second.Reused {
		t.Fatal("exact replay failed", err)
	}
	raw, _ := json.Marshal(first.Bundle)
	loaded, err := decodeBundlePayload(raw)
	if err != nil || !reflect.DeepEqual(loaded, first.Bundle) {
		t.Fatal("reopened policy changed", err)
	}
	cloned := cloneBundle(first.Bundle)
	cloned.Limits.Storage.Inodes++
	if first.Bundle.Limits.Storage.Inodes != 256 {
		t.Fatal("bundle clone aliases")
	}
	changed := input
	changed.Limits = input.Limits.Clone()
	changed.Limits.Storage.Inodes++
	if _, err := builder.Build(context.Background(), changed); err == nil {
		t.Fatal("changed budget reused publication")
	}
	for version := 1; version <= 7; version++ {
		historical := wallTimeHistoricalBundleInput(t, version)
		if version >= 6 {
			n := walltime.MinLimitMilliseconds
			historical.Limits.WallTimeLimitMilliseconds = &n
		}
		if version == 7 {
			p := ioBundlePolicy()
			historical.Limits.IO = &p
		}
		old, err := bundleFromInput(historical)
		if err != nil {
			t.Fatal(err)
		}
		if old.SchemaVersion != uint32(version) {
			t.Fatal("wrong old fixture version")
		}
		data, _ := json.Marshal(old)
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(data, &fields)
		var limits map[string]json.RawMessage
		_ = json.Unmarshal(fields["limits"], &limits)
		limits["storage"] = json.RawMessage("null")
		fields["limits"], _ = json.Marshal(limits)
		bad, _ := json.Marshal(fields)
		if _, err := decodeBundlePayload(bad); err == nil {
			t.Fatal("old bundle upgraded storage", version)
		}
	}
}
