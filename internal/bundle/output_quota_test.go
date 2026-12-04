//go:build linux

package bundle

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"mydocker/internal/outputquota"
)

// TestOutputQuotaBundleVersionsReplayAndRecovery combines quota with every
// historical bundle feature, checks immutable replay after reopen and rejects
// old raw new vocabulary without changing legacy publication bytes.
func TestOutputQuotaBundleVersionsReplayAndRecovery(t *testing.T) {
	for version := 1; version <= 4; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			switch version {
			case 2:
				input = restrictedBundleInput(input)
			case 3:
				input = privateViewBundleInput(input)
			case 4:
				input = workspaceBundleInput(t, input, true)
			}
			legacy, err := bundleFromInput(input)
			if err != nil {
				t.Fatal(err)
			}
			if int(legacy.SchemaVersion) != version {
				t.Fatal("incorrect legacy fixture")
			}
			for _, field := range []string{"effective_output_quota", "output_quota_sha256"} {
				var raw map[string]json.RawMessage
				_ = json.Unmarshal([]byte(mustJSON(t, legacy)), &raw)
				raw[field] = json.RawMessage("null")
				bad, _ := json.Marshal(raw)
				if _, err := decodeBundlePayload(bad); err == nil {
					t.Fatalf("v%d accepted %s null", version, field)
				}
			}
			var raw map[string]json.RawMessage
			_ = json.Unmarshal([]byte(mustJSON(t, legacy)), &raw)
			var limits map[string]json.RawMessage
			_ = json.Unmarshal(raw["limits"], &limits)
			limits["output_spool_limit_bytes"] = json.RawMessage("131072")
			raw["limits"], _ = json.Marshal(limits)
			bad, _ := json.Marshal(raw)
			if _, err := decodeBundlePayload(bad); err == nil {
				t.Fatal("legacy accepted new limit")
			}
			n := outputquota.MinSpoolBytes
			input.Limits.OutputSpoolLimitBytes = &n
			result, err := builder.Build(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if result.Bundle.SchemaVersion != OutputQuotaSchemaVersion || result.Bundle.EffectiveOutputQuota == nil {
				t.Fatal("quota policy missing")
			}
			if err := builder.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewBuilder(builder.root)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if _, err := reopened.Recover(context.Background()); err != nil {
				t.Fatal(err)
			}
			replay, err := reopened.Build(context.Background(), input)
			if err != nil || !replay.Reused || !reflect.DeepEqual(replay.Bundle, result.Bundle) {
				t.Fatalf("replay: %+v %v", replay, err)
			}
			clone := cloneBundle(replay.Bundle)
			clone.EffectiveOutputQuota.MaxSpoolBytes++
			*clone.Limits.OutputSpoolLimitBytes++
			if result.Bundle.EffectiveOutputQuota.MaxSpoolBytes != outputquota.MinSpoolBytes {
				t.Fatal("policy aliases clone")
			}
			changed := input
			other := n + 1
			changed.Limits = input.Limits.Clone()
			changed.Limits.OutputSpoolLimitBytes = &other
			if _, err := reopened.Build(context.Background(), changed); err == nil {
				t.Fatal("changed quota replay accepted")
			}
			for _, field := range []string{"max_spool_bytes", "control_reserve_bytes", "max_payload_bytes", "max_control_records", "overflow"} {
				var object map[string]json.RawMessage
				_ = json.Unmarshal([]byte(mustJSON(t, replay.Bundle)), &object)
				var policy map[string]json.RawMessage
				_ = json.Unmarshal(object["effective_output_quota"], &policy)
				delete(policy, field)
				object["effective_output_quota"], _ = json.Marshal(policy)
				encoded, _ := json.Marshal(object)
				if _, err := decodeBundlePayload(encoded); err == nil {
					t.Fatalf("accepted missing %s", field)
				}
			}
			for repeat := 0; repeat < 2; repeat++ {
				if err := reopened.Remove(context.Background(), input.AttemptID, RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: replay.Bundle.ChecksumSHA256}); err != nil {
					t.Fatal(err)
				}
			}

		})
	}
}
