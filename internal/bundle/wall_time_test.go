//go:build linux

package bundle

import (
	"context"
	"encoding/json"
	"fmt"
	"mydocker/internal/outputquota"
	"mydocker/internal/walltime"
	"reflect"
	"testing"
)

// TestWallTimeBundleVersionsReplayAndRecovery exercises publication and reopen
// with every previous feature while retaining immutable nil/old-version behavior.
func TestWallTimeBundleVersionsReplayAndRecovery(t *testing.T) {
	for version := 1; version <= 5; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			switch version {
			case 2:
				input = restrictedBundleInput(input)
			case 3:
				input = privateViewBundleInput(input)
			case 4, 5:
				input = workspaceBundleInput(t, input, true)
			}
			if version == 5 {
				n := outputquota.MinSpoolBytes
				input.Limits.OutputSpoolLimitBytes = &n
			}
			old, err := bundleFromInput(input)
			if err != nil {
				t.Fatal(err)
			}
			if old.SchemaVersion != uint32(version) {
				t.Fatal("wrong old version")
			}
			rawBytes, _ := json.Marshal(old)
			for _, key := range []string{"effective_wall_time", "wall_time_sha256", "wall_time_limit_ms"} {
				for _, value := range []string{"null", "1000"} {
					var raw map[string]json.RawMessage
					_ = json.Unmarshal(rawBytes, &raw)
					if key == "wall_time_limit_ms" {
						var limits map[string]json.RawMessage
						_ = json.Unmarshal(raw["limits"], &limits)
						limits[key] = json.RawMessage(value)
						raw["limits"], _ = json.Marshal(limits)
					} else {
						raw[key] = json.RawMessage(value)
					}
					bad, _ := json.Marshal(raw)
					if _, err := decodeBundlePayload(bad); err == nil {
						t.Fatal("accepted old new vocabulary", key)
					}
				}
			}
			n := walltime.MinLimitMilliseconds
			input.Limits.WallTimeLimitMilliseconds = &n
			if version == 1 {
				if _, err := builder.Build(context.Background(), input); err == nil {
					t.Fatal("published legacy timed root")
				}
				return
			}
			result, err := builder.Build(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if result.Bundle.SchemaVersion != WallTimeSchemaVersion || result.Bundle.EffectiveWallTime == nil {
				t.Fatal("missing policy")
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
				t.Fatalf("replay %+v %v", replay, err)
			}
			clone := cloneBundle(replay.Bundle)
			clone.EffectiveWallTime.Clock = "monotonic"
			*clone.Limits.WallTimeLimitMilliseconds++
			if result.Bundle.EffectiveWallTime.Clock != "boottime" || *result.Bundle.Limits.WallTimeLimitMilliseconds != n {
				t.Fatal("clone aliases")
			}
			for _, remove := range []bool{false, true} {
				changed := input
				changed.Limits = input.Limits.Clone()
				if remove {
					changed.Limits.WallTimeLimitMilliseconds = nil
				} else {
					*changed.Limits.WallTimeLimitMilliseconds++
				}
				if _, err := reopened.Build(context.Background(), changed); err == nil {
					t.Fatal("changed intent replayed")
				}
			}
			encoded, _ := json.Marshal(result.Bundle)
			for _, key := range []string{"schema_version", "profile", "limit_milliseconds", "clock", "start_boundary", "end_boundary", "expiry_action"} {
				var raw map[string]json.RawMessage
				_ = json.Unmarshal(encoded, &raw)
				var p map[string]json.RawMessage
				_ = json.Unmarshal(raw["effective_wall_time"], &p)
				delete(p, key)
				raw["effective_wall_time"], _ = json.Marshal(p)
				bad, _ := json.Marshal(raw)
				if _, err := decodeBundlePayload(bad); err == nil {
					t.Fatal("accepted incomplete policy", key)
				}
			}
			for i := 0; i < 2; i++ {
				if err := reopened.Remove(context.Background(), input.AttemptID, RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: result.Bundle.ChecksumSHA256}); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
