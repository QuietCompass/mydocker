//go:build linux

package bundle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mydocker/internal/domain"
	"mydocker/internal/walltime"
	"reflect"
	"strings"
	"testing"
)

// ioBundlePolicy supplies explicit immutable four-axis intent; kernel effects
// and final rootfs sealing are deliberately outside a bundle construction test.
func ioBundlePolicy() domain.IOPolicy {
	return domain.IOPolicy{Profile: domain.ProfileManagedOCIIOV1,
		ReadBytesPerSecond: domain.IOScalar{Value: 524288}, WriteBytesPerSecond: domain.IOScalar{Unlimited: true},
		ReadIOPS: domain.IOScalar{Unlimited: true}, WriteIOPS: domain.IOScalar{Value: 8}}
}

// TestIOBundleVersionAndBinding covers historical wire boundaries, full v7
// checksum binding, immutable cloning and the required restricted private view.
func TestIOBundleVersionAndBinding(t *testing.T) {
	for version := 1; version <= 6; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			input := wallTimeHistoricalBundleInput(t, version)
			if version == 6 {
				n := walltime.MinLimitMilliseconds
				input.Limits.WallTimeLimitMilliseconds = &n
			}
			old, err := bundleFromInput(input)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(old)
			for _, field := range []string{"io_policy_sha256", "limits.io"} {
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(raw, &fields)
				if field == "limits.io" {
					var limits map[string]json.RawMessage
					_ = json.Unmarshal(fields["limits"], &limits)
					limits["io"] = json.RawMessage("null")
					fields["limits"], _ = json.Marshal(limits)
				} else {
					fields[field] = json.RawMessage("null")
				}
				bad, _ := json.Marshal(fields)
				if _, err := decodeBundlePayload(bad); err == nil {
					t.Fatal("old bundle accepted IO vocabulary", version, field)
				}
			}
			policy := ioBundlePolicy()
			input.Limits.IO = &policy
			got, err := bundleFromInput(input)
			if version < 3 {
				if err == nil {
					t.Fatal("IO admitted without restricted private view")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.SchemaVersion != IOSchemaVersion || got.IOPolicySHA256 == "" {
				t.Fatal("v7 intent not bound")
			}
			policy.ReadBytesPerSecond.Value++
			if got.Limits.IO.ReadBytesPerSecond.Value != 524288 {
				t.Fatal("bundle aliases caller")
			}
			encoded, _ := json.Marshal(got)
			loaded, err := decodeBundlePayload(encoded)
			if err != nil || !reflect.DeepEqual(got, loaded) {
				t.Fatal("v7 roundtrip failed", err)
			}
			if bytes.Equal(raw, encoded) || old.ChecksumSHA256 == got.ChecksumSHA256 {
				t.Fatal("IO missing from bundle checksum")
			}
			wrong := got
			wrong.IOPolicySHA256 = strings.Repeat("f", 64)
			wrong.ChecksumSHA256, _ = bundleChecksum(wrong)
			if wrong.Validate() == nil {
				t.Fatal("wrong policy accepted with recomputed checksum")
			}
			wrong = got
			wrong.SchemaVersion = uint32(version)
			wrong.ChecksumSHA256, _ = bundleChecksum(wrong)
			if wrong.Validate() == nil {
				t.Fatal("downgrade retained IO intent")
			}
			again, err := bundleFromInput(func() Input { value := input; value.Limits.IO = nil; return value }())
			if err != nil || !reflect.DeepEqual(again, old) {
				t.Fatal("nil changed older feature bytes", err)
			}
		})
	}
}
