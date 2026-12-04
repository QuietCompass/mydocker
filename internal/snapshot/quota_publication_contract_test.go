//go:build linux && amd64

package snapshot

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// TestQuotaPublicationOriginalRequiresCompleteWire checks downstream receipt
// decoding against a real creator publication, including meaningful zero fields.
func TestQuotaPublicationOriginalRequiresCompleteWire(t *testing.T) {
	fixture, _, _, _ := newPublishedQuotaFixture(t)
	value, err := fixture.snapshotter.PrepareExposureTrackedQuota(context.Background(), fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(value.Quota)
	if err != nil {
		t.Fatal(err)
	}
	var decoded QuotaPublicationOriginal
	if err := json.Unmarshal(payload, &decoded); err != nil || decoded != *value.Quota {
		t.Fatal("original publication changed", err)
	}
	for name, changed := range map[string]string{
		"omitted_generation":  strings.Replace(string(payload), `,"generation":0`, "", 1),
		"null_generation":     strings.Replace(string(payload), `"generation":0`, `"generation":null`, 1),
		"omitted_soft_limits": strings.Replace(string(payload), `,"soft_limits":false`, "", 1),
		"null_publication":    "null",
		"alias":               strings.Replace(string(payload), `"schema_version":3`, `"Schema_version":3`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if changed == string(payload) {
				t.Fatal("fault did not change original")
			}
			if err := json.Unmarshal([]byte(changed), &decoded); err == nil {
				t.Fatal("incomplete quota original accepted")
			}
		})
	}
}
