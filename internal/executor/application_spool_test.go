package executor

import (
	"encoding/json"
	"mydocker/internal/domain"
	"reflect"
	"strings"
	"testing"
)

// TestCatalogApplicationSpoolRetainsOriginalApproval exercises the actual
// decoder and resolver: caller edits never replace approved independent policy.
func TestCatalogApplicationSpoolRetainsOriginalApproval(t *testing.T) {
	config, process := catalogFixture()
	config.Artifacts[0].ApplicationSpool = &domain.ExecutorApplicationSpoolPolicy{Profile: domain.ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("c", 64), EncodedBytes: 4096, MaxCommands: 8, MaxActive: 2, MaxMutations: 16}
	raw, _ := json.Marshal(config)
	catalog, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := catalog.Resolve(config.Artifacts[0].ImageDigest, process, "lease-spool")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(binding.ApplicationSpool, config.Artifacts[0].ApplicationSpool) {
		t.Fatal("catalog lost policy")
	}
	constructed, err := NewCatalog(config)
	if err != nil {
		t.Fatal(err)
	}
	config.Artifacts[0].ApplicationSpool.EncodedBytes++
	binding.ApplicationSpool.MaxCommands++
	again, err := constructed.Resolve(config.Artifacts[0].ImageDigest, process, "lease-spool")
	if err != nil || again.ApplicationSpool.EncodedBytes != 4096 || again.ApplicationSpool.MaxCommands != 8 {
		t.Fatal("catalog approval alias", err)
	}
	var fields map[string]json.RawMessage
	raw, _ = json.Marshal(config.Artifacts[0])
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["application_spool"] = json.RawMessage("null")
	raw, _ = json.Marshal(fields)
	var artifact Artifact
	if json.Unmarshal(raw, &artifact) == nil {
		t.Fatal("null approval disappeared")
	}
}
