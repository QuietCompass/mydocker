package domain

import (
	"bytes"
	"encoding/json"
	"mydocker/internal/storagepolicy"
	"reflect"
	"testing"
)

// TestStorageLimitsResolveAndClone verifies the Sandbox is the sole source of
// the complete fixed Attempt policy and that no owner shares mutable pointers.
func TestStorageLimitsResolveAndClone(t *testing.T) {
	resources := Resources{Limits: ResourceLimits{Storage: &storagepolicy.Limits{AllocatedBytes: 32 << 20, Inodes: 256}}}
	resolved, err := ResolveResourceLimits(resources)
	if err != nil {
		t.Fatal(err)
	}
	want, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, *resources.Limits.Storage)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Storage == nil || *resolved.Storage != want {
		t.Fatal("lost resolved policy")
	}
	clone := resources.Clone()
	clone.Limits.Storage.Inodes++
	copy := resolved.Clone()
	copy.Storage.AllocatedBytes += 1024
	if resources.Limits.Storage.Inodes != 256 || resolved.Storage.AllocatedBytes != 32<<20 {
		t.Fatal("mutable alias")
	}
	raw, _ := json.Marshal(resolved)
	var loaded ResolvedResourceLimits
	if err := json.Unmarshal(raw, &loaded); err != nil || !reflect.DeepEqual(loaded, resolved) {
		t.Fatal("restore changed policy", err)
	}
	legacy, err := ResolveResourceLimits(Resources{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(legacy)
	if bytes.Contains(raw, []byte("storage")) {
		t.Fatal("legacy encoding changed")
	}
	wrong := resolved.Clone()
	wrong.Storage.Scope = storagepolicy.WorkspaceData
	if wrong.Validate() == nil {
		t.Fatal("Workspace policy admitted as Attempt")
	}
}

// TestStorageLimitsWireRejectsAmbiguity covers missing/null dimensions, units,
// aliases and weakened false-valued policy members at the real JSON boundary.
func TestStorageLimitsWireRejectsAmbiguity(t *testing.T) {
	for _, raw := range []string{`{"storage":null}`, `{"storage":{}}`, `{"storage":{"allocated_bytes":16777216}}`, `{"storage":{"allocated_bytes":16777216,"inodes":null}}`, `{"storage":{"allocated_bytes":16777217,"inodes":128}}`, `{"storage":{"Allocated_Bytes":16777216,"inodes":128}}`, `{"storage":{"allocated_bytes":16777216,"inodes":128,"inodes":128}}`} {
		var limits ResourceLimits
		if json.Unmarshal([]byte(raw), &limits) == nil {
			t.Fatal("ambiguous input accepted", raw)
		}
	}
	policy, err := storagepolicy.Resolve(storagepolicy.AttemptUpperWork, storagepolicy.Limits{AllocatedBytes: 16 << 20, Inodes: 128})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(policy)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	for _, name := range []string{"soft_limits", "quota_block_bytes", "execution_guard"} {
		bad := make(map[string]json.RawMessage)
		for k, v := range fields {
			bad[k] = v
		}
		delete(bad, name)
		value, _ := json.Marshal(map[string]any{"storage": bad})
		var limits ResolvedResourceLimits
		if json.Unmarshal(value, &limits) == nil {
			t.Fatal("incomplete effective policy accepted", name)
		}
	}
}
