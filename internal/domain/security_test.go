package domain

import (
	"encoding/json"
	"testing"
)

// TestExecutionSecurityValidation covers the numeric non-root boundary for
// complete and image-deferred processes without inventing a legacy default.
func TestExecutionSecurityValidation(t *testing.T) {
	for name, security := range map[string]*ExecutionSecuritySpec{
		"nil legacy":      nil,
		"minimum":         {Profile: "restricted-v1", UID: 1, GID: 1},
		"maximum":         {Profile: "restricted-v1", UID: 4294967294, GID: 4294967294},
		"empty":           {},
		"unknown profile": {Profile: "restricted-v2", UID: 1, GID: 1},
		"root uid":        {Profile: "restricted-v1", UID: 0, GID: 1},
		"root gid":        {Profile: "restricted-v1", UID: 1, GID: 0},
		"uid sentinel":    {Profile: "restricted-v1", UID: ^uint32(0), GID: 1},
		"gid sentinel":    {Profile: "restricted-v1", UID: 1, GID: ^uint32(0)},
	} {
		t.Run(name, func(t *testing.T) {
			wantValid := name == "nil legacy" || name == "minimum" || name == "maximum"
			process := ProcessSpec{Argv: []string{"/bin/work"}, Security: security}
			if err := process.Validate(); (err == nil) != wantValid {
				t.Fatalf("complete process validation = %v, want valid %t", err, wantValid)
			}
			process.Argv = nil
			if err := process.ValidateImageOverride(); (err == nil) != wantValid {
				t.Fatalf("image process validation = %v, want valid %t", err, wantValid)
			}
		})
	}
}

// TestProcessSecurityCloneAndLegacyWire verifies immutable policy copies and
// the exact pre-security JSON used by historic fingerprints and checksums.
func TestProcessSecurityCloneAndLegacyWire(t *testing.T) {
	legacy := ProcessSpec{Argv: []string{"/bin/work"}}
	encoded, err := json.Marshal(legacy.Clone())
	if err != nil || string(encoded) != `{"argv":["/bin/work"],"termination":{}}` {
		t.Fatalf("legacy process wire = %s, error %v", encoded, err)
	}
	process := legacy.Clone()
	process.Security = &ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	clone := process.Clone()
	clone.Security.UID = 1
	clone.Security.Profile = "mutated"
	if process.Security.UID != 65532 || process.Security.Profile != "restricted-v1" || legacy.Security != nil {
		t.Fatal("security Clone aliases its source or changes legacy nil")
	}
}
