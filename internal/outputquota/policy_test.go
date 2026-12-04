package outputquota

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
)

// TestPolicyBoundsAndCompleteJSON pins resource limits and rejects raw omission,
// null, aliases, duplicates and trailing input before a consumer uses policy.
func TestPolicyBoundsAndCompleteJSON(t *testing.T) {
	for _, limit := range []int64{math.MinInt64, -1, 0, MinSpoolBytes - 1, MaxSpoolBytes + 1, math.MaxInt64} {
		if _, err := Resolve(limit); err == nil {
			t.Fatalf("accepted %d", limit)
		}
	}
	for _, limit := range []int64{MinSpoolBytes, MaxSpoolBytes} {
		policy, err := Resolve(limit)
		if err != nil {
			t.Fatal(err)
		}
		if policy.ControlReserveBytes >= limit || policy.MaxControlRecordBytes*int64(policy.MaxControlRecords) > policy.ControlReserveBytes {
			t.Fatal("control budget is not inside total")
		}
		encoded, _ := json.Marshal(policy)
		if err := ValidatePolicyJSON(encoded, policy); err != nil {
			t.Fatal(err)
		}
		digest, err := policy.EvidenceDigest()
		if err != nil || len(digest) != 64 {
			t.Fatalf("digest: %s %v", digest, err)
		}
		if policy.Clone() != policy {
			t.Fatal("clone changed values")
		}
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(encoded, &fields)
		for key := range fields {
			for _, null := range []bool{false, true} {
				copyFields := make(map[string]json.RawMessage)
				for k, v := range fields {
					copyFields[k] = v
				}
				if null {
					copyFields[key] = json.RawMessage("null")
				} else {
					delete(copyFields, key)
				}
				bad, _ := json.Marshal(copyFields)
				if ValidatePolicyJSON(bad, policy) == nil {
					t.Fatalf("accepted missing/null %s", key)
				}
			}
		}
		for _, bad := range []string{string(encoded) + "{}", strings.Replace(string(encoded), `"profile":`, `"Profile":`, 1), strings.Replace(string(encoded), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1), strings.Replace(string(encoded), `"schema_version":1`, `"schema_version":1,"unknown":0`, 1)} {
			if ValidatePolicyJSON([]byte(bad), policy) == nil {
				t.Fatalf("accepted %s", bad)
			}
		}
		for i := 0; i < reflect.TypeOf(policy).NumField(); i++ {
			changed := policy
			field := reflect.ValueOf(&changed).Elem().Field(i)
			switch field.Kind() {
			case reflect.String:
				field.SetString(field.String() + "x")
			case reflect.Int64:
				field.SetInt(0)
			case reflect.Uint32:
				field.SetUint(0)
			}
			if changed.Validate() == nil {
				t.Fatalf("accepted modified %s", reflect.TypeOf(policy).Field(i).Name)
			}
		}
	}
}
