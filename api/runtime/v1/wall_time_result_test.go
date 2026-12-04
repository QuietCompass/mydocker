package v1

import (
	"encoding/json"
	"testing"
)

// TestWallTimeResultResponseBinding requires final public timer evidence to match the copied immutable Attempt limit.
func TestWallTimeResultResponseBinding(t *testing.T) {
	response := validContainerResponse("container-time", "sandbox-time", "attempt-time", "op-time")
	c := response.Container
	n := int64(1000)
	c.Spec.Limits.WallTimeLimitMilliseconds = &n
	c.Spec.Process.Security = &ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	c.Status.Phase = "stopped"
	c.Status.Outcome = Outcome{Presence: "not_applicable", OOM: "unknown", WallTime: &WallTimeResult{1, n, WallTimeReached}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Status.Outcome.Presence = "pending"
	if validateOutcome(c.Status.Outcome) == nil {
		t.Fatal("pending accepted final timer result")
	}
	c.Status.Outcome.Presence = "not_applicable"
	c.Spec.Limits.WallTimeLimitMilliseconds = nil
	if c.Validate() == nil {
		t.Fatal("result without policy")
	}
	other := int64(1001)
	c.Spec.Limits.WallTimeLimitMilliseconds = &other
	if c.Validate() == nil {
		t.Fatal("mismatched final budget")
	}
}

// TestWallTimeResultWireRejectsNullAndAliases keeps public result encoding strict even with ordinary encoding/json callers.
func TestWallTimeResultWireRejectsNullAndAliases(t *testing.T) {
	good := `{"schema_version":1,"limit_milliseconds":1000,"state":"unknown"}`
	for _, raw := range []string{`null`, `{}`, `{"schema_version":1,"limit_milliseconds":1000}`, `{"schema_version":1,"limit_milliseconds":1000,"State":"unknown"}`, `{"schema_version":1,"limit_milliseconds":1000,"state":null}`, `{"schema_version":1,"limit_milliseconds":1.5,"state":"unknown"}`, `{"schema_version":1,"limit_milliseconds":1000,"state":"unknown","state":"unknown"}`, good + ` {}`} {
		var result WallTimeResult
		if json.Unmarshal([]byte(raw), &result) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, key := range []string{`"wall_time":null`, `"Wall_Time":` + good, `"wall_time":` + good + `,"wall_time":` + good} {
		var result Outcome
		if json.Unmarshal([]byte(`{"presence":"unknown","oom":"unknown",`+key+`}`), &result) == nil {
			t.Fatalf("accepted %s", key)
		}
	}
	var result Outcome
	if err := json.Unmarshal([]byte(`{"presence":"unknown","oom":"unknown","wall_time":`+good+`}`), &result); err != nil {
		t.Fatal(err)
	}
	if err := validateOutcome(result); err != nil {
		t.Fatal(err)
	}
}
