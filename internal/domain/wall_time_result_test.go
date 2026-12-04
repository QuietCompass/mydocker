package domain

import (
	"encoding/json"
	"testing"
	"time"
)

// TestWallTimeOutcomeKeepsProcessFactsAndClone proves independent timer states preserve real exit/OOM facts and reject pending or mismatched budgets.
func TestWallTimeOutcomeKeepsProcessFactsAndClone(t *testing.T) {
	n := int64(1000)
	now := time.Unix(1, 0).UTC()
	legacy := ExitOutcome(23, EvidenceFalse, now, now.Add(time.Second), time.Second)
	before, _ := json.Marshal(legacy)
	for _, state := range []string{WallTimeNotReached, WallTimeReached, WallTimeUnknown} {
		value := legacy.Clone()
		value.WallTime = &WallTimeResult{1, n, state}
		if err := ValidateWallTimeOutcome(&n, value); err != nil {
			t.Fatal(err)
		}
		clone := value.Clone()
		clone.WallTime.State = "changed"
		if value.WallTime.State != state || *value.ExitCode != 23 || value.OOM != EvidenceFalse {
			t.Fatal("timer changed original execution facts")
		}
		if outcomesEqual(value, clone) {
			t.Fatal("projection equality omitted wall time")
		}
		value.WallTime = nil
		after, _ := json.Marshal(value)
		if string(after) != string(before) {
			t.Fatal("nil result changed old bytes")
		}
	}
	pending := PendingOutcome()
	pending.WallTime = &WallTimeResult{1, n, WallTimeReached}
	if pending.Validate() == nil {
		t.Fatal("pending acquired final result")
	}
	final := NotApplicableOutcome()
	final.WallTime = &WallTimeResult{1, n, WallTimeUnknown}
	if ValidateWallTimeOutcome(nil, final) == nil {
		t.Fatal("result has no immutable intent")
	}
	other := n + 1
	if ValidateWallTimeOutcome(&other, final) == nil {
		t.Fatal("mismatched budget")
	}
	if err := ValidateWallTimeOutcome(&n, final); err != nil {
		t.Fatal(err)
	}
}

// TestWallTimeResultStrictJSON rejects every ambiguous or partial evidence object without changing omitted legacy outcome encoding.
func TestWallTimeResultStrictJSON(t *testing.T) {
	good := `{"schema_version":1,"limit_milliseconds":1000,"state":"reached"}`
	var result WallTimeResult
	if err := json.Unmarshal([]byte(good), &result); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`null`, `{}`, `{"schema_version":1,"state":"reached"}`, `{"schema_version":null,"limit_milliseconds":1000,"state":"reached"}`, `{"schema_version":1,"limit_milliseconds":null,"state":"reached"}`, `{"schema_version":1,"limit_milliseconds":1000,"state":null}`, `{"schema_version":1,"limit_milliseconds":1000,"state":"reached","state":"unknown"}`, `{"schema_version":1,"limit_milliseconds":1000,"State":"reached"}`, `{"schema_version":1,"limit_milliseconds":1.5,"state":"reached"}`, `{"schema_version":1,"limit_milliseconds":9223372036854775808,"state":"reached"}`, `{"schema_version":1,"limit_milliseconds":999,"state":"reached"}`, `{"schema_version":2,"limit_milliseconds":1000,"state":"reached"}`, `{"schema_version":1,"limit_milliseconds":1000,"state":"future"}`, good + ` {}`, good[:len(good)-1] + `,"extra":false}`} {
		if json.Unmarshal([]byte(raw), &result) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, field := range []string{`"wall_time":null`, `"Wall_Time":` + good, `"wall_time":` + good + `,"wall_time":` + good} {
		var value Outcome
		if json.Unmarshal([]byte(`{"presence":"unknown","oom":"unknown",`+field+`}`), &value) == nil {
			t.Fatalf("accepted %s", field)
		}
	}
}
