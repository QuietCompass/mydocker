package provider

import (
	"encoding/json"
	"testing"

	"mydocker/internal/walltime"
)

// TestWallTimeInitRequestCopiesAndValidates carries real launch intent
// separately from cgroup receipts and rejects invalid values before providers.
func TestWallTimeInitRequestCopiesAndValidates(t *testing.T) {
	request := newProviderViewFixture(t).init
	before, _ := json.Marshal(request.Cgroup)
	n := walltime.MinLimitMilliseconds
	request.WallTimeLimitMilliseconds = &n
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	copy := request.Clone()
	*copy.WallTimeLimitMilliseconds++
	if *request.WallTimeLimitMilliseconds != n {
		t.Fatal("request clone aliases policy")
	}
	after, _ := json.Marshal(request.Cgroup)
	if string(before) != string(after) {
		t.Fatal("wall-time altered cgroup receipt")
	}
	for _, n := range []int64{0, -1, walltime.MinLimitMilliseconds - 1, walltime.MaxLimitMilliseconds + 1} {
		request.WallTimeLimitMilliseconds = &n
		if request.Validate() == nil {
			t.Fatalf("accepted %d", n)
		}
	}
}
