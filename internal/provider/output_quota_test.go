package provider

import (
	"encoding/json"
	"testing"

	"mydocker/internal/outputquota"
)

// TestOutputQuotaInitRequestCopiesAndValidates carries real launch intent
// separately from cgroup receipts and rejects invalid values before providers.
func TestOutputQuotaInitRequestCopiesAndValidates(t *testing.T) {
	request := newProviderViewFixture(t).init
	before, _ := json.Marshal(request.Cgroup)
	n := outputquota.MinSpoolBytes
	request.OutputSpoolLimitBytes = &n
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	copy := request.Clone()
	*copy.OutputSpoolLimitBytes++
	if *request.OutputSpoolLimitBytes != n {
		t.Fatal("request clone aliases policy")
	}
	after, _ := json.Marshal(request.Cgroup)
	if string(before) != string(after) {
		t.Fatal("quota altered cgroup receipt")
	}
	for _, n := range []int64{0, -1, outputquota.MinSpoolBytes - 1, outputquota.MaxSpoolBytes + 1} {
		request.OutputSpoolLimitBytes = &n
		if request.Validate() == nil {
			t.Fatalf("accepted %d", n)
		}
	}
}
