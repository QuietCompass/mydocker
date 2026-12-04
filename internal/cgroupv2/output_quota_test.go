package cgroupv2

import (
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/outputquota"
)

// TestOutputQuotaIsNotAControllerFact prevents shim-owned byte limits from
// entering cgroup writes or the canonical effective kernel readback receipt.
func TestOutputQuotaIsNotAControllerFact(t *testing.T) {
	legacy, err := domain.ResolveResourceLimits(domain.Resources{})
	if err != nil {
		t.Fatal(err)
	}
	writes, effective, err := planLimits(legacy, 4096)
	if err != nil {
		t.Fatal(err)
	}
	n := outputquota.MinSpoolBytes
	quota := legacy.Clone()
	quota.OutputSpoolLimitBytes = &n
	gotWrites, gotEffective, err := planLimits(quota, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(writes, gotWrites) || !reflect.DeepEqual(effective, gotEffective) {
		t.Fatal("output quota became a kernel controller claim")
	}
}
