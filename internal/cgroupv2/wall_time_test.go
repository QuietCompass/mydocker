package cgroupv2

import (
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/walltime"
)

// TestWallTimeIsNotAControllerFact prevents shim-owned execution deadlines from
// entering cgroup writes or the canonical effective kernel readback receipt.
func TestWallTimeIsNotAControllerFact(t *testing.T) {
	legacy, err := domain.ResolveResourceLimits(domain.Resources{})
	if err != nil {
		t.Fatal(err)
	}
	writes, effective, err := planLimits(legacy, 4096)
	if err != nil {
		t.Fatal(err)
	}
	n := walltime.MinLimitMilliseconds
	timed := legacy.Clone()
	timed.WallTimeLimitMilliseconds = &n
	gotWrites, gotEffective, err := planLimits(timed, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(writes, gotWrites) || !reflect.DeepEqual(effective, gotEffective) {
		t.Fatal("wall time became a kernel controller claim")
	}
}
