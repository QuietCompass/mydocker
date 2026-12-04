package cgroupv2

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

// TestIOPeerKernelIdleStats preserves a Linux 6.8 blkcg_print_one_stat edge:
// the kernel emits the device name but omits all counters when the four base
// counters are zero. The device must remain visible, including one outside the
// configured io.max plan; omitted discard counters must remain unknown (nil).
// Source: https://github.com/torvalds/linux/blob/v6.8/block/blk-cgroup.c#L1036-L1082
func TestIOPeerKernelIdleStats(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  string
		want []IOStat
	}{
		{"idle", "8:0 \n", []IOStat{{Device: IODevice{8, 0}}}},
		{"all-devices", "259:7 \n8:16 rbytes=9 wbytes=4 rios=3 wios=2\n8:0 \n", []IOStat{
			{Device: IODevice{8, 0}},
			{Device: IODevice{8, 16}, ReadBytes: 9, WriteBytes: 4, ReadIOs: 3, WriteIOs: 2},
			{Device: IODevice{259, 7}},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Run("parser", func(t *testing.T) {
				got, err := parseIOStats([]byte(test.raw))
				if err != nil || !reflect.DeepEqual(got, test.want) {
					t.Fatalf("valid kernel idle row lost: got %+v, err %v; want %+v", got, err, test.want)
				}
			})
			t.Run("manager", func(t *testing.T) {
				m, f, limits, plan := newIOManager(t)
				group, _, _, err := m.CreateAttemptWithIO(context.Background(), "io-sandbox", "io-attempt", limits, plan)
				if err != nil {
					t.Fatal(err)
				}
				f.setFile(filepath.Join(group.Path, "io.stat"), test.raw)
				writes := len(f.writes)
				got, err := m.ReadIOStats(context.Background(), "io-sandbox", "io-attempt")
				if err != nil || !reflect.DeepEqual(got, test.want) {
					t.Errorf("valid kernel idle inventory lost: got %+v, err %v; want %+v", got, err, test.want)
				}
				if len(f.writes) != writes || len(f.removes) != 0 || !f.exists(group.Path) {
					t.Fatal("statistics observation mutated the original leaf")
				}
			})
		})
	}
}

// TestIOPeerIdleDoesNotPermitPartialStats keeps the bare-device exception
// narrow: an observed but incomplete counter set still cannot establish zeros.
func TestIOPeerIdleDoesNotPermitPartialStats(t *testing.T) {
	for _, raw := range []string{
		"8:0 rbytes=0\n",
		"8:0 rbytes=0 wbytes=0 rios=0\n",
		"8:0 dbytes=1 dios=1\n",
		"8:0 \n8:0 \n",
		"08:0 \n",
		"8:0 unknown=0\n",
	} {
		if rows, err := parseIOStats([]byte(raw)); !errors.Is(err, ErrUnknownState) || rows != nil {
			t.Fatalf("partial/malformed stat %q was accepted: %+v, %v", raw, rows, err)
		}
	}
}
