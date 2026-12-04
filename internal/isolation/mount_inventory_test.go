package isolation

import (
	"strings"
	"testing"
)

// TestHostMountInventoryRetainsStackedRows covers the real Ubuntu autofs and
// binfmt_misc stack without allowing it into the final workload view contract.
func TestHostMountInventoryRetainsStackedRows(t *testing.T) {
	raw := []byte("36 25 0:31 / /proc/sys/fs/binfmt_misc rw,relatime shared:13 - autofs systemd-1 rw,fd=32,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=2204\n48 36 0:34 / /proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec,relatime shared:46 - binfmt_misc binfmt_misc rw\n")
	rows, err := ParseHostMountInventory(raw)
	if err != nil || len(rows) != 2 || rows[0].Mount.MountID != 36 || rows[1].Mount.MountID != 48 || rows[0].Mount.Target != rows[1].Mount.Target {
		t.Fatal(rows, err)
	}
	if _, err := ParseMountInventory(raw); err == nil {
		t.Fatal("stacked final workload view accepted")
	}
	for name, malformed := range map[string][]byte{
		"duplicate identity": []byte(strings.Replace(string(raw), "48 36", "36 25", 1)),
		"partial":            raw[:len(raw)-1],
		"empty":              nil,
		"bad whitespace":     []byte(strings.Replace(string(raw), "36 25", "36  25", 1)),
		"bad unrelated row":  append(append([]byte(nil), raw...), []byte("invalid unrelated row\n")...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseHostMountInventory(malformed); err == nil {
				t.Fatal("malformed whole host inventory accepted")
			}
		})
	}
}
