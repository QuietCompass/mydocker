//go:build linux && amd64

package slim

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestActorPrivatePinMountTransition checks the ordinary attach/unmount table
// delta without creating mounts. The exact root, parent, propagation, mount
// flags and unrelated rows must agree in both directions.
func TestActorPrivatePinMountTransition(t *testing.T) {
	parent := "41 1 8:2 /subtree /controls rw,nodev - ext4 /dev/data rw\n"
	other := "48 1 0:3 / /proc rw - proc proc rw\n"
	pin := "65 41 8:2 /subtree/pins/owner /controls/pins/owner rw,nosuid,nodev,noexec - ext4 /dev/data rw\n"
	device := unix.Mkdev(8, 2)
	m := storageActorPinMount{Parent: quotaPinIdentity{Device: device, MountID: 41}, Mounted: quotaPinIdentity{Device: device, MountID: 65}, path: "/controls/pins/owner"}
	before := parent + other
	if err := m.checkMounted([]byte(before), []byte(parent+pin+other)); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []string{strings.Replace(pin, "65 41", "65 48", 1), strings.Replace(pin, "/subtree/pins/owner", "/different", 1), strings.Replace(pin, "nodev,", "", 1), strings.Replace(pin, " - ext4", " shared:1 - ext4", 1), strings.Replace(pin, "8:2", "8:3", 1)} {
		if err := m.checkMounted([]byte(before), []byte(parent+changed+other)); err == nil {
			t.Fatalf("accepted %q", changed)
		}
	}
	if err := m.checkMounted([]byte(before), []byte(parent+pin)); err == nil {
		t.Fatal("unrelated host mount disappeared")
	}
	if _, err := m.checkBare([]byte(parent + other + pin)); err == nil {
		t.Fatal("accepted existing mount below original parent")
	}
	if _, err := m.checkBare([]byte(strings.Replace(parent, " - ext4", " shared:1 - ext4", 1) + other)); err == nil {
		t.Fatal("accepted propagating pin parent")
	}
}
