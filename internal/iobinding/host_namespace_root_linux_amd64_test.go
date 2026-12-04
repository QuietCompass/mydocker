//go:build linux && amd64

package iobinding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"mydocker/internal/storagequota"
)

// r4HostInventory loads immutable failure-time evidence only as parser input;
// no recorded PID, mount ID or namespace is used to access the current host.
func r4HostInventory(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/io-mountinfo-r4/failure-host-mountinfo.raw")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestIOBindingNamespaceRootRetainsActualInventory reproduces R4's second
// parser failure and requires the entire original inventory and exact row hash.
func TestIOBindingNamespaceRootRetainsActualInventory(t *testing.T) {
	raw := r4HostInventory(t)
	rows, err := parseMounts([]byte(raw))
	if err != nil || len(rows) != strings.Count(raw, "\n") {
		t.Fatal("actual R4 inventory rejected or projected", err)
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	sum := sha256.Sum256([]byte(lines[len(lines)-1]))
	if rows[360].filesystem != "nsfs" || rows[360].device.Major != 0 || rows[360].digest != hex.EncodeToString(sum[:]) {
		t.Fatal("nsfs evidence changed")
	}
	f := newBindingFixture(t)
	f.mounts += raw
	lease, err := capture(context.Background(), f.sources, f.reader)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lease.Close(); err != nil {
			t.Error(err)
		}
	}()
	plan, err := lease.Plan(context.Background(), validTestLimits())
	if err != nil || len(plan) != 2 || len(lease.Inventory().Sources) != 3 {
		t.Fatal("unrelated nsfs became a source or changed disk mapping", err)
	}
}

// TestIOBindingNamespaceRootRejectsAliases keeps labels limited to the actual
// nsfs grammar, retaining whole-inventory duplicate and framing rejection.
func TestIOBindingNamespaceRootRejectsAliases(t *testing.T) {
	raw := r4HostInventory(t)
	for name, change := range map[string]func(string) string{
		"zero":            func(s string) string { return strings.Replace(s, "mnt:[4026532353]", "mnt:[0]", 1) },
		"leading zero":    func(s string) string { return strings.Replace(s, "mnt:[4026532353]", "mnt:[04026532353]", 1) },
		"overflow":        func(s string) string { return strings.Replace(s, "mnt:[4026532353]", "mnt:[4294967296]", 1) },
		"sign":            func(s string) string { return strings.Replace(s, "mnt:[4026532353]", "mnt:[+1]", 1) },
		"other namespace": func(s string) string { return strings.Replace(s, "mnt:[4026532353]", "pid:[4026532353]", 1) },
		"suffix":          func(s string) string { return strings.Replace(s, "mnt:[4026532353]", "mnt:[4026532353]x", 1) },
		"filesystem":      func(s string) string { return strings.Replace(s, "- nsfs nsfs rw", "- ext4 nsfs rw", 1) },
		"source":          func(s string) string { return strings.Replace(s, "- nsfs nsfs rw", "- nsfs /dev/vdc rw", 1) },
		"block device":    func(s string) string { return strings.Replace(s, "360 133 0:4", "360 133 253:4", 1) },
		"duplicate id":    func(s string) string { return s + strings.Split(s, "\n")[0] + "\n" },
		"relative target": func(s string) string {
			return strings.Replace(s, "/m5-io-b/p/workspace-pin-", "relative/workspace-pin-", 1)
		},
		"incomplete": func(s string) string { return strings.TrimSuffix(s, "\n") },
	} {
		t.Run(name, func(t *testing.T) {
			bad := change(raw)
			if bad == raw {
				t.Fatal("mutation did not change actual fixture")
			}
			if _, err := parseMounts([]byte(bad)); err == nil {
				t.Fatal("malformed namespace row accepted")
			}
		})
	}
}

// TestIOBindingNamespaceRootDoesNotAuthorizeSources keeps actual FD and ext4
// mapping checks effective after admitting unrelated kernel pseudo-root rows.
func TestIOBindingNamespaceRootDoesNotAuthorizeSources(t *testing.T) {
	for _, kind := range []string{"nsfs source", "source generation", "source mount", "source unique mount", "duplicate later row"} {
		t.Run(kind, func(t *testing.T) {
			f := newBindingFixture(t)
			f.mounts += r4HostInventory(t)
			original := f.reader.mountinfo
			readDirectory := f.reader.directory
			uniqueDrift := false
			f.reader.directory = func(file *os.File) (d storagequota.DirectoryObservation, u uint64, err error) {
				d, u, err = readDirectory(file)
				if uniqueDrift {
					u++
				}
				return
			}
			calls := 0
			f.reader.mountinfo = func() ([]byte, error) {
				calls++
				if calls == 2 {
					switch kind {
					case "nsfs source":
						f.mounts = strings.Replace(f.mounts, "20 1 8:1 / /managed-0 rw - ext4 /dev/test0 rw,dax=never", "20 1 8:1 / /managed-0 rw - nsfs nsfs rw", 1)
					case "source generation", "source mount":
						for key, d := range f.directories {
							if d.MountID == 20 {
								if kind == "source generation" {
									d.Generation++
								} else {
									d.MountID = 360
								}
								f.directories[key] = d
							}
						}
					case "source unique mount":
						uniqueDrift = true
					case "duplicate later row":
						f.mounts += strings.Split(f.mounts, "\n")[0] + "\n"
					}
				}
				return original()
			}
			lease, err := capture(context.Background(), f.sources, f.reader)
			if lease != nil {
				_ = lease.Close()
			}
			if err == nil {
				t.Fatal("namespace grammar weakened original source binding")
			}
		})
	}
}
