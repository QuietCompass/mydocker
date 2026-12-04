//go:build linux

package mount

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestOpenManagerPreservesExistingLayout keeps every control inode and unknown
// entry unchanged, retains three FDs until Close, and invokes no mount effect.
func TestOpenManagerPreservesExistingLayout(t *testing.T) {
	for _, production := range []bool{false, true} {
		t.Run(map[bool]string{false: "injected", true: "linux-read-only"}[production], func(t *testing.T) {
			host, root := controlFixture(t, nil)
			for _, relative := range []string{"unknown", "targets/orphan", "intents/partial"} {
				if err := os.WriteFile(filepath.Join(root, relative), []byte("preserve this original"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := recoveryTree(t, root)
			var manager *Manager
			var err error
			if production {
				manager, err = OpenManager(root)
			} else {
				manager, err = OpenManagerWithHostOps(root, host)
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = manager.Close() })
			if got := openManagerFDs(t, root); got != 3 {
				t.Fatalf("retained descriptors = %d, want 3", got)
			}
			if !production && host.reads < 2 {
				t.Fatal("open omitted control mount readback")
			}
			if err := manager.Close(); err != nil {
				t.Fatal(err)
			}
			if err := manager.Close(); err != nil {
				t.Fatal(err)
			}
			if got := openManagerFDs(t, root); got != 0 {
				t.Fatalf("closed descriptors = %d, want 0", got)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) || len(host.mountCalls) != 0 || len(host.unmountCalls) != 0 {
				t.Fatal("open or close modified the existing layout or mounted resources")
			}
		})
	}
}

// TestOpenManagerRejectsIncompleteLayout proves absent, linked, non-directory
// and non-private fixed paths are never repaired and all earlier FDs are closed.
func TestOpenManagerRejectsIncompleteLayout(t *testing.T) {
	for _, relative := range []string{".", "targets", "intents"} {
		for _, kind := range []string{"missing", "symlink", "regular", "mode"} {
			t.Run(relative+"/"+kind, func(t *testing.T) {
				host, root := controlFixture(t, nil)
				path := filepath.Join(root, relative)
				if kind == "mode" {
					if err := os.Chmod(path, 0755); err != nil {
						t.Fatal(err)
					}
				} else {
					original := path + ".original"
					if err := os.Rename(path, original); err != nil {
						t.Fatal(err)
					}
					switch kind {
					case "symlink":
						if err := os.Symlink(original, path); err != nil {
							t.Fatal(err)
						}
					case "regular":
						if err := os.WriteFile(path, []byte("foreign control object"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				base := filepath.Dir(root)
				before := recoveryTree(t, base)
				manager, err := OpenManagerWithHostOps(root, host)
				if err == nil || manager != nil {
					if manager != nil {
						_ = manager.Close()
					}
					t.Fatalf("accepted unsafe existing layout: %v", err)
				}
				if got := openManagerFDs(t, base); got != 0 {
					t.Fatalf("failed open leaked %d descriptors", got)
				}
				if !reflect.DeepEqual(before, recoveryTree(t, base)) || len(host.mountCalls) != 0 || len(host.unmountCalls) != 0 {
					t.Fatal("failed open repaired or changed existing storage")
				}
			})
		}
	}
}

// TestOpenManagerRetainsControlMountChecks exercises the existing-only entry
// against all original fixed operator mounts and rejects mismatched readback.
func TestOpenManagerRetainsControlMountChecks(t *testing.T) {
	for _, kind := range []string{"valid", "held-id", "named-id", "read-error", "stacked", "late-drift"} {
		t.Run(kind, func(t *testing.T) {
			host, root := controlFixture(t, []string{".", "targets", "intents"})
			switch kind {
			case "held-id":
				for key, id := range host.held {
					id.MountID++
					host.held[key] = id
				}
			case "named-id":
				host.namedWrong = true
			case "read-error":
				host.readErr = unix.EIO
			case "stacked":
				host.infoHook = func(raw []byte, _ int) []byte { return append(append([]byte(nil), raw...), raw...) }
			case "late-drift":
				host.infoHook = func(raw []byte, count int) []byte {
					if count == 2 {
						return []byte(strings.Replace(string(raw), " / ", " /different ", 1))
					}
					return raw
				}
			}
			before := recoveryTree(t, root)
			manager, err := OpenManagerWithHostOps(root, host)
			if kind == "valid" {
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = manager.Close() })
				observations, err := manager.Recover(context.Background())
				if err != nil || len(observations) != 0 {
					t.Fatalf("original operator controls: %v, %v", observations, err)
				}
				if err := manager.Close(); err != nil {
					t.Fatal(err)
				}
			} else if err == nil || manager != nil {
				if manager != nil {
					_ = manager.Close()
				}
				t.Fatalf("accepted mismatched operator controls: %v", err)
			}
			if got := openManagerFDs(t, root); got != 0 {
				t.Fatalf("open or close leaked %d descriptors", got)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) || len(host.mountCalls) != 0 || len(host.unmountCalls) != 0 {
				t.Fatal("operator readback mutated storage or mounts")
			}
		})
	}
}

// TestOpenManagerRejectsInvalidArguments proves existing-only startup rejects
// nil host, noncanonical roots and an ancestor symlink without initialization.
func TestOpenManagerRejectsInvalidArguments(t *testing.T) {
	host, root := controlFixture(t, nil)
	link := root + ".link"
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "/", "relative", root + "/.", filepath.Join(link, "targets")} {
		manager, err := OpenManagerWithHostOps(path, host)
		if !errors.Is(err, ErrUnsafeRoot) || manager != nil {
			if manager != nil {
				_ = manager.Close()
			}
			t.Fatalf("path %q: manager=%v err=%v", path, manager, err)
		}
	}
	if manager, err := OpenManagerWithHostOps(root, nil); err == nil || manager != nil {
		t.Fatalf("nil host: manager=%v err=%v", manager, err)
	}
	if got := openManagerFDs(t, filepath.Dir(root)); got != 0 {
		t.Fatalf("invalid arguments leaked %d descriptors", got)
	}
}

// openManagerFDs counts only the fixture's retained descriptors through procfs,
// avoiding unrelated Go runtime FDs and requiring no privileged host operation.
func openManagerFDs(t *testing.T, root string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		path, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if path == root || strings.HasPrefix(path, root+string(filepath.Separator)) {
			count++
		}
	}
	return count
}
