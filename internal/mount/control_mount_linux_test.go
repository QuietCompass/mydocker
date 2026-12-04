//go:build linux

package mount

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// controlTestHost supplies explicit held-FD and mountinfo fixtures; no native
// statx or mount syscall is used for any operator-control scenario.
type controlTestHost struct {
	*fakeHost
	held       map[directoryIdentity]MountIdentity
	heldErr    error
	namedWrong bool
	infoHook   func([]byte, int) []byte
	reads      int
}

// readControlMountIdentity looks up the ordinary file's injected mount identity.
func (host *controlTestHost) readControlMountIdentity(_ context.Context, file *os.File) (MountIdentity, error) {
	if host.heldErr != nil {
		return MountIdentity{}, host.heldErr
	}
	info, err := file.Stat()
	if err != nil {
		return MountIdentity{}, err
	}
	stat := info.Sys().(*syscall.Stat_t)
	identity, ok := host.held[directoryIdentity{Device: uint64(stat.Dev), Inode: stat.Ino}]
	if !ok {
		return MountIdentity{}, errors.New("missing injected held identity")
	}
	return identity, nil
}

// ReadMountIdentity optionally separates the path mount from the held mount.
func (host *controlTestHost) ReadMountIdentity(ctx context.Context, path string) (MountIdentity, error) {
	identity, err := host.fakeHost.ReadMountIdentity(ctx, path)
	if host.namedWrong {
		identity.MountID++
	}
	return identity, err
}

// ReadMountInfo injects full-record drift without altering the real host table.
func (host *controlTestHost) ReadMountInfo(ctx context.Context) ([]byte, error) {
	raw, err := host.fakeHost.ReadMountInfo(ctx)
	if err != nil {
		return nil, err
	}
	host.reads++
	if host.infoHook != nil {
		raw = host.infoHook(raw, host.reads)
	}
	return raw, nil
}

// controlFixture creates ordinary private directories and explicitly labels
// selected control paths as pre-existing mounts in the injected host boundary.
func controlFixture(t *testing.T, selected []string) (*controlTestHost, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "private-root")
	for _, relative := range []string{".", "targets", "intents"} {
		if err := os.Mkdir(filepath.Join(root, relative), 0700); err != nil {
			t.Fatal(err)
		}
	}
	host := &controlTestHost{fakeHost: newFakeHost(), held: make(map[directoryIdentity]MountIdentity)}
	for index, relative := range selected {
		path := filepath.Join(root, relative)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		stat := info.Sys().(*syscall.Stat_t)
		identity := MountIdentity{MountID: uint64(200 + index), DeviceMajor: unix.Major(uint64(stat.Dev)), DeviceMinor: unix.Minor(uint64(stat.Dev))}
		host.held[directoryIdentity{Device: uint64(stat.Dev), Inode: stat.Ino}] = identity
		host.mounts[path] = fakeMount{identity: identity, filesystemType: "ext4", source: "/dev/synthetic", mountOptions: "rw", superOptions: "rw"}
	}
	return host, root
}

// TestControlMountOriginalConfiguration preserves root/targets/intents operator
// mounts across construction and reopen without treating them as runtime mounts.
func TestControlMountOriginalConfiguration(t *testing.T) {
	for _, selected := range [][]string{nil, {"."}, {"targets"}, {"intents"}, {".", "targets", "intents"}} {
		t.Run(fmt.Sprint(selected), func(t *testing.T) {
			host, root := controlFixture(t, selected)
			for pass := 0; pass < 2; pass++ {
				manager, err := NewManagerWithHostOps(root, host)
				if err != nil {
					t.Fatal(err)
				}
				before := recoveryTree(t, root)
				got, err := manager.Recover(context.Background())
				recoveryNoMutation(t, manager, host.fakeHost, before, 0, 0)
				closeErr := manager.Close()
				if err != nil || closeErr != nil || len(got) != 0 {
					t.Fatalf("original control mounts: %+v %v %v", got, err, closeErr)
				}
			}
		})
	}
}

// TestControlMountDriftRemainsUnknown covers exact-record, path and retained-FD
// drift after construction, including same-inode self-bind mount substitution.
func TestControlMountDriftRemainsUnknown(t *testing.T) {
	for _, relative := range []string{".", "targets", "intents"} {
		for _, kind := range []string{"absent", "mount-id", "stacked", "root-field", "parent-field", "propagation", "options", "held-id", "named-id", "held-error"} {
			t.Run(relative+"/"+kind, func(t *testing.T) {
				host, root := controlFixture(t, []string{relative})
				manager, err := NewManagerWithHostOps(root, host)
				if err != nil {
					t.Fatal(err)
				}
				defer manager.Close()
				path := filepath.Join(root, relative)
				switch kind {
				case "absent":
					delete(host.mounts, path)
				case "mount-id":
					m := host.mounts[path]
					m.identity.MountID++
					host.mounts[path] = m
				case "stacked":
					host.infoHook = func(raw []byte, _ int) []byte { return append(append([]byte(nil), raw...), raw...) }
				case "root-field":
					host.infoHook = func(raw []byte, _ int) []byte { return []byte(strings.Replace(string(raw), " / ", " /other ", 1)) }
				case "parent-field":
					host.infoHook = func(raw []byte, _ int) []byte { return []byte(strings.Replace(string(raw), " 1 ", " 2 ", 1)) }
				case "propagation":
					host.infoHook = func(raw []byte, _ int) []byte {
						return []byte(strings.Replace(string(raw), " - ", " shared:123 - ", 1))
					}
				case "options":
					m := host.mounts[path]
					m.mountOptions = "rw,nosuid"
					host.mounts[path] = m
				case "held-id":
					for key, id := range host.held {
						id.MountID++
						host.held[key] = id
					}
				case "named-id":
					host.namedWrong = true
				case "held-error":
					host.heldErr = unix.EIO
				}
				before := recoveryTree(t, root)
				got, err := manager.Recover(context.Background())
				if err != nil || len(got) != 1 || got[0].Status != StatusUnknown || got[0].Target != path {
					t.Fatalf("control drift %+v %v", got, err)
				}
				recoveryNoMutation(t, manager, host.fakeHost, before, 0, 0)
			})
		}
	}
}

// TestControlMountConstructorRejectsAmbiguity refuses stacked or unmatched
// operator baselines instead of adopting incomplete or moving observations.
func TestControlMountConstructorRejectsAmbiguity(t *testing.T) {
	for _, kind := range []string{"stacked", "held-id", "named-id", "device", "held-error", "capture-drift"} {
		t.Run(kind, func(t *testing.T) {
			host, root := controlFixture(t, []string{"."})
			switch kind {
			case "stacked":
				host.infoHook = func(raw []byte, _ int) []byte { return append(append([]byte(nil), raw...), raw...) }
			case "held-id":
				for key, id := range host.held {
					id.MountID++
					host.held[key] = id
				}
			case "named-id":
				host.namedWrong = true
			case "device":
				m := host.mounts[root]
				m.identity.DeviceMinor++
				host.mounts[root] = m
				for key, id := range host.held {
					id.DeviceMinor++
					host.held[key] = id
				}
			case "held-error":
				host.heldErr = unix.EIO
			case "capture-drift":
				host.infoHook = func(raw []byte, count int) []byte {
					if count == 2 {
						return append(append([]byte(nil), raw...), raw...)
					}
					return raw
				}
			}
			before := recoveryTree(t, root)
			manager, err := NewManagerWithHostOps(root, host)
			if err == nil {
				manager.Close()
				t.Fatal("accepted ambiguous operator baseline")
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("failed construction modified existing configuration")
			}
			if len(host.mountCalls) != 0 || len(host.unmountCalls) != 0 {
				t.Fatal("construction mutated host mounts")
			}
		})
	}
}

// TestControlMountHeldStatxContract injects all statx results, checks exact
// borrowed-FD flags/masks and rejects missing identity without closing the file.
func TestControlMountHeldStatxContract(t *testing.T) {
	for _, kind := range []string{"valid", "mask", "type", "id", "io", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			file, err := os.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "cancel" {
				cancel()
			}
			calls := 0
			identity, err := readControlMountIdentityWith(ctx, file, func(fd int, path string, flags, mask int, stat *unix.Statx_t) error {
				calls++
				if fd != int(file.Fd()) || path != "" || flags != unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT|unix.AT_SYMLINK_NOFOLLOW || mask != unix.STATX_TYPE|unix.STATX_MNT_ID {
					t.Fatal("wrong retained descriptor query")
				}
				*stat = unix.Statx_t{Mask: uint32(mask), Mode: unix.S_IFDIR | 0700, Mnt_id: 99, Dev_major: 8, Dev_minor: 3}
				switch kind {
				case "mask":
					stat.Mask = unix.STATX_TYPE
				case "type":
					stat.Mode = unix.S_IFLNK | 0700
				case "id":
					stat.Mnt_id = 0
				case "io":
					return unix.EIO
				}
				return nil
			})
			if kind == "valid" {
				if err != nil || identity.MountID != 99 {
					t.Fatalf("valid %v %v", identity, err)
				}
			} else if err == nil || identity != (MountIdentity{}) {
				t.Fatalf("bad proof %v %v", identity, err)
			}
			if kind == "cancel" && calls != 0 {
				t.Fatal("canceled call entered statx")
			}
			if _, err := file.Stat(); err != nil {
				t.Fatal("borrowed FD closed", err)
			}
		})
	}
}
