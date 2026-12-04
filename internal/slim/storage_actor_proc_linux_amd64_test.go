//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// storageActorProcFixture runs the production owner on actual ordinary FDs;
// only proc namespace/mount/identity syscalls are substituted deterministically.
type storageActorProcFixture struct {
	ops                                  storageActorProcOps
	ids                                  map[*os.File]quotaPinIdentity
	before, after                        quotaPinIdentity
	beforeRows, afterRows                string
	mounted                              bool
	mountCalls, unmountCalls, closeCalls int
	events                               []string
}

// newStorageActorProcFixture includes a covered inherited /proc descendant so
// tests cannot accidentally validate cleanup by discarding hidden old rows.
func newStorageActorProcFixture(t *testing.T) *storageActorProcFixture {
	t.Helper()
	f := &storageActorProcFixture{ids: map[*os.File]quotaPinIdentity{}}
	f.before = quotaPinIdentity{Device: unix.Mkdev(0, 8), Inode: 1, Mode: unix.S_IFDIR | 0555, MountID: 18, UniqueMountID: 118, Magic: unix.PROC_SUPER_MAGIC}
	f.after = f.before
	f.after.Device = unix.Mkdev(0, 9)
	f.after.MountID = 19
	f.after.UniqueMountID = 119
	f.beforeRows = "20 1 8:1 / / rw - ext4 /dev/vda rw\n18 20 0:8 / /proc rw,nosuid,nodev,noexec - proc proc rw\n17 18 0:8 /sys /proc/sys ro,nosuid,nodev,noexec - proc proc rw\n"
	f.afterRows = f.beforeRows + "19 20 0:9 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
	root := t.TempDir()
	f.ops = storageActorProcOps{
		namespaces: func() (map[string]uint64, error) { return map[string]uint64{"mnt": 222}, nil },
		mounts: func() ([]byte, error) {
			if f.mounted {
				return []byte(f.afterRows), nil
			}
			return []byte(f.beforeRows), nil
		},
		open: func() (*os.File, error) {
			file, err := os.CreateTemp(root, "proc-")
			if err != nil {
				return nil, err
			}
			id := f.before
			if f.mounted {
				id = f.after
			}
			f.ids[file] = id
			f.events = append(f.events, "open")
			t.Cleanup(func() {
				if err := file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
					t.Error(err)
				}
			})
			return file, nil
		},
		identity: func(file *os.File) (quotaPinIdentity, error) {
			if _, err := file.Stat(); err != nil {
				return quotaPinIdentity{}, err
			}
			return f.ids[file], nil
		},
		mount: func() error {
			if f.mounted {
				return errors.New("already mounted")
			}
			f.mountCalls++
			f.mounted = true
			f.events = append(f.events, "mount")
			return nil
		},
		unmount: func() error {
			f.unmountCalls++
			f.events = append(f.events, "unmount")
			if !f.mounted {
				return errors.New("not mounted")
			}
			f.mounted = false
			return nil
		},
		close: func(file *os.File) error { f.closeCalls++; f.events = append(f.events, "close"); return file.Close() },
	}
	return f
}

// TestStorageActorProcNormalLifecycle retains the two original proc roots,
// consumes the mounted FD before normal unmount and restores every inherited row.
func TestStorageActorProcNormalLifecycle(t *testing.T) {
	f := newStorageActorProcFixture(t)
	owner, err := prepareStorageActorProc(context.Background(), 111, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	if f.mountCalls != 1 || owner.before == nil || owner.mounted == nil || f.closeCalls != 1 {
		t.Fatal("birth did not retain exactly its originals")
	}
	f.events = nil
	if err := owner.remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !owner.removed || owner.before != nil || owner.mounted != nil || f.mounted || f.unmountCalls != 1 {
		t.Fatal("proc lifecycle incomplete")
	}
	if got := strings.Join(f.events, ","); got != "open,close,close,unmount,open,close,close" {
		t.Fatal("normal unmount/Close ordering", got)
	}
	if err := owner.remove(context.Background()); err != nil || f.unmountCalls != 1 {
		t.Fatal("same-instance success repeated effect", err)
	}
}

// TestStorageActorProcPreparationFaults retains partial effects and rejects
// activation/removal after namespace, identity, mount, inventory or Close loss.
func TestStorageActorProcPreparationFaults(t *testing.T) {
	for _, scenario := range []string{"namespace", "shared", "old-row", "old-type", "open", "mount-response", "new-open", "same-mount", "unrelated-row", "late-close"} {
		t.Run(scenario, func(t *testing.T) {
			f := newStorageActorProcFixture(t)
			unknown := errors.New("injected unknown")
			switch scenario {
			case "namespace":
				f.ops.namespaces = func() (map[string]uint64, error) { return map[string]uint64{"mnt": 111}, nil }
			case "shared":
				f.beforeRows = strings.Replace(f.beforeRows, "rw - ext4", "rw shared:1 - ext4", 1)
			case "old-row":
				f.beforeRows = strings.Replace(f.beforeRows, "0:8 / /proc", "0:8 / /elsewhere", 1)
			case "old-type":
				f.before.Magic = unix.TMPFS_MAGIC
			case "open":
				f.ops.open = func() (*os.File, error) { return nil, unknown }
			case "mount-response":
				actual := f.ops.mount
				f.ops.mount = func() error { return errors.Join(actual(), unknown) }
			case "new-open":
				actual := f.ops.open
				f.ops.open = func() (*os.File, error) {
					if f.mounted {
						return nil, unknown
					}
					return actual()
				}
			case "same-mount":
				f.after.MountID = f.before.MountID
			case "unrelated-row":
				f.afterRows = strings.Replace(f.afterRows, "8:1 / / rw", "8:1 / / ro", 1)
			case "late-close":
				actual := f.ops.close
				f.ops.close = func(file *os.File) error { return errors.Join(actual(file), unknown) }
			}
			owner, err := prepareStorageActorProc(context.Background(), 111, f.ops)
			if err == nil || owner == nil || owner.uncertain == nil {
				t.Fatal("unsafe proc preparation accepted")
			}
			if f.mounted && !owner.evidence.MountAttempted {
				t.Fatal("lost actual mount frontier")
			}
			before := f.unmountCalls
			if owner.remove(context.Background()) == nil || f.unmountCalls != before {
				t.Fatal("unknown proc authorized cleanup")
			}
			_ = owner.closeOriginals()
			closes := f.closeCalls
			_ = owner.closeOriginals()
			if f.closeCalls != closes {
				t.Fatal("original Close repeated")
			}
		})
	}
}

// TestStorageActorProcCleanupUnknownNeverRetries checks the real consume-before-
// Close and unmount transitions, including restoration errors after the effect.
func TestStorageActorProcCleanupUnknownNeverRetries(t *testing.T) {
	for _, scenario := range []string{"named-replaced", "inventory", "verify-close", "mounted-close", "busy", "umount-response", "restore-open", "restore-identity", "restore-row", "restore-namespace", "last-close", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			f := newStorageActorProcFixture(t)
			owner, err := prepareStorageActorProc(context.Background(), 111, f.ops)
			if err != nil {
				t.Fatal(err)
			}
			unknown := errors.New("injected cleanup unknown")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch scenario {
			case "named-replaced":
				actual := f.ops.open
				owner.ops.open = func() (*os.File, error) {
					file, err := actual()
					id := f.ids[file]
					id.UniqueMountID++
					f.ids[file] = id
					return file, err
				}
			case "inventory":
				f.afterRows = strings.Replace(f.afterRows, "8:1 / / rw", "8:1 / / ro", 1)
			case "verify-close":
				actual := owner.ops.close
				owner.ops.close = func(file *os.File) error { return errors.Join(actual(file), unknown) }
			case "mounted-close":
				target := owner.mounted
				actual := owner.ops.close
				owner.ops.close = func(file *os.File) error {
					err := actual(file)
					if file == target {
						return errors.Join(err, unknown)
					}
					return err
				}
			case "busy":
				owner.ops.unmount = func() error { f.unmountCalls++; return unix.EBUSY }
			case "umount-response":
				actual := owner.ops.unmount
				owner.ops.unmount = func() error { return errors.Join(actual(), unknown) }
			case "restore-open":
				actual := owner.ops.open
				owner.ops.open = func() (*os.File, error) {
					if !f.mounted {
						return nil, unknown
					}
					return actual()
				}
			case "restore-identity":
				actual := owner.ops.identity
				owner.ops.identity = func(file *os.File) (quotaPinIdentity, error) {
					id, err := actual(file)
					if !f.mounted {
						id.UniqueMountID++
					}
					return id, err
				}
			case "restore-row":
				actual := owner.ops.mounts
				owner.ops.mounts = func() ([]byte, error) {
					raw, err := actual()
					if !f.mounted {
						raw = append(raw, []byte("99 20 0:3 / /extra rw - tmpfs tmpfs rw\n")...)
					}
					return raw, err
				}
			case "restore-namespace":
				owner.ops.namespaces = func() (map[string]uint64, error) {
					id := uint64(222)
					if !f.mounted {
						id++
					}
					return map[string]uint64{"mnt": id}, nil
				}
			case "last-close":
				target := owner.before
				actual := owner.ops.close
				owner.ops.close = func(file *os.File) error {
					err := actual(file)
					if file == target {
						return errors.Join(err, unknown)
					}
					return err
				}
			case "cancel":
				cancel()
			}
			if err := owner.remove(ctx); err == nil || owner.removed || owner.uncertain == nil {
				t.Fatal("cleanup uncertainty accepted", err)
			}
			count := f.unmountCalls
			closes := f.closeCalls
			if err := owner.remove(context.Background()); err == nil || f.unmountCalls != count || f.closeCalls != closes {
				t.Fatal("unknown transition retried", err)
			}
			_ = owner.closeOriginals()
		})
	}
}

// TestStorageActorProcRecordCannotAuthorizeReopen rejects resealed or copied
// evidence without the actual retained owner and checks all recorded row joins.
func TestStorageActorProcRecordCannotAuthorizeReopen(t *testing.T) {
	f := newStorageActorProcFixture(t)
	owner, err := prepareStorageActorProc(context.Background(), 111, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.closeOriginals()
	reopened := &storageActorProcOwner{evidence: owner.evidence, ops: f.ops}
	if reopened.remove(context.Background()) == nil || f.unmountCalls != 0 {
		t.Fatal("record reopened proc authority")
	}
	for i, mutate := range []func(*storageActorProc){func(v *storageActorProc) { v.Mounted.UniqueMountID = v.Before.UniqueMountID }, func(v *storageActorProc) { v.Mounted.Inode = 0 }, func(v *storageActorProc) { v.MountAttempted = false }, func(v *storageActorProc) {
		v.MountInfo = strings.Replace(v.MountInfo, "nodev,noexec - proc", "nodev - proc", 1)
	}, func(v *storageActorProc) {
		v.BeforeMountInfo = strings.Replace(v.BeforeMountInfo, "/proc/sys", "/proc/sys-x", 1)
	}} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			value := owner.evidence
			mutate(&value)
			if validateStorageActorProc(value) == nil {
				t.Fatal("changed proc record accepted")
			}
		})
	}
}
