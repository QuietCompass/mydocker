//go:build linux && amd64

package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestQuotaNamespaceAliasWalk rejects writable/symlink/non-root ancestry and
// consumes every owned fd once when an open, observation or Close loses certainty.
func TestQuotaNamespaceAliasWalk(t *testing.T) {
	for _, scenario := range []string{"success", "dup", "root-writable", "parent-owner", "parent-group", "symlink", "stat", "open", "close"} {
		t.Run(scenario, func(t *testing.T) {
			failure := errors.New("injected alias walk uncertainty")
			closes := map[int]int{}
			opened := 0
			ops := quotaAliasWalkOps{
				dup: func(fd int) (int, error) {
					if fd != 3 {
						t.Fatal("original root substituted")
					}
					if scenario == "dup" {
						return -1, failure
					}
					return 10, nil
				},
				stat: func(fd int, st *unix.Stat_t) error {
					*st = unix.Stat_t{Mode: unix.S_IFDIR | 0700}
					if fd == 10 && scenario == "root-writable" {
						st.Mode |= 0002
					}
					if fd == 11 {
						switch scenario {
						case "parent-owner":
							st.Uid = 1000
						case "parent-group":
							st.Gid = 1000
						case "symlink":
							st.Mode = unix.S_IFLNK | 0700
						case "stat":
							return failure
						}
					}
					return nil
				},
				open: func(fd int, name string, flags int, mode uint32) (int, error) {
					if flags != unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK || mode != 0 || name != []string{"private", "source"}[opened] {
						t.Fatal("unsafe alias open")
					}
					opened++
					if scenario == "open" && fd == 11 {
						return -1, failure
					}
					return fd + 1, nil
				},
				close: func(fd int) error {
					closes[fd]++
					if scenario == "close" && fd == 10 {
						return failure
					}
					return nil
				},
			}
			fd, err := walkQuotaNamespaceAlias(3, "/private/source", ops)
			if scenario == "success" {
				if err != nil || fd != 12 {
					t.Fatal(fd, err)
				}
				if err := ops.close(fd); err != nil {
					t.Fatal(err)
				}
			} else if err == nil || fd != -1 {
				t.Fatal("unsafe walk returned ownership", fd, err)
			}
			if closes[3] != 0 {
				t.Fatal("closed borrowed root")
			}
			for fd, count := range closes {
				if count != 1 {
					t.Fatalf("fd %d closed %d times", fd, count)
				}
			}
			if scenario == "close" && closes[11] != 1 {
				t.Fatal("next fd leaked after ancestor close error")
			}
		})
	}
}

// TestQuotaNamespaceAliasEffectsRequireExactBorrowedObjects covers namespace
// membership, pathname replacement, inventory races and successful-effect close
// uncertainty without ever allowing a second effect or publishing completion.
func TestQuotaNamespaceAliasEffectsRequireExactBorrowedObjects(t *testing.T) {
	for _, scenario := range []string{"host-mount", "not-in-inventory", "generation", "uid", "name-replaced", "inventory-changed", "propagation", "root-close", "alias-close"} {
		t.Run(scenario, func(t *testing.T) {
			f, ops, owner, observed, bare := namespaceSourceFixture(t)
			failure := errors.New("injected alias uncertainty")
			aliasNumber := map[*os.File]int{}
			opens, calls, closes := 0, 0, 0
			open, identity, closeFile := ops.openAlias, ops.identity, ops.close
			ops.openAlias = func(root int, path string) (*os.File, error) {
				file, err := open(root, path)
				if err == nil {
					opens++
					aliasNumber[file] = opens
				}
				return file, err
			}
			ops.identity = func(file *os.File) (QuotaNamespaceFileIdentity, error) {
				id, err := identity(file)
				if n := aliasNumber[file]; n > 0 {
					switch scenario {
					case "host-mount":
						id.MountID -= 1000
						id.UniqueMountID -= 1000
					case "not-in-inventory":
						id.MountID += 99
					case "generation":
						id.Generation++
					case "uid":
						id.UID++
					case "name-replaced":
						if n > 3 {
							id.Inode++
						}
					}
				}
				return id, err
			}
			ops.close = func(file *os.File) error {
				closes++
				delete(aliasNumber, file)
				err := closeFile(file)
				if scenario == "alias-close" && closes == 4 {
					return errors.Join(err, failure)
				}
				return err
			}
			_, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(source *QuotaNamespaceSource) error {
				session := namespaceSourceSession(source, observed)
				if scenario == "root-close" {
					session.rootClose = failure
				}
				if scenario == "inventory-changed" || scenario == "propagation" {
					raw, err := session.ReadMountInfo(context.Background())
					if err != nil {
						return err
					}
					reads := 0
					session.read = func() ([]byte, error) {
						reads++
						value := string(raw)
						if scenario == "propagation" {
							value = strings.Replace(value, " - ext4 ", " shared:7 - ext4 ", 1)
						}
						if scenario == "inventory-changed" && reads > 1 {
							value += "3000 3 0:3 / /unexpected rw - tmpfs tmpfs rw\n"
						}
						return []byte(value), nil
					}
				}
				return source.consume(context.Background(), session, owner, "/target", bare, namespaceSourceTestEffect(t, source, &calls, nil))
			}, ops)
			if err == nil {
				t.Fatal("alias uncertainty became success")
			}
			wantCalls := 0
			if scenario == "root-close" || scenario == "alias-close" {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("effect calls=%d want=%d: %v", calls, wantCalls, err)
			}
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil || control.Quota.NamespaceComplete != nil {
				t.Fatal("unknown alias effects published completion", err)
			}
			if wantCalls == 1 && (control.Quota.NamespacePrepared == nil || control.Quota.NamespacePrepared.SchemaVersion != 2) {
				t.Fatal("actual effect lacks durable v2 originals")
			}
			before := recoveryTree(t, f.snapshotter.intentRoot)
			if _, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(*QuotaNamespaceSource) error { t.Fatal("unknown alias key reactivated"); return nil }, ops); err == nil {
				t.Fatal("unknown alias key reused")
			}
			if !reflect.DeepEqual(before, recoveryTree(t, f.snapshotter.intentRoot)) {
				t.Fatal("rejected rebind mutated originals")
			}
		})
	}
}

// TestQuotaNamespaceAliasV1RemainsReadOnly preserves canonical legacy exposure
// vocabulary/checksums while refusing activation, migration or another mount.
func TestQuotaNamespaceAliasV1RemainsReadOnly(t *testing.T) {
	f, ops, owner, observed, bare := namespaceSourceFixture(t)
	calls := 0
	_, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(source *QuotaNamespaceSource) error {
		return source.consume(context.Background(), namespaceSourceSession(source, observed), owner, "/target", bare, namespaceSourceTestEffect(t, source, &calls, errors.New("retained effect unknown")))
	}, ops)
	if err == nil || calls != 1 {
		t.Fatal("fixture did not retain prepared effect", err)
	}
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	legacy := *control.Quota.NamespacePrepared
	legacy.SchemaVersion = 1
	legacy.Borrowed = nil
	legacy.Checksum = ""
	legacy.Checksum, err = checksumJSON(legacy)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(legacy)
	if err != nil || strings.Contains(string(raw), "borrowed_sources") {
		t.Fatal("legacy bytes acquired new vocabulary", err)
	}
	path := filepath.Join(control.Directory, "namespace-prepared.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveJSON(path, legacy); err != nil {
		t.Fatal(err)
	}
	inventory, err := f.snapshotter.QuotaInventory(context.Background())
	if err != nil || len(inventory.Entries) != 1 || inventory.Entries[0].NamespacePrepared.SchemaVersion != 1 || inventory.Entries[0].NamespacePrepared.Borrowed != nil {
		t.Fatal("legacy read-only record discarded", err)
	}
	before := recoveryTree(t, f.snapshotter.intentRoot)
	if _, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(*QuotaNamespaceSource) error { t.Fatal("legacy key activated"); return nil }, ops); err == nil {
		t.Fatal("legacy key migrated")
	}
	if !reflect.DeepEqual(before, recoveryTree(t, f.snapshotter.intentRoot)) {
		t.Fatal("legacy key rewritten")
	}
}
