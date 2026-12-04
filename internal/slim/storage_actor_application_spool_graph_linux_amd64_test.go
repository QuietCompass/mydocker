//go:build linux && amd64

package slim

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// storageActorSpoolGraphFixture writes only a bounded private test tree. Its
// synthetic root/lease/kernel observations are the same explicit seams as the
// source constructor tests; no runtime-closed or native proof is manufactured.
func storageActorSpoolGraphFixture(t *testing.T) (*storageActorSpoolFixture, *storageActorApplicationSpool, string) {
	t.Helper()
	f := newStorageActorSpoolFixture(t)
	owned, err := f.create(t)
	if err != nil {
		t.Fatal(err)
	}
	f.executorWrites = true
	root := filepath.Join(f.parent.Name(), storageActorApplicationSpoolLeaf)
	for _, name := range []string{"command-a", "command-b"} {
		dir := filepath.Join(root, "application", name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "output.jsonl"), []byte(strings.Repeat("x", 1024)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return f, owned, root
}

// TestStorageActorSpoolGraphRemovesExactBoundedContents checks the filesystem
// inverse alone after an explicit fixture capture: all named originals are
// verified, children close once, and the independent source leaf stays owned.
func TestStorageActorSpoolGraphRemovesExactBoundedContents(t *testing.T) {
	f, owned, root := storageActorSpoolGraphFixture(t)
	graph, err := captureStorageActorSpoolGraph(owned.leaf, owned.record.Leaf, owned.record.Policy, f.ops)
	if err != nil {
		if graph != nil {
			_ = graph.close()
		}
		t.Fatal(err)
	}
	if graph.bytes != 2048 || len(graph.nodes) != 6 {
		_ = graph.close()
		t.Fatal("graph lost complete bounded contents")
	}
	if err := graph.removeContents(); err != nil {
		_ = graph.close()
		t.Fatal(err)
	}
	if err := graph.close(); err != nil {
		t.Fatal(err)
	}
	if f.unlinks != 5 {
		t.Fatal("wrong inverse graph", f.unlinks)
	}
	names, err := os.ReadDir(root)
	if err != nil || len(names) != 0 {
		t.Fatal("source leaf did not remain empty and owned", err)
	}
	if err := graph.removeContents(); err == nil {
		t.Fatal("consumed graph retried deletion")
	}
}

// TestStorageActorSpoolGraphRejectsUnboundedOrForeignContents exercises actual
// files, links and directory shape while preventing every deletion on rejection.
func TestStorageActorSpoolGraphRejectsUnboundedOrForeignContents(t *testing.T) {
	for _, fault := range []string{"root-entry", "extra-file", "symlink", "hardlink", "directory-file", "bytes", "commands", "command-name", "mount", "uid"} {
		t.Run(fault, func(t *testing.T) {
			f, owned, root := storageActorSpoolGraphFixture(t)
			output := filepath.Join(root, "application", "command-a", "output.jsonl")
			var changeErr error
			switch fault {
			case "root-entry":
				changeErr = os.WriteFile(filepath.Join(root, "foreign"), nil, 0600)
			case "extra-file":
				changeErr = os.WriteFile(filepath.Join(root, "application", "command-a", "foreign"), nil, 0600)
			case "symlink":
				changeErr = os.Remove(output)
				if changeErr == nil {
					changeErr = os.Symlink("/etc/passwd", output)
				}
			case "hardlink":
				changeErr = os.Link(output, filepath.Join(f.parent.Name(), "foreign-link"))
			case "directory-file":
				changeErr = os.Remove(output)
				if changeErr == nil {
					changeErr = os.Mkdir(output, 0700)
				}
			case "bytes":
				changeErr = os.WriteFile(output, []byte(strings.Repeat("x", 4097)), 0600)
			case "commands":
				owned.record.Policy.MaxCommands = 1
				owned.record.Policy.MaxActive = 1
			case "command-name":
				changeErr = os.Rename(filepath.Join(root, "application", "command-a"), filepath.Join(root, "application", "Command.A"))
			case "mount", "uid":
				identity := f.ops.identity
				f.ops.identity = func(file *os.File) (quotaPinIdentity, error) {
					id, err := identity(file)
					if id.Inode != owned.record.Leaf.Inode && id.Inode != f.parentID.Inode {
						if fault == "mount" {
							id.UniqueMountID++
						} else {
							id.UID = 0
						}
					}
					return id, err
				}
			}
			if changeErr != nil {
				t.Fatal(changeErr)
			}
			graph, err := captureStorageActorSpoolGraph(owned.leaf, owned.record.Leaf, owned.record.Policy, f.ops)
			if graph != nil {
				defer graph.close()
			}
			if err == nil || graph == nil || graph.unknown == nil {
				t.Fatal("foreign graph accepted or partial original lost", err)
			}
			if err := graph.removeContents(); err == nil || f.unlinks != 0 {
				t.Fatal("rejected graph authorized removal")
			}
		})
	}
}

// TestStorageActorSpoolGraphDriftAndLateCloseFenceInverse changes held/named
// originals after capture and proves no preflight failure starts deleting files.
func TestStorageActorSpoolGraphDriftAndLateCloseFenceInverse(t *testing.T) {
	for _, fault := range []string{"rename", "write", "generation", "late-close"} {
		t.Run(fault, func(t *testing.T) {
			f, owned, root := storageActorSpoolGraphFixture(t)
			graph, err := captureStorageActorSpoolGraph(owned.leaf, owned.record.Leaf, owned.record.Policy, f.ops)
			if err != nil {
				if graph != nil {
					_ = graph.close()
				}
				t.Fatal(err)
			}
			defer graph.close()
			switch fault {
			case "rename":
				if err := os.Rename(filepath.Join(root, "application", "command-a"), filepath.Join(root, "application", "renamed")); err != nil {
					t.Fatal(err)
				}
			case "write":
				if err := os.WriteFile(filepath.Join(root, "application", "command-a", "output.jsonl"), []byte("changed"), 0600); err != nil {
					t.Fatal(err)
				}
			case "generation":
				identity := graph.ops.identity
				graph.ops.identity = func(file *os.File) (quotaPinIdentity, error) {
					id, err := identity(file)
					id.Generation++
					return id, err
				}
			case "late-close":
				closeFile := graph.ops.close
				graph.ops.close = func(file *os.File) error {
					return errors.Join(closeFile(file), errors.New("late original close fault"))
				}
			}
			if err := graph.removeContents(); err == nil || graph.unknown == nil || f.unlinks != 0 {
				t.Fatal("changed graph started inverse effects", err)
			}
		})
	}
}
