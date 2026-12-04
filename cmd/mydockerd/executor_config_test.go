package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const executorConfigFixture = `{"schema_version":1,"profile":"executor-dedicated-node-v1","identity_pool":{"uid_min":20000,"uid_max":20010,"gid_min":21000,"gid_max":21010},"artifacts":[{"id":"reference","image_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","executable_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","abi":"executor-birth-v1","filter_family":"executor-ec-v2","argv":["/opt/executor"],"working_directory":"/"}]}`

// executorConfigDirectory uses owner-controlled workspace ancestry, never
// changing /tmp or an ancestor's permissions to make a safety test pass.
func executorConfigDirectory(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", ".executor-config-")
	if err != nil {
		t.Fatal(err)
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(absolute); err != nil {
			t.Error(err)
		}
	})
	return absolute
}

// writeExecutorConfig writes the small administrator fixture with explicit
// mode, making permission negatives independent of the verification umask.
func writeExecutorConfig(t *testing.T, path, raw string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// TestExecutorCatalogLoader checks strict schema and original path protections
// with a private fixture that includes an explicitly sticky shared ancestor.
func TestExecutorCatalogLoader(t *testing.T) {
	for _, name := range []string{"valid", "symlink", "ancestor-symlink", "writable-file", "writable-parent", "hardlink", "fifo", "directory", "owner", "unknown", "alias", "duplicate", "null", "oversized", "tmp-ancestor"} {
		t.Run(name, func(t *testing.T) {
			root := executorConfigDirectory(t)
			parent := filepath.Join(root, "parent")
			if err := os.Mkdir(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(parent, "catalog.json")
			writeExecutorConfig(t, path, executorConfigFixture, 0o600)
			owner := uint32(os.Geteuid())
			switch name {
			case "symlink":
				if err := os.Symlink(path, filepath.Join(root, "link")); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(root, "link")
			case "ancestor-symlink":
				if err := os.Symlink(parent, filepath.Join(root, "link")); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(root, "link", "catalog.json")
			case "writable-file":
				if err := os.Chmod(path, 0o620); err != nil {
					t.Fatal(err)
				}
			case "writable-parent":
				if err := os.Chmod(parent, 0o720); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, filepath.Join(root, "hard")); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				path = parent
			case "owner":
				owner++
			case "unknown":
				writeExecutorConfig(t, path, strings.Replace(executorConfigFixture, `"profile":`, `"extra":true,"profile":`, 1), 0o600)
			case "alias":
				writeExecutorConfig(t, path, strings.Replace(executorConfigFixture, `"profile"`, `"Profile"`, 1), 0o600)
			case "duplicate":
				writeExecutorConfig(t, path, strings.Replace(executorConfigFixture, `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1), 0o600)
			case "null":
				writeExecutorConfig(t, path, `null`, 0o600)
			case "oversized":
				writeExecutorConfig(t, path, strings.Repeat(" ", int(maxExecutorConfigBytes)+1), 0o600)
			case "tmp-ancestor":
				shared := filepath.Join(root, "shared")
				if err := os.Mkdir(shared, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(shared, os.ModeSticky|0o777); err != nil {
					t.Fatal(err)
				}
				private := filepath.Join(shared, "private")
				if err := os.Mkdir(private, 0o700); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(private, "catalog.json")
				writeExecutorConfig(t, path, executorConfigFixture, 0o600)
			}
			got, err := loadExecutorCatalogForOwner(path, owner)
			if name == "valid" {
				if err != nil || got == nil {
					t.Fatalf("valid: %v", err)
				}
			} else if err == nil || got != nil {
				t.Fatal("unsafe catalog accepted")
			}
		})
	}
}

// TestExecutorCatalogOriginalDrift rejects replacement, permission and byte
// changes while original FDs remain held, and makes a failed Close sticky.
func TestExecutorCatalogOriginalDrift(t *testing.T) {
	for _, name := range []string{"file-replaced", "parent-replaced", "bytes", "bytes-with-restored-times", "truncated", "appended", "mode", "late-close"} {
		t.Run(name, func(t *testing.T) {
			root := executorConfigDirectory(t)
			parent := filepath.Join(root, "parent")
			if err := os.Mkdir(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(parent, "catalog.json")
			writeExecutorConfig(t, path, executorConfigFixture, 0o600)
			held, err := openExecutorConfigPath(path, uint32(os.Geteuid()))
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			switch name {
			case "file-replaced":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				writeExecutorConfig(t, path, executorConfigFixture, 0o600)
			case "parent-replaced":
				if err := os.Rename(parent, parent+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(parent, 0o700); err != nil {
					t.Fatal(err)
				}
				writeExecutorConfig(t, path, executorConfigFixture, 0o600)
			case "bytes", "bytes-with-restored-times":
				writeExecutorConfig(t, path, strings.Replace(executorConfigFixture, "20000", "20001", 1), 0o600)
				if name == "bytes-with-restored-times" {
					original := held.original[len(held.original)-1]
					if err := unix.UtimesNanoAt(unix.AT_FDCWD, path, []unix.Timespec{original.Atim, original.Mtim}, unix.AT_SYMLINK_NOFOLLOW); err != nil {
						t.Fatal(err)
					}
				}
			case "truncated":
				if err := os.Truncate(path, 1); err != nil {
					t.Fatal(err)
				}
			case "appended":
				writeExecutorConfig(t, path, executorConfigFixture+" ", 0o600)
			case "mode":
				if err := os.Chmod(path, 0o640); err != nil {
					t.Fatal(err)
				}
			case "late-close":
				if err := held.files[len(held.files)-1].Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := held.Verify(); err == nil {
				t.Fatal("original drift accepted")
			}
			first := held.Close()
			second := held.Close()
			if name == "late-close" {
				if first == nil || second != first {
					t.Fatal("Close error lost")
				}
			} else if first != nil || second != nil {
				t.Fatalf("close: %v %v", first, second)
			}
		})
	}
}

// TestExecutorCatalogDaemonConfig checks the real flag decoder, OCI-only
// requirement, actor config/digest pairing and legacy nil configuration without opening runtime.
func TestExecutorCatalogDaemonConfig(t *testing.T) {
	root := executorConfigDirectory(t)
	path := filepath.Join(root, "catalog.json")
	writeExecutorConfig(t, path, executorConfigFixture, 0o600)
	legacy := validDaemonArguments(root)
	plain, err := parseDaemonConfig(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if plain.executorCatalog != nil || plain.executorConfigPath != "" {
		t.Fatal("legacy acquired Executor configuration")
	}
	if _, err := parseDaemonConfig(append(append([]string{}, legacy...), "--executor-config", path)); err == nil {
		t.Fatal("prepared-rootfs Executor node accepted")
	}
	args := []string{}
	for i := 0; i < len(legacy); i++ {
		if legacy[i] == "--prepared-rootfs" {
			i++
			continue
		}
		args = append(args, legacy[i])
	}
	args = append(args, "--image-root", filepath.Join(root, "images"), "--executor-config", path)
	config, err := parseDaemonConfig(args)
	if err != nil || config.executorCatalog == nil {
		t.Fatalf("config: %v", err)
	}
	actorFile := filepath.Join(root, "actor.json")
	sum := strings.Repeat("a", 64)
	for _, flags := range [][]string{
		{"--executor-actor-config", actorFile},
		{"--executor-actor-config-sha256", sum},
		{"--executor-actor-config", actorFile, "--executor-actor-config-sha256", strings.ToUpper(sum)},
	} {
		if _, err := parseDaemonConfig(append(append([]string{}, args...), flags...)); err == nil {
			t.Fatal("incomplete actor configuration accepted", flags)
		}
	}
	flags := []string{"--executor-actor-config", actorFile, "--executor-actor-config-sha256", sum}
	config, err = parseDaemonConfig(append(append([]string{}, args...), flags...))
	if err != nil || config.executorActorConfigPath != actorFile || config.executorActorConfigSHA256 != sum {
		t.Fatal("explicit actor flags", err)
	}
	if config.executorCatalog.ValidateApplicationSpools() == nil {
		t.Fatal("storage actor accepted an artifact lacking its application spool")
	}
}

// TestExecutorCatalogReadKeepsOFDOffset verifies repeated original observation
// never consumes the shared descriptor offset used by another holder.
func TestExecutorCatalogReadKeepsOFDOffset(t *testing.T) {
	root := executorConfigDirectory(t)
	path := filepath.Join(root, "catalog.json")
	writeExecutorConfig(t, path, executorConfigFixture, 0o600)
	held, err := openExecutorConfigPath(path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := held.Close(); err != nil {
			t.Error(err)
		}
	}()
	file := held.files[len(held.files)-1]
	if _, err := file.Seek(7, 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := held.Verify(); err != nil {
			t.Fatal(err)
		}
		position, err := file.Seek(0, 1)
		if err != nil || position != 7 {
			t.Fatalf("original OFD offset changed: %d %v", position, err)
		}
	}
}
