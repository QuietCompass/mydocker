//go:build linux && amd64

package slim

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"mydocker/internal/ownership"
)

// storageActorConfigFiles gives ordinary tests real inodes, private bytes and
// no-replace links. Only privileged root/mount facts and O_TMPFILE are modeled.
func storageActorConfigFiles(t *testing.T) (*storageActorArtifacts, quotaPinOps) {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, "owner")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ops := systemQuotaPinOps()
	ops.openRoot = os.Open
	ops.identity = func(file *os.File) (quotaPinIdentity, error) {
		st, err := systemStorageActorSpoolOps().stat(file)
		return quotaPinIdentity{Mode: st.Mode, Device: uint64(st.Dev), Inode: st.Ino, MountID: 101, UniqueMountID: 107}, err
	}
	ops.temporary = func(_ *os.File) (*os.File, error) { return os.CreateTemp(base, "staged") }
	ops.link = func(file, dir *os.File, name string) error {
		if err := os.Link(file.Name(), filepath.Join(dir.Name(), name)); err != nil {
			return err
		}
		return os.Remove(file.Name())
	}
	id, err := ops.identity(parent)
	if err != nil {
		t.Fatal(err)
	}
	owned := &storageActorArtifacts{owner: parent, ownerID: id, paths: ArtifactPaths{OwnerRoot: dir, Config: filepath.Join(dir, "shim.json")}}
	t.Cleanup(func() {
		if err := owned.close(); err != nil {
			t.Error(err)
		}
	})
	return owned, ops
}

// TestStorageActorOwnerConfigurationReopen checks the real Builder bytes on a
// separate reader and exact replay, then verifies their retention after closure.
func TestStorageActorOwnerConfigurationReopen(t *testing.T) {
	_, _, bundle, _ := storageActorConfigurationFixture(t)
	owned, ops := storageActorConfigFiles(t)
	if err := owned.publishConfiguration(bundle.Configuration, bundle.ConfigurationSHA256, ops); err != nil {
		t.Fatal(err)
	}
	original := owned.configuration.id
	ops.temporary = func(*os.File) (*os.File, error) { t.Fatal("replay attempted a new file"); return nil, nil }
	if err := owned.publishConfiguration(bundle.Configuration, bundle.ConfigurationSHA256, ops); err != nil || owned.configuration.id != original {
		t.Fatal("exact replay lost the original", err)
	}
	receipt := ownership.Receipt{Attributes: map[string]string{"configuration_sha256": bundle.ConfigurationSHA256}}
	attempt := &storageActorAttempt{bundleResult: bundle, artifacts: owned, journal: &storageActorJournal{ops: ops}, finalReceipt: receipt, finalObservation: storageActorFinalObservation{ConfigurationSHA256: bundle.ConfigurationSHA256}}
	if err := attempt.verifyFinalConfiguration(); err != nil {
		t.Fatal(err)
	}
	attempt.finalObservation.ConfigurationSHA256 = ""
	if err := attempt.verifyFinalConfiguration(); err == nil {
		t.Fatal("missing original ACK accepted")
	}
	if err := owned.close(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(owned.paths.Config)
	if err != nil || !bytes.Equal(body, bundle.Configuration) {
		t.Fatal("closed artifacts lost the exact historical bytes", err)
	}
	st, err := os.Stat(owned.paths.Config)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("published permissions differ", err)
	}
}

// TestStorageActorOwnerConfigurationNoReplacement covers pre-existing names,
// a later changed inode or content, and records predating publication. Reading
// or retrying with a retained original cannot fill a missing historical file.
func TestStorageActorOwnerConfigurationNoReplacement(t *testing.T) {
	_, _, bundle, _ := storageActorConfigurationFixture(t)
	for _, scenario := range []string{"foreign", "same-bytes-foreign", "missing", "changed", "replaced", "parent-replaced", "historical"} {
		t.Run(scenario, func(t *testing.T) {
			owned, ops := storageActorConfigFiles(t)
			path := owned.paths.Config
			raw := bundle.Configuration
			if scenario == "historical" {
				if err := owned.verifyConfiguration(raw, ops); err == nil {
					t.Fatal("historical original invented")
				}
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("historical read changed disk", err)
				}
				return
			}
			if scenario == "foreign" || scenario == "same-bytes-foreign" {
				other := []byte("preexisting")
				if scenario == "same-bytes-foreign" {
					other = raw
				}
				if err := os.WriteFile(path, other, 0600); err != nil {
					t.Fatal(err)
				}
				if err := owned.publishConfiguration(raw, bundle.ConfigurationSHA256, ops); !errors.Is(err, os.ErrExist) || owned.configuration != nil {
					t.Fatal("preexisting name adopted", err)
				}
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(other, got) {
					t.Fatal("preexisting file overwritten", err)
				}
				return
			}
			if err := owned.publishConfiguration(raw, bundle.ConfigurationSHA256, ops); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "missing", "replaced":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if scenario == "replaced" {
					if err := os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "changed":
				changed := bytes.Clone(raw)
				changed[0] ^= 1
				if err := os.WriteFile(path, changed, 0600); err != nil {
					t.Fatal(err)
				}
			case "parent-replaced":
				if err := os.Rename(owned.paths.OwnerRoot, owned.paths.OwnerRoot+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(owned.paths.OwnerRoot, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := owned.publishConfiguration(raw, bundle.ConfigurationSHA256, ops); err == nil {
				t.Fatal("replay accepted changed original")
			}
			if scenario == "missing" {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("replay repaired a missing original", err)
				}
			}
		})
	}
}

// TestStorageActorOwnerConfigurationPublicationFailure distinguishes failures
// before link from uncertainty after link and keeps any original visible bytes.
func TestStorageActorOwnerConfigurationPublicationFailure(t *testing.T) {
	_, _, bundle, _ := storageActorConfigurationFixture(t)
	for _, scenario := range []string{"digest", "file-sync", "directory-sync", "writer-close"} {
		t.Run(scenario, func(t *testing.T) {
			owned, ops := storageActorConfigFiles(t)
			fail := errors.New("fixture publication failure")
			var writer *os.File
			temp := ops.temporary
			ops.temporary = func(parent *os.File) (*os.File, error) {
				f, err := temp(parent)
				writer = f
				return f, err
			}
			sync := ops.sync
			ops.sync = func(f *os.File) error {
				if (scenario == "file-sync" && f == writer) || (scenario == "directory-sync" && f == owned.owner) {
					return fail
				}
				return sync(f)
			}
			ops.close = func(f *os.File) error {
				err := f.Close()
				if scenario == "writer-close" && f == writer {
					return errors.Join(err, fail)
				}
				return err
			}
			digest := bundle.ConfigurationSHA256
			if scenario == "digest" {
				digest = ""
			}
			err := owned.publishConfiguration(bundle.Configuration, digest, ops)
			if err == nil || scenario != "digest" && !errors.Is(err, fail) {
				t.Fatal("failure lost", err)
			}
			body, readErr := os.ReadFile(owned.paths.Config)
			if scenario == "directory-sync" || scenario == "writer-close" {
				if readErr != nil || !bytes.Equal(body, bundle.Configuration) {
					t.Fatal("post-link failure lost original", readErr)
				}
			} else if !errors.Is(readErr, os.ErrNotExist) {
				t.Fatal("pre-link failure published a name", readErr)
			}
		})
	}
}
