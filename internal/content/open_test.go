//go:build linux

package content

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestOpenFileStoreRejectsIncompleteLayout proves the existing-only entry point
// never creates missing directories or repairs unsafe fixed layout components.
func TestOpenFileStoreRejectsIncompleteLayout(t *testing.T) {
	for _, relative := range []string{".", "blobs", "blobs/sha256", "staging"} {
		for _, mutation := range []string{"missing", "wrong-mode", "symlink"} {
			t.Run(relative+"/"+mutation, func(t *testing.T) {
				store := newTestStore(t)
				root := store.root
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(root, relative)
				switch mutation {
				case "missing":
					if err := os.RemoveAll(path); err != nil {
						t.Fatal(err)
					}
				case "wrong-mode":
					if err := os.Chmod(path, 0o755); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					original := filepath.Join(t.TempDir(), "original")
					if err := os.Rename(path, original); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(original, path); err != nil {
						t.Fatal(err)
					}
				}
				before, beforeErr := os.Lstat(path)
				opened, err := OpenFileStore(root)
				if opened != nil {
					_ = opened.Close()
				}
				if err == nil || opened != nil {
					t.Fatalf("unsafe existing layout was accepted: %v", err)
				}
				after, afterErr := os.Lstat(path)
				if mutation == "missing" {
					if !errors.Is(beforeErr, os.ErrNotExist) || !errors.Is(afterErr, os.ErrNotExist) {
						t.Fatal("existing-only open created a missing fixed directory")
					}
				} else if beforeErr != nil || afterErr != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatal("existing-only open repaired or replaced unsafe evidence")
				}
			})
		}
	}
}

// TestOpenFileStoreDoesNotSynchronizeOrClean uses failing native-operation seams
// to prove existing-only construction does not confirm durability or clean data.
func TestOpenFileStoreDoesNotSynchronizeOrClean(t *testing.T) {
	store := newTestStore(t)
	root := store.root
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(root, "staging", "unknown")
	raw := []byte("preserved during open")
	if err := os.WriteFile(unknown, raw, privateBlobMode); err != nil {
		t.Fatal(err)
	}
	effects := 0
	files := defaultFileOperations()
	fail := func(*os.File) error { effects++; return errors.New("unexpected synchronization") }
	files.syncDirectory, files.syncFile = fail, fail
	files.recoveryUnlink = func(*os.File, string) error { effects++; return errors.New("unexpected cleanup") }
	opened, err := newFileStoreWithLayout(root, files, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	if effects != 0 {
		t.Fatalf("existing-only open performed %d effects", effects)
	}
	actual, err := os.ReadFile(unknown)
	if err != nil || !bytes.Equal(actual, raw) {
		t.Fatalf("existing-only open altered staging: %v", err)
	}
}

// TestOpenFileStoreSupportsNormalOperations verifies the new public constructor
// returns the same writable store and descriptor ownership as initialized stores.
func TestOpenFileStoreSupportsNormalOperations(t *testing.T) {
	initial := newTestStore(t)
	if err := initial.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := OpenFileStore(initial.root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	raw := []byte("written after existing-only open")
	descriptor := descriptorFor(raw)
	if _, err := store.Put(context.Background(), descriptor, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	reader, err := store.Open(context.Background(), descriptor.Digest)
	if err != nil {
		t.Fatal(err)
	}
	actual, readErr := io.ReadAll(reader)
	if err := errors.Join(readErr, reader.Close()); err != nil || !bytes.Equal(actual, raw) {
		t.Fatalf("read published content: %v", err)
	}
	if _, err := store.Verify(context.Background(), descriptor); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(store.Close(), store.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Verify(context.Background(), descriptor); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed existing store remained accessible: %v", err)
	}
}
