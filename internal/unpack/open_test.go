package unpack

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestOpenFileUnpackerRejectsIncompleteLayout verifies absent and unsafe fixed
// roots are rejected as observed, without mkdir, chmod or symlink repair.
func TestOpenFileUnpackerRejectsIncompleteLayout(t *testing.T) {
	for _, relative := range []string{".", "chains", ".staging"} {
		for _, mutation := range []string{"missing", "wrong-mode", "symlink"} {
			t.Run(relative+"/"+mutation, func(t *testing.T) {
				initial, blobs := newTestUnpacker(t)
				root := filepath.Dir(initial.chainsRoot)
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
				opened, err := OpenFileUnpacker(root, blobs)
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

// TestOpenFileUnpackerDoesNotSynchronizeOrClean fails any constructor Sync and
// retains unknown staging bytes, distinguishing opening from recovery or setup.
func TestOpenFileUnpackerDoesNotSynchronizeOrClean(t *testing.T) {
	initial, blobs := newTestUnpacker(t)
	root := filepath.Dir(initial.chainsRoot)
	unknown := filepath.Join(initial.stagingRoot, "unknown")
	raw := []byte("preserved during open")
	if err := os.WriteFile(unknown, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	syncs := 0
	opened, err := newFileUnpackerWithLayout(root, blobs, func(string) error {
		syncs++
		return errors.New("unexpected synchronization")
	}, false)
	if err != nil || opened == nil || syncs != 0 {
		t.Fatalf("existing-only open synchronized: syncs=%d err=%v", syncs, err)
	}
	actual, err := os.ReadFile(unknown)
	if err != nil || !bytes.Equal(actual, raw) {
		t.Fatalf("existing-only open altered staging: %v", err)
	}
}

// TestOpenFileUnpackerSupportsNormalOperations exercises real tar publication,
// Get, Verify and discovery descriptor Close after the public existing-only open.
func TestOpenFileUnpackerSupportsNormalOperations(t *testing.T) {
	initial, blobs := newTestUnpacker(t)
	unpacker, err := OpenFileUnpacker(filepath.Dir(initial.chainsRoot), blobs)
	if err != nil {
		t.Fatal(err)
	}
	raw := makeTar(t, tarEntry{header: tar.Header{Name: "output", Typeflag: tar.TypeReg, Mode: 0o600, Uid: os.Geteuid(), Gid: os.Getegid()}, data: "written after existing-only open"})
	descriptor, diffID := installLayer(blobs, MediaTypeOCILayerTar, raw, raw)
	chain, err := unpacker.Unpack(context.Background(), "", descriptor, diffID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := unpacker.Get(context.Background(), chain.ID)
	if err != nil || got.ID != chain.ID {
		t.Fatalf("get published chain: %v", err)
	}
	actual, err := os.ReadFile(filepath.Join(got.RootFS, "output"))
	if err != nil || string(actual) != "written after existing-only open" {
		t.Fatalf("read extracted file: %v", err)
	}
	if err := unpacker.Verify(context.Background(), chain.ID); err != nil {
		t.Fatal(err)
	}
	discovery, err := unpacker.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(discovery.Close(), discovery.Close()); err != nil {
		t.Fatal(err)
	}
	if err := unpacker.Verify(context.Background(), chain.ID); err != nil {
		t.Fatalf("discovery Close consumed borrowed unpacker: %v", err)
	}
}
