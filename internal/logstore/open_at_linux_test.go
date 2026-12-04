//go:build linux

package logstore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/outputquota"
)

// openTestLogDirectory holds an O_PATH owner as an inherited caller could. Its
// diagnostic name deliberately does not refer to the actual directory.
func openTestLogDirectory(t *testing.T, path string) *os.File {
	t.Helper()
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	dir := os.NewFile(uintptr(fd), "original-attempt-owner")
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	return dir
}

// TestOpenAtRetainsRenamedOwner creates and reopens a durable log under the
// same original directory after another private directory takes its old name.
func TestOpenAtRetainsRenamedOwner(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "owner")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	owner := openTestLogDirectory(t, path)
	moved := filepath.Join(root, "original")
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	const leaf = "attempt.log"
	replacement := filepath.Join(path, leaf)
	canary := []byte("replacement directory")
	if err := os.WriteFile(replacement, canary, 0o600); err != nil {
		t.Fatal(err)
	}
	id := testIdentity()
	store, err := OpenAt(owner, leaf, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Append(StreamStdout, []byte("original")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(moved, leaf), id); !errors.Is(err, ErrInUse) {
		t.Fatal("path writer did not observe the original lock", err)
	}
	closeTestStore(t, store)
	store, err = OpenAt(owner, leaf, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	frames, err := store.Read(0, 1)
	closeTestStore(t, store)
	if err != nil || len(frames) != 1 || string(frames[0].Payload) != "original" {
		t.Fatal("original frames missing", frames, err)
	}
	actual, err := os.ReadFile(replacement)
	if err != nil || !bytes.Equal(actual, canary) {
		t.Fatal("replacement changed", actual, err)
	}
}

// TestOpenAtRejectsUnsafeEntries verifies that a borrowed parent descriptor
// preserves the single private regular file contract and forbids nested names.
func TestOpenAtRejectsUnsafeEntries(t *testing.T) {
	path := newLogPath(t)
	parent := filepath.Dir(path)
	dir := openTestLogDirectory(t, parent)
	id := testIdentity()
	for _, leaf := range []string{"", ".", "..", "/absolute", "nested/file", "../file", "file/", "a\x00b"} {
		if store, err := OpenAt(dir, leaf, id, nil); store != nil || !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("accepted leaf %q: %v", leaf, err)
		}
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatal("unexpected entries", entries, err)
	}
	if err := os.WriteFile(path, []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(parent, "hardlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(path), filepath.Join(parent, "symlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "mode"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(parent, "mode"), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, leaf := range []string{filepath.Base(path), "hardlink", "symlink", "mode"} {
		if store, err := OpenAt(dir, leaf, id, nil); store != nil || !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("accepted unsafe entry %q: %v", leaf, err)
		}
	}
	if err := os.Chmod(parent, 0o750); err != nil {
		t.Fatal(err)
	}
	if store, err := OpenAt(dir, "unused", id, nil); store != nil || !errors.Is(err, ErrUnsafePath) {
		t.Fatal("accepted non-private owner", err)
	}
	if _, err := os.Stat(filepath.Join(parent, "unused")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created file under non-private owner", err)
	}
}

// TestOpenAtRequiresOriginalQuota verifies writer exclusion, retained policy
// and byte-preserving rejection of a missing or changed quota on reopen.
func TestOpenAtRequiresOriginalQuota(t *testing.T) {
	path := newLogPath(t)
	leaf := filepath.Base(path)
	dir := openTestLogDirectory(t, filepath.Dir(path))
	binding, request := testQuotaBinding(t, outputquota.MinSpoolBytes)
	invalid := binding
	invalid.PolicySHA256 = ""
	if store, err := OpenAt(dir, leaf, binding.Identity, &invalid); err == nil || store != nil {
		t.Fatal("accepted invalid quota", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created file for invalid quota", err)
	}
	store, err := OpenAt(dir, leaf, binding.Identity, &binding)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := store.Consume(StreamStderr, []byte("retained")); err != nil || result.StoredBytes != 8 {
		t.Fatal(result, err)
	}
	if _, err := OpenAt(dir, leaf, binding.Identity, &binding); !errors.Is(err, ErrInUse) {
		t.Fatal("second writer acquired lock", err)
	}
	closeTestStore(t, store)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wrong := binding
	wrong.WrapperEvidenceSHA256 = strings.Repeat("c", 64)
	for _, quota := range []*QuotaBinding{nil, &wrong} {
		if store, err := OpenAt(dir, leaf, binding.Identity, quota); err == nil || store != nil {
			t.Fatal("accepted another spool policy", err)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("failed quota open changed bytes", err)
	}
	store = openTestStore(t, path, binding.Identity, WithOutputQuota(binding))
	final, err := store.FinalizeOutput(request)
	closeTestStore(t, store)
	if err != nil || final.Quota == nil || final.Quota.Inventory.StderrBytes != 8 {
		t.Fatal("path writer failed to recover the original quota", final, err)
	}
}
