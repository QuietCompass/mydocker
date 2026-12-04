//go:build linux

package content

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const testMediaType = "application/vnd.oci.image.layer.v1.tar+gzip"

// digestFor returns the canonical SHA-256 identity for deterministic test bytes.
func digestFor(payload []byte) Digest {
	digest := sha256.Sum256(payload)
	return Digest(sha256Prefix + hex.EncodeToString(digest[:]))
}

// descriptorFor creates one valid expected descriptor for a test payload.
func descriptorFor(payload []byte) Descriptor {
	return Descriptor{MediaType: testMediaType, Digest: digestFor(payload), Size: int64(len(payload))}
}

// newTestStore opens one isolated owner-only root and registers idempotent descriptor cleanup.
func newTestStore(t *testing.T) *FileStore {
	t.Helper()
	store, err := NewFileStore(privateTempDir(t))
	if err != nil {
		t.Fatalf("NewFileStore() error = %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	return store
}

// privateTempDir creates a test root with the exact owner-only mode required by FileStore.
func privateTempDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, privateDirectoryMode); err != nil {
		t.Fatalf("Chmod(test root) error = %v", err)
	}
	return root
}

// blobPath returns the expected diagnostic path while tests independently verify the fixed digest layout.
func blobPath(store *FileStore, digest Digest) string {
	encoded, err := digest.encoded()
	if err != nil {
		panic(err)
	}
	return filepath.Join(store.root, "blobs", "sha256", encoded)
}

// stagingPath returns the fixed private staging directory for recovery assertions.
func stagingPath(store *FileStore) string {
	return filepath.Join(store.root, "staging")
}

// assertEmptyStaging verifies failed or completed ingestion left no package-owned temporary entries.
func assertEmptyStaging(t *testing.T, store *FileStore) {
	t.Helper()
	entries, err := os.ReadDir(stagingPath(store))
	if err != nil {
		t.Fatalf("ReadDir(staging) error = %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("staging entries = %v, want empty", entries)
	}
}

// TestDescriptorValidation verifies descriptors require a non-empty safe media type, non-negative size, and canonical SHA-256.
func TestDescriptorValidation(t *testing.T) {
	valid := descriptorFor([]byte("payload"))
	tests := []struct {
		name       string
		descriptor Descriptor
		wantError  bool
	}{
		{name: "valid", descriptor: valid},
		{name: "empty media type", descriptor: Descriptor{Digest: valid.Digest, Size: valid.Size}, wantError: true},
		{name: "NUL media type", descriptor: Descriptor{MediaType: "application/test\x00bad", Digest: valid.Digest, Size: valid.Size}, wantError: true},
		{name: "negative size", descriptor: Descriptor{MediaType: testMediaType, Digest: valid.Digest, Size: -1}, wantError: true},
		{name: "wrong algorithm", descriptor: Descriptor{MediaType: testMediaType, Digest: Digest("sha512:" + strings.Repeat("a", 64)), Size: valid.Size}, wantError: true},
		{name: "uppercase digest", descriptor: Descriptor{MediaType: testMediaType, Digest: Digest("sha256:" + strings.Repeat("A", 64)), Size: valid.Size}, wantError: true},
		{name: "short digest", descriptor: Descriptor{MediaType: testMediaType, Digest: "sha256:abcd", Size: valid.Size}, wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.descriptor.Validate()
			if test.wantError && !errors.Is(err, ErrInvalidDescriptor) {
				t.Fatalf("Validate() error = %v, want ErrInvalidDescriptor", err)
			}
			if !test.wantError && err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
	parsed, err := ParseDigest(valid.Digest.String())
	if err != nil || parsed != valid.Digest {
		t.Fatalf("ParseDigest() = (%q, %v), want %q", parsed, err, valid.Digest)
	}
}

// TestPutOpenStatVerifyReuseAndDelete exercises the complete immutable blob lifecycle and exact retry behavior.
func TestPutOpenStatVerifyReuseAndDelete(t *testing.T) {
	store := newTestStore(t)
	payload := []byte("one immutable OCI content blob")
	descriptor := descriptorFor(payload)
	result, err := store.Put(context.Background(), descriptor, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Put() error = %v", err)
	}
	wantInfo := Info{Digest: descriptor.Digest, Size: int64(len(payload))}
	if result.Reused || !reflect.DeepEqual(result.Info, wantInfo) {
		t.Fatalf("Put() = %#v, want new %#v", result, wantInfo)
	}
	info, err := os.Lstat(blobPath(store, descriptor.Digest))
	if err != nil {
		t.Fatalf("Lstat(published) error = %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != privateBlobMode || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("published mode = %v, want regular %04o", info.Mode(), privateBlobMode)
	}
	reader, err := store.Open(context.Background(), descriptor.Digest)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	opened, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(opened, payload) {
		t.Fatalf("opened content = %q, read=%v close=%v", opened, readErr, closeErr)
	}
	stat, err := store.Stat(context.Background(), descriptor.Digest)
	if err != nil || !reflect.DeepEqual(stat, wantInfo) {
		t.Fatalf("Stat() = (%#v, %v), want %#v", stat, err, wantInfo)
	}
	verified, err := store.Verify(context.Background(), descriptor)
	if err != nil || !reflect.DeepEqual(verified, wantInfo) {
		t.Fatalf("Verify() = (%#v, %v), want %#v", verified, err, wantInfo)
	}
	reused, err := store.Put(context.Background(), descriptor, &alwaysFailReader{err: errors.New("must not read reused content")})
	if err != nil || !reused.Reused || !reflect.DeepEqual(reused.Info, wantInfo) {
		t.Fatalf("reused Put() = (%#v, %v), want verified reuse", reused, err)
	}
	if err := store.Delete(context.Background(), descriptor.Digest); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, err := store.Open(context.Background(), descriptor.Digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Open(after Delete) error = %v, want ErrNotFound", err)
	}
	if err := store.Delete(context.Background(), descriptor.Digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete() error = %v, want ErrNotFound", err)
	}
	assertEmptyStaging(t, store)
}

// alwaysFailReader proves an already verified digest is reused without consuming new caller bytes.
type alwaysFailReader struct {
	err error
}

// Read always returns the configured failure without producing data.
func (reader *alwaysFailReader) Read([]byte) (int, error) {
	return 0, reader.err
}

// partialFailReader emits one prefix and then a deterministic non-EOF source failure.
type partialFailReader struct {
	payload []byte
	err     error
	done    bool
}

// Read returns the test prefix once and exposes the injected source error on the same call.
func (reader *partialFailReader) Read(destination []byte) (int, error) {
	if reader.done {
		return 0, reader.err
	}
	reader.done = true
	return copy(destination, reader.payload), reader.err
}

// TestPutRejectsMismatchedOrFailedStreams verifies every pre-publication validation failure removes its staging file.
func TestPutRejectsMismatchedOrFailedStreams(t *testing.T) {
	payload := []byte("expected bytes")
	readFailure := errors.New("injected reader failure")
	tests := []struct {
		name       string
		descriptor Descriptor
		reader     io.Reader
		want       error
	}{
		{name: "too many bytes", descriptor: Descriptor{MediaType: testMediaType, Digest: digestFor(payload), Size: int64(len(payload) - 1)}, reader: bytes.NewReader(payload), want: ErrContentMismatch},
		{name: "too few bytes", descriptor: Descriptor{MediaType: testMediaType, Digest: digestFor(payload), Size: int64(len(payload) + 1)}, reader: bytes.NewReader(payload), want: ErrContentMismatch},
		{name: "wrong digest", descriptor: Descriptor{MediaType: testMediaType, Digest: digestFor([]byte("different")), Size: int64(len(payload))}, reader: bytes.NewReader(payload), want: ErrContentMismatch},
		{name: "reader failure", descriptor: descriptorFor(payload), reader: &partialFailReader{payload: payload[:4], err: readFailure}, want: readFailure},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := newTestStore(t)
			if _, err := store.Put(context.Background(), test.descriptor, test.reader); !errors.Is(err, test.want) {
				t.Fatalf("Put() error = %v, want %v", err, test.want)
			}
			if _, err := os.Lstat(blobPath(store, test.descriptor.Digest)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("published path error = %v, want not exist", err)
			}
			assertEmptyStaging(t, store)
		})
	}
}

// TestPutCancellationHasNoPublishedEffect verifies a canceled operation stops before creating visible content.
func TestPutCancellationHasNoPublishedEffect(t *testing.T) {
	store := newTestStore(t)
	payload := []byte("canceled")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.Put(ctx, descriptorFor(payload), bytes.NewReader(payload)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put(canceled) error = %v, want context.Canceled", err)
	}
	assertEmptyStaging(t, store)
}

// cancelAfterReadReader cancels its operation context after returning the complete test payload.
type cancelAfterReadReader struct {
	payload []byte
	cancel  context.CancelFunc
	done    bool
}

// Read returns the payload once, then EOF, while making the operation context canceled before publication.
func (reader *cancelAfterReadReader) Read(destination []byte) (int, error) {
	if reader.done {
		return 0, io.EOF
	}
	reader.done = true
	count := copy(destination, reader.payload)
	reader.cancel()
	return count, io.EOF
}

// TestPutCancellationAfterReadDoesNotPublish verifies a cancellation observed after source bytes arrive aborts before fsync or rename.
func TestPutCancellationAfterReadDoesNotPublish(t *testing.T) {
	store := newTestStore(t)
	payload := []byte("canceled after a complete read")
	descriptor := descriptorFor(payload)
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := store.Put(ctx, descriptor, &cancelAfterReadReader{payload: payload, cancel: cancel}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put(canceled after read) error = %v, want context.Canceled", err)
	}
	if _, err := store.Stat(context.Background(), descriptor.Digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Stat(after canceled read) error = %v, want ErrNotFound", err)
	}
	assertEmptyStaging(t, store)
}

// TestPutNeverReplacesExistingInvalidDigest verifies a path collision is diagnosed rather than overwritten or repaired.
func TestPutNeverReplacesExistingInvalidDigest(t *testing.T) {
	store := newTestStore(t)
	payload := []byte("correct bytes")
	descriptor := descriptorFor(payload)
	path := blobPath(store, descriptor.Digest)
	rogue := []byte("wrong bytes")
	if err := os.WriteFile(path, rogue, privateBlobMode); err != nil {
		t.Fatalf("WriteFile(rogue) error = %v", err)
	}
	if _, err := store.Put(context.Background(), descriptor, bytes.NewReader(payload)); !errors.Is(err, ErrContentMismatch) {
		t.Fatalf("Put(existing invalid) error = %v, want ErrContentMismatch", err)
	}
	retained, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(retained, rogue) {
		t.Fatalf("existing content = %q, error=%v; store replaced collision", retained, err)
	}
	if err := store.Delete(context.Background(), descriptor.Digest); !errors.Is(err, ErrContentMismatch) {
		t.Fatalf("Delete(invalid digest) error = %v, want ErrContentMismatch", err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("invalid published collision was removed: %v", err)
	}
}

// TestConcurrentPutAcrossStoresPublishesOnce verifies renameat2 no-replace arbitrates independent store instances without process-local serialization.
func TestConcurrentPutAcrossStoresPublishesOnce(t *testing.T) {
	root := privateTempDir(t)
	first, err := NewFileStore(root)
	if err != nil {
		t.Fatalf("NewFileStore(first) error = %v", err)
	}
	defer first.Close()
	second, err := NewFileStore(root)
	if err != nil {
		t.Fatalf("NewFileStore(second) error = %v", err)
	}
	defer second.Close()
	payload := bytes.Repeat([]byte("concurrent-content-"), 4096)
	descriptor := descriptorFor(payload)
	const workers = 32
	start := make(chan struct{})
	results := make(chan PutResult, workers)
	errorsChannel := make(chan error, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		store := first
		if index%2 == 1 {
			store = second
		}
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			result, err := store.Put(context.Background(), descriptor, bytes.NewReader(payload))
			if err != nil {
				errorsChannel <- err
				return
			}
			results <- result
		}()
	}
	close(start)
	group.Wait()
	close(results)
	close(errorsChannel)
	for err := range errorsChannel {
		t.Errorf("concurrent Put() error = %v", err)
	}
	newPublications := 0
	resultCount := 0
	for result := range results {
		resultCount++
		if !result.Reused {
			newPublications++
		}
	}
	if resultCount != workers || newPublications != 1 {
		t.Fatalf("results=%d new publications=%d, want %d and 1", resultCount, newPublications, workers)
	}
	if _, err := first.Verify(context.Background(), descriptor); err != nil {
		t.Fatalf("Verify(concurrent result) error = %v", err)
	}
	assertEmptyStaging(t, first)
}

// installUnsafePublishedEntry creates one malicious final entry shape for Open/Stat/Verify rejection tests.
func installUnsafePublishedEntry(t *testing.T, store *FileStore, digest Digest, kind string) {
	t.Helper()
	path := blobPath(store, digest)
	switch kind {
	case "symlink":
		outside := filepath.Join(t.TempDir(), "outside")
		if err := os.WriteFile(outside, []byte("outside"), privateBlobMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, path); err != nil {
			t.Fatal(err)
		}
	case "directory":
		if err := os.Mkdir(path, privateDirectoryMode); err != nil {
			t.Fatal(err)
		}
	case "permissive":
		if err := os.WriteFile(path, []byte("payload"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	case "hardlink":
		origin := filepath.Join(filepath.Dir(path), "origin")
		if err := os.WriteFile(origin, []byte("payload"), privateBlobMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(origin, path); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown unsafe entry kind %q", kind)
	}
}

// TestReadOperationsRejectUnsafePublishedEntries verifies final symlinks, directories, permissive files, and multiply linked files never become blobs.
func TestReadOperationsRejectUnsafePublishedEntries(t *testing.T) {
	for _, kind := range []string{"symlink", "directory", "permissive", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			store := newTestStore(t)
			descriptor := descriptorFor([]byte("payload"))
			installUnsafePublishedEntry(t, store, descriptor.Digest, kind)
			if reader, err := store.Open(context.Background(), descriptor.Digest); !errors.Is(err, ErrInvalidBlob) {
				if reader != nil {
					_ = reader.Close()
				}
				t.Fatalf("Open() error = %v, want ErrInvalidBlob", err)
			}
			if _, err := store.Stat(context.Background(), descriptor.Digest); !errors.Is(err, ErrInvalidBlob) {
				t.Fatalf("Stat() error = %v, want ErrInvalidBlob", err)
			}
			if _, err := store.Verify(context.Background(), descriptor); !errors.Is(err, ErrInvalidBlob) {
				t.Fatalf("Verify() error = %v, want ErrInvalidBlob", err)
			}
		})
	}
}

// stagingNameForTest creates an exact recognized recovery name without depending on random production output.
func stagingNameForTest(digestCharacter, nonceCharacter byte) string {
	return "put-" + strings.Repeat(string(digestCharacter), 64) + "-" + strings.Repeat(string(nonceCharacter), stagingNonceBytes*2) + ".tmp"
}

// TestRecoverRemovesOnlyProvenOwnedStagingRegularFiles verifies unknown, linked,
// permissive, directory and symlink entries block all cleanup, preserving even
// an otherwise eligible staging file until the full inventory is known.
func TestRecoverRemovesOnlyProvenOwnedStagingRegularFiles(t *testing.T) {
	store := newTestStore(t)
	staging := stagingPath(store)
	removable := stagingNameForTest('a', 'b')
	if err := os.WriteFile(filepath.Join(staging, removable), []byte("partial"), privateBlobMode); err != nil {
		t.Fatal(err)
	}
	unknown := "operator-note"
	if err := os.WriteFile(filepath.Join(staging, unknown), []byte("keep"), privateBlobMode); err != nil {
		t.Fatal(err)
	}
	symlink := stagingNameForTest('b', 'c')
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside"), privateBlobMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(staging, symlink)); err != nil {
		t.Fatal(err)
	}
	directory := stagingNameForTest('c', 'd')
	if err := os.Mkdir(filepath.Join(staging, directory), privateDirectoryMode); err != nil {
		t.Fatal(err)
	}
	permissive := stagingNameForTest('d', 'e')
	if err := os.WriteFile(filepath.Join(staging, permissive), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(staging, permissive), 0o644); err != nil {
		t.Fatal(err)
	}
	hardlink := stagingNameForTest('e', 'f')
	origin := filepath.Join(t.TempDir(), "linked-origin")
	if err := os.WriteFile(origin, []byte("keep"), privateBlobMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(origin, filepath.Join(staging, hardlink)); err != nil {
		t.Fatal(err)
	}
	report, err := store.Recover(context.Background())
	if !errors.Is(err, ErrUnknownInventory) {
		t.Fatalf("Recover() error = %v, want unknown inventory", err)
	}
	if report.Removed != 0 || report.Preserved != 5 {
		t.Fatalf("Recover() report = %#v, want removed=0 preserved=5", report)
	}
	if _, err := os.Lstat(filepath.Join(staging, removable)); err != nil {
		t.Fatalf("otherwise eligible staging was not preserved: %v", err)
	}
	for _, name := range []string{unknown, symlink, directory, permissive, hardlink} {
		if _, err := os.Lstat(filepath.Join(staging, name)); err != nil {
			t.Errorf("preserved entry %q error = %v", name, err)
		}
	}
	second, err := store.Recover(context.Background())
	if !errors.Is(err, ErrUnknownInventory) || second.Removed != 0 || second.Preserved != 5 {
		t.Fatalf("second Recover() = (%#v, %v), want idempotent preservation", second, err)
	}
}

// TestPutFileSyncFailureCleansStaging verifies failure before rename publishes nothing and removes the temporary file.
func TestPutFileSyncFailureCleansStaging(t *testing.T) {
	store := newTestStore(t)
	payload := []byte("durability-before-publish")
	descriptor := descriptorFor(payload)
	injected := errors.New("injected file sync failure")
	original := store.files.syncFile
	store.files.syncFile = func(*os.File) error { return injected }
	if _, err := store.Put(context.Background(), descriptor, bytes.NewReader(payload)); !errors.Is(err, injected) {
		t.Fatalf("Put(sync failure) error = %v, want injected failure", err)
	}
	store.files.syncFile = original
	if _, err := store.Stat(context.Background(), descriptor.Digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Stat(after sync failure) error = %v, want ErrNotFound", err)
	}
	assertEmptyStaging(t, store)
}

// TestPutDirectorySyncFailureIsSafelyRetryable verifies a post-rename error exposes uncertainty while exact retry revalidates and synchronizes the blob.
func TestPutDirectorySyncFailureIsSafelyRetryable(t *testing.T) {
	store := newTestStore(t)
	payload := []byte("published-before-directory-sync-failure")
	descriptor := descriptorFor(payload)
	injected := errors.New("injected directory sync failure")
	original := store.files.syncDirectory
	failed := false
	store.files.syncDirectory = func(*os.File) error {
		if !failed {
			failed = true
			return injected
		}
		return nil
	}
	if _, err := store.Put(context.Background(), descriptor, bytes.NewReader(payload)); !errors.Is(err, ErrDurability) || !strings.Contains(err.Error(), injected.Error()) {
		t.Fatalf("Put(directory sync failure) error = %v, want ErrDurability with injected cause", err)
	}
	store.files.syncDirectory = original
	if _, err := store.Verify(context.Background(), descriptor); err != nil {
		t.Fatalf("Verify(uncertain publish) error = %v", err)
	}
	retry, err := store.Put(context.Background(), descriptor, &alwaysFailReader{err: errors.New("retry must reuse")})
	if err != nil || !retry.Reused {
		t.Fatalf("retry Put() = (%#v, %v), want synchronized reuse", retry, err)
	}
	assertEmptyStaging(t, store)
}

// TestNewFileStoreRejectsUnsafeRoots verifies root, relative, noncanonical, permissive, and symlinked roots fail before managed subdirectory creation.
func TestNewFileStoreRejectsUnsafeRoots(t *testing.T) {
	base := t.TempDir()
	permissive := filepath.Join(base, "permissive")
	if err := os.Mkdir(permissive, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(permissive, 0o755); err != nil {
		t.Fatal(err)
	}
	realRoot := filepath.Join(base, "real")
	if err := os.Mkdir(realRoot, privateDirectoryMode); err != nil {
		t.Fatal(err)
	}
	symlinkRoot := filepath.Join(base, "linked")
	if err := os.Symlink(realRoot, symlinkRoot); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		root string
	}{
		{name: "empty", root: ""},
		{name: "relative", root: "relative"},
		{name: "filesystem root", root: string(filepath.Separator)},
		{name: "noncanonical", root: realRoot + "/../real"},
		{name: "permissive", root: permissive},
		{name: "final symlink", root: symlinkRoot},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, err := NewFileStore(test.root)
			if store != nil {
				_ = store.Close()
			}
			if !errors.Is(err, ErrUnsafeRoot) {
				t.Fatalf("NewFileStore(%q) error = %v, want ErrUnsafeRoot", test.root, err)
			}
		})
	}
}

// TestStoreDetectsRootReplacement verifies retained descriptors do not authorize work after the configured root path changes identity.
func TestStoreDetectsRootReplacement(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "content")
	if err := os.Mkdir(root, privateDirectoryMode); err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := os.Rename(root, filepath.Join(parent, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, privateDirectoryMode); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(context.Background(), descriptorFor([]byte("blocked")), bytes.NewReader([]byte("blocked"))); !errors.Is(err, ErrUnsafeRoot) {
		t.Fatalf("Put(after root replacement) error = %v, want ErrUnsafeRoot", err)
	}
}

// TestStoreDetectsIntermediateDirectoryPermissionChange verifies an exposed managed ancestor cannot authorize blob access.
func TestStoreDetectsIntermediateDirectoryPermissionChange(t *testing.T) {
	store := newTestStore(t)
	blobs := filepath.Join(store.root, "blobs")
	if err := os.Chmod(blobs, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("blocked by permissive intermediate directory")
	if _, err := store.Put(context.Background(), descriptorFor(payload), bytes.NewReader(payload)); !errors.Is(err, ErrUnsafeRoot) {
		t.Fatalf("Put(after blobs permission change) error = %v, want ErrUnsafeRoot", err)
	}
}

// TestStoreCloseIsIdempotentAndRejectsOperations verifies descriptor shutdown does not double-close and all later methods fail closed.
func TestStoreCloseIsIdempotentAndRejectsOperations(t *testing.T) {
	root := privateTempDir(t)
	store, err := NewFileStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	descriptor := descriptorFor([]byte("closed"))
	if _, err := store.Open(context.Background(), descriptor.Digest); !errors.Is(err, ErrClosed) {
		t.Fatalf("Open(closed) error = %v, want ErrClosed", err)
	}
	if _, err := store.Put(context.Background(), descriptor, bytes.NewReader([]byte("closed"))); !errors.Is(err, ErrClosed) {
		t.Fatalf("Put(closed) error = %v, want ErrClosed", err)
	}
}

// TestEnsureManagedDirectoryRetriesParentSyncAfterEEXIST verifies a failed
// parent fsync cannot become a false success merely because mkdir is visible on
// the next constructor attempt.
func TestEnsureManagedDirectoryRetriesParentSyncAfterEEXIST(t *testing.T) {
	root := privateTempDir(t)
	parent, err := os.Open(root)
	if err != nil {
		t.Fatalf("Open(test parent) error = %v", err)
	}
	defer parent.Close()

	injected := errors.New("injected parent sync failure")
	operations := defaultFileOperations()
	attempts := 0
	operations.syncDirectory = func(directory *os.File) error {
		attempts++
		if attempts == 1 {
			return injected
		}
		return directory.Sync()
	}
	if _, err := ensureManagedDirectory(parent, "retry-child", operations); !errors.Is(err, ErrDurability) || !strings.Contains(err.Error(), injected.Error()) {
		t.Fatalf("first ensureManagedDirectory() error = %v, want injected durability failure", err)
	}
	directory, err := ensureManagedDirectory(parent, "retry-child", operations)
	if err != nil {
		t.Fatalf("second ensureManagedDirectory() error = %v", err)
	}
	if err := directory.Close(); err != nil {
		t.Fatalf("Close(reopened child) error = %v", err)
	}
	if attempts != 2 {
		t.Fatalf("parent sync attempts = %d, want 2", attempts)
	}
}

// TestValidStagingName fixes the exact recovery vocabulary so lookalike files cannot become cleanup targets.
func TestValidStagingName(t *testing.T) {
	valid := stagingNameForTest('a', 'b')
	tests := map[string]bool{
		valid: true,
		"put-" + strings.Repeat("a", 64) + "-" + strings.Repeat("b", 31) + ".tmp":   false,
		"put-" + strings.Repeat("A", 64) + "-" + strings.Repeat("b", 32) + ".tmp":   false,
		"other-" + strings.Repeat("a", 64) + "-" + strings.Repeat("b", 32) + ".tmp": false,
		valid + ".extra": false,
	}
	for name, want := range tests {
		t.Run(fmt.Sprintf("valid=%t", want), func(t *testing.T) {
			if got := validStagingName(name); got != want {
				t.Fatalf("validStagingName(%q) = %t, want %t", name, got, want)
			}
		})
	}
}
