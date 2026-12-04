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

	"golang.org/x/sys/unix"
)

// TestRecoveryWholeInventoryBeforeFirstRemoval checks the real public Recover
// path: either an unrelated corrupt published blob or unknown staging blocks
// every deletion, including an otherwise eligible original partial upload.
func TestRecoveryWholeInventoryBeforeFirstRemoval(t *testing.T) {
	for _, obstruction := range []string{"corrupt-published", "unknown-staging"} {
		t.Run(obstruction, func(t *testing.T) {
			store := newTestStore(t)
			staged := filepath.Join(stagingPath(store), stagingNameForTest('a', 'b'))
			if err := os.WriteFile(staged, []byte("original partial upload"), privateBlobMode); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(stagingPath(store), "unknown")
			if obstruction == "corrupt-published" {
				path = blobPath(store, digestFor([]byte("expected immutable blob")))
			}
			if err := os.WriteFile(path, []byte("foreign or corrupt bytes"), privateBlobMode); err != nil {
				t.Fatal(err)
			}
			report, err := store.Recover(context.Background())
			if err == nil || report.Removed != 0 {
				t.Fatalf("recovery acted before complete inventory validation: obstruction=%s report=%+v err=%v", obstruction, report, err)
			}
			if _, err := os.Stat(staged); err != nil {
				t.Fatalf("recovery removed original staging before its full discovery gate: %v", err)
			}
		})
	}
}

// recoveryFixture retains one genuine published blob and two owned incomplete
// uploads, using normal Put for the published content's full durable protocol.
func recoveryFixture(t *testing.T) (*FileStore, Descriptor, []string) {
	t.Helper()
	store := newTestStore(t)
	payload := []byte("published recovery fixture")
	descriptor := descriptorFor(payload)
	if _, err := store.Put(context.Background(), descriptor, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	paths := make([]string, 2)
	for index, character := range []byte{'a', 'b'} {
		paths[index] = filepath.Join(stagingPath(store), stagingNameForTest(character, 'c'))
		if err := os.WriteFile(paths[index], []byte("original partial upload"), privateBlobMode); err != nil {
			t.Fatal(err)
		}
	}
	return store, descriptor, paths
}

// replaceRecoveryFile preserves the displaced original inode and installs
// identical bytes at its former name, proving identity rather than hash drift.
func replaceRecoveryFile(t *testing.T, path string) os.FileInfo {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, filepath.Join(t.TempDir(), "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, privateBlobMode); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

// discoverRecoveryForTest registers the real handle's descriptor cleanup while
// retaining it across independent Open/Verify and deterministic later changes.
func discoverRecoveryForTest(t *testing.T, store *FileStore) RecoveryDiscovery {
	t.Helper()
	discovery, err := store.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := discovery.Close(); err != nil && !errors.Is(err, ErrUnknownInventory) && !errors.Is(err, ErrUnsafeRoot) {
			t.Errorf("close recovery discovery: %v", err)
		}
	})
	return discovery
}

// TestRecoveryDiscoveryPreservesReadsAndPublishedWitness proves Discover and
// Verify issue no Sync, keep normal blob reads available, and retain original
// published identity after successful staging cleanup until explicit Close.
func TestRecoveryDiscoveryPreservesReadsAndPublishedWitness(t *testing.T) {
	store, descriptor, paths := recoveryFixture(t)
	syncs := 0
	syncDirectory, syncFile := store.files.syncDirectory, store.files.syncFile
	store.files.syncDirectory = func(file *os.File) error {
		syncs++
		return syncDirectory(file)
	}
	store.files.syncFile = func(file *os.File) error { syncs++; return syncFile(file) }
	discovery := discoverRecoveryForTest(t, store)
	alias := discovery
	if err := discovery.Verify(context.Background()); err != nil || syncs != 0 {
		t.Fatalf("read-only discovery synchronized or failed: sync=%d err=%v", syncs, err)
	}
	reader, err := store.Open(context.Background(), descriptor.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, reader); err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Verify(context.Background(), descriptor); err != nil {
		t.Fatalf("read-only blob verification was blocked by discovery: %v", err)
	}
	report, err := discovery.Recover(context.Background())
	if err != nil || report.Removed != 2 || report.Preserved != 0 || syncs != 2 {
		t.Fatalf("recovery actual count: report=%+v syncs=%d err=%v", report, syncs, err)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("successful recovery retained a known original upload")
		}
	}
	if err := discovery.Verify(context.Background()); err != nil {
		t.Fatalf("recovery consumed original published witness: %v", err)
	}
	if _, err := discovery.Recover(context.Background()); err == nil || syncs != 2 {
		t.Fatal("same discovery executed cleanup twice")
	}
	replaceRecoveryFile(t, blobPath(store, descriptor.Digest))
	if err := alias.Verify(context.Background()); err == nil {
		t.Fatal("post-recovery Verify adopted a same-byte replacement blob")
	}
	if err := alias.Close(); !errors.Is(err, ErrUnknownInventory) {
		t.Fatalf("Close did not retain the original changed-blob rejection: %v", err)
	}
	if err := discovery.Verify(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("interface alias Close did not consume the same handle: %v", err)
	}
	if _, err := store.Verify(context.Background(), descriptor); err != nil {
		t.Fatalf("discovery Close consumed its borrowed store: %v", err)
	}
}

// TestRecoveryFinalCloseRejectsReplacement preserves the original graph through
// the last owned root Close. A callback changing published bytes or the configured
// root must fail Close before image recovery can proceed into import effects.
func TestRecoveryFinalCloseRejectsReplacement(t *testing.T) {
	for _, mutation := range []string{"blob-inode", "blob-bytes", "root"} {
		t.Run(mutation, func(t *testing.T) {
			store, descriptor, _ := recoveryFixture(t)
			enabled, fired := false, false
			closeFile := store.files.recoveryClose
			var last *os.File
			store.files.recoveryClose = func(file *os.File) error {
				err := closeFile(file)
				if enabled && file == last {
					fired = true
					switch mutation {
					case "blob-inode":
						replaceRecoveryFile(t, blobPath(store, descriptor.Digest))
					case "blob-bytes":
						if err := os.WriteFile(blobPath(store, descriptor.Digest), []byte("changed from final Close"), privateBlobMode); err != nil {
							t.Fatal(err)
						}
					case "root":
						if err := os.Rename(store.root, filepath.Join(t.TempDir(), "original-root")); err != nil {
							t.Fatal(err)
						}
						if err := os.Mkdir(store.root, privateDirectoryMode); err != nil {
							t.Fatal(err)
						}
					}
				}
				return err
			}
			discovery := discoverRecoveryForTest(t, store)
			last = discovery.(*recoveryDiscovery).roots[0].file
			if _, err := discovery.Recover(context.Background()); err != nil {
				t.Fatal(err)
			}
			enabled = true
			if err := discovery.Close(); err == nil || !fired {
				t.Fatalf("last Close callback was not fenced: fired=%v err=%v", fired, err)
			}
			if last.Fd() != ^uintptr(0) {
				t.Fatal("failed terminal verification leaked the original root descriptor")
			}
		})
	}
}

// TestRecoveryVerifyFinalUsesClosedOriginals checks the callback-free image
// tail fence after all discovery descriptors are closed. It preserves the
// original identity, removed-name absence, and borrowed store lifetime.
func TestRecoveryVerifyFinalUsesClosedOriginals(t *testing.T) {
	for _, mutation := range []string{"unchanged", "blob-inode", "staging-reappears", "root", "unknown-staging", "store-closed"} {
		t.Run(mutation, func(t *testing.T) {
			store, descriptor, paths := recoveryFixture(t)
			if mutation == "unknown-staging" {
				if err := os.WriteFile(filepath.Join(stagingPath(store), "unknown"), []byte("preserve"), privateBlobMode); err != nil {
					t.Fatal(err)
				}
			}
			closes := 0
			closeFile := store.files.recoveryClose
			store.files.recoveryClose = func(file *os.File) error { closes++; return closeFile(file) }
			discovery := discoverRecoveryForTest(t, store)
			if err := discovery.VerifyFinal(context.Background()); err == nil {
				t.Fatal("final verification accepted an unclosed handle")
			}
			if mutation != "unknown-staging" {
				if _, err := discovery.Recover(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			if err := discovery.Close(); err != nil {
				t.Fatal(err)
			}
			before := closes
			switch mutation {
			case "blob-inode":
				replaceRecoveryFile(t, blobPath(store, descriptor.Digest))
			case "staging-reappears":
				if err := os.WriteFile(paths[0], []byte("foreign replacement"), privateBlobMode); err != nil {
					t.Fatal(err)
				}
			case "root":
				if err := os.Rename(store.root, filepath.Join(t.TempDir(), "original-root")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(store.root, privateDirectoryMode); err != nil {
					t.Fatal(err)
				}
			case "store-closed":
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
			}
			for iteration := 0; iteration < 2; iteration++ {
				err := discovery.VerifyFinal(context.Background())
				if (mutation == "unchanged") != (err == nil) {
					t.Fatalf("final verification changed original authority: iteration=%d err=%v", iteration, err)
				}
			}
			if closes != before {
				t.Fatal("final verification invoked an injected Close callback")
			}
			if err := discovery.Verify(context.Background()); !errors.Is(err, ErrClosed) {
				t.Fatalf("final verification revived ordinary verification: %v", err)
			}
			if _, err := discovery.Recover(context.Background()); !errors.Is(err, ErrClosed) {
				t.Fatalf("final verification revived cleanup: %v", err)
			}
		})
	}
}

// TestRecoveryDiscoveryRejectsChangedOriginals prevents changed data, same-byte
// inode replacements, new names and replaced fixed roots from reaching unlink.
func TestRecoveryDiscoveryRejectsChangedOriginals(t *testing.T) {
	for _, mutation := range []string{"blob-inode", "staging-inode", "blob-bytes", "staging-bytes", "new-blob", "new-staging", "root", "blobs", "sha256", "staging-root"} {
		t.Run(mutation, func(t *testing.T) {
			store, descriptor, paths := recoveryFixture(t)
			unlinks := 0
			unlink := store.files.recoveryUnlink
			store.files.recoveryUnlink = func(file *os.File, name string) error { unlinks++; return unlink(file, name) }
			discovery := discoverRecoveryForTest(t, store)
			switch mutation {
			case "blob-inode":
				replaceRecoveryFile(t, blobPath(store, descriptor.Digest))
			case "staging-inode":
				replaceRecoveryFile(t, paths[0])
			case "blob-bytes":
				if err := os.WriteFile(blobPath(store, descriptor.Digest), []byte("changed"), privateBlobMode); err != nil {
					t.Fatal(err)
				}
			case "staging-bytes":
				if err := os.WriteFile(paths[0], []byte("changed partial bytes"), privateBlobMode); err != nil {
					t.Fatal(err)
				}
			case "new-blob", "new-staging":
				path := filepath.Join(stagingPath(store), stagingNameForTest('f', 'a'))
				payload := []byte("new unseen bytes")
				if mutation == "new-blob" {
					path = blobPath(store, digestFor(payload))
				}
				if err := os.WriteFile(path, payload, privateBlobMode); err != nil {
					t.Fatal(err)
				}
			default:
				path := store.root
				switch mutation {
				case "blobs":
					path = filepath.Join(store.root, "blobs")
				case "sha256":
					path = filepath.Join(store.root, "blobs", "sha256")
				case "staging-root":
					path = stagingPath(store)
				}
				if err := os.Rename(path, filepath.Join(t.TempDir(), "original-root")); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, privateDirectoryMode); err != nil {
					t.Fatal(err)
				}
			}
			if err := discovery.Verify(context.Background()); err == nil {
				t.Fatal("Verify accepted a changed original graph")
			}
			if report, err := discovery.Recover(context.Background()); err == nil || report.Removed != 0 || unlinks != 0 {
				t.Fatalf("changed graph authorized unlink: report=%+v unlinks=%d err=%v", report, unlinks, err)
			}
		})
	}
}

// TestRecoveryLateCallbacksPreserveRemainingOriginals injects replacement or
// insertion after one deletion's Sync/Close, and from the last initial inventory
// enumeration Close. Later foreign evidence must survive and counts stay exact.
func TestRecoveryLateCallbacksPreserveRemainingOriginals(t *testing.T) {
	for _, stage := range []string{"sync-staging", "close-staging", "last-enumeration"} {
		t.Run(stage, func(t *testing.T) {
			store, _, paths := recoveryFixture(t)
			enabled, fired := false, false
			var replacement os.FileInfo
			changedPath := paths[1]
			mutate := func() {
				if stage == "last-enumeration" {
					payload := []byte("new blob from last Close")
					changedPath = blobPath(store, digestFor(payload))
					if err := os.WriteFile(changedPath, payload, privateBlobMode); err != nil {
						t.Fatal(err)
					}
					var err error
					replacement, err = os.Stat(changedPath)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					replacement = replaceRecoveryFile(t, changedPath)
				}
				fired = true
			}
			syncDirectory, closeFile := store.files.syncDirectory, store.files.recoveryClose
			store.files.syncDirectory = func(file *os.File) error {
				err := syncDirectory(file)
				if enabled && !fired && stage == "sync-staging" {
					mutate()
				}
				return err
			}
			store.files.recoveryClose = func(file *os.File) error {
				err := closeFile(file)
				if enabled && !fired && (stage == "close-staging" && file.Name() == filepath.Base(paths[0]) || stage == "last-enumeration" && file.Name() == "staging") {
					mutate()
				}
				return err
			}
			discovery := discoverRecoveryForTest(t, store)
			enabled = true
			report, err := discovery.Recover(context.Background())
			wantRemoved := 1
			if stage == "last-enumeration" {
				wantRemoved = 0
			}
			if !fired || err == nil || report.Removed != wantRemoved {
				t.Fatalf("late callback lost original scope: fired=%v report=%+v err=%v", fired, report, err)
			}
			actual, err := os.Stat(changedPath)
			if err != nil || !os.SameFile(actual, replacement) {
				t.Fatalf("recovery removed foreign callback evidence: %v", err)
			}
		})
	}
}

// TestRecoveryPartialFailureCountsOnlyProvedRemoval preserves post-unlink
// errors, silent failed primitives and directory durability failures without
// deleting the next original entry or discarding the remaining graph witness.
func TestRecoveryPartialFailureCountsOnlyProvedRemoval(t *testing.T) {
	for _, stage := range []string{"unlink-after-effect", "unlink-without-effect", "sync"} {
		t.Run(stage, func(t *testing.T) {
			store, _, paths := recoveryFixture(t)
			fault := errors.New("injected recovery failure")
			if stage == "sync" {
				store.files.syncDirectory = func(*os.File) error { return fault }
			} else {
				store.files.recoveryUnlink = func(file *os.File, name string) error {
					if stage == "unlink-without-effect" {
						return nil
					}
					return errors.Join(unix.Unlinkat(int(file.Fd()), name, 0), fault)
				}
			}
			discovery := discoverRecoveryForTest(t, store)
			report, err := discovery.Recover(context.Background())
			wantRemoved := 1
			if stage == "unlink-without-effect" {
				wantRemoved = 0
			}
			if err == nil || report.Removed != wantRemoved || stage != "unlink-without-effect" && !errors.Is(err, fault) {
				t.Fatalf("partial cleanup count: stage=%s report=%+v err=%v", stage, report, err)
			}
			if _, err := os.Stat(paths[1]); err != nil {
				t.Fatalf("failure continued to the next staging inode: %v", err)
			}
			if err := discovery.Verify(context.Background()); err != nil {
				t.Fatalf("partial cleanup discarded remaining original graph: %v", err)
			}
			if _, err := discovery.Recover(context.Background()); err == nil {
				t.Fatal("failed discovery was reused for more cleanup")
			}
		})
	}
}
