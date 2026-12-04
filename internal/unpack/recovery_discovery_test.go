package unpack

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestRecoverChecksWholeInventoryBeforeDeletingStaging exercises the former
// deletion-before-validation order with real private staging and invalid later
// published/staging entries; every unknown must preserve all original staging.
func TestRecoverChecksWholeInventoryBeforeDeletingStaging(t *testing.T) {
	for _, invalid := range []string{"published", "staging-file", "staging-mode"} {
		t.Run(invalid, func(t *testing.T) {
			unpacker, _ := newTestUnpacker(t)
			stale := filepath.Join(unpacker.stagingRoot, "chain-a")
			if err := os.Mkdir(stale, 0o700); err != nil {
				t.Fatal(err)
			}
			switch invalid {
			case "published":
				if err := os.Mkdir(filepath.Join(unpacker.chainsRoot, "unknown"), 0o700); err != nil {
					t.Fatal(err)
				}
			case "staging-file":
				if err := os.WriteFile(filepath.Join(unpacker.stagingRoot, "unknown"), []byte("preserve"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "staging-mode":
				if err := os.Mkdir(filepath.Join(unpacker.stagingRoot, "chain-z"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			report, err := unpacker.Recover(context.Background())
			if !errors.Is(err, ErrCorrupt) || report.RemovedStaging != 0 {
				t.Errorf("incomplete inventory permitted cleanup: report=%+v err=%v", report, err)
			}
			if _, err := os.Lstat(stale); err != nil {
				t.Errorf("staging was removed before all inventory verified: %v", err)
			}
		})
	}
}

// recoveryTestChain publishes one real small chain using the ordinary unpacker
// path; the returned metadata and rootfs are never synthetic authority.
func recoveryTestChain(t *testing.T, unpacker *FileUnpacker, reader *testBlobReader, parent, payload string) Chain {
	t.Helper()
	raw := makeTar(t, tarEntry{header: tar.Header{Name: "payload", Typeflag: tar.TypeReg, Mode: 0o600, Uid: os.Geteuid(), Gid: os.Getegid()}, data: payload})
	descriptor, diff := installLayer(reader, MediaTypeOCILayerTar, raw, raw)
	chain, err := unpacker.Unpack(context.Background(), parent, descriptor, diff)
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

// replaceRecoveryFile preserves exact original bytes but replaces the inode to
// distinguish original recovery provenance from a merely valid new image tree.
func replaceRecoveryFile(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".replacement", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".replacement", path); err != nil {
		t.Fatal(err)
	}
}

// TestRecoveryDiscoveryKeepsOriginalBytesAndIdentity verifies readonly Get and
// discovery coexist, and metadata, payload, staging and root substitutions all
// fail before cleanup even if their replacement bytes remain semantically valid.
func TestRecoveryDiscoveryKeepsOriginalBytesAndIdentity(t *testing.T) {
	for _, mutation := range []string{"metadata-inode", "metadata-bytes", "payload-inode", "staging-inode", "root", "none"} {
		t.Run(mutation, func(t *testing.T) {
			unpacker, reader := newTestUnpacker(t)
			chain := recoveryTestChain(t, unpacker, reader, "", "original")
			staging := filepath.Join(unpacker.stagingRoot, "chain-a")
			if err := os.Mkdir(staging, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(staging, "layer.tar"), []byte("partial"), 0o600); err != nil {
				t.Fatal(err)
			}
			unpacker.syncDirectoryFn = func(string) error { t.Error("readonly inventory synchronized storage"); return unix.EIO }
			discovery, err := unpacker.Discover(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = discovery.Close() })
			if _, err := unpacker.Get(context.Background(), chain.ID); err != nil {
				t.Fatalf("Get while discovery held: %v", err)
			}
			if err := discovery.Verify(context.Background()); err != nil {
				t.Fatal(err)
			}
			metadata := filepath.Join(filepath.Dir(chain.RootFS), "metadata.json")
			switch mutation {
			case "metadata-inode":
				replaceRecoveryFile(t, metadata)
			case "metadata-bytes":
				file, err := os.OpenFile(metadata, os.O_WRONLY|os.O_APPEND, 0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := file.Write([]byte(" ")); err != nil {
					t.Fatal(err)
				}
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
			case "payload-inode":
				replaceRecoveryFile(t, filepath.Join(chain.RootFS, "payload"))
			case "staging-inode":
				replaceRecoveryFile(t, filepath.Join(staging, "layer.tar"))
			case "root":
				if err := os.Rename(unpacker.chainsRoot, unpacker.chainsRoot+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(unpacker.chainsRoot, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if mutation == "none" {
				if err := discovery.Verify(context.Background()); err != nil {
					t.Fatal(err)
				}
				return
			}
			if mutation == "metadata-inode" || mutation == "metadata-bytes" || mutation == "payload-inode" {
				if _, err := unpacker.Get(context.Background(), chain.ID); err != nil {
					t.Fatalf("substitution fixture should remain semantically valid: %v", err)
				}
			}
			if err := discovery.Verify(context.Background()); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Verify accepted original drift: %v", err)
			}
			report, err := discovery.Recover(context.Background())
			if !errors.Is(err, ErrCorrupt) || report.RemovedStaging != 0 {
				t.Fatalf("Recover accepted original drift: %+v %v", report, err)
			}
			if _, err := os.Stat(staging); err != nil {
				t.Fatalf("unknown inventory caused cleanup: %v", err)
			}
		})
	}
}

// TestRecoveryDiscoveryAccountsForHardlinksAndDoesNotFollowSymlinks verifies
// known unlink effects update every alias of the held original inode, while an
// external symlink target remains untouched and the remaining witness stays valid.
func TestRecoveryDiscoveryAccountsForHardlinksAndDoesNotFollowSymlinks(t *testing.T) {
	unpacker, reader := newTestUnpacker(t)
	chain := recoveryTestChain(t, unpacker, reader, "", "published")
	staging := filepath.Join(unpacker.stagingRoot, "chain-a")
	rootfs := filepath.Join(staging, "rootfs")
	if err := os.MkdirAll(rootfs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootfs, "a"), []byte("linked bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(rootfs, "a"), filepath.Join(rootfs, "z")); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(external, []byte("external"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(rootfs, "link")); err != nil {
		t.Fatal(err)
	}
	discovery, err := unpacker.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = discovery.Close() })
	report, err := discovery.Recover(context.Background())
	if err != nil || report.RemovedStaging != 1 {
		t.Fatalf("hardlink cleanup: %+v %v", report, err)
	}
	if err := discovery.Verify(context.Background()); err != nil {
		t.Fatalf("remaining graph lost original witness: %v", err)
	}
	if _, err := unpacker.Get(context.Background(), chain.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(staging); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging was not removed: %v", err)
	}
	if raw, err := os.ReadFile(external); err != nil || !bytes.Equal(raw, []byte("external")) {
		t.Fatalf("cleanup followed a symlink: %v", err)
	}
	if second, err := discovery.Recover(context.Background()); err == nil || second.RemovedStaging != 0 {
		t.Fatalf("discovery permitted a second effect pass: %+v %v", second, err)
	}
}

// TestRecoveryDiscoveryPreservesPartialProgressAndLateWitness exercises sync
// failures and cross-component substitutions after one staging removal. Reports
// retain that actual count, and Verify remains available until explicit Close.
func TestRecoveryDiscoveryPreservesPartialProgressAndLateWitness(t *testing.T) {
	for _, fault := range []string{"sync-error", "metadata-inode", "next-staging-inode", "root", "cancel", "none"} {
		t.Run(fault, func(t *testing.T) {
			unpacker, reader := newTestUnpacker(t)
			chain := recoveryTestChain(t, unpacker, reader, "", "original")
			for _, name := range []string{"chain-a", "chain-z"} {
				if err := os.Mkdir(filepath.Join(unpacker.stagingRoot, name), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			discovery, err := unpacker.Discover(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			handles := discovery.(*recoveryDiscovery).state.roots
			t.Cleanup(func() { _ = discovery.Close() })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			unpacker.syncDirectoryFn = func(path string) error {
				if err := syncDirectory(path); err != nil {
					return err
				}
				calls++
				if calls != 1 {
					return nil
				}
				switch fault {
				case "sync-error":
					return unix.EIO
				case "metadata-inode":
					replaceRecoveryFile(t, filepath.Join(filepath.Dir(chain.RootFS), "metadata.json"))
				case "next-staging-inode":
					next := filepath.Join(unpacker.stagingRoot, "chain-z")
					if err := os.Rename(next, next+"-original"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(next, 0o700); err != nil {
						t.Fatal(err)
					}
				case "root":
					if err := os.Rename(unpacker.chainsRoot, unpacker.chainsRoot+"-original"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(unpacker.chainsRoot, 0o700); err != nil {
						t.Fatal(err)
					}
				case "cancel":
					cancel()
				}
				return nil
			}
			report, err := discovery.Recover(ctx)
			want := 1
			if fault == "none" {
				want = 2
			}
			if report.RemovedStaging != want || (fault == "none") != (err == nil) {
				t.Fatalf("lost actual cleanup count: report=%+v err=%v", report, err)
			}
			for _, file := range handles {
				if file.Fd() == ^uintptr(0) {
					t.Fatal("Recover prematurely closed cross-component witness")
				}
			}
			verifyErr := discovery.Verify(context.Background())
			if fault == "none" || fault == "sync-error" || fault == "cancel" {
				if verifyErr != nil {
					t.Fatalf("known remaining graph was lost: %v", verifyErr)
				}
			} else if !errors.Is(verifyErr, ErrCorrupt) {
				t.Fatalf("late mutation was recaptured as original: %v", verifyErr)
			}
			if fault != "none" {
				if _, err := os.Lstat(filepath.Join(unpacker.stagingRoot, "chain-z")); err != nil {
					t.Fatalf("late failure removed next staging: %v", err)
				}
			}
		})
	}
}

// TestRecoveryDiscoveryRejectsMissingParentsAndBounds verifies complete parent
// graph validation, a bounded inventory failure without cleanup, and explicit
// cancellation/Close handling without consuming FileUnpacker itself.
func TestRecoveryDiscoveryRejectsMissingParentsAndBounds(t *testing.T) {
	t.Run("missing-parent", func(t *testing.T) {
		unpacker, reader := newTestUnpacker(t)
		parent := recoveryTestChain(t, unpacker, reader, "", "parent")
		_ = recoveryTestChain(t, unpacker, reader, parent.ID, "child")
		if err := os.RemoveAll(filepath.Dir(parent.RootFS)); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(unpacker.stagingRoot, "chain-a"), 0o700); err != nil {
			t.Fatal(err)
		}
		if discovery, err := unpacker.Discover(context.Background()); !errors.Is(err, ErrCorrupt) || discovery != nil {
			t.Fatalf("missing parent accepted: %v", err)
		}
		if _, err := os.Stat(filepath.Join(unpacker.stagingRoot, "chain-a")); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("bound-context-close", func(t *testing.T) {
		unpacker, reader := newTestUnpacker(t)
		chain := recoveryTestChain(t, unpacker, reader, "", "original")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		for _, rejected := range []context.Context{nil, ctx} {
			if discovery, err := unpacker.Discover(rejected); err == nil || discovery != nil {
				t.Fatalf("invalid context admitted discovery: %v", err)
			}
		}
		discovery, err := unpacker.Discover(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		concrete := discovery.(*recoveryDiscovery)
		if _, err := concrete.state.capture(context.Background(), 3); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("inventory returned a truncated prefix: %v", err)
		}
		handles := concrete.state.roots
		copied := *concrete
		if err := copied.Close(); err != nil {
			t.Fatal(err)
		}
		if err := discovery.Close(); err != nil {
			t.Fatal(err)
		}
		for _, file := range handles {
			if file.Fd() != ^uintptr(0) {
				t.Fatal("Close retained an owned descriptor")
			}
		}
		if err := discovery.Verify(context.Background()); err == nil {
			t.Fatal("copied Close did not invalidate the shared handle")
		}
		if _, err := unpacker.Get(context.Background(), chain.ID); err != nil {
			t.Fatalf("discovery Close consumed original unpacker: %v", err)
		}
	})
}

// TestRecoveryMountBoundaryUsesBothNativeFacts checks the production boundary
// predicate using real temporary-root identity and explicit altered readback
// values; it does not create or claim to exercise a native nested mount.
func TestRecoveryMountBoundaryUsesBothNativeFacts(t *testing.T) {
	unpacker, _ := newTestUnpacker(t)
	original, err := recoveryIdentity(unix.AT_FDCWD, unpacker.stagingRoot, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		t.Fatal(err)
	}
	if !sameRecoveryMount(original, original) {
		t.Fatal("identical native device/mount rejected")
	}
	for _, field := range []string{"device", "mount"} {
		changed := original
		if field == "device" {
			changed.stat.Dev++
		} else {
			changed.mountID++
		}
		if sameRecoveryMount(original, changed) {
			t.Fatalf("changed %s boundary accepted", field)
		}
	}
}

// TestRecoveryFinalVerificationRejectsCrossCloseReplacement exercises a real
// mutation after this discovery's Close, matching another component's final
// callback. Final checks retain original provenance and never resurrect effects.
func TestRecoveryFinalVerificationRejectsCrossCloseReplacement(t *testing.T) {
	for _, mutation := range []string{"metadata-inode", "metadata-bytes", "payload-inode", "root", "none"} {
		t.Run(mutation, func(t *testing.T) {
			unpacker, reader := newTestUnpacker(t)
			chain := recoveryTestChain(t, unpacker, reader, "", "original")
			if err := os.Mkdir(filepath.Join(unpacker.stagingRoot, "chain-a"), 0o700); err != nil {
				t.Fatal(err)
			}
			discovery, err := unpacker.Discover(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if err := discovery.VerifyFinal(context.Background()); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("final verification accepted an open handle: %v", err)
			}
			if report, err := discovery.Recover(context.Background()); err != nil || report.RemovedStaging != 1 {
				t.Fatalf("recover: %+v %v", report, err)
			}
			concrete := discovery.(*recoveryDiscovery)
			originals := concrete.state.roots
			if err := discovery.Close(); err != nil {
				t.Fatal(err)
			}
			unpacker.syncDirectoryFn = func(string) error { t.Error("VerifyFinal invoked a synchronization hook"); return unix.EIO }
			metadata := filepath.Join(filepath.Dir(chain.RootFS), "metadata.json")
			switch mutation {
			case "metadata-inode":
				replaceRecoveryFile(t, metadata)
			case "metadata-bytes":
				raw, err := os.ReadFile(metadata)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(metadata, append(raw, ' '), 0o600); err != nil {
					t.Fatal(err)
				}
			case "payload-inode":
				replaceRecoveryFile(t, filepath.Join(chain.RootFS, "payload"))
			case "root":
				if err := os.Rename(unpacker.stagingRoot, unpacker.stagingRoot+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(unpacker.stagingRoot, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for repeat := 0; repeat < 2; repeat++ {
				err := discovery.VerifyFinal(context.Background())
				if (mutation == "none") != (err == nil) {
					t.Fatalf("final verification accepted replacement or lost original: %v", err)
				}
				if count := recoveryOpenReaders(t, filepath.Dir(unpacker.chainsRoot)); count != 0 {
					t.Fatalf("VerifyFinal leaked %d temporary readers", count)
				}
			}
			if err := discovery.VerifyFinal(nil); err == nil {
				t.Fatal("VerifyFinal accepted a nil context")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := discovery.VerifyFinal(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("VerifyFinal lost cancellation: %v", err)
			}
			for index, file := range originals {
				if file.Fd() != ^uintptr(0) || concrete.state.roots[index] != nil {
					t.Fatal("VerifyFinal resurrected original descriptor ownership")
				}
			}
			if report, err := discovery.Recover(context.Background()); err == nil || report.RemovedStaging != 0 {
				t.Fatalf("VerifyFinal reopened effect permission: %+v %v", report, err)
			}
		})
	}
}

// recoveryOpenReaders inspects only this test root's open descriptor targets;
// it proves final verification drains temporary readers without a process-wide
// FD-count or timing assumption and performs no privileged operation.
func recoveryOpenReaders(t *testing.T, root string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if target == root || strings.HasPrefix(target, root+string(filepath.Separator)) {
			count++
		}
	}
	return count
}
