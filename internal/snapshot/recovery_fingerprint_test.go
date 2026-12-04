package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mydocker/internal/domain"
)

// forbidFingerprintEffects makes any synchronization, publication or stable
// record write fail the calling test after its ordinary fixture is prepared.
func forbidFingerprintEffects(t *testing.T, snapshotter *FileSnapshotter) {
	t.Helper()
	snapshotter.syncDirectoryFn = func(string) error { t.Fatal("fingerprint attempted synchronization"); return nil }
	snapshotter.publishFn = func(string, string) error { t.Fatal("fingerprint attempted publication"); return nil }
	snapshotter.stableWriteFn = func(string, any) error { t.Fatal("fingerprint attempted a control write"); return nil }
}

// requireRecoveryFingerprint accepts only a complete lowercase SHA-256 returned
// by the public read-only entry point, leaving behavior assertions to its caller.
func requireRecoveryFingerprint(t *testing.T, snapshotter *FileSnapshotter) string {
	t.Helper()
	digest, err := snapshotter.RecoveryFingerprint(context.Background())
	if err != nil || len(digest) != 64 || !lowerHex(digest) {
		t.Fatalf("complete recovery fingerprint: digest=%q err=%v", digest, err)
	}
	return digest
}

// TestRecoveryFingerprintStableReadOnly keeps both published and recoverable
// staging originals intact across repeated observations and verifies all effect
// seams stay unused; finding a stale stage is not permission to remove it.
func TestRecoveryFingerprintStableReadOnly(t *testing.T) {
	snapshotter, _, root := newTestSnapshotter(t)
	prepareTestSnapshot(t, snapshotter)
	createRecoverableStaging(t, snapshotter, "fingerprint-retained-stage")
	before := recoveryTree(t, root)
	forbidFingerprintEffects(t, snapshotter)
	original := requireRecoveryFingerprint(t, snapshotter)
	for pass := 0; pass < 3; pass++ {
		if current := requireRecoveryFingerprint(t, snapshotter); current != original {
			t.Fatalf("unchanged inventory changed digest: original=%s current=%s", original, current)
		}
		if !reflect.DeepEqual(before, recoveryTree(t, root)) {
			t.Fatal("read-only fingerprint changed original files or directories")
		}
	}
}

// TestRecoveryFingerprintAllowsPublishedPayloadChanges verifies normal writes,
// nested directory creation and removals in an already published upper/work do
// not invalidate the separate immutable control and immediate-directory digest.
func TestRecoveryFingerprintAllowsPublishedPayloadChanges(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	published := prepareTestSnapshot(t, snapshotter)
	forbidFingerprintEffects(t, snapshotter)
	original := requireRecoveryFingerprint(t, snapshotter)
	for _, directory := range []string{published.UpperDir, published.WorkDir} {
		nested := filepath.Join(directory, "mutable", "nested")
		if err := os.MkdirAll(nested, 0o700); err != nil {
			t.Fatal(err)
		}
		payload := filepath.Join(nested, "payload")
		for _, content := range []string{"initial workload bytes", "updated workload data of a different length"} {
			if err := os.WriteFile(payload, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if current := requireRecoveryFingerprint(t, snapshotter); current != original {
				t.Fatalf("legal published payload write changed control fingerprint: original=%s current=%s", original, current)
			}
		}
		if err := os.RemoveAll(filepath.Join(directory, "mutable")); err != nil {
			t.Fatal(err)
		}
		if current := requireRecoveryFingerprint(t, snapshotter); current != original {
			t.Fatal("legal published payload removal changed control fingerprint")
		}
	}
}

// TestRecoveryFingerprintBindsControlOriginals distinguishes replacement inodes
// containing exact old bytes and semantically identical legacy owner bytes.
// Stable controls require canonical encoding, so their reformatting is rejected
// rather than being accepted with a fingerprint of normalized metadata.
func TestRecoveryFingerprintBindsControlOriginals(t *testing.T) {
	for _, record := range []string{"legacy-owner", "stable-intent"} {
		for _, change := range []string{"same-bytes-new-inode", "same-inode-new-bytes"} {
			t.Run(record+"/"+change, func(t *testing.T) {
				snapshotter, _, _ := newTestSnapshotter(t)
				published := prepareTestSnapshot(t, snapshotter)
				stage := createRecoverableStaging(t, snapshotter, "fingerprint-control-stage")
				path := filepath.Join(stage, "owner.json")
				if record == "stable-intent" {
					path = filepath.Join(snapshotter.intentRoot, snapshotDirectoryName(published.Key), "intent.json")
				}
				payload, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				info, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				forbidFingerprintEffects(t, snapshotter)
				original := requireRecoveryFingerprint(t, snapshotter)
				if change == "same-bytes-new-inode" {
					if err := os.Rename(path, filepath.Join(t.TempDir(), "retained-original")); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, payload, 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					var indented bytes.Buffer
					if err := json.Indent(&indented, payload, "", "  "); err != nil {
						t.Fatal(err)
					}
					if bytes.Equal(payload, indented.Bytes()) {
						t.Fatal("fixture did not change original control bytes")
					}
					if err := os.WriteFile(path, indented.Bytes(), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				currentInfo, err := os.Lstat(path)
				if err != nil || os.SameFile(info, currentInfo) != (change == "same-inode-new-bytes") {
					t.Fatalf("fixture inode change differs: %v", err)
				}
				if record == "stable-intent" && change == "same-inode-new-bytes" {
					if current, err := snapshotter.RecoveryFingerprint(context.Background()); !errors.Is(err, ErrCorrupt) || current != "" {
						t.Fatalf("noncanonical stable control yielded a fingerprint: digest=%q err=%v", current, err)
					}
					return
				}
				if current := requireRecoveryFingerprint(t, snapshotter); current == original {
					t.Fatal("valid replacement control was hidden by an unchanged fingerprint")
				}
			})
		}
	}
}

// TestRecoveryFingerprintBindsCompleteMembership adds a fully valid sibling
// through each supported creation protocol; a previously returned fingerprint
// cannot silently adopt new staging or published-plus-control inventory entries.
func TestRecoveryFingerprintBindsCompleteMembership(t *testing.T) {
	for _, entry := range []string{"legacy-staging", "stable-publication"} {
		t.Run(entry, func(t *testing.T) {
			snapshotter, _, _ := newTestSnapshotter(t)
			prepareTestSnapshot(t, snapshotter)
			original := requireRecoveryFingerprint(t, snapshotter)
			if entry == "legacy-staging" {
				createRecoverableStaging(t, snapshotter, "fingerprint-new-stage")
			} else if _, err := snapshotter.Prepare(context.Background(), "fingerprint-new-snapshot", testChainID, domain.AttemptID("fingerprint-new-attempt")); err != nil {
				t.Fatal(err)
			}
			forbidFingerprintEffects(t, snapshotter)
			if current := requireRecoveryFingerprint(t, snapshotter); current == original {
				t.Fatal("complete fingerprint ignored a new valid entry")
			}
		})
	}
}

// TestRecoveryFingerprintRejectsUnknownInventory verifies every managed root
// rejects unknown siblings without returning a usable digest or modifying the
// unknown object, valid publication or separate owner-proven stale stage.
func TestRecoveryFingerprintRejectsUnknownInventory(t *testing.T) {
	for _, managed := range []string{".staging", "snapshots", ".intents"} {
		t.Run(managed, func(t *testing.T) {
			snapshotter, _, root := newTestSnapshotter(t)
			prepareTestSnapshot(t, snapshotter)
			createRecoverableStaging(t, snapshotter, "fingerprint-unknown-good-stage")
			if err := os.Mkdir(filepath.Join(root, managed, "unknown-inventory"), 0o700); err != nil {
				t.Fatal(err)
			}
			before := recoveryTree(t, root)
			forbidFingerprintEffects(t, snapshotter)
			if digest, err := snapshotter.RecoveryFingerprint(context.Background()); err == nil || digest != "" {
				t.Fatalf("unknown inventory yielded a fingerprint: digest=%q err=%v", digest, err)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("rejected inventory was changed")
			}
		})
	}
}

// TestRecoveryFingerprintRejectsLateOriginalReplacement changes an earlier
// stage from a later published-chain callback; the raw original tail must reject
// this otherwise valid same-byte replacement rather than return a stale digest.
func TestRecoveryFingerprintRejectsLateOriginalReplacement(t *testing.T) {
	snapshotter, chains, _ := newTestSnapshotter(t)
	prepareTestSnapshot(t, snapshotter)
	stage := createRecoverableStaging(t, snapshotter, "fingerprint-late-stage")
	path := filepath.Join(stage, "owner.json")
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	snapshotter.chains = &peerRecoveryChains{ChainStore: chains, hook: func() {
		changed = true
		if err := os.Rename(path, filepath.Join(t.TempDir(), "retained-original")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}}
	forbidFingerprintEffects(t, snapshotter)
	digest, err := snapshotter.RecoveryFingerprint(context.Background())
	if !changed || err == nil || digest != "" {
		t.Fatalf("late original replacement was admitted: changed=%t digest=%q err=%v", changed, digest, err)
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, payload) {
		t.Fatalf("rejected replacement was changed or removed: %v", err)
	}
}

// TestRecoveryFingerprintRejectsDifferentValidPasses adds a valid stage at the
// measured start of the second full observation. Each pass is valid separately,
// but the second graph cannot replace the first graph within one fingerprint.
func TestRecoveryFingerprintRejectsDifferentValidPasses(t *testing.T) {
	snapshotter, _, root := newTestSnapshotter(t)
	prepareTestSnapshot(t, snapshotter)
	counter := &peerRecoveryContext{Context: context.Background()}
	if _, _, err := snapshotter.discoverRecovery(counter); err != nil {
		t.Fatal(err)
	}
	changed := false
	ctx := &peerRecoveryContext{Context: context.Background(), trigger: counter.calls + 2, hook: func() {
		changed = true
		createRecoverableStaging(t, snapshotter, "fingerprint-between-passes")
	}}
	forbidFingerprintEffects(t, snapshotter)
	digest, err := snapshotter.RecoveryFingerprint(ctx)
	if !changed || !errors.Is(err, ErrUnsafeStaging) || digest != "" {
		t.Fatalf("different valid passes were merged: changed=%t digest=%q err=%v", changed, digest, err)
	}
	before := recoveryTree(t, root)
	requireRecoveryFingerprint(t, snapshotter)
	if !reflect.DeepEqual(before, recoveryTree(t, root)) {
		t.Fatal("later standalone observation changed the valid new inventory")
	}
}

// TestRecoveryFingerprintRespectsAndReleasesCreatorGate verifies a live quota
// EX owner blocks generic discovery before parent callbacks and the successful
// read-only call releases its transient SH gate so a later creator can proceed.
func TestRecoveryFingerprintRespectsAndReleasesCreatorGate(t *testing.T) {
	snapshotter, chains, root := newTestSnapshotter(t)
	prepareTestSnapshot(t, snapshotter)
	gate, err := openQuotaCreatorGate(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gate.close() })
	beforeVerify, beforeGet := chains.calls()
	forbidFingerprintEffects(t, snapshotter)
	if digest, err := snapshotter.RecoveryFingerprint(context.Background()); !errors.Is(err, ErrConflict) || digest != "" {
		t.Fatalf("live quota creator did not block fingerprint: digest=%q err=%v", digest, err)
	}
	if afterVerify, afterGet := chains.calls(); beforeVerify != afterVerify || beforeGet != afterGet {
		t.Fatal("rejected generic fingerprint reached the parent chain")
	}
	if err := gate.close(); err != nil {
		t.Fatal(err)
	}
	requireRecoveryFingerprint(t, snapshotter)
	next, err := openQuotaCreatorGate(root)
	if err != nil {
		t.Fatalf("completed fingerprint retained its transient gate: %v", err)
	}
	if err := next.close(); err != nil {
		t.Fatal(err)
	}
}

// TestRecoveryFingerprintCancellationReturnsNoDigest verifies canceled callers
// cannot receive a partial observation and no effects occur on that path.
func TestRecoveryFingerprintCancellationReturnsNoDigest(t *testing.T) {
	snapshotter, _, _ := newTestSnapshotter(t)
	forbidFingerprintEffects(t, snapshotter)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if digest, err := snapshotter.RecoveryFingerprint(ctx); !errors.Is(err, context.Canceled) || digest != "" {
		t.Fatalf("canceled fingerprint: digest=%q err=%v", digest, err)
	}
}

// TestEmptyRecoveryFingerprintRequiresFreshLayout distinguishes a clean actor
// from valid staging and foreign root siblings, with all observed objects intact.
func TestEmptyRecoveryFingerprintRequiresFreshLayout(t *testing.T) {
	for _, kind := range []string{"staging", "published", "root-sibling"} {
		t.Run(kind, func(t *testing.T) {
			s, _, root := newTestSnapshotter(t)
			got, err := s.EmptyRecoveryFingerprint(context.Background())
			if err != nil || len(got) != 64 {
				t.Fatalf("empty layout: %q %v", got, err)
			}
			switch kind {
			case "staging":
				createRecoverableStaging(t, s, "empty-recovery")
			case "published":
				prepareTestSnapshot(t, s)
			case "root-sibling":
				if err := os.Mkdir(filepath.Join(root, "foreign"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			before := recoveryTree(t, root)
			forbidFingerprintEffects(t, s)
			if got, err := s.EmptyRecoveryFingerprint(context.Background()); got != "" || err == nil {
				t.Fatalf("accepted %s: %q %v", kind, got, err)
			}
			if !reflect.DeepEqual(before, recoveryTree(t, root)) {
				t.Fatal("recovery changed the snapshot store")
			}
		})
	}
}
