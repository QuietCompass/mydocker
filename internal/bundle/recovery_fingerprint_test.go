//go:build linux

package bundle

import (
	"context"
	"errors"
	"mydocker/internal/domain"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestBundleRecoveryFingerprintBindsOriginalInventory proves semantic-equivalent
// byte/inode replacements and additional valid transactions change the digest,
// while repeated complete reads have no publication effects or descriptor leaks.
func TestBundleRecoveryFingerprintBindsOriginalInventory(t *testing.T) {
	for _, change := range []string{"none", "published-inode", "published-whitespace", "staging-inode", "staging-bytes", "new-valid-marker"} {
		t.Run(change, func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			if _, err := builder.Build(context.Background(), input); err != nil {
				t.Fatal(err)
			}
			prepareOwnedBuildCrashState(t, builder, input, "partial-write")
			_, inventory, err := builder.discoverLocked(context.Background())
			if err != nil || len(inventory.cleanable) != 1 {
				t.Fatalf("staging inventory: %+v %v", inventory, err)
			}
			denyRecoveryWrites(t, builder)
			first, err := builder.RecoveryFingerprint(context.Background())
			if err != nil || len(first) != 64 {
				t.Fatalf("first fingerprint = %q, %v", first, err)
			}
			published := filepath.Join(builder.root, publishedDirectoryName, attemptKey(input.AttemptID), bundleFileName)
			stage := strings.TrimSuffix(inventory.cleanable[0], stagingOwnershipSuffix) + stagingDirectorySuffix
			staging := filepath.Join(builder.root, stagingDirectoryName, stage, bundleFileName)
			switch change {
			case "published-inode":
				replaceBundleFingerprintFile(t, published)
			case "published-whitespace":
				mustWrite(t, published, append(mustRead(t, published), '\n'), 0600)
			case "staging-inode":
				replaceBundleFingerprintFile(t, staging)
			case "staging-bytes":
				mustWrite(t, staging, []byte("different unfinished bundle"), 0600)
			case "new-valid-marker":
				name := "build-" + attemptKey(input.AttemptID) + "-" + strings.Repeat("e", stagingNonceBytes*2) + stagingOwnershipSuffix
				mustWrite(t, filepath.Join(builder.root, stagingDirectoryName, name), nil, 0600)
			}
			before := recoveryTree(t, builder.root)
			second, err := builder.RecoveryFingerprint(context.Background())
			if err != nil || (first == second) != (change == "none") {
				t.Fatalf("original=%q current=%q error=%v", first, second, err)
			}
			third, err := builder.RecoveryFingerprint(context.Background())
			if err != nil || second != third || !reflect.DeepEqual(before, recoveryTree(t, builder.root)) {
				t.Fatalf("unstable or mutating fingerprint: %q %q %v", second, third, err)
			}
			if got := openBuilderFDs(t, builder.root); got != 3 {
				t.Fatalf("fingerprint retained %d FDs, want original 3", got)
			}
		})
	}
}

// replaceBundleFingerprintFile preserves semantic bytes and mode while keeping
// the original inode alive outside the managed tree to rule out inode reuse.
func replaceBundleFingerprintFile(t *testing.T, path string) {
	t.Helper()
	payload := mustRead(t, path)
	if err := os.Rename(path, filepath.Join(t.TempDir(), "original")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, path, payload, 0600)
}

// TestBundleRecoveryFingerprintRejectsUnknown preserves valid staging together
// with foreign root, staging or published names; no partial digest is returned.
func TestBundleRecoveryFingerprintRejectsUnknown(t *testing.T) {
	for _, directory := range []string{".", publishedDirectoryName, stagingDirectoryName} {
		t.Run(directory, func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			prepareOwnedBuildCrashState(t, builder, input, "partial-write")
			mustWrite(t, filepath.Join(builder.root, directory, "foreign"), []byte("retain"), 0600)
			before := recoveryTree(t, builder.root)
			denyRecoveryWrites(t, builder)
			got, err := builder.RecoveryFingerprint(context.Background())
			if got != "" || !errors.Is(err, ErrCorrupt) || !reflect.DeepEqual(before, recoveryTree(t, builder.root)) || openBuilderFDs(t, builder.root) != 3 {
				t.Fatalf("unknown inventory accepted or changed: %q %v", got, err)
			}
		})
	}
}

// TestBundleRecoveryFingerprintRejectsChangeBetweenRounds uses the actual read
// count to replace equivalent bytes in the second pass without timing thresholds.
func TestBundleRecoveryFingerprintRejectsChangeBetweenRounds(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	if _, err := builder.Build(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	count := &recoveryContext{Context: context.Background()}
	if _, err := builder.recoveryFingerprintLocked(count, nil); err != nil {
		t.Fatal(err)
	}
	ctx := &recoveryContext{Context: context.Background(), trigger: count.calls + 2}
	ctx.hook = func() {
		replaceBundleFingerprintFile(t, filepath.Join(builder.root, publishedDirectoryName, attemptKey(input.AttemptID), bundleFileName))
	}
	denyRecoveryWrites(t, builder)
	if got, err := builder.RecoveryFingerprint(ctx); got != "" || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("cross-round replacement accepted: %q %v", got, err)
	}
	if openBuilderFDs(t, builder.root) != 3 {
		t.Fatal("cross-round rejection leaked a reader")
	}
}

// TestBundleRecoveryFingerprintRejectsPartialPrefix refuses oversized unfinished
// build payloads rather than hashing their bounded prefix as complete raw proof.
// Legacy cleanup remains separately governed by its original ownership rules.
func TestBundleRecoveryFingerprintRejectsPartialPrefix(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	prepareOwnedBuildCrashState(t, builder, input, "partial-write")
	_, inventory, err := builder.discoverLocked(context.Background())
	if err != nil || len(inventory.cleanable) != 1 {
		t.Fatalf("staging inventory: %+v %v", inventory, err)
	}
	stage := strings.TrimSuffix(inventory.cleanable[0], stagingOwnershipSuffix) + stagingDirectorySuffix
	path := filepath.Join(builder.root, stagingDirectoryName, stage, bundleFileName)
	mustWrite(t, path, []byte(strings.Repeat("x", maximumBundleBytes+1)), 0600)
	before := recoveryTree(t, builder.root)
	denyRecoveryWrites(t, builder)
	if got, err := builder.RecoveryFingerprint(context.Background()); got != "" || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("incomplete prefix treated as original proof: %q %v", got, err)
	}
	if !reflect.DeepEqual(before, recoveryTree(t, builder.root)) || openBuilderFDs(t, builder.root) != 3 {
		t.Fatal("oversized rejection changed payload or leaked a reader")
	}
}

// TestEmptyBundleRecoveryFingerprintRejectsOwnedStaging checks even a solitary
// valid creation marker cannot satisfy an empty actor inventory or be removed.
func TestEmptyBundleRecoveryFingerprintRejectsOwnedStaging(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	ctx := context.Background()
	if got, err := builder.EmptyRecoveryFingerprint(ctx); err != nil || len(got) != 64 {
		t.Fatalf("empty inventory: %q %v", got, err)
	}
	prepareOwnedBuildCrashState(t, builder, input, "marker")
	before := recoveryTree(t, builder.root)
	denyRecoveryWrites(t, builder)
	if got, err := builder.EmptyRecoveryFingerprint(ctx); got != "" || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("accepted owned stage: %q %v", got, err)
	}
	if !reflect.DeepEqual(before, recoveryTree(t, builder.root)) {
		t.Fatal("recovery changed owned staging")
	}
}

// TestPublishedRecoveryFingerprintRequiresExactOwners rejects extra or missing
// publications and a valid stage while preserving the original published Bundle.
func TestPublishedRecoveryFingerprintRequiresExactOwners(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	ctx := context.Background()
	if _, err := builder.Build(ctx, input); err != nil {
		t.Fatal(err)
	}
	owners := []domain.AttemptID{input.AttemptID}
	if value, err := builder.PublishedRecoveryFingerprint(ctx, owners); len(value) != 64 || err != nil {
		t.Fatalf("original published inventory: %q %v", value, err)
	}
	for _, ids := range [][]domain.AttemptID{nil, {input.AttemptID, input.AttemptID}, {"another-attempt"}} {
		if got, err := builder.PublishedRecoveryFingerprint(ctx, ids); err == nil || got != "" {
			t.Fatal("different owner list accepted")
		}
	}
	prepareOwnedBuildCrashState(t, builder, input, "marker")
	if got, err := builder.PublishedRecoveryFingerprint(ctx, owners); err == nil || got != "" {
		t.Fatal("valid marker without an owner accepted")
	}
}
