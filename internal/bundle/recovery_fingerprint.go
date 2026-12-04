//go:build linux

package bundle

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"mydocker/internal/domain"
	"os"
	"strings"
)

// RecoveryFingerprint returns a deterministic digest of two agreeing complete
// recovery inventories for quiescent daemon startup. It includes original file
// identities and bytes, rejects unknown entries, and performs no writes or Sync.
// The caller must retain and compare its first result across later boundaries;
// this read does not itself authorize cleanup or provide an atomic host snapshot.
func (builder *Builder) RecoveryFingerprint(ctx context.Context) (string, error) {
	return builder.recoveryFingerprint(ctx, nil)
}

// EmptyRecoveryFingerprint additionally rejects valid staging markers and
// published bundles when a caller expects a freshly initialized inventory.
func (builder *Builder) EmptyRecoveryFingerprint(ctx context.Context) (string, error) {
	return builder.recoveryFingerprint(ctx, map[string]bool{})
}

// PublishedRecoveryFingerprint verifies exactly the supplied Attempt bundles
// under the original builder lock, including the absence of any staging prefix.
func (builder *Builder) PublishedRecoveryFingerprint(ctx context.Context, attempts []domain.AttemptID) (string, error) {
	expected := make(map[string]bool, len(attempts))
	for _, id := range attempts {
		if err := id.Validate(); err != nil {
			return "", err
		}
		key := attemptKey(id)
		if expected[key] {
			return "", fmt.Errorf("%w: duplicate recovered Bundle owner", ErrCorrupt)
		}
		expected[key] = true
	}
	return builder.recoveryFingerprint(ctx, expected)
}

// recoveryFingerprint compares complete observations under one owner lock and
// optionally enforces emptiness against the original staging and published maps.
func (builder *Builder) recoveryFingerprint(ctx context.Context, expected map[string]bool) (string, error) {
	if err := contextError(ctx); err != nil {
		return "", err
	}
	if builder == nil {
		return "", ErrClosed
	}
	builder.mu.Lock()
	defer builder.mu.Unlock()
	first, err := builder.recoveryFingerprintLocked(ctx, expected)
	if err != nil {
		return "", err
	}
	again, err := builder.recoveryFingerprintLocked(ctx, expected)
	if err != nil {
		return "", err
	}
	if first != again {
		return "", fmt.Errorf("%w: bundle inventory changed during fingerprint discovery", ErrCorrupt)
	}
	return first, nil
}

// recoveryFingerprintLocked explicitly exposes otherwise private map fields to
// canonical JSON, including fixed roots and every published/staging object.
// All temporary discovery readers are closed before a digest can be returned.
func (builder *Builder) recoveryFingerprintLocked(ctx context.Context, expected map[string]bool) (string, error) {
	report, inventory, err := builder.discoverLocked(ctx)
	if err != nil {
		return "", err
	}
	if report.PreservedStaging != 0 {
		return "", fmt.Errorf("%w: bundle staging contains %d unknown entries", ErrCorrupt, report.PreservedStaging)
	}
	if expected != nil {
		if len(inventory.staging) != 0 || len(inventory.cleanable) != 0 || len(inventory.published) != 2*len(expected) {
			return "", fmt.Errorf("%w: unexpected recovered Bundle membership", ErrCorrupt)
		}
		for key := range expected {
			if _, ok := inventory.published[key]; !ok {
				return "", fmt.Errorf("%w: expected Bundle unavailable", ErrCorrupt)
			}
			if _, ok := inventory.published[key+"/"+bundleFileName]; !ok {
				return "", fmt.Errorf("%w: expected Bundle payload unavailable", ErrCorrupt)
			}
		}
	}
	for _, objects := range []map[string]recoveryObject{inventory.published, inventory.staging} {
		for name, object := range objects {
			if strings.HasSuffix(name, "/"+bundleFileName) && object.Size > maximumBundleBytes {
				return "", fmt.Errorf("%w: bundle payload %q exceeds complete fingerprint limit", ErrCorrupt, name)
			}
		}
	}
	roots := make(map[string]recoveryObject)
	for name, directory := range map[string]*os.File{".": builder.rootDir, "published": builder.publishedDir, "staging": builder.stagingDir} {
		roots[name], err = observeRecoveryObject(directory)
		if err != nil {
			return "", err
		}
	}
	entries, err := readDirectoryEntries(builder.rootDir)
	if err != nil {
		return "", err
	}
	if len(entries) != 2 {
		return "", fmt.Errorf("%w: unexpected bundle root membership", ErrCorrupt)
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() != publishedDirectoryName && entry.Name() != stagingDirectoryName {
			return "", fmt.Errorf("%w: unexpected bundle root entry %q", ErrCorrupt, entry.Name())
		}
	}
	payload, err := json.Marshal(struct {
		Roots     map[string]recoveryObject
		Published map[string]recoveryObject
		Staging   map[string]recoveryObject
		Cleanable []string
	}{roots, inventory.published, inventory.staging, inventory.cleanable})
	if err != nil {
		return "", err
	}
	if err := contextError(ctx); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(payload)), nil
}
