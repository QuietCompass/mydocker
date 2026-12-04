package snapshot

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// stableRecoveryObservation binds one original control to both fixed paths.
// Empty path digests mean observed absence, never inferred cleanup authority.
type stableRecoveryObservation struct {
	ControlDigest   string
	StagingName     string
	StagingDigest   string
	PublishedDigest string
	Verified        bool
}

// observeStableRecoveryControl brackets semantic creation/deletion validation
// with exact control-byte and immediate data-inode observations. It never repairs
// missing records, resumes work or obtains authorization from a directory name.
func (snapshotter *FileSnapshotter) observeStableRecoveryControl(ctx context.Context, name string) (stableRecoveryObservation, error) {
	return snapshotter.observeStableRecoveryControlWithQuota(ctx, name, snapshotter.quotaManager)
}

// observeStableRecoveryControlWithQuota validates creator originals against a
// read-only allocator without activating or replacing its captured inventory.
func (snapshotter *FileSnapshotter) observeStableRecoveryControlWithQuota(ctx context.Context, name string, observer QuotaObserver) (stableRecoveryObservation, error) {
	observation := stableRecoveryObservation{}
	if len(name) != 64 || !lowerHex(name) {
		return observation, errors.New("stable control directory is not strictly named")
	}
	directory := filepath.Join(snapshotter.intentRoot, name)
	before, err := stableRecoveryControlDigest(directory)
	if err != nil {
		return observation, err
	}
	var intent snapshotCreateIntent
	if err := readStableJSON(filepath.Join(directory, "intent.json"), &intent); err != nil {
		return observation, err
	}
	if snapshotDirectoryName(intent.SnapshotKey) != name {
		return observation, errors.New("stable control directory differs from original key")
	}
	control, err := snapshotter.readStableControl(ctx, intent.SnapshotKey)
	if err != nil {
		return observation, err
	}
	staging, published := snapshotter.stablePaths(control)
	stagingBefore, err := stableRecoveryPathDigest(staging)
	if err != nil {
		return observation, err
	}
	publishedBefore, err := stableRecoveryPathDigest(published)
	if err != nil {
		return observation, err
	}
	if publishedQuotaIntent(control) {
		ready, err := snapshotter.validatePublishedQuota(ctx, control, observer)
		if err != nil {
			return observation, err
		}
		observation.Verified = ready
	} else if control.Quota != nil {
		if publishedBefore != "" {
			return observation, errors.New("quota preparation has no publication authority")
		}
		if err := snapshotter.validateQuotaCreationWithObserver(ctx, control, observer); err != nil {
			return observation, err
		}
	} else {
		handled, _, err := snapshotter.validateStableDeletion(ctx, control)
		if err != nil {
			return observation, err
		}
		if !handled {
			path, ready, err := snapshotter.validateStableCreation(ctx, control)
			if err != nil {
				return observation, err
			}
			if ready {
				if path != published || publishedBefore == "" || stagingBefore != "" {
					return observation, errors.New("stable published observation differs from validated path")
				}
			} else if path == "" {
				if stagingBefore != "" || publishedBefore != "" {
					return observation, errors.New("stable uncreated observation contains data")
				}
			} else if path != staging || stagingBefore == "" || publishedBefore != "" {
				return observation, errors.New("stable pending observation differs from validated path")
			}
			observation.Verified = ready
		}
	}
	after, err := stableRecoveryControlDigest(directory)
	if err != nil {
		return observation, err
	}
	stagingAfter, err := stableRecoveryPathDigest(staging)
	if err != nil {
		return observation, err
	}
	publishedAfter, err := stableRecoveryPathDigest(published)
	if err != nil {
		return observation, err
	}
	if before != after || stagingBefore != stagingAfter || publishedBefore != publishedAfter {
		return observation, errors.New("stable original control or data graph changed while validating")
	}
	if err := contextError(ctx); err != nil {
		return observation, err
	}
	observation.ControlDigest = before
	observation.StagingName = control.Intent.StagingName
	observation.StagingDigest = stagingBefore
	observation.PublishedDigest = publishedBefore
	return observation, nil
}

// stableRecoveryPathDigest records observed absence or a bounded immediate
// snapshot tree; deleting trees may lack control files but may not add entries.
func stableRecoveryPathDigest(path string) (string, error) {
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return recoveryDirectoryDigest(path)
}

// stableRecoveryControlDigest binds every present immutable original by raw
// bytes and file identity, with a complete versioned-entry bound. Canonical record and
// transition validation belongs to readStableControl and the protocol helpers.
func stableRecoveryControlDigest(path string) (string, error) {
	return stableRecoveryControlDigestExcept(path, "")
}

// stableRecoveryControlDigestExcept compares an existing immutable control set
// around exclusive creation or the fixed head/next replacement. Only explicitly
// named transition records may be excluded; all other original file identities
// and bytes and the original control directory remain bound.
func stableRecoveryControlDigestExcept(path string, excluded ...string) (string, error) {
	names, err := recoveryDirectoryNames(path, maximumStableControlEntries, nil)
	if err != nil {
		return "", err
	}
	type originalObservation struct {
		Name           string
		Device, Inode  uint64
		Mode, UID, GID uint32
		Payload        [sha256.Size]byte
	}
	originals := make([]originalObservation, 0, len(names)+1)
	for _, name := range append([]string{"."}, names...) {
		skip := false
		for _, entry := range excluded {
			if name == entry && name != "." {
				skip = true
			}
		}
		if skip {
			continue
		}
		switch name {
		case ".", "intent.json", "parent.json", "upper.json", "work.json", "delete.json", "deleted.json", "quota-prepared.json", "quota-delete.json", "quota-removed.json", "quota-retired.json", "publication.json", "publication-delete.json", "publication-removed.json", "publication-retired.json", "exposure-origin.json", "exposure-head.json", "exposure-next.json", "namespace-origin.json", "namespace-prepared.json", "namespace-complete.json", "namespace-rootfs-intent.json", "namespace-rootfs-ready.json", "namespace-actor-rootfs-intent.json", "namespace-actor-rootfs-ready.json", "namespace-delete.json", "namespace-removed.json", "namespace-retired.json":
		default:
			return "", fmt.Errorf("unexpected stable snapshot control entry %q", name)
		}
		entryPath := filepath.Join(path, name)
		info, err := os.Lstat(entryPath)
		if err != nil {
			return "", err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return "", errors.New("stable snapshot control lacks Unix identity")
		}
		original := originalObservation{Name: name, Device: uint64(stat.Dev), Inode: stat.Ino, Mode: stat.Mode, UID: stat.Uid, GID: stat.Gid}
		if name != "." {
			payload, err := readMetadataBytes(entryPath)
			if err != nil {
				return "", err
			}
			original.Payload = sha256.Sum256(payload)
		} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("stable snapshot control is not a real directory")
		}
		originals = append(originals, original)
	}
	return checksumJSON(originals)
}
