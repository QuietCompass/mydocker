//go:build linux

package workspace

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"mydocker/internal/ownership"
)

// SourceDiscoveryRequest carries only already persisted create identity and,
// during cleanup, the exact deleting fence; it never chooses a filesystem path.
type SourceDiscoveryRequest struct {
	Request  Request
	Expected *ownership.WorkspaceSourceAuthority
	Cleanup  *ownership.WorkspaceDeleteAuthority
}

// SourcePresence separates safely observed preparation and deletion windows
// from unknown storage, which is always returned as an error rather than absence.
type SourcePresence string

const (
	SourcePresent        SourcePresence = "present"
	SourceOwnedPartial   SourcePresence = "owned_partial"
	SourceCleanupPartial SourcePresence = "cleanup_partial"
	SourceAbsent         SourcePresence = "absent"
	SourceRemoved        SourcePresence = "removed"
)

// SourceDiscovery is an instantaneous read-only observation, not an attachment
// release or permission to delete without the original lifecycle authority.
type SourceDiscovery struct {
	Presence SourcePresence
	Source   *ownership.WorkspaceSourceAuthority
}

// Clone detaches optional observed source identity from callers and recovery plans.
func (observation SourceDiscovery) Clone() SourceDiscovery {
	if observation.Source != nil {
		source := *observation.Source
		observation.Source = &source
	}
	return observation
}

// Validate rejects contradictory create/source/cleanup inputs before opening
// any object and preserves nil as an explicitly unconfirmed source identity.
func (request SourceDiscoveryRequest) Validate() error {
	if err := request.Request.Validate(); err != nil {
		return err
	}
	if request.Cleanup != nil {
		return validateDelete(request.Request, request.Expected, *request.Cleanup)
	}
	if request.Expected != nil {
		if err := request.Expected.Validate(); err != nil {
			return err
		}
		if request.Expected.Owner != request.Request.Owner || request.Expected.WorkspaceID != request.Request.WorkspaceID || request.Expected.UID != request.Request.Spec.UID || request.Expected.GID != request.Request.Spec.GID {
			return ErrConflict
		}
	}
	return nil
}

// Discover validates current source or owned partial/journal state without
// mkdir, chown, sync, unlink, adoption or journal publication. Unknown artifacts
// fail closed so a service can inspect every source before its first mutation.
func (store *FileStore) Discover(ctx context.Context, request SourceDiscoveryRequest) (SourceDiscovery, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.discoverSource(ctx, request)
}

// discoverSource shares the exact read-only object checks with full inventory
// discovery; its caller must hold store.mu and the original root lock.
func (store *FileStore) discoverSource(ctx context.Context, request SourceDiscoveryRequest) (observation SourceDiscovery, resultErr error) {
	if err := requireLegacyWorkspaceStorage(request.Request); err != nil {
		return observation, err
	}
	defer func() {
		if resultErr != nil {
			observation = SourceDiscovery{}
		}
	}()
	if err := request.Validate(); err != nil {
		return observation, err
	}
	if err := store.verifyRoot(ctx); err != nil {
		return observation, err
	}
	var stat unix.Stat_t
	err := unix.Fstatat(int(store.root.Fd()), deletionName(request.Request), &stat, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		if request.Cleanup == nil {
			return observation, fmt.Errorf("%w: unexpected source deletion journal", ErrUnknown)
		}
		return store.discoverDeleting(ctx, request)
	}
	if !errors.Is(err, unix.ENOENT) {
		return observation, err
	}
	parent, err := openChildDirectory(store.root, parentName(request.Request))
	if errors.Is(err, unix.ENOENT) {
		if request.Expected != nil && request.Cleanup == nil {
			return observation, fmt.Errorf("%w: published source parent is absent", ErrUnknown)
		}
		if err := store.verifySourceAbsence(ctx, request.Request); err != nil {
			return observation, err
		}
		if err := unix.Fstatat(int(store.root.Fd()), deletionName(request.Request), &stat, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return observation, errors.Join(ErrUnknown, err)
		}
		return SourceDiscovery{Presence: SourceAbsent}, nil
	}
	if err != nil {
		return observation, fmt.Errorf("%w: source parent: %v", ErrUnknown, err)
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	owner, err := store.loadOwner(parent, request.Request)
	if err != nil {
		return observation, err
	}
	if err := requireSourceLayout(parent, owner); err != nil {
		return observation, err
	}
	source, err := loadPrepared(parent, owner)
	if errors.Is(err, unix.ENOENT) && request.Expected == nil {
		if _, err := store.unpublishedData(parent, owner); err != nil {
			return observation, err
		}
		observation.Presence = SourceOwnedPartial
	} else {
		if err != nil {
			return observation, fmt.Errorf("%w: source record: %v", ErrUnknown, err)
		}
		if request.Expected != nil && source != *request.Expected {
			return observation, ErrConflict
		}
		data, err := store.openVerifiedData(parent, source)
		if err != nil {
			return observation, err
		}
		if err := data.Close(); err != nil {
			return observation, err
		}
		observation = SourceDiscovery{Presence: SourcePresent, Source: &source}
	}
	if err := store.verifyParent(ctx, parent, request.Request, owner); err != nil {
		return SourceDiscovery{}, err
	}
	// A newly introduced journal is never ignored after inspecting ordinary data.
	if err := unix.Fstatat(int(store.root.Fd()), deletionName(request.Request), &stat, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return SourceDiscovery{}, errors.Join(ErrUnknown, err)
	}
	return observation, nil
}

// verifySourceAbsence rechecks the exact owner-derived parent and stable root;
// a missing ordinary record alone never proves that an unknown directory is gone.
func (store *FileStore) verifySourceAbsence(ctx context.Context, request Request) error {
	if err := store.verifyRoot(ctx); err != nil {
		return err
	}
	var stat unix.Stat_t
	if err := unix.Fstatat(int(store.root.Fd()), parentName(request), &stat, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errors.Join(ErrUnknown, err)
	}
	return nil
}

// discoverDeleting accepts only an exact durable journal and observes the
// remaining controlled names without repeating any part of Remove's mutation.
func (store *FileStore) discoverDeleting(ctx context.Context, request SourceDiscoveryRequest) (observation SourceDiscovery, resultErr error) {
	journal, err := store.readDelete(request.Request, *request.Cleanup)
	if err != nil {
		return observation, err
	}
	if request.Expected != nil && (journal.Source == nil || *journal.Source != *request.Expected) {
		return observation, ErrConflict
	}
	parent, err := openChildDirectory(store.root, parentName(request.Request))
	if errors.Is(err, unix.ENOENT) {
		if err := store.verifySourceAbsence(ctx, request.Request); err != nil {
			return observation, err
		}
		observation.Presence = SourceRemoved
	} else {
		if err != nil {
			return observation, err
		}
		defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
		if err := store.verifyDeletingParent(ctx, parent, journal); err != nil {
			return observation, err
		}
		if err := requireSourceLayout(parent, *journal.Parent); err != nil {
			return observation, err
		}
		if err := store.discoverDeletingMetadata(parent, journal); err != nil {
			return observation, err
		}
		observation, err = store.discoverDeletingData(parent, journal)
		if err != nil {
			return SourceDiscovery{}, err
		}
		if err := store.verifyDeletingParent(ctx, parent, journal); err != nil {
			return SourceDiscovery{}, err
		}
	}
	verified, err := store.readDelete(request.Request, *request.Cleanup)
	if err != nil || verified.Checksum != journal.Checksum {
		return SourceDiscovery{}, errors.Join(ErrUnknown, err)
	}
	return observation, nil
}

// discoverDeletingMetadata validates still-present owner/source/fresh records
// against the outside journal; authorized cleanup can already have removed them.
func (store *FileStore) discoverDeletingMetadata(parent *os.File, journal deleteRecord) error {
	var owner ownerRecord
	if err := readRecord(parent, "owner.json", &owner); err == nil {
		if journal.Parent == nil || owner != *journal.Parent {
			return ErrUnknown
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	var prepared preparedRecord
	if err := readRecord(parent, "source.json", &prepared); err == nil {
		checksum := prepared.Checksum
		prepared.Checksum = ""
		want, err := recordChecksum(prepared)
		if err != nil || checksum != want || prepared.SchemaVersion != 1 || journal.Source == nil || prepared.Source != *journal.Source {
			return ErrUnknown
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	var fresh freshRecord
	if err := readRecord(parent, "fresh.json", &fresh); err == nil {
		if journal.Fresh == nil || fresh != *journal.Fresh {
			return ErrUnknown
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// discoverDeletingData checks the exact remaining data root, including initial
// empty unpublished ownership, while retaining its distinct partial-delete state.
func (store *FileStore) discoverDeletingData(parent *os.File, journal deleteRecord) (observation SourceDiscovery, resultErr error) {
	data, err := openChildDirectory(parent, "data")
	if errors.Is(err, unix.ENOENT) {
		return SourceDiscovery{Presence: SourceCleanupPartial}, nil
	}
	if err != nil {
		return observation, err
	}
	defer func() { resultErr = errors.Join(resultErr, data.Close()) }()
	identity, err := store.readIdentity(data)
	if err != nil {
		return observation, err
	}
	if !store.sameFilesystem(identity) {
		return observation, ErrUnknown
	}
	if journal.Source != nil {
		source := *journal.Source
		if identity.Stable != source.Data || identity.UID != source.UID || identity.GID != source.GID {
			return observation, ErrUnknown
		}
		return SourceDiscovery{Presence: SourcePresent, Source: &source}, nil
	}
	partial := journal.PartialData
	if partial == nil || identity.Stable != partial.Identity || identity.UID != partial.UID || identity.GID != partial.GID || identity.Mode != partial.Mode {
		return observation, ErrUnknown
	}
	names, err := listNames(data)
	if err != nil || len(names) != 0 {
		return observation, errors.Join(ErrUnknown, err)
	}
	return SourceDiscovery{Presence: SourceOwnedPartial}, nil
}
