package storagequota

import (
	"errors"
	"fmt"
)

const directoryAllowedInitialFlags uint32 = 0xe0

// DirectoryIdentity identifies a directory inside the reservation's filesystem.
// Generation is explicit even when zero; a pathname or current device is not identity.
type DirectoryIdentity struct {
	Inode      uint64 `json:"inode"`
	Generation uint32 `json:"generation"`
}

// FreshDirectory records the original empty inode and its permitted default
// project flags before labeling. The source/snapshot creator owns its lifetime.
type FreshDirectory struct {
	Identity     DirectoryIdentity `json:"identity"`
	InitialFlags uint32            `json:"initial_flags"`
}

// DirectoryBinding repeats already-durable source/snapshot fresh-leaf evidence.
// Its digests link the original parent's owner and fresh journal, not mutable data.
// Trusted callers must validate both original records against Reservation before
// invoking the manager; these checksums are not authentication or public inputs.
type DirectoryBinding struct {
	SchemaVersion      uint32            `json:"schema_version"`
	ParentOwnerSHA256  string            `json:"parent_owner_sha256"`
	FreshJournalSHA256 string            `json:"fresh_journal_sha256"`
	Parent             DirectoryIdentity `json:"parent"`
	Leaves             [2]FreshDirectory `json:"leaves"`
}

// ValidateFor requires distinct original parent/leaf identities and the complete
// fixed scope layout; Workspace has one data leaf and an explicitly zero second slot.
func (binding DirectoryBinding) ValidateFor(reservation Reservation) error {
	if err := reservation.Validate(); err != nil {
		return err
	}
	return binding.validate(reservation.Intent.Policy.Scope, reservation.Root.Inode)
}

// validate checks only durable graph structure; the manager separately verifies
// private ownership, emptiness, live filesystem/mount identity and original attributes.
func (binding DirectoryBinding) validate(scope Scope, rootInode uint64) error {
	if binding.SchemaVersion != 1 || !canonicalHex(binding.ParentOwnerSHA256, 32, true) || !canonicalHex(binding.FreshJournalSHA256, 32, true) || binding.Parent.Inode == 0 || binding.Parent.Inode == rootInode {
		return fmt.Errorf("%w: directory binding lacks original private parent evidence", ErrUnknown)
	}
	count := directoryCount(scope)
	if count == 0 {
		return errors.New("directory binding has an unsupported quota scope")
	}
	for i := 0; i < count; i++ {
		leaf := binding.Leaves[i]
		if leaf.Identity.Inode == 0 || leaf.Identity.Inode == rootInode || leaf.Identity.Inode == binding.Parent.Inode || leaf.InitialFlags&^directoryAllowedInitialFlags != 0 {
			return fmt.Errorf("%w: directory binding lacks a fresh distinct default-project inode", ErrUnknown)
		}
		if i != 0 && leaf.Identity.Inode == binding.Leaves[0].Identity.Inode {
			return fmt.Errorf("%w: upper and work share one inode", ErrUnknown)
		}
	}
	if count == 1 && binding.Leaves[1] != (FreshDirectory{}) {
		return fmt.Errorf("%w: Workspace binding contains a second directory", ErrUnknown)
	}
	return nil
}

// directoryCount fixes the storage scopes to one data or two upper/work leaves.
func directoryCount(scope Scope) int {
	switch scope {
	case WorkspaceData:
		return 1
	case AttemptUpperWork:
		return 2
	default:
		return 0
	}
}

// DirectoryAuthority is a synchronized quota-label checkpoint for the exact
// reservation and original fresh-directory graph. Source/snapshot publication,
// final UID/GID/mode, mount readiness and execution guard remain separate proofs.
type DirectoryAuthority struct {
	SchemaVersion uint32           `json:"schema_version"`
	Reservation   Reservation      `json:"reservation"`
	Binding       DirectoryBinding `json:"binding"`
}

// Validate rejects incomplete or unsupported directory authority before a caller
// binds it into its own source/snapshot record; it does not inspect live quota.
func (authority DirectoryAuthority) Validate() error {
	if authority.SchemaVersion != 1 {
		return errors.New("unsupported directory quota authority schema")
	}
	return authority.Binding.ValidateFor(authority.Reservation)
}
