package bundle

import "errors"

var (
	// ErrReferenceClosure means a temporary bundle/rootfs reference did not confirm
	// Close; callers must not claim a closed reference domain or retry that FD.
	ErrReferenceClosure = errors.New("bundle temporary reference closure unconfirmed")
	// ErrNotFound means no published bundle exists for the requested Attempt.
	ErrNotFound = errors.New("bundle not found")
	// ErrConflict means an Attempt already owns a bundle produced from different immutable input.
	ErrConflict = errors.New("bundle input conflicts with published bundle")
	// ErrCorrupt means published bundle data, ownership, or its checksum cannot be trusted.
	ErrCorrupt = errors.New("bundle is corrupt")
	// ErrUnsafeRoot means a managed directory or rootfs path failed its ownership or path policy.
	ErrUnsafeRoot = errors.New("unsafe bundle path")
	// ErrDurability means publication may have succeeded but required synchronization did not.
	ErrDurability = errors.New("bundle durability is uncertain")
	// ErrBusy means bundle removal lacks verified runtime-not-using evidence.
	ErrBusy = errors.New("bundle may still be in use")
	// ErrClosed means an operation was attempted after the builder released its directory descriptors.
	ErrClosed = errors.New("bundle builder is closed")
)
