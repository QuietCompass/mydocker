//go:build linux

package mount

import "errors"

var (
	// ErrUnsafeRoot reports a mount-manager root that is not a private, owner-bound directory.
	ErrUnsafeRoot = errors.New("unsafe mount root")
	// ErrUnsafePath reports an ambiguous, escaping, symlinked, or otherwise unmanaged mount path.
	ErrUnsafePath = errors.New("unsafe mount path")
	// ErrForeignOwner reports a target whose persisted intent belongs to another lifecycle owner.
	ErrForeignOwner = errors.New("mount target belongs to another owner")
	// ErrUnknownMount reports host state that cannot be proven to match a persisted mount intent.
	ErrUnknownMount = errors.New("mount state is unknown")
	// ErrBusy reports a normal unmount refused by the kernel because the mount remains in use.
	ErrBusy = errors.New("mount is busy")
	// ErrCorruptIntent reports a malformed, tampered, or unsupported persisted mount intent.
	ErrCorruptIntent = errors.New("mount intent is corrupt")
	// ErrClosed reports use of a manager after its retained directory descriptors were closed.
	ErrClosed = errors.New("mount manager is closed")
)
