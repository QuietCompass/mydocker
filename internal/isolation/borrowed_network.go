package isolation

import (
	"context"
	"errors"
	"fmt"
)

// RunBorrowedNetworkNamespaceSession lends a dedicated disposable OS thread
// to a caller already holding external strong owner authority for namespaceFD.
// It proves nsfs/type/device/inode identity, not process ownership; only the
// enclosing owner-verified callback may supply or retain the borrowed FD.
// A private CLOEXEC duplicate stays open until independent verified restoration
// completes. The original namespace is rejected, and successful setns always
// discards the thread, even when restoration succeeds.
func RunBorrowedNetworkNamespaceSession(ctx context.Context, ops Ops, namespaceFD int, action func(context.Context) error) error {
	return runBorrowedNetworkNamespaceSession(ctx, ops, runtimeThreadLocker{}, namespaceFD, action)
}

// runBorrowedNetworkNamespaceSession injects thread pinning for pure identity,
// cancellation and restoration fault tests without any real namespace entry.
func runBorrowedNetworkNamespaceSession(ctx context.Context, ops Ops, locker osThreadLocker, namespaceFD int, action func(context.Context) error) (result error) {
	if err := validateContext(ctx); err != nil {
		return err
	}
	if err := requireOps(ops); err != nil {
		return err
	}
	if namespaceFD < 0 || action == nil {
		return fmt.Errorf("borrowed network session requires a descriptor and action")
	}
	identity, err := borrowedNetworkIdentity(ops, namespaceFD)
	if err != nil {
		return err
	}
	ownedFD, err := ops.Dup(namespaceFD)
	if err != nil {
		return fmt.Errorf("duplicate borrowed network namespace: %w", err)
	}
	defer func() { result = errors.Join(result, ops.Close(ownedFD)) }()
	if err := verifyBorrowedNetworkIdentity(ops, ownedFD, identity); err != nil {
		return err
	}
	return runLockedHelper(ctx, ops, locker, func(helper *LockedHelper) error {
		if err := validateContext(ctx); err != nil {
			return err
		}
		session, err := beginNamespaceSession(ctx, helper, NamespaceNetwork)
		if err != nil {
			return err
		}
		helper.session = session
		original := session.originals[NamespaceNetwork]
		originalIdentity, err := borrowedNetworkIdentity(ops, original.fd)
		if err != nil {
			return err
		}
		if originalIdentity.Dev == identity.Dev && originalIdentity.Ino == identity.Ino {
			return fmt.Errorf("%w: borrowed target is the original network namespace", ErrUnsafeIdentity)
		}
		if err := verifyBorrowedNetworkIdentity(ops, ownedFD, identity); err != nil {
			return err
		}
		flag, err := namespaceCloneFlag(NamespaceNetwork)
		if err != nil {
			return err
		}
		// Track before entry: even an unexpected failed syscall is followed
		// by verified restoration, with cleanup errors retained by the runner.
		session.joined = append(session.joined, NamespaceNetwork)
		if err := helper.setns(ownedFD, flag); err != nil {
			return fmt.Errorf("join borrowed network namespace: %w", err)
		}
		if err := verifyCurrentBorrowedNetwork(ops, identity); err != nil {
			return err
		}
		session.targets[NamespaceNetwork] = identity.Ino
		actionErr := action(ctx)
		return errors.Join(actionErr, verifyCurrentBorrowedNetwork(ops, identity), verifyBorrowedNetworkIdentity(ops, ownedFD, identity), verifyBorrowedNetworkIdentity(ops, namespaceFD, identity), ctx.Err())
	})
}

// borrowedNetworkIdentity checks positive nsfs device/inode and the exact
// network-namespace descriptor type without manufacturing process ownership.
func borrowedNetworkIdentity(ops Ops, fd int) (FileInfo, error) {
	if err := validateNamespaceFD(ops, fd, NamespaceNetwork, 0); err != nil {
		return FileInfo{}, err
	}
	identity, err := ops.Fstat(fd)
	if err != nil {
		return FileInfo{}, err
	}
	if identity.Dev == 0 || identity.Ino == 0 {
		return FileInfo{}, fmt.Errorf("%w: borrowed namespace has zero device/inode", ErrUnsafeIdentity)
	}
	return identity, nil
}

// verifyBorrowedNetworkIdentity refuses fd replacement or inode/device drift
// while retaining the original validated descriptor for the session lifetime.
func verifyBorrowedNetworkIdentity(ops Ops, fd int, expected FileInfo) error {
	actual, err := borrowedNetworkIdentity(ops, fd)
	if err != nil {
		return err
	}
	if actual.Dev != expected.Dev || actual.Ino != expected.Ino {
		return fmt.Errorf("%w: borrowed network descriptor device/inode changed", ErrUnsafeIdentity)
	}
	return nil
}

// verifyCurrentBorrowedNetwork verifies the joined thread itself and closes
// its temporary nsfs handle, aggregating readback and descriptor-close errors.
func verifyCurrentBorrowedNetwork(ops Ops, expected FileInfo) error {
	fd, err := ops.OpenNamespace("/proc/thread-self/ns/net")
	if err != nil {
		return err
	}
	return errors.Join(verifyBorrowedNetworkIdentity(ops, fd, expected), ops.Close(fd))
}
