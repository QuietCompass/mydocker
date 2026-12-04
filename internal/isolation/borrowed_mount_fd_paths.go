package isolation

import (
	"context"
	"errors"
	"fmt"
	"strconv"
)

// borrowedMountFDPathOps keeps the original task-directory resolver separate
// from legacy mount sessions. No operation opens the entered root's /proc.
type borrowedMountFDPathOps interface {
	readMountProcTask(context.Context, int) (int, uint64, error)
	openMountProcFDs(int) (int, error)
	openMountProcFD(int, int) (int, error)
	changeMountCWD(int) error
}

// WithProcFDPaths lends fixed fd/N names only to a synchronous mount syscall
// caller. It temporarily uses this locked helper's retained original proc task
// directory as cwd in its private CLONE_FS context. Callers must not fork,
// reenter any session method, retain the names as authority, or close any FD.
// Root and namespace never change; cwd is restored and checked before return.
// Every private duplicate is consumed once; any error permanently taints this
// session and prevents source completion, later borrowing or retirement.
func (session *BorrowedMountSession) WithProcFDPaths(ctx context.Context, descriptors []int, action func([]string) error) (resultErr error) {
	if err := validateContext(ctx); err != nil {
		return err
	}
	if session == nil || !session.active {
		return ErrClosed
	}
	if err := session.helper.checkThread(); err != nil {
		return err
	}
	// Install uncertainty retention before the first observation that opens a
	// temporary descriptor: even its failed Close must forbid another effect.
	defer func() {
		if resultErr != nil {
			session.fdPathsErr = errors.Join(session.fdPathsErr, resultErr)
		}
	}()
	if err := session.verify(ctx); err != nil {
		return err
	}
	if action == nil || len(descriptors) == 0 || len(descriptors) > 16 {
		return errors.New("borrowed FD paths require a bounded synchronous action")
	}
	ops, ok := session.ops.(borrowedMountFDPathOps)
	if !ok || !session.helper.fsPrivate || !session.helper.tainted {
		return errors.New("borrowed FD paths require a private disposable filesystem context")
	}
	if err := session.verifyProc(); err != nil {
		return err
	}
	tid, start, err := ops.readMountProcTask(ctx, session.procFD)
	if err != nil || tid != session.helper.threadID || start == 0 {
		return errors.Join(errors.New("borrowed FD resolver task identity differs"), err)
	}
	fdDirectory, err := ops.openMountProcFDs(session.procFD)
	if err != nil {
		return err
	}
	owned := []int{fdDirectory}
	changed := false
	defer func() {
		// Restore even after an uncertain fchdir, error, cancellation or panic.
		if changed {
			restoreErr := verifyMountDirectory(session.ops, session.rootFD, session.rootIdentity)
			if restoreErr == nil {
				restoreErr = ops.changeMountCWD(session.rootFD)
			}
			if restoreErr == nil {
				restoreErr = errors.Join(verifyMountFSLocation(session.ops, session.mountOps, true, session.rootIdentity), verifyMountFSLocation(session.ops, session.mountOps, false, session.rootIdentity))
			}
			resultErr = errors.Join(resultErr, restoreErr)
		}
		session.fdPathsActive = false
		resultErr = errors.Join(resultErr, session.fdPathsErr)
		for index := len(owned) - 1; index >= 0; index-- {
			resultErr = errors.Join(resultErr, session.ops.Close(owned[index]))
		}
		resultErr = errors.Join(resultErr, ctx.Err())
		if resultErr == nil {
			resultErr = session.verify(context.Background())
		}
	}()
	fdIdentity, err := mountDirectoryIdentity(session.ops, fdDirectory)
	if err != nil {
		return err
	}
	fs, err := session.ops.FstatFS(fdDirectory)
	if err != nil || fs.Type != borrowedProcFSMagic || fdIdentity.Dev != session.procIdentity.Dev || fdIdentity.MountID != session.procIdentity.MountID {
		return errors.Join(errors.New("borrowed FD resolver directory is not original procfs"), err)
	}
	seen := make(map[int]bool)
	identities := make([]mountSessionDirectoryIdentity, len(descriptors))
	paths := make([]string, len(descriptors))
	for index, fd := range descriptors {
		if fd < 3 || seen[fd] {
			return errors.New("borrowed FD source is invalid or repeated")
		}
		seen[fd] = true
		identity, err := mountDirectoryIdentity(session.ops, fd)
		if err != nil {
			return err
		}
		identities[index] = identity
		duplicate, err := session.ops.Dup(fd)
		if err != nil {
			return err
		}
		owned = append(owned, duplicate)
		if err := verifyMountDirectory(session.ops, duplicate, identity); err != nil {
			return err
		}
		resolved, err := ops.openMountProcFD(fdDirectory, duplicate)
		if err != nil {
			return err
		}
		err = errors.Join(verifyMountDirectory(session.ops, resolved, identity), session.ops.Close(resolved))
		if err != nil {
			return err
		}
		paths[index] = "fd/" + strconv.Itoa(duplicate)
	}
	if err := errors.Join(session.verify(ctx), verifyMountDirectory(session.ops, fdDirectory, fdIdentity)); err != nil {
		return err
	}
	session.fdPathsActive = true
	changed = true
	if err := ops.changeMountCWD(session.procFD); err != nil {
		return err
	}
	if err := errors.Join(session.verifyCurrentNamespace(session.namespace), verifyMountFSLocation(session.ops, session.mountOps, true, session.rootIdentity), verifyMountFSLocation(session.ops, session.mountOps, false, session.procIdentity)); err != nil {
		return err
	}
	resultErr = runHelperAction(session.helper, func(*LockedHelper) error { return action(append([]string(nil), paths...)) })
	for index, fd := range descriptors {
		resultErr = errors.Join(resultErr, verifyMountDirectory(session.ops, fd, identities[index]), verifyMountDirectory(session.ops, owned[index+1], identities[index]))
	}
	endTID, endStart, readErr := ops.readMountProcTask(context.Background(), session.procFD)
	if endTID != tid || endStart != start {
		readErr = errors.Join(readErr, fmt.Errorf("borrowed FD resolver task changed"))
	}
	return errors.Join(resultErr, readErr, verifyMountDirectory(session.ops, fdDirectory, fdIdentity), session.verifyProc(), session.verifyCurrentNamespace(session.namespace), verifyMountFSLocation(session.ops, session.mountOps, true, session.rootIdentity), verifyMountFSLocation(session.ops, session.mountOps, false, session.procIdentity))
}
