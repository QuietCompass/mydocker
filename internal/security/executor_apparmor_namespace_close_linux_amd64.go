//go:build linux && amd64

package security

import (
	"errors"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// executorAANamespaceCloseOps is a private syscall seam. Only the concrete
// kernel backend is constructed in production; callers cannot inject proof.
type executorAANamespaceCloseOps interface {
	verify() error
	reaped() error
	namespace() error
	policy() error
	remove() error
	close(*os.File) error
}

type systemExecutorAANamespaceClose struct {
	owner *ExecutorAppArmorNamespaceOwner
}

// closeNamespace orders original checks, one removal, then consuming closes.
// Every read/effect/Close error is sticky and suppresses all future effects.
// The caller holds owner.mu; no boolean can replace original-pidfd observations.
func (owner *ExecutorAppArmorNamespaceOwner) closeNamespace(runtime bool) (result error) {
	if owner.closeAttempted {
		return owner.closeErr
	}
	if owner.unknown != nil {
		return owner.unknown
	}
	if runtime {
		if !owner.born || owner.runtimePIDFD == nil || owner.runtimeNamespace == nil || owner.runtimeStart == 0 {
			return errors.New("AppArmor runtime lacks retained birth originals")
		}
	} else if owner.born || owner.loaded {
		return errors.New("AppArmor namespace may have runtime references")
	}
	ops := owner.closeOperations
	if ops == nil {
		ops = systemExecutorAANamespaceClose{owner}
	}
	defer func() {
		if result != nil {
			owner.unknown = errors.Join(owner.unknown, result)
		}
	}()
	if err := ops.verify(); err != nil {
		return err
	}
	if runtime {
		if err := ops.reaped(); err != nil {
			return err
		}
		if err := ops.namespace(); err != nil {
			return err
		}
	}
	if err := ops.policy(); err != nil {
		return err
	}
	if err := ops.verify(); err != nil {
		return err
	}
	if runtime {
		if err := ops.reaped(); err != nil {
			return err
		}
	}
	owner.closeAttempted = true
	defer func() { owner.closeErr = result }()
	if err := ops.remove(); err != nil {
		return err
	}
	for _, slot := range []**os.File{&owner.runtimePIDFD, &owner.runtimeNamespace, &owner.child, &owner.namespaces, &owner.parent} {
		file := *slot
		*slot = nil
		if file != nil {
			result = errors.Join(result, ops.close(file))
		}
	}
	return result
}

// verify checks held parent/child and the current path through the original parent.
func (ops systemExecutorAANamespaceClose) verify() error { return ops.owner.verifyObjects() }

// reaped reads the original clone pidfd rather than reopening the saved PID.
func (ops systemExecutorAANamespaceClose) reaped() error { return ops.owner.runtimePIDFDBound(true) }

// namespace rechecks the retained runtime nsfs object even after PID1 reaping.
func (ops systemExecutorAANamespaceClose) namespace() error {
	actual, err := executorAAKernelObject(ops.owner.runtimeNamespace, unix.NSFS_MAGIC, unix.S_IFREG)
	if err != nil || actual != ops.owner.runtimeNamespaceObject {
		return errors.Join(errors.New("AppArmor runtime PID namespace original differs"), err)
	}
	return nil
}

// policy compares the full original profile graph, or the untouched empty birth
// revision. An emptied/replaced namespace is never interpreted as original.
func (ops systemExecutorAANamespaceClose) policy() error {
	owner := ops.owner
	if owner.loaded {
		actual, err := owner.snapshot(owner.original.Policy, owner.compiled, owner.original.KernelFeaturesSHA256)
		if err != nil {
			return err
		}
		if !executorAAOriginalEqual(actual, owner.original) {
			return errors.New("AppArmor runtime policy changed before removal")
		}
		return nil
	}
	revision, err := owner.emptyRevision()
	if err != nil || owner.initialRevision == "" || revision != owner.initialRevision {
		return errors.Join(errors.New("AppArmor empty original namespace changed"), err)
	}
	return nil
}

// remove acts only through the retained namespace directory after all originals
// have been rechecked. An error is never retried against a potentially new path.
func (ops systemExecutorAANamespaceClose) remove() error {
	return executorAAControl(ops.owner.namespaces, func(fd int) error { return unix.Unlinkat(fd, ops.owner.name, unix.AT_REMOVEDIR) })
}

// close consumes one already-cleared owner slot; a kernel error cannot cause retry.
func (ops systemExecutorAANamespaceClose) close(file *os.File) error { return file.Close() }

// executorAARevisionAdvance accepts exactly one successful load's increment of
// the original independent child namespace revision, not merely any new value.
func executorAARevisionAdvance(before, after string) error {
	parse := func(raw string) (uint64, error) {
		if len(raw) < 2 || raw[len(raw)-1] != '\n' {
			return 0, errors.New("AppArmor revision line incomplete")
		}
		value, err := strconv.ParseUint(raw[:len(raw)-1], 10, 63)
		if err != nil || strconv.FormatUint(value, 10)+"\n" != raw {
			return 0, errors.New("AppArmor revision noncanonical")
		}
		return value, nil
	}
	if before == executorAAFSMissingFirstEvent {
		if after == "1\n" {
			return nil
		}
		return errors.New("first AppArmor load lacks an observed revision one")
	}
	old, err := parse(before)
	if err != nil {
		return err
	}
	next, err := parse(after)
	if err != nil {
		return err
	}
	if old == uint64(1<<63-1) || next != old+1 {
		return errors.New("AppArmor child load revision did not advance exactly once")
	}
	return nil
}

// VerifyReleased confirms the original runtime owner completed its consuming
// Close and its child is still absent beneath the original AppArmor parent.
// The actor lends its retained parent FD only for this read; no name is removed.
func (owner *ExecutorAppArmorNamespaceOwner) VerifyReleased(parent *os.File) (resultErr error) {
	if owner == nil || parent == nil {
		return errors.New("released AppArmor original unavailable")
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if !owner.born || !owner.closeAttempted || owner.closeErr != nil || owner.unknown != nil || owner.runtimePIDFD != nil || owner.runtimeNamespace != nil || owner.child != nil || owner.namespaces != nil || owner.parent != nil || !executorAANamespaceName(owner.name) {
		return errors.New("AppArmor runtime retirement was not completed")
	}
	actual, err := executorAAObject(parent, unix.S_IFDIR)
	if err != nil || actual != owner.parentObject {
		return errors.Join(errors.New("released AppArmor parent changed"), err)
	}
	names, err := executorAAOpen(parent, "namespaces", unix.O_RDONLY|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, names.Close()) }()
	actual, err = executorAAObject(names, unix.S_IFDIR)
	if err != nil || actual != owner.namespacesObject {
		return errors.Join(errors.New("released AppArmor namespaces original changed"), err)
	}
	var st unix.Stat_t
	err = unix.Fstatat(int(names.Fd()), owner.name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if !errors.Is(err, unix.ENOENT) {
		return errors.Join(errors.New("released AppArmor namespace is present or unavailable"), err)
	}
	return nil
}
