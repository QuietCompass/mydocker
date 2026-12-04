//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/bundle"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

// readResourcePresence reads current components under the original attempt
// lock. False with a nil error denotes verified absence through that owner.
func (a *storageActorAttempt) readResourcePresence(ctx context.Context, s *storageActorServer, kind ownership.Kind) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	removed := a.retirement != nil && a.retirement.removed[kind]
	switch kind {
	case ownership.KindStartGate, ownership.KindStreams:
		return a.inspectArtifact(kind, removed)
	case ownership.KindAttemptCgroup:
		present, err := a.inspectCgroup(ctx)
		if err == nil && a.ioIntent == nil && present == (a.retirement != nil && a.retirement.cgroupRemoved) {
			return false, errors.New("cgroup presence differs from original retirement")
		}
		return present, err
	case ownership.KindInitProcess:
		return a.inspectPID1(ctx)
	case ownership.KindPIDNamespace, ownership.KindMountNamespace:
		if handle := a.namespaceHandles[kind]; handle != nil {
			err := handle.Verify(ctx)
			return err == nil, err
		}
		if a.retirement == nil || !a.retirement.removed[ownership.KindMountNamespacePin] {
			return false, errors.New("namespace original missing before release")
		}
		return a.inspectPin(ctx, true)
	case ownership.KindMountNamespacePin:
		return a.inspectPin(ctx, removed)
	case ownership.KindBundle:
		if s.builder == nil {
			return false, errors.New("bundle owner unavailable")
		}
		value, err := s.builder.Get(ctx, a.birth.AttemptID)
		if removed && errors.Is(err, bundle.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		var original bundle.Bundle
		if err := strictjson.Decode(a.bundleResult.Bundle, &original); err != nil {
			return false, err
		}
		if removed || !reflect.DeepEqual(original, value) {
			return false, errors.New("named bundle differs from held publication")
		}
		return true, nil
	case ownership.KindRootfsMount, ownership.KindOverlayMount:
		return a.inspectMount(ctx, kind)
	case ownership.KindSnapshot:
		return a.inspectSnapshot(ctx, s.snapshotter, removed)
	default:
		return false, errors.New("unsupported original resource inspection")
	}
}

// inspectActorNamedIdentity independently opens and consumes one named directory
// before exposing its identity. A failed close invalidates the return value.
func inspectActorNamedIdentity(path string) (quotaPinIdentity, error) {
	f, err := openQuotaPinRoot(path)
	if err != nil {
		return quotaPinIdentity{}, err
	}
	id, readErr := readQuotaPinIdentity(f)
	return id, errors.Join(readErr, f.Close())
}

// inspectCgroup verifies the live named leaf and effective limits under its
// birth-time parent. Only a missing child of that original parent proves absence.
func (a *storageActorAttempt) inspectCgroup(ctx context.Context) (present bool, resultErr error) {
	in := a.inputs
	if in == nil || in.cgroups == nil || in.closeErr != nil || in.groupParentID.Magic != unix.CGROUP2_SUPER_MAGIC {
		return false, errors.New("cgroup birth originals unavailable")
	}
	path := filepath.Dir(in.groupPath)
	parent, err := openQuotaPinRoot(path)
	if err != nil {
		return false, err
	}
	defer func() {
		named, err := inspectActorNamedIdentity(path)
		if named != in.groupParentID {
			err = errors.Join(err, errors.New("cgroup parent changed"))
		}
		resultErr = errors.Join(resultErr, err, parent.Close())
	}()
	parentID, err := readQuotaPinIdentity(parent)
	if err != nil || parentID != in.groupParentID {
		return false, errors.Join(errors.New("original cgroup parent unavailable"), err)
	}
	leaf, err := openStorageActorSpoolChild(parent, filepath.Base(in.groupPath), true)
	if errors.Is(err, unix.ENOENT) && in.group == nil {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { resultErr = errors.Join(resultErr, leaf.Close()) }()
	id, err := readQuotaPinIdentity(leaf)
	if err != nil || id != in.groupID {
		return false, errors.Join(errors.New("named cgroup differs from original"), err)
	}
	if in.group != nil {
		held, err := readQuotaPinIdentity(in.group)
		if err != nil || held != id {
			return false, errors.Join(errors.New("held cgroup changed"), err)
		}
	}
	want, err := validateCgroupReceipt(providerapi.OwnedReceiptRequest{Owner: a.birth.Owner, Receipt: a.birth.Cgroup}, ownership.KindAttemptCgroup)
	if err != nil || want.effective == nil {
		return false, errors.Join(errors.New("cgroup limits missing"), err)
	}
	actual, err := in.cgroups.ReadEffectiveLimits(ctx, a.birth.SandboxID, a.birth.AttemptID)
	if err != nil || !actual.Equal(*want.effective) {
		return false, errors.Join(errors.New("effective cgroup limits changed"), err)
	}
	after, err := inspectActorNamedIdentity(in.groupPath)
	if err != nil || after != id {
		return false, errors.Join(errors.New("cgroup changed during inspection"), err)
	}
	return true, nil
}

// inspectArtifact reads a single Gate or Streams inode. Its sibling can already
// have been removed. Only ENOENT under the original directory is accepted after
// the actual same-instance unlink and consuming FD close.
func (a *storageActorAttempt) inspectArtifact(kind ownership.Kind, removed bool) (present bool, resultErr error) {
	owned := a.artifacts
	if owned == nil || owned.unknown != nil {
		return false, errors.New("artifact originals unavailable")
	}
	index := 0
	if kind == ownership.KindStreams {
		index = 1
	}
	record := owned.records[index]
	if record.Kind != kind || record.Owner != a.birth.Owner {
		return false, errors.New("artifact original belongs to another resource")
	}
	rootID, err := inspectActorNamedIdentity(owned.runtimeRoot)
	if err != nil || rootID != owned.rootID {
		return false, errors.Join(errors.New("artifact root changed"), err)
	}
	parent, err := openQuotaPinRoot(owned.paths.OwnerRoot)
	if err != nil {
		return false, err
	}
	defer func() {
		named, parentErr := inspectActorNamedIdentity(owned.paths.OwnerRoot)
		root, rootErr := inspectActorNamedIdentity(owned.runtimeRoot)
		if named != owned.ownerID || root != owned.rootID {
			parentErr = errors.Join(parentErr, errors.New("artifact directory changed during inspection"))
		}
		resultErr = errors.Join(resultErr, parentErr, rootErr, parent.Close())
	}()
	parentID, err := readQuotaPinIdentity(parent)
	if err != nil || parentID != owned.ownerID {
		return false, errors.Join(errors.New("artifact parent changed"), err)
	}
	named, err := openStorageActorSpoolChild(parent, localIDFor(kind)+".json", false)
	if removed && errors.Is(err, unix.ENOENT) && owned.files[index] == nil {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { resultErr = errors.Join(resultErr, named.Close()) }()
	if removed || owned.files[index] == nil {
		return false, errors.New("retired artifact name reused or original lost")
	}
	for _, file := range []*os.File{owned.files[index], named} {
		actual, err := readStorageActorArtifact(file, owned.identities[index], parentID)
		if err != nil || actual != record {
			return false, errors.Join(errors.New("artifact record differs from original"), err)
		}
	}
	return true, nil
}

// inspectPID1 uses the non-consuming original clone pidfd while it is alive.
// Absence requires the sole reap and both output/control EOFs on that same object.
func (a *storageActorAttempt) inspectPID1(ctx context.Context) (bool, error) {
	c := a.child
	if c == nil {
		return false, errors.New("original child unavailable")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.anchor == nil || c.uncertain != nil || c.diagnosticError != "" {
		return false, errors.New("original child is uncertain")
	}
	if c.closed && c.anchor.Released() && c.terminal.PID == c.anchor.Identity().PID && c.diagnosticEOF && c.outputEOF && c.pidfd == -1 && c.input == nil && c.output == nil && c.diagnostic == nil {
		return false, nil
	}
	if c.closed || c.anchor.Released() {
		return false, errors.New("incomplete original child closure")
	}
	_, ended, err := c.anchor.ObserveExit(ctx)
	if err != nil || ended {
		return false, errors.Join(errors.New("original PID1 exited before closure"), err)
	}
	if err := validateStorageActorNewbornFrame(c.ready, c.birth, c.anchor.Identity()); err != nil {
		return false, err
	}
	return true, nil
}

// inspectPin compares the actual nsfs pin, or the original bare leaf after
// unmount, beneath the original controller directory.
func (a *storageActorAttempt) inspectPin(ctx context.Context, removed bool) (bool, error) {
	p := a.rawPin
	if p == nil || a.pinOwner == nil || a.pinOwner.pin != p {
		return false, errors.New("original pin owner unavailable")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.actor != a.pinOwner || p.reopened || p.tainted || p.closeErr != nil || len(p.records) == 0 {
		return false, errors.New("original pin history uncertain")
	}
	if !removed {
		if err := p.verifyRecords(ctx); err != nil {
			return false, err
		}
		err := p.observePin(ctx)
		return err == nil, err
	}
	// Removing the outer private ext4 mount changes only the two mount IDs
	// on the original directory, record inodes and underlying bare leaf.
	return false, a.pinMount.verifyReleased(ctx, p)
}
