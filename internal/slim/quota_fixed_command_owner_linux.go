//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/mount"
	"mydocker/internal/operation"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
)

// quotaFixedCommandOps allows pure tests to replace privileged observations/effects.
// Production construction installs concrete mount, proc and Close operations.
type quotaFixedCommandOps struct {
	unmountOverlay func(context.Context, *isolation.BorrowedMountSession, snapshot.QuotaNamespaceExposure, snapshot.QuotaNamespaceCompletion) (mount.QuotaNamespaceUnmount, error)
	unmount        func(string, int) error
	mountinfo      func() ([]byte, error)
}

// quotaFixedCommandOwner serializes birth through irreversible namespace release
// and real allocator retirement. It never issues a reusable reference-free token.
type quotaFixedCommandOwner struct {
	mu                             sync.Mutex
	pin                            *quotaNamespacePin
	child                          *quotaFixedCommandProcess
	journal                        *quotaFixedCommandJournal
	group                          *os.File
	store                          *snapshot.FileSnapshotter
	request                        snapshot.QuotaRequest
	prepared                       snapshot.QuotaNamespaceExposure
	complete                       snapshot.QuotaNamespaceCompletion
	unmounted                      mount.QuotaNamespaceUnmount
	ops                            quotaFixedCommandOps
	cleanup                        snapshot.QuotaCleanupRequest
	started, leased, leaseConsumed bool
	uncertain                      error
	release                        snapshot.QuotaNamespaceRelease
	closed                         bool
	closeErr                       error
	rootfsIntent                   snapshot.QuotaNamespaceRootfsIntent
	write                          mount.QuotaFixedWriteObservation
	rootfs                         snapshot.QuotaNamespaceRuntimeRootfs
}

// newQuotaFixedCommandOwner adopts only a fresh fixed PID1/E session through
// original factory-owned handles; no stopped childless qualification is reused.
func newQuotaFixedCommandOwner(ctx context.Context, pin *quotaNamespacePin, child *quotaFixedCommandProcess, group *os.File) (_ *quotaFixedCommandOwner, resultErr error) {
	if pin == nil || pin.intent.Version != quotaRuntimePinIntentVersion || child == nil || group == nil || child.verifyLive(ctx) != nil || child.started || child.ready.Action != "ready" || validateQuotaFixedSession(nil, child.ready.Session, "ready") != nil {
		return nil, errors.New("fixed quota owner lacks original live PID1/E")
	}
	identity := child.anchor.Identity()
	if identity.PID != pin.intent.Init.PID || identity.Start != pin.intent.Init.StartTime || identity.BootID != pin.intent.Init.BootID {
		return nil, errors.New("fixed PID1 differs from pin original")
	}
	pin.mu.Lock()
	defer pin.mu.Unlock()
	id, err := pin.ops.identity(group)
	if err != nil || id != pin.intent.Cgroup {
		return nil, errors.Join(errors.New("fixed quota cgroup original differs"), err)
	}
	journal, err := createQuotaFixedCommandJournal(ctx, pin)
	if err != nil {
		return nil, err
	}
	owner := &quotaFixedCommandOwner{pin: pin, child: child, journal: journal, group: group, ops: quotaFixedCommandOps{unmount: unix.Unmount, mountinfo: func() ([]byte, error) { return readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20) }}}
	owner.ops.unmountOverlay = func(ctx context.Context, session *isolation.BorrowedMountSession, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion) (mount.QuotaNamespaceUnmount, error) {
		return mount.UnmountQuotaNamespaceFixedRootfs(ctx, session, prepared, complete, owner.rootfs)
	}
	if err := owner.verifyLiveGroup(ctx); err != nil {
		return nil, errors.Join(err, journal.close())
	}
	if err := journal.append(ctx, "birth", struct {
		Child             isolation.CommandAnchorIdentity
		Ready             quotaFixedFrame
		PinBirth, Private quotaPinRecord
	}{identity, child.ready, pin.records[0], pin.records[1]}); err != nil {
		return nil, errors.Join(err, journal.close())
	}
	pin.fixed = owner
	return owner, nil
}

// verifyGroup rechecks the original cgroup and bounded empty membership as a
// supporting observation only; child wait/FD ownership provides the provenance.
func (owner *quotaFixedCommandOwner) verifyGroup(ctx context.Context) error {
	return owner.verifyGroupMembers(ctx, "")
}

// verifyGroupMembers requires exact live-child or empty membership, with no
// descendants, using only original held and independently reopened cgroup FDs.
func (owner *quotaFixedCommandOwner) verifyGroupMembers(ctx context.Context, expected string) (resultErr error) {
	if owner.group == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("fixed-command cgroup original unavailable")
	}
	pin := owner.pin
	id, err := pin.ops.identity(owner.group)
	if err != nil || id != pin.intent.Cgroup {
		return errors.Join(errors.New("fixed-command original cgroup changed"), err)
	}
	path := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(pin.intent.Init.CgroupPath, "/"))
	named, err := pin.ops.openRoot(path)
	if err != nil {
		return err
	}
	actual, err := pin.ops.identity(named)
	err = errors.Join(err, pin.ops.close(named))
	if err != nil || actual != id {
		return errors.Join(errors.New("fixed-command named cgroup changed"), err)
	}
	fd, err := unix.Openat(int(owner.group.Fd()), "cgroup.procs", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "fixed-command-cgroup-members")
	raw, readErr := io.ReadAll(io.LimitReader(f, 4097))
	closeErr := pin.ops.close(f)
	if readErr != nil || string(raw) != expected || len(raw) > 4096 || closeErr != nil {
		return errors.Join(errors.New("fixed-command original cgroup is not empty"), readErr, closeErr)
	}
	// A same-scope descendant cgroup would invalidate the fixed-child model.
	listFD, err := unix.Openat(int(owner.group.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	directory := os.NewFile(uintptr(listFD), "fixed-command-cgroup-inventory")
	entries, readErr := directory.Readdirnames(257)
	if readErr != nil && !errors.Is(readErr, io.EOF) || len(entries) > 256 {
		return errors.Join(errors.New("cgroup inventory incomplete"), readErr, pin.ops.close(directory))
	}
	tail, endErr := directory.Readdirnames(1)
	if len(tail) != 0 || !errors.Is(endErr, io.EOF) {
		return errors.Join(errors.New("cgroup inventory did not reach EOF"), endErr, pin.ops.close(directory))
	}
	for _, name := range entries {
		var st unix.Stat_t
		if err := unix.Fstatat(listFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil || st.Mode&unix.S_IFMT == unix.S_IFDIR {
			return errors.Join(errors.New("fixed-command cgroup has descendant or unknown entry"), err, pin.ops.close(directory))
		}
	}
	if err := pin.ops.close(directory); err != nil {
		return err
	}
	return ctx.Err()
}

// createOverlay consumes the fresh source while the original E is still live
// and has no C. It preserves v2 originals and never uses the host mount catalog.
func (owner *quotaFixedCommandOwner) createOverlay(ctx context.Context, store *snapshot.FileSnapshotter, request snapshot.QuotaRequest, target string) (result snapshot.QuotaNamespaceCompletion, resultErr error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if resultErr != nil {
			owner.uncertain = resultErr
			result = snapshot.QuotaNamespaceCompletion{}
		}
	}()
	if owner.uncertain != nil || owner.started || len(owner.journal.records) != 1 || target != "/workspace" || owner.child.started {
		return result, errors.New("fixed quota source birth unavailable")
	}
	if err := owner.journal.verify(ctx); err != nil {
		return result, err
	}
	if err := owner.verifyLiveGroup(ctx); err != nil {
		return result, err
	}
	owner.started = true
	owner.store = store
	owner.request = request
	complete, err := createQuotaNamespaceOverlayFixed(ctx, store, request, owner.pin, owner, target)
	if err != nil {
		return result, err
	}
	inventory, err := store.QuotaInventory(ctx)
	if err != nil {
		return result, err
	}
	found := false
	for _, entry := range inventory.Entries {
		if entry.Request != request {
			continue
		}
		if found || entry.NamespacePrepared == nil || entry.NamespaceComplete == nil || *entry.NamespaceComplete != complete {
			return result, errors.New("fixed quota source completion differs")
		}
		owner.prepared = *entry.NamespacePrepared
		found = true
	}
	if !found {
		return result, errors.New("fixed quota source original missing")
	}
	owner.complete = complete
	if err := owner.journal.append(ctx, "overlay-created", struct {
		Request  snapshot.QuotaRequest
		Prepared snapshot.QuotaNamespaceExposure
		Complete snapshot.QuotaNamespaceCompletion
	}{request, owner.prepared, complete}); err != nil {
		return result, err
	}
	return complete, nil
}

// prepareRootfs records intent before changing root permissions or creating the
// fixed data directory. Every session restore and FD Close precedes readiness.
func (owner *quotaFixedCommandOwner) prepareRootfs(ctx context.Context) (resultErr error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if resultErr != nil {
			owner.uncertain = resultErr
		}
	}()
	if owner.uncertain != nil || len(owner.journal.records) != 2 || owner.child.started {
		return errors.New("fixed rootfs preparation unavailable")
	}
	if err := owner.verifyLiveGroup(ctx); err != nil {
		return err
	}
	intent, err := snapshot.NewQuotaNamespaceRootfsIntent(owner.prepared, owner.complete)
	if err != nil {
		return err
	}
	if err := owner.journal.append(ctx, "rootfs-prepared", intent); err != nil {
		return err
	}
	owner.rootfsIntent = intent
	value, err := owner.store.WithQuotaNamespaceFixedRootfs(ctx, owner.request, func(original snapshot.QuotaNamespaceRootfsIntent) (value snapshot.QuotaNamespaceRuntimeRootfs, resultErr error) {
		if original != intent {
			return value, errors.New("Snapshot metadata intent differs from original owner")
		}
		resultErr = owner.pin.borrowFixedOwned(ctx, owner, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
			var err error
			value, err = mount.PrepareQuotaNamespaceFixedRootfs(ctx, session, owner.prepared, owner.complete, original)
			return err
		})
		return value, resultErr
	})
	if err != nil {
		return err
	}
	if err := owner.verifyLiveGroup(ctx); err != nil {
		return err
	}
	if err := value.ValidateFor(owner.prepared, owner.complete, owner.request.Reservation); err != nil {
		return err
	}
	owner.rootfs = value
	return owner.journal.append(ctx, "rootfs-ready", value)
}

// runCommand persists the irreversible command gate, then uses only the actual
// PID1 session to write/read/close the fixed 4096-byte quota file once.
func (owner *quotaFixedCommandOwner) runCommand(ctx context.Context) (resultErr error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if resultErr != nil {
			owner.uncertain = resultErr
		}
	}()
	if owner.uncertain != nil || len(owner.journal.records) != 4 || owner.child.started || owner.rootfs.ValidateFor(owner.prepared, owner.complete, owner.request.Reservation) != nil {
		return errors.New("fixed C lacks complete rootfs metadata")
	}
	if err := owner.journal.verify(ctx); err != nil {
		return err
	}
	if err := owner.verifyLiveGroup(ctx); err != nil {
		return err
	}
	if err := owner.journal.append(ctx, "command-started", owner.rootfs.Checksum); err != nil {
		return err
	}
	if err := owner.child.run(ctx, owner.rootfs); err != nil {
		return err
	}
	if err := owner.verifyLiveGroup(ctx); err != nil {
		return err
	}
	var observed mount.QuotaFixedWriteObservation
	if err := owner.pin.borrowFixedOwned(ctx, owner, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
		var err error
		observed, err = mount.ReadQuotaNamespaceFixedWrite(ctx, session, owner.prepared, owner.complete, owner.rootfs)
		return err
	}); err != nil {
		return err
	}
	if err := owner.verifyLiveGroup(ctx); err != nil {
		return err
	}
	owner.write = observed
	return owner.journal.append(ctx, "command-written", struct {
		Session quotaFixedFrame
		Write   mount.QuotaFixedWriteObservation
	}{owner.child.last, observed})
}

// cleanupQuota freezes this actual command owner before normal process exit,
// then tears down the original mount and namespace before any data deletion.
func (owner *quotaFixedCommandOwner) cleanupQuota(ctx context.Context, request snapshot.QuotaCleanupRequest) (authority storagequota.RetirementAuthority, resultErr error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if resultErr != nil {
			owner.uncertain = resultErr
			authority = storagequota.RetirementAuthority{}
		}
	}()
	if owner.uncertain != nil || owner.cleanup.OperationID != "" || request.Validate() != nil || request.Preparation != owner.request || len(owner.journal.records) != 6 || owner.write.RootfsSHA256 != owner.rootfs.Checksum {
		return authority, errors.New("fixed quota cleanup unavailable or request differs")
	}
	owner.cleanup = request
	if err := owner.journal.append(ctx, "cleanup-prepared", request); err != nil {
		return authority, err
	}
	if err := owner.child.freeze(ctx); err != nil {
		return authority, err
	}
	if err := owner.pin.freezeFixedOwned(ctx, owner, request.OperationID); err != nil {
		return authority, err
	}
	if err := owner.journal.append(ctx, "admission-frozen", owner.child.last); err != nil {
		return authority, err
	}
	if err := owner.child.stop(ctx); err != nil {
		return authority, err
	}
	if err := owner.verifyGroup(ctx); err != nil {
		return authority, err
	}
	if err := owner.journal.append(ctx, "process-closed", struct {
		Terminal      isolation.CommandAnchorExit
		Session       quotaFixedFrame
		Diagnostic    string
		DiagnosticEOF bool
	}{owner.child.terminal, owner.child.last, string(owner.child.diagnostic), owner.child.diagnosticEOF}); err != nil {
		return authority, err
	}
	if err := owner.teardown(ctx); err != nil {
		return authority, err
	}
	metadata := owner.rootfs
	owner.release = snapshot.QuotaNamespaceRelease{SchemaVersion: 2, Request: request, BootID: owner.pin.host.Boot, PreparedSHA256: owner.prepared.Checksum, CompleteSHA256: owner.complete.Checksum, OwnerBirthSHA256: owner.journal.records[0].Checksum, ChildClosedSHA256: owner.journal.records[8].Checksum, ReleasedSHA256: owner.journal.records[11].Checksum, RuntimeRootfs: &metadata}
	fence := &quotaFixedCommandFence{owner: owner, active: true}
	authority, err := owner.store.RemoveNamespaceQuota(ctx, request, fence)
	fence.mu.Lock()
	fence.active = false
	fence.mu.Unlock()
	if err != nil {
		return authority, err
	}
	if err := owner.journal.append(ctx, "quota-retired", authority); err != nil {
		return authority, err
	}
	return authority, nil
}

// teardown uses a fixed one-shot path after freeze; it never reopens ordinary
// borrowing or executes an arbitrary caller action in the namespace.
func (owner *quotaFixedCommandOwner) teardown(ctx context.Context) (resultErr error) {
	pin := owner.pin
	pin.mu.Lock()
	defer pin.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		if resultErr != nil {
			pin.tainted = true
		}
	}()
	if pin.fixed != owner || owner.child == nil || !owner.child.stopped || owner.child.uncertain != nil || !owner.child.anchor.Released() || !owner.child.diagnosticEOF || owner.child.diagnosticError != "" || owner.child.input != nil || owner.child.output != nil || owner.child.stderr != nil || owner.child.process != nil || pin.reopened || !pin.frozen || pin.tainted || len(owner.journal.records) != 9 || pin.records[len(pin.records)-1].FreezeOperation != owner.cleanup.OperationID {
		return errors.New("fixed-command teardown lacks original frozen pin")
	}
	if err := owner.journal.verify(ctx); err != nil {
		return err
	}
	if err := pin.withPin(ctx, false, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
		observed, err := owner.ops.unmountOverlay(ctx, session, owner.prepared, owner.complete)
		if err != nil {
			return err
		}
		owner.unmounted = observed
		return nil
	}); err != nil {
		return err
	}
	// withPin has restored the thread and closed namespace/root/cwd helpers before
	// any durable release phase can be published.
	if err := owner.journal.append(ctx, "overlay-unmounted", owner.unmounted); err != nil {
		return err
	}
	if err := pin.observePin(ctx); err != nil {
		return err
	}
	before, err := owner.ops.mountinfo()
	if err != nil {
		return err
	}
	if err := owner.journal.append(ctx, "unpin-prepared", string(before)); err != nil {
		return err
	}
	if err := pin.observePin(ctx); err != nil {
		return err
	}
	current, err := owner.ops.mountinfo()
	if err != nil || !bytes.Equal(current, before) {
		return errors.Join(errors.New("host mounts changed before original unpin"), err)
	}
	if err := owner.ops.unmount(filepath.Join(pin.path, quotaPinLeaf), 0); err != nil {
		return fmt.Errorf("normal unmount original namespace pin: %w", err)
	}
	after, err := owner.ops.mountinfo()
	if err != nil {
		return err
	}
	if err := quotaChildlessPinRemoved(before, after, filepath.Join(pin.path, quotaPinLeaf), pin.records[0].Tree.MountID); err != nil {
		return err
	}
	bare, err := pin.openLeaf(quotaPinLeaf)
	if err != nil {
		return err
	}
	id, err := pin.ops.identity(bare)
	err = errors.Join(err, pin.ops.close(bare))
	if err != nil || id != pin.records[0].Leaf {
		return errors.Join(errors.New("unpin did not reveal original bare leaf"), err)
	}
	if err := owner.verifyGroup(ctx); err != nil {
		return err
	}
	return owner.journal.append(ctx, "namespace-released", struct {
		Before, After string
		Leaf          quotaPinIdentity
	}{string(before), string(after), id})
}

// quotaFixedCommandFence lends only the active fixed-session cleanup call.
type quotaFixedCommandFence struct {
	mu           sync.Mutex
	owner        *quotaFixedCommandOwner
	active, used bool
}

// AcquireNamespace consumes the exact call-scoped original release lease. The
// private gate serializes expiry and protects against late concurrent invocation.
func (fence *quotaFixedCommandFence) AcquireNamespace(ctx context.Context, request snapshot.QuotaCleanupRequest, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion) (snapshot.QuotaNamespaceCleanupLease, error) {
	fence.mu.Lock()
	defer fence.mu.Unlock()
	if !fence.active || fence.used {
		return nil, errors.New("fixed-command release gate expired or consumed")
	}
	fence.used = true
	owner := fence.owner
	if owner.uncertain != nil || owner.leased || owner.leaseConsumed || owner.cleanup != request || !reflect.DeepEqual(owner.prepared, prepared) || owner.complete != complete || len(owner.journal.records) != 12 {
		return nil, errors.New("fixed-command release lease differs or was consumed")
	}
	if err := owner.journal.verify(ctx); err != nil {
		return nil, err
	}
	owner.leased = true
	owner.leaseConsumed = true
	return &quotaFixedCommandLease{fence: fence}, nil
}

// quotaFixedCommandLease borrows but never releases the original owner's mutex.
type quotaFixedCommandLease struct {
	fence  *quotaFixedCommandFence
	closed bool
	err    error
}

// verifyLocked checks original evidence while the call-scoped gate is held.
func (lease *quotaFixedCommandLease) verifyLocked(ctx context.Context) (snapshot.QuotaNamespaceRelease, error) {
	if lease.closed || !lease.fence.active {
		return snapshot.QuotaNamespaceRelease{}, errors.New("fixed-command release lease expired")
	}
	owner := lease.fence.owner
	if !owner.leased || owner.uncertain != nil || !owner.pin.frozen || owner.pin.reopened || len(owner.journal.records) != 12 {
		return snapshot.QuotaNamespaceRelease{}, errors.New("fixed-command release lease unavailable")
	}
	if err := owner.journal.verify(ctx); err != nil {
		owner.uncertain = err
		return snapshot.QuotaNamespaceRelease{}, err
	}
	if err := owner.verifyGroup(ctx); err != nil {
		owner.uncertain = err
		return snapshot.QuotaNamespaceRelease{}, err
	}
	return owner.release, nil
}

// Verify rechecks the exact journal, boot and cgroup without reacquiring owner.
func (lease *quotaFixedCommandLease) Verify(ctx context.Context) (snapshot.QuotaNamespaceRelease, error) {
	lease.fence.mu.Lock()
	defer lease.fence.mu.Unlock()
	return lease.verifyLocked(ctx)
}

// Close irrevocably ends this borrowed lease and retains final observation errors.
func (lease *quotaFixedCommandLease) Close() error {
	lease.fence.mu.Lock()
	defer lease.fence.mu.Unlock()
	if lease.closed {
		return lease.err
	}
	_, lease.err = lease.verifyLocked(context.Background())
	lease.closed = true
	if lease.fence.active {
		lease.fence.owner.leased = false
		if lease.err != nil {
			lease.fence.owner.uncertain = lease.err
		}
	}
	return lease.err
}

// close releases plain control/cgroup descriptors only, never guesses cleanup.
// Data/namespace release must already have been performed by the fixed lifecycle.
func (owner *quotaFixedCommandOwner) close() error {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.closed {
		return owner.closeErr
	}
	owner.closed = true
	err := owner.journal.close()
	if owner.group != nil {
		file := owner.group
		owner.group = nil
		err = errors.Join(err, owner.pin.ops.close(file))
	}
	err = errors.Join(err, owner.pin.close())
	owner.uncertain = errors.Join(owner.uncertain, err)
	owner.closeErr = err
	return owner.closeErr
}

// quotaFixedCommandCleanupRequest binds an independent delete to its original source.
func quotaFixedCommandCleanupRequest(request snapshot.QuotaRequest, id operation.OperationID) (snapshot.QuotaCleanupRequest, error) {
	fingerprint, err := operation.CanonicalRequestFingerprint(struct {
		Request   snapshot.QuotaRequest
		Operation operation.OperationID
	}{request, id})
	result := snapshot.QuotaCleanupRequest{Preparation: request, OperationID: id, Type: operation.TypeDelete, Fingerprint: fingerprint}
	return result, errors.Join(err, result.Validate())
}

// quotaFixedCommandRecordBytes retains full original phase evidence for fixture output.
func quotaFixedCommandRecordBytes(owner *quotaFixedCommandOwner) ([]byte, error) {
	return json.Marshal(owner.journal.records)
}
