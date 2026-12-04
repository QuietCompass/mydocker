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
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/mount"
	"mydocker/internal/operation"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
)

// quotaChildlessAnchor separates pure wait/close fault tests from the real
// clone-pidfd anchor installed only by the fixed native child factory.
type quotaChildlessAnchor interface {
	Identity() isolation.CommandAnchorIdentity
	ObserveExit(context.Context) (isolation.CommandAnchorExit, bool, error)
	ReapAfter(context.Context, func(isolation.CommandAnchorIdentity, isolation.CommandAnchorExit) error) error
	Released() bool
}

// quotaChildlessProcess owns the fixed ready/EOF-only child before any quota
// source exists. Only the separately gated native factory constructs this private
// owner; there is no recovery constructor or admission from serialized evidence.
// The child never forks, opens quota paths, accepts commands or transfers FDs.
type quotaChildlessProcess struct {
	anchor                quotaChildlessAnchor
	pidfd                 int
	process               *os.Process
	input, output, stderr *os.File
	ready                 string
	stopped               bool
	uncertain             error
	terminal              isolation.CommandAnchorExit
	close                 func(*os.File) error
	releaseProcess        func(*os.Process) error
	readerDone            <-chan struct{}
	failureCleanupStarted bool
}

// stop closes the sole input, observes the original terminal without reaping,
// then consumes the exact child's wait right before closing every owned pipe and
// process reference. It cannot prove a general Executor command domain closed.
func (child *quotaChildlessProcess) stop(ctx context.Context) (resultErr error) {
	if child == nil || child.anchor == nil || child.close == nil || child.ready != "QUOTA_PIN_CHILD_READY\n" {
		return errors.New("missing original fixed child owner")
	}
	if child.stopped {
		return child.uncertain
	}
	select {
	case <-child.readerDone:
	default:
		return errors.New("fixed child readiness reader is still active")
	}
	child.stopped = true
	defer func() { child.uncertain = resultErr }()
	if child.input == nil {
		return errors.New("fixed child original control already lost")
	}
	input := child.input
	child.input = nil
	if err := child.close(input); err != nil {
		return err
	}
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		exit, terminal, err := child.anchor.ObserveExit(ctx)
		if err != nil {
			return err
		}
		if terminal {
			if exit.Code != 1 || exit.Status != 0 {
				return errors.New("fixed child did not exit normally without core dump")
			}
			child.terminal = exit
			// No quota object has been born, and the sole fixed child has no fork or
			// export protocol. This check deliberately does not depend on quota Retired.
			original := child.anchor.Identity()
			err = child.anchor.ReapAfter(ctx, func(identity isolation.CommandAnchorIdentity, actual isolation.CommandAnchorExit) error {
				if identity != original || actual != child.terminal || child.ready != "QUOTA_PIN_CHILD_READY\n" || child.input != nil {
					return errors.New("fixed child terminal predecessor changed")
				}
				return nil
			})
			if err != nil {
				return err
			}
			if !child.anchor.Released() {
				return errors.New("child original pidfd Close is unconfirmed")
			}
			child.pidfd = -1
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("fixed child normal EOF closure timed out; original retained")
		case <-ticker.C:
		}
	}
	for _, slot := range []**os.File{&child.output, &child.stderr} {
		if *slot != nil {
			file := *slot
			*slot = nil
			resultErr = errors.Join(resultErr, child.close(file))
		}
	}
	if child.process != nil {
		process := child.process
		child.process = nil
		if child.releaseProcess == nil {
			resultErr = errors.Join(resultErr, errors.New("process Close operation unavailable"))
		} else {
			resultErr = errors.Join(resultErr, child.releaseProcess(process))
		}
	}
	return resultErr
}

// quotaChildlessOps allows pure tests to replace privileged observations/effects.
// Production construction installs concrete mount, proc and Close operations.
type quotaChildlessOps struct {
	unmountOverlay func(context.Context, *isolation.BorrowedMountSession, snapshot.QuotaNamespaceExposure, snapshot.QuotaNamespaceCompletion) (mount.QuotaNamespaceUnmount, error)
	unmount        func(string, int) error
	mountinfo      func() ([]byte, error)
}

// quotaChildlessOwner serializes birth through irreversible namespace release
// and real allocator retirement. It never issues a reusable reference-free token.
type quotaChildlessOwner struct {
	mu                             sync.Mutex
	pin                            *quotaNamespacePin
	child                          *quotaChildlessProcess
	journal                        *quotaChildlessJournal
	group                          *os.File
	store                          *snapshot.FileSnapshotter
	request                        snapshot.QuotaRequest
	prepared                       snapshot.QuotaNamespaceExposure
	complete                       snapshot.QuotaNamespaceCompletion
	unmounted                      mount.QuotaNamespaceUnmount
	ops                            quotaChildlessOps
	cleanup                        snapshot.QuotaCleanupRequest
	started, leased, leaseConsumed bool
	uncertain                      error
	release                        snapshot.QuotaNamespaceRelease
	closed                         bool
	closeErr                       error
}

// newQuotaChildlessOwner binds a fresh pin to the exact still-live fixed child and
// original cgroup descriptor. It takes ownership on success; failures keep actual
// effects and never adopt an existing journal or retrofit an old exposed source.
func newQuotaChildlessOwner(ctx context.Context, pin *quotaNamespacePin, child *quotaChildlessProcess, group *os.File) (_ *quotaChildlessOwner, resultErr error) {
	if pin == nil || child == nil || child.anchor == nil || child.process == nil || child.stopped || child.uncertain != nil || child.ready != "QUOTA_PIN_CHILD_READY\n" || group == nil {
		return nil, errors.New("childless owner lacks original live fixed child")
	}
	select {
	case <-child.readerDone:
	default:
		return nil, errors.New("fixed child readiness reader closure unavailable")
	}
	identity := child.anchor.Identity()
	if identity.PID != pin.intent.Init.PID || identity.Start != pin.intent.Init.StartTime || identity.BootID != pin.intent.Init.BootID {
		return nil, errors.New("childless owner process differs from pin birth")
	}
	pin.mu.Lock()
	defer pin.mu.Unlock()
	groupID, err := pin.ops.identity(group)
	if err != nil || groupID != pin.intent.Cgroup {
		return nil, errors.Join(errors.New("childless owner cgroup differs"), err)
	}
	journal, err := createQuotaChildlessJournal(ctx, pin)
	if err != nil {
		return nil, err
	}
	owner := &quotaChildlessOwner{pin: pin, child: child, journal: journal, group: group, ops: quotaChildlessOps{mount.UnmountQuotaNamespace, unix.Unmount, func() ([]byte, error) { return readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20) }}}
	if err := owner.verifyGroupMembers(ctx, fmt.Sprintf("%d\n", identity.PID)); err != nil {
		return nil, errors.Join(err, journal.close())
	}
	if err := journal.append(ctx, "birth", struct {
		Child    isolation.CommandAnchorIdentity
		PinBirth quotaPinRecord
		Private  quotaPinRecord
	}{identity, pin.records[0], pin.records[1]}); err != nil {
		return nil, errors.Join(err, journal.close())
	}
	pin.childless = owner
	return owner, nil
}

// stopChild preserves terminal/reap/Close uncertainty permanently before any
// lower/upper/work source can be created or passed into the pinned namespace.
func (owner *quotaChildlessOwner) stopChild(ctx context.Context) (resultErr error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if resultErr != nil {
			owner.uncertain = resultErr
		}
	}()
	if owner.uncertain != nil || owner.started || len(owner.journal.records) != 1 {
		return errors.New("childless stop is unavailable or already consumed")
	}
	if err := owner.child.stop(ctx); err != nil {
		return err
	}
	if err := owner.verifyGroup(ctx); err != nil {
		return err
	}
	return owner.journal.append(ctx, "child-closed", struct {
		Identity isolation.CommandAnchorIdentity
		Terminal isolation.CommandAnchorExit
	}{owner.child.anchor.Identity(), owner.child.terminal})
}

// verifyGroup rechecks the original cgroup and bounded empty membership as a
// supporting observation only; child wait/FD ownership provides the provenance.
func (owner *quotaChildlessOwner) verifyGroup(ctx context.Context) error {
	return owner.verifyGroupMembers(ctx, "")
}

// verifyGroupMembers requires exact live-child or empty membership, with no
// descendants, using only original held and independently reopened cgroup FDs.
func (owner *quotaChildlessOwner) verifyGroupMembers(ctx context.Context, expected string) (resultErr error) {
	if owner.group == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("childless cgroup original unavailable")
	}
	pin := owner.pin
	id, err := pin.ops.identity(owner.group)
	if err != nil || id != pin.intent.Cgroup {
		return errors.Join(errors.New("childless original cgroup changed"), err)
	}
	path := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(pin.intent.Init.CgroupPath, "/"))
	named, err := pin.ops.openRoot(path)
	if err != nil {
		return err
	}
	actual, err := pin.ops.identity(named)
	err = errors.Join(err, pin.ops.close(named))
	if err != nil || actual != id {
		return errors.Join(errors.New("childless named cgroup changed"), err)
	}
	fd, err := unix.Openat(int(owner.group.Fd()), "cgroup.procs", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "childless-cgroup-members")
	raw, readErr := io.ReadAll(io.LimitReader(f, 4097))
	closeErr := pin.ops.close(f)
	if readErr != nil || string(raw) != expected || len(raw) > 4096 || closeErr != nil {
		return errors.Join(errors.New("childless original cgroup is not empty"), readErr, closeErr)
	}
	// A same-scope descendant cgroup would invalidate the fixed-child model.
	listFD, err := unix.Openat(int(owner.group.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	directory := os.NewFile(uintptr(listFD), "childless-cgroup-inventory")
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
			return errors.Join(errors.New("childless cgroup has descendant or unknown entry"), err, pin.ops.close(directory))
		}
	}
	if err := pin.ops.close(directory); err != nil {
		return err
	}
	return ctx.Err()
}

// createOverlay is the sole quota acquisition entry for this private owner. It
// calls the fresh source implementation only after actual child and FD closure.
func (owner *quotaChildlessOwner) createOverlay(ctx context.Context, store *snapshot.FileSnapshotter, request snapshot.QuotaRequest, target string) (result snapshot.QuotaNamespaceCompletion, resultErr error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if resultErr != nil {
			owner.uncertain = resultErr
			result = snapshot.QuotaNamespaceCompletion{}
		}
	}()
	if owner.uncertain != nil || owner.started || owner.child == nil || !owner.child.stopped || owner.child.uncertain != nil || !owner.child.anchor.Released() || owner.child.input != nil || owner.child.output != nil || owner.child.stderr != nil || owner.child.process != nil || len(owner.journal.records) != 2 {
		return result, errors.New("fixed child reference closure missing")
	}
	if err := owner.journal.verify(ctx); err != nil {
		return result, err
	}
	if err := owner.verifyGroup(ctx); err != nil {
		return result, err
	}
	owner.started = true
	owner.store = store
	owner.request = request
	complete, err := createQuotaNamespaceOverlayOwned(ctx, store, request, owner.pin, owner, target)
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
			return result, errors.New("childless source completion differs")
		}
		owner.prepared = *entry.NamespacePrepared
		found = true
	}
	if !found {
		return result, errors.New("childless source original missing")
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

// cleanupQuota holds the real owner lock through exact teardown. The separate
// Snapshot lease borrows this lock and cannot unlock or reopen acquisition.
func (owner *quotaChildlessOwner) cleanupQuota(ctx context.Context, request snapshot.QuotaCleanupRequest) (authority storagequota.RetirementAuthority, resultErr error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if resultErr != nil {
			owner.uncertain = resultErr
			authority = storagequota.RetirementAuthority{}
		}
	}()
	if owner.uncertain != nil || owner.cleanup.OperationID != "" || request.Validate() != nil || request.Preparation != owner.request || len(owner.journal.records) != 3 {
		return authority, errors.New("childless cleanup unavailable or original request differs")
	}
	owner.cleanup = request
	if err := owner.verifyGroup(ctx); err != nil {
		return authority, err
	}
	if err := owner.pin.freezeOwned(ctx, owner, request.OperationID); err != nil {
		return authority, err
	}
	if err := owner.journal.append(ctx, "cleanup-prepared", request); err != nil {
		return authority, err
	}
	if err := owner.teardown(ctx); err != nil {
		return authority, err
	}
	owner.release = snapshot.QuotaNamespaceRelease{SchemaVersion: 1, Request: request, BootID: owner.pin.host.Boot, PreparedSHA256: owner.prepared.Checksum, CompleteSHA256: owner.complete.Checksum, OwnerBirthSHA256: owner.journal.records[0].Checksum, ChildClosedSHA256: owner.journal.records[1].Checksum, ReleasedSHA256: owner.journal.records[6].Checksum}
	fence := &quotaChildlessFence{owner: owner, active: true}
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
func (owner *quotaChildlessOwner) teardown(ctx context.Context) (resultErr error) {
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
	if pin.reopened || !pin.frozen || pin.tainted || len(owner.journal.records) != 4 || pin.records[len(pin.records)-1].FreezeOperation != owner.cleanup.OperationID {
		return errors.New("childless teardown lacks original frozen pin")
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

// quotaChildlessPinRemoved compares full raw host rows, allowing exactly the
// original pin row to disappear. Other mounts cannot silently change meanwhile.
func quotaChildlessPinRemoved(before, after []byte, path string, id uint64) error {
	rows, err := parseQuotaPinMounts(before)
	if err != nil {
		return err
	}
	if _, err := parseQuotaPinMounts(after); err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSuffix(string(before), "\n"), "\n")
	if len(lines) != len(rows) {
		return errors.New("host mount rows incomplete")
	}
	var kept []string
	count := 0
	for i, row := range rows {
		if row.Target == path {
			if row.ID != id || row.Filesystem != "nsfs" {
				return errors.New("unpin original mount differs")
			}
			count++
			continue
		}
		kept = append(kept, lines[i])
	}
	if count != 1 || strings.Join(kept, "\n")+"\n" != string(after) {
		return errors.New("unpin changed more than the original pin")
	}
	return nil
}

// quotaChildlessFence is a call-scoped borrow of the already-held owner lock.
// It is constructed only inside cleanupQuota and expires before that call exits.
type quotaChildlessFence struct {
	mu           sync.Mutex
	owner        *quotaChildlessOwner
	active, used bool
}

// AcquireNamespace consumes the exact call-scoped original release lease. The
// private gate serializes expiry and protects against late concurrent invocation.
func (fence *quotaChildlessFence) AcquireNamespace(ctx context.Context, request snapshot.QuotaCleanupRequest, prepared snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion) (snapshot.QuotaNamespaceCleanupLease, error) {
	fence.mu.Lock()
	defer fence.mu.Unlock()
	if !fence.active || fence.used {
		return nil, errors.New("childless release gate expired or consumed")
	}
	fence.used = true
	owner := fence.owner
	if owner.uncertain != nil || owner.leased || owner.leaseConsumed || owner.cleanup != request || !reflect.DeepEqual(owner.prepared, prepared) || owner.complete != complete || len(owner.journal.records) != 7 {
		return nil, errors.New("childless release lease differs or was consumed")
	}
	if err := owner.journal.verify(ctx); err != nil {
		return nil, err
	}
	owner.leased = true
	owner.leaseConsumed = true
	return &quotaChildlessLease{fence: fence}, nil
}

// quotaChildlessLease borrows but never releases the original owner's mutex.
type quotaChildlessLease struct {
	fence  *quotaChildlessFence
	closed bool
	err    error
}

// verifyLocked checks original evidence while the call-scoped gate is held.
func (lease *quotaChildlessLease) verifyLocked(ctx context.Context) (snapshot.QuotaNamespaceRelease, error) {
	if lease.closed || !lease.fence.active {
		return snapshot.QuotaNamespaceRelease{}, errors.New("childless release lease expired")
	}
	owner := lease.fence.owner
	if !owner.leased || owner.uncertain != nil || !owner.pin.frozen || owner.pin.reopened || len(owner.journal.records) != 7 {
		return snapshot.QuotaNamespaceRelease{}, errors.New("childless release lease unavailable")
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
func (lease *quotaChildlessLease) Verify(ctx context.Context) (snapshot.QuotaNamespaceRelease, error) {
	lease.fence.mu.Lock()
	defer lease.fence.mu.Unlock()
	return lease.verifyLocked(ctx)
}

// Close irrevocably ends this borrowed lease and retains final observation errors.
func (lease *quotaChildlessLease) Close() error {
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
func (owner *quotaChildlessOwner) close() error {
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

// quotaChildlessCleanupRequest binds an independent delete to its original source.
func quotaChildlessCleanupRequest(request snapshot.QuotaRequest, id operation.OperationID) (snapshot.QuotaCleanupRequest, error) {
	fingerprint, err := operation.CanonicalRequestFingerprint(struct {
		Request   snapshot.QuotaRequest
		Operation operation.OperationID
	}{request, id})
	result := snapshot.QuotaCleanupRequest{Preparation: request, OperationID: id, Type: operation.TypeDelete, Fingerprint: fingerprint}
	return result, errors.Join(err, result.Validate())
}

// quotaChildlessRecordBytes retains full original phase evidence for fixture output.
func quotaChildlessRecordBytes(owner *quotaChildlessOwner) ([]byte, error) {
	return json.Marshal(owner.journal.records)
}
