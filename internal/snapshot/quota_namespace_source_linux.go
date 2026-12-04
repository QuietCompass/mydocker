//go:build linux && amd64

package snapshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/storagequota"
)

// quotaNamespaceSourceOps injects observation/close faults without native mounts.
type quotaNamespaceSourceOps struct {
	identity  func(*os.File) (QuotaNamespaceFileIdentity, error)
	host      func() (isolation.MountNamespaceIdentity, error)
	close     func(*os.File) error
	openAlias func(int, string) (*os.File, error)
}

// quotaSourceSession keeps ordinary fault injection private; production Consume
// accepts only the real isolation session, with thread/root/namespace rechecks.
type quotaSourceSession interface {
	Observe(context.Context) (isolation.BorrowedMountObservation, error)
	ReadMountInfo(context.Context) ([]byte, error)
	WithRoot(context.Context, isolation.MountRootIdentity, func(int) error) error
}

// QuotaNamespaceSource is a short-lived, single-use capability. Only the fresh
// creator can construct it; exported methods require an actual borrowed session.
// Callbacks may not retain, transfer, close, asynchronously use or mount its FDs
// outside the supplied session. The key and creator gates stay held until close.
type QuotaNamespaceSource struct {
	mu                sync.Mutex
	active            bool
	consumed          bool
	stopBeforeMount   bool
	stoppedCheckpoint QuotaNamespaceSourceCheckpoint
	completedExposure *QuotaNamespaceExposure
	owner             *FileSnapshotter
	control           *stableControl
	witness           *quotaCancellationWitness
	ops               quotaNamespaceSourceOps
	files             [3]*os.File
	paths             [3]string
	identities        [3]QuotaNamespaceFileIdentity
	host              isolation.MountNamespaceIdentity
	limits            storagequota.LimitObservation
	mounted           *QuotaNamespaceMount
}

// WithNewQuotaNamespaceSource creates only an absent v5 key, then lends the new
// lower/upper/work originals to one synchronous slim pin borrow. Existing keys,
// including complete prior calls, are never reopened or migrated. Completion is
// persisted only after callback restoration and every temporary FD close.
// A callback may also request StopBeforeMount and compare the returned error
// using ClosedBeforeMount on that same source.
func (snapshotter *FileSnapshotter) WithNewQuotaNamespaceSource(ctx context.Context, request QuotaRequest, action func(*QuotaNamespaceSource) error) (QuotaNamespaceCompletion, error) {
	return snapshotter.withNewQuotaNamespaceSource(ctx, request, action, quotaNamespaceSourceOps{identity: ReadQuotaNamespaceFileIdentity, host: readQuotaSourceHost, close: func(f *os.File) error { return f.Close() }, openAlias: openQuotaNamespaceAlias})
}

// withNewQuotaNamespaceSource exposes only ordinary observation fault seams;
// production callers always use the concrete native descriptor implementation.
func (snapshotter *FileSnapshotter) withNewQuotaNamespaceSource(ctx context.Context, request QuotaRequest, action func(*QuotaNamespaceSource) error, ops quotaNamespaceSourceOps) (result QuotaNamespaceCompletion, resultErr error) {
	if snapshotter == nil || contextError(ctx) != nil || request.Validate() != nil || action == nil || ops.identity == nil || ops.host == nil || ops.close == nil || ops.openAlias == nil {
		return result, ErrConflict
	}
	manager, ok := snapshotter.quotaManager.(QuotaPublicationManager)
	if !ok {
		return result, errors.New("namespace source requires synchronized native quota readback")
	}
	release := snapshotter.lock(request.Key)
	defer release()
	snapshotter.lifecycle.Lock()
	defer snapshotter.lifecycle.Unlock()
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return result, err
	}
	if _, err := snapshotter.readStableControl(ctx, request.Key); !errors.Is(err, ErrNotFound) {
		return result, errors.Join(ErrConflict, err)
	}
	if _, err := snapshotter.prepareQuotaVersionLocked(ctx, request, namespaceQuotaIntentVersion); err != nil {
		return result, err
	}
	control, err := snapshotter.readStableControl(ctx, request.Key)
	if err != nil {
		return result, err
	}
	if control.Quota.NamespacePrepared != nil || control.Quota.NamespaceComplete != nil {
		return result, ErrConflict
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return result, err
	}
	source := &QuotaNamespaceSource{owner: snapshotter, control: control, witness: &quotaCancellationWitness{digest: digest}, ops: ops}
	source.host, err = ops.host()
	if err != nil {
		return result, err
	}
	chain, err := snapshotter.resolveParent(ctx, request.ParentChainID)
	if err != nil {
		return result, err
	}
	stage, _ := snapshotter.stablePaths(control)
	source.paths = [3]string{chain.RootFS, filepath.Join(stage, "upper"), filepath.Join(stage, "work")}
	err = snapshotter.withQuotaFilesClosing(stage, 2, ops.close, func(parent *os.File, leaves []*os.File) (actionErr error) {
		if len(leaves) != 2 {
			return ErrCorrupt
		}
		lower, err := openRootAccessDirectory(chain.RootFS)
		if err != nil {
			return err
		}
		defer func() { actionErr = errors.Join(actionErr, ops.close(lower)) }()
		if err := snapshotter.verifyQuotaGraph(ctx, control, parent, leaves); err != nil {
			return err
		}
		source.limits, err = manager.InspectDirectories(ctx, control.Quota.Prepared.Authority, parent, leaves)
		if err != nil || source.limits.Reservation != request.Reservation {
			return errors.Join(ErrConflict, err)
		}
		source.files = [3]*os.File{lower, leaves[0], leaves[1]}
		for index, file := range source.files {
			source.identities[index], err = ops.identity(file)
			if err != nil {
				return err
			}
		}
		if err := source.verifyFiles(); err != nil {
			return err
		}
		if err := source.witness.verify(control); err != nil {
			return err
		}
		actionErr = func() error {
			source.mu.Lock()
			source.active = true
			source.mu.Unlock()
			defer func() { source.mu.Lock(); source.active = false; source.mu.Unlock() }()
			return action(source)
		}()
		if actionErr != nil {
			return actionErr
		}
		if !source.consumed || (source.mounted == nil && !source.stopBeforeMount) {
			return errors.New("namespace source callback did not complete its one effect")
		}
		if err := source.verifyFiles(); err != nil {
			return err
		}
		after, err := snapshotter.resolveParent(ctx, request.ParentChainID)
		if err != nil || after.ID != chain.ID || after.RootFS != chain.RootFS {
			return errors.Join(ErrConflict, err)
		}
		reopened, err := openRootAccessDirectory(chain.RootFS)
		if err != nil {
			return err
		}
		id, idErr := ops.identity(reopened)
		closeErr := ops.close(reopened)
		if idErr != nil || closeErr != nil || id != source.identities[0] {
			return errors.Join(ErrCorrupt, idErr, closeErr)
		}
		return errors.Join(source.witness.verify(control), snapshotter.verifyQuotaGraph(ctx, control, parent, leaves))
	})
	source.mu.Lock()
	source.active = false
	source.files = [3]*os.File{}
	source.mu.Unlock()
	if err != nil {
		return result, err
	}
	// withQuotaFilesClosing returned after parent/upper/work close; the callback
	// returned only after the slim pin's session, restoration and own close checks.
	if err := source.witness.verify(control); err != nil {
		return result, err
	}
	if source.stopBeforeMount {
		return result, &stoppedNamespacePreparation{source: source, checkpoint: source.stoppedCheckpoint}
	}
	complete := QuotaNamespaceCompletion{SchemaVersion: 1, PreparedSHA256: control.Quota.NamespacePrepared.Checksum, Mount: *source.mounted}
	complete.Checksum, err = checksumJSON(complete)
	if err != nil {
		return result, err
	}
	if err := validateQuotaNamespaceCompletion(control, complete); err != nil {
		return result, err
	}
	if err := source.witness.write(snapshotter, control, "namespace-complete.json", complete); err != nil {
		return result, err
	}
	control.Quota.NamespaceComplete = &complete
	if err := source.witness.sync(ctx, snapshotter, control); err != nil {
		return result, err
	}
	if snapshotter.namespaceBorn == nil {
		snapshotter.namespaceBorn = make(map[string]string)
	}
	snapshotter.namespaceBorn[request.Key] = complete.Checksum
	source.mu.Lock()
	source.completedExposure = cloneNamespaceExposure(control.Quota.NamespacePrepared)
	source.mu.Unlock()
	return complete, nil
}

// Consume runs the mount layer's fixed effect only in the still-active borrowed
// namespace, after durable one-shot preparation. All errors consume the live
// capability and leave any prepared record intact. A replay never reexecutes it.
func (source *QuotaNamespaceSource) Consume(ctx context.Context, session *isolation.BorrowedMountSession, original QuotaNamespaceOwnerOriginal, target string, bare QuotaNamespaceFileIdentity, effect func([3]*os.File) (QuotaNamespaceMount, error)) error {
	if session == nil {
		return ErrConflict
	}
	return source.consume(ctx, session, original, target, bare, effect)
}

// consume keeps tests independent of setns while preserving identical ordering;
// only Consume is exported and it requires a real isolation session capability.
func (source *QuotaNamespaceSource) consume(ctx context.Context, live quotaSourceSession, original QuotaNamespaceOwnerOriginal, target string, bare QuotaNamespaceFileIdentity, effect func([3]*os.File) (QuotaNamespaceMount, error)) error {
	if source == nil || contextError(ctx) != nil {
		return ErrConflict
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	if !source.active || source.consumed || live == nil || effect == nil {
		return ErrConflict
	}
	source.consumed = true
	session, err := live.Observe(ctx)
	if err != nil || validateNamespaceOwner(original, *source.control.Intent.Quota) != nil || session.Namespace != original.Namespace || session.Root != original.Root || session.Namespace == source.host || session.ThreadID <= 0 {
		return errors.Join(errors.New("borrowed source owner/session differs"), err)
	}
	original.PinBirth = bytes.Clone(original.PinBirth)
	original.PrivateCheckpoint = bytes.Clone(original.PrivateCheckpoint)
	var mounted QuotaNamespaceMount
	err = live.WithRoot(ctx, original.Root, func(root int) (resultErr error) {
		var aliases [3]*os.File
		defer func() {
			for i := len(aliases) - 1; i >= 0; i-- {
				if aliases[i] != nil {
					file := aliases[i]
					aliases[i] = nil
					resultErr = errors.Join(resultErr, source.ops.close(file))
				}
			}
		}()
		binding := &QuotaNamespaceBorrowedSources{}
		for i, path := range source.paths {
			var openErr error
			aliases[i], openErr = source.ops.openAlias(root, path)
			if openErr != nil {
				return fmt.Errorf("open borrowed source %d: %w", i, openErr)
			}
			binding.Sources[i], openErr = source.ops.identity(aliases[i])
			if openErr != nil {
				return fmt.Errorf("observe borrowed source %d: %w", i, openErr)
			}
		}
		raw, readErr := live.ReadMountInfo(ctx)
		if readErr != nil {
			return fmt.Errorf("read borrowed source inventory: %w", readErr)
		}
		binding.MountInfo = string(raw)
		prepared := QuotaNamespaceExposure{SchemaVersion: 2, OriginSHA256: source.control.Quota.NamespaceOrigin.Checksum, Authority: source.control.Quota.Prepared.Authority, Limits: source.limits, Owner: original, HostNamespace: source.host, Session: session, Sources: source.identities, Borrowed: binding, Target: target, BareTarget: bare}
		prepared.Checksum, err = checksumJSON(prepared)
		if err != nil {
			return err
		}
		if err := validateQuotaNamespaceExposure(source.control, prepared); err != nil {
			return err
		}
		if err := source.verifyFiles(); err != nil {
			return err
		}
		if err := source.witness.write(source.owner, source.control, "namespace-prepared.json", prepared); err != nil {
			return err
		}
		source.control.Quota.NamespacePrepared = &prepared
		if err := source.witness.sync(ctx, source.owner, source.control); err != nil {
			return err
		}
		// Reopen the same internal paths immediately before effect: a held alias
		// alone does not prove its named parent/leaf still denotes the original.
		for i, path := range source.paths {
			file, err := source.ops.openAlias(root, path)
			if err != nil {
				return fmt.Errorf("recheck borrowed source %d: %w", i, err)
			}
			id, idErr := source.ops.identity(file)
			closeErr := source.ops.close(file)
			if idErr != nil || closeErr != nil || id != binding.Sources[i] {
				return errors.Join(errors.New("borrowed source name changed or close uncertain"), idErr, closeErr)
			}
		}
		current, readErr := live.ReadMountInfo(ctx)
		if readErr != nil || string(current) != binding.MountInfo {
			return errors.Join(errors.New("borrowed source mounts changed before effect"), readErr)
		}
		if err := source.verifyAliases(aliases, binding.Sources); err != nil {
			return err
		}
		again, err := live.Observe(ctx)
		if err != nil || again != session {
			return errors.Join(ErrConflict, err)
		}
		var effectErr error
		mounted, effectErr = effect(aliases)
		again, observeErr := live.Observe(ctx)
		if again != session {
			observeErr = errors.Join(observeErr, ErrConflict)
		}
		err = errors.Join(effectErr, observeErr, source.verifyAliases(aliases, binding.Sources), source.verifyFiles(), source.witness.verify(source.control), contextError(ctx))
		if err != nil {
			return err
		}
		if mounted.Target != target || !validateNamespaceFile(mounted.Identity) || mounted.Identity == bare || mounted.MountInfo == "" {
			return ErrCorrupt
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("borrowed quota source effect or closure: %w", err)
	}
	source.mounted = &mounted
	return nil
}

// verifyAliases compares held aliases without accepting host mount descriptors
// as substitutes. The original three descriptors are checked independently.
func (source *QuotaNamespaceSource) verifyAliases(files [3]*os.File, expected [3]QuotaNamespaceFileIdentity) error {
	for i, file := range files {
		if file == nil {
			return ErrCorrupt
		}
		id, err := source.ops.identity(file)
		if err != nil || id != expected[i] {
			return errors.Join(errors.New("borrowed source descriptor changed"), err)
		}
	}
	return nil
}

// verifyFiles compares every still-held original; it never reopens a source path
// or returns a replacement descriptor after a callback closed the original.
func (source *QuotaNamespaceSource) verifyFiles() error {
	for index, file := range source.files {
		if file == nil {
			return ErrConflict
		}
		actual, err := source.ops.identity(file)
		if err != nil || actual != source.identities[index] {
			return errors.Join(ErrCorrupt, err)
		}
	}
	return nil
}

// readQuotaSourceHost observes the actual current mount namespace before any
// borrowed callback; the target session is required to differ from this identity.
func readQuotaSourceHost() (isolation.MountNamespaceIdentity, error) {
	fd, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return isolation.MountNamespaceIdentity{}, err
	}
	var stat unix.Stat_t
	var fs unix.Statfs_t
	err = errors.Join(unix.Fstat(fd, &stat), unix.Fstatfs(fd, &fs))
	kind, kindErr := unix.IoctlRetInt(fd, unix.NS_GET_NSTYPE)
	err = errors.Join(err, kindErr, unix.Close(fd))
	if err != nil || fs.Type != isolation.NamespaceFSMagic || kind != unix.CLONE_NEWNS {
		return isolation.MountNamespaceIdentity{}, errors.Join(ErrCorrupt, err)
	}
	return isolation.MountNamespaceIdentity{Device: uint64(stat.Dev), Inode: stat.Ino}, nil
}

// ReadQuotaNamespaceFileIdentity observes one held descriptor, including separate
// ordinary and unique mount IDs. It is read-only and grants no source authority.
func ReadQuotaNamespaceFileIdentity(file *os.File) (QuotaNamespaceFileIdentity, error) {
	defer runtime.KeepAlive(file)
	first, err := readQuotaNamespaceFileIdentityOnce(file)
	if err != nil {
		return QuotaNamespaceFileIdentity{}, err
	}
	second, err := readQuotaNamespaceFileIdentityOnce(file)
	if err != nil || first != second {
		return QuotaNamespaceFileIdentity{}, errors.Join(ErrCorrupt, err)
	}
	return first, nil
}

// readQuotaNamespaceFileIdentityOnce captures one complete stat/statx/ext4 view;
// the public observer compares two such views without releasing its original FD.
func readQuotaNamespaceFileIdentityOnce(file *os.File) (QuotaNamespaceFileIdentity, error) {
	var result QuotaNamespaceFileIdentity
	if file == nil {
		return result, ErrConflict
	}
	fd := int(file.Fd())
	var st unix.Stat_t
	var fs unix.Statfs_t
	var ordinary, unique unix.Statx_t
	if err := errors.Join(unix.Fstat(fd, &st), unix.Fstatfs(fd, &fs), unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &ordinary), unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, 0x4000, &unique)); err != nil {
		return result, err
	}
	if ordinary.Mask&unix.STATX_MNT_ID == 0 || unique.Mask&0x4000 == 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return result, ErrCorrupt
	}
	result = QuotaNamespaceFileIdentity{Device: uint64(st.Dev), Inode: st.Ino, MountID: ordinary.Mnt_id, UniqueMountID: unique.Mnt_id, Mode: st.Mode, UID: st.Uid, GID: st.Gid, Magic: fs.Type}
	if fs.Type == unix.EXT4_SUPER_MAGIC {
		version, err := unix.IoctlGetInt(fd, 0x80086603)
		if err != nil {
			return QuotaNamespaceFileIdentity{}, err
		}
		result.Generation = uint32(version)
	}
	if !validateNamespaceFile(result) {
		return QuotaNamespaceFileIdentity{}, fmt.Errorf("%w: incomplete source descriptor identity", ErrCorrupt)
	}
	return result, nil
}
