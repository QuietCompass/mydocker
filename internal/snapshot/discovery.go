package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"

	"golang.org/x/sys/unix"
)

// Discovery retains an existing snapshot inventory without exposing creation,
// cleanup or publication methods. Copies share ownership of the original FDs
// and a shared root flock that excludes a concurrent quota creator.
// Callers keep the store quiescent and revalidate before later recovery actions;
// this handle is an observation, not a durable or atomic authorization token.
type Discovery struct{ state *snapshotDiscoveryState }

// snapshotDiscoveryState serializes observation and Close over the exact roots
// and inventory captured before any allocator activation or store construction.
type snapshotDiscoveryState struct {
	mu        sync.Mutex
	store     *FileSnapshotter
	observer  QuotaObserver
	roots     [4]snapshotDiscoveryRoot
	inventory recoveryInventory
	closed    bool
	exclusive bool
}

// snapshotDiscoveryRoot holds an original readable directory and its immutable
// identity fields; contents are checked by the complete recovery inventory.
type snapshotDiscoveryRoot struct {
	file           *os.File
	device, inode  uint64
	mode, uid, gid uint32
}

// DiscoverSnapshotStore opens only existing private managed directories and
// validates every legacy and quota record with a read-only QuotaObserver. It
// obtains a shared flock on the original root before any data observation and
// performs no mkdir, Sync, chmod, cleanup, GETQUOTA or manager activation. A
// missing fixed directory fails instead of being initialized. The caller owns
// the observer's lifetime and must Close this handle after its recovery gate.
// A live quota creator rejects this independent opener, and an open discovery
// prevents quota creator admission until all discovery root references close.
func DiscoverSnapshotStore(ctx context.Context, root string, chains ChainStore, observer QuotaObserver) (discovery *Discovery, resultErr error) {
	return discoverSnapshotStore(ctx, root, chains, observer, false)
}

// discoverSnapshotStore opens only the existing layout and takes the selected
// root lock before inspecting children. Exclusive callers retain the same FD for
// quota activation; a shared discovery never upgrades or reopens its lock.
func discoverSnapshotStore(ctx context.Context, root string, chains ChainStore, observer QuotaObserver, exclusive bool) (discovery *Discovery, resultErr error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if chains == nil {
		return nil, errors.New("snapshot discovery requires a verified chain store")
	}
	absolute, err := validateSnapshotRoot(root)
	if err != nil {
		return nil, err
	}
	state := &snapshotDiscoveryState{observer: observer, exclusive: exclusive, store: &FileSnapshotter{
		snapshotsRoot: filepath.Join(absolute, "snapshots"),
		stagingRoot:   filepath.Join(absolute, ".staging"),
		intentRoot:    filepath.Join(absolute, ".intents"), chains: chains,
	}}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, state.close())
			discovery = nil
		}
	}()
	paths := [4]string{absolute, state.store.snapshotsRoot, state.store.stagingRoot, state.store.intentRoot}
	for i, path := range paths {
		if err := contextError(ctx); err != nil {
			return nil, err
		}
		file, err := openRootAccessDirectory(path)
		if err != nil {
			return nil, err
		}
		state.roots[i].file = file
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			return nil, err
		}
		state.roots[i] = snapshotDiscoveryRoot{file: file, device: uint64(stat.Dev), inode: stat.Ino, mode: stat.Mode, uid: stat.Uid, gid: stat.Gid}
		if i == 0 {
			if err := lockSnapshotDiscoveryRootMode(state.roots[0], exclusive); err != nil {
				return nil, err
			}
		}
		if exclusive {
			identity, err := quotaGateFileIdentity(file)
			if err != nil || identity.device != state.roots[0].device {
				return nil, errors.Join(ErrCorrupt, errors.New("quota discovery roots must retain the original private filesystem"), err)
			}
		}
	}
	if err := state.verifyRoots(ctx); err != nil {
		return nil, err
	}
	state.inventory, _, err = state.store.discoverRecoveryWithQuota(ctx, observer)
	if err != nil {
		return nil, err
	}
	if _, err := state.discover(ctx); err != nil {
		return nil, err
	}
	return &Discovery{state: state}, nil
}

// Discover revalidates the complete original inventory against the same roots
// and observer. Added or replaced valid records are drift, not a new snapshot to
// adopt. Errors return no successful report and never resume pending creation.
func (discovery *Discovery) Discover(ctx context.Context) (RecoverReport, error) {
	if discovery == nil || discovery.state == nil {
		return RecoverReport{}, errors.New("snapshot discovery is unavailable")
	}
	state := discovery.state
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.discover(ctx)
}

// discover runs two full semantic observations while retaining the lifecycle
// gate and compares both to the original inventory, then checks all held roots.
func (state *snapshotDiscoveryState) discover(ctx context.Context) (RecoverReport, error) {
	return state.discoverWithObserver(ctx, state.observer)
}

// discoverWithObserver checks the captured graph using the specified borrowed
// observer without replacing its originals or retaining an activated observer in
// a stale discovery handle. The caller serializes discovery, activation and Close.
func (state *snapshotDiscoveryState) discoverWithObserver(ctx context.Context, observer QuotaObserver) (RecoverReport, error) {
	if state.closed {
		return RecoverReport{}, os.ErrClosed
	}
	if err := state.verifyRoots(ctx); err != nil {
		return RecoverReport{}, err
	}
	state.store.lifecycle.RLock()
	defer state.store.lifecycle.RUnlock()
	var report RecoverReport
	for pass := 0; pass < 2; pass++ {
		current, observed, err := state.store.discoverRecoveryWithQuota(ctx, observer)
		if err != nil {
			return RecoverReport{}, err
		}
		if !reflect.DeepEqual(current, state.inventory) {
			return RecoverReport{}, fmt.Errorf("%w: original snapshot discovery inventory changed", ErrCorrupt)
		}
		report = observed
	}
	if err := state.verifyRoots(ctx); err != nil {
		return RecoverReport{}, err
	}
	return report, nil
}

// verifyRoots rejects changed ancestors, owner/mode changes and same-name root
// replacements even when the replacement contains identical control bytes.
func (state *snapshotDiscoveryState) verifyRoots(ctx context.Context) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	if _, err := validateSnapshotRoot(state.roots[0].file.Name()); err != nil {
		return err
	}
	for _, root := range state.roots {
		var held, named unix.Stat_t
		if err := unix.Fstat(int(root.file.Fd()), &held); err != nil {
			return err
		}
		if err := unix.Lstat(root.file.Name(), &named); err != nil {
			return err
		}
		for _, stat := range []unix.Stat_t{held, named} {
			if uint64(stat.Dev) != root.device || stat.Ino != root.inode || stat.Mode != root.mode || stat.Uid != root.uid || stat.Gid != root.gid || stat.Mode != unix.S_IFDIR|0o700 || stat.Uid != uint32(os.Geteuid()) {
				return fmt.Errorf("%w: original managed snapshot root changed", ErrCorrupt)
			}
		}
	}
	return contextError(ctx)
}

// Close waits for active discovery, then releases its data-root FDs before the
// shared original-root flock. It never closes the borrowed quota
// observer or performs filesystem synchronization. Copies close each FD once.
func (discovery *Discovery) Close() error {
	if discovery == nil || discovery.state == nil {
		return nil
	}
	state := discovery.state
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.close()
}

// close invalidates the shared handle before releasing every retained root,
// including on partial construction failure; all Close errors are propagated.
func (state *snapshotDiscoveryState) close() error {
	if state.closed {
		return nil
	}
	state.closed = true
	var result error
	for i := len(state.roots) - 1; i >= 0; i-- {
		if state.roots[i].file != nil {
			result = errors.Join(result, state.roots[i].file.Close())
			state.roots[i].file = nil
		}
	}
	return result
}
