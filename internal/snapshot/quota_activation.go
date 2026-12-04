//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"

	"mydocker/internal/storagequota"
)

// QuotaDiscovery retains an existing Snapshot graph under its original EX root
// flock and the exact borrowed allocator discovery. It exposes no initializer
// or filesystem effects. Copies share the one consumed/closed descriptor state;
// callers keep lifecycle changes quiescent until the complete startup gate ends.
type QuotaDiscovery struct {
	state  *snapshotDiscoveryState
	origin *storagequota.ManagerDiscovery
}

// DiscoverQuotaSnapshotStore opens only an existing layout with an EX lock from
// the first root observation. It never upgrades a shared lock, mkdirs or syncs.
// The original ManagerDiscovery is borrowed and must subsequently activate the
// exact manager supplied to Activate; neither Close nor failure closes it.
func DiscoverQuotaSnapshotStore(ctx context.Context, root string, chains ChainStore, origin *storagequota.ManagerDiscovery) (*QuotaDiscovery, error) {
	if origin == nil {
		return nil, errors.New("quota Snapshot discovery requires the original allocator discovery")
	}
	if _, err := origin.List(ctx); err != nil {
		return nil, err
	}
	discovery, err := discoverQuotaSnapshotStore(ctx, root, chains, origin)
	if err != nil {
		return nil, err
	}
	discovery.origin = origin
	if _, err := origin.List(ctx); err != nil {
		return nil, errors.Join(err, discovery.Close())
	}
	if err := discovery.state.verifyRoots(ctx); err != nil {
		return nil, errors.Join(err, discovery.Close())
	}
	if err := discovery.state.store.verifyRecoveryOriginals(ctx, discovery.state.inventory); err != nil {
		return nil, errors.Join(err, discovery.Close())
	}
	return discovery, nil
}

// discoverQuotaSnapshotStore permits ordinary-file tests to inject only the
// kernel quota observer. Production binds its concrete allocator origin above;
// both routes retain real no-follow directories, original inventory and EX flock.
func discoverQuotaSnapshotStore(ctx context.Context, root string, chains ChainStore, observer QuotaObserver) (*QuotaDiscovery, error) {
	if observer == nil || reflect.ValueOf(observer).Kind() == reflect.Pointer && reflect.ValueOf(observer).IsNil() {
		return nil, errors.New("quota Snapshot discovery observer is unavailable")
	}
	discovery, err := discoverSnapshotStore(ctx, root, chains, observer, true)
	if err != nil {
		return nil, err
	}
	return &QuotaDiscovery{state: discovery.state}, nil
}

// Discover rechecks the exact original graph while the allocator remains in
// discovery. It cannot resume creation or refresh an inventory after activation.
func (discovery *QuotaDiscovery) Discover(ctx context.Context) (RecoverReport, error) {
	if discovery == nil || discovery.state == nil {
		return RecoverReport{}, errors.New("quota Snapshot discovery is unavailable")
	}
	state := discovery.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return RecoverReport{}, os.ErrClosed
	}
	if err := discovery.verifyOriginDiscovery(ctx); err != nil {
		return RecoverReport{}, err
	}
	report, err := state.discover(ctx)
	if err != nil {
		return RecoverReport{}, err
	}
	if err := discovery.verifyOriginDiscovery(ctx); err != nil {
		return RecoverReport{}, err
	}
	if err := state.verifyRoots(ctx); err != nil {
		return RecoverReport{}, err
	}
	if err := state.store.verifyRecoveryOriginals(ctx, state.inventory); err != nil {
		return RecoverReport{}, err
	}
	return report, nil
}

// verifyOriginDiscovery requires the original borrowed allocator inventory to
// remain live even when no quota entry invokes it. Callers hold state.mu and
// follow the last allocator callback with their original Snapshot raw fence.
func (discovery *QuotaDiscovery) verifyOriginDiscovery(ctx context.Context) error {
	if discovery.origin == nil {
		return errors.New("quota Snapshot discovery has no original allocator discovery")
	}
	_, err := discovery.origin.List(ctx)
	return err
}

// Activate consumes this exclusive discovery and transfers its same root FD to
// a creator only after the original allocator proves the supplied active manager.
// It never initializes a layout or promotes allocator state. Any failure consumes
// this discovery and closes its own FDs, leaving the borrowed manager untouched.
func (discovery *QuotaDiscovery) Activate(ctx context.Context, manager *storagequota.Manager) (*FileSnapshotter, error) {
	return discovery.activate(ctx, manager, func(ctx context.Context) error {
		if discovery == nil || discovery.origin == nil {
			return errors.New("quota Snapshot activation has no original allocator discovery")
		}
		return discovery.origin.VerifyActivatedManager(ctx, manager)
	})
}

// activate retains real filesystem and lock behavior while package tests supply
// an injected kernel manager and origin check. No public callback can authorize
// transfer. Semantic callbacks finish before the final original-file readbacks.
func (discovery *QuotaDiscovery) activate(ctx context.Context, manager QuotaManager, verifyOrigin func(context.Context) error) (snapshotter *FileSnapshotter, resultErr error) {
	if discovery == nil || discovery.state == nil {
		return nil, errors.New("quota Snapshot discovery is unavailable")
	}
	state := discovery.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return nil, os.ErrClosed
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, state.close())
			snapshotter = nil
		}
	}()
	if !state.exclusive || manager == nil || reflect.ValueOf(manager).Kind() == reflect.Pointer && reflect.ValueOf(manager).IsNil() || verifyOrigin == nil {
		return nil, errors.New("quota activation requires its exclusive original discovery and manager")
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if err := state.store.rejectNamespaceQuotaActivation(ctx, state.inventory); err != nil {
		return nil, err
	}
	if err := verifyOrigin(ctx); err != nil {
		return nil, err
	}
	if _, err := state.discoverWithObserver(ctx, manager); err != nil {
		return nil, err
	}
	if err := verifyOrigin(ctx); err != nil {
		return nil, err
	}
	for index := len(state.roots) - 1; index > 0; index-- {
		file := state.roots[index].file
		state.roots[index].file = nil
		if err := file.Close(); err != nil {
			return nil, err
		}
	}
	if err := verifyQuotaActivationRoots(ctx, state); err != nil {
		return nil, err
	}
	if err := state.store.verifyRecoveryOriginals(ctx, state.inventory); err != nil {
		return nil, err
	}
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	root := state.roots[0]
	gate := &quotaCreatorGate{root: root.file.Name(), file: root.file, identity: quotaGateIdentity{
		device: root.device, inode: root.inode, mode: root.mode, uid: root.uid, gid: root.gid,
	}}
	snapshotter = &FileSnapshotter{
		snapshotsRoot: state.store.snapshotsRoot, stagingRoot: state.store.stagingRoot, intentRoot: state.store.intentRoot,
		chains: state.store.chains, syncDirectoryFn: syncDirectory, publishFn: publishNoReplace,
		locks: make(map[string]*keyLock), quotaManager: manager, quotaGate: gate,
	}
	state.roots[0].file = nil
	state.closed = true
	return snapshotter, nil
}

// verifyQuotaActivationRoots compares all named managed roots with the captured
// originals after child FD closure, retaining only the exact EX root for transfer.
// Reopened directories are comparison witnesses and cannot replace originals.
func verifyQuotaActivationRoots(ctx context.Context, state *snapshotDiscoveryState) error {
	if err := contextError(ctx); err != nil {
		return err
	}
	paths := [4]string{filepath.Dir(state.store.intentRoot), state.store.snapshotsRoot, state.store.stagingRoot, state.store.intentRoot}
	if err := verifySnapshotDiscoveryGateRoot(state.roots[0]); err != nil {
		return err
	}
	for index, path := range paths {
		file, err := openRootAccessDirectory(path)
		if err != nil {
			return err
		}
		var stat unix.Stat_t
		err = unix.Fstat(int(file.Fd()), &stat)
		if closeErr := file.Close(); err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		original := state.roots[index]
		if uint64(stat.Dev) != original.device || stat.Ino != original.inode || stat.Mode != original.mode || stat.Uid != original.uid || stat.Gid != original.gid {
			return fmt.Errorf("%w: original quota startup directory changed", ErrCorrupt)
		}
	}
	return verifySnapshotDiscoveryGateRoot(state.roots[0])
}

// Close consumes the shared discovery state and releases its children before
// the EX root. A copied handle after successful transfer cannot close the active
// creator or either borrowed allocator handle; no Sync or deletion is performed.
func (discovery *QuotaDiscovery) Close() error {
	if discovery == nil {
		return nil
	}
	return (&Discovery{state: discovery.state}).Close()
}
