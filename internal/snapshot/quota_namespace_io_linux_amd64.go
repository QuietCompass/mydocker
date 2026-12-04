//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"reflect"

	"mydocker/internal/unpack"
)

// WithActorIOSources lends the three current data directories to the same actor
// that completed this quota Overlay. No descriptor is exposed until the original
// publication, immutable image, live quota and the upper-mode transition agree.
// The callback runs synchronously under the creator and chain owner locks.
func (snapshotter *FileSnapshotter) WithActorIOSources(ctx context.Context, original QuotaNamespaceSourceCheckpoint, ready QuotaNamespaceActorRootfs, action func([3]*os.File) error) (resultErr error) {
	if snapshotter == nil || contextError(ctx) != nil || validSnapshotKey(original.Key) != nil || original.SchemaVersion != 1 || action == nil {
		return ErrConflict
	}
	chains, ok := snapshotter.chains.(ioChainSource)
	if !ok {
		return ErrConflict
	}
	unlock := snapshotter.lock(original.Key)
	defer unlock()
	gate, err := snapshotter.beginSnapshotOperation()
	if err != nil {
		return err
	}
	defer finishSnapshotOperation(gate, &resultErr)
	if !snapshotter.lifecycle.TryRLock() {
		return ErrPending
	}
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyQuotaGate(); err != nil {
		return err
	}
	control, err := snapshotter.readStableControl(ctx, original.Key)
	if err != nil {
		return err
	}
	if !namespaceQuotaIntent(control) || control.Intent.SnapshotKey != original.Key || control.Intent.ParentChainID != original.ParentChainID || control.Quota.NamespaceDelete != nil || control.Quota.NamespaceOrigin == nil || !reflect.DeepEqual(original.Origin, *control.Quota.NamespaceOrigin) || control.Quota.Prepared == nil || !reflect.DeepEqual(original.Prepared, *control.Quota.Prepared) || control.Quota.NamespacePrepared == nil || control.Quota.NamespaceComplete == nil || control.Quota.NamespaceActorRootfsReady == nil || ready != *control.Quota.NamespaceActorRootfsReady || ready.ValidateFor(*control.Quota.NamespacePrepared, *control.Quota.NamespaceComplete, original.Origin.Reservation) != nil || snapshotter.namespaceBorn[original.Key] != control.Quota.NamespaceComplete.Checksum || original.Limits != control.Quota.NamespacePrepared.Limits || original.Sources != control.Quota.NamespacePrepared.Sources || original.HostNamespace != control.Quota.NamespacePrepared.HostNamespace {
		return ErrConflict
	}
	digest, err := stableRecoveryControlDigest(control.Directory)
	if err != nil {
		return err
	}
	witness := &quotaCancellationWitness{digest: digest}
	return snapshotter.withNamespaceRootfsGraph(ctx, control, true, func(parent *os.File, leaves []*os.File) error {
		if len(leaves) != 2 {
			return ErrCorrupt
		}
		return chains.WithIORoot(ctx, original.ParentChainID, func(chain unpack.Chain, lower *os.File) error {
			files := [3]*os.File{lower, leaves[0], leaves[1]}
			expected := original.Sources
			expected[1] = ready.Upper
			verify := func() error {
				if err := witness.verify(control); err != nil {
					return err
				}
				host, err := readQuotaSourceHost()
				if err != nil || host != original.HostNamespace {
					return errors.Join(ErrConflict, err)
				}
				for index, file := range files {
					identity, err := ReadQuotaNamespaceFileIdentity(file)
					if err != nil || identity != expected[index] {
						return errors.Join(ErrConflict, err)
					}
				}
				return snapshotter.verifyQuotaGraphWithObserver(ctx, control, parent, leaves, snapshotter.quotaManager)
			}
			if err := verify(); err != nil {
				return err
			}
			return errors.Join(action(files), verify())
		})
	})
}
