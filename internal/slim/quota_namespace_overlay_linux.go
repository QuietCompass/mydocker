//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"

	"mydocker/internal/isolation"
	"mydocker/internal/mount"
	"mydocker/internal/snapshot"
)

// createQuotaNamespaceOverlay lends only newly born Snapshot v5 sources to the
// original pin's synchronous borrow. Complete pin birth/private records are
// captured while that pin is locked; a plain digest or caller boolean cannot
// replace a live session. All uncertain effects remain retained without cleanup.
func createQuotaNamespaceOverlay(ctx context.Context, store *snapshot.FileSnapshotter, request snapshot.QuotaRequest, pin *quotaNamespacePin, target string) (snapshot.QuotaNamespaceCompletion, error) {
	return createQuotaNamespaceOverlayOwned(ctx, store, request, pin, nil, target)
}

// createQuotaNamespaceOverlayOwned preserves the adopted owner while borrowing
// its fresh source; old independent component callers supply no adopted owner.
func createQuotaNamespaceOverlayOwned(ctx context.Context, store *snapshot.FileSnapshotter, request snapshot.QuotaRequest, pin *quotaNamespacePin, owner *quotaChildlessOwner, target string) (snapshot.QuotaNamespaceCompletion, error) {
	if store == nil || pin == nil || request.Reservation.Intent != pin.intent.Quota {
		return snapshot.QuotaNamespaceCompletion{}, errors.New("quota namespace source differs from original pin intent")
	}
	return store.WithNewQuotaNamespaceSource(ctx, request, func(source *snapshot.QuotaNamespaceSource) error {
		return pin.borrowOwned(ctx, owner, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
			if len(pin.records) < 3 || pin.records[0].Phase != "birth" || pin.records[1].Phase != "private" || pin.records[len(pin.records)-1].Phase != "borrow-open" {
				return errors.New("namespace overlay lacks live original pin checkpoints")
			}
			birth, err := json.Marshal(pin.records[0])
			if err != nil {
				return err
			}
			private, err := json.Marshal(pin.records[1])
			if err != nil {
				return err
			}
			original := snapshot.QuotaNamespaceOwnerOriginal{BootID: pin.host.Boot, Init: pin.intent.Init, Namespace: pin.intent.Namespace, Root: pin.intent.Root, Allocation: pin.intent.Quota, PinBirth: birth, PrivateCheckpoint: private}
			return mount.MountQuotaNamespace(ctx, session, source, original, target)
		})
	})
}
