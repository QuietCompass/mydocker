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

// createQuotaNamespaceOverlayFixed uses the distinct live-session owner while
// preserving original v2 source and namespace alias evidence. No host mount
// fallback or old childless qualification can enter this caller.
func createQuotaNamespaceOverlayFixed(ctx context.Context, store *snapshot.FileSnapshotter, request snapshot.QuotaRequest, pin *quotaNamespacePin, owner *quotaFixedCommandOwner, target string) (snapshot.QuotaNamespaceCompletion, error) {
	if store == nil || pin == nil || request.Reservation.Intent != pin.intent.Quota {
		return snapshot.QuotaNamespaceCompletion{}, errors.New("quota namespace source differs from original pin intent")
	}
	return store.WithNewQuotaNamespaceSource(ctx, request, func(source *snapshot.QuotaNamespaceSource) error {
		return pin.borrowFixedOwned(ctx, owner, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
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
