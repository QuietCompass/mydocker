//go:build linux && amd64

package slim

import (
	"context"
	"errors"

	"mydocker/internal/isolation"
	"mydocker/internal/mount"
	"mydocker/internal/snapshot"
)

// prepareRootMetadata is called by the real actor Finalize path while holding
// attempt.mu, after exact Bundle/config matching and before I/O source capture.
// It neither releases the newborn nor borrows any original source callback FD.
// The independent creator record preserves the 0700 completion and records the
// actual host upper transition before a new I/O read lease may begin.
func (attempt *storageActorAttempt) prepareRootMetadata(ctx context.Context, store *snapshot.FileSnapshotter) (resultErr error) {
	if attempt == nil || store == nil || ctx == nil || ctx.Err() != nil || attempt.rootMetadataStarted || attempt.unknown != nil || attempt.source == nil || attempt.pinOwner == nil || attempt.reservation.ProjectID == 0 || len(attempt.bundleResult.Configuration) == 0 {
		return errors.New("actor root metadata lacks original finalization gate")
	}
	select {
	case <-attempt.source.done:
	default:
		return errors.New("actor root metadata source still acquiring")
	}
	attempt.source.mu.Lock()
	complete, sourceErr := attempt.source.completion, attempt.source.failure
	attempt.source.mu.Unlock()
	if sourceErr != nil || complete.Checksum == "" {
		return errors.Join(errors.New("actor root metadata source unknown"), sourceErr)
	}
	owner := attempt.pinOwner
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.uncertain != nil || owner.pin == nil || owner.child != attempt.child {
		return errors.New("actor root metadata pin owner unavailable")
	}
	attempt.rootMetadataStarted = true
	defer func() {
		if resultErr != nil {
			attempt.unknown = errors.Join(attempt.unknown, resultErr)
			owner.uncertain = errors.Join(owner.uncertain, resultErr)
			if attempt.apparmor != nil {
				attempt.apparmor.Taint(resultErr)
			}
		}
	}()
	if err := attempt.verifyGatedNewborn(ctx); err != nil {
		return err
	}
	request := snapshot.QuotaRequest{Key: attempt.birth.Owner.Token, ParentChainID: attempt.birth.ParentChainID, AttemptID: attempt.birth.AttemptID, Reservation: attempt.reservation}
	if err := attempt.journal.append(ctx, &attempt.reference, "rootfs-metadata-before", struct {
		CompleteSHA256      string `json:"complete_sha256"`
		ConfigurationSHA256 string `json:"configuration_sha256"`
	}{complete.Checksum, attempt.bundleResult.ConfigurationSHA256}); err != nil {
		return err
	}
	var exposure snapshot.QuotaNamespaceExposure
	ready, err := store.WithQuotaNamespaceActorRootfs(ctx, request, func(intent snapshot.QuotaNamespaceActorRootfsIntent, prepared snapshot.QuotaNamespaceExposure, original snapshot.QuotaNamespaceCompletion) (out snapshot.QuotaNamespaceActorRootfs, effectErr error) {
		if original != complete || intent.Target != storageActorRootfsTarget || prepared.Owner.Init != owner.pin.intent.Init || prepared.Owner.Namespace != owner.pin.intent.Namespace || prepared.Owner.Root != owner.pin.intent.Root || prepared.Authority.Reservation != attempt.reservation {
			return out, errors.New("actor root metadata creator and held pin differ")
		}
		err := owner.pin.borrowPrincipal(ctx, nil, nil, owner, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
			var err error
			out, err = mount.PrepareQuotaNamespaceActorRootfs(ctx, session, prepared, original, intent)
			return err
		})
		if err == nil {
			exposure = prepared
		}
		return out, err
	})
	if err != nil {
		return err
	}
	if err := attempt.verifyGatedNewborn(ctx); err != nil {
		return err
	}
	if err := attempt.journal.append(ctx, &attempt.reference, "rootfs-metadata-ready", ready); err != nil {
		return err
	}
	attempt.rootMetadata = &ready
	attempt.rootExposure = &exposure
	attempt.rootCompletion = complete
	return nil
}
