//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"testing"
)

// TestQuotaNamespacePreparationCheckpointStaysInsideCallback exercises actual
// fresh directory preparation and its later effect through the same callback.
// A retained observation has no paths/FDs and cannot reactivate the live source.
func TestQuotaNamespacePreparationCheckpointStaysInsideCallback(t *testing.T) {
	f, ops, owner, observed, bare := namespaceSourceFixture(t)
	var retained *QuotaNamespaceSource
	var checkpoint QuotaNamespaceSourceCheckpoint
	effects := 0
	complete, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(source *QuotaNamespaceSource) error {
		retained = source
		var err error
		checkpoint, err = source.PreparationCheckpoint(context.Background())
		if err != nil {
			return err
		}
		if checkpoint.SchemaVersion != 1 || checkpoint.Key != f.request.Key || checkpoint.ParentChainID != f.request.ParentChainID || checkpoint.Origin.Reservation != f.request.Reservation || checkpoint.Prepared.Authority.Reservation != f.request.Reservation || checkpoint.Limits.Reservation != f.request.Reservation || checkpoint.Sources != source.identities || checkpoint.HostNamespace != source.host || source.control.Quota.NamespacePrepared != nil {
			t.Fatal("checkpoint does not represent real pre-mount originals")
		}
		again, err := source.PreparationCheckpoint(context.Background())
		if err != nil || again != checkpoint {
			return errors.Join(errors.New("same live checkpoint changed"), err)
		}
		return source.consume(context.Background(), namespaceSourceSession(source, observed), owner, "/target", bare, namespaceSourceTestEffect(t, source, &effects, nil))
	}, ops)
	if err != nil || complete.Checksum == "" || effects != 1 {
		t.Fatal("same callback did not finish one real source effect", err)
	}
	if late, err := retained.PreparationCheckpoint(context.Background()); err == nil || late != (QuotaNamespaceSourceCheckpoint{}) {
		t.Fatal("expired source returned a usable checkpoint")
	}
}

// TestQuotaNamespacePreparationCheckpointUnknownConsumesEffect verifies that
// transient observation corruption and cancellation remain sticky even when the
// injected problem is removed before a later Consume in that same callback.
func TestQuotaNamespacePreparationCheckpointUnknownConsumesEffect(t *testing.T) {
	for _, scenario := range []string{"cancelled-context", "control-changed", "original-closed"} {
		t.Run(scenario, func(t *testing.T) {
			f, ops, owner, observed, bare := namespaceSourceFixture(t)
			effects := 0
			_, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(source *QuotaNamespaceSource) error {
				ctx := context.Background()
				originalDigest := source.witness.digest
				switch scenario {
				case "cancelled-context":
					cancelCtx, cancel := context.WithCancel(ctx)
					cancel()
					ctx = cancelCtx
				case "control-changed":
					source.witness.digest = "changed"
				case "original-closed":
					if err := source.files[0].Close(); err != nil {
						t.Fatal(err)
					}
				}
				checkpoint, observeErr := source.PreparationCheckpoint(ctx)
				if observeErr == nil || checkpoint != (QuotaNamespaceSourceCheckpoint{}) {
					t.Fatal("uncertain prepared checkpoint admitted")
				}
				source.witness.digest = originalDigest
				effectErr := source.consume(context.Background(), namespaceSourceSession(source, observed), owner, "/target", bare, namespaceSourceTestEffect(t, source, &effects, nil))
				if effectErr == nil || effects != 0 {
					t.Fatal("later read restored consumed source authority")
				}
				return observeErr
			}, ops)
			if err == nil || effects != 0 {
				t.Fatal("uncertain source completed")
			}
		})
	}
}

// TestQuotaNamespaceInspectPreparationKeepsOriginalAdmission confirms an
// observational failure cannot consume the creator's next mount or conceal a
// replacement. Successful reads must match the original FD-backed checkpoint.
func TestQuotaNamespaceInspectPreparationKeepsOriginalAdmission(t *testing.T) {
	f, ops, owner, observed, bare := namespaceSourceFixture(t)
	ctx := context.Background()
	var retained *QuotaNamespaceSource
	effects := 0
	_, err := f.snapshotter.withNewQuotaNamespaceSource(ctx, f.request, func(source *QuotaNamespaceSource) error {
		retained = source
		expected, err := source.PreparationCheckpoint(ctx)
		if err != nil {
			return err
		}
		digest := source.witness.digest
		source.witness.digest = "unrelated"
		if _, err := source.InspectPreparation(ctx); err == nil || source.consumed {
			t.Fatal("read-only inspection admitted a changed original or consumed the creator")
		}
		source.witness.digest = digest
		actual, err := source.InspectPreparation(ctx)
		if err != nil || actual != expected {
			return errors.Join(errors.New("read-only inspection lost original source"), err)
		}
		return source.consume(ctx, namespaceSourceSession(source, observed), owner, "/target", bare, namespaceSourceTestEffect(t, source, &effects, nil))
	}, ops)
	if err != nil || effects != 1 {
		t.Fatalf("read-only inspection changed creator lifecycle: effects=%d err=%v", effects, err)
	}
	if _, err := retained.InspectPreparation(ctx); err == nil {
		t.Fatal("inspected a creator after its original FDs closed")
	}
}
