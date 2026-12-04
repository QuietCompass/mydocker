//go:build linux && amd64

package snapshot

import (
	"context"
	"errors"
	"os"
	"testing"
)

// TestQuotaNamespaceStopsBeforeMount distinguishes closure of this exact
// callback from another source, a changed checkpoint and a late FD close.
func TestQuotaNamespaceStopsBeforeMount(t *testing.T) {
	for _, scenario := range []string{"stop", "wrong-checkpoint", "late-close"} {
		t.Run(scenario, func(t *testing.T) {
			f, ops, _, _, _ := namespaceSourceFixture(t)
			ctx := context.Background()
			var held *QuotaNamespaceSource
			closeFile := ops.close
			ops.close = func(file *os.File) error {
				err := closeFile(file)
				if scenario == "late-close" && held != nil && file == held.files[0] {
					return errors.Join(err, errors.New("original lower close failed"))
				}
				return err
			}
			_, err := f.snapshotter.withNewQuotaNamespaceSource(ctx, f.request, func(source *QuotaNamespaceSource) error {
				held = source
				checkpoint, err := source.PreparationCheckpoint(ctx)
				if err != nil {
					return err
				}
				if scenario == "wrong-checkpoint" {
					checkpoint.Key += "other"
				}
				return source.StopBeforeMount(ctx, checkpoint)
			}, ops)
			if held == nil || err == nil || held.ClosedBeforeMount(err) != (scenario == "stop") || (&QuotaNamespaceSource{}).ClosedBeforeMount(err) {
				t.Fatalf("wrong closure %v", err)
			}
			if held.active || held.files != ([3]*os.File{}) || held.mounted != nil {
				t.Fatal("source descriptors or mount retained")
			}
			control, err := f.snapshotter.readStableControl(ctx, f.request.Key)
			if err != nil || control.Quota.NamespacePrepared != nil || control.Quota.NamespaceComplete != nil || control.Quota.Prepared == nil {
				t.Fatalf("unexpected on-disk preparation %v", err)
			}
		})
	}
}
