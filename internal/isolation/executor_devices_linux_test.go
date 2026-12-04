//go:build linux

package isolation

import (
	"context"
	"os"
	"testing"

	"mydocker/internal/rootfsview"
)

// TestPopulateExecutorDevicesRequiresOriginal verifies the shared device and
// devpts producer with kernel seams, including a mismatched named tmpfs before
// any device node or mount effect.
func TestPopulateExecutorDevicesRequiresOriginal(t *testing.T) {
	for _, scenario := range []string{"original", "different-mount", "different-owner", "named-close"} {
		t.Run(scenario, func(t *testing.T) {
			held, err := os.CreateTemp(t.TempDir(), "held")
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			ops := newFakeViewOps()
			id := ops.objects[900]
			if scenario == "different-mount" {
				id.MountID++
			}
			if scenario == "different-owner" {
				id.UID++
			}
			ops.objects[int(held.Fd())] = id
			if scenario == "named-close" {
				ops.fail["close:900"] = os.ErrClosed
			}
			plan, err := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
			if err != nil {
				t.Fatal(err)
			}
			bootstrap := testPID1ChildBootstrap(ops.fakeOps)
			var view RootfsViewEvidence
			err = runPID1Child(context.Background(), ops, &fakeThreadLocker{}, defaultNamespaceCleanupTimeout, bootstrap, func(ctx context.Context, helper *LockedHelper) error {
				var err error
				view, err = helper.PopulateExecutorDevices(ctx, held, plan)
				return err
			})
			if scenario == "original" {
				if err != nil || view.ValidateFor(plan, bootstrap.Namespaces.Inodes[NamespaceMount]) != nil {
					t.Fatal("original failed", err)
				}
			} else if err == nil || containsCall(ops.mutations, "mknod:") || containsCall(ops.mutations, "mount:") {
				t.Fatal("changed original reached device mutation", err, ops.mutations)
			}
		})
	}
}
