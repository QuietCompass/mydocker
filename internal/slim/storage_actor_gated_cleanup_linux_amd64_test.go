//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/snapshot"
)

// TestGatedChildClosesBeforeOverlayUnmount exercises both actual protocol
// endpoints, all owned file closes and the sole wait. The injected overlay
// remains attached to the frozen pin until the separate Overlay inverse.
func TestGatedChildClosesBeforeOverlayUnmount(t *testing.T) {
	for _, scenario := range []string{"closed", "changed-target", "extra-mount", "late-close"} {
		t.Run(scenario, func(t *testing.T) {
			child, role, anchor, diagnostic, done := storageActorCancelFixture(t)
			id := snapshot.QuotaNamespaceFileIdentity{Device: unix.Mkdev(0, 40), Inode: 5, MountID: 25, UniqueMountID: 125, Mode: unix.S_IFDIR | 0700, Magic: unix.OVERLAYFS_SUPER_MAGIC}
			line := "25 21 0:40 / /tmp/mydocker-executor/rootfs rw,nosuid,nodev - overlay overlay rw,lowerdir=fd/10,upperdir=fd/11,workdir=fd/12"
			complete := snapshot.QuotaNamespaceCompletion{SchemaVersion: 1, PreparedSHA256: strings.Repeat("a", 64), Checksum: strings.Repeat("b", 64), Mount: snapshot.QuotaNamespaceMount{Target: storageActorRootfsTarget, Identity: id, MountInfo: line}}
			table := role.observation.Scratch.MountInfo + line + "\n"
			if scenario == "extra-mount" {
				table += "68 20 0:3 / /unexpected rw - tmpfs tmpfs rw\n"
			}
			role.scratchOps.mounts = func() ([]byte, error) { return []byte(table), nil }
			role.proc.ops.mounts = role.scratchOps.mounts
			unmounts := 0
			role.scratchOps.unmount = func() error { unmounts++; return errors.New("unexpected scratch unmount") }
			role.proc.ops.unmount = role.scratchOps.unmount
			target, err := os.CreateTemp(t.TempDir(), "observed-overlay-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = target.Close() })
			role.scratchOps.open = func(name string) (*os.File, error) {
				if name != storageActorRootfsTarget {
					return nil, errors.New("foreign target")
				}
				return target, nil
			}
			oldIdentity := role.scratchOps.identity
			role.scratchOps.identity = func(file *os.File) (quotaPinIdentity, error) {
				if file != target {
					return oldIdentity(file)
				}
				v := storageActorSnapshotIdentity(id)
				if scenario == "changed-target" {
					v.UniqueMountID++
				}
				return v, nil
			}
			oldClose := role.closeFile
			role.closeFile = func(file *os.File) error {
				err := oldClose(file)
				if scenario == "late-close" && file == target {
					return errors.Join(err, errors.New("target close lost"))
				}
				return err
			}
			go storageActorServeCancel(role, diagnostic, done)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err = child.cancelGated(ctx, &complete)
			roleErr := <-done
			if unmounts != 0 {
				t.Fatal("child unmounted a pinned original")
			}
			if scenario != "closed" {
				if err == nil || roleErr == nil || anchor.reaps != 0 || child.closed {
					t.Fatal("unconfirmed close accepted", err, roleErr)
				}
				return
			}
			if err != nil || roleErr != nil || anchor.reaps != 1 || !child.closed || !child.outputEOF || !child.diagnosticEOF || child.verifyGatedCancellation() != nil || role.proc.mounted != nil || role.proc.before != nil || role.bareTarget != nil {
				t.Fatal("mounted child closure not proved", err, roleErr)
			}
			if err := child.cancelNewborn(ctx); err == nil {
				t.Fatal("mounted ACK was accepted as bare cancellation")
			}
			changed := complete
			changed.Mount.Identity.Inode++
			if err := child.cancelGated(ctx, &changed); err == nil || anchor.reaps != 1 {
				t.Fatal("changed completion adopted", err)
			}
		})
	}
}
