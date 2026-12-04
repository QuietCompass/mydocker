//go:build linux

package isolation

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
	"mydocker/internal/rootfsview"
)

// PopulateExecutorDevices uses the real PID1 helper after the actor has mounted
// and retained a fresh /dev tmpfs. It requires the held and named mount to match
// before creating any nodes, and returns the actual private devpts readback.
func (h *LockedHelper) PopulateExecutorDevices(ctx context.Context, held *os.File, plan rootfsview.Plan) (evidence RootfsViewEvidence, err error) {
	if err := validateContext(ctx); err != nil {
		return evidence, err
	}
	if err := h.checkThread(); err != nil {
		return evidence, err
	}
	if held == nil || !h.pid1Child || h.rootfsStarted || h.created[NamespaceMount] == 0 || h.created[NamespacePID] == 0 {
		return evidence, errors.New("Executor devices require the original PID1 mount session")
	}
	if err := plan.Validate(); err != nil {
		return evidence, err
	}
	ops, ok := h.ops.(rootfsViewOps)
	if !ok {
		return evidence, errors.New("Executor device observations unavailable")
	}
	actual, err := ops.readViewObject(int(held.Fd()))
	if err != nil || actual.Mode != unix.S_IFDIR|0755 || actual.UID != 0 || actual.GID != 0 || actual.FilesystemMagic != tmpfsFilesystemMagic || actual.MountID == 0 {
		return evidence, errors.Join(errors.New("Executor device original is not a private tmpfs"), err)
	}
	named, err := h.ops.OpenDirectoryNoSymlink("/dev")
	if err != nil {
		return evidence, err
	}
	current, readErr := ops.readViewObject(named)
	closeErr := h.ops.Close(named)
	if readErr != nil || closeErr != nil || current != actual {
		return evidence, errors.Join(errors.New("Executor device mount changed"), readErr, closeErr)
	}
	h.rootfsStarted = true
	if err := h.populateMinimalDeviceNodes(); err != nil {
		return evidence, err
	}
	view, err := h.preparePrivateDevpts(ctx, ops, plan)
	if err != nil || view.Dev != actual {
		return evidence, errors.Join(errors.New("Executor private devices differ from original tmpfs"), err)
	}
	return view, nil
}
