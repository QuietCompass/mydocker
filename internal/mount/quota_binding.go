//go:build linux

package mount

import (
	"context"
	"errors"
	"mydocker/internal/ownership"
	"reflect"
)

// QuotaVerifier reopens the original Snapshot publication and synchronously
// verifies its live allocator labels/limits. It must not reenter MountManager.
type QuotaVerifier interface {
	VerifyQuotaMount(context.Context, OverlaySpec) error
}

// QuotaExposureRecorder persists the mandatory exposure head before a kernel
// mount. It must not reenter MountManager or infer global reference release.
type QuotaExposureRecorder interface {
	RecordQuotaMountExposure(context.Context, OverlaySpec) error
}

// NewManagerWithQuota binds quota mounts to a live Snapshot verifier/recorder;
// existing constructors retain their historical schema-1/2 behavior.
func NewManagerWithQuota(root string, verifier QuotaVerifier) (*Manager, error) {
	return NewManagerWithHostOpsAndQuota(root, LinuxHostOps{}, verifier)
}

// NewManagerWithHostOpsAndQuota supplies the same production binding with an
// injectable syscall boundary for deterministic, unprivileged tests.
func NewManagerWithHostOpsAndQuota(root string, host HostOps, verifier QuotaVerifier) (*Manager, error) {
	if nilQuotaVerifier(verifier) {
		return nil, errors.New("quota mount verifier is required")
	}
	manager, err := openManager(root, host, true)
	if err != nil {
		return nil, err
	}
	manager.quota = verifier
	return manager, nil
}

// OpenManagerWithQuota opens existing intents without mutation and supplies the
// live verifier needed to classify existing quota records without upgrading them.
func OpenManagerWithQuota(root string, verifier QuotaVerifier) (*Manager, error) {
	if nilQuotaVerifier(verifier) {
		return nil, errors.New("quota mount verifier is required")
	}
	manager, err := openManager(root, LinuxHostOps{}, false)
	if err != nil {
		return nil, err
	}
	manager.quota = verifier
	return manager, nil
}

// validateQuotaSpec checks complete, identical root and quota publication
// identities; a hash without its complete original authority is insufficient.
func validateQuotaSpec(spec OverlaySpec) error {
	if spec.Quota == nil {
		return nil
	}
	if spec.Quota.Validate() != nil || spec.RootAccess == nil {
		return errors.New("quota mount requires complete publication and root access")
	}
	root := spec.Quota.RootAccess
	want := RootAccessProof{Profile: root.Profile, Parent: RootDirectoryIdentity{Device: root.Parent.Device, Inode: root.Parent.Inode}, Upper: RootDirectoryIdentity{Device: root.Upper.Device, Inode: root.Upper.Inode}, Work: RootDirectoryIdentity{Device: root.Work.Device, Inode: root.Work.Inode}}
	if *spec.RootAccess != want {
		return errors.New("quota mount root identities differ from publication")
	}
	return nil
}

// verifyQuotaSpec requires the original acquisition owner and an action-time
// Snapshot/allocator readback, including on exact mounted replay.
func (manager *Manager) verifyQuotaSpec(ctx context.Context, owner ownership.OwnerKey, spec OverlaySpec) error {
	if spec.Quota == nil {
		return nil
	}
	if err := validateQuotaSpec(spec); err != nil {
		return err
	}
	intent := spec.Quota.Authority.Reservation.Intent
	if intent.OperationID != owner.OperationID || intent.Target != owner.Target || intent.Generation != uint64(owner.Generation) || intent.OwnerToken != owner.Token || nilQuotaVerifier(manager.quota) {
		return errors.New("quota mount lacks original owner or live verifier")
	}
	return manager.quota.VerifyQuotaMount(ctx, spec.Clone())
}

// nilQuotaVerifier rejects typed nil capabilities before constructor effects or
// action-time calls; a method set alone is not a usable readback authority.
func nilQuotaVerifier(verifier QuotaVerifier) bool {
	if verifier == nil {
		return true
	}
	value := reflect.ValueOf(verifier)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	}
	return false
}

// recordQuotaExposure admits only v4 acquisition and advances its durable head
// while the manager mutex excludes another mount or absence lease.
func (manager *Manager) recordQuotaExposure(ctx context.Context, spec OverlaySpec) error {
	if spec.Quota == nil {
		return nil
	}
	recorder, ok := manager.quota.(QuotaExposureRecorder)
	if spec.Quota.SchemaVersion != ExposureQuotaSchemaVersion || !ok {
		return errors.New("quota mount requires mandatory v4 exposure recording")
	}
	if err := recorder.RecordQuotaMountExposure(ctx, spec.Clone()); err != nil {
		return err
	}
	return contextError(ctx)
}
