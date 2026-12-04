//go:build linux && amd64

package mount

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/snapshot"
)

// quotaMountSession permits deterministic inventory faults in ordinary tests;
// the exported entry point accepts only a real isolation session capability.
type quotaMountSession interface {
	Observe(context.Context) (isolation.BorrowedMountObservation, error)
	ReadMountInfo(context.Context) ([]byte, error)
	WithRoot(context.Context, isolation.MountRootIdentity, func(int) error) error
	WithProcFDPaths(context.Context, []int, func([]string) error) error
}

// quotaNamespaceMountOps separates actual filesystem effects from pure tests.
// No default can issue a host MountManager call or a path-based retry.
type quotaNamespaceMountOps struct {
	openTarget func(int, string) (*os.File, error)
	identity   func(*os.File) (snapshot.QuotaNamespaceFileIdentity, error)
	empty      func(*os.File) error
	mount      func(string, string, string, uintptr, string) error
	close      func(*os.File) error
}

// quotaNamespaceConsume lends exact source FDs after the immutable prepared
// record is durable. Only the Snapshot fresh-source capability supplies it.
type quotaNamespaceConsume func(context.Context, *isolation.BorrowedMountSession, snapshot.QuotaNamespaceOwnerOriginal, string, snapshot.QuotaNamespaceFileIdentity, func([3]*os.File) (snapshot.QuotaNamespaceMount, error)) error

// MountQuotaNamespace creates one overlay only inside an active borrowed mount
// namespace. The source writes its one-shot prepared gate first; unknown effects
// are retained with no host fallback, rollback mount, unmount or automatic retry.
// This returns no public mount receipt and proves no closed reference domain.
func MountQuotaNamespace(ctx context.Context, session *isolation.BorrowedMountSession, source *snapshot.QuotaNamespaceSource, owner snapshot.QuotaNamespaceOwnerOriginal, target string) error {
	if session == nil || source == nil {
		return errors.New("namespace overlay requires original session and source")
	}
	ops := quotaNamespaceMountOps{openTarget: openQuotaNamespaceTarget, identity: snapshot.ReadQuotaNamespaceFileIdentity, empty: emptyQuotaNamespaceTarget, mount: unix.Mount, close: func(f *os.File) error { return f.Close() }}
	return mountQuotaNamespace(ctx, session, session, source.Consume, owner, target, ops)
}

// mountQuotaNamespace confines source acquisition and target observations to the
// same live thread; the private interfaces are used only for fault tests.
func mountQuotaNamespace(ctx context.Context, session quotaMountSession, actual *isolation.BorrowedMountSession, consume quotaNamespaceConsume, owner snapshot.QuotaNamespaceOwnerOriginal, target string, ops quotaNamespaceMountOps) error {
	if ctx == nil || ctx.Err() != nil || session == nil || consume == nil || !filepath.IsAbs(target) || filepath.Clean(target) != target || target == "/" || strings.ContainsAny(target, "\x00\n\r\t ,:\\") {
		return errors.New("invalid private namespace overlay target")
	}
	observation, err := session.Observe(ctx)
	if err != nil || observation.Namespace != owner.Namespace || observation.Root != owner.Root {
		return errors.Join(errors.New("namespace overlay owner differs"), err)
	}
	before, err := session.ReadMountInfo(ctx)
	if err != nil {
		return err
	}
	initial, err := quotaNamespaceInventory(before, target, false)
	if err != nil {
		return err
	}
	return session.WithRoot(ctx, owner.Root, func(root int) (resultErr error) {
		bare, err := ops.openTarget(root, target)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, ops.close(bare)) }()
		original, err := ops.identity(bare)
		if err != nil || original.Mode != unix.S_IFDIR|0700 || original.UID != 0 || original.GID != 0 {
			return errors.Join(errors.New("namespace target is not original root-private directory"), err)
		}
		if err := ops.empty(bare); err != nil {
			return err
		}
		return consume(ctx, actual, owner, target, original, func(files [3]*os.File) (mounted snapshot.QuotaNamespaceMount, resultErr error) {
			var sourcePaths [3]string
			descriptors := make([]int, 0, 4)
			for _, file := range files {
				if file == nil {
					return mounted, errors.New("missing retained namespace source")
				}
				id, err := ops.identity(file)
				if err != nil || id.Device == original.Device && id.Inode == original.Inode {
					return mounted, errors.Join(errors.New("overlay source overlaps bare target"), err)
				}
				descriptors = append(descriptors, int(file.Fd()))
			}
			current, err := session.ReadMountInfo(ctx)
			if err != nil || !bytesEqualMountInventory(current, before) {
				return mounted, errors.Join(errors.New("namespace mounts changed before single effect"), err)
			}
			held, err := ops.identity(bare)
			if err != nil || held != original {
				return mounted, errors.Join(errors.New("bare target changed"), err)
			}
			// Only this actual mount syscall runs with the original task-directory
			// cwd. All source aliases and the target still belong to the borrowed
			// namespace. The helper restores cwd and closes its private duplicates
			// before any subsequent session observation or source completion.
			descriptors = append(descriptors, int(bare.Fd()))
			if err := session.WithProcFDPaths(ctx, descriptors, func(paths []string) error {
				if len(paths) != 4 {
					return errors.New("borrowed mount descriptor names incomplete")
				}
				copy(sourcePaths[:], paths[:3])
				data := "lowerdir=" + sourcePaths[0] + ",upperdir=" + sourcePaths[1] + ",workdir=" + sourcePaths[2] + ",index=off,metacopy=off,redirect_dir=nofollow,nfs_export=off,xino=off"
				return ops.mount("overlay", paths[3], "overlay", unix.MS_NOSUID|unix.MS_NODEV, data)
			}); err != nil {
				return mounted, fmt.Errorf("mount quota overlay through original task FD resolver: %w", err)
			}
			after, err := session.ReadMountInfo(ctx)
			if err != nil {
				return mounted, err
			}
			final, err := quotaNamespaceInventory(after, target, true)
			if err != nil {
				return mounted, err
			}
			overlay, err := quotaNamespaceOverlayAdded(initial, final, target, sourcePaths)
			if err != nil {
				return mounted, err
			}
			opened, err := ops.openTarget(root, target)
			if err != nil {
				return mounted, err
			}
			id, idErr := ops.identity(opened)
			closeErr := ops.close(opened)
			if idErr != nil || closeErr != nil || id.Magic != unix.OVERLAYFS_SUPER_MAGIC || id.MountID != overlay.Identity.MountID || id.MountID == original.MountID || id.UniqueMountID == original.UniqueMountID {
				return mounted, errors.Join(errors.New("mounted overlay descriptor differs"), idErr, closeErr)
			}
			currentObservation, err := session.Observe(ctx)
			if err != nil || currentObservation != observation {
				return mounted, errors.Join(errors.New("namespace thread changed during mount"), err)
			}
			return snapshot.QuotaNamespaceMount{Target: target, Identity: id, MountInfo: overlay.controlFields}, nil
		})
	})
}

// bytesEqualMountInventory compares complete parsed inventories, allowing only
// irrelevant proc formatting differences and never ignoring propagation fields.
func bytesEqualMountInventory(a, b []byte) bool {
	left, e1 := parseMountInfo(a)
	right, e2 := parseMountInfo(b)
	return e1 == nil && e2 == nil && reflect.DeepEqual(left, right)
}

// quotaNamespaceInventory rejects shared/slave propagation anywhere in the
// borrowed namespace and any stacked or descendant mount at the fresh target.
func quotaNamespaceInventory(raw []byte, target string, mounted bool) ([]mountInfoEntry, error) {
	entries, err := parseMountInfo(raw)
	if err != nil || len(entries) == 0 {
		return nil, errors.Join(errors.New("incomplete namespace inventory"), err)
	}
	count := 0
	ids := map[uint64]bool{}
	for _, entry := range entries {
		if ids[entry.Identity.MountID] {
			return nil, errors.New("duplicate namespace mount ID")
		}
		ids[entry.Identity.MountID] = true
		fields := strings.Fields(entry.controlFields)
		separator := -1
		for i, f := range fields {
			if f == "-" {
				separator = i
				break
			}
		}
		if separator != 6 {
			return nil, errors.New("namespace mount is not recursively private")
		}
		if strings.HasPrefix(entry.MountPoint, target+"/") {
			return nil, errors.New("namespace target has descendant mount")
		}
		if entry.MountPoint == target {
			count++
		}
	}
	want := 0
	if mounted {
		want = 1
	}
	if count != want {
		return nil, errors.New("namespace target mount count differs")
	}
	return entries, nil
}

// quotaNamespaceOverlayAdded requires exactly one new kernel mount and exact
// retained-source names; existing mounts may neither disappear nor change.
func quotaNamespaceOverlayAdded(before, after []mountInfoEntry, target string, sources [3]string) (mountInfoEntry, error) {
	var added mountInfoEntry
	if len(after) != len(before)+1 {
		return added, errors.New("mount inventory changed beyond one overlay")
	}
	originals := map[uint64]mountInfoEntry{}
	for _, entry := range before {
		originals[entry.Identity.MountID] = entry
	}
	for _, entry := range after {
		if original, ok := originals[entry.Identity.MountID]; ok {
			if !reflect.DeepEqual(entry, original) {
				return added, errors.New("existing namespace mount changed")
			}
			delete(originals, entry.Identity.MountID)
		} else {
			if added.Identity.MountID != 0 || entry.MountPoint != target {
				return added, errors.New("unexpected added namespace mount")
			}
			added = entry
		}
	}
	if len(originals) != 0 || added.FilesystemType != "overlay" || added.Source != "overlay" || added.SuperOptions["lowerdir"] != sources[0] || added.SuperOptions["upperdir"] != sources[1] || added.SuperOptions["workdir"] != sources[2] {
		return added, errors.New("overlay sources differ from original descriptors")
	}
	for _, required := range []string{"rw", "nosuid", "nodev"} {
		if _, ok := added.MountOptions[required]; !ok {
			return added, errors.New("overlay mount flags differ")
		}
	}
	for _, unsupported := range []string{"volatile", "userxattr"} {
		if _, present := added.SuperOptions[unsupported]; present {
			return added, errors.New("unsupported overlay feature enabled")
		}
	}
	for _, option := range []string{"nfs_export", "metacopy", "index", "xino", "redirect_dir"} {
		want := "off"
		if option == "redirect_dir" {
			want = "nofollow"
		}
		if value, present := added.SuperOptions[option]; present && value != want {
			return added, errors.New("overlay feature readback differs")
		}
	}
	return added, nil
}

// openQuotaNamespaceTarget resolves a clean target from the session's root FD;
// symlinks and writable ancestors cannot redirect the effect outside that view.
func openQuotaNamespaceTarget(root int, path string) (_ *os.File, resultErr error) {
	fd, err := unix.FcntlInt(uintptr(root), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	current := os.NewFile(uintptr(fd), "namespace-overlay-root")
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		var st unix.Stat_t
		if err := unix.Fstat(int(current.Fd()), &st); err != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return nil, errors.Join(errors.New("unsafe overlay target ancestor"), err, current.Close())
		}
		next, openErr := unix.Openat(int(current.Fd()), part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		closeErr := current.Close()
		if openErr != nil || closeErr != nil {
			if openErr == nil {
				closeErr = errors.Join(closeErr, unix.Close(next))
			}
			return nil, errors.Join(openErr, closeErr)
		}
		current = os.NewFile(uintptr(next), "namespace-overlay-target")
	}
	return current, nil
}

// emptyQuotaNamespaceTarget requires a bounded empty original without adopting
// pre-existing files as a new mount root.
func emptyQuotaNamespaceTarget(file *os.File) error {
	names, err := file.Readdirnames(1)
	if len(names) > 0 {
		return errors.New("namespace target is not empty")
	}
	if !errors.Is(err, io.EOF) {
		return errors.Join(errors.New("namespace target inventory did not reach EOF"), err)
	}
	return nil
}
