//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/iobinding"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// ioKernelLimits converts independently typed immutable public intent without
// defaults, units conversion, narrowing or hidden unlimited axes.
func ioKernelLimits(policy domain.IOPolicy) cgroupv2.IOLimits {
	scalar := func(value domain.IOScalar) cgroupv2.ScalarLimit {
		return cgroupv2.ScalarLimit{Unlimited: value.Unlimited, Value: value.Value}
	}
	return cgroupv2.IOLimits{ReadBytesPerSecond: scalar(policy.ReadBytesPerSecond), WriteBytesPerSecond: scalar(policy.WriteBytesPerSecond), ReadIOPS: scalar(policy.ReadIOPS), WriteIOPS: scalar(policy.WriteIOPS)}
}

// verifyIOHostSources rejects any mounted descendant of a managed source in
// the owner's namespace. NO_XDEV resolves the source path separately; this full
// inventory closes the otherwise-unobserved subtree crossing case.
func verifyIOHostSources(storage providerapi.IOStorageReadback, runtimePath string, runtimeRoot, workspace *os.File) error {
	files := []*os.File{storage.Files[0], storage.Files[1], storage.Files[2], storage.OverlayRoot, runtimeRoot}
	if workspace != nil {
		files = append(files, workspace)
	}
	return verifyIOHostSourceObservation(files, iobinding.ReadObjectIdentity, func() error {
		return readIOHostSourceInventory(storage, runtimePath, workspace)
	})
}

// verifyIOHostSourceObservation brackets the entire inventory and path selection
// with exact identities of the already held source FDs. A failure at either
// boundary rejects observation; a retained inode alone cannot hide mount drift.
func verifyIOHostSourceObservation(files []*os.File, identity func(*os.File) (iobinding.ObjectIdentity, error), observe func() error) error {
	if len(files) == 0 || identity == nil || observe == nil {
		return errors.New("I/O host source observation is incomplete")
	}
	originals := make([]iobinding.ObjectIdentity, len(files))
	for index, file := range files {
		if file == nil {
			return errors.New("I/O host source descriptor is absent")
		}
		actual, err := identity(file)
		if err != nil {
			return fmt.Errorf("I/O host source before inventory: %w", err)
		}
		originals[index] = actual
	}
	if err := observe(); err != nil {
		return err
	}
	for index, file := range files {
		actual, err := identity(file)
		if err != nil {
			return fmt.Errorf("I/O host source after inventory: %w", err)
		}
		if actual != originals[index] {
			return errors.New("I/O host source original changed during inventory")
		}
	}
	return nil
}

// readIOHostSourceInventory reads a complete bounded host table while its caller
// holds source owners and brackets every retained FD's identity.
func readIOHostSourceInventory(storage providerapi.IOStorageReadback, runtimePath string, workspace *os.File) (resultErr error) {
	file, err := os.Open("/proc/thread-self/mountinfo")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	raw, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil {
		return err
	}
	roots := []string{storage.LowerPath, storage.UpperPath, storage.WorkPath, runtimePath}
	if workspace != nil {
		// proc fd readlink is diagnostic path selection only; the original readable
		// FD and both mount IDs are checked independently by its lifecycle owner.
		path, err := os.Readlink("/proc/thread-self/fd/" + ioFDString(workspace))
		if err != nil {
			return err
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.HasSuffix(path, " (deleted)") {
			return errors.New("I/O Workspace original lacks current linked owner path")
		}
		roots = append(roots, path)
	}
	return validateIOHostMountInventory(raw, roots)
}

// validateIOHostMountInventory evaluates every row without requiring unrelated
// host mounts to obey the final workload view's unique-target contract. A stack
// at an ancestor of a source, or any mount on/below a source, still rejects the
// admission; held original FDs and NO_XDEV remain separate mandatory checks.
func validateIOHostMountInventory(raw []byte, roots []string) error {
	mounts, err := isolation.ParseHostMountInventory(raw)
	if err != nil {
		return fmt.Errorf("I/O host source inventory: %w", err)
	}
	if len(roots) == 0 {
		return errors.New("I/O host source roots are absent")
	}
	targets := map[string]int{}
	for _, entry := range mounts {
		targets[entry.Mount.Target]++
	}
	for _, root := range roots {
		if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
			return errors.New("I/O source path is not an owned directory")
		}
		for _, entry := range mounts {
			target := entry.Mount.Target
			if target == root || strings.HasPrefix(target, root+"/") {
				return errors.New("I/O source contains a foreign/nested mount")
			}
			if targets[target] > 1 && (target == "/" || strings.HasPrefix(root, target+"/")) {
				return errors.New("I/O source has a stacked mount ancestor")
			}
		}
	}
	return nil
}

// ioFDString formats only a retained internal descriptor for proc observation.
func ioFDString(file *os.File) string { return fmt.Sprintf("%d", file.Fd()) }

// observeIOFinalGraph joins only the held original namespace on a disposable
// helper thread, binds its root to the owned overlay inode, then accounts for
// every mount. It performs no mount, remount, policy or cgroup effect.
func observeIOFinalGraph(ctx context.Context, namespaceFD int, namespace ownership.WorkspaceNamespaceIdentity, storage providerapi.IOStorageReadback, workspace *os.File, workspaceMode domain.WorkspaceMode, ack shim.RootfsPreparation) (raw []byte, rootIdentity iobinding.ObjectIdentity, resultErr error) {
	hostRoot, err := iobinding.ReadObjectIdentity(storage.OverlayRoot)
	if err != nil {
		return nil, rootIdentity, err
	}
	var workspaceID iobinding.ObjectIdentity
	if workspace != nil {
		workspaceID, err = iobinding.ReadObjectIdentity(workspace)
		if err != nil {
			return nil, rootIdentity, err
		}
	}
	resultErr = isolation.RunBorrowedMountNamespaceSession(ctx, isolation.NewSystemOps(), namespaceFD, isolation.MountNamespaceIdentity{Device: namespace.Device, Inode: namespace.Inode}, func(ctx context.Context, session *isolation.BorrowedMountSession) error {
		observed, err := session.Observe(ctx)
		if err != nil {
			return err
		}
		if observed.Root.Device != hostRoot.Device || observed.Root.Inode != hostRoot.Inode {
			return errors.New("I/O namespace root differs from original managed overlay inode")
		}
		return session.WithRoot(ctx, observed.Root, func(fd int) (callbackErr error) {
			duplicate, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				return err
			}
			root := os.NewFile(uintptr(duplicate), "io-final-root")
			defer func() { callbackErr = errors.Join(callbackErr, root.Close()) }()
			rootID, err := iobinding.ReadObjectIdentity(root)
			if err != nil {
				return err
			}
			first, err := session.ReadMountInfo(ctx)
			if err != nil {
				return err
			}
			dnsFD, err := unix.Openat2(fd, "etc/resolv.conf", &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
			if err != nil {
				return err
			}
			dns := os.NewFile(uintptr(dnsFD), "io-final-dns")
			defer func() { callbackErr = errors.Join(callbackErr, dns.Close()) }()
			dnsID, generation, err := iobinding.ReadRegularFile(dns)
			if err != nil {
				return err
			}
			entries, err := parseIOFinalInventory(first, ack, dnsID, generation)
			if err != nil {
				return err
			}
			if err := validateIOFinalMounts(entries, rootID, workspaceID, workspaceMode, ack, storage); err != nil {
				return err
			}
			if workspace != nil {
				workFD, err := unix.Openat2(fd, "workspace", &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
				if err != nil {
					return err
				}
				target := os.NewFile(uintptr(workFD), "io-final-workspace")
				targetID, e := iobinding.ReadObjectIdentity(target)
				e = errors.Join(e, target.Close())
				if e != nil {
					return e
				}
				if targetID.Device != workspaceID.Device || targetID.Inode != workspaceID.Inode || targetID.Mode != workspaceID.Mode || targetID.UID != workspaceID.UID || targetID.GID != workspaceID.GID || targetID.MountID == workspaceID.MountID || targetID.UniqueMountID == workspaceID.UniqueMountID {
					return errors.New("I/O Workspace target differs from original source")
				}
			}
			last, err := session.ReadMountInfo(ctx)
			if err != nil {
				return err
			}
			afterDNS, afterGeneration, err := iobinding.ReadRegularFile(dns)
			if err != nil || afterDNS != dnsID || afterGeneration != generation {
				return errors.Join(errors.New("I/O final DNS original changed during graph observation"), err)
			}
			if string(first) != string(last) {
				return errors.New("I/O graph changed across original FD readback")
			}
			after, err := iobinding.ReadObjectIdentity(root)
			if err != nil {
				return err
			}
			if after != rootID {
				return errors.New("I/O namespace root changed across inventory")
			}
			raw = append([]byte(nil), first...)
			rootIdentity = rootID
			return nil
		})
	})
	if resultErr != nil {
		raw = nil
		rootIdentity = iobinding.ObjectIdentity{}
	}
	return
}

// parseIOFinalInventory admits the kernel's deleted DNS root spelling only
// after the real target descriptor matches the complete authenticated ACK.
// The caller retains that descriptor across the complete graph read and checks
// both mount IDs, inode generation and raw inventory again before returning.
func parseIOFinalInventory(raw []byte, ack shim.RootfsPreparation, target iobinding.ObjectIdentity, generation uint32) ([]isolation.MountInventoryEntry, error) {
	if ack.IODNS == nil || ack.IODNS.Validate() != nil || ioOwnershipObject(target) != ack.IODNS.Target || generation != ack.IODNS.Generation {
		return nil, errors.New("I/O final DNS file differs from original ACK")
	}
	rows, err := isolation.ParseIOMountInventory(raw, isolation.RootfsViewObjectIdentity{
		MountID: target.MountID, DeviceMajor: unix.Major(target.Device), DeviceMinor: unix.Minor(target.Device),
		Inode: target.Inode, Mode: target.Mode, UID: target.UID, GID: target.GID, FilesystemMagic: unix.EXT4_SUPER_MAGIC,
	})
	if err != nil {
		return nil, fmt.Errorf("I/O final namespace inventory: %w", err)
	}
	return rows, nil
}

// validateIOFinalMounts is the fixed complete-source predicate: unknown mounts,
// propagation, substituted roots, extra backing paths and unsupported pseudo
// filesystems reject the whole admission, never just an unrecognized row.
func validateIOFinalMounts(entries []isolation.MountInventoryEntry, root, workspace iobinding.ObjectIdentity, workspaceMode domain.WorkspaceMode, ack shim.RootfsPreparation, storage providerapi.IOStorageReadback) error {
	if ack.RootfsView == nil || ack.IODNS == nil {
		return errors.New("I/O requires actual fixed view and DNS ACK")
	}
	expected := 5
	if workspace.Inode != 0 {
		if workspaceMode != domain.WorkspaceReadOnly && workspaceMode != domain.WorkspaceReadWrite {
			return errors.New("I/O Workspace lacks original mode")
		}
		expected++
	} else if workspaceMode != "" {
		return errors.New("I/O Workspace mode has no original source")
	}
	if len(entries) != expected {
		return errors.New("I/O final namespace contains omitted or additional mounts")
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		m := entry.Mount
		if len(entry.Propagation) != 0 || seen[m.Target] {
			return errors.New("I/O final graph is propagated or duplicated")
		}
		seen[m.Target] = true
		if !ioHas(m.MountOptions, "nosuid") || m.Target != "/dev" && m.Target != "/dev/pts" && !ioHas(m.MountOptions, "nodev") {
			return errors.New("I/O final mount flags differ from fixed profile")
		}
		switch m.Target {
		case "/":
			if m.Filesystem != "overlay" || m.MountID != root.MountID || unix.Mkdev(m.DeviceMajor, m.DeviceMinor) != root.Device || m.Root != "/" {
				return errors.New("I/O root is not original OverlayFS")
			}
			for key, want := range map[string]string{"lowerdir": storage.LowerPath, "upperdir": storage.UpperPath, "workdir": storage.WorkPath} {
				found := 0
				for _, option := range m.SuperOptions {
					if strings.HasPrefix(option, key+"=") {
						found++
						if option != key+"="+want {
							return errors.New("I/O OverlayFS source plan differs")
						}
					}
				}
				if found != 1 {
					return errors.New("I/O OverlayFS source omitted or duplicate")
				}
			}
		case "/proc":
			if m.Filesystem != "proc" || m.Source != "proc" || m.Root != "/" || !ioHas(m.MountOptions, "noexec") {
				return errors.New("I/O proc mount differs from fixed profile")
			}
		case "/dev":
			d := ack.RootfsView.Dev
			if m.Filesystem != "tmpfs" || m.Source != "tmpfs" || m.Root != "/" || m.MountID != d.MountID || m.DeviceMajor != d.DeviceMajor || m.DeviceMinor != d.DeviceMinor || !ioHas(m.MountOptions, "noexec") {
				return errors.New("I/O /dev is not original tmpfs")
			}
		case "/dev/pts":
			if !isolation.SameDevptsMount(m, ack.RootfsView.Mount) {
				return errors.New("I/O devpts differs from original ACK")
			}
		case "/etc/resolv.conf":
			d := ack.IODNS.Target
			if m.Filesystem != "ext4" || m.MountID != d.MountID || unix.Mkdev(m.DeviceMajor, m.DeviceMinor) != d.Device || !ioHas(m.MountOptions, "ro") || ioHas(m.MountOptions, "rw") || !ioHas(m.MountOptions, "noexec") {
				return errors.New("I/O DNS mount differs from original read-only source")
			}
		case "/workspace":
			if workspace.Inode == 0 || m.Filesystem != "ext4" || unix.Mkdev(m.DeviceMajor, m.DeviceMinor) != workspace.Device || m.MountID == workspace.MountID || ioHas(m.MountOptions, "noexec") || ioHas(m.MountOptions, "ro") != (workspaceMode == domain.WorkspaceReadOnly) || ioHas(m.MountOptions, "rw") != (workspaceMode == domain.WorkspaceReadWrite) {
				return errors.New("I/O Workspace mount differs from original source")
			}
		default:
			return errors.New("I/O graph contains unsupported foreign mount")
		}
		if m.Target != "/" && m.Target != "/dev/pts" && m.ParentMountID != root.MountID {
			return errors.New("I/O mount has unexpected parent")
		}
	}
	for _, target := range []string{"/", "/proc", "/dev", "/dev/pts", "/etc/resolv.conf"} {
		if !seen[target] {
			return errors.New("I/O complete mount inventory missing fixed target")
		}
	}
	return nil
}

// ioHas compares a single canonical mount option without substring aliases.
func ioHas(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
