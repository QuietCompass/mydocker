//go:build linux && amd64

package shim

import (
	"errors"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
	"mydocker/internal/iobinding"
	"mydocker/internal/ownership"
)

// RequireIOEvidence selects mandatory DNS-source observation before the
// one-shot preparation. It performs no host mutation or best-effort fallback.
func (preparer *PID1RootfsPreparer) RequireIOEvidence() error {
	if preparer == nil || preparer.ownerDirectoryFD < 3 || preparer.ioRequired || preparer.ioDNS != nil {
		return errors.New("I/O rootfs evidence requires a fresh actual preparer")
	}
	preparer.ioRequired = true
	return nil
}

// IOSourceEvidence returns only the complete original file/target binding;
// failed DNS cleanup clears it and can never be upgraded into a valid ACK.
func (preparer *PID1RootfsPreparer) IOSourceEvidence() (ownership.IODNSOrigin, error) {
	if preparer == nil || !preparer.ioRequired || preparer.ioDNS == nil {
		return ownership.IODNSOrigin{}, errors.New("actual I/O DNS source was not captured")
	}
	return *preparer.ioDNS, preparer.ioDNS.Validate()
}

// ioOwnedObject converts observed descriptor identity without recomputing or
// normalizing any kernel mount number.
func ioOwnedObject(identity iobinding.ObjectIdentity) ownership.IOObjectIdentity {
	return ownership.IOObjectIdentity{Device: identity.Device, Inode: identity.Inode, MountID: identity.MountID, UniqueMountID: identity.UniqueMountID, Mode: identity.Mode, UID: identity.UID, GID: identity.GID}
}

// ioDuplicateFile borrows a descriptor through an explicitly owned CLOEXEC
// duplicate so no os.File finalizer can accidentally close the original owner.
func ioDuplicateFile(fd int) (*os.File, error) {
	duplicate, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(duplicate), "io-source-original"), nil
}

// captureIODNSOriginal runs while the exclusive DNS inode is still named and
// before pivot. The runtime directory is observed from its retained original FD.
func (preparer *PID1RootfsPreparer) captureIODNSOriginal(dnsFD int) (resultErr error) {
	if !preparer.ioRequired {
		return nil
	}
	runtimeRoot, err := ioDuplicateFile(preparer.ownerDirectoryFD)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, runtimeRoot.Close()) }()
	source, err := ioDuplicateFile(dnsFD)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, source.Close()) }()
	rootIdentity, err := iobinding.ReadObjectIdentity(runtimeRoot)
	if err != nil {
		return err
	}
	identity, generation, err := iobinding.ReadRegularFile(source)
	if err != nil {
		return err
	}
	if rootIdentity.Mode != unix.S_IFDIR|0o700 || rootIdentity.UID != 0 || identity.Mode != unix.S_IFREG|0o600 || identity.UID != 0 || identity.Device != rootIdentity.Device || identity.MountID != rootIdentity.MountID || identity.UniqueMountID != rootIdentity.UniqueMountID {
		return errors.New("DNS original is outside its actual private runtime mount")
	}
	preparer.ioDNS = &ownership.IODNSOrigin{RuntimeDirectory: ioOwnedObject(rootIdentity), Source: ioOwnedObject(identity), Generation: generation}
	return nil
}

// captureIODNSTarget runs inside the same locked PID1 preparation callback
// after pivot. It seals only this fixed new-profile bind read-only and verifies
// the explicit bind crossing, never a guessed parent
// device or a pathname opened in the daemon's host root.
func (preparer *PID1RootfsPreparer) captureIODNSTarget() (resultErr error) {
	if !preparer.ioRequired {
		return nil
	}
	if preparer.ioDNS == nil {
		return errors.New("DNS target has no captured original")
	}
	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, unix.Close(rootFD)) }()
	fd, err := unix.Openat2(rootFD, "etc/resolv.conf", &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "io-dns-bind-target")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	identity, err := sealIODNSTarget(file, *preparer.ioDNS, ioDNSSealOps{
		read: iobinding.ReadRegularFile,
		mount: func(fd int) error {
			return unix.Mount("", "/proc/thread-self/fd/"+strconv.Itoa(fd), "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
		},
		flags: func(fd int) (int64, error) { var fs unix.Statfs_t; err := unix.Fstatfs(fd, &fs); return fs.Flags, err },
	})
	if err != nil {
		return err
	}
	preparer.ioDNS.Target = ioOwnedObject(identity)
	return preparer.ioDNS.Validate()
}

// ioDNSSealOps exposes only this one fixed bind seal to pure failure tests.
// Production supplies retained-FD reads and an exact fixed-flags remount.
type ioDNSSealOps struct {
	read  func(*os.File) (iobinding.ObjectIdentity, uint32, error)
	mount func(int) error
	flags func(int) (int64, error)
}

// sealIODNSTarget verifies the original inode before any effect and retains
// identity across one remount; errors never authorize a second write or ACK.
func sealIODNSTarget(file *os.File, original ownership.IODNSOrigin, ops ioDNSSealOps) (iobinding.ObjectIdentity, error) {
	if file == nil || file.Fd() == ^uintptr(0) || ops.read == nil || ops.mount == nil || ops.flags == nil {
		return iobinding.ObjectIdentity{}, errors.New("I/O DNS seal lacks retained original")
	}
	identity, generation, err := ops.read(file)
	if err != nil {
		return iobinding.ObjectIdentity{}, err
	}
	pending := original
	pending.Target = ioOwnedObject(identity)
	if generation != original.Generation || pending.Validate() != nil {
		return iobinding.ObjectIdentity{}, errors.New("I/O DNS bind substituted before read-only seal")
	}
	if err := ops.mount(int(file.Fd())); err != nil {
		return iobinding.ObjectIdentity{}, err
	}
	sealed, sealedGeneration, err := ops.read(file)
	if err != nil || sealed != identity || sealedGeneration != generation {
		return iobinding.ObjectIdentity{}, errors.Join(err, errors.New("I/O DNS identity changed across read-only seal"))
	}
	flags, err := ops.flags(int(file.Fd()))
	if err != nil {
		return iobinding.ObjectIdentity{}, err
	}
	required := int64(unix.ST_RDONLY | unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC)
	if flags&required != required {
		return iobinding.ObjectIdentity{}, errors.New("I/O DNS bind lacks fixed read-only seal flags")
	}
	return sealed, nil
}
