//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"mydocker/internal/isolation"
)

const linuxPeerIPv6DisablePath = "/proc/sys/net/ipv6/conf/eth0/disable_ipv6"

// peerIPv6PolicyOps keeps identity and kernel sysctl evidence injectable for
// non-privileged tests; production only exposes the fixed owned eth0 setting.
type peerIPv6PolicyOps interface {
	VerifyPeer() error
	ReadDisabled() (bool, error)
	Disable() error
}

// linuxPeerIPv6Control is used synchronously inside the borrowed namespace
// helper; its route socket and fixed procfs path refer to that joined namespace.
type linuxPeerIPv6Control struct {
	routes   *netlink.Handle
	identity linuxLinkIdentity
	index    int
}

// peerIPv6FileOps exposes only the fixed-path descriptor open/check/close seam;
// tests can verify procfs and symlink checks without accessing a host sysctl.
type peerIPv6FileOps struct {
	open   func(int, string, *unix.OpenHow) (int, error)
	statfs func(int, *unix.Statfs_t) error
	close  func(int) error
}

// peerIPv6Policy enters only an externally owner-verified borrowed namespace FD
// on a disposable locked helper, then reads or disables its exact owned eth0.
// It never changes host, all, default or loopback sysctls.
func peerIPv6Policy(ctx context.Context, namespaceFD int, identity linuxLinkIdentity, index int, disable bool) (disabled bool, result error) {
	if identity.PeerName != linuxPeerName || index <= 0 {
		return false, errors.New("IPv6 peer policy requires the exact eth0 identity and positive ifindex")
	}
	result = isolation.RunBorrowedNetworkNamespaceSession(ctx, isolation.NewSystemOps(), namespaceFD, func(actionContext context.Context) error {
		routes, err := netlink.NewHandle(unix.NETLINK_ROUTE)
		if err != nil {
			return err
		}
		defer routes.Delete()
		disabled, err = applyPeerIPv6Policy(actionContext, &linuxPeerIPv6Control{routes: routes, identity: identity, index: index}, disable)
		return err
	})
	return disabled, result
}

// applyPeerIPv6Policy checks identity around the entire read/write/readback
// sequence. Empty IPv6 address lists never substitute for a disabled sysctl.
func applyPeerIPv6Policy(ctx context.Context, control peerIPv6PolicyOps, disable bool) (bool, error) {
	if err := requireLinuxContext(ctx); err != nil {
		return false, err
	}
	if err := control.VerifyPeer(); err != nil {
		return false, err
	}
	disabled, err := control.ReadDisabled()
	if err != nil {
		return false, err
	}
	var writeErr error
	if disable && !disabled {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if err := control.VerifyPeer(); err != nil {
			return false, err
		}
		writeErr = control.Disable()
		disabled, err = control.ReadDisabled()
		if err == nil && !disabled {
			err = fmt.Errorf("%w: peer disable_ipv6 write lacks disabled readback", ErrUnsafeObservation)
		}
	}
	return disabled, errors.Join(writeErr, err, control.VerifyPeer(), ctx.Err())
}

// VerifyPeer binds the fixed procfs setting to the expected namespace-local
// veth type, ifindex, name, alias and MAC immediately around each policy action.
func (control *linuxPeerIPv6Control) VerifyPeer() error {
	peer, err := control.routes.LinkByName(linuxPeerName)
	if err != nil {
		return err
	}
	attrs := peer.Attrs()
	if peer.Type() != "veth" || attrs == nil || attrs.Index != control.index || attrs.Name != control.identity.PeerName ||
		attrs.Alias != control.identity.PeerAlias || attrs.HardwareAddr.String() != control.identity.PeerMAC.String() {
		return fmt.Errorf("%w: IPv6 policy peer identity changed", ErrUnsafeObservation)
	}
	return nil
}

// ReadDisabled reads the actual namespace-local eth0 switch through a procfs
// descriptor with all symlinks rejected, retaining close and parse failures.
func (*linuxPeerIPv6Control) ReadDisabled() (disabled bool, result error) {
	file, err := openPeerIPv6Control(false)
	if err != nil {
		return false, fmt.Errorf("read peer disable_ipv6: %w", err)
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	data, err := io.ReadAll(io.LimitReader(file, 16))
	if err != nil {
		return false, err
	}
	return parsePeerIPv6Disabled(data)
}

// Disable writes only the owned peer's switch; deleting that veth removes
// the setting. Cleanup never re-enables IPv6 on an existing attachment.
func (*linuxPeerIPv6Control) Disable() (result error) {
	file, err := openPeerIPv6Control(true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	written, err := file.Write([]byte("1\n"))
	if err == nil && written != 2 {
		err = io.ErrShortWrite
	}
	return err
}

// openPeerIPv6Control opens only the fixed peer sysctl in the joined namespace,
// rejecting every symlink/magic-link component and non-procfs impostors.
func openPeerIPv6Control(write bool) (*os.File, error) {
	return openPeerIPv6ControlWithOps(write, peerIPv6FileOps{open: unix.Openat2, statfs: unix.Fstatfs, close: unix.Close})
}

// openPeerIPv6ControlWithOps keeps the production fixed path and no-symlink
// flags intact while allowing non-privileged error and close-path verification.
func openPeerIPv6ControlWithOps(write bool, ops peerIPv6FileOps) (*os.File, error) {
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	if write {
		flags = unix.O_WRONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	}
	fd, err := ops.open(unix.AT_FDCWD, linuxPeerIPv6DisablePath, &unix.OpenHow{Flags: uint64(flags), Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, fmt.Errorf("open namespace-local peer IPv6 switch: %w", err)
	}
	var filesystem unix.Statfs_t
	if err := ops.statfs(fd, &filesystem); err != nil || filesystem.Type != unix.PROC_SUPER_MAGIC {
		closeErr := ops.close(fd)
		return nil, errors.Join(err, closeErr, errors.New("peer IPv6 switch is not on procfs"))
	}
	return os.NewFile(uintptr(fd), linuxPeerIPv6DisablePath), nil
}

// parsePeerIPv6Disabled accepts only the documented Boolean kernel values;
// missing, malformed or surprising values cannot claim IPv6 is disabled.
func parsePeerIPv6Disabled(data []byte) (bool, error) {
	switch string(data) {
	case "0", "0\n":
		return false, nil
	case "1", "1\n":
		return true, nil
	default:
		return false, fmt.Errorf("%w: peer disable_ipv6 is not a Boolean kernel value", ErrUnsafeObservation)
	}
}
