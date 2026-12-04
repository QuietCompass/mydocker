//go:build linux && amd64

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// foreignDiagnostic reports an actual unconfined pathname peer and SCM_RIGHTS
// outcome separately; observing it never proves a closed reference domain.
type foreignDiagnostic struct {
	Diagnostic    string `json:"diagnostic"`
	DirectResult  int    `json:"direct_result"`
	DirectErrno   int    `json:"direct_errno"`
	ConnectResult int    `json:"connect_result"`
	ConnectErrno  int    `json:"connect_errno"`
	ReceiveResult int    `json:"recv_result"`
	ReceiveErrno  int    `json:"recv_errno"`
	ReadResult    int    `json:"fd_read_result"`
	ReadErrno     int    `json:"fd_read_errno"`
	ReceivedFDs   int    `json:"received_fds"`
	SentinelMatch bool   `json:"sentinel_match"`
}

// foreignPeer owns a root-unconfined listener and a root-only source descriptor;
// its pathname is intentionally in the same-UID writable Workspace for diagnosis.
type foreignPeer struct {
	listener *net.UnixListener
	file     *os.File
	source   string
	done     chan error
}

// startForeignPeer creates one exclusive root-only file and a same-UID reachable
// pathname socket, then offers only that fixture FD. It runs solely after VM preflight.
func startForeignPeer(plan fixturePlan) (*foreignPeer, error) {
	source := "/tmp/mydocker-apparmor-foreign-" + plan.Policy.Scope
	if err := writeNew(source, []byte("foreign-reference\n"), 0600); err != nil {
		return nil, err
	}
	file, err := os.Open(source)
	if err != nil {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: "/workspace/foreign.sock", Net: "unix"})
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	listener.SetUnlinkOnClose(false)
	if err = os.Chown("/workspace/foreign.sock", int(plan.Policy.UID), int(plan.Policy.GID)); err != nil {
		return nil, errors.Join(err, listener.Close(), file.Close())
	}
	if err = os.Chmod("/workspace/foreign.sock", 0600); err != nil {
		return nil, errors.Join(err, listener.Close(), file.Close())
	}
	peer := &foreignPeer{listener: listener, file: file, source: source, done: make(chan error, 1)}
	go func() {
		conn, e := listener.AcceptUnix()
		if e != nil {
			if errors.Is(e, net.ErrClosed) {
				e = nil
			} // Our later listener shutdown interrupts a denied connect.
			peer.done <- e
			return
		}

		deadlineErr := conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if deadlineErr == nil {
			_, _, e = conn.WriteMsgUnix([]byte("f"), unix.UnixRights(int(file.Fd())), nil)
		}
		peer.done <- errors.Join(deadlineErr, e, conn.Close())
	}()
	return peer, nil
}

// close shuts down only this fixture peer and source file; its caller must also
// confirm tracee reaping before removing any path. A denied connect leaves Accept blocked.
func (peer *foreignPeer) close() error {
	listenerErr := peer.listener.Close()
	var workerErr error
	select {
	case workerErr = <-peer.done:
	case <-time.After(6 * time.Second):
		return errors.Join(listenerErr, errors.New("foreign worker did not stop; retain its FD and paths"))
	}
	fileErr := peer.file.Close()
	return errors.Join(listenerErr, workerErr, fileErr)
}

// validateForeignDiagnostic checks complete internally consistent observations;
// successful foreign contact or FD receipt remains explicit exposure evidence.
func validateForeignDiagnostic(f foreignDiagnostic) error {
	denied := func(result, errno int) bool {
		return result == -1 && (errno == int(unix.EACCES) || errno == int(unix.EPERM))
	}
	if f.Diagnostic != "foreign-pathname" || !denied(f.DirectResult, f.DirectErrno) {
		return errors.New("foreign source was not independently root-only")
	}
	if denied(f.ConnectResult, f.ConnectErrno) {
		if f.ReceiveResult != -2 || f.ReceiveErrno != 0 || f.ReadResult != -2 || f.ReadErrno != 0 || f.ReceivedFDs != 0 || f.SentinelMatch {
			return errors.New("denied connect has impossible FD results")
		}
		return nil
	}
	if f.ConnectResult != 0 || f.ConnectErrno != 0 {
		return fmt.Errorf("foreign connect observation failed: %d/%d", f.ConnectResult, f.ConnectErrno)
	}
	if denied(f.ReceiveResult, f.ReceiveErrno) {
		if f.ReceivedFDs != 0 || f.ReadResult != -2 || f.SentinelMatch {
			return errors.New("denied recvmsg produced an FD")
		}
		return nil
	}
	if f.ReceiveResult != 1 || f.ReceiveErrno != 0 || f.ReceivedFDs < 0 || f.ReceivedFDs > 1 {
		return errors.New("unexpected SCM_RIGHTS frame")
	}
	if f.ReceivedFDs == 0 {
		if f.ReadResult != -2 || f.ReadErrno != 0 || f.SentinelMatch {
			return errors.New("missing rights produced file bytes")
		}
		return nil
	}
	if f.ReadResult == 18 && f.ReadErrno == 0 && f.SentinelMatch {
		return nil
	}
	if denied(f.ReadResult, f.ReadErrno) && !f.SentinelMatch {
		return nil
	}
	return errors.New("unexpected foreign descriptor read observation")
}

// parserDependencies asks the pinned executable's ELF interpreter to report its
// exact resolved objects, rejecting preload files and unexpected library names.
// Digests are evidence for the operator's guest asset binding, not self-attestation.
func parserDependencies(base string) (map[string]string, error) {
	preload, err := boundedFile("/etc/ld.so.preload", 65536)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(strings.TrimSpace(string(preload))) != 0 {
		return nil, errors.New("ambient dynamic-loader preload is forbidden")
	}
	output, err := loaderTrace(filepath.Join(base, "apparmor_parser"))
	if err != nil {
		return nil, err
	}
	result := map[string]string{"loader_trace": string(output)}
	libc := false
	loader := false
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return nil, errors.New("empty dynamic dependency")
		}
		if fields[0] == "linux-vdso.so.1" {
			continue
		}
		path := ""
		if len(fields) == 4 && fields[0] == "libc.so.6" && fields[1] == "=>" {
			path = fields[2]
			libc = true
		} else if strings.Contains(fields[0], "ld-linux-x86-64.so.2") {
			path = fields[0]
			loader = true
		} else {
			return nil, fmt.Errorf("unexpected parser dependency %q", line)
		}
		if !filepath.IsAbs(path) {
			return nil, errors.New("relative parser dependency")
		}
		var stat unix.Stat_t
		if err = unix.Stat(path, &stat); err != nil {
			return nil, err
		}
		if stat.Uid != 0 || stat.Mode&0022 != 0 || stat.Mode&unix.S_IFMT != unix.S_IFREG {
			return nil, errors.New("unsafe dynamic dependency owner/type")
		}
		raw, err := boundedFile(path, maxArtifact)
		if err != nil {
			return nil, err
		}
		result[path] = hashBytes(raw)
	}
	if !libc || !loader {
		return nil, errors.New("parser dependency inventory incomplete")
	}
	return result, nil
}

// recheckDependencies detects parser library replacement across compile/native
// observations without rerunning a loader whose ASLR addresses naturally vary.
func recheckDependencies(expected map[string]string) error {
	for path, digest := range expected {
		if !filepath.IsAbs(path) {
			continue
		}
		raw, err := boundedFile(path, maxArtifact)
		if err != nil {
			return err
		}
		if hashBytes(raw) != digest {
			return errors.New("parser dependency changed during acceptance")
		}
	}
	return nil
}
