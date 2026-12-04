//go:build linux && amd64

package shim

import (
	"errors"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/rootfsview"
)

// executorDevptsObserver reads a prepared PTY view in the caller namespace.
// External sessions bind this readback to the resolver owner already held by PID1.
type executorDevptsObserver func(rootfsview.Plan, uint64) (isolation.RootfsViewEvidence, error)

// executorSessionTerminal retains the caller's actual rootfs-view receipt and
// all three descriptor originals. It never mounts or adopts a PTY by pathname.
type executorSessionTerminal struct {
	observe  executorDevptsObserver
	plan     rootfsview.Plan
	evidence isolation.RootfsViewEvidence
	files    executorOwnedFiles
	objects  [3]*os.File
}

// retainExecutorSessionTerminal compares actual readback with the independently
// supplied preparation receipt before retaining descriptors for future checks.
// A nil receipt keeps the session pipe-only; it does not fabricate private PTYs.
func retainExecutorSessionTerminal(evidence *isolation.RootfsViewEvidence, observe executorDevptsObserver) (terminal *executorSessionTerminal, result error) {
	if evidence == nil {
		return nil, nil
	}
	if observe == nil {
		return nil, errors.New("private PTY observer is absent")
	}
	terminal = &executorSessionTerminal{evidence: evidence.Clone(), observe: observe}
	var err error
	terminal.plan, err = rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	if err != nil {
		return terminal, err
	}
	actual, err := terminal.observe(terminal.plan, evidence.MountNamespaceInode)
	if err != nil || !reflect.DeepEqual(actual, terminal.evidence) {
		return terminal, errors.Join(errors.New("executor PTY preparation original differs"), err)
	}
	for i, path := range []string{"/dev", "/dev/pts", "/dev/pts/ptmx"} {
		fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return terminal, err
		}
		terminal.objects[i] = terminal.files.add(os.NewFile(uintptr(fd), "executor-private-terminal-original"))
	}
	return terminal, terminal.verify()
}

// verify brackets the actual namespace/path readback with every held original.
// It fails if a root actor replaces the mount even with equivalent options.
func (terminal *executorSessionTerminal) verify() error {
	if terminal == nil || terminal.observe == nil {
		return errors.New("executor PTY lacks an original private devpts view")
	}
	wanted := []isolation.RootfsViewObjectIdentity{terminal.evidence.Dev, terminal.evidence.Devpts, terminal.evidence.PTMX}
	for i, file := range terminal.objects {
		if file == nil {
			return errors.New("executor PTY original incomplete")
		}
		actual, err := isolation.ReadRootfsViewObject(int(file.Fd()))
		if err != nil || actual != wanted[i] {
			return errors.Join(errors.New("executor PTY held original differs"), err)
		}
	}
	actual, err := terminal.observe(terminal.plan, terminal.evidence.MountNamespaceInode)
	if err != nil || !reflect.DeepEqual(actual, terminal.evidence) {
		return errors.Join(errors.New("executor PTY actual view drift"), err)
	}
	return nil
}

// verifySlave confirms that the final inherited character device belongs to
// the retained private devpts mount, independently of A's reported inode.
func (terminal *executorSessionTerminal) verifySlave(path string) error {
	if err := terminal.verify(); err != nil {
		return err
	}
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	actual, readErr := isolation.ReadRootfsViewObject(fd)
	closeErr := unix.Close(fd)
	if readErr != nil || closeErr != nil {
		return errors.Join(readErr, closeErr)
	}
	want := terminal.evidence.Devpts
	if actual.MountID != want.MountID || actual.DeviceMajor != want.DeviceMajor || actual.DeviceMinor != want.DeviceMinor || actual.FilesystemMagic != unix.DEVPTS_SUPER_MAGIC || actual.Mode&unix.S_IFMT != unix.S_IFCHR || actual.RDeviceMajor < 136 || actual.RDeviceMajor > 143 {
		return errors.New("session C terminal is outside the retained devpts mount")
	}
	return nil
}
