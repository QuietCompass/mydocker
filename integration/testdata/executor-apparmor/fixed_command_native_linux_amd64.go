//go:build mydocker_rootful && linux && amd64

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const fixedCommandPath = "/opt/mydocker-fixed-command"

// fixedResultName keeps independently requested native components in separate
// result files; ordinary preparation is inert and grants no native authority.
func fixedResultName(fixed bool) string {
	if fixed {
		return "fixed-command-result.json"
	}
	return "anchor-result.json"
}

// prepareFixedCommandExecutable creates only a new protected same-byte shim at
// the C-compatible path. All calls occur after the existing fresh-VM private
// namespace gate; no policy allowance or global /run mount flag is changed.
func prepareFixedCommandExecutable(binary []byte, digest string) (file *os.File, err error) {
	for _, path := range []string{"/", "/opt"} {
		var stat unix.Stat_t
		if err := unix.Lstat(path, &stat); err != nil {
			return nil, err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 || stat.Gid != 0 || stat.Mode&0022 != 0 {
			return nil, errors.New("fixed C parent is not protected")
		}
	}
	if hashBytes(binary) != digest {
		return nil, errors.New("fixed C input hash differs")
	}
	writer, err := os.OpenFile(fixedCommandPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0755)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, writer.Close()) }()
	if n, writeErr := writer.Write(binary); writeErr != nil || n != len(binary) {
		return file, errors.Join(errors.New("fixed C executable write incomplete"), writeErr)
	}
	if err = writer.Sync(); err != nil {
		return file, err
	}
	actual, err := boundedFile(fixedCommandPath, maxArtifact)
	if err != nil || hashBytes(actual) != digest {
		return file, errors.Join(errors.New("fixed C executable readback differs"), err)
	}
	fd, openErr := unix.Open(fixedCommandPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if openErr != nil {
		return nil, openErr
	}
	file = os.NewFile(uintptr(fd), "original fixed C executable")
	return file, nil
}

// removeFixedCommandExecutable requires the held original inode before ordinary
// unlink, and runs only after all real PID1/E/C waits and descriptor closure.
func removeFixedCommandExecutable(file *os.File) error {
	if file == nil {
		return errors.New("missing fixed C executable original")
	}
	var held, path unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &held); err != nil {
		return err
	}
	if err := unix.Lstat(fixedCommandPath, &path); err != nil {
		return err
	}
	if held.Dev != path.Dev || held.Ino != path.Ino || held.Mode != path.Mode || path.Uid != 0 || path.Gid != 0 {
		return errors.New("fixed C executable replaced before removal")
	}
	return os.Remove(fixedCommandPath)
}

// fixedCommandCaseReleased requires all concrete private ownership facts. It
// never promotes the component's success to closed-reference or M5 admission.
func fixedCommandCaseReleased(result anchorCaseRecord) bool {
	child := result.Result
	facts := child.FixedCommand
	if facts == nil || !result.PID1Reaped || !result.PIDFDClosed || !child.Passed || !child.ProcMounted || !child.ProcUnmounted || child.OwnedFiles == 0 || child.OwnedFiles != child.ClosedFiles || child.Case != "release" || result.Case != "release" {
		return false
	}
	return facts.CForkAttempted && !facts.Unknown && !facts.ClosedReferenceDomain && facts.Error == "" && facts.OriginalCopied && facts.Attached && facts.CopyAcknowledged && facts.BootstrapReleased && facts.FinalExecObserved && facts.FinalVerified && facts.Detached && facts.WaitHandedToE && facts.TerminalObserved && facts.EReportedReap && facts.EReportedClose && facts.OriginalPIDFDClosed && facts.ProgramClosed && facts.Output == "fixed-C\n" && facts.Exit.PID == facts.PID && facts.Exit.Code == 1 && facts.Exit.Status == 0 && facts.Anchor.Reaped && facts.Anchor.Closed && facts.Snapshot != nil
}
