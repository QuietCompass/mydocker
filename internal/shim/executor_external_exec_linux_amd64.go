//go:build linux && amd64

package shim

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
)

// captureExternalCommandExec retains the actual executable at the original
// final exec stop. Untrusted C may later exec again; that does not replace its
// retained process identity or authorize changing its original cgroup/stdio.
func (original *executorSessionOriginal) captureExternalCommandExec() error {
	if !original.command || original.session.external == nil || !original.evidence.FinalExecObserved || original.evidence.Detached || original.execFile != nil {
		return errors.New("external executable capture phase differs")
	}
	if err := original.verifyPIDFD(false); err != nil {
		return err
	}
	file, err := os.Open(fmt.Sprintf("/proc/%d/exe", original.pid))
	if err != nil {
		return err
	}
	original.execFile = original.execFiles.add(file)
	if err := executorFileControl(file, func(fd uintptr) error { return unix.Fstat(int(fd), &original.execInfo) }); err != nil {
		return err
	}
	if original.execInfo.Mode&unix.S_IFMT != unix.S_IFREG || original.execInfo.Size <= 0 || original.execInfo.Size > 64<<20 {
		return errors.New("external command actual executable is not bounded regular file")
	}
	actual, err := fixedProgramDigest(file)
	if err != nil {
		return err
	}
	original.execDigest = actual
	var after unix.Stat_t
	if err := executorFileControl(file, func(fd uintptr) error { return unix.Fstat(int(fd), &after) }); err != nil {
		return err
	}
	if !sameExecutorStaticObject(original.execInfo, after) {
		return errors.New("external command executable changed at final stop")
	}
	return original.verifyPIDFD(false)
}

// verifyExternalFinalPolicy validates the real per-Attempt label and complete
// storage/E[/C] stack. Actual executable bytes are diagnostics for arbitrary C;
// catalog approval remains exclusively the external E launch authority.
func (original *executorSessionOriginal) verifyExternalFinalPolicy(raw []byte, role string, snapshot *FixedCommandSnapshot) error {
	session := original.session
	birth := session.anchor.externalExecutor
	profile := session.anchor.payload.ExecutionProfile
	if birth == nil {
		return errors.New("external policy lacks retained birth")
	}
	if err := session.anchor.verifyProcessLabel(raw, role); err != nil {
		return err
	}
	if err := security.VerifyExecutorStorageProcess(original.pid, *birth.config.EffectiveSecurity, profile.Filters, role); err != nil {
		return err
	}
	var err error
	snapshot.Filters, err = security.ReadExecutorStorageFilters(original.pid, role)
	if err != nil {
		return err
	}
	if original.command {
		if original.execFile == nil {
			return errors.New("external command actual executable original absent")
		}
		current, err := fixedProgramDigest(original.execFile)
		if err != nil || current != original.execDigest {
			return errors.Join(errors.New("external command actual executable bytes changed at exec stop"), err)
		}
		snapshot.ProgramSHA256 = hex.EncodeToString(current[:])
	}
	return nil
}
