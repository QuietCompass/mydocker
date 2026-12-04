//go:build linux && amd64

package shim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
)

// externalExecutorBirth joins the original actor-provided policy descriptors
// to the actual approved image program. Only root's typed runner constructs it;
// no serialized evidence can substitute for its retained AA or executable FDs.
type externalExecutorBirth struct {
	cgroup              ExecutorCgroupOriginal
	config              RuntimeConfig
	originals           ExecutorLaunchOriginals
	parent, child       *os.File
	image               *os.File
	imageInfo           unix.Stat_t
	finalExec           bool
	startAbortAttempted bool
	startAbortErr       error
}

// startExternalExecutorAnchor uses the same original clone/ptrace/sole wait
// chain as the fixed reference roles, while binding final exec to the approved
// external image rather than replacing that application with a private E role.
func startExternalExecutorAnchor(ctx context.Context, config RuntimeConfig, originals ExecutorLaunchOriginals, parent, child *os.File, group ExecutorCgroupOriginal, supervision *WallTimeSession) (*CommandAnchorBirth, error) {
	if ctx == nil || ctx.Err() != nil || parent == nil || child == nil {
		return nil, errors.New("external Executor birth lacks original live owner")
	}
	if err := originals.ValidateFor(config); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	var owned RuntimeConfig
	if err := json.Unmarshal(raw, &owned); err != nil {
		return nil, err
	}
	cgroup, err := readAnchorThreadCgroup()
	if err != nil {
		return nil, err
	}
	if err := validateWorkloadCgroupScope(cgroup, owned); err != nil {
		return nil, err
	}
	filters, err := security.ResolveExecutorFilters(security.ExecutorECV2)
	if err != nil {
		return nil, err
	}
	external := &externalExecutorBirth{config: owned, originals: originals.Clone(), parent: parent, child: child, cgroup: group}
	session := &CommandAnchorBirth{wallTime: supervision, ctx: ctx, pidfd: -1, externalExecutor: external, payload: anchorBootstrapPayload{SchemaVersion: 1, ResourceBinding: WorkloadBootstrapPayload{SchemaVersion: 1, Config: owned, Cgroup: cgroup}, ExecutionProfile: AnchorExecutionProfile{Filters: filters, AppArmor: originals.AppArmor.Policy}}}
	completed := make(chan error, 1)
	go session.launch(completed)
	err = <-completed
	return session, err
}

// prepare opens the approved image executable only in the actual final rootfs
// view, before fork. Its ancestor/byte proof remains separate from static shim
// projection and is checked again while root holds the final exec stop.
func (original *externalExecutorBirth) prepare(session *CommandAnchorBirth) error {
	file, info, err := retainExternalExecutorImage(original.config)
	if file != nil {
		session.files = append(session.files, file)
		original.image = file
	}
	if err != nil {
		return err
	}
	original.imageInfo = info
	return original.verify()
}

// verify brackets child actions with exact per-Attempt AA readback and the
// same protected executable object; sibling AA namespace changes are irrelevant.
func (original *externalExecutorBirth) verify() error {
	if err := security.VerifyExecutorAppArmorNamespace(original.parent, original.child, original.originals.AppArmor, original.originals.AppArmorCompiled); err != nil {
		return err
	}
	var held, current unix.Stat_t
	if original.image == nil {
		return errors.New("external Executor image original missing")
	}
	if err := executorFileControl(original.image, func(fd uintptr) error { return unix.Fstat(int(fd), &held) }); err != nil {
		return err
	}
	if err := unix.Lstat(original.config.Executor.ExecutablePath, &current); err != nil {
		return err
	}
	if !sameExecutorStaticObject(held, original.imageInfo) || !sameExecutorStaticObject(current, held) {
		return errors.New("approved external Executor image original changed")
	}
	return nil
}

// retainExternalExecutorImage refuses a mutable ancestor or symlink alias and
// hashes the actual held file. This is an executable artifact check, not an
// assertion about arbitrary C program files or the full reference domain.
func retainExternalExecutorImage(config RuntimeConfig) (*os.File, unix.Stat_t, error) {
	var before, after unix.Stat_t
	if config.Executor == nil {
		return nil, before, errors.New("external Executor binding missing")
	}
	name := config.Executor.ExecutablePath
	for path := filepath.Dir(name); ; path = filepath.Dir(path) {
		var stat unix.Stat_t
		if err := unix.Lstat(path, &stat); err != nil {
			return nil, before, err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 || stat.Mode&022 != 0 {
			return nil, before, errors.New("external Executor executable ancestor is mutable")
		}
		if path == "/" {
			break
		}
	}
	fd, err := unix.Open(name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, before, err
	}
	file := os.NewFile(uintptr(fd), "approved-external-executor")
	if err := unix.Fstat(fd, &before); err != nil {
		return file, before, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Mode&022 != 0 || before.Mode&0001 == 0 || before.Size <= 0 || before.Size > 64<<20 {
		return file, before, errors.New("external Executor executable metadata differs")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, before.Size))
	if err != nil || n != before.Size || hex.EncodeToString(hash.Sum(nil)) != config.Executor.ExecutableSHA256 {
		return file, before, errors.Join(errors.New("external Executor executable bytes differ"), err)
	}
	if err := unix.Fstat(fd, &after); err != nil {
		return file, before, err
	}
	if !sameExecutorStaticObject(before, after) {
		return file, before, errors.New("external Executor executable changed while hashing")
	}
	return file, before, nil
}

// encodeBirthPayload preserves the old fixed-role bytes exactly and uses the
// independent complete v8 envelope only for the actual external runner path.
func (session *CommandAnchorBirth) encodeBirthPayload() ([]byte, string, error) {
	if session.externalExecutor == nil {
		return encodeAnchorBootstrap(session.payload)
	}
	return encodeExternalExecutorBootstrap(externalExecutorBootstrapPayload{Version: 1, Config: session.externalExecutor.config, Cgroup: session.payload.ResourceBinding.Cgroup, Profile: session.payload.ExecutionProfile, Namespaces: session.payload.Namespaces, Originals: session.externalExecutor.originals})
}

// verifyBirthPayload reads back the same sealed byte envelope before launch;
// it never projects a new v8 process into a legacy execution authorization.
func (session *CommandAnchorBirth) verifyBirthPayload(raw []byte, digest string) error {
	if session.externalExecutor == nil {
		_, err := decodeAnchorBootstrap(raw, digest)
		return err
	}
	_, err := decodeExternalExecutorBootstrap(raw, digest)
	return err
}

// childExecutableInfo selects the approved E inode only after the tracer has
// actually observed the final exec event; initial bootstrap still pins the shim.
func (session *CommandAnchorBirth) childExecutableInfo() unix.Stat_t {
	if session.externalExecutor != nil && session.externalExecutor.finalExec {
		return session.externalExecutor.imageInfo
	}
	return session.programInfo
}

// verifyProcessLabel compares root's procfs observation against the exact label
// format established for this birth, preserving the original namespace and role.
func (session *CommandAnchorBirth) verifyProcessLabel(raw []byte, role string) error {
	if session.externalExecutor == nil {
		_, err := security.ReadExecutorAppArmorLabel(bytes.NewReader(raw), session.payload.ExecutionProfile.AppArmor, role)
		return err
	}
	_, err := security.ReadExecutorAppArmorNamespaceLabel(bytes.NewReader(raw), session.externalExecutor.originals.AppArmor, role)
	return err
}

// verifyExecutorSecurity keeps legacy one-E proof unchanged and requires the
// extra fixed quota guard for an actual external v8 Executor final exec.
func (session *CommandAnchorBirth) verifyExecutorSecurity(pid int) error {
	if session.externalExecutor == nil {
		return security.VerifyExecutorAnchorProcess(pid, *session.payload.ResourceBinding.Config.EffectiveSecurity, session.payload.ExecutionProfile.Filters)
	}
	return security.VerifyExecutorStorageProcess(pid, *session.payload.ResourceBinding.Config.EffectiveSecurity, session.payload.ExecutionProfile.Filters, "executor")
}

// abortExternalStartup records the first original-pidfd abort before returning
// the sole wait owner to the runner. A startup error cannot signal it twice.
func (birth *CommandAnchorBirth) abortExternalStartup(ctx context.Context) error {
	external := birth.externalExecutor
	if external.startAbortAttempted {
		return external.startAbortErr
	}
	external.startAbortAttempted = true
	external.startAbortErr = birth.Abort(ctx)
	return external.startAbortErr
}
