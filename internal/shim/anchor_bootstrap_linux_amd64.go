//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/security"
	"mydocker/internal/strictjson"
)

const commandAnchorExecutable = "/run/mydocker-executor/bin/executor"
const commandAnchorReadyByte byte = 'A'

// AnchorExecutionProfile is explicit private E intent, separate from the runtime
// config used only as the original resource binding. It grants no public workload
// admission and contains neither arbitrary executable paths nor command argv.
type AnchorExecutionProfile struct {
	Filters  security.ExecutorFilterPolicy   `json:"filters"`
	AppArmor security.ExecutorAppArmorPolicy `json:"apparmor"`
}

// validate binds fixed E/C v2 and scoped AppArmor to the original credential
// source and complete runtime resource digest, rejecting mixed launches.
func (profile AnchorExecutionProfile) validate(resource WorkloadBootstrapPayload) error {
	if err := resource.Validate(); err != nil {
		return err
	}
	if profile.Filters.Profile != security.ExecutorECV2 {
		return errors.New("anchor requires explicit executor-ec-v2")
	}
	if err := profile.Filters.Validate(); err != nil {
		return err
	}
	if err := profile.AppArmor.Validate(); err != nil {
		return err
	}
	credentials := resource.Config.EffectiveSecurity
	if profile.AppArmor.Scope != resource.Config.WrapperEvidence || profile.AppArmor.UID != credentials.UID || profile.AppArmor.GID != credentials.GID {
		return errors.New("anchor execution profile conflicts with original resource binding")
	}
	return nil
}

// anchorNamespace names one inherited namespace observed from the original
// root PID1; its inode is compared with retained nsfs originals at both exec stops.
type anchorNamespace struct {
	Type  isolation.NamespaceType `json:"type"`
	Inode uint64                  `json:"inode"`
}

// anchorBootstrapPayload is ephemeral sealed helper input, not a FileStore/API
// schema. ResourceBinding never authorizes execution of its Process argv: only
// the separately validated ExecutionProfile and fixed trusted anchor mode run.
type anchorBootstrapPayload struct {
	SchemaVersion    uint32                   `json:"schema_version"`
	ResourceBinding  WorkloadBootstrapPayload `json:"resource_binding"`
	ExecutionProfile AnchorExecutionProfile   `json:"execution_profile"`
	Namespaces       []anchorNamespace        `json:"namespaces"`
}

// validate requires complete fixed-order namespace facts and independent profile
// intent; future protocols must use a new version rather than accepting omissions.
func (payload anchorBootstrapPayload) validate() error {
	if payload.SchemaVersion != 1 {
		return errors.New("unsupported private anchor payload version")
	}
	if err := payload.ExecutionProfile.validate(payload.ResourceBinding); err != nil {
		return err
	}
	wanted := []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount, isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork}
	if len(payload.Namespaces) != len(wanted) {
		return errors.New("anchor payload lacks original namespace identities")
	}
	for index, kind := range wanted {
		if payload.Namespaces[index].Type != kind || payload.Namespaces[index].Inode == 0 {
			return errors.New("anchor namespace order, type or inode differs")
		}
	}
	return nil
}

// encodeAnchorBootstrap binds complete canonical bytes without projecting away
// existing resource fields or resolving the user's executable/environment.
func encodeAnchorBootstrap(payload anchorBootstrapPayload) ([]byte, string, error) {
	if err := payload.validate(); err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	if len(raw) > maxWorkloadBootstrapBytes {
		return nil, "", errors.New("anchor payload exceeds size bound")
	}
	return raw, bytesDigest(raw), nil
}

// decodeAnchorBootstrap rejects changed bytes, aliases, duplicate/unknown fields
// and omitted canonical fields before the child performs any security mutation.
func decodeAnchorBootstrap(raw []byte, digest string) (anchorBootstrapPayload, error) {
	var payload anchorBootstrapPayload
	if !validDigest(digest) || len(raw) == 0 || len(raw) > maxWorkloadBootstrapBytes || bytesDigest(raw) != digest {
		return payload, errors.New("anchor payload digest or size differs")
	}
	if err := strictjson.Decode(raw, &payload); err != nil {
		return payload, err
	}
	canonical, _, err := encodeAnchorBootstrap(payload)
	if err != nil {
		return payload, err
	}
	// Parent emits canonical JSON; requiring its exact representation also makes
	// every nested fixed-policy field mandatory without a second schema parser.
	if !bytes.Equal(raw, canonical) {
		return payload, errors.New("anchor payload is not complete canonical input")
	}
	return payload, nil
}

// anchorBootstrapSystem extends the existing bootstrap transport and syscall
// seam; ordinary tests use only deterministic fakes for irreversible actions.
type anchorBootstrapSystem interface {
	workloadBootstrapSystem
	ReadAnchorPayload(int, string) (anchorBootstrapPayload, error)
	Namespace(isolation.NamespaceType) (uint64, error)
	PrepareAnchorSession() error
	SetExecutorLabel(security.ExecutorAppArmorPolicy) error
	ApplyAnchor(security.Policy, security.ExecutorFilterPolicy) error
}

// RunCommandAnchorBootstrap is the private shim first-stage entry. It can only
// exec the retained fixed trusted anchor, never the resource config's user argv.
// Parent ptrace/readback and the second private stdio gate remain mandatory.
func RunCommandAnchorBootstrap(digest string) error {
	return runCommandAnchorBootstrap(digest, linuxAnchorBootstrapSystem{})
}

// runCommandAnchorBootstrap consumes the original gate and sealed resource/profile
// bindings before session preparation, on-exec E selection, identity reduction,
// E installation and fixed exec. Every failure exits this controlled child.
func runCommandAnchorBootstrap(digest string, system anchorBootstrapSystem) (result error) {
	defer func() {
		if result != nil && validDigest(digest) {
			result = errors.Join(result, system.WriteFailure(workloadBootstrapFailure(digest, result)))
		}
	}()
	if !validDigest(digest) {
		return errors.New("anchor bootstrap requires payload digest")
	}
	pid, tid, uid, euid := system.Identity()
	if pid <= 1 || pid != tid || uid != 0 || euid != 0 || !reflect.DeepEqual(system.Environment(), workloadBootstrapEnvironment()) {
		return errors.New("anchor bootstrap identity or environment differs")
	}
	for _, fd := range []int{3, 4, 5, 6} {
		if err := system.CloseOnExec(fd); err != nil {
			return err
		}
	}
	if err := system.Close(3); err != nil {
		return err
	}
	if err := system.WaitRelease(6); err != nil {
		return err
	}
	payload, readErr := system.ReadAnchorPayload(4, digest)
	if err := errors.Join(readErr, system.Close(4)); err != nil {
		return err
	}
	if err := payload.validate(); err != nil {
		return err
	}
	cgroup, err := system.Cgroup(pid)
	if err != nil || cgroup != payload.ResourceBinding.Cgroup {
		return errors.Join(errors.New("anchor inherited cgroup differs"), err)
	}
	for _, namespace := range payload.Namespaces {
		inode, err := system.Namespace(namespace.Type)
		if err != nil || inode != namespace.Inode {
			return errors.Join(errors.New("anchor inherited namespace differs"), err)
		}
	}
	if err := system.PrepareAnchorSession(); err != nil {
		return err
	}
	if err := system.Chdir("/"); err != nil {
		return err
	}
	if err := system.SetExecutorLabel(payload.ExecutionProfile.AppArmor); err != nil {
		return err
	}
	if err := system.ApplyAnchor(payload.ResourceBinding.Config.EffectiveSecurity.Clone(), payload.ExecutionProfile.Filters); err != nil {
		return err
	}
	if err := system.Exec(commandAnchorExecutable, []string{commandAnchorExecutable, "trusted-command-anchor", digest}, workloadBootstrapEnvironment()); err != nil {
		return err
	}
	return errors.New("trusted anchor exec unexpectedly returned")
}

// linuxAnchorBootstrapSystem reuses the existing transport and failure channel;
// all added mutations occur only inside the explicitly launched trusted child.
type linuxAnchorBootstrapSystem struct{ linuxWorkloadBootstrapSystem }

// ReadAnchorPayload duplicates a borrowed inherited descriptor and verifies its
// root ownership/seals before canonical private protocol validation.
func (linuxAnchorBootstrapSystem) ReadAnchorPayload(fd int, digest string) (anchorBootstrapPayload, error) {
	duplicate, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 7)
	if err != nil {
		return anchorBootstrapPayload{}, err
	}
	file := os.NewFile(uintptr(duplicate), "anchor-config-read")
	raw, err := readSealedBootstrapBytes(file, 0)
	if err = errors.Join(err, file.Close()); err != nil {
		return anchorBootstrapPayload{}, err
	}
	return decodeAnchorBootstrap(raw, digest)
}

// Namespace observes the bootstrap's current nsfs inode; no namespace is joined
// here, since the child must inherit the original controlled Attempt at birth.
func (linuxAnchorBootstrapSystem) Namespace(kind isolation.NamespaceType) (uint64, error) {
	return currentBootstrapNamespaceInode(kind)
}

// PrepareAnchorSession confirms clone-time Setsid already established the
// original leader and enables/readbacks subreaping before E/C restrictions.
func (linuxAnchorBootstrapSystem) PrepareAnchorSession() error {
	pid := unix.Getpid()
	sid, err := unix.Getsid(0)
	if err != nil || sid != pid || unix.Getpgrp() != pid {
		return errors.Join(errors.New("anchor is not its original session/group leader"), err)
	}
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return err
	}
	var value int32
	// Keep the pointer conversion in the syscall expression; the generic
	// unix.Prctl uintptr wrapper does not carry a pointer-lifetime contract.
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, unix.PR_GET_CHILD_SUBREAPER, uintptr(unsafe.Pointer(&value)), 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	if value != 1 {
		return errors.New("anchor subreaper readback differs")
	}
	return nil
}

// SetExecutorLabel requests only the fixed scoped E on next exec while the
// bootstrap is still privileged; the parent must read actual attr/current later.
func (linuxAnchorBootstrapSystem) SetExecutorLabel(policy security.ExecutorAppArmorPolicy) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	file, err := os.OpenFile("/proc/thread-self/attr/exec", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	request := []byte("exec " + policy.ExecutorProfile)
	n, writeErr := file.Write(request)
	if n != len(request) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	return errors.Join(writeErr, file.Close())
}

// ApplyAnchor uses the separately explicit E family instead of silently changing
// the resource config's restricted-v1 workload policy.
func (linuxAnchorBootstrapSystem) ApplyAnchor(credentials security.Policy, filters security.ExecutorFilterPolicy) error {
	return security.ApplyExecutorAnchor(credentials, filters)
}

// RunTrustedCommandAnchor is the fixed childless hold/release role after final
// exec. It never parses user argv, forks commands or publishes runtime state.
// The root parent proves real E state before detaching, then owns its stdio gate.
func RunTrustedCommandAnchor(digest string) error {
	if !validDigest(digest) || os.Geteuid() == 0 || unix.Getpid() <= 1 || unix.Getpgrp() != unix.Getpid() || !reflect.DeepEqual(os.Environ(), workloadBootstrapEnvironment()) {
		return errors.New("invalid trusted anchor role")
	}
	if n, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || n != 1 {
		return errors.Join(errors.New("anchor lacks no_new_privs"), err)
	}
	for _, fd := range []int{0, 1, 2} {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFIFO {
			return errors.Join(errors.New("anchor requires private stdio pipes: "+strconv.Itoa(fd)), err)
		}
	}
	if n, err := unix.Write(1, []byte{commandAnchorReadyByte}); err != nil || n != 1 {
		return errors.Join(io.ErrShortWrite, err)
	}
	if err := waitCommandAnchorRelease(openCommandAnchorStdin); err != nil {
		return fmt.Errorf("anchor private final release: %w", err)
	}
	return nil
}

// waitCommandAnchorRelease consumes only the fixed trusted role's stdin. The
// generic inherited-FD gate deliberately continues to reject descriptors 0..2.
// Injection verifies this boundary without replacing a test process's stdin.
func waitCommandAnchorRelease(open func(int) io.ReadCloser) error {
	file := open(0)
	if file == nil {
		return errors.New("anchor private stdin gate is invalid")
	}
	return consumeLaunchRelease(file)
}

// openCommandAnchorStdin transfers fd0 to the childless trusted hold role's sole
// gate reader; closing it is intentional and never retried by another owner.
func openCommandAnchorStdin(fd int) io.ReadCloser {
	if fd != 0 {
		return nil
	}
	file := os.NewFile(0, "mydocker-anchor-private-stdin-gate")
	if file == nil {
		return nil
	}
	return file
}
