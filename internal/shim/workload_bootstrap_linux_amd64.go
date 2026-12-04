//go:build linux && amd64

package shim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"mydocker/internal/security"
	"mydocker/internal/strictjson"
)

const (
	maxWorkloadBootstrapBytes        = 1 << 20
	maxWorkloadBootstrapFailureBytes = 4096
	maxWorkloadBootstrapMessageBytes = 512
	workloadBootstrapSeals           = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL | unix.F_SEAL_EXEC
)

// WorkloadBootstrapPayload binds one immutable restricted runtime config to the
// exact already-owned cgroup inherited by the trusted bootstrap child.
type WorkloadBootstrapPayload struct {
	SchemaVersion uint32        `json:"schema_version"`
	Config        RuntimeConfig `json:"config"`
	Cgroup        string        `json:"cgroup"`
}

// Validate admits only policy-bound init v2/v3/v4/v5/v6/v7 and the same immutable config
// digest; view, Workspace, output quota, wall-time and I/O bindings survive without projection.
// Cgroup identity is tied to its Sandbox and Attempt rather than a path prefix.
func (payload WorkloadBootstrapPayload) Validate() error {
	if payload.SchemaVersion != 1 || (payload.Config.SchemaVersion != RestrictedRuntimeConfigVersion && payload.Config.SchemaVersion != RootfsViewRuntimeConfigVersion && payload.Config.SchemaVersion != WorkspaceRuntimeConfigVersion && payload.Config.SchemaVersion != OutputQuotaRuntimeConfigVersion && payload.Config.SchemaVersion != WallTimeRuntimeConfigVersion && payload.Config.SchemaVersion != IORuntimeConfigVersion) ||
		payload.Config.Mode != ModeInit || payload.Config.Process.Security == nil || payload.Config.EffectiveSecurity == nil {
		return errors.New("workload bootstrap requires a restricted init v2/v3/v4/v5/v6/v7 configuration")
	}
	if err := payload.Config.Validate(); err != nil {
		return err
	}
	digest, err := RuntimeConfigEvidence(payload.Config)
	if err != nil || digest != payload.Config.WrapperEvidence {
		return fmt.Errorf("workload bootstrap configuration evidence differs: %w", bootstrapMismatch(err))
	}
	if !filepath.IsAbs(payload.Cgroup) || filepath.Clean(payload.Cgroup) != payload.Cgroup ||
		payload.Cgroup == "/" || strings.ContainsRune(payload.Cgroup, '\x00') {
		return errors.New("workload bootstrap cgroup must be a clean absolute non-root path")
	}
	sandboxHash := sha256.Sum256([]byte(payload.Config.SandboxID))
	attemptHash := sha256.Sum256([]byte(payload.Config.AttemptID))
	if filepath.Base(payload.Cgroup) != "attempt-"+hex.EncodeToString(attemptHash[:]) ||
		filepath.Base(filepath.Dir(payload.Cgroup)) != "sandbox-"+hex.EncodeToString(sandboxHash[:]) {
		return errors.New("workload bootstrap cgroup does not bind the exact Sandbox and Attempt")
	}
	return nil
}

// WorkloadBootstrapFailure is a bounded failure-only pipe record. Pipe EOF is
// never positive exec evidence; the tracer must observe the actual exec-stop.
type WorkloadBootstrapFailure struct {
	SchemaVersion uint32 `json:"schema_version"`
	PayloadSHA256 string `json:"payload_sha256"`
	Message       string `json:"message"`
}

// Validate rejects unbound, oversized or ambiguous bootstrap failure records.
func (failure WorkloadBootstrapFailure) Validate() error {
	if failure.SchemaVersion != 1 || !validDigest(failure.PayloadSHA256) ||
		len(failure.Message) == 0 || len(failure.Message) > maxWorkloadBootstrapMessageBytes ||
		!utf8.ValidString(failure.Message) || strings.ContainsRune(failure.Message, '\x00') {
		return errors.New("invalid workload bootstrap failure evidence")
	}
	return nil
}

// encodeWorkloadBootstrapPayload emits the exact immutable bytes whose digest
// travels separately in the trusted child argv; it never mutates the input config.
func encodeWorkloadBootstrapPayload(payload WorkloadBootstrapPayload) ([]byte, string, error) {
	if err := payload.Validate(); err != nil {
		return nil, "", err
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	if len(encoded) == 0 || len(encoded) > maxWorkloadBootstrapBytes {
		return nil, "", errors.New("workload bootstrap payload exceeds its bounded protocol size")
	}
	digest := sha256.Sum256(encoded)
	return encoded, hex.EncodeToString(digest[:]), nil
}

// decodeWorkloadBootstrapPayload rejects byte replacement, ambiguous JSON,
// incomplete effective policies and config evidence drift before any security action.
func decodeWorkloadBootstrapPayload(encoded []byte, expectedDigest string) (WorkloadBootstrapPayload, error) {
	if !validDigest(expectedDigest) || len(encoded) == 0 || len(encoded) > maxWorkloadBootstrapBytes {
		return WorkloadBootstrapPayload{}, errors.New("invalid workload bootstrap size or digest")
	}
	digest := sha256.Sum256(encoded)
	if hex.EncodeToString(digest[:]) != expectedDigest {
		return WorkloadBootstrapPayload{}, errors.New("workload bootstrap payload bytes differ from trusted digest")
	}
	var payload WorkloadBootstrapPayload
	if err := strictjson.Decode(encoded, &payload); err != nil {
		return WorkloadBootstrapPayload{}, fmt.Errorf("decode workload bootstrap: %w", err)
	}
	var raw struct {
		SchemaVersion uint32          `json:"schema_version"`
		Config        json.RawMessage `json:"config"`
		Cgroup        string          `json:"cgroup"`
	}
	if err := strictjson.Decode(encoded, &raw); err != nil {
		return WorkloadBootstrapPayload{}, err
	}
	if err := validateRuntimeConfigVocabulary(raw.Config); err != nil {
		return WorkloadBootstrapPayload{}, fmt.Errorf("workload bootstrap config vocabulary: %w", err)
	}
	if err := payload.Validate(); err != nil {
		return WorkloadBootstrapPayload{}, err
	}
	return payload, nil
}

// createWorkloadBootstrapFile creates a non-executable anonymous config file,
// writes its entire payload, and irreversibly seals content, size and executable mode.
// Only the trusted root wrapper calls it in production; tests use unprivileged memfd.
func createWorkloadBootstrapFile(payload WorkloadBootstrapPayload) (*os.File, string, error) {
	encoded, digest, err := encodeWorkloadBootstrapPayload(payload)
	if err != nil {
		return nil, "", err
	}
	file, err := createSealedBootstrapFile(encoded)
	if err != nil {
		return nil, "", err
	}
	if _, err := readWorkloadBootstrapFile(file, digest, uint32(os.Geteuid())); err != nil {
		return nil, "", errors.Join(err, file.Close())
	}
	return file, digest, nil
}

// createSealedBootstrapFile shares the immutable anonymous transport with private
// trusted helper protocols. Each caller validates its own complete payload first.
func createSealedBootstrapFile(encoded []byte) (*os.File, error) {
	if len(encoded) == 0 || len(encoded) > maxWorkloadBootstrapBytes {
		return nil, errors.New("sealed bootstrap input exceeds its size bound")
	}
	fd, err := unix.MemfdCreate("mydocker-workload-config", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return nil, fmt.Errorf("create non-executable workload config memfd: %w", err)
	}
	file := os.NewFile(uintptr(fd), "mydocker-workload-config")
	fail := func(err error) (*os.File, error) { return nil, errors.Join(err, file.Close()) }
	if err := file.Chmod(0600); err != nil {
		return fail(fmt.Errorf("restrict workload config memfd mode: %w", err))
	}
	if count, err := file.Write(encoded); err != nil || count != len(encoded) {
		if err == nil {
			err = io.ErrShortWrite
		}
		return fail(fmt.Errorf("write complete workload config: %w", err))
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, workloadBootstrapSeals); err != nil {
		return fail(fmt.Errorf("seal workload config: %w", err))
	}
	return file, nil
}

// readWorkloadBootstrapFile verifies a regular private same-owner anonymous file
// with the exact write/size/seal/exec seals, then reads bounded bytes at offset zero.
func readWorkloadBootstrapFile(file *os.File, digest string, ownerUID uint32) (WorkloadBootstrapPayload, error) {
	if !validDigest(digest) {
		return WorkloadBootstrapPayload{}, errors.New("workload config digest is invalid")
	}
	encoded, err := readSealedBootstrapBytes(file, ownerUID)
	if err != nil {
		return WorkloadBootstrapPayload{}, err
	}
	return decodeWorkloadBootstrapPayload(encoded, digest)
}

// readSealedBootstrapBytes checks actual inode/owner/seals before bounded reads;
// protocol-specific digest and schema validation remain mandatory at the caller.
func readSealedBootstrapBytes(file *os.File, ownerUID uint32) ([]byte, error) {
	if file == nil {
		return nil, errors.New("bootstrap config descriptor is nil")
	}
	var before unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &before); err != nil {
		return nil, fmt.Errorf("inspect workload config descriptor: %w", err)
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07777 != 0600 || before.Uid != ownerUID ||
		before.Nlink != 0 || before.Size <= 0 || before.Size > maxWorkloadBootstrapBytes {
		return nil, errors.New("workload config must be a private bounded anonymous regular file")
	}
	seals, err := unix.FcntlInt(file.Fd(), unix.F_GET_SEALS, 0)
	if err != nil || seals != workloadBootstrapSeals {
		return nil, fmt.Errorf("workload config immutable seals differ: %w", bootstrapMismatch(err))
	}
	encoded, err := io.ReadAll(io.NewSectionReader(file, 0, before.Size))
	if err != nil || int64(len(encoded)) != before.Size {
		return nil, fmt.Errorf("read complete workload config: %w", bootstrapMismatch(err))
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &after); err != nil {
		return nil, err
	}
	if before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode || before.Uid != after.Uid ||
		before.Gid != after.Gid || before.Nlink != after.Nlink || before.Size != after.Size {
		return nil, errors.New("workload config descriptor metadata changed during read")
	}
	return encoded, nil
}

// workloadBootstrapEnvironment isolates Go bootstrap settings from untrusted
// workload environment; the runner passes this exact list before the first exec.
func workloadBootstrapEnvironment() []string {
	return []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=1"}
}

// workloadBootstrapSystem isolates irreversible actions so protocol ordering
// and failure behavior are tested without running Apply or a workload on the host.
type workloadBootstrapSystem interface {
	Identity() (pid, tid, uid, euid int)
	Environment() []string
	CloseOnExec(int) error
	Close(int) error
	WaitRelease(int) error
	ReadPayload(int, string) (WorkloadBootstrapPayload, error)
	Cgroup(int) (string, error)
	Apply(security.Policy) error
	Chdir(string) error
	Exec(string, []string, []string) error
	WriteFailure(WorkloadBootstrapFailure) error
}

// RunWorkloadBootstrap runs only on the initial locked non-PID-1 leader in the
// trusted static helper. Root's tracer owns release and final exec proof; any
// returned error requires process exit and emits failure-only evidence on FD 5.
func RunWorkloadBootstrap(digest string) error {
	return runWorkloadBootstrap(digest, linuxWorkloadBootstrapSystem{})
}

// runWorkloadBootstrap closes inherited authority, waits for exact parent release,
// verifies immutable inputs/cgroup, then applies restrictions and invokes exec.
func runWorkloadBootstrap(digest string, system workloadBootstrapSystem) (runErr error) {
	defer func() {
		if runErr != nil && validDigest(digest) {
			failure := workloadBootstrapFailure(digest, runErr)
			runErr = errors.Join(runErr, system.WriteFailure(failure))
		}
	}()
	if !validDigest(digest) {
		return errors.New("workload bootstrap requires an exact payload SHA-256")
	}
	pid, tid, uid, euid := system.Identity()
	if pid <= 1 || pid != tid || uid != 0 || euid != 0 {
		return errors.New("workload bootstrap requires a root non-PID-1 locked process leader")
	}
	if !reflect.DeepEqual(system.Environment(), workloadBootstrapEnvironment()) {
		return errors.New("workload bootstrap environment differs from the trusted fixed environment")
	}
	for _, fd := range []int{3, 4, 5, 6} {
		if err := system.CloseOnExec(fd); err != nil {
			return fmt.Errorf("mark bootstrap descriptor %d CLOEXEC: %w", fd, err)
		}
	}
	if err := system.Close(3); err != nil {
		return fmt.Errorf("close trusted bootstrap executable descriptor: %w", err)
	}
	if err := system.WaitRelease(6); err != nil {
		return fmt.Errorf("wait for parent workload authorization: %w", err)
	}
	payload, readErr := system.ReadPayload(4, digest)
	closeErr := system.Close(4)
	if readErr != nil || closeErr != nil {
		return errors.Join(readErr, closeErr)
	}
	if err := payload.Validate(); err != nil {
		return err
	}
	cgroup, err := system.Cgroup(pid)
	if err != nil || cgroup != payload.Cgroup {
		return fmt.Errorf("workload bootstrap inherited cgroup differs: %w", bootstrapMismatch(err))
	}
	if err := system.Apply(payload.Config.EffectiveSecurity.Clone()); err != nil {
		return fmt.Errorf("apply restricted workload security: %w", err)
	}
	if directory := payload.Config.Process.WorkingDirectory; directory != "" {
		if err := system.Chdir(directory); err != nil {
			return fmt.Errorf("enter workload working directory: %w", err)
		}
	}
	environment := make([]string, len(payload.Config.Process.Environment))
	for index, variable := range payload.Config.Process.Environment {
		environment[index] = variable.Name + "=" + variable.Value
	}
	if err := system.Exec(payload.Config.Process.Argv[0], append([]string(nil), payload.Config.Process.Argv...), environment); err != nil {
		return fmt.Errorf("exec restricted workload: %w", err)
	}
	return errors.New("workload exec unexpectedly returned without replacing the helper")
}

// workloadBootstrapFailure sanitizes and bounds diagnostics without claiming
// that an absent failure message proves successful exec.
func workloadBootstrapFailure(digest string, err error) WorkloadBootstrapFailure {
	message := strings.ReplaceAll(strings.ToValidUTF8(err.Error(), "?"), "\x00", "?")
	if len(message) > maxWorkloadBootstrapMessageBytes {
		message = message[:maxWorkloadBootstrapMessageBytes]
		for !utf8.ValidString(message) {
			message = message[:len(message)-1]
		}
	}
	if strings.TrimSpace(message) == "" {
		message = "workload bootstrap failed"
	}
	return WorkloadBootstrapFailure{SchemaVersion: 1, PayloadSHA256: digest, Message: message}
}

// bootstrapMismatch keeps underlying errors or supplies an explicit readback mismatch.
func bootstrapMismatch(err error) error {
	if err != nil {
		return err
	}
	return errors.New("observed bootstrap state does not match immutable input")
}

// linuxWorkloadBootstrapSystem uses inherited descriptors only; it never opens a
// host runtime config path or derives workload arguments from shell text.
type linuxWorkloadBootstrapSystem struct{}

// Identity returns the actual leader and root credentials before any restriction.
func (linuxWorkloadBootstrapSystem) Identity() (int, int, int, int) {
	return unix.Getpid(), unix.Gettid(), os.Getuid(), os.Geteuid()
}

// Environment returns the helper's actual initial environment for exact comparison.
func (linuxWorkloadBootstrapSystem) Environment() []string { return os.Environ() }

// CloseOnExec preserves existing descriptor flags and verifies CLOEXEC was set.
func (linuxWorkloadBootstrapSystem) CloseOnExec(fd int) error {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		return err
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, flags|unix.FD_CLOEXEC); err != nil {
		return err
	}
	actual, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || actual&unix.FD_CLOEXEC == 0 {
		return bootstrapMismatch(err)
	}
	return nil
}

// Close releases one consumed inherited descriptor; failure stops bootstrap.
func (linuxWorkloadBootstrapSystem) Close(fd int) error { return unix.Close(fd) }

// WaitRelease consumes and closes the exact single-byte-plus-EOF parent gate.
func (linuxWorkloadBootstrapSystem) WaitRelease(fd int) error { return WaitLaunchRelease(fd) }

// ReadPayload verifies the root-owned sealed descriptor without retaining a
// duplicate or allowing os.File finalization to close a later reused descriptor.
func (linuxWorkloadBootstrapSystem) ReadPayload(fd int, digest string) (WorkloadBootstrapPayload, error) {
	duplicate, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 7)
	if err != nil {
		return WorkloadBootstrapPayload{}, err
	}
	file := os.NewFile(uintptr(duplicate), "mydocker-workload-config-read")
	payload, readErr := readWorkloadBootstrapFile(file, digest, 0)
	return payload, errors.Join(readErr, file.Close())
}

// Cgroup delegates to the shared strict read-only cgroup-v2 observation boundary.
func (linuxWorkloadBootstrapSystem) Cgroup(pid int) (string, error) { return readWorkloadCgroup(pid) }

// Apply invokes security enforcement only after fixed inputs and cgroup proof.
func (linuxWorkloadBootstrapSystem) Apply(policy security.Policy) error {
	return security.Apply(policy)
}

// Chdir applies the structured validated directory without invoking a shell.
func (linuxWorkloadBootstrapSystem) Chdir(directory string) error { return unix.Chdir(directory) }

// Exec replaces the helper with exactly the requested structured argv/environment.
func (linuxWorkloadBootstrapSystem) Exec(path string, argv, environment []string) error {
	return unix.Exec(path, argv, environment)
}

// WriteFailure writes one bounded record only to the inherited pipe, never an
// arbitrary file descriptor; closing it makes a complete failure record readable.
func (linuxWorkloadBootstrapSystem) WriteFailure(failure WorkloadBootstrapFailure) error {
	if err := failure.Validate(); err != nil {
		return err
	}
	var status unix.Stat_t
	if err := unix.Fstat(5, &status); err != nil {
		return err
	}
	if status.Mode&unix.S_IFMT != unix.S_IFIFO {
		return errors.New("bootstrap failure descriptor is not a pipe")
	}
	encoded, err := json.Marshal(failure)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxWorkloadBootstrapFailureBytes {
		return errors.New("bootstrap failure record exceeds its wire limit")
	}
	file := os.NewFile(5, "mydocker-workload-failure")
	_, writeErr := io.Copy(file, bytes.NewReader(encoded))
	return errors.Join(writeErr, file.Close())
}
