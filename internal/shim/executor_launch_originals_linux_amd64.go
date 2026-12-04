//go:build linux && amd64

package shim

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
)

// ExecutorLaunchOriginals is separate finalization evidence, never a runtime
// config field or restart authority. The filesystem actor generates it only
// after its actual AA load; PID1 must compare inherited slots 7/8/9 itself.
type ExecutorLaunchOriginals struct {
	Version               uint32                                     `json:"version"`
	RuntimeConfigSHA256   string                                     `json:"runtime_config_sha256"`
	ExecutorBindingSHA256 string                                     `json:"executor_binding_sha256"`
	AppArmor              security.ExecutorAppArmorNamespaceOriginal `json:"apparmor"`
	AppArmorCompiled      []byte                                     `json:"apparmor_compiled"`
	StaticShimSHA256      string                                     `json:"static_shim_sha256"`
}

// Clone detaches all mutable compiled/profile bytes before finalization can
// publish the proof to another goroutine or encode its canonical payload.
func (original ExecutorLaunchOriginals) Clone() ExecutorLaunchOriginals {
	original.AppArmorCompiled = append([]byte(nil), original.AppArmorCompiled...)
	original.AppArmor.Profiles = append([]security.ExecutorAppArmorLoadedProfile(nil), original.AppArmor.Profiles...)
	return original
}

// ValidateFor joins final v8 config, complete artifact binding and fixed E/C
// policy scope without claiming that any kernel namespace has been observed.
func (original ExecutorLaunchOriginals) ValidateFor(config RuntimeConfig) error {
	if config.SchemaVersion != ExecutorRuntimeConfigVersion || config.Executor == nil || config.Executor.ApplicationSpool == nil || config.EffectiveSecurity == nil || config.Storage == nil || config.Mode != ModeInit {
		return errors.New("Executor originals require complete v8 init")
	}
	if err := config.Validate(); err != nil {
		return err
	}
	digest, err := RuntimeConfigEvidence(config)
	if err != nil || digest != config.WrapperEvidence || original.Version != 1 || original.RuntimeConfigSHA256 != digest || original.ExecutorBindingSHA256 != config.ExecutorBindingSHA256 || !validDigest(original.StaticShimSHA256) {
		return errors.Join(errors.New("Executor original final configuration differs"), err)
	}
	policy := original.AppArmor.Policy
	if policy.Profile != security.ExecutorAppArmorExternalV1 {
		return errors.New("external Executor requires its control-denying application profile")
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	if policy.Scope != digest || policy.UID != config.Executor.UID || policy.GID != config.Executor.GID || len(original.AppArmorCompiled) == 0 || len(original.AppArmorCompiled) > 1<<20 || bytesDigest(original.AppArmorCompiled) != original.AppArmor.CompiledSHA256 {
		return errors.New("Executor original policy binding differs")
	}
	if _, err := original.AppArmor.QualifiedLabel("executor"); err != nil {
		return err
	}
	return nil
}

// VerifyExecutorLaunchOriginals consumes no borrowed descriptor: it compares
// the inherited actual AA graph and original static shim against final sealed
// evidence. It cannot reconstruct authority from namespace names or saved PIDs.
func VerifyExecutorLaunchOriginals(config RuntimeConfig, original ExecutorLaunchOriginals, aaParent, aaChild, staticShim *os.File) error {
	if err := original.ValidateFor(config); err != nil {
		return err
	}
	if os.Getpid() != 1 || os.Geteuid() != 0 {
		return errors.New("Executor launch originals require actual root PID1")
	}
	if err := security.VerifyExecutorAppArmorNamespace(aaParent, aaChild, original.AppArmor, original.AppArmorCompiled); err != nil {
		return err
	}
	if _, err := verifyExecutorStaticShim(staticShim, original.StaticShimSHA256); err != nil {
		return err
	}
	return security.VerifyExecutorAppArmorNamespace(aaParent, aaChild, original.AppArmor, original.AppArmorCompiled)
}

// verifyExecutorStaticShim checks exact bytes and stable metadata of a borrowed
// approved original, including static ELF and the currently running PID1 inode.
func verifyExecutorStaticShim(file *os.File, want string) (unix.Stat_t, error) {
	var before, after, own unix.Stat_t
	if file == nil || !validDigest(want) {
		return before, errors.New("Executor static shim original missing")
	}
	if err := executorFileControl(file, func(fd uintptr) error { return unix.Fstat(int(fd), &before) }); err != nil {
		return before, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != 0 || before.Mode&022 != 0 || before.Mode&0001 == 0 || before.Size <= 0 || before.Size > 64<<20 {
		return before, errors.New("Executor static shim metadata differs")
	}
	if err := validateStaticWorkloadBootstrap(file); err != nil {
		return before, err
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, before.Size))
	if err != nil || n != before.Size || hex.EncodeToString(hash.Sum(nil)) != want {
		return before, errors.Join(errors.New("Executor static shim bytes differ"), err)
	}
	if err := executorFileControl(file, func(fd uintptr) error { return unix.Fstat(int(fd), &after) }); err != nil {
		return before, err
	}
	if !sameExecutorStaticObject(before, after) {
		return before, errors.New("Executor static shim changed during hash")
	}
	if err := unix.Stat("/proc/self/exe", &own); err != nil {
		return before, err
	}
	if !sameExecutorStaticObject(before, own) {
		return before, errors.New("Executor static shim is not the actual PID1 image")
	}
	return before, nil
}

// sameExecutorStaticObject permits read-induced atime changes only; content
// writes, chmod, replacement and size changes invalidate the retained original.
func sameExecutorStaticObject(a, b unix.Stat_t) bool {
	a.Atim, b.Atim = unix.Timespec{}, unix.Timespec{}
	return reflect.DeepEqual(a, b)
}
