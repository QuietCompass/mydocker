//go:build linux && amd64

package shim

import (
	"errors"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

// ExecutorTreeCoreEvidence retains the observed boot/core_pattern and actual
// hard/soft CORE values. It does not claim external proc readers are excluded.
type ExecutorTreeCoreEvidence struct {
	BootIDRaw  string                           `json:"boot_id_raw"`
	PatternRaw string                           `json:"core_pattern_raw"`
	Limits     map[string]ExecutorTreeCoreLimit `json:"limits"`
	Verified   bool                             `json:"verified"`
}

// ExecutorTreeCoreLimit is one real root prlimit read from an original process;
// zero planned policy values cannot populate this observed record.
type ExecutorTreeCoreLimit struct {
	PID  int    `json:"pid"`
	Soft uint64 `json:"soft"`
	Hard uint64 `json:"hard"`
}

var executorTreeBootID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\n$`)

// validateExecutorTreeCoreEnvironment requires a file destination and a canonical
// boot identity before command admission or retirement. It only validates readbacks.
func validateExecutorTreeCoreEnvironment(boot, pattern []byte) error {
	if !executorTreeBootID.Match(boot) || string(boot) == "00000000-0000-0000-0000-000000000000\n" {
		return errors.New("tree core environment boot identity invalid")
	}
	if len(pattern) < 2 || len(pattern) > 4096 || pattern[len(pattern)-1] != '\n' || pattern[0] == '|' || strings.ContainsAny(string(pattern[:len(pattern)-1]), "\x00\r\n") {
		return errors.New("tree requires observed non-pipe core_pattern")
	}
	if pattern[0] == '@' {
		return errors.New("tree core_pattern names an external socket receiver")
	}
	return nil
}

// captureExecutorTreeCore reads actual support-environment facts before A/C
// birth. This fixed bounded reader cannot infer missing values from a policy.
func captureExecutorTreeCore() (ExecutorTreeCoreEvidence, error) {
	record := ExecutorTreeCoreEvidence{Limits: map[string]ExecutorTreeCoreLimit{}}
	boot, err := anchorKernelFile("/proc/sys/kernel/random/boot_id", unix.PROC_SUPER_MAGIC, 128)
	record.BootIDRaw = string(boot)
	if err != nil {
		return record, err
	}
	pattern, err := anchorKernelFile("/proc/sys/kernel/core_pattern", unix.PROC_SUPER_MAGIC, 4096)
	record.PatternRaw = string(pattern)
	if err != nil {
		return record, err
	}
	return record, validateExecutorTreeCoreEnvironment(boot, pattern)
}

// verifyCore repeats the same boot/sysctl originals around release and cleanup.
// Any external root configuration change is unknown, never silently repaired.
func (tree *executorCommandTree) verifyCore() error {
	actual, err := captureExecutorTreeCore()
	if err != nil {
		return err
	}
	if actual.BootIDRaw != tree.evidence.Core.BootIDRaw || actual.PatternRaw != tree.evidence.Core.PatternRaw {
		return errors.New("tree boot/core_pattern changed")
	}
	return nil
}

// readCoreLimits binds actual E/A/C hard and soft CORE zero at the original C
// final-exec stop. The fixed credentials verifier independently checks limits.
func (tree *executorCommandTree) readCoreLimits() error {
	command := tree.command
	if err := tree.verifyCore(); err != nil {
		return err
	}
	for _, row := range []struct {
		name string
		pid  int
	}{{"executor", command.session.anchor.command.Process.Pid}, {"guard", command.guard.pid}, {"command", command.child.pid}} {
		var actual unix.Rlimit
		if err := unix.Prlimit(row.pid, unix.RLIMIT_CORE, nil, &actual); err != nil {
			return err
		}
		tree.evidence.Core.Limits[row.name] = ExecutorTreeCoreLimit{PID: row.pid, Soft: actual.Cur, Hard: actual.Max}
		if actual.Cur != 0 || actual.Max != 0 {
			return errors.New("tree actual CORE hard/soft limit differs")
		}
	}
	if err := tree.verifyCore(); err != nil {
		return err
	}
	tree.evidence.Core.Verified = true
	return nil
}
