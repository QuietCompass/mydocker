//go:build linux && amd64

package security

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// systemCalls is the explicit test boundary for irreversible bootstrap actions
// and stopped-process observations. Ordinary tests use only a fake backend.
type systemCalls interface {
	IDs() (int, int)
	Prctl(int, uintptr, uintptr, uintptr, uintptr) (int, error)
	SetGroups([]int) error
	SetGID(uint32) error
	SetUID(uint32) error
	ClearCapabilities() error
	SetLimit(int, unix.Rlimit) error
	ReadLimit(int, int) (unix.Rlimit, error)
	ReadStatus(int) ([]byte, error)
	InstallFilter([]Instruction, uint32) (uintptr, error)
	ReadFilter(int, uintptr) ([]Instruction, error)
}

// Apply irreversibly restricts only a trusted bootstrap locked to its non-PID-1
// leader thread immediately before exec. Any error requires that bootstrap to
// exit; callers must never resume unrestricted execution or retry a partial Apply.
func Apply(policy Policy) error {
	return applyPolicy(policy, linuxSystemCalls{})
}

// applyPolicy sequences identity, capability, rlimit and seccomp changes with
// explicit readback and no fallback after any failed or partial mutation.
func applyPolicy(policy Policy, system systemCalls) error {
	return applyPolicyFilters(policy, system, nil)
}

// applyPolicyFilters retains the original single-filter actions when guard is
// nil. A validated storage guard must precede restricted-v1 because the original
// filter disallows subsequent seccomp installation; any partial failure is fatal.
func applyPolicyFilters(policy Policy, system systemCalls, guard *StorageGuardPolicy) error {
	return applyPolicyFinalFilter(policy, system, guard, policy.Seccomp)
}

// applyPolicyFinalFilter shares credential reduction without changing the original
// restricted-v1 contract. Its private callers separately validate any alternate
// fixed filter before invoking irreversible actions; it never accepts wire filters.
func applyPolicyFinalFilter(policy Policy, system systemCalls, guard *StorageGuardPolicy, final SeccompPolicy) error {
	if err := policy.ValidateFor(policy.spec()); err != nil {
		return err
	}
	pid, tid := system.IDs()
	if pid <= 1 || pid != tid {
		return errors.New("security Apply requires a locked non-PID-1 process leader")
	}
	initial, err := readProcessStatus(system, pid)
	if err != nil {
		return fmt.Errorf("bootstrap preflight status: %w", err)
	}
	if initial.seccomp != 0 || initial.filters != 0 {
		return errors.New("bootstrap must start without an inherited seccomp filter")
	}
	for _, limit := range policy.Rlimits {
		resource := limitResource(limit.Resource)
		// unix.Setrlimit deliberately uses Go's cache-aware syscall path. A raw
		// prlimit mutation could be undone by Go 1.22's final exec NOFILE reset.
		if err := system.SetLimit(resource, unix.Rlimit{Cur: limit.Soft, Max: limit.Hard}); err != nil {
			return fmt.Errorf("set %s rlimit: %w", limit.Resource, err)
		}
		actual, err := system.ReadLimit(0, resource)
		if err != nil || actual.Cur != limit.Soft || actual.Max != limit.Hard {
			return fmt.Errorf("read back %s rlimit: %w", limit.Resource, observationError(err))
		}
	}
	if err := setPrctl(system, unix.PR_SET_KEEPCAPS, 0, 0); err != nil {
		return fmt.Errorf("disable keepcaps: %w", err)
	}
	if err := setPrctl(system, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0); err != nil {
		return fmt.Errorf("clear ambient capabilities: %w", err)
	}
	// Enumerate the kernel's capability range, including values newer than
	// userspace CAP_LAST_CAP. EINVAL terminates only after a real capability.
	lastCapability := -1
	for capability := 0; capability < 1024; capability++ {
		value, readErr := system.Prctl(unix.PR_CAPBSET_READ, uintptr(capability), 0, 0, 0)
		if errors.Is(readErr, unix.EINVAL) && capability > 0 {
			lastCapability = capability - 1
			break
		}
		if readErr != nil || value != 0 && value != 1 {
			return fmt.Errorf("enumerate bounding capability %d: %w", capability, observationError(readErr))
		}
	}
	if lastCapability < 0 {
		return errors.New("kernel capability range could not be bounded")
	}
	for capability := 0; capability <= lastCapability; capability++ {
		if err := setPrctl(system, unix.PR_CAPBSET_DROP, uintptr(capability), 0); err != nil {
			return fmt.Errorf("drop bounding capability %d: %w", capability, err)
		}
		value, err := system.Prctl(unix.PR_CAPBSET_READ, uintptr(capability), 0, 0, 0)
		if err != nil || value != 0 {
			return fmt.Errorf("read back bounding capability %d: %w", capability, observationError(err))
		}
	}
	if err := system.SetGroups([]int{}); err != nil {
		return fmt.Errorf("clear supplementary groups: %w", err)
	}
	if err := system.SetGID(policy.GID); err != nil {
		return fmt.Errorf("set all group IDs: %w", err)
	}
	if err := system.SetUID(policy.UID); err != nil {
		return fmt.Errorf("set all user IDs: %w", err)
	}
	if err := system.ClearCapabilities(); err != nil {
		return fmt.Errorf("clear effective/permitted/inheritable capabilities: %w", err)
	}
	if err := setPrctl(system, unix.PR_SET_NO_NEW_PRIVS, 1, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	actual, err := readProcessStatus(system, pid)
	if err != nil {
		return fmt.Errorf("bootstrap restricted identity readback: %w", err)
	}
	if err := verifyIdentityStatus(actual, policy); err != nil {
		return err
	}
	if actual.seccomp != 0 || actual.filters != 0 {
		return errors.New("bootstrap seccomp changed before fixed filter installation")
	}
	if guard != nil {
		result, err := system.InstallFilter(guard.Seccomp.Instructions, guard.Seccomp.Flags)
		if err != nil || result != 0 {
			return fmt.Errorf("install storage seccomp guard with TSYNC (result %d): %w", result, observationError(err))
		}
		if err := verifyAppliedStorageFilterCount(pid, policy, 1, system); err != nil {
			return err
		}
	}
	result, err := system.InstallFilter(final.Instructions, final.Flags)
	if err != nil || result != 0 {
		return fmt.Errorf("install seccomp with TSYNC (result %d): %w", result, observationError(err))
	}
	mode, err := system.Prctl(unix.PR_GET_SECCOMP, 0, 0, 0, 0)
	if err != nil || mode != unix.SECCOMP_MODE_FILTER {
		return fmt.Errorf("read back installed seccomp mode: %w", observationError(err))
	}
	if guard != nil {
		return verifyAppliedStorageFilterCount(pid, policy, 2, system)
	}
	return nil
}

// VerifyProcess checks a tracee held at the final successful exec-stop. The
// caller must own its clone-time pidfd, strong identity, ptrace stop and wait
// lifecycle; a bare PID is never sufficient authority to call this function.
// The tracer must have CAP_SYS_ADMIN, no seccomp, and kernel filter-dump support.
func VerifyProcess(pid int, policy Policy) error {
	return verifyProcess(pid, policy, linuxSystemCalls{})
}

// verifyProcess independently compares actual IDs, all capability sets, NNP,
// fixed soft/hard limits, and the sole exact kernel BPF filter before Running.
func verifyProcess(pid int, policy Policy, system systemCalls) error {
	return verifyProcessFilters(pid, policy, []SeccompPolicy{policy.Seccomp}, system)
}

// verifyProcessFilters compares every expected program in kernel oldest-first
// order and proves the next index absent; exact filter count never replaces full
// instruction, identity, rlimit and stable final-exec-stop verification.
func verifyProcessFilters(pid int, policy Policy, filters []SeccompPolicy, system systemCalls) error {
	if err := policy.ValidateFor(policy.spec()); err != nil {
		return err
	}
	if pid <= 1 {
		return errors.New("security verification requires a non-PID-1 tracee")
	}
	actual, err := readProcessStatus(system, pid)
	if err != nil {
		return err
	}
	if err := verifyIdentityStatus(actual, policy); err != nil {
		return err
	}
	if actual.pid != pid || actual.tgid != pid || actual.state != "t" || actual.threads != 1 ||
		actual.seccomp != unix.SECCOMP_MODE_FILTER || actual.filters != uint64(len(filters)) {
		return fmt.Errorf("tracee is not a single-threaded exec-stop with exactly %d seccomp filters", len(filters))
	}
	for _, limit := range policy.Rlimits {
		current, err := system.ReadLimit(pid, limitResource(limit.Resource))
		if err != nil || current.Cur != limit.Soft || current.Max != limit.Hard {
			return fmt.Errorf("tracee %s limit mismatch: %w", limit.Resource, observationError(err))
		}
	}
	for index, filter := range filters {
		instructions, err := system.ReadFilter(pid, uintptr(index))
		if err != nil {
			return fmt.Errorf("read tracee seccomp instructions at index %d: %w", index, err)
		}
		if !reflect.DeepEqual(instructions, filter.Instructions) || instructionDigest(instructions) != filter.SHA256 {
			return fmt.Errorf("tracee seccomp instructions at index %d differ from the fixed policy", index)
		}
	}
	if _, err := system.ReadFilter(pid, uintptr(len(filters))); !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("prove no additional seccomp filter: %w", observationError(err))
	}
	after, err := readProcessStatus(system, pid)
	if err != nil || !reflect.DeepEqual(actual, after) {
		return fmt.Errorf("tracee status changed during policy verification: %w", observationError(err))
	}
	return nil
}

// processStatus retains only mandatory kernel facts needed by policy verification.
type processStatus struct {
	pid, tgid, threads int
	state              string
	uids, gids         [4]uint32
	groups             []uint32
	capabilities       CapabilitySets
	nnp, seccomp       uint64
	filters            uint64
}

// readProcessStatus parses mandatory fields strictly and refuses missing or
// duplicate facts, while allowing unrelated kernel status fields to evolve.
func readProcessStatus(system systemCalls, pid int) (processStatus, error) {
	data, err := system.ReadStatus(pid)
	if err != nil {
		return processStatus{}, fmt.Errorf("read process security status: %w", err)
	}
	return parseProcessStatus(data)
}

// parseProcessStatus never treats omitted groups, capabilities, or seccomp
// metadata as zero; UID/GID arrays include filesystem IDs as the fourth field.
func parseProcessStatus(data []byte) (processStatus, error) {
	fields := make(map[string][]string)
	required := map[string]bool{"Pid": true, "Tgid": true, "Threads": true, "State": true,
		"Uid": true, "Gid": true, "Groups": true, "CapInh": true, "CapPrm": true,
		"CapEff": true, "CapBnd": true, "CapAmb": true, "NoNewPrivs": true, "Seccomp": true, "Seccomp_filters": true}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found || !required[key] {
			continue
		}
		if _, duplicate := fields[key]; duplicate {
			return processStatus{}, fmt.Errorf("duplicate process status field %s", key)
		}
		fields[key] = strings.Fields(value)
	}
	for key := range required {
		if _, found := fields[key]; !found {
			return processStatus{}, fmt.Errorf("missing process status field %s", key)
		}
	}
	status := processStatus{groups: []uint32{}}
	for _, field := range []struct {
		name string
		out  *[4]uint32
	}{{"Uid", &status.uids}, {"Gid", &status.gids}} {
		if len(fields[field.name]) != 4 {
			return processStatus{}, fmt.Errorf("%s must contain all four identity values", field.name)
		}
		for index, text := range fields[field.name] {
			value, err := strconv.ParseUint(text, 10, 32)
			if err != nil {
				return processStatus{}, fmt.Errorf("invalid %s: %w", field.name, err)
			}
			field.out[index] = uint32(value)
		}
	}
	for _, text := range fields["Groups"] {
		value, err := strconv.ParseUint(text, 10, 32)
		if err != nil {
			return processStatus{}, fmt.Errorf("invalid group ID: %w", err)
		}
		status.groups = append(status.groups, uint32(value))
	}
	for _, field := range []struct {
		name string
		base int
		out  *uint64
	}{{"CapInh", 16, &status.capabilities.Inheritable}, {"CapPrm", 16, &status.capabilities.Permitted},
		{"CapEff", 16, &status.capabilities.Effective}, {"CapBnd", 16, &status.capabilities.Bounding},
		{"CapAmb", 16, &status.capabilities.Ambient}, {"NoNewPrivs", 10, &status.nnp},
		{"Seccomp", 10, &status.seccomp}, {"Seccomp_filters", 10, &status.filters}} {
		value, err := parseStatusScalar(fields[field.name], field.base)
		if err != nil {
			return processStatus{}, fmt.Errorf("invalid %s: %w", field.name, err)
		}
		*field.out = value
	}
	for _, field := range []struct {
		name string
		out  *int
	}{{"Pid", &status.pid}, {"Tgid", &status.tgid}, {"Threads", &status.threads}} {
		value, err := parseStatusScalar(fields[field.name], 10)
		if err != nil || value == 0 || value > 1<<31-1 {
			return processStatus{}, fmt.Errorf("invalid %s", field.name)
		}
		*field.out = int(value)
	}
	if len(fields["State"]) < 1 {
		return processStatus{}, errors.New("process state is missing")
	}
	status.state = fields["State"][0]
	return status, nil
}

// parseStatusScalar requires one unambiguous unsigned kernel status value.
func parseStatusScalar(fields []string, base int) (uint64, error) {
	if len(fields) != 1 {
		return 0, errors.New("expected exactly one scalar")
	}
	return strconv.ParseUint(fields[0], base, 64)
}

// verifyIdentityStatus requires all real/effective/saved/filesystem identities,
// no supplementary groups, all five capability sets empty, and NNP enabled.
func verifyIdentityStatus(actual processStatus, policy Policy) error {
	wantedUIDs := [4]uint32{policy.UID, policy.UID, policy.UID, policy.UID}
	wantedGIDs := [4]uint32{policy.GID, policy.GID, policy.GID, policy.GID}
	if actual.uids != wantedUIDs || actual.gids != wantedGIDs || len(actual.groups) != 0 ||
		actual.capabilities != policy.Capabilities || actual.nnp != 1 {
		return errors.New("process identity, groups, capabilities or no_new_privs differ from the policy")
	}
	return nil
}

// setPrctl refuses nonzero setter returns even when no errno was provided.
func setPrctl(system systemCalls, option int, arg2, arg3 uintptr) error {
	value, err := system.Prctl(option, arg2, arg3, 0, 0)
	if err != nil || value != 0 {
		return fmt.Errorf("prctl %d returned %d: %w", option, value, observationError(err))
	}
	return nil
}

// observationError preserves syscall errors and supplies an explicit mismatch otherwise.
func observationError(err error) error {
	if err != nil {
		return err
	}
	return errors.New("kernel readback did not match required state")
}

// limitResource translates only validated fixed-policy resource names.
func limitResource(name string) int {
	switch name {
	case "nofile":
		return unix.RLIMIT_NOFILE
	case "fsize":
		return unix.RLIMIT_FSIZE
	case "core":
		return unix.RLIMIT_CORE
	default:
		return -1
	}
}

// linuxSystemCalls connects the bootstrap/tracee seams to Linux without owning
// process creation, ptrace attachment, descriptor lifetime, waiting, or cleanup.
type linuxSystemCalls struct{}

// IDs returns caller process/thread identities without moving the goroutine.
func (linuxSystemCalls) IDs() (int, int) { return unix.Getpid(), unix.Gettid() }

// Prctl retains integer results needed for bounding and seccomp readback.
func (linuxSystemCalls) Prctl(option int, a, b, c, d uintptr) (int, error) {
	return unix.PrctlRetInt(option, a, b, c, d)
}

// SetGroups uses Go's coordinated credential syscall implementation.
func (linuxSystemCalls) SetGroups(groups []int) error { return unix.Setgroups(groups) }

// SetGID changes real/effective/saved GIDs; Linux also changes the filesystem GID.
func (linuxSystemCalls) SetGID(gid uint32) error {
	return unix.Setresgid(int(gid), int(gid), int(gid))
}

// SetUID changes real/effective/saved UIDs without preserving root capabilities.
func (linuxSystemCalls) SetUID(uid uint32) error {
	return unix.Setresuid(int(uid), int(uid), int(uid))
}

// ClearCapabilities writes both words of all three mutable Linux capability sets.
func (linuxSystemCalls) ClearCapabilities() error {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3, Pid: 0}
	data := [2]unix.CapUserData{}
	return unix.Capset(&header, &data[0])
}

// SetLimit uses the Go-aware entry point so final exec cannot restore cached NOFILE.
func (linuxSystemCalls) SetLimit(resource int, limit unix.Rlimit) error {
	return unix.Setrlimit(resource, &limit)
}

// ReadLimit never modifies the tracee and retains both soft and hard values.
func (linuxSystemCalls) ReadLimit(pid, resource int) (unix.Rlimit, error) {
	var limit unix.Rlimit
	err := unix.Prlimit(pid, resource, nil, &limit)
	return limit, err
}

// ReadStatus uses the caller's verified procfs/PID namespace view; process
// ownership and a pinned exec-stop are mandatory external preconditions.
func (linuxSystemCalls) ReadStatus(pid int) ([]byte, error) {
	return os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
}

// InstallFilter makes one TSYNC request and preserves its non-errno failure TID.
func (linuxSystemCalls) InstallFilter(instructions []Instruction, flags uint32) (uintptr, error) {
	filters := make([]unix.SockFilter, len(instructions))
	for index, instruction := range instructions {
		filters[index] = unix.SockFilter{Code: instruction.Code, Jt: instruction.Jt, Jf: instruction.Jf, K: instruction.K}
	}
	if len(filters) == 0 || len(filters) > 4096 {
		return 0, errors.New("invalid fixed seccomp program length")
	}
	program := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	result, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		uintptr(flags), uintptr(unsafe.Pointer(&program)))
	runtime.KeepAlive(filters)
	runtime.KeepAlive(program)
	if errno != 0 {
		return result, errno
	}
	return result, nil
}

// ReadFilter reads the stopped tracee's exact BPF bytecode; unsupported kernel,
// permission, length-change and missing-filter errors remain distinct failures.
func (linuxSystemCalls) ReadFilter(pid int, index uintptr) ([]Instruction, error) {
	length, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SECCOMP_GET_FILTER, uintptr(pid), index, 0, 0, 0)
	if errno != 0 {
		return nil, errno
	}
	if length == 0 || length > 4096 {
		return nil, errors.New("kernel returned invalid seccomp instruction count")
	}
	filters := make([]unix.SockFilter, int(length))
	observed, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SECCOMP_GET_FILTER, uintptr(pid), index,
		uintptr(unsafe.Pointer(&filters[0])), 0, 0)
	runtime.KeepAlive(filters)
	if errno != 0 {
		return nil, errno
	}
	if observed != length {
		return nil, errors.New("kernel seccomp instruction count changed during readback")
	}
	instructions := make([]Instruction, len(filters))
	for index, instruction := range filters {
		instructions[index] = Instruction{Code: instruction.Code, Jt: instruction.Jt, Jf: instruction.Jf, K: instruction.K}
	}
	return instructions, nil
}
