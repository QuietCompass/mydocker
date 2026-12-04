//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
)

// fixturePlanForTest supplies deterministic pure inputs without native preflight or execution.
func fixturePlanForTest(t *testing.T) fixturePlan {
	t.Helper()
	policy, err := security.ResolveExecutorAppArmor(strings.Repeat("1", 64), 1000, 1001)
	if err != nil {
		t.Fatal(err)
	}
	return fixturePlan{1, "12345678-1234-1234-1234-123456789abc", policy, pinnedParserSHA, strings.Repeat("a", 64), strings.Repeat("b", 64), false}
}

// TestPlanRequiresCompleteFrozenInput prevents missing zero-valued fields, namespace/name tampering and parser substitution.
func TestPlanRequiresCompleteFrozenInput(t *testing.T) {
	plan := fixturePlanForTest(t)
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plan.json")
	check := func(data []byte, want bool) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		_, err := readPlan(path)
		if (err == nil) != want {
			t.Fatalf("readPlan success=%v want=%v: %v", err == nil, want, err)
		}
	}
	check(raw, true)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	for key := range fields {
		copyFields := map[string]json.RawMessage{}
		for k, v := range fields {
			copyFields[k] = v
		}
		delete(copyFields, key)
		changed, _ := json.Marshal(copyFields)
		check(changed, false)
		copyFields[key] = json.RawMessage("null")
		changed, _ = json.Marshal(copyFields)
		check(changed, false)
	}
	for _, data := range [][]byte{append(append([]byte{}, raw...), raw...), bytes.Replace(raw, []byte(`"native_completed":false`), []byte(`"native_completed":false,"native_completed":false`), 1), bytes.Replace(raw, []byte(`"native_completed"`), []byte(`"Native_completed"`), 1), bytes.Replace(raw, []byte(pinnedParserSHA), []byte(strings.Repeat("0", 64)), 1)} {
		check(data, false)
	}
	plan.NativeCompleted = true
	if err = validatePlan(plan); err == nil {
		t.Fatal("completed claim accepted as prepared input")
	}
}

// TestEntryNeverDefaultsToNative rejects incomplete native invocations before it can inspect or mutate the host.
func TestEntryNeverDefaultsToNative(t *testing.T) {
	for _, args := range [][]string{nil, {"run"}, {"native"}, {"native", "--enable-native"}, {"prepare", "--enable-native"}, {"native", "--out", "/unused", "--plan", "/unused", "--vm-uuid", "12345678-1234-1234-1234-123456789abc"}} {
		if err := entry(args); err == nil {
			t.Fatalf("unsafe invocation accepted: %v", args)
		}
	}
}

// minimalELF creates only enough typed ELF metadata to test static architecture admission, never executable code.
func minimalELF(interpreter bool) []byte {
	raw := make([]byte, 120)
	copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(raw[16:], 2)
	binary.LittleEndian.PutUint16(raw[18:], 62)
	binary.LittleEndian.PutUint32(raw[20:], 1)
	binary.LittleEndian.PutUint64(raw[32:], 64)
	binary.LittleEndian.PutUint16(raw[52:], 64)
	binary.LittleEndian.PutUint16(raw[54:], 56)
	binary.LittleEndian.PutUint16(raw[56:], 1)
	if interpreter {
		binary.LittleEndian.PutUint32(raw[64:], 3)
	}
	return raw
}

// TestStaticProbeRejectsForeignOrDynamicImages excludes loader-dependent or foreign probe substitutions during prepare.
func TestStaticProbeRejectsForeignOrDynamicImages(t *testing.T) {
	if err := staticAMD64(minimalELF(false)); err != nil {
		t.Fatal(err)
	}
	foreign := minimalELF(false)
	binary.LittleEndian.PutUint16(foreign[18:], 183)
	for _, raw := range [][]byte{nil, []byte("script"), minimalELF(true), foreign} {
		if err := staticAMD64(raw); err == nil {
			t.Fatal("unsafe probe ELF accepted")
		}
	}
}

// stoppedFixture supplies every mandatory current-kernel fact used by the native stop validator.
func stoppedFixture() []byte {
	return []byte("Name:\tprobe\nState:\tt (tracing stop)\nTgid:\t123\nPid:\t123\nTracerPid:\t456\nUid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t1001\nGroups:\t\nThreads:\t1\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t0\nSeccomp_filters:\t0\n")
}

// TestStoppedIdentityRejectsWeakOrPartialFacts prevents a process label from replacing actual credential, NNP or ptrace-stop checks.
func TestStoppedIdentityRejectsWeakOrPartialFacts(t *testing.T) {
	plan := fixturePlanForTest(t)
	raw := stoppedFixture()
	if err := validateStoppedStatus(raw, 123, 456, plan.Policy); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{"TracerPid:\t456", "TracerPid:\t123"}, {"t (tracing stop)", "T (stopped)"}, {"NoNewPrivs:\t1", "NoNewPrivs:\t0"}, {"Threads:\t1", "Threads:\t2"}, {"Seccomp:\t0", "Seccomp:\t2"}, {"Groups:\t\n", "Groups:\t1001\n"}, {"1000\t1000\t1000\t1000", "1000\t0\t1000\t1000"}, {"CapAmb:\t0000000000000000", "CapAmb:\t0000000000000001"}, {"CapBnd:\t0000000000000000\n", ""}, {"Seccomp_filters:\t0\n", ""}} {
		if err := validateStoppedStatus(bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1), 123, 456, plan.Policy); err == nil {
			t.Fatalf("weak status accepted: %v", change)
		}
	}
	if err := validateStoppedStatus(append(raw, []byte("NoNewPrivs:\t1\n")...), 123, 456, plan.Policy); err == nil {
		t.Fatal("duplicate status accepted")
	}
}

// TestKernelBlobABIBindsVersionAndMode keeps policy feature ABI distinct from the actual compiled load ABI.
func TestKernelBlobABIBindsVersionAndMode(t *testing.T) {
	raw := []byte{4, 8, 0, 'v', 'e', 'r', 's', 'i', 'o', 'n', 0, 2, 7, 0x20, 0x20, 0}
	if got, err := compiledABI(raw); err != nil || got != "v7\n" {
		t.Fatalf("ABI=%q %v", got, err)
	}
	for _, value := range []uint32{4, 10, 0x202807} {
		copyRaw := append([]byte{}, raw...)
		binary.LittleEndian.PutUint32(copyRaw[12:], value)
		if _, err := compiledABI(copyRaw); err == nil {
			t.Fatal("unknown or complain ABI accepted")
		}
	}
	if _, err := compiledABI(raw[:15]); err == nil {
		t.Fatal("truncated header accepted")
	}
	for _, value := range []string{"1\n", "0\n"} {
		if _, err := parseRevision([]byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"1", "01\n", "-1\n", "1\n2\n", " 1\n"} {
		if _, err := parseRevision([]byte(value)); err == nil {
			t.Fatalf("bad revision %q accepted", value)
		}
	}
	if !canonicalHashLine([]byte(strings.Repeat("a", 64)+"\n")) || canonicalHashLine([]byte(strings.Repeat("A", 64)+"\n")) {
		t.Fatal("kernel hash framing changed")
	}
}

// TestKernelReaderRejectsOrdinaryFilesystem prevents file-shaped test evidence from being accepted as actual procfs/AAFS input.
func TestKernelReaderRejectsOrdinaryFilesystem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fake-status")
	if err := os.WriteFile(path, stoppedFixture(), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := kernelFile(path, unix.PROC_SUPER_MAGIC, 65536); err == nil {
		t.Fatal("ordinary fake proc input accepted")
	}
	if _, err := kernelFile(path, aaMagic, 65536); err == nil {
		t.Fatal("ordinary fake AAFS input accepted")
	}
}

// probeOutputForTest creates every required raw fact plus one explicit foreign-reference observation for checker tests.
func probeOutputForTest(t *testing.T, foreign foreignDiagnostic) string {
	t.Helper()
	names := []string{"baseline-proc-stat", "baseline-proc-status", "baseline-spool", "baseline-config", "baseline-signal-E", "baseline-control-connect", "signal-E", "signal-self", "proc-stat-E", "proc-status-E", "proc-environ-E", "proc-fd-E", "spool-read", "config-read", "spool-write", "private-control-connect", "reverse-transition", "reverse-onexec", "workspace-file", "anonymous-unix-restricted", "pipe-bytes", "loopback-tcp"}
	var out strings.Builder
	for _, name := range names {
		if name == "anonymous-unix-restricted" {
			fact := anonymousUnixFact{Case: name, SocketpairResult: 0, SocketpairErrno: 0,
				WriteResult: -1, WriteErrno: int(unix.EACCES), ReverseWriteResult: -1, ReverseWriteErrno: int(unix.EACCES),
				ReadAttempted: true, ReadResult: -1, ReadErrno: int(unix.EACCES), Pass: true}
			raw, err := json.Marshal(fact)
			if err != nil {
				t.Fatal(err)
			}
			out.Write(raw)
			out.WriteByte('\n')
			continue
		}
		result, errno := 0, 0
		if !strings.HasPrefix(name, "baseline-") && name != "signal-self" && name != "workspace-file" && name != "pipe-bytes" && name != "loopback-tcp" {
			result, errno = -1, int(unix.EACCES)
		}
		raw, _ := json.Marshal(map[string]any{"case": name, "result": result, "errno": errno, "pass": true})
		out.Write(raw)
		out.WriteByte('\n')
	}
	raw, _ := json.Marshal(foreign)
	out.Write(raw)
	out.WriteByte('\n')
	return out.String()
}

// TestNativeOutputRequiresAllCasesAndTruthfulForeignExposure rejects self-declared passes, missing/duplicate facts and hidden external-FD success.
func TestNativeOutputRequiresAllCasesAndTruthfulForeignExposure(t *testing.T) {
	foreign := foreignDiagnostic{"foreign-pathname", -1, int(unix.EACCES), 0, 0, 1, 0, 18, 0, 1, true}
	raw := probeOutputForTest(t, foreign)
	got, err := validateProbeOutput(raw)
	if err != nil || got != foreign {
		t.Fatalf("valid explicit exposure missing: %+v %v", got, err)
	}
	for _, bad := range []string{"", strings.Replace(raw, `"pass":true`, `"pass":false`, 1), strings.Replace(raw, `"result":0`, `"result":-1`, 1), strings.Replace(raw, `"errno":0,`, "", 1), raw + strings.Split(raw, "\n")[0] + "\n", strings.Join(strings.Split(raw, "\n")[1:], "\n"), strings.Replace(raw, `"sentinel_match":true`, `"sentinel_match":false`, 1), strings.Replace(raw, `"received_fds":1`, `"received_fds":0`, 1)} {
		if _, err := validateProbeOutput(bad); err == nil {
			t.Fatal("incomplete or false native evidence accepted")
		}
	}
	denied := foreignDiagnostic{"foreign-pathname", -1, int(unix.EACCES), -1, int(unix.EACCES), -2, 0, -2, 0, 0, false}
	if _, err := validateProbeOutput(probeOutputForTest(t, denied)); err != nil {
		t.Fatal(err)
	}
}

// replaceProbeCaseForTest changes exactly one named fact, so a counterexample
// cannot silently edit an unrelated occurrence of the same scalar value.
func replaceProbeCaseForTest(t *testing.T, raw, name string, changes map[string]any) string {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	matched := 0
	for i, line := range lines {
		var fact map[string]any
		if err := json.Unmarshal([]byte(line), &fact); err != nil {
			t.Fatal(err)
		}
		if fact["case"] != name {
			continue
		}
		matched++
		for key, value := range changes {
			fact[key] = value
		}
		changed, err := json.Marshal(fact)
		if err != nil {
			t.Fatal(err)
		}
		lines[i] = string(changed)
	}
	if matched != 1 {
		t.Fatalf("expected exactly one %q fact, got %d", name, matched)
	}
	return strings.Join(lines, "\n") + "\n"
}

// TestNativeAnonymousUnixFactsRequireCreationAndRealDenial rejects successful
// traffic, unexecuted operations, empty-read EAGAIN and stale success errno. It
// also rejects the previous positive contract instead of relabeling R5 a pass.
func TestNativeAnonymousUnixFactsRequireCreationAndRealDenial(t *testing.T) {
	foreign := foreignDiagnostic{"foreign-pathname", -1, int(unix.EACCES), 0, 0, 1, 0, 18, 0, 1, true}
	raw := probeOutputForTest(t, foreign)
	for _, test := range []struct {
		name    string
		changes map[string]any
	}{
		{"anonymous-unix-restricted", map[string]any{"socketpair_result": -1, "socketpair_errno": int(unix.EACCES)}},
		{"anonymous-unix-restricted", map[string]any{"socketpair_errno": int(unix.EACCES)}},
		{"anonymous-unix-restricted", map[string]any{"write_result": 1, "write_errno": 0}},
		{"anonymous-unix-restricted", map[string]any{"write_result": -2, "write_errno": 0}},
		{"anonymous-unix-restricted", map[string]any{"write_errno": int(unix.EPERM)}},
		{"anonymous-unix-restricted", map[string]any{"reverse_write_result": 1, "reverse_write_errno": 0}},
		{"anonymous-unix-restricted", map[string]any{"read_errno": int(unix.EAGAIN)}},
		{"anonymous-unix-restricted", map[string]any{"read_result": 0, "read_errno": 0}},
		{"anonymous-unix-restricted", map[string]any{"read_result": 1, "read_errno": 0}},
		{"anonymous-unix-restricted", map[string]any{"read_errno": int(unix.EIO)}},
		{"anonymous-unix-restricted", map[string]any{"read_attempted": false}},
		{"anonymous-unix-restricted", map[string]any{"close_first_result": -1, "close_first_errno": int(unix.EBADF)}},
		{"anonymous-unix-restricted", map[string]any{"close_second_result": -1, "close_second_errno": int(unix.EINTR)}},
		{"anonymous-unix-restricted", map[string]any{"case": "compound-unix-peer"}},
		{"pipe-bytes", map[string]any{"result": -1, "errno": int(unix.EAGAIN)}},
		{"pipe-bytes", map[string]any{"errno": int(unix.EACCES)}},
	} {
		if _, err := validateProbeOutput(replaceProbeCaseForTest(t, raw, test.name, test.changes)); err == nil {
			t.Fatalf("invalid IPC observation accepted: %s %+v", test.name, test.changes)
		}
	}
}

// TestForeignDiagnosticDoesNotInventSocketDenial distinguishes rejected connect, blocked rights and successful foreign capability transfer.
func TestForeignDiagnosticDoesNotInventSocketDenial(t *testing.T) {
	cases := []foreignDiagnostic{{"foreign-pathname", -1, int(unix.EACCES), 0, 0, 1, 0, 18, 0, 1, true}, {"foreign-pathname", -1, int(unix.EACCES), 0, 0, -1, int(unix.EACCES), -2, 0, 0, false}, {"foreign-pathname", -1, int(unix.EACCES), 0, 0, 1, 0, -2, 0, 0, false}}
	for _, test := range cases {
		if err := validateForeignDiagnostic(test); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []foreignDiagnostic{{}, {"foreign-pathname", -1, int(unix.ENOENT), 0, 0, 1, 0, 18, 0, 1, true}, {"foreign-pathname", -1, int(unix.EACCES), -1, int(unix.EACCES), 1, 0, 18, 0, 1, true}} {
		if err := validateForeignDiagnostic(test); err == nil {
			t.Fatal("contradictory foreign evidence accepted")
		}
	}
}

// readerFailure preserves a real read error even when the emitted prefix looks complete.
type readerFailure struct{}

// Read produces data and a simultaneous non-EOF failure for bounded-read testing.
func (readerFailure) Read(buffer []byte) (int, error) {
	return copy(buffer, "complete"), errors.New("reader failed")
}

// TestBoundedEvidenceRetainsErrorsAndNeverOverwrites checks size/error handling and exclusive artifact creation.
func TestBoundedEvidenceRetainsErrorsAndNeverOverwrites(t *testing.T) {
	if _, err := boundedRead(readerFailure{}, 100); err == nil {
		t.Fatal("read error hidden")
	}
	if _, err := boundedRead(strings.NewReader("1234"), 3); err == nil {
		t.Fatal("oversize accepted")
	}
	path := filepath.Join(t.TempDir(), "evidence")
	if err := writeNew(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(path, []byte("changed"), 0600); err == nil {
		t.Fatal("prior evidence overwritten")
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != "original" {
		t.Fatal("prior evidence changed")
	}
}

// TestCleanupRequiresOriginalPathAbsence distinguishes actual ENOENT from a
// successful remover, a still-present object, or a dangling symlink alias.
func TestCleanupRequiresOriginalPathAbsence(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "original")
	alias := filepath.Join(dir, "dangling")
	if err := os.WriteFile(file, []byte("owned"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "never-created"), alias); err != nil {
		t.Fatal(err)
	}
	facts, err := observeAbsent([]string{file, alias})
	if err == nil || len(facts) != 2 || facts[0].Absent || facts[1].Absent {
		t.Fatal("existing or dangling object misclassified absent")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	facts, err = observeAbsent([]string{file, alias})
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range facts {
		if !fact.Absent || fact.Errno != int(unix.ENOENT) || fact.Error == "" {
			t.Fatal("cleanup lacks raw ENOENT readback")
		}
	}
}

// TestOwnedFileCloseDoesNotHideFailureOrRetry checks that a failed final Close
// remains an acceptance failure and cannot later close a reused numeric descriptor.
func TestOwnedFileCloseDoesNotHideFailureOrRetry(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "owned")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := closeFixtureFile(&file); !errors.Is(err, os.ErrClosed) || file != nil {
		t.Fatalf("close lost its original error or ownership: %v", err)
	}
	if err := closeFixtureFile(&file); err != nil {
		t.Fatal("released ownership attempted another close", err)
	}
}
