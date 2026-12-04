//go:build linux && amd64

package shim

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"io"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"mydocker/internal/domain"
)

// TestFinalExecDescriptorsRejectBootstrapLeaks models the kernel's frozen
// post-CLOEXEC view, before a Go runtime can open its own epoll or wake pipe.
func TestFinalExecDescriptorsRejectBootstrapLeaks(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(fstest.MapFS)
		valid  bool
	}{
		{name: "stdio only", valid: true},
		{name: "failure pipe leaked", mutate: func(view fstest.MapFS) { view["5"] = &fstest.MapFile{Mode: fs.ModeSymlink} }},
		{name: "executable leaked", mutate: func(view fstest.MapFS) { view["3"] = &fstest.MapFile{Mode: fs.ModeSymlink} }},
		{name: "missing stdin", mutate: func(view fstest.MapFS) { delete(view, "0") }},
		{name: "substituted descriptor", mutate: func(view fstest.MapFS) { delete(view, "2"); view["8"] = &fstest.MapFile{Mode: fs.ModeSymlink} }},
		{name: "unreadable inventory", mutate: func(view fstest.MapFS) {
			for name := range view {
				delete(view, name)
			}
			view["."] = &fstest.MapFile{Mode: 0}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			view := fstest.MapFS{"0": &fstest.MapFile{Mode: fs.ModeSymlink}, "1": &fstest.MapFile{Mode: fs.ModeSymlink}, "2": &fstest.MapFile{Mode: fs.ModeSymlink}}
			if test.mutate != nil {
				test.mutate(view)
			}
			if err := verifyWorkloadExecDescriptors(view); (err == nil) != test.valid {
				t.Fatalf("exec-stop descriptors: %v; valid=%v", err, test.valid)
			}
		})
	}
}

// TestBootstrapCgroupUsesSelfBeforeFreshProc models a PID1 wrapper whose
// inherited procfs still numbers host processes, and rejects numeric fallback
// when the current-process view is missing, malformed or belongs to another Attempt.
func TestBootstrapCgroupUsesSelfBeforeFreshProc(t *testing.T) {
	config := securityConfigFixture(t)
	want := "/owned/sandbox-" + bytesDigest([]byte(config.SandboxID)) + "/attempt-" + bytesDigest([]byte(config.AttemptID))
	for _, test := range []struct {
		name  string
		self  *fstest.MapFile
		valid bool
	}{
		{name: "inherited host PID1 differs", self: &fstest.MapFile{Data: []byte("0::" + want + "\n")}, valid: true},
		{name: "self unavailable"},
		{name: "self malformed", self: &fstest.MapFile{Data: []byte("not a hierarchy\n")}},
		{name: "self wrong owner", self: &fstest.MapFile{Data: []byte("0::/init.scope\n")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			proc := fstest.MapFS{"1/cgroup": &fstest.MapFile{Data: []byte("0::" + want + "\n")}}
			if test.self != nil {
				proc["self/cgroup"] = test.self
			}
			if test.valid {
				proc["1/cgroup"] = &fstest.MapFile{Data: []byte("0::/init.scope\n")}
			}
			actual, err := readCurrentWorkloadCgroup(proc)
			if err == nil {
				err = validateWorkloadCgroupScope(actual, config)
			}
			if (err == nil) != test.valid || test.valid && actual != want {
				t.Fatalf("current bootstrap cgroup = %q, %v; valid=%v", actual, err, test.valid)
			}
		})
	}
}

// workloadELFFixture constructs only the ELF metadata consumed by the static
// bootstrap admission check; it is never executable and is not run by tests.
func workloadELFFixture(interpreter bool) []byte {
	payload := make([]byte, 120)
	copy(payload, []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)})
	binary.LittleEndian.PutUint16(payload[16:], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(payload[18:], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(payload[20:], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(payload[32:], 64)
	binary.LittleEndian.PutUint16(payload[52:], 64)
	binary.LittleEndian.PutUint16(payload[54:], 56)
	binary.LittleEndian.PutUint16(payload[56:], 1)
	segment := elf.PT_LOAD
	if interpreter {
		segment = elf.PT_INTERP
	}
	binary.LittleEndian.PutUint32(payload[64:], uint32(segment))
	return payload
}

// TestRestrictedBootstrapRejectsImageInterpreter ensures the privileged helper
// cannot load an image-controlled ELF interpreter before credential reduction.
func TestRestrictedBootstrapRejectsImageInterpreter(t *testing.T) {
	if err := validateStaticWorkloadBootstrap(bytes.NewReader(workloadELFFixture(false))); err != nil {
		t.Fatalf("static native bootstrap rejected: %v", err)
	}
	if err := validateStaticWorkloadBootstrap(bytes.NewReader(workloadELFFixture(true))); err == nil {
		t.Fatal("dynamic bootstrap admitted an interpreter inside the image")
	}
	foreign := workloadELFFixture(false)
	binary.LittleEndian.PutUint16(foreign[18:], uint16(elf.EM_AARCH64))
	if err := validateStaticWorkloadBootstrap(bytes.NewReader(foreign)); err == nil {
		t.Fatal("foreign bootstrap architecture accepted")
	}
	if err := validateStaticWorkloadBootstrap(bytes.NewReader([]byte("#!/bin/sh\n"))); err == nil {
		t.Fatal("bootstrap script accepted")
	}
}

// TestRuntimeChildRunnerPreservesLegacyAndRejectsHostSecurity verifies factory
// selection without inspecting kernel security or spawning any process.
func TestRuntimeChildRunnerPreservesLegacyAndRejectsHostSecurity(t *testing.T) {
	config := securityConfigFixture(t)
	runner, closeRunner, err := NewRuntimeChildRunner(config)
	if err != nil || runner == nil || closeRunner == nil {
		t.Fatalf("legacy factory: %T, %v", runner, err)
	}
	if _, ok := runner.(OSChildRunner); !ok {
		t.Fatalf("legacy factory returned %T", runner)
	}
	if err := closeRunner(); err != nil {
		t.Fatal(err)
	}
	config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	config, err = BindRuntimeSecurity(config)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getpid() == 1 && os.Geteuid() == 0 {
		// Even a test process launched as PID1 must fail validation without
		// reaching retained-executable or process-creation code.
		config.SecurityPolicySHA256 = "invalid"
	}
	if _, _, err := NewRuntimeChildRunner(config); err == nil {
		t.Fatal("restricted factory accepted the ordinary test process")
	}
}

// TestRestrictedRunnerRejectsChangedProcessBeforeDescriptors proves a caller
// cannot replace the immutable launch payload or acquire a second start path.
func TestRestrictedRunnerRejectsChangedProcessBeforeDescriptors(t *testing.T) {
	config := securityConfigFixture(t)
	process := config.Process.Clone()
	process.Argv = append(process.Argv, "substitution")
	runner := &restrictedChildRunner{config: config}
	if _, err := runner.Start(process, io.Discard, io.Discard); err == nil {
		t.Fatal("changed process reached descriptor duplication")
	}
	runner.started = true
	if _, err := runner.Start(config.Process, io.Discard, io.Discard); err == nil {
		t.Fatal("second start reached descriptor duplication")
	}
}
