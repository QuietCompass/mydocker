//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/logstore"
	"mydocker/internal/operation"
	"mydocker/internal/outputquota"
	"mydocker/internal/ownership"
	"mydocker/internal/shim"
	"mydocker/internal/strictjson"
)

// rootfulM5WallTimeWireFixture constructs real config6/anchor/terminal3 encodings from explicitly synthetic child and clock facts, without any process, clock or namespace operation.
func rootfulM5WallTimeWireFixture(t *testing.T, mode string) (shim.RuntimeConfig, shim.WallTimeAnchorRecord, shim.TerminalRecord, v1.Outcome) {
	t.Helper()
	owner, err := ownership.NewOwnerKey(operation.OperationID("op-m5t-"+mode+"-create-container"), operation.Target{Kind: operation.TargetContainer, ID: "container-m5t-" + mode}, 1)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	config := shim.RuntimeConfig{SchemaVersion: 1, Mode: shim.ModeInit, Owner: owner, SandboxID: domain.SandboxID("sandbox-m5t-" + mode), ContainerID: domain.ContainerID("container-m5t-" + mode), AttemptID: domain.AttemptID("attempt-m5t-" + mode), ControlSocket: filepath.Join(dir, "control.sock"), TerminalPath: filepath.Join(dir, "terminal.json"), LogPath: filepath.Join(dir, "workload.log"), Process: domain.ProcessSpec{Argv: []string{rootfulM5WallTimeProbePath, "main", mode, "/synthetic-fixture", strings.Repeat("a", 64)}, WorkingDirectory: "/", Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}}
	config, err = shim.BindRuntimeSecurity(config)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "q" {
		n := outputquota.MinSpoolBytes
		config, err = shim.BindRuntimeOutputQuota(config, &n)
		if err != nil {
			t.Fatal(err)
		}
	}
	n := rootfulM5WallTimeLimit
	config, err = shim.BindRuntimeWallTime(config, &n)
	if err != nil {
		t.Fatal(err)
	}
	config.WrapperEvidence, err = shim.RuntimeConfigEvidence(config)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var decodedConfig shim.RuntimeConfig
	if err := strictjson.Decode(raw, &decodedConfig); err != nil || !reflect.DeepEqual(config, decodedConfig) {
		t.Fatal("real config6 wire", err)
	}
	if err := decodedConfig.Validate(); err != nil {
		t.Fatal(err)
	}
	binding, err := shim.RuntimeWallTimeAnchorBinding(config, shim.WallTimeClockIdentity{BootID: "11111111-2222-3333-4444-555555555555", TimeNamespaceDevice: 4, TimeNamespaceInode: 4026531834})
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := shim.NewWallTimeAnchorRecord(*binding, 1000000000)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(anchor)
	if err != nil {
		t.Fatal(err)
	}
	decodedAnchor, err := shim.DecodeWallTimeAnchor(raw)
	if err != nil || decodedAnchor != anchor {
		t.Fatal("actual anchor wire", err)
	}
	end := anchor.DeadlineBoottimeNS
	exit := shim.ChildExitEvidence{Identity: shim.ChildIdentity{Handle: "synthetic-child", EvidenceSHA256: strings.Repeat("b", 64)}, Signal: "SIGKILL", OOM: domain.EvidenceUnknown, StartedAt: time.Unix(30, 0).UTC(), FinishedAt: time.Unix(31, 0).UTC(), RunningDuration: time.Second}
	if mode == "n" {
		code := int32(23)
		exit.ExitCode = &code
		exit.Signal = ""
		end = anchor.StartBoottimeNS + 1000000000
	}
	proof := shim.WallTimeEvidence{SchemaVersion: 1, Binding: *binding, Anchor: &anchor, EndBoottimeNS: &end, ChildrenReaped: true, Expired: mode != "n"}
	terminal, err := shim.NewWallTimeTerminalRecord(config.InitSpec(), shim.TerminalChildExit, exit.DomainOutcome(), &exit, "", exit.FinishedAt, proof)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(terminal)
	if err != nil {
		t.Fatal(err)
	}
	var decodedTerminal shim.TerminalRecord
	if err := strictjson.Decode(raw, &decodedTerminal); err != nil || !reflect.DeepEqual(terminal, decodedTerminal) {
		t.Fatal("actual terminal3 wire", err)
	}
	duration := int64(*terminal.Outcome.RunningDuration)
	outcome := v1.Outcome{Presence: string(terminal.Outcome.Presence), ExitCode: terminal.Outcome.ExitCode, Signal: terminal.Outcome.Signal, OOM: "false", StartedAt: terminal.Outcome.StartedAt, FinishedAt: terminal.Outcome.FinishedAt, RunningDurationNanoseconds: &duration, WallTime: &v1.WallTimeResult{SchemaVersion: 1, LimitMilliseconds: n, State: terminal.Outcome.WallTime.State}}
	return config, anchor, terminal, outcome
}

// TestRootfulM5WallTimeWireFixtures checks actual production codecs and terminal3-bound log seals with synthetic facts only; it never runs the rootful acceptance body or probe.
func TestRootfulM5WallTimeWireFixtures(t *testing.T) {
	for _, mode := range []string{"n", "d", "q"} {
		t.Run(mode, func(t *testing.T) {
			config, anchor, terminal, outcome := rootfulM5WallTimeWireFixture(t, mode)
			if err := validateRootfulM5WallTimeFinal(config, anchor, terminal, outcome, mode); err != nil {
				t.Fatal(err)
			}
			for _, change := range []func(*v1.Outcome){
				func(v *v1.Outcome) { v.WallTime = nil },
				func(v *v1.Outcome) { v.WallTime.LimitMilliseconds++ },
				func(v *v1.Outcome) { v.WallTime.State = "unknown" },
				func(v *v1.Outcome) { v.OOM = "unknown" },
				func(v *v1.Outcome) { v.Presence = "pending" },
				func(v *v1.Outcome) { v.Signal = "SIGTERM" },
				func(v *v1.Outcome) { v.RunningDurationNanoseconds = nil },
			} {
				raw, _ := json.Marshal(outcome)
				var bad v1.Outcome
				if err := json.Unmarshal(raw, &bad); err != nil {
					t.Fatal(err)
				}
				change(&bad)
				if validateRootfulM5WallTimeFinal(config, anchor, terminal, bad, mode) == nil {
					t.Fatal("accepted substituted public final")
				}
			}
			changed := anchor
			changed.StartBoottimeNS++
			if validateRootfulM5WallTimeFinal(config, changed, terminal, outcome, mode) == nil {
				t.Fatal("accepted reset anchor")
			}
			if validateRootfulM5WallTimeFinal(config, anchor, terminal, outcome, "unknown") == nil {
				t.Fatal("accepted unknown scene")
			}
			// A valid terminal with unknown timing still preserves the actual child exit; this suite must not present it as successful enforcement.
			proof := terminal.WallTime.Clone()
			proof.Failure = "timer"
			unknown, err := shim.NewWallTimeTerminalRecord(config.InitSpec(), shim.TerminalChildExit, terminal.ChildExit.DomainOutcome(), terminal.ChildExit, "", terminal.RecordedAt, proof)
			if err != nil {
				t.Fatal(err)
			}
			if validateRootfulM5WallTimeFinal(config, anchor, unknown, outcome, mode) == nil {
				t.Fatal("accepted supervision failure")
			}
			identity := logstore.Identity{ContainerID: config.ContainerID, AttemptID: config.AttemptID}
			request := logstore.SealRequest{Owner: config.Owner, Identity: identity, WrapperEvidenceSHA256: config.WrapperEvidence, TerminalSHA256: terminal.ChecksumSHA256}
			var options []logstore.Option
			quota, err := shim.RuntimeOutputQuotaBinding(config)
			if err != nil {
				t.Fatal(err)
			}
			if quota != nil {
				options = append(options, logstore.WithOutputQuota(*quota))
			}
			writer, err := logstore.Open(config.LogPath, identity, options...)
			if err != nil {
				t.Fatal(err)
			}
			for _, stream := range []logstore.Stream{logstore.StreamStdout, logstore.StreamStderr} {
				if quota != nil {
					if _, err = writer.Consume(stream, bytes.Repeat([]byte{0, 255, 7}, 50000)); err != nil {
						t.Fatal(err)
					}
				} else {
					if _, err = writer.Append(stream, []byte{0, 255, 7}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if quota != nil {
				_, err = writer.FinalizeOutput(request)
			} else {
				_, err = writer.Seal(request)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(config.LogPath)
			if err != nil {
				t.Fatal(err)
			}
			var final any
			if quota != nil {
				decoded, err := decodeRootfulM5QuotaRaw(raw, *quota, &request)
				if err != nil {
					t.Fatal(err)
				}
				if decoded.Final == nil || decoded.Final.State != "truncated" || !decoded.Final.DroppedCountsExact || decoded.Final.StdoutDroppedBytes+decoded.Inventory.StdoutBytes != 150000 || decoded.Final.StderrDroppedBytes+decoded.Inventory.StderrBytes != 150000 {
					t.Fatal("actual terminal3 quota footer differs")
				}
				final = decoded
			} else {
				reader, err := logstore.OpenReader(config.LogPath, identity)
				if err != nil {
					t.Fatal(err)
				}
				completion, err := reader.Completion(context.Background(), request)
				if err != nil || completion == nil {
					t.Fatal("actual terminal3 legacy footer", err)
				}
				final = completion
			}
			witness, _ := json.Marshal(map[string]any{"scope": "synthetic-no-kernel-codec-fixture", "mode": mode, "config": config, "anchor": anchor, "terminal": terminal, "public_outcome": outcome, "spool": raw, "decoded": final})
			t.Logf("M5_WALL_TIME_WIRE %s", witness)
		})
	}
}

// TestRootfulM5WallTimeTimerReadbackFixtures validates the actual Linux fdinfo spelling and clock bracket, rejecting substituted clocks, periods, flags, deadlines and overflow without a syscall.
func TestRootfulM5WallTimeTimerReadbackFixtures(t *testing.T) {
	raw := "pos:\t0\nflags:\t02004002\nmnt_id:\t16\nino:\t1066\nclockid: 7\nticks: 0\nsettime flags: 01\nit_value: (43, 5)\nit_interval: (0, 0)\n"
	before, after, deadline := int64(2000000000), int64(2000000100), int64(45000000050)
	if err := validateRootfulM5WallTimeTimerInfo(raw, before, after, deadline); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{"clockid: 7", "clockid: 1"}, {"settime flags: 01", "settime flags: 00"}, {"02004002", "00004002"}, {"02004002", "02000002"}, {"ticks: 0", "ticks: 1"}, {"it_interval: (0, 0)", "it_interval: (1, 0)"}, {"it_value: (43, 5)", "it_value: (0, 0)"}, {"it_value: (43, 5)", "it_value: (43, 1000000000)"}, {"it_value: (43, 5)", "it_value: (9223372036, 999999999)"}} {
		if validateRootfulM5WallTimeTimerInfo(strings.ReplaceAll(raw, change[0], change[1]), before, after, deadline) == nil {
			t.Fatalf("accepted malformed readback %v", change)
		}
	}
	for _, times := range [][3]int64{{after, before, deadline}, {before, after, deadline + 1000000}, {before, after, deadline - 1000000}, {-1, after, deadline}} {
		if validateRootfulM5WallTimeTimerInfo(raw, times[0], times[1], times[2]) == nil {
			t.Fatal("accepted wrong same-domain bracket")
		}
	}
	if validateRootfulM5WallTimeTimerInfo(raw+"clockid: 7\n", before, after, deadline) == nil {
		t.Fatal("accepted duplicate kernel field")
	}
}

// TestRootfulM5WallTimeProbeFactFixtures checks probe facts and real ordinary-file executable ownership with injected process facts; it executes no probe, procfs experiment or privileged syscall.
func TestRootfulM5WallTimeProbeFactFixtures(t *testing.T) {
	t.Run("executable_identity", testRootfulM5WallTimeExecutableIdentity)
	for _, mode := range []string{"n", "d", "q"} {
		roles := []string{"main"}
		if mode != "n" {
			roles = append(roles, "background", "adopted")
		}
		for _, role := range roles {
			n, m, ppid := 0, 0, 1
			if role == "main" {
				n, m = 8193, 4097
				if mode == "q" {
					n, m = 8<<20, 8<<20
				}
			}
			if role == "background" {
				ppid = 2
			}
			raw, err := json.Marshal(map[string]any{"schema_version": 1, "role": role, "mode": mode, "nonce": "fixed-nonce", "uid": 65532, "euid": 65532, "gid": 65532, "egid": 65532, "groups": []int{}, "pid": 3, "ppid": ppid, "stdout_written": n, "stderr_written": m, "status": "NoNewPrivs:\t1\nSeccomp:\t2\nCapEff:\t0000000000000000\n"})
			if err != nil {
				t.Fatal(err)
			}
			var facts rootfulM5WallTimeFacts
			if err := strictjson.Decode(raw, &facts); err != nil {
				t.Fatal(err)
			}
			if err := validateRootfulM5WallTimeFacts(facts, role, mode, "fixed-nonce"); err != nil {
				t.Fatal(err)
			}
			for _, change := range []func(*rootfulM5WallTimeFacts){func(f *rootfulM5WallTimeFacts) { f.Nonce = "other" }, func(f *rootfulM5WallTimeFacts) { f.EUID = 0 }, func(f *rootfulM5WallTimeFacts) { f.Groups = nil }, func(f *rootfulM5WallTimeFacts) { f.StdoutWritten++ }, func(f *rootfulM5WallTimeFacts) { f.Status = "" }} {
				bad := facts
				change(&bad)
				if validateRootfulM5WallTimeFacts(bad, role, mode, "fixed-nonce") == nil {
					t.Fatal("accepted bad probe facts")
				}
			}
			if role == "adopted" {
				bad := facts
				bad.PPID = 2
				if validateRootfulM5WallTimeFacts(bad, role, mode, "fixed-nonce") == nil {
					t.Fatal("accepted non-adopted grandchild")
				}
			}
			t.Logf("PROBE_FACT %s", fmt.Sprint(string(raw)))
		}
	}
}

// rootfulM5WallTimeProcessFixture injects only the proc/pidfd operations exercised by the real identity guard; its embedded nil interface makes any unexpected host operation fail.
type rootfulM5WallTimeProcessFixture struct {
	isolation.Ops
	link       string
	cgroup     string
	start      uint64
	opened     int
	closed     int
	closeError error
}

// ReadFile returns explicit synthetic proc records without accessing the host's procfs.
func (f *rootfulM5WallTimeProcessFixture) ReadFile(path string) ([]byte, error) {
	switch path {
	case "/proc/sys/kernel/random/boot_id":
		return []byte("11111111-2222-3333-4444-555555555555\n"), nil
	case "/proc/123/stat":
		fields := strings.Fields("S " + strings.Repeat("0 ", 18) + strconv.FormatUint(f.start, 10))
		return []byte("123 (synthetic-probe) " + strings.Join(fields, " ")), nil
	case "/proc/123/cgroup":
		return []byte("0::" + f.cgroup + "\n"), nil
	case "/proc/self/fdinfo/91":
		return []byte("Pid:\t123\n"), nil
	default:
		return nil, fmt.Errorf("unexpected synthetic proc read: %s", path)
	}
}

// Readlink returns only the synthetic executable spelling independently of the ordinary backing file's host path.
func (f *rootfulM5WallTimeProcessFixture) Readlink(path string) (string, error) {
	if path != "/proc/123/exe" {
		return "", fmt.Errorf("unexpected synthetic proc link: %s", path)
	}
	return f.link, nil
}

// PidfdOpen records an injected descriptor acquisition and rejects an unexpected PID without any syscall.
func (f *rootfulM5WallTimeProcessFixture) PidfdOpen(pid int) (int, error) {
	if pid != 123 {
		return -1, errors.New("unexpected synthetic PID")
	}
	f.opened++
	return 91, nil
}

// PidfdSendSignal accepts only identity liveness checks and prevents a fixture from signaling anything.
func (f *rootfulM5WallTimeProcessFixture) PidfdSendSignal(fd int, signal int) error {
	if fd != 91 || signal != 0 {
		return errors.New("unexpected synthetic pidfd signal")
	}
	return nil
}

// Close records exact injected descriptor release, optionally returning a deterministic close failure.
func (f *rootfulM5WallTimeProcessFixture) Close(fd int) error {
	if fd != 91 {
		return errors.New("unexpected synthetic close")
	}
	f.closed++
	return f.closeError
}

// newRootfulM5WallTimeExecutableFixture holds a real temporary inode while mapping a synthetic proc magic link onto ordinary file reads; it never touches procfs or launches a process.
func newRootfulM5WallTimeExecutableFixture(t *testing.T) (rootfulM5WallTimeInstalledExecutable, *rootfulM5WallTimeProcessFixture, rootfulM5WallTimeExecutableOps) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "installed-probe")
	if err := os.WriteFile(path, []byte("ordinary synthetic executable bytes\x00\xff"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	stat, digest, err := readRootfulM5WallTimeExecutableFile(file)
	if err != nil {
		t.Fatal(err)
	}
	installed := rootfulM5WallTimeInstalledExecutable{Path: path, Stat: stat, SHA256: digest}
	process := &rootfulM5WallTimeProcessFixture{link: rootfulM5WallTimeProbePath, cgroup: "/synthetic-attempt", start: 321}
	ops := rootfulM5WallTimeExecutableOps{readlink: process.Readlink, open: func(name string) (*os.File, error) {
		if name != "/proc/123/exe" {
			return nil, errors.New("unexpected synthetic executable open")
		}
		return os.Open(path)
	}}
	return installed, process, ops
}

// testRootfulM5WallTimeExecutableIdentity drives the production CaptureProcessHandle guard and ordinary file reads through accepted namespace spelling and adversarial inode/content/link/identity changes.
func testRootfulM5WallTimeExecutableIdentity(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		t.Run(fmt.Sprintf("installation_readonly_replacement_%t", replacement), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "original-installation")
			writer, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0755)
			if err != nil {
				t.Fatal(err)
			}
			writerOpen := true
			t.Cleanup(func() {
				if writerOpen {
					if err := writer.Close(); err != nil {
						t.Error(err)
					}
				}
			})
			raw := []byte("original installation bytes")
			_, writeErr := writer.Write(raw)
			if err := errors.Join(writeErr, writer.Chmod(0755), writer.Sync()); err != nil {
				t.Fatal(err)
			}
			if replacement {
				if err := os.Rename(path, path+".held-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0755); err != nil {
					t.Fatal(err)
				}
			}
			retained, proof, err := retainRootfulM5WallTimeInstalledProbe(writer, path)
			if replacement {
				if retained != nil {
					_ = retained.Close()
				}
				if err == nil || retained != nil || proof != (rootfulM5WallTimeInstalledExecutable{}) {
					t.Fatal("same-byte replacement became the original installation", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := retained.Close(); err != nil {
					t.Error(err)
				}
			})
			flags, flagsErr := unix.FcntlInt(retained.Fd(), unix.F_GETFL, 0)
			fdFlags, fdErr := unix.FcntlInt(retained.Fd(), unix.F_GETFD, 0)
			if flagsErr != nil || fdErr != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || fdFlags&unix.FD_CLOEXEC == 0 {
				t.Fatal("retained inode must be read-only and close-on-exec", flagsErr, fdErr)
			}
			writerOpen = false
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			stat, digest, err := readRootfulM5WallTimeExecutableFile(retained)
			if err != nil || !sameRootfulM5WallTimeExecutableFile(proof.Stat, stat) || proof.SHA256 != digest {
				t.Fatal("closing installation writer lost original read-only identity", err)
			}
		})
	}
	t.Run("namespace_link_and_original_inode", func(t *testing.T) {
		installed, process, ops := newRootfulM5WallTimeExecutableFixture(t)
		handle, before, err := captureRootfulM5WallTimeProbeHandle(context.Background(), process, ops, 123, process.cgroup, installed)
		if err != nil {
			t.Fatal(err)
		}
		evidence, err := handle.Evidence()
		if err != nil || evidence.Executable != rootfulM5WallTimeProbePath || evidence.Executable == installed.Path {
			_ = handle.Close()
			t.Fatal("expected actual namespace spelling with original file ownership", err)
		}
		proof, err := finishRootfulM5WallTimeProbeHandle(context.Background(), ops, 123, handle, installed, before)
		if err != nil || process.opened != 1 || process.closed != 1 || proof.Installed != installed || proof.Before.Link != evidence.Executable || proof.After.Link != evidence.Executable {
			t.Fatal("same-file pidfd readback did not close exactly once", err)
		}
		raw, err := json.Marshal(proof)
		if err != nil {
			t.Fatal(err)
		}
		var decoded rootfulM5WallTimeExecutableEvidence
		if err := strictjson.Decode(raw, &decoded); err != nil || decoded != proof {
			t.Fatal("Linux executable stat/hash/link evidence wire changed", err)
		}
		t.Logf("EXECUTABLE_IDENTITY %s", raw)
	})
	for _, name := range []string{"replacement_same_bytes", "same_inode_different_bytes", "relative_link", "deleted_link", "unclean_link", "nul_link", "link_changes_during_read", "foreign_cgroup", "open_failure", "file_close_error"} {
		t.Run(name, func(t *testing.T) {
			installed, process, ops := newRootfulM5WallTimeExecutableFixture(t)
			expectedCgroup := process.cgroup
			switch name {
			case "replacement_same_bytes":
				raw, err := os.ReadFile(installed.Path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(installed.Path, installed.Path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(installed.Path, raw, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(installed.Path, 0755); err != nil {
					t.Fatal(err)
				}
			case "same_inode_different_bytes":
				file, err := os.OpenFile(installed.Path, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, writeErr := file.WriteAt([]byte("X"), 0)
				if err := errors.Join(writeErr, file.Close()); err != nil {
					t.Fatal(err)
				}
			case "relative_link":
				process.link = "bin/probe"
			case "deleted_link":
				process.link += " (deleted)"
			case "unclean_link":
				process.link = "/bin/../bin/probe"
			case "nul_link":
				process.link += "\x00"
			case "link_changes_during_read":
				reads := 0
				ops.readlink = func(string) (string, error) {
					reads++
					if reads > 1 {
						return "/different-probe", nil
					}
					return process.link, nil
				}
			case "foreign_cgroup":
				process.cgroup = "/unowned-attempt"
			case "open_failure":
				ops.open = func(string) (*os.File, error) { return nil, os.ErrPermission }
			case "file_close_error":
				var file *os.File
				ops.open = func(string) (result *os.File, err error) {
					file, err = os.Open(installed.Path)
					return file, err
				}
				reads := 0
				ops.readlink = func(string) (string, error) {
					reads++
					if reads == 2 {
						if err := file.Close(); err != nil {
							return "", err
						}
					}
					return process.link, nil
				}
			}
			handle, _, err := captureRootfulM5WallTimeProbeHandle(context.Background(), process, ops, 123, expectedCgroup, installed)
			if handle != nil {
				_ = handle.Close()
			}
			if err == nil || handle != nil || process.opened != 0 {
				t.Fatal("unowned executable reached pidfd acquisition", err)
			}
		})
	}
	for _, name := range []string{"start_time_drift", "cgroup_drift", "exe_link_drift", "replacement_after_capture", "content_after_capture", "drift_during_second_read", "pidfd_close_error"} {
		t.Run(name, func(t *testing.T) {
			installed, process, ops := newRootfulM5WallTimeExecutableFixture(t)
			handle, before, err := captureRootfulM5WallTimeProbeHandle(context.Background(), process, ops, 123, process.cgroup, installed)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "start_time_drift":
				process.start++
			case "cgroup_drift":
				process.cgroup += "-foreign"
			case "exe_link_drift":
				process.link = installed.Path
			case "replacement_after_capture":
				if err := os.Rename(installed.Path, installed.Path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(installed.Path, []byte("ordinary synthetic executable bytes\x00\xff"), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(installed.Path, 0755); err != nil {
					t.Fatal(err)
				}
			case "content_after_capture":
				file, err := os.OpenFile(installed.Path, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, writeErr := file.WriteAt([]byte("X"), 0)
				if err := errors.Join(writeErr, file.Close()); err != nil {
					t.Fatal(err)
				}
			case "drift_during_second_read":
				reads := 0
				ops.readlink = func(string) (string, error) {
					reads++
					if reads == 2 {
						process.start++
					}
					return process.link, nil
				}
			case "pidfd_close_error":
				process.closeError = errors.New("injected pidfd close failure")
			}
			proof, err := finishRootfulM5WallTimeProbeHandle(context.Background(), ops, 123, handle, installed, before)
			if err == nil || proof != (rootfulM5WallTimeExecutableEvidence{}) || process.opened != 1 || process.closed != 1 {
				t.Fatal("failed second read or close retained successful executable proof", err)
			}
		})
	}
	t.Run("atime_is_diagnostic", func(t *testing.T) {
		installed, _, ops := newRootfulM5WallTimeExecutableFixture(t)
		current, err := readRootfulM5WallTimeExecutable(ops, "/proc/123/exe")
		if err != nil {
			t.Fatal(err)
		}
		current.Stat.Atim.Sec++
		if err := validateRootfulM5WallTimeExecutable(installed, current); err != nil {
			t.Fatal("diagnostic atime rejected the same installed inode", err)
		}
	})
}
