//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/isolation"
	"mydocker/internal/strictjson"
	clientapi "mydocker/pkg/client"
)

const retiredBootScope = "m5-retired-lifecycle-cross-boot-v1"

type bootFile struct {
	Inode  uint64 `json:"inode"`
	SHA256 string `json:"sha256"`
}

type retiredBootProof struct {
	Identity  map[string]string           `json:"identity"`
	Files     map[string]bootFile         `json:"owners"`
	State     bootFile                    `json:"state"`
	Process   []isolation.ProcessEvidence `json:"processes"`
	Start     v1.ContainerResponse        `json:"start"`
	Operation v1.OperationResponse        `json:"operation"`
	Terminal  v1.Container                `json:"terminal"`
	Output    []byte                      `json:"output"`
}

// bootFileOriginal uses the root-owned history reader and binds the bytes to the on-disk inode.
func bootFileOriginal(t *testing.T, path string) bootFile {
	t.Helper()
	data, stat, err := readRootfulM5HistoryFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bootFile{Inode: stat.Sys().(*syscall.Stat_t).Ino, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
}

// retiredBootFiles reads the complete physical history after ordinary public deletion in each boot.
func retiredBootFiles(t *testing.T, runtimeRoot string) map[string]bootFile {
	t.Helper()
	root := filepath.Join(runtimeRoot, "owners")
	if err := validateRootfulM5PrivatePath(root, true); err != nil {
		t.Fatal(err)
	}
	owners, err := os.ReadDir(root)
	if err != nil || len(owners) != 2 {
		t.Fatalf("retired owner count: %v %v", owners, err)
	}
	files := make(map[string]bootFile)
	for _, owner := range owners {
		dir := filepath.Join(root, owner.Name())
		if err := validateRootfulM5PrivatePath(dir, true); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) == 0 {
			t.Fatalf("empty retired owner: %s %v", dir, err)
		}
		for _, entry := range entries {
			key := filepath.Join(owner.Name(), entry.Name())
			files[key] = bootFileOriginal(t, filepath.Join(root, key))
		}
	}
	return files
}

// runRetiredBootAttempt runs a restricted shell to natural exit and requires verified original-owner cleanup.
func runRetiredBootAttempt(t *testing.T, env rootfulTestEnvironment, manager *cgroupv2.Manager, root, name string, identity map[string]string) retiredBootProof {
	t.Helper()
	s := newRootfulM5Scenario(t, env, root, name)
	s.create(t, []string{"/bin/sh", "-c", "printf '%s\\n' \"$1\"; exit 23", "crossboot", name}, true)
	c := s.harness.Client()
	start, err := startM5Container(s.ctx, c.StartContainer, s.ops.startContainer, s.container, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	terminal := waitRootfulContainerPhase(t, c, s.container, "stopped", rootfulM5RequestTimeout)
	out := collectRootfulLogs(t, c, s.container, s.attempt)
	status := terminal.Status
	if status.Outcome.Presence != "captured" || status.Outcome.ExitCode == nil || *status.Outcome.ExitCode != 23 || status.Outcome.Signal != "" || len(status.Conditions) != 0 || string(out) != name+"\n" {
		t.Fatalf("unexpected terminal/output: %+v %q", status, out)
	}
	op, err := c.GetOperation(s.ctx, s.ops.startContainer)
	if err != nil {
		t.Fatal(err)
	}
	proof := retiredBootProof{Identity: identity, Start: start, Operation: op, Terminal: terminal, Output: out}
	for _, owner := range captureRootfulM5History(t, s, false) {
		if owner.process.BootID != identity["boot_id"] {
			t.Fatal("original process does not belong to this guest boot")
		}
		proof.Process = append(proof.Process, owner.process)
	}
	s.finish(t, manager, false, false)
	if t.Failed() {
		t.Fatal("original-owner cleanup failed")
	}
	proof.Files = retiredBootFiles(t, s.harness.config.runtimeRoot)
	proof.State = bootFileOriginal(t, s.harness.config.statePath)
	return proof
}

// verifyRetiredBootReplay opens the unchanged Store and checks the old public operation without recreating its target.
func verifyRetiredBootReplay(t *testing.T, env rootfulTestEnvironment, root string, old retiredBootProof) {
	t.Helper()
	runtimeRoot := filepath.Join(env.WorkRoot, "r5a")
	h := rootfulHarnessForDirectories(env, filepath.Join(root, "m5-boot-a"), runtimeRoot)
	h.requestTimeout = rootfulM5RequestTimeout
	verify := func(beforeOpen bool) {
		current := bootFileOriginal(t, h.config.statePath)
		// FileStore.Update can atomically republish identical bytes on an exact replay.
		if current.SHA256 != old.State.SHA256 || (beforeOpen && current.Inode != old.State.Inode) || !reflect.DeepEqual(retiredBootFiles(t, runtimeRoot), old.Files) {
			t.Fatal("the original retired bytes or inodes changed")
		}
	}
	verify(true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if len(old.Process) != 2 || old.Process[0].PID == old.Process[1].PID {
		t.Fatal("missing original keeper/init")
	}
	var rejected []string
	for _, evidence := range old.Process {
		if evidence.BootID != old.Identity["boot_id"] {
			t.Fatal("old process boot mismatch")
		}
		ops := isolation.NewSystemOps()
		present, err := isolation.ProcessEvidencePresent(ctx, ops, evidence)
		if err != nil || present {
			t.Fatalf("old process was present or ambiguous: %v %v", present, err)
		}
		handle, err := isolation.RestoreProcessHandle(ctx, ops, evidence)
		if handle != nil {
			_ = handle.Close()
			t.Fatal("old process received a live pidfd")
		}
		if err == nil {
			t.Fatal("old process restore lacked an explicit error")
		}
		rejected = append(rejected, err.Error())
	}
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stopCtx, cancelStop := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancelStop()
		if err := h.Stop(stopCtx); err != nil {
			t.Error(err)
		}
	}()
	c := h.Client()
	ids := rootfulScenarioOperations("m5-boot-a")
	op, err := c.GetOperation(ctx, ids.startContainer)
	if err != nil || !reflect.DeepEqual(op, old.Operation) {
		t.Fatalf("old GetOperation differs: %v", err)
	}
	replay, err := startM5Container(ctx, c.StartContainer, ids.startContainer, "container-m5-boot-a", t.Logf)
	if err != nil || !reflect.DeepEqual(replay, old.Start) {
		t.Fatalf("old Start replay differs: %v", err)
	}
	_, err = c.GetContainer(ctx, "container-m5-boot-a")
	if clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Fatalf("expected deleted Container, got %v", err)
	}
	_, err = c.GetSandbox(ctx, "sandbox-m5-boot-a")
	if clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Fatalf("expected deleted Sandbox, got %v", err)
	}
	assertRootfulOperationEvents(t, c, ids.required(false))
	verify(false)
	if t.Failed() {
		t.Fatal("recovered operation history incomplete")
	}
	writeRootfulM5OutputEvidence(t, root, "replay-after", map[string]any{
		"old_processes": old.Process, "pidfd_restore_errors": rejected, "original_processes_present": []bool{false, false},
		"public_replay": replay, "public_operation": op, "sandbox_readback": v1.CodeNotFound, "container_readback": v1.CodeNotFound,
		"state_after": bootFileOriginal(t, h.config.statePath), "owners_after": retiredBootFiles(t, runtimeRoot),
	})
}

// TestRootfulM5RetiredBootAcceptance runs exactly one phase selected by the explicit cross-boot guest driver.
func TestRootfulM5RetiredBootAcceptance(t *testing.T) {
	if os.Getenv("MYDOCKER_ROOTFUL_M5_CROSSBOOT") == "" {
		t.Skip("requires the dedicated cross-boot disposable guest")
	}
	phase := os.Getenv("MYDOCKER_CROSSBOOT_PHASE")
	if os.Getenv("MYDOCKER_ROOTFUL_M5_CROSSBOOT") != "1" || (phase != "before" && phase != "after") {
		t.Fatal("invalid cross-boot selection")
	}
	env, manager := preflightRootfulM5(t)
	identity := preflightRootfulM5GuestIdentity(t, retiredBootScope, "MYDOCKER_CROSSBOOT_")
	root := filepath.Join(env.WorkRoot, "m5boot")
	if phase == "before" {
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
		for _, leaf := range []string{"r5a", "r5b"} {
			if _, err := os.Lstat(filepath.Join(env.WorkRoot, leaf)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("cross-boot runtime is not fresh")
			}
		}
		proof := runRetiredBootAttempt(t, env, manager, root, "m5-boot-a", identity)
		writeRootfulM5OutputEvidence(t, root, "retired-before", proof)
		return
	}
	raw, _, err := readRootfulM5HistoryFile(filepath.Join(root, "retired-before.json"))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != os.Getenv("MYDOCKER_CROSSBOOT_BEFORE_SHA256") {
		t.Fatalf("original outside-guest proof digest differs: %v", err)
	}
	var old retiredBootProof
	if err := strictjson.Decode(raw, &old); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"scope", "vm_uuid", "actual_uuid", "commit", "run_id"} {
		if old.Identity[key] != identity[key] {
			t.Fatalf("cross-boot %s differs", key)
		}
	}
	before := old.Identity["boot_id"]
	if !validRootfulM5ReconnectVMUUID(before) || before == identity["boot_id"] {
		t.Fatal("a distinct original boot is required")
	}
	verifyRetiredBootReplay(t, env, root, old)
	if t.Failed() {
		t.Fatal("cross-boot readback failed")
	}
	fresh := runRetiredBootAttempt(t, env, manager, root, "m5-boot-b", identity)
	writeRootfulM5OutputEvidence(t, root, "retired-after", fresh)
	t.Logf("M5_RETIRED_CROSS_BOOT_COMPLETE old_boot=%s new_boot=%s", before, identity["boot_id"])
}
