//go:build linux && amd64

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"mydocker/internal/isolation"
)

// TestCommandAnchorReferenceChild is a trusted, childless helper selected only by
// the explicit reference test. It waits for one byte and exits 23 without exec,
// namespace, LSM, seccomp, cgroup or descendant operations.
func TestCommandAnchorReferenceChild(t *testing.T) {
	if os.Getenv("MYDOCKER_ANCHOR_CHILD") != "ordinary-reference-v1" {
		return
	}
	if _, err := os.Stdout.Write([]byte{'R'}); err != nil {
		os.Exit(102)
	}
	var gate [1]byte
	if _, err := io.ReadFull(os.Stdin, gate[:]); err != nil || gate[0] != 'X' {
		os.Exit(103)
	}
	os.Exit(23)
}

// awaitCommandAnchorExit bounds ordinary-process observation without competing
// with the anchor's exclusive wait owner or mistaking a deadline for child exit.
func awaitCommandAnchorExit(ctx context.Context, anchor *isolation.CommandAnchor) (isolation.CommandAnchorExit, error) {
	for {
		value, exited, err := anchor.ObserveExit(ctx)
		if err != nil || exited {
			return value, err
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return isolation.CommandAnchorExit{}, ctx.Err()
		}
	}
}

// TestCommandAnchorReference exercises the actual clone-time pidfd and WNOWAIT
// path only with explicit opt-in. The existing Executor command path is unchanged.
// This childless helper proves final direct-child release, never tree closure.
func TestCommandAnchorReference(t *testing.T) {
	if os.Getenv("MYDOCKER_COMMAND_ANCHOR_REFERENCE") != "1" {
		t.Skip("ordinary anchor reference requires explicit opt-in")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var exeStat unix.Stat_t
	if err := unix.Stat(executable, &exeStat); err != nil {
		t.Fatal(err)
	}
	gateR, gateW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer gateR.Close()
	defer gateW.Close()
	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readyR.Close()
	defer readyW.Close()
	pidfd := -1
	cmd := exec.Command(executable, "-test.run=^TestCommandAnchorReferenceChild$")
	cmd.Env = []string{"MYDOCKER_ANCHOR_CHILD=ordinary-reference-v1", "GOMAXPROCS=1"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = gateR, readyW, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, PidFD: &pidfd}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var anchor *isolation.CommandAnchor
	t.Cleanup(func() {
		if anchor == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait() // Ownership never transferred after failed capture.
			if pidfd >= 0 {
				_ = unix.Close(pidfd)
			}
			return
		}
		if !anchor.Released() {
			_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := awaitCommandAnchorExit(ctx, anchor); err != nil {
				t.Error("cleanup observation", err)
			} else if err := anchor.ReapAfter(ctx, func(isolation.CommandAnchorIdentity, isolation.CommandAnchorExit) error { return nil }); err != nil {
				t.Error("cleanup release", err)
			}
		}
		if err := cmd.Process.Release(); err != nil {
			t.Error(err)
		} // Release Go's process object; never Wait twice.
	})
	if pidfd < 0 {
		t.Fatal("clone-time pidfd missing")
	}
	if err := errors.Join(gateR.Close(), readyW.Close()); err != nil {
		t.Fatal(err)
	}
	if err := readyR.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var ready [1]byte
	if _, err := io.ReadFull(readyR, ready[:]); err != nil || ready[0] != 'R' {
		t.Fatal("helper readiness", ready, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	anchor, err = isolation.AdoptCommandAnchor(ctx, cmd.Process.Pid, pidfd, isolation.FileInfo{Mode: exeStat.Mode, Dev: uint64(exeStat.Dev), Ino: exeStat.Ino})
	if err != nil {
		t.Fatal(err)
	}
	identity := anchor.Identity()
	if identity.PID != cmd.Process.Pid || identity.PGID != identity.PID || identity.SID != identity.PID || identity.ParentPID != os.Getpid() {
		t.Fatal("birth identity", identity)
	}
	// Persist diagnostic original identity before allowing the trusted child to
	// exit. This record is never consumed to reopen or recover process authority.
	directory := t.TempDir()
	file, err := os.OpenFile(filepath.Join(directory, "original-anchor.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	writeErr := json.NewEncoder(file).Encode(identity)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	syncErr = dir.Sync()
	closeErr = dir.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		t.Fatal(err)
	}
	if _, exited, err := anchor.ObserveExit(ctx); err != nil || exited {
		t.Fatal("gated child incorrectly exited", err)
	}
	if _, err := gateW.Write([]byte{'X'}); err != nil {
		t.Fatal(err)
	}
	exit, err := awaitCommandAnchorExit(ctx, anchor)
	if err != nil || exit.Code != 1 || exit.Status != 23 {
		t.Fatal("wait observation", exit, err)
	}
	blocked := errors.New("reference retirement not yet allowed")
	if err := anchor.ReapAfter(ctx, func(isolation.CommandAnchorIdentity, isolation.CommandAnchorExit) error { return blocked }); !errors.Is(err, blocked) {
		t.Fatal(err)
	}
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(identity.PID), "stat"))
	if err != nil || !strings.Contains(string(stat), ") Z ") {
		t.Fatal("WNOWAIT did not retain original zombie", err)
	}
	if again, exited, err := anchor.ObserveExit(ctx); err != nil || !exited || again != exit {
		t.Fatal("repeated non-reaping observation", again, err)
	}
	if err := anchor.ReapAfter(ctx, func(original isolation.CommandAnchorIdentity, observed isolation.CommandAnchorExit) error {
		if original != identity || observed != exit {
			return errors.New("original identity changed")
		}
		return nil // The compiled helper has no descendants; no arbitrary tree claim.
	}); err != nil || !anchor.Released() {
		t.Fatal("final reap/close", err)
	}
	var info unix.Siginfo
	if err := unix.Waitid(unix.P_PID, identity.PID, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil); !errors.Is(err, unix.ECHILD) {
		t.Fatal("original child remained waitable after final release", err)
	}
	if _, err := unix.FcntlInt(uintptr(pidfd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatal("original pidfd remained open", err)
	}
	t.Logf("original=%+v exit=%+v; WNOWAIT retained zombie, final P_PIDFD reap and close confirmed; no descendant or closed-domain claim", identity, exit)
}
