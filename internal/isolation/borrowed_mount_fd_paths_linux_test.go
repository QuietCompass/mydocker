//go:build linux

package isolation

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// TestBorrowedFDPathsLinuxReadOnlyOriginals verifies the real retained proc
// task reader and decimal FD link against this thread without changing cwd,
// root, namespaces or mounts. It is an unprivileged ordinary backend check.
func TestBorrowedFDPathsLinuxReadOnlyOriginals(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ops := systemOps{}
	task, err := ops.openMountProcThread(ops.ProcessID(), ops.ThreadID())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := ops.Close(task); err != nil {
			t.Error(err)
		}
	}()
	tid, start, err := ops.readMountProcTask(context.Background(), task)
	if err != nil || tid != ops.ThreadID() || start == 0 {
		t.Fatalf("original task: tid=%d start=%d err=%v", tid, start, err)
	}
	directory, err := ops.openMountProcFDs(task)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := ops.Close(directory); err != nil {
			t.Error(err)
		}
	}()
	taskID, err := mountDirectoryIdentity(ops, task)
	if err != nil {
		t.Fatal(err)
	}
	directoryID, err := mountDirectoryIdentity(ops, directory)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ops.FstatFS(directory)
	if err != nil || fs.Type != borrowedProcFSMagic || directoryID.Dev != taskID.Dev || directoryID.MountID != taskID.MountID {
		t.Fatal("original task fd-directory is not same proc mount", err)
	}
	original, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := original.Close(); err != nil {
			t.Error(err)
		}
	}()
	id, err := mountDirectoryIdentity(ops, int(original.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := ops.Dup(int(original.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := ops.Close(duplicate); err != nil {
			t.Error(err)
		}
	}()
	flags, err := unix.FcntlInt(uintptr(duplicate), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("duplicate can escape exec", err)
	}
	resolved, err := ops.openMountProcFD(directory, duplicate)
	if err != nil {
		t.Fatal(err)
	}
	checkErr := verifyMountDirectory(ops, resolved, id)
	closeErr := ops.Close(resolved)
	if checkErr != nil || closeErr != nil {
		t.Fatal(checkErr, closeErr)
	}
	afterTID, afterStart, err := ops.readMountProcTask(context.Background(), task)
	if err != nil || afterTID != tid || afterStart != start {
		t.Fatal("retained task changed", err)
	}
}

// TestBorrowedFDPathsLinuxRejectsForeignTaskDirectory proves a regular file
// containing plausible proc stat bytes cannot replace the retained proc source.
func TestBorrowedFDPathsLinuxRejectsForeignTaskDirectory(t *testing.T) {
	path := t.TempDir()
	if err := os.WriteFile(filepath.Join(path, "stat"), []byte(fakeProcStat(55, "forged", 123456)), 0600); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := directory.Close(); err != nil {
			t.Error(err)
		}
	}()
	if tid, start, err := (systemOps{}).readMountProcTask(context.Background(), int(directory.Fd())); err == nil || tid != 0 || start != 0 {
		t.Fatalf("non-proc task admitted: %d %d %v", tid, start, err)
	}
}
