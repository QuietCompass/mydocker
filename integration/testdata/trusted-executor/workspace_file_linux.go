//go:build linux

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// verifyWorkspaceIOFile performs one bounded ordinary write, sync, close and
// reopen in the opt-in guest fixture. It leaves the file for independent
// readback after daemon restart and the public Workspace owner's deletion.
func verifyWorkspaceIOFile(dir, incarnation string) error {
	path := filepath.Join(dir, "executor-io-readback")
	want := []byte("public Workspace I/O " + incarnation + "\n")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, writeErr := file.Write(want)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil || n != len(want) {
		return errors.Join(err, io.ErrShortWrite)
	}
	file, err = os.Open(path)
	if err != nil {
		return err
	}
	got, err := io.ReadAll(io.LimitReader(file, int64(len(want)+1)))
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("Workspace fixture contents changed on reopen")
	}
	return nil
}
