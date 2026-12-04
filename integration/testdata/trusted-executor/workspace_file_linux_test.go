//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWorkspaceIOFileOriginalReadback checks that the ordinary file is
// retained and a second launch cannot overwrite the first process's data.
func TestWorkspaceIOFileOriginalReadback(t *testing.T) {
	dir := t.TempDir()
	if err := verifyWorkspaceIOFile(dir, "first"); err != nil {
		t.Fatal(err)
	}
	if err := verifyWorkspaceIOFile(dir, "second"); err == nil {
		t.Fatal("overwrote first launch")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "executor-io-readback"))
	if err != nil || string(raw) != "public Workspace I/O first\n" {
		t.Fatal("original data lost", err)
	}
}
