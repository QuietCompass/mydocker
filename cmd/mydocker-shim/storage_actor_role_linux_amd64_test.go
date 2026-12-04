//go:build linux && amd64

package main

import (
	"errors"
	"strings"
	"testing"
)

// TestStorageActorCommandRejectsMalformedRoles documents both argument
// grammars before any operator filesystem mutation or PID1 bootstrap.
func TestStorageActorCommandRejectsMalformedRoles(t *testing.T) {
	cases := [][]string{
		nil,
		{"other", "path", "digest"},
		{"storage-actor"},
		{"storage-actor", "path", "digest", "extra"},
		{"bootstrap-storage-init", "digest"},
		{"bootstrap-storage-init", "--config", "invalid"},
		{"bootstrap-storage-init", "--birth-sha256", "digest", "bad"},
		{"bootstrap-storage-init", "--birth-sha256", "digest", "--joined", "extra"},
	}
	for _, args := range cases {
		if runStorageActorCommand(args) == nil {
			t.Fatalf("accepted invalid role arguments %q", args)
		}
	}
}

// TestStorageActorPID1DiagnosticBounds preserves a short cause exactly and
// fits even non-ASCII bytes plus the final newline into the private reader limit.
func TestStorageActorPID1DiagnosticBounds(t *testing.T) {
	for _, message := range []string{"short cause", strings.Repeat("x", 2047), strings.Repeat("中", 1000)} {
		got := storageActorPID1Diagnostic(errors.New(message))
		if len(message) <= 2047 && got != message || len(message) > 2047 && (!strings.HasSuffix(got, "...") || len(got)+1 != 2048) {
			t.Fatalf("private diagnostic length=%d", len(got))
		}
	}
}
