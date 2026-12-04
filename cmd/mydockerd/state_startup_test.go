package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/state"
)

// TestProductionStartupPreservesStateBeforeComponentValidation exercises the
// actual production opener with an invalid image root. Existing state must not
// migrate before this later configuration error, and every state lock is closed.
func TestProductionStartupPreservesStateBeforeComponentValidation(t *testing.T) {
	path, original, identity := productionStartupLegacyState(t)
	runtime, err := openProductionRuntime(context.Background(), daemonConfig{
		statePath: path,
		imageRoot: filepath.Join(filepath.Dir(path), "missing-image-root"),
	})
	if runtime != nil {
		_ = runtime.Close()
		t.Fatal("production startup unexpectedly returned a runtime")
	}
	if err == nil || !strings.Contains(err.Error(), "image-root") {
		t.Fatalf("startup did not reach the later image configuration check: %v", err)
	}
	current, readErr := os.ReadFile(path)
	currentIdentity, statErr := os.Stat(path)
	if readErr != nil || statErr != nil {
		t.Fatalf("read retained state: %v, %v", readErr, statErr)
	}
	if !bytes.Equal(current, original) || !os.SameFile(identity, currentIdentity) {
		t.Fatal("production startup migrated or replaced state before image configuration rejection")
	}
	// The legacy constructor deliberately activates here only to prove the
	// failed production open released both of its real writer locks.
	reopened, err := state.NewFileStore(path)
	if err != nil {
		t.Fatalf("failed startup retained a writer lock: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

// productionStartupLegacyState derives a valid empty schema-14 envelope from
// the real current writer using the shared exact historical payload projection;
// activation, not fixture construction, may migrate it to the current schema.
func productionStartupLegacyState(t *testing.T) (string, []byte, os.FileInfo) {
	t.Helper()
	directory, err := os.MkdirTemp(".", ".state-startup-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Error(err)
		}
	})
	path, err := filepath.Abs(filepath.Join(directory, "state", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	original := emptyLegacyV14StateFixture(t, encoded)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	identity, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, original, identity
}
