package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/state"
)

// imageStartupPresenceStore exposes only a read view for configuration-presence
// tests; attempting to use another state method cannot manufacture valid resources.
type imageStartupPresenceStore struct {
	state.Store
	reader imageStartupPresenceReader
}

// View makes the gate inspect retained presence without invoking any mutation
// method or bypassing cancellation in its authoritative-state boundary.
func (store *imageStartupPresenceStore) View(ctx context.Context, fn func(state.Reader) error) error {
	if ctx == nil {
		return errors.New("test view requires context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(store.reader)
}

// imageStartupPresenceReader supplies already-validated presence classifications;
// the real FileStore fixture below separately exercises production composition.
type imageStartupPresenceReader struct {
	state.Reader
	images     []state.ImageRecord
	operations []state.OperationRecord
}

// ListImages reports retained metadata even when no Container references it.
func (reader imageStartupPresenceReader) ListImages() ([]state.ImageRecord, error) {
	return reader.images, nil
}

// ListOperations exposes incomplete image work independently of Image presence.
func (reader imageStartupPresenceReader) ListOperations() ([]state.OperationRecord, error) {
	return reader.operations, nil
}

// TestImageStartupConfigurationChecksRetainedPresence distinguishes active
// image work from completed history whose artifacts may already be deleted.
func TestImageStartupConfigurationChecksRetainedPresence(t *testing.T) {
	for _, test := range []struct {
		name     string
		reader   imageStartupPresenceReader
		required bool
	}{
		{name: "empty"},
		{name: "unreferenced-image", reader: imageStartupPresenceReader{images: []state.ImageRecord{{}}}, required: true},
		{name: "active-storage-profile", reader: imageStartupPresenceReader{operations: []state.OperationRecord{{HostProfile: state.HostProfileStorageM4A, Operation: operation.Operation{State: operation.StateRunning}}}}, required: true},
		{name: "active-image-target", reader: imageStartupPresenceReader{operations: []state.OperationRecord{{Operation: operation.Operation{State: operation.StatePending, Target: operation.Target{Kind: operation.TargetImage}}}}}, required: true},
		{name: "terminal-history", reader: imageStartupPresenceReader{operations: []state.OperationRecord{{HostProfile: state.HostProfileStorageM4A, Operation: operation.Operation{State: operation.StateSucceeded, Target: operation.Target{Kind: operation.TargetImage}}}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &imageStartupPresenceStore{reader: test.reader}
			err := requireImageStartupConfiguration(context.Background(), store, false)
			if (err != nil) != test.required {
				t.Fatalf("missing configuration error=%v; required=%v", err, test.required)
			}
			if err := requireImageStartupConfiguration(context.Background(), store, true); err != nil {
				t.Fatalf("explicit image configuration rejected: %v", err)
			}
		})
	}
}

// TestImageStartupProductionCannotHidePersistedImage uses an actual persisted
// Image without a Container and proves both production entry points reject
// omitted image-root before constructing providers or activating state writes.
func TestImageStartupProductionCannotHidePersistedImage(t *testing.T) {
	path, _, _ := productionStartupLegacyState(t)
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	image := domain.Image{
		SchemaVersion: domain.SchemaVersion,
		Manifest:      domain.ImageDescriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: "sha256:" + strings.Repeat("a", 64), Size: 512},
		Config:        domain.ImageDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: "sha256:" + strings.Repeat("b", 64), Size: 128},
		Layers:        []domain.ImageDescriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: "sha256:" + strings.Repeat("c", 64), Size: 1024}},
		DiffIDs:       []string{"sha256:" + strings.Repeat("d", 64)}, ChainID: "sha256:" + strings.Repeat("d", 64),
		OS: "linux", Architecture: "amd64", Availability: domain.ImageAvailabilityAvailable,
		CreatedAt: time.Date(2026, time.September, 9, 0, 0, 0, 0, time.UTC),
	}
	err = store.Update(context.Background(), func(tx state.Tx) error {
		_, err := tx.PutImage(state.NewImageRecord(image), 0)
		return err
	})
	if err := errors.Join(err, store.Close()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := openProductionRuntime(context.Background(), daemonConfig{statePath: path})
	if runtime != nil {
		_ = runtime.Close()
		t.Fatal("production opener returned a runtime without required image storage")
	}
	if err == nil || !strings.Contains(err.Error(), "image-root") {
		t.Errorf("production opener did not reject omitted image configuration: %v", err)
	}
	dormant, err := state.OpenFileStoreForStartup(context.Background(), path)
	if err != nil {
		t.Fatalf("production opener retained its state lock: %v", err)
	}
	t.Cleanup(func() {
		if err := dormant.Close(); err != nil {
			t.Error(err)
		}
	})
	production := &productionRuntime{store: dormant}
	if err := production.recoverStorage(context.Background()); err == nil || !strings.Contains(err.Error(), "image-root") {
		t.Errorf("direct storage recovery skipped retained Image: %v", err)
	}
	fixture := &imageRecoveryStartupFixture{runtime: production, statePath: path, stateRaw: raw, stateInfo: info}
	fixture.assertDormant(t)
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, raw) {
		t.Fatalf("missing image configuration changed persisted Image: %v", err)
	}
}
