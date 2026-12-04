package engine_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"mydocker/internal/content"
	"mydocker/internal/domain"
	imageapi "mydocker/internal/image"
	"mydocker/internal/state"
	"mydocker/internal/unpack"
)

// ioTerminalContent deliberately supplies no ingest backend: this lifecycle
// fixture exercises Image.Service.Get against FileStore metadata, not import.
// An unexpected backend method cannot silently manufacture verified content.
type ioTerminalContent struct{ imageapi.ContentStore }

// Verify rejects unexpected storage verification in this metadata-only fixture.
func (ioTerminalContent) Verify(context.Context, content.Descriptor) (content.Info, error) {
	return content.Info{}, errors.New("terminal recovery fixture has no content verification backend")
}

// ioTerminalChains excludes native unpacking from the synthetic provider test.
type ioTerminalChains struct{ imageapi.ChainStore }

// Usage rejects unexpected chain inspection instead of inventing storage facts.
func (ioTerminalChains) Usage(context.Context, string) (unpack.Usage, error) {
	return unpack.Usage{}, errors.New("terminal recovery fixture has no unpacked chain backend")
}

// newIOTerminalImages seeds one valid synthetic Image only on first open and
// reuses its exact durable metadata on reopen. The real Image service and public
// Create adapter still resolve this fixture manifest through the same FileStore.
func newIOTerminalImages(t *testing.T, store state.Store) *imageapi.Service {
	t.Helper()
	digest := func(value string) string { return "sha256:" + strings.Repeat(value, 64) }
	image := domain.Image{SchemaVersion: domain.SchemaVersion,
		Manifest: domain.ImageDescriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: digest("a"), Size: 101},
		Config:   domain.ImageDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: digest("b"), Size: 53},
		Layers:   []domain.ImageDescriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: digest("c"), Size: 512}},
		DiffIDs:  []string{digest("d")}, ChainID: digest("d"), OS: "linux", Architecture: "amd64", Availability: domain.ImageAvailabilityAvailable,
		CreatedAt: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC),
	}
	return publishedIntegrationImage(t, store, image)
}

// publishedIntegrationImage stores the exact image used by a test provider and
// exposes it through the production image service on both initial and later opens.
func publishedIntegrationImage(t *testing.T, store state.Store, image domain.Image) *imageapi.Service {
	t.Helper()
	if err := image.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(context.Background(), func(tx state.Tx) error {
		previous, err := tx.GetImage(image.Digest())
		if errors.Is(err, state.ErrNotFound) {
			_, err = tx.PutImage(state.NewImageRecord(image), 0)
			return err
		}
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(previous.Image, image) {
			return errors.New("terminal recovery fixture image changed across reopen")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	catalog, err := imageapi.NewStaticCatalog(nil)
	if err != nil {
		t.Fatal(err)
	}
	images, err := imageapi.NewService(store, catalog, ioTerminalContent{}, ioTerminalChains{})
	if err != nil {
		t.Fatal(err)
	}
	return images
}
