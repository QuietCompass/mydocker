//go:build linux

package filesystem

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"mydocker/internal/content"
	"mydocker/internal/domain"
	providerapi "mydocker/internal/provider"
)

// TestImageResolverHasNoMutableOwner constructs the actual read-only type with
// only Image/content dependencies and proves both APIs have identical original
// verification without a Snapshot, mount manager or Bundle constructor.
func TestImageResolverHasNoMutableOwner(t *testing.T) {
	fixture := newProviderFixture(t)
	request := executorImageRequestFixture(t, fixture)
	resolver, err := NewImageResolver(fixture.provider.images, fixture.blobs)
	if err != nil {
		t.Fatal(err)
	}
	if _, mutable := any(resolver).(providerapi.FilesystemProvider); mutable {
		t.Fatal("immutable image resolver also owns mutable runtime resources")
	}
	before := len(fixture.log.snapshot())
	process, err := resolver.ResolveProcess(context.Background(), request.Image)
	if err != nil || !reflect.DeepEqual(process, request.Image.Process) {
		t.Fatal("read-only process resolution changed admitted launch", err)
	}
	image, err := resolver.ResolveExecutorImage(context.Background(), request)
	if err != nil || image.ValidateFor(request) != nil {
		t.Fatal("read-only full image resolution failed", err)
	}
	if got := fixture.log.snapshot()[before:]; !reflect.DeepEqual(got, []string{"image.ensure", "blob.open", "image.ensure", "blob.open"}) {
		t.Fatal("read-only resolution called a mutable owner", got)
	}
	legacy, err := fixture.provider.ResolveExecutorImage(context.Background(), request)
	if err != nil || !reflect.DeepEqual(legacy, image) {
		t.Fatal("legacy and dedicated implementations diverged", err)
	}
}

// TestImageResolverCloseFailureCannotPublish checks both public read paths
// preserve the actual late reader Close error and return no partial admission.
func TestImageResolverCloseFailureCannotPublish(t *testing.T) {
	for _, full := range []bool{false, true} {
		fixture := newProviderFixture(t)
		request := executorImageRequestFixture(t, fixture)
		failure := errors.New("immutable config close unknown")
		blobs := &executorCloseFaultBlobs{BlobReader: fixture.blobs, failure: failure}
		resolver, err := NewImageResolver(fixture.provider.images, blobs)
		if err != nil {
			t.Fatal(err)
		}
		if full {
			result, err := resolver.ResolveExecutorImage(context.Background(), request)
			if !errors.Is(err, failure) || !providerapi.IsNoEffect(err) || !reflect.DeepEqual(result, providerapi.ExecutorImageResolution{}) {
				t.Fatal("full image admission survived close error", err)
			}
		} else {
			result, err := resolver.ResolveProcess(context.Background(), request.Image)
			if !errors.Is(err, failure) || !providerapi.IsNoEffect(err) || !reflect.DeepEqual(result, domain.ProcessSpec{}) {
				t.Fatal("process resolution survived close error", err)
			}
		}
		if blobs.closes != 1 {
			t.Fatal("reader close was omitted or retried", blobs.closes)
		}
	}
}

// TestImageResolverRejectsIncompleteDependencies prevents a constructor from
// publishing an object that must later invent an image or mutable fallback.
func TestImageResolverRejectsIncompleteDependencies(t *testing.T) {
	fixture := newProviderFixture(t)
	for _, value := range []struct {
		images ImageStore
		blobs  content.BlobReader
	}{{}, {images: fixture.provider.images}, {blobs: fixture.blobs}} {
		if resolver, err := NewImageResolver(value.images, value.blobs); err == nil || resolver != nil {
			t.Fatal("incomplete image resolver constructed")
		}
	}
}
