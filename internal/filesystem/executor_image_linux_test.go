//go:build linux

package filesystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/bundle"
	"mydocker/internal/content"
	"mydocker/internal/domain"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

// executorImageRequestFixture resolves the real provider's structured merge
// before constructing synthetic catalog admission for metadata-only tests.
func executorImageRequestFixture(t *testing.T, fixture *providerFixture) providerapi.ExecutorImageRequest {
	t.Helper()
	process := fixture.process.Clone()
	process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	process.Executor = &domain.ExecutorSpec{ArtifactID: "approved"}
	image := providerapi.ImageProcessRequest{ImageDigest: fixture.image.Digest(), Process: process, RootfsView: &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}}
	resolved, err := fixture.provider.ResolveProcess(context.Background(), image)
	if err != nil {
		t.Fatal(err)
	}
	image.Process = resolved
	digest, err := domain.ExecutorProcessDigest(resolved)
	if err != nil {
		t.Fatal(err)
	}
	binding := domain.ExecutorBinding{Version: 1, ArtifactID: "approved", ImageDigest: image.ImageDigest, ExecutablePath: resolved.Argv[0], ExecutableSHA256: strings.Repeat("a", 64), ProcessSHA256: digest, ABI: domain.ExecutorABI, FilterFamily: domain.ExecutorFilterFamily, UID: 65532, GID: 65532, IdentityLeaseID: "original-lease"}
	return providerapi.ExecutorImageRequest{Image: image, Executor: binding}
}

// TestExecutorImageResolutionUsesVerifiedOriginals joins exact defaults to the
// approved realized process without invoking Snapshot, mount or Bundle effects.
func TestExecutorImageResolutionUsesVerifiedOriginals(t *testing.T) {
	fixture := newProviderFixture(t)
	request := executorImageRequestFixture(t, fixture)
	before := len(fixture.log.snapshot())
	var resolver providerapi.ExecutorImageResolver = fixture.provider
	result, err := resolver.ResolveExecutorImage(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if err := result.ValidateFor(request); err != nil {
		t.Fatal(err)
	}
	if result.ParentChainID != fixture.image.ChainID || !reflect.DeepEqual(result.Process, request.Image.Process) {
		t.Fatal("resolved image/process differs")
	}
	var defaults bundle.ImageDefaults
	if err := strictjson.Decode(result.ImageDefaults, &defaults); err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(defaults)
	if err != nil || !bytes.Equal(canonical, result.ImageDefaults) {
		t.Fatal("noncanonical default bytes", err)
	}
	if calls := fixture.log.snapshot()[before:]; !reflect.DeepEqual(calls, []string{"image.ensure", "blob.open"}) {
		t.Fatal("resolution acquired storage", calls)
	}
	result.Process.Argv[0] = "/changed"
	result.ImageDefaults[0] = '['
	if request.Image.Process.Argv[0] == "/changed" {
		t.Fatal("result aliases caller process")
	}
	if result.ValidateFor(request) == nil {
		t.Fatal("changed result kept admission")
	}
}

// TestExecutorImageResolutionRejectsDrift exercises same-size config tampering,
// unapproved image environment defaults and incomplete request authority.
func TestExecutorImageResolutionRejectsDrift(t *testing.T) {
	for _, name := range []string{"config-bytes", "config-size", "image-env", "binding", "view", "context"} {
		t.Run(name, func(t *testing.T) {
			fixture := newProviderFixture(t)
			request := executorImageRequestFixture(t, fixture)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch name {
			case "config-bytes":
				fixture.blobs.payload = bytes.Replace(fixture.blobs.payload, []byte("BASE=image"), []byte("BASE=tampr"), 1)
			case "config-size":
				fixture.blobs.payload = append(fixture.blobs.payload, ' ')
			case "image-env":
				request.Image.Process.Environment = []domain.EnvVar{{Name: "BASE", Value: "container"}}
				var err error
				request.Executor.ProcessSHA256, err = domain.ExecutorProcessDigest(request.Image.Process)
				if err != nil {
					t.Fatal(err)
				}
			case "binding":
				request.Executor.ProcessSHA256 = strings.Repeat("b", 64)
			case "view":
				request.Image.RootfsView = nil
			case "context":
				cancel()
			}
			result, err := fixture.provider.ResolveExecutorImage(ctx, request)
			if err == nil || !providerapi.IsNoEffect(err) || !reflect.DeepEqual(result, providerapi.ExecutorImageResolution{}) {
				t.Fatalf("drift resolved: %v", err)
			}
			if name == "config-bytes" && !errors.Is(err, content.ErrContentMismatch) {
				t.Fatal("config mismatch was hidden", err)
			}
		})
	}
}

// executorCloseFaultBlobs delegates config reads while adding a deterministic
// late Close error; no global fault hook or actual source mutation is involved.
type executorCloseFaultBlobs struct {
	content.BlobReader
	failure error
	closes  int
}

// Open wraps the real configured reader so the production parsing path still
// hashes and validates the same bytes before its required Close boundary.
func (blobs *executorCloseFaultBlobs) Open(ctx context.Context, digest content.Digest) (io.ReadCloser, error) {
	reader, err := blobs.BlobReader.Open(ctx, digest)
	if err != nil {
		return nil, err
	}
	return &executorCloseFaultReader{ReadCloser: reader, owner: blobs}, nil
}

// executorCloseFaultReader retains the original read/close object for one lookup.
type executorCloseFaultReader struct {
	io.ReadCloser
	owner *executorCloseFaultBlobs
}

// Close releases the actual reader once and reports the injected late error.
func (reader *executorCloseFaultReader) Close() error {
	reader.owner.closes++
	return errors.Join(reader.ReadCloser.Close(), reader.owner.failure)
}

// TestExecutorImageDefaultsCloseFailurePreservesPrimaryError verifies no
// admission escapes a late config-reader close, with or without digest failure.
func TestExecutorImageDefaultsCloseFailurePreservesPrimaryError(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		fixture := newProviderFixture(t)
		request := executorImageRequestFixture(t, fixture)
		failure := errors.New("original config close failed")
		reader := &executorCloseFaultBlobs{BlobReader: fixture.blobs, failure: failure}
		fixture.provider.blobs = reader
		if corrupt {
			fixture.blobs.payload = bytes.Replace(fixture.blobs.payload, []byte("BASE=image"), []byte("BASE=tampr"), 1)
		}
		result, err := fixture.provider.ResolveExecutorImage(context.Background(), request)
		if !errors.Is(err, failure) || !providerapi.IsNoEffect(err) || reader.closes != 1 || !reflect.DeepEqual(result, providerapi.ExecutorImageResolution{}) {
			t.Fatal("close failure returned defaults", err, reader.closes)
		}
		if corrupt && !errors.Is(err, content.ErrContentMismatch) {
			t.Fatal("primary mismatch lost", err)
		}
	}
}
