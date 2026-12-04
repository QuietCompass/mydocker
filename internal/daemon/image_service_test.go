package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/content"
	"mydocker/internal/domain"
	imageapi "mydocker/internal/image"
	"mydocker/internal/operation"
	"mydocker/internal/state"
	"mydocker/internal/unpack"
)

// recordingImageBackend captures DTO conversion and supplies deterministic
// domain results without opening an OCI layout or filesystem store.
type recordingImageBackend struct {
	image domain.Image
	page  []domain.Image

	importCalls   int
	importRequest imageapi.ImportRequest
	importResult  imageapi.Result
	importError   error

	ensureCalls     int
	ensureDigest    string
	ensureInventory imageapi.Inventory
	ensureError     error

	getCalls    int
	getSelector imageapi.Selector
	getError    error

	listCalls int
	listAfter string
	listLimit int
	listMore  bool
	listError error

	removeCalls     int
	removeOperation operation.OperationID
	removeSelector  imageapi.Selector
	removeResult    imageapi.Result
	removeError     error
}

// Import records the complete durable image request and returns the configured result.
func (backend *recordingImageBackend) Import(_ context.Context, request imageapi.ImportRequest) (imageapi.Result, error) {
	backend.importCalls++
	backend.importRequest = request
	return backend.importResult, backend.importError
}

// EnsureWithInventory records the immutable digest and returns the configured
// Image plus its authoritative path-free storage observation.
func (backend *recordingImageBackend) EnsureWithInventory(_ context.Context, digest string) (domain.Image, imageapi.Inventory, error) {
	backend.ensureCalls++
	backend.ensureDigest = digest
	return backend.image, backend.ensureInventory, backend.ensureError
}

// Get records the mutually exclusive selector and returns the configured Image.
func (backend *recordingImageBackend) Get(_ context.Context, selector imageapi.Selector) (domain.Image, error) {
	backend.getCalls++
	backend.getSelector = selector
	return backend.image, backend.getError
}

// List records deterministic pagination input and returns the configured page.
func (backend *recordingImageBackend) List(_ context.Context, after string, limit int) ([]domain.Image, bool, error) {
	backend.listCalls++
	backend.listAfter = after
	backend.listLimit = limit
	return backend.page, backend.listMore, backend.listError
}

// Remove records operation identity and selector and returns the configured result.
func (backend *recordingImageBackend) Remove(_ context.Context, operationID operation.OperationID, selector imageapi.Selector) (imageapi.Result, error) {
	backend.removeCalls++
	backend.removeOperation = operationID
	backend.removeSelector = selector
	return backend.removeResult, backend.removeError
}

// TestImageServiceAdapterProjectsAndDelegates verifies every M4A method crosses
// the adapter as structured data and returns validated path-free DTOs.
func TestImageServiceAdapterProjectsAndDelegates(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	first := imageForAdapterTest(t, 'a', []string{"registry.example/demo:latest"})
	second := imageForAdapterTest(t, 'e', nil)
	importOperation := imageOperationForAdapterTest(t, "operation-image-import", operation.TypeImport, first.Digest())
	removeOperation := imageOperationForAdapterTest(t, "operation-image-remove", operation.TypeDelete, first.Digest())
	backend := &recordingImageBackend{
		image:           first,
		ensureInventory: imageapi.Inventory{ContentLogicalBytes: 365, ContentUniqueBytes: 365, UnpackedApparentBytes: 64, UnpackedAllocatedBytes: 4096, UnpackedInodes: 2},
		page:            []domain.Image{first, second},
		listMore:        true,
		importResult:    imageapi.Result{Resolution: operation.ResolutionNew, Operation: importOperation, Image: imagePointerForAdapterTest(first)},
		removeResult:    imageapi.Result{Resolution: operation.ResolutionNew, Operation: removeOperation},
	}
	service, err := newServiceWithImages(&recordingMutator{}, coordinator, NewLogRegistry(), backend)
	if err != nil {
		t.Fatalf("newServiceWithImages() error = %v", err)
	}

	mutationContext := v1.RequestContext{RequestID: "request-image-mutation", OperationID: "operation-image-import"}
	importResponse, err := service.ImportImage(context.Background(), mutationContext, v1.ImportImageRequest{
		LayoutID: "layout-demo", ManifestDigest: first.Digest(), Reference: "registry.example/demo:latest",
	})
	if err != nil {
		t.Fatalf("ImportImage() error = %v", err)
	}
	if err := importResponse.Validate(); err != nil {
		t.Fatalf("ImportImage() response invalid: %v", err)
	}
	if backend.importRequest.OperationID != "operation-image-import" || backend.importRequest.LayoutID != "layout-demo" ||
		backend.importRequest.ExpectedDigest != first.Digest() || backend.importRequest.Reference != "registry.example/demo:latest" {
		t.Fatalf("Import() request = %#v", backend.importRequest)
	}
	if importResponse.Operation == nil || len(importResponse.Operation.Response) != 0 || importResponse.Image.Digest != first.Digest() {
		t.Fatalf("ImportImage() response = %#v", importResponse)
	}

	readContext := v1.RequestContext{RequestID: "request-image-read"}
	ensureResponse, err := service.EnsureImage(context.Background(), readContext, v1.EnsureImageRequest{Digest: first.Digest()})
	if err != nil {
		t.Fatalf("EnsureImage() error = %v", err)
	}
	if ensureResponse.Operation != nil || backend.ensureDigest != first.Digest() || ensureResponse.Inventory == nil || ensureResponse.Inventory.ContentLogicalBytes != 365 {
		t.Fatalf("EnsureImage() response/request = %#v / %q", ensureResponse, backend.ensureDigest)
	}

	getResponse, err := service.GetImage(context.Background(), readContext, v1.GetImageRequest{Reference: "registry.example/demo:latest"})
	if err != nil {
		t.Fatalf("GetImage() error = %v", err)
	}
	if backend.getSelector.Reference != "registry.example/demo:latest" || backend.getSelector.Digest != "" {
		t.Fatalf("Get() selector = %#v", backend.getSelector)
	}
	getResponse.Image.References[0] = "caller-mutated"
	if backend.image.References[0] != "registry.example/demo:latest" {
		t.Fatalf("GetImage() projection aliased backend Image: %#v", backend.image.References)
	}

	afterDigest := imageDigestForAdapterTest('`')
	listResponse, err := service.ListImages(context.Background(), readContext, v1.ListImagesRequest{AfterDigest: afterDigest, Limit: 2})
	if err != nil {
		t.Fatalf("ListImages() error = %v", err)
	}
	if err := listResponse.Validate(); err != nil {
		t.Fatalf("ListImages() response invalid: %v", err)
	}
	if backend.listAfter != afterDigest || backend.listLimit != 2 || !listResponse.HasMore || listResponse.NextAfterDigest != second.Digest() {
		t.Fatalf("ListImages() page/request = %#v / after=%q limit=%d", listResponse, backend.listAfter, backend.listLimit)
	}

	mutationContext.OperationID = "operation-image-remove"
	removeResponse, err := service.RemoveImage(context.Background(), mutationContext, v1.RemoveImageRequest{Digest: first.Digest()})
	if err != nil {
		t.Fatalf("RemoveImage() error = %v", err)
	}
	if err := removeResponse.Validate(); err != nil {
		t.Fatalf("RemoveImage() response invalid: %v", err)
	}
	if backend.removeOperation != "operation-image-remove" || backend.removeSelector.Digest != first.Digest() ||
		removeResponse.Operation.Target.ID != first.Digest() {
		t.Fatalf("Remove() request/response = %q %#v / %#v", backend.removeOperation, backend.removeSelector, removeResponse)
	}
}

// TestImageServiceAdapterProjectsAbsentReferenceNoop verifies the public
// adapter preserves the selector target used to make a missing-reference retry
// stable instead of misreporting it as a content digest.
func TestImageServiceAdapterProjectsAbsentReferenceNoop(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	reference := "registry.example/demo:missing"
	value := imageOperationForAdapterTest(t, "operation-image-remove-missing", operation.TypeDelete, imageDigestForAdapterTest('a'))
	value.Target = operation.Target{Kind: operation.TargetImageReference, ID: reference}
	value.Result = operation.ResultNoop
	if err := value.Validate(); err != nil {
		t.Fatalf("missing-reference operation invalid: %v", err)
	}
	backend := &recordingImageBackend{removeResult: imageapi.Result{Resolution: operation.ResolutionNew, Operation: value}}
	service, err := newServiceWithImages(&recordingMutator{}, coordinator, NewLogRegistry(), backend)
	if err != nil {
		t.Fatalf("newServiceWithImages() error = %v", err)
	}
	response, err := service.RemoveImage(context.Background(), v1.RequestContext{
		RequestID: "request-image-remove-missing", OperationID: "operation-image-remove-missing",
	}, v1.RemoveImageRequest{Reference: reference})
	if err != nil {
		t.Fatalf("RemoveImage(missing reference) error = %v", err)
	}
	if response.Operation.Target != (v1.ResourceRef{Kind: "image_reference", ID: reference}) || response.Operation.Result != "noop" {
		t.Fatalf("RemoveImage(missing reference) response = %#v", response)
	}
}

// TestImageServiceAdapterRejectsInvalidDirectCalls verifies adapter validation
// prevents malformed selector, pagination, and mutation data reaching storage.
func TestImageServiceAdapterRejectsInvalidDirectCalls(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	backend := &recordingImageBackend{}
	service, err := newServiceWithImages(&recordingMutator{}, coordinator, NewLogRegistry(), backend)
	if err != nil {
		t.Fatalf("newServiceWithImages() error = %v", err)
	}
	readContext := v1.RequestContext{RequestID: "request-invalid-image-read"}
	mutationContext := v1.RequestContext{RequestID: "request-invalid-image-mutation", OperationID: "operation-invalid-image"}

	_, err = service.ImportImage(context.Background(), mutationContext, v1.ImportImageRequest{LayoutID: "../layout"})
	assertV1Error(t, err, v1.CodeInvalidArgument, false)
	_, err = service.EnsureImage(context.Background(), readContext, v1.EnsureImageRequest{Digest: "sha256:not-a-digest"})
	assertV1Error(t, err, v1.CodeInvalidArgument, false)
	_, err = service.GetImage(context.Background(), readContext, v1.GetImageRequest{Digest: imageDigestForAdapterTest('a'), Reference: "demo:latest"})
	assertV1Error(t, err, v1.CodeInvalidArgument, false)
	_, err = service.ListImages(context.Background(), readContext, v1.ListImagesRequest{Limit: maximumImageReadLimit + 1})
	assertV1Error(t, err, v1.CodeInvalidArgument, false)
	_, err = service.RemoveImage(context.Background(), mutationContext, v1.RemoveImageRequest{})
	assertV1Error(t, err, v1.CodeInvalidArgument, false)

	if backend.importCalls+backend.ensureCalls+backend.getCalls+backend.listCalls+backend.removeCalls != 0 {
		t.Fatalf("invalid calls reached image backend: %#v", backend)
	}
}

// TestLegacyServiceReportsImagesUnavailable verifies M3 constructors remain
// source compatible while missing additive image wiring fails explicitly.
func TestLegacyServiceReportsImagesUnavailable(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	service, err := newService(&recordingMutator{}, coordinator, NewLogRegistry())
	if err != nil {
		t.Fatalf("newService() error = %v", err)
	}
	_, err = service.GetImage(context.Background(), v1.RequestContext{RequestID: "request-no-images"}, v1.GetImageRequest{Digest: imageDigestForAdapterTest('a')})
	assertV1Error(t, err, v1.CodeImageUnavailable, false)
}

// TestCreateContainerUsesOnlyAPublishedImageDigest verifies image-backed
// create checks local availability before lifecycle persistence and preserves
// the immutable digest without synthesizing a prepared-rootfs identity.
func TestCreateContainerUsesOnlyAPublishedImageDigest(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	mutations := &recordingMutator{}
	image := imageForAdapterTest(t, 'a', nil)
	backend := &recordingImageBackend{image: image}
	service, err := newServiceWithImages(mutations, coordinator, NewLogRegistry(), backend)
	if err != nil {
		t.Fatalf("newServiceWithImages() error = %v", err)
	}

	_, err = service.CreateContainer(context.Background(), v1.RequestContext{
		RequestID: "request-create-image", OperationID: "operation-create-image",
	}, v1.CreateContainerRequest{
		SandboxID: "sandbox-1", ContainerID: "container-image", AttemptID: "attempt-image",
		Process: v1.ProcessSpec{}, ImageDigest: image.Digest(),
	})
	assertV1Error(t, err, v1.CodeInternal, false)
	if backend.getCalls != 1 || backend.getSelector != (imageapi.Selector{Digest: image.Digest()}) {
		t.Fatalf("image preflight = calls %d selector %#v", backend.getCalls, backend.getSelector)
	}
	if mutations.createContainerCalls != 1 || mutations.lastCreateContainer.ImageDigest != image.Digest() || mutations.lastCreateContainer.RootFS != "" {
		t.Fatalf("lifecycle create request = %#v after %d call(s)", mutations.lastCreateContainer, mutations.createContainerCalls)
	}
	if mutations.lastCreateContainer.Process.Argv != nil {
		t.Fatalf("daemon replaced absent Image argv before the filesystem boundary: %#v", mutations.lastCreateContainer.Process)
	}
}

// TestCreateContainerRejectsAmbiguousFilesystemSourceBeforeDependencies
// verifies source exclusivity is enforced before either image lookup or
// lifecycle mutation can create durable intent.
func TestCreateContainerRejectsAmbiguousFilesystemSourceBeforeDependencies(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	mutations := &recordingMutator{}
	backend := &recordingImageBackend{}
	service, err := newServiceWithImages(mutations, coordinator, NewLogRegistry(), backend)
	if err != nil {
		t.Fatalf("newServiceWithImages() error = %v", err)
	}
	digest := imageDigestForAdapterTest('a')
	process := v1.ProcessSpec{Argv: []string{"/bin/workload"}}
	requests := []v1.CreateContainerRequest{
		{SandboxID: "sandbox-1", ContainerID: "container-none", AttemptID: "attempt-none", Process: process},
		{SandboxID: "sandbox-1", ContainerID: "container-both", AttemptID: "attempt-both", Process: process, ImageDigest: digest, RootFS: "prepared-rootfs-one"},
	}
	for index, request := range requests {
		_, err := service.CreateContainer(context.Background(), v1.RequestContext{
			RequestID: "request-create-exclusive", OperationID: "operation-create-exclusive",
		}, request)
		assertV1Error(t, err, v1.CodeInvalidArgument, false)
		if backend.getCalls != 0 || mutations.createContainerCalls != 0 {
			t.Fatalf("invalid source request %d reached image %d or lifecycle %d time(s)", index, backend.getCalls, mutations.createContainerCalls)
		}
	}
}

// TestCreateContainerRejectsUnavailableImageBeforeMutation verifies a missing,
// incomplete, or inconsistent image cannot create lifecycle intent or acquire
// any Attempt resource.
func TestCreateContainerRejectsUnavailableImageBeforeMutation(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code v1.ErrorCode
	}{
		{name: "missing", err: state.ErrNotFound, code: v1.CodeNotFound},
		{name: "not published", err: imageapi.ErrImageUnavailable, code: v1.CodeImageUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			coordinator, _ := seededCoordinator(t)
			mutations := &recordingMutator{}
			backend := &recordingImageBackend{getError: test.err}
			service, err := newServiceWithImages(mutations, coordinator, NewLogRegistry(), backend)
			if err != nil {
				t.Fatalf("newServiceWithImages() error = %v", err)
			}
			digest := imageDigestForAdapterTest('a')
			_, err = service.CreateContainer(context.Background(), v1.RequestContext{
				RequestID: "request-create-unavailable", OperationID: "operation-create-unavailable",
			}, v1.CreateContainerRequest{
				SandboxID: "sandbox-1", ContainerID: "container-unavailable", AttemptID: "attempt-unavailable",
				Process: v1.ProcessSpec{Argv: []string{"/bin/workload"}}, ImageDigest: digest,
			})
			assertV1Error(t, err, test.code, false)
			if backend.getCalls != 1 || mutations.createContainerCalls != 0 {
				t.Fatalf("preflight calls = %d, lifecycle mutation calls = %d", backend.getCalls, mutations.createContainerCalls)
			}
		})
	}

	t.Run("different published digest", func(t *testing.T) {
		coordinator, _ := seededCoordinator(t)
		mutations := &recordingMutator{}
		backend := &recordingImageBackend{image: imageForAdapterTest(t, 'b', nil)}
		service, err := newServiceWithImages(mutations, coordinator, NewLogRegistry(), backend)
		if err != nil {
			t.Fatalf("newServiceWithImages() error = %v", err)
		}
		_, err = service.CreateContainer(context.Background(), v1.RequestContext{
			RequestID: "request-create-mismatch", OperationID: "operation-create-mismatch",
		}, v1.CreateContainerRequest{
			SandboxID: "sandbox-1", ContainerID: "container-mismatch", AttemptID: "attempt-mismatch",
			Process: v1.ProcessSpec{Argv: []string{"/bin/workload"}}, ImageDigest: imageDigestForAdapterTest('a'),
		})
		assertV1Error(t, err, v1.CodeInternal, false)
		if mutations.createContainerCalls != 0 {
			t.Fatalf("mismatched image reached lifecycle mutation %d time(s)", mutations.createContainerCalls)
		}
	})
}

// TestMapImageErrorsUsesStableV1Vocabulary verifies first-call and replay-safe
// image failures never expose filesystem diagnostics or unstable code choices.
func TestMapImageErrorsUsesStableV1Vocabulary(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		code      v1.ErrorCode
		retryable bool
	}{
		{name: "persisted invalid content", err: &imageapi.OperationFailure{Reason: operation.ReasonInvalidRequest, Kind: imageapi.FailureKindContentInvalid, Message: "/private/layout/blob"}, code: v1.CodeContentInvalid},
		{name: "persisted unavailable", err: &imageapi.OperationFailure{Reason: operation.ReasonPrecondition, Kind: imageapi.FailureKindImageUnavailable, Message: "/private/content"}, code: v1.CodeImageUnavailable},
		{name: "persisted reference conflict", err: &imageapi.OperationFailure{Reason: operation.ReasonConflict, Kind: imageapi.FailureKindConflict, Message: "/private/reference"}, code: v1.CodeConflict},
		{name: "persisted retained use", err: &imageapi.OperationFailure{Reason: operation.ReasonPrecondition, Kind: imageapi.FailureKindConflict, Message: "/private/snapshot"}, code: v1.CodeFailedPrecondition},
		{name: "raw layout", err: imageapi.ErrInvalidLayout, code: v1.CodeContentInvalid},
		{name: "raw content mismatch", err: content.ErrContentMismatch, code: v1.CodeContentInvalid},
		{name: "raw corrupt chain", err: unpack.ErrCorrupt, code: v1.CodeContentInvalid},
		{name: "raw invalid layer", err: unpack.ErrInvalidLayer, code: v1.CodeContentInvalid},
		{name: "raw unavailable", err: imageapi.ErrImageUnavailable, code: v1.CodeImageUnavailable},
		{name: "unavailable wrapping state absence", err: errors.Join(imageapi.ErrImageUnavailable, state.ErrNotFound), code: v1.CodeImageUnavailable},
		{name: "raw durability", err: content.ErrDurability, code: v1.CodeUnavailable, retryable: true},
		{name: "absent image", err: state.ErrNotFound, code: v1.CodeNotFound},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mapped := MapError(test.err)
			assertV1Error(t, mapped, test.code, test.retryable)
			if strings.Contains(mapped.Error(), "/private/") {
				t.Fatalf("MapError() leaked private diagnostic: %v", mapped)
			}
		})
	}
}

// imageForAdapterTest constructs one valid single-layer available Image with deterministic identities.
func imageForAdapterTest(t *testing.T, manifestByte byte, references []string) domain.Image {
	t.Helper()
	value := domain.Image{
		SchemaVersion: domain.SchemaVersion,
		Manifest: domain.ImageDescriptor{
			MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: imageDigestForAdapterTest(manifestByte), Size: 101,
		},
		Config: domain.ImageDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json", Digest: imageDigestForAdapterTest(manifestByte + 1), Size: 53,
		},
		Layers: []domain.ImageDescriptor{{
			MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: imageDigestForAdapterTest(manifestByte + 2), Size: 211,
		}},
		DiffIDs:      []string{imageDigestForAdapterTest(manifestByte + 3)},
		ChainID:      imageDigestForAdapterTest(manifestByte + 3),
		References:   append([]string(nil), references...),
		OS:           "linux",
		Architecture: "amd64",
		Availability: domain.ImageAvailabilityAvailable,
		CreatedAt:    time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC),
	}
	if err := value.Validate(); err != nil {
		t.Fatalf("test Image invalid: %v", err)
	}
	return value
}

// imageOperationForAdapterTest constructs one valid terminal image operation for projection tests.
func imageOperationForAdapterTest(t *testing.T, id string, operationType operation.Type, digest string) operation.Operation {
	t.Helper()
	fingerprint, err := operation.CanonicalRequestFingerprint(struct {
		ID string `json:"id"`
	}{ID: id})
	if err != nil {
		t.Fatalf("CanonicalRequestFingerprint() error = %v", err)
	}
	value := operation.Operation{
		SchemaVersion: operation.SchemaVersion,
		ID:            operation.OperationID(id),
		Type:          operationType,
		Target:        operation.Target{Kind: operation.TargetImage, ID: digest},
		Fingerprint:   fingerprint,
		State:         operation.StateSucceeded,
		Stage:         operation.StageComplete,
		Result:        operation.ResultSucceeded,
		Reason:        operation.ReasonNone,
		Response:      []byte(`{"schema_version":1}`),
	}
	if err := value.Validate(); err != nil {
		t.Fatalf("test operation invalid: %v", err)
	}
	return value
}

// imageDigestForAdapterTest creates one canonical SHA-256 digest from a repeated hexadecimal byte.
func imageDigestForAdapterTest(value byte) string {
	const hexadecimal = "0123456789abcdef"
	return "sha256:" + strings.Repeat(string(hexadecimal[int(value)%len(hexadecimal)]), 64)
}

// imagePointerForAdapterTest returns an independent Image pointer for a mutation result.
func imagePointerForAdapterTest(value domain.Image) *domain.Image {
	clone := value.Clone()
	return &clone
}

// TestImageBackendConstructionRequiresCoordinator verifies additive internal
// construction cannot silently accept an absent image coordinator.
func TestImageBackendConstructionRequiresCoordinator(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	_, err := newServiceWithImages(&recordingMutator{}, coordinator, NewLogRegistry(), nil)
	if err == nil {
		t.Fatal("newServiceWithImages(nil) error = nil")
	}
}
