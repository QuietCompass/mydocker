package v1

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestImportImageRequestValidation verifies configured source IDs, optional digests, and mutable references remain bounded and unambiguous.
func TestImportImageRequestValidation(t *testing.T) {
	digest := testImageDigest('a')
	if err := (ImportImageRequest{LayoutID: "fixture", ManifestDigest: digest, Reference: "example.test/app:v1"}).Validate(); err != nil {
		t.Fatalf("valid ImportImageRequest: %v", err)
	}
	invalid := []ImportImageRequest{
		{},
		{LayoutID: "bad/layout"},
		{LayoutID: "fixture", ManifestDigest: "sha256:ABC"},
		{LayoutID: "fixture", Reference: "bad reference"},
	}
	for index, request := range invalid {
		if err := request.Validate(); err == nil {
			t.Fatalf("invalid request %d was accepted: %#v", index, request)
		}
	}
}

// TestImageResponseValidation verifies descriptor order, platform, availability, references, and digest identity before a client trusts a projection.
func TestImageResponseValidation(t *testing.T) {
	valid := testImageResponse()
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid ImageResponse: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*ImageResponse)
	}{
		{name: "manifest identity", mutate: func(response *ImageResponse) { response.Image.Digest = testImageDigest('f') }},
		{name: "layer diff count", mutate: func(response *ImageResponse) { response.Image.DiffIDs = nil }},
		{name: "chain identity", mutate: func(response *ImageResponse) { response.Image.ChainID = testImageDigest('f') }},
		{name: "reference order", mutate: func(response *ImageResponse) { response.Image.References = []string{"z:v1", "a:v1"} }},
		{name: "platform", mutate: func(response *ImageResponse) { response.Image.OS = "windows" }},
		{name: "architecture bound", mutate: func(response *ImageResponse) { response.Image.Architecture = strings.Repeat("x", 65) }},
		{name: "availability", mutate: func(response *ImageResponse) { response.Image.Availability = "staging" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := testImageResponse()
			test.mutate(&candidate)
			if err := candidate.Validate(); err == nil {
				t.Fatalf("invalid ImageResponse was accepted: %#v", candidate)
			}
		})
	}
}

// TestImageResponseValidationAcceptsDerivedMultiLayerChain verifies the public
// DTO accepts the recursive OCI chain identity for an ordered diff-ID sequence.
func TestImageResponseValidationAcceptsDerivedMultiLayerChain(t *testing.T) {
	response := testImageResponse()
	response.Image.Layers = append(response.Image.Layers, ImageDescriptor{
		MediaType: "application/vnd.oci.image.layer.v1.tar",
		Digest:    testImageDigest('f'),
		Size:      20,
	})
	response.Image.DiffIDs = append(response.Image.DiffIDs, testImageDigest('f'))
	response.Image.ChainID = "sha256:93236dafaa8e1fae893d9a577a60f88d282725ff027dd45a458348f31e35b965"
	if err := response.Validate(); err != nil {
		t.Fatalf("multi-layer ImageResponse.Validate() error = %v", err)
	}
}

// TestImageInventoryValidation verifies path-free storage accounting preserves
// non-zero content and unique-byte/inode bounds without assuming block density.
func TestImageInventoryValidation(t *testing.T) {
	valid := testImageResponse()
	valid.Inventory = &ImageInventory{
		ContentLogicalBytes: 190, ContentUniqueBytes: 190,
		UnpackedApparentBytes: 0, UnpackedAllocatedBytes: 0, UnpackedInodes: 1,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid inventory: %v", err)
	}
	for name, inventory := range map[string]ImageInventory{
		"zero logical":           {ContentUniqueBytes: 1, UnpackedInodes: 1},
		"unique exceeds logical": {ContentLogicalBytes: 1, ContentUniqueBytes: 2, UnpackedInodes: 1},
		"zero inodes":            {ContentLogicalBytes: 1, ContentUniqueBytes: 1},
	} {
		t.Run(name, func(t *testing.T) {
			response := testImageResponse()
			response.Inventory = &inventory
			if err := response.Validate(); err == nil {
				t.Fatalf("invalid inventory was accepted: %#v", inventory)
			}
		})
	}
}

// TestImageListResponseValidation verifies deterministic digest pagination and exact continuation-key semantics.
func TestImageListResponseValidation(t *testing.T) {
	first := testImageResponse().Image
	second := first
	second.Digest = testImageDigest('b')
	second.Manifest.Digest = second.Digest
	page := ImageListResponse{Images: []Image{first, second}, NextAfterDigest: second.Digest, HasMore: true}
	if err := page.Validate(); err != nil {
		t.Fatalf("valid ImageListResponse: %v", err)
	}
	page.Images[0], page.Images[1] = page.Images[1], page.Images[0]
	if err := page.Validate(); err == nil {
		t.Fatal("unordered Image page was accepted")
	}
	empty := ImageListResponse{Images: []Image{}, NextAfterDigest: first.Digest}
	if err := empty.Validate(); err == nil {
		t.Fatal("empty Image page with a continuation key was accepted")
	}
}

// TestImageErrorCodeMappings verifies integrity and local-availability failures have stable HTTP and CLI classifications.
func TestImageErrorCodeMappings(t *testing.T) {
	if HTTPStatus(CodeContentInvalid) != http.StatusUnprocessableEntity || ExitStatus(CodeContentInvalid) != 4 {
		t.Fatalf("content_invalid mappings = HTTP %d, exit %d", HTTPStatus(CodeContentInvalid), ExitStatus(CodeContentInvalid))
	}
	if HTTPStatus(CodeImageUnavailable) != http.StatusPreconditionFailed || ExitStatus(CodeImageUnavailable) != 4 {
		t.Fatalf("image_unavailable mappings = HTTP %d, exit %d", HTTPStatus(CodeImageUnavailable), ExitStatus(CodeImageUnavailable))
	}
}

// TestImageReferenceDeleteOperationValidation verifies an already-absent
// mutable selector remains publicly distinguishable from a manifest digest.
func TestImageReferenceDeleteOperationValidation(t *testing.T) {
	reference := "registry.example/team/image:missing"
	value := validResponseOperation("operation-delete-missing-reference", "delete", "image_reference", reference)
	if err := value.Validate(); err != nil {
		t.Fatalf("valid image_reference delete operation: %v", err)
	}
	value.Target.ID = "bad reference"
	if err := value.Validate(); err == nil {
		t.Fatal("image_reference operation accepted whitespace")
	}
}

// testImageResponse constructs the smallest complete available Image projection shared by validation cases.
func testImageResponse() ImageResponse {
	manifest := ImageDescriptor{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: testImageDigest('a'), Size: 100}
	return ImageResponse{Image: Image{
		Digest: manifest.Digest, Manifest: manifest,
		Config:  ImageDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: testImageDigest('c'), Size: 80},
		Layers:  []ImageDescriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: testImageDigest('d'), Size: 10}},
		DiffIDs: []string{testImageDigest('e')}, ChainID: testImageDigest('e'),
		References: []string{"example.test/app:v1"}, OS: "linux", Architecture: "amd64",
		Availability: "available", CreatedAt: time.Unix(1, 0).UTC(),
	}}
}

// testImageDigest returns one canonical SHA-256 spelling using a repeated lowercase hexadecimal digit.
func testImageDigest(character byte) string {
	return "sha256:" + strings.Repeat(string(character), 64)
}
