package domain

import (
	"strings"
	"testing"
	"time"
)

// TestImageValidateAcceptsDerivedChainIDs verifies both the first-layer identity
// rule and the ordered recursive hash used by multi-layer images.
func TestImageValidateAcceptsDerivedChainIDs(t *testing.T) {
	single := testDomainImage([]string{testDomainImageDigest('a')}, testDomainImageDigest('a'))
	if err := single.Validate(); err != nil {
		t.Fatalf("single-layer Image.Validate() error = %v", err)
	}

	multi := testDomainImage(
		[]string{testDomainImageDigest('a'), testDomainImageDigest('b')},
		"sha256:ccd722928bd92476ba1745586fed6e45a102504185ad88cd89e01ff116fd146c",
	)
	if err := multi.Validate(); err != nil {
		t.Fatalf("multi-layer Image.Validate() error = %v", err)
	}
}

// TestImageValidateRejectsMismatchedChainID verifies a syntactically valid
// digest cannot claim a chain identity unrelated to the ordered diff IDs.
func TestImageValidateRejectsMismatchedChainID(t *testing.T) {
	image := testDomainImage(
		[]string{testDomainImageDigest('a'), testDomainImageDigest('b')},
		testDomainImageDigest('f'),
	)
	if err := image.Validate(); err == nil {
		t.Fatal("Image.Validate() accepted a ChainID not derived from DiffIDs")
	}
}

// testDomainImage constructs a complete available Linux image whose layer
// descriptors match the supplied ordered diff-ID count.
func testDomainImage(diffIDs []string, chainID string) Image {
	layers := make([]ImageDescriptor, len(diffIDs))
	for index := range layers {
		layers[index] = ImageDescriptor{
			MediaType: "application/vnd.oci.image.layer.v1.tar",
			Digest:    testDomainImageDigest(byte('d' + index)),
			Size:      int64(index + 1),
		}
	}
	return Image{
		SchemaVersion: SchemaVersion,
		Manifest: ImageDescriptor{
			MediaType: "application/vnd.oci.image.manifest.v1+json",
			Digest:    testDomainImageDigest('c'),
			Size:      100,
		},
		Config: ImageDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    testDomainImageDigest('d'),
			Size:      80,
		},
		Layers:       layers,
		DiffIDs:      append([]string(nil), diffIDs...),
		ChainID:      chainID,
		OS:           "linux",
		Architecture: "amd64",
		Availability: ImageAvailabilityAvailable,
		CreatedAt:    time.Unix(1, 0).UTC(),
	}
}

// testDomainImageDigest returns one canonical SHA-256 spelling using a repeated
// lowercase hexadecimal digit.
func testDomainImageDigest(character byte) string {
	return "sha256:" + strings.Repeat(string(character), 64)
}
