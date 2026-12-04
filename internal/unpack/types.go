// Package unpack materializes verified OCI filesystem layers into immutable,
// content-addressed chain directories. It intentionally owns no image
// references or snapshots.
package unpack

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// MediaTypeOCILayerGzip is the OCI gzip-compressed filesystem layer type.
	MediaTypeOCILayerGzip = "application/vnd.oci.image.layer.v1.tar+gzip"
	// MediaTypeOCILayerTar is the explicitly supported uncompressed OCI layer type.
	MediaTypeOCILayerTar = "application/vnd.oci.image.layer.v1.tar"
	// MediaTypeOCILayerNonDistributableGzip is the OCI gzip layer variant restricted from distribution.
	MediaTypeOCILayerNonDistributableGzip = "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
	// MediaTypeOCILayerNonDistributableTar is the OCI uncompressed layer variant restricted from distribution.
	MediaTypeOCILayerNonDistributableTar = "application/vnd.oci.image.layer.nondistributable.v1.tar"
	// metadataSchemaVersion identifies the on-disk unpacked-chain metadata format.
	metadataSchemaVersion uint32 = 1
)

var (
	// ErrNotFound reports a requested published chain that does not exist.
	ErrNotFound = errors.New("unpacked chain not found")
	// ErrInUse reports removal of a chain that still has a published child.
	ErrInUse = errors.New("unpacked chain has published children")
	// ErrCorrupt reports a managed chain whose metadata or immutable rootfs no longer verifies.
	ErrCorrupt = errors.New("unpacked chain is corrupt")
	// ErrConflict reports an existing chain path with a different immutable identity.
	ErrConflict = errors.New("unpacked chain conflicts with requested identity")
	// ErrDurability reports a synchronization failure after a chain mutation may already be visible.
	ErrDurability = errors.New("unpacked chain durability is uncertain")
	// ErrInvalidLayer reports malformed tar/gzip bytes, a diffID mismatch, or unsafe layer filesystem semantics.
	ErrInvalidLayer = errors.New("invalid OCI filesystem layer")
)

// Chain describes one fully materialized immutable filesystem view.
type Chain struct {
	ID             string
	ParentID       string
	DiffID         string
	DescriptorID   string
	DescriptorSize int64
	MediaType      string
	RootFS         string
}

// Usage reports unique-inode storage occupied by one fully materialized chain
// rootfs; apparent and allocated bytes deliberately exclude shared content blobs.
type Usage struct {
	ApparentBytes  uint64
	AllocatedBytes uint64
	Inodes         uint64
}

// RecoverReport records only stale staging directories that this unpacker removed.
type RecoverReport struct {
	RemovedStaging int
}

// validSHA256Digest validates the narrow SHA-256 digest syntax used for diff and chain identities.
func validSHA256Digest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	for _, character := range value[len("sha256:"):] {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}

// chainHex returns the filesystem-safe hexadecimal portion of a validated chain identity.
func chainHex(chainID string) (string, error) {
	if !validSHA256Digest(chainID) {
		return "", fmt.Errorf("chain ID %q must be a sha256 digest", chainID)
	}
	return strings.TrimPrefix(chainID, "sha256:"), nil
}

// mediaTypeCompression identifies the only compression encodings that this package will interpret.
func mediaTypeCompression(mediaType string) (gzip bool, err error) {
	switch mediaType {
	case MediaTypeOCILayerGzip, MediaTypeOCILayerNonDistributableGzip:
		return true, nil
	case MediaTypeOCILayerTar, MediaTypeOCILayerNonDistributableTar:
		return false, nil
	default:
		return false, fmt.Errorf("unsupported OCI layer media type %q", mediaType)
	}
}
