//go:build linux

package content

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

const sha256Prefix = "sha256:"

var (
	// ErrInvalidDescriptor reports malformed media type, size, or SHA-256 identity input.
	ErrInvalidDescriptor = errors.New("invalid content descriptor")
	// ErrUnsafeRoot reports a content root, managed directory, or path binding that cannot be trusted.
	ErrUnsafeRoot = errors.New("unsafe content root")
	// ErrNotFound reports that a validated digest has no published blob.
	ErrNotFound = errors.New("content blob not found")
	// ErrInvalidBlob reports a published-path entry whose type, owner, mode, link count, or identity is unsafe.
	ErrInvalidBlob = errors.New("invalid published content blob")
	// ErrContentMismatch reports bytes whose size or SHA-256 digest differs from the expected descriptor.
	ErrContentMismatch = errors.New("content bytes do not match descriptor")
	// ErrClosed reports an operation attempted after FileStore.Close.
	ErrClosed = errors.New("content store is closed")
	// ErrDurability reports a synchronization failure after a filesystem mutation may already be visible.
	ErrDurability = errors.New("content durability is uncertain")
	// ErrUnknownInventory refuses recovery with unknown entries or changed original inventory.
	ErrUnknownInventory = errors.New("content recovery inventory is unproven")
)

// Digest is one canonical OCI-style SHA-256 identity in sha256:<lowercase-hex> form.
type Digest string

// ParseDigest validates value and returns its canonical typed identity without normalizing malformed input.
func ParseDigest(value string) (Digest, error) {
	digest := Digest(value)
	if err := digest.Validate(); err != nil {
		return "", err
	}
	return digest, nil
}

// Validate rejects algorithms other than SHA-256 and any non-canonical hexadecimal encoding.
func (digest Digest) Validate() error {
	value := string(digest)
	if !strings.HasPrefix(value, sha256Prefix) {
		return fmt.Errorf("%w: digest must use sha256", ErrInvalidDescriptor)
	}
	encoded := strings.TrimPrefix(value, sha256Prefix)
	if len(encoded) != 64 || !isLowerHex(encoded) {
		return fmt.Errorf("%w: SHA-256 digest must contain 64 lowercase hexadecimal characters", ErrInvalidDescriptor)
	}
	return nil
}

// String returns the already validated-or-caller-supplied textual digest representation.
func (digest Digest) String() string { return string(digest) }

// encoded returns the safe fixed-width path component after validating the algorithm and spelling.
func (digest Digest) encoded() (string, error) {
	if err := digest.Validate(); err != nil {
		return "", err
	}
	return strings.TrimPrefix(string(digest), sha256Prefix), nil
}

// Descriptor is the immutable expected identity, byte size, and non-empty media type for one blob.
type Descriptor struct {
	MediaType string `json:"media_type"`
	Digest    Digest `json:"digest"`
	Size      int64  `json:"size"`
}

// Validate rejects incomplete or persistence-unsafe descriptor input before any filesystem effect.
func (descriptor Descriptor) Validate() error {
	if descriptor.MediaType == "" || strings.ContainsRune(descriptor.MediaType, '\x00') {
		return fmt.Errorf("%w: media type must be non-empty and contain no NUL", ErrInvalidDescriptor)
	}
	if descriptor.Size < 0 {
		return fmt.Errorf("%w: size must be non-negative", ErrInvalidDescriptor)
	}
	if err := descriptor.Digest.Validate(); err != nil {
		return err
	}
	return nil
}

// Info describes one safely opened published blob without exposing its host path as authority.
type Info struct {
	Digest Digest `json:"digest"`
	Size   int64  `json:"size"`
}

// PutResult distinguishes the one successful publisher from callers that reused identical verified content.
type PutResult struct {
	Info   Info `json:"info"`
	Reused bool `json:"reused"`
}

// RecoveryReport counts staging entries removed under the exact store rule and entries deliberately preserved.
type RecoveryReport struct {
	Removed   int `json:"removed"`
	Preserved int `json:"preserved"`
}

// BlobReader is the narrow immutable-content dependency required by image and layer-unpack consumers.
type BlobReader interface {
	Open(context.Context, Digest) (io.ReadCloser, error)
	Stat(context.Context, Digest) (Info, error)
	Verify(context.Context, Descriptor) (Info, error)
}

// BlobWriter is the narrow validated-ingest dependency required by image import.
type BlobWriter interface {
	Put(context.Context, Descriptor, io.Reader) (PutResult, error)
}

// isLowerHex accepts only canonical lowercase hexadecimal path components of caller-selected length.
func isLowerHex(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}
