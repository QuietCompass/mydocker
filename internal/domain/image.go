package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	// ImageAvailabilityAvailable means every referenced blob and the immutable unpacked chain were verified before publication.
	ImageAvailabilityAvailable ImageAvailability = "available"
	sha256DigestPrefix                           = "sha256:"
	sha256HexLength                              = 64
	maximumImageReferenceBytes                   = 512
)

// ImageAvailability is the bounded publication state exposed for an Image record.
// M4A persists only fully available Images; staging progress remains operation state.
type ImageAvailability string

// Valid reports whether the availability value can be persisted by the M4A model.
func (availability ImageAvailability) Valid() bool {
	return availability == ImageAvailabilityAvailable
}

// ImageDescriptor identifies one verified OCI object without exposing its host path.
type ImageDescriptor struct {
	MediaType string `json:"media_type"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

// Validate rejects descriptors that cannot identify one finite SHA-256 content blob.
func (descriptor ImageDescriptor) Validate(field string) error {
	if strings.TrimSpace(descriptor.MediaType) == "" || strings.TrimSpace(descriptor.MediaType) != descriptor.MediaType ||
		strings.ContainsRune(descriptor.MediaType, '\x00') || len(descriptor.MediaType) > 256 {
		return NewError(CodeInvalidArgument, field+".media_type", "must be non-empty, bounded, and contain no NUL")
	}
	if err := ValidateSHA256Digest(field+".digest", descriptor.Digest); err != nil {
		return err
	}
	if descriptor.Size < 0 {
		return NewError(CodeInvalidArgument, field+".size", "must not be negative")
	}
	return nil
}

// Image is the durable M4A publication that binds references to one immutable manifest and unpacked filesystem chain.
type Image struct {
	SchemaVersion uint32            `json:"schema_version"`
	Manifest      ImageDescriptor   `json:"manifest"`
	Config        ImageDescriptor   `json:"config"`
	Layers        []ImageDescriptor `json:"layers"`
	DiffIDs       []string          `json:"diff_ids"`
	ChainID       string            `json:"chain_id"`
	References    []string          `json:"references"`
	OS            string            `json:"os"`
	Architecture  string            `json:"architecture"`
	Availability  ImageAvailability `json:"availability"`
	CreatedAt     time.Time         `json:"created_at"`
}

// Digest returns the immutable manifest digest used as the Image record identity.
func (image Image) Digest() string {
	return image.Manifest.Digest
}

// Clone returns an Image whose descriptor and reference slices do not alias the source.
func (image Image) Clone() Image {
	clone := image
	clone.Layers = append([]ImageDescriptor(nil), image.Layers...)
	clone.DiffIDs = append([]string(nil), image.DiffIDs...)
	clone.References = append([]string(nil), image.References...)
	return clone
}

// Validate enforces immutable digest, ordered layer, platform, availability, and canonical reference invariants.
func (image Image) Validate() error {
	if image.SchemaVersion != SchemaVersion {
		return NewError(CodeInvalidArgument, "image.schema_version", "is unsupported")
	}
	if err := image.Manifest.Validate("image.manifest"); err != nil {
		return err
	}
	if err := image.Config.Validate("image.config"); err != nil {
		return err
	}
	if len(image.Layers) == 0 || len(image.Layers) != len(image.DiffIDs) {
		return NewError(CodeInvalidArgument, "image.layers", "must contain one diff ID for every ordered layer")
	}
	for index, layer := range image.Layers {
		if err := layer.Validate(fmt.Sprintf("image.layers[%d]", index)); err != nil {
			return err
		}
		if err := ValidateSHA256Digest(fmt.Sprintf("image.diff_ids[%d]", index), image.DiffIDs[index]); err != nil {
			return err
		}
	}
	if err := ValidateSHA256Digest("image.chain_id", image.ChainID); err != nil {
		return err
	}
	if expected := deriveImageChainID(image.DiffIDs); image.ChainID != expected {
		return NewError(CodeInvalidArgument, "image.chain_id", "must equal the chain ID derived from the ordered diff IDs")
	}
	if image.OS != "linux" {
		return NewError(CodeInvalidArgument, "image.os", "M4A supports only linux images")
	}
	if strings.TrimSpace(image.Architecture) == "" || strings.TrimSpace(image.Architecture) != image.Architecture ||
		strings.ContainsRune(image.Architecture, '\x00') || len(image.Architecture) > 64 {
		return NewError(CodeInvalidArgument, "image.architecture", "must be non-empty, bounded, and contain no NUL")
	}
	if !image.Availability.Valid() {
		return NewError(CodeInvalidArgument, "image.availability", "must be available")
	}
	if image.CreatedAt.IsZero() {
		return NewError(CodeInvalidArgument, "image.created_at", "must contain the publication time")
	}
	previous := ""
	for index, reference := range image.References {
		if err := ValidateImageReference(fmt.Sprintf("image.references[%d]", index), reference); err != nil {
			return err
		}
		if index > 0 && reference <= previous {
			return NewError(CodeInvalidArgument, "image.references", "must be strictly sorted and unique")
		}
		previous = reference
	}
	return nil
}

// deriveImageChainID folds validated diff IDs in order using the OCI chain ID
// rule; an empty input has no representable chain identity.
func deriveImageChainID(diffIDs []string) string {
	if len(diffIDs) == 0 {
		return ""
	}
	chainID := diffIDs[0]
	for _, diffID := range diffIDs[1:] {
		digest := sha256.Sum256([]byte(chainID + " " + diffID))
		chainID = sha256DigestPrefix + hex.EncodeToString(digest[:])
	}
	return chainID
}

// WithReference returns a canonical clone containing reference exactly once.
func (image Image) WithReference(reference string) (Image, error) {
	if err := ValidateImageReference("reference", reference); err != nil {
		return Image{}, err
	}
	clone := image.Clone()
	index := sort.SearchStrings(clone.References, reference)
	if index < len(clone.References) && clone.References[index] == reference {
		return clone, nil
	}
	clone.References = append(clone.References, "")
	copy(clone.References[index+1:], clone.References[index:])
	clone.References[index] = reference
	if err := clone.Validate(); err != nil {
		return Image{}, err
	}
	return clone, nil
}

// WithoutReference returns a canonical clone without reference and reports whether a mapping changed.
func (image Image) WithoutReference(reference string) (Image, bool, error) {
	if err := ValidateImageReference("reference", reference); err != nil {
		return Image{}, false, err
	}
	clone := image.Clone()
	index := sort.SearchStrings(clone.References, reference)
	if index >= len(clone.References) || clone.References[index] != reference {
		return clone, false, nil
	}
	clone.References = append(clone.References[:index], clone.References[index+1:]...)
	if err := clone.Validate(); err != nil {
		return Image{}, false, err
	}
	return clone, true, nil
}

// ValidateSHA256Digest accepts only the lowercase, algorithm-qualified digest subset implemented by M4A.
func ValidateSHA256Digest(field, digest string) error {
	if !strings.HasPrefix(digest, sha256DigestPrefix) || len(digest) != len(sha256DigestPrefix)+sha256HexLength {
		return NewError(CodeInvalidArgument, field, "must use sha256 followed by 64 lowercase hexadecimal characters")
	}
	for _, character := range digest[len(sha256DigestPrefix):] {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return NewError(CodeInvalidArgument, field, "must use lowercase hexadecimal")
		}
	}
	return nil
}

// ValidateImageReference rejects ambiguous or unbounded mutable image reference keys while allowing registry-style separators.
func ValidateImageReference(field, reference string) error {
	if reference == "" || strings.TrimSpace(reference) != reference || len(reference) > maximumImageReferenceBytes {
		return NewError(CodeInvalidArgument, field, "must be non-empty without surrounding whitespace and no longer than 512 bytes")
	}
	for _, character := range reference {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return NewError(CodeInvalidArgument, field, "must not contain whitespace or control characters")
		}
	}
	return nil
}
