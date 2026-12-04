package provider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"mydocker/internal/domain"
)

// ImageResolver is the dedicated daemon's read-only image authority. It is
// deliberately narrower than FilesystemProvider so constructing it cannot require
// a daemon-owned Snapshot, quota Manager, mount or Bundle lifecycle.
type ImageResolver interface {
	ResolveProcess(context.Context, ImageProcessRequest) (domain.ProcessSpec, error)
	ExecutorImageResolver
}

// ExecutorImageResolver exposes verified image defaults to the actor bundle
// path without using legacy Snapshot/Mount resolvers or exporting host paths.
// Implementations must recheck original config bytes and return no mutated launch.
type ExecutorImageResolver interface {
	ResolveExecutorImage(context.Context, ExecutorImageRequest) (ExecutorImageResolution, error)
}

// ExecutorImageRequest carries already resolved admission for a private image
// view. It is not a new catalog approval or permission to create any storage.
type ExecutorImageRequest struct {
	Image    ImageProcessRequest    `json:"image"`
	Executor domain.ExecutorBinding `json:"executor"`
}

// Validate requires a complete bound Executor and the existing private image
// view before any config read, preserving the original process fingerprint.
func (request ExecutorImageRequest) Validate() error {
	if err := request.Image.Validate(); err != nil {
		return err
	}
	if request.Image.RootfsView == nil || request.Image.RootfsView.Profile != "private-devpts-v1" {
		return errors.New("Executor image resolution requires private image view")
	}
	return request.Executor.ValidateFor(request.Image.ImageDigest, request.Image.Process)
}

// ExecutorImageResolution contains exact internal bundle-default bytes from
// the verified OCI config. The actor must decode their bounded schema and join
// its final merged process to its own retained immutable birth before Build.
type ExecutorImageResolution struct {
	ImageDigest         string             `json:"image_digest"`
	ParentChainID       string             `json:"parent_chain_id"`
	ImageDefaults       json.RawMessage    `json:"image_defaults"`
	ImageDefaultsSHA256 string             `json:"image_defaults_sha256"`
	Process             domain.ProcessSpec `json:"process"`
}

// ValidateFor binds the transport bytes and realized Process to prior admission.
// It does not replace the producer's actual config digest or the actor's originals.
func (resolution ExecutorImageResolution) ValidateFor(request ExecutorImageRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if resolution.ImageDigest != request.Image.ImageDigest {
		return errors.New("Executor image digest changed")
	}
	if err := domain.ValidateSHA256Digest("executor.parent_chain_id", resolution.ParentChainID); err != nil {
		return err
	}
	if len(resolution.ImageDefaults) == 0 || len(resolution.ImageDefaults) > 1<<20 || resolution.ImageDefaults[0] != '{' || !json.Valid(resolution.ImageDefaults) || !bytes.Equal(bytes.TrimSpace(resolution.ImageDefaults), resolution.ImageDefaults) {
		return errors.New("Executor image defaults bytes invalid")
	}
	digest := sha256.Sum256(resolution.ImageDefaults)
	if resolution.ImageDefaultsSHA256 != hex.EncodeToString(digest[:]) {
		return errors.New("Executor image defaults transport digest changed")
	}
	if err := request.Executor.ValidateFor(resolution.ImageDigest, resolution.Process); err != nil {
		return err
	}
	return nil
}
