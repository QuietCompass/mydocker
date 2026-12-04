//go:build linux

package filesystem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"mydocker/internal/bundle"
	"mydocker/internal/content"
	"mydocker/internal/domain"
	imageapi "mydocker/internal/image"
	providerapi "mydocker/internal/provider"
)

// ImageResolver exposes actual immutable OCI verification without opening any
// Snapshot allocator, mount manager or Bundle producer in the daemon. Dedicated
// Executor nodes give mutable ownership exclusively to the live storage actor.
type ImageResolver struct {
	images ImageStore
	blobs  content.BlobReader
}

// NewImageResolver requires the real image inventory and content reader. It has
// no creation, cleanup or runtime effects and cannot implement FilesystemProvider.
func NewImageResolver(images ImageStore, blobs content.BlobReader) (*ImageResolver, error) {
	if images == nil || blobs == nil {
		return nil, errors.New("image resolution requires verified image and blob dependencies")
	}
	return &ImageResolver{images: images, blobs: blobs}, nil
}

// ResolveProcess verifies the complete immutable OCI input before merging its
// structured process defaults. Executor admission separately demands equality
// with the explicitly approved argv, cwd and ordered environment.
func (resolver *ImageResolver) ResolveProcess(ctx context.Context, request providerapi.ImageProcessRequest) (domain.ProcessSpec, error) {
	if ctx == nil {
		return domain.ProcessSpec{}, providerapi.MarkNoEffect(errors.New("image resolution requires context"))
	}
	if err := ctx.Err(); err != nil {
		return domain.ProcessSpec{}, providerapi.MarkNoEffect(err)
	}
	if err := request.Validate(); err != nil {
		return domain.ProcessSpec{}, providerapi.MarkNoEffect(err)
	}
	image, _, err := resolver.images.EnsureWithInventory(ctx, request.ImageDigest)
	if err != nil {
		return domain.ProcessSpec{}, providerapi.MarkNoEffect(err)
	}
	if image.Digest() != request.ImageDigest {
		return domain.ProcessSpec{}, providerapi.MarkNoEffect(errors.New("image service returned a different manifest digest"))
	}
	defaults, err := resolver.imageDefaults(ctx, image)
	if err != nil {
		return domain.ProcessSpec{}, providerapi.MarkNoEffect(err)
	}
	process, _, err := bundle.MergeProcess(defaults, request.Process)
	if err != nil {
		return domain.ProcessSpec{}, providerapi.MarkNoEffect(err)
	}
	return process, nil
}

// ResolveExecutorImage reuses actual immutable verification and returns exact
// defaults bytes only when the resolved process still matches the full binding.
func (resolver *ImageResolver) ResolveExecutorImage(ctx context.Context, request providerapi.ExecutorImageRequest) (providerapi.ExecutorImageResolution, error) {
	if ctx == nil {
		return providerapi.ExecutorImageResolution{}, providerapi.MarkNoEffect(errors.New("Executor image resolution requires a context"))
	}
	if err := ctx.Err(); err != nil {
		return providerapi.ExecutorImageResolution{}, providerapi.MarkNoEffect(err)
	}
	if err := request.Validate(); err != nil {
		return providerapi.ExecutorImageResolution{}, providerapi.MarkNoEffect(err)
	}
	image, _, err := resolver.images.EnsureWithInventory(ctx, request.Image.ImageDigest)
	if err != nil {
		return providerapi.ExecutorImageResolution{}, providerapi.MarkNoEffect(err)
	}
	if image.Digest() != request.Image.ImageDigest {
		return providerapi.ExecutorImageResolution{}, providerapi.MarkNoEffect(errors.New("Executor Image lookup changed manifest digest"))
	}
	defaults, err := resolver.imageDefaults(ctx, image)
	if err != nil {
		return providerapi.ExecutorImageResolution{}, providerapi.MarkNoEffect(err)
	}
	process, _, err := bundle.MergeProcess(defaults, request.Image.Process)
	if err != nil {
		return providerapi.ExecutorImageResolution{}, providerapi.MarkNoEffect(err)
	}
	raw, err := json.Marshal(defaults)
	if err != nil {
		return providerapi.ExecutorImageResolution{}, providerapi.MarkNoEffect(err)
	}
	digest := sha256.Sum256(raw)
	result := providerapi.ExecutorImageResolution{ImageDigest: image.Digest(), ParentChainID: image.ChainID, ImageDefaults: raw, ImageDefaultsSHA256: hex.EncodeToString(digest[:]), Process: process.Clone()}
	if err := result.ValidateFor(request); err != nil {
		return providerapi.ExecutorImageResolution{}, providerapi.MarkNoEffect(err)
	}
	return result, nil
}

// imageDefaults hashes and parses the actual original config reader, checking
// its final Close before returning. Neither cache metadata nor caller defaults
// can substitute for the expected content digest, size and supported OCI fields.
func (resolver *ImageResolver) imageDefaults(ctx context.Context, image domain.Image) (result bundle.ImageDefaults, resultErr error) {
	descriptor := content.Descriptor{MediaType: image.Config.MediaType, Digest: content.Digest(image.Config.Digest), Size: image.Config.Size}
	reader, err := resolver.blobs.Open(ctx, descriptor.Digest)
	if err != nil {
		return bundle.ImageDefaults{}, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, reader.Close())
		if resultErr != nil {
			result = bundle.ImageDefaults{}
		}
	}()
	payload, err := io.ReadAll(io.LimitReader(reader, descriptor.Size+1))
	if err != nil {
		return bundle.ImageDefaults{}, err
	}
	if int64(len(payload)) != descriptor.Size {
		return bundle.ImageDefaults{}, errors.New("verified Image config size changed while reading")
	}
	digest := sha256.Sum256(payload)
	observedDigest := content.Digest("sha256:" + hex.EncodeToString(digest[:]))
	if observedDigest != descriptor.Digest {
		return bundle.ImageDefaults{}, fmt.Errorf("%w: Image config digest is %s, want %s", content.ErrContentMismatch, observedDigest, descriptor.Digest)
	}
	config, err := imageapi.ParseConfig(payload, len(image.Layers))
	if err != nil {
		return bundle.ImageDefaults{}, err
	}
	if config.Process.User != "" {
		return bundle.ImageDefaults{}, errors.New("OCI Image config User is unsupported; use explicit execution security with an empty image User")
	}
	return bundle.ImageDefaults{
		Entrypoint: append([]string(nil), config.Process.Entrypoint...), Cmd: append([]string(nil), config.Process.Cmd...),
		Environment: append([]string(nil), config.Process.Env...), WorkingDirectory: config.Process.WorkingDir,
	}, nil
}
