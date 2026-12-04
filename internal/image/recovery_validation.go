package image

import (
	"context"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/state"
	"mydocker/internal/unpack"
)

// validateRecoveryState checks retained Images against their actual artifacts
// and interprets every storage operation before either inventory can be cleaned.
func (service *Service) validateRecoveryState(ctx context.Context, original imageRecoveryState) error {
	images := make(map[string]bool, len(original.Images))
	for _, record := range original.Images {
		if record.SchemaVersion != state.SchemaVersionV1 || record.Revision == 0 || images[record.Image.Digest()] {
			return fmt.Errorf("invalid or duplicate recovery Image envelope: %w", state.ErrInvalidRecord)
		}
		images[record.Image.Digest()] = true
		if err := service.validateRecoveryImage(ctx, record.Image); err != nil {
			return fmt.Errorf("verify recovery Image %s: %w", record.Image.Digest(), err)
		}
	}
	ops := make(map[operation.OperationID]bool, len(original.Operations))
	for _, record := range original.Operations {
		if ops[record.Operation.ID] {
			return fmt.Errorf("duplicate recovery operation: %w", state.ErrInvalidRecord)
		}
		ops[record.Operation.ID] = true
		if record.HostProfile == state.HostProfileStorageM4A {
			if err := service.validateRecoveryImportOrDelete(ctx, record); err != nil {
				return fmt.Errorf("verify recovery operation %s: %w", record.Operation.ID, err)
			}
		} else if record.Operation.Type == operation.TypeImport || record.Operation.Target.Kind == operation.TargetImage || record.Operation.Target.Kind == operation.TargetImageReference {
			return fmt.Errorf("Image operation has a foreign recovery profile: %w", state.ErrInvalidRecord)
		}
	}
	return ctx.Err()
}

// validateRecoveryImage binds one available state aggregate to the original
// manifest, config, all layer blobs and each ordered immutable unpacked chain.
func (service *Service) validateRecoveryImage(ctx context.Context, value domain.Image) error {
	if err := value.Validate(); err != nil {
		return fmt.Errorf("invalid Image aggregate: %w: %v", state.ErrInvalidRecord, err)
	}
	manifestDescriptor := Descriptor{MediaType: value.Manifest.MediaType, Digest: value.Manifest.Digest, Size: value.Manifest.Size}
	manifestBytes, err := service.readContentBlob(ctx, manifestDescriptor, maximumOCIMetadataBytes)
	if err != nil {
		return err
	}
	manifest, err := ParseManifest(manifestBytes)
	if err != nil {
		return err
	}
	configBytes, err := service.readContentBlob(ctx, manifest.Config, maximumOCIMetadataBytes)
	if err != nil {
		return err
	}
	config, err := ParseConfig(configBytes, len(manifest.Layers))
	if err != nil {
		return err
	}
	if value.Config != manifest.Config.Domain() || !reflect.DeepEqual(value.Layers, imageLayerDescriptors(manifest.Layers)) ||
		!reflect.DeepEqual(value.DiffIDs, config.RootFS.DiffIDs) || value.OS != config.OS || value.Architecture != config.Architecture {
		return fmt.Errorf("Image metadata disagrees with verified OCI bytes: %w", state.ErrInvalidRecord)
	}
	parent := ""
	for index, descriptor := range manifest.Layers {
		if _, err := service.content.Verify(ctx, contentDescriptor(descriptor)); err != nil {
			return err
		}
		id, err := unpack.DeriveChainID(parent, config.RootFS.DiffIDs[index])
		if err != nil {
			return err
		}
		chain, err := service.chains.Get(ctx, id)
		if err != nil {
			return err
		}
		if chain.ID != id || chain.ParentID != parent || chain.DiffID != config.RootFS.DiffIDs[index] {
			return fmt.Errorf("Image ordered chain identity disagrees with OCI config: %w", unpack.ErrCorrupt)
		}
		parent = id
	}
	if value.ChainID != parent {
		return fmt.Errorf("Image final chain disagrees with OCI config: %w", state.ErrInvalidRecord)
	}
	return nil
}

// validateRecoveryImportOrDelete requires exact private intent bindings for
// active imports and validates terminal history without requiring removed Images
// or their former external layout sources to remain available.
func (service *Service) validateRecoveryImportOrDelete(ctx context.Context, record state.OperationRecord) error {
	op := record.Operation
	invalid := func(message string) error { return fmt.Errorf("%s: %w", message, state.ErrInvalidRecord) }
	if record.SchemaVersion != state.SchemaVersionV1 || record.Revision == 0 || len(record.Receipts) != 0 || len(record.Releases) != 0 || len(record.Rollback) != 0 || record.RollbackCause != nil || record.OOMBaseline != nil || record.KillEscalationDeadline != nil {
		return invalid("invalid storage recovery envelope")
	}
	if err := op.Validate(); err != nil {
		return invalid("invalid storage operation")
	}
	if (op.Type != operation.TypeImport && op.Type != operation.TypeDelete) || (op.Type == operation.TypeImport && op.Target.Kind != operation.TargetImage) ||
		(op.Type == operation.TypeDelete && op.Target.Kind != operation.TargetImage && op.Target.Kind != operation.TargetImageReference) {
		return invalid("invalid storage operation type or target")
	}
	response, err := decodeDurableResponse(op.Response)
	if err != nil {
		return err
	}
	if op.State.Active() {
		if op.Type != operation.TypeImport || op.State != operation.StateRunning || importStageRank(op.Stage) < 0 || importStageRank(op.Stage) > 3 || response.Intent == nil || response.Image != nil || response.Failure != nil || response.Removed {
			return invalid("active import has no complete recovery intent")
		}
		intent := response.Intent
		fingerprint, err := operation.CanonicalRequestFingerprint(importSemantic{LayoutID: intent.LayoutID, ExpectedDigest: intent.ExpectedDigest, Reference: intent.Reference})
		if err != nil {
			return err
		}
		if !fingerprint.Equal(op.Fingerprint) || intent.ManifestDigest != op.Target.ID || (intent.ExpectedDigest != "" && intent.ExpectedDigest != intent.ManifestDigest) {
			return invalid("active import intent does not match its original binding")
		}
		_, _, err = service.verifyLayoutSelection(ctx, intent.LayoutID, intent.ManifestDigest)
		return err
	}
	if response.Intent != nil {
		return invalid("terminal storage operation retained active intent")
	}
	if op.State == operation.StateFailed {
		if response.Failure == nil || response.Image != nil || response.Removed || response.Failure.Reason != op.Reason {
			return invalid("terminal storage failure disagrees with its result")
		}
		return nil
	}
	if response.Failure != nil || (op.Type == operation.TypeImport && (response.Image == nil || response.Removed || response.Image.Digest() != op.Target.ID)) || (op.Type == operation.TypeDelete && response.Image != nil) {
		return invalid("terminal storage success disagrees with its result")
	}
	return nil
}
