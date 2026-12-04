package image

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"mydocker/internal/content"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
	"mydocker/internal/unpack"
)

const maximumImageListLimit = 100

// Clock supplies wall facts with a process-local monotonic component for M4A stage evidence.
type Clock interface {
	Now() time.Time
}

// wallClock supplies production time readings without crossing process clock domains.
type wallClock struct{}

// Now returns the current diagnostic wall fact with Go's monotonic component attached.
func (wallClock) Now() time.Time { return time.Now() }

// ContentStore is the verified immutable-blob boundary required by ImageService.
type ContentStore interface {
	content.BlobReader
	content.BlobWriter
	Discover(context.Context) (content.RecoveryDiscovery, error)
	Recover(context.Context) (content.RecoveryReport, error)
}

// ChainStore is the immutable ordered-layer boundary required by ImageService and later M4B consumers.
type ChainStore interface {
	Unpack(context.Context, string, content.Descriptor, string) (unpack.Chain, error)
	Get(context.Context, string) (unpack.Chain, error)
	Verify(context.Context, string) error
	Usage(context.Context, string) (unpack.Usage, error)
	Discover(context.Context) (unpack.RecoveryDiscovery, error)
	Recover(context.Context) (unpack.RecoverReport, error)
}

// ImportRequest binds one durable operation to a configured layout and optional reference.
type ImportRequest struct {
	OperationID    operation.OperationID
	LayoutID       LayoutID
	ExpectedDigest string
	Reference      string
}

// Selector chooses exactly one immutable digest or mutable reference.
type Selector struct {
	Digest    string
	Reference string
}

// Result reports retry resolution, durable operation, and an optional Image publication.
type Result struct {
	Resolution operation.Resolution
	Operation  operation.Operation
	Image      *domain.Image
}

// Inventory is a path-free, authoritative storage observation for one verified
// Image, using compressed descriptor bytes and unique-inode final-chain usage.
type Inventory struct {
	ContentLogicalBytes    uint64
	ContentUniqueBytes     uint64
	UnpackedApparentBytes  uint64
	UnpackedAllocatedBytes uint64
	UnpackedInodes         uint64
}

// Clone returns a Result whose operation response and Image slices do not alias service state.
func (result Result) Clone() Result {
	clone := result
	clone.Operation = result.Operation.Clone()
	if result.Image != nil {
		image := result.Image.Clone()
		clone.Image = &image
	}
	return clone
}

// RecoveryReport summarizes safe staging cleanup and active Image operations reconciled before API serving.
type RecoveryReport struct {
	Content           content.RecoveryReport
	Unpack            unpack.RecoverReport
	OperationsResumed int
}

// Service coordinates OCI layout selection, content ingest, ordered unpack, and atomic Image metadata publication.
type Service struct {
	store   state.Store
	catalog Catalog
	content ContentStore
	chains  ChainStore
	clock   Clock
	locks   *imageTargetLocks
}

// imageTargetLocks serializes mutations of one manifest digest without blocking unrelated imports.
type imageTargetLocks struct {
	mu    sync.Mutex
	locks map[string]*imageTargetLock
}

// imageTargetLock couples one mutex with all current holders and waiters to prevent map-entry ABA overlap.
type imageTargetLock struct {
	mu   sync.Mutex
	refs uint64
}

// importSemantic is the canonical request content bound to an operation ID; resolved target digest remains the operation target.
type importSemantic struct {
	LayoutID       LayoutID `json:"layout_id"`
	ExpectedDigest string   `json:"expected_digest,omitempty"`
	Reference      string   `json:"reference,omitempty"`
}

// removeSemantic is the canonical selector bound to one explicit Image removal operation.
type removeSemantic struct {
	Digest    string `json:"digest,omitempty"`
	Reference string `json:"reference,omitempty"`
}

// durableIntent retains enough configured-source identity to resume an interrupted import without persisting a host path.
type durableIntent struct {
	LayoutID       LayoutID `json:"layout_id"`
	ManifestDigest string   `json:"manifest_digest"`
	ExpectedDigest string   `json:"expected_digest,omitempty"`
	Reference      string   `json:"reference,omitempty"`
}

// durableFailure is the bounded replay-safe failure payload stored inside an operation response.
type durableFailure struct {
	Reason  operation.ReasonClass `json:"reason"`
	Kind    string                `json:"kind"`
	Message string                `json:"message"`
}

// durableResponse is the private version-one Image operation replay payload.
type durableResponse struct {
	SchemaVersion uint32          `json:"schema_version"`
	Intent        *durableIntent  `json:"intent,omitempty"`
	Image         *domain.Image   `json:"image,omitempty"`
	Removed       bool            `json:"removed,omitempty"`
	Failure       *durableFailure `json:"failure,omitempty"`
}

// importArtifacts carries verified OCI metadata from content acquisition into ordered unpack and final publication.
type importArtifacts struct {
	ManifestDescriptor Descriptor
	Manifest           Manifest
	Config             Config
	Chain              unpack.Chain
}

// NewService constructs the production M4A coordinator over explicit durable and filesystem boundaries.
func NewService(store state.Store, catalog Catalog, blobs ContentStore, chains ChainStore) (*Service, error) {
	return NewServiceWithClock(store, catalog, blobs, chains, wallClock{})
}

// NewServiceWithClock constructs an ImageService with deterministic time evidence for fault and replay tests.
func NewServiceWithClock(store state.Store, catalog Catalog, blobs ContentStore, chains ChainStore, clock Clock) (*Service, error) {
	if store == nil || catalog == nil || blobs == nil || chains == nil || clock == nil {
		return nil, errors.New("image service requires store, catalog, content, chain, and clock dependencies")
	}
	return &Service{
		store: store, catalog: catalog, content: blobs, chains: chains, clock: clock,
		locks: &imageTargetLocks{locks: make(map[string]*imageTargetLock)},
	}, nil
}

// lock holds one manifest digest through a complete mutation and removes the idle lock entry safely.
func (locks *imageTargetLocks) lock(digest string) func() {
	locks.mu.Lock()
	entry := locks.locks[digest]
	if entry == nil {
		entry = &imageTargetLock{}
		locks.locks[digest] = entry
	}
	entry.refs++
	locks.mu.Unlock()
	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		locks.mu.Lock()
		entry.refs--
		if entry.refs == 0 && locks.locks[digest] == entry {
			delete(locks.locks, digest)
		}
		locks.mu.Unlock()
	}
}

// Import validates or resumes one operation, then idempotently acquires content and publishes an available Image.
func (service *Service) Import(ctx context.Context, request ImportRequest) (Result, error) {
	if err := service.validateImportRequest(ctx, request); err != nil {
		return Result{}, err
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(importSemantic{
		LayoutID: request.LayoutID, ExpectedDigest: request.ExpectedDigest, Reference: request.Reference,
	})
	if err != nil {
		return Result{}, err
	}
	callStarted := service.clock.Now()
	targetDigest, existing, err := service.resolveImportTarget(ctx, request, fingerprint)
	if err != nil {
		return Result{}, err
	}
	if existing != nil && existing.Operation.State.Terminal() {
		return importResultFromRecord(operation.ResolutionReplay, *existing)
	}
	release := service.locks.lock(targetDigest)
	defer release()
	binding := operation.Binding{
		ID: request.OperationID, Type: operation.TypeImport,
		Target: operation.Target{Kind: operation.TargetImage, ID: targetDigest}, Fingerprint: fingerprint,
	}
	progress, err := service.beginImport(ctx, binding, request)
	if err != nil {
		return Result{}, err
	}
	if progress.Record.Operation.State.Terminal() {
		return importResultFromRecord(progress.Resolution, progress.Record)
	}
	result, err := service.continueImport(ctx, progress, request, callStarted)
	if err == nil {
		return result, nil
	}
	if leaveImportActive(err) {
		return Result{}, err
	}
	failure := classifyImportFailure(err)
	failed, persistErr := service.failImport(ctx, progress.Record.Operation.ID, progress.Resolution, failure)
	if persistErr != nil {
		return Result{}, errors.Join(err, persistErr)
	}
	return failed, failure
}

// validateImportRequest rejects malformed operation, layout, digest, reference, or canceled input before storage access.
func (service *Service) validateImportRequest(ctx context.Context, request ImportRequest) error {
	if service == nil {
		return errors.New("image service is nil")
	}
	if ctx == nil {
		return errors.New("image import context is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := request.OperationID.Validate(); err != nil {
		return err
	}
	if err := request.LayoutID.Validate(); err != nil {
		return err
	}
	if request.ExpectedDigest != "" {
		if err := domain.ValidateSHA256Digest("expected_digest", request.ExpectedDigest); err != nil {
			return err
		}
	}
	if request.Reference != "" {
		if err := domain.ValidateImageReference("reference", request.Reference); err != nil {
			return err
		}
	}
	return nil
}

// resolveImportTarget reuses an existing operation target before consulting a mutable layout, preserving exact replay after source removal.
func (service *Service) resolveImportTarget(ctx context.Context, request ImportRequest, fingerprint operation.RequestFingerprint) (string, *state.OperationRecord, error) {
	var existing *state.OperationRecord
	err := service.store.View(ctx, func(reader state.Reader) error {
		record, err := reader.GetOperation(request.OperationID)
		if err != nil {
			if errors.Is(err, state.ErrNotFound) {
				return nil
			}
			return err
		}
		clone := record.Clone()
		existing = &clone
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	if existing != nil {
		binding := operation.Binding{ID: request.OperationID, Type: operation.TypeImport, Target: existing.Operation.Target, Fingerprint: fingerprint}
		if _, err := operation.Resolve(&existing.Operation, binding); err != nil {
			return "", nil, err
		}
		if existing.HostProfile != state.HostProfileStorageM4A || existing.Operation.Target.Kind != operation.TargetImage {
			return "", nil, fmt.Errorf("existing image import operation has an incompatible profile or target: %w", state.ErrInvalidRecord)
		}
		return existing.Operation.Target.ID, existing, nil
	}
	source, err := service.catalog.Resolve(request.LayoutID)
	if err != nil {
		return "", nil, err
	}
	index, err := source.ReadIndex(ctx)
	if err != nil {
		return "", nil, err
	}
	descriptor, err := SelectManifest(index, request.ExpectedDigest)
	if err != nil {
		return "", nil, err
	}
	return descriptor.Digest, nil, nil
}

// beginImport atomically resolves retry state or persists a side-effect-free storage intent and first event.
func (service *Service) beginImport(ctx context.Context, binding operation.Binding, request ImportRequest) (importProgress, error) {
	if err := binding.Validate(); err != nil {
		return importProgress{}, err
	}
	var progress importProgress
	err := service.store.Update(ctx, func(tx state.Tx) error {
		existing, err := tx.GetOperation(binding.ID)
		if err == nil {
			resolution, err := operation.Resolve(&existing.Operation, binding)
			if err != nil {
				return err
			}
			progress = importProgress{Resolution: resolution, Record: existing.Clone()}
			return nil
		}
		if !errors.Is(err, state.ErrNotFound) {
			return err
		}
		active, activeErr := tx.ActiveOperation(binding.Target)
		if activeErr == nil {
			if conflictErr := operation.CheckActiveConflict(&active.Operation, binding); conflictErr != nil {
				record, persistErr := service.persistNewFailure(tx, binding, operation.ReasonConflict, FailureKindConflict, "another operation owns this Image")
				if persistErr != nil {
					return persistErr
				}
				progress = importProgress{Resolution: operation.ResolutionNew, Record: record}
				return nil
			}
		} else if !errors.Is(activeErr, state.ErrNotFound) {
			return activeErr
		}
		response, err := encodeDurableResponse(durableResponse{SchemaVersion: 1, Intent: &durableIntent{
			LayoutID: request.LayoutID, ManifestDigest: binding.Target.ID,
			ExpectedDigest: request.ExpectedDigest, Reference: request.Reference,
		}})
		if err != nil {
			return err
		}
		value := operation.Operation{
			SchemaVersion: operation.SchemaVersion, ID: binding.ID, Type: binding.Type, Target: binding.Target,
			Fingerprint: binding.Fingerprint, State: operation.StateRunning, Stage: operation.StagePersistIntent,
			Result: operation.ResultPending, Reason: operation.ReasonNone, Response: response,
		}
		record, err := state.NewOperationRecordForProfile(value, state.HostProfileStorageM4A)
		if err != nil {
			return err
		}
		record, err = tx.PutOperation(record, 0)
		if err != nil {
			return err
		}
		if _, err := service.appendImageEvent(tx, record.Operation, nil, map[string]any{"layout_id": request.LayoutID}); err != nil {
			return err
		}
		progress = importProgress{Resolution: operation.ResolutionNew, Record: record.Clone()}
		return nil
	})
	return progress, err
}

// importProgress carries one resolved active or terminal operation record between import phases.
type importProgress struct {
	Resolution operation.Resolution
	Record     state.OperationRecord
}

// continueImport executes only idempotent filesystem phases and finishes with one atomic Image/operation publication.
func (service *Service) continueImport(ctx context.Context, progress importProgress, request ImportRequest, callStarted time.Time) (Result, error) {
	phaseStarted := service.clock.Now()
	source, manifestDescriptor, err := service.verifyLayoutSelection(ctx, request.LayoutID, progress.Record.Operation.Target.ID)
	if err != nil {
		return Result{}, err
	}
	if err := service.checkpointImport(ctx, progress.Record.Operation.ID, operation.StageImageImport, phaseDuration(phaseStarted, service.clock.Now()), map[string]any{
		"layout_id": request.LayoutID, "manifest_digest": manifestDescriptor.Digest,
	}); err != nil {
		return Result{}, err
	}
	phaseStarted = service.clock.Now()
	manifest, config, err := service.acquireContent(ctx, source, manifestDescriptor)
	if err != nil {
		return Result{}, err
	}
	if err := service.checkpointImport(ctx, progress.Record.Operation.ID, operation.StageDigestVerification, phaseDuration(phaseStarted, service.clock.Now()), map[string]any{
		"manifest_digest": manifestDescriptor.Digest, "layer_count": len(manifest.Layers),
	}); err != nil {
		return Result{}, err
	}
	phaseStarted = service.clock.Now()
	chain, err := service.unpackLayers(ctx, manifest, config)
	if err != nil {
		return Result{}, err
	}
	if err := service.checkpointImport(ctx, progress.Record.Operation.ID, operation.StageLayerUnpack, phaseDuration(phaseStarted, service.clock.Now()), map[string]any{
		"chain_id": chain.ID, "layer_count": len(manifest.Layers),
	}); err != nil {
		return Result{}, err
	}
	artifacts := importArtifacts{ManifestDescriptor: manifestDescriptor, Manifest: manifest, Config: config, Chain: chain}
	var total *operation.Duration
	if progress.Resolution == operation.ResolutionNew {
		total = phaseDuration(callStarted, service.clock.Now())
	}
	return service.publishImage(ctx, progress, request.Reference, artifacts, total)
}

// verifyLayoutSelection confirms that the configured source still selects the operation-bound manifest digest.
func (service *Service) verifyLayoutSelection(ctx context.Context, layoutID LayoutID, manifestDigest string) (LayoutSource, Descriptor, error) {
	source, err := service.catalog.Resolve(layoutID)
	if err != nil {
		return LayoutSource{}, Descriptor{}, err
	}
	index, err := source.ReadIndex(ctx)
	if err != nil {
		return LayoutSource{}, Descriptor{}, err
	}
	descriptor, err := SelectManifest(index, manifestDigest)
	if err != nil {
		return LayoutSource{}, Descriptor{}, err
	}
	if descriptor.Digest != manifestDigest {
		return LayoutSource{}, Descriptor{}, fmt.Errorf("%w: layout selection changed during import", ErrInvalidLayout)
	}
	return source, descriptor, nil
}

// acquireContent publishes and parses manifest/config metadata, then atomically ingests every ordered compressed layer blob.
func (service *Service) acquireContent(ctx context.Context, source LayoutSource, manifestDescriptor Descriptor) (Manifest, Config, error) {
	if err := service.putLayoutBlob(ctx, source, manifestDescriptor); err != nil {
		return Manifest{}, Config{}, err
	}
	manifestPayload, err := service.readContentBlob(ctx, manifestDescriptor, maximumOCIMetadataBytes)
	if err != nil {
		return Manifest{}, Config{}, err
	}
	manifest, err := ParseManifest(manifestPayload)
	if err != nil {
		return Manifest{}, Config{}, err
	}
	if err := service.putLayoutBlob(ctx, source, manifest.Config); err != nil {
		return Manifest{}, Config{}, err
	}
	configPayload, err := service.readContentBlob(ctx, manifest.Config, maximumOCIMetadataBytes)
	if err != nil {
		return Manifest{}, Config{}, err
	}
	config, err := ParseConfig(configPayload, len(manifest.Layers))
	if err != nil {
		return Manifest{}, Config{}, err
	}
	for _, descriptor := range manifest.Layers {
		if err := service.putLayoutBlob(ctx, source, descriptor); err != nil {
			return Manifest{}, Config{}, err
		}
	}
	return manifest, config, nil
}

// putLayoutBlob streams one owner-verified layout blob through ContentStore descriptor verification and closes the source handle.
func (service *Service) putLayoutBlob(ctx context.Context, source LayoutSource, descriptor Descriptor) error {
	handle, err := source.OpenBlob(ctx, descriptor)
	if err != nil {
		return err
	}
	_, putErr := service.content.Put(ctx, contentDescriptor(descriptor), handle)
	closeErr := handle.Close()
	return errors.Join(putErr, closeErr)
}

// readContentBlob reads bounded metadata only after ContentStore re-verifies its complete descriptor.
func (service *Service) readContentBlob(ctx context.Context, descriptor Descriptor, maximum int64) ([]byte, error) {
	contentDescriptor := contentDescriptor(descriptor)
	if _, err := service.content.Verify(ctx, contentDescriptor); err != nil {
		return nil, err
	}
	if descriptor.Size > maximum {
		return nil, fmt.Errorf("%w: metadata exceeds %d bytes", ErrInvalidLayout, maximum)
	}
	handle, err := service.content.Open(ctx, contentDescriptor.Digest)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	payload, err := io.ReadAll(io.LimitReader(handle, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(payload)) != descriptor.Size {
		return nil, fmt.Errorf("%w: verified metadata changed while reading", ErrInvalidLayout)
	}
	return payload, nil
}

// contentDescriptor converts a validated OCI descriptor into ContentStore's typed immutable contract.
func contentDescriptor(descriptor Descriptor) content.Descriptor {
	return content.Descriptor{MediaType: descriptor.MediaType, Digest: content.Digest(descriptor.Digest), Size: descriptor.Size}
}

// unpackLayers applies manifest order exactly and requires the final chain identity returned by every diffID step.
func (service *Service) unpackLayers(ctx context.Context, manifest Manifest, config Config) (unpack.Chain, error) {
	parent := ""
	var chain unpack.Chain
	for index, descriptor := range manifest.Layers {
		diffID := config.RootFS.DiffIDs[index]
		expectedChainID, err := unpack.DeriveChainID(parent, diffID)
		if err != nil {
			return unpack.Chain{}, fmt.Errorf("derive chain for layer %d: %w", index, err)
		}
		chain, err = service.chains.Unpack(ctx, parent, contentDescriptor(descriptor), diffID)
		if err != nil {
			return unpack.Chain{}, fmt.Errorf("unpack layer %d: %w", index, err)
		}
		if chain.ID != expectedChainID || chain.ParentID != parent || chain.DiffID != diffID {
			return unpack.Chain{}, fmt.Errorf("%w: unpack layer %d returned an inconsistent chain identity", unpack.ErrCorrupt, index)
		}
		parent = chain.ID
	}
	if chain.ID == "" {
		return unpack.Chain{}, errors.New("ordered layer unpack did not produce a final chain")
	}
	return chain, nil
}

// checkpointImport records one completed idempotent phase with same-process duration and leaves the operation resumable.
func (service *Service) checkpointImport(ctx context.Context, operationID operation.OperationID, stage operation.Stage, duration *operation.Duration, details any) error {
	return service.store.Update(ctx, func(tx state.Tx) error {
		record, err := tx.GetOperation(operationID)
		if err != nil {
			return err
		}
		if record.Operation.State.Terminal() {
			return nil
		}
		if importStageRank(record.Operation.Stage) >= importStageRank(stage) {
			return nil
		}
		record.Operation.Stage = stage
		record, err = tx.PutOperation(record, record.Revision)
		if err != nil {
			return err
		}
		_, err = service.appendImageEvent(tx, record.Operation, duration, details)
		return err
	})
}

// importStageRank orders only the storage checkpoints that can occur in an active Image import.
func importStageRank(stage operation.Stage) int {
	switch stage {
	case operation.StagePersistIntent:
		return 0
	case operation.StageImageImport:
		return 1
	case operation.StageDigestVerification:
		return 2
	case operation.StageLayerUnpack:
		return 3
	case operation.StageComplete:
		return 4
	default:
		return -1
	}
}

// publishImage atomically publishes or reuses immutable metadata, updates one reference, and seals the operation response/event.
func (service *Service) publishImage(ctx context.Context, progress importProgress, reference string, artifacts importArtifacts, total *operation.Duration) (Result, error) {
	var result Result
	err := service.store.Update(ctx, func(tx state.Tx) error {
		record, err := tx.GetOperation(progress.Record.Operation.ID)
		if err != nil {
			return err
		}
		if record.Operation.State.Terminal() {
			result, err = importResultFromRecord(operation.ResolutionReplay, record)
			return err
		}
		candidate := domain.Image{
			SchemaVersion: domain.SchemaVersion,
			Manifest:      artifacts.ManifestDescriptor.Domain(), Config: artifacts.Manifest.Config.Domain(),
			Layers: imageLayerDescriptors(artifacts.Manifest.Layers), DiffIDs: append([]string(nil), artifacts.Config.RootFS.DiffIDs...),
			ChainID: artifacts.Chain.ID, OS: artifacts.Config.OS, Architecture: artifacts.Config.Architecture,
			Availability: domain.ImageAvailabilityAvailable, CreatedAt: service.clock.Now().Round(0).UTC(), References: []string{},
		}
		existing, getErr := tx.GetImage(candidate.Digest())
		changed := true
		if getErr == nil {
			if !samePublishedImage(existing.Image, candidate) {
				return fmt.Errorf("manifest digest resolved to different immutable Image metadata: %w", state.ErrInvalidRecord)
			}
			candidate = existing.Image.Clone()
			changed = false
		} else if !errors.Is(getErr, state.ErrNotFound) {
			return getErr
		}
		if reference != "" {
			owner, resolveErr := tx.ResolveImage(reference)
			if resolveErr == nil && owner.Image.Digest() != candidate.Digest() {
				return &OperationFailure{Reason: operation.ReasonConflict, Kind: FailureKindConflict, Message: "image reference already belongs to another digest"}
			}
			if resolveErr != nil && !errors.Is(resolveErr, state.ErrNotFound) {
				return resolveErr
			}
			updated, addErr := candidate.WithReference(reference)
			if addErr != nil {
				return addErr
			}
			changed = changed || !reflect.DeepEqual(candidate.References, updated.References)
			candidate = updated
		}
		var stored state.ImageRecord
		if getErr == nil && !changed {
			stored = existing.Clone()
		} else {
			expected := state.Revision(0)
			if getErr == nil {
				expected = existing.Revision
			}
			stored, err = tx.PutImage(state.NewImageRecord(candidate), expected)
			if err != nil {
				return err
			}
		}
		response, err := encodeDurableResponse(durableResponse{SchemaVersion: 1, Image: imagePointer(stored.Image)})
		if err != nil {
			return err
		}
		record.Operation.State = operation.StateSucceeded
		record.Operation.Stage = operation.StageComplete
		if changed {
			record.Operation.Result = operation.ResultSucceeded
		} else {
			record.Operation.Result = operation.ResultNoop
		}
		record.Operation.Reason = operation.ReasonNone
		record.Operation.Response = response
		record, err = tx.PutOperation(record, record.Revision)
		if err != nil {
			return err
		}
		if _, err := service.appendImageEvent(tx, record.Operation, total, map[string]any{"digest": stored.Image.Digest(), "chain_id": stored.Image.ChainID}); err != nil {
			return err
		}
		result = Result{Resolution: progress.Resolution, Operation: record.Operation.Clone(), Image: imagePointer(stored.Image)}
		return nil
	})
	return result, err
}

// imageLayerDescriptors converts ordered OCI descriptors without changing manifest order.
func imageLayerDescriptors(descriptors []Descriptor) []domain.ImageDescriptor {
	layers := make([]domain.ImageDescriptor, len(descriptors))
	for index, descriptor := range descriptors {
		layers[index] = descriptor.Domain()
	}
	return layers
}

// samePublishedImage compares verified content identity while retaining the original publication time and mutable references.
func samePublishedImage(existing, candidate domain.Image) bool {
	existing = existing.Clone()
	candidate = candidate.Clone()
	existing.References = nil
	candidate.References = nil
	existing.CreatedAt = time.Time{}
	candidate.CreatedAt = time.Time{}
	return reflect.DeepEqual(existing, candidate)
}

// imagePointer returns an independent Image pointer for result and response boundaries.
func imagePointer(image domain.Image) *domain.Image {
	clone := image.Clone()
	return &clone
}

// failImport atomically seals one active import with a bounded replay-safe failure and completion event.
func (service *Service) failImport(ctx context.Context, operationID operation.OperationID, resolution operation.Resolution, failure *OperationFailure) (Result, error) {
	var result Result
	err := service.store.Update(ctx, func(tx state.Tx) error {
		record, err := tx.GetOperation(operationID)
		if err != nil {
			return err
		}
		if record.Operation.State.Terminal() {
			result, err = importResultFromRecord(operation.ResolutionReplay, record)
			if err != nil {
				var expected *OperationFailure
				if errors.As(err, &expected) {
					return nil
				}
			}
			return err
		}
		response, err := encodeDurableResponse(durableResponse{SchemaVersion: 1, Failure: &durableFailure{
			Reason: failure.Reason, Kind: failure.Kind, Message: failure.Message,
		}})
		if err != nil {
			return err
		}
		record.Operation.State = operation.StateFailed
		record.Operation.Stage = operation.StageComplete
		record.Operation.Result = operation.ResultFailed
		record.Operation.Reason = failure.Reason
		record.Operation.Response = response
		record, err = tx.PutOperation(record, record.Revision)
		if err != nil {
			return err
		}
		if _, err := service.appendImageEvent(tx, record.Operation, nil, map[string]any{"failure_kind": failure.Kind}); err != nil {
			return err
		}
		result = Result{Resolution: resolution, Operation: record.Operation.Clone()}
		return nil
	})
	return result, err
}

// persistNewFailure creates one terminal rejected operation and matching event inside its caller's transaction.
func (service *Service) persistNewFailure(tx state.Tx, binding operation.Binding, reason operation.ReasonClass, kind, message string) (state.OperationRecord, error) {
	response, err := encodeDurableResponse(durableResponse{SchemaVersion: 1, Failure: &durableFailure{Reason: reason, Kind: kind, Message: message}})
	if err != nil {
		return state.OperationRecord{}, err
	}
	value := operation.Operation{
		SchemaVersion: operation.SchemaVersion, ID: binding.ID, Type: binding.Type, Target: binding.Target,
		Fingerprint: binding.Fingerprint, State: operation.StateFailed, Stage: operation.StageComplete,
		Result: operation.ResultFailed, Reason: reason, Response: response,
	}
	record, err := state.NewOperationRecordForProfile(value, state.HostProfileStorageM4A)
	if err != nil {
		return state.OperationRecord{}, err
	}
	record, err = tx.PutOperation(record, 0)
	if err != nil {
		return state.OperationRecord{}, err
	}
	if _, err := service.appendImageEvent(tx, record.Operation, nil, map[string]any{"failure_kind": kind}); err != nil {
		return state.OperationRecord{}, err
	}
	return record, nil
}

// appendImageEvent appends one operation-bound event using generation zero before publication and one after publication.
func (service *Service) appendImageEvent(tx state.Tx, value operation.Operation, duration *operation.Duration, details any) (operation.Event, error) {
	generation := uint64(0)
	if _, err := tx.GetImage(value.Target.ID); err == nil {
		generation = 1
	} else if !errors.Is(err, state.ErrNotFound) {
		return operation.Event{}, err
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return operation.Event{}, err
	}
	event := operation.Event{
		SchemaVersion: operation.EventSchemaVersion, OperationID: value.ID, Type: value.Type,
		Target: value.Target, Resources: []operation.Target{value.Target}, Stage: value.Stage,
		Result: value.Result, Reason: value.Reason, OccurredAt: service.clock.Now(), Duration: duration,
		Generation: generation, ObservedGeneration: generation, Details: encoded,
	}
	return tx.AppendEvent(event)
}

// phaseDuration returns nil for invalid injected clocks and otherwise retains one non-negative monotonic elapsed sample.
func phaseDuration(start, end time.Time) *operation.Duration {
	if start.IsZero() || end.IsZero() || end.Before(start) {
		return nil
	}
	duration := operation.Duration(end.Sub(start))
	return &duration
}

// encodeDurableResponse creates the non-empty JSON payload required for terminal operation replay and active import recovery.
func encodeDurableResponse(response durableResponse) (json.RawMessage, error) {
	encoded, err := json.Marshal(response)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(encoded), nil
}

// decodeDurableResponse validates the private response schema before recovery or replay trusts its intent or Image.
func decodeDurableResponse(payload json.RawMessage) (durableResponse, error) {
	var response durableResponse
	if len(payload) == 0 {
		return durableResponse{}, fmt.Errorf("image operation response is empty: %w", state.ErrInvalidRecord)
	}
	if err := strictjson.Decode(payload, &response); err != nil {
		return durableResponse{}, fmt.Errorf("decode image operation response: %w", state.ErrInvalidRecord)
	}
	if response.SchemaVersion != 1 {
		return durableResponse{}, fmt.Errorf("unsupported image operation response schema: %w", state.ErrInvalidRecord)
	}
	if response.Intent != nil {
		if err := response.Intent.LayoutID.Validate(); err != nil {
			return durableResponse{}, fmt.Errorf("invalid image operation layout intent: %w", state.ErrInvalidRecord)
		}
		if err := domain.ValidateSHA256Digest("manifest_digest", response.Intent.ManifestDigest); err != nil {
			return durableResponse{}, fmt.Errorf("invalid image operation manifest intent: %w", state.ErrInvalidRecord)
		}
		if response.Intent.ExpectedDigest != "" {
			if err := domain.ValidateSHA256Digest("expected_digest", response.Intent.ExpectedDigest); err != nil {
				return durableResponse{}, fmt.Errorf("invalid image operation expected digest: %w", state.ErrInvalidRecord)
			}
		}
		if response.Intent.Reference != "" {
			if err := domain.ValidateImageReference("reference", response.Intent.Reference); err != nil {
				return durableResponse{}, fmt.Errorf("invalid image operation reference intent: %w", state.ErrInvalidRecord)
			}
		}
	}
	if response.Image != nil {
		if err := response.Image.Validate(); err != nil {
			return durableResponse{}, fmt.Errorf("invalid durable Image response: %w", state.ErrInvalidRecord)
		}
	}
	if response.Failure != nil {
		if !response.Failure.Reason.Valid() || response.Failure.Reason == operation.ReasonNone ||
			!validFailureKind(response.Failure.Kind) || response.Failure.Message == "" ||
			boundedDiagnostic(response.Failure.Message) != response.Failure.Message {
			return durableResponse{}, fmt.Errorf("invalid durable Image failure: %w", state.ErrInvalidRecord)
		}
	}
	return response, nil
}

// validFailureKind reports whether a replay payload uses the closed public error-class mapping.
func validFailureKind(kind string) bool {
	switch kind {
	case FailureKindContentInvalid, FailureKindImageUnavailable, FailureKindConflict, FailureKindInternal:
		return true
	default:
		return false
	}
}

// importResultFromRecord reconstructs exact active or terminal import behavior from one durable record.
func importResultFromRecord(resolution operation.Resolution, record state.OperationRecord) (Result, error) {
	response, err := decodeDurableResponse(record.Operation.Response)
	if err != nil {
		return Result{}, err
	}
	result := Result{Resolution: resolution, Operation: record.Operation.Clone()}
	if record.Operation.State == operation.StateFailed {
		if response.Failure == nil || response.Intent != nil || response.Image != nil {
			return Result{}, fmt.Errorf("failed image operation omitted failure payload: %w", state.ErrInvalidRecord)
		}
		return result, &OperationFailure{Reason: response.Failure.Reason, Kind: response.Failure.Kind, Message: response.Failure.Message}
	}
	if record.Operation.State == operation.StateSucceeded {
		if response.Image == nil || response.Intent != nil || response.Failure != nil {
			return Result{}, fmt.Errorf("successful image import omitted Image payload: %w", state.ErrInvalidRecord)
		}
		if err := response.Image.Validate(); err != nil {
			return Result{}, fmt.Errorf("invalid replay Image: %w", state.ErrInvalidRecord)
		}
		result.Image = imagePointer(*response.Image)
	}
	return result, nil
}

// classifyImportFailure maps detailed filesystem and OCI failures to bounded persisted reason and API kinds.
func classifyImportFailure(err error) *OperationFailure {
	var operationFailure *OperationFailure
	if errors.As(err, &operationFailure) {
		return &OperationFailure{
			Reason: operationFailure.Reason, Kind: operationFailure.Kind,
			Message: boundedDiagnostic(operationFailure.Message), Cause: operationFailure.Cause,
		}
	}
	switch {
	case errors.Is(err, ErrImageUnavailable), errors.Is(err, content.ErrNotFound), errors.Is(err, unpack.ErrNotFound), errors.Is(err, state.ErrNotFound):
		return &OperationFailure{Reason: operation.ReasonPrecondition, Kind: FailureKindImageUnavailable, Message: "required local image content is unavailable", Cause: err}
	case errors.Is(err, ErrReferenceConflict), errors.Is(err, operation.ErrActiveConflict):
		return &OperationFailure{Reason: operation.ReasonConflict, Kind: FailureKindConflict, Message: "image import conflicts with retained state", Cause: err}
	case errors.Is(err, ErrInvalidLayout), errors.Is(err, ErrUnsupportedMediaType), errors.Is(err, ErrUnsafeLayoutPath),
		errors.Is(err, content.ErrInvalidDescriptor), errors.Is(err, content.ErrInvalidBlob), errors.Is(err, content.ErrContentMismatch),
		errors.Is(err, unpack.ErrCorrupt), errors.Is(err, unpack.ErrConflict), errors.Is(err, unpack.ErrInvalidLayer):
		return &OperationFailure{Reason: operation.ReasonInvalidRequest, Kind: FailureKindContentInvalid, Message: "OCI image content failed validation", Cause: err}
	default:
		return &OperationFailure{Reason: operation.ReasonInternal, Kind: FailureKindInternal, Message: "image import failed internally", Cause: err}
	}
}

// leaveImportActive preserves resumable intent when cancellation or durability uncertainty prevents a trustworthy terminal commit.
func leaveImportActive(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, state.ErrDurabilityUncertain) || errors.Is(err, content.ErrDurability) ||
		errors.Is(err, unpack.ErrDurability)
}

// Get returns one deeply copied Image selected by exactly one digest or reference.
func (service *Service) Get(ctx context.Context, selector Selector) (domain.Image, error) {
	if err := validateSelector(selector); err != nil {
		return domain.Image{}, err
	}
	var image domain.Image
	err := service.store.View(ctx, func(reader state.Reader) error {
		var record state.ImageRecord
		var err error
		if selector.Digest != "" {
			record, err = reader.GetImage(selector.Digest)
		} else {
			record, err = reader.ResolveImage(selector.Reference)
		}
		if err != nil {
			return err
		}
		image = record.Image.Clone()
		return nil
	})
	return image, err
}

// Ensure verifies every content descriptor and the final immutable chain without acquiring or mutating Image state.
func (service *Service) Ensure(ctx context.Context, digest string) (domain.Image, error) {
	image, _, err := service.EnsureWithInventory(ctx, digest)
	return image, err
}

// EnsureWithInventory verifies local Image completeness and returns bounded
// compressed-content and final-chain storage evidence without exposing host paths.
func (service *Service) EnsureWithInventory(ctx context.Context, digest string) (domain.Image, Inventory, error) {
	if err := domain.ValidateSHA256Digest("digest", digest); err != nil {
		return domain.Image{}, Inventory{}, err
	}
	image, err := service.Get(ctx, Selector{Digest: digest})
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return domain.Image{}, Inventory{}, fmt.Errorf("%w: %v", ErrImageUnavailable, err)
		}
		return domain.Image{}, Inventory{}, err
	}
	descriptors := make([]domain.ImageDescriptor, 0, 2+len(image.Layers))
	descriptors = append(descriptors, image.Manifest, image.Config)
	descriptors = append(descriptors, image.Layers...)
	inventory := Inventory{}
	unique := make(map[string]struct{}, len(descriptors))
	for _, descriptor := range descriptors {
		info, err := service.content.Verify(ctx, content.Descriptor{
			MediaType: descriptor.MediaType, Digest: content.Digest(descriptor.Digest), Size: descriptor.Size,
		})
		if err != nil {
			return domain.Image{}, Inventory{}, fmt.Errorf("%w: verify content: %v", ErrImageUnavailable, err)
		}
		if info.Size < 0 {
			return domain.Image{}, Inventory{}, fmt.Errorf("%w: content inventory returned a negative size", ErrImageUnavailable)
		}
		size := uint64(info.Size)
		if inventory.ContentLogicalBytes > math.MaxUint64-size {
			return domain.Image{}, Inventory{}, fmt.Errorf("%w: logical content inventory overflow", ErrImageUnavailable)
		}
		inventory.ContentLogicalBytes += size
		if _, found := unique[descriptor.Digest]; !found {
			if inventory.ContentUniqueBytes > math.MaxUint64-size {
				return domain.Image{}, Inventory{}, fmt.Errorf("%w: unique content inventory overflow", ErrImageUnavailable)
			}
			unique[descriptor.Digest] = struct{}{}
			inventory.ContentUniqueBytes += size
		}
	}
	usage, err := service.chains.Usage(ctx, image.ChainID)
	if err != nil {
		return domain.Image{}, Inventory{}, fmt.Errorf("%w: verify unpacked chain usage: %v", ErrImageUnavailable, err)
	}
	inventory.UnpackedApparentBytes = usage.ApparentBytes
	inventory.UnpackedAllocatedBytes = usage.AllocatedBytes
	inventory.UnpackedInodes = usage.Inodes
	if inventory.ContentLogicalBytes == 0 || inventory.ContentUniqueBytes == 0 ||
		inventory.ContentUniqueBytes > inventory.ContentLogicalBytes || inventory.UnpackedInodes == 0 {
		return domain.Image{}, Inventory{}, fmt.Errorf("%w: verified Image produced an invalid storage inventory", ErrImageUnavailable)
	}
	return image, inventory, nil
}

// List returns one deterministic digest page strictly after afterDigest without scanning unmanaged directories.
func (service *Service) List(ctx context.Context, afterDigest string, limit int) ([]domain.Image, bool, error) {
	if afterDigest != "" {
		if err := domain.ValidateSHA256Digest("after_digest", afterDigest); err != nil {
			return nil, false, err
		}
	}
	if limit <= 0 || limit > maximumImageListLimit {
		return nil, false, domain.NewError(domain.CodeInvalidArgument, "limit", "must be from 1 through 100")
	}
	var images []domain.Image
	err := service.store.View(ctx, func(reader state.Reader) error {
		records, err := reader.ListImages()
		if err != nil {
			return err
		}
		start := sort.Search(len(records), func(index int) bool { return records[index].Image.Digest() > afterDigest })
		end := start + limit + 1
		if end > len(records) {
			end = len(records)
		}
		images = make([]domain.Image, end-start)
		for index, record := range records[start:end] {
			images[index] = record.Image.Clone()
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	hasMore := len(images) > limit
	if hasMore {
		images = images[:limit]
	}
	return images, hasMore, nil
}

// Remove atomically removes one reference mapping or an unreferenced Image record and retains exact retry behavior.
func (service *Service) Remove(ctx context.Context, operationID operation.OperationID, selector Selector) (Result, error) {
	if err := operationID.Validate(); err != nil {
		return Result{}, err
	}
	if err := validateSelector(selector); err != nil {
		return Result{}, err
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(removeSemantic(selector))
	if err != nil {
		return Result{}, err
	}
	target, existing, err := service.resolveRemoveTarget(ctx, operationID, selector, fingerprint)
	if err != nil {
		return Result{}, err
	}
	if existing != nil {
		return removeResultFromRecord(operation.ResolutionReplay, *existing)
	}
	release := service.locks.lock(removeLockKey(target))
	defer release()
	binding := operation.Binding{ID: operationID, Type: operation.TypeDelete, Target: target, Fingerprint: fingerprint}
	var result Result
	var terminalFailure *OperationFailure
	err = service.store.Update(ctx, func(tx state.Tx) error {
		existing, getErr := tx.GetOperation(operationID)
		if getErr == nil {
			resolution, resolveErr := operation.Resolve(&existing.Operation, binding)
			if resolveErr != nil {
				return resolveErr
			}
			result = Result{Resolution: resolution, Operation: existing.Operation.Clone()}
			if existing.Operation.State == operation.StateFailed {
				response, decodeErr := decodeDurableResponse(existing.Operation.Response)
				if decodeErr != nil {
					return decodeErr
				}
				if response.Failure == nil {
					return fmt.Errorf("failed Image delete omitted failure: %w", state.ErrInvalidRecord)
				}
				terminalFailure = &OperationFailure{Reason: response.Failure.Reason, Kind: response.Failure.Kind, Message: response.Failure.Message}
			}
			return nil
		}
		if !errors.Is(getErr, state.ErrNotFound) {
			return getErr
		}
		active, activeErr := tx.ActiveOperation(binding.Target)
		if activeErr == nil {
			if conflictErr := operation.CheckActiveConflict(&active.Operation, binding); conflictErr != nil {
				record, persistErr := service.persistNewFailure(tx, binding, operation.ReasonConflict, FailureKindConflict, "another operation owns this Image")
				if persistErr != nil {
					return persistErr
				}
				result = Result{Resolution: operation.ResolutionNew, Operation: record.Operation.Clone()}
				terminalFailure = &OperationFailure{Reason: operation.ReasonConflict, Kind: FailureKindConflict, Message: "another operation owns this Image"}
				return nil
			}
		} else if !errors.Is(activeErr, state.ErrNotFound) {
			return activeErr
		}
		removed := false
		operationResult := operation.ResultSucceeded
		if selector.Reference != "" {
			record, resolveErr := tx.ResolveImage(selector.Reference)
			if binding.Target.Kind == operation.TargetImageReference {
				if errors.Is(resolveErr, state.ErrNotFound) {
					operationResult = operation.ResultNoop
				} else if resolveErr != nil {
					return resolveErr
				} else {
					failure := &OperationFailure{Reason: operation.ReasonConflict, Kind: FailureKindConflict, Message: "image reference appeared while absent removal was pending"}
					failed, persistErr := service.persistNewFailure(tx, binding, failure.Reason, failure.Kind, failure.Message)
					if persistErr != nil {
						return persistErr
					}
					result = Result{Resolution: operation.ResolutionNew, Operation: failed.Operation.Clone()}
					terminalFailure = failure
					return nil
				}
			} else if resolveErr != nil {
				if !errors.Is(resolveErr, state.ErrNotFound) {
					return resolveErr
				}
				failure := &OperationFailure{Reason: operation.ReasonConflict, Kind: FailureKindConflict, Message: "image reference changed while removal was pending", Cause: resolveErr}
				failed, persistErr := service.persistNewFailure(tx, binding, failure.Reason, failure.Kind, failure.Message)
				if persistErr != nil {
					return persistErr
				}
				result = Result{Resolution: operation.ResolutionNew, Operation: failed.Operation.Clone()}
				terminalFailure = failure
				return nil
			} else if record.Image.Digest() != binding.Target.ID {
				failure := &OperationFailure{Reason: operation.ReasonConflict, Kind: FailureKindConflict, Message: "image reference changed while removal was pending"}
				failed, persistErr := service.persistNewFailure(tx, binding, failure.Reason, failure.Kind, failure.Message)
				if persistErr != nil {
					return persistErr
				}
				result = Result{Resolution: operation.ResolutionNew, Operation: failed.Operation.Clone()}
				terminalFailure = failure
				return nil
			} else {
				updated, changed, removeErr := record.Image.WithoutReference(selector.Reference)
				if removeErr != nil {
					return removeErr
				}
				if changed {
					if _, removeErr = tx.PutImage(state.NewImageRecord(updated), record.Revision); removeErr != nil {
						return removeErr
					}
					removed = true
				} else {
					operationResult = operation.ResultNoop
				}
			}
		} else {
			record, imageErr := tx.GetImage(selector.Digest)
			if errors.Is(imageErr, state.ErrNotFound) {
				operationResult = operation.ResultNoop
			} else if imageErr != nil {
				return imageErr
			} else if deleteErr := tx.DeleteImage(selector.Digest, record.Revision); deleteErr != nil {
				failure := classifyRemoveFailure(deleteErr)
				record, persistErr := service.persistNewFailure(tx, binding, failure.Reason, failure.Kind, failure.Message)
				if persistErr != nil {
					return persistErr
				}
				result = Result{Resolution: operation.ResolutionNew, Operation: record.Operation.Clone()}
				terminalFailure = failure
				return nil
			} else {
				removed = true
			}
		}
		response, encodeErr := encodeDurableResponse(durableResponse{SchemaVersion: 1, Removed: removed})
		if encodeErr != nil {
			return encodeErr
		}
		value := operation.Operation{
			SchemaVersion: operation.SchemaVersion, ID: binding.ID, Type: binding.Type, Target: binding.Target,
			Fingerprint: binding.Fingerprint, State: operation.StateSucceeded, Stage: operation.StageComplete,
			Result: operationResult, Reason: operation.ReasonNone, Response: response,
		}
		record, recordErr := state.NewOperationRecordForProfile(value, state.HostProfileStorageM4A)
		if recordErr != nil {
			return recordErr
		}
		record, recordErr = tx.PutOperation(record, 0)
		if recordErr != nil {
			return recordErr
		}
		if _, recordErr = service.appendImageEvent(tx, record.Operation, nil, map[string]any{"removed": removed}); recordErr != nil {
			return recordErr
		}
		result = Result{Resolution: operation.ResolutionNew, Operation: record.Operation.Clone()}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	if terminalFailure != nil {
		return result, terminalFailure
	}
	return result, nil
}

// removeLockKey keeps resolved Image mutation coordination on its manifest
// digest while isolating a never-resolved mutable selector from that namespace.
func removeLockKey(target operation.Target) string {
	if target.Kind == operation.TargetImage {
		return target.ID
	}
	return string(target.Kind) + "\x00" + target.ID
}

// resolveRemoveTarget consults durable idempotency state before a mutable
// reference so replay survives mapping deletion; an already-absent reference
// receives its own explicit selector target instead of being followed later.
func (service *Service) resolveRemoveTarget(ctx context.Context, operationID operation.OperationID, selector Selector, fingerprint operation.RequestFingerprint) (operation.Target, *state.OperationRecord, error) {
	lookup := func() (*state.OperationRecord, error) {
		var existing *state.OperationRecord
		err := service.store.View(ctx, func(reader state.Reader) error {
			record, err := reader.GetOperation(operationID)
			if err != nil {
				return err
			}
			clone := record.Clone()
			existing = &clone
			return nil
		})
		if err != nil {
			return nil, err
		}
		binding := operation.Binding{
			ID: operationID, Type: operation.TypeDelete,
			Target: existing.Operation.Target, Fingerprint: fingerprint,
		}
		if _, err := operation.Resolve(&existing.Operation, binding); err != nil {
			return nil, err
		}
		if existing.HostProfile != state.HostProfileStorageM4A ||
			(existing.Operation.Target.Kind != operation.TargetImage && existing.Operation.Target.Kind != operation.TargetImageReference) {
			return nil, fmt.Errorf("existing image delete operation has an incompatible profile or target: %w", state.ErrInvalidRecord)
		}
		if existing.Operation.State.Active() {
			return nil, fmt.Errorf("image delete operation cannot remain active across transactions: %w", state.ErrInvalidRecord)
		}
		return existing, nil
	}
	existing, lookupErr := lookup()
	if lookupErr == nil {
		return existing.Operation.Target, existing, nil
	}
	if !errors.Is(lookupErr, state.ErrNotFound) {
		return operation.Target{}, nil, lookupErr
	}
	if selector.Digest != "" {
		return operation.Target{Kind: operation.TargetImage, ID: selector.Digest}, nil, nil
	}
	image, resolveErr := service.Get(ctx, selector)
	if resolveErr == nil {
		return operation.Target{Kind: operation.TargetImage, ID: image.Digest()}, nil, nil
	}
	// A concurrent successful removal may have deleted the reference after our
	// first operation lookup. Recheck the durable operation before reporting the
	// now-missing mutable selector.
	existing, lookupErr = lookup()
	if lookupErr == nil {
		return existing.Operation.Target, existing, nil
	}
	if !errors.Is(lookupErr, state.ErrNotFound) {
		return operation.Target{}, nil, lookupErr
	}
	if !errors.Is(resolveErr, state.ErrNotFound) {
		return operation.Target{}, nil, resolveErr
	}
	return operation.Target{Kind: operation.TargetImageReference, ID: selector.Reference}, nil, nil
}

// removeResultFromRecord reconstructs the exact terminal delete outcome without resolving its former reference again.
func removeResultFromRecord(resolution operation.Resolution, record state.OperationRecord) (Result, error) {
	response, err := decodeDurableResponse(record.Operation.Response)
	if err != nil {
		return Result{}, err
	}
	result := Result{Resolution: resolution, Operation: record.Operation.Clone()}
	if record.Operation.State == operation.StateFailed {
		if response.Failure == nil || response.Intent != nil || response.Image != nil {
			return Result{}, fmt.Errorf("failed image delete omitted failure payload: %w", state.ErrInvalidRecord)
		}
		return result, &OperationFailure{Reason: response.Failure.Reason, Kind: response.Failure.Kind, Message: response.Failure.Message}
	}
	if record.Operation.State != operation.StateSucceeded {
		return Result{}, fmt.Errorf("image delete operation is not terminal: %w", state.ErrInvalidRecord)
	}
	if response.Intent != nil || response.Image != nil || response.Failure != nil {
		return Result{}, fmt.Errorf("successful image delete contains incompatible response fields: %w", state.ErrInvalidRecord)
	}
	return result, nil
}

// classifyRemoveFailure maps reference and retained-use protection to a stable precondition result.
func classifyRemoveFailure(err error) *OperationFailure {
	if errors.Is(err, state.ErrInvalidRecord) {
		return &OperationFailure{Reason: operation.ReasonPrecondition, Kind: FailureKindConflict, Message: "Image is still referenced", Cause: err}
	}
	return &OperationFailure{Reason: operation.ReasonInternal, Kind: FailureKindInternal, Message: "Image removal failed internally", Cause: err}
}

// validateSelector requires exactly one canonical digest or reference.
func validateSelector(selector Selector) error {
	if (selector.Digest == "") == (selector.Reference == "") {
		return domain.NewError(domain.CodeInvalidArgument, "image_selector", "requires exactly one digest or reference")
	}
	if selector.Digest != "" {
		return domain.ValidateSHA256Digest("digest", selector.Digest)
	}
	return domain.ValidateImageReference("reference", selector.Reference)
}

// Recover discovers the complete original content, chain and Image state graph
// before any cleanup, preserving all completed effect counts when recovery fails.
func (service *Service) Recover(ctx context.Context) (report RecoveryReport, resultErr error) {
	discovery, err := service.Discover(ctx)
	if err != nil {
		var rejected *recoveryDiscoveryError
		if errors.As(err, &rejected) {
			report = rejected.report
		}
		return report, err
	}
	defer func() { resultErr = errors.Join(resultErr, discovery.Close()) }()
	return discovery.Recover(ctx)
}

// boundedDiagnostic removes control characters and caps private diagnostics before they can enter a durable response.
func boundedDiagnostic(value string) string {
	value = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return ' '
		}
		return character
	}, value)
	value = strings.TrimSpace(value)
	if len(value) > 4096 {
		value = value[:4096]
	}
	return value
}
