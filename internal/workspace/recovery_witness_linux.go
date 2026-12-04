//go:build linux

package workspace

import (
	"context"
	"fmt"

	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// CaptureRecoverySnapshot binds the engine's original state view to a complete
// source discovery and returns a reusable read-only verifier of those originals.
// Callers keep lifecycle mutations quiescent throughout their wider discovery;
// the witness is an observation, not permanent execution or cleanup authority.
// It owns no descriptors, and any capture error returns a nil verifier.
func (service *Service) CaptureRecoverySnapshot(ctx context.Context, workspaces []state.WorkspaceRecord, operations []state.OperationRecord, attachments []state.WorkspaceAttachmentRecord) (func(context.Context) error, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	plan, err := service.discover(ctx)
	if err != nil {
		return nil, err
	}
	expected := sourceStateSnapshot{Workspaces: workspaces, Operations: sourceOperations(operations), Attachments: attachments}
	digest, err := ownership.EvidenceDigest(expected)
	if err != nil {
		return nil, err
	}
	if digest != plan.SnapshotSHA256 {
		return nil, fmt.Errorf("engine and source recovery snapshots differ: %w", state.ErrRevisionConflict)
	}
	inventory := plan.Inventory.Clone()
	return func(verifyContext context.Context) error {
		service.mu.Lock()
		defer service.mu.Unlock()
		return service.verifyRecoveryWitness(verifyContext, digest, inventory)
	}, nil
}

// verifyRecoveryWitness holds the original Store read boundary across both
// state and whole-source checks. Repeated calls compare with the same captured
// digest and inventory; they never adopt a newer otherwise valid recovery graph.
func (service *Service) verifyRecoveryWitness(ctx context.Context, stateDigest string, inventory SourceInventory) error {
	return service.store.View(ctx, func(reader state.Reader) error {
		current, err := readSourceState(reader)
		if err != nil {
			return err
		}
		digest, err := ownership.EvidenceDigest(current)
		if err != nil {
			return err
		}
		if digest != stateDigest {
			return fmt.Errorf("original Workspace recovery state changed: %w", state.ErrRevisionConflict)
		}
		return service.verifySourceInventory(ctx, inventory)
	})
}
