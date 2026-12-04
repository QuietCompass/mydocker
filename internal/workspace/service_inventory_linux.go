//go:build linux

package workspace

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// validateServiceSourceInventory joins every disk incarnation to the original
// state request. Only fully removed historical incarnations may outlive state;
// owner identity, rather than a reusable Workspace ID, selects a live object.
func validateServiceSourceInventory(inventory SourceInventory, requests []SourceDiscoveryRequest) (map[ownership.OwnerKey]SourceInventoryEntry, error) {
	if err := domain.ValidateSHA256Digest("workspace inventory evidence", "sha256:"+inventory.EvidenceSHA256); err != nil {
		return nil, errors.Join(ErrUnknown, err)
	}
	if len(inventory.Entries) > sourceInventoryLimit {
		return nil, ErrUnknown
	}
	byOwner := make(map[ownership.OwnerKey]SourceDiscoveryRequest, len(requests))
	for _, request := range requests {
		if err := request.Validate(); err != nil {
			return nil, err
		}
		if _, duplicate := byOwner[request.Request.Owner]; duplicate {
			return nil, ErrConflict
		}
		byOwner[request.Request.Owner] = request
	}
	entries := make(map[ownership.OwnerKey]SourceInventoryEntry, len(inventory.Entries))
	for _, entry := range inventory.Entries {
		if err := validateServiceInventoryEntry(entry); err != nil {
			return nil, err
		}
		if _, duplicate := entries[entry.Request.Owner]; duplicate {
			return nil, ErrConflict
		}
		entries[entry.Request.Owner] = entry.Clone()
		request, exists := byOwner[entry.Request.Owner]
		if !exists {
			if entry.Observation.Presence != SourceRemoved {
				return nil, fmt.Errorf("%w: live Workspace source has no original state", ErrUnknown)
			}
			continue
		}
		if !entry.Request.Equal(request.Request) {
			return nil, fmt.Errorf("%w: Workspace inventory create differs from state", ErrConflict)
		}
		if entry.Cleanup != nil && (request.Cleanup == nil || *entry.Cleanup != *request.Cleanup) {
			return nil, fmt.Errorf("%w: Workspace inventory cleanup differs from state", ErrConflict)
		}
		if err := validateSourceObservation(request, entry.Observation); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// validateServiceInventoryEntry rejects impossible backend observations before
// an otherwise valid digest could hide an absent entry or an unbound tombstone.
// The backend independently proves the original journal and filesystem identity.
func validateServiceInventoryEntry(entry SourceInventoryEntry) error {
	if err := entry.Request.Validate(); err != nil {
		return err
	}
	if entry.Cleanup != nil {
		if err := entry.Cleanup.Validate(); err != nil {
			return err
		}
		if entry.Cleanup.Owner != entry.Request.Owner || entry.Cleanup.WorkspaceID != entry.Request.WorkspaceID {
			return ErrConflict
		}
	}
	switch entry.Observation.Presence {
	case SourcePresent, SourceOwnedPartial:
		if entry.Cleanup != nil && entry.Cleanup.SourceSHA256 != "" && entry.Observation.Source != nil {
			digest, err := entry.Observation.Source.EvidenceDigest()
			if err != nil || digest != entry.Cleanup.SourceSHA256 {
				return errors.Join(ErrConflict, err)
			}
		}
		return validateSourceObservation(SourceDiscoveryRequest{Request: entry.Request}, entry.Observation)
	case SourceRemoved, SourceCleanupPartial:
		if entry.Cleanup == nil || entry.Observation.Source != nil {
			return ErrUnknown
		}
		return nil
	default:
		return ErrUnknown
	}
}

// matchServiceSourceObservation proves that each state-directed read sees the
// captured original incarnation; absence is valid only when the whole inventory
// contained no entry for that original owner and the state permits absence.
func matchServiceSourceObservation(entries map[ownership.OwnerKey]SourceInventoryEntry, request SourceDiscoveryRequest, observed SourceDiscovery) error {
	entry, exists := entries[request.Request.Owner]
	if !exists {
		if observed.Presence != SourceAbsent {
			return fmt.Errorf("%w: Workspace source appeared after inventory", ErrUnknown)
		}
		return nil
	}
	if !reflect.DeepEqual(entry.Observation, observed) {
		return fmt.Errorf("%w: Workspace observation differs from original inventory", ErrUnknown)
	}
	return nil
}

// verifySourceInventory reobserves the complete captured graph after callbacks
// and immediately before effects; a newer valid inventory is drift. Revision
// conflict prevents a pre-effect create failure from initiating new rollback.
func (service *Service) verifySourceInventory(ctx context.Context, original SourceInventory) error {
	current, err := service.completeSourceInventory(ctx)
	if err != nil {
		return errors.Join(state.ErrRevisionConflict, err)
	}
	if original.EvidenceSHA256 == "" || !reflect.DeepEqual(current, original) {
		return errors.Join(state.ErrRevisionConflict, ErrUnknown, errors.New("original Workspace source inventory changed"))
	}
	return nil
}
