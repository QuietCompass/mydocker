//go:build linux && amd64

package workspace

import (
	"context"
	"errors"
	"mydocker/internal/storagequota"
	"reflect"
	"sort"
)

// QuotaSourceInventory enumerates every actual root member and matches it to
// the original owner before returning live kernel or completed removal evidence.
func (q *UnattachedQuotaSources) QuotaSourceInventory(ctx context.Context) (SourceInventory, error) {
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	return q.inventoryLocked(ctx)
}

// inventoryLocked performs named source, quota, history, and complete root
// reads under the original file store lock; no source is adopted from the disk.
func (q *UnattachedQuotaSources) inventoryLocked(ctx context.Context) (SourceInventory, error) {
	var zero SourceInventory
	if err := q.files.verifyRoot(ctx); err != nil {
		return zero, err
	}
	original, err := q.manager.ObserveOriginal(ctx)
	if err != nil || original != q.original {
		return zero, errors.Join(ErrUnknown, err)
	}
	if len(q.sources) > sourceInventoryLimit {
		return zero, ErrUnknown
	}
	var expected []string
	var entries []SourceInventoryEntry
	controls := map[string]map[string]inventoryControl{}
	for _, s := range q.sources {
		if s.unknown != nil {
			return zero, ErrUnknown
		}
		expected = append(expected, s.historyName)
		controls[s.request.Owner.Token] = s.controls
		entry := SourceInventoryEntry{Request: s.request.Clone()}
		if s.reservation.ProjectID == 0 {
			if err = q.inspectUnreserved(ctx, s.request, s); err != nil {
				return zero, err
			}
			entry.Observation.Presence = SourceOwnedPartial
			if s.noProjectRemoval != nil {
				auth := s.noProjectRemoval.Authority
				entry.Cleanup = &auth
				entry.Observation.Presence = SourceRemoved
			}
		} else if s.retired.SchemaVersion != 0 {
			if err = q.inspectRetired(ctx, s); err != nil {
				return zero, err
			}
			auth := s.deleteAuthority
			entry.Cleanup = &auth
			entry.Observation = SourceDiscovery{Presence: SourceRemoved}
		} else if s.release != nil {
			parent, _, err := q.inspectReclaim(ctx, s)
			if err != nil {
				return zero, err
			}
			if parent {
				expected = append(expected, s.parentName)
			}
			auth := s.release.Authority
			entry.Cleanup = &auth
			entry.Observation = SourceDiscovery{Presence: SourceCleanupPartial}
		} else {
			expected = append(expected, s.parentName)
			pub, err := q.inspect(ctx, s)
			if err != nil {
				return zero, err
			}
			entry.Observation = SourceDiscovery{Presence: SourcePresent, Source: &pub.Source}
		}
		entries = append(entries, entry)
	}
	sort.Strings(expected)
	names, err := listNamesBounded(q.files.root, len(expected)+1)
	if err != nil {
		return zero, err
	}
	sort.Strings(names)
	if len(names) != len(expected) || (len(names) > 0 && !reflect.DeepEqual(names, expected)) {
		return zero, ErrUnknown
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Request.Owner.Token < entries[j].Request.Owner.Token })
	digest, err := recordChecksum(struct {
		Root     directoryIdentity
		Manager  storagequota.ManagerOriginal
		Entries  []SourceInventoryEntry
		Controls map[string]map[string]inventoryControl
	}{q.files.identity, original, entries, controls})
	if err != nil {
		return zero, err
	}
	return SourceInventory{Entries: entries, EvidenceSHA256: digest}, nil
}

// DiscoverQuotaSource checks an exact original in the complete physical root.
// Missing state or a missing receipt by itself does not certify absence.
func (q *UnattachedQuotaSources) DiscoverQuotaSource(ctx context.Context, r SourceDiscoveryRequest) (SourceDiscovery, error) {
	if err := r.Validate(); err != nil || r.Request.Storage == nil {
		return SourceDiscovery{}, errors.Join(ErrConflict, err)
	}
	inventory, err := q.QuotaSourceInventory(ctx)
	if err != nil {
		return SourceDiscovery{}, err
	}
	observed := SourceDiscovery{Presence: SourceAbsent}
	for _, entry := range inventory.Entries {
		if entry.Request.Owner != r.Request.Owner {
			continue
		}
		if !entry.Request.Equal(r.Request) || entry.Cleanup != nil && (r.Cleanup == nil || *entry.Cleanup != *r.Cleanup) {
			return SourceDiscovery{}, ErrConflict
		}
		observed = entry.Observation
		break
	}
	if err = validateSourceObservation(r, observed); err != nil {
		return SourceDiscovery{}, err
	}
	return observed.Clone(), nil
}

var _ QuotaSourceBackend = (*UnattachedQuotaSources)(nil)

// MatchQuotaLedger reobserves every original source and matches its complete
// allocation to the shared manager ledger. The snapshot owner remains
// responsible for all other projects, including unknown Workspace allocations.
func (q *UnattachedQuotaSources) MatchQuotaLedger(ctx context.Context, ledger []storagequota.Allocation) ([]storagequota.Allocation, string, error) {
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	inv, err := q.inventoryLocked(ctx)
	if err != nil {
		return nil, "", err
	}
	expected := make(map[uint32]storagequota.Allocation, len(q.sources))
	pending := make(map[uint32]*unusedQuotaSource)
	for _, src := range q.sources {
		r := src.reservation
		if r.ProjectID == 0 {
			continue
		}
		if !q.original.Matches(r) {
			return nil, "", ErrUnknown
		}
		if _, exists := expected[r.ProjectID]; exists {
			return nil, "", ErrConflict
		}
		a := storagequota.Allocation{ProjectID: r.ProjectID, Intent: r.Intent, Directories: src.publication.Quota.Binding, State: storagequota.AllocationDirectoriesPrepared}
		if src.retired.SchemaVersion != 0 {
			a.State = storagequota.AllocationRetired
			a.Retirement = src.retired.Retirement
		} else if src.removed != nil {
			pending[r.ProjectID] = src
		}
		expected[r.ProjectID] = a
	}
	remaining := make([]storagequota.Allocation, 0, len(ledger))
	seen := map[uint32]bool{}
	for _, a := range ledger {
		if seen[a.ProjectID] {
			return nil, "", ErrConflict
		}
		seen[a.ProjectID] = true
		e, exists := expected[a.ProjectID]
		if !exists {
			remaining = append(remaining, a)
			continue
		}
		if src := pending[a.ProjectID]; src != nil && (a.State == storagequota.AllocationRetiring || a.State == storagequota.AllocationRetired) {
			e.State = a.State
			e.Retirement = storagequota.RetirementCheckpoint{FromState: storagequota.AllocationDirectoriesPrepared, Proof: *src.removed}
			if e != a {
				return nil, "", ErrConflict
			}
			if a.State == storagequota.AllocationRetired {
				authority := storagequota.RetirementAuthority{SchemaVersion: 1, Reservation: src.reservation, Retirement: e.Retirement}
				if err := q.manager.InspectRetired(ctx, authority); err != nil {
					return nil, "", err
				}
			}
		}
		if e != a {
			return nil, "", ErrConflict
		}
		delete(expected, a.ProjectID)
	}
	if len(expected) != 0 {
		return nil, "", ErrUnknown
	}
	return remaining, inv.EvidenceSHA256, nil
}

// publishControl writes one new immutable fact then captures its original native
// identity and content. Replacing it with identical bytes cannot replay it.
func (q *UnattachedQuotaSources) publishControl(s *unusedQuotaSource, name string, value any) error {
	if s.controls == nil {
		s.controls = make(map[string]inventoryControl)
	}
	if _, exists := s.controls[name]; exists {
		return ErrConflict
	}
	if err := writeRecord(s.history, name, value, q.files.syncFile); err != nil {
		return err
	}
	_, entry, err := readInventoryControl(s.history, name)
	if err != nil {
		return err
	}
	s.controls[name] = entry
	return nil
}

// verifyControls reads every named control inode, stable metadata and checksum.
// Unknown directory members, missing originals and identical-byte swaps fail.
func (s *unusedQuotaSource) verifyControls() error {
	if len(s.controls) == 0 {
		return ErrUnknown
	}
	names, err := listNamesBounded(s.history, len(s.controls)+1)
	if err != nil || len(names) != len(s.controls) {
		return errors.Join(ErrUnknown, err)
	}
	for _, name := range names {
		expected, exists := s.controls[name]
		if !exists {
			return ErrUnknown
		}
		_, entry, err := readInventoryControl(s.history, name)
		if err != nil || entry != expected {
			return errors.Join(ErrUnknown, err)
		}
	}
	return nil
}
