package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"

	"mydocker/internal/storagequota"
)

// QuotaBirthOriginal preserves a complete immutable private directory birth;
// its inode facts do not expose a data path, descriptor or publication right.
type QuotaBirthOriginal = quotaFreshRecord

// QuotaPreparedOriginal preserves the exact creator checkpoint and checksum,
// without turning private directory preparation into a mountable Snapshot.
type QuotaPreparedOriginal = quotaPreparedRecord

// QuotaDeleteOriginal preserves the original rollback and complete cleanup
// graph, including directories already removed from the live prefix.
type QuotaDeleteOriginal = quotaDeleteRecord

// QuotaRemovedOriginal retains completed removal evidence and the exact proof
// supplied to the allocator; removal alone is not completed quota retirement.
type QuotaRemovedOriginal = quotaRemovedRecord

// QuotaRetiredOriginal retains the original allocator retirement checkpoint;
// callers cannot replace this evidence with a currently absent data path.
type QuotaRetiredOriginal = quotaRetiredRecord

// QuotaInventoryEntry exposes one validated private incarnation to a wider
// startup graph validator. It includes complete allocation and creator originals
// but deliberately has no staging name, data path, FD or execution authority.
type QuotaInventoryEntry struct {
	IntentSchemaVersion        uint32
	Request                    QuotaRequest
	IntentChecksum             string
	ControlSHA256              string
	StagingPresent             bool
	PublishedPresent           bool
	Publication                *QuotaPublicationOriginal
	ExposureOrigin             *QuotaExposureOrigin
	ExposureHead               *QuotaExposureHead
	NamespaceOrigin            *QuotaNamespaceOrigin            `json:"namespace_origin,omitempty"`
	NamespacePrepared          *QuotaNamespaceExposure          `json:"namespace_prepared,omitempty"`
	NamespaceRootfsIntent      *QuotaNamespaceRootfsIntent      `json:"namespace_rootfs_intent,omitempty"`
	NamespaceRootfsReady       *QuotaNamespaceRuntimeRootfs     `json:"namespace_rootfs_ready,omitempty"`
	NamespaceActorRootfsIntent *QuotaNamespaceActorRootfsIntent `json:"namespace_actor_rootfs_intent,omitempty"`
	NamespaceActorRootfsReady  *QuotaNamespaceActorRootfs       `json:"namespace_actor_rootfs_ready,omitempty"`
	NamespaceComplete          *QuotaNamespaceCompletion        `json:"namespace_complete,omitempty"`
	NamespaceDelete            *QuotaNamespaceDeleteOriginal    `json:"namespace_delete,omitempty"`
	NamespaceRemoved           *quotaRemovedRecord              `json:"namespace_removed,omitempty"`
	NamespaceRetired           *quotaRetiredRecord              `json:"namespace_retired,omitempty"`
	ExposureNext               *QuotaExposureHead
	PublishedDelete            *QuotaPublishedDeleteOriginal
	PublishedRemoved           *quotaRemovedRecord
	PublishedRetired           *quotaRetiredRecord
	Allocation                 storagequota.Allocation
	Births                     [3]*QuotaBirthOriginal
	Prepared                   *QuotaPreparedOriginal
	Delete                     *QuotaDeleteOriginal
	Removed                    *QuotaRemovedOriginal
	Retired                    *QuotaRetiredOriginal
}

// Clone separates optional records and the rollback's response/receipt maps
// from callers that retain a graph across allocator activation or other checks.
func (entry QuotaInventoryEntry) Clone() QuotaInventoryEntry {
	for index, original := range entry.Births {
		if original != nil {
			copy := *original
			entry.Births[index] = &copy
		}
	}
	if entry.Prepared != nil {
		copy := *entry.Prepared
		entry.Prepared = &copy
	}
	if entry.Delete != nil {
		copy := *entry.Delete
		copy.Cancellation = copy.Cancellation.Clone()
		entry.Delete = &copy
	}
	if entry.Removed != nil {
		copy := *entry.Removed
		entry.Removed = &copy
	}
	if entry.Retired != nil {
		copy := *entry.Retired
		entry.Retired = &copy
	}
	if entry.ExposureOrigin != nil {
		copy := *entry.ExposureOrigin
		entry.ExposureOrigin = &copy
	}
	if entry.ExposureHead != nil {
		copy := *entry.ExposureHead
		entry.ExposureHead = &copy
	}
	if entry.ExposureNext != nil {
		copy := *entry.ExposureNext
		entry.ExposureNext = &copy
	}
	if entry.Publication != nil {
		copy := *entry.Publication
		entry.Publication = &copy
	}
	if entry.PublishedDelete != nil {
		copy := *entry.PublishedDelete
		entry.PublishedDelete = &copy
	}
	if entry.PublishedRemoved != nil {
		copy := *entry.PublishedRemoved
		entry.PublishedRemoved = &copy
	}
	if entry.PublishedRetired != nil {
		copy := *entry.PublishedRetired
		entry.PublishedRetired = &copy
	}
	if entry.NamespaceOrigin != nil {
		copy := *entry.NamespaceOrigin
		entry.NamespaceOrigin = &copy
	}
	if entry.NamespaceRootfsIntent != nil {
		value := *entry.NamespaceRootfsIntent
		entry.NamespaceRootfsIntent = &value
	}
	if entry.NamespaceRootfsReady != nil {
		value := *entry.NamespaceRootfsReady
		entry.NamespaceRootfsReady = &value
	}
	if entry.NamespaceActorRootfsIntent != nil {
		value := *entry.NamespaceActorRootfsIntent
		entry.NamespaceActorRootfsIntent = &value
	}
	if entry.NamespaceActorRootfsReady != nil {
		value := *entry.NamespaceActorRootfsReady
		entry.NamespaceActorRootfsReady = &value
	}
	if entry.NamespaceDelete != nil {
		copy := *entry.NamespaceDelete
		copy.References = cloneNamespaceRelease(copy.References)
		entry.NamespaceDelete = &copy
	}
	if entry.NamespaceRemoved != nil {
		copy := *entry.NamespaceRemoved
		entry.NamespaceRemoved = &copy
	}
	if entry.NamespaceRetired != nil {
		copy := *entry.NamespaceRetired
		entry.NamespaceRetired = &copy
	}
	entry.NamespacePrepared = cloneNamespaceExposure(entry.NamespacePrepared)
	if entry.NamespaceComplete != nil {
		copy := *entry.NamespaceComplete
		entry.NamespaceComplete = &copy
	}
	return entry
}

// QuotaInventory binds complete private quota evidence to the original whole
// snapshot graph, including legacy entries through its digest. It is a read-only
// input to cross-component validation, not a ledger join or activation grant.
type QuotaInventory struct {
	SchemaVersion  uint32
	Entries        []QuotaInventoryEntry
	EvidenceSHA256 string
}

// Clone detaches every mutable record while preserving the original empty-slice
// representation used by deterministic inventory comparisons.
func (inventory QuotaInventory) Clone() QuotaInventory {
	if inventory.Entries != nil {
		entries := make([]QuotaInventoryEntry, len(inventory.Entries))
		for index, entry := range inventory.Entries {
			entries[index] = entry.Clone()
		}
		inventory.Entries = entries
	}
	return inventory
}

// QuotaInventory captures the active creator's complete private quota graph
// without releasing or reopening its original EX gate. Legacy instances use
// their ordinary operation gate. The lifecycle read lock excludes local
// creation, cancellation and Close throughout capture and final comparison.
// Callers must retain and compare the result across wider recovery callbacks;
// it grants no publication, cleanup, allocator activation or durability right.
// Every error, including operation-gate release failure, returns no inventory.
func (snapshotter *FileSnapshotter) QuotaInventory(ctx context.Context) (QuotaInventory, error) {
	return snapshotter.readQuotaInventory(ctx, "")
}

// ActorRecoveryInventory restricts the complete creator inventory to namespace
// quota controls and their joined staging. It checks the same root and three
// layout inodes captured by EmptyRecoveryFingerprint before any Attempt birth.
func (snapshotter *FileSnapshotter) ActorRecoveryInventory(ctx context.Context, initialEmpty string) (QuotaInventory, error) {
	if initialEmpty == "" {
		return QuotaInventory{}, errors.New("original Snapshot layout missing")
	}
	return snapshotter.readQuotaInventory(ctx, initialEmpty)
}

// readQuotaInventory holds the original gate while joining the projected quota
// entries and rechecking their raw data. Actor recovery admits no legacy entries.
func (snapshotter *FileSnapshotter) readQuotaInventory(ctx context.Context, initialEmpty string) (result QuotaInventory, resultErr error) {
	if err := contextError(ctx); err != nil {
		return result, err
	}
	if snapshotter == nil {
		return result, errors.New("snapshotter is unavailable")
	}
	gate, err := snapshotter.beginSnapshotOperation()
	if err != nil {
		return result, err
	}
	defer func() {
		finishSnapshotOperation(gate, &resultErr)
		if resultErr != nil {
			result = QuotaInventory{}
		}
	}()
	snapshotter.lifecycle.RLock()
	defer snapshotter.lifecycle.RUnlock()
	if err := snapshotter.verifyCreatorGate(); err != nil {
		return result, err
	}
	original, _, err := snapshotter.discoverRecovery(ctx)
	if err != nil {
		return result, err
	}
	entries, err := snapshotter.quotaInventoryEntries(ctx, original, snapshotter.quotaManager)
	if err != nil {
		return result, err
	}
	bound := quotaInventoryObserver{QuotaObserver: snapshotter.quotaManager, allocations: make(map[storagequota.Reservation]storagequota.Allocation, len(entries))}
	for _, entry := range entries {
		bound.allocations[entry.Request.Reservation] = entry.Allocation
	}
	var observer QuotaObserver
	if !quotaObserverUnavailable(snapshotter.quotaManager) {
		observer = bound
	}
	current, _, err := snapshotter.discoverRecoveryWithQuota(ctx, observer)
	if err != nil {
		return result, err
	}
	if !reflect.DeepEqual(current, original) {
		return result, errors.Join(ErrCorrupt, errors.New("original active Snapshot inventory changed"))
	}
	if err := errors.Join(snapshotter.verifyRecoveryOriginals(ctx, original), snapshotter.verifyCreatorGate(), contextError(ctx)); err != nil {
		return result, err
	}
	if initialEmpty != "" {
		if len(original.Published) != 0 || len(original.LegacyStaging) != 0 || len(original.Controls) != len(entries) {
			return result, errors.New("actor Snapshot inventory includes unrelated control or publication")
		}
		staging := 0
		for _, entry := range entries {
			if entry.NamespaceOrigin == nil || entry.PublishedPresent {
				return result, errors.New("actor Snapshot inventory includes unrelated quota original")
			}
			if entry.StagingPresent {
				staging++
			}
		}
		if staging != len(original.Staging) {
			return result, errors.New("actor Snapshot staging lacks matching original")
		}
		rootPath := filepath.Dir(snapshotter.intentRoot)
		root, err := directoryIdentity(rootPath, ".")
		if err != nil {
			return result, err
		}
		if err := verifyEmptySnapshotLayout(rootPath, root); err != nil {
			return result, err
		}
		empty := recoveryInventory{Roots: original.Roots, Staging: map[string]string{}, Published: map[string]string{}, Controls: map[string]string{}, LegacyStaging: map[string]string{}}
		digest, err := checksumJSON(struct {
			Root      DirectoryIdentity
			Inventory recoveryInventory
		}{root, empty})
		if err != nil || digest != initialEmpty {
			return result, errors.Join(errors.New("actor Snapshot layout differs from original creator"), err)
		}
	}
	return quotaInventoryEvidence(original, entries)
}

// quotaInventoryObserver fixes allocation values during the final complete
// semantic scan. Other directory observations still use the original borrowed
// manager, so no allocation-only callback is appended after directory checks.
type quotaInventoryObserver struct {
	QuotaObserver
	allocations map[storagequota.Reservation]storagequota.Allocation
}

// InspectCleanupPrefix forwards only read-only original-prefix verification;
// it does not promote the captured allocation into a cleanup authority.
func (observer quotaInventoryObserver) InspectCleanupPrefix(ctx context.Context, reservation storagequota.Reservation, graph storagequota.CleanupDirectoryGraph, parent *os.File, leaves []*os.File) error {
	cleanup, ok := observer.QuotaObserver.(QuotaCleanupObserver)
	if !ok {
		return errors.New("original quota cleanup observer is unavailable")
	}
	return cleanup.InspectCleanupPrefix(ctx, reservation, graph, parent, leaves)
}

// InspectAllocation rejects a valid but different preparation stage instead of
// silently refreshing an allocation already exported by this observation.
func (observer quotaInventoryObserver) InspectAllocation(ctx context.Context, reservation storagequota.Reservation) (storagequota.Allocation, error) {
	original, exists := observer.allocations[reservation]
	if !exists || quotaObserverUnavailable(observer.QuotaObserver) {
		return storagequota.Allocation{}, errors.Join(ErrCorrupt, errors.New("Snapshot quota allocation was not captured"))
	}
	value, err := observer.QuotaObserver.InspectAllocation(ctx, reservation)
	if err != nil || value != original {
		return storagequota.Allocation{}, errors.Join(ErrCorrupt, errors.New("original active Snapshot quota allocation changed"), err)
	}
	return value, nil
}

// QuotaInventory reads only incarnations from this handle's captured graph.
// Even an empty quota result requires the complete original legacy inventory to
// remain valid; a caller must keep the borrowed observer and lifecycle quiescent.
func (discovery *Discovery) QuotaInventory(ctx context.Context) (QuotaInventory, error) {
	if discovery == nil || discovery.state == nil {
		return QuotaInventory{}, errors.New("snapshot discovery is unavailable")
	}
	state := discovery.state
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.quotaInventory(ctx)
}

// quotaInventory brackets projection with the same original snapshot graph,
// then ends with callback-free raw checks. Its caller holds the discovery mutex;
// no allocator, creator or cleanup side effect is available through this path.
func (state *snapshotDiscoveryState) quotaInventory(ctx context.Context) (QuotaInventory, error) {
	if state.closed {
		return QuotaInventory{}, os.ErrClosed
	}
	if _, err := state.discover(ctx); err != nil {
		return QuotaInventory{}, err
	}
	entries, err := state.quotaInventoryEntries(ctx)
	if err != nil {
		return QuotaInventory{}, err
	}
	if _, err := state.discover(ctx); err != nil {
		return QuotaInventory{}, err
	}
	if err := state.store.verifyRecoveryOriginals(ctx, state.inventory); err != nil {
		return QuotaInventory{}, err
	}
	return quotaInventoryEvidence(state.inventory, entries)
}

// quotaInventoryEvidence binds both legacy and quota originals to a path-free
// value projection after the caller has completed all final read-only checks.
func quotaInventoryEvidence(original recoveryInventory, entries []QuotaInventoryEntry) (QuotaInventory, error) {
	inventory := QuotaInventory{SchemaVersion: 1, Entries: entries}
	var err error
	inventory.EvidenceSHA256, err = checksumJSON(struct {
		Originals recoveryInventory
		Quota     QuotaInventory
	}{original, inventory})
	if err != nil {
		return QuotaInventory{}, err
	}
	return inventory, nil
}

// quotaInventoryEntries projects only the originally enumerated controls. Full
// discovery has already validated every layout and phase; final discovery and
// raw comparison reject substitutions during these extra ledger callbacks.
func (state *snapshotDiscoveryState) quotaInventoryEntries(ctx context.Context) ([]QuotaInventoryEntry, error) {
	state.store.lifecycle.RLock()
	defer state.store.lifecycle.RUnlock()
	return state.store.quotaInventoryEntries(ctx, state.inventory, state.observer)
}

// quotaInventoryEntries projects a previously captured control set while the
// caller holds the lifecycle read lock. Later raw checks must still compare the
// original graph because read-only allocator callbacks can observe drift.
func (snapshotter *FileSnapshotter) quotaInventoryEntries(ctx context.Context, original recoveryInventory, observer QuotaObserver) ([]QuotaInventoryEntry, error) {
	names := make([]string, 0, len(original.Controls))
	for name := range original.Controls {
		names = append(names, name)
	}
	sort.Strings(names)
	var entries []QuotaInventoryEntry
	for _, name := range names {
		if err := contextError(ctx); err != nil {
			return nil, err
		}
		var intent snapshotCreateIntent
		if err := readStableJSON(filepath.Join(snapshotter.intentRoot, name, "intent.json"), &intent); err != nil {
			return nil, err
		}
		if snapshotDirectoryName(intent.SnapshotKey) != name {
			return nil, ErrCorrupt
		}
		control, err := snapshotter.readStableControl(ctx, intent.SnapshotKey)
		if err != nil {
			return nil, err
		}
		if control.Intent.Quota == nil {
			continue
		}
		if !quotaCreationIntent(control) || control.Quota == nil {
			return nil, ErrCorrupt
		}
		allocation, err := inspectQuotaAllocationWithObserver(ctx, *control.Intent.Quota, observer)
		if err != nil {
			return nil, err
		}
		entry := QuotaInventoryEntry{
			IntentSchemaVersion: control.Intent.SchemaVersion,
			Request:             QuotaRequest{Key: control.Intent.SnapshotKey, ParentChainID: control.Intent.ParentChainID, AttemptID: control.Intent.AttemptID, Reservation: *control.Intent.Quota},
			IntentChecksum:      control.Intent.Checksum, ControlSHA256: original.Controls[name],
			StagingPresent: original.Staging[control.Intent.StagingName] != "", Allocation: allocation,
			PublishedPresent: original.Published[name] != "", Publication: control.Quota.Publication, PublishedDelete: control.Quota.PublishedDelete, PublishedRemoved: control.Quota.PublishedRemoved, PublishedRetired: control.Quota.PublishedRetired,
			Births: control.Quota.Fresh, Prepared: control.Quota.Prepared,
			ExposureOrigin: control.Quota.ExposureOrigin, ExposureHead: control.Quota.ExposureHead, ExposureNext: control.Quota.ExposureNext,
			NamespaceOrigin: control.Quota.NamespaceOrigin, NamespacePrepared: control.Quota.NamespacePrepared, NamespaceComplete: control.Quota.NamespaceComplete, NamespaceRootfsIntent: control.Quota.NamespaceRootfsIntent, NamespaceRootfsReady: control.Quota.NamespaceRootfsReady, NamespaceActorRootfsIntent: control.Quota.NamespaceActorRootfsIntent, NamespaceActorRootfsReady: control.Quota.NamespaceActorRootfsReady, NamespaceDelete: control.Quota.NamespaceDelete, NamespaceRemoved: control.Quota.NamespaceRemoved, NamespaceRetired: control.Quota.NamespaceRetired,
			Delete: control.Quota.Delete, Removed: control.Quota.Removed, Retired: control.Quota.Retired,
		}
		entries = append(entries, entry.Clone())
	}
	return entries, nil
}
