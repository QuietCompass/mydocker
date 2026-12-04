//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"reflect"
	"sort"
	"strings"

	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
	"mydocker/internal/strictjson"
)

// readOwnedRecovery authenticates the original actor before and after the RPC,
// and joins its response to the exact independently verified Store claims.
func (client *StorageActorClient) readOwnedRecovery(ctx context.Context, request storageActorGraphRequest) (storageActorRecoveryWitness, error) {
	var zero storageActorRecoveryWitness
	frame, nonce, err := client.callActorFrame(ctx, "recovery-owned", request)
	if err != nil {
		return zero, err
	}
	w, err := decodeStorageActorRecoveryResponse(frame, nonce, client.origin, "recovery-owned")
	if err != nil {
		return zero, err
	}
	want, err := storageActorRecoveryHash(request)
	if err != nil || want != w.Claims {
		return zero, errors.Join(errors.New("actor returned a different Executor recovery request"), err)
	}
	return w, nil
}

// captureOwnedRecovery locks all requested original owners in canonical order.
// A busy Attempt returns an explicit conflict instead of waiting with the actor
// registry lock held, as acquisition takes these locks in the opposite order.
func (server *storageActorServer) captureOwnedRecovery(raw json.RawMessage, nonce string) (storageActorRecoveryResponse, error) {
	var zero storageActorRecoveryResponse
	var req storageActorGraphRequest
	if err := strictjson.Decode(raw, &req); err != nil {
		return zero, err
	}
	canonical, err := json.Marshal(req)
	if err != nil || !bytes.Equal(canonical, raw) || !validDigest(nonce) || server == nil {
		return zero, errors.New("invalid original actor recovery request")
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.ctx == nil || server.ctx.Err() != nil || server.unknown != nil || server.acquiring != nil || server.journal == nil || server.manager == nil || server.snapshotter == nil || server.builder == nil || server.cgroups == nil {
		return zero, errors.New("actor graph unavailable or acquisition in progress")
	}
	if req.SchemaVersion != req.wireVersion() || req.Incarnation != server.journal.origin.Incarnation || len(req.Claims) == 0 || len(req.Claims) != len(server.attempts) {
		return zero, errors.New("actor and Store disagree about Attempt inventory")
	}
	last := ""
	for _, c := range req.Claims {
		key := c.Reference.Owner.Token
		a := server.attempts[key]
		if key <= last || a == nil || !a.mu.TryLock() {
			return zero, errors.New("actor Attempt is busy, duplicated or unavailable")
		}
		defer a.mu.Unlock()
		last = key
		if err := a.validateRecoveryClaim(c, server.journal); err != nil {
			return zero, err
		}
	}
	first, err := server.observeOwnedGraph(req)
	if err != nil {
		return zero, err
	}
	again, err := server.observeOwnedGraph(req)
	if err != nil {
		return zero, err
	}
	if first != again {
		return zero, errors.New("original actor graph changed during recovery discovery")
	}
	return storageActorRecoveryResponse{Nonce: nonce, Witness: first}, nil
}

// validateRecoveryClaim requires a complete, unfenced, finalized Attempt with
// the identical create and executor binding and its original source callback.
func (a *storageActorAttempt) validateRecoveryClaim(c storageActorRecoveryClaim, j *storageActorJournal) error {
	if baseline := c.OOMBaseline; baseline != nil {
		if c.Phase != domain.AttemptStopped || baseline.Owner != a.birth.Owner || baseline.CgroupEvidenceSHA256 != a.birth.Cgroup.EvidenceSHA256 || baseline.Validate() != nil {
			return errors.New("Executor recovery baseline differs from original Attempt cgroup")
		}
	}
	if a.unknown != nil || a.cancelFence != nil || a.reference != c.Reference || a.journal != j || c.Reference.ValidateFor(j.origin.Incarnation, a.birth) != nil || a.birth.CreateBinding != c.Create || a.allocatorOriginal != j.origin.Manager || !j.origin.Manager.Matches(a.reservation) {
		return errors.New("actor original create or quota binding differs")
	}
	got, err := storageActorRecoveryHash(a.birth.Executor)
	expectedResources := 11
	if a.birth.IO != nil {
		if a.ioIntent == nil || a.ioRequest == nil || a.ioIntent.Actor == nil || a.ioIntent.Owner != c.Reference.Owner || a.ioIntent.Actor.BirthSHA256 != c.Reference.BirthSHA256 || a.ioIntent.Actor.Incarnation != c.Reference.Incarnation || a.ioIntent.Policy != *a.birth.IO || !reflect.DeepEqual(a.ioIntent, a.ioRequest.Existing) {
			return errors.New("actor recovery lacks original I/O offer")
		}
		digest, e := a.ioIntent.EvidenceDigest()
		if e != nil || digest != c.IOIntentSHA256 {
			return errors.Join(errors.New("I/O Store and original actor intentions differ"), e)
		}
		expectedResources++
	} else if c.IOIntentSHA256 != "" || a.ioIntent != nil || a.ioRequest != nil {
		return errors.New("unexpected I/O plan on ordinary Executor")
	}
	if err != nil || got != c.ExecutorSHA256 || len(c.Resources) != expectedResources || (a.birth.WorkspaceIntent != nil) != (c.Workspace != nil) {
		return errors.New("unsupported or mismatched Executor binding during recovery")
	}
	if a.child == nil || a.child.anchor == nil || !a.child.finalized || a.child.uncertain != nil || a.source == nil || a.pinOwner == nil || a.rawPin == nil || a.pinOwner.pin != a.rawPin || a.rootMetadata == nil || a.rootExposure == nil || a.artifacts == nil || a.inputs == nil || a.apparmor == nil || a.applicationSpool == nil {
		return errors.New("actor lacks finalized original owners")
	}
	select {
	case <-a.source.done:
	default:
		return errors.New("actor source callback has not finished")
	}
	if c.Phase == domain.AttemptAbsent {
		r := a.retirement
		if r == nil || r.cgroupRemoved != (a.ioIntent == nil) || a.ioCgroupRemoved != (a.ioIntent != nil) || r.authority.Validate() != nil || r.authority.Reservation != a.reservation || r.cleanup.OperationID != c.DeleteID || r.cleanup.Fingerprint != c.DeleteFingerprint || !r.pivot.Closed || !r.pivot.ReverseComplete || !a.child.closed || !a.child.anchor.Released() || len(r.removed) != len(storageActorCleanupOrder) {
			return errors.New("original actor retirement incomplete")
		}
		for _, kind := range storageActorCleanupOrder {
			if !r.removed[kind] {
				return errors.New("missing actor retirement predecessor")
			}
		}
	} else if a.retirement != nil || a.child.closed || c.DeleteID != "" || c.Phase != domain.AttemptRunning && c.Phase != domain.AttemptStopped && c.Phase != domain.AttemptCreated {
		return errors.New("live actor and finalized Store phase differ")
	}
	return nil
}

// observeOwnedGraph joins actor journals, exact Snapshot/Bundle inventories,
// quota reservations, pins and current wrapper/resource evidence under the
// original registry and Attempt locks, without recreating any authority.
func (server *storageActorServer) observeOwnedGraph(req storageActorGraphRequest) (storageActorRecoveryWitness, error) {
	var w storageActorRecoveryWitness
	ctx := server.ctx
	origin, err := server.manager.ObserveOriginal(ctx)
	if err != nil || origin != server.journal.origin.Manager {
		return w, errors.Join(errors.New("owned actor quota manager changed"), err)
	}
	ledger, err := server.manager.List(ctx)
	if err != nil {
		return w, err
	}
	if server.workspaceSources != nil {
		ledger, w.WorkspaceSources, err = server.workspaceSources.MatchQuotaLedger(ctx, ledger)
		if err != nil {
			return w, err
		}
	}
	inventory, err := server.snapshotter.ActorRecoveryInventory(ctx, server.fresh.Snapshots)
	if err != nil {
		return w, err
	}
	if inventory.SchemaVersion != 1 || len(req.Claims) != len(inventory.Entries) || !validDigest(inventory.EvidenceSHA256) {
		return w, errors.New("actor Snapshot inventory differs from Store membership")
	}
	byProject := make(map[uint32]snapshot.QuotaInventoryEntry, len(inventory.Entries))
	for _, entry := range inventory.Entries {
		id := entry.Request.Reservation.ProjectID
		if _, dup := byProject[id]; dup {
			return w, errors.New("duplicate actor Snapshot project")
		}
		byProject[id] = entry
	}
	newIDs := map[uint32]bool{}
	originalRetired := []storagequota.Allocation{}
	for _, allocation := range ledger {
		entry, ok := byProject[allocation.ProjectID]
		if !ok {
			originalRetired = append(originalRetired, allocation)
			continue
		}
		if newIDs[allocation.ProjectID] || !reflect.DeepEqual(entry.Allocation, allocation) {
			return w, errors.New("allocator and Snapshot records disagree")
		}
		newIDs[allocation.ProjectID] = true
	}
	retired, err := storageActorRetiredFingerprint(originalRetired)
	if err != nil || retired != server.fresh.Retired || len(newIDs) != len(req.Claims) {
		return w, errors.Join(errors.New("unowned quota allocation or changed original retired history"), err)
	}
	var activeBundles []domain.AttemptID
	observations := map[string]string{}
	for _, claim := range req.Claims {
		a := server.attempts[claim.Reference.Owner.Token]
		entry, ok := byProject[a.reservation.ProjectID]
		if !ok || !newIDs[a.reservation.ProjectID] {
			return w, errors.New("duplicate or missing Attempt quota reservation")
		}
		delete(newIDs, a.reservation.ProjectID)
		if err := a.verifyRecoverySnapshotEntry(claim, entry); err != nil {
			return w, err
		}
		if claim.Phase != domain.AttemptAbsent {
			activeBundles = append(activeBundles, claim.Reference.AttemptID)
		}
		digest, err := a.observeRecoveryResources(ctx, server, claim)
		if err != nil {
			return w, fmt.Errorf("observe original Executor %s: %w", claim.Reference.AttemptID, err)
		}
		observations[a.reference.Owner.Token] = digest
	}
	w.Inventory.Bundles, err = server.builder.PublishedRecoveryFingerprint(ctx, activeBundles)
	if err != nil {
		return w, err
	}
	w.Inventory.Snapshots = inventory.EvidenceSHA256
	w.Inventory.Retired, err = storageActorRecoveryHash(ledger)
	if err != nil {
		return w, err
	}
	if err := server.verifyOwnedPins(req.Claims); err != nil {
		return w, err
	}
	w.Pins, w.Controller = server.pinsID, server.controllerID
	w.SocketInode, err = server.verifyRecoveryEndpoint()
	if err != nil {
		return w, err
	}
	var head string
	w.Birth, w.Configuration, head, err = server.ownedRecoveryJournal(req.Claims)
	if err != nil {
		return w, err
	}
	w.Claims, err = storageActorRecoveryHash(req)
	if err != nil {
		return w, err
	}
	w.Graph, err = storageActorRecoveryHash(struct {
		Journal      string
		Observations map[string]string
	}{head, observations})
	return w, err
}

// verifyRecoverySnapshotEntry uses the original reserved project, completed
// source and actor rootfs. A deleted Attempt additionally needs the complete
// original quota deletion/retirement sequence and absence of its staging data.
func (a *storageActorAttempt) verifyRecoverySnapshotEntry(c storageActorRecoveryClaim, e snapshot.QuotaInventoryEntry) error {
	want := snapshot.QuotaRequest{Key: a.birth.Owner.Token, ParentChainID: a.birth.ParentChainID, AttemptID: a.birth.AttemptID, Reservation: a.reservation}
	if e.Request != want || !reflect.DeepEqual(e.NamespacePrepared, a.rootExposure) || !reflect.DeepEqual(e.NamespaceActorRootfsReady, a.rootMetadata) || e.NamespaceComplete == nil || *e.NamespaceComplete != a.rootCompletion || a.rootMetadata.ValidateFor(*a.rootExposure, a.rootCompletion, a.reservation) != nil || e.PublishedPresent {
		return errors.New("actor Snapshot control disagrees with original source, reservation or rootfs")
	}
	if c.Phase == domain.AttemptAbsent {
		if e.NamespaceDelete == nil || e.NamespaceDelete.Request != a.retirement.cleanup || e.NamespaceRemoved == nil || e.NamespaceRetired == nil || !reflect.DeepEqual(e.NamespaceRetired.Authority, a.retirement.authority) || e.StagingPresent || e.Allocation.State != storagequota.AllocationRetired {
			return errors.New("actor Snapshot lacks original quota retirement")
		}
	} else if !e.StagingPresent || e.NamespaceDelete != nil || e.NamespaceRemoved != nil || e.NamespaceRetired != nil || e.Allocation.State == storagequota.AllocationRetired {
		return errors.New("actor Snapshot has unexpected live storage state")
	}
	return nil
}

// ownedRecoveryJournal compares every scope with the locked original registry,
// requires exactly one final publication per Attempt and checks each actual
// delete record against the original operation and adopted resource evidence.
func (server *storageActorServer) ownedRecoveryJournal(claims []storageActorRecoveryClaim) (string, string, string, error) {
	j := server.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.verifyLocked(server.ctx); err != nil {
		return "", "", "", err
	}
	first, config, err := j.birthConfiguration(server.config)
	if err != nil {
		return "", "", "", err
	}
	owners := map[string]storageActorRecoveryClaim{}
	final := map[string]bool{}
	ioCommitted := map[string]bool{}
	ioVerified := map[string]bool{}
	removed := map[string]map[ownership.Kind]bool{}
	cgroupIntent := map[string]string{}
	cgroupClosed := map[string]bool{}
	for _, c := range claims {
		owners[c.Reference.Owner.Token] = c
		removed[c.Reference.Owner.Token] = map[ownership.Kind]bool{}
	}
	for _, record := range j.records[2:] {
		if record.Scope == nil || strings.Contains(record.Phase, "unknown") {
			return "", "", "", errors.New("actor journal has unscoped or uncertain history")
		}
		key := record.Scope.Owner.Token
		c, ok := owners[key]
		if !ok || *record.Scope != c.Reference {
			return "", "", "", errors.New("actor journal includes unrelated owner")
		}
		switch record.Phase {
		case "finalize-ready":
			a := server.attempts[key]
			want, err := json.Marshal(struct {
				Observation storageActorFinalObservation `json:"observation"`
				Receipt     ownership.Receipt            `json:"receipt"`
			}{a.finalObservation, a.finalReceipt})
			if err != nil || !bytes.Equal(record.Payload, want) {
				return "", "", "", errors.New("actor finalized journal differs from original ACK and receipt")
			}
			if final[key] {
				return "", "", "", errors.New("duplicate finalized actor receipt")
			}
			final[key] = true
		case "io-intent-committed":
			a := server.attempts[key]
			raw, err := json.Marshal(a.ioIntent)
			if !final[key] || ioCommitted[key] || c.IOIntentSHA256 == "" || a.ioIntent == nil || err != nil || !bytes.Equal(raw, record.Payload) {
				return "", "", "", errors.New("actor I/O journal differs from its original durable commit")
			}
			ioCommitted[key] = true
		case "io-admission-verified":
			a := server.attempts[key]
			raw, err := json.Marshal(a.ioReceipt)
			if !ioCommitted[key] || ioVerified[key] || a.ioIntent == nil || providerapi.ValidateIOAdmissionReceipt(a.ioReceipt, *a.ioIntent) != nil || err != nil || !bytes.Equal(raw, record.Payload) {
				return "", "", "", errors.New("actor I/O journal lacks completed original admission")
			}
			ioVerified[key] = true
		case "remove-closed", originalCgroupBefore, originalCgroupClosed:
			var q providerapi.ExecutorCleanupRequest
			if err := strictjson.Decode(record.Payload, &q); err != nil {
				return "", "", "", err
			}
			digest, err := storageActorRecoveryHash(q.Resource.Receipt)
			if err != nil || q.Validate() != nil || q.Reference != c.Reference || !final[key] || c.Phase != domain.AttemptAbsent || c.DeleteID != q.Operation.ID || c.DeleteFingerprint != q.Operation.Fingerprint || c.Resources[q.Resource.Receipt.Kind] != digest || removed[key][q.Resource.Receipt.Kind] {
				return "", "", "", errors.New("actor removal journal differs from original delete")
			}
			if record.Phase == "remove-closed" {
				if q.Resource.Receipt.Kind == ownership.KindAttemptCgroup {
					return "", "", "", errors.New("cgroup released as private actor resource")
				}
				removed[key][q.Resource.Receipt.Kind] = true
				continue
			}
			if q.Resource.Receipt.Kind != ownership.KindAttemptCgroup || c.IOIntentSHA256 != "" || len(removed[key]) != len(storageActorCleanupOrder) {
				return "", "", "", errors.New("cgroup journal differs from original retirement order")
			}
			switch record.Phase {
			case originalCgroupBefore:
				if cgroupIntent[key] != "" {
					return "", "", "", errors.New("duplicate original cgroup removal")
				}
				cgroupIntent[key] = string(record.Payload)
			case originalCgroupClosed:
				if cgroupIntent[key] != string(record.Payload) || cgroupClosed[key] {
					return "", "", "", errors.New("original cgroup removal lacks matching intent")
				}
				cgroupClosed[key] = true
			}
		}
	}
	for _, c := range claims {
		key := c.Reference.Owner.Token
		if cgroupClosed[key] != (c.Phase == domain.AttemptAbsent && c.IOIntentSHA256 == "") || !final[key] || ioVerified[key] != (c.IOIntentSHA256 != "") || ioCommitted[key] != ioVerified[key] || c.Phase == domain.AttemptAbsent && len(removed[key]) != len(storageActorCleanupOrder) {
			return "", "", "", errors.New("actor journal incomplete for recovered Attempt")
		}
	}
	return first, config, j.records[len(j.records)-1].Checksum, nil
}

// verifyOwnedPins enumerates all owner names through an independently opened
// original pins directory; each member also undergoes live or retired checks.
func (server *storageActorServer) verifyOwnedPins(claims []storageActorRecoveryClaim) (resultErr error) {
	if err := server.verifyPinsController(); err != nil {
		return err
	}
	held, err := readQuotaPinIdentity(server.pins)
	if err != nil || held != server.pinsID || !storageActorPinsOnController(held, server.controllerID) {
		return errors.Join(errors.New("original pins root changed"), err)
	}
	cursor, err := openStorageActorSpoolChild(server.controller, "pins", true)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, cursor.Close()) }()
	named, err := readQuotaPinIdentity(cursor)
	if err != nil || named != held {
		return errors.Join(errors.New("owned pins root name differs"), err)
	}
	names, err := cursor.Readdirnames(len(claims) + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(names) != len(claims) {
		return errors.New("unowned or missing pin directory")
	}
	sort.Strings(names)
	for i, c := range claims {
		if names[i] != c.Reference.Owner.Token {
			return errors.New("pin owner differs from actor registry")
		}
		a := server.attempts[names[i]]
		if c.Phase == domain.AttemptAbsent {
			if a.pinMount == nil {
				return errors.New("retired pin mount original missing")
			}
			if err := a.pinMount.verifyReleased(server.ctx, a.rawPin); err != nil {
				return err
			}
		} else if err := a.verifyLiveRecoveryPin(server.ctx); err != nil {
			return err
		}
	}
	return nil
}

// verifyLiveRecoveryPin checks every original record and the live nsfs mount,
// then rejects extra names including an otherwise correctly named extra record.
func (a *storageActorAttempt) verifyLiveRecoveryPin(ctx context.Context) error {
	pin := a.rawPin
	pin.mu.Lock()
	defer pin.mu.Unlock()
	if pin.root == nil || pin.tainted || pin.frozen || pin.reopened || pin.closeErr != nil || pin.actor != a.pinOwner || len(pin.records) == 0 {
		return errors.New("live pin capability differs")
	}
	if err := pin.verifyRecords(ctx); err != nil {
		return err
	}
	if err := pin.observePin(ctx); err != nil {
		return err
	}
	names, err := pin.names()
	if err != nil {
		return err
	}
	expected := map[string]bool{quotaPinLeaf: true}
	for i := range pin.records {
		expected[quotaPinRecordName(i)] = true
	}
	if len(names) != len(expected) {
		return errors.New("live pin contains unexpected entries")
	}
	for _, name := range names {
		if !expected[name] {
			return errors.New("live pin contains unowned name")
		}
	}
	return nil
}

// observeRecoveryResources matches each adopted Store receipt to the actual
// original and observes its present/absent state with the same Inspect path
// used for a single resource. The cgroup is checked via its own manager.
func (a *storageActorAttempt) observeRecoveryResources(ctx context.Context, server *storageActorServer, c storageActorRecoveryClaim) (string, error) {
	live := c.Phase != domain.AttemptAbsent
	source := a.source
	source.mu.Lock()
	ready := source.owner == a.pinOwner && source.accepted && source.failure == nil && source.completion == a.rootCompletion
	receipts := []ownership.Receipt{a.birth.Cgroup, a.birth.Gate, a.birth.Streams, a.init, a.namespaces[ownership.KindPIDNamespace], a.namespaces[ownership.KindMountNamespace], a.pinReceipt, source.snapshotReceipt, source.overlayReceipt, a.bundleResult.Receipt, a.finalReceipt}
	source.mu.Unlock()
	if !ready {
		return "", errors.New("completed actor source differs from its original")
	}
	present, err := server.cgroups.InspectAttemptPresence(ctx, c.Reference.SandboxID, c.Reference.AttemptID)
	if err != nil || present != live {
		return "", errors.Join(errors.New("actor original cgroup differs from Store phase"), err)
	}
	var observed []providerapi.ResourceObservation
	for _, original := range receipts {
		if original.Adopted || original.Owner != c.Reference.Owner {
			return "", errors.New("crossed original actor receipt")
		}
		adopted, err := original.Adopt()
		if err != nil {
			return "", err
		}
		got, err := storageActorRecoveryHash(adopted)
		if err != nil || got != c.Resources[adopted.Kind] {
			return "", errors.Join(errors.New("actor original differs from adopted Store receipt"), err)
		}

		if !live && adopted.Kind == ownership.KindAttemptCgroup {
			in := a.inputs
			if in.group != nil || in.closeErr != nil || in.cgroups != server.cgroups || in.evidence[0].Owner.BootID != a.journal.origin.BootID {
				return "", errors.New("retired actor cgroup lost its closed birth descriptors or manager")
			}
			root := cgroupv2.IOControlIdentity(actorIOObject(in.groupRootID))
			parent := cgroupv2.IOControlIdentity(actorIOObject(in.groupParentID))
			if err := in.cgroups.ConfirmRetiredAttemptAbsent(ctx, c.Reference.SandboxID, c.Reference.AttemptID, a.journal.origin.BootID, root, parent); err != nil {
				return "", fmt.Errorf("retired actor cgroup absence: %w", err)
			}
			observed = append(observed, absentObservation())
			continue
		}

		obs, err := a.inspectOriginalResourceLocked(ctx, server, adopted)
		if err != nil {
			return "", err
		}
		want := providerapi.PresenceAbsent
		if live {
			want = providerapi.PresencePresent
		}
		if obs.Validate() != nil || !obs.Verified || obs.Presence != want || live && obs.EvidenceSHA256 != adopted.EvidenceSHA256 {
			return "", fmt.Errorf("original actor resource %s presence differs", adopted.Kind)
		}
		observed = append(observed, obs)
	}
	var wrapper shim.Observation
	if live {
		if err := a.verifyActionOriginals(ctx); err != nil {
			return "", err
		}
		if err := a.apparmor.Verify(); err != nil {
			return "", err
		}
		spool := a.applicationSpool
		spool.mu.Lock()
		err := spool.verifyLocked()
		spool.mu.Unlock()
		if err != nil {
			return "", err
		}
		wrapper, err = a.inspectForRetirement(ctx)
		if err != nil {
			return "", err
		}
		config, err := a.controlConfiguration()
		if err != nil {
			return "", err
		}
		if err := a.verifyActionObservation(ctx, config, wrapper); err != nil {
			return "", err
		}
		if err := a.verifyActionOriginals(ctx); err != nil {
			return "", err
		}
		switch c.Phase {
		case domain.AttemptCreated:
			if wrapper.State != shim.StatePrepared || a.artifacts.records[0].State != artifactStateClosed {
				return "", errors.New("original prepared gate and Store disagree")
			}
		case domain.AttemptRunning:
			if (wrapper.State != shim.StateRunning && wrapper.State != shim.StateTerminal) || a.artifacts.records[0].State != artifactStateReleased {
				return "", errors.New("original running wrapper and Store disagree")
			}
		case domain.AttemptStopped:
			if wrapper.State != shim.StateTerminal || wrapper.Terminal == nil {
				return "", errors.New("original terminal wrapper unavailable")
			}
			if err := c.verifyTerminalOutcome(wrapper.Terminal.Outcome, a.inputs.recoveryOOMSnapshot); err != nil {
				return "", err
			}
		}
	} else {
		if err := a.apparmor.VerifyReleased(server.aaParent); err != nil {
			return "", err
		}
		if err := a.verifyReleasedSpool(); err != nil {
			return "", err
		}
		wrapper = a.retirement.observed
		if err := wrapper.Validate(); err != nil {
			return "", err
		}
		if wrapper.State != shim.StateTerminal && wrapper.State != shim.StatePrepared {
			return "", errors.New("retired runtime closure is incomplete")
		}
	}
	workspaceDigest, err := a.observeRecoveryWorkspace(ctx, server, c)
	if err != nil {
		return "", err
	}
	if c.IOIntentSHA256 != "" {
		observation, err := a.recoverActorIO(ctx, server, c, wrapper)
		if err != nil {
			return "", err
		}
		observed = append(observed, observation)
	}
	return storageActorRecoveryHash(struct {
		Presence  []providerapi.ResourceObservation
		Wrapper   shim.Observation
		Workspace string `json:"workspace,omitempty"`
	}{observed, wrapper, workspaceDigest})
}

// verifyTerminalOutcome compares every original wait and wall-time field with
// the Store digest. Only a captured result may derive OOM from the Create
// baseline and a fresh read of the same actor-held cgroup.
func (c storageActorRecoveryClaim) verifyTerminalOutcome(outcome domain.Outcome, snapshot func() (providerapi.OOMSnapshot, error)) error {
	if err := outcome.Validate(); err != nil {
		return err
	}
	// The original v1 contract compares the complete wrapper outcome as-is.
	// Engine attribution only changes a captured, unknown OOM. A known
	// wrapper OOM remains authoritative even if another counter advances.
	if c.OOMBaseline != nil && outcome.Presence != domain.OutcomeCaptured {
		return errors.New("uncaptured Executor terminal carries attribution evidence")
	}
	if c.OOMBaseline != nil && outcome.OOM == domain.EvidenceUnknown {
		if c.OOMBaseline.Owner != c.Reference.Owner || snapshot == nil {
			return errors.New("captured Executor terminal requires original OOM evidence")
		}
		current, err := snapshot()
		if err != nil {
			return err
		}
		oom, err := current.Delta(*c.OOMBaseline)
		if err != nil {
			return err
		}
		outcome.OOM = oom
	}
	digest, err := storageActorRecoveryHash(outcome)
	if err != nil || digest != c.OutcomeSHA256 {
		return errors.Join(errors.New("terminal actor and Store outcomes disagree"), err)
	}
	return nil
}

// verifyReleasedSpool checks the actual linked name under the original owner
// directory after the initial successful removal and close of both spool FDs.
func (a *storageActorAttempt) verifyReleasedSpool() (resultErr error) {
	spool := a.applicationSpool
	spool.mu.Lock()
	defer spool.mu.Unlock()
	if !spool.removed || spool.unknown != nil || spool.leaf != nil || spool.parent != nil || spool.record.Parent != a.artifacts.ownerID {
		return errors.New("actor spool original removal is incomplete")
	}
	parent, err := openQuotaPinRoot(a.artifacts.paths.OwnerRoot)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	actual, err := readQuotaPinIdentity(parent)
	if err != nil || actual != spool.record.Parent {
		return errors.Join(errors.New("released spool parent original changed"), err)
	}
	var st unix.Stat_t
	err = unix.Fstatat(int(parent.Fd()), storageActorApplicationSpoolLeaf, &st, unix.AT_SYMLINK_NOFOLLOW)
	if !errors.Is(err, unix.ENOENT) {
		return errors.Join(errors.New("released spool name reused or unreadable"), err)
	}
	return nil
}
