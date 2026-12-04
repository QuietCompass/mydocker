//go:build linux && amd64

package slim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"

	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
)

// A claim sends fixed identities and exact receipt digests, independent of
// snapshot size. The server must derive the same values from held originals.
type storageActorRecoveryClaim struct {
	Workspace         *state.WorkspaceAttachmentRecord   `json:"workspace_lease,omitempty"`
	Reference         providerapi.ExecutorActorReference `json:"reference"`
	Create            providerapi.SnapshotCreateBinding  `json:"create"`
	ExecutorSHA256    string                             `json:"executor_sha256"`
	IOIntentSHA256    string                             `json:"io_intent_sha256,omitempty"`
	Resources         map[ownership.Kind]string          `json:"resources"`
	Phase             domain.AttemptPhase                `json:"phase"`
	OutcomeSHA256     string                             `json:"outcome_sha256,omitempty"`
	OOMBaseline       *providerapi.OOMSnapshot           `json:"oom_baseline,omitempty"`
	DeleteID          operation.OperationID              `json:"delete_id,omitempty"`
	DeleteFingerprint operation.RequestFingerprint       `json:"delete_fingerprint"`
}

type storageActorGraphRequest struct {
	SchemaVersion uint32                      `json:"schema_version"`
	Incarnation   string                      `json:"incarnation"`
	Claims        []storageActorRecoveryClaim `json:"claims"`
}

type storageActorStoredResponse struct {
	ContainerAttempt *domain.ContainerAttempt        `json:"container_attempt,omitempty"`
	HostBinding      *lifecycle.ContainerHostBinding `json:"host_binding,omitempty"`
	Removed          bool                            `json:"removed,omitempty"`
}

// wireVersion preserves the original private graph format until a captured
// stop requires counter evidence that an older actor cannot verify.
func (req storageActorGraphRequest) wireVersion() uint32 {
	for _, claim := range req.Claims {
		if claim.OOMBaseline != nil {
			return 2
		}
	}
	return 1
}

// storageActorRecoveryHash hashes exact typed JSON bytes without losing
// precision for 64-bit inode, process or quota identities through float64.
func storageActorRecoveryHash(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// recoveryClaims accepts completed, originally adopted creates. It proves
// each current pair or completed delete independently against the create replay.
// Only a completed create may retain its exact, never-executed inverse journal.
func (client *StorageActorClient) recoveryClaims(ctx context.Context, pairs []state.ContainerAttemptRecord, ops []state.OperationRecord, leases ...state.WorkspaceAttachmentRecord) (storageActorGraphRequest, error) {
	var zero storageActorGraphRequest
	req := storageActorGraphRequest{Incarnation: client.origin.Incarnation}
	current := map[domain.ContainerID]state.ContainerAttemptRecord{}
	for _, p := range pairs {
		id := p.ContainerAttempt.Container.ID
		if _, dup := current[id]; dup || p.ExecutorBinding == nil || p.CreateBinding == nil {
			return zero, errors.New("ambiguous or unbound retained Executor pair")
		}
		current[id] = p
	}
	creates := map[domain.ContainerID]state.OperationRecord{}
	deletes := map[domain.ContainerID]state.OperationRecord{}
	seen := map[operation.OperationID]bool{}
	lifecycleRecords := map[domain.ContainerID][]state.OperationRecord{}
	noops := map[domain.ContainerID]bool{}
	for _, r := range ops {
		o := r.Operation
		if o.Validate() != nil || o.Target.Kind != operation.TargetContainer || seen[o.ID] || o.State != operation.StateSucceeded || o.Stage != operation.StageComplete || r.HostProfile != state.HostProfileLinuxM2 || o.Type != operation.TypeCreate && len(r.Rollback) != 0 || r.RollbackCause != nil {
			return zero, errors.New("incomplete or ambiguous Executor operation during recovery")
		}
		seen[o.ID] = true
		id := domain.ContainerID(o.Target.ID)
		switch o.Type {
		case operation.TypeCreate:
			if _, dup := creates[id]; dup || o.Result != operation.ResultSucceeded || r.ExecutorBinding == nil {
				return zero, errors.New("Executor recovery requires a unique admitted create")
			}
			if err := r.ValidateAdoptedCreateInverses(); err != nil {
				return zero, fmt.Errorf("Executor create inverse history: %w", err)
			}
			creates[id] = r
		case operation.TypeDelete:
			if o.Result == operation.ResultNoop {
				var rpl storageActorStoredResponse
				if err := strictjson.Decode(o.Response, &rpl); err != nil || !rpl.Removed || rpl.ContainerAttempt != nil || rpl.HostBinding != nil || len(r.Releases) != 0 || len(r.Receipts) != 0 {
					return zero, errors.New("ambiguous metadata-absent Executor delete")
				}
				noops[id] = true
				continue
			}
			if _, dup := deletes[id]; dup || o.Result != operation.ResultSucceeded || len(r.Releases) == 0 {
				return zero, errors.New("Executor recovery requires a unique completed cleanup")
			}
			deletes[id] = r
		case operation.TypeStart, operation.TypeKill:
			lifecycleRecords[id] = append(lifecycleRecords[id], r)
			if len(r.Receipts) != 0 || len(r.Releases) != 0 || r.ExecutorBinding != nil {
				return zero, errors.New("lifecycle operation carries unexpected ownership")
			}
		default:
			return zero, errors.New("unsupported Executor operation during recovery")
		}
	}
	for _, r := range ops {
		if _, ok := creates[domain.ContainerID(r.Operation.Target.ID)]; !ok {
			return zero, errors.New("lifecycle history lacks its bound Executor create")
		}
	}
	for id := range current {
		if _, ok := creates[id]; !ok {
			return zero, errors.New("live Executor pair lacks its original create")
		}
	}
	byOwner := map[ownership.OwnerKey]state.WorkspaceAttachmentRecord{}
	for _, lease := range leases {
		create, owned := creates[lease.ContainerID]
		if !owned || len(create.Receipts) == 0 {
			continue
		}
		if lease.Owner != create.Receipts[0].Owner {
			continue
		}
		if _, duplicate := byOwner[lease.Owner]; duplicate {
			return zero, errors.New("multiple leases for one Executor create")
		}
		byOwner[lease.Owner] = lease.Clone()
	}
	for id, create := range creates {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		pair, live := current[id]
		cleanup, removed := deletes[id]
		if live == removed || noops[id] && !removed {
			return zero, errors.New("Executor requires exactly one owning pair or completed delete")
		}
		var lease *state.WorkspaceAttachmentRecord
		if len(create.Receipts) > 0 {
			if v, ok := byOwner[create.Receipts[0].Owner]; ok {
				lease = &v
			}
		}
		claim, err := client.workspaceRecoveryClaim(create, pair, cleanup, removed, lease, lifecycleRecords[id])
		if err != nil {
			return zero, err
		}
		req.Claims = append(req.Claims, claim)
	}
	if len(req.Claims) == 0 {
		return zero, errors.New("no joined Executor recovery claims")
	}
	sort.Slice(req.Claims, func(i, j int) bool { return req.Claims[i].Reference.Owner.Token < req.Claims[j].Reference.Owner.Token })
	req.SchemaVersion = req.wireVersion()
	return req, nil
}

// recoveryClaim binds the historical pair, admission and every adopted original;
// delete releases must cover the identical inventory and the exact cleanup ID.
func (client *StorageActorClient) recoveryClaim(create state.OperationRecord, pair state.ContainerAttemptRecord, cleanup state.OperationRecord, removed bool) (storageActorRecoveryClaim, error) {
	return client.workspaceRecoveryClaim(create, pair, cleanup, removed, nil, nil)
}

// workspaceRecoveryClaim validates the signed create, exact optional lease
// and all ordinary actor receipts for either a live or deleted Attempt. It checks
// retained Start and Kill replies against the original create and its verified process.
func (client *StorageActorClient) workspaceRecoveryClaim(create state.OperationRecord, pair state.ContainerAttemptRecord, cleanup state.OperationRecord, removed bool, lease *state.WorkspaceAttachmentRecord, history []state.OperationRecord) (storageActorRecoveryClaim, error) {
	var claim storageActorRecoveryClaim
	var replay storageActorStoredResponse
	if err := strictjson.Decode(create.Operation.Response, &replay); err != nil {
		return claim, err
	}
	if replay.Removed || replay.ContainerAttempt == nil || replay.HostBinding == nil || replay.HostBinding.Validate() != nil || replay.ContainerAttempt.Attempt.Phase != domain.AttemptCreated {
		return claim, errors.New("Executor create replay lacks the original created pair and host binding")
	}
	born := *replay.ContainerAttempt
	binding, err := state.NewContainerCreateBinding(born, create.Operation.ID, create.Operation.Fingerprint)
	if err != nil {
		return claim, err
	}
	if create.ExecutorBinding == nil || create.ExecutorBinding.ValidateFor(born.Container.Spec.ImageDigest, born.Container.Spec.Process) != nil {
		return claim, errors.New("Executor create replay differs from its catalog binding")
	}
	workspaceDigest, err := matchRecoveryWorkspace(born, create, cleanup, removed, lease)
	if err != nil {
		return claim, err
	}
	if lease != nil {
		copy := lease.Clone()
		claim.Workspace = &copy
	}
	expectedResources := 11
	if create.IOIntent != nil {
		if create.IOIntent.Actor == nil || create.IOIntent.Actor.Incarnation != client.origin.Incarnation || born.Container.Spec.Limits.IO == nil || create.IOIntent.Policy != *born.Container.Spec.Limits.IO || create.IOIntent.WorkspaceBindingSHA256 != workspaceDigest || len(create.Receipts) != 12 || providerapi.ValidateIOAdmissionReceipt(create.Receipts[11], *create.IOIntent) != nil {
			return claim, errors.New("Executor recovery I/O is missing its completed actor intent or seal receipt")
		}
		claim.IOIntentSHA256, err = create.IOIntent.EvidenceDigest()
		if err != nil {
			return claim, err
		}
		expectedResources++
	} else if born.Container.Spec.Limits.IO != nil {
		return claim, errors.New("Executor I/O create replay lacks durable intent")
	}
	if !ownership.IsExecutorReceiptJournal(create.Receipts) || len(create.Receipts) != expectedResources || ownership.ValidateReceiptJournalProfile(operation.TargetContainer, create.Receipts) != nil {
		return claim, errors.New("Executor recovery requires a complete supported receipt profile")
	}
	ref, err := storageActorReferenceFromInit(client.origin.Incarnation, storageActorOriginalProjection(create.Receipts[3]))
	if err != nil {
		return claim, err
	}
	if create.IOIntent != nil && (create.IOIntent.Owner != ref.Owner || create.IOIntent.AttemptID != ref.AttemptID || create.IOIntent.SandboxID != ref.SandboxID || create.IOIntent.Actor.BirthSHA256 != ref.BirthSHA256) {
		return claim, errors.New("completed I/O intent differs from original Executor birth")
	}
	if ref.Owner.OperationID != create.Operation.ID || ref.Owner.Target != create.Operation.Target || ref.Owner != replay.HostBinding.Owner || ref.AttemptID != binding.AttemptID || ref.AttemptID != replay.HostBinding.AttemptID || ref.SandboxID != born.Container.SandboxID || string(binding.ContainerID) != ref.Owner.Target.ID {
		return claim, errors.New("Executor create replay identities differ from owned birth")
	}
	init := create.Receipts[3]
	process := domain.ProcessIdentity{Verified: true, Handle: "process:" + ref.Owner.Token + ":" + init.LocalID, Evidence: init.EvidenceSHA256}
	if born.Attempt.ProcessIdentity == nil || *born.Attempt.ProcessIdentity != process {
		return claim, errors.New("original create process differs from adopted init receipt")
	}
	claim.Reference = ref
	claim.Create = providerapi.SnapshotCreateBinding(binding)
	claim.ExecutorSHA256, err = storageActorRecoveryHash(create.ExecutorBinding)
	if err != nil {
		return claim, err
	}
	claim.Resources = make(map[ownership.Kind]string, len(create.Receipts))
	for _, r := range create.Receipts {
		if !r.Adopted || r.Owner != ref.Owner {
			return claim, errors.New("Executor history lost adopted resource owner")
		}
		claim.Resources[r.Kind], err = storageActorRecoveryHash(r)
		if err != nil {
			return claim, err
		}
	}
	for _, record := range history {
		if err := verifyStorageActorLifecycleHistory(record, claim, replay); err != nil {
			return claim, err
		}
	}
	if removed {
		claim.Phase = domain.AttemptAbsent
		claim.DeleteID = cleanup.Operation.ID
		claim.DeleteFingerprint = cleanup.Operation.Fingerprint
		return claim, verifyStorageActorDeleteHistory(cleanup, claim, *replay.HostBinding)
	}
	if pair.CreateBinding == nil || *pair.CreateBinding != binding || !reflect.DeepEqual(pair.IOIntent, create.IOIntent) || !reflect.DeepEqual(pair.ExecutorBinding, create.ExecutorBinding) || !reflect.DeepEqual(pair.HostResources, create.Receipts) {
		return claim, errors.New("current Executor pair crossed its create or adopted receipt history")
	}
	p := pair.ContainerAttempt
	if !reflect.DeepEqual(p.Attempt.ProcessIdentity, born.Attempt.ProcessIdentity) || p.Attempt.Streams != born.Attempt.Streams {
		return claim, errors.New("current Executor process or streams differ from original create")
	}
	current, err := state.NewContainerCreateBinding(p, create.Operation.ID, create.Operation.Fingerprint)
	if err != nil || current != binding {
		return claim, errors.Join(errors.New("current Executor pair differs from original create specification"), err)
	}
	claim.Phase = p.Attempt.Phase
	switch claim.Phase {
	case domain.AttemptCreated, domain.AttemptRunning:
	case domain.AttemptStopped:
		if err := p.Attempt.Outcome.Validate(); err != nil {
			return claim, err
		}
		if p.Attempt.Outcome.Presence == domain.OutcomeCaptured && p.Attempt.Outcome.OOM != domain.EvidenceUnknown && create.OOMBaseline != nil {
			baseline := create.OOMBaseline
			cgroup := create.Receipts[0]
			if baseline.Validate() != nil || cgroup.Kind != ownership.KindAttemptCgroup ||
				baseline.Owner != ref.Owner || baseline.CgroupEvidenceSHA256 != cgroup.EvidenceSHA256 {
				return claim, errors.New("captured Executor stop lacks its original Create OOM baseline")
			}
			copy := *baseline
			claim.OOMBaseline = &copy
		}
		claim.OutcomeSHA256, err = storageActorRecoveryHash(p.Attempt.Outcome)
	default:
		return claim, errors.New("Executor recovery requires a finalized pair")
	}
	return claim, err
}

// verifyStorageActorDeleteHistory keeps the originally completed deletion
// separate from metadata-absent retries and verifies complete release coverage.
func verifyStorageActorDeleteHistory(r state.OperationRecord, claim storageActorRecoveryClaim, host lifecycle.ContainerHostBinding) error {
	var replay storageActorStoredResponse
	if err := strictjson.Decode(r.Operation.Response, &replay); err != nil {
		return err
	}
	if !replay.Removed || replay.ContainerAttempt != nil || replay.HostBinding == nil || *replay.HostBinding != host || len(r.Releases) != len(claim.Resources) || r.Operation.Target != claim.Reference.Owner.Target {
		return errors.New("deleted Executor replay or release inventory differs")
	}
	seen := map[ownership.Kind]bool{}
	for _, release := range r.Releases {
		kind := release.Resource.Kind
		got, err := storageActorRecoveryHash(release.Resource)
		if err != nil || seen[kind] || release.Validate() != nil || release.CleanupOperationID != r.Operation.ID || got != claim.Resources[kind] {
			return fmt.Errorf("Executor cleanup release for %s differs", kind)
		}
		seen[kind] = true
	}
	return nil
}

// verifyStorageActorLifecycleHistory requires each retained start/kill replay
// to describe the same original process, streams and immutable create specification.
// Start publishes only its pair. Any separately retained binding must match Create.
func verifyStorageActorLifecycleHistory(record state.OperationRecord, claim storageActorRecoveryClaim, create storageActorStoredResponse) error {
	var pair *domain.ContainerAttempt
	if record.Operation.Type == operation.TypeStart {
		var r storageActorStoredResponse
		if err := strictjson.Decode(record.Operation.Response, &r); err != nil {
			return err
		}
		fingerprint, err := operation.CanonicalRequestFingerprint(map[string]string{"container_id": string(claim.Create.ContainerID)})
		if err != nil || record.Operation.Fingerprint != fingerprint || r.Removed || r.HostBinding != nil && *r.HostBinding != *create.HostBinding {
			return errors.Join(errors.New("start replay differs from its original Container or host binding"), err)
		}
		pair = r.ContainerAttempt
		if pair == nil || pair.Attempt.Phase != domain.AttemptRunning && (record.Operation.Result != operation.ResultSucceeded || pair.Attempt.Phase != domain.AttemptStopped) {
			return errors.New("start replay lacks a running or completed Attempt")
		}
		if !reflect.DeepEqual(pair.Attempt.ProcessIdentity, create.ContainerAttempt.Attempt.ProcessIdentity) || pair.Attempt.Streams != create.ContainerAttempt.Attempt.Streams {
			return errors.New("start replay changed its original process or streams")
		}
	} else {
		var r struct {
			Plan             domain.KillPlan          `json:"plan"`
			Actionable       bool                     `json:"actionable"`
			ProcessIdentity  domain.ProcessIdentity   `json:"process_identity"`
			ContainerAttempt *domain.ContainerAttempt `json:"container_attempt,omitempty"`
		}
		if err := strictjson.Decode(record.Operation.Response, &r); err != nil {
			return err
		}
		pair = r.ContainerAttempt
		if pair == nil || pair.Attempt.ProcessIdentity != nil && r.ProcessIdentity != *pair.Attempt.ProcessIdentity {
			return errors.New("kill replay changed its original process")
		}
	}
	if pair == nil {
		return errors.New("actor lifecycle replay lacks retained pair")
	}
	binding, err := state.NewContainerCreateBinding(*pair, claim.Create.CreateOperationID, claim.Create.RequestFingerprint)
	if err != nil || providerapi.SnapshotCreateBinding(binding) != claim.Create {
		return errors.Join(errors.New("lifecycle replay differs from actor create"), err)
	}
	return nil
}
