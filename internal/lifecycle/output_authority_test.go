package lifecycle

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// outputAuthorityFixture publishes a complete Linux checkpoint profile through
// real create confirmation, including an init receipt and its matching inverse.
func outputAuthorityFixture(t *testing.T, store state.Store, suffix string) (*Coordinator, ContainerCreateRequest) {
	t.Helper()
	abstract := testCoordinatorForStoreProfile(t, store, state.HostProfileAbstractM1)
	sandbox := createReadySandbox(t, abstract, domain.SandboxID("sandbox-output-"+suffix))
	coordinator := testCoordinatorForStoreProfile(t, store, state.HostProfileLinuxM2)
	process := testProcessSpec()
	process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65531}
	request := ContainerCreateRequest{OperationID: operation.OperationID("op-output-" + suffix),
		SandboxID: sandbox.ID, ContainerID: domain.ContainerID("container-output-" + suffix),
		AttemptID: domain.AttemptID("attempt-output-" + suffix), Process: process, RootFS: "prepared-output"}
	begin, err := coordinator.BeginContainerCreate(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	target := operation.Target{Kind: operation.TargetContainer, ID: string(request.ContainerID)}
	receipts, inverses := testCheckpointProfile(t, request.OperationID, target)
	for index := range receipts {
		if receipts[index].Kind != ownership.KindInitProcess {
			continue
		}
		receipts[index].Attributes = map[string]string{"sandbox_id": string(request.SandboxID),
			"attempt_id": string(request.AttemptID), "wrapper_evidence_sha256": strings.Repeat("a", 64)}
		receipts[index].EvidenceSHA256, err = ownership.EvidenceDigest(receipts[index].Attributes)
		if err != nil {
			t.Fatal(err)
		}
		for inverseIndex := range inverses {
			prior, action, decodeErr := ownership.ReceiptFromDescriptor(inverses[inverseIndex].Descriptor)
			if decodeErr != nil {
				t.Fatal(decodeErr)
			}
			if prior.Kind == ownership.KindInitProcess {
				inverses[inverseIndex].Descriptor, err = ownership.InverseDescriptor(receipts[index], action)
				if err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	checkpointTestProfile(t, coordinator, request.OperationID, target, begin.Fingerprint, receipts, inverses)
	if _, err := coordinator.CheckpointOperation(context.Background(), CheckpointRequest{
		OperationID: request.OperationID, Target: target, Fingerprint: begin.Fingerprint,
		Stage: operation.StageAttachCgroup, Receipts: receipts, Rollback: inverses,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.ConfirmContainerCreate(context.Background(), ContainerConfirmRequest{
		OperationID: request.OperationID, ContainerID: request.ContainerID, Fingerprint: begin.Fingerprint,
		Verification: testVerification(VerificationAttemptCreated, nil),
	}); err != nil {
		t.Fatal(err)
	}
	return coordinator, request
}

// outputAuthorityReadStore counts transaction boundaries and injects corrupt
// read projections without weakening the real store's durable validation.
type outputAuthorityReadStore struct {
	state.Store
	views, updates int
	change         func(*state.ContainerAttemptRecord)
	readErr        error
	activeErr      error
}

// View delegates exactly one snapshot and only decorates its immutable Reader.
func (store *outputAuthorityReadStore) View(ctx context.Context, fn func(state.Reader) error) error {
	store.views++
	return store.Store.View(ctx, func(reader state.Reader) error {
		return fn(outputAuthorityReader{Reader: reader, store: store})
	})
}

// Update records any forbidden write path rather than invoking the backing store.
func (store *outputAuthorityReadStore) Update(context.Context, func(state.Tx) error) error {
	store.updates++
	return errors.New("output authority query attempted an update")
}

// outputAuthorityReader preserves the same callback snapshot for both pair and operation reads.
type outputAuthorityReader struct {
	state.Reader
	store *outputAuthorityReadStore
}

// GetContainerAttempt supplies one caller-owned projection for malformed-state tests.
func (reader outputAuthorityReader) GetContainerAttempt(id domain.ContainerID) (state.ContainerAttemptRecord, error) {
	if reader.store.readErr != nil {
		return state.ContainerAttemptRecord{}, reader.store.readErr
	}
	record, err := reader.Reader.GetContainerAttempt(id)
	if err == nil && reader.store.change != nil {
		reader.store.change(&record)
	}
	return record, err
}

// ActiveOperation injects read failures without translating uncertainty into absence.
func (reader outputAuthorityReader) ActiveOperation(target operation.Target) (state.OperationRecord, error) {
	if reader.store.activeErr != nil {
		return state.OperationRecord{}, reader.store.activeErr
	}
	return reader.Reader.ActiveOperation(target)
}

// TestGetContainerOutputAuthorityReadOnlyCloneAndReopen verifies an adopted
// init survives durable reopen and neither querying nor caller mutation writes state.
func TestGetContainerOutputAuthorityReadOnlyCloneAndReopen(t *testing.T) {
	path := secureLifecycleStatePath(t)
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	_, request := outputAuthorityFixture(t, store, "reopen")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	observed := &outputAuthorityReadStore{Store: store}
	coordinator := testCoordinatorForStoreProfile(t, observed, state.HostProfileLinuxM2)
	authority, err := coordinator.GetContainerOutputAuthority(context.Background(), request.ContainerID)
	if err != nil {
		t.Fatal(err)
	}
	if observed.views != 1 || observed.updates != 0 || authority.CreateBinding == nil || authority.HostBinding == nil ||
		authority.InitReceipt == nil || !authority.InitReceipt.Adopted || authority.HostBinding.Owner.OperationID != request.OperationID ||
		authority.InitReceipt.Attributes["wrapper_evidence_sha256"] != strings.Repeat("a", 64) {
		t.Fatalf("atomic adopted authority = %#v; views/updates = %d/%d", authority, observed.views, observed.updates)
	}
	pristine := authority.Clone()
	clone := authority.Clone()
	clone.Pair.Container.Spec.Process.Argv[0] = "changed"
	clone.Pair.Container.Spec.Process.Environment[0].Value = "changed"
	clone.Pair.Container.Spec.Process.Security.UID++
	*clone.Pair.Container.Spec.Limits.CPULimitMilli++
	clone.CreateBinding.CreateOperationID = "op-mutated"
	clone.HostBinding.Owner.OperationID = "op-mutated"
	clone.InitReceipt.Attributes["sandbox_id"] = "sandbox-mutated"
	if !reflect.DeepEqual(authority, pristine) {
		t.Fatal("Clone aliases its source authority")
	}
	authority.InitReceipt.Attributes["sandbox_id"] = "sandbox-mutated"
	authority.Pair.Container.Spec.Process.Security.UID++
	fresh, err := coordinator.GetContainerOutputAuthority(context.Background(), request.ContainerID)
	if err != nil || !reflect.DeepEqual(fresh, pristine) {
		t.Fatalf("returned authority aliases stored data: %#v, %v", fresh, err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) || observed.updates != 0 {
		t.Fatalf("query changed durable bytes or attempted mutation: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	recovered := testCoordinatorForStoreProfile(t, reopened, state.HostProfileLinuxM2)
	actual, err := recovered.GetContainerOutputAuthority(context.Background(), request.ContainerID)
	if err != nil || !reflect.DeepEqual(actual, pristine) {
		t.Fatalf("reopened immutable authority = %#v, %v", actual, err)
	}
}

// TestGetContainerOutputAuthorityUnboundPreservesLegacy proves missing original
// create authority never gets reconstructed from even a valid adopted receipt.
func TestGetContainerOutputAuthorityUnboundPreservesLegacy(t *testing.T) {
	store := state.NewMemoryStore()
	_, request := outputAuthorityFixture(t, store, "legacy")
	for name, change := range map[string]func(*state.ContainerAttemptRecord){
		"legacy with inventory":       func(record *state.ContainerAttemptRecord) { record.CreateBinding = nil },
		"legacy without inventory":    func(record *state.ContainerAttemptRecord) { record.CreateBinding = nil; record.HostResources = nil },
		"abstract or not yet adopted": func(record *state.ContainerAttemptRecord) { record.HostResources = nil },
	} {
		t.Run(name, func(t *testing.T) {
			observed := &outputAuthorityReadStore{Store: store, change: change}
			coordinator := testCoordinatorForStoreProfile(t, observed, state.HostProfileLinuxM2)
			authority, err := coordinator.GetContainerOutputAuthority(context.Background(), request.ContainerID)
			if err != nil || authority.HostBinding != nil || authority.InitReceipt != nil || observed.views != 1 || observed.updates != 0 {
				t.Fatalf("unbound historical authority = %#v, %v", authority, err)
			}
		})
	}
}

// TestGetContainerOutputAuthorityRejectsCorruptInventory exercises malformed
// projections after a genuine checkpoint/adoption, including legacy early exits.
func TestGetContainerOutputAuthorityRejectsCorruptInventory(t *testing.T) {
	store := state.NewMemoryStore()
	_, request := outputAuthorityFixture(t, store, "invalid")
	for name, change := range map[string]func(*state.ContainerAttemptRecord){
		"incomplete profile": func(record *state.ContainerAttemptRecord) { record.HostResources = record.HostResources[:4] },
		"duplicate init":     func(record *state.ContainerAttemptRecord) { record.HostResources[4] = record.HostResources[3].Clone() },
		"reordered profile": func(record *state.ContainerAttemptRecord) {
			record.HostResources[0], record.HostResources[1] = record.HostResources[1], record.HostResources[0]
		},
		"unadopted init": func(record *state.ContainerAttemptRecord) { record.HostResources[3].Adopted = false },
		"foreign inventory owner": func(record *state.ContainerAttemptRecord) {
			record.HostResources[0].Owner = outputAuthorityOtherOwner(t, record.HostResources[0].Owner)
		},
		"different create owner": func(record *state.ContainerAttemptRecord) {
			owner := outputAuthorityOtherOwner(t, record.HostResources[0].Owner)
			for index := range record.HostResources {
				record.HostResources[index].Owner = owner
			}
		},
		"wrong init sandbox": func(record *state.ContainerAttemptRecord) {
			record.HostResources[3].Attributes["sandbox_id"] = "sandbox-foreign"
		},
		"wrong init attempt": func(record *state.ContainerAttemptRecord) {
			record.HostResources[3].Attributes["attempt_id"] = "attempt-foreign"
		},
		"missing wrapper digest": func(record *state.ContainerAttemptRecord) {
			delete(record.HostResources[3].Attributes, "wrapper_evidence_sha256")
		},
		"uppercase wrapper digest": func(record *state.ContainerAttemptRecord) {
			record.HostResources[3].Attributes["wrapper_evidence_sha256"] = strings.Repeat("A", 64)
		},
		"invalid receipt digest": func(record *state.ContainerAttemptRecord) { record.HostResources[3].EvidenceSHA256 = "invalid" },
		"invalid create fingerprint": func(record *state.ContainerAttemptRecord) {
			record.CreateBinding.RequestFingerprint.SHA256 = strings.Repeat("b", 64)
		},
		"immutable process changed": func(record *state.ContainerAttemptRecord) {
			record.ContainerAttempt.Container.Spec.Process.Security.UID++
		},
		"legacy partial inventory": func(record *state.ContainerAttemptRecord) {
			record.CreateBinding = nil
			record.HostResources = record.HostResources[:4]
		},
		"legacy unadopted inventory": func(record *state.ContainerAttemptRecord) {
			record.CreateBinding = nil
			record.HostResources[3].Adopted = false
		},
		"legacy foreign target": func(record *state.ContainerAttemptRecord) {
			record.CreateBinding = nil
			record.ContainerAttempt.Container.ID = "container-foreign"
		},
	} {
		t.Run(name, func(t *testing.T) {
			observed := &outputAuthorityReadStore{Store: store, change: change}
			coordinator := testCoordinatorForStoreProfile(t, observed, state.HostProfileLinuxM2)
			authority, err := coordinator.GetContainerOutputAuthority(context.Background(), request.ContainerID)
			if err == nil || !reflect.DeepEqual(authority, ContainerOutputAuthority{}) || observed.views != 1 || observed.updates != 0 {
				t.Fatalf("corrupt query returned authority = %#v, %v", authority, err)
			}
		})
	}
}

// outputAuthorityOtherOwner derives a valid but different acquisition token so
// negative tests cannot pass merely because a malformed owner failed decoding.
func outputAuthorityOtherOwner(t *testing.T, original ownership.OwnerKey) ownership.OwnerKey {
	t.Helper()
	owner, err := ownership.NewOwnerKey("op-other-create", original.Target, original.Generation)
	if err != nil {
		t.Fatal(err)
	}
	return owner
}

// TestGetContainerOutputAuthorityErrorsFailClosed covers cancellation, missing
// IDs, and both snapshot reads without mutating or downgrading failures to unbound.
func TestGetContainerOutputAuthorityErrorsFailClosed(t *testing.T) {
	store := state.NewMemoryStore()
	_, request := outputAuthorityFixture(t, store, "errors")
	failure := errors.New("injected state read failure")
	for _, active := range []bool{false, true} {
		observed := &outputAuthorityReadStore{Store: store}
		if active {
			observed.activeErr = failure
		} else {
			observed.readErr = failure
		}
		coordinator := testCoordinatorForStoreProfile(t, observed, state.HostProfileLinuxM2)
		if authority, err := coordinator.GetContainerOutputAuthority(context.Background(), request.ContainerID); !errors.Is(err, failure) || !reflect.DeepEqual(authority, ContainerOutputAuthority{}) {
			t.Fatalf("read failure = %#v, %v", authority, err)
		}
	}
	observed := &outputAuthorityReadStore{Store: store}
	coordinator := testCoordinatorForStoreProfile(t, observed, state.HostProfileLinuxM2)
	if _, err := coordinator.GetContainerOutputAuthority(context.Background(), ""); err == nil || observed.views != 0 {
		t.Fatalf("invalid ID reached store: %v, views %d", err, observed.views)
	}
	if _, err := coordinator.GetContainerOutputAuthority(context.Background(), "container-missing"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("missing authority = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := coordinator.GetContainerOutputAuthority(ctx, request.ContainerID); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled authority = %v", err)
	}
	if observed.updates != 0 {
		t.Fatal("failed query attempted state mutation")
	}
}

// TestContainerOutputAuthoritySameIncarnation permits actual Start/Stop progress
// while fencing Delete intent, metadata deletion, and an exact-ID new create.
func TestContainerOutputAuthoritySameIncarnation(t *testing.T) {
	ctx := context.Background()
	store := state.NewMemoryStore()
	coordinator, request := outputAuthorityFixture(t, store, "progress")
	before, err := coordinator.GetContainerOutputAuthority(ctx, request.ContainerID)
	if err != nil {
		t.Fatal(err)
	}
	start, err := coordinator.BeginContainerStart(ctx, ContainerActionRequest{OperationID: "op-output-start", ContainerID: request.ContainerID})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := coordinator.GetContainerOutputAuthority(ctx, request.ContainerID)
	if err != nil || !before.SameIncarnation(pending) {
		t.Fatalf("active start changed authority: %v", err)
	}
	target := operation.Target{Kind: operation.TargetContainer, ID: string(request.ContainerID)}
	for _, stage := range []operation.Stage{operation.StageAttachCgroup, operation.StageReleaseStartGate, operation.StageObserveProcess} {
		if _, err := coordinator.CheckpointOperation(ctx, CheckpointRequest{OperationID: start.Operation.ID, Target: target, Fingerprint: start.Fingerprint, Stage: stage}); err != nil {
			t.Fatal(err)
		}
	}
	identity := testIdentity()
	if _, err := coordinator.ConfirmContainerStart(ctx, ContainerConfirmRequest{OperationID: start.Operation.ID, ContainerID: request.ContainerID,
		Fingerprint: start.Fingerprint, Verification: testVerification(VerificationAttemptRunning, &identity)}); err != nil {
		t.Fatal(err)
	}
	running, err := coordinator.GetContainerOutputAuthority(ctx, request.ContainerID)
	if err != nil || !before.SameIncarnation(running) || before.Pair.Attempt.ProcessIdentity != nil || running.Pair.Attempt.ProcessIdentity == nil {
		t.Fatalf("normal Start identity establishment changed incarnation: %v", err)
	}
	stopRequest := RecordStoppedRequest{OperationID: "op-output-stop", ContainerID: request.ContainerID, Outcome: testExitOutcome(23), Verification: testVerification(VerificationAttemptStopped, &identity)}
	stop, err := coordinator.BeginRecordStopped(ctx, stopRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.CheckpointOperation(ctx, CheckpointRequest{OperationID: stop.Operation.ID, Target: target, Fingerprint: stop.Fingerprint, Stage: operation.StageObserveProcess}); err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.RecordStopped(ctx, stopRequest); err != nil {
		t.Fatal(err)
	}
	stopped, err := coordinator.GetContainerOutputAuthority(ctx, request.ContainerID)
	if err != nil || !before.SameIncarnation(stopped) || !running.SameIncarnation(stopped) {
		t.Fatalf("normal Stop changed authority: %v", err)
	}
	deleteRequest := ContainerActionRequest{OperationID: "op-output-delete", ContainerID: request.ContainerID}
	deleting, err := coordinator.BeginContainerDelete(ctx, deleteRequest)
	if err != nil {
		t.Fatal(err)
	}
	if deleting.ContainerAttempt.Attempt.Phase != domain.AttemptStopped {
		t.Fatal("fixture no longer exercises deletion without a distinct phase")
	}
	if _, err := coordinator.GetContainerOutputAuthority(ctx, request.ContainerID); !domain.IsCode(err, domain.CodeFailedPrecondition) {
		t.Fatalf("active Delete retained authority: %v", err)
	}
	var receipts []ownership.Receipt
	if err := store.View(ctx, func(reader state.Reader) error {
		record, err := reader.GetContainerAttempt(request.ContainerID)
		receipts = record.HostResources
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.CheckpointOperation(ctx, CheckpointRequest{OperationID: deleteRequest.OperationID, Target: target, Fingerprint: deleting.Fingerprint,
		Stage: operation.StageTeardown, Releases: testCleanupReleases(t, deleteRequest.OperationID, receipts)}); err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.ConfirmContainerDelete(ctx, ContainerConfirmRequest{OperationID: deleteRequest.OperationID, ContainerID: request.ContainerID,
		Fingerprint: deleting.Fingerprint, Verification: testVerification(VerificationAttemptAbsent, nil)}); err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.GetContainerOutputAuthority(ctx, request.ContainerID); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("deleted authority = %v", err)
	}
	request.OperationID = "op-output-reused-id"
	if _, err := coordinator.BeginContainerCreate(ctx, request); err != nil {
		t.Fatal(err)
	}
	reused, err := coordinator.GetContainerOutputAuthority(ctx, request.ContainerID)
	if err != nil || before.SameIncarnation(reused) {
		t.Fatalf("same IDs with different create were accepted: %v", err)
	}
}

// TestContainerOutputAuthorityRejectsPartialAndChangedBindings checks the value
// boundary independently of Store validation and never accepts equal invalid values.
func TestContainerOutputAuthorityRejectsPartialAndChangedBindings(t *testing.T) {
	coordinator, request := outputAuthorityFixture(t, state.NewMemoryStore(), "values")
	original, err := coordinator.GetContainerOutputAuthority(context.Background(), request.ContainerID)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ContainerOutputAuthority){
		"create missing": func(value *ContainerOutputAuthority) { value.CreateBinding = nil },
		"host missing":   func(value *ContainerOutputAuthority) { value.HostBinding = nil },
		"init missing":   func(value *ContainerOutputAuthority) { value.InitReceipt = nil },
		"spec changed":   func(value *ContainerOutputAuthority) { value.Pair.Container.Spec.Process.Security.GID++ },
		"host owner changed": func(value *ContainerOutputAuthority) {
			value.HostBinding.Owner = outputAuthorityOtherOwner(t, value.HostBinding.Owner)
		},
		"invalid projection": func(value *ContainerOutputAuthority) { value.Pair.Container.AttemptID = "attempt-other" },
		"absent": func(value *ContainerOutputAuthority) {
			if err := value.Pair.Transition(domain.AttemptStopped, domain.NotApplicableOutcome()); err != nil {
				t.Fatal(err)
			}
			if err := value.Pair.Transition(domain.AttemptAbsent, domain.NotApplicableOutcome()); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := original.Clone()
			change(&changed)
			if changed.Validate() == nil || original.SameIncarnation(changed) || changed.SameIncarnation(changed) {
				t.Fatal("invalid authority accepted")
			}
		})
	}
	for name, change := range map[string]func(*ContainerOutputAuthority){
		"wrapper evidence changed": func(value *ContainerOutputAuthority) {
			value.InitReceipt.Attributes["wrapper_evidence_sha256"] = strings.Repeat("b", 64)
		},
		"init evidence changed":       func(value *ContainerOutputAuthority) { value.InitReceipt.EvidenceSHA256 = strings.Repeat("b", 64) },
		"init local identity changed": func(value *ContainerOutputAuthority) { value.InitReceipt.LocalID += "-other" },
		"streams changed": func(value *ContainerOutputAuthority) {
			if err := value.Pair.SetStreams(domain.StreamReferences{Stdout: "stream://different"}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := original.Clone()
			change(&changed)
			if err := changed.Validate(); err != nil {
				t.Fatalf("changed fixture should remain individually valid: %v", err)
			}
			if original.SameIncarnation(changed) {
				t.Fatal("different immutable output binding accepted")
			}
		})
	}
}
