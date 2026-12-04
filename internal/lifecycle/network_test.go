package lifecycle

import (
	"context"
	"reflect"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/rollback"
	"mydocker/internal/state"
)

// TestSandboxBridgeConfirmationPublishesNetworkAndAdoptsReceiptsAtomically verifies bridge readiness, status, ownership, and replay commit together.
func TestSandboxBridgeConfirmationPublishesNetworkAndAdoptsReceiptsAtomically(t *testing.T) {
	_, store := testCoordinator(t)
	coordinator := testCoordinatorForStoreProfile(t, store, state.HostProfileLinuxM2)
	controlMapping := domain.PortMapping{Protocol: "tcp", HostAddress: "127.0.0.1", HostPort: 18080, ContainerPort: 8080}
	previewMapping := domain.PortMapping{Protocol: "tcp", HostPort: 18081, ContainerPort: 8081}
	egressEndpoint := domain.EgressEndpoint{IPv4Address: "192.0.2.53", Protocol: "udp", Port: 53}
	request := SandboxCreateRequest{
		OperationID: "op-bridge-confirm",
		SandboxID:   "sandbox-bridge-confirm",
		Spec: domain.SandboxSpec{
			Network: domain.NetworkIntent{
				Mode:                domain.NetworkModeBridge,
				Attachments:         []string{"local-test-network"},
				RequestedAddress:    "10.44.0.7",
				ControlPortMappings: []domain.PortMapping{controlMapping},
				PreviewPortMappings: []domain.PortMapping{previewMapping},
				EgressAllowlist:     []domain.EgressEndpoint{egressEndpoint},
			},
		},
	}
	begin, err := coordinator.BeginSandboxCreate(context.Background(), request)
	if err != nil {
		t.Fatalf("BeginSandboxCreate() error = %v", err)
	}
	target := operation.Target{Kind: operation.TargetSandbox, ID: string(request.SandboxID)}
	receipts, rollbackRecords := testBridgeCheckpointProfile(t, request.OperationID, target)
	checkpointTestProfile(t, coordinator, request.OperationID, target, begin.Fingerprint, receipts[:6], rollbackRecords[:3])
	status := domain.NetworkStatus{
		Mode:  domain.NetworkModeBridge,
		Ready: true,
		Attachments: []domain.NetworkAttachmentStatus{{
			NetworkID: "local-test-network", Address: "10.44.0.7", Gateway: "10.44.0.1",
			ControlPortMappings: []domain.PortMapping{controlMapping},
			PreviewPortMappings: []domain.PortMapping{previewMapping},
			EgressAllowlist:     []domain.EgressEndpoint{egressEndpoint}, Ready: true,
		}},
	}
	if err := store.Update(context.Background(), func(tx state.Tx) error {
		_, err := tx.PutNetworkAllocation(state.NetworkAllocationRecord{
			SchemaVersion:       state.SchemaVersionV1,
			Owner:               receipts[0].Owner,
			SandboxID:           request.SandboxID,
			NetworkID:           "local-test-network",
			ConfigurationSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Address:             "10.44.0.7",
			ControlPortMappings: []domain.PortMapping{controlMapping},
			PreviewPortMappings: []domain.PortMapping{previewMapping},
			EgressAllowlist:     []domain.EgressEndpoint{egressEndpoint},
			NetworkNamespace:    receipts[5].Clone(),
		}, 0)
		return err
	}); err != nil {
		t.Fatalf("PutNetworkAllocation() error = %v", err)
	}
	acknowledgedReceipts := append([]ownership.Receipt(nil), receipts[:6]...)
	acknowledgedRollback := append([]rollback.Record(nil), rollbackRecords[:3]...)
	for index := 6; index < len(receipts); index++ {
		acknowledgedReceipts = append(acknowledgedReceipts, receipts[index].Clone())
		acknowledgedRollback = append(acknowledgedRollback, rollbackRecords[index-3].Clone())
		if _, err := coordinator.CheckpointOperation(context.Background(), CheckpointRequest{
			OperationID: request.OperationID, Target: target, Fingerprint: begin.Fingerprint,
			Stage: testReceiptCheckpointStage(receipts[index].Kind), Rollback: acknowledgedRollback, Receipts: acknowledgedReceipts,
		}); err != nil {
			t.Fatalf("CheckpointOperation(network receipt %d %s) error = %v", index, receipts[index].Kind, err)
		}
	}
	if _, err := coordinator.CheckpointOperation(context.Background(), CheckpointRequest{
		OperationID: request.OperationID, Target: target, Fingerprint: begin.Fingerprint,
		Stage: operation.StageVerifyNetwork, Rollback: rollbackRecords, Receipts: receipts, Details: status,
	}); err != nil {
		t.Fatalf("CheckpointOperation(verify network) error = %v", err)
	}

	var beforeSandbox state.SandboxRecord
	var beforeOperation state.OperationRecord
	if err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		beforeSandbox, err = reader.GetSandbox(request.SandboxID)
		if err != nil {
			return err
		}
		beforeOperation, err = reader.GetOperation(request.OperationID)
		return err
	}); err != nil {
		t.Fatalf("read pre-confirm state error = %v", err)
	}
	beforeEvents, err := coordinator.ListEvents(context.Background(), 0, 0)
	if err != nil {
		t.Fatalf("ListEvents(before confirmation) error = %v", err)
	}
	confirmation := SandboxConfirmRequest{
		OperationID: request.OperationID, SandboxID: request.SandboxID, Fingerprint: begin.Fingerprint,
		Verification: testVerification(VerificationSandboxReady, nil),
	}
	if _, err := coordinator.ConfirmSandboxCreate(context.Background(), confirmation); err == nil {
		t.Fatal("ConfirmSandboxCreate() accepted missing bridge network status")
	}
	mismatched := status.Clone()
	mismatched.Attachments[0].NetworkID = "different-network"
	confirmation.NetworkStatus = &mismatched
	if _, err := coordinator.ConfirmSandboxCreate(context.Background(), confirmation); err == nil {
		t.Fatal("ConfirmSandboxCreate() accepted network status that differs from immutable intent")
	}
	weakenedEgress := status.Clone()
	weakenedEgress.Attachments[0].EgressAllowlist = nil
	confirmation.NetworkStatus = &weakenedEgress
	if _, err := coordinator.ConfirmSandboxCreate(context.Background(), confirmation); err == nil {
		t.Fatal("ConfirmSandboxCreate() accepted status that weakened immutable egress policy")
	}
	var afterRejectedSandbox state.SandboxRecord
	var afterRejectedOperation state.OperationRecord
	if err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		afterRejectedSandbox, err = reader.GetSandbox(request.SandboxID)
		if err != nil {
			return err
		}
		afterRejectedOperation, err = reader.GetOperation(request.OperationID)
		return err
	}); err != nil {
		t.Fatalf("read rejected-confirm state error = %v", err)
	}
	afterRejectedEvents, err := coordinator.ListEvents(context.Background(), 0, 0)
	if err != nil {
		t.Fatalf("ListEvents(after rejected confirmation) error = %v", err)
	}
	if !reflect.DeepEqual(afterRejectedSandbox, beforeSandbox) || !reflect.DeepEqual(afterRejectedOperation, beforeOperation) ||
		!reflect.DeepEqual(afterRejectedEvents, beforeEvents) {
		t.Fatal("rejected bridge confirmation partially changed Sandbox, operation, or events")
	}

	confirmation.NetworkStatus = &status
	ready, err := coordinator.ConfirmSandboxCreate(context.Background(), confirmation)
	if err != nil {
		t.Fatalf("ConfirmSandboxCreate(valid bridge) error = %v", err)
	}
	if ready.Sandbox == nil || ready.Sandbox.Status.Phase != domain.SandboxReady ||
		!reflect.DeepEqual(ready.Sandbox.Status.Network, status) {
		t.Fatalf("ConfirmSandboxCreate(valid bridge) = %#v", ready)
	}
	var storedSandbox state.SandboxRecord
	var storedOperation state.OperationRecord
	if err := store.View(context.Background(), func(reader state.Reader) error {
		var err error
		storedSandbox, err = reader.GetSandbox(request.SandboxID)
		if err != nil {
			return err
		}
		storedOperation, err = reader.GetOperation(request.OperationID)
		return err
	}); err != nil {
		t.Fatalf("read confirmed bridge state error = %v", err)
	}
	if len(storedSandbox.HostResources) != 11 || len(storedOperation.Receipts) != 11 {
		t.Fatalf("adopted receipt counts = Sandbox %d, operation %d, want 11 each", len(storedSandbox.HostResources), len(storedOperation.Receipts))
	}
	for index := range storedOperation.Receipts {
		if !storedOperation.Receipts[index].Adopted || !storedSandbox.HostResources[index].Adopted {
			t.Fatalf("receipt %d was not atomically adopted in operation and Sandbox inventory", index)
		}
	}
	response, err := decodeSandboxResponse(storedOperation.Operation.Response)
	if err != nil {
		t.Fatalf("decodeSandboxResponse() error = %v", err)
	}
	if response.Sandbox == nil || !reflect.DeepEqual(response.Sandbox.Status.Network, storedSandbox.Sandbox.Status.Network) ||
		!reflect.DeepEqual(ready.Operation.Response, storedOperation.Operation.Response) {
		t.Fatal("persisted network status, operation response, and caller result were not committed atomically")
	}

	expected := storedSandbox.Sandbox.Clone()
	status.Attachments[0].ControlPortMappings[0].HostPort = 28080
	status.Attachments[0].PreviewPortMappings[0].HostPort = 28081
	status.Attachments[0].EgressAllowlist[0].Port = 5353
	ready.Sandbox.Status.Network.Attachments[0].Address = "10.44.0.99"
	replayStatus := expected.Status.Network.Clone()
	confirmation.NetworkStatus = &replayStatus
	replayed, err := coordinator.ConfirmSandboxCreate(context.Background(), confirmation)
	if err != nil {
		t.Fatalf("ConfirmSandboxCreate(replay) error = %v", err)
	}
	if replayed.Resolution != operation.ResolutionReplay || replayed.Sandbox == nil || !reflect.DeepEqual(*replayed.Sandbox, expected) {
		t.Fatalf("ConfirmSandboxCreate(replay) = %#v, want immutable stored result", replayed)
	}
	noopRequest := request
	noopRequest.OperationID = "op-bridge-confirm-noop"
	noop, err := coordinator.BeginSandboxCreate(context.Background(), noopRequest)
	if err != nil {
		t.Fatalf("BeginSandboxCreate(existing bridge) error = %v", err)
	}
	if noop.Operation.State != operation.StateSucceeded || noop.Operation.Result != operation.ResultNoop ||
		noop.Sandbox == nil || noop.Sandbox.ID != expected.ID || noop.Sandbox.Status.Phase != domain.SandboxReady ||
		!reflect.DeepEqual(noop.Sandbox.Spec, expected.Spec) || !reflect.DeepEqual(noop.Sandbox.Status.Network, expected.Status.Network) {
		t.Fatalf("BeginSandboxCreate(existing bridge) = %#v, want successful no-op", noop)
	}
	progress, err := coordinator.GetOperationProgress(context.Background(), noopRequest.OperationID)
	if err != nil || len(progress.Receipts) != 0 || len(progress.Rollback) != 0 {
		t.Fatalf("bridge no-op progress = (%#v, %v), want empty provider journal", progress, err)
	}
}

// TestSandboxBridgeConfirmationRequiresNetworkReceiptSuffix verifies a passive six-receipt Sandbox cannot publish bridge readiness.
func TestSandboxBridgeConfirmationRequiresNetworkReceiptSuffix(t *testing.T) {
	_, store := testCoordinator(t)
	coordinator := testCoordinatorForStoreProfile(t, store, state.HostProfileLinuxM2)
	request := SandboxCreateRequest{
		OperationID: "op-bridge-incomplete-profile",
		SandboxID:   "sandbox-bridge-incomplete-profile",
		Spec: domain.SandboxSpec{Network: domain.NetworkIntent{
			Mode: domain.NetworkModeBridge, Attachments: []string{"local-test-network"},
		}},
	}
	begin, err := coordinator.BeginSandboxCreate(context.Background(), request)
	if err != nil {
		t.Fatalf("BeginSandboxCreate() error = %v", err)
	}
	target := operation.Target{Kind: operation.TargetSandbox, ID: string(request.SandboxID)}
	receipts, rollbackRecords := testCheckpointProfile(t, request.OperationID, target)
	checkpointTestProfile(t, coordinator, request.OperationID, target, begin.Fingerprint, receipts, rollbackRecords)
	if _, err := coordinator.CheckpointOperation(context.Background(), CheckpointRequest{
		OperationID: request.OperationID, Target: target, Fingerprint: begin.Fingerprint,
		Stage: operation.StageVerifyNetwork, Rollback: rollbackRecords, Receipts: receipts,
	}); !domain.IsCode(err, domain.CodeFailedPrecondition) {
		t.Fatalf("CheckpointOperation(verify network) error = %v, want failed_precondition", err)
	}
	status := domain.NetworkStatus{
		Mode: domain.NetworkModeBridge, Ready: true,
		Attachments: []domain.NetworkAttachmentStatus{{
			NetworkID: "local-test-network", Address: "10.44.0.8", Gateway: "10.44.0.1", Ready: true,
		}},
	}
	if _, err := coordinator.ConfirmSandboxCreate(context.Background(), SandboxConfirmRequest{
		OperationID: request.OperationID, SandboxID: request.SandboxID, Fingerprint: begin.Fingerprint,
		Verification: testVerification(VerificationSandboxReady, nil), NetworkStatus: &status,
	}); !domain.IsCode(err, domain.CodeFailedPrecondition) {
		t.Fatalf("ConfirmSandboxCreate(six receipts) error = %v, want failed_precondition", err)
	}
	sandbox, err := coordinator.GetSandbox(context.Background(), request.SandboxID)
	if err != nil || sandbox.Status.Phase != domain.SandboxCreating || sandbox.Status.Network.Mode != "" {
		t.Fatalf("Sandbox after rejected incomplete bridge profile = (%#v, %v)", sandbox, err)
	}
	progress, err := coordinator.GetOperationProgress(context.Background(), request.OperationID)
	if err != nil || progress.Operation.State != operation.StateRunning ||
		progress.Operation.Stage != operation.StagePrepareNamespaces || len(progress.Receipts) != 6 {
		t.Fatalf("operation after rejected incomplete bridge profile = (%#v, %v)", progress, err)
	}
	for index, receipt := range progress.Receipts {
		if receipt.Adopted {
			t.Fatalf("receipt %d was adopted after rejected incomplete bridge profile", index)
		}
	}
}

// TestSandboxCreateConfirmationKeepsLegacyNetworkStatusOptional verifies none and loopback callers may retain the historical empty projection.
func TestSandboxCreateConfirmationKeepsLegacyNetworkStatusOptional(t *testing.T) {
	for _, mode := range []string{"", domain.NetworkModeNone, domain.NetworkModeLoopback} {
		t.Run("mode_"+mode, func(t *testing.T) {
			coordinator, _ := testCoordinator(t)
			request := SandboxCreateRequest{
				OperationID: operation.OperationID("op-optional-network-" + mode),
				SandboxID:   domain.SandboxID("sandbox-optional-network-" + mode),
				Spec:        domain.SandboxSpec{Network: domain.NetworkIntent{Mode: mode}},
			}
			begin, err := coordinator.BeginSandboxCreate(context.Background(), request)
			if err != nil {
				t.Fatalf("BeginSandboxCreate() error = %v", err)
			}
			ready, err := coordinator.ConfirmSandboxCreate(context.Background(), SandboxConfirmRequest{
				OperationID: request.OperationID, SandboxID: request.SandboxID, Fingerprint: begin.Fingerprint,
				Verification: testVerification(VerificationSandboxReady, nil),
			})
			if err != nil {
				t.Fatalf("ConfirmSandboxCreate() error = %v", err)
			}
			if ready.Sandbox == nil || ready.Sandbox.Status.Phase != domain.SandboxReady ||
				ready.Sandbox.Status.Network.Mode != "" || len(ready.Sandbox.Status.Network.Attachments) != 0 || ready.Sandbox.Status.Network.Ready {
				t.Fatalf("legacy-compatible Ready Sandbox = %#v", ready.Sandbox)
			}
		})
	}
}

// TestSandboxCreateNoopKeepsLegacyReceiptProfileEmpty verifies a fresh Linux
// operation ID can replay an existing none Sandbox without inventing receipts.
func TestSandboxCreateNoopKeepsLegacyReceiptProfileEmpty(t *testing.T) {
	abstract, store := testCoordinator(t)
	sandbox := createReadySandbox(t, abstract, "sandbox-none-noop")
	coordinator := testCoordinatorForStoreProfile(t, store, state.HostProfileLinuxM2)
	result, err := coordinator.BeginSandboxCreate(context.Background(), SandboxCreateRequest{
		OperationID: "op-none-noop", SandboxID: sandbox.ID, Spec: sandbox.Spec,
	})
	if err != nil {
		t.Fatalf("BeginSandboxCreate(existing none Sandbox) error = %v", err)
	}
	if result.Operation.State != operation.StateSucceeded || result.Operation.Result != operation.ResultNoop || result.Sandbox == nil {
		t.Fatalf("BeginSandboxCreate(existing none Sandbox) = %#v, want successful no-op", result)
	}
	progress, err := coordinator.GetOperationProgress(context.Background(), "op-none-noop")
	if err != nil || len(progress.Receipts) != 0 || len(progress.Rollback) != 0 {
		t.Fatalf("none no-op progress = (%#v, %v), want empty provider journal", progress, err)
	}
}

// TestSandboxStopAndRemoveConfirmationRejectCreateNetworkStatus verifies action confirmations cannot republish create-only network facts.
func TestSandboxStopAndRemoveConfirmationRejectCreateNetworkStatus(t *testing.T) {
	coordinator, _ := testCoordinator(t)
	sandbox := createReadySandbox(t, coordinator, "sandbox-network-confirm-guard")
	status := domain.NetworkStatus{Mode: domain.NetworkModeNone, Ready: true}
	stopping, err := coordinator.BeginSandboxStop(context.Background(), SandboxActionRequest{OperationID: "op-network-confirm-guard-stop", SandboxID: sandbox.ID})
	if err != nil {
		t.Fatalf("BeginSandboxStop() error = %v", err)
	}
	stopConfirmation := SandboxConfirmRequest{
		OperationID: "op-network-confirm-guard-stop", SandboxID: sandbox.ID, Fingerprint: stopping.Fingerprint,
		Verification: testVerification(VerificationSandboxStopped, nil), NetworkStatus: &status,
	}
	if _, err := coordinator.ConfirmSandboxStop(context.Background(), stopConfirmation); !domain.IsCode(err, domain.CodeInvalidArgument) {
		t.Fatalf("ConfirmSandboxStop(with network status) error = %v, want invalid_argument", err)
	}
	stopConfirmation.NetworkStatus = nil
	if _, err := coordinator.ConfirmSandboxStop(context.Background(), stopConfirmation); err != nil {
		t.Fatalf("ConfirmSandboxStop() error = %v", err)
	}
	removing, err := coordinator.BeginSandboxRemove(context.Background(), SandboxActionRequest{OperationID: "op-network-confirm-guard-remove", SandboxID: sandbox.ID})
	if err != nil {
		t.Fatalf("BeginSandboxRemove() error = %v", err)
	}
	if _, err := coordinator.ConfirmSandboxRemove(context.Background(), SandboxConfirmRequest{
		OperationID: "op-network-confirm-guard-remove", SandboxID: sandbox.ID, Fingerprint: removing.Fingerprint,
		Verification: testVerification(VerificationSandboxAbsent, nil), NetworkStatus: &status,
	}); !domain.IsCode(err, domain.CodeInvalidArgument) {
		t.Fatalf("ConfirmSandboxRemove(with network status) error = %v, want invalid_argument", err)
	}
	retained, err := coordinator.GetSandbox(context.Background(), sandbox.ID)
	if err != nil || retained.Status.Phase != domain.SandboxStopped {
		t.Fatalf("Sandbox after rejected remove confirmation = (%#v, %v)", retained, err)
	}
}
