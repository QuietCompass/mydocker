//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/snapshot"
	"mydocker/internal/workspace"
)

// originalCgroupCleanupFixture binds the same pending/adopted receipt and
// original wait as the live release. It owns no host cgroup or PID.
func originalCgroupCleanupFixture(t *testing.T) (*storageActorServer, *storageActorAttempt, providerapi.ExecutorCleanupRequest) {
	t.Helper()
	s, a, _ := storageActorStageFixture(t)
	q := storageCancelAtBirth(a).CreateOperation
	q.ID, q.Type, q.Stage = "delete-original", operation.TypeDelete, operation.StageTeardown
	adopted, err := a.birth.Cgroup.Adopt()
	if err != nil {
		t.Fatal(err)
	}
	req := providerapi.ExecutorCleanupRequest{SchemaVersion: 1, Reference: a.reference, Operation: q, Resource: providerapi.OwnedReceiptRequest{Owner: a.birth.Owner, Receipt: adopted}}
	if err := req.Validate(); err != nil {
		t.Fatal(err)
	}
	s.cgroups = &cgroupv2.Manager{}
	a.journal = s.journal
	a.inputs = &storageActorKernelInputs{request: a.birth.Clone(), cgroups: s.cgroups}
	a.inputs.evidence[0].Owner.BootID = a.journal.origin.BootID
	a.inputs.groupID.Magic, a.inputs.groupParentID.Magic = unix.CGROUP2_SUPER_MAGIC, unix.CGROUP2_SUPER_MAGIC
	a.child = &storageActorChild{finalized: true, closed: true, anchor: &storageActorTestAnchor{released: true}}
	r := &storageActorRetirement{cleanup: snapshot.QuotaCleanupRequest{OperationID: q.ID, Type: q.Type, Fingerprint: q.Fingerprint}, removed: map[ownership.Kind]bool{}}
	r.pivot.Closed = true
	for _, kind := range storageActorCleanupOrder {
		r.removed[kind] = true
	}
	a.retirement = r
	return s, a, req
}

// TestExecutorOriginalCgroupCleanupAuthority checks the genuine private vs
// common-resource boundary, independent I/O, Workspace release and the
// distinct rollback fence before any descriptor acquisition or journal write.
func TestExecutorOriginalCgroupCleanupAuthority(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*storageActorAttempt, *providerapi.ExecutorCleanupRequest)
		allow  bool
	}{
		{"ordinary", nil, true},
		{"workspace-closed", func(a *storageActorAttempt, _ *providerapi.ExecutorCleanupRequest) {
			a.workspaceData = &workspace.QuotaWorkspaceData{}
			a.workspacePinAbsent = &ownership.WorkspacePinAbsenceProof{}
		}, true},
		{"workspace-pending", func(a *storageActorAttempt, _ *providerapi.ExecutorCleanupRequest) {
			a.workspaceData = &workspace.QuotaWorkspaceData{}
		}, false},
		{"managed-io", func(a *storageActorAttempt, _ *providerapi.ExecutorCleanupRequest) {
			a.ioIntent = &ownership.IOIntent{}
		}, false},
		{"managed-io-approval-pending", func(a *storageActorAttempt, _ *providerapi.ExecutorCleanupRequest) {
			a.ioRequest = &providerapi.IOAdmissionRequest{}
		}, false},
		{"managed-io-policy", func(a *storageActorAttempt, _ *providerapi.ExecutorCleanupRequest) { a.birth.IO = &domain.IOPolicy{} }, false},
		{"prior-stage", func(a *storageActorAttempt, _ *providerapi.ExecutorCleanupRequest) {
			delete(a.retirement.removed, ownership.KindStreams)
		}, false},
		{"unreleased-pid1", func(a *storageActorAttempt, _ *providerapi.ExecutorCleanupRequest) {
			a.child.anchor = &storageActorTestAnchor{}
		}, false},
		{"uncertain-owner", func(a *storageActorAttempt, _ *providerapi.ExecutorCleanupRequest) {
			a.unknown = errors.New("uncertain")
		}, false},
		{"changed-receipt", func(_ *storageActorAttempt, req *providerapi.ExecutorCleanupRequest) {
			req.Resource.Receipt.EvidenceSHA256 = strings.Repeat("0", 64)
		}, false},
		{"changed-operation", func(_ *storageActorAttempt, req *providerapi.ExecutorCleanupRequest) {
			req.Operation.Fingerprint.SHA256 = strings.Repeat("1", 64)
		}, false},
		{"partial-birth", func(a *storageActorAttempt, _ *providerapi.ExecutorCleanupRequest) { a.inputs = nil }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, a, req := originalCgroupCleanupFixture(t)
			if tc.change != nil {
				tc.change(a, &req)
			}
			n := len(a.journal.records)
			err := a.authorizeOriginalCgroup(req)
			if (err == nil) != tc.allow || len(a.journal.records) != n {
				t.Fatal(tc.allow, err)
			}
		})
	}
}

// TestExecutorOriginalCgroupRollbackAndDispatch checks both original receipt
// forms, partial inverse coverage and refusal of crossed wire actions without
// touching any kernel object.
func TestExecutorOriginalCgroupRollbackAndDispatch(t *testing.T) {
	s, a, req := originalCgroupCleanupFixture(t)
	if storageActorCleanupAction(req.Resource.Receipt.Kind) != actorRemoveOriginalCgroup || a.originalCleanupReceipt(req.Resource.Receipt) == nil {
		t.Fatal("cgroup entered private inverse table")
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.dispatchResponse("remove-resource", raw, "nonce"); err == nil || !strings.Contains(err.Error(), "action differs") {
		t.Fatal(err)
	}
	if storageActorCleanupAction(ownership.KindStreams) != "remove-resource" {
		t.Fatal("streams acquired common cgroup route")
	}
	cancel := storageCancelAtBirth(a)
	a.cancelFence = &cancel
	a.cancelResult.Phase = "acquisition-closed"
	req.Resource.Receipt = a.birth.Cgroup.Clone()
	req.Operation = cancel.CreateOperation
	r := a.retirement
	r.cleanup = snapshot.QuotaCleanupRequest{OperationID: req.Operation.ID, Type: req.Operation.Type, Fingerprint: req.Operation.Fingerprint}
	r.preQuotaClosed = true
	r.removed = map[ownership.Kind]bool{ownership.KindStreams: true, ownership.KindStartGate: true}
	a.child.finalized = false
	if err := a.authorizeOriginalCgroup(req); err != nil {
		t.Fatal(err)
	}
	r.preQuotaClosed, r.beforeFinalize = false, true
	r.gatedStep = len(storageActorCleanupOrder)
	if err := a.authorizeOriginalCgroup(req); err != nil {
		t.Fatal(err)
	}
	r.gatedStep--
	if err := a.authorizeOriginalCgroup(req); err == nil {
		t.Fatal("partial gated sequence accepted")
	}
	r.gatedStep++
	a.cancelFence.Receipts = append(a.cancelFence.Receipts, a.init)
	if err := a.authorizeOriginalCgroup(req); err == nil {
		t.Fatal("unreleased cancel checkpoint accepted")
	}
	a.inputs = nil
	if _, err := a.removeOriginalCgroup(context.Background(), s, req); err == nil {
		t.Fatal("missing original permitted rollback")
	}
}
