//go:build linux && amd64

package workspace

import (
	"context"
	"errors"

	"golang.org/x/sys/unix"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
	"mydocker/internal/storagequota"
)

// noProjectRemoval binds a pre-allocation failure to its exact original owner,
// live manager, cleanup revision and filesystem root without a fake retirement.
type noProjectRemoval struct {
	Authority ownership.WorkspaceDeleteAuthority `json:"authority"`
	Request   Request                            `json:"request"`
	Cleanup   operationFingerprint               `json:"cleanup"`
	Manager   storagequota.ManagerOriginal       `json:"manager"`
	Root      directoryIdentity                  `json:"root"`
	History   directoryIdentity                  `json:"history"`
}

// inspectUnreserved proves the absence of this source's project and data tree
// using the actual manager and original root, including any held create intent.
func (q *UnattachedQuotaSources) inspectUnreserved(ctx context.Context, r Request, s *unusedQuotaSource) error {
	if err := q.files.verifyRoot(ctx); err != nil {
		return err
	}
	m, err := q.manager.ObserveOriginal(ctx)
	if err != nil || m != q.original {
		return errors.Join(ErrUnknown, err)
	}
	ledger, err := q.manager.List(ctx)
	if err != nil {
		return err
	}
	for _, a := range ledger {
		if a.Intent.OperationID == r.Owner.OperationID || a.Intent.OwnerToken == r.Owner.Token {
			return ErrUnknown
		}
	}
	names := []string{"quota-data-" + r.Owner.Token}
	if s == nil {
		names = append(names, "quota-history-"+r.Owner.Token)
	} else {
		if s.unknown != nil || s.reservation != (storagequota.Reservation{}) || !s.request.Equal(r) || s.data != nil || s.parent != nil || len(s.holders) != 0 {
			return ErrUnknown
		}
		if err = q.sameNamed(q.files.root, s.historyName, s.history, s.historyID); err != nil {
			return err
		}
		if err = s.verifyControls(); err != nil {
			return err
		}
		expected := 1
		if s.noProjectRemoval != nil {
			expected++
			if _, exists := s.controls["no-project-removal.json"]; !exists {
				return ErrUnknown
			}
		}
		if len(s.controls) != expected {
			return ErrUnknown
		}
		var stored storagequota.AllocationIntent
		actual, err := workspaceQuotaIntent(r)
		if err != nil {
			return err
		}
		if err = readRecord(s.history, "intent.json", &stored); err != nil || stored != actual {
			return errors.Join(ErrUnknown, err)
		}
	}
	for _, name := range names {
		var st unix.Stat_t
		if err = unix.Fstatat(int(q.files.root.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return errors.Join(ErrUnknown, err)
		}
	}
	return nil
}

// removeBeforeProject consumes only a durable failed-create rollback whose
// original data and allocation are provably absent. Later stages retain their
// independent directory and quota retirement requirements.
func (q *UnattachedQuotaSources) removeBeforeProject(ctx context.Context, f QuotaSourceFence, a ownership.WorkspaceDeleteAuthority) (ownership.WorkspaceSourceAbsenceProof, bool, error) {
	var zero ownership.WorkspaceSourceAbsenceProof
	r, err := f.quotaRequest()
	if err != nil {
		return zero, true, err
	}
	op := f.Operation.Operation
	want, err := state.WorkspaceDeletionAuthority(f.Workspace, a.DeleteOperationID)
	if err != nil || want != a || a.Validate() != nil || a.SourceSHA256 != "" || op.ID != r.Owner.OperationID || op.ID != a.DeleteOperationID || op.Type != operation.TypeCreate || !op.State.Active() || op.Stage != operation.StageRollback || op.Fingerprint != r.Fingerprint || f.Operation.RollbackCause == nil || len(f.Attachments) != 0 {
		return zero, true, errors.Join(ErrConflict, err)
	}
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	s := q.sources[r.Owner]
	if s != nil && s.reservation.ProjectID != 0 {
		return zero, false, nil
	}
	if err = q.inspectUnreserved(ctx, r, s); err != nil {
		return zero, true, err
	}
	original := noProjectRemoval{Request: r, Authority: a, Cleanup: operationFingerprint{op.ID, op.Fingerprint}, Manager: q.original, Root: q.files.identity}
	if s != nil {
		original.History = s.historyID
		if s.noProjectRemoval == nil {
			if err = q.publishControl(s, "no-project-removal.json", original); err != nil {
				s.unknown = err
				return zero, true, err
			}
			s.noProjectRemoval = &original
		}
		if s.noProjectRemoval.Authority != a || s.noProjectRemoval.Cleanup != original.Cleanup {
			return zero, true, ErrConflict
		}
	}
	if err = q.inspectUnreserved(ctx, r, s); err != nil {
		return zero, true, err
	}
	sum, err := recordChecksum(original)
	if err != nil {
		return zero, true, err
	}
	p := ownership.WorkspaceSourceAbsenceProof{Authority: a, EvidenceSHA256: sum}
	return p, true, p.Validate()
}
