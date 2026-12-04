//go:build linux && amd64

package workspace

import (
	"context"
	"errors"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
	"mydocker/internal/storagequota"
)

// RetireUnused performs the original create rollback or independent delete
// while the daemon holds the exact deleting Workspace revision. A recorded
// attachment must have both a released daemon lease and the original holder
// closure before its data may be reclaimed.
func (q *UnattachedQuotaSources) RetireUnused(ctx context.Context, pub QuotaSourcePublication, auth ownership.WorkspaceDeleteAuthority) (result storagequota.RetirementAuthority, err error) {
	if q.state == nil {
		return result, ErrUnknown
	}
	err = q.state.View(ctx, func(v state.Reader) error {
		current, err := v.GetWorkspace(pub.Request.WorkspaceID)
		if err != nil || !sourceRequest(current).Equal(pub.Request) {
			return errors.Join(ErrConflict, err)
		}
		op, err := v.GetOperation(auth.DeleteOperationID)
		if err != nil {
			return err
		}
		fence, err := quotaSourceFence(v, current, op)
		if err != nil {
			return err
		}
		result, err = q.retireFenced(ctx, fence, auth, &pub)
		return err
	})
	if err != nil {
		return storagequota.RetirementAuthority{}, err
	}
	return result, nil
}

// RemoveQuotaSource returns a deletion proof only after the actual original
// source and allocator are both retired under the exact bound daemon revision.
func (q *UnattachedQuotaSources) RemoveQuotaSource(ctx context.Context, f QuotaSourceFence, auth ownership.WorkspaceDeleteAuthority) (ownership.WorkspaceSourceAbsenceProof, error) {
	if f.Operation.Operation.Type == operation.TypeCreate && f.Workspace.Source == nil {
		proof, handled, err := q.removeBeforeProject(ctx, f, auth)
		if handled || err != nil {
			return proof, err
		}
	}
	result, err := q.retireFenced(ctx, f, auth, nil)
	if err != nil {
		return ownership.WorkspaceSourceAbsenceProof{}, err
	}
	digest, err := recordChecksum(result)
	if err != nil {
		return ownership.WorkspaceSourceAbsenceProof{}, err
	}
	p := ownership.WorkspaceSourceAbsenceProof{Authority: auth, EvidenceSHA256: digest}
	return p, p.Validate()
}

// retireFenced checks state, quota, directory and lease originals. An
// incomplete effect or unobserved release retains the original allocation.
func (q *UnattachedQuotaSources) retireFenced(ctx context.Context, f QuotaSourceFence, auth ownership.WorkspaceDeleteAuthority, expected *QuotaSourcePublication) (storagequota.RetirementAuthority, error) {
	var zero storagequota.RetirementAuthority
	r, err := f.quotaRequest()
	if err != nil {
		return zero, err
	}
	exact, err := state.WorkspaceDeletionAuthority(f.Workspace, auth.DeleteOperationID)
	if err != nil || exact != auth || auth.Validate() != nil {
		return zero, errors.Join(ErrConflict, err)
	}
	op := f.Operation.Operation
	if !op.State.Active() || op.ID != auth.DeleteOperationID {
		return zero, ErrConflict
	}
	switch op.Type {
	case operation.TypeCreate:
		if op.ID != r.Owner.OperationID || op.Fingerprint != r.Fingerprint || op.Stage != operation.StageRollback || f.Operation.RollbackCause == nil {
			return zero, ErrConflict
		}
	case operation.TypeDelete:
		if f.Workspace.Source == nil {
			return zero, ErrConflict
		}
	default:
		return zero, ErrConflict
	}
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	s := q.sources[r.Owner]
	if s == nil || s.unknown != nil || !s.request.Equal(r) || (expected != nil && !reflect.DeepEqual(*expected, s.publication)) || (f.Workspace.Source != nil && *f.Workspace.Source != s.publication.Source) {
		return zero, ErrUnknown
	}
	if err = s.verifyReleasedLeases(f.Attachments); err != nil {
		return zero, err
	}
	if s.retired.SchemaVersion != 0 {
		if s.deleteAuthority != auth || s.retired.Retirement.Proof.CleanupFingerprint != op.Fingerprint {
			return zero, ErrConflict
		}
		err = q.inspectRetired(ctx, s)
		if err != nil {
			return zero, err
		}
		return s.retired, nil
	}
	return q.retire(ctx, s, auth, op)
}

// inspectRetired rereads the original named absence and closed ledger
// checkpoint using exclusively read-only allocator and filesystem observers.
func (q *UnattachedQuotaSources) inspectRetired(ctx context.Context, s *unusedQuotaSource) error {
	if err := q.verifyUnusedAbsent(ctx, s); err != nil {
		return err
	}
	if err := s.verifyControls(); err != nil {
		return err
	}
	var disk storagequota.RetirementAuthority
	if err := readRecord(s.history, "retired.json", &disk); err != nil || disk != s.retired {
		return errors.Join(ErrUnknown, err)
	}
	return q.manager.InspectRetired(ctx, s.retired)
}

// verifyUnusedAbsent checks the original retained creator root and exact named
// parent after both original directory descriptors have been consumed.
func (q *UnattachedQuotaSources) verifyUnusedAbsent(ctx context.Context, s *unusedQuotaSource) error {
	if s.parent != nil || s.data != nil {
		return ErrUnknown
	}
	if err := q.files.verifyRoot(ctx); err != nil {
		return err
	}
	if err := q.sameNamed(q.files.root, s.historyName, s.history, s.historyID); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(int(q.files.root.Fd()), s.parentName, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errors.Join(ErrUnknown, err)
	}
	return nil
}

type quotaSourceRelease struct {
	Publication QuotaSourcePublication             `json:"publication"`
	Authority   ownership.WorkspaceDeleteAuthority `json:"authority"`
	Operation   operationFingerprint               `json:"operation"`
	Holders     []QuotaWorkspaceReturn             `json:"holders,omitempty"`
}

// retire binds the deletion to its original project and completed holder set
// before any payload unlink. A retry must present the same fenced operation.
func (q *UnattachedQuotaSources) retire(ctx context.Context, s *unusedQuotaSource, auth ownership.WorkspaceDeleteAuthority, op operation.Operation) (storagequota.RetirementAuthority, error) {
	var zero storagequota.RetirementAuthority
	fingerprint := operationFingerprint{op.ID, op.Fingerprint}
	if s.release == nil {
		current, err := q.inspect(ctx, s)
		if err != nil {
			return zero, err
		}
		release := quotaSourceRelease{Publication: current, Authority: auth, Operation: fingerprint}
		for _, h := range s.holders {
			if h.closed == nil || h.file != nil {
				return zero, ErrUnknown
			}
			release.Holders = append(release.Holders, *h.closed)
		}
		if err = q.publishControl(s, "release.json", release); err != nil {
			return zero, err
		}
		s.release = &release
	}
	if s.release.Authority != auth || s.release.Operation != fingerprint {
		return zero, ErrConflict
	}
	parentNamed, dataNamed, err := q.inspectReclaim(ctx, s)
	if err != nil {
		return zero, err
	}
	if dataNamed {
		budget := workspaceRemovalEntryBudget
		if err = q.files.removeContents(ctx, s.data, 0, &budget); err != nil {
			return zero, err
		}
		if _, dataNamed, err = q.inspectReclaim(ctx, s); err != nil || !dataNamed {
			return zero, errors.Join(ErrUnknown, err)
		}
		if err = unix.Unlinkat(int(s.parent.Fd()), "data", unix.AT_REMOVEDIR); err != nil {
			return zero, err
		}
	}
	if s.data != nil {
		if err = q.closeUnlinked(s, s.parent, "data", &s.data, s.dataID); err != nil {
			return zero, err
		}
	}
	if parentNamed {
		if err = requireLayout(s.parent); err != nil {
			return zero, err
		}
		if err = q.sameNamed(q.files.root, s.parentName, s.parent, s.parentID); err != nil {
			return zero, err
		}
		if err = unix.Unlinkat(int(q.files.root.Fd()), s.parentName, unix.AT_REMOVEDIR); err != nil {
			return zero, err
		}
	}
	if s.parent != nil {
		if err = q.closeUnlinked(s, q.files.root, s.parentName, &s.parent, s.parentID); err != nil {
			return zero, err
		}
	}
	if err = q.verifyUnusedAbsent(ctx, s); err != nil {
		return zero, err
	}
	released, err := recordChecksum(*s.release)
	if err != nil {
		return zero, err
	}
	absent := struct {
		Released string            `json:"released_sha256"`
		Root     directoryIdentity `json:"root"`
		Parent   directoryIdentity `json:"removed_parent"`
		Data     directoryIdentity `json:"removed_data"`
	}{released, q.files.identity, s.parentID, s.dataID}
	removed, err := recordChecksum(absent)
	if err != nil {
		return zero, err
	}
	proof := storagequota.RetirementProof{SchemaVersion: 1, CleanupOperationID: op.ID, CleanupOperationType: op.Type, CleanupTarget: op.Target, CleanupFingerprint: op.Fingerprint, Directories: s.publication.Quota.Binding, ReferencesReleasedSHA256: released, DirectoriesRemovedSHA256: removed}
	if err = proof.ValidateFor(s.reservation); err != nil {
		return zero, err
	}
	if s.removed == nil {
		if err = q.publishControl(s, "absent.json", absent); err != nil {
			return zero, err
		}
		s.removed = &proof
	} else if *s.removed != proof {
		return zero, ErrConflict
	}
	result, err := q.manager.Retire(ctx, s.reservation, proof)
	if err != nil || result.Validate() != nil || result.Reservation != s.reservation || result.Retirement.Proof != proof {
		return zero, errors.Join(ErrUnknown, err)
	}
	if err = q.manager.InspectRetired(ctx, result); err != nil {
		return zero, err
	}
	if err = q.publishControl(s, "retired.json", result); err != nil {
		return zero, err
	}
	s.retired, s.deleteAuthority = result, auth
	return result, nil
}

// inspectReclaim authenticates the immutable release and the exact surviving
// directory handles. The data's project and hard limits are reread whenever
// it is still linked, including before resuming an interrupted tree walk.
func (q *UnattachedQuotaSources) inspectReclaim(ctx context.Context, s *unusedQuotaSource) (bool, bool, error) {
	if s.release == nil || s.unknown != nil {
		return false, false, ErrUnknown
	}
	if err := q.files.verifyRoot(ctx); err != nil {
		return false, false, err
	}
	original, err := q.manager.ObserveOriginal(ctx)
	if err != nil || original != q.original {
		return false, false, errors.Join(ErrUnknown, err)
	}
	if err = q.sameNamed(q.files.root, s.historyName, s.history, s.historyID); err != nil {
		return false, false, err
	}
	if err = s.verifyControls(); err != nil {
		return false, false, err
	}
	var release quotaSourceRelease
	if err = readRecord(s.history, "release.json", &release); err != nil || !reflect.DeepEqual(&release, s.release) {
		return false, false, errors.Join(ErrUnknown, err)
	}
	if err = s.verifyHolderRecords(); err != nil {
		return false, false, err
	}
	parent, err := q.reclaimLinked(q.files.root, s.parentName, s.parent, s.parentID)
	if err != nil {
		return false, false, err
	}
	if !parent {
		if s.data != nil {
			return false, false, ErrUnknown
		}
		return false, false, nil
	}
	dataID := s.dataID
	dataID.UID, dataID.GID = s.request.Spec.UID, s.request.Spec.GID
	data, err := q.reclaimLinked(s.parent, "data", s.data, dataID)
	if err != nil {
		return false, false, err
	}
	if !data {
		return true, false, requireLayout(s.parent)
	}
	if err = requireLayout(s.parent, "data"); err != nil {
		return false, false, err
	}
	if len(s.holders) == 0 {
		if err = requireLayout(s.data); err != nil {
			return false, false, err
		}
	}
	limits, err := q.manager.InspectDirectories(ctx, s.publication.Quota, s.parent, []*os.File{s.data})
	if err != nil || limits.Reservation != s.reservation {
		return false, false, errors.Join(ErrUnknown, err)
	}
	return true, true, nil
}

// reclaimLinked accepts a named original or a physically absent entry. If an
// original remains open across rmdir, its own unlinked inode must match too.
func (q *UnattachedQuotaSources) reclaimLinked(parent *os.File, name string, held *os.File, expected directoryIdentity) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(int(parent.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		return true, q.sameNamed(parent, name, held, expected)
	}
	if !errors.Is(err, unix.ENOENT) {
		return false, err
	}
	if held != nil {
		if err = unix.Fstat(int(held.Fd()), &st); err != nil {
			return false, err
		}
		if st.Nlink != 0 || st.Ino != expected.Stable.Inode || uint64(st.Dev) != expected.Device || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return false, ErrUnknown
		}
	}
	return false, nil
}

// closeUnlinked syncs the original parent before dropping its now-unlinked
// child handle. A failed sync leaves the FD available for the same retry.
func (q *UnattachedQuotaSources) closeUnlinked(s *unusedQuotaSource, parent *os.File, name string, slot **os.File, expected directoryIdentity) error {
	present, err := q.reclaimLinked(parent, name, *slot, expected)
	if err != nil || present {
		return errors.Join(ErrUnknown, err)
	}
	if err = q.files.syncFile(parent); err != nil {
		return err
	}
	file := *slot
	*slot = nil
	if err = file.Close(); err != nil {
		s.unknown = err
		return err
	}
	return nil
}

type operationFingerprint struct {
	ID          operation.OperationID        `json:"operation_id"`
	Fingerprint operation.RequestFingerprint `json:"request_fingerprint"`
}

// Close consumes this instance's original and lent directory descriptors.
// Actor shutdown publishes no lease closure or retirement. A later instance
// must reject the retained history and cannot adopt these capabilities.
func (q *UnattachedQuotaSources) Close() (resultErr error) {
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	for _, s := range q.sources {
		for _, holder := range s.holders {
			if file := holder.file; file != nil {
				holder.file = nil
				resultErr = errors.Join(resultErr, file.Close())
			}
		}
		for _, slot := range []**os.File{&s.data, &s.parent, &s.history} {
			if f := *slot; f != nil {
				*slot = nil
				resultErr = errors.Join(resultErr, f.Close())
			}
		}
		s.unknown = errors.Join(ErrUnknown, resultErr)
	}
	q.original = storagequota.ManagerOriginal{}
	return resultErr
}
