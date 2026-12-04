//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"strings"

	providerapi "mydocker/internal/provider"
	"mydocker/internal/strictjson"
)

const actorWorkspaceIOMounts = "observe-workspace-io-mounts"

// WorkspaceIOMountObservation contains a live read by the original pivoted PID1
// plus the two original pre-pivot spellings of the one observer-relative row.
// These observations cannot authorize attachment, controller writes or retirement.
type WorkspaceIOMountObservation struct {
	Nonce            string `json:"nonce"`
	RequestSHA256    string `json:"request_sha256"`
	PID1             string `json:"pid1_mountinfo"`
	BirthPID1Row     string `json:"birth_pid1_row"`
	BirthBorrowedRow string `json:"birth_borrowed_row"`
}

// ObserveWorkspaceIOMounts requests the original PID1's fresh table over the
// authenticated actor channel. Older actors reject this optional private action.
func (client *StorageActorClient) ObserveWorkspaceIOMounts(ctx context.Context, q providerapi.IOCgroupRequest) (WorkspaceIOMountObservation, error) {
	var empty WorkspaceIOMountObservation
	if err := q.Validate(); err != nil {
		return empty, err
	}
	if client == nil || q.Intent.Actor == nil || q.Intent.Actor.Incarnation != client.origin.Incarnation || !q.Cgroup.Adopted || q.Intent.WorkspaceBindingSHA256 == "" {
		return empty, errors.New("live Workspace I/O observation lacks original scope")
	}
	frame, nonce, err := client.callActorFrame(ctx, actorWorkspaceIOMounts, q)
	if err != nil {
		return empty, err
	}
	var result WorkspaceIOMountObservation
	if err := decodeStorageActorAction(frame.Payload, &result); err != nil {
		return empty, err
	}
	if err := storageActorReplyMatches(frame, client.origin.Incarnation, 0, actorWorkspaceIOMounts+"-result", result); err != nil {
		return empty, err
	}
	digest, err := storageActorRecoveryHash(q)
	if err != nil || result.Nonce != nonce || result.RequestSHA256 != digest || len(result.PID1) == 0 || len(result.PID1) > 1<<20 {
		return empty, errors.Join(errors.New("Workspace I/O observation differs from authenticated request"), err)
	}
	return result, nil
}

// observeWorkspaceIOMounts runs with the original Attempt locked after exact
// intent and cgroup lookup. Only an already sealed lease can be observed.
func (a *storageActorAttempt) observeWorkspaceIOMounts(s *storageActorServer, q providerapi.IOCgroupRequest, nonce string) (WorkspaceIOMountObservation, error) {
	var empty WorkspaceIOMountObservation
	if !q.Cgroup.Adopted || q.Intent.WorkspaceBindingSHA256 == "" || a.workspaceSeal == nil || a.ioRequest == nil || a.ioRequest.Existing == nil || a.ioRequest.Workspace == nil || a.retirement != nil || a.ioCgroupRemovalStarted || a.ioCgroupRemoved {
		return empty, errors.New("original sealed Workspace I/O unavailable")
	}
	// Verify the original seven sources, Workspace lease, cgroup, and existing seal
	// under their normal locks. An existing request has no write or seal authority.
	if _, err := a.admitActorIOLocked(s.ctx, s, *a.ioRequest, nil); err != nil {
		return empty, err
	}
	if err := a.verifyActionOriginals(s.ctx); err != nil {
		return empty, err
	}
	var born storageActorNewbornObservation
	if err := strictjson.Decode(a.child.ready.Payload, &born); err != nil {
		return empty, err
	}
	pair, err := originalStorageActorMountSpellings(born, a.rootExposure, a.rootCompletion)
	if err != nil {
		return empty, err
	}
	static, err := readQuotaPinIdentity(s.staticShim)
	if err != nil {
		return empty, err
	}
	view, err := a.currentIOView(s.ctx, s, static)
	if err != nil {
		return empty, err
	}
	if err := a.verifyActionOriginals(s.ctx); err != nil {
		return empty, err
	}
	digest, err := storageActorRecoveryHash(q)
	if err != nil {
		return empty, err
	}
	return WorkspaceIOMountObservation{Nonce: nonce, RequestSHA256: digest, PID1: view.MountInfo, BirthPID1Row: pair.pid1, BirthBorrowedRow: pair.borrowed}, nil
}

// VerifyBorrowed compares both full tables byte for byte in kernel order. Only
// the exact birth-paired autofs row may follow its fixed path through pivot_root.
func (view WorkspaceIOMountObservation) VerifyBorrowed(raw []byte) error {
	if len(raw) == 0 || len(raw) > 1<<20 || len(view.PID1) == 0 || len(view.PID1) > 1<<20 || !strings.HasSuffix(view.PID1, "\n") {
		return errors.New("incomplete live Workspace I/O mount tables")
	}
	if _, err := parseStorageActorPivotRows([]byte(view.PID1)); err != nil {
		return err
	}
	if _, err := parseStorageActorPivotRows(raw); err != nil {
		return err
	}
	if view.BirthPID1Row == "" && view.BirthBorrowedRow == "" {
		if string(raw) != view.PID1 {
			return errors.New("Workspace mount tables differ without an original observer pair")
		}
		return nil
	}
	child, outer := strings.Split(view.BirthPID1Row, " "), strings.Split(view.BirthBorrowedRow, " ")
	if !storageActorInitAutofsPair(child, outer) {
		return errors.New("Workspace mount observer pair differs from the inherited autofs original")
	}
	child[4] = storageActorOldRootTarget + child[4]
	outer[4] = storageActorOldRootTarget + outer[4]
	c, o := strings.Join(child, " "), strings.Join(outer, " ")
	observed := strings.Split(string(raw), "\n")
	expected := strings.Split(view.PID1, "\n")
	if len(observed) != len(expected) {
		return errors.New("Workspace live mount row count differs")
	}
	seen := false
	for i, row := range expected {
		if row == c {
			if seen || observed[i] != o {
				return errors.New("Workspace live original autofs row differs")
			}
			seen = true
		} else if observed[i] != row {
			return errors.New("Workspace live mount rows differ outside the paired original")
		}
	}
	if !seen {
		return errors.New("original autofs row missing after pivot")
	}
	return nil
}
