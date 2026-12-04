//go:build linux && amd64

package workspace

import (
	"context"
	"errors"
	"os"
	"reflect"

	"mydocker/internal/storagepolicy"
	"mydocker/internal/storagequota"
)

// sameNamed verifies both retained and newly opened objects, including generation
// and live mount identity. Only children of the retained directory are opened.
func (q *UnattachedQuotaSources) sameNamed(parent *os.File, name string, held *os.File, expected directoryIdentity) (resultErr error) {
	if parent == nil || held == nil {
		return ErrUnknown
	}
	actual, err := q.files.readIdentity(held)
	if err != nil || actual != expected {
		return errors.Join(ErrUnknown, err)
	}
	f, err := openChildDirectory(parent, name)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, f.Close()) }()
	actual, err = q.files.readIdentity(f)
	if err != nil || actual != expected {
		return errors.Join(ErrUnknown, err)
	}
	return nil
}

// verifyQuotaSourceFiles checks the physical private source and all original
// control files. A lost source, unexpected data or substituted original cannot
// be adopted, even when the allocation journal still describes a valid project.
func (q *UnattachedQuotaSources) verifyQuotaSourceFiles(ctx context.Context, s *unusedQuotaSource) error {
	if err := q.files.verifyRoot(ctx); err != nil {
		return err
	}
	if err := q.sameNamed(q.files.root, s.historyName, s.history, s.historyID); err != nil {
		return err
	}
	if err := s.verifyControls(); err != nil {
		return err
	}
	if err := q.sameNamed(q.files.root, s.parentName, s.parent, s.parentID); err != nil {
		return err
	}
	currentID := s.dataID
	currentID.UID, currentID.GID = s.request.Spec.UID, s.request.Spec.GID
	if err := q.sameNamed(s.parent, "data", s.data, currentID); err != nil {
		return err
	}
	if err := requireLayout(s.parent, "data"); err != nil {
		return err
	}
	if len(s.holders) == 0 {
		if err := requireLayout(s.data); err != nil {
			return err
		}
	}
	allowed := []string{"intent.json", "reservation.json", "owner.json", "fresh.json", "ready.json"}
	for _, h := range s.holders {
		allowed = append(allowed, "holder-"+h.key+".json")
		if h.closed != nil {
			allowed = append(allowed, "closed-"+h.key+".json")
		}
	}
	if err := s.verifyHolderRecords(); err != nil {
		return err
	}
	if err := requireLayout(s.history, allowed...); err != nil {
		return err
	}
	var intent storagequota.AllocationIntent
	var reservation storagequota.Reservation
	var owner ownerRecord
	var fresh storagequota.FreshDirectoryObservation
	var pub QuotaSourcePublication
	for _, record := range []struct {
		name string
		dest any
	}{{"intent.json", &intent}, {"reservation.json", &reservation}, {"owner.json", &owner}, {"fresh.json", &fresh}, {"ready.json", &pub}} {
		if err := readRecord(s.history, record.name, record.dest); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(pub, s.publication) || pub.Source.Validate() != nil || pub.Quota.Validate() != nil || intent != s.reservation.Intent || reservation != s.reservation || fresh.Reservation != s.reservation || owner.SchemaVersion != 3 || !owner.Request.Equal(s.request) || owner.FilesystemUUID != s.historyID.FilesystemUUID || owner.StorageRoot != q.files.identity.Stable || owner.Parent != s.parentID.Stable {
		return ErrConflict
	}
	commitment, err := quotaSourceCommitment(pub.Request, pub.Quota)
	if err != nil || pub.Source.SchemaVersion != 2 || pub.Source.QuotaSHA256 != commitment {
		return errors.Join(ErrUnknown, err)
	}
	checksum := owner.Checksum
	owner.Checksum = ""
	actual, err := recordChecksum(owner)
	if err != nil || actual != checksum || actual != pub.Quota.Binding.ParentOwnerSHA256 {
		return errors.Join(ErrUnknown, err)
	}
	actual, err = recordChecksum(fresh)
	if err != nil || actual != pub.Quota.Binding.FreshJournalSHA256 {
		return errors.Join(ErrUnknown, err)
	}
	return nil
}

// inspect rereads the kernel-owned project and enforced limits while holding
// the exact parent and data originals; charged usage is allowed to change.
func (q *UnattachedQuotaSources) inspect(ctx context.Context, s *unusedQuotaSource) (QuotaSourcePublication, error) {
	if s.unknown != nil || s.release != nil || s.retired.SchemaVersion != 0 {
		return QuotaSourcePublication{}, ErrUnknown
	}
	if err := q.verifyQuotaSourceFiles(ctx, s); err != nil {
		return QuotaSourcePublication{}, err
	}
	limits, err := q.manager.InspectDirectories(ctx, s.publication.Quota, s.parent, []*os.File{s.data})
	if err != nil || limits.Reservation != s.reservation {
		return QuotaSourcePublication{}, errors.Join(ErrConflict, err)
	}
	if err := q.verifyQuotaSourceFiles(ctx, s); err != nil {
		return QuotaSourcePublication{}, err
	}
	pub := s.publication
	pub.Request.Storage = storagepolicy.ClonePolicy(pub.Request.Storage)
	return pub, nil
}

// Inspect verifies only this same live owner's prior publication. It grants
// no FD, namespace or attachment authority to an Attempt caller.
func (q *UnattachedQuotaSources) Inspect(ctx context.Context, expected QuotaSourcePublication) (QuotaSourcePublication, error) {
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	s := q.sources[expected.Request.Owner]
	if s == nil || !reflect.DeepEqual(s.publication, expected) {
		return QuotaSourcePublication{}, ErrConflict
	}
	return q.inspect(ctx, s)
}
