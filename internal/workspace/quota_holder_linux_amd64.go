//go:build linux && amd64

package workspace

import (
	"context"
	"errors"
	"os"
	"reflect"

	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// QuotaWorkspaceData is the original exclusive lease's directory descriptor.
// It is held by the actor and may be borrowed only for the same validated source.
type QuotaWorkspaceData struct {
	owner   *UnattachedQuotaSources
	source  *unusedQuotaSource
	binding ownership.WorkspaceAttachmentBinding
	key     string
	file    *os.File
	closed  *QuotaWorkspaceReturn
}

// QuotaWorkspaceReturn holds the observed cleanup and both absence proofs for
// a consumed original data holder on the same actor.
type QuotaWorkspaceReturn struct {
	Intent ownership.WorkspaceAttachmentCleanupIntent `json:"intent"`
	Mount  ownership.WorkspaceMountAbsenceProof       `json:"mount"`
	Pin    ownership.WorkspacePinAbsenceProof         `json:"pin"`
}

// WithQuotaWorkspaceSource lends the verified original source to read-only
// Bundle/PlanPin inspection before effects are authorized. It creates no
// independent descriptor or lease and never changes the private source journal.
func (q *UnattachedQuotaSources) WithQuotaWorkspaceSource(ctx context.Context, b ownership.WorkspaceAttachmentBinding, use func(*os.File) error) error {
	if use == nil || b.Validate() != nil || b.Source.SchemaVersion != 2 {
		return ErrConflict
	}
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	s := q.sources[b.Source.Owner]
	if s == nil || s.publication.Source != b.Source || s.request.WorkspaceID != b.WorkspaceID || s.request.Spec.SandboxID != b.SandboxID {
		return ErrConflict
	}
	if _, err := q.inspect(ctx, s); err != nil {
		return err
	}
	effectErr := use(s.data)
	_, err := q.inspect(ctx, s)
	return errors.Join(effectErr, err)
}

// AcquireQuotaWorkspaceData holds a new descriptor to the exact original data
// under a single daemon-reserved immutable lease. Replay returns its live holder.
func (q *UnattachedQuotaSources) AcquireQuotaWorkspaceData(ctx context.Context, b ownership.WorkspaceAttachmentBinding) (*QuotaWorkspaceData, error) {
	key, err := b.EvidenceDigest()
	if err != nil || b.Source.SchemaVersion != 2 {
		return nil, errors.Join(ErrConflict, err)
	}
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	s := q.sources[b.Source.Owner]
	if s == nil || s.publication.Source != b.Source || s.request.WorkspaceID != b.WorkspaceID || s.request.Spec.SandboxID != b.SandboxID {
		return nil, ErrConflict
	}
	if _, err = q.inspect(ctx, s); err != nil {
		return nil, err
	}
	for _, h := range s.holders {
		if h.key == key {
			if h.binding != b || h.file == nil || h.closed != nil {
				return nil, ErrConflict
			}
			if err = h.verifyFD(); err != nil {
				return nil, err
			}
			return h, nil
		}
		if h.file != nil || h.closed == nil {
			return nil, ErrConflict
		}
	}
	if len(s.holders) >= sourceInventoryLimit {
		return nil, ErrUnknown
	}
	f, err := openChildDirectory(s.parent, "data")
	if err != nil {
		return nil, err
	}
	h := &QuotaWorkspaceData{owner: q, source: s, key: key, binding: b, file: f}
	if err = h.verifyFD(); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if err = q.publishControl(s, "holder-"+key+".json", b); err != nil {
		s.unknown = err
		return nil, errors.Join(err, f.Close())
	}
	s.holders = append(s.holders, h)
	if _, err = q.inspect(ctx, s); err != nil {
		s.unknown = err
		return nil, err
	}
	return h, nil
}

// verifyFD compares the original lent capability and actual still-named data
// identity, including its ext4 inode generation and mount incarnation.
func (h *QuotaWorkspaceData) verifyFD() error {
	if h == nil || h.file == nil || h.source == nil || h.owner == nil {
		return ErrUnknown
	}
	id := h.source.dataID
	id.UID, id.GID = h.binding.Source.UID, h.binding.Source.GID
	return h.owner.sameNamed(h.source.parent, "data", h.file, id)
}

// WithData borrows only this original actor holder while source, quota and FD
// remain valid before and after the callback. The callback never owns the FD.
func (h *QuotaWorkspaceData) WithData(ctx context.Context, use func(*os.File) error) error {
	if h == nil || h.owner == nil || use == nil {
		return ErrUnknown
	}
	q := h.owner
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	if h.closed != nil || h.file == nil {
		return ErrConflict
	}
	if _, err := q.inspect(ctx, h.source); err != nil {
		return err
	}
	if err := h.verifyFD(); err != nil {
		return err
	}
	effectErr := use(h.file)
	_, inspectErr := q.inspect(ctx, h.source)
	return errors.Join(effectErr, inspectErr, h.verifyFD())
}

// CloseAfterReap consumes the same descriptor after the actor owning the
// original namespace and child rereads its kernel release. The caller supplies
// this observation while holding its actor lock; the source lock is independent.
func (h *QuotaWorkspaceData) CloseAfterReap(ctx context.Context, observe func(context.Context, ownership.WorkspaceAttachmentBinding) (ownership.WorkspaceAttachmentCleanupIntent, ownership.WorkspaceMountAbsenceProof, ownership.WorkspacePinAbsenceProof, error)) error {
	if h == nil || h.owner == nil || observe == nil {
		return ErrUnknown
	}
	intent, mount, pin, err := observe(ctx, h.binding)
	if err != nil {
		return err
	}
	binding, err := h.binding.EvidenceDigest()
	if err != nil {
		return err
	}
	source, err := h.binding.Source.EvidenceDigest()
	if err != nil {
		return err
	}
	cleanup, err := intent.EvidenceDigest()
	if err != nil {
		return err
	}
	mountSum, err := mount.EvidenceDigest()
	if err != nil {
		return err
	}
	if intent.Owner != h.binding.Owner || intent.AttemptID != h.binding.AttemptID || intent.BindingSHA256 != binding || mount.CleanupIntentSHA256 != cleanup || pin.CleanupIntentSHA256 != cleanup || pin.Validate() != nil || mount.SourceSHA256 != source || pin.SourceSHA256 != source || pin.MountAbsenceSHA256 != mountSum || mount.ObservationBootID != pin.ObservationBootID || mount.HostMountNamespace != pin.HostMountNamespace || mount.Method == ownership.WorkspaceKernelBootChanged || pin.Method != ownership.WorkspacePinInventoryReadback || pin.PinKey != "workspace-pin-"+binding {
		return ErrConflict
	}
	observed := QuotaWorkspaceReturn{intent, mount, pin}
	q := h.owner
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	if h.source.unknown != nil {
		return ErrUnknown
	}
	if h.closed != nil {
		if *h.closed != observed || h.file != nil {
			return ErrConflict
		}
		return h.source.verifyHolderRecords()
	}
	if _, err = q.inspect(ctx, h.source); err != nil {
		return err
	}
	if err = h.verifyFD(); err != nil {
		return err
	}
	f := h.file
	h.file = nil
	if err = f.Close(); err != nil {
		h.source.unknown = err
		return err
	}
	if err = q.publishControl(h.source, "closed-"+h.key+".json", observed); err != nil {
		h.source.unknown = err
		return err
	}
	h.closed = &observed
	return h.source.verifyHolderRecords()
}

// verifyHolderRecords matches every physical loan and closure to the retained
// instance. Only the original daemon-reserved binding may name each loan.
func (s *unusedQuotaSource) verifyHolderRecords() error {
	for _, h := range s.holders {
		var b ownership.WorkspaceAttachmentBinding
		if err := readRecord(s.history, "holder-"+h.key+".json", &b); err != nil || b != h.binding {
			return errors.Join(ErrUnknown, err)
		}
		if h.closed == nil {
			if err := h.verifyFD(); err != nil {
				return err
			}
			continue
		}
		var closed QuotaWorkspaceReturn
		if err := readRecord(s.history, "closed-"+h.key+".json", &closed); err != nil || closed != *h.closed || h.file != nil {
			return errors.Join(ErrUnknown, err)
		}
	}
	return nil
}

// verifyReleasedLeases joins the daemon's complete same-incarnation lease list
// with these original descriptors and their actual recorded closure proofs.
func (s *unusedQuotaSource) verifyReleasedLeases(leases []state.WorkspaceAttachmentRecord) error {
	released := make(map[string]bool)
	for _, lease := range leases {
		if lease.Validate() != nil || lease.Source != s.publication.Source || lease.State != state.WorkspaceLeaseReleased {
			return ErrConflict
		}
		key, err := lease.BindingDigest()
		if err != nil || released[key] {
			return ErrConflict
		}
		if !lease.EffectsStarted && lease.Kernel == nil {
			continue
		}
		found := false
		for _, h := range s.holders {
			if h.key != key {
				continue
			}
			k := lease.Kernel
			if h.file != nil || h.closed == nil || k == nil || !reflect.DeepEqual(k.CleanupIntent, &h.closed.Intent) || !reflect.DeepEqual(k.MountAbsent, &h.closed.Mount) || !reflect.DeepEqual(k.PinAbsent, &h.closed.Pin) {
				return ErrConflict
			}
			found = true
		}
		if !found {
			return ErrUnknown
		}
		released[key] = true
	}
	if len(released) != len(s.holders) {
		return ErrUnknown
	}
	return s.verifyHolderRecords()
}

// VerifyClosed reobserves the original holder's consumed descriptor, checked
// closure files and original source. A later Workspace may have a different
// project or reopen a new lease; neither can replace this data original.
func (h *QuotaWorkspaceData) VerifyClosed(ctx context.Context, lease state.WorkspaceAttachmentRecord) error {
	if h == nil || h.owner == nil || lease.Validate() != nil || lease.State != state.WorkspaceLeaseReleased || lease.Binding() != h.binding || lease.Kernel == nil {
		return ErrConflict
	}
	closed, err := h.ObserveReturn(ctx, lease.Binding())
	if err != nil {
		return err
	}
	k := lease.Kernel
	if !reflect.DeepEqual(k.CleanupIntent, &closed.Intent) || !reflect.DeepEqual(k.MountAbsent, &closed.Mount) || !reflect.DeepEqual(k.PinAbsent, &closed.Pin) {
		return ErrConflict
	}
	return nil
}

// ObserveReturn reads the registered original's loan, closure and live or
// retired project. An issued or substituted holder cannot certify release.
func (h *QuotaWorkspaceData) ObserveReturn(ctx context.Context, b ownership.WorkspaceAttachmentBinding) (QuotaWorkspaceReturn, error) {
	var zero QuotaWorkspaceReturn
	if h == nil || h.owner == nil || b != h.binding {
		return zero, ErrConflict
	}
	q := h.owner
	q.files.mu.Lock()
	defer q.files.mu.Unlock()
	s := q.sources[b.Source.Owner]
	if s == nil || h.source != s || s.unknown != nil || h.file != nil || h.closed == nil || s.publication.Source != b.Source {
		return zero, ErrUnknown
	}
	found := false
	for _, registered := range s.holders {
		if registered == h {
			found = true
			break
		}
	}
	if !found {
		return zero, ErrUnknown
	}
	if err := s.verifyHolderRecords(); err != nil {
		return zero, err
	}
	var err error
	switch {
	case s.retired.SchemaVersion != 0:
		err = q.inspectRetired(ctx, s)
	case s.release != nil:
		_, _, err = q.inspectReclaim(ctx, s)
	default:
		_, err = q.inspect(ctx, s)
	}
	if err != nil {
		return zero, err
	}
	return *h.closed, nil
}
