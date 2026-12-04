//go:build linux

package workspace

import (
	"context"
	"errors"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
	"mydocker/internal/state"
)

// QuotaSourceFence is captured inside the daemon's existing read transaction.
// Its original operation and authoritative Sandbox scope accompany each effect.
type QuotaSourceFence struct {
	Workspace   state.WorkspaceRecord             `json:"workspace"`
	Sandbox     state.SandboxRecord               `json:"sandbox"`
	Operation   state.OperationRecord             `json:"operation"`
	Attachments []state.WorkspaceAttachmentRecord `json:"attachments"`
}

// QuotaSourceBackend is the stable source owner reached by the daemon under
// the same state fence used for ordinary Workspace operations and recovery.
type QuotaSourceBackend interface {
	PrepareQuotaSource(context.Context, QuotaSourceFence) (ownership.WorkspaceSourceAuthority, error)
	RemoveQuotaSource(context.Context, QuotaSourceFence, ownership.WorkspaceDeleteAuthority) (ownership.WorkspaceSourceAbsenceProof, error)
	DiscoverQuotaSource(context.Context, SourceDiscoveryRequest) (SourceDiscovery, error)
	QuotaSourceInventory(context.Context) (SourceInventory, error)
}

// quotaSourceFence reads the original record and every same-incarnation
// attachment in one state View; an old same-ID source does not own a new lease.
func quotaSourceFence(r state.Reader, current state.WorkspaceRecord, op state.OperationRecord) (QuotaSourceFence, error) {
	sandbox, err := r.GetSandbox(current.Workspace.Spec.SandboxID)
	if err != nil {
		return QuotaSourceFence{}, err
	}
	f := QuotaSourceFence{Workspace: current.Clone(), Sandbox: sandbox.Clone(), Operation: op.Clone()}
	all, err := r.ListWorkspaceAttachments()
	if err != nil {
		return QuotaSourceFence{}, err
	}
	for _, v := range all {
		if v.Source.Owner == current.Owner {
			f.Attachments = append(f.Attachments, v.Clone())
		}
	}
	return f, nil
}

// NewServiceWithQuotaSources combines the original legacy discovery root and
// a separate concrete quota backend. Both complete inventories remain fenced.
func NewServiceWithQuotaSources(store state.Store, legacy SourceStore, quota QuotaSourceBackend) (*Service, error) {
	if quota == nil {
		return nil, ErrUnknown
	}
	s, err := NewService(store, legacy)
	if err != nil {
		return nil, err
	}
	s.quota = quota
	return s, nil
}

// discoverOne dispatches a persisted source according to its original policy.
func (s *Service) discoverOne(ctx context.Context, r SourceDiscoveryRequest) (SourceDiscovery, error) {
	if r.Request.Storage == nil {
		return s.sources.Discover(ctx, r)
	}
	if s.quota == nil {
		return SourceDiscovery{}, ErrUnknown
	}
	return s.quota.DiscoverQuotaSource(ctx, r)
}

// completeSourceInventory binds both original physical roots and all entries
// in order, preventing an actor-only orphan from escaping the global barrier.
func (s *Service) completeSourceInventory(ctx context.Context) (SourceInventory, error) {
	legacy, err := s.sources.DiscoverInventory(ctx)
	if err != nil || s.quota == nil {
		return legacy, err
	}
	quota, err := s.quota.QuotaSourceInventory(ctx)
	if err != nil {
		return SourceInventory{}, err
	}
	for _, v := range []SourceInventory{legacy, quota} {
		if err = domain.ValidateSHA256Digest("Workspace source inventory", "sha256:"+v.EvidenceSHA256); err != nil {
			return SourceInventory{}, errors.Join(ErrUnknown, err)
		}
	}
	for _, e := range legacy.Entries {
		if e.Request.Storage != nil {
			return SourceInventory{}, ErrConflict
		}
	}
	for _, e := range quota.Entries {
		if e.Request.Storage == nil {
			return SourceInventory{}, ErrConflict
		}
	}
	digest, err := recordChecksum([2]string{legacy.EvidenceSHA256, quota.EvidenceSHA256})
	if err != nil {
		return SourceInventory{}, err
	}
	combined := legacy.Clone()
	combined.Entries = append(combined.Entries, quota.Clone().Entries...)
	combined.EvidenceSHA256 = digest
	return combined, nil
}
