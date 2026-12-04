//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
	"mydocker/internal/workspace"
)

// workspaceActorReply correlates authenticated per-call results with the exact
// typed request bytes, preserving all filesystem identities at full precision.
type workspaceActorReply[T any] struct {
	Nonce         string `json:"nonce"`
	RequestSHA256 string `json:"request_sha256"`
	Result        T      `json:"result"`
}

type workspaceActorRemoval struct {
	Fence     workspace.QuotaSourceFence         `json:"fence"`
	Authority ownership.WorkspaceDeleteAuthority `json:"authority"`
}

// workspaceActorCall checks the exact request binding, nonce, action,
// incarnation and canonical response for every source or lease action.
func workspaceActorCall[T any](ctx context.Context, c *StorageActorClient, action string, request any) (T, error) {
	var zero T
	raw, err := json.Marshal(request)
	if err != nil {
		return zero, err
	}
	digest := sha256.Sum256(raw)
	frame, nonce, err := c.callActorFrame(ctx, action, request)
	if err != nil {
		return zero, err
	}
	var reply workspaceActorReply[T]
	if err = strictjson.Decode(frame.Payload, &reply); err != nil {
		return zero, err
	}
	canonical, err := json.Marshal(reply)
	if err != nil || !bytes.Equal(canonical, frame.Payload) || !validDigest(nonce) || nonce != reply.Nonce || frame.SchemaVersion != 1 || frame.Sequence != 0 || frame.Binding != c.origin.Incarnation || frame.Action != action+"-result" || reply.RequestSHA256 != hex.EncodeToString(digest[:]) {
		return zero, errors.New("Workspace actor response differs from original request or actor")
	}
	return reply.Result, nil
}

// workspaceActorResult decodes one canonical request before observing or
// mutating storage on the original actor. Errors return no partial authority.
func workspaceActorResult[R, T any](ctx context.Context, raw json.RawMessage, nonce string, effect func(context.Context, R) (T, error)) (any, error) {
	var request R
	if err := strictjson.Decode(raw, &request); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(request)
	if err != nil || !bytes.Equal(canonical, raw) || !validDigest(nonce) {
		return nil, errors.New("Workspace actor request is not canonical")
	}
	digest := sha256.Sum256(raw)
	reply, err := effect(ctx, request)
	if err != nil {
		return nil, err
	}
	return workspaceActorReply[T]{Nonce: nonce, RequestSHA256: hex.EncodeToString(digest[:]), Result: reply}, nil
}

// workspaceSourceResponse routes only the fixed source vocabulary to this
// actor's real filesystem owner. No daemon path is used to select an object.
func (s *storageActorServer) workspaceSourceResponse(action string, raw json.RawMessage, nonce string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unknown != nil {
		return nil, s.unknown
	}
	if action == "workspace-source-configured" {
		return workspaceActorResult(s.ctx, raw, nonce, func(context.Context, struct{}) (bool, error) { return s.workspaceSources != nil, nil })
	}
	q := s.workspaceSources
	if q == nil {
		return nil, errors.New("actor has no configured Workspace source")
	}
	switch action {
	case "workspace-source-prepare":
		return workspaceActorResult(s.ctx, raw, nonce, q.PrepareQuotaSource)
	case "workspace-source-remove":
		return workspaceActorResult(s.ctx, raw, nonce, func(ctx context.Context, r workspaceActorRemoval) (ownership.WorkspaceSourceAbsenceProof, error) {
			return q.RemoveQuotaSource(ctx, r.Fence, r.Authority)
		})
	case "workspace-source-observe":
		return workspaceActorResult(s.ctx, raw, nonce, q.DiscoverQuotaSource)
	case "workspace-source-inventory":
		return workspaceActorResult(s.ctx, raw, nonce, func(ctx context.Context, _ struct{}) (workspace.SourceInventory, error) {
			return q.QuotaSourceInventory(ctx)
		})
	default:
		return nil, errors.New("unsupported Workspace source action")
	}
}

// WorkspaceSourceConfigured reports the original authenticated actor's
// installed quota backend before admission of a new public Workspace request.
func (c *StorageActorClient) WorkspaceSourceConfigured(ctx context.Context) (bool, error) {
	return workspaceActorCall[bool](ctx, c, "workspace-source-configured", struct{}{})
}

// PrepareQuotaSource requires a v2 source bound to the actual Workspace owner.
func (c *StorageActorClient) PrepareQuotaSource(ctx context.Context, f workspace.QuotaSourceFence) (ownership.WorkspaceSourceAuthority, error) {
	r, err := workspaceActorCall[ownership.WorkspaceSourceAuthority](ctx, c, "workspace-source-prepare", f)
	if err != nil {
		return ownership.WorkspaceSourceAuthority{}, err
	}
	if r.Validate() != nil || r.SchemaVersion != 2 || r.Owner != f.Workspace.Owner || r.WorkspaceID != f.Workspace.Workspace.ID || r.UID != f.Workspace.Workspace.Spec.UID || r.GID != f.Workspace.Workspace.Spec.GID {
		return ownership.WorkspaceSourceAuthority{}, errors.New("actor changed original Workspace quota source")
	}
	return r, nil
}

// RemoveQuotaSource accepts only the proof for the precise durable cleanup
// revision named by the daemon's still-held state snapshot.
func (c *StorageActorClient) RemoveQuotaSource(ctx context.Context, f workspace.QuotaSourceFence, a ownership.WorkspaceDeleteAuthority) (ownership.WorkspaceSourceAbsenceProof, error) {
	p, err := workspaceActorCall[ownership.WorkspaceSourceAbsenceProof](ctx, c, "workspace-source-remove", workspaceActorRemoval{f, a})
	if err != nil {
		return ownership.WorkspaceSourceAbsenceProof{}, err
	}
	if p.Validate() != nil || p.Authority != a {
		return ownership.WorkspaceSourceAbsenceProof{}, errors.New("actor returned another Workspace removal")
	}
	return p, nil
}

// DiscoverQuotaSource asks the live original actor to observe one fixed source.
func (c *StorageActorClient) DiscoverQuotaSource(ctx context.Context, r workspace.SourceDiscoveryRequest) (workspace.SourceDiscovery, error) {
	return workspaceActorCall[workspace.SourceDiscovery](ctx, c, "workspace-source-observe", r)
}

// QuotaSourceInventory preserves the complete actor-owned source inventory for
// comparison with the independently held legacy source root and state snapshot.
func (c *StorageActorClient) QuotaSourceInventory(ctx context.Context) (workspace.SourceInventory, error) {
	return workspaceActorCall[workspace.SourceInventory](ctx, c, "workspace-source-inventory", struct{}{})
}
