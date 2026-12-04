package shim

import (
	"errors"
	"time"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
)

// WorkspaceRootfsRequestVersion binds an immutable lease and independently
// observed post-pivot root without changing historical or private-devpts bytes.
const WorkspaceRootfsRequestVersion uint32 = 3

// WorkspaceRootfsPreparer is an explicit effect-producing extension; legacy
// preparers cannot silently accept Workspace or discard optional devpts evidence.
type WorkspaceRootfsPreparer interface {
	PrepareWorkspaceRootfs(RootfsRequest) (isolation.WorkspaceRootfsEvidence, *isolation.RootfsViewEvidence, error)
}

// RootfsConfigurationDigestWithWorkspace binds DNS, optional devpts and the one
// immutable lease projection. Nil delegates the exact historical digest function.
func RootfsConfigurationDigestWithWorkspace(dns []string, plan *rootfsview.Plan, binding *ownership.WorkspaceAttachmentBinding) (string, error) {
	if binding == nil {
		return RootfsConfigurationDigest(dns, plan)
	}
	if err := binding.Validate(); err != nil {
		return "", err
	}
	if plan != nil {
		if err := plan.Validate(); err != nil {
			return "", err
		}
	}
	return ownership.EvidenceDigest(struct {
		SchemaVersion uint32                               `json:"schema_version"`
		DNS           []string                             `json:"dns"`
		RootfsView    *rootfsview.Plan                     `json:"rootfs_view,omitempty"`
		Workspace     ownership.WorkspaceAttachmentBinding `json:"workspace"`
	}{WorkspaceRootfsRequestVersion, append([]string(nil), dns...), plan, *binding.Clone()})
}

// validateWorkspace requires complete immutable authority before the one-shot
// PID1 action; namespace and bundle receipts remain independently bound inputs.
func (request RootfsRequest) validateWorkspace() error {
	if request.SchemaVersion != WorkspaceRootfsRequestVersion {
		if request.Workspace != nil || request.WorkspaceBindingSHA256 != "" {
			return errors.New("rootfs request before v3 cannot contain Workspace")
		}
		return nil
	}
	if request.Workspace == nil || !validDigest(request.BundleEvidenceSHA256) {
		return errors.New("workspace rootfs request requires immutable lease and bundle evidence")
	}
	digest, err := request.Workspace.EvidenceDigest()
	if err != nil {
		return err
	}
	if request.WorkspaceBindingSHA256 != digest {
		return errors.New("workspace rootfs request binding digest differs")
	}
	configuration, err := RootfsConfigurationDigestWithWorkspace(request.DNS, request.RootfsView, request.Workspace)
	if err != nil {
		return err
	}
	if configuration != request.ConfigurationSHA256 {
		return errors.New("workspace rootfs configuration differs from complete immutable input")
	}
	return nil
}

// workspaceEffectDigest binds every actual root/target fact and optional devpts
// inventory to the same command; missing Workspace observations never become ACKs.
func (preparation RootfsPreparation) workspaceEffectDigest() (string, error) {
	if preparation.Workspace == nil {
		return "", errors.New("workspace rootfs ACK omits actual inventory")
	}
	if _, err := preparation.Workspace.EvidenceDigest(); err != nil {
		return "", err
	}
	if preparation.RootfsView != nil {
		if _, err := preparation.RootfsView.EvidenceDigest(); err != nil {
			return "", err
		}
	}
	return ownership.EvidenceDigest(struct {
		SchemaVersion uint32                            `json:"schema_version"`
		RequestSHA256 string                            `json:"request_sha256"`
		PreparedAt    time.Time                         `json:"prepared_at"`
		RootfsView    *isolation.RootfsViewEvidence     `json:"rootfs_view,omitempty"`
		Workspace     isolation.WorkspaceRootfsEvidence `json:"workspace"`
	}{preparation.SchemaVersion, preparation.RequestSHA256, preparation.PreparedAt, preparation.RootfsView, preparation.Workspace.Clone()})
}

// newWorkspaceRootfsPreparation publishes only a complete successful finalizer
// result; replay retains this exact evidence rather than querying another root.
func newWorkspaceRootfsPreparation(request RootfsRequest, actual isolation.WorkspaceRootfsEvidence, view *isolation.RootfsViewEvidence, preparedAt time.Time) (RootfsPreparation, error) {
	if err := request.Validate(); err != nil {
		return RootfsPreparation{}, err
	}
	if request.SchemaVersion != WorkspaceRootfsRequestVersion {
		return RootfsPreparation{}, errors.New("workspace ACK requires v3 request")
	}
	requestDigest, err := ownership.EvidenceDigest(request.Clone())
	if err != nil {
		return RootfsPreparation{}, err
	}
	e := actual.Clone()
	preparation := RootfsPreparation{SchemaVersion: WorkspaceRootfsRequestVersion, RequestSHA256: requestDigest, PreparedAt: preparedAt.Round(0).UTC(), Workspace: &e, RootfsView: view}.Clone()
	preparation.EvidenceSHA256, err = preparation.effectDigest()
	if err != nil {
		return RootfsPreparation{}, err
	}
	return preparation, preparation.ValidateFor(request)
}
