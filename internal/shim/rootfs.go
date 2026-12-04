package shim

import (
	"errors"
	"fmt"
	"net"
	"time"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
)

// RootfsViewRequestVersion identifies explicit private-view commands and ACKs;
// historical commands retain their absent (zero) schema field and exact bytes.
const RootfsViewRequestVersion uint32 = 2

// RootfsRequest is the one-shot trusted daemon-to-PID1 preparation command;
// it contains a catalog-resolved source and the exact PID/mount namespace inodes
// already checkpointed for this wrapper.
type RootfsRequest struct {
	IOPolicySHA256         string                                `json:"io_policy_sha256,omitempty"`
	SchemaVersion          uint32                                `json:"schema_version,omitempty"`
	SourceID               string                                `json:"source_id"`
	Source                 isolation.RootfsConfig                `json:"source"`
	DNS                    []string                              `json:"dns,omitempty"`
	PIDNamespaceInode      uint64                                `json:"pid_namespace_inode"`
	MountNamespaceInode    uint64                                `json:"mount_namespace_inode"`
	ConfigurationSHA256    string                                `json:"configuration_sha256"`
	RootfsView             *rootfsview.Plan                      `json:"rootfs_view,omitempty"`
	RootfsViewSHA256       string                                `json:"rootfs_view_sha256,omitempty"`
	Workspace              *ownership.WorkspaceAttachmentBinding `json:"workspace,omitempty"`
	WorkspaceBindingSHA256 string                                `json:"workspace_binding_sha256,omitempty"`
	BundleEvidenceSHA256   string                                `json:"bundle_evidence_sha256,omitempty"`
}

// Clone copies ordered DNS and the optional fixed view so replay comparison
// cannot alias caller memory or mutate retained launch intent.
func (request RootfsRequest) Clone() RootfsRequest {
	clone := request
	clone.Workspace = request.Workspace.Clone()
	clone.DNS = append([]string(nil), request.DNS...)
	if request.RootfsView != nil {
		view := request.RootfsView.Clone()
		clone.RootfsView = &view
	}
	return clone
}

// Validate rejects path-shaped source identities, malformed DNS, missing
// namespace receipts, or a non-canonical configuration fingerprint.
func (request RootfsRequest) Validate() error {
	if request.SchemaVersion == IORootfsRequestVersion {
		if !validDigest(request.IOPolicySHA256) || request.RootfsView == nil {
			return errors.New("I/O rootfs requires complete policy and fixed view")
		}
		return request.ioBase().Validate()
	}
	if request.IOPolicySHA256 != "" {
		return errors.New("rootfs before v4 forbids I/O vocabulary")
	}
	if err := validateOpaque("rootfs source ID", request.SourceID, 256); err != nil {
		return err
	}
	if err := request.Source.Validate(); err != nil {
		return err
	}
	if request.PIDNamespaceInode == 0 || request.MountNamespaceInode == 0 {
		return errors.New("rootfs request requires PID and mount namespace inodes")
	}
	if len(request.DNS) > 3 {
		return errors.New("rootfs request supports at most three DNS servers")
	}
	for index, server := range request.DNS {
		if net.ParseIP(server) == nil {
			return fmt.Errorf("rootfs DNS server %d must be an IP literal", index)
		}
	}
	if !validDigest(request.ConfigurationSHA256) {
		return errors.New("rootfs request requires a canonical configuration digest")
	}
	if err := request.validateWorkspace(); err != nil {
		return err
	}
	return request.validateRootfsView()
}

// RootfsPreparation is the immutable ACK retained by PID1 and replayed after
// daemon reconnect without repeating mount or pivot side effects.
type RootfsPreparation struct {
	IODNS          *ownership.IODNSOrigin             `json:"io_dns,omitempty"`
	SchemaVersion  uint32                             `json:"schema_version,omitempty"`
	RequestSHA256  string                             `json:"request_sha256"`
	EvidenceSHA256 string                             `json:"evidence_sha256"`
	PreparedAt     time.Time                          `json:"prepared_at"`
	Workspace      *isolation.WorkspaceRootfsEvidence `json:"workspace,omitempty"`
	RootfsView     *isolation.RootfsViewEvidence      `json:"rootfs_view,omitempty"`
}

// Clone prevents a returned ACK or observation from mutating the retained
// actual-view inventory and its canonical mount option slices.
func (preparation RootfsPreparation) Clone() RootfsPreparation {
	if preparation.IODNS != nil {
		value := *preparation.IODNS
		preparation.IODNS = &value
	}
	if preparation.Workspace != nil {
		actual := preparation.Workspace.Clone()
		preparation.Workspace = &actual
	}
	if preparation.RootfsView != nil {
		view := preparation.RootfsView.Clone()
		preparation.RootfsView = &view
	}
	return preparation
}

// Validate checks that a preparation ACK contains canonical request/effect
// evidence and a wrapper-stamped completion time.
func (preparation RootfsPreparation) Validate() error {
	if !validDigest(preparation.RequestSHA256) || !validDigest(preparation.EvidenceSHA256) || preparation.PreparedAt.IsZero() {
		return errors.New("rootfs preparation requires request/effect digests and completion time")
	}
	expected, err := preparation.effectDigest()
	if err != nil {
		return err
	}
	if preparation.EvidenceSHA256 != expected {
		return errors.New("rootfs preparation evidence does not match its request and completion time")
	}
	return nil
}

// ValidateFor binds an ACK to the exact command sent by the daemon, rejecting
// a well-formed preparation replayed from another source, DNS, or namespace set.
func (preparation RootfsPreparation) ValidateFor(request RootfsRequest) error {
	if err := preparation.Validate(); err != nil {
		return err
	}
	if err := request.Validate(); err != nil {
		return err
	}
	expected, err := ownership.EvidenceDigest(request.Clone())
	if err != nil {
		return err
	}
	if preparation.RequestSHA256 != expected {
		return errors.New("rootfs preparation ACK belongs to another request")
	}
	if preparation.SchemaVersion != request.SchemaVersion {
		return errors.New("rootfs ACK schema differs from its request")
	}
	if request.Workspace != nil {
		if preparation.Workspace == nil {
			return errors.New("workspace ACK omits actual root evidence")
		}
		if err := preparation.Workspace.ValidateFor(request.WorkspaceBindingSHA256, request.MountNamespaceInode); err != nil {
			return err
		}
	}
	if (request.RootfsView == nil) != (preparation.RootfsView == nil) {
		return errors.New("rootfs ACK view presence differs from request")
	}
	if request.RootfsView != nil {
		if preparation.RootfsView == nil {
			return errors.New("rootfs view ACK omitted actual mount evidence")
		}
		return preparation.RootfsView.ValidateFor(*request.RootfsView, request.MountNamespaceInode)
	}
	return nil
}

// RootfsPreparer performs the privileged one-shot mount sequence inside the
// already-created PID1 wrapper; a returned error permanently seals that wrapper.
type RootfsPreparer interface {
	PrepareRootfs(RootfsRequest) error
}

// RootfsViewPreparer is the explicit optional effect-producing interface for
// new view requests; legacy preparers must never silently consume these inputs.
type RootfsViewPreparer interface {
	PrepareRootfsView(RootfsRequest) (isolation.RootfsViewEvidence, error)
}

// newRootfsPreparation binds a legacy completion to its exact immutable
// command, preserving historical ACK bytes while refusing explicit view input.
func newRootfsPreparation(request RootfsRequest, preparedAt time.Time) (RootfsPreparation, error) {
	if request.SchemaVersion != 0 || request.Workspace != nil || request.WorkspaceBindingSHA256 != "" || request.RootfsView != nil || request.RootfsViewSHA256 != "" || request.BundleEvidenceSHA256 != "" {
		return RootfsPreparation{}, errors.New("legacy rootfs ACK cannot attest to an explicit view")
	}
	requestDigest, err := ownership.EvidenceDigest(request.Clone())
	if err != nil {
		return RootfsPreparation{}, err
	}
	preparation := RootfsPreparation{RequestSHA256: requestDigest, PreparedAt: preparedAt.Round(0).UTC()}
	preparation.EvidenceSHA256, err = rootfsPreparationEvidence(preparation.RequestSHA256, preparation.PreparedAt)
	if err != nil {
		return RootfsPreparation{}, err
	}
	return preparation, preparation.ValidateFor(request)
}

// rootfsPreparationEvidence recomputes the canonical effect ACK without
// recursively including its own digest.
func rootfsPreparationEvidence(requestSHA256 string, preparedAt time.Time) (string, error) {
	return ownership.EvidenceDigest(struct {
		RequestSHA256 string    `json:"request_sha256"`
		PreparedAt    time.Time `json:"prepared_at"`
	}{requestSHA256, preparedAt})
}
