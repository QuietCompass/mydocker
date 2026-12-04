package shim

import (
	"errors"
	"time"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
)

// IORootfsRequestVersion binds actual DNS source identity to an explicit
// immutable I/O policy while retaining old view and Workspace contracts.
const IORootfsRequestVersion uint32 = 4

// IORootfsPreparer must enable source capture before any effect and expose the
// retained original only after successful pivot and source cleanup.
type IORootfsPreparer interface {
	RequireIOEvidence() error
	IOSourceEvidence() (ownership.IODNSOrigin, error)
}

// BindRootfsIO adds the final-profile policy to a previously validated command;
// nil intent preserves every historical command byte and digest.
func BindRootfsIO(request RootfsRequest, policySHA256 string) (RootfsRequest, error) {
	if err := request.Validate(); err != nil {
		return RootfsRequest{}, err
	}
	if policySHA256 == "" {
		return request, nil
	}
	if request.SchemaVersion == IORootfsRequestVersion || request.RootfsView == nil || !validDigest(policySHA256) {
		return RootfsRequest{}, errors.New("I/O rootfs requires a new fixed-view command")
	}
	request.SchemaVersion, request.IOPolicySHA256 = IORootfsRequestVersion, policySHA256
	return request, request.Validate()
}

// ioBase projects only the additive I/O request away for existing view and
// Workspace effect code; callers hash the original unprojected command.
func (request RootfsRequest) ioBase() RootfsRequest {
	if request.SchemaVersion != IORootfsRequestVersion {
		return request
	}
	request.SchemaVersion = RootfsViewRequestVersion
	if request.Workspace != nil {
		request.SchemaVersion = WorkspaceRootfsRequestVersion
	}
	request.IOPolicySHA256 = ""
	return request
}

// ioEffectDigest hashes actual DNS and existing mount facts together; no
// historical ACK can obtain a new version by supplying only a checksum.
func (preparation RootfsPreparation) ioEffectDigest() (string, error) {
	if preparation.SchemaVersion != IORootfsRequestVersion || preparation.IODNS == nil || preparation.RootfsView == nil {
		return "", errors.New("I/O rootfs ACK lacks actual DNS or fixed-view evidence")
	}
	if err := preparation.IODNS.Validate(); err != nil {
		return "", err
	}
	if _, err := preparation.RootfsView.EvidenceDigest(); err != nil {
		return "", err
	}
	if preparation.Workspace != nil {
		if _, err := preparation.Workspace.EvidenceDigest(); err != nil {
			return "", err
		}
	}
	return ownership.EvidenceDigest(struct {
		SchemaVersion uint32                             `json:"schema_version"`
		RequestSHA256 string                             `json:"request_sha256"`
		PreparedAt    time.Time                          `json:"prepared_at"`
		RootfsView    *isolation.RootfsViewEvidence      `json:"rootfs_view"`
		Workspace     *isolation.WorkspaceRootfsEvidence `json:"workspace,omitempty"`
		IODNS         ownership.IODNSOrigin              `json:"io_dns"`
	}{preparation.SchemaVersion, preparation.RequestSHA256, preparation.PreparedAt, preparation.RootfsView, preparation.Workspace, *preparation.IODNS})
}

// bindIORootfsPreparation upgrades only a successful new-profile preparation,
// retaining the original command digest and source proof for daemon reconnect.
func bindIORootfsPreparation(request RootfsRequest, preparation RootfsPreparation, origin ownership.IODNSOrigin) (RootfsPreparation, error) {
	if request.SchemaVersion != IORootfsRequestVersion {
		return RootfsPreparation{}, errors.New("I/O ACK requires explicit I/O request")
	}
	if err := preparation.ValidateFor(request.ioBase()); err != nil {
		return RootfsPreparation{}, err
	}
	digest, err := ownership.EvidenceDigest(request.Clone())
	if err != nil {
		return RootfsPreparation{}, err
	}
	preparation.SchemaVersion, preparation.RequestSHA256, preparation.IODNS = IORootfsRequestVersion, digest, &origin
	preparation.EvidenceSHA256, err = preparation.effectDigest()
	if err != nil {
		return RootfsPreparation{}, err
	}
	return preparation, preparation.ValidateFor(request)
}
