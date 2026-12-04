package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
	"mydocker/internal/strictjson"
)

// RootfsConfigurationDigest binds ordered DNS plus an explicit effective view.
// A nil view exactly preserves the historical DNS-only JSON hash, including
// empty-slice normalization; callers must still validate the DNS request itself.
func RootfsConfigurationDigest(dns []string, plan *rootfsview.Plan) (string, error) {
	dns = append([]string(nil), dns...)
	if plan == nil {
		return ownership.EvidenceDigest(struct {
			DNS []string `json:"dns"`
		}{DNS: dns})
	}
	if err := plan.Validate(); err != nil {
		return "", err
	}
	return ownership.EvidenceDigest(struct {
		SchemaVersion uint32          `json:"schema_version"`
		DNS           []string        `json:"dns"`
		RootfsView    rootfsview.Plan `json:"rootfs_view"`
	}{SchemaVersion: RootfsViewRequestVersion, DNS: dns, RootfsView: plan.Clone()})
}

// validateRootfsView preserves historical request semantics and requires an
// explicit new request to bind its full plan, bundle receipt and configuration.
func (request RootfsRequest) validateRootfsView() error {
	if request.SchemaVersion == 0 {
		if request.RootfsView != nil || request.RootfsViewSHA256 != "" || request.BundleEvidenceSHA256 != "" {
			return errors.New("legacy rootfs request must not contain explicit view or bundle evidence")
		}
		return nil
	}
	if request.SchemaVersion == WorkspaceRootfsRequestVersion && request.RootfsView == nil {
		if request.RootfsViewSHA256 != "" {
			return errors.New("workspace request without devpts cannot carry plan digest")
		}
		return nil
	}
	if (request.SchemaVersion != RootfsViewRequestVersion && request.SchemaVersion != WorkspaceRootfsRequestVersion) || request.RootfsView == nil || !validDigest(request.BundleEvidenceSHA256) {
		return errors.New("rootfs view request requires schema v2, a complete plan and bundle receipt evidence")
	}
	digest, err := request.RootfsView.EvidenceDigest()
	if err != nil {
		return err
	}
	if request.RootfsViewSHA256 != digest {
		return errors.New("rootfs view request plan digest differs from its effective plan")
	}
	configuration, err := RootfsConfigurationDigestWithWorkspace(request.DNS, request.RootfsView, request.Workspace)
	if err != nil {
		return err
	}
	if request.ConfigurationSHA256 != configuration {
		return errors.New("rootfs configuration digest differs from DNS and the explicit view")
	}
	return nil
}

// UnmarshalJSON enforces version-specific request vocabulary at every nested
// control/launch decode, before omitted zero-valued plan fields can be defaulted.
func (request *RootfsRequest) UnmarshalJSON(payload []byte) error {
	if request == nil || len(payload) > MaxControlBytes {
		return errors.New("invalid rootfs request JSON destination or size")
	}
	type wireRootfsRequest RootfsRequest
	var decoded wireRootfsRequest
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(payload, &fields); err != nil || fields == nil {
		return errors.New("rootfs request must be one JSON object")
	}
	value := RootfsRequest(decoded)
	if value.SchemaVersion != IORootfsRequestVersion {
		if _, exists := fields["io_policy_sha256"]; exists {
			return errors.New("rootfs before v4 forbids I/O policy including null")
		}
	}
	if value.SchemaVersion != WorkspaceRootfsRequestVersion && value.SchemaVersion != IORootfsRequestVersion {
		for _, field := range []string{"workspace", "workspace_binding_sha256"} {
			if _, exists := fields[field]; exists {
				return fmt.Errorf("rootfs request before v3 forbids %s", field)
			}
		}
	}
	if value.SchemaVersion == 0 {
		for _, field := range []string{"schema_version", "rootfs_view", "rootfs_view_sha256", "bundle_evidence_sha256"} {
			if _, exists := fields[field]; exists {
				return fmt.Errorf("historical rootfs request must not contain %s", field)
			}
		}
	} else if value.RootfsView != nil {
		if err := rootfsview.ValidatePlanJSON(fields["rootfs_view"], *value.RootfsView); err != nil {
			return err
		}
	} else {
		for _, field := range []string{"rootfs_view", "rootfs_view_sha256"} {
			if _, exists := fields[field]; exists {
				return fmt.Errorf("absent rootfs view must omit %s", field)
			}
		}
	}
	if err := value.Validate(); err != nil {
		return err
	}
	*request = value.Clone()
	return nil
}

// effectDigest keeps historical ACK checksums unchanged and binds every new
// actual mount fact to the versioned request and completion time.
func (preparation RootfsPreparation) effectDigest() (string, error) {
	if preparation.SchemaVersion == IORootfsRequestVersion {
		return preparation.ioEffectDigest()
	}
	if preparation.IODNS != nil {
		return "", errors.New("rootfs before v4 forbids I/O DNS evidence")
	}
	if preparation.SchemaVersion == WorkspaceRootfsRequestVersion {
		return preparation.workspaceEffectDigest()
	}
	if preparation.Workspace != nil {
		return "", errors.New("rootfs ACK before v3 cannot contain Workspace evidence")
	}
	if preparation.SchemaVersion == 0 {
		if preparation.RootfsView != nil {
			return "", errors.New("historical rootfs ACK must not contain view evidence")
		}
		return rootfsPreparationEvidence(preparation.RequestSHA256, preparation.PreparedAt)
	}
	if preparation.SchemaVersion != RootfsViewRequestVersion || preparation.RootfsView == nil {
		return "", errors.New("rootfs view ACK requires schema v2 and complete mount evidence")
	}
	if _, err := preparation.RootfsView.EvidenceDigest(); err != nil {
		return "", err
	}
	return ownership.EvidenceDigest(struct {
		SchemaVersion uint32                       `json:"schema_version"`
		RequestSHA256 string                       `json:"request_sha256"`
		PreparedAt    time.Time                    `json:"prepared_at"`
		RootfsView    isolation.RootfsViewEvidence `json:"rootfs_view"`
	}{preparation.SchemaVersion, preparation.RequestSHA256, preparation.PreparedAt, preparation.RootfsView.Clone()})
}

// newRootfsViewPreparation creates a successful ACK only after the explicit
// request and descriptor-derived inventory agree on plan and namespace identity.
func newRootfsViewPreparation(request RootfsRequest, evidence isolation.RootfsViewEvidence, preparedAt time.Time) (RootfsPreparation, error) {
	if err := request.Validate(); err != nil {
		return RootfsPreparation{}, err
	}
	if request.SchemaVersion != RootfsViewRequestVersion || request.RootfsView == nil {
		return RootfsPreparation{}, errors.New("actual view ACK requires an explicit v2 request")
	}
	if err := evidence.ValidateFor(*request.RootfsView, request.MountNamespaceInode); err != nil {
		return RootfsPreparation{}, err
	}
	requestDigest, err := ownership.EvidenceDigest(request.Clone())
	if err != nil {
		return RootfsPreparation{}, err
	}
	view := evidence.Clone()
	preparation := RootfsPreparation{SchemaVersion: RootfsViewRequestVersion, RequestSHA256: requestDigest,
		PreparedAt: preparedAt.Round(0).UTC(), RootfsView: &view}
	preparation.EvidenceSHA256, err = preparation.effectDigest()
	if err != nil {
		return RootfsPreparation{}, err
	}
	return preparation, preparation.ValidateFor(request)
}

// UnmarshalJSON refuses new proof vocabulary in historical ACKs and requires
// all explicit inventory fields even when their expected numeric value is zero.
func (preparation *RootfsPreparation) UnmarshalJSON(payload []byte) error {
	if preparation == nil || len(payload) > MaxControlBytes {
		return errors.New("invalid rootfs ACK JSON destination or size")
	}
	type wireRootfsPreparation RootfsPreparation
	var decoded wireRootfsPreparation
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(payload, &fields); err != nil || fields == nil {
		return errors.New("rootfs ACK must be one JSON object")
	}
	value := RootfsPreparation(decoded)
	if value.SchemaVersion != IORootfsRequestVersion {
		if _, exists := fields["io_dns"]; exists {
			return errors.New("rootfs before v4 forbids I/O DNS including null")
		}
	}
	if value.SchemaVersion != WorkspaceRootfsRequestVersion && value.SchemaVersion != IORootfsRequestVersion {
		if _, exists := fields["workspace"]; exists {
			return errors.New("rootfs ACK before v3 forbids workspace including null")
		}
	} else if value.SchemaVersion == WorkspaceRootfsRequestVersion || value.Workspace != nil {
		if value.Workspace == nil {
			return errors.New("workspace ACK omits actual root inventory")
		}
		if err := isolation.ValidateWorkspaceRootfsEvidenceJSON(fields["workspace"], *value.Workspace); err != nil {
			return err
		}
	}
	if value.SchemaVersion == 0 {
		for _, field := range []string{"schema_version", "rootfs_view"} {
			if _, exists := fields[field]; exists {
				return fmt.Errorf("historical rootfs ACK must not contain %s", field)
			}
		}
	} else if value.RootfsView != nil {
		if err := isolation.ValidateRootfsViewEvidenceJSON(fields["rootfs_view"], *value.RootfsView); err != nil {
			return err
		}
	} else if _, exists := fields["rootfs_view"]; exists {
		return errors.New("absent rootfs ACK view must be omitted")
	}
	if err := value.Validate(); err != nil {
		return err
	}
	*preparation = value.Clone()
	return nil
}
