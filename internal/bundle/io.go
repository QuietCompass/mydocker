package bundle

import (
	"encoding/json"
	"errors"
)

// IOSchemaVersion binds final immutable I/O intent. Device plans and live seals
// are produced after rootfs preparation and are deliberately absent from bundles.
const IOSchemaVersion uint32 = 7

// bindIO records a validated copied policy after every historical bundle feature
// without discovering devices or claiming that any kernel limit is enforced.
func (bundle *Bundle) bindIO() error {
	if bundle.Limits.IO == nil {
		return nil
	}
	digest, err := bundle.Limits.IO.EvidenceDigest()
	if err != nil {
		return err
	}
	bundle.SchemaVersion = IOSchemaVersion
	bundle.IOPolicySHA256 = digest
	return bundle.validateIO()
}

// ioBase removes only additive I/O intent for previous feature validators. The
// original full bundle remains the sole checksum and publication authority.
func (bundle Bundle) ioBase() Bundle {
	if bundle.SchemaVersion != IOSchemaVersion {
		return bundle
	}
	bundle.SchemaVersion = SchemaVersion
	if bundle.Process.Security != nil {
		bundle.SchemaVersion = RestrictedSchemaVersion
	}
	if bundle.RootfsView != nil {
		bundle.SchemaVersion = RootfsViewSchemaVersion
	}
	if bundle.Workspace != nil {
		bundle.SchemaVersion = WorkspaceSchemaVersion
	}
	if bundle.Limits.OutputSpoolLimitBytes != nil {
		bundle.SchemaVersion = OutputQuotaSchemaVersion
	}
	if bundle.Limits.WallTimeLimitMilliseconds != nil {
		bundle.SchemaVersion = WallTimeSchemaVersion
	}
	bundle.Limits.IO = nil
	bundle.IOPolicySHA256 = ""
	return bundle
}

// validateIO prevents older bundles from acquiring unenforced limits and binds
// the new policy to an explicitly restricted managed image/private view.
func (bundle Bundle) validateIO() error {
	if bundle.SchemaVersion != IOSchemaVersion {
		if bundle.Limits.IO != nil || bundle.IOPolicySHA256 != "" {
			return errors.New("bundle before v7 forbids I/O intent")
		}
		return nil
	}
	if bundle.Limits.IO == nil || bundle.Process.Security == nil || bundle.Process.Security.Profile != "restricted-v1" || bundle.RootfsView == nil || bundle.RootfsView.Profile != "private-devpts-v1" {
		return errors.New("I/O bundle requires restricted managed image/private view")
	}
	digest, err := bundle.Limits.IO.EvidenceDigest()
	if err != nil {
		return err
	}
	if bundle.IOPolicySHA256 != digest {
		return errors.New("bundle I/O policy digest differs")
	}
	return nil
}

// validateIOVocabulary checks raw presence before typed nil can erase an old
// document's forbidden null; current v7 must carry both policy and its digest.
func validateIOVocabulary(raw map[string]json.RawMessage, bundle Bundle) error {
	if bundle.SchemaVersion == IOSchemaVersion {
		return bundle.validateIO()
	}
	if _, exists := raw["io_policy_sha256"]; exists {
		return errors.New("bundle before v7 forbids io_policy_sha256")
	}
	var limits map[string]json.RawMessage
	if err := json.Unmarshal(raw["limits"], &limits); err != nil {
		return err
	}
	if _, exists := limits["io"]; exists {
		return errors.New("bundle before v7 forbids limits.io")
	}
	return nil
}
