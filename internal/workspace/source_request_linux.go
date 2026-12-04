//go:build linux

package workspace

import (
	"bytes"
	"encoding/json"
	"errors"
	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/strictjson"
	"reflect"
)

// sourceCreateFingerprint uses precisely the historical Workspace create
// semantics, excluding both the original operation ID and any later cleanup ID.
func sourceCreateFingerprint(id domain.WorkspaceID, spec domain.WorkspaceSpec) (operation.RequestFingerprint, error) {
	return operation.CanonicalRequestFingerprint(struct {
		WorkspaceID domain.WorkspaceID   `json:"workspace_id"`
		Spec        domain.WorkspaceSpec `json:"spec"`
	}{id, spec})
}

// UnmarshalJSON strictly reads source intent and any complete quota policy, then
// restores their canonical fingerprint for value comparison. This compatibility
// projection is not an independently persisted fingerprint or a disk migration.
func (request *Request) UnmarshalJSON(payload []byte) error {
	type wire Request
	var decoded wire
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	if raw, present := fields["storage"]; present {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || decoded.Storage == nil {
			return errors.New("source storage must be complete and non-null")
		}
		if err := storagepolicy.ValidatePolicyJSON(raw, *decoded.Storage); err != nil {
			return err
		}
	}
	fingerprint, err := sourceCreateFingerprint(decoded.WorkspaceID, decoded.Spec)
	if err != nil {
		return err
	}
	decoded.Fingerprint = fingerprint
	value := Request(decoded)
	if err := value.Validate(); err != nil {
		return err
	}
	*request = value
	return nil
}

// attachmentSourceRequest projects the original Workspace semantics already
// retained by a validated lease. Its Fingerprint belongs to the Workspace, never
// the Container create fingerprint carried by the attachment binding itself.
func attachmentSourceRequest(binding ownership.WorkspaceAttachmentBinding) (Request, error) {
	if err := binding.Validate(); err != nil {
		return Request{}, err
	}
	request := Request{WorkspaceID: binding.WorkspaceID, Spec: domain.WorkspaceSpec{
		SandboxID: binding.SandboxID, UID: binding.Source.UID, GID: binding.Source.GID,
	}, Owner: binding.Source.Owner}
	fingerprint, err := sourceCreateFingerprint(request.WorkspaceID, request.Spec)
	if err != nil {
		return Request{}, err
	}
	request.Fingerprint = fingerprint
	if err := request.Validate(); err != nil {
		return Request{}, err
	}
	return request, nil
}

// Clone detaches the derived Workspace quota before crossing source ownership.
func (request Request) Clone() Request {
	request.Storage = storagepolicy.ClonePolicy(request.Storage)
	return request
}

// Equal compares immutable source intent by value, including independently
// decoded quota policy; pointer identity never authorizes an incarnation.
func (request Request) Equal(other Request) bool { return reflect.DeepEqual(request, other) }
