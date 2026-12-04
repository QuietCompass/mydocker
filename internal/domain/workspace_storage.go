package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/strictjson"
)

// Clone detaches effective storage policy when a Workspace crosses state or
// service ownership; its immutable request Spec remains a value.
func (workspace Workspace) Clone() Workspace {
	workspace.Storage = storagepolicy.ClonePolicy(workspace.Storage)
	return workspace
}

// UnmarshalJSON preserves old omitted policy and requires complete non-null
// Workspace accounting semantics before persisted objects can be restored.
func (workspace *Workspace) UnmarshalJSON(raw []byte) error {
	type wire Workspace
	var value wire
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if storage, present := fields["storage"]; present {
		if bytes.Equal(bytes.TrimSpace(storage), []byte("null")) || value.Storage == nil {
			return errors.New("Workspace storage must be complete and non-null")
		}
		if err := storagepolicy.ValidatePolicyJSON(storage, *value.Storage); err != nil {
			return err
		}
		if value.Storage.Scope != storagepolicy.WorkspaceData {
			return errors.New("Workspace storage requires workspace_data scope")
		}
	}
	*workspace = Workspace(value)
	return nil
}
