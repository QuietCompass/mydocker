package v1

import (
	"bytes"
	"encoding/json"
	"errors"
	"mydocker/internal/storagepolicy"
	"mydocker/internal/strictjson"
)

// WorkspaceStoragePolicy reports the independent persistent data budget. It
// never shares an Attempt's upper/work allocation or reports live free space.
type WorkspaceStoragePolicy storagepolicy.Policy

// Validate requires every fixed effective semantic and the Workspace-only scope.
func (policy WorkspaceStoragePolicy) Validate() error {
	value := storagepolicy.Policy(policy)
	if err := value.Validate(); err != nil {
		return err
	}
	if value.Scope != storagepolicy.WorkspaceData {
		return errors.New("workspace storage scope must be workspace_data")
	}
	return nil
}

// UnmarshalJSON refuses missing false-valued semantics, aliases and null before
// a public response can appear to describe an enforced immutable policy.
func (policy *WorkspaceStoragePolicy) UnmarshalJSON(raw []byte) error {
	var value storagepolicy.Policy
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	if err := storagepolicy.ValidatePolicyJSON(raw, value); err != nil {
		return err
	}
	result := WorkspaceStoragePolicy(value)
	if err := result.Validate(); err != nil {
		return err
	}
	*policy = result
	return nil
}

// UnmarshalJSON preserves historical Workspace omission while rejecting an
// explicitly null policy that pointer decoding would otherwise erase.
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
	if raw, present := fields["storage"]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("Workspace storage must be complete and non-null")
	}
	*workspace = Workspace(value)
	return nil
}
