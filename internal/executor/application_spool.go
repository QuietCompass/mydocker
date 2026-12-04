package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"mydocker/internal/strictjson"
)

// UnmarshalJSON prevents explicit null application policy from becoming an
// omitted legacy artifact; complete policy validation belongs to the shared type.
func (artifact *Artifact) UnmarshalJSON(raw []byte) error {
	type wire Artifact
	var value wire
	if err := strictjson.Decode(raw, &value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if raw, present := fields["application_spool"]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("catalog application_spool must be omitted or complete and non-null")
	}
	*artifact = Artifact(value)
	return nil
}
