package v1

import (
	"bytes"
	"encoding/json"
	"errors"
	"mydocker/internal/outputquota"
	"mydocker/internal/strictjson"
)

// UnmarshalJSON preserves omission but rejects null runtime limits before typed pointers erase their presence.
func (limits *ResourceLimits) UnmarshalJSON(payload []byte) error {
	type wire ResourceLimits
	var value wire
	if err := decodeOutputLimitJSON(payload, &value); err != nil {
		return err
	}
	*limits = ResourceLimits(value)
	return nil
}

// UnmarshalJSON preserves legacy unlimited fields while requiring present runtime limits to be integers.
func (limits *ResolvedResourceLimits) UnmarshalJSON(payload []byte) error {
	type wire ResolvedResourceLimits
	var value wire
	if err := decodeOutputLimitJSON(payload, &value); err != nil {
		return err
	}
	*limits = ResolvedResourceLimits(value)
	return nil
}

// decodeOutputLimitJSON preserves omission while refusing explicit null numeric
// limits, storage or I/O intent and unknown vocabulary; historical nil fields stay absent.
func decodeOutputLimitJSON(payload []byte, value any) error {
	if err := strictjson.Decode(payload, value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return err
	}
	if raw, present := fields["workspace_storage"]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("workspace_storage must be omitted or a complete non-null policy")
	}
	if raw, present := fields["storage"]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("storage must be omitted or a complete non-null policy")
	}
	if raw, present := fields["io"]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("io must be omitted or a complete non-null policy")
	}
	for _, name := range []string{"output_spool_limit_bytes", "wall_time_limit_ms"} {
		if raw, present := fields[name]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New(name + " must be omitted or a non-null integer")
		}
	}
	return nil
}

// validateOutputSpoolLimit validates only explicit quota intent; nil retains historical output behavior.
func validateOutputSpoolLimit(value *int64) error {
	if value == nil {
		return nil
	}
	if _, err := outputquota.Resolve(*value); err != nil {
		return NewError(CodeInvalidArgument, "output_spool_limit_bytes", err.Error())
	}
	return nil
}
