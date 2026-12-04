package security

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"mydocker/internal/strictjson"
)

const maximumPolicyJSONBytes = 1 << 20

// ValidatePolicyJSON verifies a complete serialized policy against the fixed,
// validated policy supplied by bundle or runtime-config callers. It rejects
// unknown, duplicate, aliased, trailing, null, and omitted zero-valued fields
// without relying on a caller's prior decoding. Whitespace and object order do
// not affect validation; this pure check neither applies policy nor reads a PID.
func ValidatePolicyJSON(payload []byte, policy Policy) error {
	if len(payload) > maximumPolicyJSONBytes {
		return errors.New("effective security policy exceeds its JSON size limit")
	}
	if err := policy.ValidateFor(policy.spec()); err != nil {
		return fmt.Errorf("expected effective security policy: %w", err)
	}
	var decoded Policy
	if err := strictjson.Decode(payload, &decoded); err != nil {
		return fmt.Errorf("decode effective security policy: %w", err)
	}
	if !reflect.DeepEqual(decoded, policy) {
		return errors.New("serialized effective security policy differs from bound policy")
	}
	canonical, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	var actual, expected any
	for _, input := range []struct {
		payload []byte
		value   *any
	}{{payload, &actual}, {canonical, &expected}} {
		decoder := json.NewDecoder(bytes.NewReader(input.payload))
		decoder.UseNumber()
		if err := decoder.Decode(input.value); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("effective policy must contain every canonical policy field")
	}
	return nil
}
