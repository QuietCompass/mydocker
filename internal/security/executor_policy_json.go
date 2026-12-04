package security

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/strictjson"
)

// ValidateExecutorFilterJSON requires every canonical field and exact fixed instructions, rejecting aliases/null/omissions before future launch binding.
func ValidateExecutorFilterJSON(payload []byte, expected ExecutorFilterPolicy) error {
	if len(payload) > maximumPolicyJSONBytes {
		return errors.New("executor filter JSON exceeds bounded policy size")
	}
	if err := expected.Validate(); err != nil {
		return err
	}
	var actual ExecutorFilterPolicy
	if err := strictjson.Decode(payload, &actual); err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, expected) {
		return errors.New("executor filter JSON differs from fixed policy")
	}
	canonical, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	var decoded, wanted any
	for _, item := range []struct {
		payload []byte
		value   *any
	}{{payload, &decoded}, {canonical, &wanted}} {
		reader := json.NewDecoder(bytes.NewReader(item.payload))
		reader.UseNumber()
		if err := reader.Decode(item.value); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(decoded, wanted) {
		return errors.New("executor filter JSON must include every canonical field")
	}
	return nil
}
