//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/strictjson"
)

// decodeProbeFact rejects duplicate keys, aliases, omitted/null fields and trailing
// JSON in a complete bounded syscall fact or diagnostic, including zero-valued fields.
func decodeProbeFact(raw []byte, target any) error {
	if err := strictjson.Decode(raw, target); err != nil {
		return err
	}
	canonical, err := json.Marshal(target)
	if err != nil {
		return err
	}
	var actual, wanted map[string]json.RawMessage
	if err = json.Unmarshal(raw, &actual); err != nil {
		return err
	}
	if err = json.Unmarshal(canonical, &wanted); err != nil {
		return err
	}
	if len(actual) != len(wanted) {
		return errors.New("incomplete native fact")
	}
	for key := range wanted {
		value, ok := actual[key]
		if !ok || bytes.Equal(value, []byte("null")) {
			return errors.New("missing/null native fact field")
		}
	}
	var a, b any
	da := json.NewDecoder(bytes.NewReader(raw))
	db := json.NewDecoder(bytes.NewReader(canonical))
	da.UseNumber()
	db.UseNumber()
	if err = da.Decode(&a); err != nil {
		return err
	}
	if err = db.Decode(&b); err != nil {
		return err
	}
	if !reflect.DeepEqual(a, b) {
		return errors.New("noncanonical native fact value")
	}
	return nil
}
