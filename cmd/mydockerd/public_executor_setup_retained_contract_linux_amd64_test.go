//go:build linux && amd64

package main

import (
	"encoding/json"
	"errors"
	"testing"
)

// validateRetainedSetupDiagnostic accepts only the original PID1's bounded EOF
// diagnostic for the intentionally omitted projection target.
func validateRetainedSetupDiagnostic(raw json.RawMessage) error {
	var d struct {
		Action    string `json:"action"`
		Sequence  int    `json:"sequence"`
		Step      string `json:"step"`
		Error     string `json:"error"`
		Read      bool   `json:"diagnostic_read"`
		EOF       bool   `json:"diagnostic_eof"`
		Prefix    []byte `json:"diagnostic_prefix"`
		ReadError string `json:"diagnostic_error"`
	}
	if json.Unmarshal(raw, &d) != nil || d.Action != "finalize" || d.Sequence != 1 || d.Step != "read-reply" || d.Error != "EOF" || !d.Read || !d.EOF || d.ReadError != "" || string(d.Prefix) != "storage actor PID1 finalize prepare-artifact: open fixed target: no such file or directory\n" {
		return errors.New("original PID1 did not report the deliberately omitted fixed projection target")
	}
	return nil
}

// TestPublicSetupRetainedDiagnostic distinguishes an actual fixed-target ENOENT from
// another failing stage, a different errno, or an incomplete private stderr capture.
func TestPublicSetupRetainedDiagnostic(t *testing.T) {
	message := "storage actor PID1 finalize prepare-artifact: open fixed target: no such file or directory\n"
	for _, tc := range []struct {
		name, msg    string
		complete, ok bool
	}{
		{"expected", message, true, true},
		{"truncated", message, false, false},
		{"other target", "storage actor PID1 finalize prepare-artifact: open image ancestor: no such file or directory\n", true, false},
		{"other error", "storage actor PID1 finalize prepare-artifact: invalid argument\n", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{"action": "finalize", "sequence": 1, "step": "read-reply", "error": "EOF", "diagnostic_read": true, "diagnostic_eof": tc.complete, "diagnostic_prefix": []byte(tc.msg)})
			if err != nil {
				t.Fatal(err)
			}
			if got := validateRetainedSetupDiagnostic(raw); (got == nil) != tc.ok {
				t.Fatal("unexpected diagnostic classification", got)
			}
		})
	}
}
