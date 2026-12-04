package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// decodeStrict rejects duplicate keys, unknown fields, trailing values and nested allocation abuse.
func decodeStrict(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := scanJSON(decoder, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing JSON input")
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

// scanJSON requires canonical lowercase object keys and uniqueness before Go can fold case aliases.
func scanJSON(decoder *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("JSON nesting limit exceeded")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] || !canonicalJSONKey(name) {
				return errors.New("duplicate or noncanonical JSON key")
			}
			seen[name] = true
			if err := scanJSON(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("invalid JSON object")
		}
	case '[':
		for decoder.More() {
			if err := scanJSON(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("invalid JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

// canonicalJSONKey prevents ASCII and Unicode case-fold aliases of the protocol's lowercase field names.
func canonicalJSONKey(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		if c != '_' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// serveHTTP authenticates both discovery and control, advertising only operations implemented in this fixture.
func (e *executor) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	select {
	case e.httpSlots <- struct{}{}:
		defer func() { <-e.httpSlots }()
	default:
		http.Error(w, `{"code":"request_backpressure"}`, http.StatusTooManyRequests)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+e.config.Token)) != 1 {
		http.Error(w, `{"code":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, `{"code":"invalid_query"}`, http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/v1/info" && r.Method == http.MethodGet {
		if r.ContentLength != 0 {
			http.Error(w, `{"code":"unexpected_body"}`, http.StatusBadRequest)
			return
		}
		ops := []string{"start", "wait", "list", "attach", "write_stdin", "close_stdin", "clean", "resize_pty", "signal", "cancel"}
		scope := "trusted-direct-children; bounded-background; volatile-incarnation; cancel=direct-child-only; no-descendant-isolation"
		if e.config.MaxCommandDeadlineMS > 0 && e.parent != nil {
			ops = []string{"start", "wait", "list", "attach", "write_stdin", "close_stdin", "clean", "resize_pty", "cancel"}
			scope = "trusted-runtime-commands; volatile-incarnation; cancel=original-command-domain"
		}
		_ = json.NewEncoder(w).Encode(struct {
			SchemaVersion        int      `json:"schema_version"`
			Owner                binding  `json:"owner"`
			Operations           []string `json:"operations"`
			IOModes              []string `json:"io_modes"`
			CloseStdinModes      []string `json:"close_stdin_modes"`
			MaxCommandDeadlineMS int      `json:"max_command_deadline_ms,omitempty"`
			MaxActive            int      `json:"max_active"`
			Scope                string   `json:"scope"`
		}{protocolVersion, e.owner, ops, []string{"pipe", "pty"}, []string{"pipe"}, e.config.MaxCommandDeadlineMS, e.config.MaxActive, scope})
		return
	}
	if r.URL.Path != "/v1/control" || r.Method != http.MethodPost {
		http.Error(w, `{"code":"not_found"}`, http.StatusNotFound)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		http.Error(w, `{"code":"request_too_large"}`, http.StatusRequestEntityTooLarge)
		return
	}
	var value request
	if err := decodeStrict(data, &value); err != nil {
		http.Error(w, `{"code":"invalid_json"}`, http.StatusBadRequest)
		return
	}
	_, _ = w.Write(e.handle(r.Context(), value))
}
