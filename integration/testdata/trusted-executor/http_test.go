package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// httpCall sends structured data through the actual authenticated handler and bounds returned test data.
func httpCall(t *testing.T, url, token, method, path string, data []byte) (int, []byte) {
	t.Helper()
	r, err := http.NewRequest(method, url+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	result, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Body.Close()
	body, err := io.ReadAll(io.LimitReader(result.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return result.StatusCode, body
}

// TestHTTPDiscoveryAndStrictAdmission checks real HTTP authentication, advertised scope and malformed-request non-effects.
func TestHTTPDiscoveryAndStrictAdmission(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	server := httptest.NewServer(http.HandlerFunc(e.serveHTTP))
	defer server.Close()
	status, _ := httpCall(t, server.URL, "wrong", "GET", "/v1/info", nil)
	if status != 401 {
		t.Fatal("unauthenticated discovery accepted")
	}
	status, body := httpCall(t, server.URL, e.config.Token, "GET", "/v1/info", nil)
	if status != 200 || bytes.Contains(body, []byte(e.config.Token)) || !bytes.Contains(body, []byte("volatile-incarnation")) || !bytes.Contains(body, []byte("direct-child-only")) {
		t.Fatalf("discovery changed: %d %s", status, body)
	}
	r := helperStart(t, e, "http", "empty", 1)
	encoded, _ := json.Marshal(r)
	bad := append([]byte(`{"sequence":99,`), encoded[1:]...)
	status, _ = httpCall(t, server.URL, e.config.Token, "POST", "/v1/control", bad)
	if status != 400 {
		t.Fatal("duplicate sequence accepted")
	}
	for _, alias := range []string{
		strings.Replace(string(encoded), `"sequence":1`, `"sequence":99,"Sequence":1`, 1),
		strings.Replace(string(encoded), `"sequence":1`, `"ſequence":1`, 1),
		strings.Replace(string(encoded), `"sandbox_id"`, `"Sandbox_ID"`, 1),
		strings.Replace(string(encoded), `"argv"`, `"Argv"`, 1),
	} {
		status, _ = httpCall(t, server.URL, e.config.Token, "POST", "/v1/control", []byte(alias))
		if status != 400 {
			t.Fatal("noncanonical field alias accepted over HTTP")
		}
	}
	bad = append(append([]byte(nil), encoded[:len(encoded)-1]...), []byte(`,"pty":true}`)...)
	status, _ = httpCall(t, server.URL, e.config.Token, "POST", "/v1/control", bad)
	if status != 400 {
		t.Fatal("unknown interaction field accepted")
	}
	status, _ = httpCall(t, server.URL, e.config.Token, "POST", "/v1/control", bytes.Repeat([]byte{'x'}, maxRequestBytes+1))
	if status != 413 {
		t.Fatal("oversized request accepted")
	}
	if len(e.replay) != 0 || len(e.commands) != 0 {
		t.Fatal("invalid requests caused side effects")
	}
	status, body = httpCall(t, server.URL, e.config.Token, "POST", "/v1/control", encoded)
	var result response
	if err := json.Unmarshal(body, &result); err != nil || status != 200 || result.Code != "ok" {
		t.Fatalf("HTTP start: %s %v", body, err)
	}
	awaitCommand(t, e, "http")
	_, replay := httpCall(t, server.URL, e.config.Token, "POST", "/v1/control", encoded)
	if !bytes.Equal(body, replay) {
		t.Fatal("HTTP response replay was not exact")
	}
}

// lostResponseWriter simulates a connection lost only after the accepted operation has produced a reply.
type lostResponseWriter struct{ header http.Header }

// Header provides normal response headers while the simulated transport remains writable in principle.
func (w *lostResponseWriter) Header() http.Header { return w.header }

// WriteHeader discards status because the client will receive no response at all.
func (w *lostResponseWriter) WriteHeader(int) {}

// Write fails delivery without asking the executor to cancel or re-execute accepted work.
func (w *lostResponseWriter) Write([]byte) (int, error) {
	return 0, errors.New("simulated response loss")
}

// TestHTTPResponseLossKeepsOriginalCommand proves the accepted mutation survives a failed HTTP response write.
func TestHTTPResponseLossKeepsOriginalCommand(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	r := helperStart(t, e, "lost", "marker", 1)
	marker := filepath.Join(t.TempDir(), "marker")
	r.Start.EnvironmentSet = append(r.Start.EnvironmentSet, environmentEntry{"MARKER", marker})
	data, _ := json.Marshal(r)
	call := httptest.NewRequest("POST", "/v1/control", bytes.NewReader(data))
	call.Header.Set("Authorization", "Bearer "+e.config.Token)
	e.serveHTTP(&lostResponseWriter{http.Header{}}, call)
	fixtureCall(t, e, r, "ok")
	awaitCommand(t, e, "lost")
	value, err := os.ReadFile(marker)
	if err != nil || string(value) != "once\n" {
		t.Fatalf("response loss duplicated work: %q %v", value, err)
	}
}

// TestConcurrentStartRetriesExecuteOnce serializes competing transport retries without a duplicate child.
func TestConcurrentStartRetriesExecuteOnce(t *testing.T) {
	e := fixtureExecutor(t, fixtureConfig(t))
	r := helperStart(t, e, "concurrent", "marker", 1)
	marker := filepath.Join(t.TempDir(), "marker")
	r.Start.EnvironmentSet = append(r.Start.EnvironmentSet, environmentEntry{"MARKER", marker})
	results := make([][]byte, 16)
	var group sync.WaitGroup
	for i := range results {
		group.Add(1)
		go func(index int) { defer group.Done(); results[index] = e.handle(context.Background(), r) }(i)
	}
	group.Wait()
	for _, result := range results {
		if !bytes.Equal(result, results[0]) {
			t.Fatal("concurrent replay changed response")
		}
	}
	awaitCommand(t, e, "concurrent")
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "once\n" {
		t.Fatalf("concurrent retry repeated work: %q %v", data, err)
	}
}

// TestRequestContractsRejectUnsupportedFeatures preserves narrow pipe scope and unambiguous mutation semantics.
func TestRequestContractsRejectUnsupportedFeatures(t *testing.T) {
	c := fixtureConfig(t)
	e := fixtureExecutor(t, c)
	valid := helperStart(t, e, "valid", "empty", 1)
	cases := map[string]func(*request){
		"old version":           func(r *request) { r.SchemaVersion = 1 },
		"unknown io mode":       func(r *request) { r.Start.IOMode = "unknown" },
		"pipe window":           func(r *request) { r.Start.Rows = 1 },
		"pty missing window":    func(r *request) { r.Start.IOMode = "pty" },
		"unexpected signal":     func(r *request) { r.Signal = 9 },
		"unexpected resize":     func(r *request) { r.Rows, r.Columns = 10, 20 },
		"no sequence":           func(r *request) { r.Sequence = 0 },
		"relative argv":         func(r *request) { r.Start.Argv[0] = "sh" },
		"nul argv":              func(r *request) { r.Start.Argv = append(r.Start.Argv, "a\x00b") },
		"relative cwd":          func(r *request) { r.Start.WorkingDirectory = "." },
		"set unset conflict":    func(r *request) { r.Start.EnvironmentUnset = []string{"FIXTURE_CHILD_MODE"} },
		"duplicate environment": func(r *request) { r.Start.EnvironmentSet = append(r.Start.EnvironmentSet, r.Start.EnvironmentSet[0]) },
		"oversized quota":       func(r *request) { r.Start.OutputLimitBytes = c.SpoolLimitBytes + 1 },
		"unexpected data":       func(r *request) { r.Data = []byte("not for Start") },
		"unexpected cursor":     func(r *request) { r.After = 1 },
		"unsupported action":    func(r *request) { r.Action = "resize_nonexistent" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			data, _ := json.Marshal(valid)
			var r request
			_ = json.Unmarshal(data, &r)
			mutate(&r)
			fixtureCall(t, e, r, "invalid")
		})
	}
	if len(e.commands) != 0 || e.next != 1 {
		t.Fatal("invalid intent consumed sequence or command")
	}
	for _, raw := range []string{`{"a":1,"a":2}`, `{} {}`, strings.Repeat("[", 18) + strings.Repeat("]", 18)} {
		var anyValue any
		if err := decodeStrict([]byte(raw), &anyValue); err == nil {
			t.Fatalf("ambiguous JSON accepted: %s", raw)
		}
	}
}
