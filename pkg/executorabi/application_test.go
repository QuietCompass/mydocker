package executorabi

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// TestCodecApplicationSpoolEcho validates real lifetime limits independently of
// command count and refuses ambiguous raw policy fields before endpoint output.
func TestCodecApplicationSpoolEcho(t *testing.T) {
	ready := ApplicationReady{Spool: ApplicationSpool{Profile: "executor-application-spool-v1", ConfigSHA256: strings.Repeat("a", 64), EncodedBytes: 1024, MaxCommands: 256, MaxActive: 16, MaxMutations: 4}, Metadata: []byte(`{"address":"127.0.0.1:1234"}`)}
	raw, err := MarshalApplicationReady(ready)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnmarshalApplicationReady(raw)
	if err != nil || !reflect.DeepEqual(got, ready) {
		t.Fatalf("echo changed: %#v %v", got, err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"encoded_bytes":1024`), []byte(`"encoded_bytes":null`), 1),
		bytes.Replace(raw, []byte(`"encoded_bytes":1024`), []byte(`"encoded_bytes":1,"encoded_bytes":1024`), 1),
		bytes.Replace(raw, []byte(`"max_active":16`), []byte(`"max_active":17`), 1),
		bytes.Replace(raw, []byte(`"max_commands":256,`), nil, 1),
		bytes.Replace(raw, []byte(`"max_mutations":4`), []byte(`"max_mutations":3`), 1),
		append(append([]byte(nil), raw...), []byte(`{}`)...),
	} {
		if value, err := UnmarshalApplicationReady(bad); err == nil || !reflect.DeepEqual(value, ApplicationReady{}) {
			t.Fatal("ambiguous echo accepted", string(bad), err)
		}
	}
}
