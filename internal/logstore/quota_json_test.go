package logstore

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"mydocker/internal/outputquota"
)

// TestQuotaStrictControlJSON checks malformed fields directly so prefix checks cannot mask decoder errors.
func TestQuotaStrictControlJSON(t *testing.T) {
	b, r := testQuotaBinding(t, outputquota.MinSpoolBytes)
	path := newLogPath(t)
	store := openTestStore(t, path, b.Identity, WithOutputQuota(b))
	if _, e := store.Consume(StreamStdout, make([]byte, 128<<10)); e != nil {
		t.Fatal(e)
	}
	if _, e := store.FinalizeOutput(r); e != nil {
		t.Fatal(e)
	}
	closeTestStore(t, store)
	raw, _ := os.ReadFile(path)
	for _, record := range quotaRawRecords(t, raw) {
		body := record[framePrefixBytes : len(record)-frameCommitBytes]
		if binary.BigEndian.Uint32(body[4:8]) != 3 {
			continue
		}
		var value map[string]json.RawMessage
		if e := json.Unmarshal(body[8:], &value); e != nil {
			t.Fatal(e)
		}
		for field := range value {
			for _, mode := range []string{"missing", "null"} {
				t.Run(string(value["kind"])+"/"+field+"/"+mode, func(t *testing.T) {
					changed := map[string]json.RawMessage{}
					for k, v := range value {
						changed[k] = v
					}
					if mode == "missing" {
						delete(changed, field)
					} else {
						changed[field] = json.RawMessage("null")
					}
					payload, e := json.Marshal(changed)
					if e != nil {
						t.Fatal(e)
					}
					modified := append(append([]byte(nil), body[:8]...), payload...)
					if _, e := decodeQuotaControl(modified); e == nil {
						t.Fatal("ambiguous control accepted")
					}
				})
			}
		}
		for name, payload := range map[string][]byte{
			"duplicate":  append([]byte(`{"kind":`+string(value["kind"])+`,`), body[9:]...),
			"unknown":    append([]byte(`{"foreign":0,`), body[9:]...),
			"case alias": bytes.Replace(body[8:], []byte(`"kind"`), []byte(`"Kind"`), 1),
			"trailing":   append(append([]byte(nil), body[8:]...), []byte(`{}`)...),
		} {
			t.Run(name, func(t *testing.T) {
				modified := append(append([]byte(nil), body[:8]...), payload...)
				if _, e := decodeQuotaControl(modified); e == nil {
					t.Fatal("strict JSON contract bypassed")
				}
			})
		}
	}
}

// TestQuotaInvalidPolicyNeverCreatesFile rejects invalid limits/digests and duplicate options before mutation.
func TestQuotaInvalidPolicyNeverCreatesFile(t *testing.T) {
	b, _ := testQuotaBinding(t, outputquota.MinSpoolBytes)
	for _, change := range []func(*QuotaBinding){func(v *QuotaBinding) { v.Policy.MaxSpoolBytes-- }, func(v *QuotaBinding) { v.PolicySHA256 = strings.Repeat("0", 64) }, func(v *QuotaBinding) { v.Policy.ControlReserveBytes-- }, func(v *QuotaBinding) { v.Policy.MaxPayloadBytes++ }, func(v *QuotaBinding) { v.WrapperEvidenceSHA256 = "" }} {
		p := newLogPath(t)
		wrong := b
		change(&wrong)
		if s, e := Open(p, b.Identity, WithOutputQuota(wrong)); e == nil || s != nil {
			t.Fatal("bad policy accepted")
		}
		if _, e := os.Stat(p); !os.IsNotExist(e) {
			t.Fatal("invalid policy touched file", e)
		}
	}
	p := newLogPath(t)
	if _, e := Open(p, b.Identity, WithOutputQuota(b), WithOutputQuota(b)); e == nil {
		t.Fatal("duplicate binding replaced authority")
	}
	if _, e := os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("duplicate option mutated file")
	}
}
