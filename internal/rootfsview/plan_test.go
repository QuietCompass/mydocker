package rootfsview

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const fixedPlanJSON = `{"schema_version":1,"profile":"private-devpts-v1","filesystem":"devpts","mount_target":"/dev/pts","mount_source":"devpts","mount_nosuid":true,"mount_noexec":true,"mount_nodev":false,"mount_relatime":true,"slave_mode":384,"ptmx_mode":438,"pty_limit":32,"ptmx_link":"/dev/ptmx","ptmx_link_target":"pts/ptmx"}`

// TestFixedPrivateDevptsPlan binds exact mount/link settings and digest encoding
// without creating devices, mounting filesystems or depending on host defaults.
func TestFixedPrivateDevptsPlan(t *testing.T) {
	plan, err := Resolve(ProfilePrivateDevptsV1)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != fixedPlanJSON {
		t.Fatalf("fixed view changed without a profile revision: %s", encoded)
	}
	digest, err := plan.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(fixedPlanJSON))
	if digest != hex.EncodeToString(want[:]) {
		t.Fatalf("digest %q does not bind complete canonical plan", digest)
	}
	clone := plan.Clone()
	clone.PTYLimit++
	if clone == plan || plan.PTYLimit != 32 {
		t.Fatal("clone mutation affected retained launch intent")
	}
}

// TestResolveRejectsImplicitOrUnknownViews prevents legacy callers from
// acquiring mounts by omitted selectors, case folding or future profile names.
func TestResolveRejectsImplicitOrUnknownViews(t *testing.T) {
	for _, profile := range []string{"", "private-devpts-v2", "Private-Devpts-V1", " private-devpts-v1", "private-devpts-v1\x00"} {
		t.Run(profile, func(t *testing.T) {
			plan, err := Resolve(profile)
			if err == nil || plan != (Plan{}) {
				t.Fatalf("unsupported selector returned usable plan: %#v, %v", plan, err)
			}
		})
	}
	if err := (Plan{}).Validate(); err == nil {
		t.Fatal("zero plan acquired implicit profile")
	}
}

// TestEveryEffectiveFieldIsImmutable verifies changing any serialized setting
// invalidates validation, evidence generation and caller-bound JSON acceptance.
func TestEveryEffectiveFieldIsImmutable(t *testing.T) {
	plan := fixedPlanFixture(t)
	fields := reflect.TypeOf(plan)
	for index := 0; index < fields.NumField(); index++ {
		t.Run(fields.Field(index).Name, func(t *testing.T) {
			changed := plan.Clone()
			field := reflect.ValueOf(&changed).Elem().Field(index)
			switch field.Kind() {
			case reflect.Uint32:
				field.SetUint(field.Uint() + 1)
			case reflect.String:
				field.SetString(field.String() + "-foreign")
			case reflect.Bool:
				field.SetBool(!field.Bool())
			default:
				t.Fatalf("new plan field requires mutation coverage: %s", field.Kind())
			}
			if err := changed.Validate(); err == nil {
				t.Fatal("changed effective setting was accepted")
			}
			if digest, err := changed.EvidenceDigest(); err == nil || digest != "" {
				t.Fatalf("changed effective setting received digest %q: %v", digest, err)
			}
			encoded := marshalPlanFixture(t, changed)
			if err := ValidatePlanJSON(encoded, plan); err == nil {
				t.Fatal("changed raw setting matched fixed caller intent")
			}
			if err := ValidatePlanJSON(encoded, changed); err == nil {
				t.Fatal("matching forged JSON and caller plan bypassed fixed profile")
			}
		})
	}
}

// TestPlanJSONRequiresEveryField rejects omitted and null fields even when
// encoding/json would silently preserve a legitimate zero value such as nodev.
func TestPlanJSONRequiresEveryField(t *testing.T) {
	plan := fixedPlanFixture(t)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(fixedPlanJSON), &fields); err != nil {
		t.Fatal(err)
	}
	for name := range fields {
		t.Run(name, func(t *testing.T) {
			changed := make(map[string]json.RawMessage, len(fields))
			for key, value := range fields {
				changed[key] = value
			}
			delete(changed, name)
			if err := ValidatePlanJSON(marshalPlanFixture(t, changed), plan); err == nil {
				t.Fatal("omitted field was accepted")
			}
			changed[name] = json.RawMessage("null")
			if err := ValidatePlanJSON(marshalPlanFixture(t, changed), plan); err == nil {
				t.Fatal("null field was accepted")
			}
		})
	}
}

// TestPlanJSONFramingAndVocabulary rejects ambiguous or malformed protocol
// inputs while retaining harmless whitespace and object-order differences.
func TestPlanJSONFramingAndVocabulary(t *testing.T) {
	plan := fixedPlanFixture(t)
	var reordered map[string]json.RawMessage
	if err := json.Unmarshal([]byte(fixedPlanJSON), &reordered); err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{[]byte(fixedPlanJSON), append([]byte(" \n"), append(marshalPlanFixture(t, reordered), '\n')...)} {
		if err := ValidatePlanJSON(payload, plan); err != nil {
			t.Fatalf("equivalent complete plan was rejected: %v", err)
		}
	}
	cases := map[string][]byte{
		"empty":                   nil,
		"null":                    []byte("null"),
		"array":                   []byte("[]"),
		"unknown":                 []byte(strings.Replace(fixedPlanJSON, `"schema_version":1`, `"schema_version":1,"foreign":0`, 1)),
		"case alias":              []byte(strings.Replace(fixedPlanJSON, `"mount_nodev"`, `"Mount_Nodev"`, 1)),
		"duplicate":               []byte(strings.Replace(fixedPlanJSON, `"mount_nodev":false`, `"mount_nodev":false,"mount_nodev":false`, 1)),
		"escaped duplicate":       []byte(strings.Replace(fixedPlanJSON, `"mount_nodev":false`, `"mount_nodev":false,"mount_\u006eodev":false`, 1)),
		"trailing object":         []byte(fixedPlanJSON + "{}"),
		"trailing null":           []byte(fixedPlanJSON + "null"),
		"trailing invalid":        []byte(fixedPlanJSON + "x"),
		"invalid utf8":            append([]byte(fixedPlanJSON), 0xff),
		"oversized":               bytes.Repeat([]byte(" "), maximumPlanJSONBytes+1),
		"negative count":          []byte(strings.Replace(fixedPlanJSON, `"pty_limit":32`, `"pty_limit":-1`, 1)),
		"overflow count":          []byte(strings.Replace(fixedPlanJSON, `"pty_limit":32`, `"pty_limit":4294967296`, 1)),
		"number replaces boolean": []byte(strings.Replace(fixedPlanJSON, `"mount_nodev":false`, `"mount_nodev":0`, 1)),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidatePlanJSON(payload, plan); err == nil {
				t.Fatal("ambiguous or invalid plan document was accepted")
			}
		})
	}
}

// fixedPlanFixture resolves valid pure intent for codec and mutation tests.
func fixedPlanFixture(t *testing.T) Plan {
	t.Helper()
	plan, err := Resolve(ProfilePrivateDevptsV1)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// marshalPlanFixture encodes test protocol input and fails immediately on an
// invalid fixture, keeping encoding errors distinct from validation rejection.
func marshalPlanFixture(t *testing.T, value any) []byte {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}
