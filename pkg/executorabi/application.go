package executorabi

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

// ApplicationSpool echoes the external application's actual immutable config
// and lifetime limits. It is evidence for comparison with root's approved input,
// never authority to create a source directory or change a storage quota.
type ApplicationSpool struct {
	Profile      string `json:"profile"`
	ConfigSHA256 string `json:"config_sha256"`
	EncodedBytes int64  `json:"encoded_bytes"`
	MaxCommands  int    `json:"max_commands"`
	MaxActive    int    `json:"max_active"`
	MaxMutations int    `json:"max_mutations"`
}

// Validate bounds the actual reference application's independent encoded spool.
// The Attempt root stdout/stderr budget is a separate contract and is not added
// to, subtracted from, or shared with these values.
func (spool ApplicationSpool) Validate() error {
	if spool.Profile != "executor-application-spool-v1" || !ValidDigest(spool.ConfigSHA256) || spool.EncodedBytes < 1024 || spool.EncodedBytes > 64<<20 || spool.MaxCommands < 1 || spool.MaxCommands > 256 || spool.MaxActive < 1 || spool.MaxActive > 16 || spool.MaxActive > spool.MaxCommands || spool.MaxMutations < 4 || spool.MaxMutations > 4096 {
		return errors.New("invalid executor application spool echo")
	}
	return nil
}

// ApplicationReady separates the budget echo from bounded opaque application
// endpoint metadata. HTTP and authentication fields remain application-owned.
type ApplicationReady struct {
	Spool    ApplicationSpool `json:"spool"`
	Metadata json.RawMessage  `json:"metadata"`
}

// MarshalApplicationReady validates and canonically encodes the actual config
// echo before the application asks root to publish its endpoint metadata.
func MarshalApplicationReady(ready ApplicationReady) ([]byte, error) {
	if err := ready.Spool.Validate(); err != nil {
		return nil, err
	}
	if len(ready.Metadata) == 0 || len(ready.Metadata) > MaxDataBytes || !utf8.Valid(ready.Metadata) || !json.Valid(ready.Metadata) || ready.Metadata[0] != '{' || ready.Metadata[len(ready.Metadata)-1] != '}' {
		return nil, errors.New("application endpoint metadata must be a bounded object")
	}
	raw, err := json.Marshal(ready)
	if err != nil || len(raw) > MaxDataBytes {
		return nil, errors.Join(errors.New("application readiness exceeds wire limit"), err)
	}
	return raw, nil
}

// UnmarshalApplicationReady refuses missing, duplicate, null or unknown policy
// fields before root can compare the echo or write any endpoint bytes.
func UnmarshalApplicationReady(raw []byte) (ApplicationReady, error) {
	var ready ApplicationReady
	if len(raw) == 0 || len(raw) > MaxDataBytes || !utf8.Valid(raw) {
		return ready, errors.New("invalid application readiness size or encoding")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&ready); err != nil {
		return ApplicationReady{}, err
	}
	canonical, err := MarshalApplicationReady(ready)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ApplicationReady{}, errors.Join(errors.New("application readiness is not canonical"), err)
	}
	return ready, nil
}
