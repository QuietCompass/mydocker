package logstore

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"reflect"

	"mydocker/internal/outputquota"
	"mydocker/internal/strictjson"
)

// quotaChecksum hashes a complete typed control with the checksum explicitly empty.
func quotaChecksum(value any) (string, error) {
	switch v := value.(type) {
	case QuotaPolicyRecord:
		v.ChecksumSHA256 = ""
		value = v
	case QuotaTruncationRecord:
		v.ChecksumSHA256 = ""
		value = v
	case QuotaFinalRecord:
		v.ChecksumSHA256 = ""
		value = v
	default:
		return "", ErrUnsupportedSchema
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return payloadDigest(raw), nil
}

// validateQuotaChecksum never accepts missing or caller-normalized evidence fields.
func validateQuotaChecksum(value any, want string) error {
	got, err := quotaChecksum(value)
	if err != nil || !canonicalSealDigest(want) || got != want {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// encodeQuotaControl uses the existing two-sync envelope with a distinct control schema.
func encodeQuotaControl(value any) ([]byte, error) {
	var err error
	switch v := value.(type) {
	case QuotaPolicyRecord:
		err = v.Validate()
	case QuotaTruncationRecord:
		err = v.validate()
	case QuotaFinalRecord:
		err = v.Validate()
	default:
		err = ErrUnsupportedSchema
	}
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	size := framePrefixBytes + 8 + len(raw) + frameCommitBytes
	if size > int(outputquota.MaxControlRecordBytes) {
		return nil, errors.New("encoded quota control exceeds 16 KiB")
	}
	out := make([]byte, size)
	length := uint64(8 + len(raw))
	binary.BigEndian.PutUint64(out[:8], length)
	binary.BigEndian.PutUint64(out[8:16], ^length)
	body := out[framePrefixBytes : size-frameCommitBytes]
	copy(body[:4], frameMagic[:])
	binary.BigEndian.PutUint32(body[4:8], QuotaSchemaVersion)
	copy(body[8:], raw)
	digest := digestRecord(out[:16], body)
	copy(out[16:48], digest[:])
	copy(out[size-frameCommitBytes:], frameCommitMagic[:])
	copy(out[size-frameCommitBytes+8:], digest[:])
	return out, nil
}

// decodeQuotaControl rejects ambiguous JSON and binds the complete exact typed vocabulary.
func decodeQuotaControl(body []byte) (any, error) {
	if len(body) < 8 || framePrefixBytes+len(body)+frameCommitBytes > int(outputquota.MaxControlRecordBytes) || string(body[:4]) != string(frameMagic[:]) || binary.BigEndian.Uint32(body[4:8]) != QuotaSchemaVersion {
		return nil, ErrCorrupt
	}
	var kind struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(body[8:], &kind); err != nil {
		return nil, err
	}
	var value any
	switch kind.Kind {
	case "policy":
		value = &QuotaPolicyRecord{}
	case "truncated":
		value = &QuotaTruncationRecord{}
	case "final":
		value = &QuotaFinalRecord{}
	default:
		return nil, ErrUnsupportedSchema
	}
	if err := strictjson.Decode(body[8:], value); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var supplied, expected any
	for _, v := range []struct {
		raw    []byte
		target *any
	}{{body[8:], &supplied}, {canonical, &expected}} {
		d := json.NewDecoder(bytes.NewReader(v.raw))
		d.UseNumber()
		if err := d.Decode(v.target); err != nil {
			return nil, err
		}
	}
	if !reflect.DeepEqual(supplied, expected) {
		return nil, errors.New("quota control requires every canonical non-null field")
	}
	switch v := value.(type) {
	case *QuotaPolicyRecord:
		err = v.Validate()
	case *QuotaTruncationRecord:
		err = v.validate()
	case *QuotaFinalRecord:
		err = v.Validate()
	}
	if err != nil {
		return nil, err
	}
	return value, nil
}
