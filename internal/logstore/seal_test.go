package logstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/operation"
	"mydocker/internal/ownership"
)

// testSealRequest builds an exact Container-create binding without consulting a host process.
func testSealRequest(t *testing.T) SealRequest {
	t.Helper()
	identity := testIdentity()
	owner, err := ownership.NewOwnerKey("op-seal-create", operation.Target{Kind: operation.TargetContainer, ID: string(identity.ContainerID)}, 1)
	if err != nil {
		t.Fatal(err)
	}
	return SealRequest{Owner: owner, Identity: identity, WrapperEvidenceSHA256: strings.Repeat("a", 64), TerminalSHA256: strings.Repeat("b", 64)}
}

// TestSealMixedStreamsAndEmpty verifies identity, exact raw history, zero output, pagination and immutable replay across reopen.
func TestSealMixedStreamsAndEmpty(t *testing.T) {
	for _, empty := range []bool{true, false} {
		t.Run(map[bool]string{true: "empty", false: "mixed"}[empty], func(t *testing.T) {
			path := newLogPath(t)
			request := testSealRequest(t)
			store := openTestStore(t, path, request.Identity)
			if !empty {
				for _, item := range []struct {
					stream  Stream
					payload string
				}{{StreamStdout, "a\x00b"}, {StreamStderr, "xyz"}, {StreamStdout, "tail"}} {
					if _, err := store.Append(item.stream, []byte(item.payload)); err != nil {
						t.Fatal(err)
					}
				}
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			reader, err := OpenReader(path, request.Identity)
			if err != nil {
				t.Fatal(err)
			}
			if proof, err := reader.Completion(context.Background(), request); err != nil || proof != nil {
				t.Fatalf("unsealed = %v, %v", proof, err)
			}
			record, err := store.Seal(request)
			if err != nil {
				t.Fatal(err)
			}
			if err := record.ValidateFor(request); err != nil {
				t.Fatal(err)
			}
			if record.DataBytes != uint64(len(before)) || record.DataSHA256 != payloadDigest(before) {
				t.Fatalf("raw prefix mismatch: %#v", record)
			}
			if empty && (record.FinalCursor != 0 || record.StdoutBytes != 0 || record.StderrBytes != 0) {
				t.Fatalf("empty footer = %#v", record)
			}
			if !empty && (record.FinalCursor != 3 || record.StdoutSequence != 2 || record.StderrSequence != 1 || record.StdoutBytes != 7 || record.StderrBytes != 3) {
				t.Fatalf("mixed footer = %#v", record)
			}
			sealed, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(sealed[:len(before)], before) {
				t.Fatal("seal rewrote v1 bytes")
			}
			bodyLength := int(binary.BigEndian.Uint64(sealed[len(before):]))
			if _, err := decodeFrame(sealed[len(before)+framePrefixBytes : len(before)+framePrefixBytes+bodyLength]); !errors.Is(err, ErrUnsupportedSchema) {
				t.Fatalf("old decoder accepted seal: %v", err)
			}
			if again, err := store.Seal(request); err != nil || again != record {
				t.Fatalf("same seal replay = %#v, %v", again, err)
			}
			if _, err := store.Append(StreamStdout, []byte("late")); !errors.Is(err, ErrSealed) {
				t.Fatalf("late append = %v", err)
			}
			wrong := request
			wrong.TerminalSHA256 = strings.Repeat("c", 64)
			if _, err := store.Seal(wrong); !errors.Is(err, ErrIdentityMismatch) {
				t.Fatalf("different terminal replay = %v", err)
			}
			if proof, err := reader.Completion(context.Background(), wrong); !errors.Is(err, ErrIdentityMismatch) || proof != nil {
				t.Fatalf("wrong completion = %v, %v", proof, err)
			}
			proof, err := reader.Completion(context.Background(), request)
			if err != nil || proof == nil || *proof != record {
				t.Fatalf("completion = %v, %v", proof, err)
			}
			frames, err := reader.Read(0, 1)
			if err != nil || (empty && len(frames) != 0) || (!empty && (len(frames) != 1 || frames[0].Cursor != 1)) {
				t.Fatalf("sealed pagination = %v, %v", frames, err)
			}
			closeTestStore(t, store)
			reopened := openTestStore(t, path, request.Identity)
			defer closeTestStore(t, reopened)
			if _, err := reopened.Append(StreamStderr, []byte("late")); !errors.Is(err, ErrSealed) {
				t.Fatalf("reopened append = %v", err)
			}
			if again, err := reopened.Seal(request); err != nil || again != record {
				t.Fatalf("reopened replay = %v, %v", again, err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, sealed) {
				t.Fatal("read/reopen/replay changed sealed bytes", err)
			}
		})
	}
}

// TestSealRecognizableFailuresPreserveBytes verifies failure never converts a sealing tail back into an appendable log.
func TestSealRecognizableFailuresPreserveBytes(t *testing.T) {
	for _, item := range []struct {
		name                 string
		writeLimit, failSync int
		complete             bool
	}{
		{"partial prefix", 5, 0, false}, {"recognized header", framePrefixBytes + 8, 0, false},
		{"prepared sync", -1, 2, false}, {"commit sync", -1, 3, true},
	} {
		t.Run(item.name, func(t *testing.T) {
			path := newLogPath(t)
			request := testSealRequest(t)
			primitives := &faultPrimitives{base: osFilePrimitives{}, writeLimit: item.writeLimit, failSyncAt: item.failSync}
			store := openTestStore(t, path, request.Identity, WithFilePrimitives(primitives))
			reader, err := OpenReader(path, request.Identity)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Seal(request); !errors.Is(err, ErrSealUnavailable) {
				t.Fatalf("seal failure = %v", err)
			}
			if proof, err := reader.Completion(context.Background(), request); !errors.Is(err, ErrReadUnavailable) || proof != nil {
				t.Fatalf("unpublished completion = %v, %v", proof, err)
			}
			if _, err := store.Append(StreamStdout, []byte("retry")); !errors.Is(err, ErrSealed) {
				t.Fatalf("append after seal failure = %v", err)
			}
			if _, err := store.Seal(request); !errors.Is(err, ErrSealUnavailable) {
				t.Fatalf("retry uncertain seal = %v", err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			closeTestStore(t, store)
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("Close removed seal bytes: %v", err)
			}
			if item.complete {
				proof, err := reader.Completion(context.Background(), request)
				if err != nil || proof == nil {
					t.Fatalf("fresh synchronization did not recover complete footer: %v", err)
				}
			} else if item.writeLimit != 5 {
				if reopened, err := Open(path, request.Identity); reopened != nil || !errors.Is(err, ErrSealIncomplete) {
					t.Fatalf("partial seal reopened: %v, %v", reopened, err)
				}
				after, _ := os.ReadFile(path)
				if !bytes.Equal(before, after) {
					t.Fatal("recovery truncated recognizable seal")
				}
			}
		})
	}
}

// TestSealRejectsSuffixAndResignedDrift verifies every reader scans past a full page and validates the exact final prefix.
func TestSealRejectsSuffixAndResignedDrift(t *testing.T) {
	for _, name := range []string{"short suffix", "second footer", "data after footer", "bad commit", "resigned data digest", "resigned owner"} {
		t.Run(name, func(t *testing.T) {
			path := newLogPath(t)
			request := testSealRequest(t)
			store := openTestStore(t, path, request.Identity)
			if _, err := store.Append(StreamStdout, []byte("one")); err != nil {
				t.Fatal(err)
			}
			record, err := store.Seal(request)
			if err != nil {
				t.Fatal(err)
			}
			closeTestStore(t, store)
			reader, err := OpenReader(path, request.Identity)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := encodeSeal(record)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "short suffix":
				appendRaw(t, path, []byte{1})
			case "second footer":
				appendRaw(t, path, encoded)
			case "data after footer":
				frame, err := encodeFrame(newFrame(request.Identity, StreamStdout, 2, 2, []byte("two")))
				if err != nil {
					t.Fatal(err)
				}
				appendRaw(t, path, frame)
			case "bad commit":
				mutateAt(t, path, int64(record.DataBytes)+int64(len(encoded))-8, func(value []byte) { value[0] ^= 1 })
			case "resigned data digest", "resigned owner":
				if name == "resigned data digest" {
					record.DataSHA256 = strings.Repeat("d", 64)
				} else {
					record.Request.Owner, err = ownership.NewOwnerKey("op-other-owner", request.Owner.Target, 1)
					if err != nil {
						t.Fatal(err)
					}
				}
				record.ChecksumSHA256, _ = sealChecksum(record)
				encoded, err = encodeSeal(record)
				if err != nil {
					t.Fatal(err)
				}
				payload, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, append(payload[:int(record.DataBytes)], encoded...), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if proof, err := reader.Completion(context.Background(), request); err == nil || proof != nil {
				t.Fatalf("invalid completion = %v, %v", proof, err)
			}
			if name != "resigned owner" {
				if _, err := reader.Read(0, 1); err == nil {
					t.Fatal("page hid malformed suffix/footer")
				}
				before, _ := os.ReadFile(path)
				if reopened, err := Open(path, request.Identity); reopened != nil || err == nil {
					t.Fatalf("writer recovered corrupt footer: %v", err)
				}
				after, _ := os.ReadFile(path)
				if !bytes.Equal(before, after) {
					t.Fatal("writer truncated invalid footer")
				}
			}
		})
	}
}

// TestSealStrictJSONRejectsMissingNullAndAmbiguity verifies authenticated zero-valued fields cannot disappear through typed decoding.
func TestSealStrictJSONRejectsMissingNullAndAmbiguity(t *testing.T) {
	path := newLogPath(t)
	request := testSealRequest(t)
	store := openTestStore(t, path, request.Identity)
	record, err := store.Seal(request)
	if err != nil {
		t.Fatal(err)
	}
	closeTestStore(t, store)
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name string
		raw  []byte
	}{
		{"missing zero", bytes.Replace(encoded, []byte(`"stdout_bytes":0,`), nil, 1)},
		{"null zero", bytes.Replace(encoded, []byte(`"stdout_bytes":0`), []byte(`"stdout_bytes":null`), 1)},
		{"null request", bytes.Replace(encoded, []byte(`"request":{`), []byte(`"request":null,"discard":{`), 1)},
		{"missing nested", bytes.Replace(encoded, []byte(`"generation":1,`), nil, 1)},
		{"case alias", bytes.Replace(encoded, []byte(`"stdout_bytes"`), []byte(`"Stdout_Bytes"`), 1)},
		{"duplicate", bytes.Replace(encoded, []byte(`"stdout_bytes":0`), []byte(`"stdout_bytes":0,"stdout_bytes":0`), 1)},
		{"unknown", bytes.Replace(encoded, []byte(`"stdout_bytes":0`), []byte(`"unexpected":0,"stdout_bytes":0`), 1)},
		{"trailing", append(append([]byte(nil), encoded...), []byte(` {}`)...)},
	} {
		t.Run(item.name, func(t *testing.T) {
			if bytes.Equal(item.raw, encoded) {
				t.Fatal("mutation did not affect fixture")
			}
			body := make([]byte, 8)
			copy(body[:4], frameMagic[:])
			binary.BigEndian.PutUint32(body[4:], SealSchemaVersion)
			body = append(body, item.raw...)
			if _, err := decodeSeal(body); err == nil {
				t.Fatal("accepted malformed footer JSON")
			}
		})
	}
	if clone := record.Clone(); !reflect.DeepEqual(clone, record) {
		t.Fatal("Clone changed value")
	}
	for _, path := range [][]string{
		{"schema_version"}, {"request"}, {"final_cursor"}, {"stdout_sequence"}, {"stderr_sequence"}, {"stdout_bytes"}, {"stderr_bytes"}, {"data_bytes"}, {"data_sha256"}, {"checksum_sha256"},
		{"request", "owner"}, {"request", "identity"}, {"request", "wrapper_evidence_sha256"}, {"request", "terminal_sha256"},
		{"request", "identity", "container_id"}, {"request", "identity", "attempt_id"},
		{"request", "owner", "operation_id"}, {"request", "owner", "target"}, {"request", "owner", "generation"}, {"request", "owner", "token"},
		{"request", "owner", "target", "kind"}, {"request", "owner", "target", "id"},
	} {
		for _, missing := range []bool{false, true} {
			t.Run(strings.Join(path, "/")+map[bool]string{false: "-null", true: "-missing"}[missing], func(t *testing.T) {
				var raw map[string]any
				decoder := json.NewDecoder(bytes.NewReader(encoded))
				decoder.UseNumber()
				if err := decoder.Decode(&raw); err != nil {
					t.Fatal(err)
				}
				object := raw
				for _, key := range path[:len(path)-1] {
					object = object[key].(map[string]any)
				}
				key := path[len(path)-1]
				if _, found := object[key]; !found {
					t.Fatalf("fixture lacks canonical field %s", key)
				}
				if missing {
					delete(object, key)
				} else {
					object[key] = nil
				}
				payload, err := json.Marshal(raw)
				if err != nil {
					t.Fatal(err)
				}
				body := make([]byte, 8)
				copy(body, frameMagic[:])
				binary.BigEndian.PutUint32(body[4:], SealSchemaVersion)
				if _, err := decodeSeal(append(body, payload...)); err == nil {
					t.Fatal("accepted incomplete canonical footer")
				}
			})
		}
	}
}

// TestSealSerializesConcurrentAppend verifies a racing append is wholly before the unique seal or rejected without changing it.
func TestSealSerializesConcurrentAppend(t *testing.T) {
	store := openTestStore(t, newLogPath(t), testIdentity())
	defer closeTestStore(t, store)
	request := testSealRequest(t)
	start := make(chan struct{})
	var wait sync.WaitGroup
	results := make(chan error, 16)
	for index := 0; index < 16; index++ {
		wait.Add(1)
		go func() { defer wait.Done(); <-start; _, err := store.Append(StreamStdout, []byte("x")); results <- err }()
	}
	close(start)
	record, err := store.Seal(request)
	if err != nil {
		t.Fatal(err)
	}
	wait.Wait()
	close(results)
	var accepted uint64
	for err := range results {
		if err == nil {
			accepted++
		} else if !errors.Is(err, ErrSealed) {
			t.Fatalf("append race = %v", err)
		}
	}
	if record.StdoutSequence != accepted || record.StdoutBytes != accepted {
		t.Fatalf("seal omitted/added racing appends: %#v, %d", record, accepted)
	}
}

// TestSealLegacyFrameGolden preserves the exact pre-footer v1 binary format, including binary payload and commit marker.
func TestSealLegacyFrameGolden(t *testing.T) {
	frame := newFrame(testIdentity(), StreamStdout, 1, 1, []byte("v1\x00golden"))
	encoded, err := encodeFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	const expected = "2f78495c33d421fc86f1230fec5bb321b8616b8de28acfce40f5510aa0e35aa2"
	if len(encoded) != 189 || payloadDigest(encoded) != expected {
		t.Fatalf("v1 record bytes changed: size=%d sha=%s", len(encoded), payloadDigest(encoded))
	}
}

// TestSealCounterAndBindingValidation rejects independently resigned impossible inventories and foreign ownership.
func TestSealCounterAndBindingValidation(t *testing.T) {
	store := openTestStore(t, newLogPath(t), testIdentity())
	defer closeTestStore(t, store)
	request := testSealRequest(t)
	record, err := store.Seal(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name   string
		change func(*SealRecord)
	}{
		{"cursor sum", func(r *SealRecord) { r.FinalCursor = 1 }},
		{"sequence overflow", func(r *SealRecord) { r.StdoutSequence = math.MaxUint64; r.StderrSequence = 1 }},
		{"bytes without sequence", func(r *SealRecord) { r.StdoutBytes = 1 }},
		{"sequence without bytes", func(r *SealRecord) { r.StdoutSequence = 1; r.FinalCursor = 1 }},
		{"payload overflow", func(r *SealRecord) {
			r.StdoutBytes = math.MaxUint64
			r.StderrBytes = 1
			r.StdoutSequence = 1
			r.StderrSequence = 1
			r.FinalCursor = 2
		}},
		{"raw byte mismatch", func(r *SealRecord) { r.DataBytes = 1 }},
		{"empty hash", func(r *SealRecord) { r.DataSHA256 = strings.Repeat("c", 64) }},
		{"uppercase digest", func(r *SealRecord) { r.Request.TerminalSHA256 = strings.Repeat("A", 64) }},
		{"owner target", func(r *SealRecord) {
			r.Request.Owner, _ = ownership.NewOwnerKey("op-foreign", operation.Target{Kind: operation.TargetContainer, ID: "another-container"}, 1)
		}},
	} {
		t.Run(item.name, func(t *testing.T) {
			copy := record
			item.change(&copy)
			copy.ChecksumSHA256, _ = sealChecksum(copy)
			if err := copy.Validate(); err == nil {
				t.Fatal("accepted resigned invalid inventory")
			}
		})
	}
}

// sealWriteFaultFile injects either a torn commit marker or a lying successful write for independent readback tests.
type sealWriteFaultFile struct {
	File
	writes  int
	noWrite bool
}

// Write reports a controlled failure only during sealing; all test bytes remain inside a private temporary file.
func (file *sealWriteFaultFile) Write(payload []byte) (int, error) {
	file.writes++
	if file.noWrite {
		return len(payload), nil
	}
	if file.writes == 2 {
		n, err := file.File.Write(payload[:8])
		return n, errors.Join(errInjectedWrite, err)
	}
	return file.File.Write(payload)
}

// TestSealTornMarkerAndLyingWrite verifies neither successful syscalls nor Close can manufacture a complete footer.
func TestSealTornMarkerAndLyingWrite(t *testing.T) {
	for _, noWrite := range []bool{false, true} {
		t.Run(map[bool]string{false: "torn marker", true: "lying write"}[noWrite], func(t *testing.T) {
			path := newLogPath(t)
			store := openTestStore(t, path, testIdentity())
			store.file = &sealWriteFaultFile{File: store.file, noWrite: noWrite}
			if _, err := store.Seal(testSealRequest(t)); !errors.Is(err, ErrSealUnavailable) {
				t.Fatalf("seal = %v", err)
			}
			before, _ := os.ReadFile(path)
			closeTestStore(t, store)
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("Close rewrote failed seal")
			}
			if !noWrite {
				if reopened, err := Open(path, testIdentity()); reopened != nil || !errors.Is(err, ErrSealIncomplete) {
					t.Fatalf("torn marker recovery = %v, %v", reopened, err)
				}
			}
		})
	}
}
