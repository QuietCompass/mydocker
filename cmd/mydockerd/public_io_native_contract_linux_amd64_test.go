//go:build linux && amd64 && mydocker_rootful

package main

import (
	"encoding/json"
	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"strings"
	"testing"
)

// TestPublicIOPureConfig verifies the native fixture gate using synthetic
// configuration bytes only; it never touches a block device or privileged path.
func TestPublicIOPureConfig(t *testing.T) {
	value := publicIONativeConfig{Schema: 1, Candidate: strings.Repeat("a", 40), VMUUID: "11111111-1111-4111-8111-111111111111", BootID: "22222222-2222-4222-8222-222222222222", RunID: "io-run", EnvironmentID: "io-environment", EvidenceRoot: publicIOEvidenceRoot, ProbeSHA256: strings.Repeat("a", 64), ShimSHA256: strings.Repeat("b", 64), DiskA: publicIONativeDisk{Device: "/dev/vdb1", WholeDevice: "/dev/vdb", FilesystemUUID: "33333333-3333-4333-8333-333333333333", Serial: "io-a"}, DiskB: publicIONativeDisk{Device: "/dev/vdc", WholeDevice: "/dev/vdc", FilesystemUUID: "44444444-4444-4444-8444-444444444444", Serial: "io-b"}}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodePublicIONativeConfig(raw); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*publicIONativeConfig){"missing hash": func(c *publicIONativeConfig) { c.ProbeSHA256 = "" }, "wrong whole": func(c *publicIONativeConfig) { c.DiskA.WholeDevice = c.DiskA.Device }, "alias disk": func(c *publicIONativeConfig) { c.DiskB = c.DiskA }, "wrong evidence": func(c *publicIONativeConfig) { c.EvidenceRoot = "/tmp" }, "bad epoch": func(c *publicIONativeConfig) { c.BootID = "" }, "bad schema": func(c *publicIONativeConfig) { c.Schema = 2 }, "unsafe run": func(c *publicIONativeConfig) { c.RunID = "../run" }} {
		t.Run(name, func(t *testing.T) {
			next := value
			change(&next)
			raw, err := json.Marshal(next)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodePublicIONativeConfig(raw); err == nil {
				t.Fatal("invalid native configuration accepted")
			}
		})
	}
	if _, err := decodePublicIONativeConfig(append([]byte(`{"unknown":1,`), raw[1:]...)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := decodePublicIONativeConfig(append([]byte(`{"schema":1,`), raw[1:]...)); err == nil {
		t.Fatal("duplicate field accepted")
	}
}

// TestPublicIOPureProbeAndCounters rejects partial syscall facts and missing
// device work; no timeout, runtime status or marker can replace this contract.
func TestPublicIOPureProbeAndCounters(t *testing.T) {
	var facts publicIOProbeFacts
	facts.Schema = 1
	facts.UID = 65532
	facts.GID = 65532
	// JSON round-trip constructs the exact required wire shape independently of
	// the separately built probe program, including both cleanup outcomes.
	raw := []byte(`{"schema":1,"uid":65532,"gid":65532,"files":[{"path":"/data/io.bin","flags":16384,"device":10,"inode":11,"write_bytes":65536,"write_calls":16,"read_bytes":65536,"read_calls":16,"data_equal":true,"fsync":true,"closed":true,"unmapped":true,"error":""},{"path":"/workspace/io.bin","flags":16384,"device":20,"inode":21,"write_bytes":65536,"write_calls":16,"read_bytes":65536,"read_calls":16,"data_equal":true,"fsync":true,"closed":true,"unmapped":true,"error":""}]}`)
	var err error
	facts, err = validatePublicIOProbe(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"closed", "unmapped", "read", "write", "direct", "mismatch", "error"} {
		t.Run(field, func(t *testing.T) {
			next := facts
			next.Files = append(next.Files[:0:0], facts.Files...)
			switch field {
			case "closed":
				next.Files[1].Closed = false
			case "unmapped":
				next.Files[0].Unmapped = false
			case "read":
				next.Files[0].ReadBytes--
			case "write":
				next.Files[1].WriteCalls--
			case "direct":
				next.Files[1].Flags &^= unix.O_DIRECT
			case "mismatch":
				next.Files[0].DataEqual = false
			case "error":
				next.Files[1].Error = "close error"
			}
			raw, err := json.Marshal(next)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := validatePublicIOProbe(raw); err == nil {
				t.Fatal("incomplete probe passed")
			}
		})
	}
	for _, replacement := range []string{strings.Replace(string(raw), `,"error":""`, "", 1), strings.Replace(string(raw), `"error":""`, `"error":null`, 1), strings.Replace(string(raw), `"closed":true`, `"closed":null`, 1)} {
		if _, err := validatePublicIOProbe([]byte(replacement)); err == nil {
			t.Fatal("missing/null raw probe fact accepted")
		}
	}
	disks := []cgroupv2.IODevice{{Major: 8, Minor: 16}, {Major: 8, Minor: 32}}
	after := []cgroupv2.IOStat{{Device: disks[0], ReadBytes: 65536, WriteBytes: 65536, ReadIOs: 1, WriteIOs: 1}, {Device: disks[1], ReadBytes: 65536, WriteBytes: 65536, ReadIOs: 1, WriteIOs: 1}}
	if err := publicIOStatsDelta(nil, after, disks); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]cgroupv2.IOStat{nil, after[:1], {{Device: disks[0], ReadBytes: 65536, WriteBytes: 65536, ReadIOs: 1, WriteIOs: 1}, {Device: disks[1], ReadBytes: 65535, WriteBytes: 65536, ReadIOs: 1, WriteIOs: 1}}} {
		if err := publicIOStatsDelta(nil, bad, disks); err == nil {
			t.Fatal("missing per-device work accepted")
		}
	}
	if err := publicIOStatsDelta(nil, append(append([]cgroupv2.IOStat{}, after...), after[0]), disks); err == nil {
		t.Fatal("duplicate final row accepted")
	}
	if err := publicIOStatsDelta([]cgroupv2.IOStat{after[0], after[0]}, after, disks); err == nil {
		t.Fatal("duplicate original row accepted")
	}
	if err := publicIOStatsDelta(nil, after, []cgroupv2.IODevice{disks[0], disks[0]}); err == nil {
		t.Fatal("duplicate disk coverage accepted")
	}
	if err := publicIOStatsDelta(after, after, disks); err == nil {
		t.Fatal("unchanged counters accepted")
	}
}
