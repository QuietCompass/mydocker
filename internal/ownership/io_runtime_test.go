package ownership

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
)

// ioRuntimeIntentFixture builds a complete historical v1 intent, then adds
// an explicitly separate v2 runtime mount join; no live kernel fact is claimed.
func ioRuntimeIntentFixture(t *testing.T, version uint32) IOIntent {
	t.Helper()
	owner, err := NewOwnerKey("io-runtime-create", operation.Target{Kind: operation.TargetContainer, ID: "io-container"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	object := IOObjectIdentity{Device: 1, Inode: 2, MountID: 3, UniqueMountID: 4, Mode: 0o40700}
	source := object
	source.Inode = 5
	source.Mode = 0o100600
	target := source
	target.MountID = 6
	target.UniqueMountID = 7
	policy := domain.IOPolicy{Profile: domain.ProfileManagedOCIIOV1, ReadBytesPerSecond: domain.IOScalar{Value: 1024}, WriteBytesPerSecond: domain.IOScalar{Value: 1024}, ReadIOPS: domain.IOScalar{Value: 4}, WriteIOPS: domain.IOScalar{Value: 4}}
	policyHash, _ := policy.EvidenceDigest()
	raw := "20 1 0:40 / / rw - overlay overlay rw\n"
	hash := sha256.Sum256([]byte(raw))
	digest := strings.Repeat("a", 64)
	v := IOIntent{SchemaVersion: version, Owner: owner, SandboxID: "io-sandbox", AttemptID: "io-attempt", Policy: policy, PolicySHA256: policyHash, BootID: "11111111-1111-4111-8111-111111111111", InitReceiptSHA256: digest, CgroupReceiptSHA256: digest, RootfsReceiptSHA256: digest, RootfsPreparationSHA256: digest, Cgroup: object, HostMountNamespace: WorkspaceNamespaceIdentity{Device: 1, Inode: 8}, MountNamespace: WorkspaceNamespaceIdentity{Device: 1, Inode: 9}, OverlayRoot: IOObjectIdentity{Device: 40, Inode: 42, MountID: 40, UniqueMountID: 4040, Mode: 0o40755}, Root: IOObjectIdentity{Device: 40, Inode: 42, MountID: 41, UniqueMountID: 4141, Mode: 0o40755}, MountInfo: raw, MountInfoSHA256: hex.EncodeToString(hash[:]), DNS: IODNSOrigin{RuntimeDirectory: object, Source: source, Target: target}}
	for _, role := range []string{"lower", "runtime", "upper", "work"} {
		v.Sources = append(v.Sources, IOSourceIdentity{Role: role, Object: object, FilesystemUUID: strings.Repeat("b", 32), MountSHA256: digest, DiskMajor: 8, DiskSequence: 1, SysfsDevice: 1, SysfsInode: 2, SysfsPath: "/sys/devices/pci/test"})
	}
	if version == 2 {
		alias := object
		alias.MountID = 30
		alias.UniqueMountID = 300
		v.Sources[1].Object = alias
		v.RuntimeJoin = &IORuntimeJoin{Original: object, HostAlias: alias, FilesystemUUID: strings.Repeat("b", 32)}
	}
	if err := v.Validate(); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestIORuntimeIntentVersions preserves v1 history byte-for-byte while v2
// requires a complete original/alias join and isolates every cloned pointer.
func TestIORuntimeIntentVersions(t *testing.T) {
	for _, version := range []uint32{1, 2} {
		value := ioRuntimeIntentFixture(t, version)
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var decoded IOIntent
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		after, _ := json.Marshal(decoded)
		if !bytes.Equal(raw, after) {
			t.Fatal("history changed on reload")
		}
		if version == 1 {
			if bytes.Contains(raw, []byte("runtime_join")) {
				t.Fatal("old intent acquired a new field")
			}
			continue
		}
		clone := decoded.Clone()
		clone.RuntimeJoin.Original.Inode++
		if decoded.RuntimeJoin.Original.Inode == clone.RuntimeJoin.Original.Inode {
			t.Fatal("clone aliases runtime original")
		}
	}
}

// TestIORuntimeIntentRejectsBrokenJoins tests every cross-namespace join field,
// including null, absent and version-confused bytes, without relaxing old v1.
func TestIORuntimeIntentRejectsBrokenJoins(t *testing.T) {
	changes := map[string]func(*IOIntent){
		"missing":         func(v *IOIntent) { v.RuntimeJoin = nil },
		"v1 with join":    func(v *IOIntent) { v.SchemaVersion = 1 },
		"unknown version": func(v *IOIntent) { v.SchemaVersion = 3 },
		"same mount":      func(v *IOIntent) { v.RuntimeJoin.HostAlias.MountID = v.RuntimeJoin.Original.MountID },
		"same unique":     func(v *IOIntent) { v.RuntimeJoin.HostAlias.UniqueMountID = v.RuntimeJoin.Original.UniqueMountID },
		"inode":           func(v *IOIntent) { v.RuntimeJoin.HostAlias.Inode++ },
		"uid":             func(v *IOIntent) { v.RuntimeJoin.Original.UID++ },
		"generation":      func(v *IOIntent) { v.RuntimeJoin.Generation++ },
		"uuid":            func(v *IOIntent) { v.RuntimeJoin.FilesystemUUID = strings.Repeat("c", 32) },
		"original":        func(v *IOIntent) { v.RuntimeJoin.Original.UniqueMountID++ },
		"alias":           func(v *IOIntent) { v.RuntimeJoin.HostAlias.UniqueMountID++ },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			v := ioRuntimeIntentFixture(t, 2)
			change(&v)
			if v.Validate() == nil {
				t.Fatal("broken join accepted")
			}
		})
	}
	raw, _ := json.Marshal(ioRuntimeIntentFixture(t, 2))
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"generation", "original", "host_alias", "filesystem_uuid"} {
		t.Run("missing-"+field, func(t *testing.T) {
			var join map[string]json.RawMessage
			if err := json.Unmarshal(fields["runtime_join"], &join); err != nil {
				t.Fatal(err)
			}
			delete(join, field)
			bad, _ := json.Marshal(join)
			var result IORuntimeJoin
			if json.Unmarshal(bad, &result) == nil {
				t.Fatal("omitted join observation accepted")
			}
		})
	}
	fields["runtime_join"] = json.RawMessage("null")
	bad, _ := json.Marshal(fields)
	var result IOIntent
	if json.Unmarshal(bad, &result) == nil {
		t.Fatal("null join accepted")
	}
}
