package snapshot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/storagequota"
)

// quotaControlFixture writes only an ordinary private control directory and
// canonical records. Its explicit fake ext4 facts validate wire contracts, not
// live directory ownership or kernel quota enforcement.
func quotaControlFixture(t *testing.T, births int, prepared bool) (*FileSnapshotter, *stableControl) {
	t.Helper()
	snapshotter, _, _ := newTestSnapshotter(t)
	owner, err := ownership.NewOwnerKey("quota-control-operation", operation.Target{Kind: operation.TargetContainer, ID: "quota-control-container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := storagequota.Resolve(storagequota.AttemptUpperWork, storagequota.Limits{AllocatedBytes: storagequota.MinAllocatedBytes, Inodes: storagequota.MinInodes})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(map[string]string{"create": "quota-control"})
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(snapshotter.intentRoot, snapshotDirectoryName(owner.Token))
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	identity, err := directoryIdentity(directory, ".")
	if err != nil {
		t.Fatal(err)
	}
	reservation := storagequota.Reservation{SchemaVersion: 3,
		Config: storagequota.ManagerConfig{ManagerID: strings.Repeat("ab", 32), FirstProjectID: 101, LastProjectID: 103},
		Root:   storagequota.FilesystemRootIdentity{FilesystemUUID: strings.Repeat("12", 16), Inode: 2, Generation: 0}, ProjectID: 101,
		Intent: storagequota.AllocationIntent{OperationID: owner.OperationID, Target: owner.Target, Generation: 1, OwnerToken: owner.Token,
			RequestFingerprint: fingerprint, SandboxID: "quota-control-sandbox", AttemptID: "quota-control-attempt", Policy: policy}}
	reservation.Epoch.BootID = "abcdef01-2345-6789-abcd-ef0123456789"
	reservation.Epoch.Device, reservation.Epoch.MountID, reservation.Epoch.UniqueMountID = identity.Device, 456, 789
	stage, err := newStagingName(owner.Token)
	if err != nil {
		t.Fatal(err)
	}
	control := &stableControl{Directory: directory, Quota: &quotaControl{}, Intent: snapshotCreateIntent{SchemaVersion: 2,
		Profile: storagequota.Profile, SnapshotKey: owner.Token, ParentChainID: testChainID, AttemptID: domain.AttemptID(reservation.Intent.AttemptID),
		StagingName: stage, Control: identity, Quota: &reservation}}
	control.Intent.Checksum, err = checksumJSON(control.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveJSON(filepath.Join(directory, "intent.json"), control.Intent); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < births; index++ {
		fresh := quotaFreshRecord{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum, Directory: storagequota.FreshDirectoryFacts{
			FilesystemUUID: reservation.Root.FilesystemUUID, Identity: storagequota.DirectoryIdentity{Inode: identity.Inode + uint64(index) + 1, Generation: 0},
			Device: reservation.Epoch.Device, MountID: reservation.Epoch.MountID, UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()),
			Mode: unix.S_IFDIR | 0o700, ProjectID: 0, Flags: uint32(0x20 << index)}}
		fresh.Checksum, err = checksumJSON(fresh)
		if err != nil {
			t.Fatal(err)
		}
		control.Quota.Fresh[index] = &fresh
		if err := writeExclusiveJSON(filepath.Join(directory, stableFreshName(index)), fresh); err != nil {
			t.Fatal(err)
		}
	}
	if prepared {
		binding, err := quotaDirectoryBinding(control)
		if err != nil {
			t.Fatal(err)
		}
		checkpoint := quotaPreparedRecord{SchemaVersion: 1, IntentChecksum: control.Intent.Checksum,
			Authority: storagequota.DirectoryAuthority{SchemaVersion: 1, Reservation: reservation, Binding: binding}}
		checkpoint.Checksum, err = checksumJSON(checkpoint)
		if err != nil {
			t.Fatal(err)
		}
		control.Quota.Prepared = &checkpoint
		if err := writeExclusiveJSON(filepath.Join(directory, "quota-prepared.json"), checkpoint); err != nil {
			t.Fatal(err)
		}
	}
	return snapshotter, control
}

// replaceQuotaControlRecord injects a whole replacement into an ordinary test
// control file; production exclusive-write behavior is deliberately not reused.
func replaceQuotaControlRecord(t *testing.T, control *stableControl, name string, value any) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(control.Directory, name), append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestQuotaControlReadsOriginalPrefixesAndPrepared checks generation/project
// zero, complete ordered fresh graphs, checkpoint binding and durable exact reread.
func TestQuotaControlReadsOriginalPrefixesAndPrepared(t *testing.T) {
	for births := 0; births <= 3; births++ {
		t.Run(fmt.Sprintf("births_%d", births), func(t *testing.T) {
			s, control := quotaControlFixture(t, births, births == 3)
			actual, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey)
			if err != nil || !reflect.DeepEqual(actual, control) {
				t.Fatalf("original prefix changed while reading: %v", err)
			}
			binding, err := quotaDirectoryBinding(actual)
			if births != 3 {
				if !errors.Is(err, ErrPending) || binding != (storagequota.DirectoryBinding{}) {
					t.Fatalf("partial births produced quota authority: %#v, %v", binding, err)
				}
			} else {
				freshDigest, digestErr := checksumJSON(control.Quota.Fresh)
				if err != nil || digestErr != nil || binding.ParentOwnerSHA256 != control.Intent.Checksum || binding.FreshJournalSHA256 != freshDigest || binding.Parent != control.Quota.Fresh[0].Directory.Identity || binding.Leaves[1].Identity != control.Quota.Fresh[2].Directory.Identity {
					t.Fatalf("prepared authority lost original evidence: %#v, %v", binding, err)
				}
			}
			if err := s.syncStableControl(control); err != nil {
				t.Fatalf("exact quota controls failed durable reread: %v", err)
			}
		})
	}
}

// TestQuotaControlPreservesHistoricalIntentBytes pins the old field order and
// checksum projection while rejecting even null new vocabulary in schema 1.
func TestQuotaControlPreservesHistoricalIntentBytes(t *testing.T) {
	key := "legacy-quota-control"
	stage := "snapshot-" + snapshotDirectoryName(key) + "-" + strings.Repeat("a", 32)
	base := fmt.Sprintf("{\"schema_version\":1,\"profile\":\"unbounded-v1\",\"snapshot_key\":%q,\"parent_chain_id\":%q,\"attempt_id\":\"legacy-attempt\",\"staging_name\":%q,\"control\":{\"name\":\".\",\"device\":1,\"inode\":3},\"checksum\":\"\"}", key, testChainID, stage)
	digest := sha256.Sum256([]byte(base))
	expected := strings.Replace(base, "\"checksum\":\"\"", "\"checksum\":\""+hex.EncodeToString(digest[:])+"\"", 1)
	var intent snapshotCreateIntent
	if err := json.Unmarshal([]byte(expected), &intent); err != nil {
		t.Fatal(err)
	}
	if err := validateCreateIntent(intent); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(intent)
	if err != nil || string(encoded) != expected {
		t.Fatalf("historical intent wire changed: %s, %v", encoded, err)
	}
	for _, quota := range []string{"null", "{}"} {
		path := filepath.Join(t.TempDir(), "intent.json")
		payload := strings.Replace(expected, "\"checksum\":", "\"quota\":"+quota+",\"checksum\":", 1)
		if err := os.WriteFile(path, []byte(payload+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := readStableJSON(path, &snapshotCreateIntent{}); err == nil {
			t.Fatalf("old intent accepted quota %s", quota)
		}
	}
}

// TestQuotaControlRejectsRehashedForeignIntent checks profile, scope, Attempt
// and filesystem bindings independently from the intent's recomputed checksum.
func TestQuotaControlRejectsRehashedForeignIntent(t *testing.T) {
	mutations := map[string]func(*snapshotCreateIntent){
		"unknown schema":   func(i *snapshotCreateIntent) { i.SchemaVersion = 4 },
		"legacy schema":    func(i *snapshotCreateIntent) { i.SchemaVersion = 1 },
		"unbounded":        func(i *snapshotCreateIntent) { i.Profile = stableCreationProfile },
		"missing quota":    func(i *snapshotCreateIntent) { i.Quota = nil },
		"Attempt mismatch": func(i *snapshotCreateIntent) { i.AttemptID = "another-attempt" },
		"scope mismatch":   func(i *snapshotCreateIntent) { i.Quota.Intent.Policy.Scope = storagequota.WorkspaceData },
		"foreign device":   func(i *snapshotCreateIntent) { i.Control.Device++ },
		"allocator root":   func(i *snapshotCreateIntent) { i.Control.Inode = i.Quota.Root.Inode },
		"owner missing":    func(i *snapshotCreateIntent) { i.Quota.Intent.OwnerToken = "" },
		"epoch missing":    func(i *snapshotCreateIntent) { i.Quota.Epoch.UniqueMountID = 0 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			s, control := quotaControlFixture(t, 0, false)
			mutate(&control.Intent)
			control.Intent.Checksum = ""
			control.Intent.Checksum, _ = checksumJSON(control.Intent)
			replaceQuotaControlRecord(t, control, "intent.json", control.Intent)
			if _, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey); err == nil {
				t.Fatal("rehashed foreign intent was accepted")
			}
		})
	}
}

// TestQuotaControlBindsSnapshotKeyToReservationOwner rejects another correctly
// staged and rehashed key without relying on a mismatched control-directory name.
func TestQuotaControlBindsSnapshotKeyToReservationOwner(t *testing.T) {
	_, control := quotaControlFixture(t, 0, false)
	intent := control.Intent
	intent.SnapshotKey += "-another-key"
	stage, err := newStagingName(intent.SnapshotKey)
	if err != nil {
		t.Fatal(err)
	}
	intent.StagingName = stage
	intent.Checksum = ""
	intent.Checksum, err = checksumJSON(intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateCreateIntent(intent); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("another key reused the original reservation owner: %v", err)
	}
}

// TestQuotaControlRejectsBirthSubstitution checks complete original facts and
// prior birth order even when a substituted record has a self-consistent checksum.
func TestQuotaControlRejectsBirthSubstitution(t *testing.T) {
	mutations := map[string]func(*stableControl, *quotaFreshRecord){
		"schema":       func(_ *stableControl, f *quotaFreshRecord) { f.SchemaVersion++ },
		"intent":       func(_ *stableControl, f *quotaFreshRecord) { f.IntentChecksum = strings.Repeat("f", 64) },
		"uuid":         func(_ *stableControl, f *quotaFreshRecord) { f.Directory.FilesystemUUID = strings.Repeat("34", 16) },
		"device":       func(_ *stableControl, f *quotaFreshRecord) { f.Directory.Device++ },
		"mount":        func(_ *stableControl, f *quotaFreshRecord) { f.Directory.MountID++ },
		"uid":          func(_ *stableControl, f *quotaFreshRecord) { f.Directory.UID++ },
		"gid":          func(_ *stableControl, f *quotaFreshRecord) { f.Directory.GID++ },
		"mode":         func(_ *stableControl, f *quotaFreshRecord) { f.Directory.Mode = unix.S_IFDIR | 0o755 },
		"project":      func(_ *stableControl, f *quotaFreshRecord) { f.Directory.ProjectID = 101 },
		"inheritance":  func(_ *stableControl, f *quotaFreshRecord) { f.Directory.Flags |= 0x200 },
		"unknown flag": func(_ *stableControl, f *quotaFreshRecord) { f.Directory.Flags |= 0x40000000 },
		"zero inode":   func(_ *stableControl, f *quotaFreshRecord) { f.Directory.Identity.Inode = 0 },
		"root inode":   func(_ *stableControl, f *quotaFreshRecord) { f.Directory.Identity.Inode = 2 },
		"control inode": func(c *stableControl, f *quotaFreshRecord) {
			f.Directory.Identity.Inode = c.Intent.Control.Inode
		},
		"prior inode": func(c *stableControl, f *quotaFreshRecord) {
			f.Directory.Identity.Inode = c.Quota.Fresh[0].Directory.Identity.Inode
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			s, control := quotaControlFixture(t, 2, false)
			fresh := *control.Quota.Fresh[1]
			mutate(control, &fresh)
			fresh.Checksum = ""
			fresh.Checksum, _ = checksumJSON(fresh)
			replaceQuotaControlRecord(t, control, "upper.json", fresh)
			if _, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey); err == nil {
				t.Fatal("substituted quota birth was accepted")
			}
		})
	}
	for _, missing := range []string{"parent.json", "upper.json"} {
		t.Run("missing_"+missing, func(t *testing.T) {
			s, control := quotaControlFixture(t, 3, false)
			if err := os.Remove(filepath.Join(control.Directory, missing)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey); err == nil {
				t.Fatal("out-of-order birth prefix was accepted")
			}
		})
	}
}

// TestQuotaControlRequiresCompleteCanonicalFacts rejects missing zero facts,
// duplicate/unknown keys, null and the old generic birth shape without rewriting.
func TestQuotaControlRequiresCompleteCanonicalFacts(t *testing.T) {
	mutations := map[string]func([]byte) []byte{
		"generation missing": func(p []byte) []byte { return bytes.Replace(p, []byte(",\"generation\":0"), nil, 1) },
		"project missing":    func(p []byte) []byte { return bytes.Replace(p, []byte(",\"project_id\":0"), nil, 1) },
		"unknown field": func(p []byte) []byte {
			return bytes.Replace(p, []byte("{\"schema_version\":"), []byte("{\"other\":0,\"schema_version\":"), 1)
		},
		"duplicate field": func(p []byte) []byte {
			return bytes.Replace(p, []byte("{\"schema_version\":"), []byte("{\"schema_version\":1,\"schema_version\":"), 1)
		},
		"null":       func([]byte) []byte { return []byte("null\n") },
		"no newline": func(p []byte) []byte { return bytes.TrimSuffix(p, []byte("\n")) },
		"old generic birth": func([]byte) []byte {
			return []byte("{\"schema_version\":1,\"intent_checksum\":\"\",\"directory\":{\"name\":\".\",\"device\":1,\"inode\":3},\"initial_mode\":448,\"checksum\":\"\"}\n")
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			s, control := quotaControlFixture(t, 1, false)
			path := filepath.Join(control.Directory, "parent.json")
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			changed := mutate(original)
			if err := os.WriteFile(path, changed, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey); err == nil {
				t.Fatal("partial quota facts were accepted")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, changed) {
				t.Fatal("control read repaired invalid originals")
			}
		})
	}
}

// TestQuotaControlPreparedBindsExactOriginals rejects valid but foreign manager
// authority, changed previously captured generations/flags, and incomplete births.
func TestQuotaControlPreparedBindsExactOriginals(t *testing.T) {
	mutations := map[string]func(*quotaPreparedRecord){
		"record schema": func(p *quotaPreparedRecord) { p.SchemaVersion++ },
		"intent":        func(p *quotaPreparedRecord) { p.IntentChecksum = strings.Repeat("e", 64) },
		"other project": func(p *quotaPreparedRecord) { p.Authority.Reservation.ProjectID++ },
		"owner digest":  func(p *quotaPreparedRecord) { p.Authority.Binding.ParentOwnerSHA256 = strings.Repeat("d", 64) },
		"fresh digest":  func(p *quotaPreparedRecord) { p.Authority.Binding.FreshJournalSHA256 = strings.Repeat("d", 64) },
		"generation":    func(p *quotaPreparedRecord) { p.Authority.Binding.Leaves[1].Identity.Generation++ },
		"initial flags": func(p *quotaPreparedRecord) { p.Authority.Binding.Leaves[1].InitialFlags = 0 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			s, control := quotaControlFixture(t, 3, true)
			prepared := *control.Quota.Prepared
			mutate(&prepared)
			prepared.Checksum = ""
			prepared.Checksum, _ = checksumJSON(prepared)
			replaceQuotaControlRecord(t, control, "quota-prepared.json", prepared)
			if _, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey); err == nil {
				t.Fatal("foreign prepared checkpoint was accepted")
			}
		})
	}
	for _, mutate := range []func(*quotaFreshRecord){
		func(f *quotaFreshRecord) { f.Directory.Identity.Generation++ },
		func(f *quotaFreshRecord) { f.Directory.Flags = 0 },
	} {
		s, control := quotaControlFixture(t, 3, true)
		fresh := *control.Quota.Fresh[0]
		mutate(&fresh)
		fresh.Checksum = ""
		fresh.Checksum, _ = checksumJSON(fresh)
		replaceQuotaControlRecord(t, control, "parent.json", fresh)
		if _, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey); err == nil {
			t.Fatal("prepared checkpoint accepted a changed original parent")
		}
	}
	s, control := quotaControlFixture(t, 3, true)
	if err := os.Remove(filepath.Join(control.Directory, "work.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey); err == nil {
		t.Fatal("prepared checkpoint accepted an incomplete birth graph")
	}
}

// TestQuotaControlRejectsCleanupAndCrossProfileRecords ensures the staged-only
// protocol cannot acquire deletion or ordinary publication authority by filenames.
func TestQuotaControlRejectsCleanupAndCrossProfileRecords(t *testing.T) {
	for _, name := range []string{"delete.json", "deleted.json", "metadata.json", "other.json"} {
		t.Run(name, func(t *testing.T) {
			s, control := quotaControlFixture(t, 0, false)
			if err := writeExclusiveJSON(filepath.Join(control.Directory, name), struct{}{}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey); err == nil {
				t.Fatal("quota control accepted unsupported lifecycle vocabulary")
			}
		})
	}
	s, _, _ := newTestSnapshotter(t)
	control, err := s.ensureStableIntent(context.Background(), "unbounded-cross-profile", testChainID, "attempt-unbounded")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveJSON(filepath.Join(control.Directory, "quota-prepared.json"), struct{}{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.readStableControl(context.Background(), control.Intent.SnapshotKey); err == nil {
		t.Fatal("unbounded control accepted quota checkpoint vocabulary")
	}
}
