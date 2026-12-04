//go:build linux && amd64

package storagequota

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/operation"
)

// originalAllocationSchema2Owner and originalAllocationSchema2Head are literal
// Go-produced schema 2 bytes captured before changing allocationSchema. Their
// ordinary fake device/epoch are synthetic; retaining these originals prevents
// a constant bump from silently weakening old-version rejection coverage.
const originalAllocationSchema2Owner = `{"schema_version":2,"config":{"manager_id":"abababababababababababababababababababababababababababababababab","first_project_id":2147483655,"last_project_id":2147483657},"root":{"filesystem_uuid":"12121212121212121212121212121212","inode":2,"generation":123},"epoch":{"boot_id":"abcdef01-2345-6789-abcd-ef0123456789","device":44,"mount_id":567,"unique_mount_id":9223372036854775809},"revision":1,"parent_checksum":"","next_project_id":2147483655,"allocations":[],"checksum":"c3f7cc9f11a0fba7d85857af3f4ed9a172a54d3b81733189a6b386afa205900e"}
`
const originalAllocationSchema2Head = `{"schema_version":2,"config":{"manager_id":"abababababababababababababababababababababababababababababababab","first_project_id":2147483655,"last_project_id":2147483657},"root":{"filesystem_uuid":"12121212121212121212121212121212","inode":2,"generation":123},"epoch":{"boot_id":"abcdef01-2345-6789-abcd-ef0123456789","device":44,"mount_id":567,"unique_mount_id":9223372036854775809},"revision":3,"parent_checksum":"f67882a4b2100de906ec50c9dd6ca81a18a3ca6aaeeff50938a1fc3bcb644d61","next_project_id":2147483656,"allocations":[{"project_id":2147483655,"intent":{"operation_id":"operation-schema-two","target":{"kind":"workspace","id":"resource-schema-two"},"generation":1,"owner_token":"0e510ceab8ae1544c162463d11fdd932cd5d0472a8e22ca481bafa504278f856","request_fingerprint":{"version":1,"sha256":"cfcaac4219cb7afce389176f87048a0cad2aef4322108601229e93aead3a7b7e"},"sandbox_id":"sandbox-one","attempt_id":"","policy":{"schema_version":1,"profile":"ext4-project-v1","scope":"workspace_data","allocated_bytes":16777216,"inodes":128,"quota_block_bytes":1024,"accounting":"ext4_native_allocated_blocks","soft_limits":false,"overflow_action":"allocation_edquot","execution_guard":"deny_project_mutation_v1"}},"state":"limits_prepared","directories":{"schema_version":0,"parent_owner_sha256":"","fresh_journal_sha256":"","parent":{"inode":0,"generation":0},"leaves":[{"identity":{"inode":0,"generation":0},"initial_flags":0},{"identity":{"inode":0,"generation":0},"initial_flags":0}]}}],"checksum":"ee7d2567aa29fa8985f5d1405111b79ec66295a80d0643a6edaa979f25bb4327"}
`

// TestRetirementOriginalSchema2RejectedUnchanged checks actual old owner/head
// bytes against both reopen and explicit initialization, with no migration.
func TestRetirementOriginalSchema2RejectedUnchanged(t *testing.T) {
	for _, initialize := range []bool{false, true} {
		t.Run(map[bool]string{false: "open", true: "initialize"}[initialize], func(t *testing.T) {
			f := newManagerFixture(t)
			originals := map[string]string{ownerMarkerName: originalAllocationSchema2Owner, journalName: originalAllocationSchema2Head}
			identities := map[string]os.FileInfo{}
			for name, raw := range originals {
				path := filepath.Join(f.path, name)
				if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				identities[name] = info
			}
			if m, err := f.open(initialize); err == nil || m != nil {
				t.Fatal("old schema 2 was adopted or migrated")
			}
			for name, raw := range originals {
				path := filepath.Join(f.path, name)
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(after, []byte(raw)) {
					t.Fatal("old schema 2 bytes changed")
				}
				info, err := os.Stat(path)
				if err != nil || !os.SameFile(info, identities[name]) {
					t.Fatal("old schema 2 inode replaced")
				}
			}
			if f.countKernel(0x80000702) != 0 || f.countKernel(0x80000802) != 0 {
				t.Fatal("old schema reached quota record operations")
			}
			if _, err := os.Stat(filepath.Join(f.path, nextJournalName)); !os.IsNotExist(err) {
				t.Fatal("old schema created successor")
			}
		})
	}
}

// TestRetirementAuthorityRequiresOriginalDirectoryGraph rejects missing, partial
// or foreign graphs for both directory-stage retirement origins independently
// of journal decoding, including the public typed authority validation seam.
func TestRetirementAuthorityRequiresOriginalDirectoryGraph(t *testing.T) {
	for _, state := range []AllocationState{AllocationDirectoriesBound, AllocationDirectoriesPrepared} {
		t.Run(string(state), func(t *testing.T) {
			_, m, r, proof := retirementTestFixture(t, state, AttemptUpperWork)
			authority, err := m.Retire(context.Background(), r, proof)
			if err != nil {
				t.Fatal(err)
			}
			for _, change := range []func(*RetirementAuthority){
				func(a *RetirementAuthority) { a.Retirement.Proof.Directories = DirectoryBinding{} },
				func(a *RetirementAuthority) { a.Retirement.Proof.Directories.Leaves[1] = FreshDirectory{} },
				func(a *RetirementAuthority) { a.Retirement.Proof.Directories.ParentOwnerSHA256 = "" },
				func(a *RetirementAuthority) { a.Retirement.FromState = AllocationRetiring },
				func(a *RetirementAuthority) { a.Retirement.Proof.CleanupFingerprint = operation.RequestFingerprint{} },
				func(a *RetirementAuthority) { a.SchemaVersion++ },
			} {
				altered := authority
				change(&altered)
				if err := altered.Validate(); err == nil {
					t.Fatal("bad retirement authority accepted")
				}
			}
		})
	}
}

// TestRetirementStrictWireRequiresExplicitZeroCheckpoint rejects omitted/null,
// aliased and duplicate new fields even when decoding them would reconstruct
// the original zero values and therefore leave the typed checksum unchanged.
func TestRetirementStrictWireRequiresExplicitZeroCheckpoint(t *testing.T) {
	_, m, _, _ := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
	original, err := json.Marshal(m.journal)
	if err != nil {
		t.Fatal(err)
	}
	zero, err := json.Marshal(RetirementCheckpoint{})
	if err != nil {
		t.Fatal(err)
	}
	field := `"retirement":` + string(zero)
	changes := map[string]string{
		"missing":            strings.Replace(string(original), ","+field, "", 1),
		"null":               strings.Replace(string(original), field, `"retirement":null`, 1),
		"alias":              strings.Replace(string(original), field, `"Retirement":`+string(zero), 1),
		"duplicate":          strings.Replace(string(original), field, field+","+field, 1),
		"from-missing":       strings.Replace(string(original), `"from_state":"",`, "", 1),
		"proof-null":         strings.Replace(string(original), `"proof":`+strings.TrimSuffix(strings.TrimPrefix(string(zero), `{"from_state":"","proof":`), "}"), `"proof":null`, 1),
		"references-missing": strings.Replace(string(original), `,"references_released_sha256":""`, "", 1),
	}
	for name, raw := range changes {
		t.Run(name, func(t *testing.T) {
			if raw == string(original) {
				t.Fatal("mutation did not affect wire")
			}
			path := filepath.Join(m.path, journalName)
			if err := os.WriteFile(path, append([]byte(raw), '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := readJournal(m.root, journalName, m.files, false); err == nil || got.Checksum != "" {
				t.Fatal("incomplete checkpoint wire accepted")
			}
		})
	}
}

// TestRetirementSuccessorPreservesOriginalProof checks independently signed
// graph mutations, skipped/reversed transitions and immutable cleanup ownership.
func TestRetirementSuccessorPreservesOriginalProof(t *testing.T) {
	_, m, r, proof := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
	original := m.journal
	if _, err := m.Retire(context.Background(), r, proof); err != nil {
		t.Fatal(err)
	}
	final := m.journal
	retiring := original
	retiring.Allocations = append([]Allocation{}, original.Allocations...)
	retiring.Allocations[0].State = AllocationRetiring
	retiring.Allocations[0].Retirement = RetirementCheckpoint{FromState: AllocationLimitsPrepared, Proof: proof}
	retiring.Revision++
	retiring.ParentChecksum = original.Checksum
	retiring, err := sealJournal(retiring)
	if err != nil {
		t.Fatal(err)
	}
	if err := original.successor(retiring); err != nil {
		t.Fatal(err)
	}
	if err := retiring.successor(final); err != nil {
		t.Fatal(err)
	}
	if err := original.successor(final); err == nil {
		t.Fatal("retirement skipped durable intent")
	}
	if err := final.successor(retiring); err == nil {
		t.Fatal("retired state reversed")
	}
	changed := final
	changed.Allocations = append([]Allocation{}, final.Allocations...)
	changed.Allocations[0].Retirement.Proof.DirectoriesRemovedSHA256 = strings.Repeat("89", 32)
	changed, err = sealJournal(changed)
	if err != nil {
		t.Fatal(err)
	}
	if err := retiring.successor(changed); err == nil {
		t.Fatal("retiring proof was substituted")
	}
	changed = retiring
	changed.Allocations = append([]Allocation{}, retiring.Allocations...)
	changed.Allocations[0].Retirement.FromState = AllocationReserved
	if _, err := sealJournal(changed); err == nil {
		t.Fatal("revision accepted a different original stage")
	}
	changed = original
	changed.Allocations = append([]Allocation{}, original.Allocations...)
	changed.Allocations[0].Retirement = retiring.Allocations[0].Retirement
	if _, err := sealJournal(changed); err == nil {
		t.Fatal("active record carried retirement authority")
	}
}

// TestRetirementTombstoneAllowsNewInodeIncarnationButNotIDReuse validates that
// retired inode numbers can legitimately recur, while retiring records retain
// exclusive directory ownership and original IDs/history always remain present.
func TestRetirementTombstoneAllowsNewInodeIncarnationButNotIDReuse(t *testing.T) {
	f, m, r, proof := retirementTestFixture(t, AllocationDirectoriesPrepared, WorkspaceData)
	if _, err := m.Retire(context.Background(), r, proof); err != nil {
		t.Fatal(err)
	}
	journal := m.journal
	binding := proof.Directories
	binding.Parent.Generation++
	binding.Leaves[0].Identity.Generation++
	nextRecord := Allocation{ProjectID: r.ProjectID + 1, Intent: f.intent("new-inode-owner", WorkspaceData), State: AllocationDirectoriesBound, Directories: binding}
	journal.Allocations = append(append([]Allocation{}, journal.Allocations...), nextRecord)
	journal.NextProjectID++
	journal.Revision += 3
	journal.ParentChecksum = m.journal.Checksum
	var err error
	journal, err = sealJournal(journal)
	if err != nil {
		t.Fatal("retired inode number remained permanently reserved", err)
	}
	journal.Allocations[0].State = AllocationRetiring
	journal.Revision--
	if _, err := sealJournal(journal); err == nil {
		t.Fatal("active retiring graph overlap accepted")
	}
	journal = m.journal
	journal.Allocations = []Allocation{}
	journal.NextProjectID = uint64(r.ProjectID)
	if _, err := sealJournal(journal); err == nil {
		t.Fatal("retired ID deletion accepted")
	}
}

// TestRetirementCleanupOperationCannotAliasLedger binds delete operations across
// the complete retained graph instead of accepting a different create's ID.
func TestRetirementCleanupOperationCannotAliasLedger(t *testing.T) {
	f, m, r, proof := retirementTestFixture(t, AllocationLimitsPrepared, WorkspaceData)
	other, err := m.Reserve(context.Background(), f.intent("other", WorkspaceData))
	if err != nil {
		t.Fatal(err)
	}
	proof.CleanupOperationID = other.Intent.OperationID
	sets := f.countKernel(0x80000802)
	if got, err := m.Retire(context.Background(), r, proof); err == nil || got != (RetirementAuthority{}) || f.countKernel(0x80000802) != sets || m.journal.Allocations[0].State != AllocationLimitsPrepared {
		t.Fatal("cross-record cleanup ID accepted")
	}
}
