//go:build linux && amd64

package slim

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/storagequota"
)

// storageActorJournalFixture runs the real journal/file/locking implementation
// on ordinary temp files. Only ext4/allocator identity facts are injected; no
// mount, project quota, cgroup or process effect is performed by this fixture.
func storageActorJournalFixture(t *testing.T) (*quotaPinFixture, *storageActorJournal, providerapi.ExecutorActorReference) {
	t.Helper()
	fixture := newQuotaPinFixture(t)
	var manager storagequota.ManagerOriginal
	raw := `{"schema_version":1,"config":{"manager_id":"` + strings.Repeat("1", 64) + `","first_project_id":10000,"last_project_id":10099},"root":{"filesystem_uuid":"` + strings.Repeat("2", 32) + `","inode":2,"generation":1},"epoch":{"boot_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","device":88,"mount_id":89,"unique_mount_id":890}}`
	if err := json.Unmarshal([]byte(raw), &manager); err != nil {
		t.Fatal(err)
	}
	origin := storageActorOrigin{SchemaVersion: 1, Incarnation: strings.Repeat("a", 64), BootID: fixture.host.Boot, PID: 37, StartTicks: 91, PIDNamespace: 92, StaticShim: storageActorFileOriginal{Device: 1, Inode: 2, Mode: unix.S_IFREG | 0755, Size: 4096, Magic: unix.EXT4_SUPER_MAGIC}, StaticShimSHA256: strings.Repeat("b", 64), Manager: manager}
	journal, err := createStorageActorJournal(context.Background(), fixture.root, origin, fixture.ops)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.close() })
	reference := providerapi.ExecutorActorReference{SchemaVersion: 1, Incarnation: origin.Incarnation, Owner: fixture.intent.Owner, SandboxID: fixture.intent.SandboxID, AttemptID: fixture.intent.AttemptID, BirthSHA256: strings.Repeat("c", 64)}
	return fixture, journal, reference
}

// TestStorageActorJournalNeverReactivates tests dense original publication and
// rejects an old live or closed journal even on the same boot/incarnation.
func TestStorageActorJournalNeverReactivates(t *testing.T) {
	fixture, journal, reference := storageActorJournalFixture(t)
	if err := journal.append(context.Background(), &reference, "newborn-prepared", map[string]string{"original": "intent"}); err != nil {
		t.Fatal(err)
	}
	if len(journal.records) != 2 || journal.records[1].Previous != journal.records[0].Checksum {
		t.Fatal("journal lost durable predecessor")
	}
	if err := journal.verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := createStorageActorJournal(context.Background(), fixture.root, journal.origin, fixture.ops); err == nil {
		t.Fatal("second actor acquired same global root")
	}
	if err := journal.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := createStorageActorJournal(context.Background(), fixture.root, journal.origin, fixture.ops); err == nil {
		t.Fatal("closed actor journal reconstructed live ownership")
	}
	names, err := os.ReadDir(fixture.root)
	if err != nil || len(names) != 2 {
		t.Fatal("rejected reopen rewrote original journal", err)
	}
}

// TestStorageActorJournalCloseUnknownPermanentlyBlocks writes a reservation-era
// record, then injects real temporary Close response loss. A second append must
// not retry the ambiguous observation or publish any further effect intent.
func TestStorageActorJournalCloseUnknownPermanentlyBlocks(t *testing.T) {
	fixture, journal, reference := storageActorJournalFixture(t)
	if err := journal.append(context.Background(), &reference, "reserved", struct{ Original string }{"retained"}); err != nil {
		t.Fatal(err)
	}
	actual := journal.ops.close
	closes := 0
	journal.ops.close = func(file *os.File) error {
		closes++
		return errors.Join(actual(file), errors.New("original Close response lost"))
	}
	if err := journal.verify(context.Background()); err == nil || journal.uncertain == nil {
		t.Fatal("Close loss not sticky")
	}
	before := closes
	if err := journal.append(context.Background(), &reference, "retire-before", struct{}{}); err == nil || closes != before {
		t.Fatal("uncertain actor repeated observation or publication")
	}
	names, err := os.ReadDir(fixture.root)
	if err != nil || len(names) != 2 {
		t.Fatal("uncertain actor changed original records", err)
	}
}

// TestStorageActorJournalRecordSubstitutionRejectsBeforeRead covers FIFO and
// regular-file replacement while retaining the unlinked original inode, so the
// rejection cannot depend on filesystem inode-reuse timing.
func TestStorageActorJournalRecordSubstitutionRejectsBeforeRead(t *testing.T) {
	for _, scenario := range []string{"fifo", "same-bytes-new-inode", "mode", "gap", "foreign"} {
		t.Run(scenario, func(t *testing.T) {
			fixture, journal, reference := storageActorJournalFixture(t)
			path := filepath.Join(fixture.root, storageActorRecordName(0))
			original, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer original.Close()
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "fifo", "same-bytes-new-inode":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if scenario == "fifo" {
					err = unix.Mkfifo(path, 0600)
				} else {
					err = os.WriteFile(path, raw, 0600)
				}
			case "mode":
				err = os.Chmod(path, 0644)
			case "gap":
				err = os.Rename(path, filepath.Join(fixture.root, storageActorRecordName(1)))
			case "foreign":
				err = os.WriteFile(filepath.Join(fixture.root, "other"), nil, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := journal.verify(context.Background()); err == nil || journal.uncertain == nil {
				t.Fatal("changed journal remained usable")
			}
			if err := journal.append(context.Background(), &reference, "later", struct{}{}); err == nil {
				t.Fatal("changed journal admitted later publication")
			}
		})
	}
}

// TestStorageActorJournalRootCloseIsConsumed ensures close errors retain the
// error while consuming ownership exactly once; repeated Close never hits a
// descriptor number that the OS could already have reused for another object.
func TestStorageActorJournalRootCloseIsConsumed(t *testing.T) {
	_, journal, _ := storageActorJournalFixture(t)
	actual := journal.ops.close
	calls := 0
	journal.ops.close = func(file *os.File) error {
		calls++
		return errors.Join(actual(file), errors.New("root Close result unknown"))
	}
	if err := journal.close(); err == nil || journal.root != nil || calls != 1 {
		t.Fatal("root ownership not consumed")
	}
	if err := journal.close(); err == nil || calls != 1 {
		t.Fatal("ambiguous root Close retried")
	}
}

// TestStorageActorJournalConstructorGlobalPhases exercises the real journal
// sequence used by the native constructor and failure diagnostics. These are
// global records; no global spelling can be used for per-Attempt publication.
func TestStorageActorJournalConstructorGlobalPhases(t *testing.T) {
	_, journal, reference := storageActorJournalFixture(t)
	if err := journal.append(context.Background(), nil, "actor-configuration", storageActorOperatorFixture()); err != nil {
		t.Fatal("real constructor configuration rejected", err)
	}
	if err := journal.append(context.Background(), &reference, "newborn-prepared", struct{ Original string }{"request"}); err != nil {
		t.Fatal(err)
	}
	if err := journal.append(context.Background(), nil, "actor-transport-unknown", struct{ Error string }{"original Close response lost"}); err == nil {
		t.Fatal("uncertain diagnostic reported reusable journal")
	}
	if journal.uncertain == nil {
		t.Fatal("unknown original did not fence later publications")
	}
	if err := journal.append(context.Background(), &reference, "source-reserved", struct{}{}); err == nil {
		t.Fatal("uncertain journal admitted later effect")
	}
	if len(journal.records) != 4 || journal.records[1].Scope != nil || journal.records[2].Scope == nil || journal.records[3].Scope != nil {
		t.Fatal("global and Attempt scopes conflated")
	}
	for _, test := range []struct {
		index int
		scope *providerapi.ExecutorActorReference
		phase string
	}{{1, nil, "source-reserved"}, {2, nil, "actor-configuration"}, {1, &reference, "actor-configuration"}, {1, &reference, "actor-born"}, {1, nil, "actor-unrecognized"}, {0, &reference, "newborn-prepared"}, {0, nil, "actor-unknown"}} {
		if validStorageActorJournalPhase(test.index, test.scope, test.phase) {
			t.Fatalf("invalid actor phase accepted: %d/%s", test.index, test.phase)
		}
	}
}

// TestStorageActorApplicationSpoolPhases keeps independent application storage
// effects in the actual Attempt scope; none may masquerade as a global record.
func TestStorageActorApplicationSpoolPhases(t *testing.T) {
	_, journal, reference := storageActorJournalFixture(t)
	for _, phase := range []string{"application-spool-before", "application-spool-created", "application-spool-ready", "application-spool-remove-before", "application-spool-removed"} {
		if validStorageActorJournalPhase(len(journal.records), nil, phase) {
			t.Fatalf("spool effect allowed global scope: %s", phase)
		}
		if err := journal.append(context.Background(), &reference, phase, struct{ Original string }{"same-original"}); err != nil {
			t.Fatal(phase, err)
		}
	}
	if err := journal.verify(context.Background()); err != nil {
		t.Fatal(err)
	}
}
