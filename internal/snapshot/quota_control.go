package snapshot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"

	"mydocker/internal/storagequota"
)

const privateQuotaIntentVersion uint32 = 2
const publishedQuotaIntentVersion uint32 = 3
const exposureQuotaIntentVersion uint32 = 4
const namespaceQuotaIntentVersion uint32 = 5

// privateQuotaIntent confines never-published preparation and retirement to the
// original schema 2 protocol. Schema 3 publication has
// separate admission and cannot inherit these private-directory cleanup rights.
func privateQuotaIntent(control *stableControl) bool {
	return control != nil && control.Intent.SchemaVersion == privateQuotaIntentVersion && control.Intent.Profile == storagequota.Profile && control.Intent.Quota != nil
}

// quotaCreationIntent recognizes only explicitly versioned quota originals.
// Private schema 2 stays nonpublishable; historical v3 is read-only and new v4
// requires the mandatory exposure origin and head before any data creation.
// Namespace schema 5 has a separate fresh-only origin and no publication rights.
func quotaCreationIntent(control *stableControl) bool {
	return privateQuotaIntent(control) || publishedQuotaIntent(control) || namespaceQuotaIntent(control)
}

// publishedQuotaIntent recognizes the two publication protocols without granting
// old schema 3 effectful creation, exposure or retirement rights.
func publishedQuotaIntent(control *stableControl) bool {
	return control != nil && (control.Intent.SchemaVersion == publishedQuotaIntentVersion || control.Intent.SchemaVersion == exposureQuotaIntentVersion) && control.Intent.Profile == storagequota.Profile && control.Intent.Quota != nil
}

// quotaFreshRecord preserves complete first observations of a creator-owned
// ext4 directory; schema-1 generic device/inode births cannot fill this slot.
type quotaFreshRecord struct {
	SchemaVersion  uint32                           `json:"schema_version"`
	IntentChecksum string                           `json:"intent_checksum"`
	Directory      storagequota.FreshDirectoryFacts `json:"directory"`
	Checksum       string                           `json:"checksum"`
}

// quotaPreparedRecord retains the exact manager checkpoint after original quota
// labels and limits are synchronized. It grants no mount or execution authority.
type quotaPreparedRecord struct {
	SchemaVersion  uint32                          `json:"schema_version"`
	IntentChecksum string                          `json:"intent_checksum"`
	Authority      storagequota.DirectoryAuthority `json:"authority"`
	Checksum       string                          `json:"checksum"`
}

// quotaControl retains the parent, upper and work births in that fixed order.
// Prepared may exist only after every complete original has been persisted.
type quotaControl struct {
	Fresh                      [3]*quotaFreshRecord
	Prepared                   *quotaPreparedRecord
	Delete                     *quotaDeleteRecord
	Removed                    *quotaRemovedRecord
	Retired                    *quotaRetiredRecord
	Publication                *QuotaPublicationOriginal
	PublishedDelete            *QuotaPublishedDeleteOriginal
	PublishedRemoved           *quotaRemovedRecord
	PublishedRetired           *quotaRetiredRecord
	ExposureOrigin             *QuotaExposureOrigin
	ExposureHead               *QuotaExposureHead
	ExposureNext               *QuotaExposureHead
	NamespaceOrigin            *QuotaNamespaceOrigin
	NamespacePrepared          *QuotaNamespaceExposure
	NamespaceComplete          *QuotaNamespaceCompletion
	NamespaceRootfsIntent      *QuotaNamespaceRootfsIntent
	NamespaceRootfsReady       *QuotaNamespaceRuntimeRootfs
	NamespaceActorRootfsIntent *QuotaNamespaceActorRootfsIntent
	NamespaceActorRootfsReady  *QuotaNamespaceActorRootfs
	NamespaceDelete            *QuotaNamespaceDeleteOriginal
	NamespaceRemoved           *quotaRemovedRecord
	NamespaceRetired           *quotaRetiredRecord
}

// validateQuotaFreshRecord verifies complete original filesystem, epoch,
// identity, private permissions and default-project facts, including generation
// zero. It validates durable shape only; the creator separately checks live FDs.
func validateQuotaFreshRecord(control *stableControl, index int, fresh quotaFreshRecord) error {
	if !quotaCreationIntent(control) || control.Quota == nil || index < 0 || index >= 3 || control.Fresh != ([3]*snapshotFreshRecord{}) {
		return fmt.Errorf("%w: quota birth lacks exclusive quota creation control", ErrCorrupt)
	}
	if err := validateCreateIntent(control.Intent); err != nil {
		return err
	}
	checksum := fresh.Checksum
	fresh.Checksum = ""
	want, err := checksumJSON(fresh)
	if err != nil || checksum != want || fresh.SchemaVersion != 1 || fresh.IntentChecksum != control.Intent.Checksum {
		return fmt.Errorf("%w: quota birth checksum or creation binding differs", ErrCorrupt)
	}
	reservation, facts := control.Intent.Quota, fresh.Directory
	if facts.FilesystemUUID != reservation.Root.FilesystemUUID || facts.Device != reservation.Epoch.Device || facts.MountID != reservation.Epoch.MountID || facts.Identity.Inode == 0 || facts.Identity.Inode == reservation.Root.Inode || facts.Identity.Inode == control.Intent.Control.Inode || facts.UID != uint32(os.Geteuid()) || facts.GID != uint32(os.Getegid()) || facts.Mode != unix.S_IFDIR|0o700 || facts.ProjectID != 0 || facts.Flags&^uint32(0xe0) != 0 {
		return fmt.Errorf("%w: quota birth has foreign or nonprivate original ext4 facts", ErrCorrupt)
	}
	for previous := 0; previous < index; previous++ {
		if control.Quota.Fresh[previous] == nil || control.Quota.Fresh[previous].Directory.Identity.Inode == facts.Identity.Inode {
			return fmt.Errorf("%w: quota births are unordered or overlap", ErrCorrupt)
		}
	}
	return nil
}

// quotaDirectoryBinding derives authority input only from three validated
// immutable births. The owner digest is the complete reservation-bearing intent;
// the journal digest covers the ordered complete records including checksums.
func quotaDirectoryBinding(control *stableControl) (storagequota.DirectoryBinding, error) {
	if !quotaCreationIntent(control) || control.Quota == nil {
		return storagequota.DirectoryBinding{}, fmt.Errorf("%w: quota directory binding lacks original control", ErrCorrupt)
	}
	for index, fresh := range control.Quota.Fresh {
		if fresh == nil {
			return storagequota.DirectoryBinding{}, ErrPending
		}
		if err := validateQuotaFreshRecord(control, index, *fresh); err != nil {
			return storagequota.DirectoryBinding{}, err
		}
	}
	digest, err := checksumJSON(control.Quota.Fresh)
	if err != nil {
		return storagequota.DirectoryBinding{}, err
	}
	binding := storagequota.DirectoryBinding{SchemaVersion: 1, ParentOwnerSHA256: control.Intent.Checksum,
		FreshJournalSHA256: digest, Parent: control.Quota.Fresh[0].Directory.Identity}
	for index := range binding.Leaves {
		facts := control.Quota.Fresh[index+1].Directory
		binding.Leaves[index] = storagequota.FreshDirectory{Identity: facts.Identity, InitialFlags: facts.Flags}
	}
	if err := binding.ValidateFor(*control.Intent.Quota); err != nil {
		return storagequota.DirectoryBinding{}, err
	}
	return binding, nil
}

// validateQuotaPreparedRecord requires the original reservation and exact birth
// graph; a valid standalone manager authority cannot replace this creator's one.
func validateQuotaPreparedRecord(control *stableControl, prepared quotaPreparedRecord) error {
	binding, err := quotaDirectoryBinding(control)
	if err != nil {
		return err
	}
	checksum := prepared.Checksum
	prepared.Checksum = ""
	want, err := checksumJSON(prepared)
	if err != nil || checksum != want || prepared.SchemaVersion != 1 || prepared.IntentChecksum != control.Intent.Checksum || prepared.Authority.Validate() != nil || !reflect.DeepEqual(prepared.Authority.Reservation, *control.Intent.Quota) || prepared.Authority.Binding != binding {
		return fmt.Errorf("%w: quota checkpoint differs from original reservation or births", ErrCorrupt)
	}
	return nil
}

// readQuotaControl reads strict canonical versioned quota originals and never
// fills a missing birth from current paths. Private and published incarnations
// dispatch to disjoint publication/deletion vocabularies; namespace v5 retains
// its own one-shot prepared/completion records without granting recovery effects.
func readQuotaControl(control *stableControl) error {
	if !quotaCreationIntent(control) {
		return fmt.Errorf("%w: quota originals require an explicit quota intent", ErrCorrupt)
	}
	control.Quota = &quotaControl{}
	for index := 0; index < 3; index++ {
		var fresh quotaFreshRecord
		err := readStableJSON(filepath.Join(control.Directory, stableFreshName(index)), &fresh)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if err := validateQuotaFreshRecord(control, index, fresh); err != nil {
			return err
		}
		control.Quota.Fresh[index] = &fresh
	}
	var prepared quotaPreparedRecord
	err := readStableJSON(filepath.Join(control.Directory, "quota-prepared.json"), &prepared)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if err == nil {
		if err := validateQuotaPreparedRecord(control, prepared); err != nil {
			return fmt.Errorf("%w: invalid quota preparation checkpoint: %v", ErrCorrupt, err)
		}
		control.Quota.Prepared = &prepared
	}
	if control.Intent.SchemaVersion == exposureQuotaIntentVersion {
		if err := readQuotaExposure(control); err != nil {
			return err
		}
	}
	if namespaceQuotaIntent(control) {
		return readQuotaNamespaceControl(control)
	}
	if publishedQuotaIntent(control) {
		return readPublishedQuotaControls(control)
	}
	return readQuotaDeletionControls(control)
}
