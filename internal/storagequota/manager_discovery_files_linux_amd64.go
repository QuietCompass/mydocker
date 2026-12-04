//go:build linux && amd64

package storagequota

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
	"mydocker/internal/strictjson"
)

// managerDiscoveryRecord keeps the original private inode pinned across the
// global gate; raw bytes and stable stat must both match before activation.
type managerDiscoveryRecord struct {
	file    *os.File
	stat    unix.Stat_t
	raw     []byte
	journal allocationJournal
}

// openDiscoveryRecord recognizes absence only at the initial no-follow open.
// Every opened read/identity/Close error remains Unknown and cannot initialize.
func openDiscoveryRecord(m *Manager, name string) (record *managerDiscoveryRecord, resultErr error) {
	fd, err := unix.Openat(int(m.root.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() {
		if resultErr != nil {
			resultErr = fmt.Errorf("%w: opened discovery record %s: %w", ErrUnknown, name, errors.Join(resultErr, m.files.close(file)))
			record = nil
		}
	}()
	journal, raw, stat, err := readDiscoveryRecordFD(m, file, name)
	if err != nil {
		return nil, err
	}
	return &managerDiscoveryRecord{file: file, stat: stat, raw: raw, journal: journal}, nil
}

// readDiscoveryRecordFD validates the same canonical grammar as readJournal,
// using bounded positional reads so retained descriptors never reuse an offset.
// It deliberately does not synchronize or close the caller-owned record FD.
func readDiscoveryRecordFD(m *Manager, file *os.File, name string) (allocationJournal, []byte, unix.Stat_t, error) {
	var before, after, named, rootStat unix.Stat_t
	fd := int(file.Fd())
	if err := unix.Fstat(fd, &before); err != nil {
		return allocationJournal{}, nil, after, err
	}
	if err := unix.Fstat(int(m.root.Fd()), &rootStat); err != nil {
		return allocationJournal{}, nil, after, err
	}
	if before.Mode != unix.S_IFREG|0o600 || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 || before.Dev != rootStat.Dev || before.Ino == 0 || before.Size <= 0 || before.Size > maxJournalBytes {
		return allocationJournal{}, nil, after, fmt.Errorf("%w: discovery record is not a bounded private original", ErrUnknown)
	}
	raw, err := io.ReadAll(io.NewSectionReader(file, 0, maxJournalBytes+1))
	if err != nil {
		return allocationJournal{}, nil, after, err
	}
	if int64(len(raw)) != before.Size {
		return allocationJournal{}, nil, after, fmt.Errorf("%w: discovery record changed length", ErrUnknown)
	}
	var journal allocationJournal
	if err := strictjson.Decode(raw, &journal); err != nil {
		return allocationJournal{}, nil, after, err
	}
	if err := journal.validate(); err != nil {
		return allocationJournal{}, nil, after, err
	}
	canonical, err := json.Marshal(journal)
	if err != nil {
		return allocationJournal{}, nil, after, err
	}
	if !bytes.Equal(raw, append(canonical, '\n')) {
		return allocationJournal{}, nil, after, fmt.Errorf("%w: discovery record is not canonical", ErrUnknown)
	}
	if err := unix.Fstat(fd, &after); err != nil {
		return allocationJournal{}, nil, after, err
	}
	if err := unix.Fstatat(int(m.root.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return allocationJournal{}, nil, after, err
	}
	if !sameJournalStat(before, after) || !sameJournalStat(before, named) {
		return allocationJournal{}, nil, after, fmt.Errorf("%w: discovery record identity changed", ErrUnknown)
	}
	return journal, raw, after, nil
}

// verifyDiscoverySlot requires exact original existence, bytes and inode. After
// original FDs close successfully, a temporary reader compares the same snapshot
// and propagates its Close error rather than selecting a new valid document.
func verifyDiscoverySlot(m *Manager, name string, expected *managerDiscoveryRecord) (resultErr error) {
	if expected == nil {
		var stat unix.Stat_t
		if err := unix.Fstatat(int(m.root.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("%w: original absent quota slot %s changed: %v", ErrUnknown, name, err)
		}
		return nil
	}
	file := expected.file
	if file == nil {
		observed, err := openDiscoveryRecord(m, name)
		if err != nil {
			return err
		}
		if observed == nil {
			return fmt.Errorf("%w: original quota record disappeared", ErrUnknown)
		}
		defer func() { resultErr = errors.Join(resultErr, m.files.close(observed.file)) }()
		if !sameJournalStat(observed.stat, expected.stat) || !bytes.Equal(observed.raw, expected.raw) {
			return fmt.Errorf("%w: original quota record replaced after Close", ErrUnknown)
		}
		return nil
	}
	_, raw, stat, err := readDiscoveryRecordFD(m, file, name)
	if err != nil {
		return fmt.Errorf("%w: original quota record readback: %w", ErrUnknown, err)
	}
	if !sameJournalStat(stat, expected.stat) || !bytes.Equal(raw, expected.raw) {
		return fmt.Errorf("%w: original quota record inode or bytes changed", ErrUnknown)
	}
	return nil
}

// verifyPromoted permits only rename's ctime change while retaining the exact
// original successor inode and bytes now named as head; it never samples a new
// next or adopts the replaced old head's identity as the new allocation history.
func (record *managerDiscoveryRecord) verifyPromoted(m *Manager) error {
	_, raw, stat, err := readDiscoveryRecordFD(m, record.file, journalName)
	if err != nil {
		return err
	}
	prior := record.stat
	prior.Ctim = stat.Ctim
	if !sameJournalStat(prior, stat) || !bytes.Equal(raw, record.raw) {
		return fmt.Errorf("%w: promoted quota successor differs from original inode/bytes", ErrUnknown)
	}
	record.stat = stat
	return nil
}
