//go:build linux && amd64

package storagequota

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"mydocker/internal/strictjson"
)

const (
	journalName     = ".mydocker-projects.json"
	nextJournalName = ".mydocker-projects.next"
	ownerMarkerName = ".mydocker-projects.owner"
	maxJournalBytes = 128 << 20
)

// journalIO isolates durability and partial-write faults while retaining real
// no-follow temporary-file tests; production uses exactly the ordinary OS calls.
type journalIO struct {
	write  func(*os.File, []byte) (int, error)
	sync   func(*os.File) error
	close  func(*os.File) error
	rename func(*os.File, bool) error
}

// nativeJournalIO does not remove incomplete files or substitute a fallback for
// uncertain sync/close/rename results; the same original journal must recover.
func nativeJournalIO() journalIO {
	return journalIO{
		write: func(file *os.File, payload []byte) (int, error) { return file.Write(payload) },
		sync:  func(file *os.File) error { return file.Sync() },
		close: func(file *os.File) error { return file.Close() },
		rename: func(root *os.File, initial bool) error {
			flags := uint(0)
			if initial {
				flags = unix.RENAME_NOREPLACE
			}
			return unix.Renameat2(int(root.Fd()), nextJournalName, int(root.Fd()), journalName, flags)
		},
	}
}

// validate rejects incomplete injected durability adapters before file creation.
func (ops journalIO) validate() error {
	if ops.write == nil || ops.sync == nil || ops.close == nil || ops.rename == nil {
		return errors.New("quota journal I/O adapter is incomplete")
	}
	return nil
}

// openQuotaRoot walks a clean absolute path through no-follow directory FDs;
// the caller owns the final descriptor and must retain/check all Close errors.
func openQuotaRoot(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("quota root must be a clean non-root absolute path")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		closeErr := unix.Close(fd)
		if joined := errors.Join(openErr, closeErr); joined != nil {
			if openErr == nil {
				joined = errors.Join(joined, unix.Close(next))
			}
			return nil, joined
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// sameJournalStat excludes access time but retains link, identity, size and
// mutation-sensitive timestamps before accepting a private metadata readback.
func sameJournalStat(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

// readJournal validates a bounded canonical, single-link file through a held FD
// and checks that the original pathname still names that exact unchanged inode.
// Only a failed initial open is reported as absence; later failures are Unknown.
func readJournal(root *os.File, name string, ops journalIO, synchronize bool) (journal allocationJournal, resultErr error) {
	fd, err := unix.Openat(int(root.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return allocationJournal{}, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() {
		resultErr = errors.Join(resultErr, ops.close(file))
		if resultErr != nil {
			journal = allocationJournal{}
			resultErr = fmt.Errorf("%w: opened journal %s: %w", ErrUnknown, name, resultErr)
		}
	}()
	var before, after, named, rootStat unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return journal, err
	}
	if err := unix.Fstat(int(root.Fd()), &rootStat); err != nil {
		return journal, err
	}
	if before.Mode != unix.S_IFREG|0o600 || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 || before.Dev != rootStat.Dev || before.Ino == 0 || before.Size <= 0 || before.Size > maxJournalBytes {
		return journal, errors.New("quota journal lacks bounded private same-filesystem file identity")
	}
	payload, err := io.ReadAll(io.LimitReader(file, maxJournalBytes+1))
	if err != nil {
		return journal, err
	}
	if int64(len(payload)) != before.Size {
		return journal, errors.New("quota journal changed size during read")
	}
	if err := strictjson.Decode(payload, &journal); err != nil {
		return journal, err
	}
	if err := journal.validate(); err != nil {
		return journal, err
	}
	canonical, err := json.Marshal(journal)
	if err != nil {
		return journal, err
	}
	if !bytes.Equal(payload, append(canonical, '\n')) {
		return journal, errors.New("quota journal is not the complete canonical wire document")
	}
	if synchronize {
		if err := ops.sync(file); err != nil {
			return journal, err
		}
		if err := ops.sync(root); err != nil {
			return journal, err
		}
	}
	if err := unix.Fstat(fd, &after); err != nil {
		return journal, err
	}
	if err := unix.Fstatat(int(root.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return journal, err
	}
	if !sameJournalStat(before, after) || !sameJournalStat(before, named) {
		return journal, errors.New("quota journal inode or contents changed during readback")
	}
	return journal, nil
}

// writeNextJournal exclusively creates the exact successor. Any short write or
// durability error leaves that file for explicit recovery, never silent deletion.
func writeNextJournal(root *os.File, next allocationJournal, ops journalIO) error {
	return writeJournalFile(root, nextJournalName, next, ops)
}

// writeJournalFile creates only a new successor or immutable initial owner marker;
// an existing file is never overwritten, unlinked or guessed to be expendable.
func writeJournalFile(root *os.File, name string, next allocationJournal, ops journalIO) (resultErr error) {
	if name != nextJournalName && name != ownerMarkerName {
		return errors.New("unsupported quota journal creation slot")
	}
	if err := next.validate(); err != nil {
		return err
	}
	payload, err := json.Marshal(next)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if len(payload) > maxJournalBytes {
		return errors.New("quota journal exceeds its fixed byte bound")
	}
	fd, err := unix.Openat(int(root.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { resultErr = errors.Join(resultErr, ops.close(file)) }()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	n, err := ops.write(file, payload)
	if err != nil {
		return err
	}
	if n != len(payload) {
		return io.ErrShortWrite
	}
	if err := ops.sync(file); err != nil {
		return err
	}
	return nil
}

// requireFreshFilesystem permits only empty ext4 lost+found before initialization.
// Recovery may additionally retain the already-validated initial owner and next.
func requireFreshFilesystem(root *os.File, allowInitialIntent bool) error {
	fd, err := unix.Openat(int(root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "quota-root-inventory")
	names, readErr := file.Readdirnames(4)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return errors.Join(readErr, closeErr)
	}
	if closeErr != nil {
		return closeErr
	}
	for _, name := range names {
		if allowInitialIntent && (name == nextJournalName || name == ownerMarkerName) {
			continue
		}
		if name != "lost+found" {
			return fmt.Errorf("%w: initializing quota root contains existing entry %q", ErrUnknown, name)
		}
		if err := verifyEmptyLostFound(root); err != nil {
			return err
		}
	}
	return nil
}

// verifyEmptyLostFound inspects but never adopts, changes or removes the ext4
// recovery directory, rejecting symlinks, foreign owners and recovered contents.
func verifyEmptyLostFound(root *os.File) (resultErr error) {
	fd, err := unix.Openat(int(root.Fd()), "lost+found", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "lost+found")
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	var stat, parent unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if err := unix.Fstat(int(root.Fd()), &parent); err != nil {
		return err
	}
	if stat.Mode != unix.S_IFDIR|0o700 || stat.Uid != uint32(os.Geteuid()) || stat.Dev != parent.Dev || stat.Nlink == 0 {
		return fmt.Errorf("%w: lost+found is not an owned same-filesystem private directory", ErrUnknown)
	}
	names, err := file.Readdirnames(1)
	if len(names) != 0 || !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: lost+found is nonempty or unreadable", ErrUnknown)
	}
	return nil
}
