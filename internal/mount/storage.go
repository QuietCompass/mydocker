//go:build linux

package mount

import (
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"

	"golang.org/x/sys/unix"
)

const (
	privateDirectoryMode os.FileMode = 0o700
	privateIntentMode    os.FileMode = 0o600
	maximumIntentBytes               = 128 << 10
)

// intentPhase records coordination history without replacing current mountinfo observation.
type intentPhase string

const (
	intentPhasePrepared intentPhase = "prepared"
	intentPhaseMounted  intentPhase = "mounted"
	intentPhaseBusy     intentPhase = "busy"
)

// valid reports whether phase belongs to the versioned mount coordination state machine.
func (phase intentPhase) valid() bool {
	return phase == intentPhasePrepared || phase == intentPhaseMounted || phase == intentPhaseBusy
}

// mountIntent is the private versioned intent written before the mount syscall.
type mountIntent struct {
	SchemaVersion       uint32             `json:"schema_version"`
	TargetID            string             `json:"target_id"`
	TargetIdentity      directoryIdentity  `json:"target_identity"`
	Owner               ownership.OwnerKey `json:"owner"`
	Spec                OverlaySpec        `json:"spec"`
	Phase               intentPhase        `json:"phase"`
	MountEvidenceSHA256 string             `json:"mount_evidence_sha256,omitempty"`
	Checksum            string             `json:"checksum"`
}

// directoryIdentity is a stable device-and-inode proof for a retained private directory.
type directoryIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

// valid reports whether identity can name a real directory inode.
func (identity directoryIdentity) valid() bool {
	return identity.Inode != 0
}

// checksumIntent computes the canonical digest without incorporating the checksum field itself.
func checksumIntent(intent mountIntent) (string, error) {
	intent.Checksum = ""
	encoded, err := json.Marshal(intent)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// validate checks schema, owner, target, specification, phase, and self-checksum before intent use.
func (intent mountIntent) validate() error {
	if intent.SchemaVersion != schemaForSpec(intent.Spec) {
		return fmt.Errorf("%w: unsupported schema version %d", ErrCorruptIntent, intent.SchemaVersion)
	}
	if err := validateTargetID(intent.TargetID); err != nil {
		return fmt.Errorf("%w: %v", ErrCorruptIntent, err)
	}
	if !intent.TargetIdentity.valid() {
		return fmt.Errorf("%w: target directory identity is incomplete", ErrCorruptIntent)
	}
	if err := intent.Owner.Validate(); err != nil {
		return fmt.Errorf("%w: owner: %v", ErrCorruptIntent, err)
	}
	if err := intent.Spec.Validate(); err != nil {
		return fmt.Errorf("%w: spec: %v", ErrCorruptIntent, err)
	}
	if !intent.Phase.valid() {
		return fmt.Errorf("%w: invalid phase %q", ErrCorruptIntent, intent.Phase)
	}
	if intent.Phase == intentPhasePrepared && intent.MountEvidenceSHA256 != "" {
		return fmt.Errorf("%w: prepared intent unexpectedly contains mount evidence", ErrCorruptIntent)
	}
	if intent.Phase != intentPhasePrepared && !validEvidenceDigest(intent.MountEvidenceSHA256) {
		return fmt.Errorf("%w: live intent lacks canonical mount evidence", ErrCorruptIntent)
	}
	expected, err := checksumIntent(intent)
	if err != nil || intent.Checksum != expected {
		return fmt.Errorf("%w: checksum mismatch", ErrCorruptIntent)
	}
	return nil
}

// openManagedRoot walks an absolute path by descriptor without following any symlink component.
func openManagedRoot(root string) (*os.File, error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == string(filepath.Separator) {
		return nil, fmt.Errorf("%w: root must be a clean absolute non-root path", ErrUnsafeRoot)
	}
	currentFD, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open filesystem root: %v", ErrUnsafeRoot, err)
	}
	components := strings.Split(strings.TrimPrefix(root, string(filepath.Separator)), string(filepath.Separator))
	for _, component := range components {
		nextFD, openErr := unix.Openat(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		closeErr := unix.Close(currentFD)
		if openErr != nil {
			return nil, errors.Join(fmt.Errorf("%w: open root component %q: %v", ErrUnsafeRoot, component, openErr), closeErr)
		}
		if closeErr != nil {
			_ = unix.Close(nextFD)
			return nil, fmt.Errorf("close root ancestor: %w", closeErr)
		}
		currentFD = nextFD
	}
	file := os.NewFile(uintptr(currentFD), root)
	if file == nil {
		_ = unix.Close(currentFD)
		return nil, fmt.Errorf("%w: retain root descriptor", ErrUnsafeRoot)
	}
	if err := validatePrivateDirectory(file); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("%w: %v", ErrUnsafeRoot, err)
	}
	return file, nil
}

// validatePrivateDirectory requires an exact owner-only directory owned by the daemon effective UID.
func validatePrivateDirectory(directory mountStatReader) error {
	info, err := directory.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != privateDirectoryMode || int(stat.Uid) != os.Geteuid() {
		return errors.New("directory must be exact mode 0700 and owned by the effective UID")
	}
	return nil
}

// privateDirectoryIdentity validates a private directory descriptor and returns its stable inode identity.
func privateDirectoryIdentity(directory mountStatReader) (directoryIdentity, error) {
	if err := validatePrivateDirectory(directory); err != nil {
		return directoryIdentity{}, err
	}
	info, err := directory.Stat()
	if err != nil {
		return directoryIdentity{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Ino == 0 {
		return directoryIdentity{}, errors.New("directory lacks a stable inode identity")
	}
	return directoryIdentity{Device: uint64(stat.Dev), Inode: stat.Ino}, nil
}

// openPrivateChild reopens an existing fixed child without creating or following it.
func openPrivateChild(parent *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	child := os.NewFile(uintptr(fd), name)
	if child == nil {
		_ = unix.Close(fd)
		return nil, errors.New("retain managed child descriptor")
	}
	if err := validatePrivateDirectory(child); err != nil {
		_ = child.Close()
		return nil, err
	}
	return child, nil
}

// ensurePrivateChild creates or reopens one fixed private child and synchronizes a new directory entry.
func ensurePrivateChild(parent *os.File, name string) (*os.File, error) {
	created := false
	if err := unix.Mkdirat(int(parent.Fd()), name, uint32(privateDirectoryMode.Perm())); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return nil, err
		}
	} else {
		created = true
	}
	child, err := openPrivateChild(parent, name)
	if err != nil {
		return nil, err
	}
	if created {
		if err := parent.Sync(); err != nil {
			_ = child.Close()
			return nil, fmt.Errorf("synchronize managed child publication: %w", err)
		}
	}
	return child, nil
}

// validateSpecDirectories opens every source without symlink traversal and enforces the writable directory policy.
func validateSpecDirectories(spec OverlaySpec) error {
	for index, path := range spec.LowerDirs {
		if err := validateOwnedDirectoryPath(path, false); err != nil {
			return fmt.Errorf("lower directory %d: %w", index, err)
		}
	}
	if spec.RootAccess != nil {
		if err := validateRootAccessSources(spec); err != nil {
			return err
		}
	} else if err := validateOwnedDirectoryPath(spec.UpperDir, true); err != nil {
		return fmt.Errorf("upper directory: %w", err)
	}
	if err := validateOwnedDirectoryPath(spec.WorkDir, true); err != nil {
		return fmt.Errorf("work directory: %w", err)
	}
	upperInfo, err := os.Stat(spec.UpperDir)
	if err != nil {
		return err
	}
	workInfo, err := os.Stat(spec.WorkDir)
	if err != nil {
		return err
	}
	upperStat, upperOK := upperInfo.Sys().(*syscall.Stat_t)
	workStat, workOK := workInfo.Sys().(*syscall.Stat_t)
	if !upperOK || !workOK || upperStat.Dev != workStat.Dev {
		return fmt.Errorf("%w: upper and work directories must use the same filesystem", ErrUnsafePath)
	}
	return nil
}

// validateOwnedDirectoryPath proves a clean path resolves component-by-component to an owned directory.
func validateOwnedDirectoryPath(path string, exactPrivate bool) error {
	if err := validateMountPath("directory", path); err != nil {
		return err
	}
	directory, err := openDirectoryNoSymlink(path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	defer directory.Close()
	info, err := directory.Stat()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: directory is not owned by the effective UID", ErrUnsafePath)
	}
	if exactPrivate {
		if info.Mode().Perm() != privateDirectoryMode {
			return fmt.Errorf("%w: writable directory mode must be exactly 0700", ErrUnsafePath)
		}
	} else if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: lower directory must not be group/world writable", ErrUnsafePath)
	}
	return nil
}

// openDirectoryNoSymlink opens every absolute path component with O_NOFOLLOW and retains only the final descriptor.
func openDirectoryNoSymlink(path string) (*os.File, error) {
	currentFD, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	components := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	for _, component := range components {
		nextFD, openErr := unix.Openat(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		closeErr := unix.Close(currentFD)
		if openErr != nil {
			return nil, errors.Join(openErr, closeErr)
		}
		if closeErr != nil {
			_ = unix.Close(nextFD)
			return nil, closeErr
		}
		currentFD = nextFD
	}
	file := os.NewFile(uintptr(currentFD), path)
	if file == nil {
		_ = unix.Close(currentFD)
		return nil, errors.New("retain directory descriptor")
	}
	return file, nil
}

// intentName derives the only managed metadata filename for a validated target identity.
func intentName(targetID string) string {
	return targetID + ".json"
}

// readIntent opens a private bounded regular file by retained directory descriptor and strictly decodes it.
func readIntent(directory *os.File, targetID string) (mountIntent, error) {
	fd, err := unix.Openat(int(directory.Fd()), intentName(targetID), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return mountIntent{}, os.ErrNotExist
	}
	if err != nil {
		return mountIntent{}, err
	}
	file := os.NewFile(uintptr(fd), intentName(targetID))
	if file == nil {
		_ = unix.Close(fd)
		return mountIntent{}, errors.New("retain mount intent descriptor")
	}
	return readOpenedIntent(file, targetID)
}

// mountStatReader keeps ordinary readback fault injection separate from native
// descriptors; callers own the lifetime unless an explicit consuming helper says otherwise.
type mountStatReader interface {
	Stat() (os.FileInfo, error)
}

// mountIntentReader is consumed exactly once by readOpenedIntent, including errors.
type mountIntentReader interface {
	mountStatReader
	io.ReadCloser
}

// readOpenedIntent validates and closes an opened intent. Errors after open are
// corrupt/unknown, never an ENOENT authorization to create or report absence.
func readOpenedIntent(file mountIntentReader, targetID string) (result mountIntent, resultErr error) {
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			result = mountIntent{}
			resultErr = fmt.Errorf("%w: opened intent read: %v", ErrCorruptIntent, resultErr)
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return mountIntent{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != privateIntentMode || int(stat.Uid) != os.Geteuid() || stat.Nlink != 1 || info.Size() > maximumIntentBytes {
		return mountIntent{}, fmt.Errorf("%w: intent file has an unsafe identity", ErrCorruptIntent)
	}
	payload, err := io.ReadAll(io.LimitReader(file, maximumIntentBytes+1))
	if err != nil || len(payload) > maximumIntentBytes {
		return mountIntent{}, fmt.Errorf("%w: read bounded intent: %v", ErrCorruptIntent, err)
	}
	var intent mountIntent
	if err := strictjson.Decode(payload, &intent); err != nil {
		return mountIntent{}, fmt.Errorf("%w: decode: %v", ErrCorruptIntent, err)
	}
	if err := intent.validate(); err != nil {
		return mountIntent{}, err
	}
	if intent.TargetID != targetID {
		return mountIntent{}, fmt.Errorf("%w: filename and target identity differ", ErrCorruptIntent)
	}
	return intent, nil
}

// writeIntent atomically publishes or replaces a synchronized private intent below a retained directory.
func writeIntent(directory *os.File, intent mountIntent, replace bool) (_ error) {
	checksum, err := checksumIntent(intent)
	if err != nil {
		return err
	}
	intent.Checksum = checksum
	if err := intent.validate(); err != nil {
		return err
	}
	encoded, err := json.Marshal(intent)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	temporary, err := randomTemporaryName(intent.TargetID)
	if err != nil {
		return err
	}
	fd, err := unix.Openat(int(directory.Fd()), temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, uint32(privateIntentMode.Perm()))
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), temporary)
	if file == nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(int(directory.Fd()), temporary, 0)
		return errors.New("retain staged mount intent descriptor")
	}
	temporaryPresent := true
	defer func() {
		if temporaryPresent {
			_ = unix.Unlinkat(int(directory.Fd()), temporary, 0)
		}
	}()
	if _, err := file.Write(encoded); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if replace {
		err = unix.Renameat(int(directory.Fd()), temporary, int(directory.Fd()), intentName(intent.TargetID))
	} else {
		err = unix.Renameat2(int(directory.Fd()), temporary, int(directory.Fd()), intentName(intent.TargetID), unix.RENAME_NOREPLACE)
	}
	if err != nil {
		return err
	}
	temporaryPresent = false
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("synchronize mount intent publication: %w", err)
	}
	return nil
}

// randomTemporaryName creates an unguessable opaque staging name within the private intent directory.
func randomTemporaryName(targetID string) (string, error) {
	random := make([]byte, 16)
	if _, err := io.ReadFull(cryptorand.Reader, random); err != nil {
		return "", err
	}
	return "." + targetID + ".tmp-" + hex.EncodeToString(random), nil
}

// listIntentNames returns stable target identities from regular-looking metadata filenames.
func listIntentNames(directory *os.File) ([]string, error) {
	fd, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	reader := os.NewFile(uintptr(fd), "mount-intents")
	if reader == nil {
		_ = unix.Close(fd)
		return nil, errors.New("retain intent enumeration descriptor")
	}
	entries, readErr := reader.ReadDir(-1)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	targets := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		targetID := strings.TrimSuffix(name, ".json")
		if validateTargetID(targetID) == nil {
			targets = append(targets, targetID)
		}
	}
	sort.Strings(targets)
	return targets, nil
}

// listTargetNames returns stable validated directory names without following or adopting their contents.
func listTargetNames(directory *os.File) ([]string, error) {
	fd, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	reader := os.NewFile(uintptr(fd), "mount-targets")
	if reader == nil {
		_ = unix.Close(fd)
		return nil, errors.New("retain target enumeration descriptor")
	}
	entries, readErr := reader.ReadDir(-1)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	targets := make([]string, 0, len(entries))
	for _, entry := range entries {
		if validateTargetID(entry.Name()) == nil {
			targets = append(targets, entry.Name())
		}
	}
	sort.Strings(targets)
	return targets, nil
}

// createTarget atomically reserves a private empty directory under the retained target root.
func createTarget(directory *os.File, targetID string) error {
	if err := unix.Mkdirat(int(directory.Fd()), targetID, uint32(privateDirectoryMode.Perm())); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return err
		}
	}
	fd, err := unix.Openat(int(directory.Fd()), targetID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("%w: open managed target: %v", ErrUnsafePath, err)
	}
	target := os.NewFile(uintptr(fd), targetID)
	if target == nil {
		_ = unix.Close(fd)
		return errors.New("retain target descriptor")
	}
	defer target.Close()
	if err := validatePrivateDirectory(target); err != nil {
		return fmt.Errorf("%w: target: %v", ErrUnsafePath, err)
	}
	return directory.Sync()
}

// targetDirectoryIdentity opens one unmounted backing directory by retained parent descriptor.
// Callers must first prove from mountinfo that the target path has no live mount layered over it.
func targetDirectoryIdentity(directory *os.File, targetID string) (directoryIdentity, bool, error) {
	fd, err := unix.Openat(int(directory.Fd()), targetID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		return directoryIdentity{}, false, nil
	}
	if err != nil {
		return directoryIdentity{}, false, fmt.Errorf("%w: open managed target: %v", ErrUnsafePath, err)
	}
	target := os.NewFile(uintptr(fd), targetID)
	if target == nil {
		_ = unix.Close(fd)
		return directoryIdentity{}, true, errors.New("retain target descriptor")
	}
	identity, err := readOpenedTargetIdentity(target)
	if err != nil {
		return directoryIdentity{}, true, err
	}
	return identity, true, nil
}

// readOpenedTargetIdentity consumes one directory readback and discards identity
// on every Close failure; the open wrapper alone may report genuine absence.
func readOpenedTargetIdentity(target interface {
	mountStatReader
	io.Closer
}) (identity directoryIdentity, resultErr error) {
	defer func() {
		resultErr = errors.Join(resultErr, target.Close())
		if resultErr != nil {
			identity = directoryIdentity{}
		}
	}()
	identity, err := privateDirectoryIdentity(target)
	if err != nil {
		return directoryIdentity{}, fmt.Errorf("%w: target: %v", ErrUnsafePath, err)
	}
	return identity, nil
}

// verifyTargetDirectoryIdentity requires an existing unmounted target to match its persisted inode proof.
func verifyTargetDirectoryIdentity(directory *os.File, targetID string, expected directoryIdentity) error {
	observed, present, err := targetDirectoryIdentity(directory, targetID)
	if err != nil {
		return err
	}
	if !present {
		return fmt.Errorf("%w: managed target %q is absent", ErrUnsafePath, targetID)
	}
	if observed != expected {
		return fmt.Errorf("%w: managed target %q identity changed from %+v to %+v", ErrUnsafePath, targetID, expected, observed)
	}
	return nil
}

// targetState reports whether the derived target exists and satisfies the private directory policy.
func targetState(directory *os.File, targetID string) (bool, error) {
	var stat unix.Stat_t
	err := unix.Fstatat(int(directory.Fd()), targetID, &stat, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || os.FileMode(stat.Mode).Perm() != privateDirectoryMode || int(stat.Uid) != os.Geteuid() {
		return true, fmt.Errorf("%w: target directory identity is unsafe", ErrUnsafePath)
	}
	return true, nil
}

// removeOwnedTarget removes only an empty exact target directory and never recursively traverses its contents.
func removeOwnedTarget(directory *os.File, targetID string) error {
	err := unix.Unlinkat(int(directory.Fd()), targetID, unix.AT_REMOVEDIR)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	return directory.Sync()
}

// removeTargetWithIdentity deletes only an empty target whose final pre-unlink inode matches intent.
func removeTargetWithIdentity(directory *os.File, targetID string, expected directoryIdentity) error {
	_, present, err := targetDirectoryIdentity(directory, targetID)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	if err := verifyTargetDirectoryIdentity(directory, targetID, expected); err != nil {
		return err
	}
	return removeOwnedTarget(directory, targetID)
}

// removeIntent removes only the exact validated metadata filename and synchronizes its parent directory.
func removeIntent(directory *os.File, targetID string) error {
	err := unix.Unlinkat(int(directory.Fd()), intentName(targetID), 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	return directory.Sync()
}
