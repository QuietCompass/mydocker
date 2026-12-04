package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"mydocker/internal/domain"
	"mydocker/internal/strictjson"
)

const metadataLimit = 64 << 10
const maximumWritableUsageEntries uint64 = 262144
const writableUsageReadBatch = 256

var stagingNamePattern = regexp.MustCompile(`^snapshot-([0-9a-f]{64})-([0-9a-f]{32})$`)

// ownerMetadata is the immutable proof written before any staging child is
// created; the staging inode remains stable when the directory is published.
type ownerMetadata struct {
	SchemaVersion  uint32            `json:"schema_version"`
	SnapshotKey    string            `json:"snapshot_key"`
	ParentChainID  string            `json:"parent_chain_id"`
	AttemptID      domain.AttemptID  `json:"attempt_id"`
	StagingName    string            `json:"staging_name"`
	Directory      DirectoryIdentity `json:"directory"`
	CreationIntent string            `json:"creation_intent,omitempty"`
	Checksum       string            `json:"checksum"`
}

// snapshotMetadata is the final versioned record published only after both writable directories are durable.
type snapshotMetadata struct {
	SchemaVersion uint32            `json:"schema_version"`
	SnapshotKey   string            `json:"snapshot_key"`
	ParentChainID string            `json:"parent_chain_id"`
	AttemptID     domain.AttemptID  `json:"attempt_id"`
	State         State             `json:"state"`
	Upper         DirectoryIdentity `json:"upper"`
	Work          DirectoryIdentity `json:"work"`
	RootAccess    *RootAccessProof  `json:"root_access,omitempty"`
	Checksum      string            `json:"checksum"`
}

// checksumOwner calculates the canonical owner-record checksum without recursively including the checksum field.
func checksumOwner(metadata ownerMetadata) (string, error) {
	metadata.Checksum = ""
	return checksumJSON(metadata)
}

// checksumSnapshot calculates the canonical prepared-record checksum without recursively including the checksum field.
func checksumSnapshot(metadata snapshotMetadata) (string, error) {
	metadata.Checksum = ""
	return checksumJSON(metadata)
}

// checksumJSON returns lowercase SHA-256 over Go's deterministic encoding of one metadata value.
func checksumJSON(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// writeOwner creates and synchronizes the immutable staging owner proof before further mutation.
func writeOwner(directory string, metadata ownerMetadata) error {
	checksum, err := checksumOwner(metadata)
	if err != nil {
		return err
	}
	metadata.Checksum = checksum
	return writeExclusiveJSON(filepath.Join(directory, "owner.json"), metadata)
}

// writePrepared creates and synchronizes the final prepared snapshot record before publication.
func writePrepared(directory string, metadata snapshotMetadata) error {
	checksum, err := checksumSnapshot(metadata)
	if err != nil {
		return err
	}
	metadata.Checksum = checksum
	return writeExclusiveJSON(filepath.Join(directory, "metadata.json"), metadata)
}

// writeExclusiveJSON writes one private, bounded metadata file without replacing an existing identity proof.
func writeExclusiveJSON(name string, value any) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(encoded)+1 > metadataLimit {
		return errors.New("snapshot metadata exceeds size limit")
	}
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(err, file.Close())
	}
	return file.Close()
}

// readOwner loads a strictly bounded owner record and verifies its schema, checksum, and staging identity syntax.
func readOwner(directory string) (ownerMetadata, error) {
	var metadata ownerMetadata
	if err := readStrictJSON(filepath.Join(directory, "owner.json"), &metadata); err != nil {
		return ownerMetadata{}, err
	}
	expected, err := checksumOwner(metadata)
	if err != nil || metadata.Checksum != expected || !validOwnerMetadata(metadata) {
		return ownerMetadata{}, fmt.Errorf("%w: owner metadata checksum or identity is invalid", ErrCorrupt)
	}
	return metadata, nil
}

// readPrepared loads a strictly bounded prepared record and verifies its schema, checksum, state, and identities.
func readPrepared(directory string) (snapshotMetadata, error) {
	var metadata snapshotMetadata
	if err := readStrictJSON(filepath.Join(directory, "metadata.json"), &metadata); err != nil {
		return snapshotMetadata{}, err
	}
	expected, err := checksumSnapshot(metadata)
	if err != nil || metadata.Checksum != expected || !validSnapshotMetadata(metadata) {
		return snapshotMetadata{}, fmt.Errorf("%w: prepared metadata checksum or identity is invalid", ErrCorrupt)
	}
	return metadata, nil
}

// readStrictJSON rejects unsafe metadata files, oversized bytes, unknown fields,
// trailing values and unsupported legacy vocabulary; owned Close errors propagate.
func readStrictJSON(name string, destination any) error {
	payload, err := readMetadataBytes(name)
	if err != nil {
		return err
	}
	if err := strictjson.Decode(payload, destination); err != nil {
		return fmt.Errorf("%w: decode metadata: %v", ErrCorrupt, err)
	}
	if metadata, ok := destination.(*snapshotMetadata); ok {
		if err := validateSnapshotRootVocabulary(payload, metadata.SchemaVersion); err != nil {
			return fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
	}
	if metadata, ok := destination.(*ownerMetadata); ok {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(payload, &fields); err != nil {
			return err
		}
		if _, present := fields["creation_intent"]; present && metadata.SchemaVersion != stableOwnerVersion {
			return fmt.Errorf("%w: legacy owner contains creation_intent vocabulary", ErrCorrupt)
		}
	}
	return nil
}

// readMetadataBytes retains exact control bytes for semantic decoding and
// recovery fingerprints. It rejects links, foreign/shared files and changes
// across the bounded read; failure after open is never absence or usable proof.
func readMetadataBytes(name string) (payload []byte, resultErr error) {
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 || info.Size() > metadataLimit {
		return nil, fmt.Errorf("%w: metadata is not a private bounded regular file", ErrCorrupt)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || stat.Nlink != 1 {
		return nil, fmt.Errorf("%w: metadata has an unsafe Unix identity", ErrCorrupt)
	}
	fd, err := unix.Open(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open observed metadata: %v", ErrCorrupt, err)
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			payload = nil
		}
	}()
	opened, err := file.Stat()
	if err != nil || !sameMetadataObservation(info, opened) {
		return nil, fmt.Errorf("%w: metadata identity changed while opening: %v", ErrCorrupt, err)
	}
	payload, err = io.ReadAll(io.LimitReader(file, metadataLimit+1))
	if err != nil || len(payload) > metadataLimit {
		return nil, fmt.Errorf("%w: read bounded metadata: %v", ErrCorrupt, err)
	}
	after, err := file.Stat()
	if err != nil || !sameMetadataObservation(info, after) {
		return nil, fmt.Errorf("%w: opened metadata changed while reading: %v", ErrCorrupt, err)
	}
	named, err := os.Lstat(name)
	if err != nil || !sameMetadataObservation(info, named) {
		return nil, fmt.Errorf("%w: named metadata changed while reading: %v", ErrCorrupt, err)
	}
	return payload, nil
}

// sameMetadataObservation ignores read-induced atime while comparing inode,
// ownership, links, length and mutation timestamps of one immutable control file.
func sameMetadataObservation(before, after os.FileInfo) bool {
	if before == nil || after == nil {
		return false
	}
	a, okA := before.Sys().(*syscall.Stat_t)
	b, okB := after.Sys().(*syscall.Stat_t)
	return okA && okB && a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

// validOwnerMetadata checks every owner field before it can authorize staging recovery or published access.
func validOwnerMetadata(metadata ownerMetadata) bool {
	versionValid := (metadata.SchemaVersion == 1 || metadata.SchemaVersion == metadataSchemaVersion) && metadata.CreationIntent == ""
	if metadata.SchemaVersion == stableOwnerVersion {
		versionValid = len(metadata.CreationIntent) == 64 && lowerHex(metadata.CreationIntent)
	}
	return versionValid && validSnapshotKey(metadata.SnapshotKey) == nil &&
		validSHA256Digest(metadata.ParentChainID) && metadata.AttemptID.Validate() == nil &&
		validStagingName(metadata.StagingName, metadata.SnapshotKey) && metadata.Directory.Name == "." &&
		metadata.Directory.Device != 0 && metadata.Directory.Inode != 0
}

// validSnapshotMetadata checks the complete prepared identity before returning any writable directory path.
func validSnapshotMetadata(metadata snapshotMetadata) bool {
	return snapshotRootAccessValid(metadata) && validSnapshotKey(metadata.SnapshotKey) == nil &&
		validSHA256Digest(metadata.ParentChainID) && metadata.AttemptID.Validate() == nil && metadata.State == StatePrepared &&
		metadata.Upper.Name == "upper" && metadata.Upper.Device != 0 && metadata.Upper.Inode != 0 &&
		metadata.Work.Name == "work" && metadata.Work.Device != 0 && metadata.Work.Inode != 0
}

// validSnapshotKey enforces a bounded path-independent key before it is hashed into a managed directory name.
func validSnapshotKey(key string) error {
	if key == "" || key == "." || key == ".." || len(key) > 256 || !utf8.ValidString(key) || strings.ContainsAny(key, `/\\`) {
		return errors.New("snapshot key must be a non-empty bounded opaque identifier without path separators")
	}
	for _, character := range key {
		if unicode.IsSpace(character) || unicode.IsControl(character) {
			return errors.New("snapshot key must contain no whitespace or control characters")
		}
	}
	return nil
}

// validSHA256Digest validates the canonical lowercase chain identity accepted from the unpack boundary.
func validSHA256Digest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	for _, character := range value[len("sha256:"):] {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}

// snapshotDirectoryName hashes an opaque key so no caller-controlled identifier participates in path resolution.
func snapshotDirectoryName(key string) string {
	digest := sha256.Sum256([]byte(key))
	return hex.EncodeToString(digest[:])
}

// validStagingName proves a generated staging name is bound to the owner record's exact snapshot key.
func validStagingName(name, key string) bool {
	matches := stagingNamePattern.FindStringSubmatch(name)
	return len(matches) == 3 && matches[1] == snapshotDirectoryName(key)
}

// directoryIdentity reads the stable Unix identity of one real managed directory.
func directoryIdentity(name, relative string) (DirectoryIdentity, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return DirectoryIdentity{}, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return DirectoryIdentity{}, errors.New("managed directory must be a real directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Dev == 0 || stat.Ino == 0 {
		return DirectoryIdentity{}, errors.New("managed directory lacks a stable Unix identity")
	}
	return DirectoryIdentity{Name: relative, Device: uint64(stat.Dev), Inode: uint64(stat.Ino)}, nil
}

// validateOwnedDirectory requires an exact owner-only mode and current effective-user ownership for a control directory.
func validateOwnedDirectory(name string) error {
	info, err := os.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o700 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("must be an owner-only real directory with exact mode 0700")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return errors.New("must be owned by the effective daemon user")
	}
	return nil
}

// identityMatches verifies that a directory still has the exact device and inode recorded at preparation.
func identityMatches(name string, expected DirectoryIdentity) error {
	if err := validateOwnedDirectory(name); err != nil {
		return err
	}
	observed, err := directoryIdentity(name, expected.Name)
	if err != nil {
		return err
	}
	if observed != expected {
		return errors.New("managed directory device or inode differs from metadata")
	}
	return nil
}

// validateSnapshotLayout rejects missing, extra, or type-confused top-level entries before reading published metadata.
func validateSnapshotLayout(directory string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	if len(entries) != 4 {
		return fmt.Errorf("%w: snapshot has unexpected top-level entries", ErrCorrupt)
	}
	expected := map[string]bool{"owner.json": false, "metadata.json": false, "upper": false, "work": false}
	for _, entry := range entries {
		if _, found := expected[entry.Name()]; !found {
			return fmt.Errorf("%w: unexpected snapshot entry %q", ErrCorrupt, entry.Name())
		}
		expected[entry.Name()] = true
	}
	for name, found := range expected {
		if !found {
			return fmt.Errorf("%w: missing snapshot entry %q", ErrCorrupt, name)
		}
	}
	return nil
}

// validateRecoverableStaging proves a generated unpublished directory contains only the snapshotter's known private layout.
func validateRecoverableStaging(directory, entryName string) error {
	if err := validateOwnedDirectory(directory); err != nil {
		return err
	}
	owner, err := readOwner(directory)
	if err != nil {
		return err
	}
	if owner.StagingName != entryName || !validStagingName(entryName, owner.SnapshotKey) {
		return errors.New("staging name differs from owner proof")
	}
	if err := identityMatches(directory, owner.Directory); err != nil {
		return err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	allowed := map[string]bool{"owner.json": true, "metadata.json": true, "upper": true, "work": true}
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			return fmt.Errorf("unexpected staging entry %q", entry.Name())
		}
	}
	for _, child := range []string{"upper", "work"} {
		name := filepath.Join(directory, child)
		mode := os.FileMode(0o700)
		if owner.SchemaVersion == metadataSchemaVersion && child == "upper" {
			mode = 0o755
		}
		if err := validateOptionalStagingChild(name, mode); err != nil {
			return err
		}
	}
	metadataName := filepath.Join(directory, "metadata.json")
	if _, err := os.Lstat(metadataName); err == nil {
		metadata, readErr := readPrepared(directory)
		if readErr != nil {
			return readErr
		}
		if metadata.SchemaVersion != owner.SchemaVersion || metadata.SnapshotKey != owner.SnapshotKey || metadata.ParentChainID != owner.ParentChainID || metadata.AttemptID != owner.AttemptID {
			return errors.New("prepared staging metadata differs from owner proof")
		}
		if err := validateSnapshotUpper(directory, owner, metadata); err != nil {
			return err
		}
		if err := identityMatches(filepath.Join(directory, "work"), metadata.Work); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// validateOptionalEmptyOwnedDirectory accepts an absent pre-creation child or a private empty directory created by Prepare.
func validateOptionalEmptyOwnedDirectory(name string) error {
	if err := validateOwnedDirectory(name); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	entries, err := os.ReadDir(name)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return errors.New("unpublished writable staging directory is not empty")
	}
	return nil
}

// writableUsage walks a verified upper directory without following links,
// counts each Unix inode once, and caps visited entries so one request cannot
// grow the deduplication set or hold its lifecycle read lock without bound.
func writableUsage(ctx context.Context, root string) (Usage, error) {
	return writableUsageWithLimit(ctx, root, maximumWritableUsageEntries)
}

// writableUsageWithLimit applies the production traversal algorithm with an
// explicit entry budget so boundary and cancellation behavior can be tested
// without manufacturing the full production limit.
func writableUsageWithLimit(ctx context.Context, root string, maximumEntries uint64) (Usage, error) {
	if maximumEntries == 0 {
		return Usage{}, fmt.Errorf("%w: entry budget must be non-zero", ErrUsageLimit)
	}
	scanner := writableUsageScanner{
		ctx: ctx, maximumEntries: maximumEntries,
		seen: make(map[[2]uint64]struct{}),
	}
	rootDirectory, err := scanner.visit(root)
	if err != nil {
		return Usage{}, err
	}
	directories := make([]writableUsageDirectory, 0, 16)
	if rootDirectory != nil {
		directories = append(directories, *rootDirectory)
	}
	for len(directories) != 0 {
		last := len(directories) - 1
		directory := directories[last]
		directories = directories[:last]
		if err := scanner.scanDirectory(directory, &directories); err != nil {
			return Usage{}, err
		}
	}
	if scanner.usage.Inodes == 0 {
		return Usage{}, fmt.Errorf("%w: writable usage omitted its managed root", ErrCorrupt)
	}
	return scanner.usage, nil
}

// writableUsageDirectory carries the lstat identity that a later no-follow
// directory open must still match before any children are accepted.
type writableUsageDirectory struct {
	path     string
	identity [2]uint64
}

// writableUsageScanner owns the bounded traversal state shared across batched
// directory reads; both its inode set and pending directory stack are capped by
// maximumEntries.
type writableUsageScanner struct {
	ctx            context.Context
	maximumEntries uint64
	visited        uint64
	usage          Usage
	seen           map[[2]uint64]struct{}
}

// visit accounts one path without following symbolic links and returns a
// directory identity only when that exact inode needs a later child scan.
func (scanner *writableUsageScanner) visit(name string) (*writableUsageDirectory, error) {
	if err := contextError(scanner.ctx); err != nil {
		return nil, err
	}
	if scanner.visited >= scanner.maximumEntries {
		return nil, fmt.Errorf("%w: writable layer exceeds %d entries", ErrUsageLimit, scanner.maximumEntries)
	}
	scanner.visited++
	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Size < 0 || stat.Blocks < 0 {
		return nil, fmt.Errorf("%w: writable entry has invalid Unix usage metadata", ErrCorrupt)
	}
	identity := [2]uint64{uint64(stat.Dev), uint64(stat.Ino)}
	if _, duplicate := scanner.seen[identity]; !duplicate {
		scanner.seen[identity] = struct{}{}
		apparent, blocks := uint64(stat.Size), uint64(stat.Blocks)
		if blocks > math.MaxUint64/512 {
			return nil, fmt.Errorf("%w: allocated-byte accounting overflow", ErrCorrupt)
		}
		allocated := blocks * 512
		if scanner.usage.ApparentBytes > math.MaxUint64-apparent ||
			scanner.usage.AllocatedBytes > math.MaxUint64-allocated || scanner.usage.Inodes == math.MaxUint64 {
			return nil, fmt.Errorf("%w: writable usage accounting overflow", ErrCorrupt)
		}
		scanner.usage.ApparentBytes += apparent
		scanner.usage.AllocatedBytes += allocated
		scanner.usage.Inodes++
	}
	if !info.IsDir() {
		return nil, nil
	}
	return &writableUsageDirectory{path: name, identity: identity}, nil
}

// scanDirectory reads a verified directory in fixed-size batches, checking
// cancellation between syscalls and refusing a symlink or inode replacement
// between discovery and traversal.
func (scanner *writableUsageScanner) scanDirectory(directory writableUsageDirectory, pending *[]writableUsageDirectory) error {
	if err := contextError(scanner.ctx); err != nil {
		return err
	}
	descriptor, err := unix.Open(directory.path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(descriptor), directory.path)
	if file == nil {
		_ = unix.Close(descriptor)
		return fmt.Errorf("%w: writable directory descriptor is invalid", ErrCorrupt)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || [2]uint64{uint64(stat.Dev), uint64(stat.Ino)} != directory.identity {
		return fmt.Errorf("%w: writable directory identity changed during usage scan", ErrCorrupt)
	}
	for {
		if err := contextError(scanner.ctx); err != nil {
			return err
		}
		entries, readErr := file.ReadDir(writableUsageReadBatch)
		if err := contextError(scanner.ctx); err != nil {
			return err
		}
		for _, entry := range entries {
			child, err := scanner.visit(filepath.Join(directory.path, entry.Name()))
			if err != nil {
				return err
			}
			if child != nil {
				*pending = append(*pending, *child)
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

// removeTreeNoFollow unlinks only the selected filesystem tree and never follows a symlink during cleanup.
func removeTreeNoFollow(name string) error {
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return os.Remove(name)
	}
	entries, err := os.ReadDir(name)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := removeTreeNoFollow(filepath.Join(name, entry.Name())); err != nil {
			return err
		}
	}
	return os.Remove(name)
}

// publishNoReplace atomically exposes one fully synchronized staging directory without replacing another snapshot.
func publishNoReplace(staging, destination string) error {
	if err := unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return os.ErrExist
		}
		return err
	}
	return nil
}

// syncDirectory flushes a directory entry update before its caller reports durable success.
func syncDirectory(name string) error {
	directory, err := os.Open(name)
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// contextError rejects nil or canceled contexts before a new snapshot side effect.
func contextError(ctx context.Context) error {
	if ctx == nil {
		return errors.New("snapshot context is nil")
	}
	return ctx.Err()
}
