//go:build linux

package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"mydocker/internal/ownership"
	"mydocker/internal/strictjson"
)

const sourceInventoryLimit = 65536

// SourceInventoryEntry retains one original storage incarnation, including its
// optional durable deletion fence; it is observation, never cleanup authority.
type SourceInventoryEntry struct {
	Request     Request
	Cleanup     *ownership.WorkspaceDeleteAuthority
	Observation SourceDiscovery
}

// Clone prevents a recovery caller from modifying the original observation or
// retained deletion fence through a shared optional pointer.
func (entry SourceInventoryEntry) Clone() SourceInventoryEntry {
	entry.Request = entry.Request.Clone()
	if entry.Cleanup != nil {
		cleanup := *entry.Cleanup
		entry.Cleanup = &cleanup
	}
	entry.Observation = entry.Observation.Clone()
	return entry
}

// SourceInventory covers every controlled root member, including old deletion
// journals. Its digest binds the complete original inventory, not mutable data.
type SourceInventory struct {
	Entries        []SourceInventoryEntry
	EvidenceSHA256 string
}

// Clone detaches all inventory entries before handing observations to another
// recovery participant; an absent slice keeps its original representation.
func (inventory SourceInventory) Clone() SourceInventory {
	if inventory.Entries != nil {
		entries := make([]SourceInventoryEntry, len(inventory.Entries))
		for index, entry := range inventory.Entries {
			entries[index] = entry.Clone()
		}
		inventory.Entries = entries
	}
	return inventory
}

// inventoryDirectory supplements ext4 semantic readback with direct native
// identity after callbacks; contents, access time and data timestamps are absent.
type inventoryDirectory struct {
	Device, Inode, MountID uint64
	UID, GID, Mode         uint32
	BirthTimePresent       bool
	BirthTimeSeconds       int64
	BirthTimeNanoseconds   uint32
}

// inventoryControl preserves exact bounded bytes through their SHA-256 and all
// mutation-sensitive regular-file facts without retaining workload payloads.
type inventoryControl struct {
	Name           string
	Device, Inode  uint64
	MountID        uint64
	UID, GID, Mode uint32
	Links          uint64
	Size           int64
	Modified       unix.Timespec
	Changed        unix.Timespec
	SHA256         string
}

// inventoryMember represents a fixed root directory or deletion file together
// with every immediate control member and the optional data-root identity.
type inventoryMember struct {
	Name      string
	Directory *inventoryDirectory
	Data      *inventoryDirectory
	Controls  []inventoryControl
}

// inventoryOriginals is a deterministic commitment to all current root names
// and control objects; request inputs are independently decoded from these bytes.
type inventoryOriginals struct {
	Root    inventoryDirectory
	Members []inventoryMember
}

// inventoryIntent joins the two owner-derived root names without using a
// Workspace ID as an incarnation key or inferring owner identity from its token.
type inventoryIntent struct {
	Request Request
	Owner   *ownerRecord
	Delete  *deleteRecord
	Parent  bool
}

// DiscoverInventory inspects the entire already-open root under its retained
// exclusive lock. Unknown names, unowned partials and changed originals fail
// closed before any service may begin recovery mutation.
func (store *FileStore) DiscoverInventory(ctx context.Context) (SourceInventory, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.discoverInventory(ctx, sourceInventoryLimit)
}

// discoverInventory keeps one bounded complete observation under the caller's
// store mutex; the final two native passes run after every semantic callback.
func (store *FileStore) discoverInventory(ctx context.Context, limit int) (inventory SourceInventory, resultErr error) {
	defer func() {
		if resultErr != nil {
			inventory = SourceInventory{}
		}
	}()
	if err := checkContext(ctx); err != nil {
		return inventory, err
	}
	if store.root == nil {
		return inventory, errors.New("workspace store is closed")
	}
	originals, intents, err := store.captureInventory(ctx, limit)
	if err != nil {
		return inventory, errors.Join(ErrUnknown, err)
	}
	if err := store.verifyRoot(ctx); err != nil {
		return inventory, err
	}
	for _, intent := range intents {
		request := SourceDiscoveryRequest{Request: intent.Request}
		if intent.Delete != nil {
			cleanup := intent.Delete.Authority
			request.Cleanup = &cleanup
			if cleanup.SourceSHA256 != "" {
				if intent.Delete.Source == nil {
					return inventory, ErrUnknown
				}
				source := *intent.Delete.Source
				request.Expected = &source
			}
		}
		observation, err := store.discoverSource(ctx, request)
		if err != nil {
			return inventory, err
		}
		if observation.Presence == SourceAbsent || (observation.Presence == SourceRemoved && intent.Parent) {
			return inventory, ErrUnknown
		}
		inventory.Entries = append(inventory.Entries, SourceInventoryEntry{Request: request.Request, Cleanup: request.Cleanup, Observation: observation}.Clone())
	}
	for pass := 0; pass < 2; pass++ {
		current, _, err := store.captureInventory(ctx, limit)
		if err != nil || !reflect.DeepEqual(current, originals) {
			return inventory, errors.Join(ErrUnknown, errors.New("workspace inventory changed during discovery"), err)
		}
	}
	if err := checkContext(ctx); err != nil {
		return inventory, err
	}
	inventory.EvidenceSHA256, err = recordChecksum(struct {
		SchemaVersion uint32
		Identity      directoryIdentity
		Originals     inventoryOriginals
		Entries       []SourceInventoryEntry
	}{1, store.identity, originals, inventory.Entries})
	return inventory, err
}

// captureInventory reads all root members with direct OS calls and strict
// decoding only; it never invokes an injected identity or durability callback.
func (store *FileStore) captureInventory(ctx context.Context, limit int) (originals inventoryOriginals, intents []inventoryIntent, resultErr error) {
	if limit <= 0 || limit > sourceInventoryLimit {
		return originals, nil, errors.New("workspace inventory bound is invalid")
	}
	root, err := readInventoryDirectory(store.root)
	if err != nil {
		return originals, nil, err
	}
	if root.UID != uint32(os.Geteuid()) || root.Mode != unix.S_IFDIR|0o700 {
		return originals, nil, ErrUnknown
	}
	originals.Root = root
	names, err := listNamesBounded(store.root, limit+1)
	if err != nil || len(names) > limit {
		return originals, nil, errors.Join(ErrUnknown, errors.New("workspace root inventory exceeds its complete enumeration bound"), err)
	}
	sort.Strings(names)
	byToken := make(map[string]inventoryIntent)
	for _, name := range names {
		if err := checkContext(ctx); err != nil {
			return originals, nil, err
		}
		token, deleting, err := inventoryRootToken(name)
		if err != nil {
			return originals, nil, err
		}
		member := inventoryMember{Name: name}
		intent := byToken[token]
		if deleting {
			payload, control, err := readInventoryControl(store.root, name)
			if err != nil || control.Device != root.Device || control.MountID != root.MountID {
				return originals, nil, errors.Join(ErrUnknown, err)
			}
			var journal deleteRecord
			if err := strictjson.Decode(payload, &journal); err != nil {
				return originals, nil, err
			}
			if err := journal.Request.Validate(); err != nil || journal.Request.Storage != nil || deletionName(journal.Request) != name {
				return originals, nil, errors.Join(ErrUnknown, err)
			}
			if intent.Owner != nil && !intent.Request.Equal(journal.Request) {
				return originals, nil, ErrUnknown
			}
			intent.Request, intent.Delete = journal.Request, &journal
			member.Controls = []inventoryControl{control}
		} else {
			var owner *ownerRecord
			member, owner, err = captureInventoryParent(store.root, name, root)
			if err != nil {
				return originals, nil, err
			}
			if owner != nil {
				if err := owner.Request.Validate(); err != nil || owner.Request.Storage != nil || parentName(owner.Request) != name {
					return originals, nil, errors.Join(ErrUnknown, err)
				}
				if intent.Delete != nil && !intent.Request.Equal(owner.Request) {
					return originals, nil, ErrUnknown
				}
				intent.Request, intent.Owner = owner.Request, owner
			}
			intent.Parent = true
		}
		byToken[token] = intent
		originals.Members = append(originals.Members, member)
	}
	tokens := make([]string, 0, len(byToken))
	for token, intent := range byToken {
		if intent.Owner == nil && intent.Delete == nil {
			return originals, nil, fmt.Errorf("%w: workspace object lacks its original owner", ErrUnknown)
		}
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	for _, token := range tokens {
		intents = append(intents, byToken[token])
	}
	if err := store.verifyInventoryRoot(root); err != nil {
		return originals, nil, err
	}
	return originals, intents, checkContext(ctx)
}

// inventoryRootToken permits only the exact canonical object and retained
// deletion vocabularies; a path-like or merely similar name is never ignored.
func inventoryRootToken(name string) (string, bool, error) {
	deleting := strings.HasPrefix(name, "delete-") && strings.HasSuffix(name, ".json")
	var token string
	if deleting {
		token = strings.TrimSuffix(strings.TrimPrefix(name, "delete-"), ".json")
	} else if strings.HasPrefix(name, "object-") {
		token = strings.TrimPrefix(name, "object-")
	}
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != token {
		return "", false, fmt.Errorf("%w: undeclared workspace root member %q", ErrUnknown, name)
	}
	return token, deleting, nil
}

// captureInventoryParent captures only fixed immediate control files and the
// data root; workload children are never opened, listed or hashed here.
func captureInventoryParent(root *os.File, name string, rootIdentity inventoryDirectory) (member inventoryMember, owner *ownerRecord, resultErr error) {
	member.Name = name
	parent, err := openChildDirectory(root, name)
	if err != nil {
		return member, nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, parent.Close()) }()
	identity, err := readInventoryDirectory(parent)
	if err != nil || identity.Device != rootIdentity.Device || identity.MountID != rootIdentity.MountID || identity.UID != uint32(os.Geteuid()) || identity.Mode != unix.S_IFDIR|0o700 {
		return member, nil, errors.Join(ErrUnknown, err)
	}
	member.Directory = &identity
	names, err := listNamesBounded(parent, 5)
	if err != nil {
		return member, nil, err
	}
	sort.Strings(names)
	for _, child := range names {
		switch child {
		case "owner.json", "fresh.json", "source.json":
			payload, control, err := readInventoryControl(parent, child)
			if err != nil || control.Device != rootIdentity.Device || control.MountID != rootIdentity.MountID {
				return member, nil, errors.Join(ErrUnknown, err)
			}
			member.Controls = append(member.Controls, control)
			if child == "owner.json" {
				var record ownerRecord
				if err := strictjson.Decode(payload, &record); err != nil {
					return member, nil, err
				}
				owner = &record
			}
		case "data":
			data, err := openChildDirectory(parent, child)
			if err != nil {
				return member, nil, err
			}
			identity, readErr := readInventoryDirectory(data)
			if err := errors.Join(readErr, data.Close()); err != nil {
				return member, nil, err
			}
			if identity.Device != rootIdentity.Device || identity.MountID != rootIdentity.MountID {
				return member, nil, ErrUnknown
			}
			member.Data = &identity
		default:
			return member, nil, fmt.Errorf("%w: undeclared workspace object member %q", ErrUnknown, child)
		}
	}
	return member, owner, nil
}

// readInventoryDirectory uses native stat/statx to supplement the semantic
// ext4 reader and detect late callback substitutions without invoking it again.
func readInventoryDirectory(file *os.File) (inventoryDirectory, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return inventoryDirectory{}, err
	}
	var extended unix.Statx_t
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, directoryStatxMask|unix.STATX_BTIME, &extended); err != nil {
		return inventoryDirectory{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Nlink == 0 || stat.Ino == 0 || extended.Mask&directoryStatxMask != directoryStatxMask || extended.Mnt_id == 0 || extended.Nlink == 0 || uint64(extended.Nlink) != uint64(stat.Nlink) || extended.Ino != stat.Ino || extended.Mode != uint16(stat.Mode) || extended.Uid != stat.Uid || extended.Gid != stat.Gid || unix.Mkdev(extended.Dev_major, extended.Dev_minor) != uint64(stat.Dev) {
		return inventoryDirectory{}, ErrUnknown
	}
	return inventoryDirectory{Device: uint64(stat.Dev), Inode: stat.Ino, MountID: extended.Mnt_id, UID: stat.Uid, GID: stat.Gid, Mode: uint32(stat.Mode), BirthTimePresent: extended.Mask&unix.STATX_BTIME != 0, BirthTimeSeconds: extended.Btime.Sec, BirthTimeNanoseconds: extended.Btime.Nsec}, nil
}

// readInventoryControl captures a no-follow private single-link bounded file
// with both held and named readback; errors after open never become absence.
func readInventoryControl(parent *os.File, name string) (payload []byte, control inventoryControl, resultErr error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, control, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return nil, control, err
	}
	if before.Mode != unix.S_IFREG|0o600 || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 || before.Size <= 0 || before.Size > metadataLimit {
		return nil, control, ErrUnknown
	}
	payload, err = io.ReadAll(io.LimitReader(file, metadataLimit+1))
	if err != nil || int64(len(payload)) != before.Size {
		return nil, control, errors.Join(ErrUnknown, err)
	}
	var after, named unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		return nil, control, err
	}
	if err := unix.Fstatat(int(parent.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, control, err
	}
	var extended, namedExtended unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, directoryStatxMask, &extended); err != nil {
		return nil, control, err
	}
	if err := unix.Statx(int(parent.Fd()), name, unix.AT_SYMLINK_NOFOLLOW, directoryStatxMask, &namedExtended); err != nil {
		return nil, control, err
	}
	if !sameRecordStat(before, after) || !sameRecordStat(before, named) || !inventoryControlStatx(before, extended) || !inventoryControlStatx(before, namedExtended) || extended.Mnt_id != namedExtended.Mnt_id {
		return nil, control, ErrUnknown
	}
	digest := sha256.Sum256(payload)
	control = inventoryControl{Name: name, Device: uint64(before.Dev), Inode: before.Ino, MountID: extended.Mnt_id, UID: before.Uid, GID: before.Gid, Mode: uint32(before.Mode), Links: uint64(before.Nlink), Size: before.Size, Modified: before.Mtim, Changed: before.Ctim, SHA256: hex.EncodeToString(digest[:])}
	return payload, control, nil
}

// inventoryControlStatx compares every requested native identity fact against
// the original regular-file stat instead of accepting only an inode and mount.
func inventoryControlStatx(stat unix.Stat_t, extended unix.Statx_t) bool {
	return extended.Mask&directoryStatxMask == directoryStatxMask && extended.Mnt_id != 0 && extended.Ino == stat.Ino && uint64(extended.Nlink) == uint64(stat.Nlink) && extended.Mode == uint16(stat.Mode) && extended.Uid == stat.Uid && extended.Gid == stat.Gid && unix.Mkdev(extended.Dev_major, extended.Dev_minor) == uint64(stat.Dev)
}

// verifyInventoryRoot reopens the complete configured no-follow path and checks
// its native identity after closing the temporary descriptor and all callbacks.
func (store *FileStore) verifyInventoryRoot(expected inventoryDirectory) error {
	named, err := openAbsoluteDirectory(store.path)
	if err != nil {
		return err
	}
	identity, readErr := readInventoryDirectory(named)
	if err := errors.Join(readErr, named.Close()); err != nil {
		return err
	}
	retained, err := readInventoryDirectory(store.root)
	if err != nil || identity != expected || retained != expected {
		return errors.Join(ErrUnknown, err)
	}
	return nil
}
