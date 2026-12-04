package snapshot

import (
	"errors"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
)

// quotaAliasMountInfoLimit leaves room for original pin and quota records in
// the existing bounded metadata format; larger inventories cannot authorize an effect.
const quotaAliasMountInfoLimit = 32 << 10

// quotaAliasObjectEqual joins the same held filesystem object across two mount
// namespaces without replacing the original allocator's mount epoch.
func quotaAliasObjectEqual(original, alias QuotaNamespaceFileIdentity) bool {
	return validateNamespaceFile(original) && validateNamespaceFile(alias) &&
		original.Device == alias.Device && original.Inode == alias.Inode &&
		original.Generation == alias.Generation && original.Mode == alias.Mode &&
		original.UID == alias.UID && original.GID == alias.GID && original.Magic == alias.Magic &&
		original.MountID != alias.MountID && original.UniqueMountID != alias.UniqueMountID
}

// validateQuotaBorrowedSources requires each alias mount to occur in the full
// recursively private session inventory, including its independently held root.
// It validates durable evidence only; live callers must reobserve before mounting.
func validateQuotaBorrowedSources(originals [3]QuotaNamespaceFileIdentity, binding QuotaNamespaceBorrowedSources, root isolation.MountRootIdentity) error {
	raw := binding.MountInfo
	if len(raw) == 0 || len(raw) > quotaAliasMountInfoLimit || !strings.HasSuffix(raw, "\n") || strings.ContainsRune(raw, '\x00') {
		return errors.New("borrowed source mount inventory is incomplete or oversized")
	}
	devices := make(map[uint64]uint64)
	filesystems := make(map[uint64]string)
	rootSeen := false
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 10 || fields[6] != "-" {
			return errors.New("borrowed source mount inventory is malformed or not private")
		}
		id, err := quotaAliasMountNumber(fields[0], 64)
		parent, parentErr := quotaAliasMountNumber(fields[1], 64)
		if err != nil || parentErr != nil || id == 0 || parent == 0 {
			return ErrCorrupt
		}
		if _, exists := devices[id]; exists {
			return ErrCorrupt
		}
		parts := strings.Split(fields[2], ":")
		if len(parts) != 2 {
			return ErrCorrupt
		}
		major, err := quotaAliasMountNumber(parts[0], 32)
		minor, minorErr := quotaAliasMountNumber(parts[1], 32)
		if err != nil || minorErr != nil {
			return ErrCorrupt
		}
		device := unix.Mkdev(uint32(major), uint32(minor))
		devices[id] = device
		filesystems[id] = fields[7]
		for _, value := range []string{fields[3], fields[4], fields[8]} {
			if err := quotaAliasMountEscapes(value); err != nil {
				return err
			}
		}
		if !strings.HasPrefix(fields[4], "/") {
			return ErrCorrupt
		}
		if id == root.MountID {
			if fields[4] != "/" || device != root.Device {
				return ErrCorrupt
			}
			rootSeen = true
		}
	}
	if !rootSeen {
		return errors.New("borrowed source inventory omits original session root")
	}
	if binding.Sources[1].MountID != binding.Sources[2].MountID || binding.Sources[1].UniqueMountID != binding.Sources[2].UniqueMountID {
		return errors.New("borrowed upper/work mounts differ")
	}
	objects := make(map[[2]uint64]bool)
	for i, alias := range binding.Sources {
		key := [2]uint64{alias.Device, alias.Inode}
		device, present := devices[alias.MountID]
		if !quotaAliasObjectEqual(originals[i], alias) || !present || device != alias.Device || filesystems[alias.MountID] != "ext4" || objects[key] || alias.Magic != unix.EXT4_SUPER_MAGIC || alias.Mode&unix.S_IFMT != unix.S_IFDIR || alias.Mode&0022 != 0 {
			return errors.New("borrowed source is not the original object on a current private mount")
		}
		objects[key] = true
	}
	return nil
}

// quotaAliasMountNumber rejects alternate numeric spellings in kernel rows.
func quotaAliasMountNumber(value string, bits int) (uint64, error) {
	n, err := strconv.ParseUint(value, 10, bits)
	if err != nil || strconv.FormatUint(n, 10) != value {
		return 0, ErrCorrupt
	}
	return n, nil
}

// quotaAliasMountEscapes permits only kernel mountinfo escapes; stored rows stay
// byte-exact and are never decoded into a path lookup authority.
func quotaAliasMountEscapes(value string) error {
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			continue
		}
		if i+4 > len(value) {
			return ErrCorrupt
		}
		switch value[i : i+4] {
		case `\040`, `\011`, `\012`, `\134`:
		default:
			return ErrCorrupt
		}
		i += 3
	}
	return nil
}
