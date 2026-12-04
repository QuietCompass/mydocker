package isolation

import (
	"errors"
	"path"
	"reflect"
	"strings"
)

// MountInventoryEntry retains the full parsed mount and propagation fields.
// Parsing supplies no ownership authority; callers match each entry to held FDs.
type MountInventoryEntry struct {
	Mount       RootfsViewMountIdentity
	Propagation []string
}

// ParseMountInventory rejects partial, oversized, duplicate and ambiguous
// inventories before a final managed source gate evaluates every mount entry.
func ParseMountInventory(raw []byte) ([]MountInventoryEntry, error) {
	return parseMountInventory(raw, false, nil)
}

// ParseHostMountInventory retains every host row, including stacked targets
// outside a managed source. It rejects duplicate identities and malformed rows;
// callers must still reject crossings and ambiguity affecting their held roots.
// Final workload views must use ParseMountInventory's stricter target contract.
func ParseHostMountInventory(raw []byte) ([]MountInventoryEntry, error) {
	return parseMountInventory(raw, true, hostNamespaceMountRoot)
}

// hostNamespaceMountRoot recognizes only the observed nsfs mount-namespace
// pin spelling. Its root is a pseudo-inode label, not an absolute directory;
// callers must still qualify its actual target against every held source.
func hostNamespaceMountRoot(mount RootfsViewMountIdentity) bool {
	if mount.Filesystem != "nsfs" || mount.Source != "nsfs" || mount.DeviceMajor != 0 || !strings.HasPrefix(mount.Root, "mnt:[") || !strings.HasSuffix(mount.Root, "]") {
		return false
	}
	_, err := viewMountNumber(strings.TrimSuffix(strings.TrimPrefix(mount.Root, "mnt:["), "]"), 32, false)
	return err == nil
}

// ParseIOMountInventory retains the one kernel //deleted root of the managed
// DNS bind. The caller must authenticate the complete DNS ACK and match its
// held target FD, both mount IDs and inode generation before invoking this
// parser; parsing neither grants ownership nor substitutes for final FD checks.
// All targets, duplicate rules and other final-view roots remain strict.
func ParseIOMountInventory(raw []byte, dns RootfsViewObjectIdentity) ([]MountInventoryEntry, error) {
	rule, err := managedDNSRoot(dns)
	if err != nil {
		return nil, err
	}
	return parseMountInventory(raw, false, rule)
}

// managedDNSRoot binds the kernel's deleted-dentry notation to the verified
// fixed ext4 resolver mount. Its root is retained as evidence, never as a path.
func managedDNSRoot(dns RootfsViewObjectIdentity) (func(RootfsViewMountIdentity) bool, error) {
	if dns.MountID == 0 || dns.Inode == 0 || dns.Mode != 0o100600 || dns.UID != 0 || dns.FilesystemMagic != 0xef53 {
		return nil, errors.New("mount inventory lacks original DNS target")
	}
	return func(mount RootfsViewMountIdentity) bool {
		if mount.Target != "/etc/resolv.conf" || mount.Filesystem != "ext4" || mount.MountID != dns.MountID || mount.DeviceMajor != dns.DeviceMajor || mount.DeviceMinor != dns.DeviceMinor || !strings.HasSuffix(mount.Root, "//deleted") {
			return false
		}
		linked := strings.TrimSuffix(mount.Root, "//deleted")
		return path.IsAbs(linked) && path.Clean(linked) == linked && path.Base(linked) == ".mydocker-resolv.conf.mount-source"
	}, nil
}

// parseMountInventory shares bounded syntax and identity validation while
// keeping host inventory collection distinct from final-view qualification.
func parseMountInventory(raw []byte, allowStackedTargets bool, specialRoot func(RootfsViewMountIdentity) bool) ([]MountInventoryEntry, error) {
	if len(raw) == 0 || len(raw) > 1<<20 || raw[len(raw)-1] != '\n' || strings.ContainsRune(string(raw), 0) {
		return nil, errors.New("mount inventory incomplete or oversized")
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	if len(lines) > 1024 {
		return nil, errors.New("mount inventory exceeds node bound")
	}
	seen := map[uint64]bool{}
	targets := map[string]bool{}
	result := make([]MountInventoryEntry, 0, len(lines))
	for _, line := range lines {
		if strings.Join(strings.Fields(line), " ") != line {
			return nil, errors.New("mount inventory has ambiguous whitespace")
		}
		mount, propagation, err := parseRootfsViewMountInfoWithRoot(line, specialRoot)
		if err != nil {
			return nil, err
		}
		if seen[mount.MountID] || !allowStackedTargets && targets[mount.Target] {
			return nil, errors.New("mount inventory repeats identity or stacked target")
		}
		seen[mount.MountID] = true
		targets[mount.Target] = true
		result = append(result, MountInventoryEntry{Mount: mount, Propagation: append([]string(nil), propagation...)})
	}
	return result, nil
}

// SameDevptsMount canonicalizes only documented kernel numeric spellings before
// comparing an actual row with the already validated private-devpts ACK.
func SameDevptsMount(actual, expected RootfsViewMountIdentity) bool {
	options, err := canonicalDevptsSuperOptions(actual.SuperOptions)
	if err != nil {
		return false
	}
	actual.SuperOptions = options
	return reflect.DeepEqual(actual, expected)
}
