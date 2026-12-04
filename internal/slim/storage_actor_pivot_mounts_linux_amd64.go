//go:build linux && amd64

package slim

import (
	"errors"
	"strconv"
	"strings"
)

const storageActorOldRootTarget = "/run/mydocker-executor/control/oldroot"

// storageActorPivotRows preserves every mountinfo field, including parent,
// source and superoptions. Only the two kernel parent changes and the exact
// target rebase are permitted; these observations do not reopen authority.
type storageActorPivotRows map[uint64][]string

// parseStorageActorPivotRows rejects incomplete or shared mount inventories and
// retains the complete row instead of the narrower pin identity projection.
func parseStorageActorPivotRows(raw []byte) (storageActorPivotRows, error) {
	rows, err := parseQuotaPinMounts(raw)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	out := storageActorPivotRows{}
	for i, row := range rows {
		if len(row.Optional) != 0 {
			return nil, errors.New("actor pivot requires complete private mount inventory")
		}
		fields := strings.Fields(lines[i])
		if strings.Join(fields, " ") != lines[i] {
			return nil, errors.New("actor pivot mount row is not canonical")
		}
		out[row.ID] = append([]string(nil), fields...)
	}
	return out, nil
}

// storageActorPivotTarget decodes the existing kernel mountinfo target and
// rejects noncanonical escapes rather than permitting arbitrary relative paths.
func storageActorPivotTarget(raw string) (string, error) {
	target := raw
	for _, pair := range [][2]string{{"\\040", " "}, {"\\011", "\t"}, {"\\012", "\n"}, {"\\134", "\\"}} {
		target = strings.ReplaceAll(target, pair[0], pair[1])
	}
	if target == "" || target[0] != '/' || strings.ContainsAny(target, "\x00\n\t") || storageActorMountEscape(target) != raw {
		return "", errors.New("actor pivot target encoding is unsafe")
	}
	return target, nil
}

// storageActorMountEscape emits the kernel's mountinfo escapes for an already
// validated absolute target. It is never used to construct a syscall path.
func storageActorMountEscape(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\134")
	value = strings.ReplaceAll(value, " ", "\\040")
	value = strings.ReplaceAll(value, "\t", "\\011")
	return strings.ReplaceAll(value, "\n", "\\012")
}

// expectedStorageActorPivotRows models the exact pivot_root mount-tree move:
// new root takes the inherited root's parent, inherited root becomes a child of
// the overlay, and all other parent identities stay unchanged. The actual
// owner still must compare live root FDs and every observed resulting row.
func expectedStorageActorPivotRows(before []byte, initialRoot, overlay uint64) (storageActorPivotRows, error) {
	rows, err := parseStorageActorPivotRows(before)
	if err != nil {
		return nil, err
	}
	old, oldOK := rows[initialRoot]
	next, nextOK := rows[overlay]
	if !oldOK || !nextOK || initialRoot == overlay || old[4] != "/" || next[4] != storageActorRootfsTarget || old[3] != "/" || next[3] != "/" {
		return nil, errors.New("actor pivot root mount originals do not match")
	}
	oldParent := old[1]
	if oldParent == strconv.FormatUint(initialRoot, 10) {
		return nil, errors.New("actor pivot inherited root is not attached")
	}
	belongs := func(id uint64) (bool, error) {
		seen := map[uint64]bool{}
		for {
			if id == overlay {
				return true, nil
			}
			if id == initialRoot {
				return false, nil
			}
			if seen[id] {
				return false, errors.New("actor pivot mount parent cycle")
			}
			seen[id] = true
			row, ok := rows[id]
			if !ok {
				return false, errors.New("actor pivot mount is outside original root tree")
			}
			parent, e := strconv.ParseUint(row[1], 10, 64)
			if e != nil {
				return false, e
			}
			id = parent
		}
	}
	out := storageActorPivotRows{}
	for id, row := range rows {
		target, err := storageActorPivotTarget(row[4])
		if err != nil {
			return nil, err
		}
		child, err := belongs(id)
		if err != nil {
			return nil, err
		}
		changed := append([]string(nil), row...)
		if child {
			if target == storageActorRootfsTarget {
				target = "/"
			} else if strings.HasPrefix(target, storageActorRootfsTarget+"/") {
				target = strings.TrimPrefix(target, storageActorRootfsTarget)
			} else {
				return nil, errors.New("actor pivot overlay descendant path differs from parent graph")
			}
		} else {
			if target == "/" {
				target = storageActorOldRootTarget
			} else {
				target = storageActorOldRootTarget + target
			}
		}
		changed[4] = storageActorMountEscape(target)
		if id == initialRoot {
			changed[1] = strconv.FormatUint(overlay, 10)
		}
		if id == overlay {
			changed[1] = oldParent
		}
		out[id] = changed
	}
	return out, nil
}

// verifyStorageActorPivotRows compares complete observed rows by their original
// mount IDs. List order is not authority; missing, extra or altered fields fail.
func verifyStorageActorPivotRows(want storageActorPivotRows, actual []byte) error {
	got, err := parseStorageActorPivotRows(actual)
	if err != nil {
		return err
	}
	if len(got) != len(want) {
		return errors.New("actor pivot changed full mount inventory cardinality")
	}
	for id, row := range want {
		other, ok := got[id]
		if !ok || strings.Join(row, " ") != strings.Join(other, " ") {
			return errors.New("actor pivot changed an unexpected mount field")
		}
	}
	return nil
}
