//go:build linux && amd64 && mydocker_rootful

package storagequota

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// nativeQuotaContractProbe builds synthetic scalar evidence for parser/causality
// tests only. It never invokes native quota, mount, credentials or guest checks.
func nativeQuotaContractProbe(axis string, count uint32) nativeQuotaProbeResult {
	p := nativeQuotaProbeResult{SchemaVersion: 1, Axis: axis, SuccessfulOperations: count, Errno: int(unix.EDQUOT), Directory: nativeQuotaNode{Name: ".", Device: 9, Inode: 20, Mode: unix.S_IFDIR | 0700, UID: 1000, GID: 1001, Links: 2, Size: 4096, Blocks: 8}}
	if axis == "bytes" {
		p.WrittenBytes = uint64(count) * nativeQuotaWriteSize
		p.Files = []nativeQuotaNode{{Name: "probe-bytes", Device: 9, Inode: 30, Mode: unix.S_IFREG | 0600, UID: 1000, GID: 1001, Links: 1, Size: int64(p.WrittenBytes), Blocks: int64(p.WrittenBytes / 512)}}
	} else {
		for i := uint32(0); i < count; i++ {
			p.Files = append(p.Files, nativeQuotaNode{Name: fmt.Sprintf("probe-%06d", i), Device: 9, Inode: uint64(30 + i), Mode: unix.S_IFREG | 0600, UID: 1000, GID: 1001, Links: 1})
		}
	}
	return p
}

// TestNativeQuotaContractProjectOnly rejects other active quota classes and
// filesystem exhaustion before their EDQUOT/ENOSPC could contaminate the gate.
func TestNativeQuotaContractProjectOnly(t *testing.T) {
	state := filesystemQuota{Flags: 0x30}
	fs := unix.Statfs_t{Type: unix.EXT4_SUPER_MAGIC, Bsize: 4096, Bavail: 16384, Ffree: 2048}
	if err := validateNativeQuotaFixtureState(state, fs); err != nil {
		t.Fatal(err)
	}
	for _, flags := range []uint16{0, 0x10, 0x20, 0x31, 0x33, 0x3f, 0x70} {
		state.Flags = flags
		if err := validateNativeQuotaFixtureState(state, fs); err == nil {
			t.Fatalf("accepted nonexclusive flags %#x", flags)
		}
	}
	state.Flags = 0x30
	for _, fault := range []string{"type", "block", "bytes", "inodes"} {
		changed := fs
		switch fault {
		case "type":
			changed.Type = unix.TMPFS_MAGIC
		case "block":
			changed.Bsize = 1024
		case "bytes":
			changed.Bavail--
		case "inodes":
			changed.Ffree--
		}
		if err := validateNativeQuotaFixtureState(state, changed); err == nil {
			t.Fatal("accepted fixture drift", fault)
		}
	}
}

// TestNativeQuotaContractResult requires typed complete evidence, rejecting
// ambiguous/missing messages and zero-field omissions rather than accepting PASS text.
func TestNativeQuotaContractResult(t *testing.T) {
	probe := nativeQuotaContractProbe("inodes", 2)
	raw, err := json.Marshal(probe)
	if err != nil {
		t.Fatal(err)
	}
	message := nativeQuotaProbePrefix + string(raw) + "\n"
	if _, err := decodeNativeQuotaProbe([]byte("=== RUN probe\n"+message+"--- PASS: probe\n"), "inodes"); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{"PASS\n", message + message, strings.Replace(message, `"written_bytes":0,`, "", 1), strings.Replace(message, `"written_bytes":0`, `"written_bytes":null`, 1), strings.Replace(message, `"blocks":0`, `"blocks":null`, 1), strings.Replace(message, `"probe-000000"`, `"probe-foreign"`, 1), strings.Replace(message, `"inode":31`, `"inode":30`, 1), strings.Replace(message, `"errno":122`, `"errno":28`, 1)} {
		if _, err := decodeNativeQuotaProbe([]byte(output), "inodes"); err == nil {
			t.Fatalf("accepted malformed result %s", output)
		}
	}
	if _, err := decodeNativeQuotaProbe([]byte(message), "bytes"); err == nil {
		t.Fatal("accepted wrong axis")
	}
}

// TestNativeQuotaContractAttribution rejects baseline-only charges, wrong-axis
// exhaustion and unrelated reservations even when the child reported EDQUOT.
func TestNativeQuotaContractAttribution(t *testing.T) {
	for _, axis := range []string{"inodes", "bytes"} {
		t.Run(axis, func(t *testing.T) {
			f := newManagerFixture(t)
			m := f.initialize()
			scope := WorkspaceData
			count := uint32(127)
			if axis == "bytes" {
				scope, count = AttemptUpperWork, 255
			}
			r, err := m.Reserve(context.Background(), f.intent("native-contract-"+axis, scope))
			if err != nil {
				t.Fatal(err)
			}
			probe := nativeQuotaContractProbe(axis, count)
			baseline := LimitObservation{Reservation: r, ChargedBytes: uint64(directoryCount(scope)) * 4096, ChargedInodes: uint64(directoryCount(scope))}
			observed := LimitObservation{Reservation: r, ChargedBytes: baseline.ChargedBytes, ChargedInodes: baseline.ChargedInodes + uint64(len(probe.Files))}
			if axis == "bytes" {
				observed.ChargedBytes = uint64(r.Intent.Policy.AllocatedBytes) - 32768
			}
			if err := validateNativeQuotaAttribution(probe, baseline, observed); err != nil {
				t.Fatal("valid independent attribution", err)
			}
			for _, fault := range []string{"baseline_only", "wrong_reservation", "wrong_inode_count", "both_exhausted", "too_few_bytes"} {
				changed := observed
				switch fault {
				case "baseline_only":
					changed = baseline
				case "wrong_reservation":
					changed.Reservation.ProjectID++
				case "wrong_inode_count":
					changed.ChargedInodes--
				case "both_exhausted":
					changed.ChargedBytes = uint64(r.Intent.Policy.AllocatedBytes)
					changed.ChargedInodes = uint64(r.Intent.Policy.Inodes)
				case "too_few_bytes":
					if axis == "bytes" {
						changed.ChargedBytes = baseline.ChargedBytes + 4096
					} else {
						changed.ChargedBytes = uint64(r.Intent.Policy.AllocatedBytes)
					}
				}
				if err := validateNativeQuotaAttribution(probe, baseline, changed); err == nil {
					t.Fatal("accepted false attribution", fault)
				}
			}
		})
	}
}

// nativeQuotaCleanupFixture supplies real ordinary temporary-directory originals
// with two created empty files. It never mounts or labels a filesystem.
func nativeQuotaCleanupFixture(t *testing.T) (nativeQuotaTree, *os.File, *os.File, []*os.File, nativeQuotaProbeResult) {
	t.Helper()
	rootPath := t.TempDir()
	parentPath := filepath.Join(rootPath, "original-parent")
	leafPath := filepath.Join(parentPath, "data")
	if err := os.MkdirAll(leafPath, 0700); err != nil {
		t.Fatal(err)
	}
	var files []*os.File
	for _, path := range []string{rootPath, parentPath, leafPath} {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
		t.Cleanup(func() {
			if err := file.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	root, parent, leaves := files[0], files[1], files[2:]
	tree, err := captureNativeQuotaTree(root, "original-parent", parent, leaves)
	if err != nil {
		t.Fatal(err)
	}
	probe := nativeQuotaProbeResult{SchemaVersion: 1, Axis: "inodes", Directory: tree.Leaves[0], SuccessfulOperations: 2, Errno: int(unix.EDQUOT)}
	for i := 0; i < 2; i++ {
		name := fmt.Sprintf("probe-%06d", i)
		file, err := os.OpenFile(filepath.Join(leafPath, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		statErr := unix.Fstat(int(file.Fd()), &st)
		if err := errors.Join(statErr, file.Close()); err != nil {
			t.Fatal(err)
		}
		probe.Files = append(probe.Files, nativeQuotaFileFact(name, st))
	}
	return tree, root, parent, leaves, probe
}

// TestNativeQuotaContractCleanupRejectsForeign proves same-prefix/same-UID files,
// substitute inode and parent/leaf replacement cannot cause unauthorized unlink.
func TestNativeQuotaContractCleanupRejectsForeign(t *testing.T) {
	for _, fault := range []string{"foreign_prefix", "foreign_other", "replace_file", "replace_parent", "replace_leaf", "late_replace_file"} {
		t.Run(fault, func(t *testing.T) {
			tree, root, parent, leaves, probe := nativeQuotaCleanupFixture(t)
			payload := filepath.Join(leaves[0].Name(), probe.Files[0].Name)
			foreign := filepath.Join(leaves[0].Name(), "probe-foreign")
			replace := func() error {
				if err := os.Rename(payload, filepath.Join(parent.Name(), "held-original")); err != nil {
					return err
				}
				return os.WriteFile(payload, nil, 0600)
			}
			switch fault {
			case "foreign_prefix":
				if err := os.WriteFile(foreign, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "foreign_other":
				foreign = filepath.Join(leaves[0].Name(), "outside")
				if err := os.WriteFile(foreign, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "replace_file":
				if err := replace(); err != nil {
					t.Fatal(err)
				}
				foreign = payload
			case "replace_parent":
				if err := os.Rename(parent.Name(), parent.Name()+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(leaves[0].Name(), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(foreign, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "replace_leaf":
				if err := os.Rename(leaves[0].Name(), leaves[0].Name()+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(leaves[0].Name(), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(foreign, nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "late_replace_file":
				foreign = payload
			}
			calls := 0
			guard := func() error {
				calls++
				if fault == "late_replace_file" && calls == 2 {
					return replace()
				}
				return nil
			}
			if err := removeNativeQuotaPayload(tree, root, parent, leaves, probe, guard); err == nil {
				t.Fatal("foreign graph was deleted")
			}
			if _, err := os.Lstat(foreign); err != nil {
				t.Fatal("foreign original was touched", err)
			}
			var untouched unix.Stat_t
			if err := unix.Fstatat(int(leaves[0].Fd()), probe.Files[1].Name, &untouched, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				t.Fatal("later original removed on failed preflight", err)
			}
		})
	}
}

// TestNativeQuotaContractCleanupSuccess verifies actual relative deletion and
// absence readback while the caller retains, then closes, its original directory FDs.
func TestNativeQuotaContractCleanupSuccess(t *testing.T) {
	tree, root, parent, leaves, probe := nativeQuotaCleanupFixture(t)
	guard := func() error { return nil }
	if err := removeNativeQuotaPayload(tree, root, parent, leaves, probe, guard); err != nil {
		t.Fatal(err)
	}
	if err := removeNativeQuotaDirectories(tree, root, parent, leaves, guard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(parent.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("parent still named", err)
	}
	for _, file := range append([]*os.File{parent}, leaves...) {
		var st unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &st); err != nil || st.Nlink != 0 {
			t.Fatal("original deleted directory not retained by caller", err)
		}
	}
}

// TestNativeQuotaContractDirectoryCleanupRejectsForeign checks the separate
// rmdir stage after payload drain, preserving replacement or newly populated nodes.
func TestNativeQuotaContractDirectoryCleanupRejectsForeign(t *testing.T) {
	for _, fault := range []string{"replace_parent", "replace_leaf", "foreign_leaf_file", "revoked_guard"} {
		t.Run(fault, func(t *testing.T) {
			tree, root, parent, leaves, probe := nativeQuotaCleanupFixture(t)
			guard := func() error { return nil }
			if err := removeNativeQuotaPayload(tree, root, parent, leaves, probe, guard); err != nil {
				t.Fatal(err)
			}
			foreign := filepath.Join(leaves[0].Name(), "foreign")
			switch fault {
			case "replace_parent":
				if err := os.Rename(parent.Name(), parent.Name()+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(leaves[0].Name(), 0700); err != nil {
					t.Fatal(err)
				}
			case "replace_leaf":
				if err := os.Rename(leaves[0].Name(), leaves[0].Name()+"-original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(leaves[0].Name(), 0700); err != nil {
					t.Fatal(err)
				}
			case "revoked_guard":
				guard = func() error { return errors.New("owner freeze revoked") }
			}
			if err := os.WriteFile(foreign, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := removeNativeQuotaDirectories(tree, root, parent, leaves, guard); err == nil {
				t.Fatal("foreign directory cleanup succeeded")
			}
			if _, err := os.Lstat(foreign); err != nil {
				t.Fatal("foreign directory contents changed", err)
			}
			var original unix.Stat_t
			if err := unix.Fstat(int(leaves[0].Fd()), &original); err != nil || original.Nlink == 0 {
				t.Fatal("original leaf was removed before complete preflight", err)
			}
		})
	}
}
