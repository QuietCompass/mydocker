//go:build linux

package mount

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// recoveryTree captures names, original inode/mode and regular bytes without
// following links or opening special files; it proves discovery made no writes.
func recoveryTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		stat := info.Sys().(*syscall.Stat_t)
		value := fmt.Sprintf("%d:%d:%d:%d:%d", stat.Dev, stat.Ino, stat.Mode, stat.Uid, stat.Gid)
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			value += fmt.Sprintf(":%x", sha256.Sum256(raw))
		}
		if info.Mode()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			value += ":" + link
		}
		out[path] = value
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// recoveryNoMutation checks all retained local evidence and both privileged
// host call counters after discovery, including successful and unknown results.
func recoveryNoMutation(t *testing.T, manager *Manager, host *fakeHost, before map[string]string, mounts, unmounts int) {
	t.Helper()
	if !reflect.DeepEqual(before, recoveryTree(t, manager.root)) {
		t.Fatal("recovery modified managed files")
	}
	host.mutex.Lock()
	defer host.mutex.Unlock()
	if len(host.mountCalls) != mounts || len(host.unmountCalls) != unmounts {
		t.Fatal("recovery called mount/unmount")
	}
}

// TestMountRecoveryCompleteNameInventory requires every malformed, orphaned or
// unfinished local entry to remain visible as Unknown without host effects.
func TestMountRecoveryCompleteNameInventory(t *testing.T) {
	for _, kind := range []string{"temporary", "non-json", "invalid-intent-id", "intent-directory", "intent-symlink", "intent-fifo", "invalid-target-id", "orphan-target-file", "extra-root-entry"} {
		t.Run(kind, func(t *testing.T) {
			host := newFakeHost()
			manager, root := testManager(t, host)
			path := filepath.Join(root, "intents", "unknown.json")
			switch kind {
			case "temporary":
				path = filepath.Join(root, "intents", ".owned.tmp-"+strings.Repeat("a", 32))
			case "non-json":
				path = filepath.Join(root, "intents", "orphan.bin")
			case "invalid-intent-id":
				path = filepath.Join(root, "intents", "bad name.json")
			case "invalid-target-id":
				path = filepath.Join(root, "targets", "bad name")
			case "orphan-target-file":
				path = filepath.Join(root, "targets", "orphan")
			case "extra-root-entry":
				path = filepath.Join(root, "unexpected")
			}
			var err error
			switch kind {
			case "intent-directory", "invalid-target-id":
				err = os.Mkdir(path, 0700)
			case "intent-symlink":
				err = os.Symlink("outside", path)
			case "intent-fifo":
				err = unix.Mkfifo(path, 0600)
			default:
				err = os.WriteFile(path, []byte("unconfirmed original"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := recoveryTree(t, root)
			for i := 0; i < 2; i++ {
				observations, err := manager.Recover(context.Background())
				if err != nil || len(observations) != 1 || observations[0].Status != StatusUnknown {
					t.Fatalf("inventory=%+v err=%v", observations, err)
				}
				recoveryNoMutation(t, manager, host, before, 0, 0)
			}
		})
	}
}

// TestMountRecoveryManagedMountCoverage rejects root, control-directory,
// nested and invalid-name mounts, while ignoring an unrelated sibling prefix.
func TestMountRecoveryManagedMountCoverage(t *testing.T) {
	for _, relative := range []string{".", "targets", "intents", "intents/hidden", "targets/rootfs-1/nested", "targets/bad name", "targets/orphan", "../unrelated"} {
		t.Run(strings.ReplaceAll(relative, "/", "_"), func(t *testing.T) {
			host := newFakeHost()
			manager, root := testManager(t, host)
			if _, err := manager.MountRootfs(context.Background(), testOwner(t, "inventory"), "rootfs-1", testOverlaySpec(t)); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, relative)
			host.mounts[path] = fakeMount{identity: MountIdentity{MountID: 999, DeviceMinor: 999}, filesystemType: "tmpfs", source: "tmpfs", mountOptions: "rw", superOptions: "rw"}
			before := recoveryTree(t, root)
			observations, err := manager.Recover(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, observed := range observations {
				if observed.Status == StatusUnknown && observed.Target == path {
					found = true
				}
			}
			if found != (relative != "../unrelated") {
				t.Fatalf("unmanaged mount %s not classified: %+v", path, observations)
			}
			recoveryNoMutation(t, manager, host, before, 1, 0)
		})
	}
}

// TestMountRecoveryPreservesOriginalIntentStates keeps old absent cleanup tails,
// live/busy authority and valid dot-prefixed targets without inventing new intent.
func TestMountRecoveryPreservesOriginalIntentStates(t *testing.T) {
	for _, tc := range []struct {
		phase        intentPhase
		live, target bool
		want         Status
	}{
		{intentPhasePrepared, false, true, StatusAbsent}, {intentPhasePrepared, false, false, StatusAbsent},
		{intentPhaseMounted, false, false, StatusAbsent}, {intentPhaseBusy, false, true, StatusAbsent},
		{intentPhaseMounted, true, true, StatusMountedOwned}, {intentPhaseBusy, true, true, StatusBusy},
		{intentPhasePrepared, true, true, StatusUnknown},
	} {
		t.Run(fmt.Sprintf("%s-live%v-target%v", tc.phase, tc.live, tc.target), func(t *testing.T) {
			host := newFakeHost()
			manager, root := testManager(t, host)
			const id = ".legacy-target"
			if _, err := manager.MountRootfs(context.Background(), testOwner(t, "old-state"), id, testOverlaySpec(t)); err != nil {
				t.Fatal(err)
			}
			intent, err := readIntent(manager.intentDir, id)
			if err != nil {
				t.Fatal(err)
			}
			intent.Phase = tc.phase
			if tc.phase == intentPhasePrepared {
				intent.MountEvidenceSHA256 = ""
			}
			if err := writeIntent(manager.intentDir, intent, true); err != nil {
				t.Fatal(err)
			}
			if !tc.live {
				delete(host.mounts, manager.targetPath(id))
			}
			if !tc.target {
				if err := os.Remove(manager.targetPath(id)); err != nil {
					t.Fatal(err)
				}
			}
			before := recoveryTree(t, root)
			observations, err := manager.Recover(context.Background())
			if err != nil || len(observations) != 1 || observations[0].Status != tc.want {
				t.Fatalf("observations=%+v err=%v", observations, err)
			}
			recoveryNoMutation(t, manager, host, before, 1, 0)
		})
	}
}

// recoveryFaultFile supplies ordinary-file Stat/read facts and deterministic
// Close/Stat errors; no namespace, mount or quota syscall is involved.
type recoveryFaultFile struct {
	*os.File
	closeErr error
	statErr  error
	closes   int
}

// Close releases the real ordinary descriptor once and returns injected failure.
func (file *recoveryFaultFile) Close() error {
	file.closes++
	return errors.Join(file.File.Close(), file.closeErr)
}

// Stat injects a descriptor read failure without touching any managed path.
func (file *recoveryFaultFile) Stat() (os.FileInfo, error) {
	if file.statErr != nil {
		return nil, file.statErr
	}
	return file.File.Stat()
}

// recoveryFaultReader is a consumed mountinfo reader with a failing Close.
type recoveryFaultReader struct {
	io.Reader
	closeErr error
	closes   int
}

// Close records exactly one close of the injected non-kernel mountinfo stream.
func (reader *recoveryFaultReader) Close() error { reader.closes++; return reader.closeErr }

// TestMountReadFailuresNeverReturnProof covers each recovery read Close and an
// already-opened ENOENT, which must not authorize creation or false absence.
func TestMountReadFailuresNeverReturnProof(t *testing.T) {
	for _, failure := range []error{unix.EIO, unix.ENOENT} {
		t.Run(failure.Error(), func(t *testing.T) {
			reader := &recoveryFaultReader{Reader: bytes.NewReader([]byte("original mountinfo")), closeErr: failure}
			if raw, err := readMountInfoFile(context.Background(), reader); !errors.Is(err, failure) || raw != nil || reader.closes != 1 {
				t.Fatalf("mountinfo proof=%q err=%v closes=%d", raw, err, reader.closes)
			}
			host := newFakeHost()
			manager, _ := testManager(t, host)
			if _, err := manager.MountRootfs(context.Background(), testOwner(t, "close"), "rootfs-1", testOverlaySpec(t)); err != nil {
				t.Fatal(err)
			}
			opened, err := os.Open(filepath.Join(manager.root, "intents", "rootfs-1.json"))
			if err != nil {
				t.Fatal(err)
			}
			file := &recoveryFaultFile{File: opened, closeErr: failure}
			if proof, err := readOpenedIntent(file, "rootfs-1"); !errors.Is(err, ErrCorruptIntent) || errors.Is(err, os.ErrNotExist) || !reflect.DeepEqual(proof, mountIntent{}) || file.closes != 1 {
				t.Fatalf("intent proof=%+v err=%v closes=%d", proof, err, file.closes)
			}
			opened, err = os.Open(manager.targetPath("rootfs-1"))
			if err != nil {
				t.Fatal(err)
			}
			file = &recoveryFaultFile{File: opened, closeErr: failure}
			if identity, err := readOpenedTargetIdentity(file); !errors.Is(err, failure) || identity != (directoryIdentity{}) || file.closes != 1 {
				t.Fatalf("target proof=%+v err=%v closes=%d", identity, err, file.closes)
			}
		})
	}
}

// TestMountReadFailureJoinsClose covers early read rejection as well as the
// final Close, with no leaked opened intent or stale successful identity.
func TestMountReadFailureJoinsClose(t *testing.T) {
	file, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fault := &recoveryFaultFile{File: file, statErr: unix.ENOENT, closeErr: unix.EIO}
	proof, err := readOpenedIntent(fault, "never-absent")
	if !errors.Is(err, ErrCorruptIntent) || errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), unix.EIO.Error()) || !reflect.DeepEqual(proof, mountIntent{}) || fault.closes != 1 {
		t.Fatalf("proof=%+v err=%v closes=%d", proof, err, fault.closes)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reader := &recoveryFaultReader{Reader: bytes.NewReader([]byte("do not return")), closeErr: unix.EIO}
	if raw, err := readMountInfoFile(ctx, reader); raw != nil || !errors.Is(err, context.Canceled) || !errors.Is(err, unix.EIO) || reader.closes != 1 {
		t.Fatalf("cancelled read %q %v", raw, err)
	}
}

// recoveryTargetTypeHost mirrors Linux's nofollow directory-type rejection using ordinary
// file facts, while all mount identity and actual mount behavior stay injected.
type recoveryTargetTypeHost struct{ *rootAccessFakeHost }

// ReadMountIdentity rejects a named non-directory before yielding fake mount identity.
func (host *recoveryTargetTypeHost) ReadMountIdentity(ctx context.Context, path string) (MountIdentity, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return MountIdentity{}, err
	}
	if !info.IsDir() {
		return MountIdentity{}, errors.New("mount target is not a directory")
	}
	return host.fakeHost.ReadMountIdentity(ctx, path)
}

// TestMountRecoveryKnownTargetTypeReject verifies that known mounted v1/v2 paths
// still run live type readback rather than being skipped by inventory membership.
func TestMountRecoveryKnownTargetTypeReject(t *testing.T) {
	for _, version := range []string{"v1", "v2"} {
		for _, kind := range []string{"file", "symlink", "missing"} {
			t.Run(version+"/"+kind, func(t *testing.T) {
				fake := newFakeHost()
				host := &recoveryTargetTypeHost{&rootAccessFakeHost{fakeHost: fake}}
				manager, root := testManager(t, host)
				spec := testOverlaySpec(t)
				if version == "v2" {
					spec = rootAccessSpecFixture(t)
				}
				if _, err := manager.MountRootfs(context.Background(), testOwner(t, "type"), "target", spec); err != nil {
					t.Fatal(err)
				}
				target := manager.targetPath("target")
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "file":
					if err := os.WriteFile(target, []byte("foreign"), 0600); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					if err := os.Symlink(root, target); err != nil {
						t.Fatal(err)
					}
				}
				before := recoveryTree(t, root)
				got, err := manager.Recover(context.Background())
				if err != nil || len(got) != 1 || got[0].Status != StatusUnknown {
					t.Fatalf("type change: %+v %v", got, err)
				}
				recoveryNoMutation(t, manager, fake, before, 1, 0)
			})
		}
	}
}
