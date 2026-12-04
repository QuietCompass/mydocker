//go:build linux

package mount

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"

	"golang.org/x/sys/unix"
)

// fakeMount captures the kernel-visible fields rendered into a deterministic mountinfo record.
type fakeMount struct {
	identity       MountIdentity
	filesystemType string
	source         string
	mountOptions   string
	superOptions   string
}

// mountCall records the exact structured syscall input issued by Manager.
type mountCall struct {
	source         string
	target         string
	filesystemType string
	flags          uintptr
	data           string
}

// unmountCall records that Manager requested a normal rather than lazy unmount.
type unmountCall struct {
	target string
	flags  int
}

// fakeHost is a synchronized HostOps implementation that never invokes a real mount syscall.
type fakeHost struct {
	mutex        sync.Mutex
	mounts       map[string]fakeMount
	mountCalls   []mountCall
	unmountCalls []unmountCall
	mountErr     error
	unmountErr   error
	afterMount   func(target string, mounted fakeMount) fakeMount
	readErr      error
	nextMountID  uint64
}

// newFakeHost returns an empty deterministic host observation boundary.
func newFakeHost() *fakeHost {
	return &fakeHost{mounts: make(map[string]fakeMount), nextMountID: 100}
}

// Mount records an OverlayFS call and publishes its expected observation unless fault injection overrides it.
func (host *fakeHost) Mount(source, target, filesystemType string, flags uintptr, data string) error {
	host.mutex.Lock()
	defer host.mutex.Unlock()
	host.mountCalls = append(host.mountCalls, mountCall{source: source, target: target, filesystemType: filesystemType, flags: flags, data: data})
	if host.mountErr != nil {
		return host.mountErr
	}
	mounted := fakeMount{
		identity:       MountIdentity{MountID: host.nextMountID, DeviceMajor: 0, DeviceMinor: uint32(host.nextMountID)},
		filesystemType: filesystemType,
		source:         source,
		mountOptions:   "rw,nosuid,nodev,relatime",
		superOptions:   "rw," + data,
	}
	host.nextMountID++
	if host.afterMount != nil {
		mounted = host.afterMount(target, mounted)
	}
	host.mounts[target] = mounted
	return nil
}

// Unmount records the exact flags, preserves busy mounts, and otherwise removes the live observation.
func (host *fakeHost) Unmount(target string, flags int) error {
	host.mutex.Lock()
	defer host.mutex.Unlock()
	host.unmountCalls = append(host.unmountCalls, unmountCall{target: target, flags: flags})
	if host.unmountErr != nil {
		return host.unmountErr
	}
	delete(host.mounts, target)
	return nil
}

// ReadMountInfo renders one stable procfs-format snapshot with kernel octal escaping.
func (host *fakeHost) ReadMountInfo(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host.mutex.Lock()
	defer host.mutex.Unlock()
	if host.readErr != nil {
		return nil, host.readErr
	}
	targets := make([]string, 0, len(host.mounts))
	for target := range host.mounts {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	var rendered strings.Builder
	for _, target := range targets {
		mounted := host.mounts[target]
		fmt.Fprintf(&rendered, "%d 1 %d:%d / %s %s - %s %s %s\n",
			mounted.identity.MountID, mounted.identity.DeviceMajor, mounted.identity.DeviceMinor, escapeMountInfoForTest(target), escapeMountInfoForTest(mounted.mountOptions),
			escapeMountInfoForTest(mounted.filesystemType), escapeMountInfoForTest(mounted.source), escapeMountInfoForTest(mounted.superOptions))
	}
	return []byte(rendered.String()), nil
}

// ReadMountIdentity returns the fake statx identity associated with one currently mounted target.
func (host *fakeHost) ReadMountIdentity(ctx context.Context, target string) (MountIdentity, error) {
	if err := ctx.Err(); err != nil {
		return MountIdentity{}, err
	}
	host.mutex.Lock()
	defer host.mutex.Unlock()
	mounted, present := host.mounts[target]
	if !present {
		return MountIdentity{}, os.ErrNotExist
	}
	return mounted.identity, nil
}

// escapeMountInfoForTest encodes the four characters procfs always escapes in path-bearing fields.
func escapeMountInfoForTest(value string) string {
	replacer := strings.NewReplacer("\\", `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`)
	return replacer.Replace(value)
}

// testOwner returns a valid immutable owner binding for one Attempt lifecycle intent.
func testOwner(t *testing.T, suffix string) ownership.OwnerKey {
	t.Helper()
	owner, err := ownership.NewOwnerKey(
		operation.OperationID("operation-"+suffix),
		operation.Target{Kind: operation.TargetAttempt, ID: "attempt-" + suffix},
		domain.Generation(1),
	)
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	return owner
}

// testManager creates an exact private root and closes retained descriptors after the scenario.
func testManager(t *testing.T, host HostOps) (*Manager, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "mount root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("create mount root: %v", err)
	}
	manager, err := NewManagerWithHostOps(root, host)
	if err != nil {
		t.Fatalf("create manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	return manager, root
}

// testOverlaySpec creates owned source directories, including a lower path whose space exercises mountinfo escaping.
func testOverlaySpec(t *testing.T) OverlaySpec {
	t.Helper()
	base := t.TempDir()
	spec := OverlaySpec{
		LowerDirs: []string{filepath.Join(base, "lower one"), filepath.Join(base, "lower-two")},
		UpperDir:  filepath.Join(base, "upper"),
		WorkDir:   filepath.Join(base, "work"),
	}
	for _, path := range append(append([]string(nil), spec.LowerDirs...), spec.UpperDir, spec.WorkDir) {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatalf("create overlay directory %s: %v", path, err)
		}
	}
	return spec
}

// TestMountRootfsUsesStructuredOverlayArguments verifies syscall input and verified record evidence without a real mount.
func TestMountRootfsUsesStructuredOverlayArguments(t *testing.T) {
	host := newFakeHost()
	manager, root := testManager(t, host)
	spec := testOverlaySpec(t)
	owner := testOwner(t, "arguments")

	record, err := manager.MountRootfs(context.Background(), owner, "rootfs-1", spec)
	if err != nil {
		t.Fatalf("mount rootfs: %v", err)
	}
	if err := record.Validate(); err != nil {
		t.Fatalf("validate record: %v", err)
	}
	if record.Target != filepath.Join(root, "targets", "rootfs-1") || record.Reused {
		t.Fatalf("unexpected record: %+v", record)
	}
	host.mutex.Lock()
	defer host.mutex.Unlock()
	if len(host.mountCalls) != 1 {
		t.Fatalf("mount calls = %d, want 1", len(host.mountCalls))
	}
	call := host.mountCalls[0]
	expectedData := "lowerdir=" + strings.Join(spec.LowerDirs, ":") + ",upperdir=" + spec.UpperDir + ",workdir=" + spec.WorkDir
	if call.source != "overlay" || call.filesystemType != "overlay" || call.flags != uintptr(unix.MS_NOSUID|unix.MS_NODEV) || call.data != expectedData {
		t.Fatalf("unexpected mount call: %+v", call)
	}
}

// TestMountInfoEscapeRoundTrip verifies spaces, tabs, newlines, and backslashes are decoded from procfs notation.
func TestMountInfoEscapeRoundTrip(t *testing.T) {
	line := `42 1 0:42 / /run/mydocker/a\040b rw,nosuid,nodev - overlay overlay rw,lowerdir=/l\040one:/l2,upperdir=/u\011x,workdir=/w\134x`
	entry, err := parseMountInfoLine(line)
	if err != nil {
		t.Fatalf("parse mountinfo: %v", err)
	}
	if entry.Identity != (MountIdentity{MountID: 42, DeviceMajor: 0, DeviceMinor: 42}) || entry.MountPoint != "/run/mydocker/a b" || entry.SuperOptions["lowerdir"] != "/l one:/l2" || entry.SuperOptions["upperdir"] != "/u\tx" || entry.SuperOptions["workdir"] != `/w\x` {
		t.Fatalf("unexpected decoded entry: %+v", entry)
	}
	if _, err := parseMountInfoLine(`42 1 0:42 / /bad\04 rw - overlay overlay rw`); err == nil {
		t.Fatal("truncated mountinfo escape unexpectedly succeeded")
	}
}

// TestPostMountObservationMismatchFailsClosed covers observations that cannot safely identify the new mount.
func TestPostMountObservationMismatchFailsClosed(t *testing.T) {
	tests := map[string]func(fakeMount) fakeMount{
		"filesystem type": func(mounted fakeMount) fakeMount {
			mounted.filesystemType = "ext4"
			return mounted
		},
		"source": func(mounted fakeMount) fakeMount {
			mounted.source = "foreign"
			return mounted
		},
		"options": func(mounted fakeMount) fakeMount {
			mounted.superOptions = strings.Replace(mounted.superOptions, "workdir=", "wrongdir=", 1)
			return mounted
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			host := newFakeHost()
			host.afterMount = func(_ string, mounted fakeMount) fakeMount { return mutate(mounted) }
			manager, root := testManager(t, host)
			_, err := manager.MountRootfs(context.Background(), testOwner(t, "mismatch-"+strings.ReplaceAll(name, " ", "-")), "rootfs-1", testOverlaySpec(t))
			if err == nil || !strings.Contains(err.Error(), "verify mounted overlay") {
				t.Fatalf("mount error = %v, want observation failure", err)
			}
			host.mutex.Lock()
			unmountCalls := append([]unmountCall(nil), host.unmountCalls...)
			host.mutex.Unlock()
			if len(unmountCalls) != 0 {
				t.Fatalf("unknown mount was unmounted: %+v", unmountCalls)
			}
			if _, statErr := os.Lstat(filepath.Join(root, "targets", "rootfs-1")); statErr != nil {
				t.Fatalf("unknown target was not preserved: %v", statErr)
			}
			if _, statErr := os.Lstat(filepath.Join(root, "intents", "rootfs-1.json")); statErr != nil {
				t.Fatalf("unknown intent was not preserved: %v", statErr)
			}
		})
	}
}

// TestUnmountBusyPreservesIntentAndTarget verifies EBUSY is durable, retryable, and never converted to lazy unmount.
func TestUnmountBusyPreservesIntentAndTarget(t *testing.T) {
	host := newFakeHost()
	manager, root := testManager(t, host)
	owner := testOwner(t, "busy")
	if _, err := manager.MountRootfs(context.Background(), owner, "rootfs-1", testOverlaySpec(t)); err != nil {
		t.Fatalf("mount rootfs: %v", err)
	}
	host.mutex.Lock()
	host.unmountErr = unix.EBUSY
	host.mutex.Unlock()
	results, err := manager.UnmountAll(context.Background(), owner)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("unmount error = %v, want ErrBusy", err)
	}
	if len(results) != 1 || results[0].After != StatusBusy {
		t.Fatalf("unexpected busy results: %+v", results)
	}
	if _, err := os.Stat(filepath.Join(root, "targets", "rootfs-1")); err != nil {
		t.Fatalf("busy target was removed: %v", err)
	}
	inspection, err := manager.InspectTarget(context.Background(), owner, "rootfs-1")
	if err != nil || inspection.Status != StatusBusy {
		t.Fatalf("busy inspection = %+v, err=%v", inspection, err)
	}
	host.mutex.Lock()
	if len(host.unmountCalls) != 1 || host.unmountCalls[0].flags != 0 {
		t.Fatalf("unexpected busy unmount calls: %+v", host.unmountCalls)
	}
	host.unmountErr = nil
	host.mutex.Unlock()
	if _, err := manager.UnmountAll(context.Background(), owner); err != nil {
		t.Fatalf("retry unmount: %v", err)
	}
	if _, err := manager.UnmountAll(context.Background(), owner); err != nil {
		t.Fatalf("idempotent absent unmount: %v", err)
	}
}

// TestUnknownObservationDoesNotUnmountOrDeleteTarget verifies foreign live evidence is preserved for recovery.
func TestUnknownObservationDoesNotUnmountOrDeleteTarget(t *testing.T) {
	host := newFakeHost()
	manager, root := testManager(t, host)
	owner := testOwner(t, "unknown")
	record, err := manager.MountRootfs(context.Background(), owner, "rootfs-1", testOverlaySpec(t))
	if err != nil {
		t.Fatalf("mount rootfs: %v", err)
	}
	host.mutex.Lock()
	mounted := host.mounts[record.Target]
	mounted.source = "foreign"
	host.mounts[record.Target] = mounted
	host.mutex.Unlock()
	results, err := manager.UnmountAll(context.Background(), owner)
	if !errors.Is(err, ErrUnknownMount) {
		t.Fatalf("unmount error = %v, want ErrUnknownMount", err)
	}
	if len(results) != 1 || results[0].After != StatusUnknown {
		t.Fatalf("unexpected unknown results: %+v", results)
	}
	host.mutex.Lock()
	unmountCount := len(host.unmountCalls)
	host.mutex.Unlock()
	if unmountCount != 0 {
		t.Fatalf("unknown mount was unmounted %d times", unmountCount)
	}
	if _, err := os.Stat(filepath.Join(root, "targets", "rootfs-1")); err != nil {
		t.Fatalf("unknown target was deleted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "intents", "rootfs-1.json")); err != nil {
		t.Fatalf("unknown intent was deleted: %v", err)
	}
}

// TestRestartInspectRequiresIntentAndHostEvidence verifies retained metadata is safely rediscovered by a new manager.
func TestRestartInspectRequiresIntentAndHostEvidence(t *testing.T) {
	host := newFakeHost()
	root := filepath.Join(t.TempDir(), "mount-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("create mount root: %v", err)
	}
	owner := testOwner(t, "restart")
	first, err := NewManagerWithHostOps(root, host)
	if err != nil {
		t.Fatalf("create first manager: %v", err)
	}
	record, err := first.MountRootfs(context.Background(), owner, "rootfs-1", testOverlaySpec(t))
	if err != nil {
		t.Fatalf("mount rootfs: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first manager: %v", err)
	}
	second, err := NewManagerWithHostOps(root, host)
	if err != nil {
		t.Fatalf("create second manager: %v", err)
	}
	defer second.Close()
	inspection, err := second.InspectTarget(context.Background(), owner, "rootfs-1")
	if err != nil || inspection.Status != StatusMountedOwned || inspection.Record == nil || inspection.Record.Target != record.Target {
		t.Fatalf("restart inspection = %+v, err=%v", inspection, err)
	}
	recovered, err := second.Recover(context.Background())
	if err != nil || len(recovered) != 1 || recovered[0].Status != StatusMountedOwned {
		t.Fatalf("recovery inventory = %+v, err=%v", recovered, err)
	}
}

// TestMountRootfsRejectsTraversalSymlinkAndForeignTarget verifies paths cannot escape or silently adopt targets.
func TestMountRootfsRejectsTraversalSymlinkAndForeignTarget(t *testing.T) {
	host := newFakeHost()
	manager, root := testManager(t, host)
	owner := testOwner(t, "paths")
	spec := testOverlaySpec(t)
	if _, err := manager.MountRootfs(context.Background(), owner, "../escape", spec); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("traversal error = %v, want ErrUnsafePath", err)
	}
	realLower := spec.LowerDirs[0]
	symlink := filepath.Join(t.TempDir(), "lower-link")
	if err := os.Symlink(realLower, symlink); err != nil {
		t.Fatalf("create lower symlink: %v", err)
	}
	spec.LowerDirs[0] = symlink
	if _, err := manager.MountRootfs(context.Background(), owner, "rootfs-link", spec); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlink error = %v, want ErrUnsafePath", err)
	}
	foreignTarget := filepath.Join(root, "targets", "rootfs-foreign")
	if err := os.Mkdir(foreignTarget, 0o700); err != nil {
		t.Fatalf("create foreign target: %v", err)
	}
	if _, err := manager.MountRootfs(context.Background(), owner, "rootfs-foreign", testOverlaySpec(t)); !errors.Is(err, ErrForeignOwner) {
		t.Fatalf("foreign target error = %v, want ErrForeignOwner", err)
	}
	host.mutex.Lock()
	mountCount := len(host.mountCalls)
	host.mutex.Unlock()
	if mountCount != 0 {
		t.Fatalf("unsafe inputs reached mount syscall %d times", mountCount)
	}
}

// TestManagerRequiresExactPrivateRoot verifies constructor validation rejects permissive roots and symlink aliases.
func TestManagerRequiresExactPrivateRoot(t *testing.T) {
	host := newFakeHost()
	base := t.TempDir()
	permissive := filepath.Join(base, "permissive")
	if err := os.Mkdir(permissive, 0o755); err != nil {
		t.Fatalf("create permissive root: %v", err)
	}
	if _, err := NewManagerWithHostOps(permissive, host); !errors.Is(err, ErrUnsafeRoot) {
		t.Fatalf("permissive root error = %v, want ErrUnsafeRoot", err)
	}
	private := filepath.Join(base, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatalf("create private root: %v", err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(private, alias); err != nil {
		t.Fatalf("create root symlink: %v", err)
	}
	if _, err := NewManagerWithHostOps(alias, host); !errors.Is(err, ErrUnsafeRoot) {
		t.Fatalf("symlink root error = %v, want ErrUnsafeRoot", err)
	}
}

// TestManagedDirectoryRenameReplacementFailsEveryCall verifies retained descriptors cannot
// authorize syscalls or metadata access after root, targets, or intents path identity diverges.
func TestManagedDirectoryRenameReplacementFailsEveryCall(t *testing.T) {
	tests := map[string]func(*testing.T, string){
		"root": func(t *testing.T, root string) {
			replaceDirectoryForTest(t, root)
		},
		"targets": func(t *testing.T, root string) {
			replaceDirectoryForTest(t, filepath.Join(root, "targets"))
		},
		"intents": func(t *testing.T, root string) {
			replaceDirectoryForTest(t, filepath.Join(root, "intents"))
		},
	}
	for name, replace := range tests {
		t.Run(name, func(t *testing.T) {
			host := newFakeHost()
			manager, root := testManager(t, host)
			replace(t, root)
			if _, err := manager.Recover(context.Background()); !errors.Is(err, ErrUnsafeRoot) {
				t.Fatalf("recovery error = %v, want ErrUnsafeRoot", err)
			}
			if _, err := manager.MountRootfs(context.Background(), testOwner(t, "replaced-"+name), "rootfs-1", testOverlaySpec(t)); !errors.Is(err, ErrUnsafeRoot) {
				t.Fatalf("mount error = %v, want ErrUnsafeRoot", err)
			}
			host.mutex.Lock()
			defer host.mutex.Unlock()
			if len(host.mountCalls) != 0 || len(host.unmountCalls) != 0 {
				t.Fatalf("identity drift reached a syscall: mount=%+v unmount=%+v", host.mountCalls, host.unmountCalls)
			}
		})
	}
}

// TestPostMountManagedPathReplacementFailsClosed verifies the post-syscall identity check
// preserves unknown state instead of following a replacement targets directory for rollback.
func TestPostMountManagedPathReplacementFailsClosed(t *testing.T) {
	host := newFakeHost()
	manager, root := testManager(t, host)
	host.afterMount = func(_ string, mounted fakeMount) fakeMount {
		replaceDirectoryForTest(t, filepath.Join(root, "targets"))
		return mounted
	}
	_, err := manager.MountRootfs(context.Background(), testOwner(t, "post-path-drift"), "rootfs-1", testOverlaySpec(t))
	if !errors.Is(err, ErrUnknownMount) || !errors.Is(err, ErrUnsafeRoot) {
		t.Fatalf("mount error = %v, want joined unknown/unsafe-root classification", err)
	}
	host.mutex.Lock()
	defer host.mutex.Unlock()
	if len(host.mountCalls) != 1 || len(host.unmountCalls) != 0 {
		t.Fatalf("post-mount drift calls: mount=%+v unmount=%+v", host.mountCalls, host.unmountCalls)
	}
}

// TestMountIDChangeCannotReuseOrUnmount verifies an otherwise identical foreign remount
// changes receipt evidence and is never classified as an owned live mount.
func TestMountIDChangeCannotReuseOrUnmount(t *testing.T) {
	host := newFakeHost()
	manager, _ := testManager(t, host)
	owner := testOwner(t, "mount-id")
	spec := testOverlaySpec(t)
	record, err := manager.MountRootfs(context.Background(), owner, "rootfs-1", spec)
	if err != nil {
		t.Fatalf("mount rootfs: %v", err)
	}
	host.mutex.Lock()
	mounted := host.mounts[record.Target]
	mounted.identity.MountID++
	host.mounts[record.Target] = mounted
	host.mutex.Unlock()

	entries, err := manager.readMountEntries(context.Background())
	if err != nil {
		t.Fatalf("read changed mountinfo: %v", err)
	}
	observation, err := verifyOverlayObservation(entries, record.Target, spec)
	if err != nil {
		t.Fatalf("verify otherwise identical remount: %v", err)
	}
	changedEvidence, err := evidenceForObservation(observation)
	if err != nil {
		t.Fatalf("hash changed observation: %v", err)
	}
	if changedEvidence == record.EvidenceSHA256 {
		t.Fatal("mount ID change did not change receipt evidence")
	}
	inspection, err := manager.InspectTarget(context.Background(), owner, "rootfs-1")
	if err != nil || inspection.Status != StatusUnknown || inspection.Record != nil {
		t.Fatalf("changed mount inspection = %+v, err=%v", inspection, err)
	}
	if _, err := manager.MountRootfs(context.Background(), owner, "rootfs-1", spec); !errors.Is(err, ErrUnknownMount) {
		t.Fatalf("reuse error = %v, want ErrUnknownMount", err)
	}
	results, err := manager.UnmountAll(context.Background(), owner)
	if !errors.Is(err, ErrUnknownMount) || len(results) != 1 || results[0].After != StatusUnknown {
		t.Fatalf("unmount results = %+v, err=%v", results, err)
	}
	host.mutex.Lock()
	defer host.mutex.Unlock()
	if len(host.unmountCalls) != 0 {
		t.Fatalf("foreign remount was unmounted: %+v", host.unmountCalls)
	}
}

// TestUnmountedTargetReplacementRemainsUnknown verifies a same-mode backing directory cannot
// replace the inode recorded before mount and then be deleted through stale owner metadata.
func TestUnmountedTargetReplacementRemainsUnknown(t *testing.T) {
	host := newFakeHost()
	manager, root := testManager(t, host)
	owner := testOwner(t, "target-inode")
	record, err := manager.MountRootfs(context.Background(), owner, "rootfs-1", testOverlaySpec(t))
	if err != nil {
		t.Fatalf("mount rootfs: %v", err)
	}
	host.mutex.Lock()
	delete(host.mounts, record.Target)
	host.mutex.Unlock()
	replaceDirectoryForTest(t, filepath.Join(root, "targets", "rootfs-1"))

	inspection, err := manager.InspectTarget(context.Background(), owner, "rootfs-1")
	if err != nil || inspection.Status != StatusUnknown {
		t.Fatalf("replacement inspection = %+v, err=%v", inspection, err)
	}
	results, err := manager.UnmountAll(context.Background(), owner)
	if !errors.Is(err, ErrUnknownMount) || len(results) != 1 || results[0].After != StatusUnknown {
		t.Fatalf("replacement cleanup = %+v, err=%v", results, err)
	}
	if _, err := os.Stat(filepath.Join(root, "targets", "rootfs-1")); err != nil {
		t.Fatalf("replacement target was deleted: %v", err)
	}
}

// replaceDirectoryForTest renames a retained private directory and installs a same-mode replacement.
func replaceDirectoryForTest(t *testing.T, path string) {
	t.Helper()
	retained := path + "-retained"
	if err := os.Rename(path, retained); err != nil {
		t.Fatalf("rename retained directory: %v", err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("create replacement directory: %v", err)
	}
}
