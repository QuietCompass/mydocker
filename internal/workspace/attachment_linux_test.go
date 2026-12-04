//go:build linux

package workspace

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
)

// attachmentFixture uses real ordinary files with a completely injected kernel; it never executes mount, setns, ioctl or privilege probes.
type attachmentFixture struct {
	t                                *testing.T
	dir, pinRoot, sourcePath, rootfs string
	store                            *AttachmentStore
	plan                             provider.WorkspacePinPlanRequest
	pin                              provider.WorkspacePinRequest
	ids                              map[uint64]attachmentIdentity
	named                            map[string]attachmentIdentity
	ns                               ownership.WorkspaceNamespaceIdentity
	cg                               provider.WorkspaceCgroupIdentity
	pinTree, sourceTree              attachmentIdentity
	pinMounted, mounted, quiet       bool
	boot                             string
	mountID, unique                  uint64
	trace                            []string
	fail                             string
	failOnce                         bool
	namespaceErr                     error
	ops                              attachmentOps
}

// event supplies deterministic single-stage failures without wall-clock thresholds.
func (f *attachmentFixture) event(name string) error {
	f.trace = append(f.trace, name)
	if f.fail == name && !f.failOnce {
		f.failOnce = true
		return errors.New("injected " + name)
	}
	return nil
}

// WithWorkspaceMountNamespace borrows a harmless temporary descriptor while supplying the fixture's independently defined namespace and cgroup facts.
func (f *attachmentFixture) WithWorkspaceMountNamespace(ctx context.Context, r provider.WorkspacePinPlanRequest, action func(context.Context, int, provider.WorkspaceNamespaceReadback) error) (err error) {
	if !reflect.DeepEqual(r, f.plan) {
		return ErrConflict
	}
	if e := f.event("borrow"); e != nil {
		return e
	}
	file, e := os.Open(f.sourcePath)
	if e != nil {
		return e
	}
	defer file.Close()
	err = action(ctx, int(file.Fd()), provider.WorkspaceNamespaceReadback{BootID: f.boot, Namespace: f.ns, Cgroup: f.cg})
	return errors.Join(err, f.namespaceErr)
}

// VerifyWorkspaceAttemptQuiescent rejects missing process/cgroup quiescence and substituted original cgroup identity.
func (f *attachmentFixture) VerifyWorkspaceAttemptQuiescent(ctx context.Context, r provider.WorkspacePinPlanRequest, c provider.WorkspaceCgroupIdentity) error {
	if err := f.event("quiescent"); err != nil {
		return err
	}
	if !f.quiet || r.Binding.Owner != f.plan.Binding.Owner || c != f.cg {
		return ErrUnknown
	}
	return ctx.Err()
}

// fixtureStat identifies ordinary temporary files without issuing any ext4 ioctl.
func fixtureStat(file *os.File) unix.Stat_t {
	var s unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &s); err != nil {
		panic(err)
	}
	return s
}

// identity returns configured kernel facts while preserving genuine descriptor closure and directory type checks in the fixture.
func (f *attachmentFixture) identity(file *os.File) (attachmentIdentity, error) {
	if err := f.event("identity"); err != nil {
		return attachmentIdentity{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return attachmentIdentity{}, err
	}
	if file.Name() == f.pin.Intent.PinKey && f.pinMounted {
		return f.pinTree, nil
	}
	if file.Name() == "/workspace" && f.mounted {
		i := f.sourceTree
		i.UUID = f.plan.Binding.Source.FilesystemUUID
		i.Generation = f.plan.Binding.Source.Data.Generation
		return i, nil
	}
	if i, ok := f.named[file.Name()]; ok {
		return i, nil
	}
	if i, ok := f.ids[st.Ino]; ok {
		return i, nil
	}
	return attachmentIdentity{UUID: strings.Repeat("1", 32), Inode: st.Ino, Generation: 0, Device: uint64(st.Dev), MountID: f.mountID, UniqueMountID: f.unique, Mode: st.Mode, UID: 0, GID: 0, Magic: unix.EXT4_SUPER_MAGIC}, nil
}

// host simulates one complete host inventory including only actual fixture mount state.
func (f *attachmentFixture) host() (attachmentHost, error) {
	if err := f.event("host"); err != nil {
		return attachmentHost{}, err
	}
	rootFile, err := os.Open(f.pinRoot)
	if err != nil {
		return attachmentHost{}, err
	}
	st := fixtureStat(rootFile)
	rootFile.Close()
	device := uint64(st.Dev)
	mounts := []attachmentMount{{ID: 1, Parent: 1, Device: device, Root: "/", Target: "/", Filesystem: "ext4", Options: []string{"rw"}}, {ID: f.mountID, Parent: 1, Device: device, Root: f.pinRoot, Target: f.pinRoot, Filesystem: "ext4", Options: []string{"rw"}}}
	if f.pinMounted {
		mounts = append(mounts, attachmentMount{ID: f.pinTree.MountID, Parent: f.mountID, Device: f.ns.Device, Root: "mnt:[600]", Target: filepath.Join(f.pinRoot, f.pin.Intent.PinKey), Filesystem: "nsfs", Options: []string{"rw", "nosuid", "nodev", "noexec"}})
	}
	return attachmentHost{Boot: f.boot, Namespace: ownership.WorkspaceNamespaceIdentity{Device: 4, Inode: 500}, Mounts: mounts}, nil
}

// temp creates and immediately unlinks an ordinary file, emulating unnamed inode lifetime without O_TMPFILE or capability requirements.
func (f *attachmentFixture) temp(root *os.File) (*os.File, error) {
	if err := f.event("temporary"); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(root.Name(), "fixture-")
	if err != nil {
		return nil, err
	}
	if err = os.Remove(file.Name()); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// link publishes copied bytes into an exclusive ordinary file while preserving the modeled source inode for exact identity tests.
func (f *attachmentFixture) link(file, root *os.File, name string) error {
	if err := f.event("link"); err != nil {
		return err
	}
	st := fixtureStat(file)
	data := make([]byte, st.Size)
	if _, err := file.ReadAt(data, 0); err != nil && !(len(data) == 0 && errors.Is(err, io.EOF)) {
		return err
	}
	target, err := os.OpenFile(filepath.Join(root.Name(), name), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer target.Close()
	if _, err = target.Write(data); err != nil {
		return err
	}
	if validAttachmentKey(name) {
		id, err := f.identity(file)
		if err != nil {
			return err
		}
		f.named[name] = id
		f.ids[fixtureStat(target).Ino] = id
	}
	return nil
}

// clone allocates a harmless file representing either a detached namespace pin or a detached source mount.
func (f *attachmentFixture) clone(source *os.File) (*os.File, error) {
	if err := f.event("clone"); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(f.dir, "tree-")
	if err != nil {
		return nil, err
	}
	os.Remove(file.Name())
	id, err := f.identity(source)
	if err != nil {
		file.Close()
		return nil, err
	}
	if strings.Contains(source.Name(), "namespace") {
		id = attachmentIdentity{Inode: f.ns.Inode, Device: f.ns.Device, MountID: 201, UniqueMountID: 20001, Mode: unix.S_IFREG | 0o444, Magic: unix.NSFS_MAGIC}
		f.pinTree = id
	} else {
		id.MountID = 301
		id.UniqueMountID = 30001
		id.UUID = ""
		id.Generation = 0
		f.sourceTree = id
	}
	f.ids[fixtureStat(file).Ino] = id
	return file, nil
}

// TestAttachmentPinSyscallFaults returns no success receipt at every privileged setup or durability failure and recovers only through fresh inventory.
func TestAttachmentPinSyscallFaults(t *testing.T) {
	for _, stage := range []string{"borrow", "temporary", "clone", "attributes", "sync", "link", "move", "host", "identity"} {
		t.Run(stage, func(t *testing.T) {
			f := newAttachmentFixture(t)
			f.fail = stage
			got, err := f.store.EnsurePin(context.Background(), f.pin)
			if err == nil || got.EvidenceSHA256 != "" {
				t.Fatalf("fault %s returned proof: %v", stage, err)
			}
			f.fail = ""
			f.reopen()
			f.quiet = true
			cleanup := f.cleanupRequest(nil, nil, nil)
			proof, err := f.store.RemoveMount(context.Background(), cleanup)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.store.RemovePin(context.Background(), provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestAttachmentMountSyscallFaults keeps the pin while failed source attachment is inspected and rolled back without replacing its saved mount IDs.
func TestAttachmentMountSyscallFaults(t *testing.T) {
	for _, stage := range []string{"clone", "attributes", "sync", "link", "move", "session", "mountinfo"} {
		t.Run(stage, func(t *testing.T) {
			f := newAttachmentFixture(t)
			pin, err := f.store.EnsurePin(context.Background(), f.pin)
			if err != nil {
				t.Fatal(err)
			}
			request := f.mountRequest(pin)
			f.fail = stage
			got, err := f.store.EnsureMount(context.Background(), request)
			if err == nil || got.EvidenceSHA256 != "" {
				t.Fatalf("fault returned proof: %v", err)
			}
			f.fail = ""
			f.reopen()
			f.quiet = true
			cleanup := f.cleanupRequest(&pin, &request, nil)
			proof, err := f.store.RemoveMount(context.Background(), cleanup)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.store.RemovePin(context.Background(), provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestAttachmentRebootKeepsStableAuthority accepts current device/mount observations only after boot change and never invokes old cgroup identity or mount syscalls.
func TestAttachmentRebootKeepsStableAuthority(t *testing.T) {
	f := newAttachmentFixture(t)
	pin, err := f.store.EnsurePin(context.Background(), f.pin)
	if err != nil {
		t.Fatal(err)
	}
	request := f.mountRequest(pin)
	receipt, err := f.store.EnsureMount(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := f.cleanupRequest(&pin, &request, &receipt)
	f.store.Close()
	f.store = nil
	f.boot = "22222222-2222-2222-2222-222222222222"
	f.mountID = 102
	f.unique = 10002
	f.pinMounted = false
	f.mounted = false
	leaf := f.named[f.pin.Intent.PinKey]
	leaf.MountID = f.mountID
	leaf.UniqueMountID = f.unique
	f.named[f.pin.Intent.PinKey] = leaf
	f.reopen()
	f.trace = nil
	proof, err := f.store.RemoveMount(context.Background(), cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if proof.Method != ownership.WorkspaceKernelBootChanged {
		t.Fatal("missing reboot proof")
	}
	if _, err = f.store.RemovePin(context.Background(), provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err != nil {
		t.Fatal(err)
	}
	for _, v := range f.trace {
		if v == "quiescent" || v == "clone" || v == "move" || v == "unmount" || v == "session" {
			t.Fatalf("reboot called %s", v)
		}
	}
}

// TestAttachmentBusyUnmountRetainsPin verifies that a normal unmount failure never drops the final namespace reference or publishes absence.
func TestAttachmentBusyUnmountRetainsPin(t *testing.T) {
	f := newAttachmentFixture(t)
	pin, err := f.store.EnsurePin(context.Background(), f.pin)
	if err != nil {
		t.Fatal(err)
	}
	request := f.mountRequest(pin)
	receipt, err := f.store.EnsureMount(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	f.quiet = true
	f.fail = "unmount"
	proof, err := f.store.RemoveMount(context.Background(), f.cleanupRequest(&pin, &request, &receipt))
	if err == nil || proof.EvidenceSHA256 != "" || !f.pinMounted || !f.mounted {
		t.Fatal("busy mount was discarded")
	}
	if _, err = os.Stat(filepath.Join(f.pinRoot, phaseName(f.pin, "mount-absent"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("busy mount received durable absence")
	}
}

// TestAttachmentResignedMissingAuthority rejects a checksum-valid phase whose original cgroup facts have been removed.
func TestAttachmentResignedMissingAuthority(t *testing.T) {
	f := newAttachmentFixture(t)
	if _, err := f.store.EnsurePin(context.Background(), f.pin); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.pinRoot, phaseName(f.pin, "pin-prepared"))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record attachmentRecord
	if err = json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	record.Cgroup = nil
	record.Checksum = ""
	record.Checksum, err = recordChecksum(record)
	if err != nil {
		t.Fatal(err)
	}
	data, _ = json.Marshal(record)
	if err = os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if observed, err := f.store.InspectPin(context.Background(), f.pin); err == nil || observed.Receipt != nil {
		t.Fatal("re-signed missing cgroup accepted")
	}
}

// TestAttachmentIndependentRootAndReceiptContracts verifies ACK root substitution and receipt-map aliasing cannot alter the authorized mount.
func TestAttachmentIndependentRootAndReceiptContracts(t *testing.T) {
	f := newAttachmentFixture(t)
	pin, err := f.store.EnsurePin(context.Background(), f.pin)
	if err != nil {
		t.Fatal(err)
	}
	request := f.mountRequest(pin)
	copy := request.Clone()
	copy.Pin.Plan.Cgroup.Attributes["attempt_id"] = "another-attempt"
	if request.Pin.Plan.Cgroup.Attributes["attempt_id"] != "attempt-one" {
		t.Fatal("clone leaked cgroup attrs")
	}
	if err = copy.Validate(); err == nil {
		t.Fatal("foreign cgroup accepted")
	}
	copy = request.Clone()
	copy.Intent.Root.Inode++
	if err = copy.Validate(); err == nil {
		t.Fatal("root self-readback accepted instead of ACK")
	}
	copy = request.Clone()
	copy.PinReceipt.Attributes["mode"] = "ro"
	if err = copy.Validate(); err == nil {
		t.Fatal("receipt mode substitution accepted")
	}
}

// TestAttachmentPrivateRootPreflight refuses shared propagation and an ordinary non-mountpoint directory without attempting setup.
func TestAttachmentPrivateRootPreflight(t *testing.T) {
	for _, kind := range []string{"shared", "missing"} {
		t.Run(kind, func(t *testing.T) {
			f := newAttachmentFixture(t)
			f.store.Close()
			f.store = nil
			ops := f.ops
			ops.host = func() (attachmentHost, error) {
				h, err := f.host()
				if kind == "shared" {
					h.Mounts[1].Optional = []string{"shared:1"}
				} else {
					h.Mounts = h.Mounts[:1]
				}
				return h, err
			}
			_, err := newAttachmentStore(context.Background(), AttachmentStoreConfig{PinRoot: f.pinRoot, Sources: &FileStore{path: filepath.Dir(filepath.Dir(f.sourcePath))}, Namespaces: f, Quiescence: f}, ops, func(context.Context, ownership.WorkspaceAttachmentBinding) (*os.File, error) {
				return os.Open(f.sourcePath)
			})
			if err == nil {
				t.Fatal("unsafe pin root accepted")
			}
		})
	}
}

// TestAttachmentLowLevelIdentityFailureMatrix exercises real file lifetime with injected stat/ioctl responses, including missing unique mount support.
func TestAttachmentLowLevelIdentityFailureMatrix(t *testing.T) {
	for _, failure := range []string{"", "fstat", "statx", "unique", "missing_unique", "fstatfs", "flags", "uuid", "generation", "drift"} {
		t.Run(failure, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "identity")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			calls := 0
			fault := errors.New("kernel readback failure")
			kernel := directoryIdentityKernel{fstat: func(_ int, s *unix.Stat_t) error {
				if failure == "fstat" {
					return fault
				}
				calls++
				*s = unix.Stat_t{Dev: unix.Mkdev(8, 1), Ino: 42, Mode: unix.S_IFDIR | 0o700, Nlink: 1}
				if failure == "drift" && calls > 1 {
					s.Ino++
				}
				return nil
			}, statx: func(_ int, _ string, _ int, mask int, x *unix.Statx_t) error {
				if failure == "statx" || failure == "unique" && mask == unix.STATX_MNT_ID_UNIQUE {
					return fault
				}
				*x = unix.Statx_t{Mask: uint32(mask), Mode: unix.S_IFDIR | 0o700, Ino: 42, Dev_major: 8, Dev_minor: 1, Mnt_id: 100}
				if mask == unix.STATX_MNT_ID_UNIQUE {
					x.Mnt_id = 1<<32 + 100
					if failure == "missing_unique" {
						x.Mask = 0
					}
				}
				return nil
			}, fstatfs: func(_ int, fs *unix.Statfs_t) error {
				if failure == "fstatfs" {
					return fault
				}
				fs.Type = unix.EXT4_SUPER_MAGIC
				return nil
			}, flags: func(int) (int, error) {
				if failure == "flags" {
					return 0, fault
				}
				return unix.O_RDONLY, nil
			}, ioctl: func(_ int, command uint, buffer []byte) error {
				if command == ext4GetInodeGeneration {
					if failure == "generation" {
						return fault
					}
					binary.LittleEndian.PutUint32(buffer, ^uint32(0))
					return nil
				}
				if failure == "uuid" {
					return fault
				}
				binary.LittleEndian.PutUint32(buffer, 16)
				if len(buffer) == 24 {
					for i := 8; i < 24; i++ {
						buffer[i] = 1
					}
				}
				return nil
			}}
			got, err := readAttachmentIdentityWithKernel(file, kernel)
			if failure == "" {
				if err != nil || got.Generation != ^uint32(0) || got.UniqueMountID <= 1<<32 {
					t.Fatalf("identity=%+v %v", got, err)
				}
			} else if err == nil || got != (attachmentIdentity{}) {
				t.Fatalf("failure %s leaked identity %+v %v", failure, got, err)
			}
		})
	}
}

// move makes only the modeled detached tree visible and preserves its pre-journal mount IDs.
func (f *attachmentFixture) move(tree, target *os.File) error {
	if err := f.event("move"); err != nil {
		return err
	}
	id, err := f.identity(tree)
	if err != nil {
		return err
	}
	if id.Magic == unix.NSFS_MAGIC {
		f.pinMounted = true
	} else {
		f.mounted = true
	}
	return nil
}

// unmount models normal unmount with explicit target matching and injectable busy errors.
func (f *attachmentFixture) unmount(path string) error {
	if err := f.event("unmount"); err != nil {
		return err
	}
	if path == "/workspace" {
		f.mounted = false
		return nil
	}
	if path == filepath.Join(f.pinRoot, f.pin.Intent.PinKey) {
		f.pinMounted = false
		return nil
	}
	return ErrConflict
}

// mounts supplies the post-pivot target inventory and exact modeled source-root path.
func (f *attachmentFixture) mounts() ([]attachmentMount, error) {
	if err := f.event("mountinfo"); err != nil {
		return nil, err
	}
	out := []attachmentMount{{ID: 401, Parent: 1, Device: unix.Mkdev(0, 42), Root: "/", Target: "/", Filesystem: "overlay", Source: "overlay", Options: []string{"nodev", "nosuid", "rw"}}}
	if f.mounted {
		mode := "rw"
		if f.plan.Binding.Mode == domain.WorkspaceReadOnly {
			mode = "ro"
		}
		out = append(out, attachmentMount{ID: 301, Parent: 401, Device: f.sourceTree.Device, Root: f.sourcePath, Target: "/workspace", Filesystem: "ext4", Options: []string{mode, "nosuid", "nodev"}})
	}
	return out, nil
}

// session invokes the action on an ordinary directory FD with no namespace or root changes.
func (f *attachmentFixture) session(ctx context.Context, ns *os.File, id ownership.WorkspaceNamespaceIdentity, root ownership.WorkspacePathIdentity, action func(int, func() ([]attachmentMount, error)) error) error {
	if err := f.event("session"); err != nil {
		return err
	}
	if id != f.ns || root != (ownership.WorkspacePathIdentity{Device: unix.Mkdev(0, 42), Inode: 8000, MountID: 401}) {
		return ErrConflict
	}
	file, err := os.Open(f.rootfs)
	if err != nil {
		return err
	}
	defer file.Close()
	return action(int(file.Fd()), f.mounts)
}

// newAttachmentFixture constructs complete source/lease/receipt authority and enables only injected kernel operations.
func newAttachmentFixture(t *testing.T) *attachmentFixture {
	t.Helper()
	f := &attachmentFixture{t: t, dir: t.TempDir(), ids: map[uint64]attachmentIdentity{}, named: map[string]attachmentIdentity{}, ns: ownership.WorkspaceNamespaceIdentity{Device: 4, Inode: 600}, cg: provider.WorkspaceCgroupIdentity{Device: 9, Inode: 900, MountID: 90}, boot: "11111111-1111-1111-1111-111111111111", mountID: 101, unique: 10001}
	f.pinRoot = filepath.Join(f.dir, "pins")
	f.rootfs = filepath.Join(f.dir, "rootfs")
	for _, p := range []string{f.pinRoot, f.rootfs, filepath.Join(f.rootfs, "workspace")} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := ownership.NewOwnerKey("op-container-create", operation.Target{Kind: operation.TargetContainer, ID: "container-one"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	sourceOwner, err := ownership.NewOwnerKey("op-workspace-create", operation.Target{Kind: operation.TargetWorkspace, ID: "workspace-one"}, domain.InitialGeneration)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(struct{ Value string }{"fixture"})
	if err != nil {
		t.Fatal(err)
	}
	sourceRoot := filepath.Join(f.dir, "source")
	f.sourcePath = filepath.Join(sourceRoot, "object-"+sourceOwner.Token, "data")
	if err = os.MkdirAll(f.sourcePath, 0o700); err != nil {
		t.Fatal(err)
	}
	source := ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: "workspace-one", Owner: sourceOwner, UID: 1000, GID: 1001, StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 10}, Parent: ownership.WorkspaceDirectoryIdentity{Inode: 11}, Data: ownership.WorkspaceDirectoryIdentity{Inode: 12}, FilesystemUUID: strings.Repeat("1", 32), FilesystemType: "ext4"}
	binding := ownership.WorkspaceAttachmentBinding{WorkspaceID: source.WorkspaceID, WorkspaceGeneration: domain.InitialGeneration, SandboxID: "sandbox-one", ContainerID: "container-one", AttemptID: "attempt-one", Owner: owner, Fingerprint: fingerprint, Source: source, Mode: domain.WorkspaceReadWrite, Target: "/workspace"}
	f.plan = provider.WorkspacePinPlanRequest{Binding: binding}
	for _, v := range []struct {
		dst  *ownership.Receipt
		kind ownership.Kind
		p    ownership.Provider
	}{{&f.plan.Init, ownership.KindInitProcess, ownership.ProviderLinux}, {&f.plan.MountNamespace, ownership.KindMountNamespace, ownership.ProviderLinux}, {&f.plan.Cgroup, ownership.KindAttemptCgroup, ownership.ProviderCgroupV2}} {
		*v.dst = ownership.Receipt{SchemaVersion: 1, Provider: v.p, Kind: v.kind, LocalID: string(v.kind), Owner: owner, EvidenceSHA256: strings.Repeat("a", 64), Attributes: map[string]string{"attempt_id": "attempt-one", "sandbox_id": "sandbox-one"}}
	}
	sourceFile, err := os.Open(f.sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	st := fixtureStat(sourceFile)
	sourceFile.Close()
	f.ids[st.Ino] = attachmentIdentity{UUID: source.FilesystemUUID, Inode: 12, Device: uint64(st.Dev), MountID: 1, UniqueMountID: 10000, Mode: unix.S_IFDIR | 0o700, UID: 1000, GID: 1001, Magic: unix.EXT4_SUPER_MAGIC}
	target, err := os.Open(filepath.Join(f.rootfs, "workspace"))
	if err != nil {
		t.Fatal(err)
	}
	targetStat := fixtureStat(target)
	target.Close()
	f.ids[targetStat.Ino] = attachmentIdentity{Inode: 8001, Device: unix.Mkdev(0, 42), MountID: 401, UniqueMountID: 40001, Mode: unix.S_IFDIR | 0o755, Magic: unix.OVERLAYFS_SUPER_MAGIC}
	f.ops = attachmentOps{identity: f.identity, namespace: func(int) (ownership.WorkspaceNamespaceIdentity, error) { return f.ns, nil }, host: f.host, clone: f.clone, attributes: func(*os.File, bool, bool) error { return f.event("attributes") }, move: f.move, unmount: f.unmount, temporary: f.temp, link: f.link, sync: func(file *os.File) error {
		if err := f.event("sync"); err != nil {
			return err
		}
		return file.Sync()
	}, close: func(file *os.File) error { return errors.Join(f.event("close"), file.Close()) }, session: f.session}
	f.reopen()
	t.Cleanup(func() {
		if f.store != nil {
			f.store.Close()
		}
	})
	intent, err := f.store.PlanPin(context.Background(), f.plan)
	if err != nil {
		t.Fatal(err)
	}
	f.pin = provider.WorkspacePinRequest{Plan: f.plan, Intent: intent}
	f.trace = nil
	return f
}

// reopen discards only process-local handles and uses the same ordinary files and modeled boot for deterministic crash recovery.
func (f *attachmentFixture) reopen() {
	f.t.Helper()
	if f.store != nil {
		_ = f.store.Close()
	}
	config := AttachmentStoreConfig{PinRoot: f.pinRoot, Sources: &FileStore{path: filepath.Dir(filepath.Dir(f.sourcePath))}, Namespaces: f, Quiescence: f}
	s, err := newAttachmentStore(context.Background(), config, f.ops, func(context.Context, ownership.WorkspaceAttachmentBinding) (*os.File, error) {
		return os.Open(f.sourcePath)
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.store = s
}

// mountRequest creates independently specified ACK evidence and binds its full receipts to the committed mount intent.
func (f *attachmentFixture) mountRequest(pin ownership.Receipt) provider.WorkspaceMountRequest {
	f.t.Helper()
	b, _ := f.plan.Binding.EvidenceDigest()
	p, _ := f.pin.Intent.EvidenceDigest()
	pr, _ := ownership.EvidenceDigest(pin)
	source, _ := f.plan.Binding.Source.EvidenceDigest()
	rootfs := f.plan.Init.Clone()
	rootfs.Kind = ownership.KindRootfsMount
	rootfs.LocalID = "rootfs"
	rootSHA, _ := ownership.EvidenceDigest(rootfs)
	root := isolation.RootfsViewObjectIdentity{Inode: 8000, MountID: 401, DeviceMinor: 42, Mode: unix.S_IFDIR | 0o755, FilesystemMagic: unix.OVERLAYFS_SUPER_MAGIC}
	target := root
	target.Inode = 8001
	evidence := isolation.WorkspaceRootfsEvidence{SchemaVersion: 1, BindingSHA256: b, BootID: f.boot, MountNamespaceDevice: f.ns.Device, MountNamespaceInode: f.ns.Inode, Root: root, Target: target, RootMount: isolation.RootfsViewMountIdentity{MountID: 401, ParentMountID: 1, DeviceMinor: 42, Root: "/", Target: "/", Filesystem: "overlay", Source: "overlay", MountOptions: []string{"nodev", "nosuid", "rw"}, SuperOptions: []string{"rw"}}, MountInfoSHA256: strings.Repeat("b", 64), TargetPath: "/workspace", TargetUnmounted: true}
	return provider.WorkspaceMountRequest{Pin: f.pin, PinReceipt: pin, Intent: ownership.WorkspaceMountIntent{SchemaVersion: 1, BindingSHA256: b, PinIntentSHA256: p, PinReceiptSHA256: pr, SourceSHA256: source, RootfsReceiptSHA256: rootSHA, Root: workspaceEvidencePath(root), TargetDirectory: workspaceEvidencePath(target), Target: "/workspace", Mode: f.plan.Binding.Mode}, Rootfs: rootfs, Evidence: evidence}
}

// cleanupRequest constructs an exact original-delete fence, retaining the acquisition high-watermark after partial failures.
func (f *attachmentFixture) cleanupRequest(pin *ownership.Receipt, mount *provider.WorkspaceMountRequest, receipt *ownership.Receipt) provider.WorkspaceCleanupRequest {
	b, _ := f.plan.Binding.EvidenceDigest()
	p, _ := f.pin.Intent.EvidenceDigest()
	r := provider.WorkspaceCleanupRequest{Pin: f.pin, PinReceipt: pin, MountReceipt: receipt, Intent: ownership.WorkspaceAttachmentCleanupIntent{SchemaVersion: 1, BindingSHA256: b, Owner: f.plan.Binding.Owner, AttemptID: f.plan.Binding.AttemptID, OperationID: "op-container-delete", StartRevision: 20, PinIntentSHA256: p}}
	if mount != nil {
		r.MountIntent = &mount.Intent
		r.Intent.MountIntentSHA256, _ = mount.Intent.EvidenceDigest()
	}
	return r
}

// TestAttachmentFullLifecycleReopen verifies actual backend phase files and independent typed cleanup ordering through injected syscalls.
func TestAttachmentFullLifecycleReopen(t *testing.T) {
	f := newAttachmentFixture(t)
	ctx := context.Background()
	pin, err := f.store.EnsurePin(ctx, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	mount := f.mountRequest(pin)
	receipt, err := f.store.EnsureMount(ctx, mount)
	if err != nil {
		t.Fatal(err)
	}
	f.reopen()
	before := len(f.trace)
	again, err := f.store.EnsureMount(ctx, mount)
	if err != nil || !reflect.DeepEqual(again, receipt) {
		t.Fatalf("replay=%v %v", again, err)
	}
	for _, call := range f.trace[before:] {
		if call == "move" || call == "clone" {
			t.Fatal("replay reacquired mount")
		}
	}
	cleanup := f.cleanupRequest(&pin, &mount, &receipt)
	if _, err = f.store.RemoveMount(ctx, cleanup); err == nil {
		t.Fatal("live Attempt released")
	}
	f.quiet = true
	proof, err := f.store.RemoveMount(ctx, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if f.mounted || !f.pinMounted {
		t.Fatal("mount cleanup lost pin")
	}
	f.reopen()
	unpin, err := f.store.RemovePin(ctx, provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof})
	if err != nil {
		t.Fatal(err)
	}
	if !unpin.TargetEntryAbsent || f.pinMounted {
		t.Fatal("pin remained")
	}
	f.reopen()
	againProof, err := f.store.RemovePin(ctx, provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof})
	if err != nil || againProof != unpin {
		t.Fatalf("unpin replay: %v", err)
	}
}

// TestAttachmentNeverRealizedAndCleanupFence verifies the state-intent-before-backend window has no invented cgroup or namespace evidence.
func TestAttachmentNeverRealizedAndCleanupFence(t *testing.T) {
	f := newAttachmentFixture(t)
	cleanup := f.cleanupRequest(nil, nil, nil)
	proof, err := f.store.RemoveMount(context.Background(), cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if proof.Method != ownership.WorkspaceMountNeverAuthorized || proof.MountTableComplete {
		t.Fatal("invented namespace readback")
	}
	if _, err = f.store.RemovePin(context.Background(), provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err != nil {
		t.Fatal(err)
	}
	for _, v := range f.trace {
		if v == "clone" || v == "move" || v == "unmount" || v == "quiescent" {
			t.Fatalf("zero-effect cleanup called %s", v)
		}
	}
	if _, err = f.store.EnsurePin(context.Background(), f.pin); err == nil {
		t.Fatal("cleanup allowed late acquisition")
	}
}

// TestAttachmentPinFaultNeverRecreatesDetachedIdentity rejects ordinary ensure retries after a durable detached mount was lost.
func TestAttachmentPinFaultNeverRecreatesDetachedIdentity(t *testing.T) {
	f := newAttachmentFixture(t)
	f.fail = "move"
	if _, err := f.store.EnsurePin(context.Background(), f.pin); err == nil {
		t.Fatal("injected move succeeded")
	}
	f.fail = ""
	f.reopen()
	f.trace = nil
	if _, err := f.store.EnsurePin(context.Background(), f.pin); err == nil {
		t.Fatal("lost detached mount recreated")
	}
	for _, v := range f.trace {
		if v == "clone" || v == "move" {
			t.Fatal("new mount identity under old intent")
		}
	}
	f.quiet = true
	cleanup := f.cleanupRequest(nil, nil, nil)
	proof, err := f.store.RemoveMount(context.Background(), cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.RemovePin(context.Background(), provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err != nil {
		t.Fatal(err)
	}
}

// TestAttachmentForeignUniqueMountRejectsCleanup catches recycled ordinary mount IDs without deleting the replacement.
func TestAttachmentForeignUniqueMountRejectsCleanup(t *testing.T) {
	f := newAttachmentFixture(t)
	pin, err := f.store.EnsurePin(context.Background(), f.pin)
	if err != nil {
		t.Fatal(err)
	}
	f.pinTree.UniqueMountID++
	f.quiet = true
	cleanup := f.cleanupRequest(&pin, nil, nil)
	proof, err := f.store.RemoveMount(context.Background(), cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.RemovePin(context.Background(), provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err == nil {
		t.Fatal("foreign unique mount accepted")
	}
	if !f.pinMounted {
		t.Fatal("foreign pin unmounted")
	}
}

// TestAttachmentCloseFailureTaintsUntilReopen ensures an empty inventory cannot erase uncertain in-process FD lifetime.
func TestAttachmentCloseFailureTaintsUntilReopen(t *testing.T) {
	f := newAttachmentFixture(t)
	f.fail = "close"
	if _, err := f.store.EnsurePin(context.Background(), f.pin); err == nil {
		t.Fatal("close failure disappeared")
	}
	f.fail = ""
	cleanup := f.cleanupRequest(nil, nil, nil)
	if _, err := f.store.RemoveMount(context.Background(), cleanup); err == nil {
		t.Fatal("tainted store manufactured absence")
	}
	f.reopen()
	if _, err := f.store.RemoveMount(context.Background(), cleanup); err != nil {
		t.Fatal(err)
	}
}

// TestAttachmentCancelAndProofBinding verifies cancellation and uncommitted/altered mount proof cannot release the final pin.
func TestAttachmentCancelAndProofBinding(t *testing.T) {
	f := newAttachmentFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.store.EnsurePin(ctx, f.pin); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	cleanup := f.cleanupRequest(nil, nil, nil)
	proof, err := f.store.RemoveMount(context.Background(), cleanup)
	if err != nil {
		t.Fatal(err)
	}
	proof.EvidenceSHA256 = strings.Repeat("e", 64)
	if _, err = f.store.RemovePin(context.Background(), provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err == nil {
		t.Fatal("altered durable mount proof accepted")
	}
}

// TestAttachmentMountinfoStrictness rejects incomplete inventories and retains propagation instead of silently canonicalizing it away.
func TestAttachmentMountinfoStrictness(t *testing.T) {
	valid := "1 1 8:1 / / rw - ext4 /dev/vda1 rw\n2 1 0:4 mnt:[600] /pins/a rw shared:1 - nsfs nsfs rw\n"
	mounts, err := parseAttachmentMounts([]byte(valid))
	if err != nil || len(mounts) != 2 || attachmentPrivate(mounts[1]) {
		t.Fatalf("inventory: %v", err)
	}
	for _, raw := range []string{strings.TrimSuffix(valid, "\n"), valid + "1 1 8:1 / /x rw - ext4 x rw\n", strings.ReplaceAll(valid, " rw -", " rw,rw -"), strings.ReplaceAll(valid, " /pins/a ", " /pins/\\000 ")} {
		if _, err := parseAttachmentMounts([]byte(raw)); err == nil {
			t.Fatalf("accepted malformed inventory %q", raw)
		}
	}
}

// TestAttachmentRetainedObservation uses durable original ACK authority after init exit and after the pin has already been released.
func TestAttachmentRetainedObservation(t *testing.T) {
	f := newAttachmentFixture(t)
	ctx := context.Background()
	pin, err := f.store.EnsurePin(ctx, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	request := f.mountRequest(pin)
	absent, err := f.store.InspectRetainedMount(ctx, request.Observation())
	if err != nil || absent.Presence != provider.PresenceAbsent {
		t.Fatalf("pre-mount observation %+v %v", absent, err)
	}
	receipt, err := f.store.EnsureMount(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	f.namespaceErr = errors.New("init has exited; no fresh ACK")
	f.reopen()
	f.trace = nil
	got, err := f.store.InspectRetainedMount(ctx, request.Observation())
	if err != nil || got.Receipt == nil || !reflect.DeepEqual(*got.Receipt, receipt) {
		t.Fatalf("retained observation %+v %v", got, err)
	}
	for _, call := range f.trace {
		if call == "borrow" || call == "clone" || call == "move" || call == "link" {
			t.Fatalf("read-only observer called %s", call)
		}
	}
	altered := request.Observation()
	altered.Rootfs.Attributes["attempt_id"] = "attempt-other"
	if _, err = f.store.InspectRetainedMount(ctx, altered); err == nil {
		t.Fatal("wrong rootfs attempt accepted")
	}
	f.quiet = true
	cleanup := f.cleanupRequest(&pin, &request, &receipt)
	proof, err := f.store.RemoveMount(ctx, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.RemovePin(ctx, provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err != nil {
		t.Fatal(err)
	}
	f.reopen()
	f.trace = nil
	got, err = f.store.InspectRetainedMount(ctx, request.Observation())
	if err != nil || got.Presence != provider.PresenceAbsent {
		t.Fatalf("post-unpin observation %+v %v", got, err)
	}
	for _, call := range f.trace {
		if call == "session" || call == "borrow" || call == "clone" || call == "move" || call == "link" {
			t.Fatalf("post-unpin observer called %s", call)
		}
	}
}

// TestAttachmentRetainedMissingPinRequiresDurableAbsence refuses to infer target absence from a generic lost namespace handle.
func TestAttachmentRetainedMissingPinRequiresDurableAbsence(t *testing.T) {
	f := newAttachmentFixture(t)
	ctx := context.Background()
	pin, err := f.store.EnsurePin(ctx, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	request := f.mountRequest(pin)
	if _, err = f.store.EnsureMount(ctx, request); err != nil {
		t.Fatal(err)
	}
	f.pinMounted = false
	f.reopen()
	got, err := f.store.InspectRetainedMount(ctx, request.Observation())
	if err == nil || got.Receipt != nil || got.Presence == provider.PresenceAbsent {
		t.Fatalf("lost pin manufactured absence %+v %v", got, err)
	}
}

// TestAttachmentIntentOnlyCannotAdoptMount verifies an independently committed mount intent cannot adopt an unjournaled actual mount.
func TestAttachmentIntentOnlyCannotAdoptMount(t *testing.T) {
	f := newAttachmentFixture(t)
	ctx := context.Background()
	pin, err := f.store.EnsurePin(ctx, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	request := f.mountRequest(pin)
	f.mounted = true
	got, err := f.store.InspectRetainedMount(ctx, request.Observation())
	if err == nil || got.Receipt != nil {
		t.Fatalf("adopted foreign mount %+v %v", got, err)
	}
}

// TestAttachmentOriginalRootAuthority rejects an empty replacement configuration and intent-only cross-boot cleanup before journal writes.
func TestAttachmentOriginalRootAuthority(t *testing.T) {
	for _, scenario := range []string{"root", "host_namespace", "reboot_no_journal"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAttachmentFixture(t)
			pin := f.pin
			switch scenario {
			case "root":
				pin.Intent.PinRoot.Inode++
			case "host_namespace":
				pin.Intent.HostMountNamespace.Inode++
			case "reboot_no_journal":
				f.boot = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
				f.reopen()
			}
			if _, err := f.store.InspectPin(context.Background(), pin); err == nil {
				t.Fatal("wrong original root accepted")
			}
			cleanup := f.cleanupRequest(nil, nil, nil)
			cleanup.Pin = pin
			cleanup.Intent.PinIntentSHA256, _ = pin.Intent.EvidenceDigest()
			f.trace = nil
			if _, err := f.store.RemoveMount(context.Background(), cleanup); err == nil {
				t.Fatal("wrong root manufactured absence")
			}
			for _, call := range f.trace {
				if call == "link" || call == "clone" || call == "unmount" {
					t.Fatalf("authority failure performed %s", call)
				}
			}
		})
	}
}

// TestAttachmentCallbackFailureRetainsUnknown ensures a successful kernel move followed by failed outer strong-FD verification cannot return or release proof in-process.
func TestAttachmentCallbackFailureRetainsUnknown(t *testing.T) {
	f := newAttachmentFixture(t)
	f.namespaceErr = errors.New("strong callback final close failed")
	receipt, err := f.store.EnsurePin(context.Background(), f.pin)
	if err == nil || receipt.EvidenceSHA256 != "" || !f.pinMounted {
		t.Fatalf("callback result %+v %v", receipt, err)
	}
	f.namespaceErr = nil
	f.quiet = true
	cleanup := f.cleanupRequest(nil, nil, nil)
	if _, err = f.store.RemoveMount(context.Background(), cleanup); err == nil {
		t.Fatal("in-process failure lost uncertain references")
	}
	f.reopen()
	proof, err := f.store.RemoveMount(context.Background(), cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.RemovePin(context.Background(), provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err != nil {
		t.Fatal(err)
	}
}

// TestAttachmentSecondRebootAfterMountProof preserves the earlier durable observation while unpinning through a distinct later boot proof.
func TestAttachmentSecondRebootAfterMountProof(t *testing.T) {
	f := newAttachmentFixture(t)
	ctx := context.Background()
	pin, err := f.store.EnsurePin(ctx, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	request := f.mountRequest(pin)
	receipt, err := f.store.EnsureMount(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	f.boot = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	f.pinMounted = false
	f.mounted = false
	f.reopen()
	cleanup := f.cleanupRequest(&pin, &request, &receipt)
	proof, err := f.store.RemoveMount(ctx, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if proof.Method != ownership.WorkspaceKernelBootChanged {
		t.Fatal("missing reboot observation")
	}
	f.boot = "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	f.reopen()
	f.trace = nil
	unpin, err := f.store.RemovePin(ctx, provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof})
	if err != nil {
		t.Fatal(err)
	}
	if unpin.Method != ownership.WorkspaceKernelBootChanged || unpin.ObservationBootID != f.boot {
		t.Fatal("second reboot proof lost provenance")
	}
	for _, call := range f.trace {
		if call == "session" || call == "borrow" || call == "unmount" || call == "quiescent" {
			t.Fatalf("reboot called stale authority %s", call)
		}
	}
}

// TestAttachmentPhaseExplicitZeroFields rejects missing or null numeric facts even when their zero-valued canonical checksum is unchanged.
func TestAttachmentPhaseExplicitZeroFields(t *testing.T) {
	for _, field := range []string{"generation", "uid", "gid"} {
		for _, form := range []string{"missing", "null"} {
			t.Run(field+"/"+form, func(t *testing.T) {
				f := newAttachmentFixture(t)
				if _, err := f.store.EnsurePin(context.Background(), f.pin); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(f.pinRoot, phaseName(f.pin, "pin-prepared"))
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var raw map[string]json.RawMessage
				if err = json.Unmarshal(data, &raw); err != nil {
					t.Fatal(err)
				}
				var leaf map[string]json.RawMessage
				if err = json.Unmarshal(raw["leaf"], &leaf); err != nil {
					t.Fatal(err)
				}
				if form == "missing" {
					delete(leaf, field)
				} else {
					leaf[field] = json.RawMessage("null")
				}
				raw["leaf"], _ = json.Marshal(leaf)
				data, _ = json.Marshal(raw)
				if err = os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
				got, err := f.store.InspectPin(context.Background(), f.pin)
				if err == nil || got.Receipt != nil {
					t.Fatalf("incomplete explicit %s accepted", field)
				}
			})
		}
	}
}

// TestAttachmentReadOnlyPolicy preserves an executable source while requiring the separate attachment mount's read-only flag.
func TestAttachmentReadOnlyPolicy(t *testing.T) {
	f := newAttachmentFixture(t)
	ctx := context.Background()
	f.plan.Binding.Mode = domain.WorkspaceReadOnly
	intent, err := f.store.PlanPin(ctx, f.plan)
	if err != nil {
		t.Fatal(err)
	}
	f.pin = provider.WorkspacePinRequest{Plan: f.plan, Intent: intent}
	pin, err := f.store.EnsurePin(ctx, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	request := f.mountRequest(pin)
	if _, err = f.store.EnsureMount(ctx, request); err != nil {
		t.Fatal(err)
	}
	f.quiet = true
	cleanup := f.cleanupRequest(&pin, &request, nil)
	proof, err := f.store.RemoveMount(ctx, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.RemovePin(ctx, provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err != nil {
		t.Fatal(err)
	}
}

// TestAttachmentLateCancellationReturnsNoReceipt keeps actual effects recoverable when cancellation occurs after the final move.
func TestAttachmentLateCancellationReturnsNoReceipt(t *testing.T) {
	f := newAttachmentFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	move := f.store.ops.move
	f.store.ops.move = func(tree, target *os.File) error { err := move(tree, target); cancel(); return err }
	got, err := f.store.EnsurePin(ctx, f.pin)
	if !errors.Is(err, context.Canceled) || got.EvidenceSHA256 != "" {
		t.Fatalf("late cancellation leaked receipt %+v %v", got, err)
	}
	f.reopen()
	f.quiet = true
	cleanup := f.cleanupRequest(nil, nil, nil)
	proof, err := f.store.RemoveMount(context.Background(), cleanup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.RemovePin(context.Background(), provider.WorkspaceUnpinRequest{Cleanup: cleanup, MountAbsent: proof}); err != nil {
		t.Fatal(err)
	}
}

// TestAttachmentUnknownPhaseCannotBecomeEmptyProof rejects foreign metadata in the owner's exact journal inventory without adopting or removing it.
func TestAttachmentUnknownPhaseCannotBecomeEmptyProof(t *testing.T) {
	f := newAttachmentFixture(t)
	path := filepath.Join(f.pinRoot, phaseName(f.pin, "mount"))
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := f.store.RemoveMount(context.Background(), f.cleanupRequest(nil, nil, nil))
	if err == nil || got.EvidenceSHA256 != "" {
		t.Fatalf("foreign phase yielded absence %+v %v", got, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "{}\n" {
		t.Fatal("foreign phase changed")
	}
}
