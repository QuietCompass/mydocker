//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/storagequota"
)

// quotaPinFixture uses ordinary temp files; every privileged syscall is replaced.
type quotaPinFixture struct {
	t                *testing.T
	root, scratch    string
	intent           quotaNamespaceIntent
	ops              quotaPinOps
	mounted, private bool
	host             quotaPinHost
	tree             quotaPinIdentity
	effects          []string
}

// newQuotaPinFixture binds a real temporary journal to injected original facts.
func newQuotaPinFixture(t *testing.T) *quotaPinFixture {
	t.Helper()
	base := t.TempDir()
	f := &quotaPinFixture{t: t, root: filepath.Join(base, "pin"), scratch: filepath.Join(base, "scratch")}
	for _, path := range []string{f.root, f.scratch} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := ownership.NewOwnerKey("quota-pin-create", operation.Target{Kind: operation.TargetContainer, ID: "quota-container"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := storagequota.Resolve(storagequota.AttemptUpperWork, storagequota.Limits{AllocatedBytes: 16 << 20, Inodes: 128})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := operation.CanonicalRequestFingerprint(struct{ Scope string }{"quota-pin-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	sandbox := domain.SandboxID("quota-sandbox")
	attempt := domain.AttemptID("quota-attempt")
	boot := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	f.intent = quotaNamespaceIntent{Version: 1, Owner: owner, SandboxID: sandbox, AttemptID: attempt,
		Quota:     storagequota.AllocationIntent{OperationID: owner.OperationID, Target: owner.Target, Generation: 1, OwnerToken: owner.Token, RequestFingerprint: fingerprint, SandboxID: string(sandbox), AttemptID: string(attempt), Policy: policy},
		Init:      isolation.ProcessEvidence{PID: 42, BootID: boot, StartTime: 55, CgroupPath: fmt.Sprintf("/test/sandbox-%x/attempt-%x", string(sandbox), string(attempt)), Executable: "/trusted/init"},
		Namespace: isolation.MountNamespaceIdentity{Device: 2, Inode: 777}, Root: isolation.MountRootIdentity{Device: 77, Inode: 2, MountID: 5},
		Cgroup: quotaPinIdentity{Device: 99, Inode: 88, MountID: 9, UniqueMountID: 900, Magic: unix.CGROUP2_SUPER_MAGIC, Mode: unix.S_IFDIR | 0755}}
	f.host = quotaPinHost{Boot: boot, Namespace: isolation.MountNamespaceIdentity{Device: 2, Inode: 555}}
	f.tree = quotaPinIdentity{Device: 2, Inode: 777, MountID: 20, UniqueMountID: 200, Mode: unix.S_IFREG | 0444, Magic: unix.NSFS_MAGIC}
	f.ops = quotaPinOps{
		openRoot: func(path string) (*os.File, error) { return os.Open(path) }, identity: f.identity,
		namespace: func(*os.File) (isolation.MountNamespaceIdentity, error) { return f.intent.Namespace, nil }, host: f.readHost,
		source: func(ctx context.Context, intent quotaNamespaceIntent, action func(*os.File) error) error {
			if intent != f.intent {
				return errors.New("foreign fixture intent")
			}
			file, err := os.CreateTemp(f.scratch, "source-")
			if err != nil {
				return err
			}
			defer file.Close()
			return action(file)
		},
		clone: func(*os.File) (*os.File, error) {
			f.effects = append(f.effects, "clone")
			return os.CreateTemp(f.scratch, "tree-")
		},
		attributes: func(*os.File) error { f.effects = append(f.effects, "attributes"); return nil },
		move: func(tree, leaf *os.File) error {
			if _, err := os.Stat(filepath.Join(f.root, "record-000.json")); err != nil {
				return errors.New("move before durable birth")
			}
			f.effects = append(f.effects, "move")
			f.mounted = true
			return nil
		},
		temporary: func(*os.File) (*os.File, error) { return os.CreateTemp(f.scratch, "temporary-") }, link: f.link,
		close: func(file *os.File) error { return file.Close() }, sync: func(file *os.File) error { return file.Sync() },
		session: func(ctx context.Context, ns *os.File, intent quotaNamespaceIntent, prepare bool, action func(context.Context, *isolation.BorrowedMountSession) error) error {
			if !f.mounted {
				return errors.New("session without pin")
			}
			if prepare {
				f.effects = append(f.effects, "private")
				f.private = true
			}
			if !f.private {
				return errors.New("namespace not recursive private")
			}
			if action != nil {
				return action(ctx, nil)
			}
			return nil
		},
	}
	return f
}

// identity models real inode lifetimes but fixes ext4 generation; replacement
// fixtures must keep the old inode open until the new inode has been checked.
func (f *quotaPinFixture) identity(file *os.File) (quotaPinIdentity, error) {
	st, err := file.Stat()
	if err != nil {
		return quotaPinIdentity{}, err
	}
	if strings.HasPrefix(filepath.Base(file.Name()), "tree-") || (file.Name() == "quota-pin-"+quotaPinLeaf && f.mounted) {
		return f.tree, nil
	}
	var raw unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &raw); err != nil {
		return quotaPinIdentity{}, err
	}
	mode := uint32(unix.S_IFREG | 0600)
	if st.IsDir() {
		mode = unix.S_IFDIR | 0700
	}
	return quotaPinIdentity{Device: 77, Inode: raw.Ino, Generation: 1, MountID: 10, UniqueMountID: 100, Mode: mode, Magic: unix.EXT4_SUPER_MAGIC}, nil
}

// readHost supplies complete synthetic mount rows without reading host mountinfo.
func (f *quotaPinFixture) readHost() (quotaPinHost, error) {
	host := f.host
	host.Mounts = append([]quotaPinMount{{ID: 10, Device: 77, Root: "/", Target: f.root, Filesystem: "ext4", Options: []string{"rw"}}}, f.host.Mounts...)
	if f.mounted {
		host.Mounts = append(host.Mounts, quotaPinMount{ID: f.tree.MountID, Device: f.tree.Device, Root: "mnt:[777]", Target: filepath.Join(f.root, quotaPinLeaf), Filesystem: "nsfs", Options: []string{"rw", "nosuid", "nodev", "noexec"}})
	}
	return host, nil
}

// link simulates anonymous publication using ordinary link/unlink, leaving one name.
func (f *quotaPinFixture) link(file, root *os.File, name string) error {
	if name == quotaPinLeaf {
		if _, err := os.Stat(filepath.Join(f.root, "record-000.json")); err != nil {
			return errors.New("leaf before birth")
		}
		f.effects = append(f.effects, "link-pin")
	}
	if err := os.Link(file.Name(), filepath.Join(f.root, name)); err != nil {
		return err
	}
	return os.Remove(file.Name())
}

// create constructs the real lifecycle using only the injected native boundary.
func (f *quotaPinFixture) create() *quotaNamespacePin {
	f.t.Helper()
	s, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, true, f.ops)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() {
		if err := s.close(); err != nil {
			f.t.Error(err)
		}
	})
	return s
}

// TestQuotaNamespacePinBirthBorrowFreeze checks durable order and exact replay.
func TestQuotaNamespacePinBirthBorrowFreeze(t *testing.T) {
	f := newQuotaPinFixture(t)
	s := f.create()
	want := "clone,attributes,link-pin,move,private"
	if strings.Join(f.effects, ",") != want {
		t.Fatalf("effects %v", f.effects)
	}
	if len(s.records) != 2 || s.records[0].Phase != "birth" || s.records[1].Phase != "private" {
		t.Fatal("missing durable birth/privacy")
	}
	if err := s.borrow(context.Background(), func(context.Context, *isolation.BorrowedMountSession) error {
		if s.records[len(s.records)-1].Phase != "borrow-open" {
			t.Fatal("borrow without durable acquire")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.freeze(context.Background(), "quota-pin-delete"); err != nil {
		t.Fatal(err)
	}
	if err := s.freeze(context.Background(), "quota-pin-delete"); err != nil {
		t.Fatal(err)
	}
	if err := s.freeze(context.Background(), "different-delete"); err == nil {
		t.Fatal("different cleanup operation accepted")
	}
	if err := s.borrow(context.Background(), func(context.Context, *isolation.BorrowedMountSession) error {
		t.Fatal("borrow after freeze")
		return nil
	}); err == nil {
		t.Fatal("freeze reversed")
	}
	if !f.mounted {
		t.Fatal("freeze unpinned namespace")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, false, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.close()
	if !reopened.frozen {
		t.Fatal("freeze lost on reopen")
	}
	if err := reopened.borrow(context.Background(), func(context.Context, *isolation.BorrowedMountSession) error { return nil }); err == nil {
		t.Fatal("reopen thawed pin")
	}
}

// TestQuotaNamespacePinReopenRequiresRecovery rejects reacquire without old-owner proof.
func TestQuotaNamespacePinReopenRequiresRecovery(t *testing.T) {
	f := newQuotaPinFixture(t)
	s := f.create()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	next, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, false, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	defer next.close()
	if err = next.borrow(context.Background(), func(context.Context, *isolation.BorrowedMountSession) error { return nil }); err == nil {
		t.Fatal("reopen acquired without owner recovery")
	}
	if err = next.freeze(context.Background(), "quota-pin-delete"); err != nil {
		t.Fatal(err)
	}
}

// TestQuotaNamespacePinPartialBirthPreservesEffects never rebuilds a lost realization.
func TestQuotaNamespacePinPartialBirthPreservesEffects(t *testing.T) {
	for _, point := range []string{"birth-link", "move-before", "move-after", "private", "source-close"} {
		t.Run(point, func(t *testing.T) {
			f := newQuotaPinFixture(t)
			switch point {
			case "birth-link":
				original := f.ops.link
				f.ops.link = func(file, root *os.File, name string) error {
					err := original(file, root, name)
					if err == nil && name == "record-000.json" {
						return errors.New("birth response lost")
					}
					return err
				}
			case "move-before":
				f.ops.move = func(*os.File, *os.File) error { return errors.New("move failed") }
			case "move-after":
				original := f.ops.move
				f.ops.move = func(a, b *os.File) error {
					if err := original(a, b); err != nil {
						return err
					}
					return errors.New("move response lost")
				}
			case "private":
				f.ops.session = func(context.Context, *os.File, quotaNamespaceIntent, bool, func(context.Context, *isolation.BorrowedMountSession) error) error {
					return errors.New("private readback failed")
				}
			case "source-close":
				original := f.ops.source
				f.ops.source = func(ctx context.Context, i quotaNamespaceIntent, a func(*os.File) error) error {
					return errors.Join(original(ctx, i, a), errors.New("source close uncertain"))
				}
			}
			if _, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, true, f.ops); err == nil {
				t.Fatal("partial birth passed")
			}
			if _, err := os.Stat(filepath.Join(f.root, "record-000.json")); err != nil {
				t.Fatal("original birth lost", err)
			}
			if _, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, true, f.ops); err == nil {
				t.Fatal("partial root reinitialized")
			}
		})
	}
}

// TestQuotaNamespacePinBorrowUncertaintySurvivesReopen rejects callback/close
// uncertainty and same-byte birth replacement while retaining the old inode.
func TestQuotaNamespacePinBorrowUncertaintySurvivesReopen(t *testing.T) {
	for _, point := range []string{"callback", "session-close", "birth-replaced"} {
		t.Run(point, func(t *testing.T) {
			f := newQuotaPinFixture(t)
			s := f.create()
			callback := func(context.Context, *isolation.BorrowedMountSession) (resultErr error) {
				if point == "callback" {
					return errors.New("caller failed")
				}
				if point == "birth-replaced" {
					defer func() {
						if resultErr != nil {
							t.Errorf("birth replacement fixture failed: %v", resultErr)
						}
					}()
					path := filepath.Join(f.root, "record-000.json")
					original, err := os.Open(path)
					if err != nil {
						return err
					}
					defer func() { resultErr = errors.Join(resultErr, original.Close()) }()
					before, err := f.identity(original)
					if err != nil {
						return err
					}
					raw, err := io.ReadAll(original)
					if err != nil {
						return err
					}
					if err = os.Remove(path); err != nil {
						return err
					}
					if err = os.WriteFile(path, raw, 0600); err != nil {
						return err
					}
					replacement, err := os.Open(path)
					if err != nil {
						return err
					}
					defer func() { resultErr = errors.Join(resultErr, replacement.Close()) }()
					after, err := f.identity(replacement)
					if err != nil {
						return err
					}
					if before.Inode == after.Inode {
						return errors.New("replacement reused retained birth inode")
					}
					return nil
				}
				return nil
			}
			if point == "session-close" {
				s.ops.session = func(ctx context.Context, _ *os.File, _ quotaNamespaceIntent, _ bool, a func(context.Context, *isolation.BorrowedMountSession) error) error {
					return errors.Join(a(ctx, nil), errors.New("helper close unknown"))
				}
			}
			if err := s.borrow(context.Background(), callback); err == nil {
				t.Fatal("uncertain borrow passed")
			}
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
			if _, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, false, f.ops); err == nil {
				t.Fatal("uncertain borrow adopted")
			}
		})
	}
}

// TestQuotaNamespacePinRejectsForeignEpochAndScope checks strong pre-effect gates.
func TestQuotaNamespacePinRejectsForeignEpochAndScope(t *testing.T) {
	for _, point := range []string{"host-namespace", "boot", "quota-owner", "workspace", "cgroup", "foreign-pin"} {
		t.Run(point, func(t *testing.T) {
			f := newQuotaPinFixture(t)
			switch point {
			case "host-namespace":
				f.host.Namespace = f.intent.Namespace
			case "boot":
				f.host.Boot = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"
			case "quota-owner":
				f.intent.Quota.OwnerToken = strings.Repeat("a", 64)
			case "workspace":
				f.intent.Quota.Policy.Scope = storagequota.WorkspaceData
			case "cgroup":
				f.intent.Init.CgroupPath = "/foreign/attempt"
			case "foreign-pin":
				f.host.Mounts = []quotaPinMount{{ID: 99, Root: "mnt:[777]", Target: "/foreign", Filesystem: "nsfs"}}
			}
			if _, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, true, f.ops); err == nil {
				t.Fatal("foreign binding passed")
			}
			if len(f.effects) != 0 {
				t.Fatalf("effects before rejection %v", f.effects)
			}
		})
	}
}

// TestQuotaNamespacePinLockAndReplacement refuses parallel owners and renamed roots.
func TestQuotaNamespacePinLockAndReplacement(t *testing.T) {
	f := newQuotaPinFixture(t)
	s := f.create()
	if _, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, false, f.ops); err == nil {
		t.Fatal("parallel root owner")
	}
	old := f.root + "-old"
	if err := os.Rename(f.root, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.freeze(context.Background(), "quota-pin-delete"); err == nil {
		t.Fatal("replacement root authorized")
	}
}

// TestQuotaNamespacePinFreezePersistenceFailure cannot erase a successful link.
func TestQuotaNamespacePinFreezePersistenceFailure(t *testing.T) {
	f := newQuotaPinFixture(t)
	s := f.create()
	original := s.ops.link
	s.ops.link = func(file, root *os.File, name string) error {
		err := original(file, root, name)
		if err == nil && name == "record-002.json" {
			return errors.New("freeze response lost")
		}
		return err
	}
	if err := s.freeze(context.Background(), "quota-pin-delete"); err == nil {
		t.Fatal("lost response hidden")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	next, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, false, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	defer next.close()
	if !next.frozen {
		t.Fatal("durable freeze forgotten")
	}
}

// TestQuotaNamespacePinIdentitySyscalls exercises raw statx failure without native reads.
func TestQuotaNamespacePinIdentitySyscalls(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "fd")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	good := quotaPinIdentityKernel{
		fstat: func(_ int, s *unix.Stat_t) error {
			*s = unix.Stat_t{Dev: unix.Mkdev(8, 1), Ino: 42, Mode: unix.S_IFDIR | 0700}
			return nil
		},
		statx: func(_ int, _ string, _ int, mask int, x *unix.Statx_t) error {
			*x = unix.Statx_t{Mask: uint32(mask), Ino: 42, Mode: unix.S_IFDIR | 0700, Dev_major: 8, Dev_minor: 1, Mnt_id: 10}
			if mask == unix.STATX_MNT_ID_UNIQUE {
				x.Mnt_id = 100
			}
			return nil
		},
		fstatfs: func(_ int, s *unix.Statfs_t) error { s.Type = unix.EXT4_SUPER_MAGIC; return nil }, generation: func(int) (int, error) { return 7, nil },
	}
	actual, err := readQuotaPinIdentityWith(file, good)
	if err != nil || actual.Generation != 7 || actual.UniqueMountID != 100 {
		t.Fatal(actual, err)
	}
	for _, point := range []string{"stat", "missing-unique", "generation", "drift"} {
		t.Run(point, func(t *testing.T) {
			ops := good
			switch point {
			case "stat":
				ops.fstat = func(int, *unix.Stat_t) error { return unix.EIO }
			case "missing-unique":
				ops.statx = func(fd int, path string, flags, mask int, x *unix.Statx_t) error {
					_ = good.statx(fd, path, flags, mask, x)
					if mask == unix.STATX_MNT_ID_UNIQUE {
						x.Mask = 0
					}
					return nil
				}
			case "generation":
				ops.generation = func(int) (int, error) { return 0, unix.EIO }
			case "drift":
				calls := 0
				ops.generation = func(int) (int, error) { calls++; return calls, nil }
			}
			if _, err := readQuotaPinIdentityWith(file, ops); err == nil {
				t.Fatal("unsafe syscall observation passed")
			}
		})
	}
}

// TestQuotaNamespacePinCloseErrorConsumesOwnership never retries a numeric FD
// that might already have closed and been reused by another caller.
func TestQuotaNamespacePinCloseErrorConsumesOwnership(t *testing.T) {
	f := newQuotaPinFixture(t)
	s, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, true, f.ops)
	if err != nil {
		t.Fatal(err)
	}
	original := s.root
	calls := 0
	want := errors.New("root close acknowledgement lost")
	s.ops.close = func(file *os.File) error {
		if file == original {
			calls++
			return errors.Join(file.Close(), want)
		}
		return file.Close()
	}
	if err := s.close(); !errors.Is(err, want) {
		t.Fatal(err)
	}
	if err := s.close(); !errors.Is(err, want) {
		t.Fatal("close error forgotten", err)
	}
	if calls != 1 || s.root != nil {
		t.Fatal("root descriptor was reused", calls)
	}
}

// TestQuotaNamespacePinControlReadRejectsFIFOAndUnsafeMetadata checks that
// unknown controls fail before reads, including a FIFO that has no writer.
func TestQuotaNamespacePinControlReadRejectsFIFOAndUnsafeMetadata(t *testing.T) {
	for _, point := range []string{"fifo", "directory", "mode", "oversized", "empty", "foreign-owner", "foreign-mount"} {
		t.Run(point, func(t *testing.T) {
			f := newQuotaPinFixture(t)
			s := f.create()
			path := filepath.Join(f.root, "record-000.json")
			switch point {
			case "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				if err := os.Truncate(path, (64<<10)+1); err != nil {
					t.Fatal(err)
				}
			case "empty":
				if err := os.Truncate(path, 0); err != nil {
					t.Fatal(err)
				}
			case "foreign-owner", "foreign-mount":
				original := s.ops.identity
				s.ops.identity = func(file *os.File) (quotaPinIdentity, error) {
					id, err := original(file)
					if file.Name() == "quota-pin-record-000.json" {
						if point == "foreign-owner" {
							id.UID = 1000
						} else {
							id.UniqueMountID++
						}
					}
					return id, err
				}
			}
			if _, err := s.readRecord("record-000.json"); err == nil {
				t.Fatal("unsafe control accepted")
			}
		})
	}
}

// TestQuotaNamespacePinBirthLossBeforeEffect prevents a later sync hook from
// removing the already-written birth before link or move is authorized.
func TestQuotaNamespacePinBirthLossBeforeEffect(t *testing.T) {
	for _, point := range []string{"link", "move"} {
		t.Run(point, func(t *testing.T) {
			f := newQuotaPinFixture(t)
			if point == "link" {
				original := f.ops.sync
				removed := false
				f.ops.sync = func(file *os.File) error {
					err := original(file)
					path := filepath.Join(f.root, "record-000.json")
					if err == nil && !removed && strings.HasPrefix(filepath.Base(file.Name()), "temporary-") {
						if _, e := os.Stat(path); e == nil {
							removed = true
							return os.Remove(path)
						}
					}
					return err
				}
			} else {
				original := f.ops.link
				f.ops.link = func(file, root *os.File, name string) error {
					err := original(file, root, name)
					if err == nil && name == quotaPinLeaf {
						return os.Remove(filepath.Join(f.root, "record-000.json"))
					}
					return err
				}
			}
			if _, err := openQuotaNamespacePin(context.Background(), f.root, f.intent, true, f.ops); err == nil {
				t.Fatal("birth loss accepted")
			}
			if f.mounted {
				t.Fatal("move ran without original birth")
			}
		})
	}
}

// TestQuotaNamespacePinPrivateInventory rejects propagation and incomplete raw
// evidence rather than assuming a successful recursive-private syscall sufficed.
func TestQuotaNamespacePinPrivateInventory(t *testing.T) {
	good := "10 1 8:1 / / rw,nosuid - ext4 /dev/vda rw\n"
	if err := verifyQuotaPinPrivate([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{strings.TrimSuffix(good, "\n"), good + good, strings.Replace(good, "10 1", "10 invalid", 1), strings.Replace(good, "rw,nosuid -", "rw,nosuid shared:7 -", 1), strings.Replace(good, "rw,nosuid -", "rw,nosuid master:7 -", 1), strings.Replace(good, "rw,nosuid -", "rw,nosuid unbindable -", 1), ""} {
		if err := verifyQuotaPinPrivate([]byte(raw)); err == nil {
			t.Fatalf("unsafe inventory accepted: %q", raw)
		}
	}
}

// TestQuotaNamespacePinFreezeDrainsSynchronousBorrow uses explicit barriers,
// without timing thresholds, to prove freeze cannot overtake an active session.
func TestQuotaNamespacePinFreezeDrainsSynchronousBorrow(t *testing.T) {
	f := newQuotaPinFixture(t)
	s := f.create()
	entered, release := make(chan struct{}), make(chan struct{})
	borrowed := make(chan error, 1)
	go func() {
		borrowed <- s.borrow(context.Background(), func(context.Context, *isolation.BorrowedMountSession) error { close(entered); <-release; return nil })
	}()
	<-entered
	if s.mu.TryLock() {
		s.mu.Unlock()
		close(release)
		t.Fatal("borrow did not retain owner serialization")
	}
	frozen := make(chan error, 1)
	go func() { frozen <- s.freeze(context.Background(), "quota-pin-delete") }()
	close(release)
	if err := <-borrowed; err != nil {
		t.Fatal(err)
	}
	if err := <-frozen; err != nil {
		t.Fatal(err)
	}
	if last := s.records[len(s.records)-1]; last.Phase != "frozen" || s.records[len(s.records)-2].Phase != "borrow-closed" {
		t.Fatal("freeze bypassed session closure")
	}
}

// TestQuotaNamespacePinMembershipRequiresCompleteInventory rejects even a valid
// leading PID when the rest of the bounded kernel observation is incomplete.
func TestQuotaNamespacePinMembershipRequiresCompleteInventory(t *testing.T) {
	if err := verifyQuotaPinMembership([]byte("42\n43\n"), 42); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"42", "42\n42\n", "042\n", "42\nother\n", "0\n", "43\n", "42\n" + strings.Repeat("1", 1<<20) + "\n"} {
		if err := verifyQuotaPinMembership([]byte(raw), 42); err == nil {
			t.Fatal("incomplete inventory passed")
		}
	}
}
