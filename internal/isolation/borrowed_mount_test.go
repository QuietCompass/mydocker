package isolation

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

const fakeBorrowedMountInfo = "30 20 0:1 / / rw,relatime - overlay overlay rw\n31 30 8:1 /data /workspace ro,nosuid,nodev - ext4 /dev/vda1 rw\n"

// fakeBorrowedMountOps models Linux root/cwd reset and retained host proc access;
// no test in this file invokes a real namespace, mount, chroot or procfs syscall.
type fakeBorrowedMountOps struct {
	*fakeOps
	root, cwd      FileInfo
	originalNS     uint64
	counts         map[string]int
	faults         map[string]error
	roles          map[int]string
	mountIDs       map[int]uint64
	payload        []byte
	wrongType      bool
	badProc        bool
	wrongEntryRoot bool
	wrongRestore   bool
	replaceDup     bool
	readingNS      uint64
}

// newFakeBorrowedMountOps starts in a chroot whose cwd differs from both roots,
// making successful restoration distinguishable from merely switching namespaces.
func newFakeBorrowedMountOps() (*fakeBorrowedMountOps, int) {
	base := newFakeOps()
	ops := &fakeBorrowedMountOps{fakeOps: base, originalNS: base.currentNS[NamespaceMount],
		root: FileInfo{Mode: 0040755, Dev: 1, Ino: 700}, cwd: FileInfo{Mode: 0040700, Dev: 1, Ino: 701},
		counts: make(map[string]int), faults: make(map[string]error), roles: make(map[int]string), mountIDs: make(map[int]uint64), payload: []byte(fakeBorrowedMountInfo)}
	fd := base.allocateNamespaceFD(NamespaceMount, 987)
	ops.roles[fd] = "caller"
	return ops, fd
}

// fault records numbered seam calls so every failure point is deterministic.
func (ops *fakeBorrowedMountOps) fault(name string) error {
	ops.counts[name]++
	if err := ops.faults[fmt.Sprintf("%s:%d", name, ops.counts[name])]; err != nil {
		return err
	}
	return ops.faults[name]
}

// directory creates only a synthetic directory FD with independently tracked identity.
func (ops *fakeBorrowedMountOps) directory(identity FileInfo, role string, filesystem int64) int {
	fd := ops.nextFD
	ops.nextFD++
	ops.fdStats[fd], ops.fdFS[fd], ops.roles[fd] = identity, FileSystemInfo{Type: filesystem}, role
	return fd
}

// mountNamespaceType supplies the descriptor-local nsfs ioctl seam.
func (ops *fakeBorrowedMountOps) mountNamespaceType(fd int) (int, error) {
	if err := ops.fault("namespace-type"); err != nil {
		return 0, err
	}
	if ops.wrongType {
		return 0, nil
	}
	return namespaceCloneFlag(NamespaceMount)
}

// openMountProcThread refuses any identity other than the current synthetic helper.
func (ops *fakeBorrowedMountOps) openMountProcThread(pid, tid int) (int, error) {
	if err := ops.fault("proc-open"); err != nil {
		return -1, err
	}
	if pid != ops.pid || tid != ops.tid {
		return -1, ErrUnsafeIdentity
	}
	magic := int64(borrowedProcFSMagic)
	if ops.badProc {
		magic++
	}
	return ops.directory(FileInfo{Mode: 0040555, Dev: 3, Ino: 901}, "proc", magic), nil
}

// openMountProcNamespace observes the current thread through the retained task
// directory, including after target /proc has deliberately become unavailable.
func (ops *fakeBorrowedMountOps) openMountProcNamespace(procFD int) (int, error) {
	if err := ops.fault("ns-open"); err != nil {
		return -1, err
	}
	if ops.roles[procFD] != "proc" {
		return -1, ErrUnsafeIdentity
	}
	fd := ops.allocateNamespaceFD(NamespaceMount, ops.currentNS[NamespaceMount])
	ops.roles[fd] = "ns-readback"
	if ops.counts["ns-open"] == 1 {
		ops.roles[fd] = "original-ns"
	}
	return fd, nil
}

// readMountProcInfo records the namespace at open time and models complete or
// faulty kernel output without deriving a success inventory from expected fields.
func (ops *fakeBorrowedMountOps) readMountProcInfo(_ context.Context, procFD, limit int) ([]byte, error) {
	if err := ops.fault("mountinfo"); err != nil {
		return nil, err
	}
	if ops.roles[procFD] != "proc" || limit != maximumBorrowedMountInfoBytes {
		return nil, ErrUnsafeIdentity
	}
	ops.readingNS = ops.currentNS[NamespaceMount]
	return append([]byte(nil), ops.payload...), nil
}

// TestBorrowedMountInfoIOFaults verifies the production read loop's finite byte
// budget, EINTR retry, read/close error aggregation and no partial-proof leakage.
func TestBorrowedMountInfoIOFaults(t *testing.T) {
	for _, name := range []string{"success", "interrupt", "exact bound", "oversize", "open", "validate", "read after bytes", "close after bytes", "read and close", "invalid count", "cancel interrupt", "cancel close"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			injected, closeErr := errors.New("read/open/validation fault"), errors.New("close fault")
			reads, closes, bytesOffered := 0, 0, 0
			limit, data := 10, []byte("abcd")
			if name == "exact bound" {
				limit = 4
			}
			if name == "oversize" {
				limit = 3
			}
			ops := mountInfoIO{
				open: func(taskFD int) (int, error) {
					if taskFD != 9 {
						t.Error("wrong task FD")
					}
					if name == "open" {
						return -1, injected
					}
					return 10, nil
				},
				validate: func(fd int) error {
					if fd != 10 {
						t.Error("wrong opened FD")
					}
					if name == "validate" {
						return injected
					}
					return nil
				},
				read: func(fd int, buffer []byte) (int, error) {
					reads++
					if len(buffer) > limit+1-bytesOffered {
						t.Error("read exceeded remaining byte budget")
					}
					if (name == "interrupt" || name == "cancel interrupt") && reads == 1 {
						if name == "cancel interrupt" {
							cancel()
						}
						return 0, syscall.EINTR
					}
					if name == "invalid count" {
						return len(buffer) + 1, nil
					}
					if len(data) > 0 {
						n := copy(buffer, data)
						data = data[n:]
						bytesOffered += n
						return n, nil
					}
					if name == "read after bytes" || name == "read and close" {
						return 0, injected
					}
					return 0, nil
				},
				close: func(fd int) error {
					closes++
					if fd != 10 {
						t.Error("closed wrong FD")
					}
					if name == "cancel close" {
						cancel()
					}
					if name == "close after bytes" || name == "read and close" {
						return closeErr
					}
					return nil
				},
			}
			payload, err := readBorrowedMountInfo(ctx, 9, limit, ops)
			success := name == "success" || name == "interrupt" || name == "exact bound"
			if success {
				if err != nil || string(payload) != "abcd" {
					t.Fatalf("read=%q error=%v", payload, err)
				}
			} else if err == nil || payload != nil {
				t.Fatalf("fault leaked payload=%q error=%v", payload, err)
			}
			if name == "read and close" && (!errors.Is(err, injected) || !errors.Is(err, closeErr)) {
				t.Fatalf("lost errors: %v", err)
			}
			if strings.HasPrefix(name, "cancel") && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost cancellation: %v", err)
			}
			wantCloses := 1
			if name == "open" {
				wantCloses = 0
			}
			if closes != wantCloses {
				t.Fatalf("closes=%d, want %d", closes, wantCloses)
			}
		})
	}
}

// openMountFSLocation captures the synthetic root or cwd in a private descriptor.
func (ops *fakeBorrowedMountOps) openMountFSLocation(root bool) (int, error) {
	role, identity := "cwd", ops.cwd
	if root {
		role, identity = "root", ops.root
	}
	if err := ops.fault("open-" + role); err != nil {
		return -1, err
	}
	return ops.directory(identity, role, 0x794c7630), nil
}

// restoreMountFS reinstalls the exact saved objects or injects failed/no-op restore.
func (ops *fakeBorrowedMountOps) restoreMountFS(rootFD, cwdFD int) error {
	if err := ops.fault("restore-fs"); err != nil {
		return err
	}
	if !ops.wrongRestore {
		ops.root, ops.cwd = ops.fdStats[rootFD], ops.fdStats[cwdFD]
	}
	return nil
}

// mountDirectoryMountID can model a same-inode replacement on a different mount.
func (ops *fakeBorrowedMountOps) mountDirectoryMountID(fd int) (uint64, error) {
	if err := ops.fault("mount-id"); err != nil {
		return 0, err
	}
	if id, ok := ops.mountIDs[fd]; ok {
		return id, nil
	}
	return ops.fdStats[fd].Ino * 10, nil
}

// setns implements Linux 6.8's root/cwd reset after the existing fake namespace
// syscall, leaving a distinct original chroot for restoreMountFS to recover.
func (ops *fakeBorrowedMountOps) setns(fd, flag int) error {
	if err := ops.fakeOps.setns(fd, flag); err != nil {
		return err
	}
	ino := uint64(777)
	if ops.currentNS[NamespaceMount] == ops.originalNS {
		ino = 600
	}
	ops.root = FileInfo{Mode: 0040755, Dev: 1, Ino: ino}
	if !ops.wrongEntryRoot || ops.currentNS[NamespaceMount] == ops.originalNS {
		ops.cwd = ops.root
	}
	return nil
}

// Dup tracks independent lifetime and optionally replaces a duplicated nsfs FD.
func (ops *fakeBorrowedMountOps) Dup(fd int) (int, error) {
	if err := ops.fault("dup"); err != nil {
		return -1, err
	}
	duplicate, err := ops.fakeOps.Dup(fd)
	if err != nil {
		return -1, err
	}
	ops.roles[duplicate] = ops.roles[fd] + "-dup"
	if id, ok := ops.mountIDs[fd]; ok {
		ops.mountIDs[duplicate] = id
	}
	if ops.replaceDup {
		stat := ops.fdStats[duplicate]
		stat.Dev++
		ops.fdStats[duplicate] = stat
	}
	return duplicate, nil
}

// Close releases fake resources even when reporting an injected close error,
// matching the rule that callers must retain errors and never blindly retry close.
func (ops *fakeBorrowedMountOps) Close(fd int) error {
	closeErr := ops.fault("close-" + ops.roles[fd])
	return errors.Join(closeErr, ops.fakeOps.Close(fd))
}

// OpenNamespace rejects absolute namespace lookup so a regression cannot silently
// use the entered rootfs's /proc instead of the retained host task directory.
func (ops *fakeBorrowedMountOps) OpenNamespace(string) (int, error) {
	return -1, errors.New("absolute proc lookup forbidden")
}

// ReadlinkFD rejects /proc/self/fd-based type checks after mount namespace entry.
func (ops *fakeBorrowedMountOps) ReadlinkFD(int) (string, error) {
	return "", errors.New("proc fd symlink lookup forbidden")
}

// ReadFile rejects unanchored proc reads on every path of this mount-session test.
func (ops *fakeBorrowedMountOps) ReadFile(string) ([]byte, error) {
	return nil, errors.New("absolute proc read forbidden")
}

// TestBorrowedMountSessionRestoresExactContext verifies host-proc inventory,
// root borrowing, CLONE_FS ordering, original chroot/cwd restore and descriptor cleanup.
func TestBorrowedMountSessionRestoresExactContext(t *testing.T) {
	ops, fd := newFakeBorrowedMountOps()
	originalRoot, originalCWD := ops.root, ops.cwd
	baseline := len(ops.fdStats)
	locker := &fakeThreadLocker{}
	var retained *BorrowedMountSession
	err := runBorrowedMountNamespaceSession(context.Background(), ops, locker, fd, MountNamespaceIdentity{2, 987}, func(ctx context.Context, session *BorrowedMountSession) error {
		retained = session
		payload, err := session.ReadMountInfo(ctx)
		if err != nil || string(payload) != fakeBorrowedMountInfo || ops.readingNS != 987 {
			return fmt.Errorf("inventory = %q, %v, ns=%d", payload, err, ops.readingNS)
		}
		return session.WithRoot(ctx, MountRootIdentity{1, 777, 7770}, func(rootFD int) error {
			if ops.fdStats[rootFD].Ino != 777 || !locker.locked {
				t.Error("root callback did not borrow target root on helper")
			}
			return nil
		})
	})
	if err != nil || ops.root != originalRoot || ops.cwd != originalCWD || ops.currentNS[NamespaceMount] != ops.originalNS || locker.unlocks != 0 || locker.locks != 1 || len(ops.fdStats) != baseline {
		t.Fatalf("session=%v root=%+v cwd=%+v namespace=%d locker=%+v fds=%v", err, ops.root, ops.cwd, ops.currentNS[NamespaceMount], locker, ops.fdStats)
	}
	if len(ops.mutations) != 3 || ops.mutations[0] != fmt.Sprintf("unshare:%d", filesystemContextFlag()) || !strings.HasPrefix(ops.mutations[1], "setns:") || !strings.HasPrefix(ops.mutations[2], "setns:") {
		t.Fatalf("mutation order=%v", ops.mutations)
	}
	if _, err := retained.ReadMountInfo(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("expired session=%v", err)
	}
}

// TestBorrowedMountSessionRejectsBeforeEntry proves malformed borrowed authority
// and unavailable trusted host proc never invoke the callback or change namespaces.
func TestBorrowedMountSessionRejectsBeforeEntry(t *testing.T) {
	for _, name := range []string{"wrong identity", "zero identity", "wrong type", "wrong nsfs", "directory fd", "same namespace", "replaced duplicate", "untrusted proc", "proc failure", "dup failure"} {
		t.Run(name, func(t *testing.T) {
			ops, fd := newFakeBorrowedMountOps()
			expected := MountNamespaceIdentity{2, 987}
			switch name {
			case "wrong identity":
				expected.Inode++
			case "zero identity":
				expected.Device = 0
			case "wrong type":
				ops.wrongType = true
			case "wrong nsfs":
				ops.fdFS[fd] = FileSystemInfo{Type: borrowedProcFSMagic}
			case "directory fd":
				stat := ops.fdStats[fd]
				stat.Mode = 0040755
				ops.fdStats[fd] = stat
			case "same namespace":
				expected.Inode = ops.originalNS
				stat := ops.fdStats[fd]
				stat.Ino = expected.Inode
				ops.fdStats[fd] = stat
			case "replaced duplicate":
				ops.replaceDup = true
			case "untrusted proc":
				ops.badProc = true
			case "proc failure":
				ops.faults["proc-open"] = errors.New(name)
			case "dup failure":
				ops.faults["dup"] = errors.New(name)
			}
			baseline := len(ops.fdStats)
			called := false
			err := runBorrowedMountNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, fd, expected, func(context.Context, *BorrowedMountSession) error { called = true; return nil })
			if err == nil || called || len(ops.mutations) != 0 || len(ops.fdStats) != baseline {
				t.Fatalf("rejection=%v called=%t mutations=%v fds=%v", err, called, ops.mutations, ops.fdStats)
			}
		})
	}
}

// TestBorrowedMountSessionFaultsRemainErrors injects syscall/readback failures
// across entry, filesystem capture, inventory, restoration and descriptor closure.
func TestBorrowedMountSessionFaultsRemainErrors(t *testing.T) {
	for _, point := range []string{"ns-open:1", "open-root:1", "open-cwd:1", "entry", "ns-open:2", "open-root:2", "open-cwd:2", "open-root:3", "open-cwd:3", "mountinfo", "restore", "restore-fs", "close-ns-readback:1", "close-root:1", "close-proc", "close-original-ns", "close-caller-dup", "mount-id:1"} {
		t.Run(point, func(t *testing.T) {
			ops, fd := newFakeBorrowedMountOps()
			injected := errors.New(point)
			switch point {
			case "entry":
				ops.setnsFailAt[1] = injected
			case "restore":
				ops.setnsFailAt[2] = injected
			default:
				ops.faults[point] = injected
			}
			locker := &fakeThreadLocker{}
			err := runBorrowedMountNamespaceSession(context.Background(), ops, locker, fd, MountNamespaceIdentity{2, 987}, func(ctx context.Context, session *BorrowedMountSession) error {
				_, err := session.ReadMountInfo(ctx)
				return err
			})
			if !errors.Is(err, injected) {
				t.Fatalf("lost %s: %v", point, err)
			}
			if len(ops.mutations) != 0 && locker.unlocks != 0 {
				t.Fatalf("changed thread returned to pool: %+v", locker)
			}
			if _, present := ops.fdStats[fd]; !present {
				t.Fatal("closed caller descriptor")
			}
		})
	}
}

// TestBorrowedMountSessionAggregatesAndCancels proves callback, cleanup and close
// errors survive together, and cancellation never bypasses restoration.
func TestBorrowedMountSessionAggregatesAndCancels(t *testing.T) {
	t.Run("aggregate", func(t *testing.T) {
		ops, fd := newFakeBorrowedMountOps()
		actionErr, restoreErr, closeErr := errors.New("action"), errors.New("restore"), errors.New("close")
		ops.setnsFailAt[2], ops.faults["close-caller-dup"] = restoreErr, closeErr
		err := runBorrowedMountNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, fd, MountNamespaceIdentity{2, 987}, func(context.Context, *BorrowedMountSession) error { return actionErr })
		if !errors.Is(err, actionErr) || !errors.Is(err, restoreErr) || !errors.Is(err, closeErr) {
			t.Fatalf("aggregate=%v", err)
		}
	})
	for _, early := range []bool{true, false} {
		t.Run(fmt.Sprintf("cancel early=%t", early), func(t *testing.T) {
			ops, fd := newFakeBorrowedMountOps()
			originalRoot, originalCWD := ops.root, ops.cwd
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if early {
				cancel()
			}
			called := false
			err := runBorrowedMountNamespaceSession(ctx, ops, &fakeThreadLocker{}, fd, MountNamespaceIdentity{2, 987}, func(context.Context, *BorrowedMountSession) error { called = true; cancel(); return nil })
			if !errors.Is(err, context.Canceled) || called == early || ops.root != originalRoot || ops.cwd != originalCWD {
				t.Fatalf("cancel=%v called=%t root=%+v cwd=%+v", err, called, ops.root, ops.cwd)
			}
			if early && (len(ops.calls) != 0 || len(ops.counts) != 0) {
				t.Fatal("early cancellation touched host")
			}
		})
	}
}

// TestBorrowedMountSessionIdentityAndContextDrift prevents false success after
// fd substitution, same-inode overmount, root/cwd change, thread drift or fake restore.
func TestBorrowedMountSessionIdentityAndContextDrift(t *testing.T) {
	for _, drift := range []string{"borrowed", "proc", "root mount", "current namespace", "cwd", "root", "thread", "entry cwd", "restore no-op", "panic"} {
		t.Run(drift, func(t *testing.T) {
			ops, fd := newFakeBorrowedMountOps()
			if drift == "entry cwd" {
				ops.wrongEntryRoot = true
			}
			if drift == "restore no-op" {
				ops.wrongRestore = true
			}
			locker := &fakeThreadLocker{}
			err := runBorrowedMountNamespaceSession(context.Background(), ops, locker, fd, MountNamespaceIdentity{2, 987}, func(ctx context.Context, session *BorrowedMountSession) error {
				switch drift {
				case "borrowed":
					stat := ops.fdStats[fd]
					stat.Dev++
					ops.fdStats[fd] = stat
				case "proc":
					stat := ops.fdStats[session.procFD]
					stat.Ino++
					ops.fdStats[session.procFD] = stat
				case "root mount":
					ops.mountIDs[session.rootFD] = 999
				case "current namespace":
					ops.currentNS[NamespaceMount]++
				case "cwd":
					ops.cwd.Ino++
				case "root":
					ops.root.Ino++
				case "thread":
					ops.tid++
					_, err := session.ReadMountInfo(ctx)
					ops.tid--
					return err
				case "panic":
					panic("callback failed")
				}
				return nil
			})
			if err == nil || locker.unlocks != 0 {
				t.Fatalf("drift=%v locker=%+v", err, locker)
			}
		})
	}
}

// TestBorrowedMountSessionInventoryRejectsPartialOrMalformed preserves fail-closed
// raw framing without treating nsfs's non-path root spelling as malformed.
func TestBorrowedMountSessionInventoryRejectsPartialOrMalformed(t *testing.T) {
	validNSFS := fakeBorrowedMountInfo + "32 30 0:4 mnt:[987] /pin rw - nsfs nsfs rw\n"
	if err := validateBorrowedMountInfo([]byte(validNSFS)); err != nil {
		t.Fatalf("valid nsfs inventory=%v", err)
	}
	for _, payload := range [][]byte{nil, []byte(strings.TrimSuffix(fakeBorrowedMountInfo, "\n")), []byte(fakeBorrowedMountInfo + fakeBorrowedMountInfo), []byte("1 2 0:1 / /workspace rw - ext4 /dev/a rw\n"), []byte("1 2 0:1 / / rw ext4 /dev/a rw\n"), []byte("1 2 x:1 / / rw - ext4 /dev/a rw\n"), []byte("1 2 0:1 / /\\q rw - ext4 /dev/a rw\n"), append([]byte(fakeBorrowedMountInfo), 0, '\n'), []byte(strings.Repeat("x", maximumBorrowedMountInfoBytes) + "\n")} {
		ops, fd := newFakeBorrowedMountOps()
		ops.payload = payload
		err := runBorrowedMountNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, fd, MountNamespaceIdentity{2, 987}, func(ctx context.Context, session *BorrowedMountSession) error {
			data, err := session.ReadMountInfo(ctx)
			if err == nil || data != nil {
				t.Errorf("malformed payload accepted, bytes=%d", len(data))
				return errors.New("malformed inventory was accepted")
			}
			return err
		})
		if err == nil {
			t.Fatal("session lost inventory failure")
		}
	}
}

// TestBorrowedMountRootCallbackChecksLifetime rejects closed/replaced borrowed
// root descriptors and retains callback and duplicate-close failures together.
func TestBorrowedMountRootCallbackChecksLifetime(t *testing.T) {
	ops, fd := newFakeBorrowedMountOps()
	actionErr, closeErr := errors.New("root action"), errors.New("root close")
	ops.faults["close-root-dup"] = closeErr
	err := runBorrowedMountNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, fd, MountNamespaceIdentity{2, 987}, func(ctx context.Context, session *BorrowedMountSession) error {
		return session.WithRoot(ctx, MountRootIdentity{1, 777, 7770}, func(rootFD int) error {
			stat := ops.fdStats[rootFD]
			stat.Ino++
			ops.fdStats[rootFD] = stat
			return actionErr
		})
	})
	if !errors.Is(err, actionErr) || !errors.Is(err, closeErr) || !errors.Is(err, ErrUnsafeIdentity) {
		t.Fatalf("root failure=%v", err)
	}
}

// TestBorrowedMountRootRequiresIndependentEvidence rejects incomplete or foreign
// rootfs evidence even when the namespace FD itself was exactly verified.
func TestBorrowedMountRootRequiresIndependentEvidence(t *testing.T) {
	for _, expected := range []MountRootIdentity{{}, {1, 777, 0}, {0, 777, 7770}, {1, 0, 7770}, {2, 777, 7770}, {1, 778, 7770}, {1, 777, 7771}} {
		ops, fd := newFakeBorrowedMountOps()
		called := false
		err := runBorrowedMountNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, fd, MountNamespaceIdentity{2, 987}, func(ctx context.Context, session *BorrowedMountSession) error {
			return session.WithRoot(ctx, expected, func(int) error { called = true; return nil })
		})
		if !errors.Is(err, ErrUnsafeIdentity) || called {
			t.Fatalf("root=%+v error=%v called=%t", expected, err, called)
		}
	}
}

// TestBorrowedMountNilOpsAndCallback rejects incomplete dependencies before any
// descriptor access, including legacy Ops without the new private seam.
func TestBorrowedMountNilOpsAndCallback(t *testing.T) {
	ops, fd := newFakeBorrowedMountOps()
	for _, candidate := range []Ops{nil, newFakeOps()} {
		if err := runBorrowedMountNamespaceSession(context.Background(), candidate, &fakeThreadLocker{}, fd, MountNamespaceIdentity{2, 987}, func(context.Context, *BorrowedMountSession) error { return nil }); err == nil {
			t.Fatal("invalid operations accepted")
		}
	}
	before := append([]string(nil), ops.calls...)
	if err := runBorrowedMountNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, fd, MountNamespaceIdentity{2, 987}, nil); err == nil || !reflect.DeepEqual(before, ops.calls) {
		t.Fatalf("nil callback=%v calls=%v", err, ops.calls)
	}
}

// TestBorrowedMountObserveRequiresLiveExactThread exposes no stale capability:
// current namespace/root are reread, wrong threads fail, and retained sessions
// cannot supply observations after the synchronous callback has returned.
func TestBorrowedMountObserveRequiresLiveExactThread(t *testing.T) {
	ops, fd := newFakeBorrowedMountOps()
	var retained *BorrowedMountSession
	err := runBorrowedMountNamespaceSession(context.Background(), ops, &fakeThreadLocker{}, fd, MountNamespaceIdentity{2, 987}, func(ctx context.Context, session *BorrowedMountSession) error {
		retained = session
		actual, err := session.Observe(ctx)
		expected := BorrowedMountObservation{Namespace: MountNamespaceIdentity{2, 987}, Root: MountRootIdentity{1, 777, 7770}, ThreadID: ops.tid}
		if err != nil || actual != expected {
			t.Fatalf("live observation=%+v %v", actual, err)
		}
		ops.tid++
		if _, err := session.Observe(ctx); err == nil {
			t.Error("foreign thread observed capability")
		}
		ops.tid--
		original := ops.root
		ops.root.Ino++
		if _, err := session.Observe(ctx); err == nil {
			t.Error("changed root observed capability")
		}
		ops.root = original
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := retained.Observe(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("expired observation=%v", err)
	}
	var empty *BorrowedMountSession
	if _, err := empty.Observe(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("nil observation=%v", err)
	}
}
