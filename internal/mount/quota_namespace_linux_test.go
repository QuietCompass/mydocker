//go:build linux && amd64

package mount

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/snapshot"
)

// fakeQuotaMountSession supplies deterministic complete mount inventories; no
// test in this file performs mount, setns, cgroup or quota operations.
type fakeQuotaMountSession struct {
	observation     isolation.BorrowedMountObservation
	before          string
	after           string
	mounted         bool
	rootClose       error
	observeFailure  bool
	resolverFailure bool
	resolverClose   error
	resolving       bool
}

// Observe injects only the verified-session boundary for the private mount core.
func (s *fakeQuotaMountSession) Observe(context.Context) (isolation.BorrowedMountObservation, error) {
	if s.observeFailure || s.resolving {
		return isolation.BorrowedMountObservation{}, errors.New("session changed")
	}
	return s.observation, nil
}

// ReadMountInfo returns a whole synthetic proc snapshot before or after effect.
func (s *fakeQuotaMountSession) ReadMountInfo(context.Context) ([]byte, error) {
	if s.resolving {
		return nil, errors.New("inventory during resolver")
	}
	if s.mounted {
		return []byte(s.after), nil
	}
	return []byte(s.before), nil
}

// WithRoot joins a modeled root-dup Close error after the target callback.
func (s *fakeQuotaMountSession) WithRoot(_ context.Context, _ isolation.MountRootIdentity, action func(int) error) error {
	return errors.Join(action(-1), s.rootClose)
}

// WithProcFDPaths models the actual synchronous resolver boundary and final
// restore/Close error; later observations must happen only after it returns.
func (s *fakeQuotaMountSession) WithProcFDPaths(_ context.Context, descriptors []int, action func([]string) error) error {
	if s.resolverFailure {
		return errors.New("resolver refused before mount")
	}
	paths := make([]string, len(descriptors))
	for i, fd := range descriptors {
		paths[i] = fmt.Sprintf("fd/%d", fd)
	}
	s.resolving = true
	err := action(paths)
	s.resolving = false
	return errors.Join(err, s.resolverClose)
}

// TestQuotaNamespaceMountFixedEffect proves namespace/source/target checks and
// the one-shot effect order, retaining all post-effect errors without rollback.
func TestQuotaNamespaceMountFixedEffect(t *testing.T) {
	for _, scenario := range []string{"success", "propagation", "existing", "empty-error", "proc-error", "resolver-close", "source-overlap", "mount-error", "source-mismatch", "unrelated-mount", "mounted-close", "bare-close", "root-close", "changed-session"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			failure := errors.New("injected mount boundary")
			session := &fakeQuotaMountSession{observation: isolation.BorrowedMountObservation{Namespace: isolation.MountNamespaceIdentity{Device: 3, Inode: 4}, Root: isolation.MountRootIdentity{Device: 8, Inode: 2, MountID: 1}, ThreadID: 99}, before: "1 2 8:1 / / rw - ext4 /dev/root rw\n"}
			owner := snapshot.QuotaNamespaceOwnerOriginal{Namespace: session.observation.Namespace, Root: session.observation.Root}
			if scenario == "propagation" {
				session.before = "1 2 8:1 / / rw shared:4 - ext4 /dev/root rw\n"
			}
			if scenario == "existing" {
				session.before += "40 1 8:1 / /target rw - ext4 /dev/data rw\n"
			}
			if scenario == "root-close" {
				session.rootClose = failure
			}
			if scenario == "proc-error" {
				session.resolverFailure = true
			}
			if scenario == "resolver-close" {
				session.resolverClose = failure
			}
			file := func(name string) *os.File {
				f, err := os.CreateTemp(t.TempDir(), name)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.Close() })
				return f
			}
			bare, mounted := file("bare"), file("mounted")
			sources := [3]*os.File{file("lower"), file("upper"), file("work")}
			base := snapshot.QuotaNamespaceFileIdentity{Device: 8, Inode: 20, MountID: 1, UniqueMountID: 11, Mode: unix.S_IFDIR | 0700, Magic: unix.EXT4_SUPER_MAGIC}
			identities := map[*os.File]snapshot.QuotaNamespaceFileIdentity{bare: base}
			overlay := base
			overlay.Device = 70
			overlay.Inode = 80
			overlay.MountID = 45
			overlay.UniqueMountID = 145
			overlay.Magic = unix.OVERLAYFS_SUPER_MAGIC
			identities[mounted] = overlay
			for index, f := range sources {
				id := base
				id.Inode += uint64(index) + 100
				identities[f] = id
			}
			if scenario == "source-overlap" {
				identities[sources[1]] = base
			}
			prepared, mountCalls, consumeCalls := false, 0, 0
			opens := 0
			ops := quotaNamespaceMountOps{openTarget: func(int, string) (*os.File, error) {
				opens++
				if opens == 1 {
					return bare, nil
				}
				return mounted, nil
			}, identity: func(f *os.File) (snapshot.QuotaNamespaceFileIdentity, error) {
				id, ok := identities[f]
				if !ok {
					return id, failure
				}
				return id, nil
			}, empty: func(*os.File) error {
				if scenario == "empty-error" {
					return failure
				}
				return nil
			}, close: func(f *os.File) error {
				err := f.Close()
				if scenario == "bare-close" && f == bare || scenario == "mounted-close" && f == mounted {
					return errors.Join(err, failure)
				}
				return err
			}}
			ops.mount = func(source, target, filesystem string, flags uintptr, data string) error {
				mountCalls++
				if !session.resolving || !prepared || source != "overlay" || filesystem != "overlay" || flags != unix.MS_NOSUID|unix.MS_NODEV || target != fmt.Sprintf("fd/%d", bare.Fd()) {
					t.Fatal("effect escaped fixed prepared syscall")
				}
				session.mounted = true
				session.after = session.before + "45 1 0:70 / /target rw,nosuid,nodev - overlay overlay rw," + data + "\n"
				if scenario == "source-mismatch" {
					session.after = strings.ReplaceAll(session.after, "lowerdir=fd/", "lowerdir=/forged/")
				}
				if scenario == "unrelated-mount" {
					session.after += "46 1 0:71 / /elsewhere rw - tmpfs tmpfs rw\n"
				}
				if scenario == "changed-session" {
					session.observeFailure = true
				}
				if scenario == "mount-error" {
					return failure
				}
				return nil
			}
			consume := func(_ context.Context, _ *isolation.BorrowedMountSession, _ snapshot.QuotaNamespaceOwnerOriginal, target string, bare snapshot.QuotaNamespaceFileIdentity, effect func([3]*os.File) (snapshot.QuotaNamespaceMount, error)) error {
				consumeCalls++
				prepared = true
				result, err := effect(sources)
				if err == nil && (result.Target != "/target" || result.Identity != overlay || result.MountInfo == "") {
					t.Fatal("missing actual mounted evidence")
				}
				return err
			}
			err := mountQuotaNamespace(ctx, session, nil, consume, owner, "/target", ops)
			if (err == nil) != (scenario == "success") {
				t.Fatalf("scenario result=%v", err)
			}
			if mountCalls > 1 || consumeCalls > 1 {
				t.Fatal("effect retried")
			}
			if scenario == "propagation" || scenario == "existing" || scenario == "empty-error" {
				if consumeCalls != 0 || mountCalls != 0 {
					t.Fatal("preflight failure reached source/effect")
				}
			}
		})
	}
}

// TestQuotaNamespaceMountRejectsChangedOriginalInventory covers source spelling,
// existing identity drift and unrecognized mount options without any effects.
func TestQuotaNamespaceMountRejectsChangedOriginalInventory(t *testing.T) {
	before, _ := parseMountInfo([]byte("1 2 8:1 / / rw - ext4 /dev/root rw\n"))
	sources := [3]string{"/proc/thread-self/fd/11", "/proc/thread-self/fd/12", "/proc/thread-self/fd/13"}
	line := "45 1 0:70 / /target rw,nosuid,nodev - overlay overlay rw,lowerdir=" + sources[0] + ",upperdir=" + sources[1] + ",workdir=" + sources[2] + "\n"
	for _, suffix := range []string{"volatile", "index=on", "metacopy=on", "redirect_dir=on", "redirect_dir=follow", "redirect_dir=off", "redirect_dir=unknown", "xino=auto", "nfs_export=on", "userxattr"} {
		raw := "1 2 8:1 / / rw - ext4 /dev/root rw\n" + strings.TrimSuffix(line, "\n") + "," + suffix + "\n"
		after, err := parseMountInfo([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := quotaNamespaceOverlayAdded(before, after, "/target", sources); err == nil {
			t.Fatal("unsupported overlay feature accepted", suffix)
		}
	}
}
