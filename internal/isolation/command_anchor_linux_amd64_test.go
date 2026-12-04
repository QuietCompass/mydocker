//go:build linux && amd64

package isolation

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"unsafe"
)

// fakeCommandAnchor supplies kernel observations with no real process operations.
type fakeCommandAnchor struct {
	files                      map[string][]byte
	processID                  int
	namespace                  string
	executable                 FileInfo
	wait                       CommandAnchorExit
	waitErr, reapErr, closeErr error
	afterWait                  func()
	beforeExecutable           func()
	executableErr              error
	reapValue                  *CommandAnchorExit
	calls                      []string
}

// ReadFile records read ordering and returns an isolated procfs fixture copy.
func (ops *fakeCommandAnchor) ReadFile(path string) ([]byte, error) {
	ops.calls = append(ops.calls, "read:"+path)
	value, ok := ops.files[path]
	if !ok {
		return nil, syscall.ENOENT
	}
	return append([]byte(nil), value...), nil
}

// Readlink restricts the fake reader to the caller's PID namespace identity.
func (ops *fakeCommandAnchor) Readlink(path string) (string, error) {
	if path != "/proc/self/ns/pid" {
		return "", syscall.ENOENT
	}
	return ops.namespace, nil
}

// ProcessID supplies the original parent independently of child stat contents;
// the explicit override models namespace PID1 without changing existing fakes.
func (ops *fakeCommandAnchor) ProcessID() int {
	if ops.processID != 0 {
		return ops.processID
	}
	return 42
}

// anchorExecutable supplies an inode that is unavailable after zombie exit.
func (ops *fakeCommandAnchor) anchorExecutable(int) (FileInfo, error) {
	if ops.beforeExecutable != nil {
		ops.beforeExecutable()
	}
	if ops.executableErr != nil {
		return FileInfo{}, ops.executableErr
	}
	if strings.Contains(string(ops.files["/proc/123/stat"]), ") Z ") {
		return FileInfo{}, syscall.ENOENT
	}
	return ops.executable, nil
}

// anchorWait models non-destructive observation separately from the final reap.
func (ops *fakeCommandAnchor) anchorWait(fd int, reap bool) (CommandAnchorExit, error) {
	ops.calls = append(ops.calls, fmt.Sprintf("wait:%d:%v", fd, reap))
	if ops.afterWait != nil {
		ops.afterWait()
	}
	if reap {
		if ops.reapValue != nil {
			return *ops.reapValue, ops.reapErr
		}
		return ops.wait, ops.reapErr
	}
	return ops.wait, ops.waitErr
}

// Close records descriptor retirement including its ambiguous-error boundary.
func (ops *fakeCommandAnchor) Close(fd int) error {
	ops.calls = append(ops.calls, fmt.Sprintf("close:%d", fd))
	return ops.closeErr
}

// commandAnchorStatFixture creates numeric stat evidence with adversarial comm text.
func commandAnchorStatFixture(pid, parent, pgid, sid int, start uint64, state string) []byte {
	fields := strings.Fields("S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1")
	fields[0], fields[1], fields[2], fields[3], fields[19] = state, fmt.Sprint(parent), fmt.Sprint(pgid), fmt.Sprint(sid), fmt.Sprint(start)
	return []byte(fmt.Sprintf("%d (trusted ) (anchor) %s", pid, strings.Join(fields, " ")))
}

// newCommandAnchorFixture models a live session leader and its retained parent.
func newCommandAnchorFixture() *fakeCommandAnchor {
	return &fakeCommandAnchor{namespace: "pid:[987]", executable: FileInfo{Mode: 0100500, Dev: 7, Ino: 99}, files: map[string][]byte{
		bootIDPath: []byte("boot-original\n"), "/proc/42/stat": commandAnchorStatFixture(42, 0, 42, 42, 500, "S"),
		"/proc/123/stat": commandAnchorStatFixture(123, 42, 123, 123, 900, "S"), "/proc/self/fdinfo/8": []byte("flags:\t02000002\nPid:\t123\n"),
	}}
}

// capturedCommandAnchor returns an owned synthetic anchor, leaving cleanup explicit.
func capturedCommandAnchor(t *testing.T) (*CommandAnchor, *fakeCommandAnchor) {
	t.Helper()
	ops := newCommandAnchorFixture()
	anchor, err := adoptCommandAnchor(context.Background(), ops, 123, 8, ops.executable)
	if err != nil {
		t.Fatal(err)
	}
	return anchor, ops
}

// observeCommandAnchorExit fixes an exit observation without releasing the zombie.
func observeCommandAnchorExit(t *testing.T, anchor *CommandAnchor, ops *fakeCommandAnchor) {
	t.Helper()
	ops.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 123, 900, "Z")
	ops.wait = CommandAnchorExit{PID: 123, UID: 1002, Code: 1, Status: 23}
	if value, exited, err := anchor.ObserveExit(context.Background()); err != nil || !exited || value != ops.wait {
		t.Fatalf("observe=%+v,%v,%v", value, exited, err)
	}
}

// TestCommandAnchorNamespaceInitParent preserves the full original-pidfd and
// final-reap contract when PID1's inherited group/session are outside its namespace.
func TestCommandAnchorNamespaceInitParent(t *testing.T) {
	ops := newCommandAnchorFixture()
	ops.processID = 1
	delete(ops.files, "/proc/42/stat")
	ops.files["/proc/1/stat"] = commandAnchorStatFixture(1, 0, 0, 0, 500, "S")
	ops.files["/proc/123/stat"] = commandAnchorStatFixture(123, 1, 123, 123, 900, "S")
	anchor, err := adoptCommandAnchor(context.Background(), ops, 123, 8, ops.executable)
	if err != nil {
		t.Fatal("namespace-init parent rejected", err)
	}
	identity := anchor.Identity()
	if identity.ParentPID != 1 || identity.ParentStart != 500 || identity.PID != 123 || identity.PGID != 123 || identity.SID != 123 {
		t.Fatalf("original identity changed: %+v", identity)
	}
	ops.files["/proc/123/stat"] = commandAnchorStatFixture(123, 1, 123, 123, 900, "Z")
	ops.wait = CommandAnchorExit{PID: 123, UID: 65532, Code: 1, Status: 0}
	if exit, exited, err := anchor.ObserveExit(context.Background()); err != nil || !exited || exit != ops.wait {
		t.Fatalf("namespace-init observation = %+v, %t, %v", exit, exited, err)
	}
	if strings.Contains(strings.Join(ops.calls, ","), "wait:8:true") {
		t.Fatal("observation consumed the original child")
	}
	if err := anchor.ReapAfter(context.Background(), func(got CommandAnchorIdentity, exit CommandAnchorExit) error {
		if got != identity || exit != ops.wait {
			return errors.New("final original identity changed")
		}
		return nil
	}); err != nil || !anchor.Released() {
		t.Fatal("namespace-init final release", err)
	}
	if strings.Count(strings.Join(ops.calls, ","), "wait:8:true") != 1 || strings.Count(strings.Join(ops.calls, ","), "close:8") != 1 {
		t.Fatal("original reap/close ordering changed", ops.calls)
	}
}

// TestCommandAnchorZeroChildGroupRejected keeps child admission and subsequent
// identity checks strict even though zero namespace-hidden parent IDs parse.
func TestCommandAnchorZeroChildGroupRejected(t *testing.T) {
	for _, group := range [][2]int{{0, 123}, {123, 0}, {0, 0}} {
		t.Run(fmt.Sprintf("pgid%d-sid%d", group[0], group[1]), func(t *testing.T) {
			ops := newCommandAnchorFixture()
			ops.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, group[0], group[1], 900, "S")
			if anchor, err := adoptCommandAnchor(context.Background(), ops, 123, 8, ops.executable); anchor != nil || !errors.Is(err, ErrUnsafeIdentity) {
				t.Fatalf("zero child identity admitted: anchor=%v err=%v", anchor, err)
			}
			if strings.Contains(strings.Join(ops.calls, ","), "wait:") || strings.Contains(strings.Join(ops.calls, ","), "close:") {
				t.Fatal("rejected child consumed borrowed authority", ops.calls)
			}
			anchor, ops := capturedCommandAnchor(t)
			ops.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, group[0], group[1], 900, "Z")
			before := len(ops.calls)
			if _, exited, err := anchor.ObserveExit(context.Background()); exited || !errors.Is(err, ErrUnsafeIdentity) {
				t.Fatalf("drifted child observed as terminal: exited=%t err=%v", exited, err)
			}
			if strings.Contains(strings.Join(ops.calls[before:], ","), "wait:") || strings.Contains(strings.Join(ops.calls[before:], ","), "close:") {
				t.Fatal("drifted child consumed original authority", ops.calls[before:])
			}
		})
	}
}

// TestCommandAnchorLifetime requires observed exit, an explicit checker and final
// strong identity before exactly one reap/close; callback failure retains authority.
func TestCommandAnchorLifetime(t *testing.T) {
	anchor, ops := capturedCommandAnchor(t)
	ctx := context.Background()
	check := func(CommandAnchorIdentity, CommandAnchorExit) error {
		ops.calls = append(ops.calls, "check")
		return nil
	}
	if err := anchor.ReapAfter(ctx, check); err == nil {
		t.Fatal("reaped before exit observation")
	}
	if _, exited, err := anchor.ObserveExit(ctx); err != nil || exited {
		t.Fatal("live process became terminal", err)
	}
	identity := anchor.Identity()
	if identity.PID != identity.PGID || identity.PID != identity.SID || identity.ParentStart != 500 || identity.ExecutableIno != 99 {
		t.Fatalf("identity=%+v", identity)
	}
	observeCommandAnchorExit(t, anchor, ops)
	if anchor.Released() {
		t.Fatal("WNOWAIT released owner")
	}
	if err := anchor.ReapAfter(ctx, nil); err == nil {
		t.Fatal("missing retirement check accepted")
	}
	blocked := errors.New("borrow still held")
	if err := anchor.ReapAfter(ctx, func(CommandAnchorIdentity, CommandAnchorExit) error { return blocked }); !errors.Is(err, blocked) {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(ops.calls, ","), "wait:8:true") {
		t.Fatal("failed gate reaped")
	}
	if err := anchor.ReapAfter(ctx, check); err != nil || !anchor.Released() {
		t.Fatal("release", err)
	}
	end := len(ops.calls)
	if ops.calls[end-2] != "wait:8:true" || ops.calls[end-1] != "close:8" {
		t.Fatalf("ordering=%v", ops.calls)
	}
	if err := anchor.ReapAfter(ctx, check); err != nil || len(ops.calls) != end {
		t.Fatal("release repeated side effects", err)
	}
	if anchor.Identity() != identity {
		t.Fatal("original identity mutated after release")
	}
	if _, _, err := anchor.ObserveExit(ctx); !errors.Is(err, ErrClosed) {
		t.Fatal("released observer remained authorized", err)
	}
}

// TestCommandAnchorRejectsBirthDrift retains caller ownership on mismatched birth
// evidence, unavailable child wait authority, and an already exited anchor.
func TestCommandAnchorRejectsBirthDrift(t *testing.T) {
	mutations := map[string]func(*fakeCommandAnchor){
		"pidfd":           func(o *fakeCommandAnchor) { o.files["/proc/self/fdinfo/8"] = []byte("Pid: 124\n") },
		"duplicate-pidfd": func(o *fakeCommandAnchor) { o.files["/proc/self/fdinfo/8"] = []byte("Pid: 123\nPid: 123\n") },
		"parent": func(o *fakeCommandAnchor) {
			o.files["/proc/123/stat"] = commandAnchorStatFixture(123, 44, 123, 123, 900, "S")
		},
		"group": func(o *fakeCommandAnchor) {
			o.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 42, 123, 900, "S")
		},
		"session": func(o *fakeCommandAnchor) {
			o.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 42, 900, "S")
		},
		"namespace": func(o *fakeCommandAnchor) { o.namespace = "mnt:[987]" },
		"zombie": func(o *fakeCommandAnchor) {
			o.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 123, 900, "Z")
		},
		"not-child":             func(o *fakeCommandAnchor) { o.waitErr = syscall.ECHILD },
		"exited-during-capture": func(o *fakeCommandAnchor) { o.wait = CommandAnchorExit{PID: 123, Code: 1, Status: 0} },
		"exit-after-wait-probe": func(o *fakeCommandAnchor) {
			o.afterWait = func() { o.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 123, 900, "Z") }
		},
		"reused-during-capture": func(o *fakeCommandAnchor) {
			o.afterWait = func() { o.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 123, 901, "S") }
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			o := newCommandAnchorFixture()
			mutate(o)
			if anchor, err := adoptCommandAnchor(context.Background(), o, 123, 8, o.executable); err == nil || anchor != nil {
				t.Fatal("bad birth accepted")
			}
			if strings.Contains(strings.Join(o.calls, ","), "close:") || strings.Contains(strings.Join(o.calls, ","), "wait:8:true") {
				t.Fatal("caller authority consumed on failure", o.calls)
			}
		})
	}
	for _, executable := range []FileInfo{{}, {Mode: 0100500, Dev: 7, Ino: 100}} {
		o := newCommandAnchorFixture()
		if _, err := adoptCommandAnchor(context.Background(), o, 123, 8, executable); err == nil {
			t.Fatal("foreign executable accepted")
		}
	}
}

// TestCommandAnchorRejectsObservationDrift never turns malformed/read-error/
// changed terminal evidence into absence, even after an earlier valid observation.
func TestCommandAnchorRejectsObservationDrift(t *testing.T) {
	for name, mutate := range map[string]func(*fakeCommandAnchor){
		"boot": func(o *fakeCommandAnchor) { o.files[bootIDPath] = []byte("other-boot") },
		"parent-reuse": func(o *fakeCommandAnchor) {
			o.files["/proc/42/stat"] = commandAnchorStatFixture(42, 0, 42, 42, 501, "S")
		},
		"namespace":       func(o *fakeCommandAnchor) { o.namespace = "pid:[988]" },
		"absent":          func(o *fakeCommandAnchor) { delete(o.files, "/proc/123/stat") },
		"terminal-change": func(o *fakeCommandAnchor) { o.wait.Status = 24 },
		"stopped":         func(o *fakeCommandAnchor) { o.wait.Code = 5 },
		"zero":            func(o *fakeCommandAnchor) { o.wait = CommandAnchorExit{} },
		"read-error":      func(o *fakeCommandAnchor) { o.waitErr = syscall.EACCES },
	} {
		t.Run(name, func(t *testing.T) {
			a, o := capturedCommandAnchor(t)
			observeCommandAnchorExit(t, a, o)
			mutate(o)
			if _, ready, err := a.ObserveExit(context.Background()); err == nil || ready {
				t.Fatal("drift accepted")
			}
			if a.Released() {
				t.Fatal("drift released owner")
			}
		})
	}
}

// TestCommandAnchorRechecksAfterRetirement blocks reap after callback-driven
// identity drift or cancellation, and permits retry only before destructive wait.
func TestCommandAnchorRechecksAfterRetirement(t *testing.T) {
	for _, cancelContext := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelContext), func(t *testing.T) {
			a, o := capturedCommandAnchor(t)
			observeCommandAnchorExit(t, a, o)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			err := a.ReapAfter(ctx, func(CommandAnchorIdentity, CommandAnchorExit) error {
				if cancelContext {
					cancel()
				} else {
					o.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 123, 901, "Z")
				}
				return nil
			})
			if err == nil || strings.Contains(strings.Join(o.calls, ","), "wait:8:true") {
				t.Fatal("reaped after callback invalidation", err)
			}
		})
	}
}

// TestCommandAnchorAmbiguousReapAndClose never repeats a consuming wait or a
// Linux close that may already have freed its descriptor number.
func TestCommandAnchorAmbiguousReapAndClose(t *testing.T) {
	for _, mode := range []string{"wait-error", "wrong-result", "empty-result", "close-error"} {
		t.Run(mode, func(t *testing.T) {
			a, o := capturedCommandAnchor(t)
			observeCommandAnchorExit(t, a, o)
			switch mode {
			case "wait-error":
				o.reapErr = syscall.ECHILD
			case "wrong-result":
				v := o.wait
				v.PID++
				o.reapValue = &v
			case "empty-result":
				o.reapValue = &CommandAnchorExit{}
			case "close-error":
				o.closeErr = syscall.EINTR
			}
			check := func(CommandAnchorIdentity, CommandAnchorExit) error { return nil }
			first := a.ReapAfter(context.Background(), check)
			if first == nil || a.Released() {
				t.Fatal("ambiguous release succeeded")
			}
			calls := append([]string(nil), o.calls...)
			if second := a.ReapAfter(context.Background(), check); second != first || !reflect.DeepEqual(calls, o.calls) {
				t.Fatal("ambiguous action retried")
			}
			closed := strings.Contains(strings.Join(o.calls, ","), "close:8")
			if closed != (mode == "close-error") {
				t.Fatal("close happened before exact reap")
			}
		})
	}
}

// TestCommandAnchorConcurrentRelease gives multiple callers one linearized final
// reap while preserving the exact original exit observation and identity copy.
func TestCommandAnchorConcurrentRelease(t *testing.T) {
	a, o := capturedCommandAnchor(t)
	observeCommandAnchorExit(t, a, o)
	var workers sync.WaitGroup
	for i := 0; i < 12; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := a.ReapAfter(context.Background(), func(CommandAnchorIdentity, CommandAnchorExit) error { return nil }); err != nil {
				t.Error(err)
			}
		}()
	}
	workers.Wait()
	if strings.Count(strings.Join(o.calls, ","), "wait:8:true") != 1 || strings.Count(strings.Join(o.calls, ","), "close:8") != 1 {
		t.Fatal("duplicate release", o.calls)
	}
}

// TestCommandAnchorStatAndSiginfoLayout guards amd64 waitid union offsets and
// parser behavior for malicious comm text, namespace-init parents and bad scalars.
func TestCommandAnchorStatAndSiginfoLayout(t *testing.T) {
	var info commandAnchorSiginfo
	if unsafe.Sizeof(info) != 128 || unsafe.Offsetof(info.PID) != 16 || unsafe.Offsetof(info.UID) != 20 || unsafe.Offsetof(info.Status) != 24 {
		t.Fatal("SIGCHLD layout changed")
	}
	value, err := parseCommandAnchorStat(commandAnchorStatFixture(123, 0, 123, 123, 900, "S"))
	if err != nil || value.start != 900 || value.parent != 0 {
		t.Fatal(value, err)
	}
	value, err = parseCommandAnchorStat(commandAnchorStatFixture(1, 0, 0, 0, 900, "S"))
	if err != nil || value.pid != 1 || value.parent != 0 || value.pgid != 0 || value.sid != 0 || value.start != 900 {
		t.Fatal("namespace-hidden parent group/session", value, err)
	}
	for _, data := range []string{"", "123 (x) S 42", string(commandAnchorStatFixture(123, 42, 123, 123, 0, "S")), string(commandAnchorStatFixture(0, 42, 123, 123, 900, "S")), string(commandAnchorStatFixture(123, -1, 123, 123, 900, "S")), string(commandAnchorStatFixture(123, 42, -1, 123, 900, "S")), string(commandAnchorStatFixture(123, 42, 123, -1, 900, "S")), string(commandAnchorStatFixture(123, 42, 123, 123, 900, "?"))} {
		if _, err := parseCommandAnchorStat([]byte(data)); err == nil {
			t.Fatal("malformed stat accepted", data)
		}
	}
}

// TestCommandAnchorExitBetweenStatAndExecutable proves one strong-identity
// reread can observe the original zombie without reaping or adopting a new PID.
func TestCommandAnchorExitBetweenStatAndExecutable(t *testing.T) {
	anchor, ops := capturedCommandAnchor(t)
	before := len(ops.calls)
	ops.beforeExecutable = func() {
		ops.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 123, 900, "Z")
		ops.wait = CommandAnchorExit{PID: 123, UID: 1002, Code: 2, Status: 9}
	}
	observed, terminal, err := anchor.ObserveExit(context.Background())
	if err != nil || !terminal || observed != ops.wait {
		t.Fatalf("exact racing zombie rejected: %+v %t %v", observed, terminal, err)
	}
	calls := strings.Join(ops.calls[before:], ",")
	if strings.Count(calls, "wait:8:false") != 1 || strings.Contains(calls, "wait:8:true") || strings.Contains(calls, "close:") {
		t.Fatal("observation consumed or repeated wait", calls)
	}
	if strings.Count(calls, "read:/proc/self/fdinfo/8") != 3 {
		t.Fatal("missing before/after original pidfd checks", calls)
	}
	if err := anchor.ReapAfter(context.Background(), func(CommandAnchorIdentity, CommandAnchorExit) error { return nil }); err != nil || !anchor.Released() {
		t.Fatal("exact final reap failed", err)
	}
}

// TestCommandAnchorMissingExecutableNeverGuessesExit covers live/missing/reused
// stat, changed parent/boot/namespace/pidfd and non-ENOENT errors before any wait.
func TestCommandAnchorMissingExecutableNeverGuessesExit(t *testing.T) {
	for _, scenario := range []string{"still-live", "missing-stat", "changed-start", "changed-parent", "changed-pidfd", "reaped-pidfd", "changed-boot", "changed-namespace", "read-EIO", "read-EPERM", "joined-ENOENT", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			anchor, ops := capturedCommandAnchor(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			before := len(ops.calls)
			ops.executableErr = syscall.ENOENT
			ops.beforeExecutable = func() {
				ops.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 123, 900, "Z")
				switch scenario {
				case "still-live":
					ops.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 123, 900, "S")
				case "missing-stat":
					delete(ops.files, "/proc/123/stat")
				case "changed-start":
					ops.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 123, 901, "Z")
				case "changed-parent":
					ops.files["/proc/42/stat"] = commandAnchorStatFixture(42, 0, 42, 42, 501, "S")
				case "changed-pidfd":
					ops.files["/proc/self/fdinfo/8"] = []byte("Pid:\t456\n")
				case "reaped-pidfd":
					ops.files["/proc/self/fdinfo/8"] = []byte("Pid:\t-1\n")
				case "changed-boot":
					ops.files[bootIDPath] = []byte("boot-other\n")
				case "changed-namespace":
					ops.namespace = "pid:[988]"
				case "read-EIO":
					ops.executableErr = syscall.EIO
				case "read-EPERM":
					ops.executableErr = syscall.EPERM
				case "joined-ENOENT":
					ops.executableErr = errors.Join(syscall.ENOENT, syscall.EIO)
				case "cancelled":
					cancel()
				}
			}
			if _, terminal, err := anchor.ObserveExit(ctx); err == nil || terminal {
				t.Fatalf("unproven exit accepted: %t %v", terminal, err)
			}
			calls := strings.Join(ops.calls[before:], ",")
			if strings.Contains(calls, "wait:") || strings.Contains(calls, "close:") {
				t.Fatal("unverified target consumed", calls)
			}
		})
	}
}

// TestCommandAnchorRacingZombieStillRequiresWaitIdentity does not let the
// fallback stat replace the original PID in the actual P_PIDFD terminal observation.
func TestCommandAnchorRacingZombieStillRequiresWaitIdentity(t *testing.T) {
	anchor, ops := capturedCommandAnchor(t)
	ops.beforeExecutable = func() {
		ops.files["/proc/123/stat"] = commandAnchorStatFixture(123, 42, 123, 123, 900, "Z")
		ops.wait = CommandAnchorExit{PID: 456, UID: 1002, Code: 2, Status: 9}
	}
	if _, terminal, err := anchor.ObserveExit(context.Background()); err == nil || terminal {
		t.Fatal("foreign wait accepted")
	}
	if anchor.exit != nil || anchor.reapAttempted {
		t.Fatal("invalid wait changed terminal ownership")
	}
}
