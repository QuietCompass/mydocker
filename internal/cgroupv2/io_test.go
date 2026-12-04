package cgroupv2

import (
	"context"
	"errors"
	"io/fs"
	"math"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
)

type ioTestFS struct {
	*fakeFileSystem
	mutations int
	cancelAt  int
	cancel    context.CancelFunc
	readHook  func(string)
	ioWrites  int
	failIOAt  int
}

// changed cancels at a deterministic successful mutation boundary, allowing
// tests to prove no later controller write occurs after cancellation.
func (f *ioTestFS) changed() {
	f.mutations++
	if f.cancel != nil && f.mutations == f.cancelAt {
		f.cancel()
	}
}

// Mkdir supplies the I/O pseudo-files present on a delegated fake cgroup leaf.
func (f *ioTestFS) Mkdir(path string, mode fs.FileMode) error {
	if err := f.fakeFileSystem.Mkdir(path, mode); err != nil {
		return err
	}
	f.setFile(filepath.Join(path, "cgroup.controllers"), "cpu memory pids io\n")
	f.setFile(filepath.Join(path, "io.max"), "")
	f.setFile(filepath.Join(path, "io.stat"), "")
	f.changed()
	return nil
}

// ReadFile can cancel immediately after a successful observation to exercise
// the gap between preflight/delegation reads and the next mutation.
func (f *ioTestFS) ReadFile(path string) ([]byte, error) {
	raw, err := f.fakeFileSystem.ReadFile(path)
	if f.readHook != nil {
		f.readHook(path)
	}
	return raw, err
}

// WriteFile models io.max as per-device commands, not replacement of the file;
// tests thus exercise full-device readback rather than just the last write.
func (f *ioTestFS) WriteFile(path string, data []byte) error {
	if filepath.Base(path) != "io.max" {
		if err := f.fakeFileSystem.WriteFile(path, data); err != nil {
			return err
		}
		f.changed()
		return nil
	}
	f.ioWrites++
	if f.ioWrites == f.failIOAt {
		return errors.New("injected I/O write failure")
	}
	before, err := parseIOMax(f.files[path])
	if err != nil {
		return err
	}
	incoming, err := parseIOMax(data)
	if err != nil || len(incoming) != 1 {
		return errors.New("test received invalid I/O command")
	}
	next := []IODeviceLimit{incoming[0]}
	for _, row := range before {
		if row.Device != incoming[0].Device {
			next = append(next, row)
		}
	}
	if err := f.fakeFileSystem.WriteFile(path, data); err != nil {
		return err
	}
	var raw strings.Builder
	for _, row := range next {
		raw.WriteString(formatIOMax(row))
	}
	f.setFile(path, raw.String())
	f.changed()
	return nil
}

// newIOManager prepares one legacy Sandbox through the normal manager while
// leaving I/O delegation disabled until the explicit primitive is called.
func newIOManager(t *testing.T) (*Manager, *ioTestFS, domain.ResolvedResourceLimits, []IODeviceLimit) {
	t.Helper()
	f := &ioTestFS{fakeFileSystem: newFakeFileSystem("/delegated/mydocker")}
	f.setFile("/delegated/mydocker/cgroup.controllers", "cpu memory pids io\n")
	m, err := NewManager(Config{Root: "/delegated/mydocker"}, f, fakeHostProbe{supported: true, pageSize: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateSandbox(context.Background(), "io-sandbox"); err != nil {
		t.Fatal(err)
	}
	f.writes = nil
	f.mutations = 0
	max := ScalarLimit{Unlimited: true}
	policy := IOLimits{ReadBytesPerSecond: ScalarLimit{Value: 1048576}, WriteBytesPerSecond: max, ReadIOPS: max, WriteIOPS: ScalarLimit{Value: 100}}
	return m, f, resolveTestLimits(t, domain.Resources{}), []IODeviceLimit{{Device: IODevice{8, 16}, Limits: policy}, {Device: IODevice{8, 0}, Limits: policy}}
}

// TestIOCreateReplayAndForeignRows verifies all four axes on two devices,
// immutable read-only transport replay, and rejection of foreign or changed rows.
func TestIOCreateReplayAndForeignRows(t *testing.T) {
	m, f, limits, plan := newIOManager(t)
	ctx := context.Background()
	group, _, actual, err := m.CreateAttemptWithIO(ctx, "io-sandbox", "io-attempt", limits, plan)
	if err != nil || len(actual) != 2 || actual[0].Device.Minor != 0 || plan[0].Device.Minor != 16 {
		t.Fatalf("create = %+v %v", actual, err)
	}
	if got := f.writesTo("io.max"); len(got) != 2 || got[0].Data != formatIOMax(actual[0]) || got[1].Data != formatIOMax(actual[1]) {
		t.Fatalf("wrong device writes: %+v", got)
	}
	writes := len(f.writes)
	// Replaying a running original is allowed only because this is read-only.
	f.setFile(filepath.Join(group.Path, "cgroup.procs"), "101\n")
	_, _, replay, err := m.CreateAttemptWithIO(ctx, "io-sandbox", "io-attempt", limits, plan)
	if err != nil || !reflect.DeepEqual(replay, actual) || len(f.writes) != writes {
		t.Fatalf("replay changed policy: %+v %v", replay, err)
	}
	original := string(f.files[filepath.Join(group.Path, "io.max")])
	for _, raw := range []string{
		original + "8:32 rbps=1 wbps=max riops=max wiops=max\n",
		strings.ReplaceAll(original, "rbps=1048576", "rbps=2"),
		original + original,
		"",
	} {
		f.setFile(filepath.Join(group.Path, "io.max"), raw)
		if _, _, _, err := m.CreateAttemptWithIO(ctx, "io-sandbox", "io-attempt", limits, plan); err == nil || len(f.writes) != writes || len(f.removes) != 0 {
			t.Fatalf("mismatched replay mutated leaf: %v", err)
		}
	}
}

// TestIOCancellationStopsEveryMutation cancels after each parent/leaf mutation
// and after pre-write membership observations; only exact leaf rollback may follow.
func TestIOCancellationStopsEveryMutation(t *testing.T) {
	for cancelAt := 0; cancelAt <= 8; cancelAt++ {
		t.Run(string(rune('0'+cancelAt)), func(t *testing.T) {
			m, f, limits, plan := newIOManager(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.cancel, f.cancelAt = cancel, cancelAt
			if cancelAt == 0 {
				cancel()
			}
			_, _, _, err := m.CreateAttemptWithIO(ctx, "io-sandbox", "io-attempt", limits, plan)
			if !errors.Is(err, context.Canceled) || f.mutations != cancelAt {
				t.Fatalf("cancel=%d mutations=%d err=%v", cancelAt, f.mutations, err)
			}
			path, _ := m.AttemptPath("io-sandbox", "io-attempt")
			if f.exists(path) {
				t.Fatal("new canceled leaf remains")
			}
		})
	}
	for _, parent := range []string{"root", "sandbox"} {
		t.Run("read-"+parent, func(t *testing.T) {
			m, f, limits, plan := newIOManager(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			path := m.Root()
			want := 0
			if parent == "sandbox" {
				path, _ = m.SandboxPath("io-sandbox")
				want = 1
			}
			f.readHook = func(p string) {
				if p == filepath.Join(path, "cgroup.procs") {
					cancel()
				}
			}
			_, _, _, err := m.CreateAttemptWithIO(ctx, "io-sandbox", "io-attempt", limits, plan)
			if !errors.Is(err, context.Canceled) || f.mutations != want {
				t.Fatalf("read cancellation mutated parent: %d %v", f.mutations, err)
			}
		})
	}
}

// TestIOFailuresPreserveOwnership verifies unsupported/invalid policy has no
// side effects and a partial device write rolls back only the new empty leaf.
func TestIOFailuresPreserveOwnership(t *testing.T) {
	t.Run("unsupported", func(t *testing.T) {
		m, f, limits, plan := newIOManager(t)
		f.setFile(filepath.Join(m.Root(), "cgroup.controllers"), "cpu memory pids\n")
		if _, _, _, err := m.CreateAttemptWithIO(context.Background(), "io-sandbox", "io-attempt", limits, plan); !errors.Is(err, ErrUnsupported) || len(f.writes) != 0 {
			t.Fatalf("unsupported = %v writes=%v", err, f.writes)
		}
	})
	t.Run("partial", func(t *testing.T) {
		m, f, limits, plan := newIOManager(t)
		f.failIOAt = 2
		path, _ := m.AttemptPath("io-sandbox", "io-attempt")
		if _, _, _, err := m.CreateAttemptWithIO(context.Background(), "io-sandbox", "io-attempt", limits, plan); err == nil || f.exists(path) || !reflect.DeepEqual(f.removes, []string{path}) {
			t.Fatalf("partial failure cleanup = %v removes=%v", err, f.removes)
		}
	})
	t.Run("cleanup-failure", func(t *testing.T) {
		m, f, limits, plan := newIOManager(t)
		f.failIOAt = 1
		path, _ := m.AttemptPath("io-sandbox", "io-attempt")
		f.setFailure("remove", path, errors.New("cleanup unavailable"))
		_, _, _, err := m.CreateAttemptWithIO(context.Background(), "io-sandbox", "io-attempt", limits, plan)
		if err == nil || !strings.Contains(err.Error(), "cleanup unavailable") || !strings.Contains(err.Error(), "I/O write failure") || !f.exists(path) {
			t.Fatalf("lost cleanup failure or owner: %v", err)
		}
	})
	for _, mutate := range []func([]IODeviceLimit) []IODeviceLimit{
		func(p []IODeviceLimit) []IODeviceLimit { return nil },
		func(p []IODeviceLimit) []IODeviceLimit { p[1] = p[0]; return p },
		func(p []IODeviceLimit) []IODeviceLimit { p[0].Device.Major = 0; return p },
		func(p []IODeviceLimit) []IODeviceLimit {
			p[0].Limits.ReadIOPS = ScalarLimit{Value: math.MaxUint32}
			return p
		},
		func(p []IODeviceLimit) []IODeviceLimit {
			p[0].Limits.ReadBytesPerSecond.Value = math.MaxUint64
			return p
		},
		func(p []IODeviceLimit) []IODeviceLimit { p[0].Limits.ReadBytesPerSecond = ScalarLimit{}; return p },
	} {
		m, f, limits, plan := newIOManager(t)
		if _, _, _, err := m.CreateAttemptWithIO(context.Background(), "io-sandbox", "io-attempt", limits, mutate(plan)); err == nil || f.mutations != 0 {
			t.Fatalf("invalid plan = %v, mutations %d", err, f.mutations)
		}
	}
}

// TestIOReadbackGrammar rejects partial, duplicate, overflowing or noncanonical
// kernel evidence while accepting reordered device/axis rows and optional stats.
func TestIOReadbackGrammar(t *testing.T) {
	valid := "8:0 wiops=7 rbps=1048576 wbps=max riops=max\n"
	for _, raw := range []string{
		"8:0 rbps=1", valid + valid, strings.ReplaceAll(valid, "wbps", "rbps"),
		strings.ReplaceAll(valid, "wiops=7", "wiops=4294967295"),
		strings.ReplaceAll(valid, "8:0", "08:0"), strings.ReplaceAll(valid, "8:0", "0:0"),
		strings.ReplaceAll(valid, "rbps=1048576", "rbps=18446744073709551615"),
		strings.ReplaceAll(valid, "wiops=7", "wiops=0"), strings.ReplaceAll(valid, "wbps", "unknown"),
	} {
		if _, err := parseIOMax([]byte(raw)); !errors.Is(err, ErrUnknownState) {
			t.Fatalf("accepted malformed io.max %q: %v", raw, err)
		}
	}
	rows, err := parseIOMax([]byte(valid))
	if err != nil || len(rows) != 1 || rows[0].Limits.WriteIOPS.Value != 7 || !rows[0].Limits.WriteBytesPerSecond.Unlimited {
		t.Fatalf("valid readback = %+v %v", rows, err)
	}
	stats := "8:16 wios=4 rios=3 wbytes=2 rbytes=1\n8:0 rbytes=0 wbytes=0 rios=0 wios=0 dbytes=0 dios=0\n"
	s, err := parseIOStats([]byte(stats))
	if err != nil || len(s) != 2 || s[0].DiscardBytes == nil || *s[0].DiscardBytes != 0 || s[1].DiscardBytes != nil || s[1].ReadBytes != 1 {
		t.Fatalf("stats = %+v %v", s, err)
	}
	for _, raw := range []string{stats + stats, "8:0 rbytes=1 wbytes=2 rios=3 rios=4\n", "8:0 rbytes=1 wbytes=2 rios=3 wios=-1\n", stats + "8:1 unknown=1\n"} {
		if _, err := parseIOStats([]byte(raw)); !errors.Is(err, ErrUnknownState) {
			t.Fatalf("accepted malformed stats %q: %v", raw, err)
		}
	}
	m, f, limits, plan := newIOManager(t)
	group, _, _, err := m.CreateAttemptWithIO(context.Background(), "io-sandbox", "io-attempt", limits, plan)
	if err != nil {
		t.Fatal(err)
	}
	f.setFile(filepath.Join(group.Path, "io.stat"), stats)
	writes := len(f.writes)
	if got, err := m.ReadIOStats(context.Background(), "io-sandbox", "io-attempt"); err != nil || !reflect.DeepEqual(got, s) || len(f.writes) != writes {
		t.Fatalf("read stats = %+v %v", got, err)
	}
	if _, err := m.ReadIOLimits(context.Background(), "io-sandbox", "io-attempt"); err != nil || len(f.writes) != writes {
		t.Fatalf("read limits = %v", err)
	}
}
