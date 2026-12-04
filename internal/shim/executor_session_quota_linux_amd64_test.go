//go:build linux && amd64

package shim

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// executorQuotaFake retains file bytes and each effect without touching a
// filesystem, quota project, mount or native security mechanism.
type executorQuotaFake struct {
	fail          string
	calls         []string
	data          []byte
	stats         int
	short         bool
	corrupt       bool
	mode          uint32
	foreignGroup  bool
	replacedAfter bool
}

// effect deterministically injects the requested concrete filesystem failure.
func (fake *executorQuotaFake) effect(name string) error {
	fake.calls = append(fake.calls, name)
	if fake.fail == name {
		return errors.New("injected " + name)
	}
	return nil
}

// open models exclusive creation and returns no ownership on failure.
func (fake *executorQuotaFake) open() (int, error) { return 9, fake.effect("open") }

// stat preserves the original identity across write, with exact current size.
func (fake *executorQuotaFake) stat(int) (unix.Stat_t, error) {
	fake.stats++
	name := "stat-before"
	if fake.stats > 1 {
		name = "stat-after"
	}
	mode := uint32(unix.S_IFREG | 0600)
	if fake.mode != 0 {
		mode = fake.mode
	}
	st := unix.Stat_t{Dev: 1, Ino: 2, Mode: mode, Uid: 65532, Gid: 65532, Nlink: 1, Size: int64(len(fake.data))}
	if fake.foreignGroup {
		st.Gid++
	}
	if fake.replacedAfter && fake.stats > 1 {
		st.Ino++
	}
	return st, fake.effect(name)
}

// write retains actual bounded bytes and can simulate a partial successful write.
func (fake *executorQuotaFake) write(_ int, data []byte) (int, error) {
	err := fake.effect("write")
	fake.data = append([]byte(nil), data...)
	if fake.short {
		return len(data) - 1, err
	}
	return len(data), err
}

// sync models the synchronization gate before the readback operation.
func (fake *executorQuotaFake) sync(int) error { return fake.effect("sync") }

// read reports the retained original data or a deliberate corrupt byte.
func (fake *executorQuotaFake) read(_ int, data []byte) (int, error) {
	n := copy(data, fake.data)
	if fake.corrupt && n > 0 {
		data[0] ^= 1
	}
	return n, fake.effect("read")
}

// close records the single consuming close, including an ambiguous failure.
func (fake *executorQuotaFake) close(int) error { return fake.effect("close") }

// uid supplies the fixed synthetic reduced C identity.
func (fake *executorQuotaFake) uid() uint32 { return 65532 }

// gid independently fixes the synthetic reduced group for file ownership.
func (fake *executorQuotaFake) gid() uint32 { return 65532 }

// TestExecutorSessionQuotaWriteReadClose requires all real-shaped effects and
// rejects every failure without retrying Close or publishing successful output.
func TestExecutorSessionQuotaWriteReadClose(t *testing.T) {
	for _, step := range []string{"", "open", "stat-before", "write", "sync", "read", "stat-after", "close"} {
		t.Run(step, func(t *testing.T) {
			fake := &executorQuotaFake{fail: step}
			err := writeExecutorSessionQuota(fake)
			if (err == nil) != (step == "") {
				t.Fatalf("unexpected result: %v", err)
			}
			closes := 0
			for _, call := range fake.calls {
				if call == "close" {
					closes++
				}
			}
			wantClose := 1
			if step == "open" {
				wantClose = 0
			}
			if closes != wantClose {
				t.Fatalf("close count %d: %v", closes, fake.calls)
			}
			if step == "" && (!bytes.Equal(fake.data, bytes.Repeat([]byte{0x5a}, 4096)) || len(fake.calls) != 7) {
				t.Fatalf("write sequence differs: %v", fake.calls)
			}
		})
	}
	for name, fake := range map[string]*executorQuotaFake{"partial": {short: true}, "corrupt": {corrupt: true}, "foreign-type": {mode: unix.S_IFIFO | 0600}, "permissions": {mode: unix.S_IFREG | 0666}, "setid": {mode: unix.S_IFREG | 04600}, "foreign group": {foreignGroup: true}, "replaced after write": {replacedAfter: true}} {
		t.Run(name, func(t *testing.T) {
			if err := writeExecutorSessionQuota(fake); err == nil {
				t.Fatal("invalid file operation succeeded")
			}
			if fake.calls[len(fake.calls)-1] != "close" {
				t.Fatal("original close lost")
			}
		})
	}
}
