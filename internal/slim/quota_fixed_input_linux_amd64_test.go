//go:build mydocker_rootful && linux && amd64

package slim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
	"mydocker/internal/shim"
)

// fakeQuotaFixedInput models only descriptor observations and deterministic
// read/Close faults; it never creates processes, namespaces or kernel policies.
type fakeQuotaFixedInput struct {
	raw                                                         []byte
	before, after                                               unix.Stat_t
	sealValue                                                   int
	statError, afterStatError, sealError, readError, closeError error
	short                                                       bool
	stats, reads, closes                                        int
}

// newFakeQuotaFixedInput supplies one exact root-owned sealed descriptor model.
func newFakeQuotaFixedInput() *fakeQuotaFixedInput {
	raw := []byte("bounded original bytes")
	st := unix.Stat_t{Dev: 1, Ino: 2, Mode: unix.S_IFREG | 0600, Uid: 0, Gid: 0, Size: int64(len(raw))}
	return &fakeQuotaFixedInput{raw: raw, before: st, after: st, sealValue: quotaFixedInputSeals}
}

// stat exposes a deterministic first/second observation, including response loss.
func (input *fakeQuotaFixedInput) stat() (unix.Stat_t, error) {
	input.stats++
	if input.stats == 1 {
		return input.before, input.statError
	}
	return input.after, input.afterStatError
}

// seals returns the modeled kernel result without authorizing missing seal bits.
func (input *fakeQuotaFixedInput) seals() (int, error) { return input.sealValue, input.sealError }

// ReadAt injects partial and failed reads without changing an implicit cursor.
func (input *fakeQuotaFixedInput) ReadAt(buffer []byte, offset int64) (int, error) {
	input.reads++
	if input.readError != nil {
		return 0, input.readError
	}
	raw := input.raw
	if input.short {
		raw = raw[:len(raw)-1]
	}
	return bytes.NewReader(raw).ReadAt(buffer, offset)
}

// close counts every consumption attempt even when the kernel outcome is unknown.
func (input *fakeQuotaFixedInput) close() error { input.closes++; return input.closeError }

// TestQuotaFixedInputOriginalFaults rejects unsafe metadata, incomplete seals,
// short reads and Close ambiguity; errors never expose bytes to the E decoder.
func TestQuotaFixedInputOriginalFaults(t *testing.T) {
	cases := map[string]func(*fakeQuotaFixedInput){
		"success":           func(*fakeQuotaFixedInput) {},
		"fifo":              func(f *fakeQuotaFixedInput) { f.before.Mode = unix.S_IFIFO | 0600 },
		"mode":              func(f *fakeQuotaFixedInput) { f.before.Mode = unix.S_IFREG | 0644 },
		"nonroot-owner":     func(f *fakeQuotaFixedInput) { f.before.Uid = 1002 },
		"linked":            func(f *fakeQuotaFixedInput) { f.before.Nlink = 1 },
		"empty":             func(f *fakeQuotaFixedInput) { f.before.Size = 0 },
		"oversized":         func(f *fakeQuotaFixedInput) { f.before.Size = quotaFixedInputLimit + 1 },
		"stat-error":        func(f *fakeQuotaFixedInput) { f.statError = errors.New("stat unknown") },
		"second-stat-error": func(f *fakeQuotaFixedInput) { f.afterStatError = errors.New("second stat unknown") },
		"seal-error":        func(f *fakeQuotaFixedInput) { f.sealError = errors.New("seals unknown") },
		"extra-seal":        func(f *fakeQuotaFixedInput) { f.sealValue |= unix.F_SEAL_FUTURE_WRITE },
		"short-read":        func(f *fakeQuotaFixedInput) { f.short = true },
		"read-error":        func(f *fakeQuotaFixedInput) { f.readError = errors.New("read unknown") },
		"close-unknown":     func(f *fakeQuotaFixedInput) { f.closeError = errors.New("close unknown") },
		"inode-changed":     func(f *fakeQuotaFixedInput) { f.after.Ino++ },
		"device-changed":    func(f *fakeQuotaFixedInput) { f.after.Dev++ },
		"uid-changed":       func(f *fakeQuotaFixedInput) { f.after.Uid++ },
		"gid-changed":       func(f *fakeQuotaFixedInput) { f.after.Gid++ },
		"mode-changed":      func(f *fakeQuotaFixedInput) { f.after.Mode |= 0040 },
		"size-changed":      func(f *fakeQuotaFixedInput) { f.after.Size++ },
		"links-changed":     func(f *fakeQuotaFixedInput) { f.after.Nlink++ },
	}
	for _, bit := range []int{unix.F_SEAL_SEAL, unix.F_SEAL_SHRINK, unix.F_SEAL_GROW, unix.F_SEAL_WRITE, unix.F_SEAL_EXEC} {
		bit := bit
		cases[fmt.Sprintf("missing-seal-%d", bit)] = func(f *fakeQuotaFixedInput) { f.sealValue &^= bit }
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			input := newFakeQuotaFixedInput()
			mutate(input)
			raw, err := readQuotaFixedSealedInput(input, 0)
			if (err == nil) != (name == "success") || input.closes != 1 {
				t.Fatalf("read=%q error=%v closes=%d", raw, err, input.closes)
			}
			if err != nil && raw != nil {
				t.Fatal("unknown input returned authoritative bytes")
			}
			if name == "success" && !bytes.Equal(raw, input.raw) {
				t.Fatal("original bytes differ")
			}
			if (strings.HasPrefix(name, "missing-seal") || name == "nonroot-owner" || name == "fifo" || name == "mode" || name == "linked" || name == "empty" || name == "oversized" || name == "seal-error" || name == "extra-seal" || name == "stat-error") && input.reads != 0 {
				t.Fatal("unsafe original read before admission")
			}
		})
	}
}

// TestQuotaFixedInputOffsetReadKeepsMemfdCursor exercises a real sealed memfd
// and duplicated shared OFD at the writer's EOF and arbitrary positions. Only
// the offset-read primitive is under test; this does not impersonate root or the
// newer F_SEAL_EXEC contract on an older AutoDL kernel.
func TestQuotaFixedInputOffsetReadKeepsMemfdCursor(t *testing.T) {
	fd, err := unix.MemfdCreate("quota-offset-ordinary", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatalf("ordinary memfd unavailable: %v", err)
	}
	file := os.NewFile(uintptr(fd), "quota-offset-ordinary")
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	raw := []byte("actual producer bytes, not a seekable-memory mock")
	if n, err := file.Write(raw); err != nil || n != len(raw) {
		t.Fatalf("write %d: %v", n, err)
	}
	immutable := unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, immutable); err != nil {
		t.Fatal(err)
	}
	actual, err := unix.FcntlInt(file.Fd(), unix.F_GET_SEALS, 0)
	if err != nil || actual != immutable {
		t.Fatalf("seals %d: %v", actual, err)
	}
	duplicate, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		t.Fatal(err)
	}
	reader := os.NewFile(uintptr(duplicate), "quota-offset-duplicate")
	defer func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	}()
	positions := []int64{int64(len(raw)), 0, 1, int64(len(raw) / 2), int64(len(raw) + 7)}
	for index, want := range positions {
		if index != 0 {
			if _, err := file.Seek(want, io.SeekStart); err != nil {
				t.Fatal(err)
			}
		}
		before, err := reader.Seek(0, io.SeekCurrent)
		if err != nil || before != want {
			t.Fatalf("shared offset %d != %d: %v", before, want, err)
		}
		got, err := readQuotaFixedInputBytes(reader, int64(len(raw)))
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("offset %d got %q: %v", want, got, err)
		}
		after, err := file.Seek(0, io.SeekCurrent)
		if err != nil || after != before {
			t.Fatalf("shared cursor mutated %d -> %d: %v", before, after, err)
		}
	}
}

// quotaFixedInputFixture reuses actual resource and profile validation with
// synthetic compiler/namespace evidence; it does not grant native authority.
func quotaFixedInputFixture(t *testing.T) shim.NativeAnchorInput {
	t.Helper()
	resource := fixedQuotaRuntimeResource(t, newQuotaPinFixture(t))
	filters, err := security.ResolveExecutorFilters(security.ExecutorECV2)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := security.ResolveExecutorAppArmor(resource.Config.WrapperEvidence, resource.Config.EffectiveSecurity.UID, resource.Config.EffectiveSecurity.GID)
	if err != nil {
		t.Fatal(err)
	}
	compiled := []byte("ordinary synthetic compiler bytes")
	sum := sha256.Sum256(compiled)
	input := shim.NativeAnchorInput{SchemaVersion: 1, VMUUID: "12345678-1234-1234-1234-123456789abc", Case: "release", Resource: resource, Profile: shim.AnchorExecutionProfile{Filters: filters, AppArmor: policy}, Original: shim.AnchorAppArmorOriginal{SourceSHA256: policy.SourceSHA256, PolicyFeatureSHA256: policy.PolicyFeatureSHA256, CompiledSHA256: hex.EncodeToString(sum[:]), Compiled: compiled, KernelFeatures: []byte("ordinary synthetic kernel features")}, InitialNamespaces: map[string]uint64{}}
	for i, key := range []string{"pid", "mnt", "uts", "ipc", "net", "user", "cgroup", "time"} {
		input.InitialNamespaces[key] = uint64(i + 10)
	}
	if err := input.Validate(); err != nil {
		t.Fatal(err)
	}
	return input
}

// TestQuotaFixedInputNativeProducer composes the actual tagged producer and
// consumer when the kernel supports non-executable memfd seals. It verifies the
// test user's real ownership only; production's root-only entry is unchanged.
func TestQuotaFixedInputNativeProducer(t *testing.T) {
	input := quotaFixedInputFixture(t)
	for _, position := range []int64{-1, 0, 7} {
		t.Run(fmt.Sprint(position), func(t *testing.T) {
			file, digest, err := shim.CreateNativeAnchorInputFile(input)
			if err != nil {
				if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
					t.Skipf("actual non-executable producer unsupported on this ordinary kernel: %v", err)
				}
				t.Fatal(err)
			}
			if position >= 0 {
				if _, err := file.Seek(position, io.SeekStart); err != nil {
					t.Fatal(errors.Join(err, file.Close()))
				}
			}
			duplicate, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 3)
			if err != nil {
				t.Fatal(errors.Join(err, file.Close()))
			}
			original := os.NewFile(uintptr(duplicate), "quota-producer-cursor-witness")
			defer func() {
				if err := original.Close(); err != nil {
					t.Error(err)
				}
			}()
			before, err := original.Seek(0, io.SeekCurrent)
			if err != nil {
				t.Fatal(errors.Join(err, file.Close()))
			}
			raw, err := readQuotaFixedSealedInput(systemQuotaFixedInput{file}, uint32(os.Geteuid()))
			if err != nil {
				t.Fatal(err)
			}
			after, err := original.Seek(0, io.SeekCurrent)
			if err != nil || after != before {
				t.Fatalf("producer cursor %d -> %d: %v", before, after, err)
			}
			decoded, err := decodeQuotaFixedInput(raw, digest)
			if err != nil || !reflect.DeepEqual(decoded, input) {
				t.Fatalf("producer/consumer mismatch: %v", err)
			}
		})
	}
}

// TestQuotaFixedInputDecodeNeverRelaxesDigestOrVersion keeps byte identity,
// canonical encoding and the release-only case separate from valid sealing.
func TestQuotaFixedInputDecodeNeverRelaxesDigestOrVersion(t *testing.T) {
	input := quotaFixedInputFixture(t)
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if _, err := decodeQuotaFixedInput(raw, digest); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"digest", "changed-byte", "noncanonical", "version", "case"} {
		t.Run(name, func(t *testing.T) {
			changed := append([]byte(nil), raw...)
			want := digest
			switch name {
			case "digest":
				want = strings.Repeat("a", 64)
			case "changed-byte":
				changed[0] = '['
			case "noncanonical":
				changed = append(changed, '\n')
			case "version":
				v := input
				v.SchemaVersion++
				changed, _ = json.Marshal(v)
			case "case":
				v := input
				v.Case = "abort"
				changed, _ = json.Marshal(v)
			}
			if name != "digest" && name != "changed-byte" {
				sum := sha256.Sum256(changed)
				want = hex.EncodeToString(sum[:])
			}
			if _, err := decodeQuotaFixedInput(changed, want); err == nil {
				t.Fatal("changed original accepted")
			}
		})
	}
}
