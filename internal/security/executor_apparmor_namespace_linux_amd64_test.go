//go:build linux && amd64

package security

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestExecutorAANamespaceQualifiedLabels separates root-view labels from
// onexec intent while retaining every byte of the original scoped policy.
func TestExecutorAANamespaceQualifiedLabels(t *testing.T) {
	policy := executorAppArmorFixture(t)
	original := ExecutorAppArmorNamespaceOriginal{Version: 1, Namespace: "mydocker-" + strings.Repeat("2", 64), Policy: policy}
	for _, role := range []string{"executor", "command"} {
		label, err := original.QualifiedLabel(role)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ReadExecutorAppArmorNamespaceLabel(strings.NewReader(label), original, role); err != nil || got != label {
			t.Fatalf("qualified label: %q %v", got, err)
		}
		for _, bad := range []string{strings.TrimPrefix(label, ":"+original.Namespace+":"), strings.Replace(label, "enforce", "complain", 1), strings.Replace(label, original.Namespace, "mydocker-"+strings.Repeat("3", 64), 1), strings.TrimSuffix(label, "\n"), label + "\n"} {
			if _, err := ReadExecutorAppArmorNamespaceLabel(strings.NewReader(bad), original, role); err == nil {
				t.Fatalf("accepted unbound label %q", bad)
			}
		}
	}
	transition, err := original.ExecutorOnExecName()
	if err != nil || transition != ":"+original.Namespace+"://"+policy.ExecutorProfile {
		t.Fatalf("transition intent=%q %v", transition, err)
	}
	if original.Policy.Source != policy.Source {
		t.Fatal("qualified view rewrote policy source")
	}
	for _, name := range []string{"", strings.Repeat("2", 64), "mydocker-" + strings.Repeat("A", 64), original.Namespace + "/child", original.Namespace + "\n"} {
		changed := original
		changed.Namespace = name
		if _, err := changed.QualifiedLabel("executor"); err == nil {
			t.Fatalf("accepted namespace %q", name)
		}
	}
	if _, err := original.QualifiedLabel("parent"); err == nil {
		t.Fatal("unknown role accepted")
	}
}

// TestExecutorAANamespaceInheritedProofRejectsBeforeFDUse ensures a serialized
// digest/label alone cannot authorize reads or adopt missing original FDs.
func TestExecutorAANamespaceInheritedProofRejectsBeforeFDUse(t *testing.T) {
	policy := executorAppArmorFixture(t)
	original := ExecutorAppArmorNamespaceOriginal{Version: 1, Namespace: "mydocker-" + strings.Repeat("2", 64), Policy: policy, KernelFeaturesSHA256: strings.Repeat("3", 64), CompiledSHA256: executorAppArmorHash([]byte("compiled"))}
	if err := VerifyExecutorAppArmorNamespace(nil, nil, original, []byte("compiled")); err == nil {
		t.Fatal("missing originals accepted")
	}
	if owner, err := NewExecutorAppArmorNamespaceOwner(nil, original.Namespace); err == nil || owner != nil {
		t.Fatal("nil root original accepted")
	}
	for _, raw := range [][]byte{nil, []byte("foreign"), bytes.Repeat([]byte{0}, maximumAppArmorInputBytes+1)} {
		if VerifyExecutorAppArmorNamespace(nil, nil, original, raw) == nil {
			t.Fatal("unbound blob accepted")
		}
	}
}

// TestExecutorAACompiledHeaderAndBoundedOutput rejects overflow, complain ABI,
// malformed metadata and oversized parser output without running the parser.
func TestExecutorAACompiledHeaderAndBoundedOutput(t *testing.T) {
	raw := []byte{4, 8, 0, 'v', 'e', 'r', 's', 'i', 'o', 'n', 0, 2, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(raw[12:], 9)
	if abi, err := executorAACompiledABI(raw); err != nil || abi != "v9\n" {
		t.Fatalf("header=%q %v", abi, err)
	}
	for _, value := range []uint32{4, 10, 9 | 0x800} {
		bad := append([]byte(nil), raw...)
		binary.LittleEndian.PutUint32(bad[12:], value)
		if _, err := executorAACompiledABI(bad); err == nil {
			t.Fatalf("ABI %d accepted", value)
		}
	}
	if _, err := executorAACompiledABI(raw[:15]); err == nil {
		t.Fatal("truncated ABI accepted")
	}
	out := executorAABoundedOutput{limit: 4}
	if n, err := out.Write([]byte("123")); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	if n, err := out.Write([]byte("45")); n != 0 || err == nil || string(out.raw) != "123" {
		t.Fatalf("overflow changed retained output: %d %v %q", n, err, out.raw)
	}
	for _, raw := range []string{"", strings.Repeat("A", 64) + "\n", strings.Repeat("a", 64), strings.Repeat("a", 64) + " \n"} {
		if executorAAHashLine(raw) {
			t.Fatalf("hash alias accepted %q", raw)
		}
	}
	if !executorAAHashLine(strings.Repeat("a", 64) + "\n") {
		t.Fatal("canonical hash rejected")
	}
}

// TestExecutorAACompilerMetadataIncludesWriteAndIdentityFields allows only
// atime drift; held source mutation or inode reuse must invalidate compilation.
func TestExecutorAACompilerMetadataIncludesWriteAndIdentityFields(t *testing.T) {
	base := unix.Stat_t{Dev: 1, Ino: 2, Mode: 0100755, Nlink: 1, Uid: 0, Gid: 0, Size: 42, Mtim: unix.Timespec{Sec: 3}, Ctim: unix.Timespec{Sec: 4}}
	read := base
	read.Atim = unix.Timespec{Sec: 99}
	if !executorAAFileMetadataEqual(base, read) {
		t.Fatal("read atime invalidated original")
	}
	for _, change := range []func(*unix.Stat_t){func(s *unix.Stat_t) { s.Ino++ }, func(s *unix.Stat_t) { s.Dev++ }, func(s *unix.Stat_t) { s.Mode = 0100777 }, func(s *unix.Stat_t) { s.Nlink++ }, func(s *unix.Stat_t) { s.Size++ }, func(s *unix.Stat_t) { s.Mtim.Sec++ }, func(s *unix.Stat_t) { s.Ctim.Sec++ }, func(s *unix.Stat_t) { s.Uid = 1000 }} {
		next := base
		change(&next)
		if executorAAFileMetadataEqual(base, next) {
			t.Fatal("changed original accepted")
		}
	}
}

// TestExecutorAANamespaceEvidenceCopiesProfileSlice prevents a caller from
// changing the owner's later readback expectations through diagnostic output.
func TestExecutorAANamespaceEvidenceCopiesProfileSlice(t *testing.T) {
	owner := &ExecutorAppArmorNamespaceOwner{original: ExecutorAppArmorNamespaceOriginal{Profiles: []ExecutorAppArmorLoadedProfile{{Name: "original"}}}}
	got := owner.Evidence()
	got.Profiles[0].Name = "changed"
	if owner.Evidence().Profiles[0].Name != "original" {
		t.Fatal("evidence aliases private expectation")
	}
}

// TestExecutorAANamespaceEarlyReadFailureTaintsEveryAuthorityEntry ensures an
// error before mutation still prevents later reuse of uncertain held originals.
func TestExecutorAANamespaceEarlyReadFailureTaintsEveryAuthorityEntry(t *testing.T) {
	for _, entry := range []string{"birth", "bind", "load", "compiled"} {
		t.Run(entry, func(t *testing.T) {
			owner := &ExecutorAppArmorNamespaceOwner{}
			var err error
			switch entry {
			case "birth":
				_, _, err = owner.BirthFiles()
			case "bind":
				err = owner.BindRuntimePIDFD(77, 8)
			case "load":
				_, err = owner.Load(nil, nil, ExecutorAppArmorPolicy{})
			case "compiled":
				_, err = owner.CompiledBytes()
			}
			if err == nil || owner.unknown == nil {
				t.Fatal("early identity failure was not sticky")
			}
			owner.closeOperations = &executorAACloseProbe{count: map[string]int{}}
			if owner.CloseBeforeBirth() == nil {
				t.Fatal("tainted identity allowed removal")
			}
		})
	}
}

// TestExecutorAABirthFilesCannotServeSecondRuntime prevents one namespace owner
// from issuing a second set of birth authority or forgetting that attempted reuse.
func TestExecutorAABirthFilesCannotServeSecondRuntime(t *testing.T) {
	owner := &ExecutorAppArmorNamespaceOwner{born: true}
	parent, child, err := owner.BirthFiles()
	if err == nil || parent != nil || child != nil || owner.unknown == nil || err.Error() != "AppArmor birth originals were already borrowed" {
		t.Fatal("second birth authority accepted", err)
	}
	if owner.runtimePIDFD != nil || owner.closeAttempted {
		t.Fatal("rejected second birth changed effects")
	}
	if err := owner.CloseBeforeBirth(); err == nil {
		t.Fatal("rejected second birth became closable")
	}
}
