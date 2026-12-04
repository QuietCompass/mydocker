//go:build linux && amd64

package shim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
)

const anchorAARoot = "/sys/kernel/security/apparmor"
const anchorAAPolicy = anchorAARoot + "/policy"
const anchorAAMagic = 0x5a3c69f0

// anchorKernelFile reads from the required kernel filesystem and rejects ordinary
// filesystem stand-ins. Caller context additionally binds the namespace/path.
func anchorKernelFile(path string, magic int64, limit int64) (raw []byte, err error) {
	if path == anchorAAPolicy+"/revision" {
		return nil, errors.New("AppArmor revision is a notification stream; use the single-read observer")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	var info unix.Statfs_t
	if err = unix.Fstatfs(int(f.Fd()), &info); err != nil {
		return nil, err
	}
	if info.Type != magic {
		return nil, fmt.Errorf("wrong kernel filesystem for %s", path)
	}
	return readAnchorBounded(f, limit)
}

// anchorFeatureTree serializes the complete actual securityfs feature tree in sorted
// libapparmor brace format, retaining unknown capabilities without authorizing them.
func anchorFeatureTree(root string) ([]byte, error) {
	var buffer bytes.Buffer
	nodes := 0
	var walk func(string, int) error
	walk = func(path string, depth int) error {
		if depth > 16 {
			return errors.New("feature tree too deep")
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			nodes++
			if nodes > 1024 {
				return errors.New("feature tree too large")
			}
			name := entry.Name()
			if name == "" || strings.ContainsAny(name, "/{} \t\n\r") {
				return errors.New("invalid feature filename")
			}
			target := filepath.Join(path, name)
			if entry.Type()&os.ModeSymlink != 0 {
				return errors.New("symlink in kernel feature tree")
			}
			buffer.WriteString(name + " {")
			if entry.IsDir() {
				if err = walk(target, depth+1); err != nil {
					return err
				}
			} else {
				raw, readErr := anchorKernelFile(target, unix.SECURITYFS_MAGIC, 65536)
				if readErr != nil {
					return readErr
				}
				buffer.Write(raw)
			}
			buffer.WriteString("}\n")
			if buffer.Len() > 65536 {
				return errors.New("kernel feature output too large")
			}
		}
		return nil
	}
	if err := walk(root, 0); err != nil {
		return nil, err
	}
	return security.ReadExecutorAppArmorFeatures(bytes.NewReader(buffer.Bytes()))
}

// anchorLoadedProfile captures current name/mode/raw associations, including full blob
// identity; profile SHA is retained separately from the whole load-blob SHA.
type anchorLoadedProfile struct {
	Directory     string            `json:"directory"`
	Name          string            `json:"name"`
	Mode          string            `json:"mode"`
	ProfileSHA256 string            `json:"profile_sha256"`
	RawSHA256     string            `json:"raw_sha256"`
	RawABI        string            `json:"raw_abi"`
	Links         map[string]string `json:"links"`
	Device        uint64            `json:"device"`
	Inode         uint64            `json:"inode"`
}

// anchorLoadedSnapshot brackets fresh named-profile lookup and all blob reads with the
// current namespace revision; stale retained descriptors cannot satisfy it alone.
type anchorLoadedSnapshot struct {
	Revision string                `json:"revision"`
	Profiles []anchorLoadedProfile `json:"profiles"`
}

// anchorProfileDirectories locates only exact top-level profile names in real AAFS;
// duplicate matching names and malformed directory inventories fail closed.
func anchorProfileDirectories(names []string) (map[string]string, error) {
	entries, err := os.ReadDir(anchorAAPolicy + "/profiles")
	if err != nil {
		return nil, err
	}
	if len(entries) > 4096 {
		return nil, errors.New("AAFS profile inventory too large")
	}
	wanted := map[string]bool{}
	for _, name := range names {
		wanted[name] = true
	}
	found := map[string]string{}
	for _, entry := range entries {
		if !entry.IsDir() {
			return nil, errors.New("non-directory AAFS profile entry")
		}
		dir := filepath.Join(anchorAAPolicy, "profiles", entry.Name())
		raw, err := anchorKernelFile(dir+"/name", anchorAAMagic, 4096)
		if err != nil {
			return nil, err
		}
		name := strings.TrimSuffix(string(raw), "\n")
		if wanted[name] {
			if found[name] != "" {
				return nil, errors.New("duplicate AAFS profile name")
			}
			found[name] = dir
		}
	}
	return found, nil
}

// snapshotAnchorAppArmor proves both original profiles still reference the exact original
// compiler output, with enforcing mode and matching ABI and load-blob digest.
func snapshotAnchorAppArmor(policy security.ExecutorAppArmorPolicy, compiled []byte) (anchorLoadedSnapshot, error) {
	var result anchorLoadedSnapshot
	revision, err := security.ReadExecutorAppArmorRevision()
	if err != nil {
		return result, err
	}
	if _, err = parseAnchorRevision(revision); err != nil {
		return result, err
	}
	result.Revision = string(revision)
	names := []string{policy.ExecutorProfile, policy.CommandProfile}
	dirs, err := anchorProfileDirectories(names)
	if err != nil {
		return result, err
	}
	if len(dirs) != 2 {
		return result, errors.New("one or both exact profiles absent")
	}
	abi, err := anchorCompiledABI(compiled)
	if err != nil {
		return result, err
	}
	for _, name := range names {
		dir := dirs[name]
		var stat unix.Stat_t
		if err = unix.Stat(dir, &stat); err != nil {
			return result, err
		}
		item := anchorLoadedProfile{Directory: dir, Name: name, Links: map[string]string{}, Device: uint64(stat.Dev), Inode: stat.Ino}
		for _, field := range []string{"raw_data", "raw_sha256", "raw_abi"} {
			link, err := os.Readlink(dir + "/" + field)
			if err != nil {
				return result, err
			}
			resolved := filepath.Clean(filepath.Join(dir, link))
			if !strings.HasPrefix(resolved, anchorAAPolicy+"/raw_data/") {
				return result, errors.New("raw association escapes original AAFS namespace")
			}
			item.Links[field] = link
		}
		mode, err := anchorKernelFile(dir+"/mode", anchorAAMagic, 64)
		if err != nil {
			return result, err
		}
		item.Mode = string(mode)
		if item.Mode != "enforce\n" {
			return result, errors.New("profile is not enforced")
		}
		profileSHA, err := anchorKernelFile(dir+"/sha256", anchorAAMagic, 128)
		if err != nil {
			return result, err
		}
		item.ProfileSHA256 = string(profileSHA)
		if !anchorCanonicalHashLine(profileSHA) {
			return result, errors.New("missing profile hash")
		}
		rawSHA, err := anchorKernelFile(dir+"/raw_sha256", anchorAAMagic, 128)
		if err != nil {
			return result, err
		}
		item.RawSHA256 = string(rawSHA)
		if item.RawSHA256 != bytesDigest(compiled)+"\n" {
			return result, errors.New("current load blob hash differs")
		}
		rawABI, err := anchorKernelFile(dir+"/raw_abi", anchorAAMagic, 64)
		if err != nil {
			return result, err
		}
		item.RawABI = string(rawABI)
		if item.RawABI != abi {
			return result, errors.New("current load blob ABI differs")
		}
		actual, err := anchorKernelFile(dir+"/raw_data", anchorAAMagic, 1<<20)
		if err != nil {
			return result, err
		}
		if err = security.CompareExecutorAppArmorRawData(bytes.NewReader(actual), compiled, bytesDigest(compiled)); err != nil {
			return result, err
		}
		result.Profiles = append(result.Profiles, item)
	}
	after, err := security.ReadExecutorAppArmorRevision()
	if err != nil {
		return result, err
	}
	again, err := anchorProfileDirectories(names)
	if err != nil {
		return result, err
	}
	if !bytes.Equal(after, revision) || !reflect.DeepEqual(again, dirs) {
		return result, errors.New("current profile lookup or namespace revision changed")
	}
	return result, nil
}

// anchorCompiledABI reads only the fixed parser's leading named-u32 version field. The
// kernel masks it with K_ABI_MASK=0x3ff; complete blob equality remains mandatory.
func anchorCompiledABI(raw []byte) (string, error) {
	prefix := []byte{4, 8, 0, 'v', 'e', 'r', 's', 'i', 'o', 'n', 0, 2}
	if len(raw) < 16 || !bytes.Equal(raw[:12], prefix) {
		return "", errors.New("unknown parser binary header")
	}
	version := binary.LittleEndian.Uint32(raw[12:16])
	abi := version & 0x3ff
	if abi < 5 || abi > 9 || version&0x800 != 0 {
		return "", errors.New("unknown or forced-complain parser ABI")
	}
	return fmt.Sprintf("v%d\n", abi), nil
}

// anchorCanonicalHashLine checks a kernel SHA field without accepting whitespace aliases.
func anchorCanonicalHashLine(raw []byte) bool {
	if len(raw) != 65 || raw[64] != '\n' {
		return false
	}
	for _, b := range raw[:64] {
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}

// parseAnchorRevision admits one canonical nonnegative kernel namespace revision line.
func parseAnchorRevision(raw []byte) (uint64, error) {
	text := strings.TrimSuffix(string(raw), "\n")
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil || strconv.FormatUint(n, 10)+"\n" != string(raw) {
		return 0, errors.New("invalid namespace revision")
	}
	return n, nil
}

// readAnchorBounded rejects truncation and partial read errors from original
// kernel evidence; callers retain ownership of their already-verified descriptor.
func readAnchorBounded(reader io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || int64(len(raw)) > limit {
		return nil, errors.New("anchor evidence empty or oversized")
	}
	return raw, nil
}

// AnchorAppArmorOriginal supplies original trusted compiler inputs to the private
// launcher. The caller must own the compiler invocation and immutable output;
// this type is not public authorization and does not prove how bytes were compiled.
// Admission independently compares actual features and both loaded raw profiles.
type AnchorAppArmorOriginal struct {
	SourceSHA256        string
	PolicyFeatureSHA256 string
	CompiledSHA256      string
	Compiled            []byte
	KernelFeatures      []byte
}

// readAnchorAppArmor requires the original AppArmor namespace, actual securityfs
// feature tree, exact current names/modes/raw blobs and a stable AAFS revision.
// It never installs, replaces or removes a profile and never accepts fake files.
func readAnchorAppArmor(policy security.ExecutorAppArmorPolicy, original AnchorAppArmorOriginal) (anchorLoadedSnapshot, error) {
	if err := policy.Validate(); err != nil {
		return anchorLoadedSnapshot{}, err
	}
	if original.SourceSHA256 != policy.SourceSHA256 || original.PolicyFeatureSHA256 != policy.PolicyFeatureSHA256 || original.CompiledSHA256 != bytesDigest(original.Compiled) {
		return anchorLoadedSnapshot{}, errors.New("anchor compiler original inputs conflict with fixed policy")
	}
	for path, expected := range map[string]string{
		"/proc/thread-self/attr/current": "unconfined\n",
		anchorAARoot + "/.stacked":       "no\n", anchorAARoot + "/.ns_level": "0\n",
	} {
		magic := int64(unix.SECURITYFS_MAGIC)
		if path == "/proc/thread-self/attr/current" {
			magic = unix.PROC_SUPER_MAGIC
		}
		actual, err := anchorKernelFile(path, magic, 4096)
		if err != nil || string(actual) != expected {
			return anchorLoadedSnapshot{}, errors.Join(errors.New("anchor AppArmor observer namespace differs"), err)
		}
	}
	if len(original.Compiled) == 0 || len(original.Compiled) > 1<<20 {
		return anchorLoadedSnapshot{}, errors.New("anchor lacks original AppArmor compiler output")
	}
	expected, err := security.ReadExecutorAppArmorFeatures(bytes.NewReader(original.KernelFeatures))
	if err != nil {
		return anchorLoadedSnapshot{}, err
	}
	actual, err := anchorFeatureTree(anchorAARoot + "/features")
	if err != nil || !bytes.Equal(actual, expected) {
		return anchorLoadedSnapshot{}, errors.Join(errors.New("actual anchor AppArmor features differ from original compilation"), err)
	}
	return snapshotAnchorAppArmor(policy, original.Compiled)
}
