//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
)

const aaRoot = "/sys/kernel/security/apparmor"
const aaPolicy = aaRoot + "/policy"
const aaMagic = 0x5a3c69f0

// kernelFile reads from the required kernel filesystem and rejects ordinary
// filesystem stand-ins. Caller context additionally binds the namespace/path.
func kernelFile(path string, magic int64, limit int64) (raw []byte, err error) {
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
	return boundedRead(f, limit)
}

// featureTree serializes the complete actual securityfs feature tree in sorted
// libapparmor brace format, retaining unknown capabilities without authorizing them.
func featureTree(root string) ([]byte, error) {
	raw, err := rawFeatureTree(root)
	if err != nil {
		return nil, err
	}
	return security.ReadExecutorAppArmorFeatures(bytes.NewReader(raw))
}

// rawFeatureTree bounds and captures the real tree before semantic validation,
// allowing a rejected kernel ABI to remain available as diagnostic input.
func rawFeatureTree(root string) ([]byte, error) {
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
				raw, readErr := kernelFile(target, unix.SECURITYFS_MAGIC, 65536)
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
	return buffer.Bytes(), nil
}

// loadedProfile captures current name/mode/raw associations, including full blob
// identity; profile SHA is retained separately from the whole load-blob SHA.
type loadedProfile struct {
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

// loadedSnapshot brackets fresh named-profile lookup and all blob reads with the
// current namespace revision; stale retained descriptors cannot satisfy it alone.
type loadedSnapshot struct {
	Revision string          `json:"revision"`
	Profiles []loadedProfile `json:"profiles"`
}

// profileDirectories locates only exact top-level profile names in real AAFS;
// duplicate matching names and malformed directory inventories fail closed.
func profileDirectories(names []string) (map[string]string, error) {
	entries, err := os.ReadDir(aaPolicy + "/profiles")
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
		dir := filepath.Join(aaPolicy, "profiles", entry.Name())
		raw, err := kernelFile(dir+"/name", aaMagic, 4096)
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

// snapshotLoaded proves both original profiles still reference the exact original
// compiler output, with enforcing mode and matching ABI and load-blob digest.
func snapshotLoaded(plan fixturePlan, compiled []byte) (loadedSnapshot, error) {
	var result loadedSnapshot
	revision, err := security.ReadExecutorAppArmorRevision()
	if err != nil {
		return result, err
	}
	if _, err = parseRevision(revision); err != nil {
		return result, err
	}
	result.Revision = string(revision)
	names := []string{plan.Policy.ExecutorProfile, plan.Policy.CommandProfile}
	dirs, err := profileDirectories(names)
	if err != nil {
		return result, err
	}
	if len(dirs) != 2 {
		return result, errors.New("one or both exact profiles absent")
	}
	abi, err := compiledABI(compiled)
	if err != nil {
		return result, err
	}
	for _, name := range names {
		dir := dirs[name]
		var stat unix.Stat_t
		if err = unix.Stat(dir, &stat); err != nil {
			return result, err
		}
		item := loadedProfile{Directory: dir, Name: name, Links: map[string]string{}, Device: uint64(stat.Dev), Inode: stat.Ino}
		for _, field := range []string{"raw_data", "raw_sha256", "raw_abi"} {
			link, err := os.Readlink(dir + "/" + field)
			if err != nil {
				return result, err
			}
			resolved := filepath.Clean(filepath.Join(dir, link))
			if !strings.HasPrefix(resolved, aaPolicy+"/raw_data/") {
				return result, errors.New("raw association escapes original AAFS namespace")
			}
			item.Links[field] = link
		}
		mode, err := kernelFile(dir+"/mode", aaMagic, 64)
		if err != nil {
			return result, err
		}
		item.Mode = string(mode)
		if item.Mode != "enforce\n" {
			return result, errors.New("profile is not enforced")
		}
		profileSHA, err := kernelFile(dir+"/sha256", aaMagic, 128)
		if err != nil {
			return result, err
		}
		item.ProfileSHA256 = string(profileSHA)
		if !canonicalHashLine(profileSHA) {
			return result, errors.New("missing profile hash")
		}
		rawSHA, err := kernelFile(dir+"/raw_sha256", aaMagic, 128)
		if err != nil {
			return result, err
		}
		item.RawSHA256 = string(rawSHA)
		if item.RawSHA256 != hashBytes(compiled)+"\n" {
			return result, errors.New("current load blob hash differs")
		}
		rawABI, err := kernelFile(dir+"/raw_abi", aaMagic, 64)
		if err != nil {
			return result, err
		}
		item.RawABI = string(rawABI)
		if item.RawABI != abi {
			return result, errors.New("current load blob ABI differs")
		}
		actual, err := kernelFile(dir+"/raw_data", aaMagic, 1<<20)
		if err != nil {
			return result, err
		}
		if err = security.CompareExecutorAppArmorRawData(bytes.NewReader(actual), compiled, hashBytes(compiled)); err != nil {
			return result, err
		}
		result.Profiles = append(result.Profiles, item)
	}
	after, err := security.ReadExecutorAppArmorRevision()
	if err != nil {
		return result, err
	}
	again, err := profileDirectories(names)
	if err != nil {
		return result, err
	}
	if !bytes.Equal(after, revision) || !reflect.DeepEqual(again, dirs) {
		return result, errors.New("current profile lookup or namespace revision changed")
	}
	return result, nil
}

// compiledABI reads only the fixed parser's leading named-u32 version field. The
// kernel masks it with K_ABI_MASK=0x3ff; complete blob equality remains mandatory.
func compiledABI(raw []byte) (string, error) {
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

// canonicalHashLine checks a kernel SHA field without accepting whitespace aliases.
func canonicalHashLine(raw []byte) bool {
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

// parseRevision admits one canonical nonnegative kernel namespace revision line.
func parseRevision(raw []byte) (uint64, error) {
	text := strings.TrimSuffix(string(raw), "\n")
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil || strconv.FormatUint(n, 10)+"\n" != string(raw) {
		return 0, errors.New("invalid namespace revision")
	}
	return n, nil
}

// processFields rejects duplicate/malformed proc status lines so omitted facts
// cannot silently become the zero values expected by a security check.
func processFields(raw []byte) (map[string]string, error) {
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" {
			return nil, errors.New("malformed proc status")
		}
		if _, ok = fields[key]; ok {
			return nil, errors.New("duplicate proc status field")
		}
		fields[key] = strings.TrimSpace(value)
	}
	return fields, nil
}

// validateStoppedStatus requires one traced thread with original non-root IDs,
// no capabilities/groups, NNP=1 and no seccomp to isolate this AppArmor-only gate.
func validateStoppedStatus(raw []byte, pid, tracer int, policy security.ExecutorAppArmorPolicy) error {
	fields, err := processFields(raw)
	if err != nil {
		return err
	}
	expected := map[string]string{"Pid": strconv.Itoa(pid), "Tgid": strconv.Itoa(pid), "TracerPid": strconv.Itoa(tracer), "Threads": "1", "NoNewPrivs": "1", "Seccomp": "0", "Seccomp_filters": "0", "Groups": ""}
	for key, wanted := range expected {
		got, ok := fields[key]
		if !ok || got != wanted {
			return fmt.Errorf("stopped status %s differs", key)
		}
	}
	if !strings.HasPrefix(fields["State"], "t ") && !strings.HasPrefix(fields["State"], "t\t") {
		return errors.New("not a ptrace stop")
	}
	for key, id := range map[string]uint32{"Uid": policy.UID, "Gid": policy.GID} {
		values := strings.Fields(fields[key])
		if len(values) != 4 {
			return errors.New("incomplete credentials")
		}
		for _, v := range values {
			if v != strconv.FormatUint(uint64(id), 10) {
				return errors.New("credential mismatch")
			}
		}
	}
	for _, key := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		value, ok := fields[key]
		if !ok || len(value) != 16 || value != "0000000000000000" {
			return fmt.Errorf("nonempty or missing %s", key)
		}
	}
	return nil
}

// processStart extracts the stable starttime field while respecting spaces and
// parentheses in comm; the owning ptrace/wait lifecycle still supplies authority.
func processStart(raw []byte) (string, error) {
	end := bytes.LastIndexByte(raw, ')')
	if end < 2 || end+2 >= len(raw) {
		return "", errors.New("malformed proc stat")
	}
	fields := strings.Fields(string(raw[end+2:]))
	if len(fields) < 20 {
		return "", errors.New("short proc stat")
	}
	value := fields[19]
	if _, err := strconv.ParseUint(value, 10, 64); err != nil {
		return "", err
	}
	return value, nil
}

// descriptorInventory requires only the exact three inherited stdio objects at
// the new exec boundary; no control, spool, token or loader FD is permitted.
func descriptorInventory(pid int, expected map[string]string) (map[string]string, error) {
	path := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	actual := map[string]string{}
	for _, entry := range entries {
		link, err := os.Readlink(filepath.Join(path, entry.Name()))
		if err != nil {
			return nil, err
		}
		actual[entry.Name()] = link
	}
	if !reflect.DeepEqual(actual, expected) {
		return actual, errors.New("final exec inherited unexpected descriptors")
	}
	return actual, nil
}

// sortedKeys creates a stable evidence ordering without trusting caller map order.
func sortedKeys(values map[int]*ownedTracee) []int {
	ids := make([]int, 0, len(values))
	for id := range values {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids
}

// absenceFact preserves the actual path, ENOENT observation and raw OS error text;
// successful Remove/RemoveAll alone is never the cleanup proof.
type absenceFact struct {
	Path   string `json:"path"`
	Absent bool   `json:"absent"`
	Error  string `json:"error"`
	Errno  int    `json:"errno"`
}

// observeAbsent independently lstat-checks every original object after teardown,
// rejects unreadability and still-present objects, and retains all readback facts.
func observeAbsent(paths []string) ([]absenceFact, error) {
	facts := make([]absenceFact, 0, len(paths))
	var combined error
	for _, path := range paths {
		_, err := os.Lstat(path)
		fact := absenceFact{Path: path}
		if err != nil {
			fact.Error = err.Error()
			var errno unix.Errno
			if errors.As(err, &errno) {
				fact.Errno = int(errno)
			}
		}
		fact.Absent = errors.Is(err, os.ErrNotExist)
		if !fact.Absent {
			combined = errors.Join(combined, fmt.Errorf("original path not proved absent: %s: %v", path, err))
		}
		facts = append(facts, fact)
	}
	return facts, combined
}
