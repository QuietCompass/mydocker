//go:build linux && amd64

package security

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// ExecutorAppArmorCompilerSpec is administrator intent for the complete pinned
// parser/interpreter/libc closure, never a caller-supplied command or environment.
type ExecutorAppArmorCompilerSpec struct {
	ParserPath        string
	ParserSHA256      string
	InterpreterPath   string
	InterpreterSHA256 string
	LibcPath          string
	LibcSHA256        string
	WorkDirectory     string
}

type executorAAExecutable struct {
	path, real, digest string
	file               *os.File
	stat               unix.Stat_t
}

// ExecutorAppArmorCompiler holds the actual parser and its only permitted ELF
// dependency originals. No host parser search, cache or ambient config is used.
type ExecutorAppArmorCompiler struct {
	mu                        sync.Mutex
	parser, interpreter, libc executorAAExecutable
	workDirectory             string
	workObject                unix.Stat_t
	failure                   error
	closed                    bool
}

// ExecutorAppArmorCompilation can only be produced by this package's actual
// pinned compiler invocation. The private fields prevent inventing successful
// compilation by filling a caller-owned digest/boolean record.
type ExecutorAppArmorCompilation struct {
	policy             ExecutorAppArmorPolicy
	compiled, features []byte
	compiler           ExecutorAppArmorCompilerSpec
}

// NewExecutorAppArmorCompiler pins the full allowed ELF dependency closure and
// rejects unsafe path ownership, hidden loaders, RPATH and ambient preload files.
func NewExecutorAppArmorCompiler(spec ExecutorAppArmorCompilerSpec) (compiler *ExecutorAppArmorCompiler, result error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("AppArmor compiler owner requires root")
	}
	compiler = &ExecutorAppArmorCompiler{}
	if !filepath.IsAbs(spec.WorkDirectory) || filepath.Clean(spec.WorkDirectory) != spec.WorkDirectory {
		return compiler, errors.New("AppArmor compiler requires explicit private work directory")
	}
	work, err := executorAATrustedPath(spec.WorkDirectory)
	if err != nil {
		return compiler, err
	}
	compiler.workDirectory = work
	if err = unix.Stat(work, &compiler.workObject); err != nil {
		return compiler, err
	}
	if compiler.workObject.Mode&unix.S_IFMT != unix.S_IFDIR || compiler.workObject.Mode&0777 != 0700 {
		return compiler, errors.New("AppArmor compiler work directory must be root 0700")
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, compiler.closeFiles())
			compiler.failure = result
			compiler.closed = true
		}
	}()
	compiler.parser, err = executorAAPinExecutable(spec.ParserPath, spec.ParserSHA256)
	if err != nil {
		return compiler, err
	}
	compiler.interpreter, err = executorAAPinExecutable(spec.InterpreterPath, spec.InterpreterSHA256)
	if err != nil {
		return compiler, err
	}
	compiler.libc, err = executorAAPinExecutable(spec.LibcPath, spec.LibcSHA256)
	if err != nil {
		return compiler, err
	}
	if filepath.Base(spec.LibcPath) != "libc.so.6" {
		return compiler, errors.New("AppArmor parser requires exact pinned libc name")
	}
	if err = compiler.verifyDependencies(spec.InterpreterPath); err != nil {
		return compiler, err
	}
	return compiler, compiler.verify()
}

// Close consumes only owned compiler descriptors once; a late Close failure
// remains sticky and is never hidden by a subsequent successful-looking call.
func (compiler *ExecutorAppArmorCompiler) Close() error {
	if compiler == nil {
		return nil
	}
	compiler.mu.Lock()
	defer compiler.mu.Unlock()
	if compiler.closed {
		return compiler.failure
	}
	compiler.closed = true
	compiler.failure = errors.Join(compiler.failure, compiler.closeFiles())
	return compiler.failure
}

// closeFiles consumes each original slot before closing so failures cannot retry
// a descriptor number that another goroutine may have reused.
func (compiler *ExecutorAppArmorCompiler) closeFiles() (result error) {
	for _, value := range []*executorAAExecutable{&compiler.libc, &compiler.interpreter, &compiler.parser} {
		file := value.file
		value.file = nil
		if file != nil {
			result = errors.Join(result, file.Close())
		}
	}
	return result
}

// Compile executes the pinned interpreter/parser once with sealed explicit
// inputs and bounded outputs. It reads actual kernel features and never loads
// policy. A failed or ambiguous invocation permanently taints this compiler.
func (compiler *ExecutorAppArmorCompiler) Compile(ctx context.Context, policy ExecutorAppArmorPolicy) (_ *ExecutorAppArmorCompilation, result error) {
	compiler.mu.Lock()
	defer compiler.mu.Unlock()
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("AppArmor compile requires live context")
	}
	if compiler.closed || compiler.failure != nil {
		return nil, errors.Join(errors.New("AppArmor compiler original unavailable"), compiler.failure)
	}
	defer func() {
		if result != nil {
			compiler.failure = errors.Join(compiler.failure, result)
		}
	}()
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if err := compiler.verify(); err != nil {
		return nil, err
	}
	features, err := ReadExecutorAppArmorKernelFeatures()
	if err != nil {
		return nil, err
	}
	var inputs []*os.File
	defer func() {
		for _, file := range inputs {
			result = errors.Join(result, file.Close())
		}
	}()
	for _, raw := range [][]byte{nil, ExecutorAppArmorFeatureABI(), features, []byte(policy.Source)} {
		file, err := executorAASealedInput(raw)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, file)
	}
	// Base directory is a fresh ordinary 0700 directory containing no includes.
	// The fixed policy has none; no shared parser caches or host configuration load.
	empty, err := os.MkdirTemp(compiler.workDirectory, "compile-")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, os.Remove(empty)) }()
	args := []string{"--inhibit-cache", "--library-path", empty, "--preload", "/proc/self/fd/9", "/proc/self/fd/3", "--config-file", "/proc/self/fd/5", "-Q", "-S", "-K", "-T", "-j", "1", "--max-jobs", "1", "-b", empty, "--policy-features", "/proc/self/fd/6", "--kernel-features", "/proc/self/fd/7", "--warn=rule-not-enforced", "--Werror", "--warn=rule-downgraded", "/proc/self/fd/8"}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, "/proc/self/fd/4", args...)
	command.Env = []string{"LANG=C", "LC_ALL=C"}
	command.ExtraFiles = append([]*os.File{compiler.parser.file, compiler.interpreter.file}, inputs...)
	command.ExtraFiles = append(command.ExtraFiles, compiler.libc.file)
	var stdout, stderr executorAABoundedOutput
	stdout.limit = maximumAppArmorInputBytes
	stderr.limit = 64 << 10
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err = command.Run(); err != nil {
		return nil, err
	}
	if len(stderr.raw) != 0 || len(stdout.raw) == 0 {
		return nil, errors.New("AppArmor compiler warned or produced empty output")
	}
	if _, err = executorAACompiledABI(stdout.raw); err != nil {
		return nil, err
	}
	if err = compiler.verify(); err != nil {
		return nil, err
	}
	after, err := ReadExecutorAppArmorKernelFeatures()
	if err != nil || !bytes.Equal(features, after) {
		return nil, errors.Join(errors.New("AppArmor kernel features changed during compilation"), err)
	}
	spec := ExecutorAppArmorCompilerSpec{ParserPath: compiler.parser.path, ParserSHA256: compiler.parser.digest, InterpreterPath: compiler.interpreter.path, InterpreterSHA256: compiler.interpreter.digest, LibcPath: compiler.libc.path, LibcSHA256: compiler.libc.digest, WorkDirectory: compiler.workDirectory}
	return &ExecutorAppArmorCompilation{policy: policy, compiled: append([]byte(nil), stdout.raw...), features: append([]byte(nil), features...), compiler: spec}, nil
}

type executorAABoundedOutput struct {
	raw   []byte
	limit int
}

// Write bounds compiler-controlled output without dropping an oversized suffix
// and pretending compilation succeeded. exec propagates the returned I/O error.
func (out *executorAABoundedOutput) Write(raw []byte) (int, error) {
	if len(raw) > out.limit-len(out.raw) {
		return 0, errors.New("AppArmor compiler output exceeds bound")
	}
	out.raw = append(out.raw, raw...)
	return len(raw), nil
}

// verify brackets every invocation with unchanged original file and path/hash
// checks. Administrator trust forbids concurrent writes; hash alone is no lock.
func (compiler *ExecutorAppArmorCompiler) verify() error {
	preload, err := os.Open("/etc/ld.so.preload")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if preload != nil {
		raw, readErr := io.ReadAll(io.LimitReader(preload, 65537))
		closeErr := preload.Close()
		if readErr != nil || closeErr != nil || len(raw) > 65536 || len(bytes.TrimSpace(raw)) != 0 {
			return errors.Join(errors.New("ambient AppArmor parser preload forbidden"), readErr, closeErr)
		}
	}
	work, err := executorAATrustedPath(compiler.workDirectory)
	if err != nil || work != compiler.workDirectory {
		return errors.Join(errors.New("AppArmor compiler work original changed"), err)
	}
	var actual unix.Stat_t
	if err = unix.Stat(work, &actual); err != nil {
		return err
	}
	if actual.Dev != compiler.workObject.Dev || actual.Ino != compiler.workObject.Ino || actual.Mode != compiler.workObject.Mode || actual.Uid != 0 || actual.Gid != 0 {
		return errors.New("AppArmor compiler work directory replaced")
	}
	for _, original := range []*executorAAExecutable{&compiler.parser, &compiler.interpreter, &compiler.libc} {
		if err := original.verify(); err != nil {
			return err
		}
	}
	return nil
}

// executorAAPinExecutable opens an administrator-approved root-owned regular
// file and records its complete inode metadata and content before any execution.
func executorAAPinExecutable(path, digest string) (result executorAAExecutable, err error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !executorAppArmorDigest(digest) {
		return result, errors.New("invalid pinned AppArmor compiler file")
	}
	real, err := executorAATrustedPath(path)
	if err != nil {
		return result, err
	}
	fd, err := unix.Open(real, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return result, err
	}
	file := os.NewFile(uintptr(fd), "executor-AA-pinned-compiler")
	result = executorAAExecutable{path: path, real: real, digest: digest, file: file}
	if err = unix.Fstat(fd, &result.stat); err != nil {
		return result, err
	}
	if result.stat.Mode&unix.S_IFMT != unix.S_IFREG || result.stat.Uid != 0 || result.stat.Gid != 0 || result.stat.Mode&0022 != 0 || result.stat.Size <= 0 || result.stat.Size > 64<<20 {
		return result, errors.New("unsafe AppArmor compiler original")
	}
	return result, result.verify()
}

// verify compares the retained inode and full metadata before and after bounded
// ReadAt hashing; it never advances a descriptor offset used by another owner.
func (original *executorAAExecutable) verify() error {
	if original.file == nil {
		return errors.New("AppArmor executable original closed")
	}
	real, err := executorAATrustedPath(original.path)
	if err != nil || real != original.real {
		return errors.Join(errors.New("AppArmor compiler path changed"), err)
	}
	var first, last, path unix.Stat_t
	if err = unix.Fstat(int(original.file.Fd()), &first); err != nil {
		return err
	}
	if err = unix.Stat(real, &path); err != nil {
		return err
	}
	if !executorAAFileMetadataEqual(first, original.stat) || !executorAAFileMetadataEqual(path, original.stat) {
		return errors.New("AppArmor compiler metadata changed")
	}
	hash := sha256.New()
	if _, err = io.Copy(hash, io.NewSectionReader(original.file, 0, first.Size)); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != original.digest {
		return errors.New("AppArmor compiler bytes changed")
	}
	if err = unix.Fstat(int(original.file.Fd()), &last); err != nil {
		return err
	}
	if !executorAAFileMetadataEqual(first, last) {
		return errors.New("AppArmor compiler changed during read")
	}
	return nil
}

// executorAAFileMetadataEqual excludes atime changes caused by legitimate reads
// while retaining inode, size, owner/mode, link count, ctime and mtime identity.
func executorAAFileMetadataEqual(left, right unix.Stat_t) bool {
	left.Atim = unix.Timespec{}
	right.Atim = unix.Timespec{}
	return reflect.DeepEqual(left, right)
}

// executorAATrustedPath resolves administrator filesystem aliases and rejects
// any writable ancestor or special file path before the held file is opened.
func executorAATrustedPath(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(real) {
		return "", errors.New("relative compiler resolution")
	}
	for current := real; ; current = filepath.Dir(current) {
		var st unix.Stat_t
		if err = unix.Lstat(current, &st); err != nil {
			return "", err
		}
		if st.Uid != 0 || st.Gid != 0 || st.Mode&0022 != 0 || st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return "", errors.New("AppArmor compiler has unsafe path ancestor")
		}
		if current != real && st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return "", errors.New("AppArmor compiler ancestor is not directory")
		}
		if current == "/" {
			break
		}
	}
	return real, nil
}

// executorAAELF holds the dynamic-link metadata parsed from one pinned file.
type executorAAELF struct {
	kind        elf.Type
	interpreter string
	soname      []string
	needed      []string
}

// verifyDependencies reads only the three executable originals already pinned
// by hash and stable inode. No pathname can supply an extra dynamic dependency.
func (compiler *ExecutorAppArmorCompiler) verifyDependencies(interpreter string) error {
	var values [3]executorAAELF
	for index, file := range []*os.File{compiler.parser.file, compiler.interpreter.file, compiler.libc.file} {
		v, err := readExecutorAAELF(file)
		if err != nil {
			return err
		}
		values[index] = v
	}
	return verifyExecutorAAClosure(interpreter, values[0], values[1], values[2])
}

// verifyExecutorAAClosure joins the parser's literal PT_INTERP, the original
// interpreter's SONAME and libc's actual transitive dependencies. The amd64
// parser may explicitly name its own loader in addition to the pinned libc.
func verifyExecutorAAClosure(interpreter string, parser, loader, libc executorAAELF) error {
	const ld = "ld-linux-x86-64.so.2"
	if !filepath.IsAbs(interpreter) || filepath.Base(interpreter) != ld || parser.interpreter != interpreter || (parser.kind != elf.ET_EXEC && parser.kind != elf.ET_DYN) || len(parser.soname) != 0 {
		return errors.New("AppArmor parser ELF or interpreter differs")
	}
	if loader.kind != elf.ET_DYN || loader.interpreter != "" || !reflect.DeepEqual(loader.soname, []string{ld}) || len(loader.needed) != 0 {
		return errors.New("AppArmor loader SONAME or dependencies differ")
	}
	if libc.kind != elf.ET_DYN || (libc.interpreter != "" && libc.interpreter != interpreter) || !reflect.DeepEqual(libc.soname, []string{"libc.so.6"}) || (len(libc.needed) != 0 && !reflect.DeepEqual(libc.needed, []string{ld})) {
		return errors.New("AppArmor libc SONAME or dependencies differ")
	}
	if !reflect.DeepEqual(parser.needed, []string{"libc.so.6"}) && !reflect.DeepEqual(parser.needed, []string{ld, "libc.so.6"}) {
		return errors.New("AppArmor parser dependency closure differs")
	}
	return nil
}

// readExecutorAAELF parses one ELF64/amd64 inode, rejecting search overrides,
// audit/filter dependencies and noncanonical or multiple interpreter entries.
func readExecutorAAELF(file *os.File) (value executorAAELF, err error) {
	image, err := elf.NewFile(file)
	if err != nil {
		return value, err
	}
	if image.Class != elf.ELFCLASS64 || image.Data != elf.ELFDATA2LSB || image.Machine != elf.EM_X86_64 {
		return value, errors.New("AppArmor compiler requires native ELF64")
	}
	value.kind = image.Type
	for _, program := range image.Progs {
		if program.Type != elf.PT_INTERP {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(program.Open(), 4097))
		if err != nil {
			return value, err
		}
		if len(raw) < 2 || len(raw) > 4096 || raw[len(raw)-1] != 0 || bytes.IndexByte(raw[:len(raw)-1], 0) >= 0 || value.interpreter != "" {
			return value, errors.New("invalid AppArmor compiler ELF interpreter")
		}
		value.interpreter = string(raw[:len(raw)-1])
	}
	for _, tag := range []elf.DynTag{elf.DT_RPATH, elf.DT_RUNPATH, elf.DT_AUDIT, elf.DT_DEPAUDIT, elf.DT_AUXILIARY, elf.DT_FILTER} {
		fields, err := image.DynValue(tag)
		if err != nil {
			return value, err
		}
		if len(fields) != 0 {
			return value, errors.New("AppArmor compiler has a dynamic dependency override")
		}
	}
	value.soname, err = image.DynString(elf.DT_SONAME)
	if err != nil {
		return value, err
	}
	value.needed, err = image.ImportedLibraries()
	sort.Strings(value.needed)
	return value, err
}

// executorAASealedInput creates an immutable offset-independent parser input;
// only these original descriptors are inherited by the trusted compiler child.
func executorAASealedInput(raw []byte) (_ *os.File, result error) {
	fd, err := unix.MemfdCreate("mydocker-AA-input", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "executor-AA-sealed-input")
	defer func() {
		if result != nil {
			result = errors.Join(result, file.Close())
		}
	}()
	if err = unix.Fchmod(fd, 0400); err != nil {
		return nil, err
	}
	if n, err := file.Write(raw); err != nil || n != len(raw) {
		return nil, errors.Join(io.ErrShortWrite, err)
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	seals := unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		return nil, err
	}
	actual, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	if err != nil || actual != seals {
		return nil, errors.Join(errors.New("AppArmor input seals differ"), err)
	}
	return file, nil
}

// ReadExecutorAppArmorKernelFeatures reads and validates the actual kernel's
// securityfs feature tree; no fixture or configured feature string is accepted.
func ReadExecutorAppArmorKernelFeatures() ([]byte, error) {
	var output bytes.Buffer
	entries := 0
	var walk func(string, int) error
	walk = func(path string, depth int) error {
		if depth > 16 {
			return errors.New("AppArmor feature nesting exceeds bound")
		}
		file, err := executorAAOpenKernelPath(path, unix.SECURITYFS_MAGIC, unix.S_IFDIR)
		if err != nil {
			return err
		}
		names, readErr := file.ReadDir(1025)
		closeErr := file.Close()
		if readErr != nil && readErr != io.EOF || closeErr != nil {
			return errors.Join(readErr, closeErr)
		}
		entries += len(names)
		if entries > 1024 || len(names) > 1024 {
			return errors.New("AppArmor feature inventory exceeds bound")
		}
		sort.Slice(names, func(i, j int) bool { return names[i].Name() < names[j].Name() })
		for _, entry := range names {
			name := entry.Name()
			if name == "" || strings.ContainsAny(name, "/{} \t\n\r") || entry.Type()&os.ModeSymlink != 0 {
				return errors.New("invalid AppArmor feature entry")
			}
			target := filepath.Join(path, name)
			output.WriteString(name + " {")
			if entry.IsDir() {
				if err = walk(target, depth+1); err != nil {
					return err
				}
			} else {
				file, err := executorAAOpenKernelPath(target, unix.SECURITYFS_MAGIC, unix.S_IFREG)
				if err != nil {
					return err
				}
				raw, readErr := io.ReadAll(io.LimitReader(file, 65537))
				closeErr := file.Close()
				if readErr != nil || closeErr != nil || len(raw) > 65536 {
					return errors.Join(errors.New("AppArmor feature read differs"), readErr, closeErr)
				}
				output.Write(raw)
			}
			output.WriteString("}\n")
			if output.Len() > 65536 {
				return errors.New("AppArmor feature bytes exceed bound")
			}
		}
		return nil
	}
	if err := walk("/sys/kernel/security/apparmor/features", 0); err != nil {
		return nil, err
	}
	return ReadExecutorAppArmorFeatures(bytes.NewReader(output.Bytes()))
}

// Load compiles and loads exactly once into the fresh owned child namespace,
// then compares both real profile blobs, ABI, modes and this child's revision.
// A short write or Close ambiguity is sticky and is never retried or replaced.
func (owner *ExecutorAppArmorNamespaceOwner) Load(ctx context.Context, compiler *ExecutorAppArmorCompiler, policy ExecutorAppArmorPolicy) (_ ExecutorAppArmorNamespaceOriginal, result error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	var zero ExecutorAppArmorNamespaceOriginal
	defer func() {
		if result != nil {
			owner.unknown = errors.Join(owner.unknown, result)
		}
	}()
	if err := owner.usable(); err != nil {
		return zero, err
	}
	if owner.loaded || compiler == nil {
		return zero, errors.New("AppArmor child load requires fresh owner and pinned compiler")
	}
	if err := policy.Validate(); err != nil {
		return zero, err
	}
	compiled, err := compiler.Compile(ctx, policy)
	if err != nil {
		return zero, fmt.Errorf("AppArmor compile original policy: %w", err)
	}
	before, err := owner.emptyRevision()
	if err != nil {
		return zero, fmt.Errorf("AppArmor observe unloaded namespace: %w", err)
	}
	if before != owner.initialRevision {
		return zero, errors.New("fresh AppArmor child revision changed")
	}
	if err = owner.verifyObjects(); err != nil {
		return zero, err
	}
	file, err := executorAAOpen(owner.child, ".load", unix.O_WRONLY, unix.S_IFREG)
	if err != nil {
		return zero, fmt.Errorf("AppArmor open original load control: %w", err)
	}
	n := 0
	writeErr := executorAAControl(file, func(fd int) error { var e error; n, e = unix.Write(fd, compiled.compiled); return e })
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || n != len(compiled.compiled) {
		return zero, errors.Join(errors.New("AppArmor load effect or closure unknown"), writeErr, closeErr)
	}
	owner.compiled = append([]byte(nil), compiled.compiled...)
	actual, err := owner.snapshot(policy, compiled.compiled, executorAppArmorHash(compiled.features))
	if err != nil {
		return zero, fmt.Errorf("AppArmor observe loaded policy: %w", err)
	}
	if err = executorAARevisionAdvance(before, actual.Revision); err != nil {
		return zero, err
	}
	owner.original = actual
	owner.loaded = true
	return actual, nil
}

// CompiledBytes returns a detached copy only after original loaded evidence is
// established. A hash/blob is never a replacement for this owner's live Verify.
func (owner *ExecutorAppArmorNamespaceOwner) CompiledBytes() (raw []byte, result error) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	defer func() {
		if result != nil {
			owner.unknown = errors.Join(owner.unknown, result)
		}
	}()
	if err := owner.usable(); err != nil {
		return nil, err
	}
	if !owner.loaded {
		return nil, errors.New("AppArmor compilation not loaded")
	}
	actual, err := owner.snapshot(owner.original.Policy, owner.compiled, owner.original.KernelFeaturesSHA256)
	if err != nil {
		return nil, err
	}
	if !executorAAOriginalEqual(actual, owner.original) {
		return nil, errors.New("AppArmor compiled original changed")
	}
	return append([]byte(nil), owner.compiled...), nil
}
