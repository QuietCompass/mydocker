//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/logstore"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
	"mydocker/internal/state"
	"mydocker/internal/strictjson"
)

const rootfulM5WallTimeScope = "M5-attempt-wall-time-v1-increment"
const rootfulM5WallTimeProbePath = "/bin/mydocker-m5-wall-time-probe"
const rootfulM5WallTimeLimit int64 = 45000

// rootfulM5WallTimeEnvironment retains explicit run identity and all fresh roots without asserting any timer result.
type rootfulM5WallTimeEnvironment rootfulM5QuotaEnvironment

// TestRootfulM5WallTimeAcceptance exercises three serial timed Attempts only after read-only disposable-VM gates; it makes no OS-crash, reboot, performance or complete-M5 claim.
func TestRootfulM5WallTimeAcceptance(t *testing.T) {
	if value := os.Getenv("MYDOCKER_ROOTFUL_M5_WALL_TIME"); value == "" {
		t.Skip("wall-time acceptance requires its explicit disposable-VM opt-in")
	} else if value != "1" {
		t.Fatal("MYDOCKER_ROOTFUL_M5_WALL_TIME must equal 1")
	}
	env, manager := preflightRootfulM5(t)
	identity := preflightRootfulM5WallTime(t, env)
	for _, p := range []string{identity.RunRoot, identity.RuntimeRoot} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeRootfulM5OutputEvidence(t, identity.RunRoot, "environment", identity)
	probe, removeProbe := prepareRootfulM5WallTimeProbe(t, env, identity.RunRoot)
	for _, test := range []struct{ name, mode string }{{"natural_exit_before_deadline", "n"}, {"timeout_descendants_while_daemon_closed", "d"}, {"quota_flood_timeout_and_finalization", "q"}} {
		if !t.Run(test.name, func(t *testing.T) { runRootfulM5WallTime(t, env, identity, manager, test.mode, probe) }) {
			return
		}
	}
	if err := removeProbe(); err != nil {
		t.Fatal(err)
	}
	if err := requireEmptyRootfulCgroupRoot(env.CgroupRoot); err != nil {
		t.Fatal(err)
	}
	assertRootfulM5QuotaMountsAbsent(t, env.WorkRoot, identity.RunRoot, "mountinfo-final.raw")
	captureRootfulM5WallTimeProcesses(t, context.Background(), identity.RunRoot, env.Shim)
	final := preflightRootfulM5WallTimeIdentity(t, env)
	if final != identity {
		t.Fatal("VM/run identity changed")
	}
	writeRootfulM5OutputEvidence(t, identity.RunRoot, "environment-final", final)
	writeRootfulM5OutputEvidence(t, identity.RunRoot, "summary", map[string]any{"scope": rootfulM5WallTimeScope, "scenarios": []string{"natural_exit_before_deadline", "timeout_descendants_while_daemon_closed", "quota_flood_timeout_and_finalization"}, "sandbox_count": 3, "container_count": 3, "attempt_count": 3, "wall_time_limit_ms": rootfulM5WallTimeLimit, "m5_complete": false, "hostile_workload_ready": false, "performance_claim": false, "os_crash_verified": false, "reboot_verified": false})
	t.Logf("M5_WALL_TIME_FINAL_CLEAN %s", rootfulM5WallTimeScope)
}

// preflightRootfulM5WallTimeIdentity binds the declared immutable candidate and run to actual QEMU DMI and boot identity without mutating the machine.
func preflightRootfulM5WallTimeIdentity(t *testing.T, env rootfulTestEnvironment) rootfulM5WallTimeEnvironment {
	t.Helper()
	v := rootfulM5WallTimeEnvironment{RunID: os.Getenv("MYDOCKER_WALL_TIME_RUN_ID"), Candidate: os.Getenv("MYDOCKER_WALL_TIME_CANDIDATE_COMMIT"), EnvironmentID: os.Getenv("MYDOCKER_WALL_TIME_ENVIRONMENT_ID"), VMUUID: os.Getenv("MYDOCKER_WALL_TIME_VM_UUID"), WorkRoot: env.WorkRoot, CgroupRoot: env.CgroupRoot, Rootfs: env.Rootfs, Shim: env.Shim}
	id := regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,127}$`)
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	if !id.MatchString(v.RunID) || !id.MatchString(v.EnvironmentID) || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(v.Candidate) || !uuid.MatchString(v.VMUUID) || v.VMUUID == "00000000-0000-0000-0000-000000000000" {
		t.Fatal("wall-time acceptance requires explicit canonical run/environment/candidate/VM identity")
	}
	v.DMIVendor = readRootfulM5WorkspaceText(t, "/sys/class/dmi/id/sys_vendor")
	v.DMIProduct = readRootfulM5WorkspaceText(t, "/sys/class/dmi/id/product_name")
	v.DMIUUID = readRootfulM5WorkspaceText(t, "/sys/class/dmi/id/product_uuid")
	v.BootID = strings.TrimSpace(readRootfulM5WorkspaceText(t, "/proc/sys/kernel/random/boot_id"))
	if strings.ToLower(strings.TrimSpace(v.DMIUUID)) != v.VMUUID || !strings.Contains(strings.ToLower(v.DMIVendor), "qemu") || !strings.Contains(strings.ToLower(v.DMIProduct), "standard pc") || !uuid.MatchString(v.BootID) {
		t.Fatal("wall-time actual disposable VM identity differs")
	}
	v.RunRoot = filepath.Join(env.WorkRoot, "m5t-run-"+v.RunID)
	v.RuntimeRoot = filepath.Join(env.WorkRoot, "r5t")
	return v
}

// preflightRootfulM5WallTime rejects every reserved path, existing mount and oversized socket before any mkdir, chown or compilation.
func preflightRootfulM5WallTime(t *testing.T, env rootfulTestEnvironment) rootfulM5WallTimeEnvironment {
	t.Helper()
	v := preflightRootfulM5WallTimeIdentity(t, env)
	paths := []string{v.RunRoot, v.RuntimeRoot, filepath.Join(env.Rootfs, strings.TrimPrefix(rootfulM5WallTimeProbePath, "/"))}
	for _, mode := range []string{"n", "d", "q"} {
		paths = append(paths, filepath.Join(env.Rootfs, "m5t-"+v.RunID+"-"+mode))
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("wall-time fixture must be fresh: %s: %v", path, err)
		}
	}
	if len(filepath.Join(v.RuntimeRoot, "n", "owners", strings.Repeat("a", 64), "control.sock")) >= 108 {
		t.Fatal("wall-time runtime root exceeds UNIX socket bound")
	}
	raw := readRootfulM5WorkspaceText(t, "/proc/self/mountinfo")
	for _, m := range parseRootfulM5WorkspaceMountInfo(t, raw) {
		if strings.HasPrefix(m.target, env.WorkRoot+"/") {
			t.Fatalf("pre-existing WorkRoot mount: %s", m.target)
		}
	}
	return v
}

// prepareRootfulM5WallTimeProbe builds the fixed static fixture only in an opted-in VM and removes only the original installed inode and bytes after successful cleanup.
func prepareRootfulM5WallTimeProbe(t *testing.T, env rootfulTestEnvironment, root string) (rootfulM5WallTimeInstalledExecutable, func() error) {
	t.Helper()
	source, binaryPath := filepath.Join(root, "m5-wall-time-probe.go"), filepath.Join(root, "m5-wall-time-probe")
	writeRootfulM5QuotaRaw(t, root, "m5-wall-time-probe.go", []byte(rootfulM5WallTimeProbeSource))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", binaryPath, source)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "CGO_ENABLED=") && !strings.HasPrefix(v, "GOTOOLCHAIN=") {
			command.Env = append(command.Env, v)
		}
	}
	command.Env = append(command.Env, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	output, err := command.CombinedOutput()
	writeRootfulM5QuotaRaw(t, root, "probe-build.raw", output)
	if err != nil {
		t.Fatalf("build wall-time probe: %v", err)
	}
	if err := requireRootOwnedRegular(binaryPath, true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(env.Rootfs, strings.TrimPrefix(rootfulM5WallTimeProbePath, "/"))
	if err := requireNoSymlinkTraversal(filepath.Dir(installed), "wall-time probe parent"); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(installed, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0755)
	if err != nil {
		t.Fatal(err)
	}
	writeOpen := true
	t.Cleanup(func() {
		if writeOpen {
			if err := f.Close(); err != nil {
				t.Error("close failed probe installation", err)
			}
		}
	})
	n, writeErr := f.Write(raw)
	if n != len(raw) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, f.Chmod(0755), f.Sync()); err != nil {
		t.Fatal(err)
	}
	if err := requireRootOwnedRegular(installed, true); err != nil {
		t.Fatal(err)
	}
	retained, probe, err := retainRootfulM5WallTimeInstalledProbe(f, installed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := retained.Close(); err != nil {
			t.Error("close original installed probe", err)
		}
	})
	if probe.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) || probe.Stat.Uid != 0 || probe.Stat.Gid != 0 {
		t.Fatal("installed probe bytes or owner differ")
	}
	info, err := retained.Stat()
	if err != nil {
		t.Fatal(err)
	}
	// The installation FD is writable. It must be closed before any exec,
	// or Linux deny_write_access would correctly return ETXTBSY.
	writeOpen = false
	if err := f.Close(); err != nil {
		t.Fatal("close probe installation writer before execution", err)
	}
	writeRootfulM5OutputEvidence(t, root, "probe-installed", probe)
	writeRootfulM5OutputEvidence(t, root, "probe-hashes", map[string]string{"source_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(rootfulM5WallTimeProbeSource))), "binary_sha256": fmt.Sprintf("%x", sha256.Sum256(raw))})
	return probe, func() error {
		current, e := os.Lstat(installed)
		if e != nil || !os.SameFile(info, current) {
			return errors.Join(errors.New("wall-time probe replaced; refusing cleanup"), e)
		}
		b, e := os.ReadFile(installed)
		if e != nil || !bytes.Equal(b, raw) {
			return errors.Join(errors.New("wall-time probe bytes replaced"), e)
		}
		return os.Remove(installed)
	}
}

// rootfulM5WallTimeInstalledExecutable preserves the original installed inode and content, independently of namespace-relative procfs link text.
type rootfulM5WallTimeInstalledExecutable struct {
	Path   string         `json:"path"`
	Stat   syscall.Stat_t `json:"stat"`
	SHA256 string         `json:"sha256"`
}

// rootfulM5WallTimeExecutableReadback retains a proc executable's raw link and same-descriptor file facts for offline ownership checks.
type rootfulM5WallTimeExecutableReadback struct {
	Link   string         `json:"link"`
	Stat   syscall.Stat_t `json:"stat"`
	SHA256 string         `json:"sha256"`
}

// rootfulM5WallTimeExecutableEvidence binds both live proc readbacks to the single installation retained throughout the suite.
type rootfulM5WallTimeExecutableEvidence struct {
	Installed rootfulM5WallTimeInstalledExecutable `json:"installed"`
	Before    rootfulM5WallTimeExecutableReadback  `json:"before"`
	After     rootfulM5WallTimeExecutableReadback  `json:"after"`
}

// rootfulM5WallTimeExecutableOps confines ordinary fixture injection to reading an executable link and opening its file; production uses os operations.
type rootfulM5WallTimeExecutableOps struct {
	readlink func(string) (string, error)
	open     func(string) (*os.File, error)
}

// sameRootfulM5WallTimeExecutableFile compares stable file identity and permissions while allowing diagnostic atime to advance.
func sameRootfulM5WallTimeExecutableFile(a, b syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Size == b.Size && a.Nlink == b.Nlink
}

// readRootfulM5WallTimeExecutableFile hashes only one held regular descriptor, bounds the read and rejects identity or content-timestamp changes during it; the caller retains and closes the descriptor.
func readRootfulM5WallTimeExecutableFile(file *os.File) (syscall.Stat_t, string, error) {
	if file == nil {
		return syscall.Stat_t{}, "", errors.New("missing executable descriptor")
	}
	before, err := file.Stat()
	if err != nil {
		return syscall.Stat_t{}, "", err
	}
	stat, ok := before.Sys().(*syscall.Stat_t)
	if !ok || stat.Mode != syscall.S_IFREG|0755 || stat.Ino == 0 || stat.Nlink != 1 || stat.Size <= 0 || stat.Size > 32<<20 {
		return syscall.Stat_t{}, "", errors.New("executable is not a bounded single-link regular 0755 file")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, stat.Size+1))
	if err != nil || n != stat.Size {
		return syscall.Stat_t{}, "", errors.Join(errors.New("executable read differs from original size"), err)
	}
	after, err := file.Stat()
	if err != nil {
		return syscall.Stat_t{}, "", err
	}
	last, ok := after.Sys().(*syscall.Stat_t)
	if !ok || !sameRootfulM5WallTimeExecutableFile(*stat, *last) || stat.Mtim != last.Mtim || stat.Ctim != last.Ctim {
		return syscall.Stat_t{}, "", errors.New("executable changed during descriptor read")
	}
	return *last, hex.EncodeToString(hash.Sum(nil)), nil
}

// retainRootfulM5WallTimeInstalledProbe opens a read-only retained FD while the original installation FD still pins its inode, rejecting pathname replacement; the caller must close the writer before executing the probe.
func retainRootfulM5WallTimeInstalledProbe(writer *os.File, path string) (retained *os.File, result rootfulM5WallTimeInstalledExecutable, resultErr error) {
	original, digest, err := readRootfulM5WallTimeExecutableFile(writer)
	if err != nil {
		return nil, result, err
	}
	retained, err = os.OpenFile(path, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, result, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, retained.Close())
			retained = nil
			result = rootfulM5WallTimeInstalledExecutable{}
		}
	}()
	stat, actual, err := readRootfulM5WallTimeExecutableFile(retained)
	if err != nil {
		return retained, result, err
	}
	installed := rootfulM5WallTimeInstalledExecutable{Path: path, Stat: original, SHA256: digest}
	if err := validateRootfulM5WallTimeExecutable(installed, rootfulM5WallTimeExecutableReadback{Stat: stat, SHA256: actual}); err != nil {
		return retained, result, err
	}
	info, err := writer.Stat()
	if err != nil {
		return retained, result, err
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, current) {
		return retained, result, errors.Join(errors.New("original installed probe pathname was replaced"), err)
	}
	return retained, installed, nil
}

// readRootfulM5WallTimeExecutable reads the proc magic link around an opened executable descriptor without requiring its text to equal the host installation path; all close errors invalidate the observation.
func readRootfulM5WallTimeExecutable(ops rootfulM5WallTimeExecutableOps, path string) (result rootfulM5WallTimeExecutableReadback, resultErr error) {
	if ops.readlink == nil || ops.open == nil {
		return result, errors.New("missing executable read operations")
	}
	link, err := ops.readlink(path)
	if err != nil {
		return result, err
	}
	if len(link) > 4096 || !filepath.IsAbs(link) || filepath.Clean(link) != link || link == "/" || strings.ContainsAny(link, "\x00\r\n") || strings.HasSuffix(link, " (deleted)") {
		return result, errors.New("invalid executable proc link")
	}
	file, err := ops.open(path)
	if err != nil {
		return result, err
	}
	if file == nil {
		return result, errors.New("missing opened executable")
	}
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			result = rootfulM5WallTimeExecutableReadback{}
		}
	}()
	stat, digest, err := readRootfulM5WallTimeExecutableFile(file)
	if err != nil {
		return result, err
	}
	after, err := ops.readlink(path)
	if err != nil || after != link {
		return result, errors.Join(errors.New("executable proc link changed during read"), err)
	}
	return rootfulM5WallTimeExecutableReadback{Link: link, Stat: stat, SHA256: digest}, nil
}

// validateRootfulM5WallTimeExecutable requires the original installed inode and bytes, never adopting an arbitrary executable merely because procfs reports it.
func validateRootfulM5WallTimeExecutable(installed rootfulM5WallTimeInstalledExecutable, current rootfulM5WallTimeExecutableReadback) error {
	if !filepath.IsAbs(installed.Path) || filepath.Clean(installed.Path) != installed.Path || installed.Path == "/" || installed.Stat.Mode != syscall.S_IFREG|0755 || installed.Stat.Ino == 0 || installed.Stat.Nlink != 1 || installed.Stat.Size <= 0 || installed.Stat.Size > 32<<20 {
		return errors.New("invalid original installed executable")
	}
	if !sameRootfulM5WallTimeExecutableFile(installed.Stat, current.Stat) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(installed.SHA256) || current.SHA256 != installed.SHA256 {
		return errors.New("proc executable differs from original installed inode or bytes")
	}
	return nil
}

// captureRootfulM5WallTimeProbeHandle validates file ownership first, then lets the production pidfd helper bind the actual proc link and exact original Attempt cgroup; failures return no handle.
func captureRootfulM5WallTimeProbeHandle(ctx context.Context, processOps isolation.Ops, fsOps rootfulM5WallTimeExecutableOps, pid int, cgroup string, installed rootfulM5WallTimeInstalledExecutable) (*isolation.ProcessHandle, rootfulM5WallTimeExecutableReadback, error) {
	if err := ctx.Err(); err != nil {
		return nil, rootfulM5WallTimeExecutableReadback{}, err
	}
	before, err := readRootfulM5WallTimeExecutable(fsOps, fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return nil, rootfulM5WallTimeExecutableReadback{}, err
	}
	if err := validateRootfulM5WallTimeExecutable(installed, before); err != nil {
		return nil, rootfulM5WallTimeExecutableReadback{}, err
	}
	owner := isolation.ProcessOwner{CgroupPath: cgroup, Executable: before.Link}
	handle, err := isolation.CaptureProcessHandle(ctx, processOps, pid, owner)
	if err != nil {
		return nil, rootfulM5WallTimeExecutableReadback{}, err
	}
	return handle, before, nil
}

// finishRootfulM5WallTimeProbeHandle brackets the second same-file read with production pidfd verification and closes the handle on every path; errors discard the entire executable proof.
func finishRootfulM5WallTimeProbeHandle(ctx context.Context, fsOps rootfulM5WallTimeExecutableOps, pid int, handle *isolation.ProcessHandle, installed rootfulM5WallTimeInstalledExecutable, before rootfulM5WallTimeExecutableReadback) (result rootfulM5WallTimeExecutableEvidence, resultErr error) {
	defer func() {
		resultErr = errors.Join(resultErr, handle.Close())
		if resultErr != nil {
			result = rootfulM5WallTimeExecutableEvidence{}
		}
	}()
	evidence, err := handle.Evidence()
	if err != nil || evidence.PID != pid || evidence.Executable != before.Link {
		return result, errors.Join(errors.New("executable proof differs from captured process"), err)
	}
	if err := handle.Verify(ctx); err != nil {
		return result, err
	}
	after, err := readRootfulM5WallTimeExecutable(fsOps, fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return result, err
	}
	if err := errors.Join(validateRootfulM5WallTimeExecutable(installed, before), validateRootfulM5WallTimeExecutable(installed, after)); err != nil {
		return result, err
	}
	if before.Link != after.Link {
		return result, errors.New("executable proc link changed across pidfd verification")
	}
	if err := handle.Verify(ctx); err != nil {
		return result, err
	}
	return rootfulM5WallTimeExecutableEvidence{Installed: installed, Before: before, After: after}, nil
}

// rootfulM5WallTimeProbeSource emits fixed bytes, proves live adoption, and accepts a nonce only in the natural scenario; its distinct timeout is solely a failing fixture bound.
const rootfulM5WallTimeProbeSource = `package main
import("encoding/json";"errors";"fmt";"io";"os";"os/exec";"path/filepath";"time")
// fail keeps fixture failures distinct from natural exit23 and the kernel's SIGKILL.
func fail(e error){fmt.Fprintln(os.Stderr,"M5_WALL_TIME_FAILURE",e);os.Exit(91)}
// write preserves every byte across short pipe or file writes.
func write(f *os.File,b []byte){for len(b)>0{n,e:=f.Write(b);if e!=nil{fail(e)};if n==0{fail(io.ErrShortWrite)};b=b[n:]}}
// emit generates fixed binary stream content independently of runtime frame boundaries.
func emit(f *os.File,n,seed int){b:=make([]byte,32768);for offset:=0;offset<n;{size:=len(b);if size>n-offset{size=n-offset};for i:=0;i<size;i++{b[i]=byte((offset+i)*31+seed)};write(f,b[:size]);offset+=size}}
// spawn inherits both output streams so all descendants must exit for a final drain proof.
func spawn(role,mode,root,nonce string)*exec.Cmd{c:=exec.Command(os.Args[0],role,mode,root,nonce);c.Stdout=os.Stdout;c.Stderr=os.Stderr;if e:=c.Start();e!=nil{fail(e)};return c}
// publish uses an exclusive temporary name and durable atomic link for complete readback facts.
func publish(role,mode,root,nonce string,n,m int){groups,e:=os.Getgroups();if e!=nil{fail(e)};if groups==nil{groups=[]int{}};status,e:=os.ReadFile("/proc/self/status");if e!=nil{fail(e)};facts:=map[string]any{"schema_version":1,"role":role,"mode":mode,"nonce":nonce,"uid":os.Getuid(),"euid":os.Geteuid(),"gid":os.Getgid(),"egid":os.Getegid(),"groups":groups,"pid":os.Getpid(),"ppid":os.Getppid(),"stdout_written":n,"stderr_written":m,"status":string(status)};raw,e:=json.Marshal(facts);if e!=nil{fail(e)};temp:=filepath.Join(root,"."+role);f,e:=os.OpenFile(temp,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if e!=nil{fail(e)};write(f,append(raw,'\n'));if e:=errors.Join(f.Sync(),f.Close());e!=nil{fail(e)};if e:=os.Link(temp,filepath.Join(root,role+".json"));e!=nil{fail(e)};if e:=os.Remove(temp);e!=nil{fail(e)};d,e:=os.Open(root);if e!=nil{fail(e)};if e:=errors.Join(d.Sync(),d.Close());e!=nil{fail(e)}}
// main's child and adopted grandchild outlive their spawning parent and may stop only through the PID1 execution deadline, never a public Kill in a passing test.
func main(){if len(os.Args)!=5{fail(errors.New("role mode root nonce required"))};role,mode,root,nonce:=os.Args[1],os.Args[2],os.Args[3],os.Args[4];if os.Getuid()!=65532||os.Geteuid()!=65532||os.Getgid()!=65532||os.Getegid()!=65532{fail(errors.New("restricted credentials missing"))};if mode!="n"&&mode!="d"&&mode!="q"{fail(errors.New("invalid mode"))};bound:=time.Now().Add(3*time.Minute);if role=="adopter"{spawn("adopted",mode,root,nonce);os.Exit(0)};if role=="adopted"{for os.Getppid()!=1{if time.Now().After(bound){fail(errors.New("adoption failed"))};time.Sleep(10*time.Millisecond)}}else if role!="main"&&role!="background"{fail(errors.New("invalid role"))};n,m:=0,0;if role=="main"{if mode!="n"{spawn("background",mode,root,nonce);if e:=spawn("adopter",mode,root,nonce).Wait();e!=nil{fail(e)}};n,m=8193,4097;if mode=="q"{n,m=8<<20,8<<20};emit(os.Stdout,n,7);emit(os.Stderr,m,199)};publish(role,mode,root,nonce,n,m);for{if mode=="n"{b,e:=os.ReadFile(filepath.Join(root,"release"));if e==nil{if string(b)!=nonce+"\n"{fail(errors.New("release nonce differs"))};os.Exit(23)};if !errors.Is(e,os.ErrNotExist){fail(e)}};if time.Now().After(bound){fail(errors.New("fixture timeout; deadline enforcement failed"))};time.Sleep(25*time.Millisecond)}}
`

// rootfulM5WallTimeFacts is an independent non-root fixture marker, not a runtime-produced supervision result.
type rootfulM5WallTimeFacts struct {
	SchemaVersion uint32 `json:"schema_version"`
	Role          string `json:"role"`
	Mode          string `json:"mode"`
	Nonce         string `json:"nonce"`
	UID           int    `json:"uid"`
	EUID          int    `json:"euid"`
	GID           int    `json:"gid"`
	EGID          int    `json:"egid"`
	Groups        []int  `json:"groups"`
	PID           int    `json:"pid"`
	PPID          int    `json:"ppid"`
	StdoutWritten int    `json:"stdout_written"`
	StderrWritten int    `json:"stderr_written"`
	Status        string `json:"status"`
}

// validateRootfulM5WallTimeFacts ties one complete marker to its exact scenario, role, nonce, restricted identity and expected fixed stream totals.
func validateRootfulM5WallTimeFacts(v rootfulM5WallTimeFacts, role, mode, nonce string) error {
	if (mode != "n" && mode != "d" && mode != "q") || (role != "main" && role != "background" && role != "adopted") || (mode == "n" && role != "main") {
		return errors.New("unknown fixture mode/role")
	}
	n, m := 0, 0
	if role == "main" {
		n, m = 8193, 4097
		if mode == "q" {
			n, m = 8<<20, 8<<20
		}
	}
	if v.SchemaVersion != 1 || v.Role != role || v.Mode != mode || v.Nonce != nonce || v.UID != 65532 || v.EUID != 65532 || v.GID != 65532 || v.EGID != 65532 || v.Groups == nil || len(v.Groups) != 0 || v.PID <= 1 || v.PPID <= 0 || v.StdoutWritten != n || v.StderrWritten != m {
		return errors.New("fixture identity/role/output differs")
	}
	if (role == "main" || role == "adopted") && v.PPID != 1 {
		return errors.New("fixture did not observe PID1 parenting")
	}
	for _, field := range []string{"NoNewPrivs:\t1", "Seccomp:\t2", "CapEff:\t0000000000000000"} {
		if !strings.Contains(v.Status, field) {
			return errors.New("fixture lacks restricted readback")
		}
	}
	return nil
}

// waitRootfulM5WallTimeFacts waits for complete exclusive markers under a single failure budget; elapsed milliseconds never count as behavioral success.
func waitRootfulM5WallTimeFacts(t *testing.T, ctx context.Context, fixture, root, mode, nonce string) (map[string]rootfulM5WallTimeFacts, map[string][]byte) {
	t.Helper()
	facts := map[string]rootfulM5WallTimeFacts{}
	raws := map[string][]byte{}
	roles := []string{"main"}
	if mode != "n" {
		roles = append(roles, "background", "adopted")
	}
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for len(facts) != len(roles) {
		for _, role := range roles {
			if _, ok := facts[role]; ok {
				continue
			}
			raw, err := readRootfulM5QuotaFixture(filepath.Join(fixture, role+".json"), 65532, 0600)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			var v rootfulM5WallTimeFacts
			if err := strictjson.Decode(raw, &v); err != nil {
				t.Fatal(err)
			}
			if err := validateRootfulM5WallTimeFacts(v, role, mode, nonce); err != nil {
				t.Fatal(err)
			}
			facts[role] = v
			raws[role+".json"] = raw
			writeRootfulM5QuotaRaw(t, root, role+"-ready.raw.json", raw)
		}
		if len(facts) != len(roles) {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-tick.C:
			}
		}
	}
	if mode != "n" && facts["background"].PPID != facts["main"].PID {
		t.Fatal("background child was not owned by main workload")
	}
	return facts, raws
}

// runRootfulM5WallTime creates one public Attempt, replays only its original Start, and independently observes final state after supervisor enforcement and optional daemon absence.
func runRootfulM5WallTime(t *testing.T, env rootfulTestEnvironment, identity rootfulM5WallTimeEnvironment, manager *cgroupv2.Manager, mode string, probe rootfulM5WallTimeInstalledExecutable) {
	t.Helper()
	root := filepath.Join(identity.RunRoot, mode)
	runtimeRoot := filepath.Join(identity.RuntimeRoot, mode)
	for _, p := range []string{root, filepath.Join(root, "state"), runtimeRoot} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	fixtureName := "m5t-" + identity.RunID + "-" + mode
	fixture := filepath.Join(env.Rootfs, fixtureName)
	if err := os.Mkdir(fixture, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(fixture, 65532, 65532); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fixture, 0700); err != nil {
		t.Fatal(err)
	}
	fixtureInfo, err := os.Lstat(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		t.Fatal(err)
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	cfg := daemonConfig{statePath: filepath.Join(root, "state", "state.json"), runtimeRoot: runtimeRoot, socketPath: filepath.Join(runtimeRoot, "api.sock"), cgroupRoot: env.CgroupRoot, shimPath: env.Shim, shutdown: 10 * time.Second, preparedRootFS: map[provider.OpaqueID]isolation.RootfsConfig{rootfulSourceID: {AllowedRoot: filepath.Dir(env.Rootfs), Rootfs: env.Rootfs}}}
	h := &rootfulDaemonHarness{config: cfg, requestTimeout: rootfulM5RequestTimeout, args: []string{"--state", cfg.statePath, "--runtime-root", runtimeRoot, "--socket", cfg.socketPath, "--cgroup-root", env.CgroupRoot, "--shim", env.Shim, "--prepared-rootfs", string(rootfulSourceID) + "=" + env.Rootfs, "--shutdown-timeout", cfg.shutdown.String()}}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	prefix := "m5t-" + mode
	s := &rootfulM5Scenario{harness: h, ctx: ctx, ops: rootfulScenarioOperations(prefix), sandbox: "sandbox-" + prefix, container: "container-" + prefix, attempt: "attempt-" + prefix}
	t.Cleanup(func() { cleanupRootfulScenario(h, s.sandbox, s.container, s.ops, &s.cleaned) })
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	n := rootfulM5WallTimeLimit
	limits := v1.ResourceLimits{WallTimeLimitMilliseconds: &n}
	if mode == "q" {
		quota := rootfulM5QuotaLimit
		limits.OutputSpoolLimitBytes = &quota
	}
	sb, err := h.Client().CreateSandbox(ctx, s.ops.createSandbox, v1.CreateSandboxRequest{SandboxID: s.sandbox, Spec: v1.SandboxSpec{Hostname: prefix, Network: v1.NetworkIntent{Mode: "none"}, Resources: v1.Resources{Limits: limits}}})
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "sandbox-created", sb)
	s.process = v1.ProcessSpec{Argv: []string{rootfulM5WallTimeProbePath, "main", mode, "/" + fixtureName, nonce}, WorkingDirectory: "/", Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}
	request := v1.CreateContainerRequest{ContainerID: s.container, AttemptID: s.attempt, RootFS: string(rootfulSourceID), Process: s.process}
	writeRootfulM5OutputEvidence(t, root, "request", request)
	created, err := h.Client().CreateContainer(ctx, s.ops.createContainer, s.sandbox, request)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "created", created)
	pair := captureRootfulM5WallTimeState(t, s, root, "created", false)
	history, held, config := captureRootfulM5WallTimeOwners(t, s, root, pair)
	started, err := startM5Container(ctx, h.Client().StartContainer, s.ops.startContainer, s.container, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "started", started)
	facts, raws := waitRootfulM5WallTimeFacts(t, ctx, fixture, root, mode, nonce)
	anchor, anchorRaw := captureRootfulM5WallTimeArmed(t, s, root, config, history[1].process, "armed")
	retainRootfulM5WallTimeHistory(t, root, "init-armed", &history[1], filepath.Join(filepath.Dir(config.TerminalPath), shim.WallTimeAnchorFilename))
	descendants := captureRootfulM5WallTimeDescendants(t, s, env, root, history[1].process, anchor.Binding.Clock, facts, nonce, mode, "/"+fixtureName, probe)
	replay, err := startM5Container(ctx, h.Client().StartContainer, s.ops.startContainer, s.container, t.Logf)
	if err != nil || !reflect.DeepEqual(replay, started) {
		t.Fatalf("Start transport replay changed original response: %v", err)
	}
	writeRootfulM5OutputEvidence(t, root, "started-replay", replay)
	assertRootfulM5WallTimeOriginal(t, config, history[1], anchorRaw)
	captureRootfulM5WallTimeState(t, s, root, "armed", false)
	if mode == "q" {
		ready := rootfulM5QuotaReady{facts: rootfulM5QuotaFacts{Mode: "t", StdoutWritten: facts["main"].StdoutWritten, StderrWritten: facts["main"].StderrWritten}}
		active := waitRootfulM5QuotaActive(t, s, root, "t", ready)
		captureRootfulM5QuotaActiveLog(t, s, root, active)
		if active.Completion.Status.State != v1.QuotaLogTruncatedUnsealed {
			t.Fatal("flood did not truncate while execution remained alive")
		}
	}
	if mode == "n" {
		raws["release"] = publishRootfulM5WallTimeRelease(t, fixture, root, nonce)
	}
	if mode == "d" {
		if err := h.Stop(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(cfg.socketPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("daemon socket remains", err)
		}
		closedAnchor, closedRaw := captureRootfulM5WallTimeArmed(t, s, root, config, history[1].process, "daemon-closed-armed")
		if !reflect.DeepEqual(closedAnchor, anchor) || !bytes.Equal(closedRaw, anchorRaw) {
			t.Fatal("daemon shutdown changed the original execution deadline")
		}
		if _, err := os.Lstat(config.TerminalPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("execution already ended before the daemon-closed observation", err)
		}
		writeRootfulM5OutputEvidence(t, root, "daemon-closed", map[string]any{"original_init": history[1].process, "anchor": anchor, "scope": "daemon_instance_closed_same_host_process"})
	}
	terminal := waitRootfulM5WallTimeTerminal(t, ctx, root, config, anchor, mode)
	for _, p := range descendants {
		if err := requireRootfulM5ProcessAbsent("/proc", p); err != nil {
			t.Fatal(err)
		}
	}
	if mode == "d" {
		if err := h.Start(ctx); err != nil {
			t.Fatal(err)
		}
	}
	wait := waitRootfulM5Output(t, s, root, "terminal")
	if err := validateRootfulM5WallTimeFinal(config, anchor, terminal, wait.Container.Status.Outcome, mode); err != nil {
		t.Fatal(err)
	}
	assertRootfulM5WallTimeOriginal(t, config, history[1], anchorRaw)
	finalOutput := captureRootfulM5WallTimeOutput(t, s, root, config, terminal, mode, facts["main"], "final")
	captureRootfulM5WallTimeState(t, s, root, "stopped", false)
	for _, path := range []string{config.TerminalPath, config.LogPath, filepath.Join(filepath.Dir(config.TerminalPath), shim.WallTimeAnchorFilename)} {
		retainRootfulM5WallTimeHistory(t, root, "init-final", &history[1], path)
	}
	if err := h.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	replay, err = startM5Container(ctx, h.Client().StartContainer, s.ops.startContainer, s.container, t.Logf)
	if err != nil || !reflect.DeepEqual(replay, started) {
		t.Fatalf("terminal Start replay did not retain original snapshot: %v", err)
	}
	writeRootfulM5OutputEvidence(t, root, "stopped-start-replay", replay)
	current, err := h.Client().GetContainer(ctx, s.container)
	if err != nil || !reflect.DeepEqual(current.Container.Status.Outcome, wait.Container.Status.Outcome) {
		t.Fatal("Stopped reopen changed independent final outcome", err)
	}
	writeRootfulM5OutputEvidence(t, root, "stopped-reopened", current)
	reopenedOutput := captureRootfulM5WallTimeOutput(t, s, root, config, terminal, mode, facts["main"], "reopened")
	if !reflect.DeepEqual(finalOutput, reopenedOutput) {
		t.Fatal("Stopped reopen changed final output")
	}
	assertRootfulM5WallTimeOriginal(t, config, history[1], anchorRaw)
	captureRootfulM5WallTimeState(t, s, root, "reopened", false)
	finishRootfulM5WallTime(t, s, manager, root, history, held)
	removeRootfulM5WallTimeFixture(t, fixture, root, fixtureInfo, raws, nonce)
}

// captureRootfulM5WallTimeState retains exact current state bytes and validates the timed scenario resource graph after the shared envelope check.
func captureRootfulM5WallTimeState(t *testing.T, s *rootfulM5Scenario, root, label string, empty bool) state.ContainerAttemptRecord {
	t.Helper()
	raw, _, err := readRootfulM5HistoryFile(s.harness.config.statePath)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := decodeRootfulCurrentState(raw)
	if err != nil {
		t.Fatal(err)
	}
	var pairs []state.ContainerAttemptRecord
	var sandboxes []state.SandboxRecord
	if err := strictjson.Decode(fields["container_attempts"], &pairs); err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Decode(fields["sandboxes"], &sandboxes); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"images", "network_allocations", "workspaces", "workspace_attachments"} {
		var values []json.RawMessage
		if err := strictjson.Decode(fields[name], &values); err != nil || len(values) != 0 {
			t.Fatalf("unexpected %s resource: %v", name, err)
		}
	}
	writeRootfulM5QuotaRaw(t, root, label+"-state.json", raw)
	if empty {
		if len(pairs) != 0 || len(sandboxes) != 0 {
			t.Fatal("final state still contains runtime resources")
		}
		return state.ContainerAttemptRecord{}
	}
	if len(pairs) != 1 || len(sandboxes) != 1 || string(pairs[0].ContainerAttempt.Container.ID) != s.container || string(pairs[0].ContainerAttempt.Attempt.ID) != s.attempt || string(sandboxes[0].Sandbox.ID) != s.sandbox || pairs[0].ContainerAttempt.Container.Spec.Limits.WallTimeLimitMilliseconds == nil || *pairs[0].ContainerAttempt.Container.Spec.Limits.WallTimeLimitMilliseconds != rootfulM5WallTimeLimit {
		t.Fatal("raw state lost canonical wall-time resource binding")
	}
	return pairs[0]
}

// finishRootfulM5WallTime invokes only public inverses after independently observed natural deadline termination; held owned namespaces prevent reuse while final inventories prove absence.
func finishRootfulM5WallTime(t *testing.T, s *rootfulM5Scenario, manager *cgroupv2.Manager, root string, history []rootfulM5OwnerHistory, held []*rootfulM5QuotaHeldNamespace) {
	t.Helper()
	c := s.harness.Client()
	deleted, err := c.DeleteContainer(s.ctx, s.ops.deleteContainer, s.container)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "container-deleted", deleted)
	stopped, err := c.StopSandbox(s.ctx, s.ops.stopSandbox, s.sandbox)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "sandbox-stopped", stopped)
	removed, err := c.DeleteSandbox(s.ctx, s.ops.deleteSandbox, s.sandbox)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "sandbox-deleted", removed)
	listed, err := c.ListSandboxes(s.ctx)
	if err != nil || len(listed.Sandboxes) != 0 {
		t.Fatalf("Sandbox residue: %v", err)
	}
	writeRootfulM5OutputEvidence(t, root, "sandboxes-final", listed)
	assertRootfulOperationEvents(t, c, s.ops.required(false))
	for _, id := range s.ops.required(false) {
		op, err := c.GetOperation(s.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5OutputEvidence(t, root, id, op)
	}
	var after v1.ResumeToken
	for pageIndex := 0; ; pageIndex++ {
		events, err := c.Events(s.ctx, after, 500)
		if err != nil {
			t.Fatal(err)
		}
		writeRootfulM5OutputEvidence(t, root, fmt.Sprintf("events-%d", pageIndex), events)
		if !events.HasMore {
			break
		}
		if events.NextResumeToken == after || pageIndex >= 32 {
			t.Fatal("event pagination made no progress")
		}
		after = events.NextResumeToken
	}
	captureRootfulM5WallTimeState(t, s, root, "final", true)
	assertRootfulCgroupsAbsent(t, manager, s.sandbox, s.attempt)
	owners, err := os.ReadDir(filepath.Join(s.harness.config.runtimeRoot, "owners"))
	if err != nil || len(owners) != len(history) {
		t.Fatalf("unexpected retained owner inventory: %v", err)
	}
	wanted := map[string]bool{}
	for _, h := range history {
		wanted[filepath.Base(h.paths.OwnerRoot)] = true
		if err := validateRootfulM5HistoryDirectory(h); err != nil {
			t.Fatal(err)
		}
		if err := requireRootfulM5ProcessAbsent("/proc", h.process); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range owners {
		if !wanted[entry.Name()] {
			t.Fatal("foreign runtime owner remains")
		}
	}
	assertRootfulM5QuotaNamespaceRefs(t, s.ctx, root, held)
	for _, ns := range held {
		if err := ns.file.Close(); err != nil {
			ns.file = nil
			t.Fatal(err)
		}
		ns.file = nil
	}
	if err := s.harness.Stop(s.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.harness.config.socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("daemon UDS remains: %v", err)
	}
	assertRootfulM5QuotaMountsAbsent(t, filepath.Dir(filepath.Dir(s.harness.config.runtimeRoot)), root, "mountinfo-clean.raw")
	captureRootfulM5WallTimeProcesses(t, s.ctx, root, s.harness.config.shimPath)
	if err := requireEmptyRootfulCgroupRoot(s.harness.config.cgroupRoot); err != nil {
		t.Fatal(err)
	}
	s.cleaned = true
	writeRootfulM5OutputEvidence(t, root, "cleanup", map[string]any{"owner_count": len(history), "namespace_count": len(held), "cgroup_root": s.harness.config.cgroupRoot, "runtime_root": s.harness.config.runtimeRoot, "no_active_resources": true})
}

// captureRootfulM5WallTimeProcesses preserves complete raw argv records and rejects the exact wall-time probe or shim executable, including unexpected child roles.
func captureRootfulM5WallTimeProcesses(t *testing.T, ctx context.Context, root, shimPath string) {
	t.Helper()
	rows := []map[string]any{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	pid1 := false
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join("/proc", entry.Name(), "cmdline")
		file, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(file, (64<<10)+1))
		if err := errors.Join(readErr, file.Close()); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH) {
				continue
			}
			t.Fatal(err)
		}
		if len(raw) > 64<<10 || (len(raw) > 0 && raw[len(raw)-1] != 0) {
			t.Fatal("incomplete proc command line")
		}
		if pid == 1 {
			pid1 = true
		}
		if len(raw) > 0 {
			argv := bytes.Split(raw[:len(raw)-1], []byte{0})
			if len(argv) == 0 || len(argv[0]) == 0 {
				t.Fatal("empty executable argv0")
			}
			if string(argv[0]) == rootfulM5WallTimeProbePath || string(argv[0]) == shimPath {
				t.Fatalf("wall-time workload/shim remains: PID %d argv0 %s", pid, argv[0])
			}
		}
		rows = append(rows, map[string]any{"pid": pid, "cmdline": raw})
	}
	if !pid1 {
		t.Fatal("process inventory did not observe PID1")
	}
	writeRootfulM5OutputEvidence(t, root, "process-inventory", rows)
}

// retainRootfulM5WallTimeHistory registers one exact immutable artifact and independently retains its original bytes for later checks and archive verification.
func retainRootfulM5WallTimeHistory(t *testing.T, root, label string, item *rootfulM5OwnerHistory, path string) {
	t.Helper()
	raw, info, err := readRootfulM5HistoryFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if old, ok := item.files[path]; ok {
		if !os.SameFile(old, info) || item.digests[path] != sha256.Sum256(raw) {
			t.Fatal("original history changed", path)
		}
	}
	item.files[path] = info
	item.digests[path] = sha256.Sum256(raw)
	writeRootfulM5QuotaRaw(t, root, label+"-"+filepath.Base(path)+".raw", raw)
	writeRootfulM5OutputEvidence(t, root, label+"-"+filepath.Base(path)+"-identity", map[string]any{"path": path, "stat": info.Sys(), "sha256": fmt.Sprintf("%x", sha256.Sum256(raw))})
}

// captureRootfulM5WallTimeOwners binds both ready launch journals and adopted init receipts before Start, retaining owned namespace handles through public cleanup.
func captureRootfulM5WallTimeOwners(t *testing.T, s *rootfulM5Scenario, root string, pair state.ContainerAttemptRecord) ([]rootfulM5OwnerHistory, []*rootfulM5QuotaHeldNamespace, shim.RuntimeConfig) {
	t.Helper()
	var history []rootfulM5OwnerHistory
	var held []*rootfulM5QuotaHeldNamespace
	var init shim.RuntimeConfig
	for _, role := range []struct {
		mode   shim.Mode
		op, id string
		kind   operation.TargetKind
		kinds  []isolation.NamespaceType
	}{{shim.ModeKeeper, s.ops.createSandbox, s.sandbox, operation.TargetSandbox, []isolation.NamespaceType{isolation.NamespaceUTS, isolation.NamespaceIPC, isolation.NamespaceNetwork}}, {shim.ModeInit, s.ops.createContainer, s.container, operation.TargetContainer, []isolation.NamespaceType{isolation.NamespacePID, isolation.NamespaceMount}}} {
		owner, err := ownership.NewOwnerKey(operation.OperationID(role.op), operation.Target{Kind: role.kind, ID: role.id}, domain.InitialGeneration)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(s.harness.config.runtimeRoot, "owners", owner.Token)
		paths := slim.ArtifactPaths{OwnerRoot: dir, Config: filepath.Join(dir, "shim.json"), LaunchJournal: filepath.Join(dir, "launch.json"), ControlSocket: filepath.Join(dir, "control.sock"), Terminal: filepath.Join(dir, "terminal.json"), Log: filepath.Join(dir, "workload.log")}
		if err := paths.ValidateFor(s.harness.config.runtimeRoot, owner); err != nil {
			t.Fatal(err)
		}
		config, err := shim.LoadRuntimeConfig(paths.Config)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := shim.RuntimeConfigEvidence(config)
		if err != nil || digest != config.WrapperEvidence || config.Owner != owner || config.Mode != role.mode || string(config.SandboxID) != s.sandbox || config.ControlSocket != paths.ControlSocket {
			t.Fatal("runtime scope changed", err)
		}
		if role.mode == shim.ModeInit {
			if config.SchemaVersion != 6 || config.WallTimeLimitMilliseconds == nil || *config.WallTimeLimitMilliseconds != rootfulM5WallTimeLimit || config.EffectiveWallTime == nil || string(config.ContainerID) != s.container || string(config.AttemptID) != s.attempt || config.TerminalPath != paths.Terminal || config.LogPath != paths.Log || !reflect.DeepEqual(config.Process.Argv, s.process.Argv) || !reflect.DeepEqual(config.Process.Security, rootfulM5DomainSecurity(s.process.Security)) {
				t.Fatal("config6 lost timed Attempt binding")
			}
			if !reflect.DeepEqual(config.OutputSpoolLimitBytes, pair.ContainerAttempt.Container.Spec.Limits.OutputSpoolLimitBytes) || (strings.HasSuffix(s.container, "-q") && (config.OutputSpoolLimitBytes == nil || *config.OutputSpoolLimitBytes != rootfulM5QuotaLimit)) || (!strings.HasSuffix(s.container, "-q") && config.OutputSpoolLimitBytes != nil) {
				t.Fatal("quota/wall-time composition changed")
			}
			count := 0
			for _, receipt := range pair.HostResources {
				if receipt.Kind == ownership.KindInitProcess {
					if err := receipt.Validate(); err != nil || !receipt.Adopted || receipt.Owner != owner || receipt.Attributes["wrapper_evidence_sha256"] != digest {
						t.Fatal("init receipt changed", err)
					}
					count++
				}
			}
			if count != 1 {
				t.Fatal("missing unique original init")
			}
			init = config
		} else if config.SchemaVersion != 1 || config.WallTimeLimitMilliseconds != nil || config.EffectiveWallTime != nil {
			t.Fatal("keeper acquired Attempt timing")
		}
		raw, _, err := readRootfulM5HistoryFile(paths.LaunchJournal)
		if err != nil {
			t.Fatal(err)
		}
		journal, err := decodeRootfulM5Launch(raw, config)
		if err != nil {
			t.Fatal(err)
		}
		item := rootfulM5OwnerHistory{paths: paths, process: *journal.ProcessEvidence, files: map[string]os.FileInfo{}, digests: map[string][sha256.Size]byte{}}
		for _, path := range []string{paths.Config, paths.LaunchJournal} {
			retainRootfulM5WallTimeHistory(t, root, string(role.mode)+"-created", &item, path)
		}
		refs := holdRootfulM5QuotaNamespaces(t, s.ctx, item.process, role.kinds)
		held = append(held, refs...)
		for _, ref := range refs {
			item.namespaces = append(item.namespaces, ref.evidence)
		}
		history = append(history, item)
		writeRootfulM5OutputEvidence(t, root, string(role.mode)+"-original", map[string]any{"process": item.process, "raw_process": captureRootfulM5WallTimeRawProcess(t, s.ctx, item.process), "namespaces": item.namespaces})
	}
	return history, held, init
}

// captureRootfulM5WallTimeArmed authenticates the exact original PID1 peer and captures retained time-domain/timerfd facts before any daemon shutdown.
func captureRootfulM5WallTimeArmed(t *testing.T, s *rootfulM5Scenario, root string, config shim.RuntimeConfig, p isolation.ProcessEvidence, label string) (shim.WallTimeAnchorRecord, []byte) {
	t.Helper()
	h, err := isolation.RestoreProcessHandle(s.ctx, isolation.NewSystemOps(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	response, peer, err := shim.DoControlWithExpectedPeer(s.ctx, config.ControlSocket, p.PID, shim.ControlRequest{SchemaVersion: 1, RequestID: "wall-time-" + label + "-inspection", Owner: config.Owner, Action: shim.ActionInspect})
	if err != nil || peer != p.PID || response.Observation == nil {
		_ = h.Close()
		t.Fatal("original supervisor inspect failed", err)
	}
	observation := *response.Observation
	if err := shim.ValidateRuntimeWallTimeObservation(config, observation); err != nil {
		_ = h.Close()
		t.Fatal(err)
	}
	if observation.State != shim.StateRunning || observation.WallTime == nil || observation.WallTime.State != "armed" || observation.WallTime.Anchor == nil {
		_ = h.Close()
		t.Fatal("execution is not armed/running")
	}
	anchor := *observation.WallTime.Anchor
	if err := shim.VerifyRuntimeWallTimeAnchor(s.ctx, config, observation.WallTime.Binding, &anchor); err != nil {
		_ = h.Close()
		t.Fatal(err)
	}
	raw, _, err := readRootfulM5HistoryFile(filepath.Join(filepath.Dir(config.TerminalPath), shim.WallTimeAnchorFilename))
	if err != nil {
		_ = h.Close()
		t.Fatal(err)
	}
	var decoded shim.WallTimeAnchorRecord
	if err := strictjson.Decode(raw, &decoded); err != nil || !reflect.DeepEqual(decoded, anchor) {
		_ = h.Close()
		t.Fatal("anchor raw differs", err)
	}
	captureRootfulM5WallTimeDescriptors(t, s.ctx, root, label, p, anchor)
	if err := errors.Join(h.Verify(s.ctx), h.Close()); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, label+"-private-response", response)
	writeRootfulM5QuotaRaw(t, root, label+"-deadline.json.raw", raw)
	return anchor, raw
}

// captureRootfulM5WallTimeRawProcess retains independently decodable proc facts between exact pidfd identity checks, so an archive checker need not trust a summarized PID/start-time claim.
func captureRootfulM5WallTimeRawProcess(t *testing.T, ctx context.Context, p isolation.ProcessEvidence) map[string]string {
	t.Helper()
	h, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	out := map[string]string{}
	for _, name := range []string{"stat", "status", "cgroup", "cmdline"} {
		raw, err := readRootfulM5ReconnectBounded(fmt.Sprintf("/proc/%d/%s", p.PID, name), 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		if name == "cmdline" {
			out["cmdline_hex"] = hex.EncodeToString(raw)
		} else {
			out[name] = string(raw)
		}
	}
	for _, name := range []string{"exe", "ns/pid", "ns/mnt", "ns/time"} {
		value, err := os.Readlink(fmt.Sprintf("/proc/%d/%s", p.PID, name))
		if err != nil {
			t.Fatal(err)
		}
		out[name] = value
	}
	raw, err := readRootfulM5ReconnectBounded("/proc/sys/kernel/random/boot_id", 128)
	if err != nil {
		t.Fatal(err)
	}
	out["boot_id"] = string(raw)
	if err := errors.Join(h.Verify(ctx), h.Close()); err != nil {
		t.Fatal(err)
	}
	return out
}

// rootfulM5WallTimeDescriptor retains actual fdinfo and the same-domain clock bracket; vanished unrelated descriptors remain explicit inventory facts.
type rootfulM5WallTimeDescriptor struct {
	FD               int    `json:"fd"`
	State            string `json:"state"`
	Target           string `json:"target"`
	FDInfo           string `json:"fdinfo"`
	BeforeBoottimeNS *int64 `json:"before_boottime_ns,omitempty"`
	AfterBoottimeNS  *int64 `json:"after_boottime_ns,omitempty"`
}

// validateRootfulM5WallTimeTimerInfo binds Linux 6.8 timerfd remaining time to the original absolute deadline inside a verified same-domain clock bracket.
// The kernel format is documented by fs/timerfd.c: https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/timerfd.c .
func validateRootfulM5WallTimeTimerInfo(raw string, before, after, deadline int64) error {
	fields := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if ok {
			key = strings.TrimSpace(key)
			if _, found := fields[key]; found {
				return errors.New("duplicate timer fdinfo field")
			}
			fields[key] = strings.TrimSpace(value)
		}
	}
	clock, err := strconv.Atoi(fields["clockid"])
	if err != nil || clock != unix.CLOCK_BOOTTIME {
		return errors.New("timer does not use CLOCK_BOOTTIME")
	}
	flags, err := strconv.ParseUint(fields["settime flags"], 0, 64)
	if err != nil || flags != unix.TFD_TIMER_ABSTIME {
		return errors.New("timer is not absolute")
	}
	fdflags, err := strconv.ParseUint(fields["flags"], 8, 64)
	if err != nil || fdflags&uint64(unix.O_CLOEXEC|unix.O_NONBLOCK) != uint64(unix.O_CLOEXEC|unix.O_NONBLOCK) {
		return errors.New("timer lacks CLOEXEC/NONBLOCK flags")
	}
	if fields["it_interval"] != "(0, 0)" || fields["ticks"] != "0" {
		return errors.New("timer is periodic, expired, or unavailable")
	}
	remaining := regexp.MustCompile(`^\(([0-9]+), ([0-9]+)\)$`).FindStringSubmatch(fields["it_value"])
	if len(remaining) != 3 {
		return errors.New("timer remaining readback malformed")
	}
	sec, e1 := strconv.ParseUint(remaining[1], 10, 64)
	ns, e2 := strconv.ParseUint(remaining[2], 10, 64)
	if e1 != nil || e2 != nil || ns >= 1e9 || sec > math.MaxInt64/1000000000 || sec*1e9+ns > math.MaxInt64 {
		return errors.New("timer remaining readback overflows")
	}
	r := int64(sec*1e9 + ns)
	if r <= 0 || before < 0 || after < before || after > math.MaxInt64-r || deadline < before+r || deadline > after+r {
		return errors.New("timer is not armed for the original deadline in this clock bracket")
	}
	return nil
}

// captureRootfulM5WallTimeDescriptors verifies both reader and PID1 time domains before independently bracketing actual proc timerfd readback; it never enters a namespace.
func captureRootfulM5WallTimeDescriptors(t *testing.T, ctx context.Context, root, label string, p isolation.ProcessEvidence, anchor shim.WallTimeAnchorRecord) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	clock := anchor.Binding.Clock
	stats := map[string]unix.Stat_t{}
	for _, item := range []struct{ name, path string }{{"init", fmt.Sprintf("/proc/%d/ns/time", p.PID)}, {"reader", "/proc/thread-self/ns/time"}} {
		f, err := os.Open(item.path)
		if err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		var fs unix.Statfs_t
		err = errors.Join(unix.Fstat(int(f.Fd()), &st), unix.Fstatfs(int(f.Fd()), &fs))
		flags, flagErr := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
		if err := errors.Join(err, flagErr, f.Close()); err != nil {
			t.Fatal(err)
		}
		if uint64(st.Dev) != clock.TimeNamespaceDevice || st.Ino != clock.TimeNamespaceInode || fs.Type != unix.NSFS_MAGIC || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("reader/live time FD does not match original clock domain")
		}
		stats[item.name] = st
	}
	if strings.TrimSpace(readRootfulM5WorkspaceText(t, "/proc/sys/kernel/random/boot_id")) != clock.BootID {
		t.Fatal("clock boot changed")
	}
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", p.PID))
	if err != nil {
		t.Fatal(err)
	}
	rows := []rootfulM5WallTimeDescriptor{}
	timers, timeRefs := 0, 0
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil || fd < 0 {
			t.Fatal("invalid descriptor inventory")
		}
		row := rootfulM5WallTimeDescriptor{FD: fd, State: "read"}
		target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", p.PID, fd))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			row.State = "vanished"
			rows = append(rows, row)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		row.Target = target
		var before, after unix.Timespec
		if target == "anon_inode:[timerfd]" {
			if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &before); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := readRootfulM5ReconnectBounded(fmt.Sprintf("/proc/%d/fdinfo/%d", p.PID, fd), 64<<10)
		if target == "anon_inode:[timerfd]" {
			if e := unix.ClockGettime(unix.CLOCK_BOOTTIME, &after); e != nil {
				t.Fatal(e)
			}
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			row.State = "vanished"
			rows = append(rows, row)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		row.FDInfo = string(raw)
		if target == "anon_inode:[timerfd]" {
			b, a := before.Nano(), after.Nano()
			if err := validateRootfulM5WallTimeTimerInfo(string(raw), b, a, anchor.DeadlineBoottimeNS); err != nil {
				t.Fatal(err)
			}
			row.BeforeBoottimeNS = &b
			row.AfterBoottimeNS = &a
			timers++
		}
		if target == fmt.Sprintf("time:[%d]", clock.TimeNamespaceInode) {
			timeRefs++
		}
		rows = append(rows, row)
	}
	if timers != 1 || timeRefs != 1 {
		t.Fatalf("expected one retained time FD and BOOTTIME timer: %d %d", timeRefs, timers)
	}
	writeRootfulM5OutputEvidence(t, root, label+"-descriptors", map[string]any{"process": p, "raw_process": captureRootfulM5WallTimeRawProcess(t, ctx, p), "clock": clock, "time_fd_stats": stats, "descriptors": rows})
}

// captureRootfulM5WallTimeDescendants joins nonce-bearing argv, namespace-local PID markers and original cgroup/namespace ownership to verified pidfd process identities.
func captureRootfulM5WallTimeDescendants(t *testing.T, s *rootfulM5Scenario, env rootfulTestEnvironment, root string, init isolation.ProcessEvidence, clock shim.WallTimeClockIdentity, facts map[string]rootfulM5WallTimeFacts, nonce, mode, fixture string, probe rootfulM5WallTimeInstalledExecutable) []isolation.ProcessEvidence {
	t.Helper()
	if probe.Path != filepath.Join(env.Rootfs, strings.TrimPrefix(rootfulM5WallTimeProbePath, "/")) {
		t.Fatal("original installed probe path differs from this fixture")
	}
	inventory, err := readRootfulM5ReconnectProcesses(s.ctx, "/proc")
	if err != nil || !inventory.Complete {
		t.Fatal("process inventory incomplete", err)
	}
	var out []isolation.ProcessEvidence
	rows := []map[string]any{}
	seen := map[string]bool{}
	parents := map[string]int{}
	roleProcesses := map[string]isolation.ProcessEvidence{}
	initNS, err := os.Stat(fmt.Sprintf("/proc/%d/ns/pid", init.PID))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range inventory.Processes {
		if p.State != "read" || len(p.ArgvHex) == 0 {
			continue
		}
		arg0, err := hex.DecodeString(p.ArgvHex[0])
		if err != nil {
			t.Fatal(err)
		}
		if string(arg0) != rootfulM5WallTimeProbePath {
			continue
		}
		args := make([]string, len(p.ArgvHex))
		for i, raw := range p.ArgvHex {
			b, err := hex.DecodeString(raw)
			if err != nil {
				t.Fatal(err)
			}
			args[i] = string(b)
		}
		if len(args) != 5 || args[2] != mode || args[3] != fixture || args[4] != nonce {
			t.Fatal("foreign probe process")
		}
		role := args[1]
		fact, ok := facts[role]
		if !ok || seen[role] {
			t.Fatal("unexpected or duplicate probe role", role)
		}
		fsOps := rootfulM5WallTimeExecutableOps{readlink: os.Readlink, open: os.Open}
		handle, before, err := captureRootfulM5WallTimeProbeHandle(s.ctx, isolation.NewSystemOps(), fsOps, p.PID, init.CgroupPath, probe)
		if err != nil {
			t.Fatal(err)
		}
		evidence, err := handle.Evidence()
		if err != nil {
			_ = handle.Close()
			t.Fatal(err)
		}
		status, err := readRootfulM5ReconnectBounded(fmt.Sprintf("/proc/%d/status", p.PID), 64<<10)
		if err != nil {
			_ = handle.Close()
			t.Fatal(err)
		}
		local := 0
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "PPid:") {
				fields := strings.Fields(line)
				if len(fields) != 2 {
					t.Fatal("invalid parent PID", handle.Close())
				}
				parents[role], err = strconv.Atoi(fields[1])
				if err != nil || parents[role] <= 0 {
					t.Fatal("invalid parent PID", errors.Join(err, handle.Close()))
				}
			}
			if strings.HasPrefix(line, "NSpid:") {
				fields := strings.Fields(line)
				if len(fields) >= 3 {
					local, _ = strconv.Atoi(fields[len(fields)-1])
				}
			}
		}
		ns, err := os.Stat(fmt.Sprintf("/proc/%d/ns/pid", p.PID))
		if err != nil || !os.SameFile(initNS, ns) || local != fact.PID {
			_ = handle.Close()
			t.Fatal("descendant namespace/PID differs", err)
		}
		timeNS, err := os.Stat(fmt.Sprintf("/proc/%d/ns/time", p.PID))
		if err != nil {
			_ = handle.Close()
			t.Fatal(err)
		}
		st, ok := timeNS.Sys().(*syscall.Stat_t)
		if !ok || uint64(st.Dev) != clock.TimeNamespaceDevice || st.Ino != clock.TimeNamespaceInode {
			_ = handle.Close()
			t.Fatal("descendant changed time domain")
		}
		executable, err := finishRootfulM5WallTimeProbeHandle(s.ctx, fsOps, p.PID, handle, probe, before)
		if err != nil {
			t.Fatal(err)
		}
		seen[role] = true
		roleProcesses[role] = evidence
		out = append(out, evidence)
		rows = append(rows, map[string]any{"role": role, "argv": args, "process": evidence, "raw_process": captureRootfulM5WallTimeRawProcess(t, s.ctx, evidence), "host_status": string(status), "probe_facts": fact, "pid_namespace": ns.Sys(), "time_namespace": timeNS.Sys(), "executable": executable})
	}
	if len(out) != len(facts) {
		t.Fatalf("expected %d verified live workload roles, saw %d", len(facts), len(out))
	}
	for role := range roleProcesses {
		expected := init.PID
		if role == "background" {
			expected = roleProcesses["main"].PID
		}
		if parents[role] != expected {
			t.Fatal("host parent PID disagrees with direct/adopted role")
		}
	}
	writeRootfulM5OutputEvidence(t, root, "live-process-inventory", inventory)
	writeRootfulM5OutputEvidence(t, root, "live-descendants", rows)
	return out
}

// assertRootfulM5WallTimeOriginal verifies replay/reopen preserved the same config and launch inodes/bytes and the complete original deadline bytes.
func assertRootfulM5WallTimeOriginal(t *testing.T, config shim.RuntimeConfig, item rootfulM5OwnerHistory, anchor []byte) {
	t.Helper()
	for _, path := range []string{item.paths.Config, item.paths.LaunchJournal, filepath.Join(filepath.Dir(config.TerminalPath), shim.WallTimeAnchorFilename)} {
		raw, info, err := readRootfulM5HistoryFile(path)
		if err != nil || !os.SameFile(item.files[path], info) || sha256.Sum256(raw) != item.digests[path] {
			t.Fatal("immutable launch/config changed", err)
		}
	}
	raw, _, err := readRootfulM5HistoryFile(filepath.Join(filepath.Dir(config.TerminalPath), shim.WallTimeAnchorFilename))
	if err != nil || !bytes.Equal(raw, anchor) {
		t.Fatal("original deadline was reset or replaced", err)
	}
}

// publishRootfulM5WallTimeRelease durably publishes the complete natural-scenario nonce without relying on output pipe framing or elapsed-time success thresholds.
func publishRootfulM5WallTimeRelease(t *testing.T, fixture, root, nonce string) []byte {
	t.Helper()
	raw := []byte(nonce + "\n")
	file, err := os.OpenFile(filepath.Join(fixture, ".release"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0444)
	if err != nil {
		t.Fatal(err)
	}
	n, writeErr := file.Write(raw)
	if n != len(raw) {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	if err := errors.Join(writeErr, file.Chmod(0444), file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(fixture, ".release"), filepath.Join(fixture, "release")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(fixture, ".release")); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5QuotaRaw(t, root, "release.raw", raw)
	return raw
}

// waitRootfulM5WallTimeTerminal observes the original PID1's durable terminal directly while the daemon may be absent; a test timeout is always failure.
func waitRootfulM5WallTimeTerminal(t *testing.T, ctx context.Context, root string, config shim.RuntimeConfig, anchor shim.WallTimeAnchorRecord, mode string) shim.TerminalRecord {
	t.Helper()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		raw, _, err := readRootfulM5HistoryFile(config.TerminalPath)
		if err == nil {
			var terminal shim.TerminalRecord
			if err := strictjson.Decode(raw, &terminal); err != nil {
				t.Fatal(err)
			}
			if err := shim.ValidateRuntimeWallTimeTerminal(config, terminal); err != nil {
				t.Fatal(err)
			}
			if terminal.WallTime == nil || terminal.WallTime.Anchor == nil || !reflect.DeepEqual(*terminal.WallTime.Anchor, anchor) {
				t.Fatal("terminal lacks original execution anchor")
			}
			if err := shim.VerifyRuntimeWallTimeAnchor(ctx, config, terminal.WallTime.Binding, &anchor); err != nil {
				t.Fatal(err)
			}
			writeRootfulM5QuotaRaw(t, root, "observed-terminal.json.raw", raw)
			return terminal
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
}

// validateRootfulM5WallTimeFinal requires actual ECHILD/end/expiry evidence and preserves the independent real child exit, signal and OOM projection.
func validateRootfulM5WallTimeFinal(config shim.RuntimeConfig, anchor shim.WallTimeAnchorRecord, terminal shim.TerminalRecord, outcome v1.Outcome, mode string) error {
	if mode != "n" && mode != "d" && mode != "q" {
		return errors.New("unknown fixture mode")
	}
	if err := shim.ValidateRuntimeWallTimeTerminal(config, terminal); err != nil {
		return err
	}
	proof := terminal.WallTime
	if terminal.SchemaVersion != 3 || terminal.Reason != shim.TerminalChildExit || terminal.ChildExit == nil || proof == nil || proof.Anchor == nil || !reflect.DeepEqual(*proof.Anchor, anchor) || !proof.ChildrenReaped || proof.EndBoottimeNS == nil || proof.Failure != "" || terminal.Outcome.WallTime == nil || outcome.WallTime == nil {
		return errors.New("terminal lacks complete original supervision")
	}
	expected := "reached"
	if mode == "n" {
		expected = "not_reached"
	}
	if terminal.Outcome.WallTime.State != expected || outcome.WallTime.State != expected || outcome.WallTime.SchemaVersion != 1 || outcome.WallTime.LimitMilliseconds != rootfulM5WallTimeLimit || outcome.Presence != "captured" || !reflect.DeepEqual(outcome.ExitCode, terminal.Outcome.ExitCode) || outcome.Signal != terminal.Outcome.Signal {
		return errors.New("public/terminal independent result mismatch")
	}
	if mode == "n" {
		if proof.Expired || *proof.EndBoottimeNS >= anchor.DeadlineBoottimeNS || outcome.ExitCode == nil || *outcome.ExitCode != 23 || outcome.Signal != "" {
			return errors.New("natural exit did not complete before the original deadline")
		}
	} else {
		if !proof.Expired || *proof.EndBoottimeNS < anchor.DeadlineBoottimeNS || outcome.ExitCode != nil || outcome.Signal != "SIGKILL" {
			return errors.New("expiry did not produce actual SIGKILL after the original deadline")
		}
	}
	if !reflect.DeepEqual(outcome.StartedAt, terminal.Outcome.StartedAt) || !reflect.DeepEqual(outcome.FinishedAt, terminal.Outcome.FinishedAt) || terminal.Outcome.RunningDuration == nil || outcome.RunningDurationNanoseconds == nil || *outcome.RunningDurationNanoseconds != int64(*terminal.Outcome.RunningDuration) {
		return errors.New("public child timing differs from original terminal")
	}
	if outcome.OOM != "false" {
		return errors.New("fixture requires independent non-OOM cgroup evidence")
	}
	return nil
}

// captureRootfulM5WallTimeOutput validates public binary pages against the original encoded file and terminal3 binding, using independent quota decoding only for the combined scenario.
func captureRootfulM5WallTimeOutput(t *testing.T, s *rootfulM5Scenario, root string, config shim.RuntimeConfig, terminal shim.TerminalRecord, mode string, facts rootfulM5WallTimeFacts, label string) any {
	t.Helper()
	identity := logstore.Identity{ContainerID: config.ContainerID, AttemptID: config.AttemptID}
	request := logstore.SealRequest{Owner: config.Owner, Identity: identity, WrapperEvidenceSHA256: config.WrapperEvidence, TerminalSHA256: terminal.ChecksumSHA256}
	// Terminal publication precedes finalization. Poll actual completion state under one existing scenario budget; never infer a footer from terminal presence.
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		done := false
		if mode == "q" {
			v, err := s.harness.Client().GetQuotaLogCompletion(s.ctx, s.container, s.attempt)
			if err != nil {
				t.Fatal(err)
			}
			done = v.Status.State == v1.QuotaLogFinalTruncated
			if v.Status.State == v1.QuotaLogFinalComplete {
				t.Fatal("overflow became final_complete")
			}
		} else {
			v, err := s.harness.Client().GetLogCompletion(s.ctx, s.container, s.attempt)
			if err != nil {
				t.Fatal(err)
			}
			done = v.State == v1.LogCompletionComplete
		}
		if done {
			break
		}
		select {
		case <-s.ctx.Done():
			t.Fatal(s.ctx.Err())
		case <-tick.C:
		}
	}
	raw, _, err := readRootfulM5HistoryFile(config.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	writeRootfulM5QuotaRaw(t, root, label+"-workload.log.raw", raw)
	if mode == "q" {
		v := readRootfulM5Quota(t, s, root, label)
		binding, err := shim.RuntimeOutputQuotaBinding(config)
		if err != nil || binding == nil {
			t.Fatal("quota authority missing", err)
		}
		decoded, err := decodeRootfulM5QuotaRaw(raw, *binding, &request)
		if err != nil {
			t.Fatal(err)
		}
		if err := compareRootfulM5QuotaRaw(decoded, v); err != nil {
			t.Fatal(err)
		}
		validateRootfulM5QuotaOutput(t, v, rootfulM5QuotaReady{facts: rootfulM5QuotaFacts{Mode: "t", StdoutWritten: facts.StdoutWritten, StderrWritten: facts.StderrWritten}}, true)
		writeRootfulM5OutputEvidence(t, root, label+"-raw-controls", decoded)
		return v
	}
	v := readRootfulM5Output(t, s, root, label+"-logs", true)
	if !bytes.Equal(v.Stdout, rootfulM5OutputBytes(facts.StdoutWritten, 7)) || !bytes.Equal(v.Stderr, rootfulM5OutputBytes(facts.StderrWritten, 199)) {
		t.Fatal("unbounded fixture output changed")
	}
	reader, err := logstore.OpenReader(config.LogPath, identity)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := reader.Completion(s.ctx, request)
	if err != nil || seal == nil {
		t.Fatal("raw final seal missing", err)
	}
	writeRootfulM5OutputEvidence(t, root, label+"-raw-seal", seal)
	return v
}

// removeRootfulM5WallTimeFixture removes only the retained nonce files after all processes, namespaces and public resources have been cleaned.
func removeRootfulM5WallTimeFixture(t *testing.T, fixture, root string, original os.FileInfo, raws map[string][]byte, nonce string) {
	t.Helper()
	current, err := os.Lstat(fixture)
	if err != nil || !os.SameFile(current, original) {
		t.Fatal("fixture directory changed", err)
	}
	entries, err := os.ReadDir(fixture)
	if err != nil || len(entries) != len(raws) {
		t.Fatal("unexpected fixture residue", err)
	}
	for _, entry := range entries {
		raw, ok := raws[entry.Name()]
		if !ok {
			t.Fatal("foreign fixture file")
		}
		uid, mode := uint32(65532), os.FileMode(0600)
		if entry.Name() == "release" {
			uid, mode = 0, 0444
		}
		current, err := readRootfulM5QuotaFixture(filepath.Join(fixture, entry.Name()), uid, mode)
		if err != nil || !bytes.Equal(raw, current) {
			t.Fatal("fixture facts changed", err)
		}
	}
	for name := range raws {
		if err := os.Remove(filepath.Join(fixture, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(fixture); err != nil {
		t.Fatal(err)
	}
	writeRootfulM5OutputEvidence(t, root, "fixture-cleanup", map[string]any{"path": fixture, "removed": true, "nonce": nonce, "original_files": raws})
}
