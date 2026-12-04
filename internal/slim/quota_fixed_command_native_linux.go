//go:build mydocker_rootful && linux && amd64

package slim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"mydocker/internal/shim"
	"mydocker/internal/snapshot"
	"mydocker/internal/strictjson"
	"os"
	"reflect"
	"runtime"
	"strings"
	"time"
)

// readQuotaFixedInput consumes the original sealed fd3 after its real fd4 gate.
// The bounded canonical input names only the fixed trusted native session.
func readQuotaFixedInput(digest string) (input shim.NativeAnchorInput, resultErr error) {
	if err := shim.WaitLaunchRelease(4); err != nil {
		return input, err
	}
	raw, err := readQuotaFixedSealedInput(systemQuotaFixedInput{os.NewFile(3, "quota-executor-original-input")}, 0)
	if err != nil {
		return input, err
	}
	return decodeQuotaFixedInput(raw, digest)
}

// decodeQuotaFixedInput retains the exact digest, canonical schema and release
// case gate after the original descriptor has been completely read and closed.
func decodeQuotaFixedInput(raw []byte, digest string) (input shim.NativeAnchorInput, resultErr error) {
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		return input, errors.New("quota native original input digest differs")
	}
	if err := strictjson.Decode(raw, &input); err != nil {
		return input, err
	}
	if err := input.Validate(); err != nil {
		return input, err
	}
	canonical, err := json.Marshal(input)
	if err != nil || !bytes.Equal(canonical, raw) || input.Case != "release" {
		return input, errors.New("quota native input is incomplete or wrong case")
	}
	return input, nil
}

// RunNativeQuotaExecutorPID1 is the tagged actual PID1 caller. It starts a real
// E before external quota source birth, then accepts only the original pipe's
// run/freeze/finish sequence and the exact fixed metadata target. It never claims
// external namespace release; that belongs to the still-held parent controller.
func RunNativeQuotaExecutorPID1(digest string) (resultErr error) {
	runtime.LockOSThread()
	// This one-shot PID1 must exit after return. In particular, an uncertain tracer
	// or namespace mutation cannot be returned to a reusable Go thread pool.
	if os.Getpid() != 1 || os.Geteuid() != 0 || os.Getegid() != 0 || !reflect.DeepEqual(os.Environ(), []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=1"}) {
		return errors.New("quota executor helper requires fixed root PID1")
	}
	input, err := readQuotaFixedInput(digest)
	if err != nil {
		return err
	}
	uuid, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil || strings.ToLower(strings.TrimSpace(string(uuid))) != input.VMUUID {
		return errors.Join(errors.New("quota executor VM differs"), err)
	}
	namespaces, err := shim.NativeAnchorNamespaces()
	if err != nil {
		return err
	}
	for kind, original := range input.InitialNamespaces {
		same := namespaces[kind] == original
		want := kind == "user" || kind == "cgroup" || kind == "time"
		if same != want {
			return errors.New("quota executor namespace birth differs")
		}
	}
	if err := unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
		return err
	}
	if err := unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	session, err := shim.StartExecutorSession(ctx, input.Resource, input.Profile, input.Original, nil)
	if err != nil {
		return err
	}
	if err := unix.SetNonblock(0, true); err != nil {
		return err
	}
	if err := unix.SetNonblock(1, true); err != nil {
		return err
	}
	control := quotaFixedNativePipe{ctx: ctx, fd: 0}
	observations := quotaFixedNativePipe{ctx: ctx, fd: 1}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, writeQuotaFixedFailure(observations, digest, session.Evidence(), resultErr))
		}
	}()
	send := func(action string) error {
		facts := session.Evidence()
		return writeQuotaFixedFrame(observations, quotaFixedFrame{Version: 1, Binding: digest, Action: action, Session: &facts})
	}
	receive := func(action string) (quotaFixedFrame, error) {
		frame, err := readQuotaFixedFrame(control)
		if err != nil {
			return frame, err
		}
		if frame.Version != 1 || frame.Binding != digest || frame.Action != action || frame.Session != nil || frame.Failure != "" {
			return frame, errors.New("quota controller frame differs")
		}
		return frame, nil
	}
	if err := send("ready"); err != nil {
		return err
	}
	start, err := receive("run")
	if err != nil {
		return err
	}
	if start.Metadata == nil {
		return errors.New("quota command lacks metadata readback")
	}
	if err := verifyQuotaFixedPID1Rootfs(ctx, *start.Metadata); err != nil {
		return err
	}
	command, err := session.StartFixedCommand(shim.ExecutorCommandSpec{IOMode: "pipe"})
	if err != nil {
		return err
	}
	if err := waitQuotaFixedOutput(ctx, command, "session-C-ready\n", false); err != nil {
		return err
	}
	if err := command.WriteStdin([]byte("w")); err != nil {
		return err
	}
	if err := waitQuotaFixedOutput(ctx, command, "quota-write-read-close:4096\n", false); err != nil {
		return err
	}
	if err := send("written"); err != nil {
		return err
	}
	freeze, err := receive("freeze")
	if err != nil || freeze.Metadata != nil {
		return errors.Join(errors.New("quota freeze frame differs"), err)
	}
	if err := session.FreezeAdmission(); err != nil {
		return err
	}
	if err := send("frozen"); err != nil {
		return err
	}
	finish, err := receive("finish")
	if err != nil || finish.Metadata != nil {
		return errors.Join(errors.New("quota finish frame differs"), err)
	}
	if err := command.WriteStdin([]byte("q")); err != nil {
		return err
	}
	if err := waitQuotaFixedOutput(ctx, command, "in:q\n", true); err != nil {
		return err
	}
	if err := command.Finish(); err != nil {
		return err
	}
	if err := session.Close(); err != nil {
		return err
	}
	facts := session.Evidence()
	if err := validateQuotaFixedSession(nil, &facts, "closed"); err != nil {
		return err
	}
	if err := send("closed"); err != nil {
		return err
	}
	var extra [1]byte
	n, err := control.Read(extra[:])
	if n != 0 || !errors.Is(err, io.EOF) {
		return errors.Join(errors.New("quota controller final EOF missing"), err)
	}
	// The helper owns no quota data or namespace FD here. Its current namespace
	// reference ends only on actual PID1 exit, which the parent observes/reaps.
	return errors.Join(os.Stdin.Close(), os.Stdout.Close())
}

// verifyQuotaFixedPID1Rootfs independently observes the original metadata on the
// live command thread before C birth. All read descriptors close before return.
func verifyQuotaFixedPID1Rootfs(ctx context.Context, metadata snapshot.QuotaNamespaceRuntimeRootfs) (resultErr error) {
	if ctx == nil || ctx.Err() != nil || metadata.SchemaVersion != 1 || metadata.Intent.Profile != "fixed-command-rootfs-v1" || metadata.Intent.Target != "/workspace" {
		return errors.New("quota helper metadata profile differs")
	}
	root, err := os.OpenFile("/workspace", os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	actual, err := snapshot.ReadQuotaNamespaceFileIdentity(root)
	if err != nil || actual != metadata.Root {
		return errors.Join(errors.New("quota helper root differs"), err)
	}
	fd, err := unix.Openat(int(root.Fd()), "data", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	data := os.NewFile(uintptr(fd), "quota-helper-original-data")
	defer func() { resultErr = errors.Join(resultErr, data.Close()) }()
	actual, err = snapshot.ReadQuotaNamespaceFileIdentity(data)
	if err != nil || actual != metadata.Data {
		return errors.Join(errors.New("quota helper data differs"), err)
	}
	raw, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		return err
	}
	count := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == metadata.MountInfo {
			count++
		}
	}
	if count != 1 {
		return errors.New("quota helper original mount row differs")
	}
	return ctx.Err()
}

// waitQuotaFixedOutput waits for the real session's bounded output and, when
// requested, its original WNOWAIT terminal plus both actual output EOFs.
func waitQuotaFixedOutput(ctx context.Context, command *shim.ExecutorSessionCommand, marker string, terminal bool) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		facts, err := command.Observe()
		if err != nil {
			return err
		}
		if bytes.Contains(facts.Output.Stdout, []byte(marker)) && (!terminal || facts.Exit.PID != 0 && facts.Output.StdoutEOF && facts.Output.StderrEOF) {
			return nil
		}
		if !terminal && facts.Exit.PID != 0 {
			return errors.New("quota C exited before required write observation")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// quotaFixedNativePipe bounds inherited native pipes without background reader
// goroutines or implicit Close; the PID1 helper remains the sole endpoint owner.
type quotaFixedNativePipe struct {
	ctx context.Context
	fd  int
}

// wait polls the original nonblocking descriptor while honoring context expiry.
func (pipe quotaFixedNativePipe) wait(events int16) error {
	for {
		if err := pipe.ctx.Err(); err != nil {
			return err
		}
		fds := []unix.PollFd{{Fd: int32(pipe.fd), Events: events}}
		n, err := unix.Poll(fds, 50)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n > 0 {
			if fds[0].Revents&unix.POLLNVAL != 0 {
				return errors.New("quota native pipe original is invalid")
			}
			return nil
		}
	}
}

// Read consumes only the polled original pipe and preserves EOF distinctly.
func (pipe quotaFixedNativePipe) Read(raw []byte) (int, error) {
	for {
		if err := pipe.wait(unix.POLLIN); err != nil {
			return 0, err
		}
		n, err := unix.Read(pipe.fd, raw)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if n == 0 && err == nil {
			return 0, io.EOF
		}
		return n, err
	}
}

// Write advances only past bytes the kernel actually accepted. Partial output
// on timeout remains an error; the caller never retries or restarts the frame.
func (pipe quotaFixedNativePipe) Write(raw []byte) (written int, resultErr error) {
	for written < len(raw) {
		if err := pipe.wait(unix.POLLOUT); err != nil {
			return written, err
		}
		n, err := unix.Write(pipe.fd, raw[written:])
		if n > 0 {
			written += n
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}
