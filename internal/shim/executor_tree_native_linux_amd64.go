//go:build mydocker_rootful && linux && amd64

package shim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/security"
)

// NativeExecutorTreeRecord separates actual loopback, positive lifecycle and
// guard-loss observations. Unknown failure never becomes a closure fact.
type NativeExecutorTreeRecord struct {
	LoopbackBefore         uint16                   `json:"loopback_flags_before"`
	LoopbackAfter          uint16                   `json:"loopback_flags_after"`
	LoopbackRestored       uint16                   `json:"loopback_flags_restored"`
	LoopbackSocketClosed   bool                     `json:"loopback_socket_closed"`
	TransferProbes         []executorTreeProbeFacts `json:"transfer_probes"`
	GuardDeathAttempted    bool                     `json:"guard_death_attempted"`
	ExecutorDeathAttempted bool                     `json:"executor_death_attempted"`
	GuardLossRefused       bool                     `json:"guard_loss_refused"`
}

// nativeTreeLoopback changes only fresh-netns lo's UP bit and requires exact
// readback before returning. The returned descriptor is owned by this caller.
func nativeTreeLoopback(record *NativeExecutorTreeRecord) (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	request, err := unix.NewIfreq("lo")
	if err != nil {
		return fd, err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, request); err != nil {
		return fd, err
	}
	record.LoopbackBefore = request.Uint16()
	if record.LoopbackBefore&unix.IFF_UP != 0 {
		return fd, errors.New("tree fresh loopback already up")
	}
	request.SetUint16(record.LoopbackBefore | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, request); err != nil {
		return fd, err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, request); err != nil {
		return fd, err
	}
	record.LoopbackAfter = request.Uint16()
	if record.LoopbackAfter&unix.IFF_UP == 0 {
		return fd, errors.New("tree loopback activation not observed")
	}
	return fd, nil
}

// restoreNativeTreeLoopback restores only the original fresh namespace's lo
// flags after successful session closure and consumes the owned socket once.
func restoreNativeTreeLoopback(fd int, record *NativeExecutorTreeRecord, closed bool) (result error) {
	defer func() {
		err := unix.Close(fd)
		record.LoopbackSocketClosed = err == nil
		result = errors.Join(result, err)
	}()
	if !closed {
		return errors.New("tree loopback retained after unknown session")
	}
	request, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	request.SetUint16(record.LoopbackBefore)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, request); err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, request); err != nil {
		return err
	}
	record.LoopbackRestored = request.Uint16()
	if record.LoopbackRestored != record.LoopbackBefore {
		return errors.New("tree loopback baseline differs")
	}
	return nil
}

// runNativeExecutorTree is the real default-closed caller: two simultaneous
// commands share E; the stubborn tree is cancelled without A, the orphan tree
// naturally exits then its background descendant is adopted/drained by A.
// The separate abort input exercises known A death and intentionally remains
// unknown instead of asserting output/reference closure.
func runNativeExecutorTree(ctx context.Context, input NativeAnchorInput, record *NativeAnchorRecord) (result error) {
	record.ExecutorTree = &NativeExecutorTreeRecord{}
	facts := record.ExecutorTree
	if input.Case != "release" && input.Case != "abort" {
		return errors.New("tree native requires release or explicit guard-loss case")
	}
	network, err := nativeTreeLoopback(facts)
	var session *ExecutorSession
	defer func() {
		closed := false
		if session != nil {
			session.recordTreeCallerFailure(result)
			observed := session.Evidence()
			record.ExecutorSession = &observed
			record.Birth = observed.Executor
			closed = observed.Closed && !observed.Unknown
			var files []*os.File
			if session.anchor != nil {
				files = append(files, session.anchor.files...)
			}
			files = append(files, session.program.file)
			for _, command := range session.commands {
				for _, owned := range command.files.files {
					files = append(files, owned.file)
				}
			}
			for _, file := range files {
				if file == nil {
					continue
				}
				record.OwnedFiles++
				if file.Fd() == ^uintptr(0) {
					record.ClosedFiles++
				}
			}
		}
		if network >= 0 {
			result = errors.Join(result, restoreNativeTreeLoopback(network, facts, closed))
		}
	}()
	if err != nil {
		return err
	}
	session, err = StartExecutorSession(ctx, input.Resource, input.Profile, input.Original, nil)
	if err != nil {
		return err
	}
	first, err := session.StartCommandTree(ExecutorCommandTreeSpec{Version: 1, Profile: security.ExecutorECV2, Scenario: "stubborn"})
	if err != nil {
		return err
	}
	if err := waitNativeTreeOutput(ctx, first, "tree-worker-ready:stubborn-leaf\n", facts); err != nil {
		return err
	}
	if input.Case == "abort" {
		if err := first.guard.verify(false, false, false); err != nil {
			return err
		}
		facts.GuardDeathAttempted = true
		if err := unix.PidfdSendSignal(first.guard.pidfd, unix.SIGKILL, nil, 0); err != nil {
			return err
		}
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			raw, err := anchorKernelFile("/proc/"+strconv.Itoa(first.guard.pid)+"/stat", unix.PROC_SUPER_MAGIC, 8192)
			if err != nil {
				return err
			}
			stat, err := parseExecutorTreeStat(raw)
			if err != nil {
				return err
			}
			if stat.State == 'Z' {
				break
			}
			time.Sleep(descendantCleanupPollInterval)
		}
		if input.TreeRootLoss {
			if err := session.checkLive(); err != nil {
				return err
			}
			facts.ExecutorDeathAttempted = true
			if err := unix.PidfdSendSignal(session.anchor.pidfd, unix.SIGKILL, nil, 0); err != nil {
				return err
			}
			for {
				if err := ctx.Err(); err != nil {
					return err
				}
				_, terminal, err := session.anchor.anchor.ObserveExit(ctx)
				if err != nil {
					return err
				}
				if terminal {
					break
				}
				time.Sleep(descendantCleanupPollInterval)
			}
		}
		err := first.ReapAdoptedTree()
		facts.GuardLossRefused = err != nil && first.snapshot().Tree.GuardLost && first.snapshot().Tree.Unknown
		return errors.Join(errors.New("expected guard-loss unknown; no cleanup claim"), err)
	}
	second, err := session.StartCommandTree(ExecutorCommandTreeSpec{Version: 1, Profile: security.ExecutorECV2, Scenario: "orphan"})
	if err != nil {
		return err
	}
	if err := waitNativeTreeOutput(ctx, second, "tree-worker-ready:leaf\n", facts); err != nil {
		return err
	}
	if err := first.DrainTree(true); err != nil {
		return err
	}
	if err := first.Finish(); err != nil {
		return err
	}
	// The same E and second original remain available after the first full tree.
	if err := second.WriteStdin([]byte{'q'}); err != nil {
		return err
	}
	for {
		observed, err := second.Observe()
		if err != nil {
			return err
		}
		if observed.Exit.PID != 0 {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		time.Sleep(descendantCleanupPollInterval)
	}
	if err := second.DrainTree(false); err != nil {
		return err
	}
	if err := second.Finish(); err != nil {
		return err
	}
	if err := session.FreezeAdmission(); err != nil {
		return err
	}
	return session.Close()
}

// waitNativeTreeOutput waits for actual bounded C and descendant readiness and
// parses the real transfer result line only after original final-exec admission.
func waitNativeTreeOutput(ctx context.Context, command *ExecutorSessionCommand, marker string, record *NativeExecutorTreeRecord) error {
	for {
		evidence, err := command.Observe()
		if err != nil {
			return err
		}
		if bytes.Contains(evidence.Output.Stdout, []byte("tree-C-ready\n")) && bytes.Contains(evidence.Output.Stdout, []byte(marker)) {
			prefix := []byte("tree-transfer:")
			data := evidence.Output.Stdout
			if !bytes.HasPrefix(data, prefix) {
				return errors.New("tree transfer raw line absent")
			}
			end := bytes.IndexByte(data, '\n')
			if end < 0 {
				return errors.New("tree transfer raw line incomplete")
			}
			var observed executorTreeProbeFacts
			if err := json.Unmarshal(data[len(prefix):end], &observed); err != nil {
				return err
			}
			canonical, err := json.Marshal(observed)
			if err != nil || !bytes.Equal(canonical, data[len(prefix):end]) {
				return errors.Join(errors.New("tree transfer facts are not canonical"), err)
			}
			if err := validateExecutorTreeProbe(observed); err != nil {
				return err
			}
			record.TransferProbes = append(record.TransferProbes, observed)
			return nil
		}
		if evidence.Exit.PID != 0 {
			return errors.New("tree exited before bounded readiness")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		time.Sleep(descendantCleanupPollInterval)
	}
}
