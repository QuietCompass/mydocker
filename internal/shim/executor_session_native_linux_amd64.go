//go:build mydocker_rootful && linux && amd64

package shim

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/rootfsview"
)

// NativeSessionDevptsRecord retains actual mount evidence and final baseline
// restoration independently of the command-session result.
type NativeSessionDevptsRecord struct {
	OriginalTree      *NativeSessionDevTreeRecord                   `json:"original_tree,omitempty"`
	PreparedMountinfo string                                        `json:"prepared_mountinfo_raw"`
	ObservedObjects   map[string]isolation.RootfsViewObjectIdentity `json:"observed_objects"`
	BeforeMountinfo   string                                        `json:"before_mountinfo_raw"`
	Prepared          *isolation.RootfsViewEvidence                 `json:"prepared,omitempty"`
	AfterMountinfo    string                                        `json:"after_mountinfo_raw"`
	DevMounted        bool                                          `json:"dev_mounted"`
	DevptsMounted     bool                                          `json:"devpts_mounted"`
	DevptsUnmounted   bool                                          `json:"devpts_unmounted"`
	DevUnmounted      bool                                          `json:"dev_unmounted"`
	BaselineRestored  bool                                          `json:"baseline_restored"`
	OriginalClosed    bool                                          `json:"original_closed"`
	Error             string                                        `json:"error,omitempty"`
}

// nativeSessionDevpts is a tagged fresh-namespace mount owner. It retains the
// hidden original /dev until normal unmount restores the complete baseline.
type nativeSessionDevpts struct {
	tree           *nativeSessionDevTree
	record         NativeSessionDevptsRecord
	closeAttempted bool
}

// prepareNativeSessionDevpts creates the fixed private-devpts-v1 view only
// after RunNativeAnchorPID1's actual fresh PID/mount namespace preflight.
func prepareNativeSessionDevpts(namespace uint64) (owner *nativeSessionDevpts, result error) {
	owner = &nativeSessionDevpts{}
	defer func() {
		if result != nil {
			owner.record.Error = result.Error()
		}
	}()
	plan, err := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	if err != nil {
		return owner, err
	}
	owner.tree, err = prepareNativeSessionDevTree(namespace, nativeDevTreeSystem{})
	if owner.tree != nil {
		owner.record.OriginalTree = &owner.tree.record
		owner.record.BeforeMountinfo = owner.tree.baseline
	}
	if err != nil {
		return owner, err
	}
	if err := unix.Mount("tmpfs", "/dev", "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC|unix.MS_RELATIME, "mode=0755,size=1048576,nr_inodes=64"); err != nil {
		return owner, err
	}
	owner.record.DevMounted = true
	if err := os.Mkdir("/dev/pts", 0755); err != nil {
		return owner, err
	}
	if err := os.Chmod("/dev/pts", 0755); err != nil {
		return owner, err
	}
	data := "mode=" + strconv.FormatUint(uint64(plan.SlaveMode), 8) + ",ptmxmode=" + strconv.FormatUint(uint64(plan.PTMXMode), 8) + ",max=" + strconv.FormatUint(uint64(plan.PTYLimit), 10)
	if err := unix.Mount(plan.MountSource, plan.MountTarget, plan.Filesystem, unix.MS_NOSUID|unix.MS_NOEXEC|unix.MS_RELATIME, data); err != nil {
		return owner, err
	}
	owner.record.DevptsMounted = true
	if err := os.Symlink(plan.PTMXLinkTarget, plan.PTMXLink); err != nil {
		return owner, err
	}
	if err := captureNativeSessionDevpts(owner.tree, &owner.record); err != nil {
		return owner, err
	}
	actual, err := isolation.ObservePrivateDevpts(plan, namespace)
	if err != nil {
		return owner, err
	}
	owner.record.Prepared = &actual
	return owner, nil
}

// close restores only a completed fixed session's original private namespace.
// Unknown ownership leaves mounts intact for disposable VM cleanup, not success.
func (owner *nativeSessionDevpts) close(sessionClosed bool) (result error) {
	if owner == nil {
		return errors.New("native session devpts owner absent")
	}
	if owner.closeAttempted {
		return errors.New("native session devpts close already attempted")
	}
	owner.closeAttempted = true
	defer func() {
		if result != nil {
			owner.record.Error = result.Error()
		}
	}()
	if !sessionClosed || owner.record.Prepared == nil {
		return errors.New("native session devpts cleanup lacks complete original session")
	}
	plan, err := rootfsview.Resolve(rootfsview.ProfilePrivateDevptsV1)
	if err != nil {
		return err
	}
	actual, err := isolation.ObservePrivateDevpts(plan, owner.record.Prepared.MountNamespaceInode)
	if err != nil {
		return err
	}
	want, err := owner.record.Prepared.EvidenceDigest()
	if err != nil {
		return err
	}
	got, err := actual.EvidenceDigest()
	if err != nil || got != want {
		return errors.Join(errors.New("native session devpts original replaced"), err)
	}
	if err := unix.Unmount("/dev/pts", 0); err != nil {
		return err
	}
	owner.record.DevptsUnmounted = true
	if err := unix.Unmount("/dev", 0); err != nil {
		return err
	}
	owner.record.DevUnmounted = true
	if err := owner.tree.restore(); err != nil {
		return err
	}
	owner.record.AfterMountinfo = owner.tree.record.RestoredMountinfo
	owner.record.BaselineRestored = owner.tree.record.Restored && owner.record.AfterMountinfo == owner.record.BeforeMountinfo

	return nil
}

// runNativeExecutorSession calls the real persistent lifecycle once: a pipe
// command remains live while a PTY command starts, only pipe C is cancelled,
// PTY keeps accepting input/resize, then it exits naturally and E closes last.
func runNativeExecutorSession(ctx context.Context, input NativeAnchorInput, record *NativeAnchorRecord) (result error) {
	terminal, err := prepareNativeSessionDevpts(record.PID1Namespaces["mnt"])
	if terminal != nil {
		record.SessionDevpts = &terminal.record
	}
	var session *ExecutorSession
	defer func() {
		if session != nil {
			facts := session.Evidence()
			record.ExecutorSession = &facts
			record.Birth = facts.Executor
			if session.anchor != nil {
				files := append([]*os.File(nil), session.anchor.files...)
				if session.program.file != nil {
					files = append(files, session.program.file)
				}
				if session.terminal != nil {
					for _, owned := range session.terminal.files.files {
						files = append(files, owned.file)
					}
				}
				for _, command := range session.commands {
					for _, owned := range command.files.files {
						files = append(files, owned.file)
					}
				}
				record.OwnedFiles = len(files)
				for _, file := range files {
					if file.Fd() == ^uintptr(0) {
						record.ClosedFiles++
					}
				}
			}
			if facts.Closed && !facts.Unknown {
				result = errors.Join(result, terminal.close(true))
			}
		}
		if terminal != nil && terminal.tree != nil {
			result = errors.Join(result, terminal.tree.closeHandles())
			terminal.record.OriginalClosed = terminal.tree.record.HandlesClosed
		}
		if result != nil && terminal != nil {
			terminal.record.Error = result.Error()
		}
	}()
	if err != nil {
		return err
	}
	session, err = StartExecutorSession(ctx, input.Resource, input.Profile, input.Original, terminal.record.Prepared)
	if err != nil {
		return err
	}
	pipe, err := session.StartFixedCommand(ExecutorCommandSpec{IOMode: "pipe"})
	if err != nil {
		return err
	}
	if err := waitNativeSessionOutput(ctx, pipe, "session-C-ready\n", false); err != nil {
		return err
	}
	pty, err := session.StartFixedCommand(ExecutorCommandSpec{IOMode: "pty", Rows: 24, Columns: 80})
	if err != nil {
		return err
	}
	if err := waitNativeSessionOutput(ctx, pty, "session-C-ready\n", false); err != nil {
		return err
	}
	if err := pipe.WriteStdin([]byte("x")); err != nil {
		return err
	}
	if err := waitNativeSessionOutput(ctx, pipe, "in:x\n", false); err != nil {
		return err
	}
	delivered, err := pipe.Cancel()
	if err != nil || !delivered {
		return errors.Join(errors.New("native pipe cancellation was not delivered"), err)
	}
	if again, err := pipe.Cancel(); err != nil || !again {
		return errors.Join(errors.New("native duplicate cancel changed delivery"), err)
	}
	if err := waitNativeSessionOutput(ctx, pipe, "in:x\n", true); err != nil {
		return err
	}
	if err := pipe.Finish(); err != nil {
		return err
	}
	if err := pty.ResizePTY(40, 100); err != nil {
		return err
	}
	if err := pty.WriteStdin([]byte("y")); err != nil {
		return err
	}
	if err := waitNativeSessionOutput(ctx, pty, "in:y\n", false); err != nil {
		return err
	}
	if err := pty.WriteStdin([]byte("q")); err != nil {
		return err
	}
	if err := waitNativeSessionOutput(ctx, pty, "in:q\n", true); err != nil {
		return err
	}
	if err := pty.Finish(); err != nil {
		return err
	}
	if err := session.Close(); err != nil {
		return err
	}
	facts := session.Evidence()
	if !facts.Closed || facts.Unknown || len(facts.Commands) != 2 || facts.Commands[0].Guard.PID == facts.Commands[1].Guard.PID || facts.Commands[0].Exit.Code != 2 || facts.Commands[0].Exit.Status != int32(unix.SIGTERM) || facts.Commands[1].Exit.Code != 1 || facts.Commands[1].Exit.Status != 0 {
		return errors.New("native session final ownership differs")
	}
	return nil
}

// waitNativeSessionOutput polls the bounded command protocol without treating
// an output marker as terminal; terminal also requires original wait and EOFs.
func waitNativeSessionOutput(ctx context.Context, command *ExecutorSessionCommand, marker string, terminal bool) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		facts, err := command.Observe()
		if err != nil {
			return err
		}
		if bytes.Contains(facts.Output.Stdout, []byte(marker)) && (!terminal || facts.Exit.PID != 0 && facts.Output.StdoutEOF && facts.Output.StderrEOF) {
			return nil
		}
		if !terminal && facts.Exit.PID != 0 {
			return errors.New("native fixed C exited before live output marker")
		}
		time.Sleep(descendantCleanupPollInterval)
	}
}
