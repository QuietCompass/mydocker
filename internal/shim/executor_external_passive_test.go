//go:build linux && amd64

package shim

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// passiveTestOps models retained copies independently from reads and consumes;
// tests do not install filters, create children or operate native terminals.
type passiveTestOps struct {
	objects                                  map[int]CommandAnchorDescriptor
	access                                   int
	copies, reads, closes                    []int
	verifyCalls, verifyFailure, closeFailure int
	readResults                              []passiveTestRead
	peerFailure                              error
}
type passiveTestRead struct {
	data string
	err  error
}

// verify injects original identity drift before or after a particular copy.
func (ops *passiveTestOps) verify() error {
	ops.verifyCalls++
	if ops.verifyCalls == ops.verifyFailure {
		return errors.New("original drift")
	}
	return nil
}

// copy returns a distinct retained descriptor, preserving original object data.
func (ops *passiveTestOps) copy(fd int) (int, error) {
	ops.copies = append(ops.copies, fd)
	ops.objects[fd+100] = ops.objects[fd]
	return fd + 100, nil
}

// describe exposes the retained object's identity with its observation slot.
func (ops *passiveTestOps) describe(fd, number int) (CommandAnchorDescriptor, error) {
	d := ops.objects[fd]
	d.Number = number
	return d, nil
}

// flags leaves OFD properties unchanged throughout the state transition.
func (ops *passiveTestOps) flags(int) (int, error) { return ops.access | unix.O_NONBLOCK, nil }

// peer isolates a failed original-slave join without needing native PTY setup.
func (ops *passiveTestOps) peer(int, CommandAnchorDescriptor) error { return ops.peerFailure }

// read returns bytes and errors together to exercise retained failure prefixes.
func (ops *passiveTestOps) read(fd int, buffer []byte) (int, error) {
	ops.reads = append(ops.reads, fd)
	if len(ops.readResults) == 0 {
		return 0, nil
	}
	r := ops.readResults[0]
	ops.readResults = ops.readResults[1:]
	return copy(buffer, r.data), r.err
}

// close counts every destructive consume, including the one failed attempt.
func (ops *passiveTestOps) close(fd int) error {
	ops.closes = append(ops.closes, fd)
	if fd == ops.closeFailure {
		return errors.New("late close")
	}
	return nil
}

// passiveTestOffer builds v3's exact output-only pipe shape. The stdin writer
// would occupy fd10, so an accidental extra getfd is visible in every assertion.
func passiveTestOffer() (*executorPassiveOutput, *passiveTestOps, executorSessionFrame) {
	ops := &passiveTestOps{objects: map[int]CommandAnchorDescriptor{}}
	offer := newExecutorSessionFrame(executorSessionKey{External: true}, "offer")
	offer.PID, offer.FD, offer.ForkAttempted = 99, 20, true
	for i := 0; i < 3; i++ {
		offer.Stdio = append(offer.Stdio, CommandAnchorDescriptor{Number: i, Device: 1, Inode: uint64(i + 10), Mode: unix.S_IFIFO | 0600, UID: 65532, GID: 65532})
	}
	for i, purpose := range []string{"stdout-read", "stderr-read"} {
		fd := 11 + i
		d := offer.Stdio[i+1]
		ops.objects[fd] = d
		offer.Handles = append(offer.Handles, executorSessionHandle{Purpose: purpose, FD: fd, Descriptor: d})
	}
	return &executorPassiveOutput{ops: ops, mode: "pipe"}, ops, offer
}

// TestExternalExecutorPassiveNormalDoesNotReadOrRetainInput exercises normal
// retain-to-close and proves neither reads nor an extra stdin writer occur.
func TestExternalExecutorPassiveNormalDoesNotReadOrRetainInput(t *testing.T) {
	o, ops, offer := passiveTestOffer()
	if err := o.retain(offer); err != nil {
		t.Fatal(err)
	}
	c := &ExecutorSessionCommand{key: executorSessionKey{External: true}, passiveOutput: o, evidence: ExecutorCommandEvidence{CommandClosed: true, GuardClosed: true, Output: executorSessionOutput{StdoutEOF: true, StderrEOF: true}}}
	if err := o.closeNormal(c); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ops.copies, []int{11, 12}) || len(ops.reads) != 0 || !reflect.DeepEqual(ops.closes, []int{112, 111}) || !o.evidence.Closed || o.evidence.Takeover || o.evidence.OutputGap {
		t.Fatalf("unexpected effects %#v %#v", ops, o.evidence)
	}
}

// TestExternalExecutorPassiveRejectsIncompleteOffer refuses malformed shapes
// before copying, and prevents a wrong-direction object granting drain authority.
func TestExternalExecutorPassiveRejectsIncompleteOffer(t *testing.T) {
	for _, name := range []string{"missing", "extra", "direction", "alias", "pidfd", "purpose", "legacy"} {
		t.Run(name, func(t *testing.T) {
			o, ops, offer := passiveTestOffer()
			switch name {
			case "missing":
				offer.Handles = offer.Handles[:1]
			case "extra":
				offer.Handles = append(offer.Handles, offer.Handles[0])
			case "direction":
				ops.access = unix.O_WRONLY
			case "alias":
				offer.Handles[1].FD = offer.Handles[0].FD
			case "pidfd":
				offer.Handles[0].FD = offer.FD
			case "purpose":
				offer.Handles[0].Purpose = "stdin-write"
			case "legacy":
				offer.Key.External = false
			}
			if o.retain(offer) == nil || !o.evidence.Unknown || o.evidence.Bound {
				t.Fatal("invalid offer accepted")
			}
			if name != "direction" && len(ops.copies) != 0 {
				t.Fatal("malformed shape copied")
			}
			if len(ops.reads) != 0 || len(ops.closes) != 0 {
				t.Fatal("unknown offer consumed")
			}
		})
	}
}

// TestExternalExecutorPassivePartialCopyRetained preserves a successful getfd
// when the post-copy graph changes; no later drain or close upgrades the state.
func TestExternalExecutorPassivePartialCopyRetained(t *testing.T) {
	o, ops, offer := passiveTestOffer()
	ops.verifyFailure = 2
	if o.retain(offer) == nil || o.evidence.Copied != 1 || len(o.files) != 1 {
		t.Fatal("partial copy disappeared")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if o.drain(ctx) == nil || o.close() == nil || len(ops.reads) != 0 || len(ops.closes) != 0 {
		t.Fatal("partial owner gained authority")
	}
}

// TestExternalExecutorPassiveDrainKeepsGapAndEOF separates lost userspace data
// from actual kernel EOF and drops references only after both streams end.
func TestExternalExecutorPassiveDrainKeepsGapAndEOF(t *testing.T) {
	o, ops, offer := passiveTestOffer()
	if err := o.retain(offer); err != nil {
		t.Fatal(err)
	}
	ops.readResults = []passiveTestRead{{"out", nil}, {"err", nil}, {"", nil}, {"", nil}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := o.drain(ctx); err != nil {
		t.Fatal(err)
	}
	e := o.evidence
	if !e.OutputGap || !e.StdoutEOF || !e.StderrEOF || string(e.StdoutPrefix) != "out" || string(e.StderrPrefix) != "err" || e.StdoutBytes != 3 || e.StderrBytes != 3 || !e.Closed {
		t.Fatalf("bad drainage %#v", e)
	}
}

// TestExternalExecutorPassiveReadAndLateCloseStayUnknown preserves read data
// on failure and caches late consuming errors without touching reused numbers.
func TestExternalExecutorPassiveReadAndLateCloseStayUnknown(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(map[bool]string{false: "read", true: "close"}[late], func(t *testing.T) {
			o, ops, offer := passiveTestOffer()
			if err := o.retain(offer); err != nil {
				t.Fatal(err)
			}
			if late {
				ops.closeFailure = 112
			} else {
				ops.readResults = []passiveTestRead{{"prefix", unix.EIO}}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if o.drain(ctx) == nil || !o.evidence.Unknown || o.evidence.Closed {
				t.Fatal("failure declared closed")
			}
			before := len(ops.closes)
			if o.close() == nil || len(ops.closes) != before {
				t.Fatal("close retried")
			}
			if !late && (string(o.evidence.StdoutPrefix) != "prefix" || len(ops.closes) != 0) {
				t.Fatal("prefix lost or EOF invented")
			}
		})
	}
}

// TestExternalExecutorPassiveExpiredDrainNeverReads rejects an expired bounded
// context without consuming bytes or claiming EOF from an unused descriptor.
func TestExternalExecutorPassiveExpiredDrainNeverReads(t *testing.T) {
	o, ops, offer := passiveTestOffer()
	if err := o.retain(offer); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Time{})
	defer cancel()
	if o.drain(ctx) == nil || len(ops.reads) != 0 || len(ops.closes) != 0 || o.evidence.StdoutEOF {
		t.Fatal("expired drain advanced")
	}
}

// TestExternalExecutorPassiveEmptyPipePreservesErrno checks the native
// nonblocking read contract with ordinary, privately owned pipe descriptors.
func TestExternalExecutorPassiveEmptyPipePreservesErrno(t *testing.T) {
	pair := []int{0, 0}
	if err := unix.Pipe2(pair, unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Close(pair[0]); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() {
		if err := unix.Close(pair[1]); err != nil {
			t.Error(err)
		}
	})
	n, err := (systemExecutorPassiveOps{}).read(pair[0], make([]byte, 1))
	if n != 0 || !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("empty, live pipe: (%d, %v)", n, err)
	}
}

// TestExternalExecutorPassivePTYRequiresTheOfferedSlave binds only one master
// and accepts its terminal EIO after takeover. A peer identity read failure
// retains the acquired master for diagnosis and grants no reads.
func TestExternalExecutorPassivePTYRequiresTheOfferedSlave(t *testing.T) {
	for _, withFault := range []bool{false, true} {
		t.Run(map[bool]string{false: "terminal", true: "peer-mismatch"}[withFault], func(t *testing.T) {
			o, ops, offer := passiveTestOffer()
			o.mode = "pty"
			ops.access = unix.O_RDWR
			slave := CommandAnchorDescriptor{Device: 22, Inode: 4, Mode: unix.S_IFCHR | 0620}
			for i := range offer.Stdio {
				offer.Stdio[i] = slave
				offer.Stdio[i].Number = i
			}
			master := CommandAnchorDescriptor{Number: 1, Device: 22, Inode: 2, Mode: unix.S_IFCHR | 0666}
			offer.Handles = []executorSessionHandle{{Purpose: "pty-master", FD: 11, Descriptor: master}}
			ops.objects[11] = master
			if withFault {
				ops.peerFailure = errors.New("peer changed")
			}
			err := o.retain(offer)
			if withFault {
				if !errors.Is(err, ops.peerFailure) || o.evidence.Bound || !o.evidence.Unknown || len(o.files) != 1 || len(ops.reads) != 0 {
					t.Fatal("unverified PTY marked bound or consumed", err, o.evidence)
				}
				return
			}
			if err != nil || len(ops.copies) != 1 {
				t.Fatal("PTY offer", err, o.evidence)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			ops.readResults = []passiveTestRead{{"terminal", nil}, {"", unix.EIO}}
			if err := o.drain(ctx); err != nil || !o.evidence.Closed || !o.evidence.OutputGap || !o.evidence.StdoutEOF || !o.evidence.StderrEOF || string(o.evidence.StdoutPrefix) != "terminal" {
				t.Fatal("terminal PTY", err, o.evidence)
			}
		})
	}
}
