//go:build linux && amd64

package slim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"mydocker/internal/isolation"
)

// storageActorTestAnchor models only original WNOWAIT and one consuming wait;
// ordinary tests never clone, signal, enter namespaces, mount or touch cgroups.
type storageActorTestAnchor struct {
	identity            isolation.CommandAnchorIdentity
	exit                isolation.CommandAnchorExit
	observes, reaps     int
	released            bool
	observeErr, reapErr error
	changeReap          bool
}

// Identity returns the exact retained fake birth identity, without PID lookup.
func (anchor *storageActorTestAnchor) Identity() isolation.CommandAnchorIdentity {
	return anchor.identity
}

// ObserveExit keeps the gate check live, then returns its original terminal.
func (anchor *storageActorTestAnchor) ObserveExit(context.Context) (isolation.CommandAnchorExit, bool, error) {
	anchor.observes++
	return anchor.exit, anchor.observes > 1, anchor.observeErr
}

// ReapAfter exercises the production caller's real predecessor callback before
// counting a consuming wait; changed terminal identity must stop that effect.
func (anchor *storageActorTestAnchor) ReapAfter(_ context.Context, check func(isolation.CommandAnchorIdentity, isolation.CommandAnchorExit) error) error {
	identity := anchor.identity
	if anchor.changeReap {
		identity.Start++
	}
	if err := check(identity, anchor.exit); err != nil {
		return err
	}
	anchor.reaps++
	if anchor.reapErr != nil {
		return anchor.reapErr
	}
	anchor.released = true
	return nil
}

// Released is true only after the fake original wait and pidfd Close succeed.
func (anchor *storageActorTestAnchor) Released() bool { return anchor.released }

// storageActorCancelFixture joins the actual two protocol endpoints and role
// cancellation handler through real ordinary pipes. Only process wait is fake;
// every Close and EOF is exercised on a real descriptor owned by this fixture.
func storageActorCancelFixture(t *testing.T) (*storageActorChild, *storageActorNewbornRuntime, *storageActorTestAnchor, *os.File, chan error) {
	t.Helper()
	pair := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []*os.File{r, w} {
			f := f
			t.Cleanup(func() {
				if err := f.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
					t.Error(err)
				}
			})
		}
		return r, w
	}
	reader, input := pair()
	output, writer := pair()
	diagnostic, diagnosticWriter := pair()
	originals := make([]*os.File, 3)
	for i := range originals {
		file, err := os.CreateTemp(t.TempDir(), "original-")
		if err != nil {
			t.Fatal(err)
		}
		originals[i] = file
		t.Cleanup(func() {
			if err := file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
				t.Error(err)
			}
		})
	}
	binding := strings.Repeat("a", 64)
	role := &storageActorNewbornRuntime{binding: binding, reader: reader, writer: writer, sequence: 1, aaParent: originals[0], aaChild: originals[1], staticShim: originals[2], closeFile: func(f *os.File) error { return f.Close() }}
	proc := newStorageActorProcFixture(t)
	procOwner, err := prepareStorageActorProc(context.Background(), 111, proc.ops)
	if err != nil {
		t.Fatal(err)
	}
	role.proc = procOwner
	t.Cleanup(func() { _ = procOwner.closeOriginals() })
	scratch := newStorageActorScratchFixture(t)
	scratch.beforeRows = proc.afterRows
	scratch.afterRows = proc.afterRows + "21 20 0:30 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4096k,nr_inodes=64,mode=700\n"
	prepared, err := prepareStorageActorScratch(context.Background(), 111, scratch.ops)
	if err != nil {
		t.Fatal(err)
	}
	role.bareTarget, err = retainStorageActorBareTarget(prepared, scratch.ops)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if role.bareTarget != nil {
			_ = role.bareTarget.Close()
		}
	})
	role.scratchOps = scratch.ops
	role.observation.Scratch = prepared
	role.observation.Namespaces = map[string]uint64{"mnt": 222}
	anchor := &storageActorTestAnchor{identity: isolation.CommandAnchorIdentity{SchemaVersion: 1, PID: 42, Start: 91}, exit: isolation.CommandAnchorExit{PID: 42, UID: 0, Code: 1, Status: 0}}
	// Simulate the original child's poll readiness separately from the fake wait.
	ready, readyWriter := pair()
	if _, err := readyWriter.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	child := &storageActorChild{anchor: anchor, pidfd: int(ready.Fd()), process: &os.Process{Pid: 42}, input: input, output: output, diagnostic: diagnostic, binding: binding, sequence: 1, ready: storageActorFrame{SchemaVersion: 1, Binding: binding, Sequence: 0, Action: "newborn"}, closeFile: func(f *os.File) error { return f.Close() }, releaseProcess: func(*os.Process) error { return nil }}
	return child, role, anchor, diagnosticWriter, make(chan error, 1)
}

// storageActorServeCancel performs the real child's one cancel receive/handler
// without running its privileged bootstrap; errors close fixture endpoints so a
// blocked parent still observes an actual finite EOF and the raw failure.
func storageActorServeCancel(role *storageActorNewbornRuntime, diagnostic *os.File, done chan<- error) {
	err := role.serveGated(context.Background())
	if role.reader != nil {
		_ = role.reader.Close()
	}
	if role.writer != nil {
		_ = role.writer.Close()
	}
	err = errors.Join(err, diagnostic.Close())
	done <- err
}

// TestStorageActorCancelConsumesActualOriginals proves both halves of the
// protocol close their real pipe/original FDs and the sole wait is idempotent.
func TestStorageActorCancelConsumesActualOriginals(t *testing.T) {
	child, role, anchor, diagnostic, done := storageActorCancelFixture(t)
	go storageActorServeCancel(role, diagnostic, done)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := child.cancelNewborn(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	record := child.record()
	if !record.Closed || record.Unknown != "" || !record.OutputEOF || !record.DiagnosticEOF || record.DiagnosticError != "" || anchor.reaps != 1 || child.input != nil || child.output != nil || child.diagnostic != nil || child.process != nil || child.pidfd != -1 {
		t.Fatalf("cancellation originals not consumed: %+v", record)
	}
	if role.reader != nil || role.writer != nil || role.staticShim != nil || role.bareTarget != nil || role.aaParent != nil || role.aaChild != nil {
		t.Fatal("PID1 retained an acknowledged original")
	}
	if err := child.cancelNewborn(ctx); err != nil || anchor.reaps != 1 {
		t.Fatal("same-instance success repeated consuming wait", err)
	}
}

// TestStorageActorCancelUnknownNeverReapsAgain covers real pipe Close response
// loss, role-original Close loss, unexpected diagnostics, changed wait identity,
// and terminal/wait errors. No failed attempt is promoted by a second call.
func TestStorageActorCancelUnknownNeverReapsAgain(t *testing.T) {
	for _, scenario := range []string{"parent-input-close", "parent-output-close", "parent-diagnostic-close", "process-release", "role-original-close", "diagnostic-bytes", "changed-reap", "wait-error", "signal-exit"} {
		t.Run(scenario, func(t *testing.T) {
			child, role, anchor, diagnostic, done := storageActorCancelFixture(t)
			fault := errors.New("injected actual Close response lost")
			originalInput, originalOutput, originalDiagnostic := child.input, child.output, child.diagnostic
			child.closeFile = func(file *os.File) error {
				err := file.Close()
				if scenario == "parent-input-close" && file == originalInput || scenario == "parent-output-close" && file == originalOutput || scenario == "parent-diagnostic-close" && file == originalDiagnostic {
					err = errors.Join(err, fault)
				}
				return err
			}
			switch scenario {
			case "process-release":
				child.releaseProcess = func(*os.Process) error { return fault }
			case "role-original-close":
				original := role.staticShim
				role.closeFile = func(file *os.File) error {
					err := file.Close()
					if file == original {
						err = errors.Join(err, fault)
					}
					return err
				}
			case "diagnostic-bytes":
				if _, err := diagnostic.WriteString("actual diagnostic\n"); err != nil {
					t.Fatal(err)
				}
			case "changed-reap":
				anchor.changeReap = true
			case "wait-error":
				anchor.reapErr = fault
			case "signal-exit":
				anchor.exit.Code = 2
				anchor.exit.Status = 15
			}
			go storageActorServeCancel(role, diagnostic, done)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := child.cancelNewborn(ctx); err == nil {
				t.Fatal("uncertain cancellation passed")
			}
			_ = <-done
			if child.closed || child.uncertain == nil {
				t.Fatal("uncertain cancellation published closed")
			}
			before := anchor.reaps
			if err := child.cancelNewborn(ctx); err == nil || anchor.reaps != before {
				t.Fatal("unknown retried original consuming wait")
			}
			if scenario == "parent-input-close" || scenario == "role-original-close" || scenario == "diagnostic-bytes" || scenario == "changed-reap" || scenario == "signal-exit" {
				if anchor.reaps != 0 {
					t.Fatal("reaped without exact predecessor")
				}
			}
			if scenario == "diagnostic-bytes" && (!child.diagnosticEOF || string(child.diagnosticPrefix) != "actual diagnostic\n") {
				t.Fatal("lost actual diagnostic prefix/EOF")
			}
		})
	}
}

// TestStorageActorNormalReapRequiresOriginalReadiness preserves the original
// wait owner after both EOFs if canceled, hung up or still missing a waitable
// terminal. Poll readiness alone must never result in a consuming wait.
func TestStorageActorNormalReapRequiresOriginalReadiness(t *testing.T) {
	for _, scenario := range []string{"canceled", "hangup", "ready-without-exit"} {
		t.Run(scenario, func(t *testing.T) {
			child, role, anchor, diag, _ := storageActorCancelFixture(t)
			if err := errors.Join(role.writer.Close(), role.reader.Close(), diag.Close()); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()
			child.pidfd = int(r.Fd())
			wantObserves := 0
			switch scenario {
			case "canceled":
				closeOriginal := child.closeFile
				child.closeFile = func(f *os.File) error {
					cancel()
					return closeOriginal(f)
				}
			case "hangup":
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
			case "ready-without-exit":
				if _, err := w.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
				wantObserves = 1
			}
			err = child.reapNormal(ctx, func() error {
				t.Fatal("checked removal eligibility without the original terminal")
				return nil
			})
			if err == nil || child.closed || !child.outputEOF || !child.diagnosticEOF || anchor.observes != wantObserves || anchor.reaps != 0 || child.process == nil || child.pidfd != int(r.Fd()) {
				t.Fatalf("retirement lost its original wait owner: err=%v observations=%d reaps=%d", err, anchor.observes, anchor.reaps)
			}
		})
	}
}

// TestStorageActorCancelRejectsForgedAcknowledgement requires exact original
// binding/sequence/action/empty payload; plausible unrelated frames cannot
// authorize a wait even when both output pipes subsequently reach EOF.
func TestStorageActorCancelRejectsForgedAcknowledgement(t *testing.T) {
	for _, scenario := range []string{"binding", "sequence", "action", "payload", "failure", "trailing-output"} {
		t.Run(scenario, func(t *testing.T) {
			child, role, anchor, diagnostic, done := storageActorCancelFixture(t)
			go func() {
				request, err := readStorageActorFrame(role.reader)
				frame := storageActorFrame{SchemaVersion: 1, Binding: request.Binding, Sequence: request.Sequence, Action: "cancelled"}
				switch scenario {
				case "binding":
					frame.Binding = strings.Repeat("b", 64)
				case "sequence":
					frame.Sequence++
				case "action":
					frame.Action = "ready"
				case "payload":
					frame.Payload = []byte(`{"closed":true}`)
				case "failure":
					frame.Failure = "unknown"
				}
				if err == nil {
					err = writeStorageActorFrame(role.writer, frame)
				}
				if scenario == "trailing-output" && err == nil {
					_, err = io.WriteString(role.writer, "extra")
				}
				done <- errors.Join(err, role.writer.Close(), role.reader.Close(), diagnostic.Close())
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := child.cancelNewborn(ctx); err == nil {
				t.Fatal("forged ACK passed")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if child.closed || child.uncertain == nil || anchor.reaps != 0 {
				t.Fatal("forged ACK acquired original wait authority")
			}
		})
	}
}

// TestStorageActorCancelAdmissionIsIrreversible rejects finalization, missing
// ready observations and prior unknown before any pipe request or wait effect.
func TestStorageActorCancelAdmissionIsIrreversible(t *testing.T) {
	for _, scenario := range []string{"finalized", "prior-attempt", "unknown", "sequence", "ready"} {
		t.Run(scenario, func(t *testing.T) {
			child, _, anchor, _, _ := storageActorCancelFixture(t)
			switch scenario {
			case "finalized":
				child.finalized = true
			case "prior-attempt":
				child.cancelAttempted = true
			case "unknown":
				child.uncertain = fmt.Errorf("old observation unknown")
			case "sequence":
				child.sequence++
			case "ready":
				child.ready.Action = "prepared"
			}
			if err := child.cancelNewborn(context.Background()); err == nil || anchor.observes != 0 || anchor.reaps != 0 {
				t.Fatal("invalid phase sent cancellation")
			}
		})
	}
}
