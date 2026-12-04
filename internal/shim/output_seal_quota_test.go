package shim

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/logstore"
	"mydocker/internal/outputquota"
)

// quotaFinalizerSpy requires actual terminal persistence before its optional finalizer is called.
type quotaFinalizerSpy struct {
	store    *logstore.Store
	terminal *memoryTerminalStore
	calls    atomic.Int32
	err      error
	invalid  bool
}

// Seal refuses fallback to a legacy footer for bounded output.
func (s *quotaFinalizerSpy) Seal(logstore.SealRequest) (logstore.SealRecord, error) {
	return logstore.SealRecord{}, errors.New("bounded finalizer fell back to legacy seal")
}

// FinalizeOutput checks the independently committed terminal before forwarding the real log finalization.
func (s *quotaFinalizerSpy) FinalizeOutput(r logstore.SealRequest) (logstore.OutputFinalization, error) {
	s.calls.Add(1)
	terminal, found, e := s.terminal.Load()
	if e != nil || !found || terminal.ChecksumSHA256 != r.TerminalSHA256 || terminal.Reason != TerminalChildExit {
		return logstore.OutputFinalization{}, errors.New("final preceded durable child terminal")
	}
	if s.err != nil {
		return logstore.OutputFinalization{}, s.err
	}
	if s.invalid {
		return logstore.OutputFinalization{}, nil
	}
	return s.store.FinalizeOutput(r)
}

// newQuotaFinalizerFixture uses a fake child around real private log bytes, never a workload or namespace.
func newQuotaFinalizerFixture(t *testing.T, child *fakeChild, terminal *memoryTerminalStore) (*Wrapper, *quotaFinalizerSpy, *logstore.Reader) {
	t.Helper()
	spec := testInitSpec(t, "op-quota-final", "container-quota-final", "attempt-quota-final")
	directory := t.TempDir()
	if e := os.Chmod(directory, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := outputquota.Resolve(outputquota.MinSpoolBytes)
	if e != nil {
		t.Fatal(e)
	}
	digest, e := policy.EvidenceDigest()
	if e != nil {
		t.Fatal(e)
	}
	binding := logstore.QuotaBinding{Owner: spec.Owner, Identity: logstore.Identity{ContainerID: spec.ContainerID, AttemptID: spec.AttemptID}, WrapperEvidenceSHA256: spec.WrapperEvidence, Policy: policy, PolicySHA256: digest}
	path := filepath.Join(directory, "workload.log")
	store, e := logstore.Open(path, binding.Identity, logstore.WithOutputQuota(binding))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = store.Close() })
	stdout, e := NewLogWriter(store, logstore.StreamStdout)
	if e != nil {
		t.Fatal(e)
	}
	stderr, e := NewLogWriter(store, logstore.StreamStderr)
	if e != nil {
		t.Fatal(e)
	}
	sticky := newStickyErrorWriter(stdout)
	if n, e := sticky.Write(bytes.Repeat([]byte("x"), 128<<10)); e != nil || n != 128<<10 || sticky.Err() != nil {
		t.Fatal("normal quota discard became drain failure", e)
	}
	spy := &quotaFinalizerSpy{store: store, terminal: terminal}
	wrapper, e := NewInit(spec, InitDependencies{Runner: &fakeRunner{child: child}, Stdout: stdout, Stderr: stderr, Terminal: terminal, Clock: fixedClock{now: testTime()}, OutputSealer: spy})
	if e != nil {
		t.Fatal(e)
	}
	reader, e := logstore.OpenReader(path, binding.Identity, logstore.WithOutputQuota(binding))
	if e != nil {
		t.Fatal(e)
	}
	return wrapper, spy, reader
}

// TestQuotaOutputFinalizationRequiresFreshWait preserves terminal qualification and never labels truncated output complete.
func TestQuotaOutputFinalizationRequiresFreshWait(t *testing.T) {
	for _, mode := range []string{"drained", "wait diagnostic", "wait failure", "sealer failure", "invalid reply"} {
		t.Run(mode, func(t *testing.T) {
			child := newFakeChild()
			wrapper, spy, reader := newQuotaFinalizerFixture(t, child, &memoryTerminalStore{})
			exit := successfulExit(child.identity, 23, domain.EvidenceUnknown)
			switch mode {
			case "wait diagnostic":
				exit.ExitCode = nil
				exit.WaitError = "stdout drain failed"
			case "wait failure":
				child.waitErr = errors.New("stderr descriptor close failed")
			case "sealer failure":
				spy.err = errors.New("final fsync failed")
			case "invalid reply":
				spy.invalid = true
			}
			if _, e := wrapper.Release(); e != nil {
				t.Fatal(e)
			}
			child.exit <- exit
			observed := waitForState(t, wrapper, StateTerminal)
			record := observed.Terminal
			request := logstore.SealRequest{Owner: record.Owner, Identity: logstore.Identity{ContainerID: record.ContainerID, AttemptID: record.AttemptID}, WrapperEvidenceSHA256: record.WrapperEvidence, TerminalSHA256: record.ChecksumSHA256}
			output, e := reader.QuotaObservation(context.Background(), &request)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "drained" {
				if spy.calls.Load() != 1 || wrapper.OutputSealError() != nil || output.Final == nil || output.Final.State != "truncated" || record.Reason != TerminalChildExit {
					t.Fatal(output, wrapper.OutputSealError())
				}
			} else {
				if output.Final != nil {
					t.Fatal("incomplete output got final proof")
				}
				if mode == "wait diagnostic" || mode == "wait failure" {
					if spy.calls.Load() != 0 || record.Reason != TerminalWaitFailed {
						t.Fatal("failed drain qualified final")
					}
				} else if spy.calls.Load() != 1 || wrapper.OutputSealError() == nil || record.Reason != TerminalChildExit {
					t.Fatal("sealer changed child outcome or hid failure")
				}
			}
			for i := 0; i < 3; i++ {
				if _, e := wrapper.Inspect(); e != nil {
					t.Fatal(e)
				}
			}
			if spy.calls.Load() > 1 {
				t.Fatal("final retried")
			}
		})
	}
}
