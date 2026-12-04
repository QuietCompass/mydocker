package logstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"

	"mydocker/internal/outputquota"
)

// quotaSnapshotFixture retains a real private spool with optional loss/final
// controls; all owner and terminal evidence is explicitly synthetic.
func quotaSnapshotFixture(t *testing.T, truncated, finalized bool) (string, QuotaBinding, SealRequest) {
	t.Helper()
	binding, request := testQuotaBinding(t, outputquota.MinSpoolBytes)
	path := newLogPath(t)
	store := openTestStore(t, path, binding.Identity, WithOutputQuota(binding))
	n := 3
	if truncated {
		n = 128 << 10
	}
	if _, err := store.Consume(StreamStdout, bytes.Repeat([]byte{0, 1, 2}, n)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Consume(StreamStderr, []byte("stderr\n")); err != nil {
		t.Fatal(err)
	}
	if finalized {
		if _, err := store.FinalizeOutput(request); err != nil {
			t.Fatal(err)
		}
	}
	closeTestStore(t, store)
	return path, binding, request
}

// TestQuotaSnapshotPagesAndControlsShareOneInventory checks active, finalized
// and truncated snapshots, no-frame completion, exact cursors and terminal binding.
func TestQuotaSnapshotPagesAndControlsShareOneInventory(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		for _, finalized := range []bool{false, true} {
			t.Run(fmt.Sprintf("loss=%t/final=%t", truncated, finalized), func(t *testing.T) {
				path, binding, request := quotaSnapshotFixture(t, truncated, finalized)
				reader, err := OpenQuotaReader(context.Background(), path, binding.Identity, binding)
				if err != nil {
					t.Fatal(err)
				}
				full, err := reader.ReadQuotaSnapshot(context.Background(), 0, MaxQuotaPageFrames, &request)
				if err != nil || full.Observation.Header.Binding != binding || (full.Observation.Truncation != nil) != truncated || (full.Observation.Final != nil) != finalized {
					t.Fatalf("wrong snapshot controls: %+v %v", full, err)
				}
				raw, err := os.ReadFile(path)
				if err != nil || full.EncodedSpoolBytes != uint64(len(raw)) {
					t.Fatalf("encoded size not bound to snapshot: %d %v", full.EncodedSpoolBytes, err)
				}
				var want QuotaInventory
				for _, frame := range full.Frames {
					want.FinalCursor = frame.Cursor
					if frame.Stream == StreamStdout {
						want.StdoutSequence++
						want.StdoutBytes += uint64(len(frame.Payload))
					} else {
						want.StderrSequence++
						want.StderrBytes += uint64(len(frame.Payload))
					}
				}
				for _, record := range quotaRawRecords(t, raw) {
					if bytes.Equal(record[framePrefixBytes:framePrefixBytes+8], []byte{'M', 'D', 'L', 'G', 0, 0, 0, 1}) {
						want.EncodedDataBytes += uint64(len(record))
					}
				}
				if want != full.Inventory || (finalized && full.Observation.Final.Inventory != full.Inventory) || (truncated && full.Observation.Truncation.Inventory != full.Inventory) {
					t.Fatalf("inventory differs from actual frames/controls: %+v %+v", full, want)
				}
				for after := Cursor(0); after <= want.FinalCursor; after++ {
					page, err := reader.ReadQuotaSnapshot(context.Background(), after, 1, nil)
					if err != nil || page.Inventory != full.Inventory || page.EncodedSpoolBytes != full.EncodedSpoolBytes || page.Observation.Final != nil {
						t.Fatalf("page was a different or unbound snapshot: %+v %v", page, err)
					}
					if after == want.FinalCursor {
						if len(page.Frames) != 0 {
							t.Fatal("end cursor returned data")
						}
					} else if len(page.Frames) != 1 || !reflect.DeepEqual(page.Frames[0], full.Frames[int(after)]) {
						t.Fatal("page cursor or bytes changed")
					}
				}
				zero, err := reader.ReadQuotaSnapshot(context.Background(), 0, 0, &request)
				if err != nil || len(zero.Frames) != 0 || zero.Inventory != full.Inventory || zero.EncodedSpoolBytes != full.EncodedSpoolBytes || !reflect.DeepEqual(zero.Observation, full.Observation) {
					t.Fatalf("limit zero collected frames or lost completion inventory: %+v %v", zero, err)
				}
				for _, limit := range []int{0, 1} {
					bad, err := reader.ReadQuotaSnapshot(context.Background(), want.FinalCursor+1, limit, nil)
					if !errors.Is(err, ErrCursorGap) || !reflect.DeepEqual(bad, QuotaSnapshot{}) {
						t.Fatalf("future cursor escaped: %+v %v", bad, err)
					}
				}
				wrong := request
				wrong.TerminalSHA256 = binding.WrapperEvidenceSHA256
				if finalized {
					bad, err := reader.ReadQuotaSnapshot(context.Background(), 0, 1, &wrong)
					if err == nil || !reflect.DeepEqual(bad, QuotaSnapshot{}) {
						t.Fatalf("foreign terminal returned frames or proof: %+v %v", bad, err)
					}
				}
			})
		}
	}
}

// quotaSnapshotTrace records actual read-only descriptor operations and permits
// deterministic cancellation or lock probes without adding production hooks.
type quotaSnapshotTrace struct {
	FilePrimitives
	opens, closes, reads, prefixes, maxRead, lstats, syncs int
	onLstat, onRead, onSync, onDirectorySync               func()
}

// Lstat counts each actual path read and may cancel before the next component.
func (trace *quotaSnapshotTrace) Lstat(path string) (os.FileInfo, error) {
	trace.lstats++
	info, err := trace.FilePrimitives.Lstat(path)
	if trace.onLstat != nil {
		trace.onLstat()
	}
	return info, err
}

// OpenFile rejects mutations and counts the single data FD for each snapshot.
func (trace *quotaSnapshotTrace) OpenFile(path string, flags int, mode os.FileMode) (File, error) {
	if flags != os.O_RDONLY {
		return nil, errors.New("snapshot attempted a writable open")
	}
	file, err := trace.FilePrimitives.OpenFile(path, flags, mode)
	if err != nil {
		return nil, err
	}
	trace.opens++
	return quotaSnapshotTraceFile{File: file, trace: trace}, nil
}

// OpenDirectory keeps parent synchronization observable on a separate directory FD.
func (trace *quotaSnapshotTrace) OpenDirectory(path string) (Directory, error) {
	directory, err := trace.FilePrimitives.OpenDirectory(path)
	if err != nil {
		return nil, err
	}
	return quotaSnapshotTraceDirectory{Directory: directory, trace: trace}, nil
}

// quotaSnapshotTraceFile records data scan bounds without retaining decoded history.
type quotaSnapshotTraceFile struct {
	File
	trace *quotaSnapshotTrace
}

// ReadAt counts each complete-record prefix and invokes a deterministic read hook.
func (file quotaSnapshotTraceFile) ReadAt(payload []byte, offset int64) (int, error) {
	file.trace.reads++
	if len(payload) == framePrefixBytes {
		file.trace.prefixes++
	}
	if len(payload) > file.trace.maxRead {
		file.trace.maxRead = len(payload)
	}
	n, err := file.File.ReadAt(payload, offset)
	if file.trace.onRead != nil {
		file.trace.onRead()
	}
	return n, err
}

// Sync confirms the shared lock still protects the exact scanned descriptor.
func (file quotaSnapshotTraceFile) Sync() error {
	file.trace.syncs++
	if file.trace.onSync != nil {
		file.trace.onSync()
	}
	return file.File.Sync()
}

// Close records unconditional cleanup, including cancelled constructor scans.
func (file quotaSnapshotTraceFile) Close() error {
	file.trace.closes++
	return file.File.Close()
}

// quotaSnapshotTraceDirectory observes the same snapshot's parent durability.
type quotaSnapshotTraceDirectory struct {
	Directory
	trace *quotaSnapshotTrace
}

// Sync permits a lock probe during the final parent synchronization boundary.
func (directory quotaSnapshotTraceDirectory) Sync() error {
	if directory.trace.onDirectorySync != nil {
		directory.trace.onDirectorySync()
	}
	return directory.Directory.Sync()
}

// TestQuotaSnapshotSingleLockedScanAndBoundedPage proves that a small page
// validates all records only once and holds its shared lock through both syncs.
func TestQuotaSnapshotSingleLockedScanAndBoundedPage(t *testing.T) {
	path, binding, request := quotaSnapshotFixture(t, true, true)
	reader, err := OpenQuotaReader(context.Background(), path, binding.Identity, binding)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	checks := 0
	check := func() {
		checks++
		if err := acquireCommitLock(probe, unix.F_WRLCK, false); !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EACCES) {
			_ = releaseCommitLock(probe)
			t.Fatalf("read snapshot released shared lock before publication: %v", err)
		}
	}
	trace := &quotaSnapshotTrace{FilePrimitives: osFilePrimitives{}, onRead: check, onSync: check, onDirectorySync: check}
	reader.files = trace
	out, err := reader.ReadQuotaSnapshot(context.Background(), 0, 1, &request)
	if err != nil || len(out.Frames) != 1 || out.Inventory.FinalCursor < 2 || out.Observation.Final == nil {
		t.Fatalf("bounded page snapshot: %+v %v", out, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if trace.opens != 1 || trace.closes != 1 || trace.syncs != 1 || trace.prefixes != len(quotaRawRecords(t, raw)) || checks != trace.reads+2 || trace.maxRead > int(outputquota.MaxPayloadBytes)+frameFixedBytes+2*maxIdentityBytes {
		t.Fatalf("scan duplicated history, retained excess scratch or changed FDs: %+v", trace)
	}
	if err := acquireCommitLock(probe, unix.F_WRLCK, false); err != nil {
		t.Fatalf("snapshot retained lock after return: %v", err)
	}
	if err := releaseCommitLock(probe); err != nil {
		t.Fatal(err)
	}
}

// TestQuotaSnapshotConstructorAndPageCancelDuringPathsOrReads checks cancellation
// in the initial full scan and subsequent pages, including cleanup and no rewrite.
func TestQuotaSnapshotConstructorAndPageCancelDuringPathsOrReads(t *testing.T) {
	path, binding, _ := quotaSnapshotFixture(t, true, true)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, constructor := range []bool{false, true} {
		for _, stage := range []string{"preflight", "path", "read", "sync", "directory-sync"} {
			t.Run(fmt.Sprintf("constructor=%t/%s", constructor, stage), func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				trace := &quotaSnapshotTrace{FilePrimitives: osFilePrimitives{}}
				switch stage {
				case "preflight":
					cancel()
				case "path":
					trace.onLstat = cancel
				case "read":
					trace.onRead = cancel
				case "sync":
					trace.onSync = cancel
				case "directory-sync":
					trace.onDirectorySync = cancel
				}
				var err error
				if constructor {
					var reader *Reader
					reader, err = OpenQuotaReader(ctx, path, binding.Identity, binding, WithFilePrimitives(trace))
					if reader != nil {
						t.Fatal("cancelled constructor returned authority")
					}
				} else {
					reader, openErr := OpenQuotaReader(context.Background(), path, binding.Identity, binding)
					if openErr != nil {
						t.Fatal(openErr)
					}
					reader.files = trace
					var out QuotaSnapshot
					out, err = reader.ReadQuotaSnapshot(ctx, 0, 1, nil)
					if !reflect.DeepEqual(out, QuotaSnapshot{}) {
						t.Fatalf("cancelled page leaked facts: %+v", out)
					}
				}
				if !errors.Is(err, context.Canceled) || trace.opens != trace.closes || (stage == "path" && trace.lstats != 1) || (stage == "read" && trace.reads != 1) || (stage == "preflight" && trace.lstats != 0) {
					t.Fatalf("cancellation failed to stop boundary: %+v %v", trace, err)
				}
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("cancelled reader modified log")
				}
				if _, err := OpenQuotaReader(context.Background(), path, binding.Identity, binding); err != nil {
					t.Fatalf("cancelled scan leaked lock/FD: %v", err)
				}
			})
		}
	}
}

// TestQuotaSnapshotFailuresEraseFramesInventoryAndProof exercises descriptor
// failures for both construction and a page whose controls would otherwise verify.
func TestQuotaSnapshotFailuresEraseFramesInventoryAndProof(t *testing.T) {
	path, binding, request := quotaSnapshotFixture(t, true, true)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"open", "stat", "lock", "read", "file-sync", "directory-open", "directory-stat", "directory-sync", "directory-close", "unlock", "file-close"} {
		t.Run(stage, func(t *testing.T) {
			fault := &completionFaultPrimitives{FilePrimitives: osFilePrimitives{}, fail: stage}
			if reader, err := OpenQuotaReader(context.Background(), path, binding.Identity, binding, WithFilePrimitives(fault)); err == nil || reader != nil {
				t.Fatalf("failed constructor returned reader: %v", err)
			}
			reader, err := OpenQuotaReader(context.Background(), path, binding.Identity, binding)
			if err != nil {
				t.Fatal(err)
			}
			reader.files = fault
			out, err := reader.ReadQuotaSnapshot(context.Background(), 0, 1, &request)
			if err == nil || !reflect.DeepEqual(out, QuotaSnapshot{}) {
				t.Fatalf("failed page retained any data or proof: %+v %v", out, err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("failed reader changed raw bytes")
			}
			reader.files = osFilePrimitives{}
			if out, err := reader.ReadQuotaSnapshot(context.Background(), 0, 1, &request); err != nil || out.Observation.Final == nil {
				t.Fatalf("failed snapshot leaked an FD or lock: %+v %v", out, err)
			}
		})
	}
}

// TestQuotaSnapshotPageCapNeverCollectsWholeHistory verifies the positive cap
// and zero-limit semantics against more real data frames than one page can hold.
func TestQuotaSnapshotPageCapNeverCollectsWholeHistory(t *testing.T) {
	binding, _ := testQuotaBinding(t, outputquota.MinSpoolBytes)
	path := newLogPath(t)
	store := openTestStore(t, path, binding.Identity, WithOutputQuota(binding))
	for i := 0; i < MaxQuotaPageFrames+37; i++ {
		if _, err := store.Consume(StreamStdout, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	closeTestStore(t, store)
	reader, err := OpenQuotaReader(context.Background(), path, binding.Identity, binding)
	if err != nil {
		t.Fatal(err)
	}
	zero, err := reader.ReadQuotaSnapshot(context.Background(), 0, 0, nil)
	if err != nil || len(zero.Frames) != 0 || zero.Inventory.FinalCursor != MaxQuotaPageFrames+37 || zero.Inventory.StdoutBytes != MaxQuotaPageFrames+37 {
		t.Fatalf("limit zero collected history or hid active inventory: %+v %v", zero, err)
	}
	page, err := reader.ReadQuotaSnapshot(context.Background(), 0, MaxQuotaPageFrames, nil)
	if err != nil || len(page.Frames) != MaxQuotaPageFrames || page.Inventory != zero.Inventory {
		t.Fatalf("first page unbounded or incomplete inventory: %+v %v", page, err)
	}
	last, err := reader.ReadQuotaSnapshot(context.Background(), page.Frames[len(page.Frames)-1].Cursor, MaxQuotaPageFrames, nil)
	if err != nil || len(last.Frames) != 37 || last.Inventory != zero.Inventory || last.Frames[36].Cursor != zero.Inventory.FinalCursor {
		t.Fatalf("remaining history changed: %+v %v", last, err)
	}
	for _, limit := range []int{-1, MaxQuotaPageFrames + 1} {
		trace := &quotaSnapshotTrace{FilePrimitives: osFilePrimitives{}}
		reader.files = trace
		out, err := reader.ReadQuotaSnapshot(context.Background(), 0, limit, nil)
		if !errors.Is(err, ErrInvalidLimit) || !reflect.DeepEqual(out, QuotaSnapshot{}) || trace.lstats != 0 {
			t.Fatalf("invalid limit reached files or returned frames: %+v %v", out, err)
		}
	}
}

// TestQuotaSnapshotExplicitAuthorityRejectsBeforeIO keeps both constructors
// distinct and forbids nil contexts, conflicting options and foreign identities.
func TestQuotaSnapshotExplicitAuthorityRejectsBeforeIO(t *testing.T) {
	binding, _ := testQuotaBinding(t, outputquota.MinSpoolBytes)
	trace := &quotaSnapshotTrace{FilePrimitives: osFilePrimitives{}}
	path := newLogPath(t)
	for name, test := range map[string]func() (*Reader, error){
		"nil context": func() (*Reader, error) {
			return OpenQuotaReader(nil, path, binding.Identity, binding, WithFilePrimitives(trace))
		},
		"zero authority": func() (*Reader, error) {
			return OpenQuotaReader(context.Background(), path, binding.Identity, QuotaBinding{}, WithFilePrimitives(trace))
		},
		"different identity": func() (*Reader, error) {
			identity := binding.Identity
			identity.AttemptID = "foreign"
			return OpenQuotaReader(context.Background(), path, identity, binding, WithFilePrimitives(trace))
		},
		"duplicate authority": func() (*Reader, error) {
			return OpenQuotaReader(context.Background(), path, binding.Identity, binding, WithOutputQuota(binding), WithFilePrimitives(trace))
		},
		"nil option": func() (*Reader, error) {
			return OpenQuotaReader(context.Background(), path, binding.Identity, binding, nil, WithFilePrimitives(trace))
		},
	} {
		t.Run(name, func(t *testing.T) {
			if reader, err := test(); err == nil || reader != nil || trace.lstats != 0 || trace.opens != 0 {
				t.Fatalf("invalid quota constructor reached I/O: %+v %v", reader, err)
			}
		})
	}
	store := openTestStore(t, path, binding.Identity)
	closeTestStore(t, store)
	legacy, err := OpenReader(path, binding.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if reader, err := OpenQuotaReader(context.Background(), path, binding.Identity, binding); err == nil || reader != nil {
		t.Fatal("explicit quota adopted empty legacy log")
	}
	if out, err := legacy.ReadQuotaSnapshot(context.Background(), 0, 1, nil); !errors.Is(err, ErrQuotaRequired) || !reflect.DeepEqual(out, QuotaSnapshot{}) {
		t.Fatalf("legacy reader became quota authority: %+v %v", out, err)
	}
	var absent *Reader
	if out, err := absent.ReadQuotaSnapshot(context.Background(), 0, 1, nil); !errors.Is(err, ErrClosed) || !reflect.DeepEqual(out, QuotaSnapshot{}) {
		t.Fatal("nil reader returned facts")
	}
}

// TestQuotaSnapshotEveryRecordPartialTailIsPreserved exercises both opening and
// an existing descriptor-free reader across short policy/data/marker/final tails.
func TestQuotaSnapshotEveryRecordPartialTailIsPreserved(t *testing.T) {
	path, binding, request := quotaSnapshotFixture(t, true, true)
	reader, err := OpenQuotaReader(context.Background(), path, binding.Identity, binding)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	offset := 0
	for index, record := range quotaRawRecords(t, raw) {
		for _, cut := range []int{1, 7, 47, 48, 55, 56, len(record) - 1} {
			t.Run(fmt.Sprintf("record=%d/cut=%d", index, cut), func(t *testing.T) {
				partial := raw[:offset+cut]
				if err := os.WriteFile(path, partial, 0o600); err != nil {
					t.Fatal(err)
				}
				if opened, err := OpenQuotaReader(context.Background(), path, binding.Identity, binding); err == nil || opened != nil {
					t.Fatal("partial record accepted by quota constructor")
				}
				out, err := reader.ReadQuotaSnapshot(context.Background(), 0, 1, &request)
				if err == nil || !reflect.DeepEqual(out, QuotaSnapshot{}) {
					t.Fatalf("partial log returned prefix facts: %+v %v", out, err)
				}
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(after, partial) {
					t.Fatal("bounded partial tail was repaired or changed")
				}
			})
		}
		offset += len(record)
	}
}

// TestQuotaSnapshotRejectsChangedFileAfterScan prevents synchronized facts from
// escaping if a fault replaces the pathname or grows the file before return.
func TestQuotaSnapshotRejectsChangedFileAfterScan(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprint(replace), func(t *testing.T) {
			path, binding, request := quotaSnapshotFixture(t, true, true)
			reader, err := OpenQuotaReader(context.Background(), path, binding.Identity, binding)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			fault := &completionFaultPrimitives{FilePrimitives: osFilePrimitives{}}
			fault.onSync = func() {
				if replace {
					if err := os.Rename(path, path+".original"); err != nil {
						t.Fatal(err)
					}
				} else {
					raw = append(raw, 0)
				}
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			reader.files = fault
			out, err := reader.ReadQuotaSnapshot(context.Background(), 0, 1, &request)
			if err == nil || !reflect.DeepEqual(out, QuotaSnapshot{}) {
				t.Fatalf("changed log returned a stale combined snapshot: %+v %v", out, err)
			}
		})
	}
}
