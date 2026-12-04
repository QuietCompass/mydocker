package fsbench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// MaxLifecycleProbeDuration bounds the fixture's default readiness process.
	MaxLifecycleProbeDuration = 5 * time.Minute
	fixedWorkloadUmask        = 0o077
)

var workloadProcessSettings sync.Mutex

// RunWorkload executes one validated spec in an existing empty real directory.
// It serializes the process-wide fixed umask and returns only path-free evidence.
func RunWorkload(spec WorkloadSpec, workRoot, selfBinaryDigest string) (WorkloadResult, error) {
	return runWorkloadWithClock(spec, workRoot, selfBinaryDigest, time.Now)
}

// RunLifecycleProbe emits the fixture readiness token and otherwise performs no
// host access while waiting for context cancellation or the bounded lifetime.
func RunLifecycleProbe(ctx context.Context, stdout io.Writer, maximum time.Duration) error {
	if maximum <= 0 || maximum > MaxLifecycleProbeDuration {
		return errors.New("lifecycle probe duration is outside the supported bound")
	}
	written, err := io.WriteString(stdout, "READY\n")
	if err != nil || written != len("READY\n") {
		return errors.New("cannot emit lifecycle readiness")
	}
	timer := time.NewTimer(maximum)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// runWorkloadWithClock isolates timing injection for deterministic contract
// tests while production callers always supply time.Now's monotonic component.
func runWorkloadWithClock(spec WorkloadSpec, workRoot, selfBinaryDigest string, now func() time.Time) (WorkloadResult, error) {
	if err := spec.Validate(); err != nil {
		return WorkloadResult{}, err
	}
	if !validDigest(selfBinaryDigest) {
		return WorkloadResult{}, errors.New("self binary digest is invalid")
	}
	canonicalRoot, err := requireExistingDirectory(workRoot, true)
	if err != nil {
		return WorkloadResult{}, err
	}
	if now == nil {
		return WorkloadResult{}, errors.New("workload monotonic clock is unavailable")
	}
	specDigest, err := spec.DigestSHA256()
	if err != nil {
		return WorkloadResult{}, err
	}
	result := WorkloadResult{
		SchemaVersion:    WorkloadResultSchemaVersion,
		Kind:             spec.Kind,
		SpecDigest:       specDigest,
		SelfBinarySHA256: selfBinaryDigest,
		SyncPolicy:       spec.SyncPolicy,
	}
	workloadProcessSettings.Lock()
	oldUmask := unix.Umask(fixedWorkloadUmask)
	defer func() {
		unix.Umask(oldUmask)
		workloadProcessSettings.Unlock()
	}()
	switch spec.Kind {
	case WorkloadNoop:
		err = executeNoop(&result, now)
	case WorkloadSequentialWrite:
		err = executeSequentialWrite(spec, canonicalRoot, &result, now)
	case WorkloadRandomWrite:
		err = executeRandomWrite(spec, canonicalRoot, &result, now)
	case WorkloadMetadata:
		err = executeMetadata(spec, canonicalRoot, &result, now)
	default:
		err = errors.New("unsupported workload kind")
	}
	if err != nil {
		return WorkloadResult{}, safeError("filesystem workload", err)
	}
	if err := result.Validate(); err != nil {
		return WorkloadResult{}, err
	}
	return result, nil
}

// executeNoop records only the cost of the two prescribed monotonic boundaries.
func executeNoop(result *WorkloadResult, now func() time.Time) error {
	started := now()
	finished := now()
	duration, err := monotonicDuration(started, finished)
	if err != nil {
		return err
	}
	result.DurationNS = duration
	result.ChecksumSHA256 = digestBytes(nil)
	return nil
}

// executeSequentialWrite creates the output before timing, then measures only
// ordered writes, fdatasync, and publication of its directory entry.
func executeSequentialWrite(spec WorkloadSpec, root string, result *WorkloadResult, now func() time.Time) error {
	path := filepath.Join(root, "sequential.bin")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("cannot create sequential workload file")
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()
	buffer := make([]byte, int(spec.BlockBytes))
	started := now()
	var completed uint64
	var operations uint64
	for completed < spec.TotalBytes {
		length := spec.BlockBytes
		if remaining := spec.TotalBytes - completed; remaining < length {
			length = remaining
		}
		fillDeterministicBytes(buffer[:int(length)], completed)
		if err := writeAll(file, buffer[:int(length)]); err != nil {
			return errors.New("cannot write sequential workload block")
		}
		completed += length
		operations++
	}
	if err := unix.Fdatasync(int(file.Fd())); err != nil {
		return errors.New("cannot synchronize sequential workload data")
	}
	if err := syncDirectory(root); err != nil {
		return errors.New("cannot synchronize sequential workload directory")
	}
	finished := now()
	duration, err := monotonicDuration(started, finished)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return errors.New("cannot close sequential workload file")
	}
	closed = true
	checksum, err := digestRegularFile(path, spec.TotalBytes)
	if err != nil {
		return errors.New("cannot verify sequential workload content")
	}
	result.RequestedBytes = spec.TotalBytes
	result.CompletedBytes = completed
	result.RequestedOperations = divideRoundUp(spec.TotalBytes, spec.BlockBytes)
	result.CompletedOperations = operations
	result.RequestedFiles = 1
	result.CompletedFiles = 1
	result.DurationNS = duration
	result.ChecksumSHA256 = checksum
	return nil
}

// executeRandomWrite pre-sizes and synchronizes one file outside the timed
// region, then measures deterministic aligned writes and the fixed sync policy.
func executeRandomWrite(spec WorkloadSpec, root string, result *WorkloadResult, now func() time.Time) error {
	path := filepath.Join(root, "random.bin")
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("cannot create random workload file")
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()
	if err := file.Truncate(int64(spec.TotalBytes)); err != nil {
		return errors.New("cannot pre-size random workload file")
	}
	if err := unix.Fdatasync(int(file.Fd())); err != nil {
		return errors.New("cannot synchronize random workload pre-size")
	}
	blocks := spec.TotalBytes / spec.BlockBytes
	buffer := make([]byte, int(spec.BlockBytes))
	state := spec.Seed
	started := now()
	var completedBytes uint64
	var completedOperations uint64
	for operation := uint64(0); operation < spec.Operations; operation++ {
		state = splitMix64(state)
		block := state % blocks
		fillDeterministicBytes(buffer, spec.Seed^operation)
		if err := writeAllAt(file, buffer, int64(block*spec.BlockBytes)); err != nil {
			return errors.New("cannot write random workload block")
		}
		completedBytes += spec.BlockBytes
		completedOperations++
	}
	if err := unix.Fdatasync(int(file.Fd())); err != nil {
		return errors.New("cannot synchronize random workload data")
	}
	if err := syncDirectory(root); err != nil {
		return errors.New("cannot synchronize random workload directory")
	}
	finished := now()
	duration, err := monotonicDuration(started, finished)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return errors.New("cannot close random workload file")
	}
	closed = true
	checksum, err := digestRegularFile(path, spec.TotalBytes)
	if err != nil {
		return errors.New("cannot verify random workload content")
	}
	result.RequestedBytes = spec.BlockBytes * spec.Operations
	result.CompletedBytes = completedBytes
	result.RequestedOperations = spec.Operations
	result.CompletedOperations = completedOperations
	result.RequestedFiles = 1
	result.CompletedFiles = 1
	result.DurationNS = duration
	result.ChecksumSHA256 = checksum
	return nil
}

// executeMetadata measures a deterministic create/stat/rename/remove sequence
// and one final directory sync, then verifies the target is empty after timing.
func executeMetadata(spec WorkloadSpec, root string, result *WorkloadResult, now func() time.Time) error {
	hash := sha256.New()
	started := now()
	var completed uint64
	for index := uint64(0); index < spec.Files; index++ {
		originalName := fmt.Sprintf("entry-%08d", index)
		renamedName := fmt.Sprintf("renamed-%08d", index)
		original := filepath.Join(root, originalName)
		renamed := filepath.Join(root, renamedName)
		file, err := os.OpenFile(original, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return errors.New("cannot create metadata workload file")
		}
		if err := file.Close(); err != nil {
			return errors.New("cannot close metadata workload file")
		}
		completed++
		if _, err := os.Lstat(original); err != nil {
			return errors.New("cannot stat metadata workload file")
		}
		completed++
		if err := os.Rename(original, renamed); err != nil {
			return errors.New("cannot rename metadata workload file")
		}
		completed++
		if err := os.Remove(renamed); err != nil {
			return errors.New("cannot remove metadata workload file")
		}
		completed++
		_, _ = fmt.Fprintf(hash, "%s\x00%s\x00", originalName, renamedName)
	}
	if err := syncDirectory(root); err != nil {
		return errors.New("cannot synchronize metadata workload directory")
	}
	finished := now()
	duration, err := monotonicDuration(started, finished)
	if err != nil {
		return err
	}
	if _, err := requireExistingDirectory(root, true); err != nil {
		return errors.New("metadata workload left unexpected entries")
	}
	requestedOperations := spec.Files * 4
	result.RequestedOperations = requestedOperations
	result.CompletedOperations = completed
	result.RequestedFiles = spec.Files
	result.CompletedFiles = spec.Files
	result.DurationNS = duration
	result.ChecksumSHA256 = "sha256:" + hex.EncodeToString(hash.Sum(nil))
	return nil
}

// writeAllAt handles short positional writes without changing the shared file offset.
func writeAllAt(file *os.File, payload []byte, offset int64) error {
	for len(payload) > 0 {
		written, err := file.WriteAt(payload, offset)
		if err != nil {
			return err
		}
		if written <= 0 || written > len(payload) {
			return io.ErrShortWrite
		}
		payload = payload[written:]
		offset += int64(written)
	}
	return nil
}

// fillDeterministicBytes generates stable incompressible-enough fixture content
// without depending on math/rand's implementation across Go releases.
func fillDeterministicBytes(destination []byte, seed uint64) {
	state := seed
	for index := range destination {
		if index%8 == 0 {
			state = splitMix64(state)
		}
		destination[index] = byte(state >> (uint(index%8) * 8))
	}
}

// splitMix64 advances the fixed integer generator used for offsets and payload bytes.
func splitMix64(state uint64) uint64 {
	state += 0x9e3779b97f4a7c15
	state = (state ^ (state >> 30)) * 0xbf58476d1ce4e5b9
	state = (state ^ (state >> 27)) * 0x94d049bb133111eb
	return state ^ (state >> 31)
}

// monotonicDuration rejects reversed clock evidence and converts the selected
// in-process boundary into an integer nanosecond sample.
func monotonicDuration(started, finished time.Time) (int64, error) {
	duration := finished.Sub(started)
	if duration < 0 {
		return 0, errors.New("workload monotonic clock moved backwards")
	}
	return duration.Nanoseconds(), nil
}
