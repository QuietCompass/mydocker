//go:build linux && amd64 && mydocker_rootful

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"

	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/slim"
)

const publicStreamRounds = 8

// TestNativePublicExecutorStreamStress admits only the explicit disposable OCI role
// and exercises eight fixed commands through one Running reference Executor.
func TestNativePublicExecutorStreamStress(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "stream-stress" {
		t.Skip("dedicated public stream stress guest disabled")
	}
	runNativePublicExecutor(t, nil, "stream-stress")
}

// streamFileIdentity keeps the kernel device/inode of an actual procfs link,
// cgroup or spool directory for comparison throughout this one guest boot.
func streamFileIdentity(t *testing.T, path string) streamFileID {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil || st.Ino == 0 {
		t.Fatal("unreadable original", path, err)
	}
	return streamFileID{uint64(st.Dev), st.Ino}
}

// streamRead reads complete bounded kernel records or stops this evidence capture.
func streamRead(t *testing.T, path string) string {
	t.Helper()
	raw, err := readRootfulM5ReconnectBounded(path, 64<<10)
	if err != nil {
		t.Fatal(path, err)
	}
	return strings.TrimSpace(string(raw))
}

// streamGroupMembers reads the complete process (not thread) inventory of one named cgroup.
func streamGroupMembers(t *testing.T, path string) []int {
	t.Helper()
	ids, err := streamIDs(strings.Fields(streamRead(t, filepath.Join(path, "cgroup.procs"))))
	if err != nil {
		t.Fatal(path, err)
	}
	return ids
}

// streamProcessFacts reads one member of the original cgroup, including its
// namespace-relative session/group numbers and the original executable inode.
func streamProcessFacts(t *testing.T, pid int) streamProcess {
	t.Helper()
	root := fmt.Sprintf("/proc/%d", pid)
	fields := map[string][]string{}
	for _, line := range strings.Split(streamRead(t, root+"/status"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			fields[k] = strings.Fields(v)
		}
	}
	number := func(key string, i int) uint64 {
		t.Helper()
		if i < 0 || i >= len(fields[key]) {
			t.Fatal("missing proc status field", key)
		}
		n, err := strconv.ParseUint(fields[key][i], 10, 64)
		if err != nil {
			t.Fatal(key, err)
		}
		return n
	}
	stat := streamRead(t, root+"/stat")
	close := strings.LastIndex(stat, ") ")
	if close < 0 {
		t.Fatal("malformed proc stat", pid)
	}
	tail := strings.Fields(stat[close+2:])
	if len(tail) < 20 || tail[0] == "Z" || tail[0] == "X" {
		t.Fatal("original process is unavailable", pid)
	}
	start, err := strconv.ParseUint(tail[19], 10, 64)
	if err != nil || start == 0 {
		t.Fatal("invalid original process start", pid, err)
	}
	fds, err := os.ReadDir(root + "/fd")
	if err != nil || len(fds) == 0 {
		t.Fatal("original descriptors unavailable", pid, err)
	}
	var objects []streamFileID
	for _, entry := range fds {
		var st unix.Stat_t
		if err := unix.Stat(filepath.Join(root, "fd", entry.Name()), &st); errors.Is(err, unix.ENOENT) {
			continue
		} else if err != nil {
			t.Fatal("unreadable original process descriptor", pid, entry.Name(), err)
		}
		objects = append(objects, streamFileID{uint64(st.Dev), st.Ino})
	}
	if values := fields["VmRSS"]; len(values) != 2 || values[1] != "kB" {
		t.Fatal("missing RSS units", pid)
	}
	if len(fields["NSpid"]) < 2 || int(number("NSpid", 0)) != pid {
		t.Fatal("subject lacks nested PID namespace", pid)
	}
	return streamProcess{
		PID: pid, Parent: int(number("PPid", 0)), Start: start,
		LocalPID:  int(number("NSpid", len(fields["NSpid"])-1)),
		LocalPGID: int(number("NSpgid", len(fields["NSpgid"])-1)),
		LocalSID:  int(number("NSsid", len(fields["NSsid"])-1)),
		Namespace: streamFileIdentity(t, root+"/ns/pid"), Executable: streamFileIdentity(t, root+"/exe"),
		FDs: len(fds), OpenObjects: objects, RSSKiB: number("VmRSS", 0),
	}
}

// streamVerifyBinary joins the live executable through its procfs link to
// the exact preflight binary, with the two subject pidfds held throughout.
func streamVerifyBinary(t *testing.T, p streamProcess, want string) {
	t.Helper()
	f, err := os.Open(fmt.Sprintf("/proc/%d/exe", p.PID))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size <= 0 || st.Size > 64<<20 || (streamFileID{uint64(st.Dev), st.Ino}) != p.Executable {
		t.Fatal("unexpected original executable identity", p.PID, err)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, st.Size+1))
	if err != nil || n != st.Size || fmt.Sprintf("%x", h.Sum(nil)) != want {
		t.Fatal("live binary differs from guest preflight", p.PID, err)
	}
}

// streamNamespaceMembers inventories the original private procfs, which also
// exposes unreaped children that would be absent from cgroup.procs.
func streamNamespaceMembers(t *testing.T, wrapper streamProcess) []int {
	t.Helper()
	path := fmt.Sprintf("/proc/%d/root/proc", wrapper.PID)
	var fs unix.Statfs_t
	if err := unix.Statfs(path, &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC || streamFileIdentity(t, path+"/1/ns/pid") != wrapper.Namespace {
		t.Fatal("PID1 private procfs differs", err)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if s := entry.Name(); s != "" && s[0] >= '0' && s[0] <= '9' {
			names = append(names, s)
		}
	}
	ids, err := streamIDs(names)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// streamPressure reads limits, live process ownership, command subgroups and
// encoded spool use at baseline, while the command is paused, and after Clean.
func streamPressure(t *testing.T, group, spool string, wrapperPID, ePID, round int, phase, command string) streamPressureSample {
	t.Helper()
	s := streamPressureSample{Round: round, Phase: phase, Group: streamFileIdentity(t, group), Spool: streamFileIdentity(t, spool), GroupFiles: map[string]string{}, Children: map[string][]int{}, SpoolEntries: []string{}}
	s.Wrapper, s.Executor = streamProcessFacts(t, wrapperPID), streamProcessFacts(t, ePID)
	s.NamespaceMembers = streamNamespaceMembers(t, s.Wrapper)
	s.RootMembers = streamGroupMembers(t, group)
	for _, file := range []string{"cpu.max", "memory.max", "memory.current", "pids.max", "pids.current", "cgroup.events", "cgroup.stat"} {
		s.GroupFiles[file] = streamRead(t, filepath.Join(group, file))
	}
	entries, err := os.ReadDir(group)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			s.Children[entry.Name()] = streamGroupMembers(t, filepath.Join(group, entry.Name()))
			s.CommandGroup = streamFileIdentity(t, filepath.Join(group, entry.Name()))
		}
	}
	entries, err = os.ReadDir(spool)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.IsDir() || command == "" || entry.Name() != command {
			t.Fatalf("unexpected physical command spool entry %q", entry.Name())
		}
		files, err := os.ReadDir(filepath.Join(spool, command))
		if err != nil || len(files) != 1 || files[0].Name() != "output.jsonl" || !files[0].Type().IsRegular() {
			t.Fatal("unexpected command output inventory", err)
		}
		info, err := files[0].Info()
		if err != nil {
			t.Fatal(err)
		}
		s.OutputFile = streamFileIdentity(t, filepath.Join(spool, command, "output.jsonl"))
		s.OutputBytes = info.Size()
		s.SpoolEntries = append(s.SpoolEntries, entry.Name())
	}
	return s
}

// verifyPublicStreamStress fences the original E and wrapper with live pidfds,
// persists each completed observation, then rejoins the original public state.
func verifyPublicStreamStress(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, client *slim.StorageActorClient, manager *cgroupv2.Manager, receipts []ownership.Receipt, token string, g publicExecutorGuest) {
	t.Helper()
	ready := originalPublicExecutorReadiness(t)
	before := snapshotExecutorReconnect(t, ctx, h, client, receipts, ready, token, g.BootID, "stream-stress-before", 1, nil)
	group, err := manager.AttemptPath("smoke-sandbox", "smoke-attempt")
	if err != nil {
		t.Fatal(err)
	}
	ids := streamGroupMembers(t, group)
	if len(ids) != 2 {
		t.Fatal("expected PID1 and the original E", ids)
	}
	wrapperPID, ePID := ids[0], ids[1]
	handles := []unix.PollFd{}
	for _, id := range ids {
		fd, err := unix.PidfdOpen(id, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := unix.Close(fd); err != nil {
				t.Error(err)
			}
		}()
		handles = append(handles, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
	}
	if streamProcessFacts(t, wrapperPID).LocalPID != 1 {
		wrapperPID, ePID = ePID, wrapperPID
	}
	var spool string
	for _, r := range receipts {
		if r.Kind == ownership.KindInitProcess && r.Validate() == nil && r.Adopted && r.Owner.Target.ID == "smoke-container" {
			spool = filepath.Join(h.config.runtimeRoot, "owners", r.Owner.Token, "application-spool", publicExecutorSpoolChild)
		}
	}
	if spool == "" {
		t.Fatal("original spool not found")
	}
	baseline := streamPressure(t, group, spool, wrapperPID, ePID, 0, "baseline", "")
	check := func(s streamPressureSample, p *publicStreamSnapshot) {
		t.Helper()
		writeRootfulM5WorkspaceJSON(t, fmt.Sprintf("%s/pressure-%02d-%s.json", executorEvidence, s.Round, s.Phase), s)
		n, err := unix.Poll(handles, 0)
		if err != nil || n != 0 {
			t.Fatal("original wrapper or E exited", err)
		}
		var expected *streamActiveSpool
		if p != nil {
			expected = &streamActiveSpool{p.ID, p.Spool}
		}
		if err := checkStreamPressure(baseline, s, g.BootID, before.Observation.Child.EvidenceSHA256, expected); err != nil {
			t.Fatal(err)
		}
	}
	check(baseline, nil)
	streamVerifyBinary(t, baseline.Wrapper, g.ShimSHA256)
	streamVerifyBinary(t, baseline.Executor, g.ExecutorSHA256)
	after := snapshotExecutorReconnect(t, ctx, h, client, receipts, ready, token, g.BootID, "stream-stress-live", 1, func(ns *isolation.NamespaceHandle) {
		var history []publicStreamSnapshot
		for round := 1; round <= publicStreamRounds; round++ {
			id := fmt.Sprintf("paused-reader-%02d", round)
			var active streamPressureSample
			clean := observePublicStream(t, ctx, ns, ready, token, spool, id, id, uint64((round-1)*4), func(p publicStreamSnapshot) {
				active = streamPressure(t, group, spool, wrapperPID, ePID, round, "paused", id)
				check(active, &p)
			})
			history = append(history, clean)
			listed, raw := callPublicExecutorCommand(t, ctx, ns, ready, token, "", "list", 0, nil, "ok")
			writeRootfulM5WorkspaceBytes(t, fmt.Sprintf("%s/history-%02d.json", executorEvidence, round), raw)
			if clean.ID != id || clean.State != "cleaned" || !reflect.DeepEqual(listed.Commands, history) {
				t.Fatal("cleaned command history changed", round)
			}
			closed := streamPressure(t, group, spool, wrapperPID, ePID, round, "clean", "")
			check(closed, nil)
			if err := verifyStreamClosedObjects(active, closed); err != nil {
				t.Fatal(err)
			}
		}
	})
	final := snapshotExecutorReconnect(t, ctx, h, client, receipts, ready, token, g.BootID, "stream-stress-after", 1, nil)
	if !samePublicExecutorIncarnation(before, after) || !samePublicExecutorIncarnation(before, final) {
		t.Fatal("Running Attempt or application changed during stress")
	}
}

// TestPublicStreamStressRoundBinding rejects replaying a prior round's output
// or cancellation as the next command.
func TestPublicStreamStressRoundBinding(t *testing.T) {
	owner := publicExecutorOwner{"sandbox", "attempt", "original"}
	f := publicStreamFrame{Owner: owner, Command: "paused-reader-02", Cursor: 1, Stream: "stdout", Sequence: 1, Data: []byte("ready\n")}
	raw, _ := json.Marshal(f)
	f.Digest = publicIOHash(raw)
	if publicStreamPage(f, owner, "paused-reader-02", 1, 1, 0) != nil || publicStreamPage(f, owner, "paused-reader-01", 1, 1, 0) == nil {
		t.Fatal("round output was not bound to its command")
	}
	snap := publicStreamSnapshot{ID: f.Command, State: "exited", Signal: 9, CancelDelivered: true, CancelSequence: 7, Truncated: true, Final: 2, Spool: 1024, InputWritten: 1, Digest: f.Digest, Stdout: publicStreamCount{1<<20 + 6, 6, 1 << 20, true}, Stderr: publicStreamCount{1 << 20, 1, 1<<20 - 1, true}}
	if checkPublicStreamTerminal(snap, f.Command, 7) != nil || checkPublicStreamTerminal(snap, f.Command, 3) == nil || checkPublicStreamTerminal(snap, "paused-reader-01", 7) == nil {
		t.Fatal("round cancellation replay was not fenced")
	}
	if _, err := streamIDs([]string{"3", "3"}); err == nil {
		t.Fatal("duplicate cgroup process accepted")
	}
}
