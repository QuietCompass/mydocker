//go:build linux && amd64

package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"mydocker/internal/isolation"
)

const publicStreamLimit = 16 << 10

type streamActiveSpool struct {
	ID    string
	Spool int64
}

type streamFileID struct {
	Device uint64 `json:"dev"`
	Inode  uint64 `json:"inode"`
}
type streamProcess struct {
	PID         int            `json:"guest_pid"`
	Parent      int            `json:"guest_ppid"`
	LocalPID    int            `json:"namespace_pid"`
	LocalPGID   int            `json:"namespace_pgid"`
	LocalSID    int            `json:"namespace_sid"`
	Start       uint64         `json:"start_ticks"`
	Namespace   streamFileID   `json:"pid_namespace"`
	Executable  streamFileID   `json:"executable"`
	FDs         int            `json:"fds"`
	OpenObjects []streamFileID `json:"open_fd_objects"`
	RSSKiB      uint64         `json:"rss_kib"`
}
type streamPressureSample struct {
	Round            int               `json:"round"`
	Phase            string            `json:"phase"`
	Group            streamFileID      `json:"attempt_cgroup"`
	GroupFiles       map[string]string `json:"attempt_cgroup_files"`
	Children         map[string][]int  `json:"child_groups"`
	RootMembers      []int             `json:"attempt_processes"`
	NamespaceMembers []int             `json:"namespace_pids_including_zombies"`
	Wrapper          streamProcess     `json:"wrapper"`
	Executor         streamProcess     `json:"executor"`
	Spool            streamFileID      `json:"command_spool_directory"`
	CommandGroup     streamFileID      `json:"command_group,omitempty"`
	OutputFile       streamFileID      `json:"output_file,omitempty"`
	OutputBytes      int64             `json:"live_encoded_spool_bytes"`
	SpoolEntries     []string          `json:"spool_entries"`
}

// streamIDs normalizes kernel PID listings without discarding invalid or duplicate members.
func streamIDs(words []string) ([]int, error) {
	ids := make([]int, 0, len(words))
	for _, word := range words {
		pid, err := strconv.Atoi(word)
		if err != nil || pid <= 0 || strconv.Itoa(pid) != word {
			return nil, errors.New("invalid numeric process identity")
		}
		ids = append(ids, pid)
	}
	sort.Ints(ids)
	for i := 1; i < len(ids); i++ {
		if ids[i-1] == ids[i] {
			return nil, errors.New("duplicate numeric process identity")
		}
	}
	return ids, nil
}

// streamAnchorDigest reconstructs PID1's original child birth identity from
// the guest's private PID namespace and live kernel objects.
func streamAnchorDigest(boot string, wrapper, e streamProcess) (string, error) {
	if wrapper.LocalPID != 1 || e.LocalPID <= 1 || e.Parent != wrapper.PID || e.PID == wrapper.PID || e.LocalPGID != e.LocalPID || e.LocalSID != e.LocalPID || e.Namespace != wrapper.Namespace || wrapper.Start == 0 || e.Start == 0 || e.Namespace.Inode == 0 || e.Executable.Inode == 0 {
		return "", errors.New("original E is not PID1's direct session leader")
	}
	id := isolation.CommandAnchorIdentity{SchemaVersion: 1, BootID: boot, PIDNamespace: e.Namespace.Inode, ParentPID: 1, ParentStart: wrapper.Start, PID: e.LocalPID, Start: e.Start, PGID: e.LocalPGID, SID: e.LocalSID, ExecutableDev: e.Executable.Device, ExecutableIno: e.Executable.Inode}
	raw, err := json.Marshal(id)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

// checkStreamPressure distinguishes a live fixed producer from clean history;
// it records RSS, thread and descriptor counts without a scheduling threshold.
func checkStreamPressure(base, s streamPressureSample, boot, digest string, paused *streamActiveSpool) error {
	identity, err := streamAnchorDigest(boot, s.Wrapper, s.Executor)
	if err != nil || identity != digest || s.Group != base.Group || s.Spool != base.Spool || s.Wrapper.PID != base.Wrapper.PID || s.Wrapper.Executable != base.Wrapper.Executable || s.Executor.PID != base.Executor.PID {
		return errors.New("original group, spool, wrapper or E changed")
	}
	for _, file := range []string{"cpu.max", "memory.max", "pids.max"} {
		if s.GroupFiles[file] == "" || s.GroupFiles[file] != base.GroupFiles[file] {
			return errors.New("Attempt limits changed")
		}
	}
	tasks, err := strconv.Atoi(s.GroupFiles["pids.current"])
	max, maxErr := strconv.Atoi(s.GroupFiles["pids.max"])
	memory, memErr := strconv.ParseUint(s.GroupFiles["memory.current"], 10, 64)
	if err != nil || maxErr != nil || memErr != nil || tasks < 2 || tasks > max || memory == 0 || !strings.Contains("\n"+s.GroupFiles["cgroup.events"]+"\n", "\npopulated 1\n") {
		return errors.New("Attempt cgroup accounting or population differs")
	}
	owners := []int{s.Wrapper.PID, s.Executor.PID}
	sort.Ints(owners)
	if paused == nil {
		if !reflect.DeepEqual(s.RootMembers, owners) || !reflect.DeepEqual(s.NamespaceMembers, []int{1, s.Executor.LocalPID}) || len(s.Children) != 0 || len(s.SpoolEntries) != 0 || s.OutputBytes != 0 {
			return errors.New("command process, cgroup or spool remained after cleanup")
		}
		return nil
	}
	if len(s.SpoolEntries) != 1 || s.SpoolEntries[0] != paused.ID || s.OutputBytes != paused.Spool || s.OutputBytes < 1 || s.OutputBytes > publicStreamLimit || len(s.NamespaceMembers) <= 2 || len(s.Children) != 1 {
		return errors.New("paused command, subgroup or physical spool differs")
	}
	hasOwner := func(pid int) bool {
		for _, member := range s.RootMembers {
			if member == pid {
				return true
			}
		}
		return false
	}
	if !hasOwner(s.Wrapper.PID) || !hasOwner(s.Executor.PID) || s.OutputFile.Inode == 0 || s.CommandGroup.Inode == 0 {
		return errors.New("active command lost original owner or physical identity")
	}
	for name, members := range s.Children {
		if !strings.HasPrefix(name, "command-") || len(members) == 0 {
			return errors.New("original command subgroup missing")
		}
	}
	return nil
}

// verifyStreamClosedObjects checks that neither surviving owner retains the
// actual spool inode or cgroup inode from the just-cleaned fixed command.
func verifyStreamClosedObjects(active, clean streamPressureSample) error {
	if active.OutputFile.Inode == 0 || active.CommandGroup.Inode == 0 {
		return errors.New("missing original command file or group")
	}
	for _, p := range []streamProcess{clean.Wrapper, clean.Executor} {
		for _, fd := range p.OpenObjects {
			if fd == active.OutputFile || fd == active.CommandGroup {
				return errors.New("original command output or cgroup descriptor remains open")
			}
		}
	}
	return nil
}

// TestPublicStreamStressPressure proves that the same child can change measured
// RSS without losing identity, while command leftovers and changed owners fail.
func TestPublicStreamStressPressure(t *testing.T) {
	const boot = "30e4cdf6-d685-4cfb-9017-cece110eda1b"
	w := streamProcess{PID: 42, LocalPID: 1, Start: 500, Namespace: streamFileID{4, 111}, Executable: streamFileID{55, 88}, FDs: 8, RSSKiB: 4000}
	e := streamProcess{PID: 50, Parent: 42, LocalPID: 7, LocalPGID: 7, LocalSID: 7, Start: 570, Namespace: w.Namespace, Executable: streamFileID{55, 91}, FDs: 10, RSSKiB: 5000}
	base := streamPressureSample{Group: streamFileID{4, 101}, Spool: streamFileID{5, 102}, Wrapper: w, Executor: e, RootMembers: []int{42, 50}, NamespaceMembers: []int{1, 7}, GroupFiles: map[string]string{"cpu.max": "max 100000", "memory.max": "max", "memory.current": "10000", "pids.max": "1024", "pids.current": "14", "cgroup.events": "populated 1\nfrozen 0"}}
	digest, err := streamAnchorDigest(boot, w, e)
	if err != nil || digest != "d3d0bb313a43d35feaf6b25cf8c5055c13717ae85b28c3afd2f14204be2982a0" {
		t.Fatal("original kernel identity digest changed", digest, err)
	}
	changed := base
	changed.Executor.RSSKiB += 4000
	changed.Wrapper.FDs++
	if err := checkStreamPressure(base, changed, boot, digest, nil); err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func(*streamPressureSample){
		"pid reused":         func(s *streamPressureSample) { s.Executor.Start++ },
		"wrapper replaced":   func(s *streamPressureSample) { s.Wrapper.Executable.Inode++ },
		"reparented":         func(s *streamPressureSample) { s.Executor.Parent++ },
		"namespace changed":  func(s *streamPressureSample) { s.Wrapper.Namespace.Inode++ },
		"cgroup replaced":    func(s *streamPressureSample) { s.Group.Inode++ },
		"spool replaced":     func(s *streamPressureSample) { s.Spool.Inode++ },
		"unreaped":           func(s *streamPressureSample) { s.NamespaceMembers = []int{1, 7, 12} },
		"command still live": func(s *streamPressureSample) { s.RootMembers = []int{42, 50, 68} },
		"group remains":      func(s *streamPressureSample) { s.Children = map[string][]int{"command-first": {}} },
		"spool remains":      func(s *streamPressureSample) { s.OutputBytes = 500 },
	} {
		t.Run(name, func(t *testing.T) {
			s := base
			modify(&s)
			if checkStreamPressure(base, s, boot, digest, nil) == nil {
				t.Fatal("incorrect clean observation accepted")
			}
		})
	}
	paused := base
	paused.SpoolEntries = []string{"paused-reader-01"}
	paused.OutputBytes = 128
	paused.OutputFile = streamFileID{5, 98}
	paused.CommandGroup = streamFileID{6, 94}
	paused.Children = map[string][]int{"command-nonce": {62}}
	paused.NamespaceMembers = []int{1, 7, 10, 12}
	snap := streamActiveSpool{ID: "paused-reader-01", Spool: 128}
	if err := checkStreamPressure(base, paused, boot, digest, &snap); err != nil {
		t.Fatal(err)
	}
	if err := verifyStreamClosedObjects(paused, base); err != nil {
		t.Fatal(err)
	}
	for _, target := range []streamFileID{paused.OutputFile, paused.CommandGroup} {
		c := base
		c.Executor.OpenObjects = []streamFileID{target}
		if verifyStreamClosedObjects(paused, c) == nil {
			t.Fatal("retired fd accepted")
		}
	}
	paused.OutputBytes++
	if checkStreamPressure(base, paused, boot, digest, &snap) == nil {
		t.Fatal("incorrect live disk count accepted")
	}
}
