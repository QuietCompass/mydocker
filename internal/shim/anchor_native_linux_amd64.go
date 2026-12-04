//go:build mydocker_rootful && linux && amd64

package shim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/strictjson"
)

// NativeAnchorInput is a test-build-only transport. It reuses the production
// resource/profile contracts, and carries original VM namespace facts solely to
// reject accidental execution in the fixture controller's namespaces.
type NativeAnchorInput struct {
	SchemaVersion     uint32                   `json:"schema_version"`
	VMUUID            string                   `json:"vm_uuid"`
	Case              string                   `json:"case"`
	TreeRootLoss      bool                     `json:"tree_root_loss,omitempty"`
	Resource          WorkloadBootstrapPayload `json:"resource"`
	Profile           AnchorExecutionProfile   `json:"profile"`
	Original          AnchorAppArmorOriginal   `json:"original"`
	InitialNamespaces map[string]uint64        `json:"initial_namespaces"`
}

// NativeAnchorRecord is the test caller's bounded result. True component facts
// never claim arbitrary command admission, descendants, recovery or M5 closure.
type NativeAnchorRecord struct {
	ExecutorTree          *NativeExecutorTreeRecord   `json:"executor_tree,omitempty"`
	ExecutorSession       *ExecutorSessionEvidence    `json:"executor_session,omitempty"`
	SessionDevpts         *NativeSessionDevptsRecord  `json:"session_devpts,omitempty"`
	FixedCommand          *FixedCommandEvidence       `json:"fixed_command,omitempty"`
	SchemaVersion         uint32                      `json:"schema_version"`
	Case                  string                      `json:"case"`
	Passed                bool                        `json:"passed"`
	Error                 string                      `json:"error,omitempty"`
	PID1Status            string                      `json:"pid1_status_raw"`
	PID1Namespaces        map[string]uint64           `json:"pid1_namespaces"`
	InitialNamespaces     map[string]uint64           `json:"controller_initial_namespaces"`
	Birth                 CommandAnchorBirthEvidence  `json:"birth"`
	Exit                  isolation.CommandAnchorExit `json:"exit"`
	ZombieStat            string                      `json:"zombie_stat_raw"`
	RetirementRefused     bool                        `json:"retirement_refused_without_reap"`
	OwnedFiles            int                         `json:"owned_file_objects"`
	ClosedFiles           int                         `json:"closed_file_objects"`
	ProcMounted           bool                        `json:"private_proc_mounted"`
	ProcUnmounted         bool                        `json:"private_proc_unmounted"`
	M5Complete            bool                        `json:"m5_complete"`
	ClosedReferenceDomain bool                        `json:"closed_reference_domain"`
}

var nativeAnchorUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// Validate checks the complete test intent without reading or modifying a host.
func (input NativeAnchorInput) Validate() error {
	if input.SchemaVersion != 1 || !nativeAnchorUUID.MatchString(input.VMUUID) || input.VMUUID == "00000000-0000-0000-0000-000000000000" {
		return errors.New("native anchor requires exact nonzero VM UUID")
	}
	if input.TreeRootLoss && input.Case != "abort" {
		return errors.New("root-loss input requires explicit tree abort case")
	}
	if input.Case != "release" && input.Case != "abort" && input.Case != "missing-original" {
		return errors.New("unknown fixed anchor case")
	}
	if err := input.Profile.validate(input.Resource); err != nil {
		return err
	}
	if len(input.InitialNamespaces) != 8 {
		return errors.New("native anchor requires all original namespace facts")
	}
	for _, kind := range []string{"pid", "mnt", "uts", "ipc", "net", "user", "cgroup", "time"} {
		if input.InitialNamespaces[kind] == 0 {
			return errors.New("missing original namespace inode")
		}
	}
	if input.Original.SourceSHA256 != input.Profile.AppArmor.SourceSHA256 || input.Original.PolicyFeatureSHA256 != input.Profile.AppArmor.PolicyFeatureSHA256 || len(input.Original.Compiled) == 0 || bytesDigest(input.Original.Compiled) != input.Original.CompiledSHA256 || len(input.Original.KernelFeatures) == 0 {
		return errors.New("incomplete original compiler inputs")
	}
	return nil
}

// CreateNativeAnchorInputFile returns the same fully sealed transport used by
// real bootstraps. Only explicit tagged fixture code links this constructor.
func CreateNativeAnchorInputFile(input NativeAnchorInput) (*os.File, string, error) {
	if err := input.Validate(); err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, "", err
	}
	file, err := createSealedBootstrapFile(raw)
	return file, bytesDigest(raw), err
}

// decodeNativeAnchorInput rejects duplicate, omitted or noncanonical test data
// even if the sender rehashes it; the digest alone is never execution authority.
func decodeNativeAnchorInput(raw []byte, digest string) (NativeAnchorInput, error) {
	var input NativeAnchorInput
	if !validDigest(digest) || bytesDigest(raw) != digest || len(raw) > maxWorkloadBootstrapBytes {
		return input, errors.New("native input digest or size differs")
	}
	if err := strictjson.Decode(raw, &input); err != nil {
		return input, err
	}
	if err := input.Validate(); err != nil {
		return input, err
	}
	canonical, err := json.Marshal(input)
	if err != nil || !bytes.Equal(canonical, raw) {
		return input, errors.New("native input is not complete canonical JSON")
	}
	return input, nil
}

// NativeAnchorNamespaces observes actual kernel nsfs originals in the caller's
// thread. The controller invokes it before cloning; PID1 rechecks after birth.
func NativeAnchorNamespaces() (map[string]uint64, error) {
	result := map[string]uint64{}
	for _, kind := range []string{"pid", "mnt", "uts", "ipc", "net", "user", "cgroup", "time"} {
		file, stat, err := openAnchorOriginal("/proc/thread-self/ns/"+kind, int64(isolation.NamespaceFSMagic), false)
		if err != nil {
			return result, err
		}
		if err := file.Close(); err != nil {
			return result, err
		}
		result[kind] = stat.Ino
	}
	return result, nil
}

// RunNativeAnchorPID1 is compiled only into a specially tagged shim. The caller
// must be the real root PID1 created by the VM controller; it consumes fd3 sealed
// input and fd4 one-shot gate, mounts proc only in its new private mount namespace,
// and invokes the production birth API without any mock or alternate validator.
func RunNativeAnchorPID1(digest string) (record NativeAnchorRecord, err error) {
	return runNativeAnchorPID1(digest, false)
}

// RunNativeFixedCommandPID1 reuses the same sealed VM/resource input and actual
// root PID1 boundary for the fixed-C component. It is compiled only by the
// explicit rootful test tag; ordinary shim serving never calls it.
func RunNativeFixedCommandPID1(digest string) (NativeAnchorRecord, error) {
	return runNativeAnchorPID1(digest, true)
}

// runNativeAnchorPID1 keeps initial namespace, gate and procfs ownership common
// to both fixed components, while preserving the existing childless cases.
func runNativeAnchorPID1(digest string, fixed bool) (record NativeAnchorRecord, err error) {
	return runNativeAnchorPID1Mode(digest, fixed, false)
}

// RunNativeExecutorSessionPID1 is the tagged real PID1 entry for the complete
// two-command lifecycle. No ordinary build exposes this native selector.
func RunNativeExecutorSessionPID1(digest string) (NativeAnchorRecord, error) {
	return runNativeAnchorPID1Mode(digest, false, true)
}

// runNativeAnchorPID1Mode retains the exact previous two component paths while
// adding an explicit session caller behind the same fresh namespace preflight.
func runNativeAnchorPID1Mode(digest string, fixed, executorSession bool) (NativeAnchorRecord, error) {
	return runNativeAnchorPID1TreeMode(digest, fixed, executorSession, false)
}

// RunNativeExecutorTreePID1 exposes the real root-owned descendant lifecycle
// only in explicit rootful builds and after the same sealed fresh-VM preflight.
func RunNativeExecutorTreePID1(digest string) (NativeAnchorRecord, error) {
	return runNativeAnchorPID1TreeMode(digest, false, false, true)
}

// runNativeAnchorPID1TreeMode preserves previous component modes while adding
// a distinct default-closed tree caller in the same original PID1 boundary.
func runNativeAnchorPID1TreeMode(digest string, fixed, executorSession, tree bool) (record NativeAnchorRecord, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	record.SchemaVersion = 1
	defer func() {
		if err != nil {
			record.Error = err.Error()
		}
		record.Passed = err == nil
	}()
	if os.Getpid() != 1 || os.Geteuid() != 0 || os.Getegid() != 0 || !reflect.DeepEqual(os.Environ(), workloadBootstrapEnvironment()) {
		return record, errors.New("native helper requires root PID1 and fixed environment")
	}
	input, err := readNativeAnchorInput(digest, WaitLaunchRelease, readNativeAnchorSealedInput)
	if err != nil {
		return record, err
	}
	if input.TreeRootLoss && !tree {
		return record, errors.New("tree root-loss input refused by other component")
	}
	record.Case = input.Case
	record.InitialNamespaces = input.InitialNamespaces
	uuid, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil || strings.ToLower(strings.TrimSpace(string(uuid))) != input.VMUUID {
		return record, errors.Join(errors.New("native PID1 VM identity differs"), err)
	}
	record.PID1Namespaces, err = NativeAnchorNamespaces()
	if err != nil {
		return record, err
	}
	for kind, original := range input.InitialNamespaces {
		same := record.PID1Namespaces[kind] == original
		wantSame := kind == "user" || kind == "cgroup" || kind == "time"
		if same != wantSame {
			return record, fmt.Errorf("native PID1 namespace birth differs: %s", kind)
		}
	}
	if err = unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""); err != nil {
		return record, err
	}
	if err = unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return record, err
	}
	record.ProcMounted = true
	defer func() {
		if fixed && record.FixedCommand != nil && record.FixedCommand.Unknown {
			return
		}
		if (executorSession || tree) && record.ExecutorSession != nil && record.ExecutorSession.Unknown {
			return
		}
		unmountErr := unix.Unmount("/proc", 0)
		record.ProcUnmounted = unmountErr == nil
		err = errors.Join(err, unmountErr)
	}()
	status, err := anchorKernelFile("/proc/1/status", unix.PROC_SUPER_MAGIC, 65536)
	record.PID1Status = string(status)
	if err != nil {
		return record, err
	}
	budget := 25 * time.Second
	if executorSession || tree {
		budget = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	if tree {
		err = runNativeExecutorTree(ctx, input, &record)
		return record, err
	}
	if executorSession {
		if input.Case != "release" {
			return record, errors.New("session native requires complete release case")
		}
		err = runNativeExecutorSession(ctx, input, &record)
		return record, err
	}
	if fixed {
		if input.Case != "release" {
			return record, errors.New("fixed command native supports only one no-descendant release case")
		}
		session, runErr := RunFixedCommand(ctx, input.Resource, input.Profile, input.Original)
		if session != nil {
			facts := session.Evidence()
			record.FixedCommand = &facts
			record.Birth = facts.Anchor
			if session.anchor != nil {
				record.OwnedFiles = len(session.anchor.files) + 1
				for _, file := range session.anchor.files {
					if file.Fd() == ^uintptr(0) {
						record.ClosedFiles++
					}
				}
				if facts.ProgramClosed {
					record.ClosedFiles++
				}
			}
		}
		return record, runErr
	}
	original := input.Original
	if input.Case == "missing-original" {
		original.Compiled = nil
	}
	session, startErr := StartCommandAnchor(ctx, input.Resource, input.Profile, original)
	if session == nil {
		return record, errors.Join(errors.New("native fixture did not obtain a diagnostic owner"), startErr)
	}
	defer func() {
		record.Birth = session.Evidence()
		session.mu.Lock()
		defer session.mu.Unlock()
		record.OwnedFiles = len(session.files)
		for _, owned := range session.files {
			if owned.Fd() == ^uintptr(0) {
				record.ClosedFiles++
			}
		}
	}()
	if input.Case == "missing-original" {
		actual := session.Evidence()
		if startErr == nil || actual.ForkAttempted || actual.Forked || !actual.Closed {
			return record, errors.New("missing original did not refuse before fork with descriptors closed")
		}
		return record, nil
	}
	if startErr != nil {
		// Start owns pre-adoption cleanup; adopted failures retain the sole anchor
		// waiter. Never invoke Cmd.Wait/Wait4 or signal a numeric PID here.
		if session.Evidence().Adopted {
			err = errors.Join(startErr, finishNativeAnchor(session, true, &record))
			return record, err
		}
		return record, startErr
	}
	err = finishNativeAnchor(session, input.Case == "abort", &record)
	return record, err
}

// readNativeAnchorInput transfers fd4 exactly once to the existing consuming
// gate reader, then fd3 to its consuming sealed reader. It never closes either
// descriptor a second time, including on a read or close failure.
func readNativeAnchorInput(digest string, wait func(int) error, read func(int) ([]byte, error)) (NativeAnchorInput, error) {
	if err := wait(4); err != nil {
		return NativeAnchorInput{}, err
	}
	raw, err := read(3)
	if err != nil {
		return NativeAnchorInput{}, err
	}
	return decodeNativeAnchorInput(raw, digest)
}

// readNativeAnchorSealedInput consumes only the explicitly inherited config FD
// and joins its single close result with the complete sealed-file observation.
func readNativeAnchorSealedInput(fd int) ([]byte, error) {
	file := os.NewFile(uintptr(fd), "native-anchor-input")
	if file == nil {
		return nil, errors.New("invalid native anchor input descriptor")
	}
	raw, err := readSealedBootstrapBytes(file, 0)
	return raw, errors.Join(err, file.Close())
}

// finishNativeAnchor preserves a zombie through a deliberately refused retire
// callback, then performs the sole consuming pidfd wait and closes original FDs.
// This callback concerns only the fixed childless helper, never future commands.
func finishNativeAnchor(session *CommandAnchorBirth, abort bool, record *NativeAnchorRecord) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var releaseErr error
	if abort {
		releaseErr = session.Abort(ctx)
	} else {
		releaseErr = session.Release(ctx)
	}
	if releaseErr != nil {
		return releaseErr
	}
	var exit isolation.CommandAnchorExit
	for {
		observed, terminal, err := session.ObserveExit(ctx)
		if err != nil {
			return err
		}
		if terminal {
			exit = observed
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	record.Exit = exit
	if !abort && (exit.Code != 1 || exit.Status != 0) {
		return errors.New("fixed anchor did not exit successfully")
	}
	if abort && !((exit.Code == 1 && exit.Status == 1) || (exit.Code == 2 && exit.Status == int32(unix.SIGKILL))) {
		return errors.New("aborted anchor terminal result differs from gate failure or original-pidfd kill")
	}
	identity := session.Evidence().Identity
	if identity == nil {
		return errors.New("missing adopted original identity")
	}
	raw, err := anchorKernelFile(fmt.Sprintf("/proc/%d/stat", identity.PID), unix.PROC_SUPER_MAGIC, 8192)
	record.ZombieStat = string(raw)
	if err != nil {
		return err
	}
	sentinel := errors.New("fixed fixture owner has not retired")
	err = session.ReapAfter(ctx, func(isolation.CommandAnchorIdentity, isolation.CommandAnchorExit) error { return sentinel })
	if !errors.Is(err, sentinel) {
		return errors.New("retirement refusal did not preserve original wait ownership")
	}
	again, terminal, err := session.ObserveExit(ctx)
	if err != nil || !terminal || again != exit || session.Evidence().Reaped {
		return errors.Join(errors.New("retirement refusal consumed original child"), err)
	}
	record.RetirementRefused = true
	if err = session.ReapAfter(ctx, func(actual isolation.CommandAnchorIdentity, terminal isolation.CommandAnchorExit) error {
		if actual != *identity || terminal != exit {
			return errors.New("original identity or terminal result changed")
		}
		return nil
	}); err != nil {
		return err
	}
	final := session.Evidence()
	if !final.Reaped || !final.Closed {
		return errors.New("anchor final reap or original FD closure unconfirmed")
	}
	return nil
}
