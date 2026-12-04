//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
	"mydocker/internal/slim"
	"mydocker/internal/strictjson"
)

// TestNativePublicExecutorRunningReconnect requires a fresh one-disk guest and its dedicated same-boot mode.
func TestNativePublicExecutorRunningReconnect(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "reconnect" {
		t.Skip("dedicated Running reconnect guest disabled")
	}
	runNativePublicExecutor(t, nil, "reconnect")
}

type publicExecutorInfo struct {
	MaxCommandDeadlineMS int                 `json:"max_command_deadline_ms,omitempty"`
	SchemaVersion        int                 `json:"schema_version"`
	Owner                publicExecutorOwner `json:"owner"`
	Operations           []string            `json:"operations"`
	IOModes              []string            `json:"io_modes"`
	CloseStdinModes      []string            `json:"close_stdin_modes"`
	MaxActive            int                 `json:"max_active"`
	Scope                string              `json:"scope"`
}

// checkExecutorDiscovery binds the live authenticated response to the incarnation previously published by E.
func checkExecutorDiscovery(ready publicExecutorReady, info publicExecutorInfo, maxActive int) error {
	if info.SchemaVersion != 2 || info.Owner != ready.Owner || info.MaxActive != maxActive || len(info.Operations) == 0 || info.Scope == "" {
		return errors.New("application discovery differs from the original live Executor")
	}
	return nil
}

// readExecutorDiscovery checks the advertised owner on a new, authenticated connection.
func readExecutorDiscovery(ctx context.Context, ns *isolation.NamespaceHandle, ready publicExecutorReady, token string, maxActive int) (publicExecutorInfo, error) {
	var info publicExecutorInfo
	raw, err := requestExecutorApplication(ctx, ns, ready, token, nil, false)
	if err != nil {
		return info, err
	}
	if err := strictjson.Decode(raw, &info); err != nil {
		return info, err
	}
	return info, checkExecutorDiscovery(ready, info, maxActive)
}

const publicApplicationResponseLimit = 16 << 10

// requestExecutorApplication opens a fresh original-Sandbox loopback connection
// for discovery or one bounded command request, closing it after the response.
func requestExecutorApplication(ctx context.Context, ns *isolation.NamespaceHandle, ready publicExecutorReady, token string, control []byte, singleStreamFrame bool) (_ []byte, resultErr error) {
	host, portText, err := net.SplitHostPort(ready.Address)
	port, portErr := strconv.Atoi(portText)
	if err != nil || portErr != nil || host != "127.0.0.1" || port < 1 || port > 65535 {
		return nil, errors.New("invalid loopback application address")
	}
	var conn net.Conn
	err = isolation.RunNamespaceSession(ctx, isolation.NewSystemOps(), []*isolation.NamespaceHandle{ns}, func(context.Context, *isolation.LockedHelper) (scopeErr error) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		file := os.NewFile(uintptr(fd), "executor-application-loopback")
		defer func() { scopeErr = errors.Join(scopeErr, file.Close()) }()
		timeout := unix.NsecToTimeval((3 * time.Second).Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &timeout); err != nil {
			return err
		}
		if err := unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			return err
		}
		conn, err = net.FileConn(file)
		return err
	})
	if conn != nil {
		defer func() { resultErr = errors.Join(resultErr, conn.Close()) }()
	}
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	method, path := http.MethodGet, "/v1/info"
	if control != nil {
		method, path = http.MethodPost, "/v1/control"
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+ready.Address+path, bytes.NewReader(control))
	if err != nil {
		return nil, err
	}
	req.Close = true
	if control != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	reply, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, reply.Body.Close()) }()
	if reply.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("application HTTP %d", reply.StatusCode)
	}
	return readPublicApplicationResponse(reply.Body, singleStreamFrame)
}

type publicReconnectSample struct {
	Container   v1.Container                `json:"container"`
	Observation shim.Observation            `json:"runtime"`
	Network     isolation.NamespaceEvidence `json:"network"`
	Application publicExecutorInfo          `json:"application"`
}

// snapshotExecutorReconnect joins the Running public view to all original receipts and a fresh application response.
func snapshotExecutorReconnect(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, client *slim.StorageActorClient, receipts []ownership.Receipt, ready publicExecutorReady, token, boot, label string, maxActive int, exercise func(*isolation.NamespaceHandle)) publicReconnectSample {
	t.Helper()
	current, err := h.Client().GetContainer(ctx, "smoke-container")
	if err != nil {
		t.Fatal(err)
	}
	c := current.Container
	if c.ID != "smoke-container" || c.AttemptID != "smoke-attempt" || c.SandboxID != "smoke-sandbox" || c.Status.Phase != "running" || len(c.Status.Conditions) != 0 || c.Status.ProcessIdentity == nil || !c.Status.ProcessIdentity.Verified {
		t.Fatal("public Running identity is missing or ambiguous")
	}
	state := captureRootfulM5WorkspaceState(t, h, executorEvidence, label)
	if len(receipts) != 11 || len(state.Pairs) != 1 || len(state.Sandboxes) != 1 || !reflect.DeepEqual(state.Pairs[0].HostResources, receipts) {
		t.Fatal("the eleven committed originals changed")
	}
	inspectExecutorNativeReceiptsAt(t, ctx, client, receipts, provider.PresencePresent, label+"-present")
	sample := publicReconnectSample{Container: c}
	for _, r := range receipts {
		if r.Kind == ownership.KindInitProcess {
			sample.Observation, err = client.ObserveAttempt(ctx, provider.OwnedReceiptRequest{Owner: r.Owner, Receipt: r})
			if err != nil || sample.Observation.Validate() != nil || sample.Observation.Owner != r.Owner || sample.Observation.State != shim.StateRunning || sample.Observation.Child == nil || sample.Observation.AttemptID != "smoke-attempt" {
				t.Fatalf("original live child missing: %v", err)
			}
		}
	}
	for _, r := range state.Sandboxes[0].HostResources {
		if r.Kind != ownership.KindNetworkNamespace {
			continue
		}
		if sample.Network.Inode != 0 || r.Validate() != nil || !r.Adopted || r.Owner.Target.ID != "smoke-sandbox" {
			t.Fatal("ambiguous Sandbox namespace")
		}
		var keeper isolation.ProcessEvidence
		if err := strictjson.Decode([]byte(r.Attributes["process_evidence"]), &keeper); err != nil || keeper.BootID != boot {
			t.Fatal("invalid original keeper", err)
		}
		proc, err := isolation.RestoreProcessHandle(ctx, isolation.NewSystemOps(), keeper)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := proc.Close(); err != nil {
				t.Error(err)
			}
		}()
		ns, err := isolation.OpenNamespaceHandle(ctx, proc, isolation.NamespaceNetwork)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := ns.Close(); err != nil {
				t.Error(err)
			}
		}()
		sample.Network, err = ns.Evidence()
		digest, digestErr := ownership.EvidenceDigest(sample.Network)
		if err != nil || digestErr != nil || sample.Network.Owner != keeper || sample.Network.Type != isolation.NamespaceNetwork || digest != r.Attributes["launcher_evidence_sha256"] {
			t.Fatal("current netns does not match the adopted original")
		}
		sample.Application, err = readExecutorDiscovery(ctx, ns, ready, token, maxActive)
		if err == nil && exercise != nil {
			exercise(ns)
		}
		if err = errors.Join(err, ns.Verify(ctx), proc.Verify(ctx)); err != nil {
			t.Fatal("live application or owner identity", err)
		}
	}
	if sample.Network.Inode == 0 || sample.Observation.Child == nil {
		t.Fatal("missing Sandbox netns or Attempt init")
	}
	writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-summary.json", sample)
	return sample
}

// originalPublicExecutorReadiness loads the unchanged application record for a fresh authenticated discovery.
func originalPublicExecutorReadiness(t *testing.T) publicExecutorReady {
	t.Helper()
	raw, err := publicIORead(executorEvidence+"/application-ready.json", 16<<10)
	if err != nil || verifyPublicExecutorReady(raw) != nil {
		t.Fatal("missing original public readiness", err)
	}
	var ready publicExecutorReady
	if err := strictjson.Decode(raw, &ready); err != nil {
		t.Fatal(err)
	}
	return ready
}

// verifyPublicExecutorRunningReconnect stops and reopens only the daemon, retaining its original actor, keeper and image E.
func verifyPublicExecutorRunningReconnect(t *testing.T, ctx context.Context, h *rootfulDaemonHarness, client *slim.StorageActorClient, receipts []ownership.Receipt, token, boot string) {
	t.Helper()
	ready := originalPublicExecutorReadiness(t)
	before := snapshotExecutorReconnect(t, ctx, h, client, receipts, ready, token, boot, "reconnect-before", 1, nil)
	reopenPublicExecutorIO(t, ctx, h)
	after := snapshotExecutorReconnect(t, ctx, h, client, receipts, ready, token, boot, "reconnect-after", 1, nil)
	if !samePublicExecutorIncarnation(before, after) {
		t.Fatal("the Running Attempt, original child, network or application incarnation changed")
	}
}

// samePublicExecutorIncarnation compares the original runtime and application witnesses after daemon recovery.
func samePublicExecutorIncarnation(before, after publicReconnectSample) bool {
	return before.Observation.Child != nil && after.Observation.Child != nil &&
		before.Container.ID == after.Container.ID && before.Container.AttemptID == after.Container.AttemptID &&
		reflect.DeepEqual(before.Container.Status.ProcessIdentity, after.Container.Status.ProcessIdentity) &&
		before.Container.Status.Streams == after.Container.Status.Streams &&
		before.Observation.WrapperEvidence == after.Observation.WrapperEvidence && *before.Observation.Child == *after.Observation.Child &&
		before.Network == after.Network && reflect.DeepEqual(before.Application, after.Application)
}

// TestPublicExecutorDiscoveryOwner rejects a foreign incarnation and an incomplete response before a reconnect can pass.
func TestPublicExecutorDiscoveryOwner(t *testing.T) {
	ready := publicExecutorReady{Owner: publicExecutorOwner{Sandbox: "smoke-sandbox", Attempt: "smoke-attempt", Incarnation: "original"}}
	info := publicExecutorInfo{SchemaVersion: 2, Owner: ready.Owner, Operations: []string{"wait"}, MaxActive: 1, Scope: "fixed reference"}
	if err := checkExecutorDiscovery(ready, info, 1); err != nil {
		t.Fatal(err)
	}
	info.Owner.Incarnation = "replacement"
	if checkExecutorDiscovery(ready, info, 1) == nil || checkExecutorDiscovery(ready, publicExecutorInfo{}, 1) == nil {
		t.Fatal("invalid application discovery accepted")
	}
}

// TestPublicExecutorReconnectOriginals requires both live observations to retain the same child and network namespace.
func TestPublicExecutorReconnectOriginals(t *testing.T) {
	before := publicReconnectSample{Network: isolation.NamespaceEvidence{Type: isolation.NamespaceNetwork, Inode: 199}, Observation: shim.Observation{Child: &shim.ChildIdentity{Handle: "original", EvidenceSHA256: "original-evidence"}}}
	if !samePublicExecutorIncarnation(before, before) {
		t.Fatal("identical witnesses rejected")
	}
	after := before
	after.Observation.Child = &shim.ChildIdentity{Handle: "new-child", EvidenceSHA256: "original-evidence"}
	if samePublicExecutorIncarnation(before, after) {
		t.Fatal("different live child accepted")
	}
	after = before
	after.Network.Inode++
	if samePublicExecutorIncarnation(before, after) {
		t.Fatal("replacement network namespace accepted")
	}
}

const publicExecutorDaemon = "/opt/m5-public-executor/bin/mydockerd"

// TestNativePublicExecutorOSCrash kills only the first production daemon after authenticated
// discovery of a live OCI Executor. A fresh daemon must recover and retire every original.
func TestNativePublicExecutorOSCrash(t *testing.T) {
	if os.Getenv("MYDOCKER_PUBLIC_EXECUTOR_SCENARIO") != "oscrash" {
		t.Skip("dedicated public Executor OS crash guest disabled")
	}
	runNativePublicExecutor(t, nil, "oscrash")
}

// newPublicExecutorOSDaemon checks the actual production executable's role and clean
// candidate VCS identity before allowing the fixture to create either daemon process.
func newPublicExecutorOSDaemon(t *testing.T, h *rootfulDaemonHarness, g publicExecutorGuest) *rootfulM5OSDaemon {
	t.Helper()
	if err := errors.Join(requireNoSymlinkTraversal(publicExecutorDaemon, "OCI OS crash daemon"), requireRootOwnedRegular(publicExecutorDaemon, true)); err != nil {
		t.Fatal(err)
	}
	info, err := buildinfo.ReadFile(publicExecutorDaemon)
	if err != nil {
		t.Fatal(err)
	}
	settings := make(map[string]string)
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	if info.Path != "mydocker/cmd/mydockerd" || settings["vcs"] != "git" || settings["vcs.modified"] != "false" ||
		settings["vcs.revision"] != g.Candidate || settings["GOOS"] != "linux" || settings["GOARCH"] != "amd64" {
		t.Fatal("production daemon build info differs from the clean declared candidate")
	}
	return &rootfulM5OSDaemon{harness: h, binary: publicExecutorDaemon, root: executorEvidence}
}

type publicOSDaemonLaunch struct {
	Process        isolation.ProcessEvidence `json:"process"`
	CloneTimePIDFD bool                      `json:"clone_time_pidfd"`
	BinarySHA256   string                    `json:"binary_sha256"`
	Argv           []string                  `json:"argv"`
}

// publicOSDaemonReplaced accepts only distinct strong daemon identities on one boot
// with the same production binary bytes, executable and original invocation.
func publicOSDaemonReplaced(first, second publicOSDaemonLaunch, boot, digest string, argv []string) bool {
	for _, launch := range []publicOSDaemonLaunch{first, second} {
		if !launch.CloneTimePIDFD || launch.Process.Validate() != nil || launch.Process.BootID != boot ||
			launch.Process.Executable != publicExecutorDaemon || launch.BinarySHA256 != digest || !reflect.DeepEqual(launch.Argv, argv) {
			return false
		}
	}
	return first.Process.CgroupPath == second.Process.CgroupPath &&
		(first.Process.PID != second.Process.PID || first.Process.StartTime != second.Process.StartTime)
}

// verifyPublicExecutorOSCrash captures separate evidence on each side of the sole daemon
// SIGKILL and reauthenticates the same actor, eleven receipts, public operation and E.
func verifyPublicExecutorOSCrash(t *testing.T, ctx context.Context, d *rootfulM5OSDaemon, actor *slim.StorageActorClient, receipts []ownership.Receipt, start *v1.Operation, token, config string, g publicExecutorGuest, stage func(string)) {
	t.Helper()
	stage("oscrash-before")
	binary, err := publicIORead(d.binary, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	wantBinary := publicIOHash(binary)
	argv := append([]string{d.binary}, d.harness.args...)
	ready := originalPublicExecutorReadiness(t)
	type sample struct {
		live   publicReconnectSample
		birth  string
		daemon publicOSDaemonLaunch
	}
	capture := func(label string) sample {
		t.Helper()
		var s sample
		// Each RPC on this retained client independently verifies the original actor peer.
		if err := actor.VerifyConfiguration(ctx, config); err != nil {
			t.Fatal("original actor configuration", err)
		}
		birth, err := publicIORead("/m5e/controller/journal/record-0000.json", 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		s.birth = publicIOHash(birth)
		writeRootfulM5WorkspaceBytes(t, executorEvidence+"/"+label+"-actor.json", birth)
		s.live = snapshotExecutorReconnect(t, ctx, d.harness, actor, receipts, ready, token, g.BootID, label, 1, nil)
		op, err := d.harness.Client().GetOperation(ctx, "op-smoke-start")
		if err != nil {
			t.Fatal("original Start lookup", err)
		}
		writeRootfulM5WorkspaceJSON(t, executorEvidence+"/"+label+"-operation.json", op)
		if start == nil || start.ID != "op-smoke-start" || start.Type != "start" || start.Target != (v1.ResourceRef{Kind: "container", ID: "smoke-container"}) ||
			start.State != "succeeded" || start.Result != "succeeded" || !reflect.DeepEqual(*start, op.Operation) {
			t.Fatal("durable Start differs from published successful operation")
		}
		launch, err := publicIORead(fmt.Sprintf("%s/daemon-%d-start.json", executorEvidence, d.sequence), 16<<10)
		if err != nil || strictjson.Decode(launch, &s.daemon) != nil {
			t.Fatal("missing clone-time launch evidence", err)
		}
		return s
	}
	before := capture("oscrash-before")
	stage("oscrash-daemon-sigkill")
	if err := d.Crash(ctx); err != nil {
		t.Fatal("first production daemon SIGKILL or Wait", err)
	}
	stage("oscrash-live-actor")
	if err := actor.VerifyConfiguration(ctx, config); err != nil {
		t.Fatal("original actor unavailable while daemon is absent", err)
	}
	if err := d.writeEvidence("oscrash-daemon-absent-actor", map[string]string{"birth_record_sha256": before.birth, "actor_configuration_sha256": config}); err != nil {
		t.Fatal(err)
	}
	stage("oscrash-daemon-restart")
	if err := d.Start(ctx); err != nil {
		t.Fatal("replacement production daemon startup", err)
	}
	stage("oscrash-after")
	after := capture("oscrash-after")
	if !publicOSDaemonReplaced(before.daemon, after.daemon, g.BootID, wantBinary, argv) ||
		before.birth != after.birth || !samePublicExecutorIncarnation(before.live, after.live) {
		t.Fatal("OS crash changed original actor, public workload or daemon launch intent")
	}
}

// TestPublicExecutorOSDaemonGenerations checks that an identical process, changed boot,
// binary or invocation, and missing pidfd evidence cannot prove daemon replacement.
func TestPublicExecutorOSDaemonGenerations(t *testing.T) {
	boot := "adec0624-e130-42d3-9ef2-cd65aafa88d2"
	digest := publicIOHash([]byte("original"))
	argv := []string{publicExecutorDaemon, "--state", "/m5e/state/state.json"}
	first := publicOSDaemonLaunch{Process: isolation.ProcessEvidence{PID: 100, BootID: boot, StartTime: 123, CgroupPath: "/test.scope", Executable: publicExecutorDaemon}, CloneTimePIDFD: true, BinarySHA256: digest, Argv: argv}
	second := first
	second.Process.PID++
	if !publicOSDaemonReplaced(first, second, boot, digest, argv) || publicOSDaemonReplaced(first, first, boot, digest, argv) {
		t.Fatal("distinct and identical daemon generations are not distinguished")
	}
	for _, edit := range []func(*publicOSDaemonLaunch){
		func(l *publicOSDaemonLaunch) { l.Process.BootID = "bd7902b7-eeda-4334-8e5a-c550ae328593" },
		func(l *publicOSDaemonLaunch) { l.BinarySHA256 = publicIOHash([]byte("other")) },
		func(l *publicOSDaemonLaunch) { l.Argv = []string{publicExecutorDaemon} },
		func(l *publicOSDaemonLaunch) { l.CloneTimePIDFD = false },
	} {
		bad := second
		edit(&bad)
		if publicOSDaemonReplaced(first, bad, boot, digest, argv) {
			t.Fatal("invalid daemon launch accepted")
		}
	}
}
