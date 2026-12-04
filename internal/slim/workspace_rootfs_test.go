//go:build linux

package slim

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/provider"
	"mydocker/internal/shim"
)

// workspaceTestNamespaces models independent owner-bound nsfs handles and a
// borrowed duplicate; close/read faults never touch host descriptors.
type workspaceTestNamespaces struct {
	fakeKeeperNamespaceRuntime
	owner               isolation.ProcessEvidence
	device              uint64
	closed              int
	readErr             error
	closeErr            error
	drift               bool
	cgroupReadErr       error
	cgroupMembershipErr error
	cgroupDrift         bool
}

// Open supplies the configured exact PID or mount namespace for the fake owner.
func (n *workspaceTestNamespaces) Open(_ context.Context, _ launcherProcessHandle, kind isolation.NamespaceType) (launcherNamespaceHandle, error) {
	inode := uint64(102)
	if kind == isolation.NamespacePID {
		inode = 101
	}
	return &workspaceTestNamespace{runtime: n, evidence: isolation.NamespaceEvidence{Type: kind, Inode: inode, Owner: n.owner}}, nil
}

// CloseFD records borrowed duplicate release and preserves a configured close error.
func (n *workspaceTestNamespaces) CloseFD(int) error { n.closed++; return n.closeErr }

// workspaceNamespaceIdentity returns explicit same-FD fake device/inode facts.
func (n *workspaceTestNamespaces) workspaceNamespaceIdentity(int) (ownership.WorkspaceNamespaceIdentity, error) {
	inode := uint64(102)
	if n.drift {
		inode++
	}
	return ownership.WorkspaceNamespaceIdentity{Device: n.device, Inode: inode}, n.readErr
}

// workspaceTestNamespace retains one synthetic namespace reference without owning a real FD.
type workspaceTestNamespace struct {
	runtime  *workspaceTestNamespaces
	evidence isolation.NamespaceEvidence
	closed   bool
}

// Evidence returns the owner-bound namespace fact while the handle is retained.
func (h *workspaceTestNamespace) Evidence() (isolation.NamespaceEvidence, error) {
	if h.closed {
		return isolation.NamespaceEvidence{}, errors.New("closed fake namespace")
	}
	return h.evidence, nil
}

// Verify preserves cancellation and exact handle lifetime during callback verification.
func (h *workspaceTestNamespace) Verify(ctx context.Context) error {
	if h.closed || h.runtime.drift {
		return errors.New("changed fake namespace")
	}
	return ctx.Err()
}

// Duplicate returns an inert descriptor token with independently bound evidence.
func (h *workspaceTestNamespace) Duplicate(ctx context.Context) (int, isolation.NamespaceEvidence, error) {
	return 66, h.evidence, h.Verify(ctx)
}

// Close releases the fake namespace handle once and preserves injected close errors.
func (h *workspaceTestNamespace) Close() error { h.closed = true; return h.runtime.closeErr }

// workspaceTestCgroup models membership verification only, without migrating a process.
type workspaceTestCgroup struct {
	fakeKeeperCgroupManager
	err error
}

// AttachProcess verifies a synthetic live PID and returns a deterministic membership fault.
func (c *workspaceTestCgroup) AttachProcess(ctx context.Context, _ domain.SandboxID, _ domain.AttemptID, p cgroupv2.ProcessReference) error {
	if _, err := p.VerifiedPID(ctx); err != nil {
		return err
	}
	return c.err
}

// OpenAttempt returns an inert held directory for actual-identity capture tests.
func (c *workspaceTestCgroup) OpenAttempt(ctx context.Context, _ domain.SandboxID, _ domain.AttemptID) (cgroupv2.DirectoryHandle, error) {
	return &fakeKeeperDirectory{fd: 77}, ctx.Err()
}

// workspaceCgroupIdentity supplies independent same-FD cgroup2 observations.
func (n *workspaceTestNamespaces) workspaceCgroupIdentity(int) (provider.WorkspaceCgroupIdentity, error) {
	identity := provider.WorkspaceCgroupIdentity{Device: 10, Inode: 20, MountID: 30}
	if n.cgroupDrift {
		identity.Inode++
	}
	return identity, n.cgroupReadErr
}

// workspaceCgroupContainsPID checks the inert strong init against the held directory.
func (n *workspaceTestNamespaces) workspaceCgroupContainsPID(_ int, pid int) error {
	if pid != n.owner.PID {
		return errors.New("wrong synthetic cgroup member")
	}
	return n.cgroupMembershipErr
}

// workspaceTestPreparer supplies a real wrapper ACK from controlled actual facts.
type workspaceTestPreparer struct {
	actual isolation.WorkspaceRootfsEvidence
	view   *isolation.RootfsViewEvidence
}

// PrepareRootfs refuses accidental legacy fallback in a Workspace-only fixture.
func (*workspaceTestPreparer) PrepareRootfs(shim.RootfsRequest) error {
	return errors.New("unexpected legacy preparation")
}

// PrepareWorkspaceRootfs returns only synthetic inventory; it performs no mount or pivot.
func (p *workspaceTestPreparer) PrepareWorkspaceRootfs(shim.RootfsRequest) (isolation.WorkspaceRootfsEvidence, *isolation.RootfsViewEvidence, error) {
	return p.actual.Clone(), p.view, nil
}

// workspaceTestControl authenticates a fake peer and can remove/substitute ACK
// evidence after the real wrapper produced it, testing launcher readback rejection.
type workspaceTestControl struct {
	wrapper *shim.Wrapper
	peer    int
	mutate  func(*shim.ControlResponse)
	err     error
}

// Exchange returns the real wrapper's pure control result through the test seam.
func (c *workspaceTestControl) Exchange(_ context.Context, _ string, r shim.ControlRequest) (shim.ControlResponse, int, error) {
	if c.err != nil {
		return shim.ControlResponse{}, 0, c.err
	}
	response := c.wrapper.HandleControl(r)
	if c.mutate != nil {
		c.mutate(&response)
	}
	return response, c.peer, nil
}

// workspaceSlimFixture uses real config publication and wrapper ACK construction
// with fake processes/namespaces; no host process, mount or cgroup is operated on.
func workspaceSlimFixture(t *testing.T) (*LinuxShimLauncher, RootfsLaunch, ResourceReference, provider.WorkspacePinPlanRequest) {
	t.Helper()
	launcher, r := slimRootfsViewFixture(t)
	r.RootfsView = nil
	delete(r.Bundle.Attributes, "rootfs_view_profile")
	config := slimRootfsViewConfig(t, r, "", nil)
	sourceOwner := testOwner(t, "create-data", operation.TargetWorkspace, "data")
	fp, err := operation.CanonicalRequestFingerprint("fake workspace lease")
	if err != nil {
		t.Fatal(err)
	}
	binding := ownership.WorkspaceAttachmentBinding{WorkspaceID: "data", WorkspaceGeneration: 1, SandboxID: r.Process.SandboxID, ContainerID: domain.ContainerID(r.Owner.Target.ID), AttemptID: r.AttemptID, Owner: r.Owner, Fingerprint: fp, Mode: domain.WorkspaceReadWrite, Target: domain.WorkspaceTarget, Source: ownership.WorkspaceSourceAuthority{SchemaVersion: 1, WorkspaceID: "data", Owner: sourceOwner, UID: 65532, GID: 65532, StorageRoot: ownership.WorkspaceDirectoryIdentity{Inode: 11}, Parent: ownership.WorkspaceDirectoryIdentity{Inode: 12}, Data: ownership.WorkspaceDirectoryIdentity{Inode: 13}, FilesystemUUID: strings.Repeat("a", 32), FilesystemType: "ext4"}}
	r.Workspace = binding.Clone()
	r.Bundle.Attributes["workspace_binding_sha256"], _ = binding.EvidenceDigest()
	r.ConfigurationSHA256, _ = shim.RootfsConfigurationDigestWithWorkspace(r.DNS, nil, &binding)
	config.WrapperEvidence = ""
	config, err = shim.BindRuntimeWorkspace(config, &binding, r.Bundle.Attributes["image_digest"])
	if err != nil {
		t.Fatal(err)
	}
	store, err := newLaunchStore(r.Paths, r.Owner)
	if err != nil {
		t.Fatal(err)
	}
	config, _, err = store.EnsureIntent(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []*ResourceReference{&r.Process, &r.PID, &r.Mount} {
		ref.WrapperEvidenceSHA256 = config.WrapperEvidence
	}
	n := &workspaceTestNamespaces{owner: r.Process.ProcessEvidence, device: 2}
	for _, ref := range []*ResourceReference{&r.PID, &r.Mount} {
		kind := isolation.NamespaceMount
		inode := uint64(102)
		if ref == &r.PID {
			kind = isolation.NamespacePID
			inode = 101
		}
		ref.LauncherEvidenceSHA256, _ = ownership.EvidenceDigest(isolation.NamespaceEvidence{Type: kind, Inode: inode, Owner: r.Process.ProcessEvidence})
	}
	launcher.namespaces = n
	launcher.processes = &fakeKeeperProcessRuntime{evidence: r.Process.ProcessEvidence, present: true}
	launcher.cgroups = &workspaceTestCgroup{}
	launcher.readinessTimeout = time.Second
	command := slimRootfsViewCommand(t, launcher, r)
	root := isolation.RootfsViewObjectIdentity{MountID: 30, DeviceMinor: 30, Inode: 1, Mode: 0040755, FilesystemMagic: 0x794c7630}
	target := root
	target.Inode = 42
	actual := isolation.WorkspaceRootfsEvidence{SchemaVersion: 1, BindingSHA256: command.WorkspaceBindingSHA256, BootID: r.Process.ProcessEvidence.BootID, MountNamespaceDevice: 2, MountNamespaceInode: 102, Root: root, Target: target, RootMount: isolation.RootfsViewMountIdentity{MountID: 30, ParentMountID: 1, DeviceMinor: 30, Root: "/", Target: "/", Filesystem: "overlay", Source: "overlay", MountOptions: []string{"nodev", "nosuid", "relatime", "rw"}, SuperOptions: []string{"rw"}}, MountInfoSHA256: strings.Repeat("f", 64), TargetPath: "/workspace", TargetUnmounted: true}
	wrapper, err := shim.NewInit(config.InitSpec(), shim.InitDependencies{Runner: &fakeSlimRunner{}, Stdout: io.Discard, Stderr: io.Discard, Terminal: &fakeSlimTerminal{}, Clock: fakeSlimClock{}, Rootfs: &workspaceTestPreparer{actual: actual}})
	if err != nil {
		t.Fatal(err)
	}
	ack, err := wrapper.PrepareRootfs(command)
	if err != nil {
		t.Fatal(err)
	}
	launcher.control = &workspaceTestControl{wrapper: wrapper, peer: r.Process.ProcessEvidence.PID}
	checkpoint := r.Process
	checkpoint.Kind = ownership.KindRootfsMount
	checkpoint.LocalID = localIDFor(checkpoint.Kind)
	checkpoint.ConfigurationSHA256 = r.ConfigurationSHA256
	checkpoint.LauncherEvidenceSHA256 = ack.EvidenceSHA256
	processJSON, err := encodeProcessEvidence(r.Process.ProcessEvidence)
	if err != nil {
		t.Fatal(err)
	}
	r.Process.LauncherEvidenceSHA256, _ = ownership.EvidenceDigest(r.Process.ProcessEvidence)
	initReceipt, err := newSlimReceipt(r.Owner, ownership.KindInitProcess, map[string]string{attemptIDAttribute: string(r.AttemptID), sandboxIDAttribute: string(r.Process.SandboxID), launcherEvidenceAttribute: r.Process.LauncherEvidenceSHA256, wrapperEvidenceAttribute: config.WrapperEvidence, processEvidenceAttribute: processJSON})
	if err != nil {
		t.Fatal(err)
	}
	mountReceipt, err := newSlimReceipt(r.Owner, ownership.KindMountNamespace, map[string]string{attemptIDAttribute: string(r.AttemptID), sandboxIDAttribute: string(r.Process.SandboxID), launcherEvidenceAttribute: r.Mount.LauncherEvidenceSHA256, processEvidenceAttribute: processJSON})
	if err != nil {
		t.Fatal(err)
	}
	r.Process.ReceiptEvidenceSHA256 = initReceipt.EvidenceSHA256
	r.Mount.ReceiptEvidenceSHA256 = mountReceipt.EvidenceSHA256
	r.PID.WrapperEvidenceSHA256 = ""
	r.Mount.WrapperEvidenceSHA256 = ""
	cgroup, err := newCgroupReceipt(r.Owner, ownership.KindAttemptCgroup, r.Process.SandboxID, r.AttemptID, &cgroupv2.EffectiveLimits{})
	if err != nil {
		t.Fatal(err)
	}
	plan := provider.WorkspacePinPlanRequest{Binding: binding, Init: initReceipt, MountNamespace: mountReceipt, Cgroup: cgroup}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
	return launcher, r, checkpoint, plan
}

// TestWorkspaceTypedReadbackAndBorrowedNamespace proves a real retained ACK is
// returned only after strong namespace verification and duplicate cleanup.
func TestWorkspaceTypedReadbackAndBorrowedNamespace(t *testing.T) {
	l, r, checkpoint, plan := workspaceSlimFixture(t)
	ack, err := l.ObserveWorkspaceRootfs(context.Background(), r, checkpoint)
	if err != nil || ack.Workspace == nil {
		t.Fatalf("actual readback %+v %v", ack, err)
	}
	if l.namespaces.(*workspaceTestNamespaces).closed != 1 {
		t.Fatal("typed observation leaked namespace duplicate")
	}
	calls := 0
	err = l.WithWorkspaceMountNamespace(context.Background(), plan, r.Process, r.Mount, func(_ context.Context, fd int, got provider.WorkspaceNamespaceReadback) error {
		calls++
		if fd != 66 || got.Namespace.Device != 2 || got.Namespace.Inode != 102 || got.BootID != r.Process.ProcessEvidence.BootID || got.Cgroup != (provider.WorkspaceCgroupIdentity{Device: 10, Inode: 20, MountID: 30}) {
			return errors.New("wrong borrowed authority")
		}
		return nil
	})
	if err != nil || calls != 1 {
		t.Fatalf("borrowed callback calls=%d %v", calls, err)
	}
	ack.Workspace.RootMount.MountOptions[0] = "foreign"
	again, err := l.ObserveWorkspaceRootfs(context.Background(), r, checkpoint)
	if err != nil || again.Workspace.RootMount.MountOptions[0] != "nodev" {
		t.Fatal("typed result aliases wrapper inventory")
	}
}

// TestWorkspaceTypedReadbackRefusesMissingOrForeignAuthority checks absent
// wrappers/ACKs, namespace/peer/config substitutions, cancellation and close errors.
func TestWorkspaceTypedReadbackRefusesMissingOrForeignAuthority(t *testing.T) {
	for _, name := range []string{"dead owner", "missing ACK", "wrong peer", "wrong ACK", "wrong device", "close failure", "cancelled", "wrong binding", "wrong checkpoint"} {
		t.Run(name, func(t *testing.T) {
			l, r, checkpoint, _ := workspaceSlimFixture(t)
			ctx := context.Background()
			switch name {
			case "dead owner":
				l.processes.(*fakeKeeperProcessRuntime).present = false
			case "missing ACK":
				l.control.(*workspaceTestControl).mutate = func(response *shim.ControlResponse) { response.Observation.Rootfs = nil }
			case "wrong peer":
				l.control.(*workspaceTestControl).peer++
			case "wrong ACK":
				checkpoint.LauncherEvidenceSHA256 = strings.Repeat("0", 64)
			case "wrong device":
				l.namespaces.(*workspaceTestNamespaces).device++
			case "close failure":
				l.namespaces.(*workspaceTestNamespaces).closeErr = errors.New("close failed")
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "wrong binding":
				r.Workspace.Source.Data.Generation++
			case "wrong checkpoint":
				checkpoint.ConfigurationSHA256 = strings.Repeat("0", 64)
			}
			if _, err := l.ObserveWorkspaceRootfs(ctx, r, checkpoint); err == nil {
				t.Fatal("unsafe typed root readback accepted")
			}
		})
	}
}

// TestWorkspaceBorrowedCallbackReverifiesAndCloses proves a callback cannot
// hide namespace drift, an action error or cancellation behind a successful borrow.
func TestWorkspaceBorrowedCallbackReverifiesAndCloses(t *testing.T) {
	for _, name := range []string{"callback error", "namespace drift", "cgroup drift", "cgroup member left", "cancelled", "close failure"} {
		t.Run(name, func(t *testing.T) {
			l, r, _, plan := workspaceSlimFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			err := l.WithWorkspaceMountNamespace(ctx, plan, r.Process, r.Mount, func(_ context.Context, _ int, _ provider.WorkspaceNamespaceReadback) error {
				calls++
				switch name {
				case "callback error":
					return errors.New("callback failed")
				case "namespace drift":
					l.namespaces.(*workspaceTestNamespaces).drift = true
				case "cgroup drift":
					l.namespaces.(*workspaceTestNamespaces).cgroupDrift = true
				case "cgroup member left":
					l.namespaces.(*workspaceTestNamespaces).cgroupMembershipErr = errors.New("original init left held cgroup")
				case "cancelled":
					cancel()
				case "close failure":
					l.namespaces.(*workspaceTestNamespaces).closeErr = errors.New("close failed")
				}
				return nil
			})
			if err == nil || calls != 1 || l.namespaces.(*workspaceTestNamespaces).closed != 1 {
				t.Fatalf("post-callback error/cleanup omitted: calls=%d err=%v", calls, err)
			}
		})
	}
}

// TestWorkspaceBorrowedCallbackRejectsUnboundCapture proves no backend action
// precedes exact receipt, namespace and held cgroup membership validation.
func TestWorkspaceBorrowedCallbackRejectsUnboundCapture(t *testing.T) {
	for _, name := range []string{"changed receipt reference", "zero namespace device", "cgroup read failed", "missing cgroup member", "noncanonical cgroup receipt"} {
		t.Run(name, func(t *testing.T) {
			l, r, _, plan := workspaceSlimFixture(t)
			ns := l.namespaces.(*workspaceTestNamespaces)
			switch name {
			case "changed receipt reference":
				r.Mount.WrapperEvidenceSHA256 = strings.Repeat("a", 64)
			case "zero namespace device":
				ns.device = 0
			case "cgroup read failed":
				ns.cgroupReadErr = errors.New("cgroup identity unreadable")
			case "missing cgroup member":
				ns.cgroupMembershipErr = errors.New("original init not in held cgroup")
			case "noncanonical cgroup receipt":
				plan.Cgroup.Attributes["effective_limits"] = "{}"
			}
			calls := 0
			err := l.WithWorkspaceMountNamespace(context.Background(), plan, r.Process, r.Mount, func(context.Context, int, provider.WorkspaceNamespaceReadback) error {
				calls++
				return nil
			})
			if err == nil || calls != 0 {
				t.Fatalf("unverified callback calls=%d error=%v", calls, err)
			}
		})
	}
}

// TestWorkspaceLaunchRejectsBundleAndConfigSubstitution verifies both sides of
// the protocol refuse a self-consistent alternative immutable lease or image.
func TestWorkspaceLaunchRejectsBundleAndConfigSubstitution(t *testing.T) {
	l, r, _, _ := workspaceSlimFixture(t)
	command := slimRootfsViewCommand(t, l, r)
	config, err := l.loadActionRuntimeConfig(r.Process)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateRuntimeRootfsView(r, command, config); err != nil {
		t.Fatal(err)
	}
	other := r
	other.Workspace = r.Workspace.Clone()
	other.Workspace.Source.Data.Generation++
	if _, err := l.validateRootfsLaunch(context.Background(), other); err == nil {
		t.Fatal("changed source accepted")
	}
	config.Workspace = config.Workspace.Clone()
	config.Workspace.Mode = domain.WorkspaceReadOnly
	if err := validateRuntimeRootfsView(r, command, config); err == nil {
		t.Fatal("changed config lease accepted")
	}
	if reflect.DeepEqual(config.Workspace, r.Workspace) {
		t.Fatal("clone fixture invalid")
	}
}

// TestWorkspaceProviderResolvesWholeReceiptChain exercises the real public
// provider-to-launcher path with immutable config and ACKs, proving namespace
// and rootfs receipts use their canonical resolver rather than a process-only API.
func TestWorkspaceProviderResolvesWholeReceiptChain(t *testing.T) {
	l, r, checkpoint, plan := workspaceSlimFixture(t)
	sources, err := NewStaticSourceCatalog(map[provider.OpaqueID]isolation.RootfsConfig{r.SourceID: r.Source})
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Config{RuntimeRoot: l.runtimeRoot, Launcher: l, Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	pidAttrs := plan.MountNamespace.Clone().Attributes
	pidAttrs[launcherEvidenceAttribute] = r.PID.LauncherEvidenceSHA256
	pid, err := newSlimReceipt(r.Owner, ownership.KindPIDNamespace, pidAttrs)
	if err != nil {
		t.Fatal(err)
	}
	rootAttrs := plan.MountNamespace.Clone().Attributes
	rootAttrs[launcherEvidenceAttribute] = checkpoint.LauncherEvidenceSHA256
	rootAttrs[configurationEvidenceAttribute] = r.ConfigurationSHA256
	rootAttrs["source_id"] = string(r.SourceID)
	root, err := newSlimReceipt(r.Owner, ownership.KindRootfsMount, rootAttrs)
	if err != nil {
		t.Fatal(err)
	}
	request := provider.WorkspaceRootfsObservationRequest{Preparation: provider.RootfsRequest{Owner: r.Owner, AttemptID: r.AttemptID, Process: plan.Init, PID: pid, Mount: plan.MountNamespace, SourceID: r.SourceID, DNS: r.DNS, Workspace: r.Workspace.Clone(), Bundle: r.Bundle}, Receipt: root}
	actual, err := p.ObserveWorkspaceRootfs(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if err := actual.ValidateFor(request); err != nil || actual.Actual.Root.Inode != 1 || actual.Actual.Target.Inode != 42 {
		t.Fatalf("provider lost actual ACK inventory: %+v %v", actual, err)
	}
	calls := 0
	if err := p.WithWorkspaceMountNamespace(context.Background(), plan, func(_ context.Context, fd int, observed provider.WorkspaceNamespaceReadback) error {
		calls++
		if fd != 66 || observed.Namespace.Inode != actual.Actual.MountNamespaceInode {
			return errors.New("provider namespace differs from typed rootfs readback")
		}
		return nil
	}); err != nil || calls != 1 {
		t.Fatalf("provider namespace calls=%d %v", calls, err)
	}
	for _, ref := range []*ownership.Receipt{&request.Preparation.Process, &request.Preparation.PID, &request.Preparation.Mount, &request.Receipt} {
		original := ref.Clone()
		ref.Attributes[launcherEvidenceAttribute] = strings.Repeat("0", 64)
		if _, err := p.ObserveWorkspaceRootfs(context.Background(), request); err == nil {
			t.Fatalf("provider accepted unsigned %s substitution", ref.Kind)
		}
		*ref = original
	}
}
