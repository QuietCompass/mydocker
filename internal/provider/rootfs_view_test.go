package provider

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/ownership"
)

// providerViewFixture groups one pure Attempt's request contracts, each carrying
// independent mutable input so negative cases cannot corrupt their baseline.
type providerViewFixture struct {
	init     InitProcessRequest
	image    ImageProcessRequest
	bundle   BundleRequest
	rootfs   RootfsRequest
	resolved ResolvedBundle
	scope    OwnedReceiptRequest
}

// newProviderViewFixture creates valid same-owner pending image resources and
// adopted Sandbox namespace receipts without invoking any host provider.
func newProviderViewFixture(t *testing.T) providerViewFixture {
	t.Helper()
	owner := testOwner(t, "op-view-provider")
	sandboxOwner := testSandboxOwner(t, "op-view-sandbox")
	view := &domain.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}
	process := domain.ProcessSpec{Argv: []string{"/bin/workload"}, Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}}
	image := "sha256:" + strings.Repeat("a", 64)
	namespaces := SandboxNamespaces{
		UTS:     testReceipt(t, sandboxOwner, ownership.KindUTSNamespace, "sandbox-uts", true),
		IPC:     testReceipt(t, sandboxOwner, ownership.KindIPCNamespace, "sandbox-ipc", true),
		Network: testReceipt(t, sandboxOwner, ownership.KindNetworkNamespace, "sandbox-net", true),
	}
	cgroup := testReceipt(t, owner, ownership.KindAttemptCgroup, "attempt-cgroup", false)
	pid := testReceipt(t, owner, ownership.KindPIDNamespace, "pid-ns", false)
	mount := testReceipt(t, owner, ownership.KindMountNamespace, "mount-ns", false)
	snapshot := testReceipt(t, owner, ownership.KindSnapshot, "snapshot", false)
	snapshot.Provider = ownership.ProviderFilesystem
	snapshot.Attributes = map[string]string{"attempt_id": "attempt-contract", "image_digest": image, "snapshot_key": "snapshot-key"}
	overlay := testReceipt(t, owner, ownership.KindOverlayMount, "overlay", false)
	overlay.Provider = ownership.ProviderFilesystem
	overlay.Attributes = map[string]string{"attempt_id": "attempt-contract", "snapshot_key": "snapshot-key"}
	bundle := testReceipt(t, owner, ownership.KindBundle, "bundle", false)
	bundle.Provider = ownership.ProviderFilesystem
	bundle.Attributes = map[string]string{"attempt_id": "attempt-contract", "image_digest": image, "rootfs_source_id": "image-source", "rootfs_view_profile": view.Profile}
	limits, err := domain.ResolveResourceLimits(domain.Resources{})
	if err != nil {
		t.Fatal(err)
	}
	return providerViewFixture{
		init: InitProcessRequest{Owner: owner, SandboxID: "sandbox-contract", AttemptID: "attempt-contract", Cgroup: cgroup.Clone(),
			Gate: testReceipt(t, owner, ownership.KindStartGate, "start-gate", false), Streams: testReceipt(t, owner, ownership.KindStreams, "streams", false),
			SandboxNamespaces: namespaces.Clone(), Process: process.Clone(), RootfsView: view.Clone(), ImageDigest: image},
		image: ImageProcessRequest{ImageDigest: image, Process: process.Clone(), RootfsView: view.Clone()},
		bundle: BundleRequest{Owner: owner, SandboxID: "sandbox-contract", AttemptID: "attempt-contract", ImageDigest: image, Snapshot: snapshot, Overlay: overlay,
			Cgroup: cgroup.Clone(), PID: pid.Clone(), Mount: mount.Clone(), SandboxNamespaces: namespaces.Clone(), Process: process.Clone(), Limits: limits, RootfsView: view.Clone()},
		rootfs: RootfsRequest{Owner: owner, AttemptID: "attempt-contract", Process: testReceipt(t, owner, ownership.KindInitProcess, "init-process", false),
			PID: pid.Clone(), Mount: mount.Clone(), SourceID: "image-source", DNS: []string{"1.1.1.1"}, RootfsView: view.Clone(), Bundle: &bundle},
		resolved: ResolvedBundle{Process: process.Clone(), RootfsSourceID: "image-source", BundleEvidenceSHA256: bundle.EvidenceSHA256, RootfsView: view.Clone()},
		scope:    OwnedReceiptRequest{Owner: owner, Receipt: bundle.Clone()},
	}
}

// TestRootfsViewProviderPrerequisites rejects unsupported selectors, implicit
// root execution and mutable/missing image identities at every input boundary.
func TestRootfsViewProviderPrerequisites(t *testing.T) {
	fixture := newProviderViewFixture(t)
	for name, validate := range map[string]func() error{"init": fixture.init.Validate, "image": fixture.image.Validate, "bundle": fixture.bundle.Validate} {
		if err := validate(); err != nil {
			t.Fatalf("valid %s fixture: %v", name, err)
		}
	}
	for name, change := range map[string]func(*domain.AttemptRootfsViewSpec, *domain.ProcessSpec, *string){
		"unknown profile": func(view *domain.AttemptRootfsViewSpec, _ *domain.ProcessSpec, _ *string) {
			view.Profile = "private-devpts-v2"
		},
		"missing policy": func(_ *domain.AttemptRootfsViewSpec, process *domain.ProcessSpec, _ *string) { process.Security = nil },
		"root uid": func(_ *domain.AttemptRootfsViewSpec, process *domain.ProcessSpec, _ *string) {
			process.Security.UID = 0
		},
		"root gid": func(_ *domain.AttemptRootfsViewSpec, process *domain.ProcessSpec, _ *string) {
			process.Security.GID = 0
		},
		"unknown security": func(_ *domain.AttemptRootfsViewSpec, process *domain.ProcessSpec, _ *string) {
			process.Security.Profile = "restricted-v2"
		},
		"missing image":   func(_ *domain.AttemptRootfsViewSpec, _ *domain.ProcessSpec, image *string) { *image = "" },
		"image reference": func(_ *domain.AttemptRootfsViewSpec, _ *domain.ProcessSpec, image *string) { *image = "image:latest" },
		"uppercase image": func(_ *domain.AttemptRootfsViewSpec, _ *domain.ProcessSpec, image *string) {
			*image = "sha256:" + strings.Repeat("A", 64)
		},
	} {
		t.Run(name, func(t *testing.T) {
			init := fixture.init.Clone()
			change(init.RootfsView, &init.Process, &init.ImageDigest)
			if err := init.Validate(); err == nil {
				t.Fatal("unsupported init combination accepted")
			}
			image := fixture.image.Clone()
			change(image.RootfsView, &image.Process, &image.ImageDigest)
			if err := image.Validate(); err == nil {
				t.Fatal("unsupported image resolution combination accepted")
			}
			bundle := fixture.bundle.Clone()
			change(bundle.RootfsView, &bundle.Process, &bundle.ImageDigest)
			if err := bundle.Validate(); err == nil {
				t.Fatal("unsupported bundle combination accepted")
			}
		})
	}
	legacy := fixture.init.Clone()
	legacy.RootfsView = nil
	if err := legacy.Validate(); err == nil {
		t.Fatal("legacy init acquired a new image-identity field")
	}
	legacy.ImageDigest = ""
	if err := legacy.Validate(); err != nil {
		t.Fatalf("historical restricted nil-view init changed: %v", err)
	}
}

// TestRootfsViewRootfsRequestRequiresExactPendingBundle verifies authority
// belongs to the requested Attempt/source and never comes from an adopted or foreign receipt.
func TestRootfsViewRootfsRequestRequiresExactPendingBundle(t *testing.T) {
	fixture := newProviderViewFixture(t)
	if err := fixture.rootfs.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*RootfsRequest){
		"missing bundle":     func(request *RootfsRequest) { request.Bundle = nil },
		"legacy with bundle": func(request *RootfsRequest) { request.RootfsView = nil },
		"foreign owner":      func(request *RootfsRequest) { request.Bundle.Owner = testOwner(t, "other-view-owner") },
		"adopted":            func(request *RootfsRequest) { request.Bundle.Adopted = true },
		"wrong provider":     func(request *RootfsRequest) { request.Bundle.Provider = ownership.ProviderLinux },
		"wrong kind":         func(request *RootfsRequest) { request.Bundle.Kind = ownership.KindSnapshot },
		"wrong attempt":      func(request *RootfsRequest) { request.Bundle.Attributes["attempt_id"] = "another-attempt" },
		"wrong source":       func(request *RootfsRequest) { request.Bundle.Attributes["rootfs_source_id"] = "another-source" },
		"wrong profile":      func(request *RootfsRequest) { request.Bundle.Attributes["rootfs_view_profile"] = "private-devpts-v2" },
		"missing profile":    func(request *RootfsRequest) { delete(request.Bundle.Attributes, "rootfs_view_profile") },
		"missing image":      func(request *RootfsRequest) { delete(request.Bundle.Attributes, "image_digest") },
		"mutable image":      func(request *RootfsRequest) { request.Bundle.Attributes["image_digest"] = "image:latest" },
	} {
		t.Run(name, func(t *testing.T) {
			request := fixture.rootfs.Clone()
			change(&request)
			if err := request.Validate(); err == nil {
				t.Fatal("invalid view acquisition authority accepted")
			}
		})
	}
	legacy := fixture.rootfs.Clone()
	legacy.RootfsView, legacy.Bundle = nil, nil
	if err := legacy.Validate(); err != nil {
		t.Fatal(err)
	}
}

// TestResolvedRootfsViewRequiresMatchingReceiptAndRestrictedProcess prevents
// a verified bundle projection from discarding its view or borrowing another source.
func TestResolvedRootfsViewRequiresMatchingReceiptAndRestrictedProcess(t *testing.T) {
	fixture := newProviderViewFixture(t)
	if err := fixture.resolved.ValidateFor(fixture.scope); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ResolvedBundle, *OwnedReceiptRequest){
		"missing projection view": func(bundle *ResolvedBundle, _ *OwnedReceiptRequest) { bundle.RootfsView = nil },
		"missing receipt view": func(_ *ResolvedBundle, scope *OwnedReceiptRequest) {
			delete(scope.Receipt.Attributes, "rootfs_view_profile")
		},
		"different receipt view": func(_ *ResolvedBundle, scope *OwnedReceiptRequest) {
			scope.Receipt.Attributes["rootfs_view_profile"] = "private-devpts-v2"
		},
		"legacy process":   func(bundle *ResolvedBundle, _ *OwnedReceiptRequest) { bundle.Process.Security = nil },
		"different source": func(bundle *ResolvedBundle, _ *OwnedReceiptRequest) { bundle.RootfsSourceID = "different-source" },
		"different image shape": func(_ *ResolvedBundle, scope *OwnedReceiptRequest) {
			scope.Receipt.Attributes["image_digest"] = "image:latest"
		},
		"different evidence": func(bundle *ResolvedBundle, _ *OwnedReceiptRequest) {
			bundle.BundleEvidenceSHA256 = strings.Repeat("c", 64)
		},
	} {
		t.Run(name, func(t *testing.T) {
			bundle := fixture.resolved.Clone()
			scope := fixture.scope
			scope.Receipt = scope.Receipt.Clone()
			change(&bundle, &scope)
			if err := bundle.ValidateFor(scope); err == nil {
				t.Fatal("mismatched runtime projection accepted")
			}
		})
	}
	legacy := fixture.resolved.Clone()
	legacy.RootfsView = nil
	scope := fixture.scope
	scope.Receipt = scope.Receipt.Clone()
	delete(scope.Receipt.Attributes, "rootfs_view_profile")
	if err := legacy.ValidateFor(scope); err != nil {
		t.Fatalf("legacy resolved bundle changed: %v", err)
	}
}

// TestProviderViewClonesIsolateNestedAuthority verifies the new Clone methods
// detach view/security pointers, DNS and mutable dependency receipt attributes.
func TestProviderViewClonesIsolateNestedAuthority(t *testing.T) {
	fixture := newProviderViewFixture(t)
	baseline := marshalProviderViewFixture(t, fixture.init)
	init := fixture.init.Clone()
	init.RootfsView.Profile = "changed"
	init.Process.Security.UID++
	init.Cgroup.Attributes["fact"] = "changed"
	init.Gate.Attributes["fact"] = "changed"
	init.Streams.Attributes["fact"] = "changed"
	init.SandboxNamespaces.UTS.Attributes["fact"] = "changed"
	if !reflect.DeepEqual(marshalProviderViewFixture(t, fixture.init), baseline) {
		t.Fatal("init clone changed original authority")
	}
	image := fixture.image.Clone()
	image.RootfsView.Profile = "changed"
	image.Process.Security.UID++
	if fixture.image.RootfsView.Profile != "private-devpts-v1" || fixture.image.Process.Security.UID != 65532 {
		t.Fatal("image clone shares intent")
	}
	baseline = marshalProviderViewFixture(t, fixture.bundle)
	bundle := fixture.bundle.Clone()
	bundle.RootfsView.Profile = "changed"
	bundle.Process.Security.UID++
	for _, receipt := range []*ownership.Receipt{&bundle.Snapshot, &bundle.Overlay, &bundle.Cgroup, &bundle.PID, &bundle.Mount,
		&bundle.SandboxNamespaces.UTS, &bundle.SandboxNamespaces.IPC, &bundle.SandboxNamespaces.Network} {
		receipt.Attributes["clone"] = "changed"
	}
	if !reflect.DeepEqual(marshalProviderViewFixture(t, fixture.bundle), baseline) {
		t.Fatal("bundle clone changed original dependency attributes")
	}
	baseline = marshalProviderViewFixture(t, fixture.rootfs)
	rootfs := fixture.rootfs.Clone()
	rootfs.RootfsView.Profile = "changed"
	rootfs.Bundle.Attributes["attempt_id"] = "changed"
	rootfs.DNS[0] = "9.9.9.9"
	for _, receipt := range []*ownership.Receipt{&rootfs.Process, &rootfs.PID, &rootfs.Mount} {
		receipt.Attributes["clone"] = "changed"
	}
	if !reflect.DeepEqual(marshalProviderViewFixture(t, fixture.rootfs), baseline) {
		t.Fatal("rootfs clone changed original namespace or bundle authority")
	}
	resolved := fixture.resolved.Clone()
	resolved.RootfsView.Profile = "changed"
	resolved.Process.Security.UID++
	if fixture.resolved.RootfsView.Profile != "private-devpts-v1" || fixture.resolved.Process.Security.UID != 65532 {
		t.Fatal("resolved clone shares intent")
	}
}

// TestNilProviderViewPreservesHistoricalWire ensures absent new intent never
// serializes a null marker, implicit image identity or extra bundle authority.
func TestNilProviderViewPreservesHistoricalWire(t *testing.T) {
	fixture := newProviderViewFixture(t)
	fixture.init.RootfsView, fixture.init.ImageDigest = nil, ""
	fixture.image.RootfsView, fixture.bundle.RootfsView, fixture.resolved.RootfsView = nil, nil, nil
	fixture.rootfs.RootfsView, fixture.rootfs.Bundle = nil, nil
	for name, value := range map[string]any{"init": fixture.init.Clone(), "image": fixture.image.Clone(), "bundle": fixture.bundle.Clone(), "rootfs": fixture.rootfs.Clone(), "resolved": fixture.resolved.Clone()} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(marshalProviderViewFixture(t, value), &fields); err != nil {
			t.Fatal(err)
		}
		if _, present := fields["rootfs_view"]; present {
			t.Fatalf("nil %s wire includes new view vocabulary", name)
		}
		if _, present := fields["bundle"]; name == "rootfs" && present {
			t.Fatal("legacy rootfs wire includes bundle authority")
		}
		if _, present := fields["image_digest"]; name == "init" && present {
			t.Fatal("legacy init wire includes new image identity")
		}
	}
}

// marshalProviderViewFixture produces stable fixture bytes for alias and raw
// vocabulary checks without involving persistence or a filesystem provider.
func marshalProviderViewFixture(t *testing.T, value any) []byte {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}
