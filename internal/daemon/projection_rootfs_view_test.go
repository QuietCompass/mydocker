package daemon

import (
	"context"
	"testing"

	v1 "mydocker/api/runtime/v1"
)

// TestRootfsViewServiceConversionAndProjection preserves the public request through the actual Service conversion and copies the profile in both directions.
func TestRootfsViewServiceConversionAndProjection(t *testing.T) {
	coordinator, pair := seededCoordinator(t)
	mutations := &recordingMutator{}
	image := imageForAdapterTest(t, 'a', nil)
	backend := &recordingImageBackend{image: image}
	service, err := newServiceWithImages(mutations, coordinator, NewLogRegistry(), backend)
	if err != nil {
		t.Fatal(err)
	}
	request := v1.CreateContainerRequest{SandboxID: "sandbox-1", ContainerID: "container-view", AttemptID: "attempt-view", ImageDigest: image.Digest(), Process: v1.ProcessSpec{Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1, GID: 2}}, RootfsView: &v1.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}}
	_, err = service.CreateContainer(context.Background(), v1.RequestContext{RequestID: "request", OperationID: "operation"}, request)
	assertV1Error(t, err, v1.CodeInternal, false)
	if mutations.createContainerCalls != 1 || mutations.lastCreateContainer.RootfsView == nil || mutations.lastCreateContainer.RootfsView.Profile != "private-devpts-v1" {
		t.Fatalf("conversion=%#v", mutations.lastCreateContainer)
	}
	request.RootfsView.Profile = "mutated"
	if mutations.lastCreateContainer.RootfsView.Profile != "private-devpts-v1" {
		t.Fatal("request aliases domain view")
	}
	pair.Container.Spec.ImageDigest = image.Digest()
	pair.Container.Spec.RootFS = ""
	pair.Container.Spec.Process = mutations.lastCreateContainer.Process.Clone()
	pair.Container.Spec.RootfsView = mutations.lastCreateContainer.RootfsView.Clone()
	projected, err := projectContainer(pair)
	if err != nil {
		t.Fatal(err)
	}
	if err := projected.Validate(); err != nil {
		t.Fatal(err)
	}
	projected.Spec.RootfsView.Profile = "changed"
	if pair.Container.Spec.RootfsView.Profile != "private-devpts-v1" {
		t.Fatal("projection aliases domain view")
	}
	if rootfsViewToDomain(nil) != nil || projectRootfsView(nil) != nil {
		t.Fatal("nil view gained default")
	}
	request.RootfsView = &v1.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}
	request.ImageDigest = ""
	request.RootFS = "prepared"
	request.Process.Argv = []string{"/bin/work"}
	before := mutations.createContainerCalls
	lookups := backend.getCalls
	_, err = service.CreateContainer(context.Background(), v1.RequestContext{RequestID: "request", OperationID: "other-operation"}, request)
	assertV1Error(t, err, v1.CodeInvalidArgument, false)
	if mutations.createContainerCalls != before || backend.getCalls != lookups {
		t.Fatal("unsupported view reached dependencies")
	}
}
