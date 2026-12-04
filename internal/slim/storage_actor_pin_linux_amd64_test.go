//go:build linux && amd64

package slim

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/workspace"
)

// storageActorPinFixture uses the existing syscall-injected pin factory with a
// distinct v3 actor intent. It retains real ordinary journal originals and never
// enters a namespace or mounts a host object.
func storageActorPinFixture(t *testing.T) (*quotaPinFixture, *quotaNamespacePin) {
	t.Helper()
	fixture := newQuotaPinFixture(t)
	fixture.intent.Version = quotaActorPinIntentVersion
	fixture.intent.ActorIncarnation = strings.Repeat("a", 64)
	fixture.intent.ActorBirthSHA256 = strings.Repeat("b", 64)
	fixture.intent.Init.CgroupPath = fmt.Sprintf("/test/sandbox-%x/attempt-%x", sha256.Sum256([]byte(fixture.intent.SandboxID)), sha256.Sum256([]byte(fixture.intent.AttemptID)))
	return fixture, fixture.create()
}

// TestStorageActorPinCannotReuseHistoricalPrincipal verifies the new actual
// pointer gate while preserving old intent bytes: raw, childless, fixed, and
// another actor pointer cannot acquire this v3 pin's synchronous borrow.
func TestStorageActorPinCannotReuseHistoricalPrincipal(t *testing.T) {
	_, pin := storageActorPinFixture(t)
	principal := &storageActorPinOwner{}
	pin.actor = principal
	calls := 0
	action := func(context.Context, *isolation.BorrowedMountSession) error { calls++; return nil }
	if err := pin.borrow(context.Background(), action); err == nil {
		t.Fatal("raw caller borrowed actor pin")
	}
	if err := pin.borrowOwned(context.Background(), &quotaChildlessOwner{}, action); err == nil {
		t.Fatal("childless caller borrowed actor pin")
	}
	if err := pin.borrowFixedOwned(context.Background(), &quotaFixedCommandOwner{}, action); err == nil {
		t.Fatal("fixed command caller borrowed actor pin")
	}
	if err := pin.borrowPrincipal(context.Background(), nil, nil, &storageActorPinOwner{}, action); err == nil {
		t.Fatal("different actor pointer borrowed pin")
	}
	if calls != 0 {
		t.Fatal("wrong principal entered source callback")
	}
	if err := pin.borrowPrincipal(context.Background(), nil, nil, principal, action); err != nil || calls != 1 {
		t.Fatal("original principal lost synchronous borrow", err)
	}
}

// TestStorageActorPinReopenNeverFreezesOriginal preserves a complete original
// v3 history after controller close, but rejects reconstruction or cleanup even
// with matching serialized incarnation and otherwise valid live mount facts.
func TestStorageActorPinReopenNeverFreezesOriginal(t *testing.T) {
	fixture, pin := storageActorPinFixture(t)
	if err := pin.close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openQuotaNamespacePin(context.Background(), fixture.root, fixture.intent, false, fixture.ops)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.close()
	before := len(reopened.records)
	if err := reopened.freeze(context.Background(), "later-delete"); err == nil || len(reopened.records) != before {
		t.Fatal("reopened actor granted freeze/cleanup")
	}
	if err := reopened.borrow(context.Background(), func(context.Context, *isolation.BorrowedMountSession) error {
		t.Fatal("reopened actor entered borrow")
		return nil
	}); err == nil {
		t.Fatal("reopened actor granted source authority")
	}
}

// TestStorageActorPinIntentVersionsRemainDisjoint checks that legacy v1/v2
// canonical records do not gain empty actor fields or permit retroactive joins.
func TestStorageActorPinIntentVersionsRemainDisjoint(t *testing.T) {
	fixture := newQuotaPinFixture(t)
	intent := fixture.intent
	raw, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "actor_") {
		t.Fatal("historical canonical bytes gained actor fields")
	}
	intent.ActorIncarnation = strings.Repeat("a", 64)
	intent.ActorBirthSHA256 = strings.Repeat("b", 64)
	if err := intent.validate(); err == nil {
		t.Fatal("historical pin acquired actor authority")
	}
	intent.Version = quotaActorPinIntentVersion
	intent.ActorBirthSHA256 = ""
	if err := intent.validate(); err == nil {
		t.Fatal("actor pin accepted incomplete birth binding")
	}
}

// TestStorageActorQuotaPinVerifiesWorkspacePeer checks the v3 side of the
// original two-pin inventory through the ordinary kernel seam, including
// retirement of the Workspace while the original quota pin remains live.
func TestStorageActorQuotaPinVerifiesWorkspacePeer(t *testing.T) {
	ctx := context.Background()
	f, p := storageActorPinFixture(t)
	q := f.intent
	ref := providerapi.ExecutorActorReference{SchemaVersion: 1, Owner: q.Owner, AttemptID: q.AttemptID, SandboxID: q.SandboxID, Incarnation: q.ActorIncarnation, BirthSHA256: q.ActorBirthSHA256}
	p.actor = &storageActorPinOwner{reference: ref, pin: p}
	digest := strings.Repeat("c", 64)
	i := ownership.WorkspacePinIntent{SchemaVersion: 1, BindingSHA256: digest, Owner: q.Owner, AttemptID: q.AttemptID, BootID: f.host.Boot, HostMountNamespace: ownership.WorkspaceNamespaceIdentity(f.host.Namespace), TargetMountNamespace: ownership.WorkspaceNamespaceIdentity(q.Namespace), InitReceiptSHA256: digest, MountNamespaceReceiptSHA256: digest, PinRoot: ownership.WorkspacePathIdentity{Device: 77, Inode: 510, MountID: 157}, PinKey: "workspace-pin-" + digest}
	row := quotaPinMount{ID: 322, Parent: 157, Device: q.Namespace.Device, Root: "mnt:[777]", Target: filepath.Join(f.scratch, i.PinKey), Filesystem: "nsfs", Options: []string{"rw", "nosuid", "nodev", "noexec"}}
	parentRow := quotaPinMount{ID: row.Parent, Device: i.PinRoot.Device, Target: filepath.Dir(row.Target), Filesystem: "ext4", Options: []string{"rw"}}
	f.host.Mounts = []quotaPinMount{row, parentRow}
	witness := &workspace.ExecutorPinPeer{Intent: i, Path: row.Target, ParentDevice: i.PinRoot.Device, ParentMountID: row.Parent, MountID: row.ID, ReadOriginal: func() error { return nil }}
	if _, err := p.checkRoot(ctx); err == nil {
		t.Fatal("stray pin before actor receipt")
	}
	p.workspacePeer = witness
	if err := p.observePin(ctx); err != nil {
		t.Fatal("two originals", err)
	}
	f.host.Mounts = append(f.host.Mounts, row)
	if _, err := p.checkRoot(ctx); err == nil {
		t.Fatal("stacked pin")
	}
	f.host.Mounts[2].Target += "-third"
	if _, err := p.checkRoot(ctx); err == nil {
		t.Fatal("third pin")
	}
	f.host.Mounts = []quotaPinMount{row, parentRow}
	p.actor.reference.BirthSHA256 = strings.Repeat("e", 64)
	if _, err := p.checkRoot(ctx); err == nil {
		t.Fatal("other actor birth")
	}
	p.actor.reference = ref
	f.host.Mounts = nil
	if _, err := p.checkRoot(ctx); err == nil {
		t.Fatal("disappeared live peer")
	}
	p.workspacePeer = nil
	if err := p.observePin(ctx); err != nil {
		t.Fatal("quota pin lost on Workspace unpin", err)
	}
	f.host.Mounts = []quotaPinMount{row, parentRow}
	if _, err := p.checkRoot(ctx); err == nil {
		t.Fatal("reappeared released Workspace pin")
	}
}
