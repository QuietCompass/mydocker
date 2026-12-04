package snapshot

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/storagequota"
)

// actorRootfsFixture creates a real v5 directory/control chain in ordinary
// temporary files with the actual root owner. AutoDL UID 1002 cannot claim
// that producer contract: its root-only calls are explicitly skipped. Kernel
// project and mount facts remain injected; no mount or quota syscall runs.
func actorRootfsFixture(t *testing.T) (*quotaCreatorFixture, quotaActorRootfsOps, QuotaNamespaceExposure, QuotaNamespaceCompletion, QuotaNamespaceActorRootfs, string) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("complete actor metadata creator requires actual root UID/GID; reserved for dedicated disposable VM")
	}
	f, ops, owner, observed, bare := namespaceSourceFixture(t)
	calls := 0
	complete, err := f.snapshotter.withNewQuotaNamespaceSource(context.Background(), f.request, func(source *QuotaNamespaceSource) error {
		return source.consume(context.Background(), namespaceSourceSession(source, observed), owner, QuotaNamespaceActorRootfsTarget, bare, func(files [3]*os.File) (QuotaNamespaceMount, error) {
			value, err := namespaceSourceTestEffect(t, source, &calls, nil)(files)
			value.Target = QuotaNamespaceActorRootfsTarget
			value.MountInfo = strings.Replace(value.MountInfo, "/target", value.Target, 1)
			return value, err
		})
	}, ops)
	if err != nil {
		t.Fatal(err)
	}
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil {
		t.Fatal(err)
	}
	prepared := *cloneNamespaceExposure(control.Quota.NamespacePrepared)
	intent, err := NewQuotaNamespaceActorRootfsIntent(prepared, complete)
	if err != nil {
		t.Fatal(err)
	}
	value := QuotaNamespaceActorRootfs{SchemaVersion: 1, Intent: intent, Root: complete.Mount.Identity, MountInfo: complete.Mount.MountInfo}
	value.Root.Mode = unix.S_IFDIR | 0755
	for i := range value.Anchors {
		value.Anchors[i] = value.Root
		value.Anchors[i].Inode += uint64(i + 1)
		if i >= 2 {
			value.Anchors[i].Mode = unix.S_IFDIR | 0700
		}
	}
	binary.LittleEndian.PutUint32(value.RootAttributes[:4], 0x200)
	binary.LittleEndian.PutUint32(value.RootAttributes[12:16], f.request.Reservation.ProjectID)
	readOps := quotaActorRootfsOps{identity: ops.identity, attributes: func(*os.File) ([28]byte, error) { return value.RootAttributes, nil }, close: func(file *os.File) error { return file.Close() }}
	stage, _ := f.snapshotter.stablePaths(control)
	return f, readOps, prepared, complete, value, stage
}

// TestQuotaActorRootfsStoresActualHostUpper binds separate host/namespace
// identities, preserves the 0700 completion, and proves reopen stays read-only.
func TestQuotaActorRootfsStoresActualHostUpper(t *testing.T) {
	f, ops, prepared, complete, value, stage := actorRootfsFixture(t)
	actual, err := f.snapshotter.withQuotaNamespaceActorRootfs(context.Background(), f.request, func(intent QuotaNamespaceActorRootfsIntent, p QuotaNamespaceExposure, c QuotaNamespaceCompletion) (QuotaNamespaceActorRootfs, error) {
		control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
		if err != nil || control.Quota.NamespaceActorRootfsIntent == nil || control.Quota.NamespaceActorRootfsReady != nil || intent != value.Intent || p.Checksum != prepared.Checksum || c != complete {
			t.Fatal("effect lacks actual durable predecessor", err)
		}
		return value, os.Chmod(filepath.Join(stage, "upper"), 0755)
	}, ops, f.snapshotter.readStableControl)
	if err != nil || actual.ValidateFor(prepared, complete, f.request.Reservation) != nil {
		t.Fatal("actor metadata failed", err)
	}
	wantUpper := prepared.Sources[1]
	wantUpper.Mode = unix.S_IFDIR | 0755
	if actual.Upper != wantUpper || actual.Upper.MountID == actual.Root.MountID || actual.Limits.Reservation != f.request.Reservation {
		t.Fatal("host upper replaced by namespace projection")
	}
	control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
	if err != nil || *control.Quota.NamespaceComplete != complete || *control.Quota.NamespaceActorRootfsReady != actual {
		t.Fatal("original completion changed", err)
	}
	inventory, err := f.snapshotter.QuotaInventory(context.Background())
	if err != nil || len(inventory.Entries) != 1 || inventory.Entries[0].NamespaceActorRootfsReady == nil {
		t.Fatal("actor prefix lost in inventory", err)
	}
	clone := inventory.Clone()
	clone.Entries[0].NamespaceActorRootfsReady.Anchors[0].Inode++
	if clone.Entries[0].NamespaceActorRootfsReady.Anchors[0] == inventory.Entries[0].NamespaceActorRootfsReady.Anchors[0] {
		t.Fatal("inventory aliases actor metadata")
	}
	delete(f.snapshotter.namespaceBorn, f.request.Key)
	calls := 0
	_, err = f.snapshotter.withQuotaNamespaceActorRootfs(context.Background(), f.request, func(QuotaNamespaceActorRootfsIntent, QuotaNamespaceExposure, QuotaNamespaceCompletion) (QuotaNamespaceActorRootfs, error) {
		calls++
		return value, nil
	}, ops, f.snapshotter.readStableControl)
	if err == nil || calls != 0 {
		t.Fatal("reopen reconstructed metadata rights")
	}
	if quotaRuntimeRootfsCleanupMatches(control, QuotaNamespaceRelease{SchemaVersion: 1}) || quotaRuntimeRootfsCleanupMatches(control, QuotaNamespaceRelease{SchemaVersion: 2}) {
		t.Fatal("old cleanup profile adopted actor metadata")
	}
}

// TestQuotaActorRootfsUnknownCannotRetry checks actual durable intent/effect and
// three owned graph Close boundaries; restoring the injected fault cannot start
// another metadata action or publish readiness after an uncertain first return.
func TestQuotaActorRootfsUnknownCannotRetry(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("complete actor metadata creator requires actual root UID/GID; reserved for dedicated disposable VM")
	}
	for _, fault := range []string{"read-original", "action", "no-effect", "host-id", "project", "forged-host", "close-work", "close-upper", "close-parent", "cancel-after-effect"} {
		t.Run(fault, func(t *testing.T) {
			f, ops, _, _, value, stage := actorRootfsFixture(t)
			failure := errors.New("actor metadata unknown")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			read := f.snapshotter.readStableControl
			if fault == "read-original" {
				read = func(context.Context, string) (*stableControl, error) { return nil, failure }
			}
			identity := ops.identity
			mutated := false
			ops.identity = func(file *os.File) (QuotaNamespaceFileIdentity, error) {
				id, err := identity(file)
				if mutated && fault == "host-id" && filepath.Base(file.Name()) == "upper" {
					id.UniqueMountID++
				}
				return id, err
			}
			if fault == "project" {
				ops.attributes = func(*os.File) (raw [28]byte, err error) { return raw, nil }
			}
			closeCalls := 0
			closed := map[*os.File]bool{}
			ops.close = func(file *os.File) error {
				if closed[file] {
					t.Fatal("retried consumed graph FD")
				}
				closed[file] = true
				closeCalls++
				err := file.Close()
				want := map[string]int{"close-work": 1, "close-upper": 2, "close-parent": 3}[fault]
				if want == closeCalls {
					return errors.Join(err, failure)
				}
				return err
			}
			calls := 0
			action := func(QuotaNamespaceActorRootfsIntent, QuotaNamespaceExposure, QuotaNamespaceCompletion) (QuotaNamespaceActorRootfs, error) {
				calls++
				if fault == "action" {
					return value, failure
				}
				if fault != "no-effect" {
					if err := os.Chmod(filepath.Join(stage, "upper"), 0755); err != nil {
						return value, err
					}
				}
				mutated = true
				if fault == "cancel-after-effect" {
					cancel()
				}
				if fault == "forged-host" {
					value.Upper = value.Intent.OriginalUpper
				}
				return value, nil
			}
			got, err := f.snapshotter.withQuotaNamespaceActorRootfs(ctx, f.request, action, ops, read)
			if err == nil || got != (QuotaNamespaceActorRootfs{}) {
				t.Fatal("unknown metadata accepted")
			}
			first := calls
			_, err = f.snapshotter.withQuotaNamespaceActorRootfs(context.Background(), f.request, action, ops, f.snapshotter.readStableControl)
			if err == nil || calls != first {
				t.Fatal("second call repeated uncertain effect")
			}
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil || control.Quota.NamespaceActorRootfsReady != nil {
				t.Fatal("unknown metadata was published", err)
			}
			if fault != "read-original" && control.Quota.NamespaceActorRootfsIntent == nil {
				t.Fatal("durable intent lost")
			}
		})
	}
}

// TestQuotaActorRootfsRejectsRechecksummedForeignFacts ensures independent
// complete identities, protected ancestors, original project and exact policy
// remain mandatory even when an attacker recomputes a valid JSON checksum.
func TestQuotaActorRootfsRejectsRechecksummedForeignFacts(t *testing.T) {
	for _, fault := range []string{"root-mount", "upper-mount", "upper-inode", "upper-mode", "root-owner", "anchor-writable", "control-mode", "same-anchor", "foreign-anchor-mount", "limits", "project", "fixed-profile"} {
		t.Run(fault, func(t *testing.T) {
			prepared, complete, value := actorRootfsValidationFixture(t)
			value.Upper = value.Intent.OriginalUpper
			value.Upper.Mode = unix.S_IFDIR | 0755
			value.UpperAttributes = value.RootAttributes
			value.Limits.Reservation = prepared.Authority.Reservation
			switch fault {
			case "root-mount":
				value.Root.MountID++
			case "upper-mount":
				value.Upper.UniqueMountID++
			case "upper-inode":
				value.Upper.Inode++
			case "upper-mode":
				value.Upper.Mode = unix.S_IFDIR | 0700
			case "root-owner":
				value.Root.UID++
			case "anchor-writable":
				value.Anchors[0].Mode |= 0020
			case "control-mode":
				value.Anchors[2].Mode = unix.S_IFDIR | 0755
			case "same-anchor":
				value.Anchors[2] = value.Anchors[3]
			case "foreign-anchor-mount":
				value.Anchors[3].MountID++
			case "limits":
				value.Limits.Reservation.ProjectID++
			case "project":
				value.UpperAttributes[12]++
			case "fixed-profile":
				value.Intent.Profile = "fixed-command-rootfs-v1"
			}
			if _, err := SealQuotaNamespaceActorRootfs(value, prepared, complete, prepared.Authority.Reservation); err == nil {
				t.Fatal("foreign metadata sealed")
			}
		})
	}
}

// actorRootfsValidationFixture supplies explicit root kernel facts only for
// pure value/record validation. It never pretends the current UID owns root FDs.
func actorRootfsValidationFixture(t *testing.T) (QuotaNamespaceExposure, QuotaNamespaceCompletion, QuotaNamespaceActorRootfs) {
	t.Helper()
	prepared := QuotaNamespaceExposure{SchemaVersion: 2, Checksum: strings.Repeat("a", 64), Borrowed: &QuotaNamespaceBorrowedSources{}, Target: QuotaNamespaceActorRootfsTarget, Authority: storagequota.DirectoryAuthority{Reservation: storagequota.Reservation{ProjectID: 8192}}}
	prepared.Sources[1] = QuotaNamespaceFileIdentity{Device: 8, Inode: 90, MountID: 13, UniqueMountID: 113, Mode: unix.S_IFDIR | 0700, Magic: unix.EXT4_SUPER_MAGIC}
	complete := QuotaNamespaceCompletion{SchemaVersion: 1, PreparedSHA256: prepared.Checksum, Checksum: strings.Repeat("b", 64), Mount: QuotaNamespaceMount{Target: prepared.Target, MountInfo: "45 1 0:70 / " + prepared.Target + " rw,nosuid,nodev - overlay overlay rw", Identity: QuotaNamespaceFileIdentity{Device: 70, Inode: 80, MountID: 45, UniqueMountID: 145, Mode: unix.S_IFDIR | 0700, Magic: unix.OVERLAYFS_SUPER_MAGIC}}}
	intent, err := NewQuotaNamespaceActorRootfsIntent(prepared, complete)
	if err != nil {
		t.Fatal(err)
	}
	value := QuotaNamespaceActorRootfs{SchemaVersion: 1, Intent: intent, Root: complete.Mount.Identity, Upper: prepared.Sources[1], MountInfo: complete.Mount.MountInfo, Limits: storagequota.LimitObservation{Reservation: prepared.Authority.Reservation}}
	value.Root.Mode = unix.S_IFDIR | 0755
	value.Upper.Mode = unix.S_IFDIR | 0755
	for i := range value.Anchors {
		value.Anchors[i] = value.Root
		value.Anchors[i].Inode += uint64(i + 1)
		if i >= 2 {
			value.Anchors[i].Mode = unix.S_IFDIR | 0700
		}
	}
	binary.LittleEndian.PutUint32(value.RootAttributes[:4], 0x200)
	binary.LittleEndian.PutUint32(value.RootAttributes[12:16], 8192)
	value.UpperAttributes = value.RootAttributes
	value, err = SealQuotaNamespaceActorRootfs(value, prepared, complete, prepared.Authority.Reservation)
	if err != nil {
		t.Fatal(err)
	}
	return prepared, complete, value
}

// TestQuotaActorRootfsReadsPartialControls uses real immutable JSON files with
// pure root facts to ensure absence, partial intent, corrupt ready and mixed
// profiles never become a fresh or silently migrated recovery capability.
func TestQuotaActorRootfsReadsPartialControls(t *testing.T) {
	for _, scenario := range []string{"absent", "intent", "ready", "lost-intent", "mixed-profile", "changed-ready", "old-release", "missing-newline"} {
		t.Run(scenario, func(t *testing.T) {
			prepared, complete, ready := actorRootfsValidationFixture(t)
			root := t.TempDir()
			control := &stableControl{Directory: root, Quota: &quotaControl{NamespacePrepared: &prepared, NamespaceComplete: &complete}}
			control.Intent.Quota = &prepared.Authority.Reservation
			write := func(name string, value any) {
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				if scenario != "missing-newline" {
					raw = append(raw, '\n')
				}
				if err := os.WriteFile(filepath.Join(root, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if scenario != "absent" && scenario != "lost-intent" {
				write("namespace-actor-rootfs-intent.json", ready.Intent)
			}
			if scenario == "ready" || scenario == "lost-intent" || scenario == "changed-ready" || scenario == "old-release" {
				if scenario == "changed-ready" {
					ready.Upper.UniqueMountID++
					ready.Checksum = ""
					ready.Checksum, _ = checksumJSON(ready)
				}
				write("namespace-actor-rootfs-ready.json", ready)
			}
			if scenario == "mixed-profile" {
				control.Quota.NamespaceRootfsIntent = &QuotaNamespaceRootfsIntent{}
			}
			err := readNamespaceActorRootfs(control)
			bad := scenario == "lost-intent" || scenario == "mixed-profile" || scenario == "changed-ready" || scenario == "missing-newline"
			if (err != nil) != bad {
				t.Fatal("partial metadata read contract", scenario, err)
			}
			if scenario == "intent" && (control.Quota.NamespaceActorRootfsIntent == nil || control.Quota.NamespaceActorRootfsReady != nil) {
				t.Fatal("partial intent lost")
			}
			if scenario == "old-release" && (quotaRuntimeRootfsCleanupMatches(control, QuotaNamespaceRelease{SchemaVersion: 1}) || quotaRuntimeRootfsCleanupMatches(control, QuotaNamespaceRelease{SchemaVersion: 2})) {
				t.Fatal("old release upgraded actor history")
			}
		})
	}
}

// TestQuotaActorRootfsDurabilityUnknown fences actual root-only producer
// durability loss before effects and after the ready file was written. Reading
// that partial file later cannot recover same-instance mutation permission.
func TestQuotaActorRootfsDurabilityUnknown(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("complete actor metadata creator requires actual root UID/GID; reserved for dedicated disposable VM")
	}
	for _, fault := range []string{"intent-sync", "ready-sync"} {
		t.Run(fault, func(t *testing.T) {
			f, ops, _, _, value, stage := actorRootfsFixture(t)
			control, err := f.snapshotter.readStableControl(context.Background(), f.request.Key)
			if err != nil {
				t.Fatal(err)
			}
			original := f.snapshotter.syncDirectoryFn
			hit := false
			calls := 0
			f.snapshotter.syncDirectoryFn = func(path string) error {
				err := original(path)
				name := "namespace-actor-rootfs-intent.json"
				if fault == "ready-sync" {
					name = "namespace-actor-rootfs-ready.json"
				}
				if !hit && path == control.Directory {
					if _, statErr := os.Stat(filepath.Join(path, name)); statErr == nil {
						hit = true
						return errors.Join(err, errors.New("actual directory sync response lost"))
					}
				}
				return err
			}
			action := func(QuotaNamespaceActorRootfsIntent, QuotaNamespaceExposure, QuotaNamespaceCompletion) (QuotaNamespaceActorRootfs, error) {
				calls++
				return value, os.Chmod(filepath.Join(stage, "upper"), 0755)
			}
			got, err := f.snapshotter.withQuotaNamespaceActorRootfs(context.Background(), f.request, action, ops, f.snapshotter.readStableControl)
			if err == nil || got != (QuotaNamespaceActorRootfs{}) || !hit || fault == "intent-sync" && calls != 0 || fault == "ready-sync" && calls != 1 {
				t.Fatal("durability boundary misreported", err, calls, hit)
			}
			f.snapshotter.syncDirectoryFn = original
			before := calls
			if _, err := f.snapshotter.withQuotaNamespaceActorRootfs(context.Background(), f.request, action, ops, f.snapshotter.readStableControl); err == nil || calls != before {
				t.Fatal("lost durable response repeated effect")
			}
		})
	}
}

// TestQuotaActorRootfsReleaseRequiresExactActorMetadata checks the v3
// discriminator, complete actor metadata, historical versions and detached
// inventory readback without creating a mount or running a privileged test.
func TestQuotaActorRootfsReleaseRequiresExactActorMetadata(t *testing.T) {
	prepared, complete, ready := actorRootfsValidationFixture(t)
	control := &stableControl{Quota: &quotaControl{NamespacePrepared: &prepared, NamespaceComplete: &complete, NamespaceActorRootfsIntent: &ready.Intent, NamespaceActorRootfsReady: &ready}}
	release := QuotaNamespaceRelease{SchemaVersion: 3, ActorRootfs: &ready}
	if !quotaRuntimeRootfsCleanupMatches(control, release) {
		t.Fatal("exact actor ready unavailable")
	}
	copy := cloneNamespaceRelease(release)
	copy.ActorRootfs.Root.Inode++
	if quotaRuntimeRootfsCleanupMatches(control, copy) || release.ActorRootfs.Root.Inode != ready.Root.Inode {
		t.Fatal("accepted altered actor metadata or aliased inventory")
	}
	for _, wrong := range []QuotaNamespaceRelease{{SchemaVersion: 1, ActorRootfs: &ready}, {SchemaVersion: 2, ActorRootfs: &ready}, {SchemaVersion: 3}, {SchemaVersion: 3, ActorRootfs: &ready, RuntimeRootfs: &QuotaNamespaceRuntimeRootfs{}}} {
		if quotaRuntimeRootfsCleanupMatches(control, wrong) {
			t.Fatalf("profile substitution accepted: %d", wrong.SchemaVersion)
		}
	}
	control.Quota.NamespaceActorRootfsIntent = nil
	if quotaRuntimeRootfsCleanupMatches(control, release) {
		t.Fatal("actor metadata without original intent admitted")
	}
}
