//go:build linux

package mount

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// rootAccessFakeHost extends the old fake only for new root-readback scenarios; no method performs a mount syscall.
type rootAccessFakeHost struct {
	*fakeHost
	rootHook func(context.Context, string, MountedRootIdentity) (MountedRootIdentity, error)
}

// ReadMountedRootIdentity returns deterministic same-mount inode/mode/UID evidence or the requested readback fault.
func (host *rootAccessFakeHost) ReadMountedRootIdentity(ctx context.Context, target string) (MountedRootIdentity, error) {
	identity, err := host.ReadMountIdentity(ctx, target)
	if err != nil {
		return MountedRootIdentity{}, err
	}
	root := MountedRootIdentity{MountIdentity: identity, Inode: 1000 + identity.MountID, Mode: unix.S_IFDIR | 0o755, UID: uint32(os.Geteuid())}
	if host.rootHook != nil {
		return host.rootHook(ctx, target, root)
	}
	return root, nil
}

// rootSourceIdentityFixture reads source device/inode from an ordinary test directory without issuing privileged operations.
func rootSourceIdentityFixture(t *testing.T, path string) RootDirectoryIdentity {
	t.Helper()
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		t.Fatal(err)
	}
	return RootDirectoryIdentity{Device: uint64(stat.Dev), Inode: stat.Ino}
}

// rootAccessSpecFixture creates the fixed 0755 upper and 0700 sibling/parent layout with explicit source authority.
func rootAccessSpecFixture(t *testing.T) OverlaySpec {
	t.Helper()
	spec := testOverlaySpec(t)
	if err := os.Chmod(filepath.Dir(spec.UpperDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(spec.UpperDir, 0o755); err != nil {
		t.Fatal(err)
	}
	spec.RootAccess = &RootAccessProof{Profile: RootAccessProfile, Parent: rootSourceIdentityFixture(t, filepath.Dir(spec.UpperDir)), Upper: rootSourceIdentityFixture(t, spec.UpperDir), Work: rootSourceIdentityFixture(t, spec.WorkDir)}
	return spec
}

// TestRootAccessMountReopenReplayAndCleanup proves v2 evidence survives restart unchanged and repeated reads neither remount nor rewrite intent.
func TestRootAccessMountReopenReplayAndCleanup(t *testing.T) {
	host := &rootAccessFakeHost{fakeHost: newFakeHost()}
	manager, root := testManager(t, host)
	spec, owner := rootAccessSpecFixture(t), testOwner(t, "access")
	record, err := manager.MountRootfs(context.Background(), owner, "target", spec)
	if err != nil || record.SchemaVersion != 2 || record.RootIdentity == nil || record.RootIdentity.Validate() != nil {
		t.Fatalf("new record=%+v %v", record, err)
	}
	path := filepath.Join(root, "intents", "target.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewManagerWithHostOps(root, host)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	replay, err := reopened.MountRootfs(context.Background(), owner, "target", spec)
	if err != nil || !replay.Reused || replay.EvidenceSHA256 != record.EvidenceSHA256 || !reflect.DeepEqual(replay.RootIdentity, record.RootIdentity) {
		t.Fatalf("replay=%+v %v", replay, err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatalf("replay rewrote intent: %v", err)
	}
	if len(host.mountCalls) != 1 {
		t.Fatalf("replay mounted %d times", len(host.mountCalls))
	}
	copy := record.Clone()
	copy.Spec.RootAccess.Parent.Inode++
	copy.RootIdentity.Inode++
	if *copy.Spec.RootAccess == *record.Spec.RootAccess || *copy.RootIdentity == *record.RootIdentity {
		t.Fatal("record clone aliases source or kernel identity")
	}
	if _, err := reopened.UnmountAll(context.Background(), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.UnmountAll(context.Background(), owner); err != nil {
		t.Fatal(err)
	}
	if len(host.unmountCalls) != 1 || host.unmountCalls[0].flags != 0 {
		t.Fatalf("cleanup calls=%+v", host.unmountCalls)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("intent remains: %v", err)
	}
}

// TestRootAccessMountRejectsSourceDriftBeforeMutation checks the private parent, both leaf identities and fixed policy before an intent or mount can be created.
func TestRootAccessMountRejectsSourceDriftBeforeMutation(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, *OverlaySpec){
		"parent mode": func(t *testing.T, spec *OverlaySpec) {
			if err := os.Chmod(filepath.Dir(spec.UpperDir), 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"upper mode": func(t *testing.T, spec *OverlaySpec) {
			if err := os.Chmod(spec.UpperDir, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"work mode": func(t *testing.T, spec *OverlaySpec) {
			if err := os.Chmod(spec.WorkDir, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"profile":         func(_ *testing.T, spec *OverlaySpec) { spec.RootAccess.Profile = "other" },
		"parent identity": func(_ *testing.T, spec *OverlaySpec) { spec.RootAccess.Parent.Inode++ },
		"work identity":   func(_ *testing.T, spec *OverlaySpec) { spec.RootAccess.Work.Inode++ },
		"upper replacement": func(t *testing.T, spec *OverlaySpec) {
			if err := os.Rename(spec.UpperDir, filepath.Join(t.TempDir(), "saved")); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(spec.UpperDir, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"upper symlink": func(t *testing.T, spec *OverlaySpec) {
			old := filepath.Join(t.TempDir(), "upper")
			if err := os.Rename(spec.UpperDir, old); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(old, spec.UpperDir); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			host := &rootAccessFakeHost{fakeHost: newFakeHost()}
			manager, root := testManager(t, host)
			spec := rootAccessSpecFixture(t)
			mutate(t, &spec)
			if _, err := manager.MountRootfs(context.Background(), testOwner(t, "bad-source"), "target", spec); err == nil {
				t.Fatal("accepted unproven source")
			}
			if len(host.mountCalls) != 0 {
				t.Fatal("source validation ran after mount")
			}
			entries, err := os.ReadDir(filepath.Join(root, "intents"))
			if err != nil || len(entries) != 0 {
				t.Fatalf("invalid input created intent: %v %v", entries, err)
			}
		})
	}
	oldHost := newFakeHost()
	manager, _ := testManager(t, oldHost)
	if _, err := manager.MountRootfs(context.Background(), testOwner(t, "old-host"), "target", rootAccessSpecFixture(t)); err == nil || len(oldHost.mountCalls) != 0 {
		t.Fatalf("missing new readback mutated host: %v", err)
	}
}

// TestRootAccessMountReadbackFailureCannotPublishSuccess retains an unknown live mount on missing, changed or wrong kernel root observations instead of granting cleanup authority.
func TestRootAccessMountReadbackFailureCannotPublishSuccess(t *testing.T) {
	for name, mutate := range map[string]func(MountedRootIdentity) (MountedRootIdentity, error){
		"read error": func(r MountedRootIdentity) (MountedRootIdentity, error) {
			return r, errors.New("injected root readback failure")
		},
		"mode":              func(r MountedRootIdentity) (MountedRootIdentity, error) { r.Mode = unix.S_IFDIR | 0o700; return r, nil },
		"uid":               func(r MountedRootIdentity) (MountedRootIdentity, error) { r.UID++; return r, nil },
		"inode":             func(r MountedRootIdentity) (MountedRootIdentity, error) { r.Inode = 0; return r, nil },
		"mount replacement": func(r MountedRootIdentity) (MountedRootIdentity, error) { r.MountIdentity.MountID++; return r, nil },
	} {
		t.Run(name, func(t *testing.T) {
			host := &rootAccessFakeHost{fakeHost: newFakeHost(), rootHook: func(_ context.Context, _ string, root MountedRootIdentity) (MountedRootIdentity, error) {
				return mutate(root)
			}}
			manager, root := testManager(t, host)
			spec, owner := rootAccessSpecFixture(t), testOwner(t, "bad-root")
			if record, err := manager.MountRootfs(context.Background(), owner, "target", spec); err == nil || record.EvidenceSHA256 != "" {
				t.Fatalf("accepted root=%+v %v", record, err)
			}
			intent, err := readIntent(manager.intentDir, "target")
			if err != nil || intent.Phase != intentPhasePrepared || intent.MountEvidenceSHA256 != "" {
				t.Fatalf("published success after failed readback: %+v %v", intent, err)
			}
			if _, err := manager.MountRootfs(context.Background(), owner, "target", spec); err == nil || len(host.mountCalls) != 1 {
				t.Fatalf("retry adopted failed mount: %v", err)
			}
			if _, err := manager.UnmountAll(context.Background(), owner); err == nil || len(host.unmountCalls) != 0 {
				t.Fatalf("unknown mount acquired deletion authority: %v", err)
			}
			if _, err := os.Stat(filepath.Join(root, "intents", "target.json")); err != nil {
				t.Fatal("unknown history was removed")
			}
		})
	}
}

// TestRootAccessMountDriftBlocksReopenAndCleanup binds both the fresh kernel inode and original source proof across inspection and normal unmount.
func TestRootAccessMountDriftBlocksReopenAndCleanup(t *testing.T) {
	for _, source := range []bool{false, true} {
		host := &rootAccessFakeHost{fakeHost: newFakeHost()}
		manager, _ := testManager(t, host)
		spec, owner := rootAccessSpecFixture(t), testOwner(t, "drift")
		if _, err := manager.MountRootfs(context.Background(), owner, "target", spec); err != nil {
			t.Fatal(err)
		}
		if source {
			if err := os.Rename(spec.WorkDir, filepath.Join(t.TempDir(), "saved")); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(spec.WorkDir, 0o700); err != nil {
				t.Fatal(err)
			}
		} else {
			host.rootHook = func(_ context.Context, _ string, r MountedRootIdentity) (MountedRootIdentity, error) {
				r.Inode++
				return r, nil
			}
		}
		inspection, err := manager.InspectTarget(context.Background(), owner, "target")
		if err != nil || inspection.Status != StatusUnknown || inspection.Record != nil {
			t.Fatalf("drift inspection=%+v %v", inspection, err)
		}
		if _, err := manager.UnmountAll(context.Background(), owner); err == nil || len(host.unmountCalls) != 0 {
			t.Fatalf("drift cleanup=%v", err)
		}
	}
}

// TestRootAccessCancellationRollsBackVerifiedMount checks cancellation during the new readback stage and preserves an empty host after identity-bound rollback.
func TestRootAccessCancellationRollsBackVerifiedMount(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host := &rootAccessFakeHost{fakeHost: newFakeHost()}
	host.rootHook = func(_ context.Context, _ string, r MountedRootIdentity) (MountedRootIdentity, error) {
		cancel()
		return r, nil
	}
	manager, root := testManager(t, host)
	_, err := manager.MountRootfs(ctx, testOwner(t, "cancel"), "target", rootAccessSpecFixture(t))
	if !errors.Is(err, context.Canceled) || len(host.mountCalls) != 1 || len(host.unmountCalls) != 1 || len(host.mounts) != 0 {
		t.Fatalf("cancel rollback=%v mounts=%d unmounts=%d", err, len(host.mountCalls), len(host.unmountCalls))
	}
	for _, name := range []string{"targets", "intents"} {
		entries, err := os.ReadDir(filepath.Join(root, name))
		if err != nil || len(entries) != 0 {
			t.Fatalf("cancel retained %s: %v %v", name, entries, err)
		}
	}
}

// TestRootAccessLegacyWireAndRawVersionGuards pins v1 source and evidence encoding while rejecting null or cross-version authority without rewriting it.
func TestRootAccessLegacyWireAndRawVersionGuards(t *testing.T) {
	spec := OverlaySpec{LowerDirs: []string{"/lower"}, UpperDir: "/upper", WorkDir: "/work"}
	payload, err := json.Marshal(spec)
	if err != nil || string(payload) != `{"lower_dirs":["/lower"],"upper_dir":"/upper","work_dir":"/work"}` {
		t.Fatalf("legacy spec=%s %v", payload, err)
	}
	legacyObservation := overlayObservation{MountIdentity: MountIdentity{MountID: 4, DeviceMinor: 7}, Target: "/target", FilesystemType: "overlay", Source: "overlay", MountOptions: map[string]string{"rw": "", "nodev": "", "nosuid": ""}, SuperOptions: map[string]string{"rw": "", "lowerdir": "/lower", "upperdir": "/upper", "workdir": "/work"}}
	digest, err := evidenceForObservation(legacyObservation)
	if err != nil || digest != "bc0f2fd21adc0c30858d5625fabdcc47c02109bb011082d81fe6b0f3fed49b3b" {
		t.Fatalf("legacy kernel evidence changed: %s %v", digest, err)
	}
	for _, raw := range []string{`{"lower_dirs":["/lower"],"upper_dir":"/upper","work_dir":"/work","root_access":null}`, `{"lower_dirs":["/lower"],"upper_dir":"/upper","work_dir":"/work","Root_access":null}`} {
		var decoded OverlaySpec
		if err := json.Unmarshal([]byte(raw), &decoded); err == nil {
			t.Fatalf("accepted ambiguous root authority: %s", raw)
		}
	}
	host := &rootAccessFakeHost{fakeHost: newFakeHost()}
	manager, _ := testManager(t, host)
	newSpec := rootAccessSpecFixture(t)
	record, err := manager.MountRootfs(context.Background(), testOwner(t, "raw"), "target", newSpec)
	if err != nil {
		t.Fatal(err)
	}
	payload, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		strings.Replace(string(payload), `"schema_version":2`, `"schema_version":1`, 1),
		strings.Replace(string(payload), `"uid":`+fmtRootUID(), `"unused":`+fmtRootUID(), 1),
		strings.Replace(string(payload), `"uid":`+fmtRootUID(), `"uid":null`, 1),
	} {
		var decoded Record
		if err := json.Unmarshal([]byte(raw), &decoded); err == nil {
			t.Fatalf("accepted incomplete/versioned root proof: %s", raw)
		}
	}
	var decoded Record
	if err := json.Unmarshal(payload, &decoded); err != nil || !reflect.DeepEqual(record, decoded) {
		t.Fatalf("valid record roundtrip=%+v %v", decoded, err)
	}
	intent, err := readIntent(manager.intentDir, "target")
	if err != nil {
		t.Fatal(err)
	}
	intent.SchemaVersion = 1
	if err := writeIntent(manager.intentDir, intent, true); err == nil {
		t.Fatal("resigned cross-version intent accepted")
	}
}

// TestRootAccessRecordRequiresEveryKernelField rejects missing/null UID and device-zero observations, including on ordinary json.Unmarshal callers.
func TestRootAccessRecordRequiresEveryKernelField(t *testing.T) {
	host := &rootAccessFakeHost{fakeHost: newFakeHost()}
	manager, _ := testManager(t, host)
	record, err := manager.MountRootfs(context.Background(), testOwner(t, "required-fields"), "target", rootAccessSpecFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, nested := range []bool{false, true} {
		fields := []string{"mount_identity", "inode", "mode", "uid"}
		if nested {
			fields = []string{"mount_id", "device_major", "device_minor"}
		}
		for _, name := range fields {
			for _, null := range []bool{false, true} {
				var document map[string]any
				if err := json.Unmarshal(payload, &document); err != nil {
					t.Fatal(err)
				}
				target := document["root_identity"].(map[string]any)
				if nested {
					target = target["mount_identity"].(map[string]any)
				}
				if null {
					target[name] = nil
				} else {
					delete(target, name)
				}
				raw, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				var decoded Record
				if err := json.Unmarshal(raw, &decoded); err == nil {
					t.Fatalf("accepted field %s null=%v: %s", name, null, raw)
				}
			}
		}
	}
}

// TestLegacyMountIntentRejectsExplicitNullAccess exercises the durable loader with old valid checksums that must not authorize new null vocabulary.
func TestLegacyMountIntentRejectsExplicitNullAccess(t *testing.T) {
	host := newFakeHost()
	manager, root := testManager(t, host)
	record, err := manager.MountRootfs(context.Background(), testOwner(t, "legacy-null"), "target", testOverlaySpec(t))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(payload, &document); err != nil {
		t.Fatal(err)
	}
	document["root_identity"] = nil
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Record
	if err := json.Unmarshal(raw, &decoded); err == nil {
		t.Fatal("legacy record accepted root_identity null")
	}
	path := filepath.Join(root, "intents", "target.json")
	payload, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	document = nil
	if err := json.Unmarshal(payload, &document); err != nil {
		t.Fatal(err)
	}
	document["spec"].(map[string]any)["root_access"] = nil
	raw, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readIntent(manager.intentDir, "target"); !errors.Is(err, ErrCorruptIntent) {
		t.Fatalf("legacy intent accepted root_access null: %v", err)
	}
}

// fmtRootUID renders the ordinary test process UID in the wire format for missing/null readback mutations.
func fmtRootUID() string { payload, _ := json.Marshal(uint32(os.Geteuid())); return string(payload) }

// TestLinuxRootIdentityReadIsUnprivilegedAndNoFollow exercises the actual descriptor/statx read on temporary directories without mounting anything.
func TestLinuxRootIdentityReadIsUnprivilegedAndNoFollow(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	identity, err := (LinuxHostOps{}).ReadMountedRootIdentity(context.Background(), root)
	if err != nil || identity.Inode == 0 || identity.Mode != unix.S_IFDIR|0o755 || identity.UID != uint32(os.Geteuid()) {
		t.Fatalf("statx readback=%+v %v", identity, err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if _, err := (LinuxHostOps{}).ReadMountedRootIdentity(context.Background(), link); err == nil {
		t.Fatal("followed symlink root")
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := (LinuxHostOps{}).ReadMountedRootIdentity(context.Background(), root); err == nil {
		t.Fatal("accepted private mounted root")
	}
}
