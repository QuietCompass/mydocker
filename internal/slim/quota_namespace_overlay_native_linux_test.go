//go:build linux && amd64 && mydocker_rootful

package slim

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/content"
	"mydocker/internal/snapshot"
	"mydocker/internal/storagequota"
	"mydocker/internal/unpack"
)

// TestRootfulQuotaNamespaceOverlayAcceptance is disabled by default and requires
// the existing exact VM/boot pin gate plus an explicit additional overlay opt-in.
// It mounts one fresh source, retains its pin and quota allocation, and never
// executes commands, releases references, unmounts or claims M5 completion.
func TestRootfulQuotaNamespaceOverlayAcceptance(t *testing.T) {
	if os.Getenv("MYDOCKER_QUOTA_NAMESPACE_OVERLAY_NATIVE") != "disposable-kvm-quota-namespace-overlay-v1" {
		t.Skip("requires separately prepared fresh quota overlay VM")
	}
	runRootfulQuotaNamespacePinAcceptance(t, true)
}

// runNativeQuotaNamespaceOverlay creates a genuine verified empty OCI chain and
// a new project quota allocation before invoking the production source/pin/mount
// path. The harness must supply a separate fresh admitted quota filesystem; the
// existing plain ext4 pin fixture is never reformatted or upgraded here.
func runNativeQuotaNamespaceOverlay(t *testing.T, ctx context.Context, pin *quotaNamespacePin) {
	t.Helper()
	const data = "/m5-quota-namespace-data"
	const chainRoot = "/m5-quota-namespace-chain"
	const blobsRoot = "/m5-quota-namespace-blobs"
	const target = "/m5-quota-namespace-overlay-target"
	for _, path := range []string{chainRoot, blobsRoot, target} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	manager, err := storagequota.InitializeManager(ctx, data, storagequota.ManagerConfig{ManagerID: fmt.Sprintf("%x", sha256.Sum256([]byte("namespace-overlay-"+pin.host.Boot))), FirstProjectID: 8192, LastProjectID: 8207})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Error(err)
		}
	})
	reservation, err := manager.Reserve(ctx, pin.intent.Quota)
	if err != nil {
		t.Fatal(err)
	}
	nativeQuotaPinRecord(t, "namespace-overlay-reservation", reservation)
	if err := os.Mkdir(data+"/snapshotter", 0700); err != nil {
		t.Fatal(err)
	}
	blobs, err := content.NewFileStore(blobsRoot)
	if err != nil {
		t.Fatal(err)
	}
	var payload bytes.Buffer
	writer := tar.NewWriter(&payload)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	raw := payload.Bytes()
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	descriptor := content.Descriptor{Digest: content.Digest(digest), Size: int64(len(raw)), MediaType: unpack.MediaTypeOCILayerTar}
	if _, err := blobs.Put(ctx, descriptor, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	chains, err := unpack.NewFileUnpacker(chainRoot, blobs)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := chains.Unpack(ctx, "", descriptor, digest)
	if err != nil {
		t.Fatal(err)
	}
	store, err := snapshot.NewFileSnapshotterWithQuota(data+"/snapshotter", chains, manager)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	request := snapshot.QuotaRequest{Key: reservation.Intent.OwnerToken, ParentChainID: chain.ID, AttemptID: pin.intent.AttemptID, Reservation: reservation}
	before, err := readQuotaPinHost()
	if err != nil {
		t.Fatal(err)
	}
	rawBefore, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	nativeQuotaPinRecord(t, "namespace-overlay-host-mountinfo-before", string(rawBefore))
	complete, err := createQuotaNamespaceOverlay(ctx, store, request, pin, target)
	if err != nil {
		raw, copyErr := readNativeQuotaOverlayFailureControls(data+"/snapshotter", request.Key)
		inventory, inventoryErr := store.QuotaInventory(ctx)
		failure := struct {
			Stage          string
			Error          string
			Controls       map[string][]byte
			CopyError      string
			Inventory      snapshot.QuotaInventory
			InventoryError string
		}{Stage: "createQuotaNamespaceOverlay", Error: err.Error(), Controls: raw, Inventory: inventory}
		if copyErr != nil {
			failure.CopyError = copyErr.Error()
		}
		if inventoryErr != nil {
			failure.InventoryError = inventoryErr.Error()
		}
		nativeQuotaPinRecord(t, "namespace-overlay-failure", failure)
		t.Fatal("create namespace overlay", err)
	}
	after, err := readQuotaPinHost()
	if err != nil {
		t.Fatal(err)
	}
	rawAfter, err := readQuotaPinBounded("/proc/thread-self/mountinfo", 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	nativeQuotaPinRecord(t, "namespace-overlay-host-mountinfo-after", string(rawAfter))
	if !bytes.Equal(rawBefore, rawAfter) || !reflect.DeepEqual(before, after) {
		t.Fatal("namespace-only mount changed host mount inventory")
	}
	inventory, err := store.QuotaInventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.Entries) != 1 || inventory.Entries[0].IntentSchemaVersion != 5 || inventory.Entries[0].NamespaceComplete == nil || inventory.Entries[0].PublishedPresent {
		t.Fatal("fresh namespace source inventory differs")
	}
	nativeQuotaPinRecord(t, "namespace-overlay-complete", struct {
		Complete               snapshot.QuotaNamespaceCompletion
		Inventory              snapshot.QuotaInventory
		HostMountsUnchanged    bool
		PinRetained            bool
		ReferenceReleaseProven bool
		M5Complete             bool
	}{Complete: complete, Inventory: inventory, HostMountsUnchanged: true, PinRetained: true})
	if _, err := createQuotaNamespaceOverlay(ctx, store, request, pin, target); err == nil {
		t.Fatal("namespace source effect repeated")
	}
}

// readNativeQuotaOverlayFailureControls captures any already-existing controls
// as exact bytes before a failed component's strict retention gate. It uses only
// no-follow private descriptors, never repairs files or infers effect absence.
func readNativeQuotaOverlayFailureControls(root, key string) (raw map[string][]byte, resultErr error) {
	raw = make(map[string][]byte)
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return raw, err
	}
	defer func() {
		if fd >= 0 {
			owned := fd
			fd = -1
			resultErr = errors.Join(resultErr, unix.Close(owned))
		}
	}()
	var rootStat unix.Stat_t
	if err := unix.Fstat(fd, &rootStat); err != nil || rootStat.Mode != unix.S_IFDIR|0700 || rootStat.Uid != uint32(os.Geteuid()) || rootStat.Gid != uint32(os.Getegid()) {
		return raw, errors.Join(errors.New("unsafe failure control root"), err)
	}
	for _, name := range []string{".intents", fmt.Sprintf("%x", sha256.Sum256([]byte(key)))} {
		next, openErr := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		owned := fd
		fd = -1
		closeErr := unix.Close(owned)
		if openErr != nil || closeErr != nil {
			if openErr == nil {
				closeErr = errors.Join(closeErr, unix.Close(next))
			}
			return raw, errors.Join(openErr, closeErr)
		}
		fd = next
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode != unix.S_IFDIR|0700 || st.Dev != rootStat.Dev || st.Uid != rootStat.Uid || st.Gid != rootStat.Gid {
			return raw, errors.Join(errors.New("unsafe failure control directory"), err)
		}
	}
	directory := os.NewFile(uintptr(fd), "quota-failure-controls")
	fd = -1
	defer func() { resultErr = errors.Join(resultErr, directory.Close()) }()
	names, readErr := directory.Readdirnames(9)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return raw, readErr
	}
	if len(names) > 8 {
		return raw, errors.New("failure control inventory exceeds expected vocabulary")
	}
	tail, endErr := directory.Readdirnames(1)
	if len(tail) != 0 || !errors.Is(endErr, io.EOF) {
		return raw, errors.New("failure control inventory did not reach EOF")
	}
	allowed := map[string]bool{"intent.json": true, "parent.json": true, "upper.json": true, "work.json": true, "quota-prepared.json": true, "namespace-origin.json": true, "namespace-prepared.json": true, "namespace-complete.json": true}
	sort.Strings(names)
	for _, name := range names {
		if !allowed[name] {
			resultErr = errors.Join(resultErr, fmt.Errorf("unknown failure control %q", name))
			continue
		}
		value, err := readNativeQuotaOverlayFailureControl(int(directory.Fd()), name, rootStat)
		if err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("capture failure control %s: %w", name, err))
			continue
		}
		raw[name] = value
	}
	return raw, resultErr
}

// readNativeQuotaOverlayFailureControl rejects FIFO/symlink/replaced metadata
// before reading and propagates final descriptor Close uncertainty to the copy.
func readNativeQuotaOverlayFailureControl(parent int, name string, root unix.Stat_t) (raw []byte, resultErr error) {
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			raw = nil
		}
	}()
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil || before.Mode != unix.S_IFREG|0600 || before.Uid != root.Uid || before.Gid != root.Gid || before.Dev != root.Dev || before.Nlink != 1 || before.Size <= 0 || before.Size > 65536 {
		return nil, errors.Join(errors.New("unsafe failure control metadata"), err)
	}
	raw, err = io.ReadAll(io.LimitReader(file, 65537))
	if err != nil || int64(len(raw)) != before.Size {
		return nil, errors.Join(errors.New("failure control read incomplete"), err)
	}
	var after, named unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		return nil, err
	}
	if err := unix.Fstatat(parent, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	before.Atim, after.Atim, named.Atim = unix.Timespec{}, unix.Timespec{}, unix.Timespec{}
	if before != after || before != named {
		return nil, errors.New("failure control identity changed")
	}
	return raw, nil
}

// TestQuotaOverlayFailureControlArchive is an ordinary temporary-file test under
// the native compilation tag; it performs no mount, namespace or quota syscall.
func TestQuotaOverlayFailureControlArchive(t *testing.T) {
	for _, scenario := range []string{"partial", "symlink", "fifo", "wrong-mode"} {
		t.Run(scenario, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "private-root")
			if err := os.Mkdir(root, 0700); err != nil {
				t.Fatal(err)
			}
			key := "failure-fixture"
			dir := filepath.Join(root, ".intents", fmt.Sprintf("%x", sha256.Sum256([]byte(key))))
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "namespace-origin.json"), []byte("original-bytes\n"), 0600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "namespace-prepared.json")
			switch scenario {
			case "symlink":
				if err := os.Symlink("namespace-origin.json", path); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-mode":
				if err := os.WriteFile(path, []byte("bad-mode"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := readNativeQuotaOverlayFailureControls(root, key)
			if string(raw["namespace-origin.json"]) != "original-bytes\n" {
				t.Fatal("partial original not archived", err)
			}
			if scenario == "partial" && err != nil || scenario != "partial" && err == nil {
				t.Fatal("unexpected archive classification", err)
			}
			if _, exists := raw["namespace-prepared.json"]; exists {
				t.Fatal("invented or unsafe prepared bytes copied")
			}
		})
	}
}
