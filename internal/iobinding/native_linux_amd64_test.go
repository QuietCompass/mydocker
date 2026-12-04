//go:build linux && amd64 && mydocker_rootful

package iobinding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/strictjson"
)

// nativeBindingSource binds an operator-created directory to independently
// collected blkid/sysfs facts; the test never formats or mounts any device.
type nativeBindingSource struct {
	ID             string            `json:"id"`
	Path           string            `json:"path"`
	FilesystemUUID string            `json:"filesystem_uuid"`
	DataDevice     cgroupv2.IODevice `json:"data_device"`
	Disk           cgroupv2.IODevice `json:"disk"`
	DiskSequence   uint64            `json:"disk_sequence"`
}

// nativeBindingConfig is frozen external fixture evidence, not an API or a
// production authority. Source and build hashes must also be sealed externally.
type nativeBindingConfig struct {
	Version   uint32                `json:"schema_version"`
	VMUUID    string                `json:"vm_uuid"`
	BootID    string                `json:"boot_id"`
	Candidate string                `json:"declared_candidate_commit"`
	Sources   []nativeBindingSource `json:"sources"`
}

// preflightNativeBinding refuses ordinary hosts, missing opt-in and any fixture
// identity disagreement before invoking even the read-only kernel observer.
func preflightNativeBinding(t *testing.T) nativeBindingConfig {
	t.Helper()
	if os.Getenv("MYDOCKER_IO_BINDING_NATIVE") != "disposable-kvm-read-only-v1" {
		t.Skip("requires explicit dedicated KVM I/O binding preflight")
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("native fixture requires root inside the disposable guest")
	}
	const path = "/opt/m5-io-binding/native.json"
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0777 != 0600 || stat.Uid != 0 || stat.Nlink != 1 || stat.Size <= 0 || stat.Size > 16384 {
		t.Fatalf("invalid immutable fixture file: %+v %v", stat, err)
	}
	raw := make([]byte, stat.Size)
	if n, err := file.ReadAt(raw, 0); err != nil || n != len(raw) {
		t.Fatalf("read native fixture: %d %v", n, err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != os.Getenv("MYDOCKER_IO_BINDING_CONFIG_SHA256") {
		t.Fatal("native fixture hash differs from operator preflight")
	}
	var config nativeBindingConfig
	if err := strictjson.Decode(raw, &config); err != nil {
		t.Fatal(err)
	}
	commit, err := hex.DecodeString(config.Candidate)
	if err != nil || len(commit) != 20 || config.Candidate != strings.ToLower(config.Candidate) || config.Version != 1 || !canonicalUUID(config.VMUUID) || !canonicalUUID(config.BootID) || len(config.Sources) != 3 {
		t.Fatal("incomplete native fixture identity")
	}
	for path, expected := range map[string]string{
		"/sys/class/dmi/id/product_uuid":  config.VMUUID,
		"/proc/sys/kernel/random/boot_id": config.BootID,
		"/sys/class/dmi/id/sys_vendor":    "QEMU",
	} {
		observed, err := os.ReadFile(path)
		if err != nil || strings.ToLower(strings.TrimSpace(string(observed))) != strings.ToLower(expected) {
			t.Fatalf("native identity mismatch %s: %q %v", path, observed, err)
		}
	}
	paths := []string{"/m5-io-a/first", "/m5-io-a/second", "/m5-io-b/first"}
	ids := []string{"disk-a-first", "disk-a-second", "disk-b-first"}
	for index, source := range config.Sources {
		if source.Path != paths[index] || source.ID != ids[index] || !canonicalHexUUID(source.FilesystemUUID) || source.DataDevice.Validate() != nil || source.Disk.Validate() != nil || source.DiskSequence == 0 {
			t.Fatalf("invalid fixed source %d: %+v", index, source)
		}
	}
	a, alias, b := config.Sources[0], config.Sources[1], config.Sources[2]
	if a.DataDevice != alias.DataDevice || a.Disk != alias.Disk || a.DiskSequence != alias.DiskSequence || a.FilesystemUUID != alias.FilesystemUUID || a.Disk == b.Disk || a.FilesystemUUID == b.FilesystemUUID || a.DataDevice == a.Disk || b.DataDevice != b.Disk {
		t.Fatal("fixture must contain a partition with two directories and a separate whole-disk filesystem")
	}
	t.Logf("M5_IO_BINDING_PREFLIGHT %s", raw)
	return config
}

// TestRootfulIOBindingReadOnlyAcceptance checks real ext4/GETFSMAP/statx/sysfs
// identity, partition mapping, retained FDs and whole-disk deduplication. It
// performs no mount, quota or cgroup writes and makes no enforcement claim.
func TestRootfulIOBindingReadOnlyAcceptance(t *testing.T) {
	config := preflightNativeBinding(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var sources []Source
	for _, expected := range config.Sources {
		file, err := os.OpenFile(expected.Path, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		var st unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &st); err != nil || st.Uid != 0 || st.Gid != 0 || st.Mode&0777 != 0700 {
			t.Fatalf("fixture directory ownership: %+v %v", st, err)
		}
		sources = append(sources, Source{ID: expected.ID, File: file})
	}
	lease, err := Capture(ctx, sources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lease.Close(); err != nil {
			t.Error(err)
		}
	})
	inventory := lease.Inventory()
	if inventory.BootID != config.BootID || len(inventory.Sources) != len(config.Sources) {
		t.Fatal("observer changed source set or boot")
	}
	for index, source := range inventory.Sources {
		expected := config.Sources[index]
		data := cgroupv2.IODevice{Major: unix.Major(source.Directory.Device), Minor: unix.Minor(source.Directory.Device)}
		if source.ID != expected.ID || source.Directory.FilesystemUUID != expected.FilesystemUUID || data != expected.DataDevice || source.Disk.Device != expected.Disk || source.Disk.DiskSequence != expected.DiskSequence || source.UniqueMountID == 0 || source.Directory.Inode == 0 {
			t.Fatalf("real backing identity differs: observed=%+v expected=%+v", source, expected)
		}
	}
	first, second := inventory.Sources[0], inventory.Sources[1]
	if first.Directory.Inode == second.Directory.Inode || first.Directory.Device != second.Directory.Device || first.UniqueMountID != second.UniqueMountID || first.Directory.MountID != second.Directory.MountID {
		t.Fatal("partition fixture must expose two distinct directories through the same original mount")
	}
	for _, source := range sources {
		if err := source.File.Close(); err != nil {
			t.Fatal(err)
		}
	}
	limits := cgroupv2.IOLimits{ReadBytesPerSecond: cgroupv2.ScalarLimit{Value: 1 << 20}, WriteBytesPerSecond: cgroupv2.ScalarLimit{Value: 2 << 20}, ReadIOPS: cgroupv2.ScalarLimit{Value: 64}, WriteIOPS: cgroupv2.ScalarLimit{Value: 32}}
	plan, err := lease.Plan(ctx, limits)
	if err != nil || len(plan) != 2 {
		t.Fatalf("retained whole-disk plan: %+v %v", plan, err)
	}
	wanted := map[cgroupv2.IODevice]bool{config.Sources[0].Disk: true, config.Sources[2].Disk: true}
	for _, row := range plan {
		if !wanted[row.Device] || row.Limits != limits {
			t.Fatalf("unexpected disk/limits: %+v", row)
		}
		delete(wanted, row.Device)
	}
	if len(wanted) != 0 || lease.Verify(ctx) != nil || !reflect.DeepEqual(inventory, lease.Inventory()) {
		t.Fatal("retained observer lost original identity after caller FD close")
	}
	raw, err := json.Marshal(struct {
		Inventory Inventory                `json:"inventory"`
		Plan      []cgroupv2.IODeviceLimit `json:"plan"`
	}{inventory, plan})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("M5_IO_BINDING_FACTS %s", raw)
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err := lease.Verify(ctx); err == nil {
		t.Fatal("closed lease reused native authority")
	}
}
