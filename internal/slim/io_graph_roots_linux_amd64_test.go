//go:build linux && amd64

package slim

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/domain"
	"mydocker/internal/iobinding"
	"mydocker/internal/isolation"
	providerapi "mydocker/internal/provider"
	"mydocker/internal/shim"
)

// ioR3DNSFixture replays saved R3 kernel bytes and authenticated ACK data only
// through pure predicates; its numbers never authorize actual host operations.
func ioR3DNSFixture(t *testing.T) ([]byte, shim.RootfsPreparation, iobinding.ObjectIdentity) {
	t.Helper()
	base := "../isolation/testdata/io-mountinfo-r3/"
	raw, err := os.ReadFile(base + "failure-init-mountinfo.raw")
	if err != nil {
		t.Fatal(err)
	}
	facts, err := os.ReadFile(base + "failure-originals.json")
	if err != nil {
		t.Fatal(err)
	}
	var original struct {
		ControlResponse struct {
			Observation struct {
				Rootfs shim.RootfsPreparation `json:"rootfs"`
			} `json:"observation"`
		} `json:"control_response"`
	}
	if err := json.Unmarshal(facts, &original); err != nil {
		t.Fatal(err)
	}
	ack := original.ControlResponse.Observation.Rootfs
	if ack.IODNS == nil || ack.IODNS.Validate() != nil {
		t.Fatal("invalid archived DNS ACK")
	}
	d := ack.IODNS.Target
	return raw, ack, iobinding.ObjectIdentity{Device: d.Device, Inode: d.Inode, MountID: d.MountID, UniqueMountID: d.UniqueMountID, Mode: d.Mode, UID: d.UID, GID: d.GID}
}

// TestIOFinalDeletedDNSRequiresActualOriginal rejects every target/ACK identity
// drift before parsing the special root, including the separate unique mount ID.
func TestIOFinalDeletedDNSRequiresActualOriginal(t *testing.T) {
	for _, fault := range []string{"", "missing", "ack source", "ack runtime", "device", "inode", "mount", "unique", "mode", "uid", "gid", "generation"} {
		t.Run(fault, func(t *testing.T) {
			raw, ack, target := ioR3DNSFixture(t)
			generation := ack.IODNS.Generation
			switch fault {
			case "missing":
				ack.IODNS = nil
			case "ack source":
				ack.IODNS.Source.Inode++
			case "ack runtime":
				ack.IODNS.RuntimeDirectory.MountID++
			case "device":
				target.Device++
			case "inode":
				target.Inode++
			case "mount":
				target.MountID++
			case "unique":
				target.UniqueMountID++
			case "mode":
				target.Mode++
			case "uid":
				target.UID++
			case "gid":
				target.GID++
			case "generation":
				generation++
			}
			rows, err := parseIOFinalInventory(raw, ack, target, generation)
			if (err != nil) != (fault != "") {
				t.Fatal(fault, err)
			}
			if fault == "" && len(rows) != 6 {
				t.Fatal("original complete graph lost")
			}
		})
	}
}

// TestIOFinalArchivedGraphKeepsStrictContract evaluates all six actual rows,
// then proves a parsed DNS spelling still grants no foreign/propagated mount.
// The surrounding object identities are explicit pure predicate inputs.
func TestIOFinalArchivedGraphKeepsStrictContract(t *testing.T) {
	raw, ack, target := ioR3DNSFixture(t)
	rows, err := parseIOFinalInventory(raw, ack, target, ack.IODNS.Generation)
	if err != nil {
		t.Fatal(err)
	}
	root := iobinding.ObjectIdentity{MountID: 328, UniqueMountID: 1, Device: unix.Mkdev(0, 45), Inode: 47, Mode: 0o40755}
	workspace := iobinding.ObjectIdentity{MountID: 93, UniqueMountID: 2, Device: unix.Mkdev(253, 32), Inode: 1, Mode: 0o40755}
	storage := providerapi.IOStorageReadback{}
	for _, row := range rows {
		if row.Mount.Target == "/" {
			for _, opt := range row.Mount.SuperOptions {
				if strings.HasPrefix(opt, "lowerdir=") {
					storage.LowerPath = strings.TrimPrefix(opt, "lowerdir=")
				}
				if strings.HasPrefix(opt, "upperdir=") {
					storage.UpperPath = strings.TrimPrefix(opt, "upperdir=")
				}
				if strings.HasPrefix(opt, "workdir=") {
					storage.WorkPath = strings.TrimPrefix(opt, "workdir=")
				}
			}
		}
	}
	if err := validateIOFinalMounts(rows, root, workspace, domain.WorkspaceReadWrite, ack, storage); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"DNS rw", "DNS propagated", "DNS mount", "DNS device", "foreign target", "source substituted"} {
		t.Run(fault, func(t *testing.T) {
			fresh, err := parseIOFinalInventory(raw, ack, target, ack.IODNS.Generation)
			if err != nil {
				t.Fatal(err)
			}
			plan := storage
			switch fault {
			case "DNS rw":
				fresh[1].Mount.MountOptions = []string{"rw", "nosuid", "nodev", "noexec"}
			case "DNS propagated":
				fresh[1].Propagation = []string{"shared:7"}
			case "DNS mount":
				fresh[1].Mount.MountID++
			case "DNS device":
				fresh[1].Mount.DeviceMinor++
			case "foreign target":
				fresh[1].Mount.Target = "/foreign"
			case "source substituted":
				plan.LowerPath = "/foreign"
			}
			if validateIOFinalMounts(fresh, root, workspace, domain.WorkspaceReadWrite, ack, plan) == nil {
				t.Fatal("special DNS root weakened final ownership")
			}
		})
	}
}

// TestIOHostNamespacePinCannotCrossSource preserves the actual nsfs row while
// retaining rejection for exact/source-descendant and stacked ancestor mounts.
func TestIOHostNamespacePinCannotCrossSource(t *testing.T) {
	raw, err := os.ReadFile("../isolation/testdata/io-mountinfo-r3/failure-host-mountinfo.raw")
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{"/m5-io-a/i/lower", "/m5-io-a/i/upper", "/m5-io-a/i/work", "/m5-io-b/r/owners/example", "/m5-io-b/w/data"}
	if err := validateIOHostMountInventory(raw, roots); err != nil {
		t.Fatal(err)
	}
	rows, err := isolation.ParseHostMountInventory(raw)
	if err != nil {
		t.Fatal(err)
	}
	target := ""
	for _, row := range rows {
		if row.Mount.MountID == 327 {
			target = row.Mount.Target
		}
	}
	if target == "" {
		t.Fatal("original pin missing")
	}
	for _, replacement := range []string{roots[0], roots[1] + "/nested"} {
		if validateIOHostMountInventory([]byte(strings.Replace(string(raw), target, replacement, 1)), roots) == nil {
			t.Fatal("pin crossing accepted")
		}
	}
	stacked := string(raw) + "900 29 0:4 mnt:[4026532353] /m5-io-a rw,nosuid,nodev,noexec - nsfs nsfs rw\n"
	if validateIOHostMountInventory([]byte(stacked), roots) == nil {
		t.Fatal("stacked ancestor accepted")
	}
}
