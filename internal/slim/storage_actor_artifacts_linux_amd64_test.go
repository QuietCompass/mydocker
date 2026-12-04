//go:build linux && amd64

package slim

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// TestStorageActorArtifactReadBindsOriginal exercises the real regular-file
// ReadAt from a shared EOF cursor. Only kernel metadata is injected: this pure
// test does not claim the unprivileged AutoDL file is a native root-owned input.
func TestStorageActorArtifactReadBindsOriginal(t *testing.T) {
	birth, _, _ := storageActorBundleFixture(t)
	record, err := newArtifactRecord(birth.Owner, birth.Gate.Kind, birth.Gate.EvidenceSHA256, artifactStateClosed)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	canonical = append(canonical, '\n')
	for _, scenario := range []string{"success", "uid", "mode", "fifo", "link", "size", "short", "mount", "unique-mount", "generation", "magic", "late-stat", "late-size", "late-mtime", "late-id", "noncanonical"} {
		t.Run(scenario, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "artifact-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := file.Close(); err != nil {
					t.Error(err)
				}
			})
			raw := append([]byte(nil), canonical...)
			if scenario == "noncanonical" {
				raw = append(raw, ' ')
			}
			if _, err := file.Write(raw); err != nil {
				t.Fatal(err)
			}
			expected := quotaPinIdentity{Device: 11, Inode: 12, MountID: 13, UniqueMountID: 14, Generation: 15, Mode: unix.S_IFREG | 0600, Magic: unix.EXT4_SUPER_MAGIC}
			dir := expected
			dir.Inode = 20
			dir.Mode = unix.S_IFDIR | 0700
			seen := expected
			st := unix.Stat_t{Dev: 11, Ino: 12, Mode: unix.S_IFREG | 0600, Nlink: 1, Size: int64(len(raw))}
			switch scenario {
			case "uid":
				seen.UID = 1002
				expected = seen
			case "mode":
				seen.Mode = unix.S_IFREG | 0644
				expected = seen
			case "fifo":
				seen.Mode = unix.S_IFIFO | 0600
				expected = seen
			case "link":
				st.Nlink = 2
			case "size":
				st.Size = maxArtifactBytes + 1
			case "short":
				st.Size++
			case "mount":
				seen.MountID++
			case "unique-mount":
				seen.UniqueMountID++
			case "generation":
				seen.Generation++
			case "magic":
				seen.Magic = unix.TMPFS_MAGIC
			}
			reads, stats := 0, 0
			actual, err := readStorageActorArtifactWith(file, expected, dir, func(*os.File) (quotaPinIdentity, error) {
				reads++
				v := seen
				if scenario == "late-id" && reads == 2 {
					v.Inode++
				}
				return v, nil
			}, func(*os.File) (unix.Stat_t, error) {
				stats++
				v := st
				if stats == 2 {
					switch scenario {
					case "late-stat":
						return v, errors.New("late fstat failed")
					case "late-size":
						v.Size++
					case "late-mtime":
						v.Mtim.Nsec++
					}
				}
				return v, nil
			})
			if (err == nil) != (scenario == "success") {
				t.Fatalf("original read result differs: %v", err)
			}
			if err == nil && actual != record {
				t.Fatal("original record changed")
			}
			position, seekErr := file.Seek(0, io.SeekCurrent)
			if seekErr != nil || position != int64(len(raw)) {
				t.Fatal("bounded read changed original shared cursor", position, seekErr)
			}
		})
	}
}
