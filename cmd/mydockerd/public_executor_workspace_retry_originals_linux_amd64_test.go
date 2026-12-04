//go:build linux && amd64 && mydocker_rootful

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/snapshot"
	"mydocker/internal/state"
	"mydocker/internal/storagequota"
	"mydocker/internal/workspace"
	"reflect"
)

// observeRetryWorkspaceMount borrows the exact current nsfs pin, reads its
// actual mount table, then closes the descriptor before public teardown.
func observeRetryWorkspaceMount(t *testing.T, ctx context.Context, r retryWorkspaceRole, l state.WorkspaceAttachmentRecord) {
	t.Helper()
	pin := l.Kernel.PinIntent
	file, err := os.OpenFile(filepath.Join(publicExecutorWorkspacePins, pin.PinKey), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	target := isolation.MountNamespaceIdentity{Device: pin.TargetMountNamespace.Device, Inode: pin.TargetMountNamespace.Inode}
	var raw []byte
	err = isolation.RunBorrowedMountNamespaceSession(ctx, isolation.NewSystemOps(), int(file.Fd()), target, func(ctx context.Context, s *isolation.BorrowedMountSession) error {
		var err error
		raw, err = s.ReadMountInfo(ctx)
		return err
	})
	if err := errors.Join(err, file.Close()); err != nil {
		t.Fatal(err)
	}
	rows := parseRootfulM5WorkspaceMountInfo(t, string(raw))
	m := rootfulM5WorkspaceMountAt(t, rows, "/workspace")
	originalDir := readRootfulM5WorkspaceIdentity(t, filepath.Join(publicExecutorWorkspaceRoot, "quota-data-"+l.Source.Owner.Token, "data"))
	wrongMode := "rw"
	if r.mode == "rw" {
		wrongMode = "ro"
	}
	if m.parent != l.Kernel.MountIntent.Root.MountID || m.fs != "ext4" || m.device != originalDir.Device || m.root != "/held-workspaces/quota-data-"+l.Source.Owner.Token+"/data" || !rootfulM5WorkspaceHas(m.options, r.mode) || rootfulM5WorkspaceHas(m.options, wrongMode) || !rootfulM5WorkspaceHas(m.options, "nosuid") || !rootfulM5WorkspaceHas(m.options, "nodev") || len(m.optional) != 0 || originalDir.Inode != l.Source.Data.Inode {
		t.Fatal("Workspace mount/source or access mode differs", r.label)
	}
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/"+r.label+"-mountinfo", raw)
}

// observeRetryWorkspaceUpper verifies the acquired snapshot and its physical
// staging upper against original actor bytes, including the actual guest marker.
func observeRetryWorkspaceUpper(t *testing.T, r retryWorkspaceRole, receipts []ownership.Receipt, payload []byte) (string, string) {
	t.Helper()
	key, dir := observePublicExecutorUpper(t, r.label, r.attempt, receipts)
	marker := filepath.Join(dir, "upper", "home", "retry", "writer-marker")
	if r.label == "writer" {
		got, err := publicIORead(marker, 256)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatal("writer original upper marker", err)
		}
		writeRootfulM5WorkspaceBytes(t, executorEvidence+"/writer-upper-marker.bin", got)
	} else if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("prior marker in reader upper", err)
	}
	return key, dir
}

// observePublicExecutorUpper joins the original snapshot, overlay and quota publication
// to the physical staging upper before returning its verified directory to guest tests.
func observePublicExecutorUpper(t *testing.T, label, attempt string, receipts []ownership.Receipt) (string, string) {
	t.Helper()
	var snap, overlay ownership.Receipt
	for _, v := range receipts {
		switch v.Kind {
		case ownership.KindSnapshot:
			snap = v
		case ownership.KindOverlayMount:
			overlay = v
		}
	}
	key := snap.Attributes["snapshot_key"]
	if key == "" || key != snap.Owner.Token || snap.Attributes["attempt_id"] != attempt || overlay.Owner != snap.Owner || overlay.Attributes["snapshot_key"] != key || overlay.Attributes["snapshot_evidence_sha256"] != snap.EvidenceSHA256 {
		t.Fatal("original snapshot and overlay differ")
	}
	hash := publicIOHash([]byte(key))
	control := filepath.Join("/m5q/snapshots/.intents", hash)
	raw, err := publicIORead(filepath.Join(control, "intent.json"), 1<<20)
	var intent struct {
		Key     string                    `json:"snapshot_key"`
		Attempt string                    `json:"attempt_id"`
		Stage   string                    `json:"staging_name"`
		Quota   *storagequota.Reservation `json:"quota"`
	}
	if err != nil || json.Unmarshal(raw, &intent) != nil || intent.Key != key || intent.Attempt != attempt || intent.Quota == nil {
		t.Fatal("snapshot durable intent differs", err)
	}
	suffix, ok := strings.CutPrefix(intent.Stage, "snapshot-"+hash+"-")
	id, err := hex.DecodeString(suffix)
	if !ok || err != nil || len(id) != 16 || hex.EncodeToString(id) != suffix {
		t.Fatal("invalid original snapshot staging name")
	}
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/"+label+"-snapshot-intent.json", raw)
	var prepared snapshot.QuotaNamespaceExposure
	var complete snapshot.QuotaNamespaceCompletion
	var ready snapshot.QuotaNamespaceActorRootfs
	readRetryWorkspaceRecord(t, control, "namespace-prepared.json", label+"-snapshot-prepared", &prepared)
	readRetryWorkspaceRecord(t, control, "namespace-complete.json", label+"-snapshot-complete", &complete)
	readRetryWorkspaceRecord(t, control, "namespace-actor-rootfs-ready.json", label+"-upper", &ready)
	if complete.Checksum != overlay.Attributes["overlay_checksum"] || ready.ValidateFor(prepared, complete, *intent.Quota) != nil {
		t.Fatal("snapshot upper differs from original overlay or reservation")
	}
	dir := filepath.Join("/m5q/snapshots/.staging", intent.Stage)
	upper := filepath.Join(dir, "upper")
	obs := readRootfulM5WorkspaceIdentity(t, upper)
	u := ready.Upper
	if obs.Device != u.Device || obs.Inode != u.Inode || obs.MountID != u.MountID || obs.UniqueMountID != u.UniqueMountID || obs.UID != u.UID || obs.GID != u.GID || obs.Mode != u.Mode {
		t.Fatal("physical snapshot upper differs from held original")
	}
	return key, dir
}

// checkRetryWorkspaceHolders compares both original release proofs to the
// source manager's actual independent project-retirement journal.
func checkRetryWorkspaceHolders(t *testing.T, history string, released []state.WorkspaceAttachmentRecord) {
	t.Helper()
	var record struct {
		Holders []workspace.QuotaWorkspaceReturn `json:"holders"`
	}
	raw, err := publicIORead(filepath.Join(history, "release.json"), 1<<20)
	if err != nil || json.Unmarshal(raw, &record) != nil || len(record.Holders) != 2 || len(released) != 2 {
		t.Fatal("source retirement lacks two holders", err)
	}
	for _, l := range released {
		if l.Kernel == nil || l.Kernel.CleanupIntent == nil || l.Kernel.MountAbsent == nil || l.Kernel.PinAbsent == nil {
			t.Fatal("missing original inverse")
		}
		expected := workspace.QuotaWorkspaceReturn{Intent: *l.Kernel.CleanupIntent, Mount: *l.Kernel.MountAbsent, Pin: *l.Kernel.PinAbsent}
		hits := 0
		for _, h := range record.Holders {
			if reflect.DeepEqual(h, expected) {
				hits++
			}
		}
		if hits != 1 {
			t.Fatal("original holder missing or duplicated")
		}
	}
	writeRootfulM5WorkspaceBytes(t, executorEvidence+"/source-holder-release.json", raw)
}
