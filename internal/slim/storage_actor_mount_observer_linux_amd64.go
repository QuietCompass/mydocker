//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"mydocker/internal/snapshot"
)

// storageActorBorrowedMountView compares live reads from the original borrowed
// mount session against PID1's observations. Only an exact, previously paired
// autofs row has a second spelling. It grants no mount or path authority.
type storageActorBorrowedMountView struct {
	session storageActorBundleViewReader
	storageActorMountSpellings
}

type storageActorMountSpellings struct{ borrowed, pid1 string }

// newStorageActorBorrowedMountView pairs the gated child's original table with
// the same mount namespace's recorded, pre-overlay creator observation. Both
// must have exactly the same private mount IDs and all their original fields.
func newStorageActorBorrowedMountView(session storageActorBundleViewReader, born storageActorNewbornObservation, exposure *snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion) (*storageActorBorrowedMountView, error) {
	if session == nil {
		return nil, errors.New("actor borrowed mount reader missing")
	}
	original, err := originalStorageActorMountSpellings(born, exposure, complete)
	if err != nil {
		return nil, err
	}
	return &storageActorBorrowedMountView{session: session, storageActorMountSpellings: original}, nil
}

// originalStorageActorMountSpellings pairs the two complete pre-overlay tables
// with their authenticated birth and exposure before identifying any differing row.
func originalStorageActorMountSpellings(born storageActorNewbornObservation, exposure *snapshot.QuotaNamespaceExposure, complete snapshot.QuotaNamespaceCompletion) (storageActorMountSpellings, error) {
	if exposure == nil || exposure.SchemaVersion != 2 || exposure.Borrowed == nil ||
		complete.PreparedSHA256 == "" || exposure.Checksum != complete.PreparedSHA256 || exposure.Target != storageActorRootfsTarget || complete.Mount.Target != exposure.Target ||
		born.PID != 1 || born.BootID == "" || born.BootID != exposure.Owner.BootID || born.Namespaces["mnt"] == 0 || born.Namespaces["mnt"] != exposure.Owner.Namespace.Inode ||
		born.Root != exposure.Owner.Root || exposure.Session.Root != born.Root || exposure.Session.Namespace != exposure.Owner.Namespace ||
		storageActorSnapshotIdentity(exposure.BareTarget) != born.Scratch.Target {
		return storageActorMountSpellings{}, errors.New("actor mount observers lack the original newborn and bound source exposure")
	}
	child, err := parseStorageActorPivotRows([]byte(born.Scratch.MountInfo))
	if err != nil {
		return storageActorMountSpellings{}, err
	}
	actor, err := parseStorageActorPivotRows([]byte(exposure.Borrowed.MountInfo))
	if err != nil || len(child) != len(actor) {
		return storageActorMountSpellings{}, errors.Join(errors.New("actor mount observers disagree on private mount inventory"), err)
	}
	var view storageActorMountSpellings
	for id, row := range child {
		other, present := actor[id]
		if !present {
			return storageActorMountSpellings{}, fmt.Errorf("actor mount observers lack original mount %d", id)
		}
		if slices.Equal(row, other) {
			continue
		}
		if view.borrowed != "" || !storageActorInitAutofsPair(row, other) {
			return storageActorMountSpellings{}, fmt.Errorf("actor mount observers disagree on original mount %d", id)
		}
		view.pid1, view.borrowed = strings.Join(row, " "), strings.Join(other, " ")
	}
	return view, nil
}

// storageActorInitAutofsPair recognizes the inherited, private binfmt autofs
// managed by the outer init group. Linux prints this group's namespace-local
// number in pgrp. All other fields, including fd and pipe_ino, must be exact.
func storageActorInitAutofsPair(child, actor []string) bool {
	if len(child) != 10 || len(actor) != 10 || child[3] != "/" || child[4] != "/proc/sys/fs/binfmt_misc" ||
		child[6] != "-" || child[7] != "autofs" || !slices.Equal(child[:9], actor[:9]) {
		return false
	}
	before, after := strings.Split(child[9], ","), strings.Split(actor[9], ",")
	if len(before) != len(after) {
		return false
	}
	pgrp := 0
	for i, option := range before {
		if strings.HasPrefix(option, "pgrp=") {
			if option != "pgrp=0" || after[i] != "pgrp=1" {
				return false
			}
			pgrp++
		} else if option != after[i] {
			return false
		}
	}
	return pgrp == 1
}

// ReadMountInfo requires the actor's own frozen autofs row on each read before
// presenting its paired PID1 spelling. Every other byte of the live table is
// passed on for the caller's full topology and descriptor checks.
func (view *storageActorBorrowedMountView) ReadMountInfo(ctx context.Context) ([]byte, error) {
	raw, err := view.session.ReadMountInfo(ctx)
	if err != nil || view.borrowed == "" {
		return raw, err
	}
	start := 0
	match := -1
	for start < len(raw) {
		end := bytes.IndexByte(raw[start:], '\n')
		if end < 0 {
			return nil, errors.New("actor borrowed mount inventory truncated")
		}
		if string(raw[start:start+end]) == view.borrowed {
			if match != -1 {
				return nil, errors.New("actor borrowed autofs original duplicated")
			}
			match = start
		}
		start += end + 1
	}
	if match < 0 {
		return nil, errors.New("actor borrowed autofs original changed or missing")
	}
	out := bytes.Clone(raw)
	copy(out[match:match+len(view.borrowed)], view.pid1)
	return out, nil
}
