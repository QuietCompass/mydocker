//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type workspaceRetryFile struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Links  uint64 `json:"links"`
	Bytes  []byte `json:"bytes"`
}

type workspaceRetryFact struct {
	Replaced          *workspaceRetryFile `json:"replaced,omitempty"`
	Current           workspaceRetryFile  `json:"current"`
	Role              string              `json:"role"`
	PayloadSHA256     string              `json:"payload_sha256"`
	WriterIncarnation string              `json:"writer_incarnation"`
	UpperMarker       string              `json:"upper_marker"`
}

// writeRetryFixtureFile creates and syncs one fixed file. A repeated writer
// cannot replace prior bytes or an old Attempt's private marker.
func writeRetryFixtureFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, writeErr := f.Write(data)
	if writeErr == nil && n != len(data) {
		writeErr = io.ErrShortWrite
	}
	return errors.Join(writeErr, f.Sync(), f.Close())
}

// readRetryFile reads a bounded regular file and its identity through the same
// descriptor; callers retain the handle until both sides of the rename are read.
func readRetryFile(f *os.File) (workspaceRetryFile, error) {
	var fact workspaceRetryFile
	info, err := f.Stat()
	if err != nil {
		return fact, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 128 || st.Ino == 0 {
		return fact, errors.New("unexpected Workspace retry file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil || int64(len(data)) != info.Size() {
		return fact, errors.Join(errors.New("incomplete Workspace retry read"), err)
	}
	return workspaceRetryFile{Device: st.Dev, Inode: st.Ino, Links: uint64(st.Nlink), Bytes: data}, nil
}

// observeWorkspaceRetry binds a writer or reader to its authenticated runtime
// scope. The writer holds the old inode open while replacing its pathname;
// the next Attempt verifies the published bytes and its independent upper.
func observeWorkspaceRetry(workspace, upper string, owner binding) (fact workspaceRetryFact, result error) {
	inc, err := hex.DecodeString(owner.Incarnation)
	if err != nil || len(inc) != 24 || hex.EncodeToString(inc) != owner.Incarnation || owner.SandboxID != "smoke-sandbox" {
		return fact, errors.New("invalid Workspace retry incarnation")
	}
	marker := filepath.Join(upper, "writer-marker")
	file := filepath.Join(workspace, "retry-payload.bin")
	prefix := []byte("Workspace retry\x00")
	switch owner.AttemptID {
	case "retry-write-attempt":
		temp := filepath.Join(workspace, "retry-payload.tmp")
		payload := append(bytes.Clone(prefix), inc...)
		if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
			return fact, errors.New("first Workspace payload already exists or cannot be observed")
		}
		oldPayload := append([]byte("Workspace original\x00"), inc...)
		if err := writeRetryFixtureFile(file, oldPayload); err != nil {
			return fact, err
		}
		held, err := os.Open(file)
		if err != nil {
			return fact, err
		}
		defer func() { result = errors.Join(result, held.Close()) }()
		if err := writeRetryFixtureFile(temp, payload); err != nil {
			return fact, err
		}
		if err := os.Rename(temp, file); err != nil {
			return fact, err
		}
		d, err := os.Open(workspace)
		if err != nil {
			return fact, err
		}
		if err := errors.Join(d.Sync(), d.Close()); err != nil {
			return fact, err
		}
		old, err := readRetryFile(held)
		if err != nil || old.Links != 0 || !bytes.Equal(old.Bytes, oldPayload) {
			return fact, errors.Join(errors.New("original descriptor changed across rename"), err)
		}
		fact.Replaced = &old
		if err := writeRetryFixtureFile(marker, payload); err != nil {
			return fact, err
		}
		fact.Role, fact.UpperMarker = "writer", "present"
	case "retry-read-attempt":
		if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
			return fact, errors.New("old upper marker remains or cannot be observed")
		}
		fact.Role, fact.UpperMarker = "reader", "absent"
	default:
		return fact, errors.New("unknown Workspace retry Attempt")
	}
	f, err := os.Open(file)
	if err != nil {
		return fact, err
	}
	current, readErr := readRetryFile(f)
	if err := errors.Join(readErr, f.Close()); err != nil {
		return fact, err
	}
	if current.Links != 1 || fact.Replaced != nil && (fact.Replaced.Device != current.Device || fact.Replaced.Inode == current.Inode) {
		return fact, errors.New("replacement did not publish a distinct Workspace inode")
	}
	fact.Current = current
	raw := current.Bytes
	if len(raw) != len(prefix)+24 || !bytes.HasPrefix(raw, prefix) {
		return fact, errors.New("Workspace retry payload format differs")
	}
	fact.WriterIncarnation = hex.EncodeToString(raw[len(prefix):])
	if (fact.WriterIncarnation == owner.Incarnation) != (fact.Role == "writer") {
		return fact, errors.New("Workspace payload origin differs from role")
	}
	sum := sha256.Sum256(raw)
	fact.PayloadSHA256 = hex.EncodeToString(sum[:])
	return fact, nil
}
