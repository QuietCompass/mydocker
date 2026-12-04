//go:build linux && amd64

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/executor"
)

const publicExecutorWorkspaceID = "smoke-workspace"

type publicExecutorOwner struct {
	Sandbox     string `json:"sandbox_id"`
	Attempt     string `json:"attempt_id"`
	Incarnation string `json:"incarnation"`
}

type publicExecutorReady struct {
	Address string              `json:"address"`
	Owner   publicExecutorOwner `json:"owner"`
}

// verifyPublicReadyOwner joins a parsed response to its specific public Attempt and loopback endpoint.
func verifyPublicReadyOwner(metadata publicExecutorReady, attempt string) error {
	host, port, err := net.SplitHostPort(metadata.Address)
	n, parseErr := strconv.Atoi(port)
	id, digestErr := hex.DecodeString(metadata.Owner.Incarnation)
	if err != nil || parseErr != nil || host != "127.0.0.1" || n < 1 || n > 65535 || metadata.Owner.Sandbox != "smoke-sandbox" || metadata.Owner.Attempt != attempt || digestErr != nil || len(id) != 24 {
		return errors.New("public stdout lacks the original external E listener or owner")
	}
	return nil
}

type retryWorkspaceRole struct{ label, container, attempt, mode string }

// request constructs the immutable workload request using the same selected
// image, Workspace and managed Sandbox identity for both independent Attempts.
func (r retryWorkspaceRole) request(artifact executor.Artifact) v1.CreateContainerRequest {
	return v1.CreateContainerRequest{ContainerID: r.container, AttemptID: r.attempt, ImageDigest: artifact.ImageDigest,
		Process:   v1.ProcessSpec{Argv: artifact.Argv, WorkingDirectory: "/", Executor: &v1.ExecutorSpec{ArtifactID: artifact.ID}, Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 26000, GID: 26000}},
		Workspace: &v1.WorkspaceAttachmentSpec{WorkspaceID: publicExecutorWorkspaceID, Mode: r.mode}, RootfsView: &v1.AttemptRootfsViewSpec{Profile: "private-devpts-v1"}}
}

// retryWorkspaceRoles fixes independent API identities and lease modes on a single public Sandbox.
func retryWorkspaceRoles() [2]retryWorkspaceRole {
	return [2]retryWorkspaceRole{{"writer", "retry-write-container", "retry-write-attempt", "rw"}, {"reader", "retry-read-container", "retry-read-attempt", "ro"}}
}

type retryWorkspaceFile struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Links  uint64 `json:"links"`
	Bytes  []byte `json:"bytes"`
}

type retryWorkspaceReady struct {
	Address string              `json:"address"`
	Owner   publicExecutorOwner `json:"owner"`
	Proof   struct {
		Replaced          *retryWorkspaceFile `json:"replaced,omitempty"`
		Current           retryWorkspaceFile  `json:"current"`
		Role              string              `json:"role"`
		PayloadSHA256     string              `json:"payload_sha256"`
		WriterIncarnation string              `json:"writer_incarnation"`
		UpperMarker       string              `json:"upper_marker"`
	} `json:"workspace_retry"`
}

// verifyRetryWorkspaceReady validates the second application's read-only observation
// against the original writer's immutable bytes and its rename observations.
func verifyRetryWorkspaceReady(ready retryWorkspaceReady, role retryWorkspaceRole, writer string) ([]byte, error) {
	if err := verifyPublicReadyOwner(publicExecutorReady{Address: ready.Address, Owner: ready.Owner}, role.attempt); err != nil {
		return nil, err
	}
	marker := "absent"
	if role.label == "writer" {
		writer = ready.Owner.Incarnation
		marker = "present"
	} else if writer == ready.Owner.Incarnation || role.label != "reader" {
		return nil, errors.New("expected a fresh reader")
	}
	origin, err := hex.DecodeString(writer)
	if err != nil || len(origin) != 24 || ready.Proof.WriterIncarnation != writer || ready.Proof.Role != role.label || ready.Proof.UpperMarker != marker {
		return nil, errors.New("Workspace origin, role or upper differs")
	}
	payload := append([]byte("Workspace retry\x00"), origin...)
	sum := sha256.Sum256(payload)
	if ready.Proof.PayloadSHA256 != hex.EncodeToString(sum[:]) {
		return nil, errors.New("original Workspace bytes differ")
	}
	current := ready.Proof.Current
	if current.Device == 0 || current.Inode == 0 || current.Links != 1 || !bytes.Equal(current.Bytes, payload) {
		return nil, errors.New("freshly opened Workspace file differs")
	}
	old := ready.Proof.Replaced
	if role.label == "writer" {
		if old == nil || old.Device != current.Device || old.Inode == 0 || old.Inode == current.Inode || old.Links != 0 || !bytes.Equal(old.Bytes, append([]byte("Workspace original\x00"), origin...)) {
			return nil, errors.New("open original file differs after replacement")
		}
	} else if old != nil {
		return nil, errors.New("reader claimed a writer descriptor")
	}
	return payload, nil
}

// TestPublicWorkspaceRetryContract exercises the distinct workload requests and
// exact prior-byte/upper observations without a daemon, mount, or namespace.
func TestPublicWorkspaceRetryContract(t *testing.T) {
	roles := retryWorkspaceRoles()
	artifact := executor.Artifact{ID: "approved", ImageDigest: "sha256:" + strings.Repeat("1", 64), Argv: []string{"/bin/trusted-executor"}}
	a, b := roles[0].request(artifact), roles[1].request(artifact)
	if a.Validate() != nil || b.Validate() != nil || a.ContainerID == b.ContainerID || a.AttemptID == b.AttemptID || a.Workspace.WorkspaceID != b.Workspace.WorkspaceID || a.Workspace.Mode != "rw" || b.Workspace.Mode != "ro" || a.ImageDigest != b.ImageDigest || a.Process.Executor.ArtifactID != b.Process.Executor.ArtifactID {
		t.Fatal("Workspace retry requests are not distinct on one source", a.Validate(), b.Validate())
	}
	origin := strings.Repeat("12", 24)
	bytes, _ := hex.DecodeString(origin)
	sha := sha256.Sum256(append([]byte("Workspace retry\x00"), bytes...))
	var sample retryWorkspaceReady
	sample.Address = "127.0.0.1:12345"
	sample.Owner = publicExecutorOwner{"smoke-sandbox", b.AttemptID, strings.Repeat("34", 24)}
	sample.Proof.Role, sample.Proof.UpperMarker = "reader", "absent"
	sample.Proof.WriterIncarnation = origin
	sample.Proof.PayloadSHA256 = hex.EncodeToString(sha[:])
	sample.Proof.Current = retryWorkspaceFile{Device: 7, Inode: 11, Links: 1, Bytes: append([]byte("Workspace retry\x00"), bytes...)}
	if _, err := verifyRetryWorkspaceReady(sample, roles[1], origin); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []func(*retryWorkspaceReady){func(v *retryWorkspaceReady) { v.Owner.Attempt = a.AttemptID }, func(v *retryWorkspaceReady) { v.Owner.Incarnation = origin }, func(v *retryWorkspaceReady) { v.Proof.UpperMarker = "present" }, func(v *retryWorkspaceReady) { v.Proof.PayloadSHA256 = strings.Repeat("0", 64) }} {
		changed := sample
		wrong(&changed)
		if _, err := verifyRetryWorkspaceReady(changed, roles[1], origin); err == nil {
			t.Fatal("unbound retry evidence accepted")
		}
	}
}

// TestPublicWorkspaceReplacement rejects in-place truncation, substituted old
// bytes, extra links and a reader claiming to hold the previous writer's FD.
func TestPublicWorkspaceReplacement(t *testing.T) {
	roles := retryWorkspaceRoles()
	writer := strings.Repeat("12", 24)
	origin, _ := hex.DecodeString(writer)
	var ready retryWorkspaceReady
	ready.Address = "127.0.0.1:12345"
	ready.Owner = publicExecutorOwner{"smoke-sandbox", roles[0].attempt, writer}
	ready.Proof.Role, ready.Proof.UpperMarker, ready.Proof.WriterIncarnation = "writer", "present", writer
	ready.Proof.Current = retryWorkspaceFile{7, 15, 1, append([]byte("Workspace retry\x00"), origin...)}
	sum := sha256.Sum256(ready.Proof.Current.Bytes)
	ready.Proof.PayloadSHA256 = hex.EncodeToString(sum[:])
	old := retryWorkspaceFile{7, 14, 0, append([]byte("Workspace original\x00"), origin...)}
	ready.Proof.Replaced = &old
	if _, err := verifyRetryWorkspaceReady(ready, roles[0], ""); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*retryWorkspaceFile){
		func(v *retryWorkspaceFile) { v.Inode = ready.Proof.Current.Inode },
		func(v *retryWorkspaceFile) { v.Device++ },
		func(v *retryWorkspaceFile) { v.Links = 1 },
		func(v *retryWorkspaceFile) { v.Bytes = ready.Proof.Current.Bytes },
	} {
		changed := old
		mutate(&changed)
		ready.Proof.Replaced = &changed
		if _, err := verifyRetryWorkspaceReady(ready, roles[0], ""); err == nil {
			t.Fatal("inconsistent writer readback accepted")
		}
	}
	ready.Owner.Attempt, ready.Owner.Incarnation = roles[1].attempt, strings.Repeat("34", 24)
	ready.Proof.Role, ready.Proof.UpperMarker, ready.Proof.Replaced = "reader", "absent", &old
	if _, err := verifyRetryWorkspaceReady(ready, roles[1], writer); err == nil {
		t.Fatal("reader claimed the writer's open descriptor")
	}
}
