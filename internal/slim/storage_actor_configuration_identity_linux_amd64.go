//go:build linux && amd64

package slim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"mydocker/internal/strictjson"
)

const actorConfigurationIdentity = "configuration-identity"

type storageActorConfigurationIdentity struct {
	Nonce  string `json:"nonce"`
	SHA256 string `json:"configuration_sha256"`
}

// VerifyConfiguration lets daemon startup require the same operator-file bytes
// as the original live peer. The authenticated request leaves the journal and
// every retained Attempt untouched, including on failure.
func (client *StorageActorClient) VerifyConfiguration(ctx context.Context, digest string) error {
	if client == nil || !validDigest(digest) {
		return errors.New("storage actor requires a pinned configuration")
	}
	frame, nonce, err := client.callActorFrame(ctx, actorConfigurationIdentity, digest)
	if err != nil {
		return err
	}
	expected, err := json.Marshal(storageActorConfigurationIdentity{nonce, digest})
	if err != nil || !bytes.Equal(frame.Payload, expected) {
		return errors.Join(errors.New("storage actor configuration reply differs from the requested pin"), err)
	}
	return nil
}

// configurationIdentity checks the immutable live config and its original
// journal publication under the journal lock before returning the file digest.
func (server *storageActorServer) configurationIdentity(raw json.RawMessage, nonce string) (storageActorConfigurationIdentity, error) {
	var zero storageActorConfigurationIdentity
	var digest string
	if err := strictjson.Decode(raw, &digest); err != nil || !validDigest(digest) || !validDigest(nonce) {
		return zero, errors.Join(errors.New("invalid actor configuration proof request"), err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	journal := server.journal
	if server.unknown != nil || journal == nil || server.ctx == nil {
		return zero, errors.New("storage actor configuration originals unavailable")
	}
	journal.mu.Lock()
	defer journal.mu.Unlock()
	if err := journal.verifyLocked(server.ctx); err != nil {
		return zero, err
	}
	body, err := json.Marshal(server.config)
	if err != nil || len(journal.records) < 2 {
		return zero, errors.Join(errors.New("original actor configuration is absent"), err)
	}
	birth, configuration := journal.records[0], journal.records[1]
	sum := sha256.Sum256(body)
	if birth.Phase != "actor-born" || birth.Scope != nil || birth.Origin != journal.origin || configuration.Origin != journal.origin || configuration.Scope != nil || configuration.Phase != "actor-configuration" || configuration.Previous != birth.Checksum || !bytes.Equal(configuration.Payload, body) || hex.EncodeToString(sum[:]) != digest {
		return zero, errors.New("original actor configuration differs from daemon's pin")
	}
	return storageActorConfigurationIdentity{nonce, digest}, nil
}
