//go:build linux

package mount

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"

	"mydocker/internal/ownership"
)

// QuotaAbsenceEvidence identifies a repeatedly verified empty owner target in
// one boot/mount namespace. It is valid only while its Manager lease is held.
type QuotaAbsenceEvidence struct {
	Owner           ownership.OwnerKey `json:"owner"`
	TargetID        string             `json:"target_id"`
	BootID          string             `json:"boot_id"`
	NamespaceDevice uint64             `json:"namespace_device"`
	NamespaceInode  uint64             `json:"namespace_inode"`
}

// QuotaAbsenceLease excludes MountManager acquisition and retains no data FDs.
// It covers the host namespace only; the caller must separately prove that no
// Attempt namespace has ever acquired the Snapshot.
type QuotaAbsenceLease interface {
	Verify(context.Context) (QuotaAbsenceEvidence, error)
	Close() error
}

// quotaAbsenceLease holds the exact Manager mutex across repeated readbacks.
// Its private mutex serializes Verify/Close without reopening released authority.
type quotaAbsenceLease struct {
	mutex    sync.Mutex
	manager  *Manager
	evidence QuotaAbsenceEvidence
	closed   bool
}

// AcquireQuotaAbsence refuses every retained owner intent, including prepared
// or absent intents whose cleanup has not completed. The returned lease holds
// the same mutex used by all mount acquisition, inspection and cleanup methods.
func (manager *Manager) AcquireQuotaAbsence(ctx context.Context, owner ownership.OwnerKey, targetID, bootID string) (QuotaAbsenceLease, error) {
	manager.mutex.Lock()
	lease := &quotaAbsenceLease{manager: manager, evidence: QuotaAbsenceEvidence{Owner: owner, TargetID: targetID, BootID: bootID}}
	if nilQuotaVerifier(manager.quota) {
		manager.mutex.Unlock()
		return nil, errors.New("quota absence requires configured original verifier")
	}
	observed, err := quotaHostIdentity()
	if err != nil || observed.BootID != bootID {
		manager.mutex.Unlock()
		return nil, errors.Join(errors.New("quota cleanup boot differs"), err)
	}
	lease.evidence.NamespaceDevice, lease.evidence.NamespaceInode = observed.NamespaceDevice, observed.NamespaceInode
	if _, err := lease.Verify(ctx); err != nil {
		manager.mutex.Unlock()
		return nil, err
	}
	return lease, nil
}

// quotaHostIdentity reads only the calling daemon namespace and current boot;
// it does not scan unrelated processes or infer that external references closed.
func quotaHostIdentity() (QuotaAbsenceEvidence, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return QuotaAbsenceEvidence{}, err
	}
	info, err := os.Stat("/proc/thread-self/ns/mnt")
	if err != nil {
		return QuotaAbsenceEvidence{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Ino == 0 {
		return QuotaAbsenceEvidence{}, errors.New("host mount namespace identity unavailable")
	}
	return QuotaAbsenceEvidence{BootID: strings.TrimSpace(string(boot)), NamespaceDevice: stat.Dev, NamespaceInode: stat.Ino}, nil
}

// Verify rechecks the original boot/namespace, every managed intent and the
// exact target while the acquisition mutex remains held. No snapshot callback
// runs here, so a Snapshot lifecycle lock cannot deadlock the lease.
func (lease *quotaAbsenceLease) Verify(ctx context.Context) (QuotaAbsenceEvidence, error) {
	lease.mutex.Lock()
	defer lease.mutex.Unlock()
	if lease.closed {
		return QuotaAbsenceEvidence{}, errors.New("quota mount lease is closed")
	}
	manager, expected := lease.manager, lease.evidence
	if err := manager.validateOwnerTargetCall(ctx, expected.Owner, expected.TargetID); err != nil {
		return QuotaAbsenceEvidence{}, err
	}
	actual, err := quotaHostIdentity()
	if err != nil || actual.BootID != expected.BootID || actual.NamespaceDevice != expected.NamespaceDevice || actual.NamespaceInode != expected.NamespaceInode {
		return QuotaAbsenceEvidence{}, errors.Join(errors.New("quota host namespace changed"), err)
	}
	names, err := listIntentNames(manager.intentDir)
	if err != nil {
		return QuotaAbsenceEvidence{}, err
	}
	for _, name := range names {
		intent, err := readIntent(manager.intentDir, name)
		if err != nil {
			return QuotaAbsenceEvidence{}, err
		}
		if intent.Owner == expected.Owner || name == expected.TargetID {
			return QuotaAbsenceEvidence{}, errors.New("quota mount intent has not been fully removed")
		}
	}
	entries, err := manager.readMountEntries(ctx)
	if err != nil {
		return QuotaAbsenceEvidence{}, err
	}
	inspection, err := manager.inspectWithoutIntent(expected.Owner, expected.TargetID, entries)
	if err != nil || inspection.Status != StatusAbsent {
		return QuotaAbsenceEvidence{}, errors.Join(errors.New("quota mount target is not proven absent"), err)
	}
	if err := manager.verifyManagedDirectories(); err != nil {
		return QuotaAbsenceEvidence{}, err
	}
	return expected, nil
}

// Close releases the borrowed mount freeze exactly once; no later Verify can
// reuse the evidence after another mount acquisition is allowed to proceed.
func (lease *quotaAbsenceLease) Close() error {
	lease.mutex.Lock()
	defer lease.mutex.Unlock()
	if !lease.closed {
		lease.closed = true
		lease.manager.mutex.Unlock()
	}
	return nil
}
