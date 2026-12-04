//go:build linux

package isolation

import (
	"errors"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
	"mydocker/internal/rootfsview"
)

// ReadRootfsViewObject observes an already held descriptor with the same
// statx/fstat/statfs checks as rootfs preparation. It never owns or closes fd.
func ReadRootfsViewObject(fd int) (RootfsViewObjectIdentity, error) {
	if fd < 0 {
		return RootfsViewObjectIdentity{}, errors.New("rootfs view original descriptor absent")
	}
	return (systemOps{}).readViewObject(fd)
}

// ObservePrivateDevpts reads an existing fixed view in the caller's actual mount
// namespace. This is readback, not creation/adoption authority: callers must
// compare it with their retained preparation evidence and descriptor originals.
func ObservePrivateDevpts(plan rootfsview.Plan, namespaceInode uint64) (result RootfsViewEvidence, resultErr error) {
	return observePrivateDevpts(plan, namespaceInode, nil)
}

// ObservePrivateDevptsWithDNS borrows the external PID1's authenticated resolver
// FD while reading the same namespace's complete inventory. Its single fixed
// mount may have the kernel's deleted-dentry root. All device checks still apply.
func ObservePrivateDevptsWithDNS(plan rootfsview.Plan, namespaceInode uint64, dns *os.File) (RootfsViewEvidence, error) {
	if dns == nil {
		return RootfsViewEvidence{}, errors.New("private devpts observation lacks its DNS original")
	}
	defer runtime.KeepAlive(dns)
	identity, err := ReadRootfsViewObject(int(dns.Fd()))
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	rule, err := managedDNSRoot(identity)
	if err != nil {
		return RootfsViewEvidence{}, err
	}
	return observePrivateDevpts(plan, namespaceInode, rule)
}

// observePrivateDevpts brackets the inventory with the original namespace
// identity and verifies the held device objects and ptmx link against the plan.
func observePrivateDevpts(plan rootfsview.Plan, namespaceInode uint64, dnsRoot func(RootfsViewMountIdentity) bool) (result RootfsViewEvidence, resultErr error) {
	if err := plan.Validate(); err != nil {
		return result, err
	}
	before, err := currentNamespaceInode(systemOps{}, NamespaceMount)
	if err != nil || before != namespaceInode || namespaceInode == 0 {
		return result, errors.Join(ErrUnsafeIdentity, err)
	}
	var descriptors []int
	defer func() {
		for i := len(descriptors) - 1; i >= 0; i-- {
			resultErr = errors.Join(resultErr, unix.Close(descriptors[i]))
		}
	}()
	objects := make([]RootfsViewObjectIdentity, 0, 3)
	for _, path := range []string{"/dev", "/dev/pts", "/dev/pts/ptmx"} {
		fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return result, err
		}
		descriptors = append(descriptors, fd)
		object, err := ReadRootfsViewObject(fd)
		if err != nil {
			return result, err
		}
		objects = append(objects, object)
	}
	link, err := (systemOps{}).Readlink("/dev/ptmx")
	if err != nil {
		return result, err
	}
	raw, err := (systemOps{}).ReadFile("/proc/thread-self/mountinfo")
	if err != nil {
		return result, err
	}
	mount, err := inspectPrivateDevptsInventory(raw, objects[0], objects[1], plan, dnsRoot)
	if err != nil {
		return result, err
	}
	digest, err := plan.EvidenceDigest()
	if err != nil {
		return result, err
	}
	result = RootfsViewEvidence{SchemaVersion: rootfsViewEvidenceVersion, PlanSHA256: digest, MountNamespaceInode: namespaceInode, Dev: objects[0], Devpts: objects[1], PTMX: objects[2], Mount: mount, PTMXLinkTarget: link}
	after, err := currentNamespaceInode(systemOps{}, NamespaceMount)
	if err != nil || after != before {
		return result, errors.Join(ErrUnsafeIdentity, err)
	}
	return result, result.ValidateFor(plan, namespaceInode)
}
