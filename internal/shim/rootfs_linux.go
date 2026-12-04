//go:build linux

package shim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"mydocker/internal/isolation"
	"mydocker/internal/ownership"
	"mydocker/internal/rootfsview"
)

const dnsMountSourceName = ".mydocker-resolv.conf.mount-source"

// PID1RootfsPreparer executes the deferred pivot in the long-lived init
// wrapper and injects DNS from an exact descriptor opened beneath the retained
// private owner directory rather than trusting a mutable host path.
type PID1RootfsPreparer struct {
	ioRequired        bool
	ioDNS             *ownership.IODNSOrigin
	ops               isolation.Ops
	ownerDirectoryFD  int
	expectedWorkspace *ownership.WorkspaceAttachmentBinding
	expectedView      *rootfsview.Plan
}

// NewPID1RootfsPreparer constructs the production Linux preparer with a
// borrowed, already-verified owner-directory descriptor. The caller must keep
// the descriptor open until the wrapper stops; effects occur only on PrepareRootfs.
func NewPID1RootfsPreparer(ownerDirectoryFD int) *PID1RootfsPreparer {
	return &PID1RootfsPreparer{ops: isolation.NewSystemOps(), ownerDirectoryFD: ownerDirectoryFD}
}

// NewPID1RootfsPreparerWithView binds the launch-config plan before any DNS
// artifact or mount effect. The caller retains the borrowed owner-directory FD.
func NewPID1RootfsPreparerWithView(ownerDirectoryFD int, plan rootfsview.Plan) (*PID1RootfsPreparer, error) {
	if ownerDirectoryFD < 3 {
		return nil, errors.New("rootfs view preparer requires a retained private directory descriptor")
	}
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	view := plan.Clone()
	return &PID1RootfsPreparer{ops: isolation.NewSystemOps(), ownerDirectoryFD: ownerDirectoryFD, expectedView: &view}, nil
}

// PrepareRootfs creates a private inode-backed resolv.conf source, verifies
// this process is the expected PID1/mount owner, then performs the one-shot
// bind and pivot sequence. The source name exists only while mount(2) needs a
// mountable filesystem inode and is removed before this method returns.
func (preparer *PID1RootfsPreparer) PrepareRootfs(request RootfsRequest) error {
	if err := preparer.validateRootfsRequest(request, false); err != nil {
		return err
	}
	_, err := preparer.prepareRootfsRequest(request, false)
	return err
}

// PrepareRootfsView accepts only the exact view bound by the constructor and
// returns actual descriptor-derived evidence after DNS and fixed-view cleanup.
func (preparer *PID1RootfsPreparer) PrepareRootfsView(request RootfsRequest) (isolation.RootfsViewEvidence, error) {
	if err := preparer.validateRootfsRequest(request, true); err != nil {
		return isolation.RootfsViewEvidence{}, err
	}
	return preparer.prepareRootfsRequest(request, true)
}

// validateRootfsRequest rejects plan downgrade, substitution or unsupported
// mode before createDNSMountSource can write into the retained owner directory.
func (preparer *PID1RootfsPreparer) validateRootfsRequest(request RootfsRequest, view bool) error {
	if preparer == nil || preparer.ops == nil || preparer.ownerDirectoryFD < 3 {
		return errors.New("PID1 rootfs preparer is not configured")
	}
	if err := request.Validate(); err != nil {
		return err
	}
	if preparer.expectedWorkspace != nil || request.Workspace != nil {
		return errors.New("legacy or devpts entry cannot ignore Workspace intent")
	}
	if view {
		if request.SchemaVersion != RootfsViewRequestVersion {
			return errors.New("rootfs view entry requires exact v2 request")
		}
		if preparer.expectedView == nil || request.RootfsView == nil || *preparer.expectedView != *request.RootfsView {
			return errors.New("rootfs view request differs from the launch-bound preparer")
		}
		return preparer.expectedView.Validate()
	}
	if preparer.expectedView != nil || request.RootfsView != nil || request.SchemaVersion != 0 {
		return errors.New("legacy rootfs entry cannot ignore an explicit or launch-bound view")
	}
	return nil
}

// prepareRootfsRequest owns the temporary DNS artifact and runs the validated
// one-shot action in the exact PID1 namespace; any cleanup error removes success evidence.
func (preparer *PID1RootfsPreparer) prepareRootfsRequest(request RootfsRequest, view bool) (evidence isolation.RootfsViewEvidence, resultErr error) {
	dnsFD, err := createDNSMountSource(preparer.ownerDirectoryFD, request.DNS)
	if err != nil {
		return isolation.RootfsViewEvidence{}, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, removeDNSMountSource(preparer.ownerDirectoryFD, dnsFD), unix.Close(dnsFD))
		if resultErr != nil {
			evidence = isolation.RootfsViewEvidence{}
			preparer.ioDNS = nil
		}
	}()
	if err := preparer.captureIODNSOriginal(dnsFD); err != nil {
		return isolation.RootfsViewEvidence{}, err
	}
	bootstrap := isolation.PID1Bootstrap{
		SchemaVersion: isolation.PID1BootstrapSchemaVersion,
		Namespaces: isolation.CreatedNamespaceSet{Inodes: map[isolation.NamespaceType]uint64{
			isolation.NamespacePID: request.PIDNamespaceInode, isolation.NamespaceMount: request.MountNamespaceInode,
		}},
		Rootfs: request.Source,
	}
	err = isolation.RunPID1Child(context.Background(), preparer.ops, bootstrap, func(ctx context.Context, helper *isolation.LockedHelper) error {
		if view {
			var prepareErr error
			evidence, prepareErr = helper.PrepareRootWithView(ctx, request.Source, dnsFD, *request.RootfsView)
			if prepareErr == nil {
				prepareErr = preparer.captureIODNSTarget()
			}
			return prepareErr
		}
		if err := helper.PrepareRootWithDNS(ctx, request.Source, dnsFD); err != nil {
			return err
		}
		return preparer.captureIODNSTarget()
	})
	return evidence, err
}

// createDNSMountSource publishes canonical nameserver lines as one exclusive
// regular file beneath the retained private directory. Linux cannot bind-mount
// an anonymous memfd, so the name remains present only until mount completion.
func createDNSMountSource(ownerDirectoryFD int, servers []string) (_ int, resultErr error) {
	if ownerDirectoryFD < 3 {
		return -1, errors.New("DNS mount source requires a retained owner-directory descriptor")
	}
	payload := renderResolvConf(servers)
	fd, err := unix.Openat(ownerDirectoryFD, dnsMountSourceName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return -1, fmt.Errorf("create exclusive resolv.conf mount source: %w", err)
	}
	succeeded := false
	defer func() {
		if !succeeded {
			resultErr = errors.Join(resultErr, removeDNSMountSource(ownerDirectoryFD, fd), unix.Close(fd))
		}
	}()
	for len(payload) > 0 {
		written, writeErr := unix.Write(fd, payload)
		if writeErr != nil {
			return -1, fmt.Errorf("write resolv.conf mount source: %w", writeErr)
		}
		if written <= 0 || written > len(payload) {
			return -1, errors.New("write resolv.conf mount source made no progress")
		}
		payload = payload[written:]
	}
	if err := unix.Fchmod(fd, 0o600); err != nil {
		return -1, fmt.Errorf("restrict resolv.conf mount source: %w", err)
	}
	if err := unix.Fsync(fd); err != nil {
		return -1, fmt.Errorf("synchronize resolv.conf mount source: %w", err)
	}
	succeeded = true
	return fd, nil
}

// removeDNSMountSource unlinks only the exact regular inode created by this
// preparer. It refuses to delete a replacement and leaves the path for operator
// inspection if identity can no longer be proven.
func removeDNSMountSource(ownerDirectoryFD, sourceFD int) error {
	if ownerDirectoryFD < 3 || sourceFD < 0 {
		return errors.New("DNS mount source cleanup descriptors are invalid")
	}
	var source unix.Stat_t
	if err := unix.Fstat(sourceFD, &source); err != nil {
		return fmt.Errorf("inspect resolv.conf mount source descriptor: %w", err)
	}
	var path unix.Stat_t
	if err := unix.Fstatat(ownerDirectoryFD, dnsMountSourceName, &path, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("inspect resolv.conf mount source path: %w", err)
	}
	if source.Mode&unix.S_IFMT != unix.S_IFREG || path.Mode&unix.S_IFMT != unix.S_IFREG || source.Dev != path.Dev || source.Ino != path.Ino || path.Uid != uint32(os.Geteuid()) {
		return errors.New("resolv.conf mount source path no longer names the exact owned regular file")
	}
	if err := unix.Unlinkat(ownerDirectoryFD, dnsMountSourceName, 0); err != nil {
		return fmt.Errorf("unlink exact resolv.conf mount source: %w", err)
	}
	return nil
}

// renderResolvConf returns deterministic bytes for the ordered Sandbox DNS
// contract, including an intentionally empty managed file for network=none.
func renderResolvConf(servers []string) []byte {
	var builder strings.Builder
	builder.WriteString("# generated by mydocker\n")
	for _, server := range servers {
		builder.WriteString("nameserver ")
		builder.WriteString(server)
		builder.WriteByte('\n')
	}
	return []byte(builder.String())
}
