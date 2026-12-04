//go:build linux && amd64

package security

import (
	"errors"
	"io"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
)

// VerifyExecutorAppArmorNamespace reads through inherited original descriptors
// inside the real PID1. It never creates/loads/removes policy or reopens authority
// from a persisted name. Parent/child path, own revision and both complete blobs
// must still equal the actor's sealed finalization proof; all local dups close.
func VerifyExecutorAppArmorNamespace(parent, child *os.File, original ExecutorAppArmorNamespaceOriginal, compiled []byte) (result error) {
	if original.Version != 1 || !executorAANamespaceName(original.Namespace) || original.Policy.Validate() != nil || !executorAppArmorDigest(original.KernelFeaturesSHA256) || executorAppArmorHash(compiled) != original.CompiledSHA256 || len(compiled) == 0 || len(compiled) > maximumAppArmorInputBytes {
		return errors.New("invalid inherited AppArmor proof")
	}
	view := &ExecutorAppArmorNamespaceOwner{name: original.Namespace, parentObject: original.Parent, namespacesObject: original.NamespaceDirectory, childObject: original.Child}
	defer func() {
		for _, file := range []*os.File{view.child, view.namespaces, view.parent} {
			if file != nil {
				result = errors.Join(result, file.Close())
			}
		}
	}()
	fd, err := executorAADup(parent)
	if err != nil {
		return err
	}
	view.parent = os.NewFile(uintptr(fd), "inherited-AA-parent")
	fd, err = executorAADup(child)
	if err != nil {
		return err
	}
	view.child = os.NewFile(uintptr(fd), "inherited-AA-child")
	view.namespaces, err = executorAAOpen(view.parent, "namespaces", unix.O_RDONLY|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return err
	}
	actual, err := view.snapshot(original.Policy, compiled, original.KernelFeaturesSHA256)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, original) {
		return errors.New("inherited AppArmor original changed")
	}
	return nil
}

// ReadExecutorAppArmorNamespaceLabel verifies the root observer's qualified
// final-exec label without weakening the original unqualified v1 reader.
func ReadExecutorAppArmorNamespaceLabel(reader io.Reader, original ExecutorAppArmorNamespaceOriginal, role string) (string, error) {
	expected, err := original.QualifiedLabel(role)
	if err != nil {
		return "", err
	}
	raw, err := readExecutorAppArmorInput(reader, 4096)
	if err != nil {
		return "", err
	}
	if string(raw) != expected {
		return "", errors.New("qualified AppArmor label, namespace, order or mode differs")
	}
	return expected, nil
}

// ExecutorOnExecName returns the exact qualified transition syntax for a trusted
// root bootstrap. This is intent only; actual final-exec label still requires
// ReadExecutorAppArmorNamespaceLabel against the stopped original process.
func (original ExecutorAppArmorNamespaceOriginal) ExecutorOnExecName() (string, error) {
	if _, err := original.QualifiedLabel("executor"); err != nil {
		return "", err
	}
	return ":" + original.Namespace + "://" + original.Policy.ExecutorProfile, nil
}
