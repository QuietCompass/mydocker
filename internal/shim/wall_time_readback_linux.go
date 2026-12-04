//go:build linux

package shim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
)

// ReadRuntimeWallTimeClock observes a live process's actual time nsfs descriptor
// and BootID. The caller must hold its strong process identity before and after
// this read; the numeric PID by itself never authorizes a recovered Attempt.
func ReadRuntimeWallTimeClock(ctx context.Context, pid int) (_ WallTimeClockIdentity, resultErr error) {
	if err := ctx.Err(); err != nil {
		return WallTimeClockIdentity{}, err
	}
	if pid <= 0 {
		return WallTimeClockIdentity{}, errors.New("invalid clock process")
	}
	namespace, err := os.Open(fmt.Sprintf("/proc/%d/ns/time", pid))
	if err != nil {
		return WallTimeClockIdentity{}, err
	}
	boot, err := os.Open("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return WallTimeClockIdentity{}, errors.Join(err, namespace.Close())
	}
	value, readErr := readWallTimeClockIdentity(namespace, boot)
	if err = errors.Join(readErr, namespace.Close(), boot.Close(), ctx.Err()); err != nil {
		return WallTimeClockIdentity{}, err
	}
	return value, nil
}

// VerifyRuntimeWallTimeAnchor reads the fixed original deadline journal through
// a held private parent FD and compares all bytes' typed authority. It does not
// create a deadline, reset a clock or adopt policy-only legacy data.
func VerifyRuntimeWallTimeAnchor(ctx context.Context, config RuntimeConfig, binding WallTimeAnchorBinding, expected *WallTimeAnchorRecord) error {
	actual, err := RuntimeWallTimeAnchorBinding(config, binding.Clock)
	if err != nil {
		return err
	}
	if actual == nil || !reflect.DeepEqual(*actual, binding) {
		return errors.New("deadline read changed original config binding")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := unix.Open(filepath.Dir(config.TerminalPath), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	parent := os.NewFile(uintptr(fd), "wall-time-retained-parent")
	store, err := NewFileWallTimeAnchorStore(parent, binding)
	if err != nil {
		return errors.Join(err, parent.Close())
	}
	value, found, readErr := store.Load(ctx)
	closeErr := errors.Join(store.Close(), parent.Close(), ctx.Err())
	if readErr != nil || closeErr != nil {
		return errors.Join(readErr, closeErr)
	}
	if (expected != nil) != found {
		return errors.New("deadline journal presence differs from supervisor evidence")
	}
	if found && !reflect.DeepEqual(value, *expected) {
		return errors.New("deadline journal differs from original supervisor anchor")
	}
	return nil
}
