//go:build linux

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
)

const runtimeConfigurationPath = "/run/mydocker-executor/application.json"
const runtimeSpoolParent = "/run/mydocker-executor/spool"

// readRuntimeConfiguration reads only the catalog image's fixed root-owned
// readonly application configuration. C's stacked policy denies this private
// tree; no environment merge, host secret injection or content logging occurs.
func readRuntimeConfiguration(path string) (result []byte, resultErr error) {
	if path != runtimeConfigurationPath {
		return nil, errors.New("runtime configuration must use the fixed image path")
	}
	for current := filepath.Dir(path); ; current = filepath.Dir(current) {
		var stat unix.Stat_t
		if err := unix.Lstat(current, &stat); err != nil {
			return nil, err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != 0 || stat.Mode&022 != 0 {
			return nil, errors.New("runtime configuration ancestor is mutable")
		}
		if current == "/" {
			break
		}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "approved-application-config")
	defer func() {
		resultErr = errors.Join(resultErr, file.Close())
		if resultErr != nil {
			result = nil
		}
	}()
	var before, after unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return nil, err
	}
	if err := validateRuntimeConfigurationStat(before); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxRequestBytes+1))
	if err != nil || int64(len(raw)) != before.Size {
		return nil, errors.Join(errors.New("runtime configuration read changed"), err)
	}
	if err := unix.Fstat(fd, &after); err != nil {
		return nil, err
	}
	before.Atim, after.Atim = unix.Timespec{}, unix.Timespec{}
	if !reflect.DeepEqual(before, after) {
		return nil, errors.New("runtime configuration original changed during read")
	}
	return raw, nil
}

// validateRuntimeConfigurationStat rejects mutable/non-root or special inputs
// before any bytes are decoded, including mode bits that permit C modification.
func validateRuntimeConfigurationStat(stat unix.Stat_t) error {
	if stat.Mode != unix.S_IFREG|0444 || stat.Uid != 0 || stat.Gid != 0 || stat.Size <= 0 || stat.Size > maxRequestBytes {
		return errors.New("runtime configuration requires bounded root0444 original")
	}
	return nil
}

// runtimeSpoolParentFor accepts only the command tree handled by the runtime's
// closure-gated cleanup, before the reference application creates any directory.
func runtimeSpoolParentFor(path string) (string, error) {
	if path != runtimeSpoolParent+"/application" {
		return "", errors.New("runtime spool must use the fixed application directory")
	}
	return runtimeSpoolParent, nil
}

// validateRuntimeSpool binds the application's writable data to a fresh child
// below the root-prepared private leased-UID directory. The actual runtime
// separately owns and verifies the independent budgeted spool projection; this
// application permission check cannot authorize its source or quota lifecycle.
func validateRuntimeSpool(path string) error {
	parent, err := runtimeSpoolParentFor(path)
	if err != nil {
		return err
	}
	var stat unix.Stat_t
	if err := unix.Lstat(parent, &stat); err != nil {
		return err
	}
	if stat.Mode != unix.S_IFDIR|0700 || stat.Uid != uint32(os.Geteuid()) || stat.Gid != uint32(os.Getegid()) {
		return errors.New("runtime spool parent differs from leased identity")
	}
	return nil
}
