package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	networkpkg "mydocker/internal/network"
	"mydocker/internal/strictjson"
)

const networkConfigSchemaVersion uint32 = 1
const maxNetworkConfigBytes int64 = 1 << 20
const maxNetworkConfigurations = 64

// networkConfigDocument is the complete immutable daemon-startup catalog wire
// format; schema changes require an explicit new version and loader branch.
type networkConfigDocument struct {
	SchemaVersion uint32              `json:"schema_version"`
	Networks      []networkpkg.Config `json:"networks"`
}

// loadNetworkConfigs securely reads one catalog owned by the daemon's
// effective user, then validates the complete topology before returning it.
func loadNetworkConfigs(path string) ([]networkpkg.Config, error) {
	return loadNetworkConfigsForOwner(path, uint32(os.Geteuid()))
}

// loadNetworkConfigsForOwner provides an explicit owner boundary so tests can
// verify fail-closed ownership handling without requiring privilege changes.
func loadNetworkConfigsForOwner(path string, expectedUID uint32) ([]networkpkg.Config, error) {
	if err := validateConfiguredPath("network-config", path); err != nil {
		return nil, err
	}
	handle, before, err := openNetworkConfig(path, expectedUID)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	if before.Size() < 0 || before.Size() > maxNetworkConfigBytes {
		return nil, fmt.Errorf("network-config exceeds the %d-byte limit", maxNetworkConfigBytes)
	}
	payload, err := io.ReadAll(io.LimitReader(handle, maxNetworkConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read network-config: %w", err)
	}
	if int64(len(payload)) > maxNetworkConfigBytes {
		return nil, fmt.Errorf("network-config exceeds the %d-byte limit", maxNetworkConfigBytes)
	}
	after, err := handle.Stat()
	if err != nil {
		return nil, fmt.Errorf("reinspect network-config: %w", err)
	}
	if err := validateNetworkConfigFileInfo(after, expectedUID); err != nil {
		return nil, err
	}
	beforeStat := before.Sys().(*syscall.Stat_t)
	afterStat := after.Sys().(*syscall.Stat_t)
	if !os.SameFile(before, after) || before.Size() != after.Size() || before.Size() != int64(len(payload)) ||
		beforeStat.Mtim != afterStat.Mtim || beforeStat.Ctim != afterStat.Ctim {
		return nil, errors.New("network-config changed while it was being read")
	}
	var document networkConfigDocument
	if err := strictjson.Decode(payload, &document); err != nil {
		return nil, fmt.Errorf("decode network-config: %w", err)
	}
	if document.SchemaVersion != networkConfigSchemaVersion {
		return nil, fmt.Errorf("network-config schema_version must be %d", networkConfigSchemaVersion)
	}
	if len(document.Networks) == 0 {
		return nil, errors.New("network-config must contain at least one network")
	}
	if len(document.Networks) > maxNetworkConfigurations {
		return nil, fmt.Errorf("network-config contains more than %d networks", maxNetworkConfigurations)
	}
	if _, err := networkpkg.NewCatalog(document.Networks...); err != nil {
		return nil, fmt.Errorf("validate network-config catalog: %w", err)
	}
	configs := make([]networkpkg.Config, len(document.Networks))
	for index := range document.Networks {
		configs[index] = document.Networks[index].Clone()
	}
	return configs, nil
}

// openNetworkConfig walks every absolute path component through retained
// directory descriptors, rejects symlinks, and validates the opened file's
// immutable owner-controlled identity before any bytes are interpreted.
func openNetworkConfig(path string, expectedUID uint32) (*os.File, os.FileInfo, error) {
	components := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	currentFD, err := unix.Open(string(filepath.Separator), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open network-config path root: %w", err)
	}
	for index, component := range components {
		if component == "" || component == "." || component == ".." || strings.ContainsRune(component, '\x00') {
			_ = unix.Close(currentFD)
			return nil, nil, errors.New("network-config contains an invalid path component")
		}
		flags := unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
		if index == len(components)-1 {
			flags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
		}
		nextFD, openErr := unix.Openat(currentFD, component, flags, 0)
		closeErr := unix.Close(currentFD)
		if openErr != nil {
			return nil, nil, fmt.Errorf("open network-config without symlinks: %w", openErr)
		}
		if closeErr != nil {
			_ = unix.Close(nextFD)
			return nil, nil, fmt.Errorf("close traversed network-config directory: %w", closeErr)
		}
		currentFD = nextFD
	}
	handle := os.NewFile(uintptr(currentFD), path)
	if handle == nil {
		_ = unix.Close(currentFD)
		return nil, nil, errors.New("adopt opened network-config descriptor")
	}
	info, err := handle.Stat()
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("inspect network-config: %w", err), handle.Close())
	}
	if err := validateNetworkConfigFileInfo(info, expectedUID); err != nil {
		return nil, nil, errors.Join(err, handle.Close())
	}
	return handle, info, nil
}

// validateNetworkConfigFileInfo requires a regular file controlled by the
// expected daemon UID and rejects every group/world write or special mode bit.
func validateNetworkConfigFileInfo(info os.FileInfo, expectedUID uint32) error {
	if info == nil {
		return errors.New("network-config file metadata is unavailable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("network-config owner metadata is unavailable")
	}
	if !info.Mode().IsRegular() || stat.Uid != expectedUID || info.Mode().Perm()&0o022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("network-config must be a uid %d owner-controlled regular file without special bits", expectedUID)
	}
	return nil
}
