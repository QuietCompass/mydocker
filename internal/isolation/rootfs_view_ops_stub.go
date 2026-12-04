//go:build !linux

package isolation

// symlinkAt refuses fixed-view mutation on unsupported platforms.
func (systemOps) symlinkAt(string, int, string) error { return ErrUnsupportedPlatform }

// readViewObject refuses to fabricate Linux descriptor or mount identity.
func (systemOps) readViewObject(int) (RootfsViewObjectIdentity, error) {
	return RootfsViewObjectIdentity{}, ErrUnsupportedPlatform
}

// privateDevptsMountFlags has no usable mount meaning off Linux.
func privateDevptsMountFlags() uintptr { return 0 }
