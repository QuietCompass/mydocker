package v1

// AttemptRootfsViewSpec selects one immutable fixed mount profile; it is separate from process security and does not expose mount options.
type AttemptRootfsViewSpec struct {
	Profile string `json:"profile"`
}

// ValidateFor accepts private devpts only on explicitly restricted image-backed Attempts, while nil preserves the original v1 behavior.
func (view *AttemptRootfsViewSpec) ValidateFor(imageDigest, rootFS string, process ProcessSpec) error {
	if view == nil {
		return nil
	}
	if view.Profile != "private-devpts-v1" {
		return NewError(CodeInvalidArgument, "rootfs_view.profile", "must be private-devpts-v1")
	}
	if imageDigest == "" || rootFS != "" {
		return NewError(CodeInvalidArgument, "rootfs_view", "requires an image-backed Attempt")
	}
	if err := ValidateImageDigest("image_digest", imageDigest); err != nil {
		return err
	}
	if process.Security == nil || process.Security.Profile != "restricted-v1" {
		return NewError(CodeInvalidArgument, "rootfs_view", "requires explicit restricted-v1 execution security")
	}
	return process.Security.Validate()
}
