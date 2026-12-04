package domain

// AttemptRootfsViewSpec selects an immutable fixed mount view independently from process security policy.
type AttemptRootfsViewSpec struct {
	Profile string `json:"profile"`
}

// Clone preserves legacy nil and returns independent immutable view intent for aggregate and replay boundaries.
func (view *AttemptRootfsViewSpec) Clone() *AttemptRootfsViewSpec {
	if view == nil {
		return nil
	}
	copy := *view
	return &copy
}

// Validate rejects arbitrary mount options and unsupported revisions of the fixed private devpts view.
func (view AttemptRootfsViewSpec) Validate() error {
	if view.Profile != "private-devpts-v1" {
		return NewError(CodeInvalidArgument, "rootfs_view.profile", "must be private-devpts-v1")
	}
	return nil
}

// ValidateFor permits the new view only for explicitly restricted image-backed Attempts; nil retains the legacy rootfs contract.
func (view *AttemptRootfsViewSpec) ValidateFor(imageDigest, rootFS string, process ProcessSpec) error {
	if view == nil {
		return nil
	}
	if err := view.Validate(); err != nil {
		return err
	}
	if imageDigest == "" || rootFS != "" {
		return NewError(CodeInvalidArgument, "rootfs_view", "requires an image-backed Attempt")
	}
	if err := ValidateSHA256Digest("image_digest", imageDigest); err != nil {
		return err
	}
	if process.Security == nil || process.Security.Profile != "restricted-v1" {
		return NewError(CodeInvalidArgument, "rootfs_view", "requires explicit restricted-v1 execution security")
	}
	return process.Security.Validate()
}

// NewContainerAttemptWithRootfsView binds explicit view intent before persistence without changing the legacy constructor or claiming any mount effect.
func NewContainerAttemptWithRootfsView(sandbox Sandbox, containerID ContainerID, attemptID AttemptID, process ProcessSpec, imageDigest, rootFS string, view *AttemptRootfsViewSpec) (ContainerAttempt, error) {
	if err := view.ValidateFor(imageDigest, rootFS, process); err != nil {
		return ContainerAttempt{}, err
	}
	pair, err := NewContainerAttempt(sandbox, containerID, attemptID, process, imageDigest, rootFS)
	if err != nil {
		return ContainerAttempt{}, err
	}
	pair.Container.Spec.RootfsView = view.Clone()
	if err := pair.Validate(); err != nil {
		return ContainerAttempt{}, err
	}
	return pair, nil
}
