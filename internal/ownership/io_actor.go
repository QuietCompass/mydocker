package ownership

import "errors"

// IOActorBinding records the same-instance quota source, post-pivot root and
// private PID1 projections verified before the one controller effect. These
// digests cannot reconstruct a source or the original actor on reload.
type IOActorBinding struct {
	Incarnation            string `json:"incarnation"`
	BirthSHA256            string `json:"birth_sha256"`
	PinSHA256              string `json:"pin_sha256"`
	BundleSHA256           string `json:"bundle_sha256"`
	SnapshotSHA256         string `json:"snapshot_sha256"`
	OverlaySHA256          string `json:"overlay_sha256"`
	SourceCheckpointSHA256 string `json:"source_checkpoint_sha256"`
	RootMetadataSHA256     string `json:"root_metadata_sha256"`
	ProjectionSHA256       string `json:"projection_sha256"`
	RuntimeUUID            string `json:"runtime_filesystem_uuid"`
	RuntimeGeneration      uint32 `json:"runtime_generation"`
}

// Validate requires every original acquisition and the process-observed ext4 UUID.
func (binding IOActorBinding) Validate() error {
	for _, digest := range []string{binding.Incarnation, binding.BirthSHA256, binding.PinSHA256, binding.BundleSHA256, binding.SnapshotSHA256, binding.OverlaySHA256, binding.SourceCheckpointSHA256, binding.RootMetadataSHA256, binding.ProjectionSHA256} {
		if !validDigest(digest) {
			return errors.New("I/O actor lacks original source or projection evidence")
		}
	}
	if !isLowerHex(binding.RuntimeUUID, 32) {
		return errors.New("I/O actor runtime ext4 identity incomplete")
	}
	return nil
}

// UnmarshalJSON requires the actual observed generation even when it is zero.
func (binding *IOActorBinding) UnmarshalJSON(raw []byte) error {
	type wire IOActorBinding
	var value wire
	if err := decodeWorkspaceKernelJSON(raw, &value); err != nil {
		return err
	}
	*binding = IOActorBinding(value)
	return binding.Validate()
}
