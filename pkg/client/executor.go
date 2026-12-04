package client

import (
	"bytes"
	"encoding/json"
	"errors"

	v1 "mydocker/api/runtime/v1"
)

// validateExecutorCreateResponse prevents a successful Create response from
// silently dropping or substituting the selected Executor and its immutable
// launch intent. Legacy requests retain their existing image-default behavior.
func validateExecutorCreateResponse(request v1.CreateContainerRequest, container v1.Container) error {
	if request.Process.Executor == nil && container.Spec.Process.Executor == nil {
		return nil
	}
	if request.Process.Executor == nil || container.Spec.Process.Executor == nil || request.ImageDigest != container.Spec.ImageDigest || container.Spec.RootFS != "" {
		return errors.New("CreateContainer response differs from requested Executor selection or image")
	}
	requested, err := json.Marshal(request.Process)
	if err != nil {
		return err
	}
	projected, err := json.Marshal(container.Spec.Process)
	if err != nil {
		return err
	}
	if !bytes.Equal(requested, projected) {
		return errors.New("CreateContainer response differs from the immutable Executor launch intent")
	}
	return nil
}
