// Package image imports a deliberately bounded OCI Image Layout subset and
// atomically publishes verified Image metadata through the durable state store.
package image

import (
	"errors"
	"fmt"

	"mydocker/internal/operation"
)

const (
	// FailureKindContentInvalid identifies a persisted descriptor, blob, diffID, or chain integrity failure.
	FailureKindContentInvalid = "content_invalid"
	// FailureKindImageUnavailable identifies a missing configured layout or local Image dependency.
	FailureKindImageUnavailable = "image_unavailable"
	// FailureKindConflict identifies a reference or active-operation collision.
	FailureKindConflict = "conflict"
	// FailureKindInternal identifies a persistence or implementation failure safe only for generic projection.
	FailureKindInternal = "internal"
)

var (
	// ErrInvalidLayout identifies malformed, ambiguous, or digest-inconsistent OCI layout input.
	ErrInvalidLayout = errors.New("invalid OCI image layout")
	// ErrUnsupportedMediaType identifies content outside the explicit M4A manifest/config/layer subset.
	ErrUnsupportedMediaType = errors.New("unsupported OCI media type")
	// ErrImageUnavailable identifies a missing or incomplete local Image publication.
	ErrImageUnavailable = errors.New("image is unavailable")
	// ErrReferenceConflict identifies a mutable reference already bound to another manifest digest.
	ErrReferenceConflict = errors.New("image reference conflict")
	// ErrUnsafeLayoutPath identifies a configured layout whose filesystem ownership or path cannot be proved.
	ErrUnsafeLayoutPath = errors.New("unsafe OCI layout path")
)

// OperationFailure reports the bounded terminal reason retained for an Image mutation replay.
type OperationFailure struct {
	Reason  operation.ReasonClass
	Kind    string
	Message string
	Cause   error
}

// Error returns a diagnostic message while callers use Reason for stable API classification.
func (failure *OperationFailure) Error() string {
	if failure == nil {
		return "<nil>"
	}
	return fmt.Sprintf("image operation failed (%s): %s", failure.Reason, failure.Message)
}

// Unwrap preserves a first-call implementation cause while replay remains defined by the persisted Kind and Reason.
func (failure *OperationFailure) Unwrap() error {
	if failure == nil {
		return nil
	}
	return failure.Cause
}
