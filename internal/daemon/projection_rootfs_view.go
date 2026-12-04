package daemon

import (
	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
)

// rootfsViewToDomain copies explicit immutable view intent without defaulting legacy nil or sharing public memory.
func rootfsViewToDomain(view *v1.AttemptRootfsViewSpec) *domain.AttemptRootfsViewSpec {
	if view == nil {
		return nil
	}
	return &domain.AttemptRootfsViewSpec{Profile: view.Profile}
}

// projectRootfsView returns only the public profile identity without exposing effective mount options or owner evidence.
func projectRootfsView(view *domain.AttemptRootfsViewSpec) *v1.AttemptRootfsViewSpec {
	if view == nil {
		return nil
	}
	return &v1.AttemptRootfsViewSpec{Profile: view.Profile}
}
