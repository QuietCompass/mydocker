package server

import (
	"context"
	"net/http"
	"strconv"

	v1 "mydocker/api/runtime/v1"
)

// CapabilityService is an additive discovery boundary so existing v1 service implementations retain their original wire contracts.
type CapabilityService interface {
	Capabilities(context.Context, v1.RequestContext, v1.GetCapabilitiesRequest) (v1.CapabilitiesResponse, error)
}

// ContainerWaitService provides bounded observation without adding a lifecycle mutation or a durable subscription.
type ContainerWaitService interface {
	WaitContainer(context.Context, v1.RequestContext, v1.WaitContainerRequest) (v1.WaitContainerResponse, error)
}

// SandboxWaitService is an optional read-only route for one originating Sandbox creation.
type SandboxWaitService interface {
	WaitSandbox(context.Context, v1.RequestContext, v1.WaitSandboxRequest) (v1.WaitSandboxResponse, error)
}

// handleCapabilities validates discovery independently from Info and refuses to advertise absent optional wait, event watch, completion or quota routes.
func (s *Server) handleCapabilities(writer http.ResponseWriter, request *http.Request) error {
	if err := requireMethod(writer, request, http.MethodGet); err != nil {
		return err
	}
	if err := rejectUnknownQuery(request); err != nil {
		return err
	}
	if err := rejectReadBody(request); err != nil {
		return err
	}
	correlation, err := readRequestContext(request, false)
	if err != nil {
		return err
	}
	service, ok := s.service.(CapabilityService)
	if !ok {
		return v1.NewError(v1.CodeUnavailable, "capabilities", "capability discovery is not configured")
	}
	response, err := service.Capabilities(request.Context(), correlation, v1.GetCapabilitiesRequest{})
	if err != nil {
		return err
	}
	if err := response.Validate(); err != nil {
		return v1.WrapError(v1.CodeInternal, "capabilities", "service returned invalid capability discovery", false, err)
	}
	for _, capability := range response.Capabilities {
		if capability.Name == v1.CapabilityEventsWatch {
			if _, ok := s.service.(EventWatchService); !ok {
				return v1.NewError(v1.CodeInternal, "capabilities", "service advertised an unavailable event watch boundary")
			}
		}
		if capability.Name == v1.CapabilityQuotaLogsPage || capability.Name == v1.CapabilityQuotaLogsCompletion {
			if _, ok := s.service.(QuotaLogService); !ok {
				return v1.NewError(v1.CodeInternal, "capabilities", "service advertised an unavailable quota output boundary")
			}
		}
		if capability.Name == v1.CapabilityLogsCompletion {
			if _, ok := s.service.(LogCompletionService); !ok {
				return v1.NewError(v1.CodeInternal, "capabilities", "service advertised an unavailable log completion boundary")
			}
		}
		if capability.Name == v1.CapabilitySandboxWait {
			if _, ok := s.service.(SandboxWaitService); !ok {
				return v1.NewError(v1.CodeInternal, "capabilities", "service advertised an unavailable Sandbox wait boundary")
			}
		}
		if capability.Name == v1.CapabilityAttemptWait {
			if _, ok := s.service.(ContainerWaitService); !ok {
				return v1.NewError(v1.CodeInternal, "capabilities", "service advertised an unavailable wait boundary")
			}
		}
	}
	writeSuccess(writer, correlation, http.StatusOK, response)
	return nil
}

// handleWaitContainer accepts only an exact Attempt and canonical explicit millisecond budget; all responses remain body-bounded JSON reads.
func (s *Server) handleWaitContainer(writer http.ResponseWriter, request *http.Request, containerID string) error {
	if err := requireMethod(writer, request, http.MethodGet); err != nil {
		return err
	}
	if err := rejectUnknownQuery(request, "attempt_id", "wait_ms"); err != nil {
		return err
	}
	if err := rejectReadBody(request); err != nil {
		return err
	}
	correlation, err := readRequestContext(request, false)
	if err != nil {
		return err
	}
	milliseconds, err := observationWaitMilliseconds(request)
	if err != nil {
		return err
	}
	input := v1.WaitContainerRequest{ContainerID: containerID, AttemptID: request.URL.Query().Get("attempt_id"), WaitMilliseconds: milliseconds}
	if err := input.Validate(); err != nil {
		return err
	}
	service, ok := s.service.(ContainerWaitService)
	if !ok {
		return v1.NewError(v1.CodeUnavailable, "wait", "Container observation is not configured")
	}
	response, err := service.WaitContainer(request.Context(), correlation, input)
	if canceled := request.Context().Err(); canceled != nil {
		return canceled
	}
	if err != nil {
		return err
	}
	if err := response.Validate(); err != nil {
		return v1.WrapError(v1.CodeInternal, "wait", "service returned an invalid wait snapshot", false, err)
	}
	if response.Container.ID != input.ContainerID || response.Container.AttemptID != input.AttemptID {
		return v1.NewError(v1.CodeInternal, "wait", "service returned a different Container Attempt")
	}
	writeSuccess(writer, correlation, http.StatusOK, response)
	return nil
}

// handleWaitSandbox restricts the read to the original Create ID and checks the exact response before publication.
func (s *Server) handleWaitSandbox(writer http.ResponseWriter, request *http.Request, sandboxID string) error {
	if err := requireMethod(writer, request, http.MethodGet); err != nil {
		return err
	}
	if err := rejectUnknownQuery(request, "create_operation_id", "wait_ms"); err != nil {
		return err
	}
	if err := rejectReadBody(request); err != nil {
		return err
	}
	correlation, err := readRequestContext(request, false)
	if err != nil {
		return err
	}
	milliseconds, err := observationWaitMilliseconds(request)
	if err != nil {
		return err
	}
	input := v1.WaitSandboxRequest{SandboxID: sandboxID, CreateOperationID: request.URL.Query().Get("create_operation_id"), WaitMilliseconds: milliseconds}
	if err := input.Validate(); err != nil {
		return err
	}
	service, ok := s.service.(SandboxWaitService)
	if !ok {
		return v1.NewError(v1.CodeUnavailable, "wait", "Sandbox observation is not configured")
	}
	response, err := service.WaitSandbox(request.Context(), correlation, input)
	if canceled := request.Context().Err(); canceled != nil {
		return canceled
	}
	if err != nil {
		return err
	}
	if err := response.Validate(); err != nil {
		return v1.WrapError(v1.CodeInternal, "wait", "service returned an invalid wait snapshot", false, err)
	}
	if response.Sandbox.ID != input.SandboxID || response.CreateOperationID != input.CreateOperationID {
		return v1.NewError(v1.CodeInternal, "wait", "service returned a different Sandbox creation")
	}
	writeSuccess(writer, correlation, http.StatusOK, response)
	return nil
}

// observationWaitMilliseconds rejects omitted or noncanonical budgets for both resource wait routes.
func observationWaitMilliseconds(request *http.Request) (int, error) {
	value := request.URL.Query().Get("wait_ms")
	ms, err := strconv.Atoi(value)
	if err != nil || strconv.Itoa(ms) != value {
		return 0, v1.NewError(v1.CodeInvalidArgument, "wait_ms", "must be an explicit canonical integer from 0 through 10000")
	}
	return ms, nil
}
