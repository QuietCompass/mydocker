package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	v1 "mydocker/api/runtime/v1"
	clientapi "mydocker/pkg/client"
)

const m5StartAttemptMarker = "M5_START_ATTEMPT "
const m5StartPauseMarker = "M5_START_PAUSE "

// m5StartAttempt reuses the mutation envelope fields and adds the next bounded
// pause. The body hash covers the exact JSON request; route identity is separate.
type m5StartAttempt struct {
	m5DevptsKillAttempt
	PauseNanoseconds int64 `json:"pause_nanoseconds"`
}

// m5StartPause records a completed or interrupted pause, without implying that
// observing time or state completed the original Start operation.
type m5StartPause struct {
	AfterAttempt int    `json:"after_attempt"`
	OperationID  string `json:"operation_id"`
	ContainerID  string `json:"container_id"`
	Nanoseconds  int64  `json:"nanoseconds"`
	Error        string `json:"error"`
	ContextError string `json:"context_error"`
}

// startM5Container replays only a correlated retryable 503 from the exact Start
// request. Three calls and 1s/2s pauses share the original total context; neither
// Wait nor a state observation substitutes for a successful Start response.
func startM5Container(ctx context.Context, start func(context.Context, string, string) (v1.ContainerResponse, error), operationID, containerID string, logf func(string, ...any)) (v1.ContainerResponse, error) {
	return startM5ContainerWithPause(ctx, start, operationID, containerID, logf, pauseM5Start)
}

// pauseM5Start waits within the caller's existing deadline and never creates a
// fresh context, changes the operation, or polls an unrelated lifecycle read.
func pauseM5Start(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

// startM5ContainerWithPause permits deterministic tests to inject only elapsed
// time. Each actual mutation retains the original route/context and its complete
// remote error envelope. Failed pauses preserve the preceding call error too.
func startM5ContainerWithPause(ctx context.Context, start func(context.Context, string, string) (v1.ContainerResponse, error), operationID, containerID string, logf func(string, ...any), pause func(context.Context, time.Duration) error) (v1.ContainerResponse, error) {
	if ctx == nil || start == nil || logf == nil || pause == nil {
		return v1.ContainerResponse{}, errors.New("M5 Start retry requires context, client, evidence logger and pause")
	}
	if err := ctx.Err(); err != nil {
		return v1.ContainerResponse{}, err
	}
	if err := v1.ValidateOperationID(operationID); err != nil {
		return v1.ContainerResponse{}, err
	}
	request := v1.StartContainerRequest{ContainerID: containerID}
	if err := v1.ValidateResourceID("container_id", containerID); err != nil {
		return v1.ContainerResponse{}, err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return v1.ContainerResponse{}, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(payload))
	for attempt := 1; attempt <= 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return v1.ContainerResponse{}, err
		}
		response, callErr := start(ctx, operationID, containerID)
		contextErr := ctx.Err()
		again := attempt < 3 && contextErr == nil && retryM5MutationError(callErr, operationID)
		row := m5StartAttempt{m5DevptsKillAttempt: m5DevptsKillAttempt{SchemaVersion: 1, Attempt: attempt, OperationID: operationID, ContainerID: containerID, RequestSHA256: digest, Continue: again}}
		if again {
			row.PauseNanoseconds = int64(time.Duration(attempt) * time.Second)
		}
		if callErr != nil {
			row.ErrorCode, row.Error = string(clientapi.CodeOf(callErr)), callErr.Error()
			var remote *clientapi.RemoteError
			if errors.As(callErr, &remote) && remote != nil {
				envelope := remote.Envelope
				row.HTTPStatus, row.ErrorEnvelope = remote.StatusCode, &envelope
				row.ResponseRequestID, row.ResponseOperationID = envelope.RequestID, envelope.OperationID
			}
		}
		if contextErr != nil {
			row.ContextError = contextErr.Error()
		}
		raw, marshalErr := json.Marshal(row)
		if marshalErr != nil {
			return v1.ContainerResponse{}, errors.Join(callErr, contextErr, marshalErr)
		}
		logf("%s%s", m5StartAttemptMarker, raw)
		if err := ctx.Err(); err != nil {
			return v1.ContainerResponse{}, errors.Join(callErr, err)
		}
		if callErr == nil {
			return response, nil
		}
		if !again {
			return v1.ContainerResponse{}, callErr
		}
		pauseErr := pause(ctx, time.Duration(row.PauseNanoseconds))
		pauseRow := m5StartPause{AfterAttempt: attempt, OperationID: operationID, ContainerID: containerID, Nanoseconds: row.PauseNanoseconds}
		if pauseErr != nil {
			pauseRow.Error = pauseErr.Error()
		}
		if err := ctx.Err(); err != nil {
			pauseRow.ContextError = err.Error()
		}
		raw, marshalErr = json.Marshal(pauseRow)
		if marshalErr != nil {
			return v1.ContainerResponse{}, errors.Join(callErr, pauseErr, ctx.Err(), marshalErr)
		}
		logf("%s%s", m5StartPauseMarker, raw)
		if err := errors.Join(pauseErr, ctx.Err()); err != nil {
			return v1.ContainerResponse{}, errors.Join(callErr, err)
		}
	}
	return v1.ContainerResponse{}, errors.New("M5 Start retry bound exhausted")
}
