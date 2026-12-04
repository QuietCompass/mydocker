package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// TestWatchEventsClientRetriesTransportLoss preserves the exact cursor, limit
// and wait across connection loss while issuing fresh transport correlation.
func TestWatchEventsClientRetriesTransportLoss(t *testing.T) {
	for _, loss := range []string{"connection", "body"} {
		t.Run(loss, func(t *testing.T) {
			var paths, ids []string
			token := v1.NewResumeToken(40)
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				paths = append(paths, request.URL.RequestURI())
				ids = append(ids, request.Header.Get(v1.HeaderRequestID))
				if request.Method != "GET" || request.URL.Path != "/v1/events/watch" || request.Header.Get(v1.HeaderOperationID) != "" || request.URL.Query().Get("after") != string(token) || request.URL.Query().Get("limit") != "2" || request.URL.Query().Get("wait_ms") != "10000" || len(request.URL.Query()) != 3 {
					t.Fatalf("wrong watch transport: %s %#v", request.URL, request.Header)
				}
				page := v1.EventListResponse{Events: []v1.Event{validClientEvent(41)}, NextResumeToken: v1.NewResumeToken(41)}
				if len(paths) == 1 {
					if loss == "connection" {
						return nil, io.ErrUnexpectedEOF
					}
					response := successfulResponse(t, request, 200, page)
					response.Body = failingReadCloser{}
					return response, nil
				}
				return successfulResponse(t, request, 200, page), nil
			})
			issued := 0
			client := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, transport, func() (string, error) { issued++; return fmt.Sprintf("request-%d", issued), nil })
			page, err := client.WatchEvents(context.Background(), token, 2, 10000)
			if err != nil || len(page.Events) != 1 || len(paths) != 2 || paths[0] != paths[1] || ids[0] == ids[1] {
				t.Fatalf("page=%#v err=%v paths=%v ids=%v", page, err, paths, ids)
			}
		})
	}
}

// TestWatchEventsClientRejectsInvalidInputs ensures missing context, malformed
// cursors and out-of-range budgets fail locally without transport requests.
func TestWatchEventsClientRejectsInvalidInputs(t *testing.T) {
	client := newWithTransport(Config{Timeout: time.Second, MaxResponseBytes: 8192}, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid watch reached transport")
		return nil, nil
	}), func() (string, error) { return "request", nil })
	if _, err := client.WatchEvents(nil, "", 1, 0); err == nil {
		t.Fatal("nil context accepted")
	}
	for _, input := range []struct {
		token       v1.ResumeToken
		limit, wait int
	}{{"invalid", 1, 0}, {"", 0, 0}, {"", 501, 0}, {"", 1, -1}, {"", 1, 10001}} {
		if _, err := client.WatchEvents(context.Background(), input.token, input.limit, input.wait); err == nil {
			t.Fatalf("invalid input accepted: %#v", input)
		}
	}
}

// TestWatchEventsClientRejectsMaliciousPagesWithoutRetry binds every complete
// server response to the original cursor and propagates resume-gap unchanged.
func TestWatchEventsClientRejectsMaliciousPagesWithoutRetry(t *testing.T) {
	for _, scenario := range []string{"dto", "oversized", "gap", "overlap", "token", "empty-token", "short-more", "resume-gap"} {
		t.Run(scenario, func(t *testing.T) {
			calls := 0
			client := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				page := v1.EventListResponse{Events: []v1.Event{validClientEvent(41)}, NextResumeToken: v1.NewResumeToken(41)}
				switch scenario {
				case "dto":
					page.Events[0].OperationID = ""
				case "oversized":
					page.Events = append(page.Events, validClientEvent(42), validClientEvent(43))
					page.NextResumeToken = v1.NewResumeToken(43)
				case "gap":
					page.Events[0].Sequence, page.NextResumeToken = 42, v1.NewResumeToken(42)
				case "overlap":
					page.Events[0].Sequence, page.NextResumeToken = 40, v1.NewResumeToken(40)
				case "token":
					page.NextResumeToken = v1.NewResumeToken(42)
				case "empty-token":
					page.Events = []v1.Event{}
				case "short-more":
					page.HasMore = true
				case "resume-gap":
					return successfulResponse(t, request, v1.HTTPStatus(v1.CodeResumeGap), v1.ErrorEnvelope{RequestID: request.Header.Get(v1.HeaderRequestID), Error: v1.ErrorDetail{Code: v1.CodeResumeGap, Field: "after", Message: "cursor is no longer retained"}}), nil
				}
				return successfulResponse(t, request, 200, page), nil
			}), func() (string, error) { return "request", nil })
			_, err := client.WatchEvents(context.Background(), v1.NewResumeToken(40), 2, 0)
			if err == nil || calls != 1 {
				t.Fatalf("semantic failure retried or accepted: %v calls=%d", err, calls)
			}
			if scenario == "resume-gap" {
				var remote *RemoteError
				if !errors.As(err, &remote) || remote.Envelope.Error.Code != v1.CodeResumeGap || remote.Envelope.Error.Retryable {
					t.Fatalf("resume-gap contract changed: %v", err)
				}
			}
		})
	}
}

// TestWatchEventsClientEmptyInitialTimeout keeps an empty cursor stable and
// explicitly sends zero wait without creating a durable operation identity.
func TestWatchEventsClientEmptyInitialTimeout(t *testing.T) {
	client := newWithTransport(Config{Timeout: time.Second, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Query().Get("wait_ms") != "0" || request.URL.Query().Has("after") || request.Header.Get(v1.HeaderOperationID) != "" {
			t.Fatalf("wrong immediate initial watch: %s", request.URL)
		}
		return successfulResponse(t, request, 200, v1.EventListResponse{Events: []v1.Event{}}), nil
	}), func() (string, error) { return "request", nil })
	page, err := client.WatchEvents(context.Background(), "", 1, 0)
	if err != nil || len(page.Events) != 0 || page.NextResumeToken != "" || page.HasMore {
		t.Fatalf("empty initial timeout=%#v %v", page, err)
	}
}

// TestWatchEventsClientCancellationWins prevents retries and late successful
// or malformed responses from overriding the caller's canceled observation.
func TestWatchEventsClientCancellationWins(t *testing.T) {
	for _, scenario := range []string{"transport", "success", "malformed"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			client := newWithTransport(Config{Timeout: time.Second, TransportRetries: 3, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				cancel()
				if scenario == "transport" {
					return nil, request.Context().Err()
				}
				page := v1.EventListResponse{Events: []v1.Event{}}
				if scenario == "malformed" {
					page.NextResumeToken = "invalid"
				}
				return successfulResponse(t, request, 200, page), nil
			}), func() (string, error) { return "request", nil })
			_, err := client.WatchEvents(ctx, "", 1, 10000)
			if !errors.Is(err, context.Canceled) || calls != 1 {
				t.Fatalf("cancel=%v calls=%d", err, calls)
			}
		})
	}
}
