package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	v1 "mydocker/api/runtime/v1"
)

// WatchEvents performs one bounded committed-event observation. Transport
// retries preserve selectors and carry no operation identity; callers explicitly
// issue a new watch after each returned page or empty timeout snapshot.
func (c *Client) WatchEvents(ctx context.Context, token v1.ResumeToken, limit, waitMilliseconds int) (v1.EventListResponse, error) {
	if ctx == nil {
		return v1.EventListResponse{}, errors.New("event watch context is nil")
	}
	after, err := v1.ParseResumeToken(token)
	if err != nil {
		return v1.EventListResponse{}, err
	}
	input := v1.WatchEventsRequest{AfterSequence: after, Limit: limit, WaitMilliseconds: waitMilliseconds}
	if err := input.Validate(); err != nil {
		return v1.EventListResponse{}, err
	}
	query := make(url.Values)
	if token != "" {
		query.Set("after", string(token))
	}
	query.Set("limit", strconv.Itoa(limit))
	query.Set("wait_ms", strconv.Itoa(waitMilliseconds))
	var response v1.EventListResponse
	err = c.doJSON(ctx, http.MethodGet, v1.BasePath+"/events/watch?"+query.Encode(), "", nil, &response)
	if err := ctx.Err(); err != nil {
		return v1.EventListResponse{}, err
	}
	if err != nil {
		return v1.EventListResponse{}, err
	}
	if err := validateEventResponse(token, limit, response); err != nil {
		return v1.EventListResponse{}, err
	}
	return response, nil
}
