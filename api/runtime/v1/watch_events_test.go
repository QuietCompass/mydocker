package v1

import (
	"errors"
	"math"
	"testing"
)

// TestWatchEventsRequestBounds pins inclusive read budgets and the existing
// full-width event token range without introducing a persistence schema change.
func TestWatchEventsRequestBounds(t *testing.T) {
	for _, input := range []WatchEventsRequest{
		{Limit: 1}, {AfterSequence: 1, Limit: 500, WaitMilliseconds: 10000},
		{AfterSequence: math.MaxUint64, Limit: 100, WaitMilliseconds: 1},
	} {
		if err := input.Validate(); err != nil {
			t.Fatalf("valid request %#v: %v", input, err)
		}
		if sequence, err := ParseResumeToken(NewResumeToken(input.AfterSequence)); err != nil || sequence != input.AfterSequence {
			t.Fatalf("sequence lost token compatibility: %d %v", sequence, err)
		}
	}
	for _, input := range []WatchEventsRequest{{Limit: 0}, {Limit: -1}, {Limit: 501}, {Limit: 1, WaitMilliseconds: -1}, {Limit: 1, WaitMilliseconds: 10001}} {
		var apiError *Error
		if err := input.Validate(); !errors.As(err, &apiError) || apiError.Code != CodeInvalidArgument {
			t.Fatalf("invalid request %#v returned %v", input, err)
		}
	}
	if CapabilityEventsWatch != "events.watch" {
		t.Fatal("watch discovery identity changed")
	}
}
