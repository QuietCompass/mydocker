package v1

// CapabilityEventsWatch identifies revision 1 of bounded committed-event observation.
const CapabilityEventsWatch = "events.watch"

// WatchEventsRequest observes the next retained event page without creating a
// subscription or operation. Zero after selects the earliest retained suffix;
// every uint64 sequence has the same range as the existing resume-token format.
type WatchEventsRequest struct {
	AfterSequence    uint64 `json:"-"`
	Limit            int    `json:"-"`
	WaitMilliseconds int    `json:"-"`
}

// Validate bounds one read and its waiting budget before state or transport
// access; zero wait requests an immediate snapshot with ordinary paging rules.
func (request WatchEventsRequest) Validate() error {
	if request.Limit < 1 || request.Limit > 500 {
		return NewError(CodeInvalidArgument, "limit", "must be from 1 through 500")
	}
	if request.WaitMilliseconds < 0 || request.WaitMilliseconds > MaximumWaitMilliseconds {
		return NewError(CodeInvalidArgument, "wait_ms", "must be from 0 through 10000")
	}
	return nil
}
