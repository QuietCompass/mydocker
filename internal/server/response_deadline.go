package server

import (
	"net/http"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// responseDeadline starts one finite delivery budget when a response is ready.
// Handler cancellation remains independent: this does not extend lifecycle
// authority or make blocking host syscalls interruptible.
func (s *Server) responseDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		// net/http's initial deadline still protects pre-handler protocol
		// errors. Clear it before lifecycle work, not after it has expired.
		if err := http.NewResponseController(writer).SetWriteDeadline(time.Time{}); err != nil {
			panic(http.ErrAbortHandler)
		}
		bounded := &responseDeadlineWriter{ResponseWriter: writer, timeout: s.config.WriteTimeout}
		// A body read with Expect: 100-continue writes an interim response
		// inside net/http, bypassing this wrapper. v1 does not accept this
		// handshake; reject it without reading or executing the request.
		if len(request.Header.Values("Expect")) != 0 {
			setResponseHeaders(bounded)
			s.writeError(bounded, request, v1.NewError(v1.CodeInvalidArgument, "expect", "Expect is not supported by the v1 JSON API"), request.Header.Get(v1.HeaderOperationID))
			return
		}
		next.ServeHTTP(bounded, request)
	})
}

// responseDeadlineWriter arms only once, so repeated writes cannot extend a
// slow client's budget. Production net/http writers support the controller.
type responseDeadlineWriter struct {
	http.ResponseWriter
	timeout time.Duration
	armed   bool
}

// Unwrap preserves the original writer for standard-library response controls.
func (w *responseDeadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// arm installs the response budget before committing any headers. If a writer
// cannot enforce it, abort the HTTP exchange instead of emitting unbounded or
// misleading success; net/http handles ErrAbortHandler by closing the stream.
func (w *responseDeadlineWriter) arm() {
	if w.armed {
		return
	}
	if err := http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Now().Add(w.timeout)); err != nil {
		panic(http.ErrAbortHandler)
	}
	w.armed = true
}

// WriteHeader begins the fixed delivery window before an explicit status.
func (w *responseDeadlineWriter) WriteHeader(status int) {
	w.arm()
	w.ResponseWriter.WriteHeader(status)
}

// Write also handles implicit HTTP 200 without resetting a previously armed budget.
func (w *responseDeadlineWriter) Write(payload []byte) (int, error) {
	w.arm()
	return w.ResponseWriter.Write(payload)
}
