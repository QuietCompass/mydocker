package shim

import (
	"errors"

	"mydocker/internal/logstore"
)

// LogAppender is the append-only workload output boundary implemented by logstore.Store.
type LogAppender interface {
	// Append durably adds bytes to the selected globally ordered Attempt stream.
	Append(logstore.Stream, []byte) (logstore.Frame, error)
}

// LogConsumer accepts deliberate quota discard without turning a drained pipe into an I/O error.
type LogConsumer interface {
	Consume(logstore.Stream, []byte) (logstore.ConsumeResult, error)
}

// LogWriter adapts one injected durable stream to the io.Writer expected by os/exec.
type LogWriter struct {
	store  LogAppender
	stream logstore.Stream
}

// NewLogWriter binds one stdout or stderr writer to an injected Attempt log store.
func NewLogWriter(store LogAppender, stream logstore.Stream) (*LogWriter, error) {
	if store == nil {
		return nil, errors.New("shim log appender must not be nil")
	}
	if !stream.Valid() {
		return nil, errors.New("shim log writer requires stdout or stderr")
	}
	return &LogWriter{store: store, stream: stream}, nil
}

// Write reports all bytes consumed after durable retention or an explicit durable quota marker.
// Real storage errors remain errors so the existing child-drain qualification fails closed.
func (writer *LogWriter) Write(payload []byte) (int, error) {
	if len(payload) == 0 {
		return 0, nil
	}
	if consumer, ok := writer.store.(LogConsumer); ok {
		result, err := consumer.Consume(writer.stream, payload)
		if result.Consumed < 0 || result.Consumed > len(payload) || result.StoredBytes > uint64(result.Consumed) || result.DroppedBytes != uint64(result.Consumed)-result.StoredBytes || (result.DroppedBytes > 0 && !result.Truncated) {
			return 0, errors.New("output consumer returned invalid byte accounting")
		}
		if err == nil && result.Consumed != len(payload) {
			return result.Consumed, errors.New("output consumer returned an incomplete successful write")
		}
		return result.Consumed, err
	}
	if _, err := writer.store.Append(writer.stream, append([]byte(nil), payload...)); err != nil {
		return 0, err
	}
	return len(payload), nil
}
