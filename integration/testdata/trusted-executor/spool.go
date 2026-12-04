package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
)

// frameDigest binds payload, ordering and owner in one canonical checksum without self-reference.
func frameDigest(f frame) string {
	f.SHA256 = ""
	data, _ := json.Marshal(f)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// encodeFrame accounts for actual JSON/base64/newline bytes in both command and executor spool budgets.
func encodeFrame(f frame) []byte {
	f.SHA256 = frameDigest(f)
	data, _ := json.Marshal(f)
	return append(data, '\n')
}

// appendOutputLocked retains one shared ordered prefix and continues exact dropped-byte accounting afterwards.
func (e *executor) appendOutputLocked(c *command, stream string, data []byte) {
	counts := &c.snapshot.Stdout
	if stream == "stderr" {
		counts = &c.snapshot.Stderr
	} else if stream == "pty" {
		counts = &c.snapshot.PTY
	}
	counts.Sequence++
	counts.ObservedBytes += uint64(len(data))
	c.snapshot.ObservedCursor++
	retained := 0
	defer func() {
		counts.RetainedBytes += uint64(retained)
		counts.DroppedBytes += uint64(len(data) - retained)
	}()
	if c.snapshot.Truncated || c.snapshot.OutputError != "" {
		return
	}
	budget := c.outputLimit - c.snapshot.SpoolBytes
	if remaining := e.config.SpoolLimitBytes - e.spool; remaining < budget {
		budget = remaining
	}
	f := frame{Owner: e.owner, CommandID: c.snapshot.CommandID, Cursor: c.snapshot.ObservedCursor, Stream: stream, Sequence: counts.Sequence}
	low, high := 0, len(data)
	for low < high {
		middle := (low + high + 1) / 2
		f.Data = data[:middle]
		if int64(len(encodeFrame(f))) <= budget {
			low = middle
		} else {
			high = middle - 1
		}
	}
	if low < len(data) {
		c.snapshot.Truncated = true
	}
	if low == 0 {
		return
	}
	f.Data = data[:low]
	encoded := encodeFrame(f)
	offset := c.snapshot.SpoolBytes
	n, err := c.file.Write(encoded)
	e.spool += int64(n)
	c.snapshot.SpoolBytes += int64(n)
	_, _ = c.digest.Write(encoded[:n])
	if err != nil || n != len(encoded) {
		c.snapshot.OutputError = fmt.Sprintf("spool write incomplete: wrote %d of %d bytes: %v", n, len(encoded), err)
		return
	}
	retained = low
	c.indices = append(c.indices, frameIndex{offset: offset, length: n})
	c.snapshot.FinalCursor = f.Cursor
}

// attachLocked reads retained frames by byte offset and verifies each before returning any page.
func (e *executor) attachLocked(r request, c *command, result response) response {
	if c.snapshot.State == "cleaned" {
		return e.reply(r, "gone", "explicit Clean removed this command's raw output; CommandID remains consumed")
	}
	if r.After > c.snapshot.FinalCursor {
		result.Code, result.Message = "resume_gap", "cursor exceeds the retained prefix; inspect observed cursor and dropped counts"
		return result
	}
	result.NextCursor = r.After
	for cursor := r.After; cursor < uint64(len(c.indices)) && len(result.Frames) < r.Limit; cursor++ {
		index := c.indices[cursor]
		data := make([]byte, index.length)
		if c.file == nil {
			return e.reply(r, "unavailable", "spool descriptor is no longer open")
		}
		if _, err := c.file.ReadAt(data, index.offset); err != nil {
			return e.reply(r, "corrupt", "retained frame could not be read completely")
		}
		var f frame
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&f); err != nil {
			return e.reply(r, "corrupt", "retained frame is malformed")
		}
		var extra any
		streamValid := c.snapshot.IOMode == "pty" && f.Stream == "pty" || c.snapshot.IOMode == "pipe" && (f.Stream == "stdout" || f.Stream == "stderr")
		if err := decoder.Decode(&extra); err != io.EOF || f.Owner != e.owner || f.CommandID != r.CommandID || f.Cursor != cursor+1 || !streamValid || f.Sequence == 0 || len(f.Data) == 0 || f.SHA256 != frameDigest(f) {
			return e.reply(r, "corrupt", "retained frame failed owner, sequence or checksum validation")
		}
		result.Frames = append(result.Frames, f)
		result.NextCursor = f.Cursor
	}
	result.HasMore = result.NextCursor < c.snapshot.FinalCursor
	return result
}
