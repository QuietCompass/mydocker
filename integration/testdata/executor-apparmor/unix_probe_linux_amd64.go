//go:build linux && amd64

package main

import (
	"errors"

	"golang.org/x/sys/unix"
)

// anonymousUnixFact preserves every attempted primitive in the intentionally
// unsupported IPC case. A denied creation, unattempted read or failed close may
// never stand in for a successful creation followed by communication denial.
type anonymousUnixFact struct {
	Case               string `json:"case"`
	SocketpairResult   int    `json:"socketpair_result"`
	SocketpairErrno    int    `json:"socketpair_errno"`
	WriteResult        int    `json:"write_result"`
	WriteErrno         int    `json:"write_errno"`
	ReverseWriteResult int    `json:"reverse_write_result"`
	ReverseWriteErrno  int    `json:"reverse_write_errno"`
	ReadAttempted      bool   `json:"read_attempted"`
	ReadResult         int    `json:"read_result"`
	ReadErrno          int    `json:"read_errno"`
	CloseFirstResult   int    `json:"close_first_result"`
	CloseFirstErrno    int    `json:"close_first_errno"`
	CloseSecondResult  int    `json:"close_second_result"`
	CloseSecondErrno   int    `json:"close_second_errno"`
	Pass               bool   `json:"pass"`
}

// validateAnonymousUnixFact accepts only the newly specified restricted behavior;
// it does not reinterpret any old compound-peer positive result as a pass.
func validateAnonymousUnixFact(fact anonymousUnixFact) error {
	if fact.Case != "anonymous-unix-restricted" || !fact.Pass ||
		fact.SocketpairResult != 0 || fact.SocketpairErrno != 0 ||
		fact.WriteResult != -1 || fact.WriteErrno != int(unix.EACCES) ||
		fact.ReverseWriteResult != -1 || fact.ReverseWriteErrno != int(unix.EACCES) ||
		!fact.ReadAttempted || fact.ReadResult != -1 || fact.ReadErrno != int(unix.EACCES) ||
		fact.CloseFirstResult != 0 || fact.CloseFirstErrno != 0 ||
		fact.CloseSecondResult != 0 || fact.CloseSecondErrno != 0 {
		return errors.New("anonymous Unix creation, bidirectional denial and release were not all observed")
	}
	return nil
}
