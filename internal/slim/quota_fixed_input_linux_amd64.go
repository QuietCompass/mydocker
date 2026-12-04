//go:build mydocker_rootful && linux && amd64

package slim

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const quotaFixedInputLimit = 512 << 10
const quotaFixedInputSeals = unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_EXEC

// quotaFixedInputOriginal keeps every observation on the same owned descriptor.
// The tagged caller supplies the inherited fd3; tests inject observation faults.
type quotaFixedInputOriginal interface {
	io.ReaderAt
	stat() (unix.Stat_t, error)
	seals() (int, error)
	close() error
}

// systemQuotaFixedInput retains one os.File; reading never seeks its shared OFD.
type systemQuotaFixedInput struct{ *os.File }

// stat observes the original descriptor without reopening a pathname.
func (input systemQuotaFixedInput) stat() (value unix.Stat_t, err error) {
	err = unix.Fstat(int(input.Fd()), &value)
	return value, err
}

// seals reads the actual kernel seal set before any configuration bytes.
func (input systemQuotaFixedInput) seals() (int, error) {
	return unix.FcntlInt(input.Fd(), unix.F_GET_SEALS, 0)
}

// close consumes this owned descriptor once, including when Linux reports error.
func (input systemQuotaFixedInput) close() error { return input.Close() }

// readQuotaFixedInputBytes uses offset-zero ReadAt without changing the shared
// producer/child OFD cursor. A short read or oversized claimed extent is an error.
func readQuotaFixedInputBytes(reader io.ReaderAt, size int64) ([]byte, error) {
	if size <= 0 || size > quotaFixedInputLimit {
		return nil, errors.New("quota native input size invalid")
	}
	raw, err := io.ReadAll(io.NewSectionReader(reader, 0, size))
	if err != nil || int64(len(raw)) != size {
		return nil, errors.Join(errors.New("quota native input short or failed read"), err)
	}
	return raw, nil
}

// readQuotaFixedSealedInput consumes one private anonymous original and applies
// the existing bootstrap reader's inode/owner/exact-seals contract. The actual
// quota PID1 caller always requires UID 0; tests may bind their own real UID.
// All errors, including its single Close, discard bytes rather than authorizing E.
func readQuotaFixedSealedInput(input quotaFixedInputOriginal, ownerUID uint32) (raw []byte, result error) {
	defer func() {
		result = errors.Join(result, input.close())
		if result != nil {
			raw = nil
		}
	}()
	before, err := input.stat()
	if err != nil {
		return nil, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07777 != 0600 || before.Uid != ownerUID || before.Nlink != 0 || before.Size <= 0 || before.Size > quotaFixedInputLimit {
		return nil, errors.New("quota native input must be a private bounded anonymous owner file")
	}
	seals, err := input.seals()
	if err != nil || seals != quotaFixedInputSeals {
		return nil, errors.Join(errors.New("quota native original input seals differ"), err)
	}
	raw, err = readQuotaFixedInputBytes(input, before.Size)
	if err != nil {
		return nil, err
	}
	after, err := input.stat()
	if err != nil {
		return nil, err
	}
	if before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode || before.Uid != after.Uid || before.Gid != after.Gid || before.Nlink != after.Nlink || before.Size != after.Size {
		return nil, errors.New("quota native input original metadata changed")
	}
	return raw, nil
}
