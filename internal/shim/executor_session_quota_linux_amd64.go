//go:build linux && amd64

package shim

import (
	"bytes"
	"errors"
	"io"

	"golang.org/x/sys/unix"
)

const executorSessionQuotaPath = "/workspace/data/quota-fixed-command"

// executorQuotaOps permits pure failures around the fixed C file operation;
// the real caller always uses the exact protected mount's constant pathname.
type executorQuotaOps interface {
	open() (int, error)
	stat(int) (unix.Stat_t, error)
	write(int, []byte) (int, error)
	sync(int) error
	read(int, []byte) (int, error)
	close(int) error
	uid() uint32
	gid() uint32
}

// writeExecutorSessionQuota performs a one-shot fixed write/read/close. It
// neither adopts a foreign existing file nor reports success before Close.
// The external original overlay owner independently checks project accounting.
func writeExecutorSessionQuota(ops executorQuotaOps) (result error) {
	fd, err := ops.open()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, ops.close(fd)) }()
	before, err := ops.stat(fd)
	if err != nil {
		return err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07777 != 0600 || before.Uid != ops.uid() || before.Gid != ops.gid() || before.Nlink != 1 || before.Size != 0 {
		return errors.New("fixed quota file initial identity differs")
	}
	want := bytes.Repeat([]byte{0x5a}, 4096)
	if n, err := ops.write(fd, want); err != nil || n != len(want) {
		return errors.Join(io.ErrShortWrite, err)
	}
	if err := ops.sync(fd); err != nil {
		return err
	}
	actual := make([]byte, len(want))
	if n, err := ops.read(fd, actual); err != nil || n != len(actual) {
		return errors.Join(io.ErrUnexpectedEOF, err)
	}
	if !bytes.Equal(want, actual) {
		return errors.New("fixed quota file readback differs")
	}
	after, err := ops.stat(fd)
	if err != nil {
		return err
	}
	if after.Dev != before.Dev || after.Ino != before.Ino || after.Mode != before.Mode || after.Uid != before.Uid || after.Gid != before.Gid || after.Nlink != 1 || after.Size != 4096 {
		return errors.New("fixed quota file final identity differs")
	}
	return nil
}

// linuxExecutorQuotaOps performs no path selection or retry outside the fixed
// command; each effect is directly returned to its exclusive owner.
type linuxExecutorQuotaOps struct{}

// open refuses an existing file or final symlink at the fixed overlay path.
func (linuxExecutorQuotaOps) open() (int, error) {
	return unix.Open(executorSessionQuotaPath, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
}

// stat reads only the opened original, never a substituted named object.
func (linuxExecutorQuotaOps) stat(fd int) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstat(fd, &st)
	return st, err
}

// write performs one exact bounded write without retrying a partial effect.
func (linuxExecutorQuotaOps) write(fd int, data []byte) (int, error) { return unix.Write(fd, data) }

// sync requires the actual file synchronization result before readback.
func (linuxExecutorQuotaOps) sync(fd int) error { return unix.Fsync(fd) }

// read compares original bytes without modifying the writer's current offset.
func (linuxExecutorQuotaOps) read(fd int, data []byte) (int, error) { return unix.Pread(fd, data, 0) }

// close consumes the one original descriptor even if the kernel returns error.
func (linuxExecutorQuotaOps) close(fd int) error { return unix.Close(fd) }

// uid uses the actual reduced C identity already checked by root admission.
func (linuxExecutorQuotaOps) uid() uint32 { return uint32(unix.Geteuid()) }

// gid binds the created file to C's independently reduced effective group.
func (linuxExecutorQuotaOps) gid() uint32 { return uint32(unix.Getegid()) }
