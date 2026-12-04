//go:build ignore

// This fixed native acceptance asset performs bounded direct I/O; it is not a
// runtime entry point or a benchmark. The guest prepares its exact static bytes.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"time"
)

type observation struct {
	Path       string `json:"path"`
	Flags      int    `json:"flags"`
	Device     uint64 `json:"device"`
	Inode      uint64 `json:"inode"`
	WriteBytes int    `json:"write_bytes"`
	WriteCalls int    `json:"write_calls"`
	ReadBytes  int    `json:"read_bytes"`
	ReadCalls  int    `json:"read_calls"`
	DataEqual  bool   `json:"data_equal"`
	Fsync      bool   `json:"fsync"`
	Closed     bool   `json:"closed"`
	Unmapped   bool   `json:"unmapped"`
	Error      string `json:"error"`
}

// exercise creates exactly one new file and accounts separately for every
// completed syscall. Short I/O, wrong bytes and cleanup errors remain failures.
func exercise(path string) (out observation) {
	out.Path = path
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_DIRECT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		out.Error = err.Error()
		return
	}
	fail := func(err error) {
		if err != nil {
			if out.Error != "" {
				out.Error += "; "
			}
			out.Error += err.Error()
		}
	}
	defer func() { err := syscall.Close(fd); out.Closed = err == nil; fail(err) }()
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0)
	if errno != 0 {
		fail(errno)
		return
	}
	out.Flags = int(flags)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		fail(err)
		return
	}
	out.Device = uint64(st.Dev)
	out.Inode = st.Ino
	buffer, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		fail(err)
		return
	}
	defer func() { err := syscall.Munmap(buffer); out.Unmapped = err == nil; fail(err) }()
	for index := range buffer {
		buffer[index] = byte(index % 251)
	}
	for n := 0; n < 16; n++ {
		count, err := syscall.Write(fd, buffer)
		out.WriteBytes += count
		out.WriteCalls++
		if err != nil || count != len(buffer) {
			fail(fmt.Errorf("write %d: count=%d error=%v", n, count, err))
			return
		}
	}
	if err := syscall.Fsync(fd); err != nil {
		fail(err)
		return
	}
	out.Fsync = true
	if offset, err := syscall.Seek(fd, 0, 0); err != nil || offset != 0 {
		fail(fmt.Errorf("seek=%d: %v", offset, err))
		return
	}
	for n := 0; n < 16; n++ {
		for i := range buffer {
			buffer[i] = 0
		}
		count, err := syscall.Read(fd, buffer)
		out.ReadBytes += count
		out.ReadCalls++
		if err != nil || count != len(buffer) {
			fail(fmt.Errorf("read %d: count=%d error=%v", n, count, err))
			return
		}
		for i, value := range buffer {
			if value != byte(i%251) {
				fail(fmt.Errorf("data mismatch at %d/%d", n, i))
				return
			}
		}
	}
	out.DataEqual = true
	return
}

// main emits one complete fixed result then stays alive for bounded read-only
// observations. Natural exit needs no signal escalation or native cleanup hook.
func main() {
	out := struct {
		Schema int           `json:"schema"`
		UID    int           `json:"uid"`
		GID    int           `json:"gid"`
		Files  []observation `json:"files"`
	}{Schema: 1, UID: os.Getuid(), GID: os.Getgid()}
	for _, path := range []string{"/data/io.bin", "/workspace/io.bin"} {
		out.Files = append(out.Files, exercise(path))
	}
	raw, err := json.Marshal(out)
	if err != nil {
		panic(err)
	}
	fmt.Printf("MYDOCKER_PUBLIC_IO=%s\n", raw)
	for _, file := range out.Files {
		if file.Error != "" {
			os.Exit(1)
		}
	}
	time.Sleep(90 * time.Second)
}
