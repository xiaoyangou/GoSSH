//go:build linux

package testssh

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

func ioctl(fd uintptr, request uintptr, value unsafe.Pointer) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(value))
	if e != 0 {
		return e
	}
	return nil
}
func openPTY(cols, rows uint16) (*os.File, *os.File, error) {
	f, e := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0600)
	if e != nil {
		return nil, nil, e
	}
	var unlock int32
	if e = ioctl(f.Fd(), syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); e != nil {
		f.Close()
		return nil, nil, e
	}
	var number uint32
	if e = ioctl(f.Fd(), syscall.TIOCGPTN, unsafe.Pointer(&number)); e != nil {
		f.Close()
		return nil, nil, e
	}
	slave, e := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0600)
	if e != nil {
		f.Close()
		return nil, nil, e
	}
	if e = resizePTY(f, cols, rows); e != nil {
		f.Close()
		slave.Close()
		return nil, nil, e
	}
	return f, slave, nil
}
func resizePTY(f *os.File, cols, rows uint16) error {
	size := [4]uint16{rows, cols, 0, 0}
	return ioctl(f.Fd(), syscall.TIOCSWINSZ, unsafe.Pointer(&size))
}
