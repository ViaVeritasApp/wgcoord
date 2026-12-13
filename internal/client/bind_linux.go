package client

import (
	"os"
	"syscall"
)

func bindToDevice(fd uintptr, _, dev string) error {
	return os.NewSyscallError("bind to "+dev, syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev))
}
