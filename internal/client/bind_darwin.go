package client

import (
	"net"
	"os"
	"syscall"
)

func bindToDevice(fd uintptr, network, dev string) error {
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return err
	}
	level, opt := syscall.IPPROTO_IP, syscall.IP_BOUND_IF
	if network == "tcp6" {
		level, opt = syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF
	}
	return os.NewSyscallError("bind to "+dev, syscall.SetsockoptInt(int(fd), level, opt, ifi.Index))
}
