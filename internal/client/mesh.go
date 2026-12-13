package client

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"syscall"

	"wgcoord/internal/config"
	"wgcoord/internal/wgctl"
)

// meshDevice is the live tunnel of a profile; replaced in tests.
var meshDevice = tunnelDevice

func tunnelDevice(cc *config.ClientConfig) (string, bool) {
	return wgctl.Tunnel(cc.Interface, cc.PublicKey)
}

// meshClient sends only through the tunnel device dev. The in-mesh URL is plain
// HTTP: without the binding, a tunnel that is down would let the request, and
// the token in it, follow the default route in cleartext. No proxy for the same
// reason, and no kept-alive connection to outlive the tunnel.
func meshClient(cc *config.ClientConfig, dev string) (*http.Client, error) {
	src, err := netip.ParseAddr(cc.Address)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{
		LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, 0)),
		ControlContext: func(_ context.Context, network, _ string, c syscall.RawConn) error {
			var bindErr error
			if err := c.Control(func(fd uintptr) { bindErr = bindToDevice(fd, network, dev) }); err != nil {
				return err
			}
			return bindErr
		},
	}
	return &http.Client{Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}}, nil
}
