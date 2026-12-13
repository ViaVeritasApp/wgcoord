// Package valid holds strict validators for values that get rendered into a
// WireGuard config file or used as command/path arguments, so untrusted input
// can't inject extra directives or escape a directory.
package valid

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// EndpointNone is the endpoint-override value meaning "program no endpoint at
// all", leaving the peer dial-out-only: WireGuard then learns its address from
// the peer's own handshake instead of a configured one.
const EndpointNone = "-"

// EndpointHost validates a bare host/IP for a WireGuard Endpoint. IP literals
// (v4/v6) are accepted as-is; otherwise only DNS hostname characters are
// allowed. It rejects empty values and anything with whitespace, control
// characters, ':' or newlines — which is what prevents config-file injection.
func EndpointHost(h string) error {
	if h == "" {
		return fmt.Errorf("endpoint host is empty")
	}
	if len(h) > 253 {
		return fmt.Errorf("endpoint host too long")
	}
	if a, err := netip.ParseAddr(h); err == nil {
		if a.Zone() != "" { // a zone may hold any text, and means nothing to another host
			return fmt.Errorf("endpoint host %q must not carry an IPv6 zone", h)
		}
		return nil // valid IPv4/IPv6 literal
	}
	for _, r := range h {
		if r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		return fmt.Errorf("invalid endpoint host %q", h)
	}
	return nil
}

// EndpointOverride validates a locally-pinned peer endpoint: a bare host (the
// advertised port is kept), an explicit host:port, or EndpointNone. IPv6 with a
// port must be bracketed, exactly as WireGuard wants it.
func EndpointOverride(v string) error {
	if v == EndpointNone {
		return nil
	}
	host := v
	if h, p, err := net.SplitHostPort(v); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid endpoint port %q", p)
		}
		host = h
	}
	return EndpointHost(host)
}

// CIDR validates s as an IPv4/IPv6 network in CIDR notation and returns its
// canonical masked form (host bits cleared), e.g. "10.12.1.5/24" -> "10.12.1.0/24".
// It backs the extra routes advertised in a peer's AllowedIPs, so the value must
// be safe to render into a wg config: ParsePrefix rejects any whitespace,
// control characters, or stray directives, and a bare host address (no mask) is
// rejected so a /32 must be spelled out.
func CIDR(s string) (string, error) {
	s = strings.TrimSpace(s)
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("invalid route %q (want a CIDR like 10.12.0.0/24): %w", s, err)
	}
	return p.Masked().String(), nil
}

// InterfaceName validates a WireGuard/Linux interface name: 1-15 chars, no path
// separators or other surprises.
func InterfaceName(n string) error {
	if n == "" || len(n) > 15 {
		return fmt.Errorf("interface name must be 1-15 characters")
	}
	for _, r := range n {
		if r == '_' || r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		return fmt.Errorf("invalid interface name %q", n)
	}
	if n == "." || n == ".." {
		return fmt.Errorf("invalid interface name %q", n)
	}
	return nil
}

// HasControlChars reports whether s contains any CR/LF/other control character —
// a last-line defense before writing a value into a config file.
func HasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\t\x00")
}
