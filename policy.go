package wisp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"syscall"
)

// errBlocked is a destination the server's policy doesn't allow.
var errBlocked = errors.New("wisp: destination blocked")

// notPublic are the ranges besides the ones netip.Addr already knows
// (loopback, private, link-local, multicast, unspecified) that aren't the
// public internet: a client must not reach the server's own network, a
// cloud's metadata service, or these through a translation prefix.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64: can reach private IPv4
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("100::/64"),        // discard
	netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments, Teredo
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4: can embed private IPv4
}

// public reports whether a is an address on the public internet.
func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// dial opens a TCP connection to host:port if the server's policy allows
// it. The address is checked after DNS, as it is dialled, so a name that
// resolves to a private address is refused like the address itself.
func (s *Server) dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if len(s.Ports) > 0 && !slices.Contains(s.Ports, port) {
		return nil, errBlocked
	}
	d := net.Dialer{Timeout: s.dialTimeout()}
	if !s.AllowPrivate {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !public(ap.Addr()) {
				return errBlocked
			}
			return nil
		}
	}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

// closeReason is the CLOSE reason for a failed dial.
func closeReason(err error) byte {
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, errBlocked):
		return ReasonBlocked
	case errors.As(err, &dnsErr):
		return ReasonUnreachable
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return ReasonTimeout
	case errors.Is(err, syscall.ECONNREFUSED):
		return ReasonRefused
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return ReasonUnreachable
	}
	return ReasonNetwork
}
