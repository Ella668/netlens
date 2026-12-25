//go:build darwin

package netdiag

import (
	"context"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"
)

const (
	// macOS <netinet/in.h> IP_BOUND_IF = 25, <netinet6/in6.h> IPV6_BOUND_IF = 125
	ipBoundIF   = 25
	ipv6BoundIF = 125
)

// PhysicalDialer returns a net.Dialer pinned directly to the given physical interface (e.g., en0),
// bypassing utun/TUN routing tables, and optionally using a direct physical DNS resolver so Fake-IP
// DNS servers on utun interfaces cannot poison direct physical probes.
func PhysicalDialer(ifName string, timeout time.Duration, directDNSServer string) *net.Dialer {
	iface, err := net.InterfaceByName(ifName)
	var ifIdx int
	if err == nil && iface != nil {
		ifIdx = iface.Index
	}

	ctrl := func(network, address string, c syscall.RawConn) error {
		if ifIdx <= 0 {
			return nil
		}
		if host, _, splitErr := net.SplitHostPort(address); splitErr == nil {
			if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || strings.EqualFold(host, "localhost") {
				return nil
			}
		}
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			switch network {
			case "tcp6", "udp6":
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6BoundIF, ifIdx)
			default:
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIF, ifIdx)
			}
		}); err != nil {
			return err
		}
		return sockErr
	}

	d := &net.Dialer{
		Timeout: timeout,
		Control: ctrl,
	}

	if directDNSServer != "" {
		dnsTarget := net.JoinHostPort(directDNSServer, "53")
		dnsDialer := &net.Dialer{
			Timeout: 3 * time.Second,
			Control: ctrl,
		}
		d.Resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				return dnsDialer.DialContext(ctx, "udp4", dnsTarget)
			},
		}
	}

	return d
}

// PhysicalListenConfig returns a net.ListenConfig bound directly to the given physical interface (e.g., en0).
func PhysicalListenConfig(ifName string) net.ListenConfig {
	iface, err := net.InterfaceByName(ifName)
	var ifIdx int
	if err == nil && iface != nil {
		ifIdx = iface.Index
	}
	return net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			if ifIdx <= 0 {
				return nil
			}
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIF, ifIdx)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
}

// PhysicalHTTPClient returns an HTTP client bound to the physical interface with Proxy explicitly disabled.
func PhysicalHTTPClient(ifName string, timeout time.Duration, directDNSServer string) *http.Client {
	if directDNSServer == "" {
		directDNSServer = "223.5.5.5"
	}
	dialer := PhysicalDialer(ifName, timeout, directDNSServer)
	tr := &http.Transport{
		Proxy:               nil, // never consult HTTP_PROXY/HTTPS_PROXY env vars
		DialContext:         dialer.DialContext,
		ForceAttemptHTTP2:   true,
		DisableKeepAlives:   true,
		MaxIdleConns:        0,
		IdleConnTimeout:     1 * time.Second,
		TLSHandshakeTimeout: timeout,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func closeHTTPClient(client *http.Client) {
	if client == nil {
		return
	}
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}
