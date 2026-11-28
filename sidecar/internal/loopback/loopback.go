// SPDX-License-Identifier: Apache-2.0

// Package loopback checks that an address is a loopback address and binds the
// sidecar's local interface on the loopback interface only.
package loopback

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"syscall"
)

// ErrNotLoopback is the refusal of an address that is not a loopback address.
var ErrNotLoopback = errors.New("not a loopback address")

// Host reports whether host, a name or an IP literal, is a loopback address:
// `localhost`, an address of 127.0.0.0/8 or `::1`. An unspecified address (`0.0.0.0`,
// `::`) and a name that is not `localhost` are not.
func Host(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// HostPort checks a `host:port` whose host is a loopback address and whose port is
// 0 to 65535, and returns the host and the port.
func HostPort(addr string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(addr)
	if err != nil {
		return "", "", fmt.Errorf("%q is not host:port", addr)
	}
	if n, perr := strconv.Atoi(port); perr != nil || n < 0 || n > 65535 {
		return "", "", fmt.Errorf("%q has no valid port", addr)
	}
	if !Host(host) {
		return "", "", fmt.Errorf("%q: %w", addr, ErrNotLoopback)
	}
	return host, port, nil
}

// BaseURL reads the address of the connector's own code, either `host:port` or an
// `http` URL with a loopback host and, optionally, a path, and returns the URL without
// a trailing slash. The code runs on the same machine, so the call is plain HTTP.
func BaseURL(addr string) (string, error) {
	if !strings.Contains(addr, "://") {
		addr = "http://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not an address", addr)
	}
	if u.Scheme != "http" {
		return "", fmt.Errorf("%q: the connector's code is called over plain http on the loopback interface", addr)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q carries user information, a query or a fragment", addr)
	}
	if !Host(u.Hostname()) {
		return "", fmt.Errorf("%q: %w", addr, ErrNotLoopback)
	}
	if u.Port() == "" {
		return "", fmt.Errorf("%q has no port", addr)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// Listen binds the port of addr on 127.0.0.1 and on ::1 and on no other address, and
// returns the listeners. The host of addr only has to be a loopback address; the
// interface is bound on both loopback addresses whichever it is. A machine with no
// IPv6 loopback binds 127.0.0.1 alone. With port 0 both listeners share the port the
// first one was given.
func Listen(addr string) ([]net.Listener, error) {
	_, port, err := HostPort(addr)
	if err != nil {
		return nil, err
	}
	first, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return nil, err
	}
	_, bound, _ := net.SplitHostPort(first.Addr().String())
	lns := []net.Listener{first}
	second, err := net.Listen("tcp6", net.JoinHostPort("::1", bound))
	switch {
	case err == nil:
		lns = append(lns, second)
	case unavailable(err):
	default:
		_ = first.Close()
		return nil, err
	}
	return lns, nil
}

// unavailable reports whether err says the machine has no IPv6 loopback.
func unavailable(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT) ||
		errors.Is(err, syscall.EPROTONOSUPPORT)
}
