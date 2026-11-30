package fetch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"syscall"
	"time"
)

// maxRedirects is how many redirects one download follows.
const maxRedirects = 5

// notPublic are the ranges, beyond the ones netip names, that are not on the
// public internet: this network, shared address space (CGNAT), IETF protocol
// assignments, benchmarking, reserved and broadcast.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// nat64 is the well-known NAT64 prefix: its addresses carry an IPv4 address
// in their last four bytes, which is the one that is reached.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Public says whether ip is an address on the public internet: not loopback,
// unspecified, private (RFC 1918, ULA), link-local (which holds cloud
// metadata services), multicast or one of the reserved ranges, also in its
// IPv4-mapped and NAT64 forms.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte(b[12:]))
	}
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// ErrNotPublic is returned for a download whose address is not on the public
// internet (Public), unless the Fetcher was made WithPrivateNetworks.
var ErrNotPublic = errors.New("fetch: the address is not on the public internet")

// newClient is the Fetcher's own client. URLs come from certificates and
// submissions, which anyone can make: unless private is set, every
// connection is checked at the address actually dialed - after DNS, on every
// redirect - so a URL cannot reach the machine itself or its network. A proxy
// from the environment (HTTPS_PROXY, HTTP_PROXY) is dialed as such; the
// target is then the proxy's to judge.
func newClient(private bool) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if !private {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: %s", ErrNotPublic, address)
			}
			if !Public(ap.Addr()) {
				return fmt.Errorf("%w: %s", ErrNotPublic, ap.Addr())
			}
			return nil
		}
	}
	plain := &net.Dialer{Timeout: 10 * time.Second}
	var proxies sync.Map // host:port of the proxies the environment named
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = func(r *http.Request) (*url.URL, error) {
		u, err := http.ProxyFromEnvironment(r)
		if u != nil {
			proxies.Store(hostPort(u), true)
		}
		return u, err
	}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if _, ok := proxies.Load(address); ok {
			return plain.DialContext(ctx, network, address)
		}
		return dialer.DialContext(ctx, network, address)
	}
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("fetch: more than %d redirects", maxRedirects)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("fetch: a redirect to scheme %q", req.URL.Scheme)
			}
			return nil
		},
	}
}

// hostPort is u's host:port, the port the scheme's when u has none.
func hostPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return net.JoinHostPort(u.Hostname(), p)
	}
	port := "80"
	if u.Scheme == "https" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}
