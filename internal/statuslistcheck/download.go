package statuslistcheck

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
)

// Limits of one status list download. At 2 bits per entry, maxListBytes
// holds a list of 64 million credentials.
const (
	fetchTimeout     = 10 * time.Second
	maxRedirects     = 3
	maxResponseBytes = 4 << 20
	maxListBytes     = 16 << 20
)

var (
	errURINotAllowed    = errors.New("only an absolute https URI is allowed")
	errAddressNotPublic = errors.New("the host does not have a public address")
	errTooManyRedirects = errors.New("too many redirects")
	errTooLarge         = errors.New("larger than the maximum size")
)

// httpClient fetches status lists; its calls are child spans of the
// verification that needs them.
var httpClient = newHTTPClient(isPublic, nil)

// newHTTPClient returns a client that connects only to addresses allowed
// accepts, and follows only redirects to https.
//
// The address is checked in the dialer, after the name is resolved and for
// the address the connection is about to use: a check of the name before
// the request could get a different DNS answer. Each redirect goes through
// the same dialer. The transport uses no proxy, because the dialer would
// then see the address of the proxy.
func newHTTPClient(allowed func(netip.Addr) bool, tlsConfig *tls.Config) *http.Client {
	dialer := &net.Dialer{
		Timeout: fetchTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			target, err := netip.ParseAddrPort(address)
			if err != nil || !allowed(target.Addr()) {
				return errAddressNotPublic
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: fetchTimeout,
		Transport: telemetry.Transport(&http.Transport{
			DialContext:         dialer.DialContext,
			TLSClientConfig:     tlsConfig,
			TLSHandshakeTimeout: fetchTimeout,
			IdleConnTimeout:     90 * time.Second,
			ForceAttemptHTTP2:   true,
		}),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return errTooManyRedirects
			}
			return checkURI(req.URL)
		},
	}
}

func checkURI(u *url.URL) error {
	if u.Scheme != "https" || u.Hostname() == "" {
		return errURINotAllowed
	}
	return nil
}

// notPublic lists the special-purpose ranges (IANA registries) that
// netip.Addr has no predicate for.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // this network
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space
	netip.MustParsePrefix("192.0.0.0/24"),    // protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, broadcast
	netip.MustParsePrefix("2001::/23"),       // protocol assignments, Teredo
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4, embeds an IPv4 address
}

// globalIPv6 is the only IPv6 range with public unicast addresses.
var globalIPv6 = netip.MustParsePrefix("2000::/3")

func isPublic(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	if addr.Is6() && !globalIPv6.Contains(addr) {
		return false
	}
	for _, prefix := range notPublic {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// readLimited reads r to its end, or fails when it has more than limit bytes.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", errTooLarge, limit)
	}
	return data, nil
}
