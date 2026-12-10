// Package ipacl allows or denies requests by caller IP, with a separate
// allowlist per path prefix.
//
// The ACL is set with the ipACL flag: entries separated by ';', each a path
// prefix, a space, and a comma separated list of IPs and CIDR networks. In an
// iniflags config file use one line per path with the {;} multiline key:
//
//	ipACL{;} = / 127.0.0.1,::1
//	ipACL{;} = /dataset 10.0.0.0/8,::1
//	ipACL{;} = /dataset/pim 127.0.0.1
//
// A request uses the entry with the longest path prefix matching its path,
// on path segment boundaries ("/dataset" matches "/dataset" and
// "/dataset/x", not "/datasets"). A path with no matching entry is denied,
// and so is an entry with an empty IP list.
//
// Behind the trusted reverse proxy (X-Trust matches the PROXY_PASS
// environment variable) the caller IP is taken from X-Real-IP; otherwise it
// is the TCP peer's address.
package ipacl

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"

	"github.com/valyala/fasthttp"
)

// DefaultACL allows loopback and private addresses, including their
// IPv4-mapped IPv6 forms, on every path.
const DefaultACL = "/ " +
	"127.0.0.0/8,::1/128," +
	"10.0.0.0/8,172.16.0.0/12,192.168.0.0/16," +
	"fc00::/7," +
	"::ffff:127.0.0.0/104,::ffff:10.0.0.0/104,::ffff:172.16.0.0/108,::ffff:192.168.0.0/112"

var ipACL = flag.String("ipACL", DefaultACL, "Per-path IP allowlists: ';' separated entries of '<path prefix> <comma separated IPs and CIDRs>'. "+
	"In an ini file use one 'ipACL{;} = <path> <ips>' line per path. Requests to paths with no matching entry are denied.")

const (
	headerTrust  = "X-Trust"
	headerRealIP = "X-Real-IP"
	// proxyKeyEnv holds the key shared with the reverse proxy, as in
	// mtls/server. Unset means X-Real-IP is never trusted.
	proxyKeyEnv = "PROXY_PASS"
)

// ErrNotInitialized is returned by Allowed before Init succeeded.
var ErrNotInitialized = errors.New("ipacl: Init not called")

type ipVerifier struct {
	// acls maps path prefix -> allowed networks (single IPs as /32 or /128).
	acls map[string][]netip.Prefix
	// proxyKeyHash is the SHA-256 of the proxy key; nil if unset.
	proxyKeyHash []byte
}

var ipVer atomic.Pointer[ipVerifier]

// Init parses the ipACL flag and reads the proxy key from PROXY_PASS. Call it
// after flags are parsed. It may be called again to reload; requests in
// flight keep using the previous ACL.
func Init() error {
	v, err := newIPVerifier(*ipACL, os.Getenv(proxyKeyEnv))
	if err != nil {
		return err
	}
	ipVer.Store(v)
	return nil
}

func newIPVerifier(acl, proxyKey string) (*ipVerifier, error) {
	acls, err := parseACL(acl)
	if err != nil {
		return nil, err
	}

	v := &ipVerifier{acls: acls}
	if proxyKey != "" {
		h := sha256.Sum256([]byte(proxyKey))
		v.proxyKeyHash = h[:]
	}
	return v, nil
}

// parseACL parses "<path> <ip>,<cidr>,...;<path> ...".
func parseACL(s string) (map[string][]netip.Prefix, error) {
	acls := make(map[string][]netip.Prefix)

	for entry := range strings.SplitSeq(s, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}

		path, list, _ := strings.Cut(entry, " ")
		if !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("ipacl: entry %q: path must start with /", entry)
		}
		if _, dup := acls[path]; dup {
			return nil, fmt.Errorf("ipacl: duplicate path %q", path)
		}

		var nets []netip.Prefix
		for item := range strings.SplitSeq(list, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			p, err := parseNet(item)
			if err != nil {
				return nil, fmt.Errorf("ipacl: path %q: %w", path, err)
			}
			nets = append(nets, p)
		}
		acls[path] = nets
	}

	if len(acls) == 0 {
		return nil, errors.New("ipacl: no entries")
	}
	return acls, nil
}

// parseNet parses an IP ("10.1.2.3", "::1") or a CIDR ("10.0.0.0/8").
func parseNet(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}

	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("zoned address %q not supported", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Allowed reports whether the request's caller IP is allowed for its path.
// The caller IP is X-Real-IP when X-Trust matches the proxy key and X-Real-IP
// is a valid IP, else the TCP peer address.
func Allowed(ctx *fasthttp.RequestCtx) (bool, error) {
	v := ipVer.Load()
	if v == nil {
		return false, ErrNotInitialized
	}

	ip, ok := v.proxiedIP(ctx)
	if !ok {
		var valid bool
		ip, valid = netip.AddrFromSlice(ctx.RemoteIP())
		if !valid {
			return false, fmt.Errorf("ipacl: invalid remote address %v", ctx.RemoteAddr())
		}
	}

	return v.allowed(ip, string(ctx.Path()))
}

// proxiedIP returns X-Real-IP if the request comes from the trusted proxy.
func (v *ipVerifier) proxiedIP(ctx *fasthttp.RequestCtx) (netip.Addr, bool) {
	if v.proxyKeyHash == nil {
		return netip.Addr{}, false
	}

	trust := ctx.Request.Header.Peek(headerTrust)
	if len(trust) == 0 {
		return netip.Addr{}, false
	}

	// Compare fixed-length hashes in constant time, so neither the key's
	// contents nor its length leak through timing.
	got := sha256.Sum256(trust)
	if subtle.ConstantTimeCompare(got[:], v.proxyKeyHash) != 1 {
		return netip.Addr{}, false
	}

	ip, err := netip.ParseAddr(strings.TrimSpace(string(ctx.Request.Header.Peek(headerRealIP))))
	if err != nil {
		return netip.Addr{}, false
	}
	return ip, true
}

// allowed checks ip against the ACL of the longest path prefix matching path.
func (v *ipVerifier) allowed(ip netip.Addr, path string) (bool, error) {
	var (
		acl     []netip.Prefix
		matched = -1
	)
	for p, nets := range v.acls {
		if len(p) > matched && pathHasPrefix(path, p) {
			acl, matched = nets, len(p)
		}
	}

	if matched < 0 {
		return false, nil
	}

	for _, candidate := range ipForms(ip) {
		for _, n := range acl {
			if n.Contains(candidate) {
				return true, nil
			}
		}
	}
	return false, nil
}

// pathHasPrefix reports whether prefix matches path on a segment boundary.
func pathHasPrefix(path, prefix string) bool {
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	return len(path) == len(prefix) || strings.HasSuffix(prefix, "/") || path[len(prefix)] == '/'
}

// ipForms returns ip in the forms an ACL entry may be written in: an IPv4
// address also matches its IPv4-mapped IPv6 form and vice versa, so
// "10.0.0.0/8" and "::ffff:10.0.0.0/104" both match either.
func ipForms(ip netip.Addr) []netip.Addr {
	ip = ip.WithZone("").Unmap()
	if ip.Is4() {
		return []netip.Addr{ip, netip.AddrFrom16(ip.As16())}
	}
	return []netip.Addr{ip}
}
