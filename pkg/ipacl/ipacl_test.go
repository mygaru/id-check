package ipacl

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/valyala/fasthttp"
)

func TestDefaultACL(t *testing.T) {
	v, err := newIPVerifier(DefaultACL, "")
	if err != nil {
		t.Fatal(err)
	}

	for ip, want := range map[string]bool{
		"127.0.0.1":          true,
		"127.255.0.9":        true,
		"::1":                true,
		"10.1.2.3":           true,
		"172.16.0.1":         true,
		"172.31.255.255":     true,
		"172.32.0.1":         false,
		"192.168.1.1":        true,
		"fd00::1":            true,
		"::ffff:10.1.2.3":    true,
		"::ffff:192.168.0.1": true,
		"::ffff:8.8.8.8":     false,
		"8.8.8.8":            false,
		"2001:db8::1":        false,
		"fe80::1":            false,
	} {
		got, err := v.allowed(netip.MustParseAddr(ip), "/anything")
		if err != nil || got != want {
			t.Errorf("%s: got %t, %v; want %t", ip, got, err, want)
		}
	}
}

func TestPerPathACL(t *testing.T) {
	v, err := newIPVerifier("/ 127.0.0.1,::1; /dataset 10.0.0.0/8 ;/dataset/pim 10.0.0.1;/closed", "")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		ip, path string
		want     bool
	}{
		{"127.0.0.1", "/", true},
		{"127.0.0.1", "/other", true},
		{"10.0.0.5", "/other", false},
		// /dataset: longest match wins over /.
		{"10.0.0.5", "/dataset", true},
		{"10.0.0.5", "/dataset/x", true},
		{"127.0.0.1", "/dataset", false},
		// Segment boundary: /datasets is not under /dataset.
		{"127.0.0.1", "/datasets", true},
		{"10.0.0.5", "/datasets", false},
		// /dataset/pim: only 10.0.0.1.
		{"10.0.0.1", "/dataset/pim", true},
		{"10.0.0.1", "/dataset/pim/a", true},
		{"10.0.0.5", "/dataset/pim", false},
		// Empty list denies everyone.
		{"127.0.0.1", "/closed", false},
	}
	for _, tc := range cases {
		got, err := v.allowed(netip.MustParseAddr(tc.ip), tc.path)
		if err != nil || got != tc.want {
			t.Errorf("%s %s: got %t, %v; want %t", tc.ip, tc.path, got, err, tc.want)
		}
	}
}

func TestNoMatchingPathDenied(t *testing.T) {
	v, err := newIPVerifier("/dataset 127.0.0.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := v.allowed(netip.MustParseAddr("127.0.0.1"), "/other"); ok {
		t.Fatal("path without ACL entry must be denied")
	}
}

func TestParseACLErrors(t *testing.T) {
	for name, acl := range map[string]string{
		"empty":     "",
		"no slash":  "dataset 127.0.0.1",
		"bad ip":    "/ 300.0.0.1",
		"bad cidr":  "/ 10.0.0.0/33",
		"duplicate": "/a 127.0.0.1;/a ::1",
		"zoned":     "/ fe80::1%eth0",
	} {
		if _, err := newIPVerifier(acl, ""); err == nil {
			t.Errorf("%s: want error for %q", name, acl)
		}
	}
}

func reqCtx(remote, path string, headers map[string]string) *fasthttp.RequestCtx {
	var req fasthttp.Request
	req.SetRequestURI(path)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	ctx := &fasthttp.RequestCtx{}
	ctx.Init(&req, &net.TCPAddr{IP: net.ParseIP(remote), Port: 1234}, nil)
	return ctx
}

func TestAllowed(t *testing.T) {
	ipVer.Store(nil)
	if _, err := Allowed(reqCtx("127.0.0.1", "/", nil)); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("want ErrNotInitialized, got %v", err)
	}

	v, err := newIPVerifier("/ 10.0.0.0/8", "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	ipVer.Store(v)
	t.Cleanup(func() { ipVer.Store(nil) })

	cases := []struct {
		name    string
		remote  string
		headers map[string]string
		want    bool
	}{
		{"direct allowed", "10.1.1.1", nil, true},
		{"direct denied", "8.8.8.8", nil, false},
		{"trusted proxy, X-Real-IP used", "8.8.8.8", map[string]string{headerTrust: "s3cret", headerRealIP: "10.2.2.2"}, true},
		{"trusted proxy, denied X-Real-IP", "10.1.1.1", map[string]string{headerTrust: "s3cret", headerRealIP: "8.8.4.4"}, false},
		{"wrong key, X-Real-IP ignored", "8.8.8.8", map[string]string{headerTrust: "nope", headerRealIP: "10.2.2.2"}, false},
		{"no key, X-Real-IP ignored", "8.8.8.8", map[string]string{headerRealIP: "10.2.2.2"}, false},
		{"bad X-Real-IP, falls back to peer", "10.1.1.1", map[string]string{headerTrust: "s3cret", headerRealIP: "garbage"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Allowed(reqCtx(tc.remote, "/x", tc.headers))
			if err != nil || got != tc.want {
				t.Fatalf("got %t, %v; want %t", got, err, tc.want)
			}
		})
	}
}

func TestAllowedIgnoresProxyHeadersWithoutKey(t *testing.T) {
	v, err := newIPVerifier("/ 10.0.0.0/8", "")
	if err != nil {
		t.Fatal(err)
	}
	ipVer.Store(v)
	t.Cleanup(func() { ipVer.Store(nil) })

	ok, err := Allowed(reqCtx("8.8.8.8", "/", map[string]string{headerTrust: "", headerRealIP: "10.2.2.2"}))
	if err != nil || ok {
		t.Fatalf("got %t, %v; want denied", ok, err)
	}
}
