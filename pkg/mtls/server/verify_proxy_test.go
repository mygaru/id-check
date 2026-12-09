package server

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
)

const testProxyKey = "s3cret"

func proxyHeader(cn string, serial int64, notAfter time.Time) string {
	return url.QueryEscape(fmt.Sprintf(
		`Subject="C=UA,O=myGaru,CN=%s";Issuer="O=myGaru,CN=myGaru Signinig A2";SerialNumber="%d";NB="%d";NA="%d";SAN="%s"`,
		cn, serial, time.Now().Add(-time.Hour).Unix(), notAfter.Unix(), cn))
}

func newReqCtx(headers map[string]string) *fasthttp.RequestCtx {
	var req fasthttp.Request
	req.SetRequestURI("/x")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	ctx := &fasthttp.RequestCtx{}
	ctx.Init(&req, &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1234}, nil)
	return ctx
}

func TestVerifyCertViaProxy(t *testing.T) {
	withFakeReputation(t, map[int64]string{1: CertStatusGood, 2: CertStatusRevoked})

	v, err := newClientVerifier("p1", testProxyKey)
	if err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)

	t.Run("valid", func(t *testing.T) {
		ctx := newReqCtx(map[string]string{
			headerTrust:          testProxyKey,
			headerClientCertInfo: proxyHeader("p1", 1, future),
		})
		cn, err := v.VerifyCertViaProxy(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if cn != "p1" {
			t.Fatalf("cn = %q, want p1", cn)
		}
	})

	notProxied := map[string]map[string]string{
		"no X-Trust":    {headerClientCertInfo: proxyHeader("p1", 1, future)},
		"wrong X-Trust": {headerTrust: "nope", headerClientCertInfo: proxyHeader("p1", 1, future)},
		"key prefix":    {headerTrust: testProxyKey[:3], headerClientCertInfo: proxyHeader("p1", 1, future)},
	}
	for name, h := range notProxied {
		t.Run(name, func(t *testing.T) {
			if _, err := v.VerifyCertViaProxy(newReqCtx(h)); !errors.Is(err, ErrNotProxied) {
				t.Fatalf("want ErrNotProxied, got %v", err)
			}
		})
	}

	rejected := map[string]map[string]string{
		"no cert header": {headerTrust: testProxyKey},
		"bad cert":       {headerTrust: testProxyKey, headerClientCertInfo: "garbage"},
		"not in ACL":     {headerTrust: testProxyKey, headerClientCertInfo: proxyHeader("p2", 1, future)},
		"revoked":        {headerTrust: testProxyKey, headerClientCertInfo: proxyHeader("p1", 2, future)},
	}
	for name, h := range rejected {
		t.Run(name, func(t *testing.T) {
			_, err := v.VerifyCertViaProxy(newReqCtx(h))
			if err == nil || errors.Is(err, ErrNotProxied) {
				t.Fatalf("want rejection, got %v", err)
			}
		})
	}
}

func TestVerifyCertViaProxyWithoutKey(t *testing.T) {
	v, err := newClientVerifier("", "")
	if err != nil {
		t.Fatal(err)
	}
	// With no key configured, even an empty X-Trust must not be trusted.
	for _, trust := range []string{"", "anything"} {
		ctx := newReqCtx(map[string]string{headerTrust: trust, headerClientCertInfo: proxyHeader("p1", 1, time.Now().Add(time.Hour))})
		if _, err := v.VerifyCertViaProxy(ctx); !errors.Is(err, ErrNotProxied) {
			t.Fatalf("X-Trust=%q: want ErrNotProxied, got %v", trust, err)
		}
	}
}
