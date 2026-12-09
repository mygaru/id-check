// Package mtls holds what the mTLS client and server share: the CA
// certificate flags, the CA pool and the cert renewal intervals.
package mtls

import (
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/mygaru/id-check/pkg/mtls/metrics"
	"github.com/mygaru/id-check/pkg/proxy"
	"github.com/valyala/fasthttp"
)

var (
	mtlsCaCertPath             = flag.String("mtlsCaCertPath", "", "path to CA certificate; either specify this or the mtlsCaCertURL")
	mtlsCaCertURL              = flag.String("mtlsCaCertURL", "", "URL to get the CA certificate from; either specify this or the mtlsCaCertPath")
	mtlsCertCheckInterval      = flag.Duration("mtlsCertCheckInterval", 24*time.Hour, "how often to check the client and server certificates for remaining time")
	mtlsCertExpirationInterval = flag.Duration("mtlsCertExpirationInterval", 7*24*time.Hour, "cert expiration threshold")
)

func CaCertPath() string { return *mtlsCaCertPath }

func CaCertURL() string { return *mtlsCaCertURL }

// CertCheckInterval is how often certs are checked for renewal.
func CertCheckInterval() time.Duration { return *mtlsCertCheckInterval }

// CertExpirationInterval is how close to expiry a cert gets renewed.
func CertExpirationInterval() time.Duration { return *mtlsCertExpirationInterval }

// CreateCaPool builds a cert pool containing the configured CA certificate.
// If includeSystemRoots is true, the system root CAs are trusted as well.
// Never pass true when the pool is used to verify client certificates: that
// would accept client certs issued by any public CA.
func CreateCaPool(includeSystemRoots bool) (pool *x509.CertPool, err error) {
	defer func() { metrics.IncCAPoolLoad(err) }()

	var caCert []byte
	if *mtlsCaCertPath != "" {
		caCert, err = os.ReadFile(*mtlsCaCertPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate from path %s: %w", *mtlsCaCertPath, err)
		}
	} else if *mtlsCaCertURL != "" {
		req := fasthttp.AcquireRequest()
		resp := fasthttp.AcquireResponse()
		defer func() {
			fasthttp.ReleaseRequest(req)
			fasthttp.ReleaseResponse(resp)
		}()

		req.SetRequestURI(*mtlsCaCertURL)
		req.Header.SetMethod(fasthttp.MethodGet)

		client, err := proxy.GetClient(*mtlsCaCertURL)
		if err != nil {
			return nil, fmt.Errorf("failed to get proxy client: %w", err)
		}

		err = client.DoTimeout(req, resp, 30*time.Second)
		if err != nil {
			return nil, fmt.Errorf("failed to get CA certificate from %s: %w", *mtlsCaCertURL, err)
		}

		if resp.StatusCode() != fasthttp.StatusOK {
			return nil, fmt.Errorf("failed to read CA certificate from URL %s: got %d, want %d", *mtlsCaCertURL, resp.StatusCode(), fasthttp.StatusOK)
		}

		caCert = resp.Body()

	} else {
		return nil, fmt.Errorf("must specify either flags mtlsCaCertURL or mtlsCaCertPath")
	}

	pool = x509.NewCertPool()
	if includeSystemRoots {
		if systemPool, err := x509.SystemCertPool(); err == nil {
			pool = systemPool
		}
	}

	if !pool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("failed to append CA certificate: %s", caCert)
	}

	return pool, nil
}
