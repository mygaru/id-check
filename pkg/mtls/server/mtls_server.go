package server

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/mygaru/id-check/pkg/mtls"
	"github.com/mygaru/id-check/pkg/mtls/metrics"
	"github.com/mygaru/id-check/pkg/proxy"
	"github.com/valyala/fasthttp"
	"github.com/valyala/fastjson"
)

var (
	httpServerListenAddr         = flag.String("mtlsServerListenAddr", ":443", "")
	mtlsServerCertPath           = flag.String("mtlsServerCertPath", "", "Path to file containing server certificate")
	mtlsServerPrivateKeyPath     = flag.String("mtlsServerPrivateKeyPath", "", "Path to file containing private key corresponding to server certificate")
	mtlsServerMaxBodySize        = flag.Int("mtlsServerMaxBodySize", 536870912, "Max request body size")
	mtlsReputationUrl            = flag.String("mtlsReputationUrl", "https://ca.mygaru.com/reputation", "Where to check cert status")
	mtlsServerCertReloadInterval = flag.Duration("mtlsServerCertReloadInterval", time.Hour, "how often to re-read the server certificate and key from disk; 0 disables automatic reload")
	mtlsAccessControlList        = flag.String("mtlsAccessControlList", "", "Comma separated list of partner IDs")
	mtlsServerCertAutoUpdate     = flag.Bool("mtlsServerCertAutoUpdate", true, "renew the server certificate from myGaru's CA when it nears expiry (uses mtlsCertCheckInterval and mtlsCertExpirationInterval)")
)

func RunServer(handler fasthttp.RequestHandler) {
	// Server side: only client certs issued by the myGaru CA are accepted.
	caCertPool, err := mtls.CreateCaPool(false)
	if err != nil {
		log.Fatalf("Failed to create CA pool: %s", err)
	}

	if err := ReloadServerCert(); err != nil {
		log.Fatalf("Failed to load server certificate: %s", err)
	}

	verifier, err := NewClientVerifier(*mtlsAccessControlList)
	if err != nil {
		log.Fatalf("Invalid mtlsAccessControlList: %s", err)
	}

	if *mtlsServerCertAutoUpdate {
		startServerCertUpdater(mtls.CertCheckInterval())
	}

	startServerCertReloader(*mtlsServerCertReloadInterval)

	tlsConfig := &tls.Config{
		// Read the cert from serverCertStore on every handshake so a rotated
		// cert is served without restarting.
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return serverCertStore.Load(), nil
		},
		ClientCAs:  caCertPool,
		ClientAuth: tls.RequireAndVerifyClientCert,
		// VerifyConnection (unlike VerifyPeerCertificate) also runs on resumed
		// sessions, so it's the one used here.
		VerifyConnection: verifier.VerifyConnection,
	}

	ln, err := net.Listen("tcp", *httpServerListenAddr)
	if err != nil {
		log.Fatalf("Failed to listen: %s", err)
	}

	lnTls := tls.NewListener(ln, tlsConfig)

	s := &fasthttp.Server{
		Handler:            handler,
		MaxRequestBodySize: *mtlsServerMaxBodySize,
	}

	if err := s.Serve(lnTls); err != nil {
		log.Fatalf("Failed to serve: %s", err)
	}
}

const (
	CertStatusRevoked = "revoked"
	CertStatusGood    = "good"
	CertStatusUnknown = "unknown"
)

// reputationMetricResult maps a reputation lookup outcome to its metrics label.
func reputationMetricResult(status string, err error) string {
	if err != nil {
		return metrics.ReputationError
	}
	switch status {
	case CertStatusGood:
		return metrics.ReputationGood
	case CertStatusRevoked:
		return metrics.ReputationRevoked
	case CertStatusUnknown:
		return metrics.ReputationUnknown
	default:
		return metrics.ReputationOther
	}
}

// CheckCertReputation checks reputation of cert, and returns status, reason, and error
func CheckCertReputation(cert *x509.Certificate) (status, reason string, err error) {
	start := time.Now()
	defer func() {
		metrics.ReputationRequestDuration.UpdateDuration(start)
		metrics.IncReputationRequest(reputationMetricResult(status, err))
	}()

	req := fasthttp.AcquireRequest()
	resp := fasthttp.AcquireResponse()

	defer func() {
		fasthttp.ReleaseResponse(resp)
		fasthttp.ReleaseRequest(req)
	}()

	url := *mtlsReputationUrl + "/" + cert.SerialNumber.String()

	log.Printf("Checking reputation of %s", url)

	client, err := proxy.GetClient(url)
	if err != nil {
		return "", "", fmt.Errorf("failed to get proxy client: %w", err)
	}

	req.SetRequestURI(url)
	req.Header.SetMethod(fasthttp.MethodGet)

	err = client.DoTimeout(req, resp, 10*time.Second)
	if err != nil {
		return "", "", err
	}

	if resp.StatusCode() != fasthttp.StatusOK {
		return "", "", fmt.Errorf("wanted 200 OK, got %d: %s", resp.StatusCode(), resp.Body())
	}

	v, err := fastjson.ParseBytes(resp.Body())
	if err != nil {
		return "", "", fmt.Errorf("failed to parse bytes: %w", err)
	}

	v = v.Get("0")

	rawStatus := v.GetStringBytes("status")
	if len(rawStatus) == 0 {
		return "", "", fmt.Errorf("no status in json body: %s", resp.Body())
	}

	return string(rawStatus), string(v.GetStringBytes("reason")), nil

}
