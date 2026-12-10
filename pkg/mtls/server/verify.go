package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/mygaru/id-check/pkg/mtls/metrics"
	"github.com/valyala/fasthttp"
)

// ClientVerifier runs the server's per-client checks (partner ACL, then
// certificate reputation) on a client certificate that has already passed
// chain verification against the myGaru CA.
//
// Use VerifyConnection as tls.Config.VerifyConnection, or
// VerifyPeerCertificate as tls.Config.VerifyPeerCertificate. Prefer
// VerifyConnection: Go does not call VerifyPeerCertificate on resumed
// sessions, so a client whose cert is revoked or removed from the ACL can keep
// connecting with a session ticket.
type ClientVerifier struct {
	acl partnerACL
	// proxyKeyHash is the SHA-256 of the key shared with the reverse proxy;
	// nil when proxy headers are not trusted.
	proxyKeyHash []byte
}

// NewClientVerifier builds a verifier from a comma separated list of allowed
// partner IDs (client cert CNs). An empty list disables the ACL check.
// The reverse proxy key is read from the PROXY_PASS environment variable;
// unset means proxy headers are never trusted.
func NewClientVerifier() (*ClientVerifier, error) {
	return newClientVerifier(*mtlsAccessControlList, os.Getenv(proxyKeyEnv))
}

func newClientVerifier(aclList, proxyKey string) (*ClientVerifier, error) {
	acl, err := parseACL(aclList)
	if err != nil {
		return nil, err
	}

	if acl != nil {
		log.Printf("Client ACL enabled with %d partner IDs", len(acl))
	} else {
		log.Printf("WARNING. Client ACL disabled.")
	}

	v := &ClientVerifier{acl: acl}
	if proxyKey != "" {
		h := sha256.Sum256([]byte(proxyKey))
		v.proxyKeyHash = h[:]
		log.Printf("Trusted reverse proxy headers enabled")
	}

	return v, nil
}

// VerifyConnection has the signature of tls.Config.VerifyConnection. It runs
// on every handshake, including resumed ones, after chain verification.
func (v *ClientVerifier) VerifyConnection(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		metrics.IncHandshakeRejected(metrics.RejectNoCert)
		return errors.New("no client certificate presented")
	}

	return v.verify(cs.PeerCertificates[0], cs.DidResume)
}

// VerifyPeerCertificate has the signature of tls.Config.VerifyPeerCertificate.
// It is NOT called on resumed sessions; see ClientVerifier.
//
// It needs ClientAuth set to tls.VerifyClientCertIfGiven or
// tls.RequireAndVerifyClientCert: without verified chains it rejects the
// connection rather than trust an unverified cert.
func (v *ClientVerifier) VerifyPeerCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
		metrics.IncHandshakeRejected(metrics.RejectNoCert)
		return errors.New("no verified client certificate chain")
	}

	return v.verify(verifiedChains[0][0], false)
}

// Headers set by the trusted reverse proxy.
const (
	headerTrust          = "X-Trust"
	headerClientCertInfo = "X-Forwarded-Tls-Client-Cert-Info"
)

// proxyKeyEnv names the environment variable holding the key shared with the
// reverse proxy. There is no default.
const proxyKeyEnv = "PROXY_PASS"

// ErrNotProxied means the request did not come from the trusted reverse
// proxy: no proxy key is configured, or X-Trust is missing or wrong. The
// caller should then use the TLS connection's client certificate.
var ErrNotProxied = errors.New("request not from trusted proxy")

// VerifyCertViaProxy verifies the client cert forwarded by the trusted
// reverse proxy in X-Forwarded-Tls-Client-Cert-Info and returns its CN. It
// returns ErrNotProxied unless X-Trust matches the configured proxy key.
//
// The leaf cert described by the header goes through the same checks as a
// direct client's (partner ACL, then reputation). The CN is returned
// whenever the header could be parsed, even if verification failed.
func (v *ClientVerifier) VerifyCertViaProxy(ctx *fasthttp.RequestCtx) (string, error) {
	if v.proxyKeyHash == nil {
		return "", ErrNotProxied
	}

	trust := ctx.Request.Header.Peek(headerTrust)
	if len(trust) == 0 {
		return "", ErrNotProxied
	}

	// Compare fixed-length hashes in constant time, so neither the key's
	// contents nor its length leak through timing.
	got := sha256.Sum256(trust)
	if subtle.ConstantTimeCompare(got[:], v.proxyKeyHash) != 1 {
		log.Printf("Invalid %s header from %s, ignoring proxy headers", headerTrust, ctx.RemoteIP())
		return "", ErrNotProxied
	}

	certHeader := ctx.Request.Header.Peek(headerClientCertInfo)
	if len(certHeader) == 0 {
		return "", fmt.Errorf("trusted proxy sent no %s", headerClientCertInfo)
	}

	info, err := parseProxyCertInfo(string(certHeader))
	if err != nil {
		return "", fmt.Errorf("invalid %s: %w", headerClientCertInfo, err)
	}

	cert := &x509.Certificate{
		Subject:      pkix.Name{CommonName: info.CommonName},
		SerialNumber: info.SerialNumber,
		NotBefore:    info.NotBefore,
		NotAfter:     info.NotAfter,
	}

	return info.CommonName, v.verify(cert, false)
}

func (v *ClientVerifier) verify(cert *x509.Certificate, resumed bool) error {
	// Checked before reputation so disallowed partners cost no HTTP call.
	if !v.acl.allows(cert.Subject.CommonName) {
		metrics.IncHandshakeRejected(metrics.RejectACL)
		return fmt.Errorf("partner %q not in access control list", cert.Subject.CommonName)
	}

	log.Printf("Checking client certificate reputation (serial: %s, resumed: %t)", cert.SerialNumber.String(), resumed)

	status, reason, err := certReputation.Get(cert)
	if err != nil {
		metrics.IncHandshakeRejected(metrics.RejectReputationError)
		return fmt.Errorf("error checking reputation: %w", err)
	}

	log.Printf("Cert %s has status=%s reason=%s", cert.SerialNumber.String(), status, reason)

	switch status {
	case CertStatusGood:
		metrics.IncHandshakeAccepted(resumed)
		return nil
	case CertStatusRevoked:
		metrics.IncHandshakeRejected(metrics.RejectRevoked)
		return fmt.Errorf("revoked certificate: %s", reason)
	case CertStatusUnknown:
		metrics.IncHandshakeRejected(metrics.RejectUnknownStatus)
		return errors.New("certificate with unknown status")
	default:
		metrics.IncHandshakeRejected(metrics.RejectUnknownStatus)
		return fmt.Errorf("unknown status type: %s", status)
	}
}
