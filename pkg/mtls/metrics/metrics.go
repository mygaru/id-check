// Package metrics holds the mTLS client and server metrics. It imports
// neither of them: they report into it, and register callbacks for the
// gauges that read their state.
//
// All metrics live in the default VictoriaMetrics set; expose them with
// metrics.WritePrometheus (cmd/id-check serves them on -metricsListenAddr).
// Label values are fixed strings, so cardinality stays bounded.
package metrics

import (
	"crypto/x509"
	"fmt"

	vm "github.com/VictoriaMetrics/metrics"
)

// Cert names used in the cert label.
const (
	CertClient = "client"
	CertServer = "server"
)

// Server handshakes.

// Reasons a client handshake is rejected.
const (
	RejectNoCert          = "no_cert"
	RejectACL             = "acl"
	RejectReputationError = "reputation_error"
	RejectRevoked         = "revoked"
	RejectUnknownStatus   = "unknown_status"
)

var (
	handshakesAccepted        = vm.NewCounter(`mtlsServerHandshakesTotal{result="accepted",resumed="false"}`)
	handshakesAcceptedResumed = vm.NewCounter(`mtlsServerHandshakesTotal{result="accepted",resumed="true"}`)
)

func IncHandshakeAccepted(resumed bool) {
	if resumed {
		handshakesAcceptedResumed.Inc()
	} else {
		handshakesAccepted.Inc()
	}
}

func IncHandshakeRejected(reason string) {
	vm.GetOrCreateCounter(fmt.Sprintf(`mtlsServerHandshakesTotal{result="rejected",reason=%q}`, reason)).Inc()
}

// Reputation lookups against the CA (cache misses only) and the cache.

// Results of one upstream reputation lookup.
const (
	ReputationGood    = "good"
	ReputationRevoked = "revoked"
	ReputationUnknown = "unknown"
	ReputationOther   = "other" // unexpected status value
	ReputationError   = "error"
)

var (
	ReputationRequestDuration = vm.NewHistogram(`mtlsReputationRequestDurationSeconds`)

	reputationCacheHits   = vm.NewCounter(`mtlsReputationCacheRequestsTotal{result="hit"}`)
	reputationCacheMisses = vm.NewCounter(`mtlsReputationCacheRequestsTotal{result="miss"}`)
	reputationCacheShared = vm.NewCounter(`mtlsReputationCacheRequestsTotal{result="shared_inflight"}`)
)

func IncReputationRequest(result string) {
	vm.GetOrCreateCounter(fmt.Sprintf(`mtlsReputationRequestsTotal{result=%q}`, result)).Inc()
}

func IncReputationCacheHit()    { reputationCacheHits.Inc() }
func IncReputationCacheMiss()   { reputationCacheMisses.Inc() }
func IncReputationCacheShared() { reputationCacheShared.Inc() }

// RegisterReputationCacheSize exposes the number of cached reputation results.
func RegisterReputationCacheSize(size func() int) {
	vm.NewGauge(`mtlsReputationCacheEntries`, func() float64 { return float64(size()) })
}

// Certificate renewals via the CA (cert_updater), reloads from disk, expiry.

// Results of a cert reload from disk.
const (
	ReloadChanged   = "changed"
	ReloadUnchanged = "unchanged"
	ReloadError     = "error"
)

func IncCertUpdate(cert string, renewed bool, err error) {
	result := "not_needed"
	switch {
	case err != nil:
		result = "error"
	case renewed:
		result = "renewed"
	}
	vm.GetOrCreateCounter(fmt.Sprintf(`mtlsCertUpdatesTotal{cert=%q,result=%q}`, cert, result)).Inc()
}

func IncCertReload(cert, result string) {
	vm.GetOrCreateCounter(fmt.Sprintf(`mtlsCertReloadsTotal{cert=%q,result=%q}`, cert, result)).Inc()
}

// RegisterCertExpiry exposes the expiry time of the cert currently in use, for
// alerting on failed renewals. current may return nil (reported as 0).
func RegisterCertExpiry(cert string, current func() *x509.Certificate) {
	vm.NewGauge(fmt.Sprintf(`mtlsCertExpiryTimestampSeconds{cert=%q}`, cert), func() float64 {
		if c := current(); c != nil {
			return float64(c.NotAfter.Unix())
		}
		return 0
	})
}

// CA certificate fetch/parse when building a CA pool.

func IncCAPoolLoad(err error) {
	result := "ok"
	if err != nil {
		result = "error"
	}
	vm.GetOrCreateCounter(fmt.Sprintf(`mtlsCaPoolLoadsTotal{result=%q}`, result)).Inc()
}
