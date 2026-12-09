package server

import (
	"crypto/x509"
	"flag"
	"sync"
	"time"

	"github.com/mygaru/id-check/pkg/mtls/metrics"
)

var mtlsReputationCacheTTL = flag.Duration("mtlsReputationCacheTTL", 2*time.Minute, "how long to cache a client cert's reputation result (good/revoked); 0 disables caching")

type reputationResult struct {
	status string
	reason string
	err    error
}

type reputationEntry struct {
	reputationResult
	expires time.Time
}

type reputationCall struct {
	done chan struct{}
	res  reputationResult
}

// reputationCache caches CheckCertReputation results by serial number and
// collapses concurrent lookups for the same serial into one HTTP request.
// Only definitive answers (good, revoked) are cached; errors and unknown
// statuses are always re-checked.
type reputationCache struct {
	mu        sync.Mutex
	entries   map[string]reputationEntry
	inflight  map[string]*reputationCall
	lastSweep time.Time
	check     func(*x509.Certificate) (string, string, error)
}

var certReputation = &reputationCache{
	entries:  make(map[string]reputationEntry),
	inflight: make(map[string]*reputationCall),
	check:    CheckCertReputation,
}

func init() {
	metrics.RegisterReputationCacheSize(certReputation.size)
}

func (c *reputationCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *reputationCache) Get(cert *x509.Certificate) (string, string, error) {
	ttl := *mtlsReputationCacheTTL
	if ttl <= 0 {
		return c.check(cert)
	}

	key := cert.SerialNumber.String()
	now := time.Now()

	c.mu.Lock()
	if e, ok := c.entries[key]; ok && now.Before(e.expires) {
		c.mu.Unlock()
		metrics.IncReputationCacheHit()
		return e.status, e.reason, nil
	}

	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		metrics.IncReputationCacheShared()
		<-call.done
		return call.res.status, call.res.reason, call.res.err
	}

	call := &reputationCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()
	metrics.IncReputationCacheMiss()

	status, reason, err := c.check(cert)
	call.res = reputationResult{status: status, reason: reason, err: err}

	c.mu.Lock()
	delete(c.inflight, key)
	if err == nil && (status == CertStatusGood || status == CertStatusRevoked) {
		now = time.Now()
		c.entries[key] = reputationEntry{reputationResult: call.res, expires: now.Add(ttl)}
		c.sweepLocked(now, ttl)
	}
	c.mu.Unlock()
	close(call.done)

	return status, reason, err
}

// sweepLocked drops expired entries at most once per TTL. Caller holds c.mu.
func (c *reputationCache) sweepLocked(now time.Time, ttl time.Duration) {
	if now.Sub(c.lastSweep) < ttl {
		return
	}
	c.lastSweep = now
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
}
