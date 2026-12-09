package server

import (
	"crypto/x509"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestCache(check func(*x509.Certificate) (string, string, error)) *reputationCache {
	return &reputationCache{
		entries:  make(map[string]reputationEntry),
		inflight: make(map[string]*reputationCall),
		check:    check,
	}
}

func TestReputationCacheCachesGood(t *testing.T) {
	var calls atomic.Int32
	c := newTestCache(func(*x509.Certificate) (string, string, error) {
		calls.Add(1)
		return CertStatusGood, "", nil
	})
	cert := &x509.Certificate{SerialNumber: big.NewInt(42)}

	for i := 0; i < 5; i++ {
		if s, _, err := c.Get(cert); err != nil || s != CertStatusGood {
			t.Fatalf("got %q, %v", s, err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("want 1 upstream call, got %d", n)
	}
}

func TestReputationCacheDoesNotCacheErrorsOrUnknown(t *testing.T) {
	var calls atomic.Int32
	results := []struct {
		status string
		err    error
	}{{"", errors.New("boom")}, {CertStatusUnknown, nil}, {CertStatusGood, nil}}
	c := newTestCache(func(*x509.Certificate) (string, string, error) {
		r := results[calls.Add(1)-1]
		return r.status, "", r.err
	})
	cert := &x509.Certificate{SerialNumber: big.NewInt(7)}

	if _, _, err := c.Get(cert); err == nil {
		t.Fatal("want error")
	}
	if s, _, _ := c.Get(cert); s != CertStatusUnknown {
		t.Fatalf("want unknown, got %q", s)
	}
	if s, _, _ := c.Get(cert); s != CertStatusGood {
		t.Fatalf("want good, got %q", s)
	}
	c.Get(cert)
	if n := calls.Load(); n != 3 {
		t.Fatalf("want 3 upstream calls, got %d", n)
	}
}

func TestReputationCacheExpires(t *testing.T) {
	old := *mtlsReputationCacheTTL
	*mtlsReputationCacheTTL = 20 * time.Millisecond
	defer func() { *mtlsReputationCacheTTL = old }()

	var calls atomic.Int32
	c := newTestCache(func(*x509.Certificate) (string, string, error) {
		calls.Add(1)
		return CertStatusRevoked, "keyCompromise", nil
	})
	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}

	c.Get(cert)
	time.Sleep(30 * time.Millisecond)
	c.Get(cert)
	if n := calls.Load(); n != 2 {
		t.Fatalf("want 2 upstream calls after expiry, got %d", n)
	}
}

func TestReputationCacheCollapsesConcurrentLookups(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	c := newTestCache(func(*x509.Certificate) (string, string, error) {
		calls.Add(1)
		<-release
		return CertStatusGood, "", nil
	})
	cert := &x509.Certificate{SerialNumber: big.NewInt(99)}

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s, _, err := c.Get(cert); err != nil || s != CertStatusGood {
				t.Errorf("got %q, %v", s, err)
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("want 1 upstream call, got %d", n)
	}
}
