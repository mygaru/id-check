package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mygaru/id-check/pkg/mtls"
	"github.com/mygaru/id-check/pkg/mtls/metrics"
	"github.com/mygaru/id-check/pkg/provider/mygaru"
	"github.com/mygaru/id-check/pkg/updater"
)

var (
	serverCertStore atomic.Pointer[tls.Certificate]
	// serverCertMu serializes reloads so a reload that read the files before
	// an update can't overwrite the cert stored by the reload after it.
	serverCertMu sync.Mutex
)

func init() {
	metrics.RegisterCertExpiry(metrics.CertServer, func() *x509.Certificate {
		if c := serverCertStore.Load(); c != nil {
			return c.Leaf
		}
		return nil
	})
}

// ReloadServerCert reads the server certificate and key from disk and serves
// them on new handshakes. If loading fails, the current cert is kept.
func ReloadServerCert() error {
	serverCertMu.Lock()
	defer serverCertMu.Unlock()

	c, err := tls.LoadX509KeyPair(*mtlsServerCertPath, *mtlsServerPrivateKeyPath)
	if err != nil {
		metrics.IncCertReload(metrics.CertServer, metrics.ReloadError)
		return fmt.Errorf("failed to load server certificate pair: %w", err)
	}

	if old := serverCertStore.Load(); old != nil && bytes.Equal(old.Leaf.Raw, c.Leaf.Raw) {
		metrics.IncCertReload(metrics.CertServer, metrics.ReloadUnchanged)
		return nil
	}

	metrics.IncCertReload(metrics.CertServer, metrics.ReloadChanged)

	serverCertStore.Store(&c)
	log.Printf("Loaded server cert CN=%s serial=%v notAfter=%s.", c.Leaf.Subject.CommonName, c.Leaf.SerialNumber, c.Leaf.NotAfter.Format(time.RFC3339))

	return nil
}

func startServerCertReloader(interval time.Duration) {
	if interval <= 0 {
		return
	}

	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			// A failure here is usually a cert/key pair caught mid-write;
			// keep serving the old cert and retry on the next tick.
			if err := ReloadServerCert(); err != nil {
				log.Printf("Error reloading server cert, keeping current one: %v", err)
			}
		}
	}()
}

// startServerCertUpdater renews the server cert from myGaru's CA once now and
// then every interval, reloading it after each successful renewal. Renewal
// failures are logged, not fatal: the current cert keeps being served.
func startServerCertUpdater(interval time.Duration) {
	cm := updater.NewCertUpdater(mtls.CertExpirationInterval(), &mygaru.CaProvider{})
	target := &updater.CertTarget{
		Name:     "mtlsServerCert",
		CertPath: *mtlsServerCertPath,
		KeyPath:  *mtlsServerPrivateKeyPath,
	}

	update := func() {
		newCert, err := cm.UpdateCert(target)
		metrics.IncCertUpdate(metrics.CertServer, newCert != nil, err)
		if err != nil {
			log.Printf("Error updating cert name=%s: %v", target.Name, err)
			return
		}
		if newCert == nil {
			return
		}
		if err := ReloadServerCert(); err != nil {
			log.Printf("Error reloading cert name=%s after update: %v", target.Name, err)
		}
	}

	update()

	if interval <= 0 {
		return
	}

	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			update()
		}
	}()
}
