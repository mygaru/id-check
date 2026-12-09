package client

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	"github.com/mygaru/id-check/pkg/mtls"
	"github.com/mygaru/id-check/pkg/mtls/metrics"
	"github.com/mygaru/id-check/pkg/provider/mygaru"
	"github.com/mygaru/id-check/pkg/updater"
	"github.com/valyala/fasthttp"
)

var (
	mtlsClientCertPath       = flag.String("mtlsClientCertPath", "", "path to client certificate")
	mtlsClientPrivateKeyPath = flag.String("mtlsClientPrivateKeyPath", "", "path to client certificate's corresponding UNENCRYTPTED private key")
)

var certStore atomic.Value

func init() {
	metrics.RegisterCertExpiry(metrics.CertClient, func() *x509.Certificate {
		if c, ok := certStore.Load().(*tls.Certificate); ok && c != nil {
			return c.Leaf
		}
		return nil
	})
}

func GetClientCertPath() string {
	return *mtlsClientCertPath
}

func GetClientCertKeyPath() string {
	return *mtlsClientPrivateKeyPath
}

func GetCaCertPath() string {
	return mtls.CaCertPath()
}

func GetCaCertURL() string {
	return mtls.CaCertURL()
}

func Init() {
	_, err := loadCert()
	if err != nil {
		log.Fatal(err)
	}

	// new cert updater that will retrieve certs from myGaru's CA
	cm := updater.NewCertUpdater(mtls.CertExpirationInterval(), &mygaru.CaProvider{})

	target := &updater.CertTarget{
		Name:     "mtlsClientCert",
		CertPath: *mtlsClientCertPath,
		KeyPath:  *mtlsClientPrivateKeyPath}

	newCert, err := cm.UpdateCert(target)
	metrics.IncCertUpdate(metrics.CertClient, newCert != nil, err)
	if err != nil {
		log.Fatalf("Error updating cert name=%s: %v", target.Name, err)
	}

	if newCert != nil {
		certStore.Store(newCert)
		log.Printf("Added cert name=%s to certStore.", target.Name)
	}

	go func() {
		t := time.NewTicker(mtls.CertCheckInterval())
		for range t.C {
			newCert, err := cm.UpdateCert(target)
			metrics.IncCertUpdate(metrics.CertClient, newCert != nil, err)
			if err != nil {
				log.Printf("Error updating cert name=%s: %v", target.Name, err)
			}

			if newCert != nil {
				certStore.Store(newCert)
				log.Printf("Added cert name=%s to certStore.", target.Name)
			}
		}
	}()

}

// NewClient creates an HTTP client with a TLS Config
// Use serverName when the Common Name or Alternative Names of the server's certificate do
// NOT correspond to its FQDN or IP. Set it as the server's CN.
func NewClient(serverName string) (*fasthttp.Client, error) {
	tlsCfg, err := GetMTLSConfig(serverName)
	if err != nil {
		return nil, fmt.Errorf("failed to create tls config: %w", err)
	}

	httpClient := &fasthttp.Client{TLSConfig: tlsCfg}
	return httpClient, nil
}

// GetMTLSConfig builds and returns a reusable *tls.Config for mTLS connections.
func GetMTLSConfig(serverName string) (*tls.Config, error) {
	// Client side: trust system roots plus the myGaru CA.
	caCertPool, err := mtls.CreateCaPool(true)
	if err != nil {
		return nil, fmt.Errorf("error creating CA pool: %w", err)
	}

	// Fail fast if no client cert can be loaded at all.
	if _, err := loadCert(); err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{
		RootCAs:    caCertPool,
		ServerName: serverName,
		// Read the cert from certStore on every handshake so rotations by the
		// updater or ReloadClientCert reach clients that already exist.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return loadCert()
		},
	}

	return tlsCfg, nil
}

func GetClientCertCN() (string, error) {
	if *mtlsClientCertPath == "" {
		return "", errors.New("mtlsClientCertPath is required")
	}

	cert, err := loadCert()
	if err != nil {
		return "", err
	}

	return cert.Leaf.Subject.CommonName, nil
}

func loadCert() (*tls.Certificate, error) {
	cert := certStore.Load()
	if cert != nil {
		return cert.(*tls.Certificate), nil
	}

	log.Println("No certificate found in certStore, reading from disk.")

	c, err := tls.LoadX509KeyPair(*mtlsClientCertPath, *mtlsClientPrivateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load client certificate pair: %w", err)
	}

	certStore.Store(&c)
	log.Printf("Loaded cert to certStore CN=%s serial=%v.", c.Leaf.Subject.CommonName, c.Leaf.SerialNumber)

	return &c, nil
}

func ReloadClientCert() error {
	c, err := tls.LoadX509KeyPair(*mtlsClientCertPath, *mtlsClientPrivateKeyPath)
	if err != nil {
		metrics.IncCertReload(metrics.CertClient, metrics.ReloadError)
		return fmt.Errorf("failed to load client certificate pair: %w", err)
	}

	certStore.Store(&c)
	metrics.IncCertReload(metrics.CertClient, metrics.ReloadChanged)

	log.Printf("Reloaded cert to certStore CN=%s serial=%v.", c.Leaf.Subject.CommonName, c.Leaf.SerialNumber)

	return nil
}
