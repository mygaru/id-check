package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeSelfSigned(t *testing.T, certPath, keyPath string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReloadServerCert(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")

	oldCert, oldKey := *mtlsServerCertPath, *mtlsServerPrivateKeyPath
	*mtlsServerCertPath, *mtlsServerPrivateKeyPath = certPath, keyPath
	defer func() {
		*mtlsServerCertPath, *mtlsServerPrivateKeyPath = oldCert, oldKey
		serverCertStore.Store(nil)
	}()

	writeSelfSigned(t, certPath, keyPath, 1)
	if err := ReloadServerCert(); err != nil {
		t.Fatal(err)
	}
	first := serverCertStore.Load()

	// Unchanged files: same pointer kept.
	if err := ReloadServerCert(); err != nil {
		t.Fatal(err)
	}
	if serverCertStore.Load() != first {
		t.Fatal("cert replaced although files did not change")
	}

	// Rotated files: new cert served.
	writeSelfSigned(t, certPath, keyPath, 2)
	if err := ReloadServerCert(); err != nil {
		t.Fatal(err)
	}
	if got := serverCertStore.Load().Leaf.SerialNumber.Int64(); got != 2 {
		t.Fatalf("want serial 2, got %d", got)
	}

	// Broken key: error returned, current cert kept.
	if err := os.WriteFile(keyPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReloadServerCert(); err == nil {
		t.Fatal("want error for broken key")
	}
	if got := serverCertStore.Load().Leaf.SerialNumber.Int64(); got != 2 {
		t.Fatalf("current cert lost after failed reload, serial %d", got)
	}
}
