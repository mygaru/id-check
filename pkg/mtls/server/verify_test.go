package server

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
)

// withFakeReputation replaces the reputation lookup (with caching off) for
// the duration of a test. status is keyed by serial number.
func withFakeReputation(t *testing.T, status map[int64]string) {
	t.Helper()
	oldCheck, oldTTL := certReputation.check, *mtlsReputationCacheTTL
	certReputation.check = func(c *x509.Certificate) (string, string, error) {
		return status[c.SerialNumber.Int64()], "test", nil
	}
	*mtlsReputationCacheTTL = 0
	t.Cleanup(func() {
		certReputation.check, *mtlsReputationCacheTTL = oldCheck, oldTTL
	})
}

func testCert(cn string, serial int64) *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: cn}, SerialNumber: big.NewInt(serial)}
}

func TestClientVerifier(t *testing.T) {
	withFakeReputation(t, map[int64]string{1: CertStatusGood, 2: CertStatusRevoked, 3: CertStatusUnknown})

	v, err := newClientVerifier("p1,p2", "")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		cert    *x509.Certificate
		wantErr bool
	}{
		{"good", testCert("p1", 1), false},
		{"revoked", testCert("p1", 2), true},
		{"unknown", testCert("p2", 3), true},
		{"not in ACL", testCert("p3", 1), true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errConn := v.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{tc.cert}})
			errPeer := v.VerifyPeerCertificate(nil, [][]*x509.Certificate{{tc.cert}})
			if (errConn != nil) != tc.wantErr || (errPeer != nil) != tc.wantErr {
				t.Fatalf("VerifyConnection err=%v, VerifyPeerCertificate err=%v, wantErr=%t", errConn, errPeer, tc.wantErr)
			}
		})
	}
}

func TestClientVerifierNoCert(t *testing.T) {
	v, err := newClientVerifier("", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Error("VerifyConnection: want error without peer cert")
	}
	// Raw but unverified certs must not be trusted.
	if err := v.VerifyPeerCertificate([][]byte{{0x30}}, nil); err == nil {
		t.Error("VerifyPeerCertificate: want error without verified chain")
	}
}

func TestClientVerifierNoACL(t *testing.T) {
	withFakeReputation(t, map[int64]string{1: CertStatusGood})

	v, err := newClientVerifier("", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{testCert("anyone", 1)}}); err != nil {
		t.Fatalf("empty ACL should allow any partner: %v", err)
	}
}

func TestNewClientVerifierReadsFlagAndEnv(t *testing.T) {
	old := *mtlsAccessControlList
	*mtlsAccessControlList = "p1"
	t.Cleanup(func() { *mtlsAccessControlList = old })
	t.Setenv(proxyKeyEnv, "s3cret")

	v, err := NewClientVerifier()
	if err != nil {
		t.Fatal(err)
	}
	if !v.acl.allows("p1") || v.acl.allows("p2") {
		t.Errorf("ACL not taken from -mtlsAccessControlList: %v", v.acl)
	}
	if v.proxyKeyHash == nil {
		t.Errorf("proxy key not taken from %s", proxyKeyEnv)
	}

	*mtlsAccessControlList = ","
	if _, err := NewClientVerifier(); err == nil {
		t.Error("want error for ACL list with no IDs")
	}
}
