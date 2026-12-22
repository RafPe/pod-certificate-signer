package authority

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeCAWithKey writes a self-signed CA for key into dir as tls.crt/tls.key
// and returns the CA certificate.
func writeCAWithKey(t *testing.T, dir string, key crypto.Signer) *x509.Certificate {
	t.Helper()

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mldsa-leaf-ca"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal CA key: %v", err)
	}
	writePEM(t, filepath.Join(dir, "tls.crt"), "CERTIFICATE", der)
	writePEM(t, filepath.Join(dir, "tls.key"), "PRIVATE KEY", keyDER)
	return cert
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// The existing CA key types (RSA, ECDSA, Ed25519) must each issue leaves for
// all three ML-DSA public keys. The leaf carries the requested key, verifies
// against the CA, and keeps the digitalSignature-only key usage.
func TestSignMLDSALeafWithEachCAKeyType(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA CA key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA CA key: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 CA key: %v", err)
	}

	for _, caCase := range []struct {
		name string
		key  crypto.Signer
	}{
		{"rsa-ca", rsaKey},
		{"ecdsa-ca", ecKey},
		{"ed25519-ca", edKey},
	} {
		dir := t.TempDir()
		caCert := writeCAWithKey(t, dir, caCase.key)
		ca, err := New(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
		if err != nil {
			t.Fatalf("%s: New: %v", caCase.name, err)
		}

		for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
			t.Run(caCase.name+"/"+params.String(), func(t *testing.T) {
				leafKey, err := mldsa.GenerateKey(params)
				if err != nil {
					t.Fatalf("generate leaf key: %v", err)
				}
				config := testConfig(t)
				config.PublicKey = leafKey.PublicKey()
				config.PublicKeyAlgorithm = x509.MLDSA

				pc, err := ca.Sign(config)
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				leaf := parseChain(t, []byte(pc.CertificateChain))[0]

				if !leafKey.PublicKey().Equal(leaf.PublicKey) {
					t.Error("leaf public key is not the requested ML-DSA key")
				}
				if err := leaf.CheckSignatureFrom(caCert); err != nil {
					t.Errorf("leaf is not signed by the CA: %v", err)
				}
				if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
					t.Errorf("KeyUsage = %v, want digitalSignature only", leaf.KeyUsage)
				}
			})
		}
	}
}
