package podcertificate

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // an unsupported key type is the point
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"strings"
	"testing"
)

// buildCSR creates a DER-encoded PKCS#10 CSR carrying the given SANs.
func buildCSR(t *testing.T, dnsNames []string, ipAddresses []net.IP) []byte {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     pkix.Name{},
		DNSNames:    dnsNames,
		IPAddresses: ipAddresses,
	}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	return der
}

// ParseCSR must classify the public key and pass through requested SANs.
func TestParseCSRExtractsSANs(t *testing.T) {
	dns := []string{"svc.example.org", "alt.example.org"}
	ips := []net.IP{net.ParseIP("10.0.0.7")}

	info, err := ParseCSR(buildCSR(t, dns, ips))
	if err != nil {
		t.Fatalf("ParseCSR: %v", err)
	}

	if info.PublicKeyAlgorithm != x509.Ed25519 {
		t.Errorf("PublicKeyAlgorithm = %v, want Ed25519", info.PublicKeyAlgorithm)
	}
	if info.PublicKey == nil {
		t.Error("PublicKey must be set")
	}
	if len(info.DNSNames) != 2 || info.DNSNames[0] != dns[0] || info.DNSNames[1] != dns[1] {
		t.Errorf("DNSNames = %v, want %v", info.DNSNames, dns)
	}
	if len(info.IPAddresses) != 1 || !info.IPAddresses[0].Equal(ips[0]) {
		t.Errorf("IPAddresses = %v, want %v", info.IPAddresses, ips)
	}
}

// Every supported key type must be classified, and anything else rejected.
// Since certificates.k8s.io/v1 dropped spec.pkixPublicKey, the CSR is the only
// path to this classification, so it is the only thing standing between an
// unsignable key and the signing code.
func TestPublicKeyAlgorithm(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	edKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	mldsa44Key := generateMLDSAKey(t, mldsa.MLDSA44())
	mldsa65Key := generateMLDSAKey(t, mldsa.MLDSA65())
	mldsa87Key := generateMLDSAKey(t, mldsa.MLDSA87())

	for _, tc := range []struct {
		name string
		key  crypto.PublicKey
		want x509.PublicKeyAlgorithm
	}{
		{"rsa", &rsaKey.PublicKey, x509.RSA},
		{"ecdsa", &ecKey.PublicKey, x509.ECDSA},
		{"ed25519", edKey, x509.Ed25519},
		{"mldsa44", mldsa44Key.PublicKey(), x509.MLDSA},
		{"mldsa65", mldsa65Key.PublicKey(), x509.MLDSA},
		{"mldsa87", mldsa87Key.PublicKey(), x509.MLDSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			algorithm, err := publicKeyAlgorithm(tc.key)
			if err != nil {
				t.Fatalf("publicKeyAlgorithm: %v", err)
			}
			if algorithm != tc.want {
				t.Errorf("algorithm = %v, want %v", algorithm, tc.want)
			}
		})
	}

	t.Run("unsupported", func(t *testing.T) {
		// A DSA key parses out of DER but can never be signed against.
		_, err := publicKeyAlgorithm(&dsa.PublicKey{})
		if err == nil {
			t.Fatal("expected an unsupported key type to be rejected")
		}
	})
}

// A kubelet-generated CSR is completely empty today: no SANs come back.
func TestParseCSREmptyCSR(t *testing.T) {
	info, err := ParseCSR(buildCSR(t, nil, nil))
	if err != nil {
		t.Fatalf("ParseCSR: %v", err)
	}
	if len(info.DNSNames) != 0 || len(info.IPAddresses) != 0 {
		t.Errorf("empty CSR must yield no SANs, got DNS=%v IP=%v", info.DNSNames, info.IPAddresses)
	}
}

// ParseCSR must wrap the underlying x509 error so it can be unwrapped.
func TestParseCSRWraps(t *testing.T) {
	_, err := ParseCSR([]byte("not-a-der-encoded-csr"))
	if err == nil {
		t.Fatal("expected an error parsing junk input")
	}
	if errors.Unwrap(err) == nil {
		t.Fatal("error should wrap the underlying cause (%w), got an unwrappable error")
	}
}

// generateMLDSAKey returns a fresh ML-DSA private key for the parameter set.
func generateMLDSAKey(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("generate %s key: %v", params, err)
	}
	return key
}

// mldsaCSR returns a DER-encoded PKCS#10 CSR signed by an ML-DSA key, as
// kubelet builds it for a projection with keyType MLDSA44, MLDSA65 or MLDSA87.
func mldsaCSR(t *testing.T, key *mldsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatalf("create ML-DSA CSR: %v", err)
	}
	return der
}

// ParseCSR must accept the three ML-DSA key types that Kubernetes 1.38 kubelets
// generate with the PodCertificateMLDSA feature gate, and return the requested
// key unchanged.
func TestParseCSRMLDSA(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			key := generateMLDSAKey(t, params)

			info, err := ParseCSR(mldsaCSR(t, key))
			if err != nil {
				t.Fatalf("ParseCSR: %v", err)
			}
			if info.PublicKeyAlgorithm != x509.MLDSA {
				t.Errorf("PublicKeyAlgorithm = %v, want %v", info.PublicKeyAlgorithm, x509.MLDSA)
			}
			if !key.PublicKey().Equal(info.PublicKey) {
				t.Error("PublicKey must be the key the CSR requested")
			}
		})
	}
}

// An ML-DSA CSR whose key does not fit its declared parameter set is malformed
// and must be rejected. The test relabels an ML-DSA-44 key as ML-DSA-65: both
// OIDs have the same length, so the DER stays well formed and only the key
// length check can catch it.
func TestParseCSRRejectsMalformedMLDSA(t *testing.T) {
	mldsa44OID := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11}
	mldsa65OID := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12}

	der := mldsaCSR(t, generateMLDSAKey(t, mldsa.MLDSA44()))
	// The first OID occurrence is the subject public key algorithm. The
	// signature algorithm follows the request info.
	if !bytes.Contains(der, mldsa44OID) {
		t.Fatal("CSR does not carry the ML-DSA-44 OID")
	}
	relabelled := bytes.Replace(der, mldsa44OID, mldsa65OID, 1)

	_, err := ParseCSR(relabelled)
	if err == nil {
		t.Fatal("ParseCSR accepted an ML-DSA-44 key declared as ML-DSA-65")
	}
	if !strings.Contains(err.Error(), "parse PKCS#10 CSR") {
		t.Errorf("error = %q, want the PKCS#10 parse failure", err)
	}
}
