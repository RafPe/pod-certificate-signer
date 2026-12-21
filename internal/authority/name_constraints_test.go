package authority

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
)

// writeConstrainedCA writes a self-signed CA with URI name constraints into
// dir as tls.crt and tls.key.
func writeConstrainedCA(t *testing.T, dir string, permitted, excluded []string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:                big.NewInt(1),
		Subject:                     pkix.Name{CommonName: "constrained"},
		NotBefore:                   time.Now().Add(-time.Hour),
		NotAfter:                    time.Now().Add(48 * time.Hour),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		PermittedDNSDomainsCritical: true,
		PermittedURIDomains:         permitted,
		ExcludedURIDomains:          excluded,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	for name, block := range map[string]*pem.Block{
		"tls.crt": {Type: "CERTIFICATE", Bytes: der},
		"tls.key": {Type: "EC PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

// The signer does not check the URI name constraints of its CA: it signs a
// SPIFFE ID outside them, and a verifier refuses that leaf. A verifier
// accepts a URI with at least one match in each permitted list that is not
// empty and no match in an excluded list (ADR-0009, "Check the CA"). A live
// Kind run on 2026-12-21 showed the same results with OpenSSL 4.1.1.
func TestSignIgnoresURINameConstraintsThatVerifiersApply(t *testing.T) {
	cases := []struct {
		name                string
		permitted, excluded []string
		trustDomain         string
		wantVerify          string // empty when the chain verifies
	}{
		{"inside the permitted list", []string{"corp.example"}, nil, "corp.example", ""},
		{"outside the permitted list", []string{"corp.example"}, nil, "other.example", "is not permitted by any constraint"},
		{"both domains permitted, old", []string{"corp.example", "other.example"}, nil, "corp.example", ""},
		{"both domains permitted, new", []string{"corp.example", "other.example"}, nil, "other.example", ""},
		{"excluded domain", nil, []string{"other.example"}, "other.example", "is excluded by constraint"},
		{"not excluded domain", nil, []string{"other.example"}, "corp.example", ""},
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	const signer = "example.org/signer"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeConstrainedCA(t, dir, tc.permitted, tc.excluded)
			ca, err := New(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			id := "spiffe://" + tc.trustDomain + "/ns/prod/sa/api"
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "prod"}}
			pcr := &certificatesv1.PodCertificateRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "pcr", Namespace: "prod"},
				Spec: certificatesv1.PodCertificateRequestSpec{
					SignerName: signer, PodName: "web", ServiceAccountName: "api",
					UnverifiedUserAnnotations: map[string]string{signer + "-uris": id},
				},
			}
			csr := &podcertificate.CSR{PublicKey: pub, PublicKeyAlgorithm: x509.Ed25519}
			cfg, err := podcertificate.NewConfig(context.Background(), pcr, pod, csr, podcertificate.Options{TrustDomain: tc.trustDomain})
			if err != nil {
				t.Fatalf("NewConfig: %v", err)
			}
			cert, err := ca.Sign(cfg)
			if err != nil {
				t.Fatalf("Sign: %v, want a signed leaf: the signer does not check name constraints", err)
			}
			chain := parseChain(t, []byte(cert.CertificateChain))
			roots := x509.NewCertPool()
			roots.AddCert(chain[len(chain)-1])
			_, err = chain[0].Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
			switch {
			case tc.wantVerify == "" && err != nil:
				t.Errorf("Verify(%s) = %v, want success", id, err)
			case tc.wantVerify != "" && (err == nil || !strings.Contains(err.Error(), tc.wantVerify)):
				t.Errorf("Verify(%s) = %v, want an error that contains %q", id, err, tc.wantVerify)
			}
		})
	}
}
