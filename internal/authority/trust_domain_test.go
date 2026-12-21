package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
)

// Every trust domain that Options.Validate accepts must give a URI SAN that
// the signer can sign and that Go parses back (ADR-0009). Go refuses a URI
// host with an empty dot-separated label when it parses the signed DER.
func TestSignWithEachAcceptedTrustDomainForm(t *testing.T) {
	dir := t.TempDir()
	writeCA(t, dir, "ca.example.org", 48*time.Hour)
	ca, err := New(dir+"/tls.crt", dir+"/tls.key")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	const signer = "example.org/signer"
	long := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 63)
	for _, td := range []string{"corp.example", "my_domain", "a_b.c-d", "0", "x-.-y", "_", strings.Repeat("a", 255), long} {
		t.Run(td[:min(len(td), 20)], func(t *testing.T) {
			opts := podcertificate.Options{TrustDomain: td}
			if err := opts.Validate(); err != nil {
				t.Fatalf("Validate(%q) = %v, want nil", td, err)
			}
			want := "spiffe://" + td + "/ns/prod/sa/api"
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "prod"}}
			pcr := &certificatesv1.PodCertificateRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "pcr", Namespace: "prod"},
				Spec: certificatesv1.PodCertificateRequestSpec{
					SignerName: signer, PodName: "web", ServiceAccountName: "api",
					UnverifiedUserAnnotations: map[string]string{signer + "-uris": want},
				},
			}
			csr := &podcertificate.CSR{PublicKey: pub, PublicKeyAlgorithm: x509.Ed25519}
			cfg, err := podcertificate.NewConfig(context.Background(), pcr, pod, csr, opts)
			if err != nil {
				t.Fatalf("NewConfig: %v", err)
			}
			cert, err := ca.Sign(cfg)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			leaf := parseChain(t, []byte(cert.CertificateChain))[0]
			if len(leaf.URIs) != 1 || leaf.URIs[0].String() != want {
				t.Errorf("leaf URIs = %v, want [%s]", leaf.URIs, want)
			}
		})
	}
}
