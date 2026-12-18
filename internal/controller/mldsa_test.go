package controller

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/authority"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/testutil"
)

// newMLDSAStubCSR returns the PKCS#10 stub a Kubernetes 1.38 kubelet attaches
// for a projection with keyType MLDSA44, MLDSA65 or MLDSA87, and its key.
func newMLDSAStubCSR(t *testing.T, params mldsa.Parameters) ([]byte, *mldsa.PrivateKey) {
	t.Helper()

	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("generate %s key: %v", params, err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatalf("create %s stub PKCS#10 request: %v", params, err)
	}
	return csr, key
}

// A request with an ML-DSA stub CSR runs the whole signing pipeline against a
// real CA. The leaf must carry the requested key, chain to the CA, and permit
// digital signatures without key encipherment.
func TestSignRequestIssuesMLDSALeaf(t *testing.T) {
	caPair, err := testutil.NewCA("mldsa-test-ca", 24*time.Hour)
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	certPath, keyPath, err := caPair.WriteFiles(t.TempDir())
	if err != nil {
		t.Fatalf("write CA files: %v", err)
	}
	ca, err := authority.New(certPath, keyPath)
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caPair.Cert)

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			pcr, pod := livePCR(t, "pod-uid", "pod-uid")
			csr, key := newMLDSAStubCSR(t, params)
			pcr.Spec.StubPKCS10Request = csr

			cl := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(pod).Build()
			r := &PodCertificateRequestReconciler{
				Client: cl, APIReader: cl, Log: logr.Discard(), Signer: ca, SignerName: "example.org/signer",
			}
			ctx := logr.NewContext(context.Background(), logr.Discard())

			_, cert, err := r.signRequest(ctx, pcr)
			if err != nil {
				t.Fatalf("signRequest() error = %v, want an issued certificate", err)
			}
			leaf := cert.Leaf

			if !key.PublicKey().Equal(leaf.PublicKey) {
				t.Error("leaf public key is not the key the request asked for")
			}
			if leaf.PublicKeyAlgorithm != x509.MLDSA {
				t.Errorf("leaf PublicKeyAlgorithm = %v, want %v", leaf.PublicKeyAlgorithm, x509.MLDSA)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{
				Roots:     roots,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}); err != nil {
				t.Errorf("leaf does not chain to the CA: %v", err)
			}
			if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
				t.Errorf("leaf KeyUsage = %v, want digitalSignature only (%v)", leaf.KeyUsage, x509.KeyUsageDigitalSignature)
			}
		})
	}
}
