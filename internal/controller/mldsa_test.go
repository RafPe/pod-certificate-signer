package controller

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/authority"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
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

// The DER encodings of the ML-DSA-44 and ML-DSA-65 object identifiers, and of
// an identifier in the same NIST arc that names no algorithm. All three have
// the same length, so a replacement keeps the CSR DER well formed.
var (
	mldsa44OIDDER = []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11}
	mldsa65OIDDER = []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12}
	unknownOIDDER = []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x7f}
)

// A stub CSR whose ML-DSA key does not fit its declared parameter set, or
// whose subject public key algorithm is unknown, must be denied with
// UnsupportedKeyType before the CA signs anything.
func TestSignRequestDeniesBadMLDSAKeyWithoutSigning(t *testing.T) {
	tests := []struct {
		name string
		with []byte
	}{
		{name: "ML-DSA-44 key declared as ML-DSA-65", with: mldsa65OIDDER},
		{name: "unknown algorithm identifier", with: unknownOIDDER},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			csr, _ := newMLDSAStubCSR(t, mldsa.MLDSA44())
			if !bytes.Contains(csr, mldsa44OIDDER) {
				t.Fatal("stub CSR does not carry the ML-DSA-44 identifier")
			}
			// The first occurrence is the subject public key algorithm. The
			// signature algorithm follows the request info and stays ML-DSA-44.
			pcr, pod := livePCR(t, "pod-uid", "pod-uid")
			pcr.Spec.StubPKCS10Request = bytes.Replace(csr, mldsa44OIDDER, tc.with, 1)

			stub := &stubSigner{name: "example.org/signer", cert: stubCert()}
			cl := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(pod).Build()
			r := &PodCertificateRequestReconciler{
				Client: cl, APIReader: cl, Log: logr.Discard(), Signer: stub, SignerName: "example.org/signer",
			}
			ctx := logr.NewContext(context.Background(), logr.Discard())

			_, cert, err := r.signRequest(ctx, pcr)
			if cert != nil {
				t.Fatalf("signRequest() cert = %v, want nil", cert)
			}
			var te *terminalError
			if !errors.As(err, &te) {
				t.Fatalf("signRequest() error = %v, want a terminal denial", err)
			}
			if te.kind != outcome.Denied || te.reason != outcome.UnsupportedKeyType {
				t.Errorf("signRequest() outcome = %s/%s, want %s/%s", te.kind, te.reason, outcome.Denied, outcome.UnsupportedKeyType)
			}
			if stub.signings != 0 {
				t.Errorf("CA signed %d times, want 0", stub.signings)
			}
		})
	}
}

// With --x509-svid-profile and a custom trust domain, an ML-DSA request gets
// an X.509-SVID leaf from a real CA: one SPIFFE ID URI under the trust domain,
// both extended key usages, cA:FALSE and digitalSignature only.
func TestSignRequestIssuesMLDSAX509SVID(t *testing.T) {
	const trustDomain = "corp.example"
	caPair, err := testutil.NewCA("mldsa-svid-test-ca", 24*time.Hour)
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

	pcr, pod := livePCR(t, "pod-uid", "pod-uid")
	pcr.Spec.ServiceAccountName = "api"
	pod.Spec.ServiceAccountName = "api"
	csr, key := newMLDSAStubCSR(t, mldsa.MLDSA65())
	pcr.Spec.StubPKCS10Request = csr

	cl := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(pod).Build()
	r := &PodCertificateRequestReconciler{
		Client: cl, APIReader: cl, Log: logr.Discard(), Signer: ca, SignerName: "example.org/signer",
		CertificateOptions: podcertificate.Options{
			ClusterFQDN: "cluster.local", TrustDomain: trustDomain, X509SVIDProfile: true,
		},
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
	wantURI := "spiffe://" + trustDomain + "/ns/ns/sa/api"
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != wantURI {
		t.Errorf("leaf URIs = %v, want exactly [%s]", leaf.URIs, wantURI)
	}
	ekus := slices.Clone(leaf.ExtKeyUsage)
	slices.Sort(ekus)
	wantEKUs := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	slices.Sort(wantEKUs)
	if !slices.Equal(ekus, wantEKUs) {
		t.Errorf("leaf ExtKeyUsage = %v, want %v", leaf.ExtKeyUsage, wantEKUs)
	}
	if !leaf.BasicConstraintsValid || leaf.IsCA {
		t.Errorf("leaf basic constraints valid=%v isCA=%v, want valid and cA:FALSE", leaf.BasicConstraintsValid, leaf.IsCA)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("leaf KeyUsage = %v, want digitalSignature only (%v)", leaf.KeyUsage, x509.KeyUsageDigitalSignature)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Errorf("leaf does not chain to the CA: %v", err)
	}
}
