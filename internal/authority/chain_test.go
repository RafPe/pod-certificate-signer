package authority

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// chainCA is a CA certificate and its key, generated in memory.
type chainCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// newChainCA creates a CA certificate for commonName. With a nil parent the
// certificate is a self-signed root. The key is reused when key is not nil,
// so a test can re-issue a CA certificate under the same key.
func newChainCA(t *testing.T, commonName string, parent *chainCA, key *ecdsa.PrivateKey) *chainCA {
	t.Helper()
	return newChainCAValidFor(t, commonName, parent, key, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
}

// newChainCAValidFor is newChainCA with the validity period set by the caller.
func newChainCAValidFor(t *testing.T, commonName string, parent *chainCA, key *ecdsa.PrivateKey, notBefore, notAfter time.Time) *chainCA {
	t.Helper()
	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key for %s: %v", commonName, err)
		}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate serial for %s: %v", commonName, err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	issuerCert, issuerKey := template, key
	if parent != nil {
		issuerCert, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuerCert, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("create certificate for %s: %v", commonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate for %s: %v", commonName, err)
	}
	return &chainCA{cert: cert, key: key}
}

// threeLevel is a root, an intermediate signed by the root and an issuing CA
// signed by the intermediate: the factory hierarchy.
type threeLevel struct {
	root, intermediate, issuing *chainCA
}

func newThreeLevel(t *testing.T) threeLevel {
	t.Helper()
	root := newChainCA(t, "root.example.org", nil, nil)
	intermediate := newChainCA(t, "intermediate.example.org", root, nil)
	issuing := newChainCA(t, "issuing.example.org", intermediate, nil)
	return threeLevel{root: root, intermediate: intermediate, issuing: issuing}
}

// writeChainFiles writes certs, in order, as tls.crt and key as tls.key into
// dir, the layout of a mounted kubernetes.io/tls Secret, and returns the paths.
func writeChainFiles(t *testing.T, dir string, key *ecdsa.PrivateKey, certs ...*x509.Certificate) (string, string) {
	t.Helper()
	bundle := make([]byte, 0, len(certs)*1024)
	for _, cert := range certs {
		bundle = append(bundle, certificatePEM(cert.Raw)...)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, bundle, 0o600); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write tls.key: %v", err)
	}
	return certPath, keyPath
}

// verifyWithRootOnly verifies the first certificate of chain the way a
// verifier that holds only root does: root is the only trust anchor, and the
// rest of the emitted chain is the only source of intermediates.
func verifyWithRootOnly(chain []*x509.Certificate, root *x509.Certificate) error {
	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

// With a three-level CA, Sign emits the leaf, the issuing CA and the
// intermediate, in that order and without the root, whether or not tls.crt
// holds the root. A verifier that holds only the root can then build the path.
func TestSignEmitsTheIssuerChainWithoutTheRoot(t *testing.T) {
	pki := newThreeLevel(t)

	for name, files := range map[string][]*x509.Certificate{
		"tls.crt without the root": {pki.issuing.cert, pki.intermediate.cert},
		"tls.crt with the root":    {pki.issuing.cert, pki.intermediate.cert, pki.root.cert},
	} {
		t.Run(name, func(t *testing.T) {
			certPath, keyPath := writeChainFiles(t, t.TempDir(), pki.issuing.key, files...)
			ca, err := New(certPath, keyPath)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			cert, err := ca.Sign(testConfig(t))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}

			chain := parseChain(t, []byte(cert.CertificateChain))
			if got := subjects(chain); strings.Join(got, ",") != "mypod,issuing.example.org,intermediate.example.org" {
				t.Fatalf("chain = %v, want the leaf, the issuing CA and the intermediate", got)
			}
			if !chain[0].Equal(cert.Leaf) || !chain[1].Equal(pki.issuing.cert) || !chain[2].Equal(pki.intermediate.cert) {
				t.Fatal("chain certificates are not the leaf, the issuing CA and the intermediate")
			}
			if !cert.Issuer.Equal(pki.issuing.cert) {
				t.Fatal("Issuer is not the issuing CA")
			}
			if err := verifyWithRootOnly(chain, pki.root.cert); err != nil {
				t.Fatalf("verify with only the root as trust anchor: %v", err)
			}
			// The leaf and the issuing CA alone, the output before the chain
			// was appended, cannot reach the root.
			if err := verifyWithRootOnly(chain[:2], pki.root.cert); err == nil {
				t.Fatal("verify without the intermediate succeeded; the test does not exercise the chain")
			}
		})
	}
}

// A two-level CA gives the same output as before the chain was appended: the
// leaf, then the CA. That holds for a self-signed CA and for a CA whose
// tls.crt also holds the root that signed it.
func TestSignTwoLevelOutputIsLeafThenCA(t *testing.T) {
	root := newChainCA(t, "root.example.org", nil, nil)
	issuing := newChainCA(t, "issuing.example.org", root, nil)

	for name, tc := range map[string]struct {
		ca    *chainCA
		files []*x509.Certificate
	}{
		"self-signed CA":              {ca: root, files: []*x509.Certificate{root.cert}},
		"CA with its root in tls.crt": {ca: issuing, files: []*x509.Certificate{issuing.cert, root.cert}},
	} {
		t.Run(name, func(t *testing.T) {
			certPath, keyPath := writeChainFiles(t, t.TempDir(), tc.ca.key, tc.files...)
			ca, err := New(certPath, keyPath)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			cert, err := ca.Sign(testConfig(t))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}

			want := string(certificatePEM(cert.Leaf.Raw)) + string(certificatePEM(tc.ca.cert.Raw))
			if cert.CertificateChain != want {
				t.Fatalf("chain differs from the leaf followed by the CA:\n%s", cert.CertificateChain)
			}
			if err := verifyWithRootOnly(parseChain(t, []byte(cert.CertificateChain)), root.cert); err != nil {
				t.Fatalf("verify with only the root as trust anchor: %v", err)
			}
		})
	}
}

// A tls.crt whose certificates do not form the issuer chain of the CA is
// refused when it is loaded, at startup and on a reload. A reload keeps the
// last good CA and chain, so the signer never emits the broken chain.
func TestLoadRefusesABrokenChain(t *testing.T) {
	pki := newThreeLevel(t)
	other := newChainCA(t, "other-root.example.org", nil, nil)

	broken := map[string]struct {
		key   *ecdsa.PrivateKey
		files []*x509.Certificate
	}{
		"intermediate from another hierarchy": {
			key: pki.issuing.key, files: []*x509.Certificate{pki.issuing.cert, other.cert},
		},
		"chain out of order": {
			key: pki.issuing.key, files: []*x509.Certificate{pki.issuing.cert, pki.root.cert, pki.intermediate.cert},
		},
		"first certificate does not match the key": {
			key: pki.intermediate.key, files: []*x509.Certificate{pki.issuing.cert, pki.intermediate.cert},
		},
	}

	for name, tc := range broken {
		t.Run("startup/"+name, func(t *testing.T) {
			certPath, keyPath := writeChainFiles(t, t.TempDir(), tc.key, tc.files...)
			if _, err := New(certPath, keyPath); err == nil {
				t.Fatal("New accepted a broken chain")
			}
		})

		t.Run("reload/"+name, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath := writeChainFiles(t, dir, pki.issuing.key, pki.issuing.cert, pki.intermediate.cert)
			ca, err := New(certPath, keyPath)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			writeChainFiles(t, dir, tc.key, tc.files...)
			if _, err := ca.load(); err == nil {
				t.Fatal("reload accepted a broken chain")
			}

			cert, err := ca.Sign(testConfig(t))
			if err != nil {
				t.Fatalf("Sign after the refused reload: %v", err)
			}
			if err := verifyWithRootOnly(parseChain(t, []byte(cert.CertificateChain)), pki.root.cert); err != nil {
				t.Fatalf("chain after the refused reload does not verify: %v", err)
			}
		})
	}
}

// Sign checks the chain it emits. A chain that does not link refuses the
// request with a terminal error, which the controller records as a Failed
// outcome with a failed audit record, rather than as a requeue.
func TestSignRefusesABrokenChain(t *testing.T) {
	pki := newThreeLevel(t)
	certPath, keyPath := writeChainFiles(t, t.TempDir(), pki.issuing.key, pki.issuing.cert, pki.intermediate.cert)
	ca, err := New(certPath, keyPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// load refuses such a chain, so the state is set directly to prove the
	// check in Sign that guards the output.
	ca.mu.Lock()
	ca.chain = []*x509.Certificate{newChainCA(t, "other-root.example.org", nil, nil).cert}
	ca.mu.Unlock()

	cert, err := ca.Sign(testConfig(t))
	if err == nil {
		t.Fatalf("Sign emitted a broken chain:\n%s", cert.CertificateChain)
	}
	if errors.Is(err, ErrCASignerUnusable) {
		t.Fatalf("broken chain error = %v, want a terminal error, not ErrCASignerUnusable", err)
	}
	if !strings.Contains(err.Error(), "broken certificate chain") {
		t.Fatalf("error = %v, want it to name the broken certificate chain", err)
	}
}

// A reload picks up a new chain, also when the CA certificate itself did not
// change and only its issuer was re-issued under the same key.
func TestReloadPicksUpTheChain(t *testing.T) {
	pki := newThreeLevel(t)
	dir := t.TempDir()
	certPath, keyPath := writeChainFiles(t, dir, pki.issuing.key, pki.issuing.cert)
	ca, err := New(certPath, keyPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	writeChainFiles(t, dir, pki.issuing.key, pki.issuing.cert, pki.intermediate.cert)
	changed, err := ca.load()
	if err != nil {
		t.Fatalf("reload with the intermediate: %v", err)
	}
	if !changed {
		t.Fatal("reload did not report the added intermediate as a change")
	}
	cert, err := ca.Sign(testConfig(t))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if chain := parseChain(t, []byte(cert.CertificateChain)); len(chain) != 3 || !chain[2].Equal(pki.intermediate.cert) {
		t.Fatalf("chain after the reload = %v, want the intermediate last", subjects(chain))
	}

	reissued := newChainCA(t, "intermediate.example.org", pki.root, pki.intermediate.key)
	writeChainFiles(t, dir, pki.issuing.key, pki.issuing.cert, reissued.cert)
	changed, err = ca.load()
	if err != nil {
		t.Fatalf("reload with the re-issued intermediate: %v", err)
	}
	if !changed {
		t.Fatal("reload did not report the re-issued intermediate as a change")
	}
	cert, err = ca.Sign(testConfig(t))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if chain := parseChain(t, []byte(cert.CertificateChain)); len(chain) != 3 || !chain[2].Equal(reissued.cert) {
		t.Fatal("chain after the reload does not hold the re-issued intermediate")
	}
	if got := ca.TrustBundleSize(); got != 1 {
		t.Fatalf("trust bundle size = %d, want 1: an unchanged CA must not enter the history", got)
	}
}

// Certificates reports the whole certificate file, the root included, while
// the chain that Sign sends leaves the root out.
func TestCertificatesListsTheFileInOrder(t *testing.T) {
	h := newThreeLevel(t)
	certPath, keyPath := writeChainFiles(t, t.TempDir(), h.issuing.key, h.issuing.cert, h.intermediate.cert, h.root.cert)
	ca, err := New(certPath, keyPath)
	if err != nil {
		t.Fatalf("New() = %v", err)
	}

	got := ca.Certificates()
	want := []*x509.Certificate{h.issuing.cert, h.intermediate.cert, h.root.cert}
	if len(got) != len(want) {
		t.Fatalf("Certificates() returned %d certificates, want %d", len(got), len(want))
	}
	for i := range want {
		if !got[i].Equal(want[i]) {
			t.Errorf("Certificates()[%d] = %s, want %s", i, got[i].Subject, want[i].Subject)
		}
	}
	if len(ca.chain) != 1 {
		t.Errorf("chain holds %d certificates, want 1: the root stays out", len(ca.chain))
	}

	got[0] = nil
	if ca.Certificates()[0] == nil {
		t.Error("Certificates() returned the internal slice, want a copy")
	}
}
