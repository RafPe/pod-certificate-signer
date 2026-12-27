package authority

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newCertFromTemplate signs template for key with parent, or self-signs it
// when parent is nil. It fills the serial, the validity and the CA fields
// that the test does not set.
func newCertFromTemplate(t *testing.T, template *x509.Certificate, parent *chainCA, key *ecdsa.PrivateKey) *chainCA {
	t.Helper()
	if key == nil {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatalf("generate key: %v", err)
		}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	template.SerialNumber = serial
	if template.NotBefore.IsZero() {
		template.NotBefore = time.Now().Add(-time.Hour)
		template.NotAfter = time.Now().Add(24 * time.Hour)
	}
	template.IsCA = true
	template.BasicConstraintsValid = true
	if template.KeyUsage == 0 {
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	}
	issuerCert, issuerKey := template, key
	if parent != nil {
		issuerCert, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuerCert, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("create certificate for %s: %v", template.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate for %s: %v", template.Subject.CommonName, err)
	}
	return &chainCA{cert: cert, key: key}
}

// paddingExtension is a non-critical extension of n bytes with an unknown
// OID. Verifiers ignore it, so it only makes a certificate larger.
func paddingExtension(n int) []pkix.Extension {
	return []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, Value: bytes.Repeat([]byte{'p'}, n)}}
}

// expectRefusedAtStartupAndOnReload checks that New refuses files with an
// error that contains want, and that a reload to them keeps the last good
// chain, expiry and fingerprint of pki.
func expectRefusedAtStartupAndOnReload(t *testing.T, pki threeLevel, key *ecdsa.PrivateKey, certPEM []byte, want string) {
	t.Helper()

	t.Run("startup", func(t *testing.T) {
		certPath, keyPath := writeChainFiles(t, t.TempDir(), key)
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			t.Fatalf("write tls.crt: %v", err)
		}
		_, err := New(certPath, keyPath)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("New error = %v, want it to contain %q", err, want)
		}
	})

	t.Run("reload", func(t *testing.T) {
		dir := t.TempDir()
		certPath, keyPath := writeChainFiles(t, dir, pki.issuing.key, pki.issuing.cert, pki.intermediate.cert)
		ca, err := New(certPath, keyPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		ca.mu.Lock()
		fingerprint, expiry := ca.fingerprint, ca.expiry
		ca.mu.Unlock()

		writeChainFiles(t, dir, key)
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			t.Fatalf("write tls.crt: %v", err)
		}
		if _, err := ca.load(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("reload error = %v, want it to contain %q", err, want)
		}

		ca.mu.Lock()
		if ca.fingerprint != fingerprint || ca.expiry != expiry {
			t.Error("the refused reload changed the fingerprint or the expiry")
		}
		ca.mu.Unlock()
		cert, err := ca.Sign(testConfig(t))
		if err != nil {
			t.Fatalf("Sign after the refused reload: %v", err)
		}
		chain := parseChain(t, []byte(cert.CertificateChain))
		if len(chain) != 3 || !chain[2].Equal(pki.intermediate.cert) {
			t.Fatalf("chain after the refused reload = %v, want the last good chain", subjects(chain))
		}
		if err := verifyWithRootOnly(chain, pki.root.cert); err != nil {
			t.Fatalf("chain after the refused reload does not verify: %v", err)
		}
	})
}

func pemOf(certs ...*x509.Certificate) []byte {
	out := make([]byte, 0, len(certs)*1024)
	for _, cert := range certs {
		out = append(out, certificatePEM(cert.Raw)...)
	}
	return out
}

// An issuer that has the key of the real issuer but another name is refused.
// Its signature checks out, but a verifier looks the issuer up by name and
// does not find it.
func TestLoadRefusesAnIssuerWithAnotherName(t *testing.T) {
	pki := newThreeLevel(t)
	renamed := newChainCA(t, "intermediate-renamed.example.org", pki.root, pki.intermediate.key)
	if err := pki.issuing.cert.CheckSignatureFrom(renamed.cert); err != nil {
		t.Fatalf("the renamed issuer must carry the same key: %v", err)
	}

	expectRefusedAtStartupAndOnReload(t, pki, pki.issuing.key,
		pemOf(pki.issuing.cert, renamed.cert, pki.root.cert), "names CN=intermediate.example.org as its issuer")

	t.Run("sign", func(t *testing.T) {
		certPath, keyPath := writeChainFiles(t, t.TempDir(), pki.issuing.key, pki.issuing.cert, pki.intermediate.cert)
		ca, err := New(certPath, keyPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		ca.mu.Lock()
		ca.chain = []*x509.Certificate{renamed.cert}
		ca.mu.Unlock()

		_, err = ca.Sign(testConfig(t))
		if err == nil || errors.Is(err, ErrCASignerUnusable) || !strings.Contains(err.Error(), "broken certificate chain") {
			t.Fatalf("Sign with a renamed issuer: err = %v, want a terminal broken chain error", err)
		}
	})
}

// An intermediate cross-signed by another root has the same name and key as
// the original intermediate. The file then ends with the other root, and a
// verifier that trusts only that root builds the path.
func TestLoadAcceptsACrossSignedIssuer(t *testing.T) {
	pki := newThreeLevel(t)
	otherRoot := newChainCA(t, "other-root.example.org", nil, nil)
	crossSigned := newChainCA(t, "intermediate.example.org", otherRoot, pki.intermediate.key)

	certPath, keyPath := writeChainFiles(t, t.TempDir(), pki.issuing.key, pki.issuing.cert, crossSigned.cert, otherRoot.cert)
	ca, err := New(certPath, keyPath)
	if err != nil {
		t.Fatalf("New refused a cross-signed issuer: %v", err)
	}
	cert, err := ca.Sign(testConfig(t))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	chain := parseChain(t, []byte(cert.CertificateChain))
	if len(chain) != 3 || !chain[2].Equal(crossSigned.cert) {
		t.Fatalf("chain = %v, want the leaf, the issuing CA and the cross-signed intermediate", subjects(chain))
	}
	if err := verifyWithRootOnly(chain, otherRoot.cert); err != nil {
		t.Fatalf("verify with only the other root as trust anchor: %v", err)
	}
}

// A certificate that repeats an earlier one, and a certificate after a
// self-signed root, are refused. A path never holds a certificate twice
// (RFC 5280, section 6.1), and nothing can follow the trust anchor.
func TestLoadRefusesRepeatedCertificatesAndCertificatesAfterARoot(t *testing.T) {
	pki := newThreeLevel(t)
	otherRoot := newChainCA(t, "other-root.example.org", nil, nil)
	crossSignedRoot := newChainCA(t, "root.example.org", otherRoot, pki.root.key)

	for name, tc := range map[string]struct {
		files []*x509.Certificate
		want  string
	}{
		"root twice": {
			files: []*x509.Certificate{pki.issuing.cert, pki.intermediate.cert, pki.root.cert, pki.root.cert},
			want:  "chain certificate 3 repeats chain certificate 2",
		},
		"intermediate twice": {
			files: []*x509.Certificate{pki.issuing.cert, pki.intermediate.cert, pki.intermediate.cert},
			want:  "chain certificate 2 repeats chain certificate 1",
		},
		"CA certificate twice": {
			files: []*x509.Certificate{pki.issuing.cert, pki.issuing.cert, pki.intermediate.cert},
			want:  "chain certificate 1 repeats chain certificate 0",
		},
		"root in the middle": {
			files: []*x509.Certificate{pki.issuing.cert, pki.intermediate.cert, pki.root.cert, crossSignedRoot.cert, otherRoot.cert},
			want:  "chain certificate 2 (CN=root.example.org) is a self-signed root, but certificates follow it",
		},
	} {
		t.Run(name, func(t *testing.T) {
			expectRefusedAtStartupAndOnReload(t, pki, pki.issuing.key, pemOf(tc.files...), tc.want)
		})
	}

	t.Run("self-signed CA followed by a certificate", func(t *testing.T) {
		certPath, keyPath := writeChainFiles(t, t.TempDir(), pki.root.key, pki.root.cert, otherRoot.cert)
		_, err := New(certPath, keyPath)
		if err == nil || !strings.Contains(err.Error(), "is self-signed, but 1 certificates follow it") {
			t.Fatalf("New error = %v, want it to refuse a certificate after a self-signed CA", err)
		}
	})

	t.Run("cross-signed root without the root", func(t *testing.T) {
		// The cross-signed form of a root is an ordinary issuer. It stays
		// in the output, and the other root anchors the path.
		certPath, keyPath := writeChainFiles(t, t.TempDir(), pki.issuing.key,
			pki.issuing.cert, pki.intermediate.cert, crossSignedRoot.cert, otherRoot.cert)
		ca, err := New(certPath, keyPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		cert, err := ca.Sign(testConfig(t))
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		chain := parseChain(t, []byte(cert.CertificateChain))
		if len(chain) != 4 || !chain[3].Equal(crossSignedRoot.cert) {
			t.Fatalf("chain = %v, want the cross-signed root last", subjects(chain))
		}
		if err := verifyWithRootOnly(chain, otherRoot.cert); err != nil {
			t.Fatalf("verify with only the other root as trust anchor: %v", err)
		}
	})
}

// A root with a SHA-1 self-signature is still the root. Go refuses to check
// that signature, but the root is the trust anchor and is not sent.
func TestLoadOmitsARootWithAnUnsupportedSelfSignature(t *testing.T) {
	root := newCertFromTemplate(t, &x509.Certificate{
		Subject:            pkix.Name{CommonName: "legacy-root.example.org"},
		SignatureAlgorithm: x509.ECDSAWithSHA1,
	}, nil, nil)
	var insecure x509.InsecureAlgorithmError
	if err := root.cert.CheckSignatureFrom(root.cert); !errors.As(err, &insecure) {
		t.Fatalf("the root self-check = %v, want x509.InsecureAlgorithmError", err)
	}
	intermediate := newChainCA(t, "intermediate.example.org", root, nil)
	issuing := newChainCA(t, "issuing.example.org", intermediate, nil)

	certPath, keyPath := writeChainFiles(t, t.TempDir(), issuing.key, issuing.cert, intermediate.cert, root.cert)
	ca, err := New(certPath, keyPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cert, err := ca.Sign(testConfig(t))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	chain := parseChain(t, []byte(cert.CertificateChain))
	if got := strings.Join(subjects(chain), ","); got != "mypod,issuing.example.org,intermediate.example.org" {
		t.Fatalf("chain = %s, want it without the SHA-1 root", got)
	}
	if err := verifyWithRootOnly(chain, root.cert); err != nil {
		t.Fatalf("verify with only the SHA-1 root as trust anchor: %v", err)
	}
}

// A CA renewed under the same name with a new key names itself as its issuer
// but is signed by the old key. It is not a root, also when Go cannot check
// its signature algorithm.
func TestIsSelfSignedRefusesASameNameRollover(t *testing.T) {
	oldRoot := newChainCA(t, "root.example.org", nil, nil)
	for name, alg := range map[string]x509.SignatureAlgorithm{
		"SHA-256": x509.ECDSAWithSHA256,
		"SHA-1":   x509.ECDSAWithSHA1,
	} {
		t.Run(name, func(t *testing.T) {
			rollover := newCertFromTemplate(t, &x509.Certificate{
				Subject:            pkix.Name{CommonName: "root.example.org"},
				SignatureAlgorithm: alg,
			}, oldRoot, nil)
			if !bytes.Equal(rollover.cert.RawSubject, rollover.cert.RawIssuer) {
				t.Fatal("the rollover certificate must name itself as its issuer")
			}
			if isSelfSigned(rollover.cert) {
				t.Fatal("isSelfSigned reported a same-name rollover with a new key as a root")
			}
		})
	}
	if !isSelfSigned(oldRoot.cert) {
		t.Fatal("isSelfSigned did not report the root")
	}
}

// A damaged, skipped or incomplete PEM block in tls.crt is refused. Before,
// the PEM decoder skipped such a block and the chain lost an issuer.
func TestLoadRefusesDamagedPEM(t *testing.T) {
	pki := newThreeLevel(t)
	issuing, intermediate, root := pemOf(pki.issuing.cert), pemOf(pki.intermediate.cert), pemOf(pki.root.cert)
	damaged := []byte("-----BEGIN CERTIFICATE-----\nthis is not base64!\n-----END CERTIFICATE-----\n")

	for name, certPEM := range map[string][]byte{
		"damaged block before an issuer": bytes.Join([][]byte{issuing, damaged, intermediate, root}, nil),
		"damaged last block":             bytes.Join([][]byte{issuing, intermediate, damaged}, nil),
		"truncated last block":           bytes.Join([][]byte{issuing, intermediate[:len(intermediate)/2]}, nil),
		"END line without BEGIN":         bytes.Join([][]byte{issuing, intermediate, []byte("-----END CERTIFICATE-----\n")}, nil),
	} {
		t.Run(name, func(t *testing.T) {
			expectRefusedAtStartupAndOnReload(t, pki, pki.issuing.key, certPEM, "is damaged or incomplete")
		})
	}

	t.Run("text between blocks", func(t *testing.T) {
		certPEM := bytes.Join([][]byte{[]byte("# issuing CA\n"), issuing, []byte("\n\nsubject=intermediate\n"), intermediate}, nil)
		certPath, keyPath := writeChainFiles(t, t.TempDir(), pki.issuing.key)
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			t.Fatalf("write tls.crt: %v", err)
		}
		if _, err := New(certPath, keyPath); err != nil {
			t.Fatalf("New refused text between the PEM blocks: %v", err)
		}
	})
}

func TestCheckCertificateChainSize(t *testing.T) {
	if err := checkCertificateChainSize(102400); err != nil {
		t.Fatalf("checkCertificateChainSize(102400) = %v, want nil", err)
	}
	if err := checkCertificateChainSize(102401); err == nil {
		t.Fatal("checkCertificateChainSize(102401) = nil, want an error")
	}
}

// writeIssuerOfPEMSize writes a chain of pki.issuing and an intermediate
// padded so that the PEM of the two takes about size bytes, and returns the
// actual size.
func writeIssuerOfPEMSize(t *testing.T, pki threeLevel, dir string, size int) int {
	t.Helper()
	base := len(pemOf(pki.issuing.cert, pki.intermediate.cert))
	// PEM takes 4 bytes for 3 bytes of DER, plus one newline for 64 bytes.
	padding := (size - base) * 3 * 64 / (4 * 65)
	intermediate := newCertFromTemplate(t, &x509.Certificate{
		Subject:         pkix.Name{CommonName: "intermediate.example.org"},
		ExtraExtensions: paddingExtension(padding),
	}, pki.root, pki.intermediate.key)
	writeChainFiles(t, dir, pki.issuing.key, pki.issuing.cert, intermediate.cert)
	return len(pemOf(pki.issuing.cert, intermediate.cert))
}

// A CA and issuer chain that alone fill status.certificateChain are refused
// at load, because no leaf can fit after them.
func TestLoadRefusesAnIssuerChainOverTheSizeLimit(t *testing.T) {
	pki := newThreeLevel(t)
	dir := t.TempDir()
	size := writeIssuerOfPEMSize(t, pki, dir, maxCertificateChainBytes+500)
	if size <= maxCertificateChainBytes {
		t.Fatalf("fixture is %d bytes, want more than %d", size, maxCertificateChainBytes)
	}
	_, err := New(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err == nil || !strings.Contains(err.Error(), "more than the 102400 bytes that status.certificateChain allows") {
		t.Fatalf("New error = %v, want the size limit", err)
	}
}

// countingSigner counts the signatures that the CA key makes.
type countingSigner struct {
	crypto.Signer
	n int
}

func (s *countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.n++
	return s.Signer.Sign(r, digest, opts)
}

// Sign refuses a chain that, with the leaf, is larger than
// status.certificateChain allows. The error is terminal, so the oversized
// status causes no retry loop. The controller tests in
// oversize_signature_count_test.go count the signatures.
func TestSignRefusesAChainOverTheSizeLimit(t *testing.T) {
	pki := newThreeLevel(t)
	dir := t.TempDir()
	// About 300 bytes of room: a leaf takes about 900 bytes of PEM.
	size := writeIssuerOfPEMSize(t, pki, dir, maxCertificateChainBytes-300)
	if size > maxCertificateChainBytes || size < maxCertificateChainBytes-600 {
		t.Fatalf("fixture is %d bytes, want just under %d", size, maxCertificateChainBytes)
	}
	ca, err := New(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	counter := &countingSigner{Signer: ca.signer}
	ca.signer = counter

	_, err = ca.Sign(testConfig(t))
	if err == nil || errors.Is(err, ErrCASignerUnusable) {
		t.Fatalf("Sign over the limit: err = %v, want a terminal error", err)
	}
	if !strings.Contains(err.Error(), "more than the 102400 bytes that status.certificateChain allows") {
		t.Fatalf("error = %v, want it to name the size limit", err)
	}
	if counter.n != 1 {
		t.Fatalf("the CA key made %d signatures, want 1", counter.n)
	}

	// The same CA with less padding issues.
	size = writeIssuerOfPEMSize(t, pki, dir, maxCertificateChainBytes-2000)
	if _, err := ca.load(); err != nil {
		t.Fatalf("reload under the limit: %v", err)
	}
	cert, err := ca.Sign(testConfig(t))
	if err != nil {
		t.Fatalf("Sign under the limit: %v", err)
	}
	if n := len(cert.CertificateChain); n > maxCertificateChainBytes || n <= size {
		t.Fatalf("chain is %d bytes, want between %d and %d", n, size, maxCertificateChainBytes)
	}
}

// load refuses a certificate file larger than maxCAFileBytes and more issuer
// certificates than maxIssuerCertificates, before it parses them.
func TestLoadBoundsTheInput(t *testing.T) {
	pki := newThreeLevel(t)

	t.Run("file size", func(t *testing.T) {
		certPath, keyPath := writeChainFiles(t, t.TempDir(), pki.issuing.key, pki.issuing.cert, pki.intermediate.cert)
		certPEM := append(pemOf(pki.issuing.cert, pki.intermediate.cert), bytes.Repeat([]byte("#\n"), maxCAFileBytes/2)...)
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			t.Fatalf("write tls.crt: %v", err)
		}
		_, err := New(certPath, keyPath)
		if err == nil || !strings.Contains(err.Error(), "is larger than 262144 bytes") {
			t.Fatalf("New error = %v, want the file size limit", err)
		}
	})

	t.Run("chain depth", func(t *testing.T) {
		parent := newChainCA(t, "level-0", nil, nil)
		certs := []*x509.Certificate{parent.cert}
		for i := 1; i <= maxIssuerCertificates+1; i++ {
			parent = newChainCA(t, "level-"+string(rune('0'+i)), parent, nil)
			certs = append([]*x509.Certificate{parent.cert}, certs...)
		}
		certPath, keyPath := writeChainFiles(t, t.TempDir(), parent.key, certs...)
		_, err := New(certPath, keyPath)
		if err == nil || !strings.Contains(err.Error(), "more than the limit of 8") {
			t.Fatalf("New error = %v, want the depth limit", err)
		}

		certPath, keyPath = writeChainFiles(t, t.TempDir(), parent.key, certs[:maxIssuerCertificates+1]...)
		if _, err := New(certPath, keyPath); err != nil {
			t.Fatalf("New refused %d issuer certificates: %v", maxIssuerCertificates, err)
		}
	})
}

// The signer checks names and signatures of each link, not the whole path.
// These tests record what it accepts today: an issuer with path length 0 that
// signs another CA, and an issuer whose name constraints exclude the leaf.
// Both load and sign, a verifier that trusts only the root rejects the leaf,
// and a verifier that trusts the signing CA directly accepts it. ADR-0012
// records this limit.
func TestLoadDoesNotCheckPathConstraints(t *testing.T) {
	root := newChainCA(t, "root.example.org", nil, nil)
	pathLenZero := newCertFromTemplate(t, &x509.Certificate{
		Subject:        pkix.Name{CommonName: "intermediate.example.org"},
		MaxPathLenZero: true,
	}, root, nil)
	excluded := newCertFromTemplate(t, &x509.Certificate{
		Subject:            pkix.Name{CommonName: "intermediate.example.org"},
		ExcludedURIDomains: []string{"corp.example"},
	}, root, nil)

	for name, tc := range map[string]struct {
		intermediate *chainCA
		want         string
	}{
		"path length 0":          {intermediate: pathLenZero, want: "too many intermediates for path length constraint"},
		"excluded URI by issuer": {intermediate: excluded, want: "is excluded by constraint"},
	} {
		t.Run(name, func(t *testing.T) {
			issuing := newChainCA(t, "issuing.example.org", tc.intermediate, nil)
			certPath, keyPath := writeChainFiles(t, t.TempDir(), issuing.key, issuing.cert, tc.intermediate.cert, root.cert)
			ca, err := New(certPath, keyPath)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			cfg := testConfig(t)
			cfg.URIs = []*url.URL{{Scheme: "spiffe", Host: "corp.example", Path: "/ns/default/sa/default"}}
			cert, err := ca.Sign(cfg)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			chain := parseChain(t, []byte(cert.CertificateChain))
			if err := verifyWithRootOnly(chain, root.cert); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("verify with only the root: err = %v, want it to contain %q", err, tc.want)
			}
			if err := verifyWithRootOnly(chain[:2], issuing.cert); err != nil {
				t.Fatalf("verify with the signing CA as trust anchor: %v", err)
			}
		})
	}
}

// An RSA root with a SHA-1 self-signature is a root too.
func TestIsSelfSignedRecognisesAnRSASHA1Root(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "legacy-rsa-root.example.org"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		SignatureAlgorithm:    x509.SHA1WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	if !isSelfSigned(cert) {
		t.Fatal("isSelfSigned did not report an RSA root with a SHA-1 self-signature")
	}
}

// OpenSSL reads a block with the label X509 CERTIFICATE or TRUSTED CERTIFICATE
// as a certificate. tls.X509KeyPair skips it, so the issuer would disappear
// from the chain. Such a block is refused at startup and on a reload, and the
// reload is recorded as failed.
func TestLoadRefusesAlternateCertificateLabels(t *testing.T) {
	pki := newThreeLevel(t)
	for _, label := range []string{"X509 CERTIFICATE", "TRUSTED CERTIFICATE"} {
		relabeled := pem.EncodeToMemory(&pem.Block{Type: label, Bytes: pki.intermediate.cert.Raw})
		for layout, certPEM := range map[string][]byte{
			// Without the check, Go reads the signing CA alone and the chain
			// loses the intermediate without an error.
			"last block":            bytes.Join([][]byte{pemOf(pki.issuing.cert), relabeled}, nil),
			"block before the root": bytes.Join([][]byte{pemOf(pki.issuing.cert), relabeled, pemOf(pki.root.cert)}, nil),
		} {
			t.Run(label+"/"+layout, func(t *testing.T) {
				testAlternateCertificateLabel(t, pki, label, certPEM)
			})
		}
	}
}

// testAlternateCertificateLabel expects certPEM, with a relabeled block 2, to
// be refused at startup and on a reload, and the reload to count as failed.
func testAlternateCertificateLabel(t *testing.T, pki threeLevel, label string, certPEM []byte) {
	t.Helper()
	want := fmt.Sprintf("PEM block 2 in the certificate file has the label %q", label)
	expectRefusedAtStartupAndOnReload(t, pki, pki.issuing.key, certPEM, want)

	t.Run("recorded reload", func(t *testing.T) {
		dir := t.TempDir()
		certPath, keyPath := writeChainFiles(t, dir, pki.issuing.key, pki.issuing.cert, pki.intermediate.cert)
		ca, err := New(certPath, keyPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		expiry := ca.CertificateNotAfter()
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			t.Fatalf("write tls.crt: %v", err)
		}
		_, failures, err := ca.attemptReload()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("attemptReload error = %v, want it to contain %q", err, want)
		}
		if failures != 1 {
			t.Errorf("failures = %d, want 1", failures)
		}
		if got := ca.CertificateNotAfter(); !got.Equal(expiry) {
			t.Errorf("CertificateNotAfter = %v after the refused reload, want %v", got, expiry)
		}
	})
}

// A private key in tls.crt, as in a combined file, loses no certificate. 3.2.1
// accepted it, and load accepts it too.
func TestLoadAcceptsPrivateKeyInCertificateFile(t *testing.T) {
	pki := newThreeLevel(t)
	certPath, keyPath := writeChainFiles(t, t.TempDir(), pki.issuing.key)
	keyDER, err := x509.MarshalECPrivateKey(pki.issuing.key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := append(pemOf(pki.issuing.cert, pki.intermediate.cert, pki.root.cert),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	ca, err := New(certPath, keyPath)
	if err != nil {
		t.Fatalf("New refused a private key in tls.crt: %v", err)
	}
	if got := len(ca.Certificates()); got != 3 {
		t.Fatalf("Certificates() has %d entries, want 3", got)
	}
}
