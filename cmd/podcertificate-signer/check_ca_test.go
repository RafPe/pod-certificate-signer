package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/authority"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
)

// checkCA is a CA certificate and its key, generated in memory for the
// --check-ca fixtures.
type checkCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// newCheckCA creates a CA certificate for commonName, valid from notBefore to
// notAfter. With a nil parent the certificate is a self-signed root.
func newCheckCA(t *testing.T, commonName string, parent *checkCA, notBefore, notAfter time.Time) *checkCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key for %s: %v", commonName, err)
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
	return &checkCA{cert: cert, key: key}
}

// checkFixture is the content of a tls.crt and a tls.key. The key is kept as
// PEM and DER so that a test can search the output for it.
type checkFixture struct {
	certPEM []byte
	keyPEM  []byte
	keyDER  []byte
}

func newCheckFixture(t *testing.T, key *ecdsa.PrivateKey, certs ...*x509.Certificate) checkFixture {
	t.Helper()
	bundle := make([]byte, 0, len(certs)*1024)
	for _, cert := range certs {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return checkFixture{
		certPEM: bundle,
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		keyDER:  keyDER,
	}
}

// write writes the fixture into a new temporary directory and returns the
// paths of tls.crt and tls.key.
func (f checkFixture) write(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, f.certPEM, 0o600); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	if err := os.WriteFile(keyPath, f.keyPEM, 0o600); err != nil {
		t.Fatalf("write tls.key: %v", err)
	}
	return certPath, keyPath
}

// checkCase is one --check-ca fixture: the files on disk and the verdict the
// startup gives for them.
type checkCase struct {
	name     string
	certPath string
	keyPath  string
	key      checkFixture
	// wantLines is the exact stdout on acceptance. It is empty on refusal.
	wantLines []string
	// wantErr is a part of the refusal text. It is empty on acceptance.
	wantErr string
}

// checkCases builds the fixtures shared by the --check-ca tests. now is the
// time the check is told it is. Validity periods are relative to it, because
// load checks them against the real clock.
func checkCases(t *testing.T, now time.Time) []checkCase {
	t.Helper()
	format := func(tm time.Time) string { return tm.UTC().Format(time.RFC3339) }
	validFrom := now.Add(-time.Hour)

	root := newCheckCA(t, "root.example.org", nil, validFrom, now.Add(720*time.Hour))
	intermediate := newCheckCA(t, "intermediate.example.org", root, validFrom, now.Add(360*time.Hour))
	issuing := newCheckCA(t, "issuing.example.org", intermediate, validFrom, now.Add(240*time.Hour))
	good := newCheckFixture(t, issuing.key, issuing.cert, intermediate.cert, root.cert)
	goodCert, goodKey := good.write(t)

	shortIntermediate := newCheckCA(t, "short-intermediate.example.org", root, validFrom, now.Add(100*time.Hour))
	underShort := newCheckCA(t, "issuing.example.org", shortIntermediate, validFrom, now.Add(240*time.Hour))
	short := newCheckFixture(t, underShort.key, underShort.cert, shortIntermediate.cert, root.cert)
	shortCert, shortKey := short.write(t)

	single := newCheckCA(t, "single.example.org", nil, validFrom, now.Add(48*time.Hour))
	singleFixture := newCheckFixture(t, single.key, single.cert)
	singleCert, singleKey := singleFixture.write(t)

	soon := newCheckCA(t, "soon.example.org", nil, validFrom, now.Add(2*time.Hour))
	soonFixture := newCheckFixture(t, soon.key, soon.cert)
	soonCert, soonKey := soonFixture.write(t)

	expiredIntermediate := newCheckCA(t, "expired-intermediate.example.org", root, now.Add(-48*time.Hour), now.Add(-time.Hour))
	underExpired := newCheckCA(t, "issuing.example.org", expiredIntermediate, validFrom, now.Add(240*time.Hour))
	expired := newCheckFixture(t, underExpired.key, underExpired.cert, expiredIntermediate.cert, root.cert)
	expiredCert, expiredKey := expired.write(t)

	wrongOrder := newCheckFixture(t, issuing.key, issuing.cert, root.cert, intermediate.cert)
	wrongOrderCert, wrongOrderKey := wrongOrder.write(t)

	damaged := newCheckFixture(t, issuing.key, issuing.cert, intermediate.cert, root.cert)
	damaged.certPEM = append(damaged.certPEM, []byte("-----BEGIN CERTIFICATE-----\nnot base64\n")...)
	damagedCert, damagedKey := damaged.write(t)

	mismatch := newCheckFixture(t, root.key, issuing.cert, intermediate.cert, root.cert)
	mismatchCert, mismatchKey := mismatch.write(t)

	// OpenSSL reads these labels as certificates. Go skips them, so without
	// the check the intermediate would disappear from the chain unnoticed.
	relabeled := func(label string) (string, string) {
		f := newCheckFixture(t, issuing.key, issuing.cert)
		f.certPEM = append(f.certPEM, pem.EncodeToMemory(&pem.Block{Type: label, Bytes: intermediate.cert.Raw})...)
		return f.write(t)
	}
	x509LabelCert, x509LabelKey := relabeled("X509 CERTIFICATE")
	trustedLabelCert, trustedLabelKey := relabeled("TRUSTED CERTIFICATE")

	// A combined file: the key after the certificates. 3.2.1 accepted it and
	// no certificate is lost, so the check accepts it too.
	combined := newCheckFixture(t, issuing.key, issuing.cert, intermediate.cert, root.cert)
	combined.certPEM = append(combined.certPEM, combined.keyPEM...)
	combinedCert, combinedKey := combined.write(t)

	missingDir := t.TempDir()

	return []checkCase{
		{
			name: "good chain", certPath: goodCert, keyPath: goodKey, key: good,
			wantLines: []string{
				fmt.Sprintf(`certificate 1 (signing CA): subject="CN=issuing.example.org" notAfter=%s`, format(issuing.cert.NotAfter)),
				fmt.Sprintf(`certificate 2: subject="CN=intermediate.example.org" notAfter=%s`, format(intermediate.cert.NotAfter)),
				fmt.Sprintf(`certificate 3: subject="CN=root.example.org" notAfter=%s`, format(root.cert.NotAfter)),
				fmt.Sprintf("earliest expiry: %s (certificate 1), remaining 240h0m0s", format(issuing.cert.NotAfter)),
				"result: the signer accepts the CA files",
			},
		},
		{
			name: "intermediate expires first", certPath: shortCert, keyPath: shortKey, key: short,
			wantLines: []string{
				fmt.Sprintf(`certificate 1 (signing CA): subject="CN=issuing.example.org" notAfter=%s`, format(underShort.cert.NotAfter)),
				fmt.Sprintf(`certificate 2: subject="CN=short-intermediate.example.org" notAfter=%s`, format(shortIntermediate.cert.NotAfter)),
				fmt.Sprintf(`certificate 3: subject="CN=root.example.org" notAfter=%s`, format(root.cert.NotAfter)),
				fmt.Sprintf("earliest expiry: %s (certificate 2), remaining 100h0m0s", format(shortIntermediate.cert.NotAfter)),
				"result: the signer accepts the CA files",
			},
		},
		{
			name: "single self-signed CA", certPath: singleCert, keyPath: singleKey, key: singleFixture,
			wantLines: []string{
				fmt.Sprintf(`certificate 1 (signing CA): subject="CN=single.example.org" notAfter=%s`, format(single.cert.NotAfter)),
				fmt.Sprintf("earliest expiry: %s (certificate 1), remaining 48h0m0s", format(single.cert.NotAfter)),
				"result: the signer accepts the CA files",
			},
		},
		{
			name: "expiry less than the default duration away", certPath: soonCert, keyPath: soonKey, key: soonFixture,
			wantLines: []string{
				fmt.Sprintf(`certificate 1 (signing CA): subject="CN=soon.example.org" notAfter=%s`, format(soon.cert.NotAfter)),
				fmt.Sprintf("earliest expiry: %s (certificate 1), remaining 2h0m0s", format(soon.cert.NotAfter)),
				fmt.Sprintf("warning: the earliest expiry is less than %s away, the default certificate lifetime of a pod",
					podcertificate.DefaultDuration),
				"result: the signer accepts the CA files",
			},
		},
		{
			name: "expired intermediate", certPath: expiredCert, keyPath: expiredKey, key: expired,
			wantErr: "chain certificate 1 (CN=expired-intermediate.example.org): ",
		},
		{
			name: "wrong order", certPath: wrongOrderCert, keyPath: wrongOrderKey, key: wrongOrder,
			wantErr: "chain certificate 1 (CN=root.example.org) is a self-signed root, but certificates follow it",
		},
		{
			name: "damaged PEM block", certPath: damagedCert, keyPath: damagedKey, key: damaged,
			wantErr: "PEM block 4 in the certificate file is damaged or incomplete",
		},
		{
			name: "X509 CERTIFICATE label", certPath: x509LabelCert, keyPath: x509LabelKey,
			wantErr: `PEM block 2 in the certificate file has the label "X509 CERTIFICATE", use the label "CERTIFICATE"`,
		},
		{
			name: "TRUSTED CERTIFICATE label", certPath: trustedLabelCert, keyPath: trustedLabelKey,
			wantErr: `PEM block 2 in the certificate file has the label "TRUSTED CERTIFICATE", use the label "CERTIFICATE"`,
		},
		{
			name: "private key in tls.crt", certPath: combinedCert, keyPath: combinedKey, key: combined,
			wantLines: []string{
				fmt.Sprintf(`certificate 1 (signing CA): subject="CN=issuing.example.org" notAfter=%s`, format(issuing.cert.NotAfter)),
				fmt.Sprintf(`certificate 2: subject="CN=intermediate.example.org" notAfter=%s`, format(intermediate.cert.NotAfter)),
				fmt.Sprintf(`certificate 3: subject="CN=root.example.org" notAfter=%s`, format(root.cert.NotAfter)),
				fmt.Sprintf("earliest expiry: %s (certificate 1), remaining 240h0m0s", format(issuing.cert.NotAfter)),
				"result: the signer accepts the CA files",
			},
		},
		{
			name: "key does not match", certPath: mismatchCert, keyPath: mismatchKey, key: mismatch,
			wantErr: "private key does not match public key",
		},
		{
			name:     "missing file",
			certPath: filepath.Join(missingDir, "tls.crt"), keyPath: filepath.Join(missingDir, "tls.key"),
			wantErr: "no such file or directory",
		},
	}
}

func TestRunCheckCA(t *testing.T) {
	now := time.Now()
	for _, tc := range checkCases(t, now) {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runCheckCA(tc.certPath, tc.keyPath, now, &stdout, &stderr)

			if tc.wantErr == "" {
				if code != 0 {
					t.Fatalf("runCheckCA() = %d, want 0; stderr: %s", code, stderr.String())
				}
				if stderr.Len() != 0 {
					t.Errorf("stderr = %q, want empty", stderr.String())
				}
				if got, want := stdout.String(), strings.Join(tc.wantLines, "\n")+"\n"; got != want {
					t.Errorf("stdout:\n%s\nwant:\n%s", got, want)
				}
				return
			}

			if code != 1 {
				t.Fatalf("runCheckCA() = %d, want 1; stdout: %s", code, stdout.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			got := stderr.String()
			if !strings.HasPrefix(got, "result: the signer refuses the CA files: ") || !strings.HasSuffix(got, "\n") ||
				strings.Count(got, "\n") != 1 {
				t.Errorf("stderr = %q, want one refusal line", got)
			}
			if !strings.Contains(got, tc.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", got, tc.wantErr)
			}
		})
	}
}

// The check and the startup load the files with the same constructor, so they
// must give the same verdict and the same error text for every fixture.
func TestRunCheckCAMatchesTheStartup(t *testing.T) {
	now := time.Now()
	for _, tc := range checkCases(t, now) {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runCheckCA(tc.certPath, tc.keyPath, now, &stdout, &stderr)

			// The options of run, with the history that the startup reads
			// from the cluster left empty.
			_, err := authority.New(
				tc.certPath,
				tc.keyPath,
				authority.WithPreviousCAs(nil),
				authority.WithMaxPreviousCAs(2),
				authority.WithLogger(logr.Discard()),
			)
			if err == nil {
				if code != 0 {
					t.Fatalf("runCheckCA() = %d, but the startup accepts the files", code)
				}
				return
			}
			if code != 1 {
				t.Fatalf("runCheckCA() = %d, but the startup refuses the files: %v", code, err)
			}
			if got, want := stderr.String(), "result: the signer refuses the CA files: "+err.Error()+"\n"; got != want {
				t.Errorf("stderr = %q, want %q", got, want)
			}
		})
	}
}

// The check prints certificate metadata only: no PEM, no key material.
func TestRunCheckCAPrintsNoKeyMaterial(t *testing.T) {
	now := time.Now()
	for _, tc := range checkCases(t, now) {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			runCheckCA(tc.certPath, tc.keyPath, now, &stdout, &stderr)
			out := stdout.String() + stderr.String()

			for _, banned := range []string{"PRIVATE KEY", "-----BEGIN", "-----END"} {
				if strings.Contains(out, banned) {
					t.Errorf("output contains %q:\n%s", banned, out)
				}
			}
			if tc.key.keyDER == nil {
				return
			}
			body := base64.StdEncoding.EncodeToString(tc.key.keyDER)
			for i := 0; i+16 <= len(body); i += 16 {
				if strings.Contains(out, body[i:i+16]) {
					t.Fatalf("output contains key bytes %q:\n%s", body[i:i+16], out)
				}
			}
			if bytes.Contains([]byte(out), tc.key.keyDER) {
				t.Errorf("output contains the raw key DER")
			}
		})
	}
}

func TestCheckCAFlag(t *testing.T) {
	if f := parseFlags(t); f.checkCA {
		t.Error("--check-ca defaults to true, want false")
	}
	if f := parseFlags(t, "--check-ca"); !f.checkCA {
		t.Error("--check-ca did not set checkCA")
	}
}
