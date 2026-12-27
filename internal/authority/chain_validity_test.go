package authority

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// An issuer in tls.crt that is expired or not yet valid is refused when it is
// loaded, at startup and on a reload. A reload keeps the last good CA and
// chain, so the signer never emits a chain that a verifier rejects.
func TestLoadRefusesAnIssuerOutsideItsValidity(t *testing.T) {
	now := time.Now()
	root := newChainCA(t, "root.example.org", nil, nil)
	good := newChainCA(t, "intermediate.example.org", root, nil)
	issuing := newChainCA(t, "issuing.example.org", good, nil)

	expired := newChainCAValidFor(t, "intermediate.example.org", root, good.key, now.Add(-48*time.Hour), now.Add(-time.Hour))
	notYetValid := newChainCAValidFor(t, "intermediate.example.org", root, good.key, now.Add(time.Hour), now.Add(48*time.Hour))
	expiredRoot := newChainCAValidFor(t, "root.example.org", nil, root.key, now.Add(-48*time.Hour), now.Add(-time.Hour))

	refused := map[string]struct {
		files []*x509.Certificate
		want  string
	}{
		"expired intermediate": {
			files: []*x509.Certificate{issuing.cert, expired.cert, root.cert},
			want:  "has expired",
		},
		"intermediate not yet valid": {
			files: []*x509.Certificate{issuing.cert, notYetValid.cert},
			want:  "is not yet valid",
		},
		"expired root": {
			files: []*x509.Certificate{issuing.cert, good.cert, expiredRoot.cert},
			want:  "has expired",
		},
	}

	for name, tc := range refused {
		t.Run("startup/"+name, func(t *testing.T) {
			certPath, keyPath := writeChainFiles(t, t.TempDir(), issuing.key, tc.files...)
			_, err := New(certPath, keyPath)
			if err == nil {
				t.Fatal("New accepted an issuer outside its validity period")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New error = %v, want it to contain %q", err, tc.want)
			}
		})

		t.Run("reload/"+name, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath := writeChainFiles(t, dir, issuing.key, issuing.cert, good.cert, root.cert)
			ca, err := New(certPath, keyPath)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			writeChainFiles(t, dir, issuing.key, tc.files...)
			if _, err := ca.load(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("reload error = %v, want it to contain %q", err, tc.want)
			}

			cert, err := ca.Sign(testConfig(t))
			if err != nil {
				t.Fatalf("Sign after the refused reload: %v", err)
			}
			chain := parseChain(t, []byte(cert.CertificateChain))
			if len(chain) != 3 || !chain[2].Equal(good.cert) {
				t.Fatalf("chain after the refused reload = %v, want the last good intermediate", subjects(chain))
			}
			if err := verifyWithRootOnly(chain, root.cert); err != nil {
				t.Fatalf("chain after the refused reload does not verify: %v", err)
			}
		})
	}
}

// An issuer whose NotBefore lies inside clockSkewTolerance is accepted, the
// same tolerance that the signing CA gets. One minute past the tolerance it
// is refused. A verifier without that tolerance rejects the chain until the
// issuer becomes valid, so the release notes tell operators to wait.
func TestLoadAcceptsAnIssuerWithinClockSkew(t *testing.T) {
	for name, tc := range map[string]struct {
		startsIn time.Duration
		accepted bool
	}{
		"4 minutes ahead": {startsIn: clockSkewTolerance - time.Minute, accepted: true},
		"6 minutes ahead": {startsIn: clockSkewTolerance + time.Minute, accepted: false},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			root := newChainCA(t, "root.example.org", nil, nil)
			intermediate := newChainCAValidFor(t, "intermediate.example.org", root, nil, now.Add(tc.startsIn), now.Add(48*time.Hour))
			issuing := newChainCA(t, "issuing.example.org", intermediate, nil)

			certPath, keyPath := writeChainFiles(t, t.TempDir(), issuing.key, issuing.cert, intermediate.cert)
			ca, err := New(certPath, keyPath)
			if !tc.accepted {
				if err == nil || !strings.Contains(err.Error(), "is not yet valid") {
					t.Fatalf("New error = %v, want the issuer refused as not yet valid", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("New refused an issuer inside the clock skew tolerance: %v", err)
			}
			cert, err := ca.Sign(testConfig(t))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := verifyWithRootOnly(parseChain(t, []byte(cert.CertificateChain)), root.cert); err == nil {
				t.Fatal("a verifier accepted the chain before the issuer is valid; the test does not show the effect")
			}
		})
	}
}

// Sign refuses a lifetime that ends after the earliest NotAfter in tls.crt,
// also when that certificate is an issuer and not the signing CA. A leaf that
// outlives its intermediate fails verification for its last part.
func TestSignCapsTheLeafAtTheEarliestNotAfterInTheChain(t *testing.T) {
	now := time.Now()
	short := now.Add(90 * time.Minute)

	shortRoot := newChainCAValidFor(t, "root.example.org", nil, nil, now.Add(-time.Hour), short)
	root := newChainCA(t, "root.example.org", nil, nil)
	shortIntermediate := newChainCAValidFor(t, "intermediate.example.org", root, nil, now.Add(-time.Hour), short)
	longIntermediate := newChainCA(t, "intermediate.example.org", shortRoot, nil)

	for name, tc := range map[string]struct {
		root, intermediate *chainCA
		files              func(issuing *chainCA) []*x509.Certificate
		limitedBy          string
	}{
		"intermediate expires first": {
			root: root, intermediate: shortIntermediate,
			files: func(issuing *chainCA) []*x509.Certificate {
				return []*x509.Certificate{issuing.cert, shortIntermediate.cert}
			},
			limitedBy: "intermediate.example.org",
		},
		"root in tls.crt expires first": {
			root: shortRoot, intermediate: longIntermediate,
			files: func(issuing *chainCA) []*x509.Certificate {
				return []*x509.Certificate{issuing.cert, longIntermediate.cert, shortRoot.cert}
			},
			limitedBy: "root.example.org",
		},
	} {
		t.Run(name, func(t *testing.T) {
			issuing := newChainCA(t, "issuing.example.org", tc.intermediate, nil)
			certPath, keyPath := writeChainFiles(t, t.TempDir(), issuing.key, tc.files(issuing)...)
			ca, err := New(certPath, keyPath)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			if got := ca.CertificateNotAfter(); !got.Equal(short.Truncate(time.Second)) {
				t.Fatalf("CertificateNotAfter() = %v, want the earliest NotAfter in the chain %v", got, short)
			}

			cfg := testConfig(t)
			cfg.Duration = 2 * time.Hour
			_, err = ca.Sign(cfg)
			if !errors.Is(err, ErrCASignerUnusable) {
				t.Fatalf("Sign past the earliest NotAfter: err = %v, want ErrCASignerUnusable", err)
			}
			if !strings.Contains(err.Error(), "exceeds the signer CA validity") || !strings.Contains(err.Error(), tc.limitedBy) {
				t.Fatalf("error = %v, want it to name the CA validity and %s", err, tc.limitedBy)
			}

			cert, err := ca.Sign(testConfig(t))
			if err != nil {
				t.Fatalf("Sign inside the chain validity: %v", err)
			}
			if cert.Leaf.NotAfter.After(short) {
				t.Fatalf("leaf NotAfter %v is after the earliest chain NotAfter %v", cert.Leaf.NotAfter, short)
			}
			if err := verifyWithRootOnly(parseChain(t, []byte(cert.CertificateChain)), tc.root.cert); err != nil {
				t.Fatalf("verify with only the root as trust anchor: %v", err)
			}
		})
	}
}

// An issuer that expires while the signer runs, after a good load, stops
// issuance with ErrCASignerUnusable. The reconciler then requeues, and a CA
// rotation can make the same request succeed.
func TestSignRefusesAfterAnIssuerExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		root := newChainCA(t, "root.example.org", nil, nil)
		intermediate := newChainCAValidFor(t, "intermediate.example.org", root, nil, now.Add(-time.Hour), now.Add(3*time.Hour))
		issuing := newChainCA(t, "issuing.example.org", intermediate, nil)
		certPath, keyPath := writeChainFiles(t, t.TempDir(), issuing.key, issuing.cert, intermediate.cert)
		ca, err := New(certPath, keyPath)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		if _, err := ca.Sign(testConfig(t)); err != nil {
			t.Fatalf("Sign while the intermediate is valid: %v", err)
		}

		time.Sleep(150 * time.Minute)

		_, err = ca.Sign(testConfig(t))
		if !errors.Is(err, ErrCASignerUnusable) || !strings.Contains(err.Error(), "exceeds the signer CA validity") {
			t.Fatalf("Sign after the intermediate can no longer cover the lifetime: err = %v, want ErrCASignerUnusable for the lifetime", err)
		}

		// Past the NotAfter of the intermediate, no lifetime fits.
		time.Sleep(32 * time.Minute)

		_, err = ca.Sign(testConfig(t))
		if !errors.Is(err, ErrCASignerUnusable) || !strings.Contains(err.Error(), "the signer has expired") ||
			!strings.Contains(err.Error(), "intermediate.example.org") {
			t.Fatalf("Sign after the intermediate expired: err = %v, want ErrCASignerUnusable naming the expired intermediate", err)
		}
	})
}
