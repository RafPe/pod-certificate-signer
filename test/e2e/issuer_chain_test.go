//go:build e2e
// +build e2e

package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/testutil"
)

// issuerChainLabel selects the specs of this file, in both tiers, with
// E2E_LABEL_FILTER=issuer-chain.
const issuerChainLabel = "issuer-chain"

// caExpirationGauge is the earliest NotAfter in tls.crt, as a Unix timestamp.
const caExpirationGauge = `podcertificatesigner_ca_expiration_timestamp_seconds`

// issuerChainCert is one CA certificate of the three-level hierarchy, with its
// key.
type issuerChainCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// issuerChainPKI is a root, an intermediate signed by the root, and an issuing
// CA signed by the intermediate. The issuing CA is the signing CA of the
// controller.
type issuerChainPKI struct {
	root, intermediate, issuing issuerChainCert
}

// newIssuerChainCert creates a CA certificate for commonName, signed by
// parent, or self-signed when parent is nil. A nil key creates a new key.
func newIssuerChainCert(commonName string, parent *issuerChainCert, key *ecdsa.PrivateKey, notBefore, notAfter time.Time) issuerChainCert {
	GinkgoHelper()

	if key == nil {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred(), "generate key for %s", commonName)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	Expect(err).NotTo(HaveOccurred(), "generate serial for %s", commonName)

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	issuerCert, issuerKey := template, key
	if parent != nil {
		issuerCert, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuerCert, &key.PublicKey, issuerKey)
	Expect(err).NotTo(HaveOccurred(), "create certificate for %s", commonName)
	cert, err := x509.ParseCertificate(der)
	Expect(err).NotTo(HaveOccurred(), "parse certificate for %s", commonName)
	return issuerChainCert{cert: cert, key: key}
}

// newIssuerChainPKI creates the hierarchy. The intermediate expires before
// the issuing CA, so the expiry gauge must report the intermediate. Both
// leave room for the default 24h lifetime.
func newIssuerChainPKI() issuerChainPKI {
	GinkgoHelper()

	now := time.Now()
	root := newIssuerChainCert("e2e-root.example.org", nil, nil, now.Add(-time.Hour), now.Add(96*time.Hour))
	intermediate := newIssuerChainCert("e2e-intermediate.example.org", &root, nil, now.Add(-time.Hour), now.Add(60*time.Hour))
	issuing := newIssuerChainCert("e2e-issuing.example.org", &intermediate, nil, now.Add(-time.Hour), now.Add(caLifecycleValidity))
	return issuerChainPKI{root: root, intermediate: intermediate, issuing: issuing}
}

// keyPair returns the CA secret material for the hierarchy: tls.crt holds the
// issuing CA, then the given intermediate, then the root, as cert-manager
// writes it.
func (p issuerChainPKI) keyPair(intermediate *x509.Certificate) *testutil.KeyPair {
	GinkgoHelper()

	certs := []*x509.Certificate{p.issuing.cert, intermediate, p.root.cert}
	certPEM := make([]byte, 0, len(certs)*1024)
	for _, cert := range certs {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	keyDER, err := x509.MarshalECPrivateKey(p.issuing.key)
	Expect(err).NotTo(HaveOccurred(), "marshal the issuing CA key")
	return &testutil.KeyPair{
		Cert:    p.issuing.cert,
		Key:     p.issuing.key,
		CertPEM: certPEM,
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

// expectRootOnlyVerification verifies the leaf of chain the way a client that
// trusts only the root does: with Go crypto/x509 and with openssl. The rest
// of chain is the only source of intermediates.
func expectRootOnlyVerification(chain []*x509.Certificate, root *x509.Certificate) {
	GinkgoHelper()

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
	Expect(err).NotTo(HaveOccurred(), "Go x509 must verify the leaf with only the root as trust anchor")

	dir := GinkgoT().TempDir()
	rootPath := writePEM(dir, "root.pem", []*x509.Certificate{root})
	out, err := opensslVerify(dir, "any", chain, rootPath)
	Expect(err).NotTo(HaveOccurred(), "openssl verify with only the root failed: %s", out)
	Expect(out).To(ContainSubstring(": OK"), "openssl verify with only the root: %s", out)

	out, err = opensslVerify(dir, "any", chain[:2], rootPath)
	Expect(err != nil || !strings.Contains(out, ": OK")).To(BeTrue(),
		"openssl must refuse the leaf and the issuing CA alone, or the spec does not exercise the intermediate: %s", out)
}

// expectChainOfThreeLevels asserts that chain is the leaf, the issuing CA and
// the intermediate of pki, without the root.
func expectChainOfThreeLevels(chain []*x509.Certificate, pki issuerChainPKI) {
	GinkgoHelper()

	Expect(chain).To(HaveLen(3), "the chain must be the leaf, the issuing CA and the intermediate")
	Expect(chain[1].Equal(pki.issuing.cert)).To(BeTrue(), "the second certificate must be the issuing CA")
	Expect(chain[2].Equal(pki.intermediate.cert)).To(BeTrue(), "the third certificate must be the intermediate")
	Expect(chain[0].NotAfter.After(pki.intermediate.cert.NotAfter)).To(BeFalse(),
		"the leaf must not outlive the intermediate")
}

// defineIssuerChainTests proves that the controller returns the issuer chain
// of its signing CA from tls.crt (ADR-0012). It rotates the CA, so it runs
// after the CA lifecycle and interop containers. The high-availability
// container that follows installs a fresh release with the dev CA.
func defineIssuerChainTests() {
	Context("Issuer chain of a three-level CA", Label(issuerChainLabel), func() {
		var pki issuerChainPKI

		BeforeAll(func() {
			// A run with E2E_LABEL_FILTER=issuer-chain installs no profile
			// before this container, so nothing has resolved the pod yet.
			resolveControllerPod()

			By("authorizing the metrics scrapes that read the expiry gauge")
			authorizeMetricsScrapes()

			pki = newIssuerChainPKI()
			rotateCA(pki.keyPair(pki.intermediate.cert))
		})

		It("returns the leaf, the issuing CA and the intermediate, which a client that trusts only the root verifies", func() {
			By("creating a workload pod")
			pod := createCertTestPod(certTestPod{name: "pcs-issuer-chain", keyType: "ECDSAP256"})

			By("waiting for the PodCertificateRequest to be issued")
			chain := expectIssued(pod)
			expectChainOfThreeLevels(chain, pki)

			By("verifying the leaf with only the root as trust anchor")
			expectRootOnlyVerification(chain, pki.root.cert)

			By("verifying that the expiry gauge reports the intermediate, which expires first")
			Eventually(func(g Gomega) {
				g.Expect(scrapeMetricValue(g, caExpirationGauge)).To(
					BeNumerically("==", pki.intermediate.cert.NotAfter.Unix()))
			}, caPropagationTimeout, metricsScrapePollInterval).Should(Succeed())
		})

		It("refuses an expired intermediate and keeps the last good chain", Label(nightlyLabel), func() {
			good := currentCA()
			failuresBefore := controllerLogLineCount(caReloadFailedLine, "has expired")

			By("writing tls.crt with an expired intermediate under the same key")
			now := time.Now()
			expired := newIssuerChainCert(pki.intermediate.cert.Subject.CommonName, &pki.root, pki.intermediate.key,
				now.Add(-48*time.Hour), now.Add(-time.Hour))
			bad := pki.keyPair(expired.cert)
			applyCAMaterial(bad.CertPEM, bad.KeyPEM)

			By("waiting for the controller to refuse the reload")
			Eventually(func(g Gomega) {
				g.Expect(controllerLogLineCount(caReloadFailedLine, "has expired")).To(BeNumerically(">", failuresBefore),
					"the controller must refuse tls.crt with an expired intermediate")
			}, caPropagationTimeout).Should(Succeed())

			By("verifying that a new pod still gets the last good chain")
			pod := createCertTestPod(certTestPod{name: "pcs-issuer-chain-expired", keyType: "ECDSAP256"})
			chain := expectIssued(pod)
			expectChainOfThreeLevels(chain, pki)
			expectRootOnlyVerification(chain, pki.root.cert)

			By("restoring the good material, so the failure streak ends")
			var successBefore float64
			Eventually(func(g Gomega) {
				successBefore = scrapeMetricValue(g, caReloadLastSuccessGauge)
			}, caPropagationTimeout, metricsScrapePollInterval).Should(Succeed())
			applyCAMaterial(good.CertPEM, good.KeyPEM)
			Eventually(func(g Gomega) {
				body := scrapeControllerMetrics(g)
				g.Expect(metricValue(g, body, caReloadLastSuccessGauge)).To(BeNumerically(">", successBefore))
				g.Expect(metricValue(g, body, caReloadFailuresGauge)).To(BeZero())
			}, caPropagationTimeout, metricsScrapePollInterval).Should(Succeed())
		})

		It("returns the same chain for an X.509-SVID, which go-spiffe verifies with only the root", Label(nightlyLabel), func() {
			By("installing the x509-svid-profile, which re-applies the dev CA")
			installProfile(x509SVIDProfileInstallArgs)
			rotateCA(pki.keyPair(pki.intermediate.cert))

			By("creating a workload pod without an identity annotation")
			pod := createCertTestPod(certTestPod{name: "pcs-issuer-chain-svid", keyType: "ECDSAP256"})
			chain := expectIssued(pod)
			expectChainOfThreeLevels(chain, pki)

			wantID := fmt.Sprintf("spiffe://%s/ns/%s/sa/default", customTrustDomain, workloadNamespace)
			Expect(uriStrings(chain[0])).To(Equal([]string{wantID}))

			By("verifying the leaf with only the root as trust anchor")
			expectRootOnlyVerification(chain, pki.root.cert)

			By("parsing and verifying the X.509-SVID with go-spiffe and only the root in the bundle")
			dir := GinkgoT().TempDir()
			out, err := svidCheck(customTrustDomain,
				writePEM(dir, "chain.pem", chain),
				writePEM(dir, "root.pem", []*x509.Certificate{pki.root.cert}))
			Expect(err).NotTo(HaveOccurred(), "go-spiffe must accept the chain with only the root: %s", out)
			Expect(strings.TrimSpace(out)).To(Equal(wantID))
		})
	})
}
