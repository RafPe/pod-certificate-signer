//go:build e2e
// +build e2e

package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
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
	return newPaddedIssuerChainCert(commonName, parent, key, notBefore, notAfter, 0)
}

// newPaddedIssuerChainCert is newIssuerChainCert with a non-critical extension
// of padding bytes, which verifiers ignore. It makes the certificate larger.
func newPaddedIssuerChainCert(
	commonName string, parent *issuerChainCert, key *ecdsa.PrivateKey, notBefore, notAfter time.Time, padding int,
) issuerChainCert {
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
	if padding > 0 {
		template.ExtraExtensions = []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1},
			Value: bytes.Repeat([]byte{'p'}, padding),
		}}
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

// newIssuerChainPKI creates the hierarchy. The names carry suffix, so two
// hierarchies of one run have different certificates and names. The
// intermediate expires before the issuing CA, so the expiry gauge must report
// the intermediate. Both leave room for the default 24h lifetime.
func newIssuerChainPKI(suffix string) issuerChainPKI {
	GinkgoHelper()

	now := time.Now()
	root := newIssuerChainCert("e2e-root"+suffix+".example.org", nil, nil, now.Add(-time.Hour), now.Add(96*time.Hour))
	intermediate := newIssuerChainCert("e2e-intermediate"+suffix+".example.org", &root, nil, now.Add(-time.Hour), now.Add(60*time.Hour))
	issuing := newIssuerChainCert("e2e-issuing"+suffix+".example.org", &intermediate, nil, now.Add(-time.Hour), now.Add(caLifecycleValidity))
	return issuerChainPKI{root: root, intermediate: intermediate, issuing: issuing}
}

// keyPair returns the CA secret material for the hierarchy: tls.crt holds the
// issuing CA, then the given intermediate, then the root. cert-manager
// usually omits the root. The fixture includes it to cover the form in which
// the signer must leave the root out of the chain.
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

	// The refusal must be for the missing intermediate (X509_V_ERR 20), not
	// for an unrelated failure of the command.
	out, _ = opensslVerify(dir, "any", chain[:2], rootPath)
	Expect(out).NotTo(ContainSubstring(": OK"),
		"openssl must refuse the leaf and the issuing CA alone, or the spec does not exercise the intermediate: %s", out)
	Expect(out).To(ContainSubstring("unable to get local issuer certificate"),
		"openssl must refuse the leaf and the issuing CA alone because the intermediate is missing: %s", out)
}

// expectTrustBundleHoldsOnlySigningCAs asserts that the published bundle
// leads with the issuing CA of pki and holds neither its intermediate nor its
// root. The bundle publishes signing CAs only, and an extra anchor there would
// let a workload trust the whole hierarchy.
func expectTrustBundleHoldsOnlySigningCAs(pki issuerChainPKI) {
	GinkgoHelper()

	Eventually(func(g Gomega) {
		certs := getTrustBundleCertificates(g)
		g.Expect(certs).NotTo(BeEmpty())
		g.Expect(certs[0].Equal(pki.issuing.cert)).To(BeTrue(), "the bundle must lead with the issuing CA")
		for _, cert := range certs {
			g.Expect(cert.Equal(pki.intermediate.cert)).To(BeFalse(), "the bundle must not hold the intermediate")
			g.Expect(cert.Equal(pki.root.cert)).To(BeFalse(), "the bundle must not hold the root")
		}
	}, caPropagationTimeout).Should(Succeed())
}

// expectExpiryGauge waits until the expiry gauge reports notAfter, which shows
// that the controller loaded the CA file that holds it.
func expectExpiryGauge(notAfter time.Time) {
	GinkgoHelper()

	Eventually(func(g Gomega) {
		g.Expect(scrapeMetricValue(g, caExpirationGauge)).To(BeNumerically("==", notAfter.Unix()))
	}, caPropagationTimeout, metricsScrapePollInterval).Should(Succeed())
}

// signingFailedSeries counts requests that the signer failed with
// SigningFailed.
const signingFailedSeries = `podcertificatesigner_podcertificaterequests_total{outcome="failed",reason="SigningFailed"}`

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

			pki = newIssuerChainPKI("")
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

			By("verifying that the trust bundle holds the issuing CA, not the intermediate or the root")
			expectTrustBundleHoldsOnlySigningCAs(pki)

			By("verifying that the expiry gauge reports the intermediate, which expires first")
			expectExpiryGauge(pki.intermediate.cert.NotAfter)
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

			By("verifying that the refusal is a failure streak, and the gauge still reports the last good chain")
			Eventually(func(g Gomega) {
				body := scrapeControllerMetrics(g)
				g.Expect(metricValue(g, body, caReloadFailuresGauge)).To(BeNumerically(">", 0),
					"the refused reload must count as a failure")
				g.Expect(metricValue(g, body, caExpirationGauge)).To(BeNumerically("==", pki.intermediate.cert.NotAfter.Unix()),
					"the refused reload must not change the expiry gauge")
			}, caPropagationTimeout, metricsScrapePollInterval).Should(Succeed())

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

		It("keeps a request pending past a short intermediate, and issues it after an issuer-only renewal", Label(nightlyLabel), func() {
			By("rotating to an intermediate under the same key that expires in 12 hours")
			now := time.Now()
			short := newIssuerChainCert(pki.intermediate.cert.Subject.CommonName, &pki.root, pki.intermediate.key,
				now.Add(-time.Hour), now.Add(12*time.Hour))
			applyCAMaterial(pki.keyPair(short.cert).CertPEM, pki.keyPair(short.cert).KeyPEM)
			expectExpiryGauge(short.cert.NotAfter)

			var requeuesBefore float64
			Eventually(func(g Gomega) {
				requeuesBefore = scrapeMetricValue(g, caUnusableRequeueSeries)
			}, caPropagationTimeout, metricsScrapePollInterval).Should(Succeed())

			By("verifying that a 1-hour request still issues, bounded by the short intermediate")
			hour := createCertTestPod(certTestPod{name: "pcs-issuer-chain-1h", keyType: "ECDSAP256",
				userAnnotations: map[string]string{signerName + "-duration": "1h"}})
			chain := expectIssued(hour)
			Expect(chain).To(HaveLen(3))
			Expect(chain[2].Equal(short.cert)).To(BeTrue(), "the chain must hold the short intermediate")
			expectRootOnlyVerification(chain, pki.root.cert)

			By("creating a workload whose default 24-hour lifetime ends after the intermediate")
			pod := createCertTestPod(certTestPod{name: "pcs-issuer-chain-24h", keyType: "ECDSAP256"})
			Eventually(func(g Gomega) {
				g.Expect(scrapeMetricValue(g, caUnusableRequeueSeries)).To(BeNumerically(">", requeuesBefore),
					"a lifetime past the intermediate must requeue with CASignerUnusable")
			}, caPropagationTimeout, metricsScrapePollInterval).Should(Succeed())
			Consistently(func(g Gomega) {
				pcr := findPodCertificateRequest(g, pod)
				g.Expect(terminalConditionsOf(pcr)).To(BeEmpty(),
					"a lifetime past the intermediate must leave request %s pending, it carries %v", pcr.Name, pcr.Status.Conditions)
				expectStatusFieldsCleared(g, pcr)
			}, 30*time.Second, 5*time.Second).Should(Succeed())

			By("renewing only the intermediate, with the same issuing CA")
			applyCAMaterial(pki.keyPair(pki.intermediate.cert).CertPEM, pki.keyPair(pki.intermediate.cert).KeyPEM)
			expectExpiryGauge(pki.intermediate.cert.NotAfter)
			// A reload does not re-enqueue a pending request. The nudge takes
			// the workqueue backoff out of the measurement.
			nudgeRequest(pod)

			By("verifying that the pending request issues, without being recreated")
			chain = expectIssued(pod)
			expectChainOfThreeLevels(chain, pki)
			expectRootOnlyVerification(chain, pki.root.cert)
		})

		It("stores one failure for a request whose chain is larger than status.certificateChain allows", Label(nightlyLabel), func() {
			By("rotating to an intermediate padded so that the chain fits only without a leaf")
			now := time.Now()
			notAfter := now.Add(50 * time.Hour)
			pemSize := func(certs ...*x509.Certificate) int {
				n := 0
				for _, cert := range certs {
					n += len(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
				}
				return n
			}
			// A leaf takes about 1,000 bytes of PEM, so 101,800 bytes for the
			// issuing CA and the intermediate leave too little room for it.
			const target = 101800
			padding := target
			var padded issuerChainCert
			for range 5 {
				padded = newPaddedIssuerChainCert(pki.intermediate.cert.Subject.CommonName, &pki.root, pki.intermediate.key,
					now.Add(-time.Hour), notAfter, padding)
				size := pemSize(pki.issuing.cert, padded.cert)
				if size > target-100 && size <= target {
					break
				}
				padding -= (size - target + 50) * 3 * 64 / (4 * 65)
			}
			Expect(pemSize(pki.issuing.cert, padded.cert)).To(BeNumerically("~", target-50, 50))
			material := pki.keyPair(padded.cert)
			applyCAMaterial(material.CertPEM, material.KeyPEM)
			expectExpiryGauge(padded.cert.NotAfter)

			var failedBefore float64
			Eventually(func(g Gomega) {
				failedBefore = scrapeMetricValue(g, signingFailedSeries)
			}, caPropagationTimeout, metricsScrapePollInterval).Should(Succeed())

			// The counter counts stored outcomes, not signatures. A stale read can
			// sign a second time without a second stored failure. The controller
			// test TestOversizeChainSignsAgainOnStaleRead counts the signatures.
			By("verifying that the request fails with SigningFailed and one failure is stored")
			pod := createCertTestPod(certTestPod{name: "pcs-issuer-chain-oversize", keyType: "ECDSAP256"})
			failure := expectFailed(pod, "SigningFailed")
			Expect(failure.Message).To(ContainSubstring("more than the 102400 bytes that status.certificateChain allows"))
			Consistently(func(g Gomega) {
				g.Expect(scrapeMetricValue(g, signingFailedSeries)).To(BeNumerically("==", failedBefore+1),
					"the oversize request must store exactly one failure")
			}, 30*time.Second, metricsScrapePollInterval).Should(Succeed())

			By("restoring the unpadded intermediate")
			applyCAMaterial(pki.keyPair(pki.intermediate.cert).CertPEM, pki.keyPair(pki.intermediate.cert).KeyPEM)
			expectExpiryGauge(pki.intermediate.cert.NotAfter)
		})

		It("returns the same chain for an X.509-SVID, which go-spiffe verifies with only the root", Label(nightlyLabel), func() {
			By("installing the x509-svid-profile, which re-applies the dev CA")
			installProfile(x509SVIDProfileInstallArgs)

			// A second hierarchy: its issuing CA has not been published
			// before, so the wait for it to lead the bundle cannot match a
			// publication from before the profile install.
			pki = newIssuerChainPKI("-svid")
			rotateCA(pki.keyPair(pki.intermediate.cert))
			expectExpiryGauge(pki.intermediate.cert.NotAfter)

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
