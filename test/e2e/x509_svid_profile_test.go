//go:build e2e
// +build e2e

package e2e

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	certificatesv1 "k8s.io/api/certificates/v1"

	"github.com/rafpe/kubernetes-podcertificate-signer/test/utils"
)

// x509SVIDProfileInstallArgs is the custom-trust-domain profile with
// signer.x509_svid_profile on (ADR-0010).
var x509SVIDProfileInstallArgs = customTrustDomainInstallArgs + " --set signer.x509_svid_profile=true"

// defineX509SVIDProfileTests proves that a pod without an identity annotation
// gets an X.509-SVID leaf that go-spiffe 2.11.0 and OpenSSL both accept, and
// that the profile denies a request for one extended key usage. It is
// declared after custom-trust-domain and before chart-defaults, whose install
// removes the value.
func defineX509SVIDProfileTests() {
	Context("Install profile: x509-svid-profile", func() {
		BeforeAll(func() {
			installProfile(x509SVIDProfileInstallArgs)
		})

		It("issues an X.509-SVID leaf that go-spiffe and OpenSSL accept to a pod without an identity annotation", func() {
			const podName = "pcs-svid-default"

			By("creating a workload pod without an identity annotation")
			// ECDSA P-256, so that any OpenSSL or LibreSSL on the test host
			// can verify the leaf. The profile does not depend on the key type.
			pod := createCertTestPod(certTestPod{name: podName, keyType: "ECDSAP256"})

			By("waiting for the PodCertificateRequest to be issued")
			chain := expectIssued(pod)
			leaf := chain[0]

			wantID := fmt.Sprintf("spiffe://%s/ns/%s/sa/default", customTrustDomain, workloadNamespace)
			Expect(uriStrings(leaf)).To(Equal([]string{wantID}), "the profile adds exactly the service-account SPIFFE ID")
			Expect(leaf.ExtKeyUsage).To(ConsistOf(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth))

			var authorities []*x509.Certificate
			Eventually(func(g Gomega) {
				authorities = getTrustBundleCertificates(g)
				g.Expect(authorities).NotTo(BeEmpty())
			}).Should(Succeed())

			dir := GinkgoT().TempDir()
			chainPath := writePEM(dir, "chain.pem", chain)
			caPath := writePEM(dir, "ca.pem", authorities)

			By("parsing and verifying the chain with go-spiffe 2.11.0 x509svid.ParseAndVerify")
			out, err := svidCheck(customTrustDomain, chainPath, caPath)
			Expect(err).NotTo(HaveOccurred(), "go-spiffe must accept the issued chain as an X.509-SVID: %s", out)
			Expect(strings.TrimSpace(out)).To(Equal(wantID))

			By("verifying the leaf with openssl for server and for client use")
			for _, purpose := range []string{"sslserver", "sslclient"} {
				out, err := opensslVerify(dir, purpose, chain, caPath)
				Expect(err).NotTo(HaveOccurred(), "openssl verify -purpose %s failed: %s", purpose, out)
				Expect(out).To(ContainSubstring(": OK"), "openssl verify -purpose %s: %s", purpose, out)
			}
		})

		It("denies a request for one extended key usage and names the annotation", func() {
			const podName = "pcs-svid-eku-client"
			key := signerName + "-eku"

			By("creating a workload pod that requests client authentication only")
			pod := applyCertTestPod(podName, map[string]string{key: "client"})

			By("waiting for the PodCertificateRequest to be denied")
			denial := expectDenied(pod, certificatesv1.PodCertificateRequestConditionInvalidUserConfig)
			Expect(denial.Message).To(ContainSubstring(`annotation "` + key + `"`))
			Expect(denial.Message).To(ContainSubstring("--x509-svid-profile requires the extended key usages client and server"))
		})
	})
}

// writePEM writes certs as PEM CERTIFICATE blocks to dir/name and returns
// the path.
func writePEM(dir, name string, certs []*x509.Certificate) string {
	GinkgoHelper()
	var b strings.Builder
	for _, cert := range certs {
		Expect(pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})).To(Succeed())
	}
	path := filepath.Join(dir, name)
	Expect(os.WriteFile(path, []byte(b.String()), 0o600)).To(Succeed())
	return path
}

// svidCheck runs the go-spiffe consumer in test/svidcheck, a separate module,
// so that go-spiffe does not enter the go.mod of the signer. It returns the
// standard output: the SPIFFE ID on success.
func svidCheck(trustDomain, chainPath, bundlePath string) (string, error) {
	GinkgoHelper()
	root, err := utils.GetProjectDir()
	Expect(err).NotTo(HaveOccurred())
	cmd := exec.Command("go", "run", ".", "-trust-domain", trustDomain, "-chain", chainPath, "-bundle", bundlePath)
	cmd.Dir = filepath.Join(root, "test", "svidcheck")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return stderr.String(), err
	}
	return string(out), nil
}

// opensslVerify runs `openssl verify -purpose <purpose>` on the leaf of chain,
// with the rest of chain as untrusted intermediates and caPath as the trusted
// CA file, and returns the combined output. Some OpenSSL versions exit 0 on a
// failed verification, so the caller also checks the output.
func opensslVerify(dir, purpose string, chain []*x509.Certificate, caPath string) (string, error) {
	GinkgoHelper()
	args := []string{"verify", "-purpose", purpose, "-CAfile", caPath}
	if len(chain) > 1 {
		args = append(args, "-untrusted", writePEM(dir, "intermediates.pem", chain[1:]))
	}
	args = append(args, writePEM(dir, "leaf.pem", chain[:1]))
	out, err := exec.Command("openssl", args...).CombinedOutput()
	return string(out), err
}
