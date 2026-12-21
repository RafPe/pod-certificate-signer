package controller

import (
	"crypto/x509"
	"encoding/pem"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	certificatesv1 "k8s.io/api/certificates/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
)

// issuedLeaf waits for the Issued condition of pcr and returns the leaf
// certificate that the API server persisted.
func issuedLeaf(pcr *certificatesv1.PodCertificateRequest) *x509.Certificate {
	GinkgoHelper()
	waitForCondition(pcr, certificatesv1.PodCertificateRequestConditionTypeIssued)
	var got certificatesv1.PodCertificateRequest
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pcr), &got)).To(Succeed())
	block, _ := pem.Decode([]byte(got.Status.CertificateChain))
	Expect(block).NotTo(BeNil(), "certificate chain is not PEM")
	leaf, err := x509.ParseCertificate(block.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return leaf
}

func uriStrings(leaf *x509.Certificate) []string {
	out := make([]string, 0, len(leaf.URIs))
	for _, u := range leaf.URIs {
		out = append(out, u.String())
	}
	return out
}

// ADR-0009: the trust-domain signer runs with --trust-domain=corp.example, the
// cluster FQDN cluster.local and interpolation on. Both SPIFFE IDs take the
// trust domain, the old IDs are denied, and the DNS names keep the cluster
// FQDN.
var _ = Describe("PodCertificateRequest Controller with a trust domain", func() {
	uris := testTrustDomainSignerName + "-uris"

	It("issues the service-account and pod SPIFFE IDs under the trust domain and keeps the DNS names", func() {
		pcr := createPodAndRequest("td-sa", testTrustDomainSignerName, map[string]string{
			uris: "spiffe://" + testTrustDomain + "/ns/${pod.namespace}/sa/${pod.serviceAccountName}",
		})
		leaf := issuedLeaf(pcr)
		Expect(uriStrings(leaf)).To(Equal([]string{"spiffe://corp.example/ns/default/sa/default"}))
		Expect(leaf.DNSNames).To(Equal([]string{
			pcr.Spec.PodName + ".default.pod.cluster.local",
			pcr.Spec.PodName + ".default.svc.cluster.local",
		}))

		pcr = createPodAndRequest("td-pod", testTrustDomainSignerName, map[string]string{
			uris: "spiffe://corp.example/ns/default/pod/pcr-td-pod",
		})
		Expect(uriStrings(issuedLeaf(pcr))).To(Equal([]string{"spiffe://corp.example/ns/default/pod/pcr-td-pod"}))
	})

	It("denies the old SPIFFE ID with the cluster FQDN, as a literal and through ${cluster.fqdn}", func() {
		for suffix, value := range map[string]string{
			"td-old-literal": "spiffe://cluster.local/ns/default/sa/default",
			"td-old-interp":  "spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}",
		} {
			pcr := createPodAndRequest(suffix, testTrustDomainSignerName, map[string]string{uris: value})
			denied := waitForCondition(pcr, certificatesv1.PodCertificateRequestConditionTypeDenied)
			Expect(denied.Reason).To(Equal(string(outcome.InvalidUserConfig)))
			Expect(denied.Message).To(ContainSubstring("is not derived from a verified pod identity"))
		}
	})

	It("persists the Denied condition for a requested URI far over the condition message limit", func() {
		long := "spiffe://a/" + strings.Repeat("x", 33000)
		pcr := createPodAndRequest("td-long", testTrustDomainSignerName, map[string]string{uris: long})
		denied := waitForCondition(pcr, certificatesv1.PodCertificateRequestConditionTypeDenied)
		Expect(denied.Reason).To(Equal(string(outcome.InvalidUserConfig)))
		Expect(len(denied.Message)).To(BeNumerically("<=", outcome.ConditionMessageMaxBytes))
		Expect(denied.Message).To(ContainSubstring(`annotation "` + uris + `"`))
		Expect(denied.Message).To(ContainSubstring("is not derived from a verified pod identity"))
	})

	It("keeps the old SPIFFE ID on the signer without a trust domain", func() {
		pcr := createPodAndRequest("td-unset", testSignerName, map[string]string{
			testSignerName + "-uris": "spiffe://cluster.local/ns/default/sa/default",
		})
		Expect(uriStrings(issuedLeaf(pcr))).To(Equal([]string{"spiffe://cluster.local/ns/default/sa/default"}))
	})
})
