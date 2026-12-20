package controller

import (
	"crypto/x509"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	certificatesv1 "k8s.io/api/certificates/v1"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
)

// ADR-0010: the X.509-SVID signer runs with --x509-svid-profile and
// --require-namespaced-identities. A request without an identity annotation
// gets one URI SAN, the service-account SPIFFE ID, and both extended key
// usages. A request that the profile does not allow is denied.
var _ = Describe("PodCertificateRequest Controller with the X.509-SVID profile", func() {
	It("issues an X.509-SVID leaf to a request without an identity annotation", func() {
		pcr := createPodAndRequest("svid-default", testX509SVIDSignerName, nil)
		leaf := issuedLeaf(pcr)
		Expect(uriStrings(leaf)).To(Equal([]string{"spiffe://cluster.local/ns/default/sa/default"}))
		Expect(leaf.ExtKeyUsage).To(ConsistOf(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth))
		Expect(leaf.DNSNames).To(Equal([]string{
			pcr.Spec.PodName + ".default.pod.cluster.local",
			pcr.Spec.PodName + ".default.svc.cluster.local",
		}))
		Expect(leaf.Subject.CommonName).To(BeEmpty(), "strict mode signs no default common name")
	})

	It("denies a request for one extended key usage and names the annotation", func() {
		key := testX509SVIDSignerName + "-eku"
		pcr := createPodAndRequest("svid-eku", testX509SVIDSignerName, map[string]string{key: "client"})
		denied := waitForCondition(pcr, certificatesv1.PodCertificateRequestConditionTypeDenied)
		Expect(denied.Reason).To(Equal(string(outcome.InvalidUserConfig)))
		Expect(denied.Message).To(ContainSubstring(`annotation "` + key + `"`))
		Expect(denied.Message).To(ContainSubstring("--x509-svid-profile requires the extended key usages client and server"))
	})

	It("denies a request for two URIs", func() {
		pcr := createPodAndRequest("svid-two-uris", testX509SVIDSignerName, map[string]string{
			testX509SVIDSignerName + "-uris": "spiffe://cluster.local/ns/default/sa/default,spiffe://cluster.local/ns/default/pod/pcr-svid-two-uris",
		})
		denied := waitForCondition(pcr, certificatesv1.PodCertificateRequestConditionTypeDenied)
		Expect(denied.Reason).To(Equal(string(outcome.InvalidUserConfig)))
		Expect(denied.Message).To(ContainSubstring("--x509-svid-profile allows exactly one URI SAN"))
	})
})
