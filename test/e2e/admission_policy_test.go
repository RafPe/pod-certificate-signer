//go:build e2e
// +build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/rafpe/kubernetes-podcertificate-signer/test/utils"
)

func dryRunPodAdmission(name, requestedSigner string, annotations map[string]string) (string, error) {
	return dryRunPodAdmissionAs(name, requestedSigner, "", annotations)
}

// dryRunPodAdmissionAs is dryRunPodAdmission for a pod that runs as
// serviceAccount. An empty serviceAccount leaves spec.serviceAccountName unset.
func dryRunPodAdmissionAs(name, requestedSigner, serviceAccount string, annotations map[string]string) (string, error) {
	pod := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: workloadNamespace,
		},
		Spec: corev1.PodSpec{
			ServiceAccountName: serviceAccount,
			Containers: []corev1.Container{{
				Name:    "workload",
				Image:   "busybox:1.37",
				Command: []string{"sleep", "60"},
			}},
			Volumes: []corev1.Volume{{
				Name: "certificate",
				VolumeSource: corev1.VolumeSource{
					Projected: &corev1.ProjectedVolumeSource{
						Sources: []corev1.VolumeProjection{{
							PodCertificate: &corev1.PodCertificateProjection{
								SignerName:           requestedSigner,
								KeyType:              "ED25519",
								CredentialBundlePath: "credentialbundle.pem",
								UserAnnotations:      annotations,
							},
						}},
					},
				},
			}},
		},
	}

	manifest, err := json.Marshal(pod)
	if err != nil {
		return "", err
	}
	cmd := exec.Command("kubectl", "create", "--dry-run=server", "-f", "-")
	cmd.Stdin = bytes.NewReader(manifest)
	return utils.Run(cmd)
}

func defineAdmissionPolicyTests() {
	defineX509SVIDPolicyExampleTests()

	Context("DNS SAN ValidatingAdmissionPolicy", func() {
		BeforeAll(func() {
			By("waiting for the admission policy to compile without type-check warnings")
			Eventually(func(g Gomega) {
				cmd := exec.Command("kubectl", "get", "validatingadmissionpolicy",
					releaseName+"-dns-san-validation", "-o", "json")
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).NotTo(ContainSubstring("expressionWarnings"))
			}).Should(Succeed())
		})

		DescribeTable("admits valid or out-of-scope Pod certificate requests",
			func(name, requestedSigner string, annotations map[string]string) {
				output, err := dryRunPodAdmission(name, requestedSigner, annotations)
				Expect(err).NotTo(HaveOccurred(), output)
			},
			Entry("a 63-character DNS label", "vap-valid-63", signerName, map[string]string{
				signerName + "-san": strings.Repeat("a", 63) + ".example.org",
			}),
			Entry("multiple valid DNS SANs", "vap-valid-list", signerName, map[string]string{
				signerName + "-san": "api.example.org, web.example.org",
			}),
			Entry("pod identity interpolation", "vap-valid-pod", signerName, map[string]string{
				signerName + "-san": "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}",
			}),
			Entry("default service account interpolation", "vap-valid-sa", signerName, map[string]string{
				signerName + "-san": "${pod.serviceAccountName}.${pod.namespace}.svc",
			}),
			Entry("matching signer without SAN annotation", "vap-no-san", signerName, map[string]string{
				signerName + "-cn": "valid.example.org",
			}),
			Entry("another signer", "vap-other-signer", "other.example/signer", map[string]string{
				"other.example/signer-san": strings.Repeat("a", 64) + ".example.org",
			}),
		)

		DescribeTable("rejects malformed effective DNS SANs at Pod admission",
			func(name, san string) {
				output, err := dryRunPodAdmission(name, signerName, map[string]string{signerName + "-san": san})
				Expect(err).To(HaveOccurred(), output)
				Expect(output).To(ContainSubstring("each label must be at most 63 characters"))
			},
			Entry("64-character label", "vap-invalid-64", strings.Repeat("a", 64)+".example.org"),
			Entry("prefix makes interpolated pod label too long", strings.Repeat("p", 58), "prefix-${pod.name}.example.org"),
			Entry("one invalid SAN in a list", "vap-invalid-list", "valid.example.org,"+strings.Repeat("a", 64)+".example.org"),
			Entry("empty list member", "vap-empty-member", "valid.example.org,,other.example.org"),
			Entry("empty DNS label", "vap-empty-label", "a..example.org"),
			Entry("trailing hyphen", "vap-trailing-hyphen", "invalid-.example.org"),
			Entry("invalid character", "vap-invalid-char", "invalid_name.example.org"),
			Entry("complete name over 253 characters", "vap-too-long", strings.Repeat("a.", 126)+"aa"),
			Entry("unsupported interpolation variable", "vap-unknown-var", "${pod.uid}.example.org"),
			Entry("unterminated interpolation variable", "vap-unterminated", "${pod.name.example.org"),
		)
	})
}

// applyPolicyExample applies the example manifest examples/<file> after the
// replacements old->new, waits until its policy has no type-check warnings,
// and deletes it again at cleanup.
func applyPolicyExample(file, policyName string, replacements ...string) {
	GinkgoHelper()
	root, err := utils.GetProjectDir()
	Expect(err).NotTo(HaveOccurred())
	data, err := os.ReadFile(filepath.Join(root, "examples", file))
	Expect(err).NotTo(HaveOccurred())
	manifest := strings.NewReplacer(replacements...).Replace(string(data))
	if len(replacements) > 0 {
		Expect(manifest).NotTo(Equal(string(data)), "the replacements must change the example")
	}
	cmd := exec.Command("kubectl", "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(manifest)
	out, err := utils.Run(cmd)
	Expect(err).NotTo(HaveOccurred(), out)
	DeferCleanup(func() {
		cmd := exec.Command("kubectl", "delete", "--ignore-not-found", "-f", "-")
		cmd.Stdin = strings.NewReader(manifest)
		_, _ = utils.Run(cmd)
		// The deletion takes effect after a short delay. Wait, so that a later
		// spec that creates a pod for the signer is not judged by the policy.
		expectAdmissionEventually("policy-removed", signerName, map[string]string{signerName + "-eku": "client"}, true, "")
	})
	Eventually(func(g Gomega) {
		out, err := utils.Run(exec.Command("kubectl", "get", "validatingadmissionpolicy", policyName, "-o", "json"))
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(out).To(ContainSubstring("typeChecking"))
		g.Expect(out).NotTo(ContainSubstring("expressionWarnings"))
	}).Should(Succeed())
}

// setWorkloadNamespaceMetadata sets a label or an annotation (kind "label" or
// "annotate") on the workload namespace, and removes it at cleanup.
func setWorkloadNamespaceMetadata(kind, key, value string) {
	GinkgoHelper()
	out, err := utils.Run(exec.Command("kubectl", kind, "namespace", workloadNamespace, key+"="+value, "--overwrite"))
	Expect(err).NotTo(HaveOccurred(), out)
	DeferCleanup(func() {
		_, _ = utils.Run(exec.Command("kubectl", kind, "namespace", workloadNamespace, key+"-"))
	})
}

// createWorkloadServiceAccount creates a service account in the workload
// namespace, so that a dry-run pod can name it, and deletes it at cleanup.
func createWorkloadServiceAccount(name string) {
	GinkgoHelper()
	out, err := utils.Run(exec.Command("kubectl", "create", "serviceaccount", name, "-n", workloadNamespace))
	Expect(err).NotTo(HaveOccurred(), out)
	DeferCleanup(func() {
		_, _ = utils.Run(exec.Command("kubectl", "delete", "serviceaccount", name, "-n", workloadNamespace, "--ignore-not-found"))
	})
}

// expectAdmissionEventually waits until a dry-run create of a pod with a
// projection for requestedSigner and annotations is admitted (want true) or
// rejected with a message that contains reject. A new policy takes effect
// after a short delay.
func expectAdmissionEventually(name, requestedSigner string, annotations map[string]string, want bool, reject string) {
	GinkgoHelper()
	expectAdmissionAsEventually(name, requestedSigner, "", annotations, want, reject)
}

// expectAdmissionAsEventually is expectAdmissionEventually for a pod that runs
// as serviceAccount.
func expectAdmissionAsEventually(name, requestedSigner, serviceAccount string, annotations map[string]string, want bool, reject string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		out, err := dryRunPodAdmissionAs(name, requestedSigner, serviceAccount, annotations)
		if want {
			g.Expect(err).NotTo(HaveOccurred(), out)
			return
		}
		g.Expect(err).To(HaveOccurred(), out)
		g.Expect(out).To(ContainSubstring(reject))
	}).Should(Succeed())
}

// defineX509SVIDPolicyExampleTests runs the admission policy examples for a
// signer with --x509-svid-profile against the API server (ADR-0010). A
// projection without annotations gets client and server usage from such a
// signer, so the policies must also judge a projection without annotations.
func defineX509SVIDPolicyExampleTests() {
	Context("X.509-SVID signer access policy example", func() {
		const reject = "may not use signer " + signerName
		BeforeEach(func() {
			applyPolicyExample("validating-admission-policy-x509-svid.yaml", "pcs-x509-svid-signer-access")
		})

		It("rejects a projection without annotations in a namespace without the label", func() {
			expectAdmissionEventually("svid-vap-unlabeled", signerName, nil, false, reject)
			expectAdmissionEventually("svid-vap-other-signer", "other.example/signer", nil, true, "")
		})

		// Each case below keeps the account list and changes one predicate,
		// so a policy without the label check or without the account check
		// fails one of them.
		It("rejects a listed service account in a namespace without the label", func() {
			createWorkloadServiceAccount("api")
			setWorkloadNamespaceMetadata("annotate", "pcs.example.org/x509-svid-service-accounts", "api, default")
			expectAdmissionAsEventually("svid-vap-unlabeled-api", signerName, "api", nil, false, reject)
			expectAdmissionEventually("svid-vap-unlabeled-default", signerName, nil, false, reject)
		})

		It("admits a listed named account and rejects an unlisted one under the same label and list", func() {
			createWorkloadServiceAccount("api")
			createWorkloadServiceAccount("worker")
			setWorkloadNamespaceMetadata("label", "pcs.example.org/x509-svid", "true")
			setWorkloadNamespaceMetadata("annotate", "pcs.example.org/x509-svid-service-accounts", "api")
			expectAdmissionAsEventually("svid-vap-named-api", signerName, "api", nil, true, "")
			expectAdmissionAsEventually("svid-vap-named-worker", signerName, "worker", nil, false, reject)
			expectAdmissionEventually("svid-vap-named-default", signerName, nil, false, reject)
		})

		It("admits only a listed service account in a labeled namespace", func() {
			setWorkloadNamespaceMetadata("label", "pcs.example.org/x509-svid", "true")
			expectAdmissionEventually("svid-vap-no-list", signerName, nil, false, reject)
			setWorkloadNamespaceMetadata("annotate", "pcs.example.org/x509-svid-service-accounts", "api")
			expectAdmissionEventually("svid-vap-not-listed", signerName, nil, false, reject)
			setWorkloadNamespaceMetadata("annotate", "pcs.example.org/x509-svid-service-accounts", "api, default")
			expectAdmissionEventually("svid-vap-listed", signerName, nil, true, "")
		})
	})

	Context("EKU policy example for a signer with the profile", func() {
		const reject = "may only request certificate EKU"
		profileSigner := []string{"- name: profileSigner\n      expression: \"false\"", "- name: profileSigner\n      expression: \"true\""}

		It("admits a projection without an eku key in a server-only namespace while profileSigner is false", func() {
			applyPolicyExample("validating-admission-policy-eku.yaml", "pcs-eku-by-namespace")
			expectAdmissionEventually("eku-vap-reject-check", signerName, map[string]string{signerName + "-eku": "client"}, false, reject)
			expectAdmissionEventually("eku-vap-off-default", signerName, nil, true, "")
		})

		It("rejects a projection without an eku key unless the namespace profile is both, with profileSigner true", func() {
			applyPolicyExample("validating-admission-policy-eku.yaml", "pcs-eku-by-namespace", profileSigner...)
			expectAdmissionEventually("eku-vap-server-only", signerName, nil, false, reject)
			setWorkloadNamespaceMetadata("label", "pcs.example.org/eku-profile", "both")
			expectAdmissionEventually("eku-vap-both", signerName, nil, true, "")
			expectAdmissionEventually("eku-vap-both-explicit", signerName, map[string]string{signerName + "-eku": "client,server"}, true, "")
		})
	})
}
