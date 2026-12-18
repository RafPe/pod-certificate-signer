//go:build e2e
// +build e2e

package e2e

import (
	"os/exec"
	"regexp"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/rafpe/kubernetes-podcertificate-signer/test/utils"
)

// mldsaGateEnabled matches the kube-apiserver metric line that reports the
// PodCertificateMLDSA feature gate as enabled. Kubernetes 1.38 adds the gate
// as beta. It is on by default only when the minimum compatibility version is
// 1.38, and a cluster before 1.38 has no such gate and no metric line.
var mldsaGateEnabled = regexp.MustCompile(`(?m)^kubernetes_feature_enabled\{name="PodCertificateMLDSA"[^}]*\} 1$`)

// clusterServesMLDSA reports whether kube-apiserver runs with the
// PodCertificateMLDSA feature gate enabled. The suite then expects the ML-DSA
// projection key types to be admitted and issued. kubelet must have the same
// gate enabled to generate the keys; kind/kind-config-mldsa.yaml sets it for
// both.
func clusterServesMLDSA() bool {
	GinkgoHelper()

	enabled, err := mldsaGateState()
	Expect(err).NotTo(HaveOccurred(), "Failed to read the kube-apiserver feature gate metrics")
	return enabled
}

// mldsaGateState reads the kube-apiserver metrics once per suite run.
var mldsaGateState = sync.OnceValues(func() (bool, error) {
	output, err := utils.Run(exec.Command("kubectl", "get", "--raw", "/metrics"))
	if err != nil {
		return false, err
	}
	return mldsaGateEnabled.MatchString(output), nil
})
