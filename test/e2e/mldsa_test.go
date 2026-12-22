//go:build e2e
// +build e2e

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	"github.com/onsi/ginkgo/v2/types"
	. "github.com/onsi/gomega"

	"github.com/rafpe/kubernetes-podcertificate-signer/test/utils"
)

// mldsaGate is the Kubernetes 1.38 feature gate that admits the ML-DSA
// projection key types. It is beta in 1.38 and on by default only when the
// minimum compatibility version is 1.38. Kubernetes 1.37 has no such gate and
// reports no metric sample for it.
const mldsaGate = "PodCertificateMLDSA"

// mldsaIssuanceTable is the text of the DescribeTable that issues one
// certificate per ML-DSA key type. The suite report counts its entries.
const mldsaIssuanceTable = "issues a conformant certificate for every ML-DSA key type"

// expectedMLDSAGate is the gate state the run expects, from E2E_EXPECT_MLDSA:
// "on", "off", or empty. CI sets it for each Kubernetes version, so a
// cluster that comes up with the wrong gate state fails the run instead of
// skipping the ML-DSA issuance specs. Empty keeps a local run on detection.
var expectedMLDSAGate = os.Getenv("E2E_EXPECT_MLDSA")

// clusterServesMLDSA reports whether kube-apiserver runs with the
// PodCertificateMLDSA feature gate enabled. The suite then expects the ML-DSA
// projection key types to be admitted and issued. kubelet must have the same
// gate enabled to generate the keys. kind/kind-config-mldsa.yaml sets it for
// both.
//
// With E2E_EXPECT_MLDSA=on, the spec fails unless the gate is enabled. With
// E2E_EXPECT_MLDSA=off, the spec fails if the gate is enabled.
func clusterServesMLDSA() bool {
	GinkgoHelper()

	state, err := mldsaGateState()
	Expect(err).NotTo(HaveOccurred(), "Failed to read the %s gate from the kube-apiserver metrics", mldsaGate)
	switch expectedMLDSAGate {
	case "on":
		Expect(state).To(Equal(utils.FeatureGateEnabled),
			"E2E_EXPECT_MLDSA=on, but kube-apiserver reports the %s gate as %s", mldsaGate, state)
	case "off":
		Expect(state).NotTo(Equal(utils.FeatureGateEnabled),
			"E2E_EXPECT_MLDSA=off, but kube-apiserver reports the %s gate as %s", mldsaGate, state)
	case "":
	default:
		Fail(fmt.Sprintf("E2E_EXPECT_MLDSA=%q, want on, off or empty", expectedMLDSAGate))
	}
	return state == utils.FeatureGateEnabled
}

// mldsaGateState reads the kube-apiserver metrics once per suite run.
var mldsaGateState = sync.OnceValues(func() (utils.FeatureGateState, error) {
	output, err := utils.Run(exec.Command("kubectl", "get", "--raw", "/metrics"))
	if err != nil {
		return utils.FeatureGateAbsent, err
	}
	return utils.ParseFeatureGateState(output, mldsaGate)
})

// With E2E_EXPECT_MLDSA=on, every ML-DSA key type must have passed its
// issuance spec. A label filter, a focus or a skip that leaves one out fails
// the suite.
var _ = ReportAfterSuite("ML-DSA issuance coverage", func(report Report) {
	if expectedMLDSAGate != "on" || report.SuiteConfig.DryRun {
		return
	}
	var passed []string
	for _, spec := range report.SpecReports {
		if spec.LeafNodeType != types.NodeTypeIt || spec.State != types.SpecStatePassed {
			continue
		}
		if slices.Contains(spec.ContainerHierarchyTexts, mldsaIssuanceTable) {
			passed = append(passed, spec.LeafNodeText)
		}
	}
	var want []string
	for _, keyType := range mldsaProjectionKeyTypes {
		want = append(want, keyType.keyType)
	}
	slices.Sort(passed)
	slices.Sort(want)
	Expect(passed).To(Equal(want),
		"E2E_EXPECT_MLDSA=on: these ML-DSA issuance specs must pass in this run")
})
