package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
)

// exampleMLDSAWorkloadPod is the example for a Kubernetes 1.38 cluster with the
// PodCertificateMLDSA feature gate (ADR-0011).
const exampleMLDSAWorkloadPod = "workload-pod-mldsa.yaml"

// fullSemverImage matches an image reference whose tag is a full semantic
// version, with an optional digest.
var fullSemverImage = regexp.MustCompile(`:[0-9]+\.[0-9]+\.[0-9]+(@sha256:[0-9a-f]{64})?$`)

// TestMLDSAWorkloadPodExampleIssues checks that the ML-DSA example requests an
// ML-DSA key, pins each container image to a full version, and issues under
// the default identity constraints.
func TestMLDSAWorkloadPodExampleIssues(t *testing.T) {
	path := filepath.Join("..", "..", "examples", exampleMLDSAWorkloadPod)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile(%q) = %v", path, err)
	}
	for _, doc := range decodeDocuments(t, path, data) {
		if doc.GetKind() != "Pod" {
			continue
		}
		for _, request := range podCertificateRequests(t, path, doc) {
			switch request.keyType {
			case "MLDSA44", "MLDSA65", "MLDSA87":
			default:
				t.Errorf("%s: keyType = %q, want an ML-DSA key type", path, request.keyType)
			}
		}
		containers, _, err := unstructured.NestedSlice(doc.Object, "spec", "containers")
		if err != nil || len(containers) == 0 {
			t.Fatalf("%s: spec.containers not readable: %v", path, err)
		}
		for _, c := range containers {
			image, _, _ := unstructured.NestedString(c.(map[string]any), "image")
			if !fullSemverImage.MatchString(image) {
				t.Errorf("%s: image %q, want a full semantic version tag such as busybox:1.37.0", path, image)
			}
		}
	}
	checkExampleIssues(t, exampleMLDSAWorkloadPod, podcertificate.Options{EnableInterpolation: true})
}
