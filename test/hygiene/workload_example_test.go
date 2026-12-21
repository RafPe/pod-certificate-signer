package hygiene

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
)

// exampleWorkloadPod is the flagship example manifest: operators copy it
// verbatim and the e2e suite applies it as-is.
const exampleWorkloadPod = "workload-pod.yaml"

// TestWorkloadPodExampleIssuesUnderIdentityConstraints guards the flagship
// example against the failure it shipped with until issue #87: it requested
// <sa>.<ns>.svc and a literal IP SAN, neither of which the signer grants, so
// the manifest could not issue unless the operator opened the
// --allow-unverified-identities escape hatch. Everything the live manifest
// requests must resolve to an identity the signer derives from the
// apiserver-verified request fields; a value that needs the escape hatch
// belongs in a commented block, not in the manifest.
//
// This is one half of the guarantee that the example issues on a default
// install. The other half is
// TestAnnotationInterpolationEnabledByDefault in cmd/podcertificate-signer,
// which proves ${...} interpolation is what the binary and the chart ship.
// This test fixes EnableInterpolation itself, so it cannot see a regression of
// that default, and that test says nothing about the example. Neither is
// meaningful alone - do not remove or simplify one without the other.
func TestWorkloadPodExampleIssuesUnderIdentityConstraints(t *testing.T) {
	checkExampleIssues(t, exampleWorkloadPod, podcertificate.Options{EnableInterpolation: true})
}

// exampleNamespacedWorkloadPod is the example for a signer that runs with
// --require-namespaced-identities (ADR-0008).
const exampleNamespacedWorkloadPod = "workload-pod-namespaced.yaml"

// TestNamespacedWorkloadPodExampleIssues keeps the second example inside the
// namespace-bound identity set, and inside the default set, so it works before
// and after 4.0.0 turns the flag on.
func TestNamespacedWorkloadPodExampleIssues(t *testing.T) {
	for _, strict := range []bool{true, false} {
		checkExampleIssues(t, exampleNamespacedWorkloadPod, podcertificate.Options{
			EnableInterpolation:         true,
			RequireNamespacedIdentities: strict,
		})
	}
}

// exampleX509SVIDWorkloadPod is the example for a signer that runs with
// --x509-svid-profile (ADR-0010). It has no identity annotation.
const exampleX509SVIDWorkloadPod = "workload-pod-x509-svid.yaml"

// TestX509SVIDWorkloadPodExampleIssues checks that the example sets no
// identity annotation and issues with the profile, with strict mode on and
// off, with one URI SAN: the service-account SPIFFE ID.
func TestX509SVIDWorkloadPodExampleIssues(t *testing.T) {
	path := filepath.Join("..", "..", "examples", exampleX509SVIDWorkloadPod)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile(%q) = %v", path, err)
	}
	for _, doc := range decodeDocuments(t, path, data) {
		if doc.GetKind() != "Pod" {
			continue
		}
		for _, request := range podCertificateRequests(t, path, doc) {
			if len(request.userAnnotations) != 0 {
				t.Errorf("%s sets userAnnotations %v, want none", path, request.userAnnotations)
			}
			// The example names Envoy as a peer. Envoy 1.40.2 with its default
			// TLS parameters does not offer ed25519 signatures, so a peer with
			// an ED25519 key fails the handshake.
			if request.keyType != "ECDSAP256" {
				t.Errorf("%s: keyType = %q, want %q so that an Envoy peer with default TLS parameters accepts the certificate",
					path, request.keyType, "ECDSAP256")
			}
			// The pod metadata is the deprecated fallback source. A signer
			// key there, even one equal to the default, would stand in for
			// the default that the example shows.
			for key := range doc.GetAnnotations() {
				if strings.HasPrefix(key, request.signerName+"-") {
					t.Errorf("%s sets the pod annotation %q, want no key of signer %s in the pod metadata", path, key, request.signerName)
				}
			}
		}
	}
	for _, strict := range []bool{false, true} {
		configs := checkExampleIssues(t, exampleX509SVIDWorkloadPod, podcertificate.Options{
			EnableInterpolation:         true,
			RequireNamespacedIdentities: strict,
			X509SVIDProfile:             true,
			AllowPodAnnotations:         true,
		})
		for i, config := range configs {
			if len(config.URIs) != 1 || config.URIs[0].String() != "spiffe://cluster.local/ns/default/sa/default" {
				t.Errorf("strict=%v projection %d: URIs = %v, want the service-account SPIFFE ID", strict, i, config.URIs)
			}
			if !slices.Equal(config.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}) {
				t.Errorf("strict=%v projection %d: ExtKeyUsage = %v, want client and server", strict, i, config.ExtKeyUsage)
			}
			// The signer, not an annotation in either source, sets both fields.
			if config.Sources.URIs != podcertificate.SourceDefault || config.Sources.ExtKeyUsage != podcertificate.SourceDefault {
				t.Errorf("strict=%v projection %d: sources of URIs and ExtKeyUsage = %q and %q, want %q for both",
					strict, i, config.Sources.URIs, config.Sources.ExtKeyUsage, podcertificate.SourceDefault)
			}
		}
	}
}

// checkExampleIssues builds the certificate configuration of each podCertificate
// source of the example file with opts, and fails when the signer would deny it.
// The pod gets the metadata annotations of the manifest, so that with
// opts.AllowPodAnnotations the deprecated pod-annotation path is checked too.
// It returns the configuration of each source, in order.
func checkExampleIssues(t *testing.T, file string, opts podcertificate.Options) []*podcertificate.Config {
	t.Helper()
	path := filepath.Join("..", "..", "examples", file)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile(%q) = %v, want the workload example to exist", path, err)
	}

	var pod *unstructured.Unstructured
	for _, doc := range decodeDocuments(t, path, data) {
		if doc.GetKind() == "Pod" {
			pod = doc
			break
		}
	}
	if pod == nil {
		t.Fatalf("%s contains no Pod document", path)
	}

	// The service account is read from the manifest rather than assumed. The
	// fallback mirrors both Kubernetes and the chart's DNS-SAN admission
	// policy, which substitutes the literal "default" when
	// spec.serviceAccountName is unset.
	serviceAccountName, _, err := unstructured.NestedString(pod.Object, "spec", "serviceAccountName")
	if err != nil {
		t.Fatalf("%s: spec.serviceAccountName not readable: %v", path, err)
	}
	if serviceAccountName == "" {
		serviceAccountName = "default"
	}

	requests := podCertificateRequests(t, path, pod)
	if len(requests) == 0 {
		t.Fatalf("%s: found no podCertificate projected volume source; the example was restructured "+
			"out from under this test", path)
	}

	var configs []*podcertificate.Config
	for _, request := range requests {
		t.Run(request.signerName, func(t *testing.T) {
			pcr := &certificatesv1.PodCertificateRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "pcr", Namespace: pod.GetNamespace()},
				Spec: certificatesv1.PodCertificateRequestSpec{
					SignerName:                request.signerName,
					PodName:                   pod.GetName(),
					PodUID:                    types.UID("11111111-2222-3333-4444-555555555555"),
					ServiceAccountName:        serviceAccountName,
					NodeName:                  types.NodeName("node-1"),
					UnverifiedUserAnnotations: request.userAnnotations,
				},
			}
			workload := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: pod.GetName(), Namespace: pod.GetNamespace(), Annotations: pod.GetAnnotations()},
			}

			// AllowUnverifiedIdentities is deliberately left false: that is the
			// property under test. EnableInterpolation is on because the
			// example is written in ${...}; the chart shipping it on is what
			// the cmd-side test named above asserts.
			// The kubelet's CSR carries no SANs, only a key; the key is never
			// signed with here.
			csr := &podcertificate.CSR{
				PublicKey:          ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public(),
				PublicKeyAlgorithm: x509.Ed25519,
			}
			config, err := podcertificate.NewConfig(context.Background(), pcr, workload, csr, opts)
			if err != nil {
				t.Fatalf("%s requests an identity the signer does not grant: %v\n"+
					"every live value must resolve to a verified pod identity; move anything needing "+
					"--allow-unverified-identities into a commented block", path, err)
			}
			if err := config.Validate(); err != nil {
				t.Fatalf("%s resolves to an invalid certificate configuration: %v", path, err)
			}
			configs = append(configs, config)
		})
	}
	if len(configs) != len(requests) {
		t.FailNow()
	}
	return configs
}

// certificateRequest is one podCertificate projected volume source of the
// example: the signer it names and the annotations it asks that signer for.
type certificateRequest struct {
	signerName      string
	keyType         string
	userAnnotations map[string]string
}

// podCertificateRequests collects every podCertificate projected volume source
// declared by the pod.
func podCertificateRequests(t *testing.T, path string, pod *unstructured.Unstructured) []certificateRequest {
	t.Helper()

	volumes, found, err := unstructured.NestedSlice(pod.Object, "spec", "volumes")
	if err != nil || !found {
		t.Fatalf("%s: spec.volumes not readable (found=%t): %v", path, found, err)
	}

	var requests []certificateRequest
	for i, v := range volumes {
		volume, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("%s: spec.volumes[%d] is %T, want a mapping", path, i, v)
		}
		sources, found, err := unstructured.NestedSlice(volume, "projected", "sources")
		if err != nil {
			t.Fatalf("%s: spec.volumes[%d].projected.sources not readable: %v", path, i, err)
		}
		if !found {
			continue
		}
		for j, s := range sources {
			source, ok := s.(map[string]any)
			if !ok {
				t.Fatalf("%s: spec.volumes[%d].projected.sources[%d] is %T, want a mapping", path, i, j, s)
			}
			certificate, found, err := unstructured.NestedMap(source, "podCertificate")
			if err != nil {
				t.Fatalf("%s: podCertificate source not readable: %v", path, err)
			}
			if !found {
				continue
			}
			signerName, _, err := unstructured.NestedString(certificate, "signerName")
			if err != nil {
				t.Fatalf("%s: podCertificate.signerName not readable: %v", path, err)
			}
			keyType, _, err := unstructured.NestedString(certificate, "keyType")
			if err != nil {
				t.Fatalf("%s: podCertificate.keyType not readable: %v", path, err)
			}
			userAnnotations, _, err := unstructured.NestedStringMap(certificate, "userAnnotations")
			if err != nil {
				t.Fatalf("%s: podCertificate.userAnnotations not readable: %v", path, err)
			}
			requests = append(requests, certificateRequest{
				signerName:      signerName,
				keyType:         keyType,
				userAnnotations: userAnnotations,
			})
		}
	}
	return requests
}

// The cn of the namespaced example is the FQDN form, which RFC 5280 limits to
// 64 characters. In a namespace whose name makes it longer, the signer denies
// the request with the common name limit, not with an unclear error.
func TestNamespacedWorkloadPodExampleCommonNameLimit(t *testing.T) {
	path := filepath.Join("..", "..", "examples", exampleNamespacedWorkloadPod)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile(%q) = %v", path, err)
	}
	var pod *unstructured.Unstructured
	for _, doc := range decodeDocuments(t, path, data) {
		if doc.GetKind() == "Pod" {
			pod = doc
		}
	}
	if pod == nil {
		t.Fatalf("%s contains no Pod document", path)
	}
	// "pcs-example-namespaced-workload" + "." + 21 characters + ".svc.cluster.local" is 71 characters.
	const namespace = "team-payments-staging"
	for _, request := range podCertificateRequests(t, path, pod) {
		pcr := &certificatesv1.PodCertificateRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "pcr", Namespace: namespace},
			Spec: certificatesv1.PodCertificateRequestSpec{
				SignerName:                request.signerName,
				PodName:                   pod.GetName(),
				ServiceAccountName:        "default",
				UnverifiedUserAnnotations: request.userAnnotations,
			},
		}
		workload := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: pod.GetName(), Namespace: namespace}}
		csr := &podcertificate.CSR{
			PublicKey:          ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public(),
			PublicKeyAlgorithm: x509.Ed25519,
		}
		_, err := podcertificate.NewConfig(context.Background(), pcr, workload, csr,
			podcertificate.Options{EnableInterpolation: true, RequireNamespacedIdentities: true})
		if err == nil || !strings.Contains(err.Error(), "exceeds the 64 character limit") {
			t.Errorf("NewConfig in namespace %q = %v, want the 64-character common name denial", namespace, err)
		}
	}
}
