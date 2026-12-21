package podcertificate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
)

// The denial reasons the tests below require. A test that accepts any error
// would also pass for a syntax or interpolation error.
const (
	reasonNotVerified  = "is not derived from a verified pod identity"
	reasonNotNamespace = "is a short name, and --require-namespaced-identities denies it"
)

// valuePath is one way a requester supplies a cn or san value.
type valuePath string

const (
	pathRequest valuePath = "request annotation"
	pathPod     valuePath = "pod annotation"
	pathCSR     valuePath = "CSR"
)

// signedCSR returns a parsed PKCS#10 request that carries dnsNames, built and
// encoded as kubelet would send it, so the CSR path is tested from DER.
func signedCSR(t *testing.T, dnsNames []string) *CSR {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: dnsNames}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	csr, err := ParseCSR(der)
	if err != nil {
		t.Fatalf("ParseCSR: %v", err)
	}
	return csr
}

// buildConfig runs NewConfig for a pod that supplies the value under key
// ("-san" or "-cn") through path.
func buildConfig(t *testing.T, path valuePath, podName, ns, sa, key, value string, opts Options) (*Config, error) {
	t.Helper()
	opts.EnableInterpolation = true
	pcr, pod := dottedRequest(podName, ns, sa, nil)
	csr := testCSR(nil)
	switch path {
	case pathRequest:
		pcr.Spec.UnverifiedUserAnnotations = map[string]string{testSignerName + key: value}
	case pathPod:
		pod.Annotations = map[string]string{testSignerName + key: value}
		opts.AllowPodAnnotations = true
	case pathCSR:
		if key != "-san" {
			t.Fatalf("the CSR path carries DNS names only, not %s", key)
		}
		csr = signedCSR(t, []string{value})
		opts.HonorCSRSANs = true
	}
	return NewConfig(context.Background(), pcr, pod, csr, opts)
}

func requireDenial(t *testing.T, config *Config, err error, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("got CN %q, DNS %v, URIs %v; want a denial that says %q", config.CommonName, config.DNSNames, config.URIs, reason)
	}
	if !strings.Contains(err.Error(), reason) {
		t.Fatalf("denial = %q, want it to say %q", err, reason)
	}
}

// identityCase is one requested value and the pod that requests it.
type identityCase struct {
	name, pod, ns, sa, key, value string
}

// Without the flag (option A), each form that a dotted pod or service-account
// name turns into a name of another namespace is denied, on every path that
// carries the value, with the verified-identity reason.
func TestDottedShortFormsDeniedOnEveryPath(t *testing.T) {
	cases := []identityCase{
		{"bare pod name", "kubernetes.default.svc", "agents", "default", "-san", "kubernetes.default.svc"},
		{"pod short form", "kubernetes.default", "svc", "default", "-san", "kubernetes.default.svc"},
		{"service-account short form", "mypod", "svc", "kubernetes.default", "-san", "kubernetes.default.svc"},
		{"bare pod name as cn", "kubernetes.default", "svc", "default", "-cn", "kubernetes.default.svc"},
		{"service-account short form as cn", "mypod", "svc", "kubernetes.default", "-cn", "kubernetes.default.svc"},
	}
	for _, tc := range cases {
		for _, path := range []valuePath{pathRequest, pathPod, pathCSR} {
			if path == pathCSR && tc.key != "-san" {
				continue
			}
			t.Run(tc.name+"/"+string(path), func(t *testing.T) {
				config, err := buildConfig(t, path, tc.pod, tc.ns, tc.sa, tc.key, tc.value, Options{})
				requireDenial(t, config, err, reasonNotVerified)
			})
		}
	}
}

// One denied value denies the whole request, also when the other values of
// the same annotation are valid. This is the compatibility effect for a pod
// that runs as a dotted service account and uses the documented
// "${pod.name}.${pod.namespace}.svc,${pod.serviceAccountName}.${pod.namespace}"
// pattern.
func TestDottedServiceAccountDeniesTheWholeRequest(t *testing.T) {
	config, err := buildConfig(t, pathRequest, "web", "prod", "team.api", "-san",
		"${pod.name}.${pod.namespace}.svc,${pod.serviceAccountName}.${pod.namespace}", Options{})
	requireDenial(t, config, err, reasonNotVerified+`: "team.api.prod"`)
}

// With --require-namespaced-identities, every short form is denied for every
// pod, dotted or not, on every path, with the reason that names the flag.
func TestNamespacedIdentitiesDenyShortForms(t *testing.T) {
	cases := []identityCase{
		{"bare pod name", "web", "prod", "api", "-san", "${pod.name}"},
		{"pod short form", "web", "prod", "api", "-san", "${pod.name}.${pod.namespace}"},
		{"pod .svc short form", "web", "prod", "api", "-san", "${pod.name}.${pod.namespace}.svc"},
		{"pod .pod short form", "web", "prod", "api", "-san", "${pod.name}.${pod.namespace}.pod"},
		{"service-account short form", "web", "prod", "api", "-san", "${pod.serviceAccountName}.${pod.namespace}"},
		{"dotted pod .svc short form", "web.v2", "prod", "api", "-san", "${pod.name}.${pod.namespace}.svc"},
		{"bare pod name as cn", "web", "prod", "api", "-cn", "${pod.name}"},
		{"pod .svc short form as cn", "web", "prod", "api", "-cn", "${pod.name}.${pod.namespace}.svc"},
	}
	strict := Options{RequireNamespacedIdentities: true}
	for _, tc := range cases {
		for _, path := range []valuePath{pathRequest, pathPod, pathCSR} {
			if path == pathCSR && tc.key != "-san" {
				continue
			}
			t.Run(tc.name+"/"+string(path), func(t *testing.T) {
				value := tc.value
				if path == pathCSR {
					// A CSR carries literal names, not placeholders.
					value = interpolateForTest(t, value, tc.pod, tc.ns, tc.sa)
				}
				config, err := buildConfig(t, path, tc.pod, tc.ns, tc.sa, tc.key, value, strict)
				requireDenial(t, config, err, reasonNotNamespace)
			})
		}
	}
}

// interpolateForTest expands the placeholders of value for a pod, as the
// signer would.
func interpolateForTest(t *testing.T, value, pod, ns, sa string) string {
	t.Helper()
	pcr, _ := dottedRequest(pod, ns, sa, nil)
	out, err := interpolate(value, interpolationVars(pcr, DefaultClusterFQDN), true)
	if err != nil {
		t.Fatalf("interpolate(%q): %v", value, err)
	}
	return out
}

// With --require-namespaced-identities, a value that no form of the set can
// produce keeps the ordinary verified-identity reason.
func TestNamespacedIdentitiesKeepTheOrdinaryReasonForForeignValues(t *testing.T) {
	config, err := buildConfig(t, pathRequest, "web", "prod", "api", "-san", "api.other.svc.cluster.local",
		Options{RequireNamespacedIdentities: true})
	requireDenial(t, config, err, reasonNotVerified)
}

// With --require-namespaced-identities, the namespace-bound forms stay
// claimable for dotted and single-label names, as DNS names and as a cn.
func TestNamespacedIdentitiesAcceptBoundForms(t *testing.T) {
	cases := []struct {
		identityCase
		want string
	}{
		{identityCase{"pod .svc FQDN", "web", "prod", "api", "-san", "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}"}, "web.prod.svc.cluster.local"},
		{identityCase{"pod .pod FQDN", "web", "prod", "api", "-san", "${pod.name}.${pod.namespace}.pod.${cluster.fqdn}"}, "web.prod.pod.cluster.local"},
		{identityCase{"dotted pod .svc FQDN", "web.v2", "prod", "team.api", "-san", "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}"}, "web.v2.prod.svc.cluster.local"},
		{identityCase{"FQDN as cn", "web", "prod", "api", "-cn", "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}"}, "web.prod.svc.cluster.local"},
	}
	for _, tc := range cases {
		for _, path := range []valuePath{pathRequest, pathPod, pathCSR} {
			if path == pathCSR && tc.key != "-san" {
				continue
			}
			t.Run(tc.name+"/"+string(path), func(t *testing.T) {
				value := tc.value
				if path == pathCSR {
					value = interpolateForTest(t, value, tc.pod, tc.ns, tc.sa)
				}
				config, err := buildConfig(t, path, tc.pod, tc.ns, tc.sa, tc.key, value, Options{RequireNamespacedIdentities: true})
				if err != nil {
					t.Fatalf("NewConfig: %v", err)
				}
				got := config.CommonName
				if tc.key == "-san" {
					got = strings.Join(config.DNSNames, ",")
				}
				if got != tc.want {
					t.Errorf("%s = %q, want %q", tc.key, got, tc.want)
				}
			})
		}
	}
}

// With --require-namespaced-identities, the default certificate has no common
// name and keeps its default DNS SANs, so no part of it is a short form.
func TestNamespacedIdentitiesDefaultCertificate(t *testing.T) {
	for _, podName := range []string{"web", "kubernetes.default.svc"} {
		t.Run(podName, func(t *testing.T) {
			pcr, pod := dottedRequest(podName, "prod", "default", nil)
			config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{RequireNamespacedIdentities: true})
			if err != nil {
				t.Fatalf("NewConfig: %v", err)
			}
			if config.CommonName != "" {
				t.Errorf("CommonName = %q, want none", config.CommonName)
			}
			want := []string{podName + ".prod.pod.cluster.local", podName + ".prod.svc.cluster.local"}
			if !reflect.DeepEqual(config.DNSNames, want) {
				t.Errorf("DNSNames = %v, want %v", config.DNSNames, want)
			}
			strictSet := verifiedIdentities(pcr, DefaultClusterFQDN, DefaultClusterFQDN, true)
			for _, name := range config.DNSNames {
				if _, ok := strictSet[name]; !ok {
					t.Errorf("DNS name %q is not in the namespace-bound set", name)
				}
			}
		})
	}
}

// With --require-namespaced-identities, a pod whose name has a label over 63
// characters has neither a default SAN nor a default common name, so the
// request is denied unless an annotation supplies an identity. Without the flag
// the 64-character common name carries the identity (TestLongPodNameIdentityFallback).
func TestNamespacedIdentitiesLongLabel(t *testing.T) {
	name := strings.Repeat("a", 64)
	pcr, pod := dottedRequest(name, "prod", "default", nil)
	if _, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{RequireNamespacedIdentities: true}); err == nil {
		t.Fatal("NewConfig() error = nil, want a denial: no common name and no SAN")
	}

	pcr, pod = dottedRequest(name, "prod", "default", map[string]string{
		testSignerName + "-uris": "spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}",
	})
	config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{RequireNamespacedIdentities: true, EnableInterpolation: true})
	if err != nil {
		t.Fatalf("NewConfig with a SPIFFE ID: %v", err)
	}
	if config.CommonName != "" || len(config.DNSNames) != 0 || len(config.URIs) != 1 {
		t.Errorf("got CN %q, DNS %v, URIs %v; want only the SPIFFE ID", config.CommonName, config.DNSNames, config.URIs)
	}
}

// The namespace-bound set holds exactly the DNS names under the cluster FQDN
// and the two SPIFFE IDs.
func TestNamespacedVerifiedIdentitiesSet(t *testing.T) {
	pcr, _ := dottedRequest("web", "prod", "api", nil)
	got := slices.Sorted(func(yield func(string) bool) {
		for k := range verifiedIdentities(pcr, DefaultClusterFQDN, DefaultClusterFQDN, true) {
			if !yield(k) {
				return
			}
		}
	})
	want := []string{
		"spiffe://cluster.local/ns/prod/pod/web",
		"spiffe://cluster.local/ns/prod/sa/api",
		"web.prod.pod.cluster.local",
		"web.prod.svc.cluster.local",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("verifiedIdentities(namespaced) = %v, want %v", got, want)
	}
}

// Without the flag, a certificate that holds a requested short form carries a
// ShortIdentityDeprecated notice. The default certificate, a namespace-bound
// request and the flag-on mode carry none.
func TestShortIdentityDeprecationNotice(t *testing.T) {
	hasNotice := func(config *Config) bool {
		for _, n := range config.Notices {
			if n.Reason == outcome.ShortIdentityDeprecated {
				return true
			}
		}
		return false
	}
	cases := []struct {
		name       string
		key, value string
		opts       Options
		want       bool
	}{
		{"short san", "-san", "${pod.name}.${pod.namespace}.svc", Options{}, true},
		{"service-account short san", "-san", "${pod.serviceAccountName}.${pod.namespace}", Options{}, true},
		{"requested bare cn", "-cn", "${pod.name}", Options{}, true},
		{"FQDN san", "-san", "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}", Options{}, false},
		{"default certificate", "", "", Options{}, false},
		{"flag on", "-san", "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}", Options{RequireNamespacedIdentities: true}, false},
		{"unverified identities allowed", "-san", "web", Options{AllowUnverifiedIdentities: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			annotations := map[string]string{}
			if tc.key != "" {
				annotations[testSignerName+tc.key] = tc.value
			}
			pcr, pod := dottedRequest("web", "prod", "api", annotations)
			opts := tc.opts
			opts.EnableInterpolation = true
			config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
			if err != nil {
				t.Fatalf("NewConfig: %v", err)
			}
			if got := hasNotice(config); got != tc.want {
				t.Errorf("ShortIdentityDeprecated notice = %v (%v), want %v", got, config.Notices, tc.want)
			}
		})
	}
}

// ClusterFQDNOverlapsShortForms detects a last label "pod" or "svc", and
// Validate refuses it only with the flag on.
func TestClusterFQDNOverlap(t *testing.T) {
	for fqdn, want := range map[string]bool{
		"":              false,
		"cluster.local": false,
		"example.svc":   true,
		"cluster.pod":   true,
		"svc.example":   false,
	} {
		opts := Options{ClusterFQDN: fqdn}
		if got := opts.ClusterFQDNOverlapsShortForms(); got != want {
			t.Errorf("ClusterFQDNOverlapsShortForms(%q) = %v, want %v", fqdn, got, want)
		}
		if err := opts.Validate(); err != nil {
			t.Errorf("Validate(%q, flag off) = %v, want nil", fqdn, err)
		}
		opts.RequireNamespacedIdentities = true
		if err := opts.Validate(); (err != nil) != want {
			t.Errorf("Validate(%q, flag on) = %v, want error %v", fqdn, err, want)
		}
	}
}

// An explicit cn equal to a dotted default common name is accepted without
// the flag, and gets the deprecation notice, because the flag denies it.
func TestExplicitDottedDefaultCommonName(t *testing.T) {
	config, err := buildConfig(t, pathRequest, "web.v2", "prod", "api", "-cn", "${pod.name}", Options{})
	if err != nil {
		t.Fatalf("NewConfig (flag off): %v", err)
	}
	if config.CommonName != "web.v2" {
		t.Errorf("CommonName = %q, want web.v2", config.CommonName)
	}
	if !hasReason(config, outcome.ShortIdentityDeprecated) {
		t.Errorf("notices = %v, want a ShortIdentityDeprecated notice for the explicit dotted common name", config.Notices)
	}

	config, err = buildConfig(t, pathRequest, "web.v2", "prod", "api", "-cn", "${pod.name}", Options{RequireNamespacedIdentities: true})
	requireDenial(t, config, err, reasonNotNamespace)
}

// With the flag, the forms that option A already removes for a dotted name
// get the flag reason too, and no denial points at --allow-unverified-identities.
func TestNamespacedDenialsDoNotRecommendTheEscapeHatch(t *testing.T) {
	strict := Options{RequireNamespacedIdentities: true}
	cases := []identityCase{
		{"dotted bare pod name", "kubernetes.default.svc", "agents", "default", "-san", "kubernetes.default.svc"},
		{"dotted pod short form", "kubernetes.default", "svc", "default", "-san", "kubernetes.default.svc"},
		{"dotted service-account short form", "mypod", "svc", "kubernetes.default", "-san", "kubernetes.default.svc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config, err := buildConfig(t, pathRequest, tc.pod, tc.ns, tc.sa, tc.key, tc.value, strict)
			requireDenial(t, config, err, reasonNotNamespace)
			if strings.Contains(err.Error(), "--allow-unverified-identities") {
				t.Errorf("denial = %q, want no pointer to --allow-unverified-identities", err)
			}
		})
	}
	for _, path := range []valuePath{pathRequest, pathPod} {
		t.Run("ip-san/"+string(path), func(t *testing.T) {
			pcr, pod := dottedRequest("web", "prod", "api", nil)
			opts := strict
			if path == pathRequest {
				pcr.Spec.UnverifiedUserAnnotations = map[string]string{testSignerName + "-ip-san": "10.0.0.1"}
			} else {
				pod.Annotations = map[string]string{testSignerName + "-ip-san": "10.0.0.1"}
				opts.AllowPodAnnotations = true
			}
			config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
			requireDenial(t, config, err, "--require-namespaced-identities allows no IP SAN")
		})
	}
	t.Run("ip-san/CSR", func(t *testing.T) {
		pcr, pod := dottedRequest("web", "prod", "api", nil)
		config, err := NewConfig(context.Background(), pcr, pod, signedCSRWithIP(t), Options{RequireNamespacedIdentities: true, HonorCSRSANs: true})
		requireDenial(t, config, err, "--require-namespaced-identities allows no IP SAN")
	})
}

// signedCSRWithIP returns a parsed PKCS#10 request, built from DER, that asks
// for an IP SAN, a common name, a URI and an email address.
func signedCSRWithIP(t *testing.T) *CSR {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: "kubernetes.default.svc"},
		IPAddresses:    []net.IP{net.ParseIP("10.0.0.1")},
		URIs:           []*url.URL{{Scheme: "spiffe", Host: "cluster.local", Path: "/ns/other/sa/admin"}},
		EmailAddresses: []string{"admin@example.com"},
	}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	csr, err := ParseCSR(der)
	if err != nil {
		t.Fatalf("ParseCSR: %v", err)
	}
	return csr
}

// The signer takes only the public key, the DNS names and the IP addresses from
// a CSR. A CSR subject, URI or email address never reaches the certificate.
func TestCSRSubjectAndOtherSANTypesIgnored(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: "kubernetes.default.svc"},
		URIs:           []*url.URL{{Scheme: "spiffe", Host: "cluster.local", Path: "/ns/other/sa/admin"}},
		EmailAddresses: []string{"admin@example.com"},
	}, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	csr, err := ParseCSR(der)
	if err != nil {
		t.Fatalf("ParseCSR: %v", err)
	}
	for _, strict := range []bool{false, true} {
		pcr, pod := dottedRequest("web", "prod", "api", nil)
		config, err := NewConfig(context.Background(), pcr, pod, csr, Options{HonorCSRSANs: true, RequireNamespacedIdentities: strict})
		if err != nil {
			t.Fatalf("NewConfig(strict=%v): %v", strict, err)
		}
		if config.CommonName == "kubernetes.default.svc" || len(config.URIs) != 0 || len(config.IPAddresses) != 0 {
			t.Errorf("strict=%v: CN %q, URIs %v, IPs %v; want nothing from the CSR subject, URIs or emails",
				strict, config.CommonName, config.URIs, config.IPAddresses)
		}
	}
}

// With the flag, URI values pass only when they are the pod or service-account
// SPIFFE ID, as literals or interpolated, from either annotation source.
func TestNamespacedURIs(t *testing.T) {
	strict := Options{RequireNamespacedIdentities: true}
	for _, path := range []valuePath{pathRequest, pathPod} {
		for value, ok := range map[string]bool{
			"spiffe://cluster.local/ns/prod/sa/api":                                      true,
			"spiffe://${cluster.fqdn}/ns/${pod.namespace}/pod/${pod.name}":               true,
			"spiffe://cluster.local/ns/other/sa/api":                                     false,
			"spiffe://cluster.local/ns/prod/sa/admin":                                    false,
			"spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}x": false,
		} {
			t.Run(string(path)+"/"+value, func(t *testing.T) {
				config, err := buildConfig(t, path, "web", "prod", "api", "-uris", value, strict)
				if ok {
					if err != nil {
						t.Fatalf("NewConfig: %v", err)
					}
					return
				}
				requireDenial(t, config, err, reasonNotVerified)
			})
		}
	}
}

// The request annotation wins over the deprecated pod annotation, and both win
// over the CSR. Only the selected source is checked.
func TestSourcePrecedenceWithNamespacedIdentities(t *testing.T) {
	pcr, pod := dottedRequest("web", "prod", "api", map[string]string{testSignerName + "-san": "web.prod.svc.cluster.local"})
	pod.Annotations = map[string]string{testSignerName + "-san": "web"}
	csr := signedCSR(t, []string{"web.prod"})
	config, err := NewConfig(context.Background(), pcr, pod, csr,
		Options{RequireNamespacedIdentities: true, AllowPodAnnotations: true, HonorCSRSANs: true})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if !reflect.DeepEqual(config.DNSNames, []string{"web.prod.svc.cluster.local"}) {
		t.Errorf("DNSNames = %v, want the request annotation value", config.DNSNames)
	}

	pcr.Spec.UnverifiedUserAnnotations = nil
	config, err = NewConfig(context.Background(), pcr, pod, csr,
		Options{RequireNamespacedIdentities: true, AllowPodAnnotations: true, HonorCSRSANs: true})
	requireDenial(t, config, err, reasonNotNamespace)
	if !strings.Contains(err.Error(), "signer-san") {
		t.Errorf("denial = %q, want it to name the pod annotation, the selected source", err)
	}
}

// With the flag, a certificate must carry a DNS or URI SAN. A request whose
// default DNS SANs are omitted (a label over 63 characters) and that asks only
// for a common name is denied with that reason.
func TestNamespacedIdentitiesRequireASAN(t *testing.T) {
	name := strings.Repeat("a", 64)
	pcr, pod := dottedRequest(name, "prod", "api", map[string]string{
		testSignerName + "-cn": "spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}",
	})
	config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{RequireNamespacedIdentities: true, EnableInterpolation: true})
	requireDenial(t, config, err, "requires at least one DNS or URI SAN")

	// Without the flag, the same request issues with a common name only.
	config, err = NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{EnableInterpolation: true})
	if err != nil {
		t.Fatalf("NewConfig (flag off): %v", err)
	}
	if len(config.DNSNames)+len(config.URIs) != 0 || config.CommonName == "" {
		t.Errorf("flag off: CN %q, DNS %v, URIs %v; want a common name only", config.CommonName, config.DNSNames, config.URIs)
	}
}

// The length limits: 63 characters for a DNS label, 253 for a DNS name, 64 for
// a common name.
func TestNamespacedIdentityLengthLimits(t *testing.T) {
	strict := Options{RequireNamespacedIdentities: true}

	label63 := strings.Repeat("a", 63)
	config, err := buildConfig(t, pathRequest, label63, "prod", "api", "-san", "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}", strict)
	if err != nil {
		t.Fatalf("63-character label: %v", err)
	}
	if len(config.DNSNames) != 1 {
		t.Errorf("63-character label: DNS %v, want one name", config.DNSNames)
	}

	label64 := strings.Repeat("a", 64)
	config, err = buildConfig(t, pathRequest, label64, "prod", "api", "-san", "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}", strict)
	requireDenial(t, config, err, "must be no more than 63 characters")

	// Four 60-character labels make a pod name of 243 characters, and the
	// FQDN form is then longer than 253 characters.
	long := strings.Join([]string{strings.Repeat("a", 60), strings.Repeat("b", 60), strings.Repeat("c", 60), strings.Repeat("d", 60)}, ".")
	config, err = buildConfig(t, pathRequest, long, "prod", "api", "-san", "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}", strict)
	requireDenial(t, config, err, "must be no more than 253 characters")

	// A cn of 65 characters is denied with the common name limit.
	pod := strings.Repeat("p", 42) // 42 + len(".prod.svc.cluster.local") = 65
	config, err = buildConfig(t, pathRequest, pod, "prod", "api", "-cn", "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}", strict)
	requireDenial(t, config, err, "exceeds the 64 character limit")
}

// The notice lists each name once and stays within the Event note limit.
func TestShortIdentityNoticeIsBounded(t *testing.T) {
	names := []string{"${pod.name}", "${pod.name}", "${pod.name}.${pod.namespace}", "${pod.name}.${pod.namespace}.pod",
		"${pod.name}.${pod.namespace}.svc", "${pod.serviceAccountName}.${pod.namespace}"}
	pod := strings.Repeat("w", 63)
	config, err := buildConfig(t, pathRequest, pod, "prod", "api", "-san", strings.Join(names, ","), Options{})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	var message string
	for _, n := range config.Notices {
		if n.Reason == outcome.ShortIdentityDeprecated {
			message = n.Message
		}
	}
	if message == "" {
		t.Fatalf("notices = %v, want a ShortIdentityDeprecated notice", config.Notices)
	}
	if len(message) > eventNoteMaxBytes {
		t.Errorf("notice is %d bytes, want at most %d", len(message), eventNoteMaxBytes)
	}
	if strings.Count(message, `"`+pod+`"`) != 1 {
		t.Errorf("notice = %q, want the repeated name once", message)
	}
	if got := truncateBytes(strings.Repeat("x", 2000), eventNoteMaxBytes); len(got) != eventNoteMaxBytes || !strings.HasSuffix(got, "...") {
		t.Errorf("truncateBytes length = %d, want %d ending in ...", len(got), eventNoteMaxBytes)
	}
}

func hasReason(config *Config, reason outcome.NonTerminalReason) bool {
	for _, n := range config.Notices {
		if n.Reason == reason {
			return true
		}
	}
	return false
}

// The two flags cannot be combined: --allow-unverified-identities turns off the
// set that --require-namespaced-identities limits.
func TestNamespacedAndUnverifiedConflict(t *testing.T) {
	err := Options{RequireNamespacedIdentities: true, AllowUnverifiedIdentities: true}.Validate()
	if err == nil || !strings.Contains(err.Error(), "cannot both be on") {
		t.Fatalf("Validate() = %v, want the conflict error", err)
	}
	for _, opts := range []Options{{}, {RequireNamespacedIdentities: true}, {AllowUnverifiedIdentities: true}} {
		if err := opts.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", opts, err)
		}
	}
}

// Each denial with --require-namespaced-identities names the field to replace
// or remove, and the no-SAN denial for a long pod-name label points at the uris
// annotation, not at a DNS name with the same long label.
func TestNamespacedDenialHintsNameTheField(t *testing.T) {
	strict := Options{RequireNamespacedIdentities: true}
	cases := []struct {
		path       valuePath
		key, value string
		want       string
	}{
		{pathRequest, "-san", "${pod.name}", "replace the value of the san annotation with ${pod.name}.${pod.namespace}.svc.${cluster.fqdn}"},
		{pathPod, "-san", "${pod.name}", "replace the value of the san annotation with"},
		{pathCSR, "-san", "web", "set the san annotation to ${pod.name}.${pod.namespace}.svc.${cluster.fqdn}"},
		{pathRequest, "-cn", "${pod.name}", "replace the value of the cn annotation with"},
		{pathRequest, "-uris", "spiffe://cluster.local/ns/other/sa/api", "replace the value of the uris annotation with spiffe://"},
	}
	for _, tc := range cases {
		t.Run(string(tc.path)+tc.key, func(t *testing.T) {
			config, err := buildConfig(t, tc.path, "web", "prod", "api", tc.key, tc.value, strict)
			requireDenial(t, config, err, tc.want)
		})
	}

	name := strings.Repeat("a", 64)
	pcr, pod := dottedRequest(name, "prod", "api", nil)
	config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), strict)
	requireDenial(t, config, err, "so set the uris annotation to spiffe://")
}

// With interpolation off, a hint suggests the resolved value, not a ${...}
// placeholder that the signer would deny.
func TestNamespacedHintWithoutInterpolation(t *testing.T) {
	pcr, pod := dottedRequest("web", "prod", "api", map[string]string{testSignerName + "-san": "web"})
	config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{RequireNamespacedIdentities: true})
	requireDenial(t, config, err, "replace the value of the san annotation with web.prod.svc.cluster.local or web.prod.pod.cluster.local")
	if strings.Contains(err.Error(), "${") {
		t.Errorf("denial = %q, want no ${...} placeholder while interpolation is off", err)
	}
}

// The notice names the field that matched: the DNS SAN source, the explicit
// common name, or both.
func TestShortIdentityNoticeNamesTheField(t *testing.T) {
	cases := []struct {
		name        string
		annotations map[string]string
		want        []string
		notWant     string
	}{
		{"cn only", map[string]string{testSignerName + "-cn": "${pod.name}"},
			[]string{`common name "web" from the cn annotation`, "replace the value of the cn annotation"}, "DNS SANs"},
		{"san only", map[string]string{testSignerName + "-san": "${pod.name}.${pod.namespace}"},
			[]string{`DNS SANs ["web.prod"] from the san annotation`, "replace the value of the san annotation"}, "common name"},
		{"both", map[string]string{testSignerName + "-san": "${pod.name}", testSignerName + "-cn": "${pod.name}"},
			[]string{"from the san annotation", "from the cn annotation"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcr, pod := dottedRequest("web", "prod", "api", tc.annotations)
			config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{EnableInterpolation: true})
			if err != nil {
				t.Fatalf("NewConfig: %v", err)
			}
			var message string
			for _, n := range config.Notices {
				if n.Reason == outcome.ShortIdentityDeprecated {
					message = n.Message
				}
			}
			for _, want := range tc.want {
				if !strings.Contains(message, want) {
					t.Errorf("notice = %q, want it to contain %q", message, want)
				}
			}
			if tc.notWant != "" && strings.Contains(message, tc.notWant) {
				t.Errorf("notice = %q, want no %q", message, tc.notWant)
			}
		})
	}
}

// testResolver builds the resolver that NewConfig builds for a request, with
// RequireNamespacedIdentities on.
func testResolver(podName, ns, sa string, interpolation bool) *annotationResolver {
	return testResolverWith(podName, ns, sa, Options{RequireNamespacedIdentities: true, EnableInterpolation: interpolation})
}

// testResolverWith builds the resolver that NewConfig builds for a request
// under opts, with the verified set of the effective trust domain.
func testResolverWith(podName, ns, sa string, opts Options) *annotationResolver {
	pcr, pod := dottedRequest(podName, ns, sa, nil)
	if opts.ClusterFQDN == "" {
		opts.ClusterFQDN = DefaultClusterFQDN
	}
	td := opts.EffectiveTrustDomain()
	return &annotationResolver{
		pcr: pcr, pod: pod, csr: testCSR(nil), signerName: testSignerName,
		vars: interpolationVars(pcr, opts.ClusterFQDN), opts: opts,
		verified: verifiedIdentities(pcr, opts.ClusterFQDN, td, opts.RequireNamespacedIdentities),
		short:    shortIdentities(pcr, opts.ClusterFQDN, td),
	}
}

// Each value that a hint proposes passes the field that receives it, with the
// flag on: a DNS name in san, a common name in cn, a URI in uris. A CSR DNS
// hint proposes values for the san annotation. Covers a normal pod, a pod name
// with a label over 63 characters (no valid DNS name), a pod name that makes
// the common name longer than 64 characters, and interpolation on and off.
func TestNamespacedSuggestionsPassTheirField(t *testing.T) {
	pods := []string{"web", strings.Repeat("a", 64), strings.Repeat("p", 50), "web.v2"}
	fields := map[string]string{fieldSAN: "-san", fieldCSRDNS: "-san", fieldCN: "-cn", fieldURIs: "-uris"}
	for _, podName := range pods {
		for _, interpolation := range []bool{true, false} {
			for field, key := range fields {
				r := testResolver(podName, "prod", "api", interpolation)
				for _, s := range r.namespacedSuggestions(field) {
					t.Run(fmt.Sprintf("%.12s/%v/%s/%s", podName, interpolation, field, s.shown), func(t *testing.T) {
						if !interpolation && strings.Contains(s.shown, "${") {
							t.Fatalf("suggestion %q has a placeholder while interpolation is off", s.shown)
						}
						annotations := map[string]string{testSignerName + key: s.shown}
						if key == "-cn" {
							// A cn alone is denied for a pod with no SAN; add a URI SAN.
							annotations[testSignerName+"-uris"] = "spiffe://cluster.local/ns/prod/sa/api"
						}
						pcr, pod := dottedRequest(podName, "prod", "api", annotations)
						opts := Options{RequireNamespacedIdentities: true, EnableInterpolation: interpolation}
						if _, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts); err != nil {
							t.Errorf("suggested %s value %q is denied: %v", field, s.shown, err)
						}
					})
				}
			}
		}
	}
}

// A pod name with a label over 63 characters has no valid DNS name, so the DNS
// hints propose no DNS name, and the no-SAN hint follows the interpolation
// setting.
func TestNamespacedHintsForALongLabel(t *testing.T) {
	name := strings.Repeat("a", 64)
	for _, interpolation := range []bool{true, false} {
		r := testResolver(name, "prod", "api", interpolation)
		for _, field := range []string{fieldSAN, fieldCSRDNS} {
			if got := r.namespacedSuggestions(field); len(got) != 0 {
				t.Errorf("interpolation=%v %s: suggestions %v, want none", interpolation, field, got)
			}
			if hint := r.namespacedHint(field); !strings.Contains(hint, "remove "+field) || !strings.Contains(hint, "uris annotation") {
				t.Errorf("interpolation=%v %s: hint %q, want it to say remove the field and use the uris annotation", interpolation, field, hint)
			}
		}
		hint := r.noSANHint()
		if interpolation != strings.Contains(hint, "${") {
			t.Errorf("interpolation=%v: no-SAN hint %q", interpolation, hint)
		}
		if !interpolation && !strings.Contains(hint, "spiffe://cluster.local/ns/prod/sa/api") {
			t.Errorf("no-SAN hint %q, want the resolved SPIFFE ID", hint)
		}
	}

	pcr, pod := dottedRequest(name, "prod", "api", nil)
	config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{RequireNamespacedIdentities: true})
	requireDenial(t, config, err, "set the uris annotation to spiffe://cluster.local/ns/prod/sa/api")
}

// A pod name whose labels fit 63 characters but whose DNS names are longer than
// 253 characters: the default DNS SANs are selected without a san value and
// fail the syntax check, so the hint must not suggest that removing the field
// and adding a URI SAN is enough.
func TestNamespacedHintForATooLongName(t *testing.T) {
	long := strings.Join([]string{strings.Repeat("a", 60), strings.Repeat("b", 60), strings.Repeat("c", 60), strings.Repeat("d", 60)}, ".")
	config, err := buildConfig(t, pathRequest, long, "prod", "api", "-san", "${pod.name}", Options{RequireNamespacedIdentities: true})
	requireDenial(t, config, err, "use a pod name whose DNS names fit 253 characters")
	if strings.Contains(err.Error(), "uris annotation") {
		t.Errorf("denial = %q, want no pointer to the uris annotation", err)
	}

	// The proposed change, a shorter pod name, is what works: with the san value
	// removed and a URI SAN requested, the defaults still deny the request.
	config, err = buildConfig(t, pathRequest, long, "prod", "api", "-uris", "spiffe://cluster.local/ns/prod/sa/api", Options{RequireNamespacedIdentities: true})
	requireDenial(t, config, err, "must be no more than 253 characters")
}
