package podcertificate

import (
	"context"
	"crypto/x509"
	"reflect"
	"sort"
	"strings"
	"testing"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

// verifiedPCR returns a request whose verified fields (pod name/namespace/
// serviceAccountName) are populated, so identity values derived from them can
// be exercised.
func verifiedPCR(userAnnotations map[string]string) *certificatesv1.PodCertificateRequest {
	pcr := testPCR(userAnnotations)
	pcr.Spec.ServiceAccountName = "mysa"
	pcr.Spec.PodUID = types.UID("abc-123")
	return pcr
}

// (1) + (4): By default, identity values that are not derived from verified PCR
// fields must be denied. A pod must not be able to mint a certificate for an
// identity (DNS name, CN, URI or IP) it cannot prove it owns.
func TestUnverifiedIdentitiesDeniedByDefault(t *testing.T) {
	cases := []struct {
		name        string
		annotations map[string]string
		opts        Options
	}{
		{"literal cn", map[string]string{testSignerName + "-cn": "evil.example.com"}, Options{}},
		{"literal san", map[string]string{testSignerName + "-san": "evil.example.com"}, Options{}},
		{"literal uri", map[string]string{testSignerName + "-uris": "spiffe://evil.example.com/x"}, Options{}},
		{"annotation ip-san", map[string]string{testSignerName + "-ip-san": "10.0.0.1"}, Options{}},
		{
			"interpolation with injected literal suffix",
			map[string]string{testSignerName + "-san": "${pod.name}.evil.example.com"},
			Options{EnableInterpolation: true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcr := verifiedPCR(tc.annotations)
			if _, err := NewConfig(context.Background(), pcr, testPod(nil), testCSR(nil), tc.opts); err == nil {
				t.Fatalf("want denial for unverified identity %v, got nil", tc.annotations)
			}
		})
	}
}

// (2): Identity values built only from verified PCR fields are accepted, even
// with the constraint enabled (the default).
func TestVerifiedIdentitiesAccepted(t *testing.T) {
	pcr := verifiedPCR(map[string]string{
		testSignerName + "-cn":  "${pod.name}",
		testSignerName + "-san": "${pod.serviceAccountName}.${pod.namespace}",
	})

	config, err := NewConfig(context.Background(), pcr, testPod(nil), testCSR(nil), Options{EnableInterpolation: true})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if config.CommonName != "mypod" {
		t.Errorf("CommonName = %q, want verified pod name", config.CommonName)
	}
	if len(config.DNSNames) != 1 || config.DNSNames[0] != "mysa.myns" {
		t.Errorf("DNSNames = %v, want [mysa.myns]", config.DNSNames)
	}
}

// The node name belongs to the kubelet and the pod UID is an opaque token;
// neither is an identity the workload owns, so both must be denied as a subject
// even though they are available for interpolation.
func TestNodeAndUIDNotClaimable(t *testing.T) {
	pcr := verifiedPCR(map[string]string{testSignerName + "-cn": "${node.name}"})
	pcr.Spec.NodeName = "node-1"
	if _, err := NewConfig(context.Background(), pcr, testPod(nil), testCSR(nil), Options{EnableInterpolation: true}); err == nil {
		t.Error("want denial for cn=${node.name}, got nil")
	}

	pcr = verifiedPCR(map[string]string{testSignerName + "-cn": "${pod.uid}"})
	if _, err := NewConfig(context.Background(), pcr, testPod(nil), testCSR(nil), Options{EnableInterpolation: true}); err == nil {
		t.Error("want denial for cn=${pod.uid}, got nil")
	}
}

// The service-account identity is claimable in its short DNS form and as a
// SPIFFE ID, never as a Kubernetes Service DNS name: <sa>.<ns>.svc is the shape
// of a Service record, and ServiceAccount and Service names are independent
// within a namespace. Allowing it would let a pod running as ServiceAccount
// "kubernetes" in "default" present a certificate for kubernetes.default.svc -
// the exact case the identity constraint exists to deny. The signer emits no
// service-account-derived DNS name of its own, so none is claimable. See
// docs/adr/0001-verified-identity-allowlist-boundary.md.
//
// This is a characterization test: it passes today and exists to lock the
// decision, so a future "just add .svc" patch turns red with a pointer to the
// reasoning rather than merging quietly.
func TestServiceAccountServiceDNSFormsDenied(t *testing.T) {
	for _, san := range []string{
		"${pod.serviceAccountName}.${pod.namespace}.svc",
		"${pod.serviceAccountName}.${pod.namespace}.svc.${cluster.fqdn}",
		"${pod.serviceAccountName}.${pod.namespace}.pod",
		"${pod.serviceAccountName}.${pod.namespace}.pod.${cluster.fqdn}",
	} {
		t.Run(san, func(t *testing.T) {
			pcr := verifiedPCR(map[string]string{testSignerName + "-san": san})
			if _, err := NewConfig(context.Background(), pcr, testPod(nil), testCSR(nil), Options{EnableInterpolation: true}); err == nil {
				t.Fatalf("want denial for san=%q, got nil", san)
			}
		})
	}
}

// The SPIFFE ID of the pod's service account is the supported way to carry
// per-pod workload identity (issue #87), and must be accepted under the default
// identity constraints - it is the form the ADR points operators at once the
// service-account Service DNS forms above are ruled out. See
// docs/adr/0001-verified-identity-allowlist-boundary.md.
func TestServiceAccountSPIFFEIDAccepted(t *testing.T) {
	pcr := verifiedPCR(map[string]string{
		testSignerName + "-uris": "spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}",
	})

	config, err := NewConfig(context.Background(), pcr, testPod(nil), testCSR(nil), Options{EnableInterpolation: true})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if len(config.URIs) != 1 || config.URIs[0].String() != "spiffe://cluster.local/ns/myns/sa/mysa" {
		t.Errorf("URIs = %v, want the service-account SPIFFE ID", config.URIs)
	}
}

// The pod's own canonical Kubernetes DNS forms are claimable because the signer
// emits them itself by default (defaultPodDNSNames) - the allowlist must contain
// everything the default path already puts into a certificate, or the annotation
// path would be stricter than doing nothing. This is the counterpart to
// TestServiceAccountServiceDNSFormsDenied: it pins rule (a) of
// docs/adr/0001-verified-identity-allowlist-boundary.md, and is what makes the
// asymmetry between the pod and service-account forms principled rather than an
// oversight.
func TestPodServiceDNSFormsAccepted(t *testing.T) {
	for san, want := range map[string]string{
		"${pod.name}.${pod.namespace}.svc":                 "mypod.myns.svc",
		"${pod.name}.${pod.namespace}.svc.${cluster.fqdn}": "mypod.myns.svc.cluster.local",
		"${pod.name}.${pod.namespace}.pod":                 "mypod.myns.pod",
		"${pod.name}.${pod.namespace}.pod.${cluster.fqdn}": "mypod.myns.pod.cluster.local",
	} {
		t.Run(san, func(t *testing.T) {
			pcr := verifiedPCR(map[string]string{testSignerName + "-san": san})
			config, err := NewConfig(context.Background(), pcr, testPod(nil), testCSR(nil), Options{EnableInterpolation: true})
			if err != nil {
				t.Fatalf("NewConfig(san=%q): %v", san, err)
			}
			if len(config.DNSNames) != 1 || config.DNSNames[0] != want {
				t.Errorf("DNSNames = %v, want [%s]", config.DNSNames, want)
			}
		})
	}
}

// (3): The default extended key usage must be ServerAuth only; ClientAuth is an
// explicit opt-in via the eku annotation.
func TestDefaultEKUServerAuthOnly(t *testing.T) {
	config, err := NewConfig(context.Background(), testPCR(nil), testPod(nil), testCSR(nil), Options{})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	want := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if !reflect.DeepEqual(config.ExtKeyUsage, want) {
		t.Errorf("default ExtKeyUsage = %v, want ServerAuth only %v", config.ExtKeyUsage, want)
	}

	optIn, err := NewConfig(context.Background(), testPCR(map[string]string{testSignerName + "-eku": "client"}), testPod(nil), testCSR(nil), Options{})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if !reflect.DeepEqual(optIn.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Errorf("opt-in ExtKeyUsage = %v, want ClientAuth", optIn.ExtKeyUsage)
	}
}

// (5): A pod name over the 63-character DNS label limit must not receive a
// truncated, collision-prone default SAN. At 64 characters the common name still
// carries the identity, so the certificate issues with no default DNS SANs. Past
// the 64-character CN limit as well, with no annotation to supply an identity,
// the configuration is denied rather than issued without a verifiable subject,
// and the denial says why the default SANs were dropped.
func TestLongPodNameIdentityFallback(t *testing.T) {
	t.Run("64 chars: CN carries identity, config validates", func(t *testing.T) {
		name := strings.Repeat("a", 64)
		pod := testPod(nil)
		pod.Name = name
		pcr := testPCR(nil)
		pcr.Spec.PodName = name

		config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{})
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if config.CommonName != name {
			t.Errorf("CommonName = %q, want the 64-char pod name", config.CommonName)
		}
		if len(config.DNSNames) != 0 {
			t.Errorf("DNSNames = %v, want none for an over-long label", config.DNSNames)
		}
	})

	t.Run("65 chars, no annotation: denied, with the reason", func(t *testing.T) {
		name := strings.Repeat("a", 65)
		pod := testPod(nil)
		pod.Name = name
		pcr := testPCR(nil)
		pcr.Spec.PodName = name

		_, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{})
		if err == nil {
			t.Fatal("NewConfig() error = nil, want a denial when there is neither a CN nor a SAN")
		}
		if !strings.Contains(err.Error(), "DNS label limit") {
			t.Errorf("denial = %q, want it to say why the default DNS SANs were dropped", err)
		}
	})
}

// A pod name whose DNS label(s) exceed the 63-character RFC 1035 limit must not
// receive a truncated default SAN: truncation would give two pods sharing a
// 63-character prefix identical pod/svc SANs, so one could impersonate the
// other. Instead the default pod DNS SANs are omitted entirely and a warning is
// surfaced. Boundary: a 63-character label is kept; 64+ yields no default SANs.
func TestLongPodNameOmitsDefaultDNSSANs(t *testing.T) {
	cases := []struct {
		name        string
		podName     string
		wantSANs    bool
		wantWarning bool
	}{
		{"exactly 63 chars kept", strings.Repeat("a", 63), true, false},
		{"64 chars omitted", strings.Repeat("a", 64), false, true},
		// 65 characters is also over the CN limit, so with no SAN annotation
		// the request is denied; TestLongPodNameIdentityFallback covers it.
		{"multi-label within limit kept", strings.Repeat("a", 40) + "." + strings.Repeat("b", 40), true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pod := testPod(nil)
			pod.Name = tc.podName
			pcr := testPCR(nil)
			pcr.Spec.PodName = tc.podName

			config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{})
			if err != nil {
				t.Fatalf("NewConfig: %v", err)
			}
			// Whatever survives must be a valid label - no empty or >63 label.
			for _, dns := range config.DNSNames {
				for _, label := range strings.Split(dns, ".") {
					if len(label) == 0 || len(label) > 63 {
						t.Errorf("DNS name %q has invalid label %q (len %d)", dns, label, len(label))
					}
				}
			}
			if gotSANs := len(config.DNSNames) > 0; gotSANs != tc.wantSANs {
				t.Errorf("has default DNS SANs = %v (%v), want %v", gotSANs, config.DNSNames, tc.wantSANs)
			}
			gotWarning := false
			for _, n := range config.Notices {
				if strings.Contains(n.Message, "DNS label limit") {
					gotWarning = true
				}
			}
			if gotWarning != tc.wantWarning {
				t.Errorf("DNS-label warning surfaced = %v (%v), want %v", gotWarning, config.Notices, tc.wantWarning)
			}
		})
	}
}

// Two distinct pods whose names share a 63-character prefix must not receive
// identical default SANs - the collision truncation would introduce, letting one
// pod's certificate impersonate the other. Each simply gets no default DNS SANs.
func TestLongPodNameNoDefaultSANCollision(t *testing.T) {
	prefix := strings.Repeat("a", 63)
	build := func(podName string) *Config {
		pod := testPod(nil)
		pod.Name = podName
		pcr := testPCR(nil)
		pcr.Spec.PodName = podName
		config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{})
		if err != nil {
			t.Fatalf("NewConfig(%q): %v", podName, err)
		}
		return config
	}

	a := build(prefix + "x")
	b := build(prefix + "y")
	if len(a.DNSNames) != 0 || len(b.DNSNames) != 0 {
		t.Fatalf("want no default DNS SANs for over-long names, got a=%v b=%v", a.DNSNames, b.DNSNames)
	}
}

// dottedRequest returns a request and its pod for the given pod name,
// namespace and service account, so tests can exercise names with dots.
func dottedRequest(podName, namespace, serviceAccount string, userAnnotations map[string]string) (*certificatesv1.PodCertificateRequest, *corev1.Pod) {
	pcr := testPCR(userAnnotations)
	pcr.Namespace = namespace
	pcr.Spec.PodName = podName
	pcr.Spec.ServiceAccountName = serviceAccount
	pod := testPod(nil)
	pod.Name = podName
	pod.Namespace = namespace
	return pcr, pod
}

// A pod or service-account name with a dot must not make a name of another
// namespace, or a name outside the cluster, claimable through a form that has
// no fixed suffix: the bare pod name, <pod>.<ns> and <sa>.<ns>. See
// docs/adr/0008-single-label-short-identity-forms.md.
func TestDottedNameShortFormsDenied(t *testing.T) {
	interpolated := Options{EnableInterpolation: true}
	cases := []struct {
		name, pod, ns, sa, key, value string
	}{
		// The names of the reported finding: the pod name is a DNS name of the
		// Service tool-server in namespace tools, or of the API server Service.
		{"bare pod name: Service short form", "tool-server.tools", "agents", "default", "-san", "tool-server.tools"},
		{"bare pod name: Service .svc form", "tool-server.tools.svc", "agents", "default", "-san", "tool-server.tools.svc"},
		{"bare pod name: Service FQDN", "tool-server.tools.svc.cluster.local", "agents", "default", "-san", "tool-server.tools.svc.cluster.local"},
		{"bare pod name: Service FQDN from namespace default", "tool-server.tools.svc.cluster.local", "default", "default", "-san", "tool-server.tools.svc.cluster.local"},
		{"bare pod name: API server Service", "kubernetes.default.svc", "agents", "default", "-san", "kubernetes.default.svc"},
		{"bare pod name: interpolated", "kubernetes.default.svc", "agents", "default", "-san", "${pod.name}"},
		{"bare pod name: headless pod DNS name of another namespace", "web-0.nginx.prod.svc.cluster.local", "agents", "default", "-san", "${pod.name}"},
		{"bare pod name: pod DNS name of another namespace", "10-244-0-5.prod.pod.cluster.local", "agents", "default", "-san", "${pod.name}"},
		{"bare pod name: name outside the cluster", "www.example.com", "agents", "default", "-san", "${pod.name}"},
		// <pod>.<ns> with a namespace name that is the last label of the target.
		{"pod short form: namespace svc", "kubernetes.default", "svc", "default", "-san", "${pod.name}.${pod.namespace}"},
		{"pod short form: namespace local", "tool-server.tools.svc.cluster", "local", "default", "-san", "${pod.name}.${pod.namespace}"},
		{"pod short form: namespace internal", "db.corp", "internal", "default", "-san", "db.corp.internal"},
		{"pod short form: headless pod short name in the same namespace", "web-0.nginx", "prod", "default", "-san", "web-0.nginx.prod"},
		// <sa>.<ns> with a dotted service-account name.
		{"service-account short form: namespace svc", "mypod", "svc", "kubernetes.default", "-san", "${pod.serviceAccountName}.${pod.namespace}"},
		{"service-account short form: namespace local", "mypod", "local", "tool-server.tools.svc.cluster", "-san", "tool-server.tools.svc.cluster.local"},
		// The common name: only the default value is accepted for a dotted pod.
		{"cn: dotted pod short form", "kubernetes.default", "svc", "default", "-cn", "${pod.name}.${pod.namespace}"},
		{"cn: dotted service-account short form", "mypod", "svc", "kubernetes.default", "-cn", "kubernetes.default.svc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcr, pod := dottedRequest(tc.pod, tc.ns, tc.sa, map[string]string{testSignerName + tc.key: tc.value})
			config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), interpolated)
			if err == nil {
				t.Fatalf("NewConfig(pod=%s/%s, sa=%s, %s=%q) = CN %q, DNS %v, URIs %v; want a denial",
					tc.ns, tc.pod, tc.sa, tc.key, tc.value, config.CommonName, config.DNSNames, config.URIs)
			}
			if !strings.Contains(err.Error(), "not derived from a verified pod identity") {
				t.Errorf("denial = %q, want the verified-identity denial", err)
			}
		})
	}
}

// CSR-requested DNS names clear the same allowlist, so the bare dotted pod name
// is denied on that path too.
func TestDottedPodNameDeniedAsCSRSAN(t *testing.T) {
	pcr, pod := dottedRequest("kubernetes.default.svc", "agents", "default", nil)
	csr := testCSR(&CSR{DNSNames: []string{"kubernetes.default.svc"}})
	if _, err := NewConfig(context.Background(), pcr, pod, csr, Options{HonorCSRSANs: true}); err == nil {
		t.Fatal("want a denial for the CSR DNS name kubernetes.default.svc, got nil")
	}
}

// The forms of a dotted pod that keep the namespace in a fixed position stay
// claimable, and a single-label pod or service account keeps every form it had.
func TestDottedNameAnchoredFormsAccepted(t *testing.T) {
	interpolated := Options{EnableInterpolation: true}
	cases := []struct {
		name, pod, ns, sa, key, value, want string
	}{
		{"dotted pod: .svc FQDN", "web.v2", "prod", "default", "-san", "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}", "web.v2.prod.svc.cluster.local"},
		{"dotted pod: .pod FQDN", "web.v2", "prod", "default", "-san", "${pod.name}.${pod.namespace}.pod.${cluster.fqdn}", "web.v2.prod.pod.cluster.local"},
		{"dotted pod: .svc short", "web.v2", "prod", "default", "-san", "${pod.name}.${pod.namespace}.svc", "web.v2.prod.svc"},
		{"dotted pod: .pod short", "web.v2", "prod", "default", "-san", "${pod.name}.${pod.namespace}.pod", "web.v2.prod.pod"},
		{"dotted pod: SPIFFE pod ID", "web.v2", "prod", "default", "-uris", "spiffe://${cluster.fqdn}/ns/${pod.namespace}/pod/${pod.name}", "spiffe://cluster.local/ns/prod/pod/web.v2"},
		{"dotted pod: default common name", "web.v2", "prod", "default", "-cn", "${pod.name}", "web.v2"},
		{"dotted service account: SPIFFE ID", "web", "prod", "team.api", "-uris", "spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}", "spiffe://cluster.local/ns/prod/sa/team.api"},
		{"single-label pod: bare name", "web", "prod", "default", "-san", "${pod.name}", "web"},
		{"single-label pod: short form", "web", "prod", "default", "-san", "${pod.name}.${pod.namespace}", "web.prod"},
		{"single-label pod: literal short form", "web", "prod", "default", "-san", "web.prod", "web.prod"},
		{"single-label service account: short form", "web", "prod", "api", "-san", "${pod.serviceAccountName}.${pod.namespace}", "api.prod"},
		{"single-label pod: common name", "web", "prod", "default", "-cn", "${pod.name}", "web"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcr, pod := dottedRequest(tc.pod, tc.ns, tc.sa, map[string]string{testSignerName + tc.key: tc.value})
			config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), interpolated)
			if err != nil {
				t.Fatalf("NewConfig(pod=%s/%s, sa=%s, %s=%q): %v", tc.ns, tc.pod, tc.sa, tc.key, tc.value, err)
			}
			var got string
			switch tc.key {
			case "-san":
				if len(config.DNSNames) == 1 {
					got = config.DNSNames[0]
				}
			case "-uris":
				if len(config.URIs) == 1 {
					got = config.URIs[0].String()
				}
			case "-cn":
				got = config.CommonName
			}
			if got != tc.want {
				t.Errorf("%s resolved to %q (CN %q, DNS %v, URIs %v), want %q", tc.key, got, config.CommonName, config.DNSNames, config.URIs, tc.want)
			}
		})
	}
}

// A dotted pod with no annotations still gets a certificate: the common name is
// the pod name and the default DNS SANs keep the namespace in a fixed position.
// The DNS SANs also stop a TLS client from falling back to the common name.
func TestDottedPodNameDefaults(t *testing.T) {
	pcr, pod := dottedRequest("kubernetes.default.svc", "agents", "default", nil)
	config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if config.CommonName != "kubernetes.default.svc" {
		t.Errorf("CommonName = %q, want the pod name", config.CommonName)
	}
	want := []string{
		"kubernetes.default.svc.agents.pod.cluster.local",
		"kubernetes.default.svc.agents.svc.cluster.local",
	}
	if !reflect.DeepEqual(config.DNSNames, want) {
		t.Errorf("DNSNames = %v, want %v", config.DNSNames, want)
	}
}

// --allow-unverified-identities lifts the allowlist, the dotted-name rule
// included. The escape hatch is unchanged.
func TestDottedPodNameAllowedWithUnverifiedIdentities(t *testing.T) {
	pcr, pod := dottedRequest("kubernetes.default.svc", "agents", "default", map[string]string{testSignerName + "-san": "kubernetes.default.svc"})
	config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{AllowUnverifiedIdentities: true})
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if !reflect.DeepEqual(config.DNSNames, []string{"kubernetes.default.svc"}) {
		t.Errorf("DNSNames = %v, want [kubernetes.default.svc]", config.DNSNames)
	}
}

// verifiedIdentities is the one implementation of the allowlist. This test pins
// its exact contents for a dotted and a single-label pod and service account.
func TestVerifiedIdentitiesSet(t *testing.T) {
	keys := func(set map[string]struct{}) []string {
		out := make([]string, 0, len(set))
		for k := range set {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	cases := []struct {
		name, pod, sa string
		want          []string
	}{
		{"single labels", "web", "api", []string{
			"api.prod",
			"spiffe://cluster.local/ns/prod/pod/web",
			"spiffe://cluster.local/ns/prod/sa/api",
			"web",
			"web.prod",
			"web.prod.pod",
			"web.prod.pod.cluster.local",
			"web.prod.svc",
			"web.prod.svc.cluster.local",
		}},
		{"dotted names", "web.v2", "team.api", []string{
			"spiffe://cluster.local/ns/prod/pod/web.v2",
			"spiffe://cluster.local/ns/prod/sa/team.api",
			"web.v2.prod.pod",
			"web.v2.prod.pod.cluster.local",
			"web.v2.prod.svc",
			"web.v2.prod.svc.cluster.local",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcr, _ := dottedRequest(tc.pod, "prod", tc.sa, nil)
			if got := keys(verifiedIdentities(pcr, DefaultClusterFQDN, DefaultClusterFQDN, false)); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("verifiedIdentities = %v, want %v", got, tc.want)
			}
		})
	}
}
