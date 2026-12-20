package podcertificate

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// bothUsages is the extended key usage set of an X.509-SVID leaf.
var bothUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}

// sameUsages reports whether got holds exactly the usages of want, in any
// order.
func sameUsages(got, want []x509.ExtKeyUsage) bool {
	if len(got) != len(want) {
		return false
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			if g == w {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// profileRequest builds the config of a request in namespace prod with the
// given request annotations (suffix to value) under opts with the profile on.
func profileRequest(t *testing.T, podName, sa string, annotations map[string]string, opts Options) (*Config, error) {
	t.Helper()
	opts.X509SVIDProfile = true
	var a map[string]string
	if len(annotations) > 0 {
		a = make(map[string]string, len(annotations))
		for suffix, value := range annotations {
			a[testSignerName+suffix] = value
		}
	}
	pcr, pod := dottedRequest(podName, "prod", sa, a)
	return NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
}

// strictModes is each value of --require-namespaced-identities. The profile
// and strict mode are independent, so each profile test runs with both.
var strictModes = []bool{false, true}

// Without a uris annotation, the profile adds the service-account SPIFFE ID
// that ServiceAccountSPIFFEID returns, under the cluster FQDN or the trust
// domain, and sets both extended key usages. The common name and the DNS
// SANs stay as they are without the profile.
func TestX509SVIDProfileAddsServiceAccountID(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
		want string
	}{
		{"trust domain unset", Options{}, "spiffe://cluster.local/ns/prod/sa/api"},
		{"custom cluster FQDN", Options{ClusterFQDN: "e2e.internal"}, "spiffe://e2e.internal/ns/prod/sa/api"},
		{"trust domain set", Options{ClusterFQDN: "e2e.internal", TrustDomain: "corp.example"}, "spiffe://corp.example/ns/prod/sa/api"},
	} {
		for _, strict := range strictModes {
			t.Run(tc.name, func(t *testing.T) {
				opts := tc.opts
				opts.RequireNamespacedIdentities = strict
				pcr, _ := dottedRequest("web", "prod", "api", nil)
				if id, ok := ServiceAccountSPIFFEID(pcr, opts); !ok || id != tc.want {
					t.Fatalf("ServiceAccountSPIFFEID() = %q, %v; want %q", id, ok, tc.want)
				}

				got, err := profileRequest(t, "web", "api", nil, opts)
				if err != nil {
					t.Fatalf("strict=%v: NewConfig: %v", strict, err)
				}
				if uris := uriList(got.URIs); !reflect.DeepEqual(uris, []string{tc.want}) {
					t.Errorf("strict=%v: URIs = %v, want [%s]", strict, uris, tc.want)
				}
				if !sameUsages(got.ExtKeyUsage, bothUsages) {
					t.Errorf("strict=%v: ExtKeyUsage = %v, want client and server", strict, got.ExtKeyUsage)
				}
				if got.Sources.URIs != SourceDefault || got.Sources.ExtKeyUsage != SourceDefault {
					t.Errorf("strict=%v: sources = %+v, want the default for URIs and ExtKeyUsage", strict, got.Sources)
				}

				pcr, pod := dottedRequest("web", "prod", "api", nil)
				base, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
				if err != nil {
					t.Fatalf("strict=%v: NewConfig without the profile: %v", strict, err)
				}
				if got.CommonName != base.CommonName || !reflect.DeepEqual(got.DNSNames, base.DNSNames) ||
					got.KeyUsage != base.KeyUsage || got.Duration != base.Duration {
					t.Errorf("strict=%v: CN %q DNS %v KU %v duration %v, want CN %q DNS %v KU %v duration %v as without the profile",
						strict, got.CommonName, got.DNSNames, got.KeyUsage, got.Duration,
						base.CommonName, base.DNSNames, base.KeyUsage, base.Duration)
				}
			})
		}
	}
}

func uriList(uris []*url.URL) []string {
	out := make([]string, 0, len(uris))
	for _, u := range uris {
		out = append(out, u.String())
	}
	return out
}

// With the profile off, nothing changes: no default URI, the server-only
// default usage, two URIs and one usage are issued as before.
func TestX509SVIDProfileOffKeepsBehavior(t *testing.T) {
	for _, strict := range strictModes {
		opts := Options{RequireNamespacedIdentities: strict, EnableInterpolation: true}
		pcr, pod := dottedRequest("web", "prod", "api", nil)
		config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
		if err != nil {
			t.Fatalf("strict=%v: NewConfig: %v", strict, err)
		}
		if len(config.URIs) != 0 || !reflect.DeepEqual(config.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
			t.Errorf("strict=%v: URIs %v EKU %v, want no URI and server only", strict, config.URIs, config.ExtKeyUsage)
		}

		pcr, pod = dottedRequest("web", "prod", "api", map[string]string{
			testSignerName + "-uris": "spiffe://cluster.local/ns/prod/sa/api,spiffe://cluster.local/ns/prod/pod/web",
			testSignerName + "-eku":  "client",
		})
		config, err = NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
		if err != nil {
			t.Fatalf("strict=%v: NewConfig(two URIs, client only): %v", strict, err)
		}
		if len(config.URIs) != 2 || !reflect.DeepEqual(config.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
			t.Errorf("strict=%v: URIs %v EKU %v, want two URIs and client only", strict, config.URIs, config.ExtKeyUsage)
		}
	}
}

// One requested URI passes when it is one of the two SPIFFE ID candidates:
// the service-account ID or the pod ID. The profile does not exclude the pod
// ID.
func TestX509SVIDProfileAcceptsOneCandidate(t *testing.T) {
	for _, strict := range strictModes {
		for _, uri := range []string{
			"spiffe://corp.example/ns/prod/sa/api",
			"spiffe://corp.example/ns/prod/pod/web",
			"spiffe://corp.example/ns/${pod.namespace}/sa/${pod.serviceAccountName}",
			" spiffe://corp.example/ns/prod/pod/web ",
		} {
			opts := Options{TrustDomain: "corp.example", RequireNamespacedIdentities: strict, EnableInterpolation: true}
			config, err := profileRequest(t, "web", "api", map[string]string{"-uris": uri}, opts)
			if err != nil {
				t.Fatalf("strict=%v uris=%q: NewConfig: %v", strict, uri, err)
			}
			// The exact URI: a substitution of the account ID for a
			// requested pod ID must fail.
			want := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(uri,
				"${pod.namespace}", "prod"), "${pod.serviceAccountName}", "api"))
			if got := uriList(config.URIs); !reflect.DeepEqual(got, []string{want}) || config.Sources.URIs != SourcePCR {
				t.Errorf("strict=%v uris=%q: URIs %v source %q, want [%s] from the request", strict, uri, got, config.Sources.URIs, want)
			}
		}
	}
}

// notOne is the start of the profile denial for a URI that is not a SPIFFE ID
// with a path. The cause in parentheses and then the quoted URI follow it.
const notOne = "--x509-svid-profile allows only a SPIFFE ID with a path (spiffe://<trust domain>/<path>) in the URI SAN, " +
	"and the value holds a URI that is not one "

// The profile denies a uris value that is not exactly one SPIFFE ID with a
// path. The denial names the annotation, the rule and the cause before it
// quotes the URI, as the other denials do (ADR-0009).
func TestX509SVIDProfileDeniesURIValues(t *testing.T) {
	key := testSignerName + "-uris"
	for _, tc := range []struct{ name, value, reason string }{
		{"two URIs", "spiffe://cluster.local/ns/prod/sa/api,spiffe://cluster.local/ns/prod/pod/web",
			"--x509-svid-profile allows exactly one URI SAN, and the value has 2"},
		{"repeated URI", "spiffe://cluster.local/ns/prod/sa/api,spiffe://cluster.local/ns/prod/sa/api",
			`--x509-svid-profile allows exactly one URI SAN, and the value repeats a URI: "spiffe://cluster.local/ns/prod/sa/api"`},
		{"https URI", "https://web.prod.svc.cluster.local/",
			notOne + `(the scheme is not spiffe): "https://web.prod.svc.cluster.local/"`},
		{"root SPIFFE ID", "spiffe://cluster.local", notOne + `(it has no path): "spiffe://cluster.local"`},
		{"root SPIFFE ID with slash", "spiffe://cluster.local/", notOne + `(it has no path): "spiffe://cluster.local/"`},
		{"query", "spiffe://cluster.local/ns/prod/sa/api?x=1", notOne + `(it has a query): "spiffe://cluster.local/ns/prod/sa/api?x=1"`},
		{"fragment", "spiffe://cluster.local/ns/prod/sa/api#x", notOne + `(it has a fragment): "spiffe://cluster.local/ns/prod/sa/api#x"`},
		{"port", "spiffe://cluster.local:443/ns/prod/sa/api", notOne + `(the trust domain must be labels of`},
		{"user info", "spiffe://u@cluster.local/ns/prod/sa/api", notOne + `(it has user information): "spiffe://u@cluster.local/ns/prod/sa/api"`},
		{"empty segment", "spiffe://cluster.local/ns//sa/api", notOne + `(a path segment is empty, a dot segment, or holds a character other than letters, digits, '.', '-' and '_': ""): "spiffe://cluster.local/ns//sa/api"`},
		{"dot segment", "spiffe://cluster.local/ns/prod/sa/./api", notOne + `(a path segment is empty, a dot segment, or holds a character other than letters, digits, '.', '-' and '_': "."): "spiffe://cluster.local/ns/prod/sa/./api"`},
		{"percent escape", "spiffe://cluster.local/ns/prod/sa/a%2Fb", notOne + `(a path segment is empty, a dot segment, or holds a character other than letters, digits, '.', '-' and '_': "a%2Fb"): "spiffe://cluster.local/ns/prod/sa/a%2Fb"`},
		{"malformed escape", "spiffe://cluster.local/ns/prod/sa/a%zz", `invalid URI (invalid URL escape "%zz"): "spiffe://cluster.local/ns/prod/sa/a%zz"`},
		{"another account", "spiffe://cluster.local/ns/prod/sa/other", "is not derived from a verified pod identity"},
	} {
		for _, strict := range strictModes {
			t.Run(tc.name, func(t *testing.T) {
				config, err := profileRequest(t, "web", "api", map[string]string{"-uris": tc.value},
					Options{RequireNamespacedIdentities: strict})
				requireDenial(t, config, err, tc.reason)
				requireDenial(t, config, err, `annotation "`+key+`"`)
			})
		}
	}
}

// The profile reads a uris value from the deprecated pod annotation path as
// it reads a request annotation.
func TestX509SVIDProfileDeniesTwoURIsFromPodAnnotation(t *testing.T) {
	config, err := buildConfig(t, pathPod, "web", "prod", "api", "-uris",
		"spiffe://cluster.local/ns/prod/sa/api,spiffe://cluster.local/ns/prod/pod/web", Options{X509SVIDProfile: true})
	requireDenial(t, config, err, "--x509-svid-profile allows exactly one URI SAN")
}

// The profile accepts an eku value only when it holds client and server.
func TestX509SVIDProfileExtKeyUsage(t *testing.T) {
	key := testSignerName + "-eku"
	for _, strict := range strictModes {
		opts := Options{RequireNamespacedIdentities: strict}
		for _, value := range []string{"client", "server", "server,server"} {
			config, err := profileRequest(t, "web", "api", map[string]string{"-eku": value}, opts)
			requireDenial(t, config, err, `annotation "`+key+`": --x509-svid-profile requires the extended key usages client and server`)
		}
		for _, value := range []string{"client,server", "server,client", "client, server, client"} {
			config, err := profileRequest(t, "web", "api", map[string]string{"-eku": value}, opts)
			if err != nil {
				t.Fatalf("strict=%v eku=%q: NewConfig: %v", strict, value, err)
			}
			if !sameUsages(config.ExtKeyUsage, bothUsages) || config.Sources.ExtKeyUsage != SourcePCR {
				t.Errorf("strict=%v eku=%q: ExtKeyUsage %v source %q", strict, value, config.ExtKeyUsage, config.Sources.ExtKeyUsage)
			}
		}
		config, err := profileRequest(t, "web", "api", map[string]string{"-eku": "bogus"}, opts)
		requireDenial(t, config, err, "unknown extended key usage")
	}
}

// Without a service-account name the profile has no ID to add, and it does
// not fall back to the pod ID. A request for the pod ID still passes.
func TestX509SVIDProfileWithoutServiceAccount(t *testing.T) {
	for _, strict := range strictModes {
		opts := Options{RequireNamespacedIdentities: strict}
		config, err := profileRequest(t, "web", "", nil, opts)
		requireDenial(t, config, err, "--x509-svid-profile adds the service-account SPIFFE ID when the uris annotation is absent, and the request has no service account name")

		config, err = profileRequest(t, "web", "", map[string]string{"-uris": "spiffe://cluster.local/ns/prod/pod/web"}, opts)
		if err != nil {
			t.Fatalf("strict=%v: NewConfig(pod ID): %v", strict, err)
		}
		if got := uriList(config.URIs); !reflect.DeepEqual(got, []string{"spiffe://cluster.local/ns/prod/pod/web"}) {
			t.Errorf("strict=%v: URIs = %v, want the pod ID", strict, got)
		}
	}
}

// Names with dots keep one meaning: the added ID holds the dotted name in one
// path segment, and an ID that splits it is denied.
func TestX509SVIDProfileDottedNames(t *testing.T) {
	for _, strict := range strictModes {
		opts := Options{TrustDomain: "corp.example", RequireNamespacedIdentities: strict}
		config, err := profileRequest(t, "api.prod", "api.v2", nil, opts)
		if err != nil {
			t.Fatalf("strict=%v: NewConfig: %v", strict, err)
		}
		if got := uriList(config.URIs); !reflect.DeepEqual(got, []string{"spiffe://corp.example/ns/prod/sa/api.v2"}) {
			t.Errorf("strict=%v: URIs = %v", strict, got)
		}
		for _, uri := range []string{
			"spiffe://corp.example/ns/prod/sa/api",
			"spiffe://corp.example/ns/prod/sa/api/v2",
			"spiffe://corp.example/ns/prod/pod/api",
		} {
			config, err := profileRequest(t, "api.prod", "api.v2", map[string]string{"-uris": uri}, opts)
			requireDenial(t, config, err, "is not derived from a verified pod identity")
		}
		if _, err := profileRequest(t, "api.prod", "api.v2", map[string]string{"-uris": "spiffe://corp.example/ns/prod/pod/api.prod"}, opts); err != nil {
			t.Fatalf("strict=%v: NewConfig(dotted pod ID): %v", strict, err)
		}
	}
}

// The profile checks the final leaf before the strict SAN check. A pod name
// with a label over 63 characters has no DNS SAN. Strict mode alone denies
// it; with the profile the added URI SAN satisfies the strict check.
func TestX509SVIDProfileBeforeStrictSANCheck(t *testing.T) {
	name := strings.Repeat("a", 64)
	opts := Options{RequireNamespacedIdentities: true}
	pcr, pod := dottedRequest(name, "prod", "api", nil)
	_, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
	requireDenial(t, nil, err, "--require-namespaced-identities requires at least one DNS or URI SAN")

	config, err := profileRequest(t, name, "api", nil, opts)
	if err != nil {
		t.Fatalf("NewConfig with the profile: %v", err)
	}
	if len(config.DNSNames) != 0 || len(config.URIs) != 1 {
		t.Errorf("DNS %v URIs %v, want no DNS SAN and one URI", config.DNSNames, config.URIs)
	}

	// Without a service account, the profile denial comes first and names
	// the profile, not the strict SAN check.
	config, err = profileRequest(t, name, "", nil, opts)
	requireDenial(t, config, err, "--x509-svid-profile adds the service-account SPIFFE ID")
}

// checkX509SVIDLeaf holds the final configuration to the profile, whatever
// set its fields.
func TestCheckX509SVIDLeaf(t *testing.T) {
	id, _ := url.Parse("spiffe://cluster.local/ns/prod/sa/api")
	other, _ := url.Parse("spiffe://cluster.local/ns/prod/pod/web")
	root, _ := url.Parse("spiffe://cluster.local")
	https, _ := url.Parse("https://example.org/x")
	for _, tc := range []struct {
		name string
		uris []*url.URL
		eku  []x509.ExtKeyUsage
		ok   bool
	}{
		{"valid", []*url.URL{id}, bothUsages, true},
		{"valid, other order", []*url.URL{id}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, true},
		{"no URI", nil, bothUsages, false},
		{"two URIs", []*url.URL{id, other}, bothUsages, false},
		{"root ID", []*url.URL{root}, bothUsages, false},
		{"https", []*url.URL{https}, bothUsages, false},
		{"server only", []*url.URL{id}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false},
		{"no usage", []*url.URL{id}, nil, false},
		{"extra usage", []*url.URL{id}, append([]x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, bothUsages...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkX509SVIDLeaf(&Config{URIs: tc.uris, ExtKeyUsage: tc.eku})
			if (err == nil) != tc.ok {
				t.Fatalf("checkX509SVIDLeaf() = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && !strings.Contains(err.Error(), "--x509-svid-profile") {
				t.Errorf("error %q does not name the profile", err)
			}
		})
	}
}

// The profile needs the verified identity set, so it cannot be combined with
// --allow-unverified-identities.
func TestX509SVIDProfileConflictsWithUnverifiedIdentities(t *testing.T) {
	err := Options{X509SVIDProfile: true, AllowUnverifiedIdentities: true}.Validate()
	if err == nil || !strings.Contains(err.Error(), "--x509-svid-profile") || !strings.Contains(err.Error(), "--allow-unverified-identities") {
		t.Fatalf("Validate() = %v, want the conflict error", err)
	}
	for _, opts := range []Options{
		{X509SVIDProfile: true},
		{X509SVIDProfile: true, RequireNamespacedIdentities: true},
		{X509SVIDProfile: true, TrustDomain: "corp.example"},
	} {
		if err := opts.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", opts, err)
		}
	}
}

// A requested URI that ends in an empty fragment ("#") is denied under the
// profile. url.Parse drops the empty fragment, so the check reads the token
// before the parse. Without the profile, the legacy parse stays.
func TestX509SVIDProfileDeniesEmptyFragment(t *testing.T) {
	for _, strict := range strictModes {
		opts := Options{TrustDomain: "corp.example", RequireNamespacedIdentities: strict}
		for _, value := range []string{"spiffe://corp.example/ns/prod/sa/api#", " spiffe://corp.example/ns/prod/sa/api# "} {
			config, err := profileRequest(t, "web", "api", map[string]string{"-uris": value}, opts)
			requireDenial(t, config, err, `annotation "`+testSignerName+`-uris": `+notOne+`(it has a fragment): "spiffe://corp.example/ns/prod/sa/api#"`)
		}
		pcr, pod := dottedRequest("web", "prod", "api", map[string]string{testSignerName + "-uris": "spiffe://corp.example/ns/prod/sa/api#"})
		config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
		if err != nil {
			t.Fatalf("strict=%v: NewConfig without the profile: %v", strict, err)
		}
		if got := uriList(config.URIs); !reflect.DeepEqual(got, []string{"spiffe://corp.example/ns/prod/sa/api"}) {
			t.Errorf("strict=%v: URIs = %v without the profile, want the legacy parse", strict, got)
		}
	}
}

// The profile denials quote a requested URI with a bounded length, so the
// denial stays far below the 32,768-byte condition limit and still names the
// annotation and the rule. The input is that of the review.
func TestX509SVIDProfileBoundsQuotedURIs(t *testing.T) {
	long := "spiffe://a/" + strings.Repeat("x", 33000)
	for _, tc := range []struct{ name, value, rule string }{
		{"repeated long URI", "spiffe://a/x," + long + "," + long, "--x509-svid-profile allows exactly one URI SAN, and the value repeats"},
		{"long URI that is not a SPIFFE ID", "https://" + strings.Repeat("x", 33000) + "/p", "--x509-svid-profile allows only a SPIFFE ID with a path"},
		{"long invalid path segment", "spiffe://a/" + strings.Repeat("%25", 11000), "--x509-svid-profile allows only a SPIFFE ID with a path"},
		{"long trust domain", "spiffe://" + strings.Repeat("A", 33000) + "/p", "--x509-svid-profile allows only a SPIFFE ID with a path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := profileRequest(t, "web", "api", map[string]string{"-uris": tc.value}, Options{})
			requireDenial(t, config, err, `annotation "`+testSignerName+`-uris": `+tc.rule)
			if n := len(err.Error()); n > 4096 {
				t.Errorf("denial is %d bytes, want at most 4096", n)
			}
		})
	}
}

// With the profile on and no trust domain, an ordinary-mode denial does not
// advise --allow-unverified-identities, which cannot be combined with the
// profile, and does not propose a placeholder while interpolation is off.
func TestX509SVIDProfileDenialAdvice(t *testing.T) {
	for _, interpolation := range []bool{true, false} {
		opts := Options{EnableInterpolation: interpolation}
		for _, tc := range []struct{ suffix, value, want string }{
			{"-uris", "spiffe://cluster.local/ns/prod/sa/other", "the SPIFFE IDs of this pod are "},
			{"-cn", "other.example", "is not derived from a verified pod identity"},
			{"-san", "other.example", "is not derived from a verified pod identity"},
			{"-ip-san", "10.0.0.1", "IP SANs are not derived from a verified pod identity"},
		} {
			config, err := profileRequest(t, "web", "api", map[string]string{tc.suffix: tc.value}, opts)
			requireDenial(t, config, err, tc.want)
			if strings.Contains(err.Error(), "--allow-unverified-identities") {
				t.Errorf("interpolation=%v %s: denial %q advises --allow-unverified-identities", interpolation, tc.suffix, err)
			}
			if !interpolation && strings.Contains(err.Error(), "${") {
				t.Errorf("interpolation=%v %s: denial %q proposes a placeholder", interpolation, tc.suffix, err)
			}
		}
		config, err := profileRequest(t, "web", "api", map[string]string{"-uris": "spiffe://cluster.local/ns/prod/sa/other"}, opts)
		if interpolation {
			requireDenial(t, config, err, "spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}")
		} else {
			requireDenial(t, config, err, "spiffe://cluster.local/ns/prod/sa/api or spiffe://cluster.local/ns/prod/pod/web")
		}
	}
}

// The denial for a request without a service account name proposes the pod
// ID only when the request has a pod candidate.
func TestX509SVIDProfileNoServiceAccountHint(t *testing.T) {
	config, err := profileRequest(t, "web", "", nil, Options{})
	requireDenial(t, config, err, "request the SPIFFE ID of the pod, spiffe://cluster.local/ns/prod/pod/web, in the uris annotation")

	r := testResolverWith("", "prod", "", Options{X509SVIDProfile: true})
	_, err = r.x509SVIDDefaultURI()
	requireDenial(t, nil, err, "the request names no pod either, so it has no SPIFFE ID")
	if strings.Contains(err.Error(), "SPIFFE ID of the pod,") {
		t.Errorf("denial %q proposes a pod ID that does not exist", err)
	}
}

// The final checks of NewConfig run the profile check before the strict SAN
// check. A resolved configuration without a SAN, under both flags, gets the
// profile denial.
func TestFinalChecksProfileBeforeStrictSAN(t *testing.T) {
	r := testResolverWith("web", "prod", "api", Options{X509SVIDProfile: true, RequireNamespacedIdentities: true})
	err := r.finalChecks(&Config{ExtKeyUsage: x509SVIDExtKeyUsage()})
	requireDenial(t, nil, err, "--x509-svid-profile allows exactly one URI SAN, and the certificate has 0")
	if strings.Contains(err.Error(), "--require-namespaced-identities") {
		t.Errorf("denial %q names the strict SAN check, want the profile rule", err)
	}

	r = testResolverWith("web", "prod", "api", Options{RequireNamespacedIdentities: true})
	err = r.finalChecks(&Config{})
	requireDenial(t, nil, err, "--require-namespaced-identities requires at least one DNS or URI SAN")
}

// A generated service-account ID that is not a valid SPIFFE ID with a path
// is denied through NewConfig by the final profile check. The API server does
// not admit such a name; the request here is synthetic.
func TestX509SVIDProfileDeniesInvalidGeneratedID(t *testing.T) {
	for _, strict := range strictModes {
		config, err := profileRequest(t, strings.Repeat("a", 64), "api.%2F", nil, Options{RequireNamespacedIdentities: strict})
		requireDenial(t, config, err, "--x509-svid-profile allows only a SPIFFE ID with a path (spiffe://<trust domain>/<path>) in the URI SAN, "+
			`and the certificate holds a URI that is not one (a path segment is empty, a dot segment, or holds a character other than letters, digits, '.', '-' and '_': "api.%2F"): "spiffe://`)
	}
}

// Each quoted component of a profile denial is bounded on its own. The
// components here are 300 bytes, and the whole URI stays below the 2,048-byte
// SPIFFE ID limit, so the denial reaches the component check. The denial names
// the specific cause, quotes at most 256 bytes of the component with its
// original length, and does not hold the whole component.
func TestX509SVIDProfileBoundsInvalidComponents(t *testing.T) {
	segment := strings.Repeat("x", 299) + "!"
	domain := strings.Repeat("d", 300)
	for _, tc := range []struct{ name, value, component, cause string }{
		{"path segment", "spiffe://cluster.local/ns/prod/sa/" + segment, segment,
			"(a path segment is empty, a dot segment, or holds a character other than letters, digits, '.', '-' and '_': \"" + strings.Repeat("x", 254)},
		{"trust domain", "spiffe://" + domain + "/ns/prod/sa/api", domain,
			"(the trust domain must be at most 255 bytes, got 300: \"" + strings.Repeat("d", 254)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := profileRequest(t, "web", "api", map[string]string{"-uris": tc.value}, Options{})
			requireDenial(t, config, err, `annotation "`+testSignerName+`-uris": `+notOne+tc.cause)
			msg := err.Error()
			if !strings.Contains(msg, "... (300 bytes)") {
				t.Errorf("denial %q does not give the 300-byte length of the component", msg)
			}
			if want := fmt.Sprintf("... (%d bytes)", len(tc.value)); !strings.HasSuffix(msg, want) {
				t.Errorf("denial %q does not end with the length of the URI, %q", msg, want)
			}
			if strings.Contains(msg, tc.component) {
				t.Errorf("denial holds the whole %d-byte component: %q", len(tc.component), msg)
			}
			if n := len(msg); n > 1500 {
				t.Errorf("denial is %d bytes, want at most 1500", n)
			}
		})
	}
}

// With the pod-annotation fallback on, removing the uris key of the projection
// does not select the default when the pod metadata also holds a uris value:
// the metadata value takes over. Two shadowed URIs deny the renewal, and one
// shadowed pod ID keeps the old ID. Only with the metadata value cleared does
// the profile add the service-account ID. The rollout in docs/configuration.md
// depends on this order.
func TestX509SVIDProfileShadowedPodMetadataURI(t *testing.T) {
	const podID, saID = "spiffe://cluster.local/ns/prod/pod/web", "spiffe://cluster.local/ns/prod/sa/api"
	key := testSignerName + "-uris"
	opts := Options{X509SVIDProfile: true, AllowPodAnnotations: true}
	for _, tc := range []struct {
		name, metadata string
		want           string
		source         Source
		denial         string
	}{
		{"two shadowed URIs", podID + "," + saID, "", "", "--x509-svid-profile allows exactly one URI SAN, and the value has 2"},
		{"one shadowed pod ID", podID, podID, SourcePod, ""},
		{"metadata cleared", "", saID, SourceDefault, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pcr, pod := dottedRequest("web", "prod", "api", map[string]string{testSignerName + "-eku": "client,server"})
			if tc.metadata != "" {
				pod.Annotations = map[string]string{key: tc.metadata}
			}
			config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
			if tc.denial != "" {
				requireDenial(t, config, err, tc.denial)
				return
			}
			if err != nil {
				t.Fatalf("NewConfig: %v", err)
			}
			if got := uriList(config.URIs); !reflect.DeepEqual(got, []string{tc.want}) || config.Sources.URIs != tc.source {
				t.Errorf("URIs = %v from %q, want [%s] from %q", got, config.Sources.URIs, tc.want, tc.source)
			}
		})
	}
}
