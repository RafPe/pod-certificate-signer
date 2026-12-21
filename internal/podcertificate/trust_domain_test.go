package podcertificate

import (
	"context"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// sortedKeys returns the members of an identity set in sorted order.
func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Without --trust-domain the SPIFFE IDs keep the effective cluster FQDN as
// their authority, for the default and for a custom cluster FQDN, so a default
// install issues the same identities as before (ADR-0009).
func TestTrustDomainUnsetInheritsClusterFQDN(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
		want string
	}{
		{"default cluster FQDN", Options{}, "cluster.local"},
		{"explicit default cluster FQDN", Options{ClusterFQDN: DefaultClusterFQDN}, "cluster.local"},
		{"custom cluster FQDN", Options{ClusterFQDN: "e2e.internal"}, "e2e.internal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.opts.EffectiveTrustDomain(); got != tc.want {
				t.Errorf("EffectiveTrustDomain() = %q, want %q", got, tc.want)
			}
			pcr, _ := dottedRequest("web", "prod", "api", nil)
			id, ok := ServiceAccountSPIFFEID(pcr, tc.opts)
			if !ok || id != "spiffe://"+tc.want+"/ns/prod/sa/api" {
				t.Errorf("ServiceAccountSPIFFEID() = %q, %v; want spiffe://%s/ns/prod/sa/api, true", id, ok, tc.want)
			}
			fqdn := tc.want
			for _, namespaced := range []bool{false, true} {
				set := verifiedIdentities(pcr, fqdn, tc.opts.EffectiveTrustDomain(), namespaced)
				for _, want := range []string{
					"spiffe://" + tc.want + "/ns/prod/sa/api",
					"spiffe://" + tc.want + "/ns/prod/pod/web",
					"web.prod.pod." + fqdn,
					"web.prod.svc." + fqdn,
				} {
					if _, ok := set[want]; !ok {
						t.Errorf("namespaced=%v: set %v is missing %q", namespaced, sortedKeys(set), want)
					}
				}
			}
		})
	}
}

// With --trust-domain set, both SPIFFE IDs take the trust domain as authority,
// the old IDs leave the set, and every other member stays the same.
func TestTrustDomainChangesOnlyTheSPIFFEIDs(t *testing.T) {
	pcr, _ := dottedRequest("web", "prod", "api", nil)
	for _, namespaced := range []bool{false, true} {
		before := verifiedIdentities(pcr, DefaultClusterFQDN, DefaultClusterFQDN, namespaced)
		after := verifiedIdentities(pcr, DefaultClusterFQDN, "corp.example", namespaced)

		want := make(map[string]struct{}, len(before))
		for k := range before {
			want[k] = struct{}{}
		}
		delete(want, "spiffe://cluster.local/ns/prod/sa/api")
		delete(want, "spiffe://cluster.local/ns/prod/pod/web")
		want["spiffe://corp.example/ns/prod/sa/api"] = struct{}{}
		want["spiffe://corp.example/ns/prod/pod/web"] = struct{}{}
		if !reflect.DeepEqual(after, want) {
			t.Errorf("namespaced=%v: set = %v, want %v", namespaced, sortedKeys(after), sortedKeys(want))
		}
	}
}

// The trust domain changes no DNS name, no default common name and no
// ${cluster.fqdn} expansion.
func TestTrustDomainKeepsDNSNamesAndClusterFQDNInterpolation(t *testing.T) {
	for _, namespaced := range []bool{false, true} {
		base := Options{RequireNamespacedIdentities: namespaced, EnableInterpolation: true}
		withTD := base
		withTD.TrustDomain = "corp.example"
		annotations := map[string]string{testSignerName + "-san": "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}"}
		for _, a := range []map[string]string{nil, annotations} {
			pcr, pod := dottedRequest("web", "prod", "api", a)
			want, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), base)
			if err != nil {
				t.Fatalf("NewConfig without trust domain: %v", err)
			}
			pcr, pod = dottedRequest("web", "prod", "api", a)
			got, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), withTD)
			if err != nil {
				t.Fatalf("NewConfig with trust domain: %v", err)
			}
			if got.CommonName != want.CommonName || !reflect.DeepEqual(got.DNSNames, want.DNSNames) || len(got.URIs) != 0 {
				t.Errorf("namespaced=%v annotations=%v: got CN %q DNS %v URIs %v, want CN %q DNS %v and no URI",
					namespaced, a, got.CommonName, got.DNSNames, got.URIs, want.CommonName, want.DNSNames)
			}
		}
	}
}

// With --trust-domain set, a request for the new IDs is issued, and a request
// for the old IDs is denied, as a literal and through ${cluster.fqdn}. Strict
// mode on and off.
func TestTrustDomainURIRequests(t *testing.T) {
	cases := []struct {
		uri  string
		want string // the issued URI; empty means a denial
	}{
		{"spiffe://corp.example/ns/prod/sa/api", "spiffe://corp.example/ns/prod/sa/api"},
		{"spiffe://corp.example/ns/prod/pod/web", "spiffe://corp.example/ns/prod/pod/web"},
		{"spiffe://corp.example/ns/${pod.namespace}/sa/${pod.serviceAccountName}", "spiffe://corp.example/ns/prod/sa/api"},
		{"spiffe://corp.example/ns/${pod.namespace}/pod/${pod.name}", "spiffe://corp.example/ns/prod/pod/web"},
		{"spiffe://cluster.local/ns/prod/sa/api", ""},
		{"spiffe://cluster.local/ns/prod/pod/web", ""},
		{"spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}", ""},
		{"spiffe://${cluster.fqdn}/ns/${pod.namespace}/pod/${pod.name}", ""},
		{"spiffe://corp.example/ns/other/sa/api", ""},
	}
	for _, namespaced := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(tc.uri, func(t *testing.T) {
				opts := Options{TrustDomain: "corp.example", RequireNamespacedIdentities: namespaced}
				config, err := buildConfig(t, pathRequest, "web", "prod", "api", "-uris", tc.uri, opts)
				if tc.want != "" {
					if err != nil {
						t.Fatalf("namespaced=%v: NewConfig: %v", namespaced, err)
					}
					if len(config.URIs) != 1 || config.URIs[0].String() != tc.want {
						t.Errorf("namespaced=%v: URIs = %v, want [%s]", namespaced, config.URIs, tc.want)
					}
					return
				}
				requireDenial(t, config, err, "is not derived from a verified pod identity")
			})
		}
	}
}

// A requested common name that equals a SPIFFE ID follows the new IDs: the new
// ID is accepted, the old one is denied.
func TestTrustDomainCommonNameEqualToSPIFFEID(t *testing.T) {
	for _, namespaced := range []bool{false, true} {
		opts := Options{TrustDomain: "td", RequireNamespacedIdentities: namespaced}
		config, err := buildConfig(t, pathRequest, "web", "prod", "api", "-cn", "spiffe://td/ns/prod/sa/api", opts)
		if err != nil {
			t.Fatalf("namespaced=%v: NewConfig(cn=new ID): %v", namespaced, err)
		}
		if config.CommonName != "spiffe://td/ns/prod/sa/api" {
			t.Errorf("namespaced=%v: CommonName = %q", namespaced, config.CommonName)
		}
		config, err = buildConfig(t, pathRequest, "web", "prod", "api", "-cn", "spiffe://cluster.local/ns/prod/sa/api", opts)
		requireDenial(t, config, err, "is not derived from a verified pod identity")
	}
}

// With strict mode, the denial hints propose the new IDs: with interpolation
// the trust domain is a literal in front of the placeholders, without it the
// hint is the resolved ID.
func TestTrustDomainNamespacedHints(t *testing.T) {
	opts := Options{TrustDomain: "corp.example", RequireNamespacedIdentities: true}
	config, err := buildConfig(t, pathRequest, "web", "prod", "api", "-uris", "spiffe://cluster.local/ns/prod/sa/api", opts)
	requireDenial(t, config, err,
		"replace the value of the uris annotation with spiffe://corp.example/ns/${pod.namespace}/sa/${pod.serviceAccountName} or spiffe://corp.example/ns/${pod.namespace}/pod/${pod.name}")

	name := strings.Repeat("a", 64)
	pcr, pod := dottedRequest(name, "prod", "api", nil)
	_, err = NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
	requireDenial(t, nil, err, "set the uris annotation to spiffe://corp.example/ns/prod/sa/api")

	for _, interpolation := range []bool{true, false} {
		opts := Options{TrustDomain: "corp.example", RequireNamespacedIdentities: true, EnableInterpolation: interpolation}
		r := testResolverWith("web", "prod", "api", opts)
		want := []suggestion{
			{shown: "spiffe://corp.example/ns/prod/sa/api", resolved: "spiffe://corp.example/ns/prod/sa/api"},
			{shown: "spiffe://corp.example/ns/prod/pod/web", resolved: "spiffe://corp.example/ns/prod/pod/web"},
		}
		if interpolation {
			want[0].shown = "spiffe://corp.example/ns/${pod.namespace}/sa/${pod.serviceAccountName}"
			want[1].shown = "spiffe://corp.example/ns/${pod.namespace}/pod/${pod.name}"
		}
		got := r.namespacedSuggestions(fieldURIs)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("interpolation=%v: suggestions = %+v, want %+v", interpolation, got, want)
		}
		// Each hint passes when the requester resubmits it.
		for _, s := range got {
			pcr, pod := dottedRequest("web", "prod", "api", map[string]string{testSignerName + "-uris": s.shown})
			config, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
			if err != nil || len(config.URIs) != 1 || config.URIs[0].String() != s.resolved {
				t.Errorf("interpolation=%v: resubmitted hint %q: URIs %v, error %v", interpolation, s.shown, config, err)
			}
		}
	}
}

// Without --trust-domain the hints keep the ${cluster.fqdn} placeholder form.
func TestTrustDomainUnsetKeepsHintPlaceholder(t *testing.T) {
	config, err := buildConfig(t, pathRequest, "web", "prod", "api", "-uris", "spiffe://x/ns/prod/sa/api", Options{RequireNamespacedIdentities: true})
	requireDenial(t, config, err,
		"replace the value of the uris annotation with spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName} or spiffe://${cluster.fqdn}/ns/${pod.namespace}/pod/${pod.name}")
}

// Pod and service-account names with dots keep one meaning: each name fills
// one path segment, and nothing splits it on dots.
func TestSPIFFEIDCandidatesKeepDottedNames(t *testing.T) {
	pcr, _ := dottedRequest("api.prod", "prod", "api.v2", nil)
	got := spiffeIDCandidates(pcr, "corp.example")
	want := []spiffeID{
		{Kind: spiffeKindServiceAccount, TrustDomain: "corp.example", Namespace: "prod", Name: "api.v2"},
		{Kind: spiffeKindPod, TrustDomain: "corp.example", Namespace: "prod", Name: "api.prod"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("spiffeIDCandidates() = %+v, want %+v", got, want)
	}
	if got[0].String() != "spiffe://corp.example/ns/prod/sa/api.v2" || got[1].String() != "spiffe://corp.example/ns/prod/pod/api.prod" {
		t.Errorf("String() = %q, %q", got[0].String(), got[1].String())
	}
	for _, namespaced := range []bool{false, true} {
		opts := Options{TrustDomain: "corp.example", RequireNamespacedIdentities: namespaced}
		for _, uri := range []string{"spiffe://corp.example/ns/prod/sa/api.v2", "spiffe://corp.example/ns/prod/pod/api.prod"} {
			if _, err := buildConfig(t, pathRequest, "api.prod", "prod", "api.v2", "-uris", uri, opts); err != nil {
				t.Errorf("namespaced=%v: NewConfig(%s): %v", namespaced, uri, err)
			}
		}
		for _, uri := range []string{
			"spiffe://corp.example/ns/prod/sa/api",
			"spiffe://corp.example/ns/prod/pod/api",
			"spiffe://corp.example/ns/prod/sa/api/v2",
			"spiffe://corp.example/ns/prod/pod/api/prod",
		} {
			config, err := buildConfig(t, pathRequest, "api.prod", "prod", "api.v2", "-uris", uri, opts)
			requireDenial(t, config, err, "is not derived from a verified pod identity")
		}
	}
}

// A request without a pod name or a service account name has no candidate of
// that kind, and ServiceAccountSPIFFEID reports false without a service account.
func TestSPIFFEIDCandidatesSkipEmptyNames(t *testing.T) {
	pcr, _ := dottedRequest("web", "prod", "", nil)
	if got := spiffeIDCandidates(pcr, "td"); len(got) != 1 || got[0].Kind != spiffeKindPod {
		t.Errorf("spiffeIDCandidates(no service account) = %+v, want the pod ID only", got)
	}
	if id, ok := ServiceAccountSPIFFEID(pcr, Options{}); ok || id != "" {
		t.Errorf("ServiceAccountSPIFFEID(no service account) = %q, %v; want \"\", false", id, ok)
	}
	pcr.Spec.PodName = ""
	if got := spiffeIDCandidates(pcr, "td"); len(got) != 0 {
		t.Errorf("spiffeIDCandidates(no names) = %+v, want none", got)
	}
}

func TestServiceAccountSPIFFEIDWithTrustDomain(t *testing.T) {
	pcr, _ := dottedRequest("web", "prod", "api", nil)
	id, ok := ServiceAccountSPIFFEID(pcr, Options{ClusterFQDN: "e2e.internal", TrustDomain: "corp.example"})
	if !ok || id != "spiffe://corp.example/ns/prod/sa/api" {
		t.Errorf("ServiceAccountSPIFFEID() = %q, %v", id, ok)
	}
}

// The trust domain follows the SPIFFE trust domain grammar: lowercase ASCII
// letters, digits, dot, hyphen and underscore, 1 to 255 bytes.
func TestTrustDomainValidation(t *testing.T) {
	valid := []string{
		"corp.example", "cluster.local", "a", "my_domain", "td-1.example", "0", "x.svc",
		strings.Repeat("a", 255),
	}
	for _, td := range valid {
		if err := (Options{TrustDomain: td}).Validate(); err != nil {
			t.Errorf("Validate(trust domain %.20q) = %v, want nil", td, err)
		}
	}
	invalid := []string{
		strings.Repeat("a", 256),
		"Corp.example", "CORP", "spiffe://corp.example", "corp.example:8443", "corp.example/x",
		" corp.example", "corp example", "corp.example\n", "corp\texample", "corp%2eexample",
		"user@corp.example", "corp.éxample", "corp.example?", "corp.example#x",
		// Empty dot-separated labels: Go refuses such a URI host when it
		// parses the signed certificate.
		"corp.", ".corp", "co..rp", ".", "..", "a.b..",
	}
	for _, td := range invalid {
		err := (Options{TrustDomain: td}).Validate()
		if err == nil || !strings.Contains(err.Error(), "trust domain") {
			t.Errorf("Validate(trust domain %.20q) = %v, want a trust domain error", td, err)
		}
	}
}

// The trust domain is a verified-set setting, so it cannot be combined with
// --allow-unverified-identities, which turns the set off.
func TestTrustDomainConflictsWithUnverifiedIdentities(t *testing.T) {
	err := Options{TrustDomain: "corp.example", AllowUnverifiedIdentities: true}.Validate()
	if err == nil || !strings.Contains(err.Error(), "--trust-domain") || !strings.Contains(err.Error(), "--allow-unverified-identities") {
		t.Fatalf("Validate() = %v, want the conflict error", err)
	}
	if err := (Options{AllowUnverifiedIdentities: true}).Validate(); err != nil {
		t.Errorf("Validate(unverified, no trust domain) = %v, want nil", err)
	}
}

// A denial for an oversized requested value stays small: the quoted value is
// bounded, and the message keeps the annotation name and the rule. These are
// the inputs of the review (strict mode with a 255-byte trust domain, and a
// duplicate long URI). The controller caps the final message as well.
func TestDenialOfALongValueIsBounded(t *testing.T) {
	long := "spiffe://a/" + strings.Repeat("x", 33000)
	cases := []struct {
		name  string
		opts  Options
		value string
		rule  string
	}{
		{"strict, inherited", Options{RequireNamespacedIdentities: true}, "spiffe://a/" + strings.Repeat("x", 32200), "is not derived from a verified pod identity"},
		{"strict, 255-byte trust domain", Options{RequireNamespacedIdentities: true, TrustDomain: strings.Repeat("a", 255)},
			"spiffe://a/" + strings.Repeat("x", 32200), "is not derived from a verified pod identity"},
		{"ordinary, trust domain", Options{TrustDomain: "corp.example"}, "spiffe://a/x," + long + "," + long, "is not derived from a verified pod identity"},
		{"ordinary, unset", Options{}, long, "is not derived from a verified pod identity"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pcr, pod := dottedRequest("web", "prod", "api", map[string]string{testSignerName + "-uris": tc.value})
			_, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), tc.opts)
			if err == nil {
				t.Fatal("NewConfig() = nil, want a denial")
			}
			msg := err.Error()
			if len(msg) > 4096 {
				t.Errorf("denial is %d bytes, want at most 4096", len(msg))
			}
			wants := []string{`annotation "` + testSignerName + `-uris"`, tc.rule}
			if !strings.HasPrefix(tc.value, "spiffe://a/x,") {
				wants = append(wants, "bytes)") // the length marker of a cut value
			}
			for _, want := range wants {
				if !strings.Contains(msg, want) {
					t.Errorf("denial = %.300q..., want it to contain %q", msg, want)
				}
			}
		})
	}
}

// In ordinary mode with --trust-domain set, a denial does not advise
// --allow-unverified-identities, which cannot be combined with it, and does
// not advise ${...} placeholders while interpolation is off. A URI denial
// proposes the SPIFFE IDs of the request.
func TestTrustDomainOrdinaryDenialAdvice(t *testing.T) {
	for _, interpolation := range []bool{true, false} {
		opts := Options{TrustDomain: "corp.example", EnableInterpolation: interpolation}
		cases := []struct {
			key, value string
			want       []string
		}{
			{"-uris", "spiffe://cluster.local/ns/prod/sa/api", nil},
			{"-cn", "spiffe://cluster.local/ns/prod/sa/api", nil},
			{"-san", "other.example", nil},
			{"-ip-san", "10.0.0.1", []string{"--trust-domain"}},
		}
		for _, tc := range cases {
			pcr, pod := dottedRequest("web", "prod", "api", map[string]string{testSignerName + tc.key: tc.value})
			_, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
			if err == nil {
				t.Fatalf("interpolation=%v %s: NewConfig() = nil, want a denial", interpolation, tc.key)
			}
			msg := err.Error()
			if strings.Contains(msg, "--allow-unverified-identities") {
				t.Errorf("interpolation=%v %s: denial %q advises --allow-unverified-identities", interpolation, tc.key, msg)
			}
			if !interpolation && strings.Contains(msg, "${") {
				t.Errorf("interpolation=off %s: denial %q advises a placeholder", tc.key, msg)
			}
			for _, w := range tc.want {
				if !strings.Contains(msg, w) {
					t.Errorf("interpolation=%v %s: denial %q, want %q", interpolation, tc.key, msg, w)
				}
			}
		}
		pcr, pod := dottedRequest("web", "prod", "api", map[string]string{testSignerName + "-uris": "spiffe://cluster.local/ns/prod/sa/api"})
		_, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), opts)
		want := "the SPIFFE IDs of this pod are spiffe://corp.example/ns/prod/sa/api or spiffe://corp.example/ns/prod/pod/web"
		if interpolation {
			want = "the SPIFFE IDs of this pod are spiffe://corp.example/ns/${pod.namespace}/sa/${pod.serviceAccountName} or spiffe://corp.example/ns/${pod.namespace}/pod/${pod.name}"
		}
		requireDenial(t, nil, err, want)
	}

	// Without --trust-domain, the ordinary denial is unchanged.
	pcr, pod := dottedRequest("web", "prod", "api", map[string]string{testSignerName + "-uris": "spiffe://x/ns/prod/sa/api"})
	_, err := NewConfig(context.Background(), pcr, pod, testCSR(nil), Options{EnableInterpolation: true})
	requireDenial(t, nil, err, "build it from ${...} interpolation of verified fields, or start the controller with --allow-unverified-identities")
}

// The placeholder form of a candidate resolves to the candidate itself, so a
// hint cannot drift from the ID that the set holds.
func TestSPIFFEIDPlaceholderResolvesToTheCandidate(t *testing.T) {
	pcr, _ := dottedRequest("api.prod", "prod", "api.v2", nil)
	vars := interpolationVars(pcr, "cluster.local")
	for _, td := range []string{"cluster.local", "corp.example"} {
		authority := "${cluster.fqdn}"
		if td != "cluster.local" {
			authority = td
		}
		for _, c := range spiffeIDCandidates(pcr, td) {
			got, err := interpolate(c.placeholder(authority), vars, true)
			if err != nil || got != c.String() {
				t.Errorf("placeholder %q resolves to %q, %v; want %q", c.placeholder(authority), got, err, c.String())
			}
		}
	}
}

// A request without a pod name and a service account name has no SPIFFE ID,
// so the strict uris hint does not end in an empty proposal.
func TestNamespacedURIHintWithoutCandidates(t *testing.T) {
	r := testResolver("web", "prod", "api", true)
	r.pcr.Spec.PodName = ""
	r.pcr.Spec.ServiceAccountName = ""
	hint := r.namespacedHint(fieldURIs)
	if strings.HasSuffix(strings.TrimSpace(hint), "with") || !strings.Contains(hint, "remove") {
		t.Errorf("hint = %q, want it to tell the requester to remove the uris annotation", hint)
	}
}

// A duration denial keeps the cause category of the parser, so a value whose
// excerpt hides the bad suffix still says what is wrong. The cause comes
// before the excerpt and does not repeat the value.
func TestDurationDenialKeepsTheParserCause(t *testing.T) {
	prefix := strings.Repeat("1s", 150)
	cases := map[string]string{
		prefix + "1q":                  `unknown unit "q"`,
		prefix + "11":                  "missing unit",
		"--1h":                         "invalid duration syntax",
		"1" + strings.Repeat("x", 500): `unknown unit "xxx`,
	}
	messages := map[string]bool{}
	for value, cause := range cases {
		config, err := buildConfig(t, pathRequest, "web", "prod", "api", "-duration", value, Options{})
		requireDenial(t, config, err, cause)
		msg := err.Error()
		quoted := strconv.Quote(value)
		head := quoted[:min(len(quoted), 24)]
		if strings.Index(msg, cause) > strings.Index(msg, head) {
			t.Errorf("denial %q names the cause after the quoted value", msg)
		}
		if n := strings.Count(msg, head); n != 1 {
			t.Errorf("denial quotes the value %d times: %q", n, msg)
		}
		if len(msg) > 600 {
			t.Errorf("denial is %d bytes, want a bounded cause and excerpt", len(msg))
		}
		messages[msg] = true
	}
	if len(messages) != len(cases) {
		t.Errorf("%d different denials for %d values, want one each", len(messages), len(cases))
	}
}
