package podcertificate

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	certificatesv1 "k8s.io/api/certificates/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
)

// interpolationPattern matches a ${...} placeholder.
var interpolationPattern = regexp.MustCompile(`\$\{([^}]*)\}`)

// interpolationVars returns the placeholder variables available to ${...}
// interpolation: fields of the PodCertificateRequest that kubelet populates and
// kube-apiserver verifies, and the cluster FQDN of the controller. The pod
// author chooses the pod name and the service account.
func interpolationVars(pcr *certificatesv1.PodCertificateRequest, clusterFQDN string) map[string]string {
	return map[string]string{
		"pod.name":               pcr.Spec.PodName,
		"pod.namespace":          pcr.Namespace,
		"pod.uid":                string(pcr.Spec.PodUID),
		"pod.serviceAccountName": pcr.Spec.ServiceAccountName,
		"node.name":              string(pcr.Spec.NodeName),
		"cluster.fqdn":           clusterFQDN,
	}
}

// interpolate expands ${var} placeholders in value using vars. When the
// feature is disabled, any value containing a placeholder is rejected: the
// alternative - issuing a certificate with a literal "${pod.name}" subject -
// would silently hide the misconfiguration.
func interpolate(value string, vars map[string]string, enabled bool) (string, error) {
	if !strings.Contains(value, "${") {
		return value, nil
	}
	if !enabled {
		return "", errors.New("value uses ${...} interpolation, which is disabled on this signer (start the controller with --enable-annotation-interpolation)")
	}

	var unknown []string
	result := interpolationPattern.ReplaceAllStringFunc(value, func(match string) string {
		name := strings.TrimSpace(match[2 : len(match)-1])
		if replacement, ok := vars[name]; ok {
			return replacement
		}
		unknown = append(unknown, name)
		return match
	})
	if len(unknown) > 0 {
		quoted := make([]string, 0, len(unknown))
		for _, name := range unknown {
			quoted = append(quoted, outcome.QuoteValue(name))
		}
		return "", fmt.Errorf("unknown interpolation variable(s) [%s]", strings.Join(quoted, " "))
	}
	// Anything left over is an unterminated placeholder such as "${pod.name":
	// none of the variable values can contain "${" (they are Kubernetes
	// object names and UIDs).
	if strings.Contains(result, "${") {
		return "", fmt.Errorf("unterminated ${...} placeholder in %s", outcome.QuoteValue(value))
	}

	return result, nil
}

// defaultCommonName returns the default certificate common name for a pod.
// RFC 5280 caps the common name at 64 characters; for longer pod names it
// returns an empty common name, leaving the certificate to be identified by
// its subject alternative names (which carry the verifiable identity anyway).
func defaultCommonName(podName string) string {
	if len(podName) > commonNameMaxLen {
		return ""
	}
	return podName
}

// dnsLabelMaxLen is the maximum length of a single DNS label (RFC 1035 §2.3.4).
const dnsLabelMaxLen = 63

// defaultPodDNSNames returns the canonical pod DNS SANs
// <pod>.<ns>.pod|svc.<fqdn>. The pod name forms the leading DNS label(s), which
// RFC 1035 caps at 63 characters each. When a label would exceed that limit the
// SANs are omitted entirely (skipped=true) rather than truncated: truncation
// would give two pods whose names share their first 63 characters identical
// pod/svc SANs, letting one impersonate the other. The pod stays identifiable by
// its common name (see defaultCommonName) or an explicit san annotation; callers
// surface skipped so the operator can act.
func defaultPodDNSNames(podName, namespace, clusterFQDN string) (names []string, skipped bool) {
	for _, label := range strings.Split(podName, ".") {
		if len(label) > dnsLabelMaxLen {
			return nil, true
		}
	}
	return []string{
		fmt.Sprintf("%s.%s.pod.%s", podName, namespace, clusterFQDN),
		fmt.Sprintf("%s.%s.svc.%s", podName, namespace, clusterFQDN),
	}, false
}

// verifiedIdentities returns the set of identity strings (common names, DNS
// names and URIs) that a request's values are compared with, derived from its
// apiserver-verified fields, the cluster FQDN and the trust domain. The DNS
// names use clusterFQDN. The two SPIFFE IDs use trustDomain and come from
// spiffeIDCandidates (ADR-0009). docs/configuration.md
// "Identity constraints" states the comparison, including the default common
// name exception.
//
// With namespaced set (Options.RequireNamespacedIdentities), the set holds only
// the DNS names under the cluster FQDN and the SPIFFE IDs. Each of them holds
// the requester's namespace in a fixed position (ADR-0008). Without it, the set
// also holds the short forms, which the signer issues to pods in many
// namespaces. The set says what the signer issues, not who owns a name.
func verifiedIdentities(pcr *certificatesv1.PodCertificateRequest, clusterFQDN, trustDomain string, namespaced bool) map[string]struct{} {
	ns := pcr.Namespace
	pod := pcr.Spec.PodName
	sa := pcr.Spec.ServiceAccountName

	allowed := make(map[string]struct{})
	add := func(values ...string) {
		for _, v := range values {
			if v != "" {
				allowed[v] = struct{}{}
			}
		}
	}

	// The pod's own canonical Kubernetes DNS forms under the cluster FQDN:
	// exactly what the signer emits by default.
	if pod != "" {
		add(
			pod+"."+ns+".pod."+clusterFQDN,
			pod+"."+ns+".svc."+clusterFQDN,
		)
	}
	// The SPIFFE IDs of the pod and of its service account. The pod runs as
	// that service account, so it may identify by it.
	for _, id := range spiffeIDCandidates(pcr, trustDomain) {
		add(id.String())
	}
	if namespaced {
		return allowed
	}

	// The short forms: search-path spellings of the pod DNS names, the bare pod
	// name (the default common name) and the service-account short DNS form.
	//
	// ADR-0008: the bare pod name, <pod>.<ns> and <sa>.<ns> are claimable only
	// when the name has no dot. Pod and service-account names are DNS
	// subdomains, so they can contain dots, and a dotted name in these forms
	// can spell a DNS name of another namespace, such as
	// <svc>.<other-ns>.svc.<fqdn> or kubernetes.default.svc.
	if pod != "" {
		if hasNoDot(pod) {
			add(pod, pod+"."+ns)
		}
		add(pod+"."+ns+".pod", pod+"."+ns+".svc")
	}
	// Deliberately excluded:
	//   - node.name (belongs to the kubelet, not the workload) and pod.uid (an
	//     opaque, non-identifying token). Both remain available for ${...}
	//     interpolation, and no derivation of the set uses them.
	//   - the service-account Service/pod DNS forms <sa>.<ns>.svc[.<fqdn>] and
	//     <sa>.<ns>.pod[.<fqdn>]. <name>.<ns>.svc.<fqdn> is the Kubernetes
	//     *Service* record shape, and ServiceAccount and Service names are
	//     independent within a namespace - granting the form would let a pod
	//     running as ServiceAccount "kubernetes" in "default" present a valid
	//     certificate for kubernetes.default.svc. The names also resolve to
	//     nothing in Kubernetes DNS. See
	//     docs/adr/0001-verified-identity-allowlist-boundary.md.
	if sa != "" && hasNoDot(sa) {
		add(sa + "." + ns)
	}

	return allowed
}

// shortIdentities returns the short spellings of the request's identities:
// the bare pod name, <pod>.<ns>, <pod>.<ns>.pod, <pod>.<ns>.svc and <sa>.<ns>.
// It holds them whether or not the default set holds them (a dotted name is
// not in the default set), so that RequireNamespacedIdentities gives each of
// them the same denial reason, and so that the deprecation notice also sees an
// explicit cn equal to a dotted default common name.
func shortIdentities(pcr *certificatesv1.PodCertificateRequest, clusterFQDN, trustDomain string) map[string]struct{} {
	ns := pcr.Namespace
	pod := pcr.Spec.PodName
	sa := pcr.Spec.ServiceAccountName

	short := make(map[string]struct{})
	if pod != "" {
		for _, v := range []string{pod, pod + "." + ns, pod + "." + ns + ".pod", pod + "." + ns + ".svc"} {
			short[v] = struct{}{}
		}
	}
	if sa != "" {
		short[sa+"."+ns] = struct{}{}
	}
	for v := range verifiedIdentities(pcr, clusterFQDN, trustDomain, true) {
		delete(short, v)
	}
	return short
}

// hasNoDot reports whether name contains no dot. It is only a dot test: it
// does not check the 63-character label limit, which validateDNSNames applies
// to every DNS SAN.
func hasNoDot(name string) bool {
	return !strings.Contains(name, ".")
}

// validateVerifiedIdentities reports an error when any of values is not in the
// allowed set. A nil set means the identity constraint is off (see
// Options.AllowUnverifiedIdentities), and every value passes.
func validateVerifiedIdentities(kind string, values []string, allowed map[string]struct{}) error {
	if allowed == nil {
		return nil
	}
	for _, value := range values {
		if _, ok := allowed[value]; !ok {
			return fmt.Errorf("%s is not derived from a verified pod identity: %s; build it from ${...} interpolation of verified fields, or start the controller with --allow-unverified-identities", kind, outcome.QuoteValue(value))
		}
	}
	return nil
}

// validateDNSNames verifies that every resolved certificate DNS SAN is a valid
// DNS-1123 subdomain. This syntax check is independent of identity ownership:
// AllowUnverifiedIdentities may relax who owns a name, but it never permits a
// malformed name. Wildcards are deliberately unsupported because the signer
// authorizes identities by exact match.
func validateDNSNames(names []string) error {
	for _, name := range names {
		if problems := validation.IsDNS1123Subdomain(name); len(problems) > 0 {
			return fmt.Errorf("invalid DNS name (%s): %s", strings.Join(problems, "; "), outcome.QuoteValue(name))
		}
		for _, label := range strings.Split(name, ".") {
			if problems := validation.IsDNS1123Label(label); len(problems) > 0 {
				return fmt.Errorf("invalid DNS name (label %s: %s): %s", outcome.QuoteValue(label), strings.Join(problems, "; "), outcome.QuoteValue(name))
			}
		}
	}
	return nil
}

// Validate checks the options once, at startup: the cluster FQDN is the DNS
// suffix of every generated and interpolated identity, so it must be a valid
// DNS name. NewConfig relies on options that have passed it.
//
// A set TrustDomain must follow the SPIFFE trust domain grammar, and it
// cannot be combined with AllowUnverifiedIdentities (ADR-0009).
//
// X509SVIDProfile cannot be combined with AllowUnverifiedIdentities (ADR-0010).
//
// With RequireNamespacedIdentities, Validate also refuses AllowUnverifiedIdentities,
// and a cluster FQDN that ends in a "pod" or "svc" label (see
// ClusterFQDNOverlapsShortForms).
func (o Options) Validate() error {
	if o.ClusterFQDN != "" { // empty: DefaultClusterFQDN applies
		if err := validateDNSNames([]string{o.ClusterFQDN}); err != nil {
			return fmt.Errorf("cluster FQDN %q: %w", o.ClusterFQDN, err)
		}
	}
	if o.TrustDomain != "" { // empty: the trust domain is the cluster FQDN
		if err := validateTrustDomain(o.TrustDomain); err != nil {
			return fmt.Errorf("trust domain %q: %w", o.TrustDomain, err)
		}
		if o.AllowUnverifiedIdentities {
			return errors.New("--trust-domain and --allow-unverified-identities cannot both be set: " +
				"--allow-unverified-identities turns off the verified identity set whose SPIFFE IDs --trust-domain sets")
		}
	}
	if o.X509SVIDProfile && o.AllowUnverifiedIdentities {
		return errors.New("--x509-svid-profile and --allow-unverified-identities cannot both be on: " +
			"--allow-unverified-identities turns off the verified identity set that limits the SPIFFE ID of the profile")
	}
	if o.RequireNamespacedIdentities && o.AllowUnverifiedIdentities {
		return errors.New("--require-namespaced-identities and --allow-unverified-identities cannot both be on: " +
			"--allow-unverified-identities turns off the verified identity set that --require-namespaced-identities limits")
	}
	if o.RequireNamespacedIdentities && o.ClusterFQDNOverlapsShortForms() {
		fqdn := o.ClusterFQDN
		if fqdn == "" {
			fqdn = DefaultClusterFQDN
		}
		return fmt.Errorf("cluster FQDN %q ends in a %q label: with --require-namespaced-identities the cluster FQDN must not end in \"pod\" or \"svc\"",
			fqdn, lastLabel(fqdn))
	}
	return nil
}

// ClusterFQDNOverlapsShortForms reports whether the last label of the cluster
// FQDN is "pod" or "svc". Then the short form <pod>.<ns>.svc or <pod>.<ns>.pod
// that the signer issues to a pod with a dotted name can be the same string as
// the DNS name under the cluster FQDN that it issues to a pod in another
// namespace. The short forms are in the verified identity
// set only without RequireNamespacedIdentities, so the controller logs a
// warning in that mode and refuses to start in the other (ADR-0008).
func (o Options) ClusterFQDNOverlapsShortForms() bool {
	fqdn := o.ClusterFQDN
	if fqdn == "" {
		fqdn = DefaultClusterFQDN
	}
	last := lastLabel(fqdn)
	return last == "pod" || last == "svc"
}

func lastLabel(name string) string {
	return name[strings.LastIndex(name, ".")+1:]
}

// EffectiveTrustDomain returns the authority of the SPIFFE IDs: TrustDomain
// when it is set, else the effective cluster FQDN, so an install without
// --trust-domain keeps the IDs of earlier releases (ADR-0009).
func (o Options) EffectiveTrustDomain() string {
	if o.TrustDomain != "" {
		return o.TrustDomain
	}
	if o.ClusterFQDN != "" {
		return o.ClusterFQDN
	}
	return DefaultClusterFQDN
}
