package podcertificate

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/go-logr/logr"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
)

// AnnotationSuffix names one configuration item the signer understands. Keys
// are formed as <signer-name>-<suffix>, e.g. coolcert.example.com/mysigner-cn,
// and are read from the PodCertificateRequest spec.unverifiedUserAnnotations.
// The resolver takes the type rather than a string so only a declared item can
// be looked up.
type AnnotationSuffix string

// Well-known configuration annotation suffixes understood by the signer.
const (
	// AnnotationSuffixCN configures the certificate common name.
	AnnotationSuffixCN AnnotationSuffix = "cn"
	// AnnotationSuffixSAN configures the certificate DNS names (comma-separated).
	AnnotationSuffixSAN AnnotationSuffix = "san"
	// AnnotationSuffixIPSAN configures the certificate IP SANs (comma-separated).
	AnnotationSuffixIPSAN AnnotationSuffix = "ip-san"
	// AnnotationSuffixEKU configures the certificate extended key usage
	// (comma-separated tokens: "client", "server").
	AnnotationSuffixEKU AnnotationSuffix = "eku"
	// AnnotationSuffixDuration configures the certificate duration.
	AnnotationSuffixDuration AnnotationSuffix = "duration"
	// AnnotationSuffixRefreshBefore configures how long before expiry the
	// certificate should be refreshed.
	AnnotationSuffixRefreshBefore AnnotationSuffix = "refresh"
	// AnnotationSuffixURIs configures the certificate URI SANs (comma-separated).
	AnnotationSuffixURIs AnnotationSuffix = "uris"
)

// annotationSuffixes is every suffix the signer understands, and so the
// closed set of keys it accepts under its own prefix.
var annotationSuffixes = []AnnotationSuffix{
	AnnotationSuffixCN,
	AnnotationSuffixSAN,
	AnnotationSuffixIPSAN,
	AnnotationSuffixEKU,
	AnnotationSuffixDuration,
	AnnotationSuffixRefreshBefore,
	AnnotationSuffixURIs,
}

// annotationKey builds the full annotation key for a configuration suffix,
// e.g. coolcert.example.com/mysigner-cn.
func annotationKey(signerName string, suffix AnnotationSuffix) string {
	return signerName + "-" + string(suffix)
}

// podAnnotation returns the value of the given pod annotation and whether the
// key is present. An empty value is reported as present, so rawValue can deny
// it exactly as it denies an empty request annotation.
//
// Deprecated: pod-annotation configuration is removed in 4.0.0; configure the
// signer through spec.unverifiedUserAnnotations. The legacy path has three
// touchpoints, all gated by AllowPodAnnotations (the option, or the parameter
// of SuppliedAnnotations), and all go together: this read, the fallback branch
// in annotationResolver.rawValue and the pod branch in SuppliedAnnotations.
func podAnnotation(pod *corev1.Pod, key string) (string, bool) {
	value, ok := pod.Annotations[key]
	return value, ok
}

// validateAnnotationKeys rejects unverifiedUserAnnotations keys the signer
// does not recognize. Signers should deny such requests, see
// https://pkg.go.dev/k8s.io/api/certificates/v1#PodCertificateRequestSpec
//
// Pod annotations are deliberately not checked: they are shared with every
// other consumer of the pod, and a signer-name prefix cannot tell a typo from
// a key belonging to another signer whose name extends this one (example.com/pod
// versus example.com/pod-client).
func validateAnnotationKeys(annotations map[string]string, signerName string) error {
	known := make(map[string]struct{}, len(annotationSuffixes))
	for _, suffix := range annotationSuffixes {
		known[annotationKey(signerName, suffix)] = struct{}{}
	}

	for key := range annotations {
		if _, ok := known[key]; !ok {
			return fmt.Errorf("unrecognized key %q in spec.unverifiedUserAnnotations", key)
		}
	}

	return nil
}

// splitAndTrim splits a comma-separated value, trims whitespace and drops
// empty entries.
func splitAndTrim(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}

	return result
}

// annotationResolver resolves one request's certificate configuration from
// its annotations. It is built once per request and carries everything the
// per-field resolvers share: where to read values from, how to expand ${...}
// placeholders, and which identities the request is allowed to claim.
type annotationResolver struct {
	logger     logr.Logger
	pcr        *certificatesv1.PodCertificateRequest
	pod        *corev1.Pod
	csr        *CSR
	signerName string
	vars       map[string]string
	opts       Options
	// verified is the identity allowlist, or nil when identity constraints
	// are off.
	verified map[string]struct{}
	// short holds the short forms (see shortIdentities). With
	// RequireNamespacedIdentities they name a specific denial reason, and
	// without it they mark a value for the deprecation notice.
	short map[string]struct{}
	// sources records where each resolved field took its value from.
	sources FieldSources
}

// rawValue resolves a configuration value before interpolation: the request
// spec.unverifiedUserAnnotations first, then - while Options.AllowPodAnnotations
// is set - the pod's own annotations. A key that is present with an empty value
// is an error rather than a fallback, from either source: an explicitly empty
// value is a misconfiguration, and treating it as absent would silently route
// it onto the deprecated pod path or the default. When ok is true, source is
// the origin the value was read from, SourcePCR or SourcePod.
//
// The pod-annotation fallback is deprecated and removed in 4.0.0. Every value
// still taken from it is logged so remaining users can be found before then.
func (r *annotationResolver) rawValue(suffix AnnotationSuffix) (value string, source Source, ok bool, err error) {
	key := annotationKey(r.signerName, suffix)
	value, ok = r.pcr.Spec.UnverifiedUserAnnotations[key]
	source = SourcePCR
	if !ok && r.opts.AllowPodAnnotations {
		if value, ok = podAnnotation(r.pod, key); ok {
			source = SourcePod
			r.logger.Info("certificate configuration read from a pod annotation, which is deprecated and will be removed in 4.0.0; "+
				"move it to spec.unverifiedUserAnnotations", "annotation", key)
		}
	}
	if !ok {
		return "", "", false, nil
	}
	if value == "" {
		return "", source, true, r.annotationError(suffix, errors.New("must not be empty"))
	}
	return value, source, true, nil
}

// value resolves a configuration value and expands ${...} placeholders in it
// from the apiserver-verified fields of the request. It reports the source as
// rawValue does.
func (r *annotationResolver) value(suffix AnnotationSuffix) (string, Source, bool, error) {
	raw, source, ok, err := r.rawValue(suffix)
	if err != nil || !ok {
		return "", source, ok, err
	}
	expanded, err := interpolate(raw, r.vars, r.opts.EnableInterpolation)
	if err != nil {
		return "", source, true, r.annotationError(suffix, err)
	}
	return expanded, source, true, nil
}

// annotationError names the annotation an error came from.
func (r *annotationResolver) annotationError(suffix AnnotationSuffix, err error) error {
	return fmt.Errorf("annotation %q: %w", annotationKey(r.signerName, suffix), err)
}

// commonName resolves the cn annotation, falling back to def, and checks it
// against the verified identities.
func (r *annotationResolver) commonName(def string) (string, error) {
	cn, source, ok, err := r.value(AnnotationSuffixCN)
	if err != nil {
		return def, err
	}
	if !ok {
		r.sources.CommonName = SourceDefault
		return def, nil
	}
	r.sources.CommonName = source
	// Without RequireNamespacedIdentities, the default common name is the bare
	// pod name, which the signer emits on its own even when the name has a dot.
	// A cn equal to it changes nothing in the certificate, so it is accepted
	// although verifiedIdentities omits a dotted bare name (ADR-0008). With the
	// flag, def is empty and this exception does not apply. The exception does
	// not make the common name safe for a host name check: a certificate can
	// lack DNS SANs, and some clients check the common name.
	if def != "" && cn == def {
		return cn, nil
	}
	if err := r.checkIdentities("common name", fieldCN, []string{cn}); err != nil {
		return "", r.annotationError(AnnotationSuffixCN, err)
	}
	return cn, nil
}

// dnsNames applies the san-annotation > CSR-requested > default precedence for
// DNS SANs, validates the selected names, and, when identity constraints are
// enforced, verifies each name against the pod's identity.
func (r *annotationResolver) dnsNames(defaults []string) ([]string, error) {
	san, source, fromAnnotation, err := r.value(AnnotationSuffixSAN)
	if err != nil {
		return nil, err
	}

	// Select the source, then hold every source to the same two checks. Each
	// source labels its errors so a denial names what the requester must fix.
	var names []string
	var attribute func(error) error
	switch {
	case fromAnnotation:
		r.sources.DNSNames = source
		names = splitAndTrim(san)
		attribute = func(err error) error { return r.annotationError(AnnotationSuffixSAN, err) }
		if len(names) == 0 {
			return nil, attribute(errors.New("contains no DNS names"))
		}
	case r.opts.HonorCSRSANs && len(r.csr.DNSNames) > 0:
		// CSR-requested SANs are attacker-influenced just like annotation
		// values, so they clear the same verified-identity allowlist.
		r.sources.DNSNames = SourceCSR
		names = r.csr.DNSNames
		attribute = func(err error) error { return fmt.Errorf("CSR DNS names: %w", err) }
	default:
		// The defaults are the signer's own verified forms, so they always
		// clear the allowlist; the syntax check still applies.
		r.sources.DNSNames = SourceDefault
		names = defaults
		attribute = func(err error) error { return err }
	}

	if err := validateDNSNames(names); err != nil {
		return nil, attribute(err)
	}
	if err := r.checkIdentities("DNS name", dnsField(r.sources.DNSNames), names); err != nil {
		return nil, attribute(err)
	}
	return names, nil
}

// The input fields that a denial hint or a notice names.
const (
	fieldCN      = "the cn annotation"
	fieldSAN     = "the san annotation"
	fieldCSRDNS  = "the CSR DNS names"
	fieldURIs    = "the uris annotation"
	fieldDefault = "the default DNS SANs"
)

// dnsField names the input field that the DNS names came from.
func dnsField(source Source) string {
	switch source {
	case SourceCSR:
		return fieldCSRDNS
	case SourceDefault:
		return fieldDefault
	default:
		return fieldSAN
	}
}

// checkIdentities checks values against the verified identity set. With
// RequireNamespacedIdentities, the denial names the field to change and the
// values that the flag accepts in it, and does not point at
// --allow-unverified-identities, which cannot be combined with that flag.
func (r *annotationResolver) checkIdentities(kind, field string, values []string) error {
	if r.verified == nil {
		return nil
	}
	if !r.opts.RequireNamespacedIdentities {
		if r.opts.TrustDomain == "" && !r.opts.X509SVIDProfile {
			return validateVerifiedIdentities(kind, values, r.verified)
		}
		// --trust-domain and --x509-svid-profile cannot be combined with
		// --allow-unverified-identities, so the denial does not advise that
		// flag (ADR-0009, ADR-0010).
		for _, value := range values {
			if _, ok := r.verified[value]; !ok {
				return fmt.Errorf("%s is not derived from a verified pod identity: %s; %s", kind, outcome.QuoteValue(value), r.trustDomainAdvice(field))
			}
		}
		return nil
	}
	for _, value := range values {
		if _, ok := r.verified[value]; ok {
			continue
		}
		if _, ok := r.short[value]; ok {
			return fmt.Errorf("%s is a short name, and --require-namespaced-identities denies it: %s; %s", kind, outcome.QuoteValue(value), r.namespacedHint(field))
		}
		return fmt.Errorf("%s is not derived from a verified pod identity: %s; %s", kind, outcome.QuoteValue(value), r.namespacedHint(field))
	}
	return nil
}

// suggestion is one value that a hint proposes: shown is the text in the hint
// (the ${...} form when interpolation is on, the resolved value otherwise),
// and resolved is the value the signer would compare.
type suggestion struct{ shown, resolved string }

// suggest resolves placeholder for this request.
func (r *annotationResolver) suggest(placeholder string) suggestion {
	resolved, err := interpolate(placeholder, r.vars, true)
	if err != nil {
		resolved = placeholder
	}
	if r.opts.EnableInterpolation {
		return suggestion{shown: placeholder, resolved: resolved}
	}
	return suggestion{shown: resolved, resolved: resolved}
}

// namespacedSuggestions returns the values that a hint for field proposes,
// each of which passes the checks of the field that receives it: the DNS
// syntax check for a DNS name, the 64-character limit for a common name. A
// pod name with a label over 63 characters gives no valid DNS name, and a long
// pod or namespace name can give no common name within 64 characters; then the
// list for that field is empty.
func (r *annotationResolver) namespacedSuggestions(field string) []suggestion {
	var out []suggestion
	switch field {
	case fieldURIs:
		// The SPIFFE IDs come from the same candidates as the verified set,
		// so a hint proposes exactly the IDs that the set holds (ADR-0009).
		// No placeholder expands to a trust domain that is set apart from
		// the cluster FQDN, so then the hint holds the trust domain itself.
		authority := "${cluster.fqdn}"
		if r.opts.TrustDomain != "" {
			authority = r.opts.TrustDomain
		}
		for _, id := range spiffeIDCandidates(r.pcr, r.opts.EffectiveTrustDomain()) {
			if r.opts.EnableInterpolation {
				out = append(out, suggestion{shown: id.placeholder(authority), resolved: id.String()})
			} else {
				out = append(out, suggestion{shown: id.String(), resolved: id.String()})
			}
		}
	case fieldCN:
		s := r.suggest("${pod.name}.${pod.namespace}.svc.${cluster.fqdn}")
		if len(s.resolved) <= commonNameMaxLen {
			out = append(out, s)
		}
	default:
		for _, p := range []string{
			"${pod.name}.${pod.namespace}.svc.${cluster.fqdn}",
			"${pod.name}.${pod.namespace}.pod.${cluster.fqdn}",
		} {
			if s := r.suggest(p); validateDNSNames([]string{s.resolved}) == nil {
				out = append(out, s)
			}
		}
	}
	return out
}

func joinShown(list []suggestion) string {
	shown := make([]string, 0, len(list))
	for _, s := range list {
		shown = append(shown, s.shown)
	}
	return strings.Join(shown, " or ")
}

// namespacedHint tells the requester which field to replace or remove, and the
// values that RequireNamespacedIdentities accepts in it. It proposes only values
// that pass the checks of that field.
func (r *annotationResolver) namespacedHint(field string) string {
	uris := joinShown(r.namespacedSuggestions(fieldURIs))
	list := r.namespacedSuggestions(field)
	switch field {
	case fieldCN:
		if len(list) == 0 {
			return fmt.Sprintf("remove %s; no namespace-bound name of this pod fits the 64-character common name limit", field)
		}
		return fmt.Sprintf("replace the value of %s with %s, or remove %s", field, joinShown(list), field)
	case fieldURIs:
		if len(list) == 0 {
			return fmt.Sprintf("remove %s; the request names no pod and no service account, so it has no SPIFFE ID", field)
		}
		return fmt.Sprintf("replace the value of %s with %s", field, joinShown(list))
	case fieldCSRDNS:
		if len(list) == 0 {
			return r.noValidDNSHint(field, uris)
		}
		return fmt.Sprintf("set the san annotation to %s; it takes precedence over %s", joinShown(list), field)
	default:
		if len(list) == 0 {
			return r.noValidDNSHint(field, uris)
		}
		return fmt.Sprintf("replace the value of %s with %s", field, joinShown(list))
	}
}

// trustDomainAdvice is the advice of an ordinary-mode denial when
// --trust-domain or --x509-svid-profile is set. For the uris field it proposes the SPIFFE IDs of the
// request. It proposes ${...} placeholders only while interpolation is on.
func (r *annotationResolver) trustDomainAdvice(field string) string {
	if field == fieldURIs {
		ids := r.namespacedSuggestions(fieldURIs)
		if len(ids) == 0 {
			return "the request names no pod and no service account, so it has no SPIFFE ID"
		}
		return "the SPIFFE IDs of this pod are " + joinShown(ids)
	}
	if r.opts.EnableInterpolation {
		return "build it from ${...} interpolation of verified fields"
	}
	return "use a value derived from the pod name, the namespace or the service account"
}

// noValidDNSHint is the hint when no DNS name of the pod passes the DNS syntax
// check. With a pod-name label over 63 characters, the signer omits the
// default DNS SANs, so removing the field and requesting a URI SAN works. When
// each label fits but a name is longer than 253 characters, the default DNS
// SANs are selected without the field and fail the same check, so only a
// shorter pod name works.
func (r *annotationResolver) noValidDNSHint(field, uris string) string {
	if _, skipped := defaultPodDNSNames(r.pcr.Spec.PodName, r.pcr.Namespace, r.opts.ClusterFQDN); skipped {
		return fmt.Sprintf("remove %s; no DNS name of this pod passes the DNS syntax check, so request %s in the uris annotation", field, uris)
	}
	return fmt.Sprintf("no DNS name of this pod passes the DNS syntax check, and without %s the default DNS SANs "+
		"(longer than 253 characters) fail it too; use a pod name whose DNS names fit 253 characters", field)
}

// noSANHint is the hint for a request without a DNS or URI SAN under
// RequireNamespacedIdentities. No DNS SAN is selected only when the default
// DNS SANs were omitted for a pod-name label over 63 characters, so no DNS
// name of the pod is valid and only a URI SAN can help.
func (r *annotationResolver) noSANHint() string {
	uris := r.namespacedSuggestions(fieldURIs)
	if len(uris) == 0 {
		return "the pod name has a label over 63 characters, and the request has no SPIFFE ID to propose"
	}
	return "the pod name has a label over 63 characters, so set the uris annotation to " + joinShown(uris[:1])
}

// eventNoteMaxBytes is the Kubernetes limit for the note of an events.k8s.io/v1
// Event. A notice message becomes such a note.
const eventNoteMaxBytes = outcome.EventNoteMaxBytes

// shortNoticeMaxNames bounds how many names the deprecation notice lists.
const shortNoticeMaxNames = 5

// shortIdentityNotice returns a deprecation notice when the certificate holds a
// short name that RequireNamespacedIdentities denies: a DNS SAN, or a common
// name that the requester asked for. That includes an explicit cn equal to a
// dotted default common name. The default common name itself does not count,
// because every default certificate has it and the requester cannot act on a
// notice about it. With AllowUnverifiedIdentities there is no verified set and
// no notice; the controller logs a startup warning instead.
func (r *annotationResolver) shortIdentityNotice(config *Config) (Notice, bool) {
	if r.verified == nil || r.opts.RequireNamespacedIdentities {
		return Notice{}, false
	}
	var dnsFound []string
	seen := make(map[string]struct{})
	for _, name := range config.DNSNames {
		if _, ok := r.short[name]; !ok {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		dnsFound = append(dnsFound, name)
	}
	_, cnShort := r.short[config.CommonName]
	cnFound := r.sources.CommonName != SourceDefault && cnShort
	if len(dnsFound) == 0 && !cnFound {
		return Notice{}, false
	}
	var parts, hints []string
	if len(dnsFound) > 0 {
		field := dnsField(r.sources.DNSNames)
		listed, more := dnsFound, ""
		if len(listed) > shortNoticeMaxNames {
			more = fmt.Sprintf(" and %d more", len(listed)-shortNoticeMaxNames)
			listed = listed[:shortNoticeMaxNames]
		}
		parts = append(parts, fmt.Sprintf("DNS SANs %q%s from %s", listed, more, field))
		hints = append(hints, r.namespacedHint(field))
	}
	if cnFound {
		parts = append(parts, fmt.Sprintf("common name %q from %s", config.CommonName, fieldCN))
		hints = append(hints, r.namespacedHint(fieldCN))
	}
	message := fmt.Sprintf("the certificate holds short names (%s); "+
		"--require-namespaced-identities denies them, and 4.0.0 turns that flag on by default; %s",
		strings.Join(parts, "; "), strings.Join(hints, "; "))
	return Notice{Reason: outcome.ShortIdentityDeprecated, Message: truncateBytes(message, eventNoteMaxBytes)}, true
}

// truncateBytes cuts s to at most limit bytes, ending with "..." when it cuts.
func truncateBytes(s string, limit int) string {
	return outcome.TruncateMessage(s, limit)
}

// errUnverifiedIPSAN states the one IP SAN policy: an IP has no verified
// derivation from the request fields, so whichever source asks for one is
// denied unless unverified identities are allowed. errNamespacedIPSAN is the
// same denial with RequireNamespacedIdentities, which cannot be combined with
// AllowUnverifiedIdentities.
var (
	errUnverifiedIPSAN = errors.New("IP SANs are not derived from a verified pod identity and are denied; start the controller with --allow-unverified-identities to allow them")
	errNamespacedIPSAN = errors.New("IP SANs are not derived from a verified pod identity and are denied; --require-namespaced-identities allows no IP SAN")
	// errTrustDomainIPSAN does not advise --allow-unverified-identities,
	// which cannot be combined with --trust-domain (ADR-0009).
	errTrustDomainIPSAN = errors.New("IP SANs are not derived from a verified pod identity and are denied; a signer with --trust-domain set issues no IP SAN")
	// errX509SVIDIPSAN does not advise --allow-unverified-identities, which
	// cannot be combined with --x509-svid-profile (ADR-0010).
	errX509SVIDIPSAN = errors.New("IP SANs are not derived from a verified pod identity and are denied; a signer with --x509-svid-profile issues no IP SAN")
)

// ipSANDenial returns the IP SAN denial for the configured flags.
func (r *annotationResolver) ipSANDenial() error {
	switch {
	case r.opts.RequireNamespacedIdentities:
		return errNamespacedIPSAN
	case r.opts.TrustDomain != "":
		return errTrustDomainIPSAN
	case r.opts.X509SVIDProfile:
		return errX509SVIDIPSAN
	}
	return errUnverifiedIPSAN
}

// ipAddresses applies the ip-san-annotation > CSR-requested > none precedence
// for IP SANs, then the one IP SAN policy, errUnverifiedIPSAN.
func (r *annotationResolver) ipAddresses() ([]net.IP, error) {
	ipSAN, source, fromAnnotation, err := r.value(AnnotationSuffixIPSAN)
	if err != nil {
		return nil, err
	}

	// No IP address is a verified pod identity, so the policy is checked
	// before an annotation value is even parsed.
	switch {
	case fromAnnotation:
		r.sources.IPAddresses = source
		if !r.opts.AllowUnverifiedIdentities {
			return nil, r.annotationError(AnnotationSuffixIPSAN, r.ipSANDenial())
		}
		ips, err := parseIPs(ipSAN)
		if err != nil {
			return nil, r.annotationError(AnnotationSuffixIPSAN, err)
		}
		return ips, nil
	case r.opts.HonorCSRSANs && len(r.csr.IPAddresses) > 0:
		r.sources.IPAddresses = SourceCSR
		if !r.opts.AllowUnverifiedIdentities {
			return nil, fmt.Errorf("CSR IP addresses: %w", r.ipSANDenial())
		}
		return r.csr.IPAddresses, nil
	default:
		r.sources.IPAddresses = SourceDefault
		return nil, nil
	}
}

// extKeyUsage resolves the eku annotation, if present, into ExtKeyUsage
// values, falling back to current when the annotation is absent.
func (r *annotationResolver) extKeyUsage(current []x509.ExtKeyUsage) ([]x509.ExtKeyUsage, error) {
	eku, source, ok, err := r.value(AnnotationSuffixEKU)
	if err != nil {
		return current, err
	}
	if !ok {
		r.sources.ExtKeyUsage = SourceDefault
		return current, nil
	}
	r.sources.ExtKeyUsage = source
	usages, err := parseEKU(eku)
	if err != nil {
		return nil, r.annotationError(AnnotationSuffixEKU, err)
	}
	if r.opts.X509SVIDProfile && !isX509SVIDExtKeyUsage(usages) {
		return nil, r.annotationError(AnnotationSuffixEKU, errX509SVIDExtKeyUsage)
	}
	return usages, nil
}

// uris resolves the uris annotation, if present, and checks each URI against
// the verified identities. With the X.509-SVID profile, an absent annotation
// gives the service-account SPIFFE ID, and a present value must be exactly one
// SPIFFE ID with a path before it is compared with the verified identities.
func (r *annotationResolver) uris() ([]*url.URL, error) {
	value, source, ok, err := r.value(AnnotationSuffixURIs)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.sources.URIs = SourceDefault
		if r.opts.X509SVIDProfile {
			return r.x509SVIDDefaultURI()
		}
		return nil, nil
	}
	r.sources.URIs = source
	if r.opts.X509SVIDProfile {
		if err := checkX509SVIDURITokens(splitAndTrim(value)); err != nil {
			return nil, r.annotationError(AnnotationSuffixURIs, err)
		}
	}
	parsed, err := parseURIs(value)
	if err != nil {
		return nil, r.annotationError(AnnotationSuffixURIs, err)
	}
	if r.opts.X509SVIDProfile {
		if err := checkX509SVIDURIs("the value", parsed); err != nil {
			return nil, r.annotationError(AnnotationSuffixURIs, err)
		}
	}
	literals := make([]string, 0, len(parsed))
	for _, uri := range parsed {
		literals = append(literals, uri.String())
	}
	if err := r.checkIdentities("URI", fieldURIs, literals); err != nil {
		return nil, r.annotationError(AnnotationSuffixURIs, err)
	}
	return parsed, nil
}

// duration resolves a duration-valued annotation (duration, refresh), falling
// back to def when it is absent, and records the origin in *field.
func (r *annotationResolver) duration(suffix AnnotationSuffix, def time.Duration, field *Source) (time.Duration, error) {
	value, source, ok, err := r.value(suffix)
	if err != nil {
		return def, err
	}
	if !ok {
		*field = SourceDefault
		return def, nil
	}
	*field = source
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, r.annotationError(suffix, fmt.Errorf("invalid duration (%s; want a Go duration such as 24h or 90m): %s",
			durationParseCause(err), outcome.QuoteValue(value)))
	}
	return d, nil
}

// parseEKU parses a comma-separated list of extended key usage tokens.
// Recognized tokens: "client" (TLS client auth), "server" (TLS server auth).
// Duplicates collapse; order of first occurrence is preserved.
func parseEKU(value string) ([]x509.ExtKeyUsage, error) {
	tokens := splitAndTrim(value)
	if len(tokens) == 0 {
		return nil, errors.New("contains no extended key usage tokens")
	}

	seen := make(map[string]struct{}, len(tokens))
	usages := make([]x509.ExtKeyUsage, 0, len(tokens))
	for _, token := range tokens {
		if _, dup := seen[token]; dup {
			continue
		}
		seen[token] = struct{}{}
		switch token {
		case "client":
			usages = append(usages, x509.ExtKeyUsageClientAuth)
		case "server":
			usages = append(usages, x509.ExtKeyUsageServerAuth)
		default:
			return nil, fmt.Errorf("unknown extended key usage (valid: client, server): %s", outcome.QuoteValue(token))
		}
	}

	return usages, nil
}

// parseIPs parses a comma-separated list of IP addresses.
func parseIPs(value string) ([]net.IP, error) {
	ipStrings := splitAndTrim(value)
	if len(ipStrings) == 0 {
		return nil, errors.New("contains no IP addresses")
	}

	ips := make([]net.IP, 0, len(ipStrings))
	for _, ipStr := range ipStrings {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP address: %s", outcome.QuoteValue(ipStr))
		}
		ips = append(ips, ip)
	}

	return ips, nil
}

// parseURIs parses a comma-separated list of absolute URIs.
func parseURIs(value string) ([]*url.URL, error) {
	uriStrings := splitAndTrim(value)
	if len(uriStrings) == 0 {
		return nil, errors.New("contains no URIs")
	}

	uris := make([]*url.URL, 0, len(uriStrings))
	for _, uriStr := range uriStrings {
		uri, err := url.Parse(uriStr)
		if err != nil {
			return nil, fmt.Errorf("invalid URI (%s): %s", uriParseCause(err), outcome.QuoteValue(uriStr))
		}
		if uri.Scheme == "" {
			return nil, fmt.Errorf("invalid URI (missing scheme): %s", outcome.QuoteValue(uriStr))
		}
		uris = append(uris, uri)
	}

	return uris, nil
}

// uriParseCauseMaxBytes bounds the parser cause in a URI denial.
const uriParseCauseMaxBytes = 128

// uriParseCause returns the cause of a url.Parse error without the copy of
// the input that url.Error adds. The cause can still quote a part of the
// input, such as a port, so it is cut at uriParseCauseMaxBytes.
func uriParseCause(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return outcome.TruncateMessage(err.Error(), uriParseCauseMaxBytes)
}

// durationParseCauseMaxBytes bounds the parser cause in a duration denial.
const durationParseCauseMaxBytes = 64

// durationParseCause returns the cause category of a time.ParseDuration
// error, such as `unknown unit "q"` or "missing unit", without the copy of
// the whole value that the time package appends. The unit can be long, so the
// cause is cut at durationParseCauseMaxBytes.
func durationParseCause(err error) string {
	msg := strings.TrimPrefix(err.Error(), "time: ")
	// The time package quotes the value, so an unescaped ` in duration "`
	// only separates the cause from that copy.
	if cause, _, found := strings.Cut(msg, ` in duration "`); found {
		return outcome.TruncateMessage(cause, durationParseCauseMaxBytes)
	}
	return "invalid duration syntax"
}
