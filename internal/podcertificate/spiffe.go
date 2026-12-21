package podcertificate

import (
	"errors"
	"fmt"
	"regexp"

	certificatesv1 "k8s.io/api/certificates/v1"
)

// trustDomainMaxLen is the SPIFFE limit for a trust domain name, in bytes
// (SPIFFE-ID §2.3).
const trustDomainMaxLen = 255

// trustDomainPattern is the SPIFFE trust domain alphabet (SPIFFE-ID §2.1):
// lowercase ASCII letters, digits, dot, hyphen and underscore. It excludes a
// scheme, a port, a path, user information, percent encoding and whitespace.
// The signer also requires dot-separated labels that are not empty: no
// leading or trailing dot and no two dots in a row. SPIFFE allows these
// forms, but Go's x509 parser refuses a URI SAN host with an empty label, so
// the signer could not issue such an ID (ADR-0009).
var trustDomainPattern = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*$`)

// validateTrustDomain checks a trust domain against the SPIFFE grammar and the
// 255-byte limit.
func validateTrustDomain(td string) error {
	if td == "" {
		return errors.New("must not be empty")
	}
	if len(td) > trustDomainMaxLen {
		return fmt.Errorf("must be at most %d bytes, got %d", trustDomainMaxLen, len(td))
	}
	if !trustDomainPattern.MatchString(td) {
		return errors.New("must be labels of lowercase ASCII letters, digits, '-' and '_', separated by single dots, " +
			"with no leading or trailing dot (no scheme, port, path or whitespace)")
	}
	return nil
}

// spiffeIDKind is the fixed path segment that names what a SPIFFE ID
// identifies.
type spiffeIDKind string

const (
	spiffeKindServiceAccount spiffeIDKind = "sa"
	spiffeKindPod            spiffeIDKind = "pod"
)

// spiffeID is one SPIFFE ID candidate of a request:
// spiffe://<TrustDomain>/ns/<Namespace>/<Kind>/<Name>. Each field fills one
// whole part of the ID, so a dotted name such as "api.v2" stays one path
// segment.
type spiffeID struct {
	Kind        spiffeIDKind
	TrustDomain string
	Namespace   string
	Name        string
}

// String returns the ID as the signer compares and issues it.
func (id spiffeID) String() string {
	return "spiffe://" + id.TrustDomain + "/ns/" + id.Namespace + "/" + string(id.Kind) + "/" + id.Name
}

// placeholder returns the ID as a ${...} interpolation template for a denial
// hint. authority is the text for the trust domain: "${cluster.fqdn}" when the
// trust domain is inherited from the cluster FQDN, else the literal trust
// domain, because no placeholder expands to a separate trust domain.
func (id spiffeID) placeholder(authority string) string {
	p := id
	p.TrustDomain = authority
	p.Namespace = "${pod.namespace}"
	p.Name = "${pod.name}"
	if id.Kind == spiffeKindServiceAccount {
		p.Name = "${pod.serviceAccountName}"
	}
	return p.String()
}

// spiffeIDCandidates returns the SPIFFE IDs that the verified identity set
// holds for a request: the service-account ID first, then the pod ID. A kind
// whose name is empty has no candidate. This is the one place that builds the
// SPIFFE IDs. The verified set, the denial hints and ServiceAccountSPIFFEID use
// it. The DNS names use the cluster FQDN and are built elsewhere (ADR-0009).
func spiffeIDCandidates(pcr *certificatesv1.PodCertificateRequest, trustDomain string) []spiffeID {
	var out []spiffeID
	if sa := pcr.Spec.ServiceAccountName; sa != "" {
		out = append(out, spiffeID{Kind: spiffeKindServiceAccount, TrustDomain: trustDomain, Namespace: pcr.Namespace, Name: sa})
	}
	if pod := pcr.Spec.PodName; pod != "" {
		out = append(out, spiffeID{Kind: spiffeKindPod, TrustDomain: trustDomain, Namespace: pcr.Namespace, Name: pod})
	}
	return out
}

// ServiceAccountSPIFFEID returns the SPIFFE ID of the service account of a
// request, spiffe://<trust domain>/ns/<namespace>/sa/<service account>, under
// the effective trust domain of opts. It is the same string that the verified
// identity set holds. ok is false when the request names no service account.
func ServiceAccountSPIFFEID(pcr *certificatesv1.PodCertificateRequest, opts Options) (id string, ok bool) {
	for _, c := range spiffeIDCandidates(pcr, opts.EffectiveTrustDomain()) {
		if c.Kind == spiffeKindServiceAccount {
			return c.String(), true
		}
	}
	return "", false
}
