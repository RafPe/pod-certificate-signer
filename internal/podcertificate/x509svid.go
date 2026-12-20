package podcertificate

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
)

// spiffeIDMaxLen is the SPIFFE limit for a SPIFFE ID, in bytes (SPIFFE-ID
// §2.3).
const spiffeIDMaxLen = 2048

// spiffePathSegmentPattern is the SPIFFE path segment grammar (SPIFFE-ID
// §2.2): ASCII letters, digits, dot, hyphen and underscore. It excludes
// percent encoding.
var spiffePathSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// x509SVIDExtKeyUsage returns the extended key usages of an X.509-SVID leaf
// (X509-SVID §4.4): client and server authentication.
func x509SVIDExtKeyUsage() []x509.ExtKeyUsage {
	return []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
}

// errX509SVIDExtKeyUsage is the denial of an eku value that is not both
// client and server under the profile.
var errX509SVIDExtKeyUsage = errors.New("--x509-svid-profile requires the extended key usages client and server; " +
	`set the value to "client,server" or remove the annotation`)

// isX509SVIDExtKeyUsage reports whether usages holds client and server
// authentication and no other usage.
func isX509SVIDExtKeyUsage(usages []x509.ExtKeyUsage) bool {
	var client, server bool
	for _, u := range usages {
		switch u {
		case x509.ExtKeyUsageClientAuth:
			client = true
		case x509.ExtKeyUsageServerAuth:
			server = true
		default:
			return false
		}
	}
	return client && server
}

// validateSPIFFEIDWithPath checks that u is a SPIFFE ID with a non-root path
// (SPIFFE-ID §2, X509-SVID §3.1): the spiffe scheme, a trust domain, and one
// or more path segments of the SPIFFE alphabet, with no user information, port,
// query, fragment, percent encoding, empty segment or dot segment.
func validateSPIFFEIDWithPath(u *url.URL) error {
	switch {
	case u.Scheme != "spiffe":
		return errors.New("the scheme is not spiffe")
	case u.Opaque != "":
		return errors.New("it has no trust domain")
	case u.User != nil:
		return errors.New("it has user information")
	case u.RawQuery != "" || u.ForceQuery:
		return errors.New("it has a query")
	case u.Fragment != "":
		return errors.New("it has a fragment")
	case len(u.String()) > spiffeIDMaxLen:
		return fmt.Errorf("it is longer than %d bytes", spiffeIDMaxLen)
	}
	if err := validateTrustDomain(u.Host); err != nil {
		return fmt.Errorf("the trust domain %w: %s", err, outcome.QuoteValue(u.Host))
	}
	path := u.EscapedPath()
	if path == "" || path == "/" {
		return errors.New("it has no path")
	}
	for _, segment := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." || !spiffePathSegmentPattern.MatchString(segment) {
			return fmt.Errorf("a path segment is empty, a dot segment, or holds a character other than letters, digits, '.', '-' and '_': %s",
				outcome.QuoteValue(segment))
		}
	}
	return nil
}

// x509SVIDURIRule is the rule that a profile denial of a URI value names
// before its cause and the quoted URI.
const x509SVIDURIRule = "--x509-svid-profile allows only a SPIFFE ID with a path (spiffe://<trust domain>/<path>) in the URI SAN"

// checkX509SVIDURITokens checks the requested URI tokens before the parse.
// url.Parse drops an empty fragment ("#" at the end), so the profile looks for
// the delimiter in each expanded, trimmed token.
func checkX509SVIDURITokens(tokens []string) error {
	for _, token := range tokens {
		if strings.Contains(token, "#") {
			return fmt.Errorf("%s, and the value holds a URI that is not one (it has a fragment): %s", x509SVIDURIRule, outcome.QuoteValue(token))
		}
	}
	return nil
}

// checkX509SVIDURIs checks that uris holds exactly one URI and that it is a
// SPIFFE ID with a path. subject names what holds the URIs in the error: the
// requested value or the certificate.
func checkX509SVIDURIs(subject string, uris []*url.URL) error {
	if len(uris) != 1 {
		seen := make(map[string]struct{}, len(uris))
		for _, u := range uris {
			s := u.String()
			if _, dup := seen[s]; dup {
				return fmt.Errorf("--x509-svid-profile allows exactly one URI SAN, and %s repeats a URI: %s", subject, outcome.QuoteValue(s))
			}
			seen[s] = struct{}{}
		}
		return fmt.Errorf("--x509-svid-profile allows exactly one URI SAN, and %s has %d", subject, len(uris))
	}
	if err := validateSPIFFEIDWithPath(uris[0]); err != nil {
		return fmt.Errorf("%s, and %s holds a URI that is not one (%w): %s", x509SVIDURIRule, subject, err, outcome.QuoteValue(uris[0].String()))
	}
	return nil
}

// checkX509SVIDLeaf holds the final certificate configuration to the
// X.509-SVID leaf profile: exactly one URI SAN that is a SPIFFE ID with a
// path, and the client and server extended key usages. NewConfig runs it on
// the resolved configuration, whatever source set each field.
func checkX509SVIDLeaf(c *Config) error {
	if err := checkX509SVIDURIs("the certificate", c.URIs); err != nil {
		return err
	}
	if !isX509SVIDExtKeyUsage(c.ExtKeyUsage) {
		return fmt.Errorf("--x509-svid-profile requires the extended key usages client and server only, and the certificate has %v", c.ExtKeyUsage)
	}
	return nil
}

// x509SVIDDefaultURI returns the URI SAN that the profile adds when the uris
// annotation is absent: the service-account SPIFFE ID of the request, from
// ServiceAccountSPIFFEID. Without a service account name there is no such ID,
// and the request is denied. The profile does not fall back to the pod ID.
func (r *annotationResolver) x509SVIDDefaultURI() ([]*url.URL, error) {
	id, ok := ServiceAccountSPIFFEID(r.pcr, r.opts)
	if !ok {
		advice := "the request names no pod either, so it has no SPIFFE ID"
		for _, c := range spiffeIDCandidates(r.pcr, r.opts.EffectiveTrustDomain()) {
			if c.Kind == spiffeKindPod {
				advice = "request the SPIFFE ID of the pod, " + c.String() + ", in the uris annotation"
			}
		}
		return nil, errors.New("--x509-svid-profile adds the service-account SPIFFE ID when the uris annotation is absent, " +
			"and the request has no service account name; " + advice)
	}
	u, err := url.Parse(id)
	if err != nil {
		return nil, fmt.Errorf("service-account SPIFFE ID %q: %w", id, err)
	}
	return []*url.URL{u}, nil
}
