// Package podcertificate turns a PodCertificateRequest, its pod and the
// kubelet-generated CSR into the certificate configuration the authority
// signs: it parses the CSR, applies the annotation contract, enforces the
// identity constraints and validates the result against the apiserver's
// status contract.
package podcertificate

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
)

// Options is the process-wide policy the certificate configuration is built
// under. It is set once from the command line and is the same for every
// request; the per-request input is the PodCertificateRequest, its pod and
// its [CSR].
type Options struct {
	// ClusterFQDN is used in the default DNS names. Empty means
	// [DefaultClusterFQDN].
	ClusterFQDN string
	// TrustDomain is the authority of the two SPIFFE IDs in the verified
	// identity set. Empty means the effective ClusterFQDN (see
	// [Options.EffectiveTrustDomain]). It changes no DNS name and not the
	// ${cluster.fqdn} placeholder. It cannot be combined with
	// AllowUnverifiedIdentities. See ADR-0009.
	TrustDomain string
	// EnableInterpolation allows ${...} placeholders in every configuration
	// value, resolved from the apiserver-verified fields of the
	// PodCertificateRequest (see [interpolationVars]). When disabled, values
	// containing ${ are rejected rather than issued verbatim.
	EnableInterpolation bool
	// HonorCSRSANs uses the DNS and IP SANs embedded in the kubelet-generated
	// PKCS#10 CSR when no san/ip-san annotation overrides them. CSR SANs are
	// still subject to the identity constraints below: unless
	// AllowUnverifiedIdentities is set, CSR DNS SANs must clear the same
	// verified-identity allowlist as annotation values, and CSR IP SANs (which
	// have no verified derivation) are denied. Kubelet sends CSRs without SANs
	// today, so this is inert until Kubernetes starts embedding requested
	// SANs; when disabled, CSR SANs are ignored, which the API contract
	// explicitly allows for signers.
	HonorCSRSANs bool
	// AllowPodAnnotations keeps the deprecated fallback to the pod's own
	// annotations for configuration values the request does not carry. It is
	// on by default until the fallback is removed in 4.0.0, and is the switch
	// an operator who has migrated every workload to
	// spec.unverifiedUserAnnotations uses to close that second requester-
	// controlled input now.
	AllowPodAnnotations bool
	// AllowUnverifiedIdentities lifts the requirement that certificate identities
	// resolve to one derived from the apiserver-verified PodCertificateRequest
	// fields (pod name, namespace and serviceAccountName + cluster FQDN). It
	// governs both annotation-provided cn/san/ip-san/uris values and, when
	// HonorCSRSANs is set, the SANs requested via the CSR. It is off by default:
	// without it, values are compared with the verified identity set as
	// docs/configuration.md "Identity constraints" states. With it, there is no
	// such comparison and IP SANs are allowed; the other checks still apply. It
	// cannot be combined with RequireNamespacedIdentities (see Validate).
	AllowUnverifiedIdentities bool
	// RequireNamespacedIdentities limits the verified identity set to the
	// identities that hold the requester's namespace: the pod DNS names under
	// the cluster FQDN and the SPIFFE IDs of the pod and its service account.
	// It removes the short forms (the bare pod name, <pod>.<ns>, <sa>.<ns>,
	// <pod>.<ns>.pod and <pod>.<ns>.svc), makes the default common name empty,
	// and requires a DNS or URI SAN, so no certificate carries a name that the
	// set does not hold. It changes new issuance only. Off by default until
	// 4.0.0. See ADR-0008.
	RequireNamespacedIdentities bool
	// X509SVIDProfile makes every issued certificate an X.509-SVID leaf:
	// exactly one URI SAN, which is a SPIFFE ID with a path, and the client and
	// server extended key usages. Without a uris annotation the signer adds the
	// ID from [ServiceAccountSPIFFEID]. A requested URI must be one of the
	// SPIFFE IDs of the verified identity set, and an eku value must hold both
	// usages. It changes no DNS name, common name or key usage. It cannot be
	// combined with AllowUnverifiedIdentities. Off by default. See ADR-0010.
	X509SVIDProfile bool
}

// NewConfig builds the certificate configuration for the given
// PodCertificateRequest, its associated pod and the CSR kubelet generated for
// it. pcr, pod and csr are required: the pod's name and namespace form the
// default identities, and the CSR carries the subject public key. opts must
// have passed [Options.Validate]. A config returned without error has passed
// [Config.Validate], so it is one kube-apiserver will accept.
//
// Configuration values are read from the request spec.unverifiedUserAnnotations,
// falling back to the pod's annotations while opts.AllowPodAnnotations is set
// (deprecated, see podAnnotation). Keys follow the <signer-name>-<suffix>
// convention, e.g. coolcert.example.com/mysigner-cn.
//
// Malformed or empty values and any unverifiedUserAnnotations key the signer
// does not recognize result in an error, since signers should deny requests
// they do not fully understand rather than silently fall back to defaults.
func NewConfig(
	ctx context.Context,
	pcr *certificatesv1.PodCertificateRequest,
	pod *corev1.Pod,
	csr *CSR,
	opts Options,
) (*Config, error) {
	if pcr == nil {
		return nil, errors.New("pod certificate request is required")
	}
	if pod == nil {
		return nil, errors.New("pod is required")
	}
	if csr == nil {
		return nil, errors.New("certificate signing request is required")
	}
	if opts.ClusterFQDN == "" {
		opts.ClusterFQDN = DefaultClusterFQDN
	}
	signerName := pcr.Spec.SignerName

	if err := validateAnnotationKeys(pcr.Spec.UnverifiedUserAnnotations, signerName); err != nil {
		return nil, err
	}

	resolver := &annotationResolver{
		logger:     log.FromContext(ctx),
		pcr:        pcr,
		pod:        pod,
		csr:        csr,
		signerName: signerName,
		vars:       interpolationVars(pcr, opts.ClusterFQDN),
		opts:       opts,
	}
	// When identity constraints are enforced (the default), cn/san/uris values
	// and selected CSR DNS names are compared with the verified identity set.
	// A nil set means the constraint is off.
	if !opts.AllowUnverifiedIdentities {
		trustDomain := opts.EffectiveTrustDomain()
		resolver.verified = verifiedIdentities(pcr, opts.ClusterFQDN, trustDomain, opts.RequireNamespacedIdentities)
		resolver.short = shortIdentities(pcr, opts.ClusterFQDN, trustDomain)
	}

	// The pod author bounds the certificate lifetime via the projected
	// volume's maxExpirationSeconds, which kubelet copies onto the request.
	// kube-apiserver defaults it to 24h and rejects issued certificates
	// which outlive it, so the default duration is clamped to fit.
	maxExpiration := time.Duration(0)
	if pcr.Spec.MaxExpirationSeconds != nil {
		maxExpiration = time.Duration(*pcr.Spec.MaxExpirationSeconds) * time.Second
	}
	duration := DefaultDuration
	if maxExpiration > 0 && duration > maxExpiration {
		duration = maxExpiration
	}

	defaultDNSNames, dnsLabelTooLong := defaultPodDNSNames(pod.Name, pod.Namespace, opts.ClusterFQDN)

	// The default common name is the bare pod name, a short form. With
	// RequireNamespacedIdentities there is no default common name (ADR-0008).
	commonName := defaultCommonName(pod.Name)
	if opts.RequireNamespacedIdentities {
		commonName = ""
	}

	config := &Config{
		CommonName:         commonName,
		DNSNames:           defaultDNSNames,
		Duration:           duration,
		RefreshBefore:      DefaultRefreshBefore,
		MaxExpiration:      maxExpiration,
		KeyUsage:           keyUsageFor(csr.PublicKeyAlgorithm),
		ExtKeyUsage:        defaultExtKeyUsage(opts),
		PublicKey:          csr.PublicKey,
		PublicKeyAlgorithm: csr.PublicKeyAlgorithm,
	}

	var err error
	if config.CommonName, err = resolver.commonName(config.CommonName); err != nil {
		return nil, err
	}
	if config.DNSNames, err = resolver.dnsNames(config.DNSNames); err != nil {
		return nil, err
	}
	// If the default pod DNS SANs were dropped for an over-long label and no
	// annotation/CSR SAN took their place, the certificate loses its canonical
	// DNS identity. Surface it so the operator can add an explicit SAN.
	if dnsLabelTooLong && len(config.DNSNames) == 0 {
		config.Notices = append(config.Notices, Notice{
			Reason: outcome.DefaultSANSkipped,
			Message: fmt.Sprintf("default pod DNS SANs omitted: pod name %q exceeds the %d-character DNS label limit; "+
				"request an explicit SAN via the san annotation if one is needed", pod.Name, dnsLabelMaxLen),
		})
	}
	if config.IPAddresses, err = resolver.ipAddresses(); err != nil {
		return nil, err
	}
	if config.ExtKeyUsage, err = resolver.extKeyUsage(config.ExtKeyUsage); err != nil {
		return nil, err
	}
	if config.URIs, err = resolver.uris(); err != nil {
		return nil, err
	}
	if config.Duration, err = resolver.duration(AnnotationSuffixDuration, config.Duration, &resolver.sources.Duration); err != nil {
		return nil, err
	}
	if config.RefreshBefore, err = resolver.duration(AnnotationSuffixRefreshBefore, config.RefreshBefore, &resolver.sources.RefreshBefore); err != nil {
		return nil, err
	}
	config.Sources = resolver.sources
	if err := resolver.finalChecks(config); err != nil {
		return nil, err
	}
	if err := config.Validate(); err != nil {
		// A denial is all the requester sees, so it carries any notice that
		// explains it (e.g. why the default DNS SANs were dropped).
		for _, notice := range config.Notices {
			err = fmt.Errorf("%w (%s)", err, notice.Message)
		}
		return nil, err
	}
	if notice, ok := resolver.shortIdentityNotice(config); ok {
		config.Notices = append(config.Notices, notice)
	}

	return config, nil
}

// defaultExtKeyUsage returns the extended key usages of a certificate without
// an eku annotation: server authentication, or client and server
// authentication with the X.509-SVID profile.
func defaultExtKeyUsage(opts Options) []x509.ExtKeyUsage {
	if opts.X509SVIDProfile {
		return x509SVIDExtKeyUsage()
	}
	return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
}

// finalChecks holds the resolved configuration to the X.509-SVID profile and
// then to the SAN rule of RequireNamespacedIdentities. The profile check comes
// first, so a configuration that breaks both gets the profile denial
// (ADR-0010).
func (r *annotationResolver) finalChecks(config *Config) error {
	opts := r.opts
	if opts.X509SVIDProfile {
		if err := checkX509SVIDLeaf(config); err != nil {
			return err
		}
	}
	// With RequireNamespacedIdentities, a certificate must carry at least one
	// SAN. A certificate with only a common name invites a common-name host
	// name check, and the flag exists to stop names that are not bound to a
	// namespace from reaching such a check (ADR-0008).
	if opts.RequireNamespacedIdentities && !opts.AllowUnverifiedIdentities &&
		len(config.DNSNames) == 0 && len(config.URIs) == 0 && len(config.IPAddresses) == 0 {
		return errors.New("--require-namespaced-identities requires at least one DNS or URI SAN, and the request has none; " +
			r.noSANHint())
	}
	return nil
}
