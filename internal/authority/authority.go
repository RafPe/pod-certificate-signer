// Package authority holds the signing CA: it loads the certificate and key
// from disk, hot-reloads them on change, retains previous CAs across a
// rotation, signs leaf certificates and exposes the resulting trust bundle.
package authority

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // Recognises legacy roots, see checkSHA1SelfSignature.
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/go-logr/logr"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/metrics"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
)

// The CA state the metrics collector reads at scrape time. Compile-time, so a
// renamed accessor is a build failure rather than a gauge that quietly stops
// being reported.
var _ metrics.CAState = (*CertificateAuthority)(nil)

var serialNumberLimit = new(big.Int).Lsh(big.NewInt(1), 128)

// ErrCASignerUnusable marks signing failures caused by the state of the CA
// itself (expired signer, or a request whose lifetime cannot fit inside the
// remaining CA validity) rather than by the request. Such failures are
// transient from the request's perspective: a CA rotation can make an
// identical request succeed, so the reconciler requeues instead of recording
// a terminal outcome. Callers match it with errors.Is.
var ErrCASignerUnusable = errors.New("ca signer unusable")

// Option is a function which configures the [CertificateAuthority]. The CA
// takes options where the rest of the codebase takes a flat struct because one
// of its settings has no usable zero value: a retention bound of 0 ("keep no
// previous CAs") is meaningful, so a zero-valued struct field could not also
// mean "use the default of 1". Each option states its own default.
type Option func(ca *CertificateAuthority) error

// CertificateAuthority is a CA which signs Pod Certificate Requests.
type CertificateAuthority struct {
	caCertFile string
	caKeyFile  string
	// certificate is the loaded CA certificate. New fails closed, so it is
	// non-nil once New has returned and load never clears it. Every accessor
	// still guards it, because CertificateNotAfter runs on every metrics scrape
	// where a panic takes down the scrape rather than being recovered, and one
	// stance for all of them is easier to trust than a per-method one.
	certificate *x509.Certificate
	// chain holds the certificates that follow the CA certificate in the
	// certificate file, issuer by issuer, without a self-signed root. Sign
	// appends them after the CA, so a verifier that trusts only the root can
	// build the path. It is empty when the file holds the CA alone. load
	// replaces it together with certificate, so the two always match.
	chain []*x509.Certificate
	// expiry is the certificate in the certificate file with the earliest
	// NotAfter: the signing CA, an issuer, or a self-signed root at the end of
	// the file. Sign refuses a leaf that outlives it, because a verifier
	// rejects a leaf once any certificate on its path has expired. load
	// replaces it together with certificate and chain.
	expiry *x509.Certificate
	// certificates holds every certificate of the certificate file in file
	// order: the CA, its issuers and a trailing self-signed root. load
	// replaces it together with certificate and chain.
	certificates []*x509.Certificate
	signer       crypto.Signer
	// previousCAs is the retained history of CAs that were current before the
	// one loaded now. It is ordered by how recently each was current, least
	// recent first, and keyed by certificate identity: a certificate appears at
	// most once, and re-observing it moves it rather than adding a second
	// entry. Eviction therefore drops the CA least likely to still have
	// certificates in the field, instead of whichever entry happened to be
	// inserted first.
	previousCAs    []*x509.Certificate
	maxPreviousCAs int
	backDate       time.Duration
	logger         logr.Logger
	// fingerprint is the SHA-256 over the DER of every certificate in the
	// loaded certificate file, used by load to tell a reload that changed the
	// material from one that did not. It covers the chain too, so a re-issued
	// intermediate under an unchanged CA is still seen. It is content-based
	// rather than file metadata, so a rotation that preserves mtime is still
	// seen. Guarded by mu, like the fields it describes.
	fingerprint [sha256.Size]byte
	mu          sync.Mutex

	// Watch/reload tuning. Set to sane defaults in New; overridable in tests.
	drainWindow    time.Duration // coalesce window for a burst of fs events
	reloadAttempts int           // bounded retries for an event-driven reload
	reloadBackoff  time.Duration // base delay between reload attempts
	reloadInterval time.Duration // periodic reload, independent of events

	// health tracks the recent reload outcomes and whether the watcher has
	// exited unrecoverably, under its own lock (see reloadHealth).
	health reloadHealth
}

// WithPreviousCAs is an [Option], which seeds the [CertificateAuthority] with
// previously known CA certificates. This is useful for bootstrapping the trust
// bundle from an external source (e.g. an existing ClusterTrustBundle) so that
// previous CAs are retained across process restarts.
//
// The seed is not taken on trust: [New] normalizes it like any other history
// (see normalizePreviousCAs), so entries that are not usable CA certificates,
// entries that have expired, duplicates and anything beyond WithMaxPreviousCAs
// are dropped rather than adopted and republished.
// See docs/adr/0004-bootstrapped-previous-ca-history.md.
func WithPreviousCAs(certs []*x509.Certificate) Option {
	return func(ca *CertificateAuthority) error {
		ca.previousCAs = certs
		return nil
	}
}

// WithLogger is an [Option], which gives the [CertificateAuthority] a logger for
// decisions it takes outside a request or a watch: today, the previous-CA
// history entries it declines to keep. Without it those drops are silent, which
// is exactly what makes a rewritten trust bundle hard to notice. Defaults to a
// discard logger.
func WithLogger(logger logr.Logger) Option {
	return func(ca *CertificateAuthority) error {
		ca.logger = logger
		return nil
	}
}

// WithMaxPreviousCAs is an [Option], which configures how many previous CA
// certificates to retain in the rolling window. New defaults to 1 without this
// option, and the --max-previous-ca-certs flag passes 2 by default. 0 keeps none.
func WithMaxPreviousCAs(n int) Option {
	return func(ca *CertificateAuthority) error {
		if n < 0 {
			return errors.New("max previous CAs must be non-negative")
		}
		ca.maxPreviousCAs = n
		return nil
	}
}

// New creates a [CertificateAuthority] from the CA certificate and key files
// and loads them; it fails if the material is not a usable signing CA.
func New(caCertFile, caKeyFile string, opts ...Option) (*CertificateAuthority, error) {
	if caCertFile == "" {
		return nil, errors.New("invalid CA certificate path specified")
	}
	if caKeyFile == "" {
		return nil, errors.New("invalid CA private key path specified")
	}

	ca := &CertificateAuthority{
		caCertFile:     caCertFile,
		caKeyFile:      caKeyFile,
		backDate:       1 * time.Minute,
		maxPreviousCAs: 1,
		previousCAs:    make([]*x509.Certificate, 0),
		logger:         logr.Discard(),
		drainWindow:    500 * time.Millisecond,
		reloadAttempts: 5,
		reloadBackoff:  200 * time.Millisecond,
		reloadInterval: caReloadInterval,
	}

	for _, opt := range opts {
		if err := opt(ca); err != nil {
			return nil, err
		}
	}

	if _, err := ca.load(); err != nil {
		return nil, err
	}
	// Seed the last-success clock from the load that just succeeded. Nothing
	// else records a success until the watch startup reload, which runs after
	// the manager starts and never at all if the watcher fails to establish -
	// so without this the "reloads have stopped" gauge would report the epoch,
	// and its alert would fire on every process start. Not counted as a reload
	// attempt: this is the bootstrap load, not the reload loop.
	ca.health.record(nil)

	return ca, nil
}

// load loads the certificate and key for the [CertificateAuthority]. It reports
// whether the material on disk differs from what was already loaded, so callers
// can gate downstream work - notifying consumers, republishing the trust bundle
// - on a real rotation rather than on every successful read. An unchanged read
// still counts as a successful reload: "the CA is readable" is the health
// signal, "the CA changed" is not.
func (ca *CertificateAuthority) load() (bool, error) {
	// Every failure names the files, so an operator can tell which mount is
	// wrong from the log line alone.
	wrap := func(err error) error {
		return fmt.Errorf("load CA from %s and %s: %w", ca.caCertFile, ca.caKeyFile, err)
	}

	// Read each file once, so the bytes that are checked below are the bytes
	// that become the CA, even if the file changes during the read.
	certPEM, err := readFileLimited(ca.caCertFile, maxCAFileBytes)
	if err != nil {
		return false, wrap(fmt.Errorf("load key pair: %w", err))
	}
	keyPEM, err := readFileLimited(ca.caKeyFile, maxCAFileBytes)
	if err != nil {
		return false, wrap(fmt.Errorf("load key pair: %w", err))
	}

	// tls.X509KeyPair skips a block that it cannot decode or whose label is
	// not CERTIFICATE, so a damaged issuer would silently disappear from the
	// chain. The check runs first, so that its error names the block.
	if err := checkCertificatePEM(certPEM); err != nil {
		return false, wrap(err)
	}

	keyPair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return false, wrap(fmt.Errorf("load key pair: %w", err))
	}

	caCert, err := x509.ParseCertificate(keyPair.Certificate[0])
	if err != nil {
		return false, wrap(fmt.Errorf("parse certificate: %w", err))
	}

	if err := validateCACertificate(caCert, time.Now()); err != nil {
		return false, wrap(err)
	}

	// tls.LoadX509KeyPair has already refused a first certificate that does
	// not match the key. The rest of the file must be the issuer chain of
	// that certificate, or the signer would publish a chain nobody can build.
	certificates, chain, expiry, err := parseIssuerChain(caCert, keyPair.Certificate[1:], time.Now())
	if err != nil {
		return false, wrap(err)
	}

	signer, ok := keyPair.PrivateKey.(crypto.Signer)
	if !ok {
		return false, wrap(errors.New("private key does not implement crypto.Signer interface"))
	}

	digest := sha256.New()
	for _, der := range keyPair.Certificate {
		digest.Write(der)
	}
	var fingerprint [sha256.Size]byte
	digest.Sum(fingerprint[:0])

	ca.mu.Lock()
	defer ca.mu.Unlock()

	// Unchanged material: return before touching the certificate, the signer or
	// the history. The comparison belongs inside the critical section, since
	// ca.fingerprint is written below under the same lock.
	if ca.certificate != nil && ca.fingerprint == fingerprint {
		return false, nil
	}

	// Rotate: the outgoing certificate becomes the most recently active entry
	// in the history. The fingerprint check above already established that the
	// material differs, so there is no second case to test for. It is appended
	// unconditionally; normalization below collapses it onto any earlier
	// occurrence of the same certificate, so a CA that is rotated back in and
	// out again keeps one slot rather than accumulating one per flap.
	if ca.certificate != nil {
		ca.previousCAs = append(ca.previousCAs, ca.certificate)
	}

	ca.certificate = caCert
	ca.chain = chain
	ca.expiry = expiry
	ca.certificates = certificates
	ca.signer = signer
	ca.fingerprint = fingerprint

	// Runs on every load that changed the material, including the very first
	// one: that is what subjects a bootstrapped history to the same rules as
	// one this process built itself.
	ca.normalizePreviousCAs()

	return true, nil
}

// parseIssuerChain parses the certificates that follow the CA certificate in
// the certificate file and returns them without a trailing self-signed root.
// The file holds the CA first and then its issuers, as cert-manager writes
// tls.crt. Each certificate must name the one after it as its issuer and be
// signed by it, so a file with a certificate out of order or from another
// hierarchy is refused rather than published. A certificate that repeats an
// earlier one, a certificate after a self-signed root, more than
// maxIssuerCertificates issuers, and a chain that alone fills
// status.certificateChain are refused too. Each certificate after the CA must
// also be valid at now, with the clockSkewTolerance that the CA gets, because
// verifiers check the validity of every certificate on the path, the root
// included. The root is the trust anchor that verifiers already hold, so it is
// not sent. A CA that is itself the root stays the only entry.
//
// It does not check path length, name constraints or policies. A verifier
// can still reject a chain that loads, see ADR-0012.
//
// It also returns the certificate in the file with the earliest NotAfter, the
// CA included, so that Sign can bound the leaf lifetime by it. ADR-0012
// records this decision. It returns every certificate of the file in file
// order too, the CA and the root included, for the --check-ca output.
func parseIssuerChain(
	caCert *x509.Certificate, rest [][]byte, now time.Time,
) (certificates, chain []*x509.Certificate, expiry *x509.Certificate, err error) {
	if len(rest) > maxIssuerCertificates {
		return nil, nil, nil, fmt.Errorf("the certificate file holds %d certificates after the CA certificate, more than the limit of %d",
			len(rest), maxIssuerCertificates)
	}
	if len(rest) > 0 && isSelfSigned(caCert) {
		return nil, nil, nil, fmt.Errorf("the CA certificate (%s) is self-signed, but %d certificates follow it in the certificate file",
			caCert.Subject, len(rest))
	}

	seen := map[string]int{string(caCert.Raw): 0}
	for i, der := range rest {
		if first, ok := seen[string(der)]; ok {
			return nil, nil, nil, fmt.Errorf("chain certificate %d repeats chain certificate %d", i+1, first)
		}
		seen[string(der)] = i + 1
	}

	chain = make([]*x509.Certificate, 0, len(rest))
	expiry = caCert
	for i, der := range rest {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse chain certificate %d: %w", i+1, err)
		}
		if i+1 < len(rest) && isSelfSigned(cert) {
			return nil, nil, nil, fmt.Errorf("chain certificate %d (%s) is a self-signed root, but certificates follow it", i+1, cert.Subject)
		}
		if err := validateValidityPeriod(cert, now); err != nil {
			return nil, nil, nil, fmt.Errorf("chain certificate %d (%s): %w", i+1, cert.Subject, err)
		}
		if cert.NotAfter.Before(expiry.NotAfter) {
			expiry = cert
		}
		chain = append(chain, cert)
	}

	if err := verifyChainLinks(append([]*x509.Certificate{caCert}, chain...)); err != nil {
		return nil, nil, nil, err
	}

	certificates = append([]*x509.Certificate{caCert}, chain...)
	if n := len(chain); n > 0 && isSelfSigned(chain[n-1]) {
		chain = chain[:n-1]
	}

	// A leaf always adds to this, so material that already fills the limit
	// can never be published. Refuse it here rather than on every request.
	size := len(certificatePEM(caCert.Raw))
	for _, cert := range chain {
		size += len(certificatePEM(cert.Raw))
	}
	if err := checkCertificateChainSize(size); err != nil {
		return nil, nil, nil, fmt.Errorf("the CA certificate and its issuer chain: %w", err)
	}

	return certificates, chain, expiry, nil
}

// maxCAFileBytes bounds how much of the certificate file and of the key file
// load reads. A chain that is larger cannot be published in
// status.certificateChain anyway, so the bound only stops a wrong mount from
// being read into memory and parsed.
const maxCAFileBytes = 256 << 10

// maxIssuerCertificates bounds how many certificates may follow the CA
// certificate in the certificate file. Real hierarchies have one to three.
const maxIssuerCertificates = 8

// maxCertificateChainBytes is the largest status.certificateChain that the
// Kubernetes API server accepts on a PodCertificateRequest, in bytes.
const maxCertificateChainBytes = 100 * 1024

// checkCertificateChainSize reports whether a PEM certificate chain of n bytes
// fits in status.certificateChain.
func checkCertificateChainSize(n int) error {
	if n > maxCertificateChainBytes {
		return fmt.Errorf("the PEM certificate chain is %d bytes, more than the %d bytes that status.certificateChain allows",
			n, maxCertificateChainBytes)
	}

	return nil
}

// readFileLimited reads the file at path and fails if it holds more than
// limit bytes.
func readFileLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator configures the CA file paths.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}

	return data, nil
}

// alternateCertificateLabels are the PEM labels other than CERTIFICATE that
// OpenSSL reads as a certificate.
var alternateCertificateLabels = []string{"X509 CERTIFICATE", "TRUSTED CERTIFICATE"}

// checkCertificatePEM reports whether every PEM block in data decodes and is
// complete, and whether every certificate block uses the label CERTIFICATE.
// pem.Decode skips text that it cannot decode, including a block with bad
// base64 or without an END line, so the check counts the BEGIN markers in the
// text that each decoded block consumed: more than one means that a block was
// skipped. Text between blocks, without a marker, is allowed.
//
// OpenSSL reads the labels in alternateCertificateLabels as certificates, and
// tls.X509KeyPair skips them, so an issuer with such a label would disappear
// from the chain. Other labels, for example the private key of a combined
// file, lose no certificate and are skipped as before.
func checkCertificatePEM(data []byte) error {
	begin, end := []byte("-----BEGIN"), []byte("-----END")
	for n := 1; ; n++ {
		block, rest := pem.Decode(data)
		if block == nil {
			if bytes.Contains(data, begin) || bytes.Contains(data, end) {
				return fmt.Errorf("PEM block %d in the certificate file is damaged or incomplete", n)
			}

			return nil
		}
		consumed := data[:len(data)-len(rest)]
		if bytes.Count(consumed, begin) != 1 || bytes.Count(consumed, end) != 1 {
			return fmt.Errorf("PEM block %d in the certificate file is damaged or incomplete", n)
		}
		if slices.Contains(alternateCertificateLabels, block.Type) {
			return fmt.Errorf("PEM block %d in the certificate file has the label %q, use the label \"CERTIFICATE\"", n, block.Type)
		}
		data = rest
	}
}

// verifyChainLinks reports whether each certificate in chain names the
// certificate after it as its issuer and is signed by it. A verifier finds the
// issuer by name, so a signature alone is not enough: two certificates can
// share a key. It checks the names, the signatures and the issuer's CA
// constraints only. It does not check validity periods, path length or name
// constraints.
func verifyChainLinks(chain []*x509.Certificate) error {
	for i := 0; i+1 < len(chain); i++ {
		child, parent := chain[i], chain[i+1]
		if !bytes.Equal(child.RawIssuer, parent.RawSubject) {
			return fmt.Errorf("chain certificate %d (%s) names %s as its issuer, not chain certificate %d (%s)",
				i, child.Subject, child.Issuer, i+1, parent.Subject)
		}
		if err := child.CheckSignatureFrom(parent); err != nil {
			return fmt.Errorf("chain certificate %d (%s) is not signed by chain certificate %d (%s): %w",
				i, child.Subject, i+1, parent.Subject, err)
		}
	}

	return nil
}

// isSelfSigned reports whether cert is a root: it names itself as its issuer
// and carries a signature made with its own key. A CA renewed under the same
// name with a new key is not a root, because the old key signed it.
func isSelfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	err := cert.CheckSignatureFrom(cert)
	var insecure x509.InsecureAlgorithmError
	if errors.As(err, &insecure) {
		return checkSHA1SelfSignature(cert)
	}

	return err == nil
}

// checkSHA1SelfSignature reports whether cert carries a SHA-1 signature made
// with its own key. crypto/x509 refuses to check SHA-1 signatures, but older
// roots still carry one. A verifier does not check the signature of its trust
// anchor, so such a root is valid, and the signer must still recognise it to
// leave it out of the chain.
func checkSHA1SelfSignature(cert *x509.Certificate) bool {
	digest := sha1.Sum(cert.RawTBSCertificate) //nolint:gosec // Identifies a legacy root; nothing is trusted on this check.
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return cert.SignatureAlgorithm == x509.ECDSAWithSHA1 && ecdsa.VerifyASN1(pub, digest[:], cert.Signature)
	case *rsa.PublicKey:
		return cert.SignatureAlgorithm == x509.SHA1WithRSA &&
			rsa.VerifyPKCS1v15(pub, crypto.SHA1, digest[:], cert.Signature) == nil
	default:
		return false
	}
}

// clockSkewTolerance is how far ahead of the local clock a CA certificate's
// NotBefore may lie and still be accepted. A CA minted by an external PKI
// (a cert-manager sub-CA, AWS Private CA, Vault) carries validity from the
// issuer's clock, so a freshly rotated CA routinely opens a few seconds ahead
// of this node; refusing it would turn benign skew into a reload failure.
// Anything beyond this window is rejected, because verifiers check the
// validity of the whole chain: a not-yet-valid CA signs leaves nobody can
// verify while the signer itself reports healthy.
const clockSkewTolerance = 5 * time.Minute

// validateCACertificate reports whether cert can serve as a signing CA at the
// given time. The same checks decide whether the material on disk may become
// the current CA and whether a certificate offered as history is worth
// retaining, so they live in one place.
func validateCACertificate(cert *x509.Certificate, now time.Time) error {
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return errors.New("certificate is not a valid CA certificate")
	}
	if (cert.KeyUsage & x509.KeyUsageCertSign) == 0 {
		return errors.New("CA certificate cannot sign certificates")
	}
	if err := validateValidityPeriod(cert, now); err != nil {
		return fmt.Errorf("CA certificate %w", err)
	}

	return nil
}

// validateValidityPeriod reports whether cert is valid at now, with
// clockSkewTolerance on NotBefore. It applies to the signing CA and to each
// issuer after it in the certificate file.
func validateValidityPeriod(cert *x509.Certificate, now time.Time) error {
	if now.Add(clockSkewTolerance).Before(cert.NotBefore) {
		return errors.New("is not yet valid")
	}
	if now.After(cert.NotAfter) {
		return errors.New("has expired")
	}

	return nil
}

// normalizePreviousCAs enforces the invariants of the previous-CA history:
// every entry is a usable CA certificate, no entry is the current CA, no
// certificate appears twice, the order runs least-recently-active first, and
// there are never more than maxPreviousCAs of them. Callers must hold ca.mu.
//
// The order of the steps is the point. Dropping the current CA and the
// unusable entries *before* trimming means a rotation back into a certificate
// the history already holds, or an expired anchor nobody can verify against,
// cannot evict a previous CA whose certificates are still in the field. Trimming
// first would spend retention slots on certificates that are about to be
// discarded anyway.
//
// Certificates are compared by their DER bytes, the same identity the
// fingerprint expresses, so "the same CA" means the same certificate rather
// than the same position in a slice.
func (ca *CertificateAuthority) normalizePreviousCAs() {
	now := time.Now()

	kept := make([]*x509.Certificate, 0, len(ca.previousCAs))
	for i, cert := range ca.previousCAs {
		switch {
		case cert == nil:
			continue
		case ca.certificate != nil && cert.Equal(ca.certificate):
			// The current CA is published from ca.certificate; holding it in
			// the history too would duplicate it in the trust bundle and spend
			// a retention slot on it.
			continue
		case slices.ContainsFunc(ca.previousCAs[i+1:], cert.Equal):
			// A later occurrence is the more recent one; keep that instead.
			continue
		}
		if err := validateCACertificate(cert, now); err != nil {
			ca.logger.Info("dropping a previous CA certificate from the retained history",
				"reason", err.Error(), "subject", cert.Subject.String(), "notAfter", cert.NotAfter)

			continue
		}
		kept = append(kept, cert)
	}

	if len(kept) > ca.maxPreviousCAs {
		dropped := kept[:len(kept)-ca.maxPreviousCAs]
		for _, cert := range dropped {
			ca.logger.Info("dropping a previous CA certificate from the retained history",
				"reason", "history exceeds the configured maximum", "max", ca.maxPreviousCAs,
				"subject", cert.Subject.String(), "notAfter", cert.NotAfter)
		}
		kept = kept[len(dropped):]
	}

	ca.previousCAs = kept
}

// Sign issues a certificate for cfg under the current CA and returns it
// together with the PEM chain: the leaf, the CA and then the CA's issuer chain
// without the root (see parseIssuerChain).
//
// Sign checks every link of the chain it returns, from the leaf to the last
// issuer, and returns a terminal error instead of a chain with a broken link.
// It also returns a terminal error when the PEM chain is larger than the
// 102,400 bytes that status.certificateChain allows.
//
// Failures caused by the CA itself - none loaded, an expired signer, or a
// cfg.Duration that does not fit inside the remaining validity of the CA and
// of every certificate after it in the CA file - wrap
// [ErrCASignerUnusable]; see its doc. Any other error is terminal.
//
// Sign parses the new certificate back from its DER. A certificate that
// cannot be parsed back is a terminal error and is not published. This cannot
// happen for a certificate that the standard library just created.
func (ca *CertificateAuthority) Sign(cfg *podcertificate.Config) (*podcertificate.Certificate, error) {
	// Copy the CA material under the lock and sign without it, so a metrics
	// scrape or a reload never waits on a signing operation. A reload replaces
	// these values rather than mutating them, so the copies stay consistent.
	ca.mu.Lock()
	caCert, chain, expiry, caSigner, backDate := ca.certificate, ca.chain, ca.expiry, ca.signer, ca.backDate
	ca.mu.Unlock()

	if caCert == nil {
		return nil, fmt.Errorf("no CA certificate loaded: %w", ErrCASignerUnusable)
	}

	now := time.Now()

	// The leaf must not outlive any certificate in the CA file. An authority
	// built without load has no expiry, and then the CA itself is the bound.
	if expiry == nil {
		expiry = caCert
	}

	notBefore := now.Add(-backDate)
	if !notBefore.Before(expiry.NotAfter) {
		return nil, fmt.Errorf("the signer has expired: NotAfter=%v (%s): %w", expiry.NotAfter, expiry.Subject, ErrCASignerUnusable)
	}

	notAfter := notBefore.Add(cfg.Duration)
	if notAfter.After(expiry.NotAfter) {
		return nil, fmt.Errorf("certificate validity period exceeds the signer CA validity: notAfter=%v, caNotAfter=%v (%s): %w", notAfter, expiry.NotAfter, expiry.Subject, ErrCASignerUnusable)
	}
	if notAfter.Before(now) {
		return nil, fmt.Errorf("certificate not after is in the past: %v", notAfter)
	}

	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number for %s: %w", cfg.CommonName, err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: cfg.CommonName,
		},
		DNSNames:           cfg.DNSNames,
		IPAddresses:        cfg.IPAddresses,
		URIs:               cfg.URIs,
		PublicKeyAlgorithm: cfg.PublicKeyAlgorithm,
		PublicKey:          cfg.PublicKey,
		KeyUsage:           cfg.KeyUsage,
		ExtKeyUsage:        cfg.ExtKeyUsage,
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		// BasicConstraintsValid is what makes Go emit the basicConstraints
		// extension at all; IsCA stays at its zero value, so the pair asserts
		// cA:FALSE on every leaf. DER omits a field at its DEFAULT, so the
		// encoded extension is an empty SEQUENCE - that is cA:FALSE, not a
		// missing value. No pathLenConstraint: it is meaningless with cA:FALSE.
		// crypto/x509 marks the extension critical, which is what we want: RFC
		// 5280 4.2.1.9 already requires it critical on CA certificates, so any
		// verifier that can validate a chain processes it. Why it is asserted
		// at all: ADR-0003.
		BasicConstraintsValid: true,
	}

	issuedCertificate, err := x509.CreateCertificate(rand.Reader, template, caCert, cfg.PublicKey, caSigner)
	if err != nil {
		return nil, fmt.Errorf("create certificate for public key type %T: %w", cfg.PublicKey, err)
	}

	leaf, err := x509.ParseCertificate(issuedCertificate)
	if err != nil {
		return nil, fmt.Errorf("parse certificate for public key type %T: %w", cfg.PublicKey, err)
	}

	// Issued certificate first, then the CA that signed it, then its issuers.
	emitted := append([]*x509.Certificate{leaf, caCert}, chain...)
	if err := verifyChainLinks(emitted); err != nil {
		return nil, fmt.Errorf("refuse to emit a broken certificate chain for %s: %w", cfg.CommonName, err)
	}
	var chainPEM []byte
	for _, cert := range emitted {
		chainPEM = append(chainPEM, certificatePEM(cert.Raw)...)
	}
	// The API server refuses a larger status, and the controller would treat
	// that as transient and sign again. This error is terminal instead.
	if err := checkCertificateChainSize(len(chainPEM)); err != nil {
		return nil, fmt.Errorf("refuse to emit the certificate chain for %s: %w", cfg.CommonName, err)
	}

	return &podcertificate.Certificate{
		CertificateChain: string(chainPEM),
		Leaf:             leaf,
		Issuer:           caCert,
		Config:           cfg,
		NotBefore:        notBefore,
		NotAfter:         notAfter,
	}, nil
}

// certificatePEM encodes a DER certificate as a PEM CERTIFICATE block.
func certificatePEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TrustBundlePEM returns the current CA certificate followed by any previous
// CA certificates as a concatenated PEM bundle. This is suitable for use in a
// ClusterTrustBundle where clients need to trust both the current and recently
// rotated CAs.
func (ca *CertificateAuthority) TrustBundlePEM() []byte {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	if ca.certificate == nil {
		return nil
	}

	bundle := certificatePEM(ca.certificate.Raw)
	for _, cert := range ca.previousCAs {
		bundle = append(bundle, certificatePEM(cert.Raw)...)
	}

	return bundle
}

// CertificateNotAfter reports the earliest NotAfter in the loaded CA file: the
// CA certificate or one of its issuers. Sign refuses a leaf that outlives it,
// so it is when the signer stops being able to issue. It is
// safe for concurrent use: it takes mu, copies a scalar and releases, so a
// caller reading it on a metrics scrape does not hold the lock across signing.
// With no certificate loaded it reports the zero time, which the collector
// renders as a 0 gauge (see metrics.timestamp) - correctly firing the
// staleness alert.
func (ca *CertificateAuthority) CertificateNotAfter() time.Time {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	if ca.certificate == nil {
		return time.Time{}
	}

	if ca.expiry == nil {
		return ca.certificate.NotAfter
	}

	return ca.expiry.NotAfter
}

// Certificates returns every certificate of the loaded certificate file in
// file order: the CA certificate, its issuers and a trailing self-signed root.
func (ca *CertificateAuthority) Certificates() []*x509.Certificate {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	return slices.Clone(ca.certificates)
}

// TrustBundleSize reports how many certificates the in-memory trust bundle
// holds: the current CA plus the retained previous ones. It is what the signer
// would publish, not a read of the published ClusterTrustBundle; with no CA
// loaded that is nothing, matching TrustBundlePEM. Safe for concurrent use.
func (ca *CertificateAuthority) TrustBundleSize() int {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	if ca.certificate == nil {
		return 0
	}

	return 1 + len(ca.previousCAs)
}
