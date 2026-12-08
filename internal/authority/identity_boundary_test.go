package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"reflect"
	"strings"
	"testing"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
)

// oidSubjectAltName is the subjectAltName extension (RFC 5280 4.2.1.6).
var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// The identity rules of ADR-0008 checked on the issued leaf, not only on the
// configuration: common name, DNS SANs and URI SANs, with
// --require-namespaced-identities off and on.
func TestIssuedLeafIdentities(t *testing.T) {
	dir := t.TempDir()
	writeCA(t, dir, "ca.example.org", 48*time.Hour)
	ca, err := New(dir+"/tls.crt", dir+"/tls.key")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	const signer = "example.org/signer"
	sanKey, cnKey, urisKey := signer+"-san", signer+"-cn", signer+"-uris"

	cases := []struct {
		name        string
		pod, sa     string
		annotations map[string]string
		strict      bool
		wantDenied  string
		wantCN      string
		wantDNS     []string
		wantURIs    []string
	}{
		{
			name: "flag off, default certificate, single-label pod",
			pod:  "web", sa: "api",
			wantCN:  "web",
			wantDNS: []string{"web.prod.pod.cluster.local", "web.prod.svc.cluster.local"},
		},
		{
			name: "flag off, default certificate, dotted pod",
			pod:  "kubernetes.default.svc", sa: "api",
			wantCN:  "kubernetes.default.svc",
			wantDNS: []string{"kubernetes.default.svc.prod.pod.cluster.local", "kubernetes.default.svc.prod.svc.cluster.local"},
		},
		{
			name: "flag off, dotted pod requests its bare name",
			pod:  "kubernetes.default.svc", sa: "api",
			annotations: map[string]string{sanKey: "kubernetes.default.svc"},
			wantDenied:  "is not derived from a verified pod identity",
		},
		{
			name: "flag off, single-label short forms stay",
			pod:  "web", sa: "api",
			annotations: map[string]string{sanKey: "${pod.name},${pod.serviceAccountName}.${pod.namespace}"},
			wantCN:      "web",
			wantDNS:     []string{"web", "api.prod"},
		},
		{
			name: "flag on, default certificate",
			pod:  "web", sa: "api",
			strict:  true,
			wantDNS: []string{"web.prod.pod.cluster.local", "web.prod.svc.cluster.local"},
		},
		{
			name: "flag on, single-label short form",
			pod:  "web", sa: "api",
			annotations: map[string]string{sanKey: "${pod.name}"},
			strict:      true,
			wantDenied:  "is a short name, and --require-namespaced-identities denies it",
		},
		{
			name: "flag on, namespace-bound forms",
			pod:  "web", sa: "api",
			annotations: map[string]string{
				cnKey:   "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}",
				sanKey:  "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}",
				urisKey: "spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}",
			},
			strict:   true,
			wantCN:   "web.prod.svc.cluster.local",
			wantDNS:  []string{"web.prod.svc.cluster.local"},
			wantURIs: []string{"spiffe://cluster.local/ns/prod/sa/api"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: tc.pod, Namespace: "prod"}}
			pcr := &certificatesv1.PodCertificateRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "pcr", Namespace: "prod"},
				Spec: certificatesv1.PodCertificateRequestSpec{
					SignerName:                signer,
					PodName:                   tc.pod,
					ServiceAccountName:        tc.sa,
					UnverifiedUserAnnotations: tc.annotations,
				},
			}
			csr := &podcertificate.CSR{PublicKey: pub, PublicKeyAlgorithm: x509.Ed25519}
			cfg, err := podcertificate.NewConfig(context.Background(), pcr, pod, csr, podcertificate.Options{
				EnableInterpolation:         true,
				RequireNamespacedIdentities: tc.strict,
			})
			if tc.wantDenied != "" {
				if err == nil {
					t.Fatalf("NewConfig() = CN %q, DNS %v; want a denial", cfg.CommonName, cfg.DNSNames)
				}
				if !strings.Contains(err.Error(), tc.wantDenied) {
					t.Fatalf("denial = %q, want it to say %q", err, tc.wantDenied)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewConfig: %v", err)
			}
			cert, err := ca.Sign(cfg)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			leaf := parseChain(t, []byte(cert.CertificateChain))[0]
			if leaf.Subject.CommonName != tc.wantCN {
				t.Errorf("leaf CN = %q, want %q", leaf.Subject.CommonName, tc.wantCN)
			}
			if !reflect.DeepEqual(leaf.DNSNames, tc.wantDNS) {
				t.Errorf("leaf DNS SANs = %v, want %v", leaf.DNSNames, tc.wantDNS)
			}
			var uris []string
			for _, u := range leaf.URIs {
				uris = append(uris, u.String())
			}
			if !reflect.DeepEqual(uris, tc.wantURIs) {
				t.Errorf("leaf URI SANs = %v, want %v", uris, tc.wantURIs)
			}
			if len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 {
				t.Errorf("leaf IP SANs %v, email SANs %v; want none", leaf.IPAddresses, leaf.EmailAddresses)
			}
			subject := leaf.Subject
			if len(subject.Organization)+len(subject.OrganizationalUnit)+len(subject.Country)+len(subject.Locality)+
				len(subject.Province)+len(subject.StreetAddress)+len(subject.PostalCode) != 0 || subject.SerialNumber != "" {
				t.Errorf("leaf subject = %v, want only the common name", subject)
			}
			// An empty subject makes the SAN extension critical (RFC 5280
			// 4.2.1.6). A peer that rejects unknown critical extensions must
			// still accept it.
			wantCritical := tc.wantCN == ""
			for _, ext := range leaf.Extensions {
				if ext.Id.Equal(oidSubjectAltName) && ext.Critical != wantCritical {
					t.Errorf("SAN extension critical = %v, want %v", ext.Critical, wantCritical)
				}
			}
		})
	}
}
