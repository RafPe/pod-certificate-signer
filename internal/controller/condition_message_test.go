package controller

import (
	"context"
	"strings"
	"testing"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	metav1validation "k8s.io/apimachinery/pkg/apis/meta/v1/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
)

// The terminal condition that recordOutcome writes must pass the API server's
// condition validation for every denial, also for a requested value far over
// the 32,768-byte message limit. Otherwise the status write fails and the
// controller retries a terminal denial. The inputs are those of the review.
func TestDeniedConditionIsValidForLongInputs(t *testing.T) {
	const signer = "example.org/signer"
	long := "spiffe://a/" + strings.Repeat("x", 33000)
	cases := []struct {
		name  string
		opts  podcertificate.Options
		value string
	}{
		{"strict, inherited", podcertificate.Options{RequireNamespacedIdentities: true}, "spiffe://a/" + strings.Repeat("x", 32200)},
		{"strict, 255-byte trust domain", podcertificate.Options{RequireNamespacedIdentities: true, TrustDomain: strings.Repeat("a", 255)},
			"spiffe://a/" + strings.Repeat("x", 32200)},
		{"ordinary, trust domain, duplicate long URI", podcertificate.Options{TrustDomain: "corp.example"}, "spiffe://a/x," + long + "," + long},
		{"ordinary, long URI", podcertificate.Options{}, long},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "prod"}}
			pcr := &certificatesv1.PodCertificateRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "pcr", Namespace: "prod"},
				Spec: certificatesv1.PodCertificateRequestSpec{
					SignerName: signer, PodName: "web", ServiceAccountName: "api",
					UnverifiedUserAnnotations: map[string]string{signer + "-uris": tc.value},
				},
			}
			csr, _ := newStubCSR(t)
			parsed, err := podcertificate.ParseCSR(csr)
			if err != nil {
				t.Fatalf("ParseCSR: %v", err)
			}
			_, err = podcertificate.NewConfig(context.Background(), pcr, pod, parsed, tc.opts)
			if err == nil {
				t.Fatal("NewConfig() = nil, want a denial")
			}
			cond := terminalCondition(outcome.Denied, outcome.InvalidUserConfig, err.Error())
			if errs := metav1validation.ValidateConditions([]metav1.Condition{cond}, field.NewPath("status", "conditions")); len(errs) != 0 {
				t.Errorf("Denied condition is invalid: %v", errs)
			}
		})
	}

	// The cap itself: a message over the limit still gives a valid condition.
	cond := terminalCondition(outcome.Denied, outcome.InvalidUserConfig, strings.Repeat("é", outcome.ConditionMessageMaxBytes))
	if errs := metav1validation.ValidateConditions([]metav1.Condition{cond}, field.NewPath("status", "conditions")); len(errs) != 0 {
		t.Errorf("capped condition is invalid: %v", errs)
	}
}
