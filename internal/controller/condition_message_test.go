package controller

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	metav1validation "k8s.io/apimachinery/pkg/apis/meta/v1/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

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
		{"ordinary, profile, duplicate long URI", podcertificate.Options{X509SVIDProfile: true}, "spiffe://a/x," + long + "," + long},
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
			if tc.opts.X509SVIDProfile && len(err.Error()) > outcome.ConditionMessageMaxBytes {
				// The profile bounds its quoted values, so its denial fits
				// without the cap.
				t.Errorf("profile denial is %d bytes, want at most %d before the cap", len(err.Error()), outcome.ConditionMessageMaxBytes)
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

// A denial that recordOutcome stores and announces names the annotation and
// the rule before it quotes requested data, and it quotes that data once. A
// parser error that echoes its input must not add a second, unbounded copy,
// and an escaped value must not push the rule out of the Event note. The
// inputs are those of the second review.
func TestRecordedDenialKeepsTheRuleBeforeTheQuotedValue(t *testing.T) {
	const signer = "example.org/signer"
	longURI := "spiffe://a/" + strings.Repeat("x", 33000) + "%zz"
	cases := []struct {
		name   string
		opts   podcertificate.Options
		suffix string
		value  string
		rule   []string
	}{
		{"trust domain, control bytes in cn", podcertificate.Options{TrustDomain: "corp.example"}, "cn",
			strings.Repeat("\x01", 256), []string{"is not derived from a verified pod identity"}},
		{"long URI with a bad escape", podcertificate.Options{}, "uris",
			longURI, []string{"invalid URI", "invalid URL escape"}},
		{"long invalid duration", podcertificate.Options{}, "duration",
			strings.Repeat("9", 5000) + "q", []string{"invalid duration"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "prod"}}
			req := &certificatesv1.PodCertificateRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "pcr", Namespace: "prod"},
				Spec: certificatesv1.PodCertificateRequestSpec{
					SignerName: signer, PodName: "web", ServiceAccountName: "api",
					UnverifiedUserAnnotations: map[string]string{signer + "-" + tc.suffix: tc.value},
				},
			}
			csr, _ := newStubCSR(t)
			parsed, err := podcertificate.ParseCSR(csr)
			if err != nil {
				t.Fatalf("ParseCSR: %v", err)
			}
			_, err = podcertificate.NewConfig(context.Background(), req, pod, parsed, tc.opts)
			if err == nil {
				t.Fatal("NewConfig() = nil, want a denial")
			}

			r, rec, store, pcr := statusWriteFixture(t, interceptor.Funcs{}, interceptor.Funcs{})
			if _, err := r.recordOutcome(context.Background(), pcr, outcome.Denied, outcome.InvalidUserConfig, err.Error()); err != nil {
				t.Fatalf("recordOutcome: %v", err)
			}
			stored := &certificatesv1.PodCertificateRequest{}
			if err := store.Get(context.Background(), client.ObjectKeyFromObject(pcr), stored); err != nil {
				t.Fatalf("get: %v", err)
			}
			condition := stored.Status.Conditions[0].Message
			var event string
			select {
			case event = <-rec.Events:
			default:
				t.Fatal("no event recorded")
			}

			// The start of the quoted value marks each copy of it.
			head := strconv.Quote(tc.value)[:24]
			key := fmt.Sprintf("annotation %q", signer+"-"+tc.suffix)
			for name, text := range map[string]string{"condition": condition, "event": event} {
				data := strings.Index(text, head)
				if data < 0 {
					t.Errorf("%s %q does not quote the value", name, text)
					continue
				}
				for _, want := range append([]string{key}, tc.rule...) {
					if i := strings.Index(text, want); i < 0 || i > data {
						t.Errorf("%s does not name %q before the quoted value:\n%s", name, want, text)
					}
				}
			}
			if n := strings.Count(condition, head); n > 1 {
				t.Errorf("condition quotes the value %d times:\n%.2000s", n, condition)
			}
			if len(condition) > 2048 {
				t.Errorf("condition is %d bytes, want the value quoted as a bounded excerpt", len(condition))
			}
		})
	}
}

// A raw denial over the condition limit reaches recordOutcome uncut, so the
// cap of the condition and the cap of the Event note both have work to do.
// The input is that of the third review: 10,000 unknown placeholders.
func TestRecordedDenialOverTheLimitIsCapped(t *testing.T) {
	const signer = "example.org/signer"
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "prod"}}
	req := &certificatesv1.PodCertificateRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pcr", Namespace: "prod"},
		Spec: certificatesv1.PodCertificateRequestSpec{
			SignerName: signer, PodName: "web", ServiceAccountName: "api",
			UnverifiedUserAnnotations: map[string]string{signer + "-uris": strings.Repeat("${中}", 10000)},
		},
	}
	csr, _ := newStubCSR(t)
	parsed, err := podcertificate.ParseCSR(csr)
	if err != nil {
		t.Fatalf("ParseCSR: %v", err)
	}
	_, err = podcertificate.NewConfig(context.Background(), req, pod, parsed, podcertificate.Options{EnableInterpolation: true})
	if err == nil {
		t.Fatal("NewConfig() = nil, want a denial")
	}
	raw := err.Error()
	if len(raw) <= outcome.ConditionMessageMaxBytes {
		t.Fatalf("raw denial is %d bytes, want more than %d so that both caps apply", len(raw), outcome.ConditionMessageMaxBytes)
	}

	r, rec, store, pcr := statusWriteFixture(t, interceptor.Funcs{}, interceptor.Funcs{})
	if _, err := r.recordOutcome(context.Background(), pcr, outcome.Denied, outcome.InvalidUserConfig, raw); err != nil {
		t.Fatalf("recordOutcome: %v", err)
	}
	stored := &certificatesv1.PodCertificateRequest{}
	if err := store.Get(context.Background(), client.ObjectKeyFromObject(pcr), stored); err != nil {
		t.Fatalf("get: %v", err)
	}
	condition := stored.Status.Conditions[0].Message
	if len(condition) > outcome.ConditionMessageMaxBytes || !utf8.ValidString(condition) {
		t.Errorf("condition is %d bytes (valid UTF-8 %v), want at most %d", len(condition), utf8.ValidString(condition), outcome.ConditionMessageMaxBytes)
	}
	var event string
	select {
	case event = <-rec.Events:
	default:
		t.Fatal("no event recorded")
	}
	prefix := fmt.Sprintf("%s %s ", corev1.EventTypeWarning, outcome.InvalidUserConfig)
	note, found := strings.CutPrefix(event, prefix)
	if !found {
		t.Fatalf("event %.200q does not start with %q", event, prefix)
	}
	if len(note) > outcome.EventNoteMaxBytes || !utf8.ValidString(note) {
		t.Errorf("event note is %d bytes (valid UTF-8 %v), want at most %d", len(note), utf8.ValidString(note), outcome.EventNoteMaxBytes)
	}
	for name, text := range map[string]string{"condition": condition, "event note": note} {
		if want := fmt.Sprintf("annotation %q: unknown interpolation variable(s)", signer+"-uris"); !strings.HasPrefix(text, want) {
			t.Errorf("%s %.200q does not start with %q", name, text, want)
		}
	}
}

// A profile denial of an oversized uris value that recordOutcome stores and
// announces names the annotation and the rule before the quoted URI, and the
// stored condition and the Event note each hold one bounded copy of it.
func TestRecordedProfileDenialKeepsTheRuleBeforeTheQuotedURI(t *testing.T) {
	const signer = "example.org/signer"
	long := "spiffe://a/" + strings.Repeat("x", 33000)
	cases := []struct {
		name, value, quoted string
		rule                []string
	}{
		{"repeated long URI", "spiffe://a/x," + long + "," + long, long,
			[]string{"--x509-svid-profile allows exactly one URI SAN, and the value repeats a URI"}},
		{"long URI with a bad escape", long + "%zz", long + "%zz",
			[]string{"invalid URI", "invalid URL escape"}},
		{"long invalid path segment", "spiffe://a/" + strings.Repeat("x", 1500) + "!", "spiffe://a/" + strings.Repeat("x", 1500) + "!",
			[]string{"--x509-svid-profile allows only a SPIFFE ID with a path", "a path segment is empty, a dot segment"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "prod"}}
			req := &certificatesv1.PodCertificateRequest{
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
			_, err = podcertificate.NewConfig(context.Background(), req, pod, parsed, podcertificate.Options{X509SVIDProfile: true})
			if err == nil {
				t.Fatal("NewConfig() = nil, want a denial")
			}

			r, rec, store, pcr := statusWriteFixture(t, interceptor.Funcs{}, interceptor.Funcs{})
			if _, err := r.recordOutcome(context.Background(), pcr, outcome.Denied, outcome.InvalidUserConfig, err.Error()); err != nil {
				t.Fatalf("recordOutcome: %v", err)
			}
			stored := &certificatesv1.PodCertificateRequest{}
			if err := store.Get(context.Background(), client.ObjectKeyFromObject(pcr), stored); err != nil {
				t.Fatalf("get: %v", err)
			}
			condition := stored.Status.Conditions[0].Message
			var event string
			select {
			case event = <-rec.Events:
			default:
				t.Fatal("no event recorded")
			}

			head := strconv.Quote(tc.quoted)[:24]
			key := fmt.Sprintf("annotation %q", signer+"-uris")
			length := fmt.Sprintf("(%d bytes)", len(tc.quoted))
			for name, text := range map[string]string{"condition": condition, "event": event} {
				data := strings.Index(text, head)
				if data < 0 {
					t.Errorf("%s %q does not quote the URI", name, text)
					continue
				}
				for _, want := range append([]string{key}, tc.rule...) {
					if i := strings.Index(text, want); i < 0 || i > data {
						t.Errorf("%s does not name %q before the quoted URI:\n%s", name, want, text)
					}
				}
				if n := strings.Count(text, head); n != 1 {
					t.Errorf("%s quotes the URI %d times:\n%.2000s", name, n, text)
				}
				if !strings.Contains(text, length) {
					t.Errorf("%s does not give the length of the URI, %s:\n%s", name, length, text)
				}
			}
			if len(condition) > 2048 {
				t.Errorf("condition is %d bytes, want the URI quoted as a bounded excerpt", len(condition))
			}
			if len(event) > outcome.EventNoteMaxBytes {
				t.Errorf("event note is %d bytes, want at most %d", len(event), outcome.EventNoteMaxBytes)
			}
		})
	}
}
