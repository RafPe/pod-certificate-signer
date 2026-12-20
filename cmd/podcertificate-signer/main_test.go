package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/audit"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
)

// An empty --signer-name must be rejected fast, before the controller attempts
// any Kubernetes API calls, mirroring the required --ca-cert-path handling.
func TestValidateFlagsRequiresSignerName(t *testing.T) {
	if err := validateFlags(&flags{certOpts: podcertificate.Options{ClusterFQDN: "cluster.local"}}); err == nil {
		t.Error("validateFlags(\"\") = nil, want error for empty signer name")
	}
	f := &flags{signerName: "example.org/signer", certOpts: podcertificate.Options{ClusterFQDN: "cluster.local"}}
	if err := validateFlags(f); err != nil {
		t.Errorf("validateFlags(%q) = %v, want nil", "example.org/signer", err)
	}
}

func TestValidateFlagsRejectsInvalidClusterFQDN(t *testing.T) {
	for _, clusterFQDN := range []string{
		strings.Repeat("a", 64) + ".example",
		"bad_fqdn.example",
		"a..example",
	} {
		t.Run(clusterFQDN, func(t *testing.T) {
			err := validateFlags(&flags{signerName: "example.org/signer", certOpts: podcertificate.Options{ClusterFQDN: clusterFQDN}})
			if err == nil {
				t.Fatalf("validateFlags(clusterFQDN=%q) error = nil, want invalid DNS error", clusterFQDN)
			}
			if !strings.Contains(err.Error(), clusterFQDN) {
				t.Errorf("validateFlags(clusterFQDN=%q) error = %q, want offending value", clusterFQDN, err)
			}
		})
	}
}

// A cluster FQDN that ends in "pod" or "svc" lets a short form equal a full
// DNS name of another namespace. With --require-namespaced-identities the
// controller must not start with it. Without the flag, a start that works
// today must keep working; the controller only logs a warning.
func TestValidateFlagsClusterFQDNOverlap(t *testing.T) {
	for _, clusterFQDN := range []string{"example.svc", "cluster.pod", "svc"} {
		t.Run(clusterFQDN, func(t *testing.T) {
			strict := &flags{signerName: "example.org/signer", certOpts: podcertificate.Options{
				ClusterFQDN: clusterFQDN, RequireNamespacedIdentities: true}}
			err := validateFlags(strict)
			if err == nil || !strings.Contains(err.Error(), "--require-namespaced-identities") {
				t.Errorf("validateFlags(strict, %q) error = %v, want a refusal that names the flag", clusterFQDN, err)
			}
			lenient := &flags{signerName: "example.org/signer", certOpts: podcertificate.Options{ClusterFQDN: clusterFQDN}}
			if err := validateFlags(lenient); err != nil {
				t.Errorf("validateFlags(lenient, %q) error = %v, want nil", clusterFQDN, err)
			}
		})
	}
	for _, clusterFQDN := range []string{"cluster.local", "svc.example", "pods.example"} {
		strict := &flags{signerName: "example.org/signer", certOpts: podcertificate.Options{
			ClusterFQDN: clusterFQDN, RequireNamespacedIdentities: true}}
		if err := validateFlags(strict); err != nil {
			t.Errorf("validateFlags(strict, %q) error = %v, want nil", clusterFQDN, err)
		}
	}
}

// An explicitly empty --cluster-fqdn must fail startup, as it did before the
// options moved into podcertificate.Options: falling back to cluster.local
// would issue the wrong DNS names and SPIFFE IDs in a custom-domain cluster.
func TestValidateFlagsRejectsEmptyClusterFQDN(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	f := registerFlags(fs)
	if err := fs.Parse([]string{"--cluster-fqdn="}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	f.signerName = "example.org/signer"
	if err := validateFlags(f); err == nil {
		t.Fatal("validateFlags(--cluster-fqdn=) = nil, want an error for the empty value")
	}
}

// The manager must bypass the cache for Pods: the controller only does point
// Gets by name (and re-reads live via the APIReader for identity), so a
// cluster-wide pod informer wastes memory and forces list/watch RBAC the
// controller does not otherwise need.
func TestManagerOptionsDisablesPodCache(t *testing.T) {
	opts := managerOptions(k8sruntime.NewScheme(), context.Background(), managerConfig{})

	if opts.Client.Cache == nil {
		t.Fatal("Client.Cache is nil, want pod caching disabled via DisableFor")
	}

	found := false
	for _, obj := range opts.Client.Cache.DisableFor {
		if _, ok := obj.(*corev1.Pod); ok {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Client.Cache.DisableFor = %v, want it to include *corev1.Pod", opts.Client.Cache.DisableFor)
	}
}

// A leader shutting down must release its Lease rather than leave a follower to
// wait out the 15s LeaseDuration. Nothing else pins this, so without the
// assertion an edit to the options literal could revert the decision silently
// (docs/adr/0006-release-leader-lease-on-cancel.md).
func TestManagerOptionsReleasesLeaseOnCancel(t *testing.T) {
	opts := managerOptions(k8sruntime.NewScheme(), context.Background(), managerConfig{})

	if !opts.LeaderElectionReleaseOnCancel {
		t.Error("LeaderElectionReleaseOnCancel = false, want true: " +
			"see docs/adr/0006-release-leader-lease-on-cancel.md")
	}
}

// TestManagerOptionsSecuresMetricsByDefault asserts that, with the secure
// metrics toggle on, the metrics server is configured to require
// authentication and authorization (via controller-runtime's TokenReview /
// SubjectAccessReview filter) and to serve over HTTPS. This is the behaviour
// that rejects an unauthenticated scrape.
func TestManagerOptionsSecuresMetrics(t *testing.T) {
	opts := managerOptions(k8sruntime.NewScheme(), context.Background(), managerConfig{metricsSecure: true})

	if !opts.Metrics.SecureServing {
		t.Error("Metrics.SecureServing = false, want true so the endpoint is served over HTTPS")
	}
	if opts.Metrics.FilterProvider == nil {
		t.Error("Metrics.FilterProvider = nil, want the authn/authz filter so unauthenticated scrapes are rejected")
	}
}

// TestManagerOptionsInsecureMetricsEscapeHatch asserts that the insecure escape
// hatch turns the auth filter and HTTPS off, restoring the legacy plaintext,
// unauthenticated metrics endpoint for operators who opt into it.
func TestManagerOptionsInsecureMetricsEscapeHatch(t *testing.T) {
	opts := managerOptions(k8sruntime.NewScheme(), context.Background(), managerConfig{metricsSecure: false})

	if opts.Metrics.SecureServing {
		t.Error("Metrics.SecureServing = true, want false when the insecure escape hatch is set")
	}
	if opts.Metrics.FilterProvider != nil {
		t.Error("Metrics.FilterProvider is set, want nil when the insecure escape hatch is set")
	}
}

// stubHealth is a test double for the health surface consumed by the readyz
// check.
type stubHealth struct{ err error }

func (s stubHealth) HealthCheck() error { return s.err }

// TestReadyzCheck asserts that the readiness check passes when the CA reports
// healthy and fails when it reports a watcher/reload problem, so a replica that
// can no longer track CA rotations is removed from readiness.
func TestReadyzCheck(t *testing.T) {
	if err := readyzCheck(stubHealth{err: nil})(nil); err != nil {
		t.Errorf("readyz check = %v, want nil when the CA is healthy", err)
	}

	want := errors.New("ca watcher is down")
	if err := readyzCheck(stubHealth{err: want})(nil); err == nil {
		t.Error("readyz check must fail when the CA reports unhealthy")
	}
}

// Issue #87: per-pod SPIFFE-style identity must work on a default install, so
// ${...} interpolation ships on. It grants no new identity - a placeholder
// resolves only from apiserver-verified request fields, and the resolved value
// is still checked against the pod's verified identity by exact string equality
// (docs/adr/0001-verified-identity-allowlist-boundary.md,
// docs/adr/0002-annotation-interpolation-on-by-default.md).
//
// This is one half of the guarantee that examples/workload-pod.yaml issues out
// of the box. The other half is
// hygiene.TestWorkloadPodExampleIssuesUnderIdentityConstraints, which proves
// the example needs no --allow-unverified-identities once interpolation is on.
// That test pins EnableInterpolation itself and so cannot see this default
// regress; this test says nothing about the example. Neither is meaningful
// alone - do not remove or simplify one without the other.
func TestAnnotationInterpolationEnabledByDefault(t *testing.T) {
	if !defaultEnableAnnotationInterpolation {
		t.Error("defaultEnableAnnotationInterpolation = false, want true: " +
			"${...} interpolation ships on, see docs/adr/0002-annotation-interpolation-on-by-default.md")
	}
}

// The binary defaults and the chart defaults are independent copies of the
// same decisions. Almost nobody runs the binary directly - the chart is the
// shipped interface - so a flip that lands on only one side ships a posture
// the docs do not describe, and does it silently. Every security-relevant
// default is pinned here against its named binary constant.
func TestChartSecurityDefaultsMatchBinary(t *testing.T) {
	path := filepath.Join(chartDir(t), "values.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile(%q) = %v", path, err)
	}

	var values struct {
		Signer struct {
			EnableAnnotationInterpolation *bool `json:"enable_annotation_interpolation"`
			AllowUnverifiedIdentities     *bool `json:"allow_unverified_identities"`
			AllowPodAnnotations           *bool `json:"allow_pod_annotations"`
			RequireNamespacedIdentities   *bool `json:"require_namespaced_identities"`
			X509SVIDProfile               *bool `json:"x509_svid_profile"`
		} `json:"signer"`
		Metrics struct {
			Insecure *bool `json:"insecure"`
		} `json:"metrics"`
		Audit struct {
			Enabled *bool `json:"enabled"`
		} `json:"audit"`
	}
	if err := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096).Decode(&values); err != nil {
		t.Fatalf("decoding %s: %v", path, err)
	}

	cases := []struct {
		value  string
		got    *bool
		binary bool
	}{
		{"signer.enable_annotation_interpolation", values.Signer.EnableAnnotationInterpolation, defaultEnableAnnotationInterpolation},
		{"signer.allow_unverified_identities", values.Signer.AllowUnverifiedIdentities, defaultAllowUnverifiedIdentities},
		{"signer.allow_pod_annotations", values.Signer.AllowPodAnnotations, defaultAllowPodAnnotations},
		// metrics.insecure is the inverse of --metrics-secure.
		{"metrics.insecure", values.Metrics.Insecure, !defaultMetricsSecure},
		{"audit.enabled", values.Audit.Enabled, defaultAuditEnabled},
	}
	// signer.require_namespaced_identities is deliberately not set in values.yaml
	// (an explicit null must reach the template); the chart treats the missing
	// key as false, the binary default.
	if values.Signer.RequireNamespacedIdentities != nil {
		t.Errorf("%s sets signer.require_namespaced_identities; keep it as a comment", path)
	}
	if defaultRequireNamespacedIdentities {
		t.Error("defaultRequireNamespacedIdentities is true, but the chart treats a missing key as false")
	}
	// signer.x509_svid_profile follows the same rule (ADR-0010).
	if values.Signer.X509SVIDProfile != nil {
		t.Errorf("%s sets signer.x509_svid_profile; keep it as a comment", path)
	}
	if defaultX509SVIDProfile {
		t.Error("defaultX509SVIDProfile is true, but the chart treats a missing key as false")
	}
	for _, tc := range cases {
		if tc.got == nil {
			t.Errorf("%s does not set %s; the chart would fall back to the Go zero value", path, tc.value)
			continue
		}
		if *tc.got != tc.binary {
			t.Errorf("chart %s = %t, binary default = %t; the two must agree", tc.value, *tc.got, tc.binary)
		}
	}
}

// Flag defaults are registered on a private FlagSet here, so the shipped
// defaults and the help text are asserted against the real registration
// rather than against a side-channel constant.
func TestRegisterFlagsDefaults(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	f := registerFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("Parse: %v", err)
	}

	defaults := []struct {
		flag string
		got  bool
		want bool
	}{
		{"enable-annotation-interpolation", f.certOpts.EnableInterpolation, defaultEnableAnnotationInterpolation},
		{"allow-unverified-identities", f.certOpts.AllowUnverifiedIdentities, defaultAllowUnverifiedIdentities},
		{"metrics-secure", f.manager.metricsSecure, defaultMetricsSecure},
		{"allow-pod-annotations", f.certOpts.AllowPodAnnotations, defaultAllowPodAnnotations},
		// Kubelet CSR SANs are opt-in.
		{"honor-csr-sans", f.certOpts.HonorCSRSANs, false},
		// Opt-in until 4.0.0 (ADR-0008).
		{"require-namespaced-identities", f.certOpts.RequireNamespacedIdentities, defaultRequireNamespacedIdentities},
		// Opt-in (ADR-0010).
		{"x509-svid-profile", f.certOpts.X509SVIDProfile, defaultX509SVIDProfile},
		{"audit-enabled", f.auditEnabled, defaultAuditEnabled},
		// Raw supplied values are opt-in: by default a record names the keys only.
		{"audit-record-supplied-values", f.audit.RecordSuppliedValues, false},
	}
	if f.certOpts.ClusterFQDN != podcertificate.DefaultClusterFQDN {
		t.Errorf("--cluster-fqdn defaults to %q, want %q", f.certOpts.ClusterFQDN, podcertificate.DefaultClusterFQDN)
	}
	for _, d := range defaults {
		if d.got != d.want {
			t.Errorf("--%s defaults to %t, want %t", d.flag, d.got, d.want)
		}
	}
	if !defaultAuditEnabled {
		t.Error("defaultAuditEnabled = false, want true: the issuance audit record ships on")
	}
	auditDefaults := audit.DefaultOptions()
	limits := []struct {
		flag      string
		got, want int
	}{
		{"audit-max-copied-keys", f.audit.MaxCopiedKeys, auditDefaults.MaxCopiedKeys},
		{"audit-max-value-length", f.audit.MaxValueLength, auditDefaults.MaxValueLength},
		{"audit-max-record-bytes", f.audit.MaxRecordBytes, auditDefaults.MaxRecordBytes},
	}
	for _, l := range limits {
		if l.got != l.want {
			t.Errorf("--%s defaults to %d, want %d", l.flag, l.got, l.want)
		}
	}
	if f.audit.PodLabels != nil || f.audit.PodAnnotations != nil {
		t.Errorf("--audit-pod-labels and --audit-pod-annotations default to %q and %q, want both empty",
			f.audit.PodLabels, f.audit.PodAnnotations)
	}

	// Leader election has used a Lease for as long as the chart has granted
	// coordination.k8s.io RBAC; help text naming a ConfigMap sends an operator
	// debugging a stuck election to the wrong object.
	help := fs.Lookup("leader-election-id").Usage
	if !strings.Contains(help, "Lease") || strings.Contains(strings.ToLower(help), "configmap") {
		t.Errorf("--leader-election-id help = %q, want it to name the Lease", help)
	}
}

// parseFlags registers every flag on a private FlagSet, parses args and sets
// a signer name, so validateFlags sees what the binary would see.
func parseFlags(t *testing.T, args ...string) *flags {
	t.Helper()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	f := registerFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("Parse(%q) = %v", args, err)
	}
	if f.signerName == "" {
		f.signerName = "example.org/signer"
	}
	return f
}

// The comma-separated lists replace the default on each use, and an empty
// value is an empty list. The chart renders --audit-pod-labels= by default,
// so an empty value that became one empty entry would stop a default install.
func TestAuditListFlagsParse(t *testing.T) {
	cases := []struct {
		name            string
		args            []string
		wantLabels      []string
		wantAnnotations []string
	}{
		{"empty values", []string{"--audit-pod-labels=", "--audit-pod-annotations="}, nil, nil},
		{"lists", []string{"--audit-pod-labels=team,app.kubernetes.io/*", "--audit-pod-annotations=a/b"},
			[]string{"team", "app.kubernetes.io/*"}, []string{"a/b"}},
		{"last use wins", []string{"--audit-pod-labels=a", "--audit-pod-labels=b,c"}, []string{"b", "c"}, nil},
		{"spaces and empty entries", []string{"--audit-pod-labels= team, app ,,", "--audit-pod-annotations= , "},
			[]string{"team", "app"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := parseFlags(t, tc.args...)
			if !slices.Equal(f.audit.PodLabels, tc.wantLabels) {
				t.Errorf("pod labels = %q, want %q", f.audit.PodLabels, tc.wantLabels)
			}
			if !slices.Equal(f.audit.PodAnnotations, tc.wantAnnotations) {
				t.Errorf("pod annotations = %q, want %q", f.audit.PodAnnotations, tc.wantAnnotations)
			}
			if err := validateFlags(f); err != nil {
				t.Errorf("validateFlags(%q) = %v, want nil", tc.args, err)
			}
		})
	}
}

// An invalid audit option must stop the binary before it connects to the API
// server, the same as an invalid --cluster-fqdn.
func TestValidateFlagsRejectsInvalidAuditOptions(t *testing.T) {
	for _, arg := range []string{
		"--audit-max-copied-keys=0",
		"--audit-pod-annotations=*",
		"--audit-pod-labels=a*b",
		"--audit-max-value-length=4097",
		"--audit-max-record-bytes=4095",
	} {
		t.Run(arg, func(t *testing.T) {
			if err := validateFlags(parseFlags(t, arg)); err == nil {
				t.Errorf("validateFlags(%s) = nil, want an error", arg)
			}
		})
	}
}

// With audit off, the audit options are not read, so they cannot stop the
// binary.
func TestValidateFlagsIgnoresAuditOptionsWhenDisabled(t *testing.T) {
	f := parseFlags(t, "--audit-enabled=false", "--audit-max-copied-keys=0", "--audit-pod-annotations=*")
	if err := validateFlags(f); err != nil {
		t.Errorf("validateFlags() = %v, want nil while audit is disabled", err)
	}
}

// Audit off must hand the reconciler the untyped nil recorder. A nil
// *audit.WriterSink inside the interface is not == nil and would turn audit
// on with a nil sink.
func TestNewAuditRecorderDisabledReturnsNil(t *testing.T) {
	f := parseFlags(t, "--audit-enabled=false")
	recorder, builder, closeAudit, err := newAuditRecorder(f, io.Discard, logr.Discard())
	if err != nil {
		t.Fatalf("newAuditRecorder() error = %v", err)
	}
	if recorder != nil || builder != nil {
		t.Errorf("newAuditRecorder() = (%#v, %v), want (nil, nil) while audit is disabled", recorder, builder)
	}
	closeAudit()
}

// Audit on returns a recorder that writes one line for each record to the
// writer, and its builder. The close function stops the recorder: a record
// after it is not written.
func TestNewAuditRecorderEnabled(t *testing.T) {
	f := parseFlags(t)
	var out bytes.Buffer
	recorder, builder, closeAudit, err := newAuditRecorder(f, &out, logr.Discard())
	if err != nil {
		t.Fatalf("newAuditRecorder() error = %v", err)
	}
	if recorder == nil || builder == nil {
		t.Fatalf("newAuditRecorder() = (%v, %v), want both set while audit is enabled", recorder, builder)
	}

	// Record returns after the write, so out is safe to read here.
	recorder.Record(context.Background(), audit.Record{Event: audit.EventPublished})
	written := out.String()
	if strings.Count(written, "\n") != 1 || !strings.Contains(written, string(audit.EventPublished)) {
		t.Fatalf("written = %q, want one line with the record", written)
	}

	closeAudit()
	recorder.Record(context.Background(), audit.Record{Event: audit.EventPublished})
	if out.String() != written {
		t.Errorf("a record after close wrote %q, want nothing", strings.TrimPrefix(out.String(), written))
	}
}

// captureSetupLog replaces setupLog for the test and returns the lines it
// writes.
func captureSetupLog(t *testing.T) *[]string {
	t.Helper()
	var lines []string
	saved := setupLog
	setupLog = funcr.New(func(prefix, args string) { lines = append(lines, prefix+" "+args) }, funcr.Options{})
	t.Cleanup(func() { setupLog = saved })
	return &lines
}

// The controller does not start with both identity flags on, and the error
// names both flags.
func TestValidateFlagsRejectsUnverifiedWithNamespaced(t *testing.T) {
	f := &flags{signerName: "example.org/signer", certOpts: podcertificate.Options{
		ClusterFQDN: podcertificate.DefaultClusterFQDN, AllowUnverifiedIdentities: true, RequireNamespacedIdentities: true}}
	err := validateFlags(f)
	if err == nil {
		t.Fatal("validateFlags() error = nil, want a refusal")
	}
	for _, want := range []string{"--require-namespaced-identities", "--allow-unverified-identities", "cannot both be on"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("validateFlags() error = %q, want it to contain %q", err, want)
		}
	}
}

// The startup warnings: a cluster FQDN that ends in "pod" or "svc" without the
// flag, and the 4.0.0 conflict for an installation with the escape hatch on.
func TestValidateFlagsStartupWarnings(t *testing.T) {
	cases := []struct {
		name string
		opts podcertificate.Options
		want []string
	}{
		{"default", podcertificate.Options{ClusterFQDN: "cluster.local"}, nil},
		{"overlapping FQDN", podcertificate.Options{ClusterFQDN: "example.svc"}, []string{`ends in a \"pod\" or \"svc\" label`}},
		{"escape hatch", podcertificate.Options{ClusterFQDN: "cluster.local", AllowUnverifiedIdentities: true},
			[]string{"set --require-namespaced-identities=false explicitly"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := captureSetupLog(t)
			if err := validateFlags(&flags{signerName: "example.org/signer", certOpts: tc.opts}); err != nil {
				t.Fatalf("validateFlags() error = %v, want nil", err)
			}
			if len(*lines) != len(tc.want) {
				t.Fatalf("setup log = %q, want %d warning line(s)", *lines, len(tc.want))
			}
			for i, want := range tc.want {
				if !strings.Contains((*lines)[i], want) {
					t.Errorf("setup log line %q, want it to contain %q", (*lines)[i], want)
				}
			}
		})
	}
}

// The start warnings go through the logger that --zap-log-level configures,
// parsed by the controller-runtime flag binding as main parses it. They are
// visible at debug, info and error, hidden at panic, and "warn" is not an
// accepted value.
func TestStartWarningsThroughTheLogLevelFlag(t *testing.T) {
	cases := []struct {
		level   string
		visible bool
	}{
		{"debug", true},
		{"info", true},
		{"error", true},
		{"panic", false},
	}
	for _, tc := range cases {
		t.Run(tc.level, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			opts := zap.Options{}
			opts.BindFlags(fs)
			if err := fs.Parse([]string{"--zap-log-level=" + tc.level}); err != nil {
				t.Fatalf("parse --zap-log-level=%s: %v", tc.level, err)
			}
			var buf bytes.Buffer
			saved := setupLog
			setupLog = zap.New(zap.UseFlagOptions(&opts), zap.WriteTo(&buf))
			t.Cleanup(func() { setupLog = saved })

			if err := validateFlags(&flags{signerName: "example.org/signer",
				certOpts: podcertificate.Options{ClusterFQDN: "example.svc"}}); err != nil {
				t.Fatalf("validateFlags: %v", err)
			}
			if got := strings.Contains(buf.String(), "warning: the cluster FQDN ends"); got != tc.visible {
				t.Errorf("start warning visible = %v at --zap-log-level=%s, want %v; log = %q", got, tc.level, tc.visible, buf.String())
			}
		})
	}

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	opts := zap.Options{}
	opts.BindFlags(fs)
	if err := fs.Parse([]string{"--zap-log-level=warn"}); err == nil {
		t.Error("--zap-log-level=warn parsed, want an error: it is not an accepted level")
	}
}

// --trust-domain is unset by default, so the SPIFFE IDs keep the cluster FQDN.
// A set value reaches the certificate options.
func TestTrustDomainFlag(t *testing.T) {
	f := parseFlags(t)
	if f.certOpts.TrustDomain != "" {
		t.Errorf("--trust-domain defaults to %q, want unset", f.certOpts.TrustDomain)
	}
	if err := validateFlags(f); err != nil {
		t.Errorf("validateFlags(no --trust-domain) = %v, want nil", err)
	}
	f = parseFlags(t, "--cluster-fqdn=e2e.internal", "--trust-domain=corp.example")
	if f.certOpts.TrustDomain != "corp.example" || f.certOpts.ClusterFQDN != "e2e.internal" {
		t.Errorf("certOpts = %+v, want trust domain corp.example and cluster FQDN e2e.internal", f.certOpts)
	}
	if err := validateFlags(f); err != nil {
		t.Errorf("validateFlags(--trust-domain=corp.example) = %v, want nil", err)
	}
}

// An explicit empty --trust-domain fails startup, as an empty --cluster-fqdn
// does: the operator set it, and a silent fallback to the cluster FQDN would
// issue IDs that the operator did not ask for.
func TestValidateFlagsRejectsEmptyTrustDomain(t *testing.T) {
	f := parseFlags(t, "--trust-domain=")
	err := validateFlags(f)
	if err == nil || !strings.Contains(err.Error(), "--trust-domain") {
		t.Fatalf("validateFlags(--trust-domain=) = %v, want an error that names the flag", err)
	}
}

// An invalid trust domain fails startup and the error names the value.
func TestValidateFlagsRejectsInvalidTrustDomain(t *testing.T) {
	for _, td := range []string{"Corp.example", "spiffe://corp.example", "corp.example:443", "corp example", strings.Repeat("a", 256)} {
		t.Run(td[:min(len(td), 20)], func(t *testing.T) {
			err := validateFlags(parseFlags(t, "--trust-domain="+td))
			if err == nil || !strings.Contains(err.Error(), "trust domain") {
				t.Fatalf("validateFlags(--trust-domain=%q) = %v, want a trust domain error", td, err)
			}
		})
	}
}

// --trust-domain and --allow-unverified-identities cannot both be set.
func TestValidateFlagsRejectsTrustDomainWithUnverified(t *testing.T) {
	err := validateFlags(parseFlags(t, "--trust-domain=corp.example", "--allow-unverified-identities=true"))
	if err == nil {
		t.Fatal("validateFlags() = nil, want a refusal")
	}
	for _, want := range []string{"--trust-domain", "--allow-unverified-identities"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("validateFlags() error = %q, want it to contain %q", err, want)
		}
	}
}

// --x509-svid-profile is off by default. A set value reaches the certificate
// options, alone and with --require-namespaced-identities and --trust-domain.
func TestX509SVIDProfileFlag(t *testing.T) {
	if f := parseFlags(t); f.certOpts.X509SVIDProfile {
		t.Error("--x509-svid-profile defaults to true, want false")
	}
	for _, args := range [][]string{
		{"--x509-svid-profile"},
		{"--x509-svid-profile=true", "--require-namespaced-identities=true"},
		{"--x509-svid-profile=true", "--trust-domain=corp.example"},
	} {
		f := parseFlags(t, args...)
		if !f.certOpts.X509SVIDProfile {
			t.Errorf("%v: X509SVIDProfile = false, want true", args)
		}
		if err := validateFlags(f); err != nil {
			t.Errorf("validateFlags(%v) = %v, want nil", args, err)
		}
	}
}

// --x509-svid-profile and --allow-unverified-identities cannot both be on,
// and the error names both flags.
func TestValidateFlagsRejectsX509SVIDProfileWithUnverified(t *testing.T) {
	err := validateFlags(parseFlags(t, "--x509-svid-profile=true", "--allow-unverified-identities=true"))
	if err == nil {
		t.Fatal("validateFlags() = nil, want a refusal")
	}
	for _, want := range []string{"--x509-svid-profile", "--allow-unverified-identities"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("validateFlags() error = %q, want it to contain %q", err, want)
		}
	}
}
