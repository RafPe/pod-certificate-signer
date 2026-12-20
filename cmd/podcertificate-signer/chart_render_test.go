package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/audit"
)

// repoRoot returns the repository root, located relative to this source file
// so the chart tests work from any working directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// chartDir returns the path of the Helm chart under test.
func chartDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "charts", "pod-certificate-signer")
}

// helmCommand builds a helm invocation. It prefers a helm on PATH and
// otherwise runs the one pinned in internal/tools/go.mod through `go tool`,
// so the chart contract is checked on every run - including CI runners that
// have Go but no helm - rather than skipped wherever helm happens to be
// missing.
func helmCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	if helm, err := exec.LookPath("helm"); err == nil {
		return exec.Command(helm, args...)
	}
	toolsMod := filepath.Join(repoRoot(t), "internal", "tools", "go.mod")
	return exec.Command("go", append([]string{"tool", "-modfile", toolsMod, "helm"}, args...)...)
}

// renderChartResult runs `helm template` on the chart with the values the
// chart requires plus any extra --set values, and returns the rendered
// manifests together with the command's error, for tests that expect a
// render to fail.
func renderChartResult(t *testing.T, values ...string) (string, error) {
	t.Helper()
	args := make([]string, 0, 11+2*len(values))
	args = append(args,
		"template", "test", chartDir(t),
		"--namespace", "pcs-system",
		"--kube-version", "1.37.0",
		// A CA source is required (the chart fails fast otherwise).
		"--set", "signer.ca.secretRef.name=test-ca",
		"--set", "signer.name=example.org/signer",
	)
	args = append(args, setArgs(values)...)
	out, err := helmCommand(t, args...).CombinedOutput()
	return string(out), err
}

// renderChart is renderChartResult for tests that expect the render to
// succeed: a failed render fails the test.
func renderChart(t *testing.T, values ...string) string {
	t.Helper()
	out, err := renderChartResult(t, values...)
	if err != nil {
		t.Fatalf("helm template failed: %v\n%s", err, out)
	}
	return out
}

// The rendered Deployment must pass --cluster-fqdn and
// --health-probe-bind-address to the manager, so the corresponding chart
// values actually reach the controller instead of silently falling back to the
// binary defaults.
func TestDeploymentRendersConfiguredFlags(t *testing.T) {
	out := renderChart(t)
	for _, want := range []string{"--cluster-fqdn=", "--health-probe-bind-address="} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered Deployment is missing flag %q", want)
		}
	}
}

// TestDeploymentRendersAllowUnverifiedIdentities guards the Helm escape hatch
// for the identity-constraint default: the chart must expose
// --allow-unverified-identities so operators can opt out via values instead of
// hand-editing the container command.
func TestDeploymentRendersAllowUnverifiedIdentities(t *testing.T) {
	out := renderChart(t)
	if !strings.Contains(out, "--allow-unverified-identities=") {
		t.Fatalf("rendered deployment is missing the --allow-unverified-identities flag; the escape hatch is not wired into the chart:\n%s", out)
	}
}

// TestDeploymentRendersRequireCAHistory guards the switch that decides what an
// absent ClusterTrustBundle means. It ships off, because a first install has no
// bundle yet, and it is worth nothing unless an operator can turn it on through
// values: an installation whose bundle is deleted loses its previous-CA history
// permanently on the next restart, and this flag is what turns that into a
// startup failure instead.
func TestDeploymentRendersRequireCAHistory(t *testing.T) {
	if out := renderChart(t); !strings.Contains(out, "--require-ca-history=false") {
		t.Errorf("rendered Deployment does not carry --require-ca-history=false by default:\n%s", out)
	}

	out := renderChart(t, "signer.require_ca_history=true")
	if !strings.Contains(out, "--require-ca-history=true") {
		t.Errorf("signer.require_ca_history=true did not reach the controller flag:\n%s", out)
	}
}

// setArgs turns test values into helm arguments. A value with the prefix
// "string:" is passed with --set-string, so a test can give a value as a
// string, as a values file with quotes does.
func setArgs(values []string) []string {
	args := make([]string, 0, 2*len(values))
	for _, value := range values {
		if v, ok := strings.CutPrefix(value, "string:"); ok {
			args = append(args, "--set-string", v)
			continue
		}
		args = append(args, "--set", value)
	}
	return args
}

// namespacedFlagRenders are the expectations for signer.require_namespaced_identities.
// The chart renders the flag only when the value is true, as Go
// strconv.ParseBool reads it. A false or missing value renders no argument, so
// the arguments equal those of chart 3.2.0 and a 3.2.0 image still starts.
var namespacedFlagRenders = []struct {
	name   string
	values []string
	want   bool
}{
	{"key missing", nil, false},
	{"bool false", []string{"signer.require_namespaced_identities=false"}, false},
	{"bool true", []string{"signer.require_namespaced_identities=true"}, true},
	{"string false", []string{"string:signer.require_namespaced_identities=false"}, false},
	{"string true", []string{"string:signer.require_namespaced_identities=true"}, true},
	{"string True", []string{"string:signer.require_namespaced_identities=True"}, true},
}

func checkNamespacedFlag(t *testing.T, out string, want bool) {
	t.Helper()
	has := strings.Contains(out, "- --require-namespaced-identities=true\n")
	if has != want {
		t.Errorf("rendered --require-namespaced-identities=true = %v, want %v:\n%s", has, want, out)
	}
	if strings.Contains(out, "--require-namespaced-identities=false") || strings.Contains(out, "--require-namespaced-identities=\n") {
		t.Errorf("rendered Deployment carries a false or empty --require-namespaced-identities argument:\n%s", out)
	}
}

// TestDeploymentRendersRequireNamespacedIdentities checks that the chart value
// reaches the controller flag only when it is true (ADR-0008).
func TestDeploymentRendersRequireNamespacedIdentities(t *testing.T) {
	for _, tc := range namespacedFlagRenders {
		t.Run(tc.name, func(t *testing.T) {
			checkNamespacedFlag(t, renderChart(t, tc.values...), tc.want)
		})
	}
}

const (
	allowKey  = "signer.allow_unverified_identities"
	strictKey = "signer.require_namespaced_identities"
)

// The chart defaults do not set signer.require_namespaced_identities, so the
// chart sees what a release upgraded from 3.2.0 with --reuse-values sees: no
// key. Then no argument is rendered. With a default in values.yaml, Helm would
// drop an explicit null instead of passing it to the template.
func TestChartDefaultsDoNotSetRequireNamespacedIdentities(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(chartDir(t), "values.yaml"))
	if err != nil {
		t.Fatalf("read values.yaml: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "require_namespaced_identities:") {
			t.Fatalf("values.yaml sets require_namespaced_identities (%q); keep it as a comment only", line)
		}
	}
	checkNamespacedFlag(t, renderChart(t), false)
}

// An explicit null fails the render, from --set and from a values file.
func TestChartRejectsNullRequireNamespacedIdentities(t *testing.T) {
	file := filepath.Join(t.TempDir(), "null.yaml")
	if err := os.WriteFile(file, []byte("signer:\n  require_namespaced_identities: null\n"), 0o600); err != nil {
		t.Fatalf("write values: %v", err)
	}
	for name, extra := range map[string][]string{
		"set":  {"--set", strictKey + "=null"},
		"file": {"-f", file},
	} {
		t.Run(name, func(t *testing.T) {
			args := append([]string{"template", "test", chartDir(t), "--namespace", "pcs-system", "--kube-version", "1.37.0",
				"--set", "signer.ca.secretRef.name=test-ca", "--set", "signer.name=example.org/signer"}, extra...)
			out, err := helmCommand(t, args...).CombinedOutput()
			if err == nil {
				t.Fatalf("helm template succeeded for an explicit null, want a failure:\n%s", out)
			}
			if !strings.Contains(string(out), strictKey+` must be true or false (a Go boolean spelling), got "null"`) {
				t.Errorf("helm template output = %q, want the null refusal that names %s", out, strictKey)
			}
		})
	}
}

// The chart refuses both identity values true, as the controller refuses both
// flags. It reads each value as the binary reads the rendered flag, so a
// string "false" does not count as true. The existing
// --allow-unverified-identities argument renders the value as chart 3.2.0 did.
func TestChartIdentityFlagConflict(t *testing.T) {
	cases := []struct {
		name       string
		values     []string
		wantFail   bool
		wantAllow  string
		wantStrict bool
	}{
		{"both bool true", []string{allowKey + "=true", strictKey + "=true"}, true, "", false},
		{"both string true", []string{"string:" + allowKey + "=true", "string:" + strictKey + "=true"}, true, "", false},
		{"allow string false, strict true", []string{"string:" + allowKey + "=false", strictKey + "=true"},
			false, "--allow-unverified-identities=false", true},
		{"allow true, strict string false", []string{allowKey + "=true", "string:" + strictKey + "=false"},
			false, "--allow-unverified-identities=true", false},
		{"allow string true, strict off", []string{"string:" + allowKey + "=true"}, false, "--allow-unverified-identities=true", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChartResult(t, tc.values...)
			if tc.wantFail {
				if err == nil || !strings.Contains(out, "cannot both be true") {
					t.Fatalf("helm template error = %v, want the conflict failure:\n%s", err, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, out)
			}
			if !strings.Contains(out, "- "+tc.wantAllow+"\n") {
				t.Errorf("rendered Deployment does not carry %q:\n%s", tc.wantAllow, out)
			}
			checkNamespacedFlag(t, out, tc.wantStrict)
		})
	}
}

// TestSecureMetricsRBAC guards the RBAC controller-runtime's metrics auth filter
// depends on: the controller ServiceAccount must be able to create TokenReviews
// (to authenticate the scraper's bearer token) and SubjectAccessReviews (to
// authorize it). Without these the secured endpoint fails every scrape closed.
func TestSecureMetricsRBAC(t *testing.T) {
	out := renderChart(t)
	for _, want := range []string{"tokenreviews", "subjectaccessreviews"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered ClusterRole is missing %q, required by the metrics authn/authz filter:\n%s", want, out)
		}
	}
}

// TestDeploymentRendersMetricsSecureFlag guards that the secure-by-default
// metrics endpoint is wired through the chart and that the metrics.insecure
// escape hatch flips the flag, so operators opt out via values rather than by
// hand-editing the container command.
func TestDeploymentRendersMetricsSecureFlag(t *testing.T) {
	secure := renderChart(t)
	if !strings.Contains(secure, "--metrics-secure=true") {
		t.Errorf("rendered Deployment must carry --metrics-secure=true by default:\n%s", secure)
	}

	insecure := renderChart(t, "metrics.insecure=true")
	if !strings.Contains(insecure, "--metrics-secure=false") {
		t.Errorf("metrics.insecure=true must render --metrics-secure=false:\n%s", insecure)
	}
}

// TestMetricsReaderClusterRoleRendered guards that the chart ships a
// metrics-reader ClusterRole granting GET on the /metrics nonResourceURL, which
// is what a Prometheus ServiceAccount must be bound to in order to scrape the
// now-authorized endpoint.
func TestMetricsReaderClusterRoleRendered(t *testing.T) {
	out := renderChart(t)
	if !strings.Contains(out, "metrics-reader") {
		t.Errorf("rendered manifests are missing the metrics-reader ClusterRole for scrapers:\n%s", out)
	}
	if !strings.Contains(out, "/metrics") {
		t.Errorf("metrics-reader ClusterRole must grant the /metrics nonResourceURL:\n%s", out)
	}
}

// TestNetworkPolicyOptional guards the optional metrics NetworkPolicy: absent by
// default, rendered when metrics.networkPolicy.enabled is set.
func TestNetworkPolicyOptional(t *testing.T) {
	if def := renderChart(t); strings.Contains(def, "kind: NetworkPolicy") {
		t.Errorf("NetworkPolicy must not render by default:\n%s", def)
	}
	on := renderChart(t, "metrics.networkPolicy.enabled=true")
	if !strings.Contains(on, "kind: NetworkPolicy") {
		t.Errorf("metrics.networkPolicy.enabled=true must render a NetworkPolicy:\n%s", on)
	}
	// The policy selects the controller pods for Ingress, which denies all
	// unlisted traffic - so it must keep the health/probe port open alongside
	// the restricted metrics port, or the kubelet probes get black-holed.
	for _, want := range []string{"port: http", "port: metrics"} {
		if !strings.Contains(on, want) {
			t.Errorf("NetworkPolicy must keep %q reachable; missing from:\n%s", want, on)
		}
	}
}

func TestDNSSANAdmissionPolicyDisabledByDefault(t *testing.T) {
	out := renderChart(t)
	if strings.Contains(out, "kind: ValidatingAdmissionPolicy") {
		t.Fatalf("renderChart() contains admission policy while disabled by default:\n%s", out)
	}
}

func TestDNSSANAdmissionPolicyRendersIndependently(t *testing.T) {
	out := renderChart(t,
		"admissionPolicies.dnsSANValidation.enabled=true",
		"admissionPolicies.dnsSANValidation.validationActions={Warn,Audit}",
		"admissionPolicies.dnsSANValidation.namespaceSelector.matchLabels.policy=enabled",
		"admissionPolicies.dnsSANValidation.objectSelector.matchLabels.certificate=required",
	)

	wants := []string{
		"kind: ValidatingAdmissionPolicy\n",
		"kind: ValidatingAdmissionPolicyBinding\n",
		"name: test-pod-certificate-signer-dns-san-validation",
		"podcertificate-signer.io/policy: dns-san-validation",
		"validationActions:\n    - Warn\n    - Audit",
		"policy: enabled",
		"certificate: required",
		"example.org/signer-san",
		"cluster.local",
		"format.dns1123Subdomain",
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("renderChart() output does not contain %q:\n%s", want, out)
		}
	}
}

func TestDNSSANAdmissionPolicyRejectsInvalidActions(t *testing.T) {
	tests := []struct {
		name   string
		action string
	}{
		{name: "unknown action", action: "Block"},
		{name: "deny and warn", action: "{Deny,Warn}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := renderChartResult(t,
				"admissionPolicies.dnsSANValidation.enabled=true",
				"admissionPolicies.dnsSANValidation.validationActions="+tt.action,
			)
			if err == nil {
				t.Fatalf("renderChart(validationActions=%s) error = nil, want schema rejection\n%s", tt.action, out)
			}
		})
	}
}

// TestDeploymentRendersInterpolationEnabledByDefault guards both directions of
// the chart's interpolation default (issue #87): an unmodified install must
// render the flag on, and setting the value to false must still render the
// opt-out rather than dropping the flag - the template writes it
// unconditionally, and a switch to a `{{- if }}` guard would silently restore
// the binary default instead of disabling interpolation.
func TestDeploymentRendersInterpolationEnabledByDefault(t *testing.T) {
	if got := renderChart(t); !strings.Contains(got, "--enable-annotation-interpolation=true") {
		t.Errorf("rendered Deployment does not carry --enable-annotation-interpolation=true; "+
			"the chart default must match the binary default:\n%s", got)
	}

	got := renderChart(t, "signer.enable_annotation_interpolation=false")
	if !strings.Contains(got, "--enable-annotation-interpolation=false") {
		t.Errorf("rendered Deployment does not carry --enable-annotation-interpolation=false when the "+
			"value is set to false; the opt-out does not reach the controller:\n%s", got)
	}
}

// renderedAuditArgs returns the --audit-* container arguments of a rendered
// chart, in order, with any YAML double quotes removed.
func renderedAuditArgs(t *testing.T, out string) []string {
	t.Helper()
	var args []string
	for _, line := range strings.Split(out, "\n") {
		arg, ok := strings.CutPrefix(strings.TrimSpace(line), "- ")
		if !ok {
			continue
		}
		if strings.HasPrefix(arg, `"`) {
			unquoted, err := strconv.Unquote(arg)
			if err != nil {
				t.Fatalf("strconv.Unquote(%s) = %v", arg, err)
			}
			arg = unquoted
		}
		if strings.HasPrefix(arg, "--audit-") {
			args = append(args, arg)
		}
	}
	return args
}

// The audit values reach the controller as flags. Every flag is rendered on
// every install, so a value set to its default still overrides a changed
// binary default. The rendered arguments must parse and pass validateFlags,
// which proves that the chart and the binary agree without a cluster.
func TestDeploymentRendersAuditFlags(t *testing.T) {
	defaults := audit.DefaultOptions()
	cases := []struct {
		name   string
		values []string
		want   []string
	}{
		{"defaults", nil, []string{
			"--audit-enabled=true",
			"--audit-pod-labels=",
			"--audit-pod-annotations=",
			fmt.Sprintf("--audit-max-copied-keys=%d", defaults.MaxCopiedKeys),
			fmt.Sprintf("--audit-max-value-length=%d", defaults.MaxValueLength),
			fmt.Sprintf("--audit-max-record-bytes=%d", defaults.MaxRecordBytes),
			"--audit-record-supplied-values=false",
		}},
		{"non-default", []string{
			"audit.enabled=false",
			"audit.pod_labels={team,app.kubernetes.io/*}",
			"audit.pod_annotations={example.org/owner}",
			"audit.max_copied_keys=8",
			"audit.max_value_length=64",
			"audit.max_record_bytes=4096",
			"audit.record_supplied_values=true",
		}, []string{
			"--audit-enabled=false",
			"--audit-pod-labels=team,app.kubernetes.io/*",
			"--audit-pod-annotations=example.org/owner",
			"--audit-max-copied-keys=8",
			"--audit-max-value-length=64",
			"--audit-max-record-bytes=4096",
			"--audit-record-supplied-values=true",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := renderedAuditArgs(t, renderChart(t, tc.values...))
			if strings.Join(got, " ") != strings.Join(tc.want, " ") {
				t.Fatalf("rendered audit args = %q, want %q", got, tc.want)
			}

			f := parseFlags(t, got...)
			// Audit on in both cases, so validateFlags checks every option.
			f.auditEnabled = true
			if err := validateFlags(f); err != nil {
				t.Errorf("validateFlags(%q) = %v, want nil", got, err)
			}
		})
	}
}

// The schema rejects an audit value the binary would reject, so helm fails
// before the install instead of the controller failing at startup.
func TestAuditValuesSchemaRejectsInvalidValues(t *testing.T) {
	cases := []struct {
		value string
		key   string
	}{
		{"audit.max_copied_keys=0", "max_copied_keys"},
		{"audit.max_copied_keys=257", "max_copied_keys"},
		{"audit.max_value_length=0", "max_value_length"},
		{"audit.max_value_length=4097", "max_value_length"},
		{"audit.max_record_bytes=4095", "max_record_bytes"},
		{"audit.max_record_bytes=262145", "max_record_bytes"},
		{"audit.pod_labels={a*b}", "pod_labels"},
		{"audit.pod_labels={a\\,b}", "pod_labels"},
		{"audit.pod_annotations={*}", "pod_annotations"},
		// The flag parser trims spaces, so " *" would become the bare "*"
		// that the signer rejects at startup.
		{"audit.pod_annotations={ *}", "pod_annotations"},
		{"audit.pod_annotations={* }", "pod_annotations"},
		// The flag parser ignores an entry that is only spaces without a message.
		{"audit.pod_labels={  }", "pod_labels"},
		{"audit.pod_labels={ team}", "pod_labels"},
		{"audit.maxCopiedKeys=8", "maxCopiedKeys"},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			out, err := renderChartResult(t, tc.value)
			if err == nil {
				t.Fatalf("helm template --set %s succeeded, want a schema error:\n%s", tc.value, out)
			}
			if !strings.Contains(out, "schema") || !strings.Contains(out, tc.key) {
				t.Errorf("helm template --set %s failed with %q, want a schema error that names %s", tc.value, out, tc.key)
			}
		})
	}
}

// The schema accepts every entry format that the signer accepts: an exact
// key, a prefix that ends in "*" and, for labels only, the bare "*".
func TestAuditValuesSchemaAcceptsValidKeyLists(t *testing.T) {
	for _, value := range []string{
		"audit.pod_labels={*}",
		"audit.pod_labels={team,app.kubernetes.io/*}",
		"audit.pod_annotations={example.com/owner-*}",
	} {
		t.Run(value, func(t *testing.T) {
			renderChart(t, value)
		})
	}
}

// An explicit value of signer.require_namespaced_identities that is not a Go
// boolean spelling fails the render and names the key, so a typo cannot turn
// the flag off without notice. A missing key is not an error (see
// TestDeploymentRendersRequireNamespacedIdentitiesWithoutTheKey).
func TestChartRejectsInvalidRequireNamespacedIdentities(t *testing.T) {
	for _, value := range []string{"TRUEE", "flase", "", "yes", "on"} {
		t.Run(value, func(t *testing.T) {
			out, err := renderChartResult(t, "string:"+strictKey+"="+value)
			if err == nil {
				t.Fatalf("helm template succeeded for %q, want a failure:\n%s", value, out)
			}
			if !strings.Contains(out, strictKey+" must be true or false") {
				t.Errorf("helm template output = %q, want a message that names %s", out, strictKey)
			}
		})
	}
	for _, value := range []string{"1", "t", "T", "TRUE", "true", "True", "0", "f", "F", "FALSE", "false", "False"} {
		t.Run("valid "+value, func(t *testing.T) {
			if out, err := renderChartResult(t, "string:"+strictKey+"="+value); err != nil {
				t.Fatalf("helm template failed for %q: %v\n%s", value, err, out)
			}
		})
	}
}

// renderedCommand decodes the rendered Deployment and returns the command of
// its container, as the kubelet passes it to the binary.
func renderedCommand(t *testing.T, out string) []string {
	t.Helper()
	dec := utilyaml.NewYAMLOrJSONDecoder(strings.NewReader(out), 4096)
	for {
		var d appsv1.Deployment
		if err := dec.Decode(&d); err != nil {
			t.Fatalf("no Deployment in the rendered chart: %v", err)
		}
		if d.Kind == "Deployment" {
			return d.Spec.Template.Spec.Containers[0].Command
		}
	}
}

// The chart accepts exactly the strings that the Go flag accepts for
// --allow-unverified-identities and renders the parsed value. A string with
// whitespace on either side fails the render: the binary rejects it too, so
// the chart must not turn it into a valid argument.
func TestChartParsesAllowUnverifiedIdentities(t *testing.T) {
	values := []string{
		"1", "t", "T", "TRUE", "true", "True", "0", "f", "F", "FALSE", "false", "False",
		" true", "true ", "\ttrue", "true\t", "\u00a0true", "true\u00a0", " false", "false\t",
		"flase", "yes", "on", "TrUe", "1.0", "",
	}
	for _, value := range values {
		t.Run(strconv.Quote(value), func(t *testing.T) {
			want, parseErr := strconv.ParseBool(value)
			out, err := renderChartResult(t, "string:"+allowKey+"="+value)
			if parseErr != nil {
				if err == nil || !strings.Contains(out, allowKey+" must be true or false") {
					t.Errorf("helm template error = %v, want a refusal that names %s:\n%s", err, allowKey, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, out)
			}
			arg := "--allow-unverified-identities=" + strconv.FormatBool(want)
			if cmd := renderedCommand(t, out); !slices.Contains(cmd, arg) {
				t.Errorf("command %q does not carry %s", cmd, arg)
			}
		})
	}
	// The conflict checks use the parsed value, so every true spelling fails
	// them.
	for _, value := range []string{"True", "1", "t"} {
		for _, other := range []string{"string:" + trustDomainKey + "=corp.example", strictKey + "=true"} {
			out, err := renderChartResult(t, "string:"+allowKey+"="+value, other)
			if err == nil {
				t.Errorf("helm template (%s, allow %q) succeeded, want the conflict failure:\n%s", other, value, out)
			}
		}
	}
}

const trustDomainKey = "signer.trust_domain"

// Without signer.trust_domain the chart renders no --trust-domain argument,
// so a default install renders the same Deployment arguments as before.
// values.yaml keeps the key as a comment only.
func TestChartDefaultsDoNotSetTrustDomain(t *testing.T) {
	if out := renderChart(t); strings.Contains(out, "--trust-domain") {
		t.Fatalf("default render carries --trust-domain:\n%s", out)
	}
	values, err := os.ReadFile(filepath.Join(chartDir(t), "values.yaml"))
	if err != nil {
		t.Fatalf("read values.yaml: %v", err)
	}
	for line := range strings.SplitSeq(string(values), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "trust_domain:") {
			t.Fatalf("values.yaml sets trust_domain (%q); keep it as a comment only", line)
		}
	}
}

// A valid signer.trust_domain renders --trust-domain, and the DNS SAN admission
// policy keeps the cluster FQDN.
func TestChartRendersTrustDomain(t *testing.T) {
	for _, td := range []string{"corp.example", "my_domain", strings.Repeat("a", 255)} {
		t.Run(td[:min(len(td), 20)], func(t *testing.T) {
			out := renderChart(t, "string:"+trustDomainKey+"="+td)
			if !strings.Contains(out, "- --trust-domain="+td+"\n") {
				t.Errorf("rendered Deployment does not carry --trust-domain=%s:\n%s", td, out)
			}
			if !strings.Contains(out, "- --cluster-fqdn=cluster.local\n") {
				t.Errorf("rendered Deployment does not keep --cluster-fqdn=cluster.local:\n%s", out)
			}
		})
	}
	out := renderChart(t, "signer.cluster_fqdn=e2e.internal", "string:"+trustDomainKey+"=corp.example",
		"admissionPolicies.dnsSANValidation.enabled=true")
	dec := utilyaml.NewYAMLOrJSONDecoder(strings.NewReader(out), 4096)
	found := false
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			break
		}
		if doc["kind"] != "ValidatingAdmissionPolicy" {
			continue
		}
		found = true
		policy, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal policy: %v", err)
		}
		if !strings.Contains(string(policy), "e2e.internal") || strings.Contains(string(policy), "corp.example") ||
			strings.Contains(string(policy), "cluster.local") {
			t.Errorf("DNS SAN admission policy must use the cluster FQDN e2e.internal, not the trust domain:\n%s", policy)
		}
	}
	if !found {
		t.Fatalf("no ValidatingAdmissionPolicy in the rendered chart:\n%s", out)
	}
}

// A present signer.trust_domain that is not a valid SPIFFE trust domain fails
// the render and names the key: an empty string, null, a non-string value,
// uppercase, a scheme, a port, whitespace and more than 255 bytes.
func TestChartRejectsInvalidTrustDomain(t *testing.T) {
	cases := map[string]string{
		"empty":        "string:" + trustDomainKey + "=",
		"null":         trustDomainKey + "=null",
		"number":       trustDomainKey + "=123",
		"bool":         trustDomainKey + "=true",
		"uppercase":    "string:" + trustDomainKey + "=Corp.example",
		"scheme":       "string:" + trustDomainKey + "=spiffe://corp.example",
		"port":         "string:" + trustDomainKey + "=corp.example:8443",
		"space":        "string:" + trustDomainKey + "=corp example",
		"too long":     "string:" + trustDomainKey + "=" + strings.Repeat("a", 256),
		"trailing dot": "string:" + trustDomainKey + "=corp.",
		"leading dot":  "string:" + trustDomainKey + "=.corp",
		"two dots":     "string:" + trustDomainKey + "=co..rp",
		"dot only":     "string:" + trustDomainKey + "=.",
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := renderChartResult(t, value)
			if err == nil {
				t.Fatalf("helm template succeeded for %s, want a failure:\n%s", value, out)
			}
			if !strings.Contains(out, trustDomainKey+" must be") {
				t.Errorf("helm template output = %q, want a message that names %s", out, trustDomainKey)
			}
		})
	}
}

// The chart refuses signer.trust_domain with allow_unverified_identities true,
// as the controller refuses both flags. A string "false" is not true.
func TestChartTrustDomainConflictsWithUnverified(t *testing.T) {
	for _, allow := range []string{allowKey + "=true", "string:" + allowKey + "=True"} {
		out, err := renderChartResult(t, "string:"+trustDomainKey+"=corp.example", allow)
		if err == nil || !strings.Contains(out, "cannot be combined") {
			t.Errorf("helm template (%s) error = %v, want the conflict failure:\n%s", allow, err, out)
		}
	}
	out := renderChart(t, "string:"+trustDomainKey+"=corp.example", "string:"+allowKey+"=false")
	if !strings.Contains(out, "- --trust-domain=corp.example\n") {
		t.Errorf("rendered Deployment does not carry --trust-domain:\n%s", out)
	}
}

const profileKey = "signer.x509_svid_profile"

func checkProfileFlag(t *testing.T, out string, want bool) {
	t.Helper()
	has := strings.Contains(out, "- --x509-svid-profile=true\n")
	if has != want {
		t.Errorf("rendered --x509-svid-profile=true = %v, want %v:\n%s", has, want, out)
	}
	if n := strings.Count(out, "--x509-svid-profile"); n > 1 || (n == 1 && !has) {
		t.Errorf("rendered Deployment carries an unexpected --x509-svid-profile argument:\n%s", out)
	}
}

// Without signer.x509_svid_profile the chart renders no --x509-svid-profile
// argument, so a default install renders the same Deployment arguments as
// before. values.yaml keeps the key as a comment only.
func TestChartDefaultsDoNotSetX509SVIDProfile(t *testing.T) {
	checkProfileFlag(t, renderChart(t), false)
	values, err := os.ReadFile(filepath.Join(chartDir(t), "values.yaml"))
	if err != nil {
		t.Fatalf("read values.yaml: %v", err)
	}
	for line := range strings.SplitSeq(string(values), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "x509_svid_profile:") {
			t.Fatalf("values.yaml sets x509_svid_profile (%q); keep it as a comment only", line)
		}
	}
}

// The chart renders --x509-svid-profile=true only when the value is true, as
// Go strconv.ParseBool reads it, alone and with the other identity values.
func TestDeploymentRendersX509SVIDProfile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		want   bool
	}{
		{"bool false", []string{profileKey + "=false"}, false},
		{"bool true", []string{profileKey + "=true"}, true},
		{"string false", []string{"string:" + profileKey + "=false"}, false},
		{"string True", []string{"string:" + profileKey + "=True"}, true},
		{"with strict mode", []string{profileKey + "=true", strictKey + "=true"}, true},
		{"with trust domain", []string{profileKey + "=true", "string:" + trustDomainKey + "=corp.example"}, true},
		{"with allow_unverified string false", []string{profileKey + "=true", "string:" + allowKey + "=false"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkProfileFlag(t, renderChart(t, tc.values...), tc.want)
		})
	}
}

// The chart accepts exactly the strings that the Go flag accepts for
// --x509-svid-profile, with the rules of allow_unverified_identities: no trim,
// so a string with whitespace on either side fails the render as it fails the
// Go flag. A true value renders the argument, a false value renders none.
func TestChartParsesX509SVIDProfile(t *testing.T) {
	values := []string{
		"1", "t", "T", "TRUE", "true", "True", "0", "f", "F", "FALSE", "false", "False",
		" true", "true ", "\ttrue", "true\t", "\u00a0true", "true\u00a0", " false", "false\t",
		"flase", "yes", "on", "TrUe", "1.0", "",
	}
	for _, value := range values {
		t.Run(strconv.Quote(value), func(t *testing.T) {
			want, parseErr := strconv.ParseBool(value)
			out, err := renderChartResult(t, "string:"+profileKey+"="+value)
			if parseErr != nil {
				if err == nil || !strings.Contains(out, profileKey+" must be true or false") {
					t.Errorf("helm template error = %v, want a refusal that names %s:\n%s", err, profileKey, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, out)
			}
			checkProfileFlag(t, out, want)
		})
	}
}

// A present value that is not a Go boolean spelling fails the render and
// names the key, null included.
func TestChartRejectsInvalidX509SVIDProfile(t *testing.T) {
	for _, value := range []string{"string:" + profileKey + "=yes", "string:" + profileKey + "=", profileKey + "=null"} {
		out, err := renderChartResult(t, value)
		if err == nil {
			t.Fatalf("helm template succeeded for %s, want a failure:\n%s", value, out)
		}
		if !strings.Contains(out, profileKey+" must be true or false") {
			t.Errorf("helm template output = %q, want a message that names %s", out, profileKey)
		}
	}
}

// The chart refuses signer.x509_svid_profile true with
// allow_unverified_identities true, as the controller refuses both flags.
func TestChartX509SVIDProfileConflictsWithUnverified(t *testing.T) {
	for _, allow := range []string{allowKey + "=true", "string:" + allowKey + "=True"} {
		out, err := renderChartResult(t, profileKey+"=true", allow)
		if err == nil || !strings.Contains(out, "cannot both be true") || !strings.Contains(out, profileKey) {
			t.Errorf("helm template (%s) error = %v, want the conflict failure:\n%s", allow, err, out)
		}
	}
	out := renderChart(t, "string:"+profileKey+"=false", allowKey+"=true")
	checkProfileFlag(t, out, false)
}
