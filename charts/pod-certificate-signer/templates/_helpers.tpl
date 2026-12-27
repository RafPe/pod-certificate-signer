{{/*
Expand the name of the chart.
*/}}
{{- define "pod-certificate-signer.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "pod-certificate-signer.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "pod-certificate-signer.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "pod-certificate-signer.labels" -}}
helm.sh/chart: {{ include "pod-certificate-signer.chart" . }}
{{ include "pod-certificate-signer.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "pod-certificate-signer.selectorLabels" -}}
app.kubernetes.io/name: {{ include "pod-certificate-signer.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
CA cert/key paths passed to the controller, derived from the configured CA source.
For secretRef the files live under the chart-managed mount; for file the operator
supplies the paths (and mounts them via .Values.volumes/.volumeMounts).
*/}}
{{- define "pod-certificate-signer.caCertPath" -}}
{{- $ca := .Values.signer.ca -}}
{{- if eq $ca.source "secretRef" -}}
{{- printf "%s/%s" $ca.secretRef.mountPath $ca.secretRef.certKey -}}
{{- else -}}
{{- $ca.file.certPath -}}
{{- end -}}
{{- end }}

{{- define "pod-certificate-signer.caKeyPath" -}}
{{- $ca := .Values.signer.ca -}}
{{- if eq $ca.source "secretRef" -}}
{{- printf "%s/%s" $ca.secretRef.mountPath $ca.secretRef.keyKey -}}
{{- else -}}
{{- $ca.file.keyPath -}}
{{- end -}}
{{- end }}

{{/*
Fail fast (at template time) on an invalid or incomplete CA source, so a
misconfiguration is caught by `helm install`/`upgrade` rather than crash-looping
the controller.
*/}}
{{- define "pod-certificate-signer.validateCA" -}}
{{- $ca := .Values.signer.ca -}}
{{- if not (has $ca.source (list "secretRef" "file")) -}}
{{- fail (printf "signer.ca.source must be \"secretRef\" or \"file\", got %q" $ca.source) -}}
{{- end -}}
{{- if and (eq $ca.source "secretRef") (not $ca.secretRef.name) -}}
{{- fail "signer.ca.source=secretRef requires signer.ca.secretRef.name (an existing Secret holding the CA cert and key)" -}}
{{- end -}}
{{- end }}

{{/*
caCheckJobName prints the name of the CA check Job. A full name of up to 54
characters gives "<fullname>-ca-check". A longer full name is cut to 45
characters and gets the first 8 hex digits of its SHA-256 hash. Two releases
with a common 54-character prefix then get different Job names, and the
before-hook-creation policy of one release cannot delete the Job of the other.
The name stays within 63 characters, because it becomes the job-name pod label.
*/}}
{{- define "pod-certificate-signer.caCheckJobName" -}}
{{- $full := include "pod-certificate-signer.fullname" . -}}
{{- if le (len $full) 54 -}}
{{- printf "%s-ca-check" $full -}}
{{- else -}}
{{- printf "%s-%s-ca-check" ($full | trunc 45 | trimSuffix "-") ($full | sha256sum | trunc 8) -}}
{{- end -}}
{{- end }}

{{/*
image prints the container image reference. A tag with the sha256: prefix is a
digest. The Deployment and the CA check Job use the same image.
*/}}
{{- define "pod-certificate-signer.image" -}}
{{- if hasPrefix "sha256:" .Values.image.tag -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.tag -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end }}

{{/*
caVolumeMounts prints the volumeMounts block of the container that reads the
CA files: the read-only CA mount for secretRef, then the volumeMounts value.
It prints nothing when both are absent. The Deployment and the CA check Job
use it, so both read the CA files at the same paths.
*/}}
{{- define "pod-certificate-signer.caVolumeMounts" -}}
{{- if or (eq .Values.signer.ca.source "secretRef") .Values.volumeMounts }}
volumeMounts:
  {{- if eq .Values.signer.ca.source "secretRef" }}
  - name: signing-ca
    mountPath: {{ .Values.signer.ca.secretRef.mountPath }}
    readOnly: true
  {{- end }}
  {{- with .Values.volumeMounts }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
{{- end }}
{{- end }}

{{/*
caVolumes prints the volumes block of the pod that reads the CA files: the
Secret volume for secretRef, with only the CA certificate and key, then the
volumes value. It prints nothing when both are absent.
*/}}
{{- define "pod-certificate-signer.caVolumes" -}}
{{- if or (eq .Values.signer.ca.source "secretRef") .Values.volumes }}
volumes:
  {{- if eq .Values.signer.ca.source "secretRef" }}
  - name: signing-ca
    secret:
      secretName: {{ .Values.signer.ca.secretRef.name }}
      optional: false
      # Project only the CA cert and key, never any other secret keys.
      items:
        - key: {{ .Values.signer.ca.secretRef.certKey }}
          path: {{ .Values.signer.ca.secretRef.certKey }}
        - key: {{ .Values.signer.ca.secretRef.keyKey }}
          path: {{ .Values.signer.ca.secretRef.keyKey }}
  {{- end }}
  {{- with .Values.volumes }}
  {{- toYaml . | nindent 2 }}
  {{- end }}
{{- end }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "pod-certificate-signer.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "pod-certificate-signer.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
requireNamespacedIdentities prints "true" or "false" for
signer.require_namespaced_identities. A missing key is false: a release
installed before 3.2.1 and upgraded with --reuse-values has none, and the
chart defaults (values.yaml) do not set it, so that Helm keeps an explicit
null. A present value must be a boolean spelling that Go strconv.ParseBool
accepts; any other value, null included, fails the render, so a typo cannot
turn the flag off without notice.
*/}}
{{- define "pod-certificate-signer.requireNamespacedIdentities" -}}
{{- if hasKey .Values.signer "require_namespaced_identities" -}}
{{- $raw := .Values.signer.require_namespaced_identities -}}
{{- $v := ternary "null" (toString $raw) (kindIs "invalid" $raw) -}}
{{- if has $v (list "1" "t" "T" "TRUE" "true" "True") -}}
true
{{- else if has $v (list "0" "f" "F" "FALSE" "false" "False") -}}
false
{{- else -}}
{{- fail (printf "signer.require_namespaced_identities must be true or false (a Go boolean spelling), got %q" $v) -}}
{{- end -}}
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
trustDomain prints the value of signer.trust_domain, or nothing when the key is
missing. A missing key means the controller uses the cluster FQDN as the SPIFFE
trust domain (ADR-0009). values.yaml does not set the key, so that Helm keeps an
explicit null. A present value must be a string that follows the SPIFFE trust
domain grammar: lowercase ASCII letters, digits, ".", "-" and "_", 1 to 255
bytes, with no empty dot-separated label (ADR-0009). Any other value, an empty
string or null included, fails the render.
*/}}
{{- define "pod-certificate-signer.trustDomain" -}}
{{- if hasKey .Values.signer "trust_domain" -}}
{{- $raw := .Values.signer.trust_domain -}}
{{- if not (kindIs "string" $raw) -}}
{{- fail (printf "signer.trust_domain must be a string, got %s; remove the key to use the cluster FQDN" (ternary "null" (kindOf $raw) (kindIs "invalid" $raw))) -}}
{{- end -}}
{{- if or (gt (len $raw) 255) (not (regexMatch "^[a-z0-9_-]+([.][a-z0-9_-]+)*$" $raw)) -}}
{{- fail (printf "signer.trust_domain must be 1 to 255 bytes of labels of lowercase ASCII letters, digits, '-' or '_', separated by single dots, with no leading or trailing dot (a SPIFFE trust domain without scheme or port), got %q; remove the key to use the cluster FQDN" $raw) -}}
{{- end -}}
{{- $raw -}}
{{- end -}}
{{- end -}}

{{/*
allowUnverifiedIdentities prints "true" or "false" for
signer.allow_unverified_identities. The chart accepts exactly the spellings
that Go strconv.ParseBool accepts (1 t T TRUE true True 0 f F FALSE false
False), and the Deployment and each conflict check use this one parsed value.
A string with whitespace on either side fails the render, as it fails the Go
flag. A missing key is false. Any other value fails the render.
*/}}
{{- define "pod-certificate-signer.allowUnverifiedIdentities" -}}
{{- if hasKey .Values.signer "allow_unverified_identities" -}}
{{- $raw := .Values.signer.allow_unverified_identities -}}
{{- $v := ternary "null" (toString $raw) (kindIs "invalid" $raw) -}}
{{- if has $v (list "1" "t" "T" "TRUE" "true" "True") -}}
true
{{- else if has $v (list "0" "f" "F" "FALSE" "false" "False") -}}
false
{{- else -}}
{{- fail (printf "signer.allow_unverified_identities must be true or false (a Go boolean spelling), got %q" (toString $raw)) -}}
{{- end -}}
{{- else -}}
false
{{- end -}}
{{- end -}}

{{/*
x509SVIDProfile prints "true" or "false" for signer.x509_svid_profile, with
the rules of allowUnverifiedIdentities: the chart accepts exactly the spellings
that Go strconv.ParseBool accepts (1 t T TRUE true True 0 f F FALSE false
False), without a trim, so a string with whitespace on either side fails the
render, as it fails the Go flag. A missing key is false. Any other value, null
included, fails the render (ADR-0010).
*/}}
{{- define "pod-certificate-signer.x509SVIDProfile" -}}
{{- if hasKey .Values.signer "x509_svid_profile" -}}
{{- $raw := .Values.signer.x509_svid_profile -}}
{{- $v := ternary "null" (toString $raw) (kindIs "invalid" $raw) -}}
{{- if has $v (list "1" "t" "T" "TRUE" "true" "True") -}}
true
{{- else if has $v (list "0" "f" "F" "FALSE" "false" "False") -}}
false
{{- else -}}
{{- fail (printf "signer.x509_svid_profile must be true or false (a Go boolean spelling), got %q" $v) -}}
{{- end -}}
{{- else -}}
false
{{- end -}}
{{- end -}}
