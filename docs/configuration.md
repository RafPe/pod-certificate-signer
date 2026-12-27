# Configuration

This page describes every setting you can change. It covers five topics:

- the certificate annotation contract for each request
- the identity constraints
- the supported key types
- the controller CLI flags
- the Helm values, with the recommended production settings

For a first install, see [Getting started](./getting-started.md).

## Certificate configuration annotations

To change the controller defaults for one certificate, set keys in the
`userAnnotations` field of the `podCertificate` projected volume source. This is
the standard Kubernetes mechanism to give a signer more context. Kubelet copies
these keys without change into `spec.unverifiedUserAnnotations` of the
`PodCertificateRequest`. The signer reads them from there.

Each key has the form `<signer-domain>/<name>-<item>: <value>`. The prefix is the
signer name, and the suffix is the configuration item:

```yaml
      volumes:
        - name: x509
          projected:
            sources:
              - podCertificate:
                  signerName: example.org/signer
                  keyType: ED25519
                  credentialBundlePath: credentialbundle.pem
                  userAnnotations:
                    example.org/signer-cn: "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}"
                    example.org/signer-duration: "2h"
```

| Item | Required | Default | Notes |
| --- | --- | --- | --- |
| `-cn` | No | pod name | Common name. Must be in the verified identity set, or, while `--require-namespaced-identities` is off, equal to the default common name. `--allow-unverified-identities` turns this check off. Maximum 64 characters (RFC 5280). The default is empty when the pod name is longer than 64 characters. With `--require-namespaced-identities` there is no default common name. |
| `-san` | No | `<pod>.<ns>.pod.<fqdn>,<pod>.<ns>.svc.<fqdn>` | Comma-separated DNS SANs. Subject to the identity constraints. The signer omits the default when a label of the pod name is longer than 63 characters. |
| `-ip-san` | No | *(empty)* | Comma-separated IP SANs. An IP address has no verified derivation, so the signer **denies it by default**. It requires `--allow-unverified-identities`. |
| `-eku` | No | `server` | Extended key usage. The tokens are `server`, `client`, or both. Add `client` to request client authentication. With `--x509-svid-profile` the default is `client,server`, and a value that is not both is denied. |
| `-uris` | No | *(empty)* | Comma-separated URI SANs, for example SPIFFE IDs. Subject to the identity constraints. With `--x509-svid-profile` the default is the service-account SPIFFE ID, and the value must be exactly one SPIFFE ID of the pod. |
| `-duration` | No | `24h` | Certificate lifetime. Minimum `1h`. Maximum is the `maxExpirationSeconds` of the request. The signer reduces the default to that maximum, but denies an explicit value above it. |
| `-refresh` | No | `15m` | Refresh hint (`beginRefreshAt`). Minimum `10m`. Maximum is the duration minus `10m`. |

> [!NOTE]
> The signer denies a request with reason `InvalidUnverifiedUserAnnotations` when
> a key is unknown or a value is malformed, for example an invalid duration. The
> Kubernetes API contract for signers recommends this behavior.

### Interpolating pod identity into values

A value on a pod template is the same for every replica. Thus a static `cn`
cannot contain the name of each pod. Every configuration value can contain
`${...}` placeholders, which the signer resolves for each request. The
placeholders are useful in `cn`, `san` and `uris`:

```yaml
                  userAnnotations:
                    example.org/signer-cn: "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}"
                    example.org/signer-san: "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}"
                    example.org/signer-uris: "spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}"
```

These values are in the verified identity set with and without
`--require-namespaced-identities`.
[`examples/workload-pod-namespaced.yaml`](https://github.com/rafpe/pod-certificate-signer/blob/main/examples/workload-pod-namespaced.yaml)
uses them.

Each variable resolves from a `PodCertificateRequest` field that kubelet sets
and the apiserver verifies, or from `--cluster-fqdn`. The pod author chooses the
pod name and the service account, so a variable records where a value comes
from, not who owns it:

| Variable | Value |
| --- | --- |
| `${pod.name}` | Name of the pod that gets the certificate |
| `${pod.namespace}` | Namespace of the pod |
| `${pod.uid}` | UID of the pod |
| `${pod.serviceAccountName}` | Service account of the pod |
| `${node.name}` | Node that runs the pod |
| `${cluster.fqdn}` | Cluster FQDN from `--cluster-fqdn` |

`${cluster.fqdn}` is always the cluster FQDN, also when `--trust-domain` is set.
With `--trust-domain` set, write the trust domain as a literal in a `uris`
value, for example
`spiffe://corp.example/ns/${pod.namespace}/sa/${pod.serviceAccountName}`. No
placeholder expands to the trust domain (see
[SPIFFE trust domain](#spiffe-trust-domain)).

An unknown variable or an unterminated placeholder denies the request with reason
`InvalidUnverifiedUserAnnotations`. The signer validates values **after**
expansion. This includes the 64-character limit for the common name and the
DNS-1123 limits for SANs. A DNS SAN label can have a maximum of 63 characters,
and the full name a maximum of 253. The signer does not support wildcard SANs.

> [!NOTE]
> **Default change.** `${...}` interpolation is now **enabled by default**
> (`--enable-annotation-interpolation=true`, Helm
> `signer.enable_annotation_interpolation: true`). Releases before 2.3.0 shipped
> it disabled. All configurations that worked before continue to work. The flag
> only selects whether the signer resolves or rejects a value that contains
> `${...}`. The signer compares a resolved value as it compares a literal value
> (see [What the signer compares](#what-the-signer-compares)). Turning it on adds
> no member to the verified identity set. See
> [What bounds interpolation](#what-bounds-interpolation) below and
> [ADR-0002](adr/0002-annotation-interpolation-on-by-default.md). To restore the
> previous behavior, set `signer.enable_annotation_interpolation: false`
> (`--enable-annotation-interpolation=false`). The signer then denies `${...}`
> values and does not resolve them.

#### What bounds interpolation

Interpolation is a **naming** mechanism, not an authorization mechanism. Two
properties limit it. Each property has a different function. People often
think that the second property is the function of this feature flag.

1. **Where values come from.** The variable table above is the full list. Each
   entry resolves from a `PodCertificateRequest` spec field that kubelet sets and
   kube-apiserver verifies. The exception is `${cluster.fqdn}`, which comes from
   the `--cluster-fqdn` value of the operator. The literal text around the
   placeholders comes from the pod author. Expansion is a single pass and is not
   recursive. A resolved
   value cannot contain `${...}`, because Kubernetes object names and UIDs
   cannot contain it.
2. **What the signer compares the resolved value to.** The signer compares an
   expanded `cn`, `san` or `uris` value as
   [What the signer compares](#what-the-signer-compares) describes, including the
   default common name exception. The comparison is exact string equality, not
   a prefix or pattern match. With `--allow-unverified-identities` off, the
   signer denies `${pod.name}.evil.example.com`, although its first part is the
   pod name.

Interpolation adds no value to the verified identity set. It gives
portability: one pod template works in different namespaces and clusters. It also
gives values for each pod, such as `${pod.name}`. A shared Deployment cannot
contain such values as literals.

> [!IMPORTANT]
> **The security gate is `--allow-unverified-identities`, not this flag.** That
> setting controls whether the signer checks values against the verified
> identity set.
> `--enable-annotation-interpolation` only controls whether the signer resolves
> or rejects `${...}` in a value. It does not replace the identity constraints
> and does not make them weaker.

No derivation of the set uses `${node.name}` or `${pod.uid}`.
[ADR-0001](adr/0001-verified-identity-allowlist-boundary.md) records the limits
of this set. It also records which forms are excluded and why.

### CSR-requested SANs (forward compatibility)

[KEP-4317](https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/4317-pod-certificates) says that a pod author can request DNS and IP SANs, and
that kubelet puts them in the PKCS#10 CSR of the `PodCertificateRequest`. At this time,
kubelet sends a CSR that carries the public key and a signature, and no SANs.
The signer reads only the public key, the DNS names and the IP addresses of a
CSR. It ignores the subject, URIs, email addresses and other extensions. The controller supports this change behind
`--honor-csr-sans` (Helm: `signer.honor_csr_sans`, disabled by default). When the
flag is enabled, the signer uses CSR-requested DNS and IP SANs. A `san` or
`ip-san` annotation overrides them.

CSR SANs are subject to the [identity constraints](#identity-constraints).
Unless `--allow-unverified-identities` is set, these rules apply:

- A CSR-requested DNS SAN must be in the verified identity set.
- The signer denies CSR-requested IP SANs, because an IP address has no verified
  derivation.

When the flag is disabled, the signer ignores CSR SANs. The API contract
explicitly permits this.

Until kubelet supports SANs, use the `ip-san` annotation to request IP SANs.
When kubelet gets native SAN support, the same values move into the pod spec.
The annotation then becomes the override.

### Configuration via pod annotations (deprecated)

> [!WARNING]
> Configuration through pod `annotations` is deprecated. Version 4.0.0 removes
> it. Use `unverifiedUserAnnotations` instead. When both are set,
> `unverifiedUserAnnotations` take precedence. The signer writes a log line for
> each value that it reads from a pod annotation. To find the remaining users
> before you upgrade, use
> `kubectl logs ... | grep "read from a pod annotation"`.

You can set the same items (`cn`/`san`/`ip-san`/`eku`/`uris`/`duration`/`refresh`)
as pod [`annotations`](https://kubernetes.io/docs/concepts/overview/working-with-objects/annotations/).
The keys are the same `<signer>/<name>-<item>` keys, for example
`example.org/signer-cn: ${pod.name}.${pod.namespace}.svc.${cluster.fqdn}`. This path is older than
`userAnnotations`, and it stays only for compatibility. The signer validates
values from this path in the same way as request values. It denies an item that
is present with an empty value. But it ignores unknown keys and does not deny
them, for these reasons:

- Pod annotations are shared with all other consumers of the pod.
- A signer-name prefix cannot tell a typo from the key of a different signer
  whose name starts with this signer name. For example, a signer
  `example.org/signer` sees `example.org/signer-x-cn` from the signer
  `example.org/signer-x` as an unknown item.

Thus a misspelled pod annotation falls back to the default. Use
`unverifiedUserAnnotations` instead, where an unknown key denies the request.

When all workloads use `unverifiedUserAnnotations`, operators can close the
fallback with `--allow-pod-annotations=false` (Helm:
`signer.allow_pod_annotations: false`). Pod annotations then stop being a second
input that the requester controls. The flag default is `true` until 4.0.0
removes the fallback. An item on the request with an empty value is a
misconfiguration. It denies the request and does not fall back to the pod.

## Identity constraints

This section is the reference for what the signer compares before it signs.
The other documents link here.

With `--allow-unverified-identities` off (the default), the signer compares the
requested values with the **verified identity set** of the request. It builds
the set from `spec.podName`, `metadata.namespace` and
`spec.serviceAccountName` of the `PodCertificateRequest`, which kube-apiserver
verifies, from `--cluster-fqdn` and from `--trust-domain`. The pod author
chooses the pod name and the service account, so the set records where a value
comes from. It does not
say which workload a name belongs to. The first value that fails a check
denies the whole request.

### Verified identity set

| Member | `--require-namespaced-identities` off (default in 3.2.1) | `--require-namespaced-identities` on |
| --- | --- | --- |
| `<pod>.<ns>.pod.<fqdn>`, `<pod>.<ns>.svc.<fqdn>` | yes | yes |
| `spiffe://<td>/ns/<ns>/pod/<pod>`, `spiffe://<td>/ns/<ns>/sa/<sa>` | yes | yes |
| `<pod>.<ns>.pod`, `<pod>.<ns>.svc` | yes | no |
| `<pod>` (bare pod name), `<pod>.<ns>` | yes when the pod name has no dot | no |
| `<sa>.<ns>` | yes when the service-account name has no dot | no |

`<fqdn>` is the effective `--cluster-fqdn`. `<td>` is the `--trust-domain`
value, or `<fqdn>` when the flag is unset (see
[SPIFFE trust domain](#spiffe-trust-domain)).

The set is a set of strings. 3.2.1 removes three **derivations** for names
with a dot: the bare pod name, `<pod>.<ns>` and `<sa>.<ns>`. It does not remove
a string that another derivation of the same request produces. For example, a
pod named `api.prod` in namespace `prod` that runs as the service account `api`
gets `api.prod` from `<sa>.<ns>`. The default common name is a separate
exception (see the next table).

### What the signer compares

| Field | Input path | Flag off | Flag on | Comparison |
| --- | --- | --- | --- | --- |
| `cn` | the selected `cn` value (see "Sources" below) | a member of the set, or equal to the default common name | a member of the set | the exact string after `${...}` resolution; at most 64 characters |
| `cn` | default (no `cn` value) | the pod name; none when the pod name is longer than 64 characters | none | not compared |
| `cn` | CSR | not read | not read | — |
| DNS SAN | the selected `san` value | a member of the set | a member of the set | the exact string after resolution, after the DNS syntax check (labels at most 63 characters, name at most 253) |
| DNS SAN | CSR DNS names, selected with `--honor-csr-sans` (off by default) when there is no `san` value | a member of the set | a member of the set | as above |
| DNS SAN | default (no `san` value and no selected CSR DNS name) | `<pod>.<ns>.pod.<fqdn>` and `<pod>.<ns>.svc.<fqdn>` | the same | DNS syntax check. When a label of the pod name is longer than 63 characters, the signer omits both; when the request is then signed, the controller calls the event recorder for a `DefaultSANSkipped` Warning, and when it is denied, the denial message carries the reason. When a default name is longer than 253 characters, the request is denied. |
| URI SAN | the selected `uris` value | a member of the set | a member of the set | the string of the parsed URL |
| URI SAN | CSR | not read | not read | — |
| IP SAN | the selected `ip-san` value; CSR IP addresses with `--honor-csr-sans` | denied | denied | denied before parsing |
| SAN present | — | not required: a request with a common name and no SAN can be signed | at least one DNS or URI SAN is required | — |

**Sources.** For each key (`cn`, `san`, `uris`, `ip-san`), the signer selects
the request `userAnnotations` value, and when the request has no such key and
`--allow-pod-annotations` is on, the pod annotation. A `san` value takes
precedence over CSR DNS names, and an `ip-san` value over CSR IP addresses. The
CSR subject, URIs, email addresses and other extensions are not read.

**Order of checks.** DNS SANs get the DNS syntax check, and URI SANs the URI
parse, before the identity comparison; a value that fails both gets the syntax
reason (for example, a short name with a label longer than 63 characters gets
the label length reason). The `cn` length is checked after the identity
comparison. IP SANs are denied before parsing. With the flag on, the SAN
presence check runs after all fields are selected.

**Denial reasons.** With the flag off: `... is not derived from a verified pod
identity: "<value>"; build it from ${...} interpolation of verified fields, or
start the controller with --allow-unverified-identities`. With the flag on:
`... is a short name, and --require-namespaced-identities denies it: "<value>";
...` for a short spelling of the request, and `... is not derived from a
verified pod identity: "<value>"; ...` for other values. Each denial names the
annotation and the rule before it quotes the requested value. A quoted value
holds at most 256 bytes of escaped text, followed by its full length when it is
cut. Each flag-on reason names the field to replace or
remove. It suggests `${...}` values when interpolation is on, and the resolved
values of the request when it is off.

### Flag combinations and start checks

| `--allow-unverified-identities` | `--require-namespaced-identities` | Result |
| --- | --- | --- |
| off (default) | off (default) | The flag-off column above. |
| off | on | The flag-on column above. |
| on | off | No set. The signer signs values that pass the syntax and parse checks and the certificate encoding. |
| on | on | The controller does not start. The chart does not render. |

The controller also does not start with `--trust-domain` and
`--allow-unverified-identities` on together, and the chart does not render
with `signer.trust_domain` and `signer.allow_unverified_identities: true`. The
same applies to `--x509-svid-profile` (Helm `signer.x509_svid_profile: true`).
`--x509-svid-profile` and `--require-namespaced-identities` are independent:
each of the four combinations starts.

The controller does not start with `--require-namespaced-identities` on when
the cluster FQDN ends in a `pod` or `svc` label. With the flag off, it starts
and logs a warning for such a cluster FQDN. With
`--allow-unverified-identities` on, it logs a warning about 4.0.0. Both
warnings log at error level. They are visible at `--zap-log-level` (Helm
`log.level`) `debug`, `info` (the default) and `error`, and hidden at `panic`.
`warn` is not an accepted value.

The chart renders `--require-namespaced-identities=true` when
`signer.require_namespaced_identities` is true, and no argument otherwise. The
chart reads both identity values as the binary reads a boolean flag, so the
string `"false"` is false. For `signer.allow_unverified_identities` the chart
accepts only the spellings of the Go flag (`1`, `t`, `T`, `TRUE`, `true`,
`True`, `0`, `f`, `F`, `FALSE`, `false`, `False`) and renders the parsed value.
Any other value, a value with whitespace on either side included, fails the
render. `values.yaml` does not set the key: a missing key is
false, and any other value than a boolean spelling, `null` included, fails the
render. The flag needs the 3.2.1 image. An image pinned to
3.2.0 exits on the unknown flag. Update or clear an `image.tag` pin before you
turn the flag on.

A packaged chart sets `appVersion` to its release tag, so a `helm upgrade` to
a released chart without an `image.tag` pin gets the image of that release.
The chart in this repository (the source chart) has `appVersion: "latest"`. A
`helm upgrade` from 3.2.0 to the source chart with `--reuse-values` and without
an `image.tag` pin moves the image to `ghcr.io/rafpe/pod-certificate-signer:latest`.
The arguments stay the same. Set `image.tag` when you test with the source
chart.

**Deprecation notice.** With both flags off, when the issued certificate holds
a short spelling of the request as a DNS SAN or as a requested `cn` (also a
`cn` equal to a dotted default common name), the controller calls the event
recorder for a `ShortIdentityDeprecated` Warning and logs it. The default
common name alone does not cause the notice. The call comes after the Issued
status write persisted. The recorder sends events asynchronously, so the API
server can receive the Warning before the Issued event, or lose it. A lost
event does not change issuance.

[ADR-0001](adr/0001-verified-identity-allowlist-boundary.md) and
[ADR-0008](adr/0008-single-label-short-identity-forms.md) record the decisions.

### SPIFFE trust domain

`--trust-domain` (Helm `signer.trust_domain`) sets the authority of the two
SPIFFE IDs in the verified identity set. It is unset by default.

| | Unset (default) | Set to `corp.example` |
| --- | --- | --- |
| Service-account ID | `spiffe://<fqdn>/ns/<ns>/sa/<sa>` | `spiffe://corp.example/ns/<ns>/sa/<sa>` |
| Pod ID | `spiffe://<fqdn>/ns/<ns>/pod/<pod>` | `spiffe://corp.example/ns/<ns>/pod/<pod>` |
| IDs with `<fqdn>` | in the set | not in the set: denied, when `corp.example` differs from `<fqdn>` |
| Full DNS names (`<pod>.<ns>.pod.<fqdn>`, `<pod>.<ns>.svc.<fqdn>`) | under `<fqdn>` | under `<fqdn>`, unchanged |
| Default common name (the pod name) and short forms (`<pod>`, `<pod>.<ns>`, `<pod>.<ns>.pod`, `<pod>.<ns>.svc`, `<sa>.<ns>`) | no suffix | no suffix, unchanged |
| `${cluster.fqdn}` | `<fqdn>` | `<fqdn>`, unchanged |
| DNS SAN admission policy | `signer.cluster_fqdn` | `signer.cluster_fqdn`, unchanged |

`<fqdn>` is the effective `--cluster-fqdn`, including a custom value. An install
without the flag issues the same identity fields as before. The signer issues a
URI SAN only when the request asks for it in `uris`, or when
[`--x509-svid-profile`](#x509-svid-profile) adds the service-account ID. The
trust domain flag itself adds no URI. A
flag value equal to `<fqdn>` changes no ID.

- **Validation.** The value uses the SPIFFE trust domain alphabet: lowercase
  ASCII letters, digits, `.`, `-` and `_`, 1 to 255 bytes. The signer applies
  a narrower rule than SPIFFE: the value is one or more labels separated by
  single dots, and no label is empty. So `corp.`, `.corp`, `co..rp` and `.` are
  refused, because Go's x509 parser refuses a URI SAN host with an empty label
  and the signer could not issue the ID. The controller does not start with an
  explicit empty value (`--trust-domain=`), a scheme, a port, a path,
  whitespace or uppercase. The chart applies the same rule to a present
  `signer.trust_domain` and also refuses `null` and a value that is not a
  string. `values.yaml` does not set the key. The chart renders
  `--trust-domain` only when the key is present.
- **Comparison.** A `uris` value and a `cn` value that equals a SPIFFE ID are
  compared with the new IDs. A pod or service-account name with dots fills one
  path segment: pod `api.prod` gets `spiffe://<td>/ns/<ns>/pod/api.prod`.
- **Hints.** With `--require-namespaced-identities`, a denial for the `uris`
  field proposes the new IDs. Without it, a `uris` denial lists the SPIFFE IDs
  of the request. With interpolation on, a hint holds the trust domain as a
  literal in front of the placeholders. No denial advises
  `--allow-unverified-identities` while the flag is set.
- **Not supported.** `--allow-unverified-identities` together with the flag
  (see [Flag combinations and start checks](#flag-combinations-and-start-checks)).
  The flag needs an image released after 3.2.1. An older image exits on the
  unknown flag.

**Migration.** When you set the flag to a value other than `<fqdn>` on an
install that already issues SPIFFE IDs, the next renewal of each workload with
a SPIFFE ID has one of two results:

- **Denied, stale explicit request.** A workload that requests the old ID in
  `uris` or `cn`, in the projection or in the pod metadata, is denied. This
  includes `spiffe://${cluster.fqdn}/...` values. The request gets a terminal
  `Denied` condition. The value must change before the pod can renew.
- **Reissued with a new ID, no denial.** With
  [`--x509-svid-profile`](#x509-svid-profile), a workload without an effective
  `uris` key gets the service-account ID of the new trust domain. It sets no
  key, so a search for `uris` and `cn` values does not find it, and no
  condition reports the change. A peer that authorizes only the old ID rejects
  the new certificate.

The current certificate stays valid until it expires in both cases. Before you
set the flag:

1. Check the name constraints of the signing CA and of every CA above it. A
   verifier accepts a URI SAN only with at least one match in each permitted
   list that is not empty (`permittedURIDomains`), and no match in an excluded
   list (`excludedURIDomains`). A CA that permits both trust domains verifies
   both IDs. A CA whose permitted list is not empty and has no match for the
   new trust domain, or whose excluded list matches it, makes verifiers refuse
   the new leaves, although the signer signs them. Change the CA first, or use
   a second signer release with a suitable CA.
2. Find the workloads with a SPIFFE ID: each `uris` or `cn` value with a
   SPIFFE ID, in the projection and in the pod metadata, and, with
   `--x509-svid-profile`, each projection of the signer without an effective
   `uris` key. Each of the latter has the implicit ID
   `spiffe://<old td>/ns/<ns>/sa/<sa>` now and
   `spiffe://<new td>/ns/<ns>/sa/<sa>` after the change.
3. Check whether another cluster or signer issues the same old ID, for example
   a second install with `cluster.local`. A verifier that accepts that ID
   during the move accepts both issuers.
4. Map each old and new full ID, explicit and implicit, to the CA and the
   trust bundle that may issue it. With a second signer release, each trust domain has its own CA and its
   own ClusterTrustBundle. Stage the trust bundle of the new signer in each
   verifier before the first workload moves.
5. Configure each verifier to accept both full IDs, each with the bundle of
   its issuer. This includes the implicit IDs: their workloads change ID at
   renewal without an edit.
6. Change the workload values and the signer together, or move the workloads
   to a second signer release. The annotation keys start with the signer name
   (`<signer name>-uris`, `<signer name>-cn` and the others), so they change
   with it. Rename each key together with the projected volume: the new signer
   denies an old key such as `example.org/signer-uris` as an unrecognized key.
7. Move one client and one server first, and include one workload with an
   implicit ID if the profile is on. Check that the new client connects to an
   old server and an old client to the new server, and read the mounted
   certificate of the implicit-ID workload after its renewal.
8. Remove the old ID from the verifiers after the last certificate with the old
   ID has expired.

**Rollback.** Remove `signer.trust_domain` and restore the old explicit
workload values together. A workload with an implicit profile ID gets the old
ID back at its next renewal without an edit. Keep both IDs, explicit and
implicit, in the verifiers until the last certificate with the new ID has
expired. A Denied condition is terminal: recreate the pods whose requests were
denied, so that the kubelet creates new requests.

Give independent clusters different trust domains and different CAs. Two
clusters with the same trust domain issue the same IDs when their workloads
request them. [ADR-0009](adr/0009-spiffe-trust-domain.md) records the decision
and the alternatives.

### X.509-SVID profile

`--x509-svid-profile` (Helm `signer.x509_svid_profile`) makes every
certificate that the signer issues with the flag on an X.509-SVID leaf. It is
off by default. With the flag off, nothing changes.

> [!WARNING]
> **The flag gives client authentication to projections that ask for no
> usage.** The signer reads each key from the projection
> (`spec.unverifiedUserAnnotations`), else from the pod metadata annotations
> while `--allow-pod-annotations` is on. A key that neither source sets is
> absent, and the flag changes its default:
>
> - **No effective `eku` key.** Flag off: `serverAuth` only. Flag on:
>   `clientAuth` and `serverAuth`.
> - **No effective `uris` key.** Flag off: no URI SAN. Flag on: one URI SAN,
>   the service-account ID. With the flag off, a `uris` key with the pod ID
>   still issues that URI SAN.
>
> The two keys are independent: a projection with a `uris` key and no `eku`
> key gets client usage too. This applies in every namespace that can use the
> signer, also in a namespace that `examples/validating-admission-policy-eku.yaml`
> treats as server-only. That policy checks only an `eku` key in the
> projection, unless its `profileSigner` variable is `true`, and it never reads
> the pod metadata. The identity policy checks only identity keys. Before you
> turn the flag on, limit which namespaces and service accounts may use the
> signer, for projections with and without annotations, and handle the pods
> that already run (see the rollout below). Keep server-only tenants on a
> signer release without the flag, and give new client workloads a separate
> signer release with the flag. See [Restricting annotations with a
> ValidatingAdmissionPolicy](#restricting-annotations-with-a-validatingadmissionpolicy).

| | Flag off (default) | Flag on |
| --- | --- | --- |
| No `uris` annotation | no URI SAN | one URI SAN: `spiffe://<td>/ns/<ns>/sa/<sa>` |
| `uris` with one SPIFFE ID of the pod | issued | issued |
| `uris` with two URIs, or one URI two times | issued when each is in the set | denied |
| `uris` with a URI that is not a SPIFFE ID with a path | issued when it is in the set | denied |
| No `eku` annotation | `serverAuth` | `clientAuth` and `serverAuth` |
| `eku: client` or `eku: server` | issued | denied |
| Request without a service account name and without `uris` | issued without a URI SAN | denied |
| DNS SANs, common name, key usage | unchanged | unchanged |

`<td>` is the trust domain of [SPIFFE trust domain](#spiffe-trust-domain): the
`--trust-domain` value, else the effective `--cluster-fqdn`. The added ID is
the same string as the service-account ID in the verified identity set, so a
workload needs no identity annotation.

- **Allowed URIs.** A requested URI must be one of the two SPIFFE IDs of the
  verified identity set: the service-account ID or the pod ID. The profile does
  not exclude the pod ID. Without a service account name, the signer does not
  use the pod ID as the default. The request is denied.
- **SPIFFE ID syntax.** The URI has the `spiffe` scheme, a trust domain and a
  non-root path. Each path segment holds only letters, digits, `.`, `-` and
  `_`. The signer denies user information, a port, a query, a fragment, percent
  encoding, an empty segment and a dot segment.
- **Denials.** The request gets a `Denied` condition with reason
  `InvalidUnverifiedUserAnnotations`. The message names the annotation and the
  rule, for example `annotation "example.org/signer-eku": --x509-svid-profile
  requires the extended key usages client and server`. A `uris` denial names
  the rule and the cause before it quotes the URI, for example
  `... in the URI SAN, and the value holds a URI that is not one (it has a
  fragment): "<URI>"`. A quoted URI and a quoted component in the cause, such
  as a path segment or a trust domain, each hold at most 256 bytes of escaped
  text, followed by the full length when they are cut. A malformed URI keeps
  the parser cause, for example `invalid URI (invalid URL escape "%zz")`.
- **`eku` value.** The tokens of the value must be `client` and `server`, in
  any order. A repeated token counts once, so `server,client,client` is
  accepted and `server,server` is denied.
- **Order of checks.** The signer checks each field when it resolves it: a
  parse error, an interpolation error or a value outside the verified identity
  set denies first. The profile check of the final configuration then runs
  before the SAN check of `--require-namespaced-identities`. With both flags
  on, the added URI SAN satisfies that check, also for a pod whose name has a
  label over 63 characters and so has no default DNS SAN.
- **Not supported.** `--allow-unverified-identities` together with the flag.
  The flag needs an image released after 3.2.1. An older image exits on the
  unknown flag.

**Why the signer enforces it.** The X.509-SVID standard allows exactly one URI
SAN and requires both usages when the extended key usage is present.
Consumers do not agree: go-spiffe 2.11.0 rejects zero or two URI SANs and
ignores the extended key usage, OpenSSL enforces the usage, and the Envoy
1.40.2 SPIFFE validator uses the first URI SAN. Only the issuer can give each
leaf a shape that all three accept. The guarantee covers new certificates from
replicas that run with the flag. A peer still validates the chain: it must
trust the CA for the trust domain, and the CA must permit the URI (name
constraints). A peer can rely on the shape for each leaf of a CA only when
every signer that uses that CA runs with the flag, for example a separate
signer release with its own CA.

**Key type for Envoy peers.** Envoy 1.40.2 with its default TLS parameters does
not offer ed25519 signatures. A workload with `keyType: ED25519` fails the
handshake with such an Envoy peer, in both directions. The Go peer reports
`tls: peer doesn't support any of the certificate's signature algorithms`. Use
`ECDSAP256` (or an RSA type) for a workload with an Envoy peer, or list
`ed25519` in `tls_params.signature_algorithms` of each Envoy TLS context.
go-spiffe 2.11.0 peers accept ED25519 leaves.

**Rollout.** The admission policies check Pod CREATE only. A pod that already
runs keeps its projection, and its next request after the flag is on gets the
profile defaults: a pod without an `eku` key gets client usage at its next
renewal, also in a namespace without the label of the access policy. Keep one
authorized SPIFFE ID and both usages through the rollout, give each verifier
the target ID before any workload value changes, and change the identity of a
workload only after its peers accept the new one:

1. Inventory the live state of the signer. List each pod with a
   `podCertificate` projection for the signer, with or without annotations,
   and each PodCertificateRequest of the signer without an `Issued`, `Denied`
   or `Failed` condition. For each projection, read the `uris`, `eku` and `cn`
   keys in both sources: the projection (`spec.unverifiedUserAnnotations` of
   the request) and the pod metadata annotations, which the signer reads while
   `--allow-pod-annotations` is on and the projection does not set the key.
   Note the effective value of each key, the ID that the pod will get with the
   flag, and the ID that its peers authorize.
2. Apply the access policy and the EKU policy of the warning above, and verify
   them before the flag is on: a dry-run pod create (`kubectl create
   --dry-run=server`) for an allowed and a denied namespace and account. Verify
   the RBAC too: who can create PodCertificateRequests (only the nodes), who
   can change the namespace label and the account annotation, and who can
   create pods with each listed service account.
3. Move or drain each running pod that must stay server-only, or that the
   access policy would not admit, before the flag is on: move it to a signer
   release without the flag, or delete it. The policy does not judge a pod that
   already exists.
4. Stage the verifier permissions: each verifier accepts the current ID and the
   target ID of each workload, with the trust bundle of the trust domain. Do
   this before any step that edits a workload value.
5. While the flag is off, make each workload with explicit values valid under
   the profile: one SPIFFE ID of the pod in `uris` (the one that its peers
   authorize) and `eku: client,server`. Such a request issues with and without
   the flag. Check both sources for each key: a value in the pod metadata that
   the projection does not override is the effective value. Do not remove a
   `uris` or `eku` key in this step.
6. Set `signer.x509_svid_profile: true` and roll out the controller. Check that
   each replica runs with `--x509-svid-profile=true`; the leader can move to
   any replica.
7. Wait for each workload to renew. Read the next mounted certificate from the
   credential bundle of the pod, for example `kubectl exec <pod> -- cat
   /var/run/x509/credentialbundle.pem | openssl x509 -noout -ext
   subjectAltName,extendedKeyUsage`: one URI SAN, the expected ID, both usages.
   Check that the application reloaded the credential bundle, and that no
   request has a `Denied` condition with reason
   `InvalidUnverifiedUserAnnotations`.
8. Only for a workload that must change to the service-account ID: authorize
   that ID at its peers (step 4), then clear a shadowed `uris` value in the pod
   metadata, and only then remove the `uris` key of the projection. While the
   pod metadata holds a `uris` value, removing the projection key does not
   select the default: with two URIs in the metadata the renewal is denied, and
   with one pod ID in the metadata the old ID stays. A workload that requested
   the pod ID gets a different ID, the service-account ID, and each pod of the
   account gets that same ID. Check the next mounted ID and the reload as in
   step 7.

A workload that the profile denies is denied at its next renewal. Its current
certificate stays valid until it expires.

**Direct PodCertificateRequest writers.** The access policy checks Pods. A
client that creates a PodCertificateRequest directly does not create a Pod, so
the policy does not judge it. The controller checks that the named pod exists
with the same UID and is not being deleted, and it applies the profile, but it
does not repeat the namespace and account rules of the policy. Grant `create`
on `podcertificaterequests` to the nodes only, and review each other grant.

**Revoking access.** Removing the namespace label, or an account from the
annotation list, stops new pods only. A pod that already runs keeps its
projection and renews with the profile defaults. To revoke access:

1. Remove the label or the account from the list, so that no new pod is
   admitted.
2. Delete or move each pod of the namespace or account that has a projection
   for the signer, so that it requests no new certificate.
3. Remove the ID of the workload from the authorization of its peers. The
   signer has no revocation list: a certificate that it issued stays valid
   until it expires. Only a CA rotation invalidates it earlier, for every
   workload of the CA.

**Rollback.** Before you remove the flag, restore compatible values on each
workload that depends on the profile defaults: a `uris` value with the ID that
its peers authorize, and `eku: client,server` where it needs client use. Check
both sources: a pod metadata value applies where the projection does not set
the key. Without the flag, a projection without an effective `eku` key gets
`serverAuth` only, and one without an effective `uris` key gets no URI SAN, at
its next renewal. A workload with explicit values keeps them.

To run SVIDs and other certificates side by side, run a second signer release
with its own signer name and CA. Use
[`examples/workload-pod-x509-svid.yaml`](https://github.com/rafpe/pod-certificate-signer/blob/main/examples/workload-pod-x509-svid.yaml)
for a workload without an identity annotation.
[ADR-0010](adr/0010-x509-svid-leaf-profile.md) records the decision and the
alternatives.

### Limits of the comparison

The comparison is a string comparison inside one signer configuration. These
limits apply. The list is not complete.

With the flag off:

1. The signer issues a short name to pods in more than one namespace. It
   issues `api` to a pod named `api` in any namespace, and `web-0.nginx` to a
   pod or service account `web-0` in a namespace named `nginx`. The same
   spelling can name a pod `web-0` under a headless Service `nginx` in another
   namespace, or a name in a private DNS zone that ends in `pod` or `svc`. It
   issues `example.com` to a pod `example` in a namespace named `com`.
2. The default common name is the pod name, also with a dot, when the pod name
   has at most 64 characters, and a requested `cn` equal to it is accepted.
3. With a cluster FQDN that ends in `pod` or `svc`, the signer can issue the
   same DNS name as a short form to a pod with a dotted name and as a full name
   to a pod in another namespace.
4. A request can be signed with a common name and no SAN, when the default DNS
   SANs are omitted, the request asks for no SAN, and a common name is set. Some TLS clients check the
   common name when there is no DNS SAN.

With the flag on, limits 1 to 4 do not apply in the form above. A certificate
can still have no DNS SAN when it has a URI SAN. These limits apply in both
modes:

5. The DNS names under the cluster FQDN derive from the pod name. The signer
   issues `kubernetes.default.svc.<fqdn>` to a pod named `kubernetes` in
   namespace `default`, the name of a pod under a headless Service to a pod
   named like it, and an IP-style pod name to a pod named like it.
6. SPIFFE IDs use names, not UIDs. Pods that run as the same service account
   get the same service-account SPIFFE ID, and so does a new object with the
   same name.
7. The signer does not control how a client resolves a name (search suffixes,
   `ndots`), which other CAs it trusts, or which other zones use the cluster
   domain.
8. The comparison uses the resolved value. It does not depend on which
   placeholders or literals produced it.

### Issued certificates and containment

A release, a flag change or an admission policy changes new signing. It does
not change a certificate that the signer already signed: its `notBefore` and
`notAfter` stay as signed. Whether a relying party accepts it depends on that
party's trust and checks. The validity interval is the `duration` annotation
(default `24h`), limited by the `maxExpirationSeconds` of the request. The controller keeps previous CAs in the
ClusterTrustBundle (`--max-previous-ca-certs`, default 2), so a CA rotation
keeps the old CA in the bundle.

1. **Find candidates.** A `signed` audit record is a signing attempt. Its
   follow-up record, with the same fingerprint, is `published` (the API server
   accepted the certificate), `superseded` (not published), or `unknown` (the
   status write may have committed). This command lists each signed attempt
   with its follow-up event, and each follow-up whose signed record is not in
   the input:

   ```sh
   jq -sc '
     map(select(.kind=="CertificateAuditRecord")) as $all
     | ($all | map(select(.event=="published" or .event=="superseded" or .event=="unknown"))
             | map({key: .certificate.fingerprint, value: .event}) | from_entries) as $follow
     | ($all | map(select(.event=="signed") | .certificate.fingerprint)) as $signed
     | ($all | map(select(.event=="signed"))
             | map({ns: .request.namespace, pcr: .request.name, requestUID: .request.uid,
                    pod: .workload.pod.name, sa: .workload.serviceAccount.name,
                    cn: .certificate.commonName, dns: .certificate.dnsNames,
                    fingerprint: .certificate.fingerprint, notAfter: .certificate.notAfter,
                    followUp: ($follow[.certificate.fingerprint] // "none")})[]),
       ($all | map(select((.event=="published" or .event=="superseded" or .event=="unknown")
                          and ((.certificate.fingerprint as $f | $signed | index($f)) == null)))
             | map({ns: .request.namespace, pcr: .request.name, requestUID: .request.uid,
                    fingerprint: .certificate.fingerprint, followUp: .event,
                    signedRecord: "missing"})[])' signer-stdout.jsonl
   ```

   Filter the output for the names in question in `cn` and `dns`. Confirm each
   candidate whose follow-up is `unknown` or `none`, and each follow-up without
   a signed record, against the request status or the API server audit log.
   Missing records do not prove that no certificate exists: audit can be off
   (`audit.enabled`), the signer drops a record that it cannot write in time,
   collection can lose lines, and releases before 3.2.0 write no records.
   3.1.0 logs an `issued certificate` line with `commonName` and `dnsNames` at
   info level on stderr. 2.0.0 to 3.0.1 log `Successfully issued certificate`
   without these fields.
2. **Stop refresh.** Delete the pods that hold the certificates, or remove the
   `podCertificate` volume.
3. **Remove trust in the old CA**, when a certificate must stop validating
   before its `notAfter`. Rotate to a new CA with a **new key pair**. Let the
   workloads get certificates from the new CA. Then set
   `--max-previous-ca-certs=0` and remove the old CA from the other trust stores
   of the relying parties. A relying party stops accepting a certificate from
   the old CA for new validations after it reloads its trust; kubelet updates a
   projected bundle with a delay (see [Operations](operations.md)). An
   established TLS connection is not closed by this. This also removes trust in
   all other certificates from the old CA.

### Compatibility: pod and service-account names with dots (3.2.1)

With `--allow-unverified-identities` and `--require-namespaced-identities` off,
3.2.1 removes the three derivations above for names with a dot. A request that asks for such a string is denied
unless another derivation of the request produces the same string, or the
value is a `cn` equal to the default common name. One denied value denies the
whole request: a pod that runs as the service account `team.api` and requests
`${pod.name}.${pod.namespace}.svc,${pod.serviceAccountName}.${pod.namespace}`
gets no certificate. The default certificate does not change.

To migrate, remove the short form from the request. Use
`${pod.name}.${pod.namespace}.svc.${cluster.fqdn}` and the SPIFFE ID of the
service account instead. These values also pass with the flag on, within the
length limits.

### Moving to `--require-namespaced-identities` (4.0.0 default)

Turn the flag on before 4.0.0 to find the workloads that it affects:

- Use the 3.2.1 image or later.
- The default certificate has no common name, and Go then marks the SAN
  extension critical (RFC 5280). A peer that reads or authorizes the common
  name must change, or the workload sets `cn` to
  `${pod.name}.${pod.namespace}.svc.${cluster.fqdn}` within 64 characters.
- A request for a short spelling is denied. The `ShortIdentityDeprecated`
  events show some of these workloads beforehand. They are best-effort, and
  they do not appear with `--allow-unverified-identities`.
  `examples/workload-pod.yaml` requests `<pod>.<ns>.svc` and `<sa>.<ns>`, so it
  is denied with the flag on.
- A certificate needs a DNS or URI SAN. A pod with a label longer than 63
  characters in its name has no default DNS SAN, so it needs a SPIFFE ID in the
  `uris` annotation. With `--x509-svid-profile` the signer adds the
  service-account ID, so such a pod needs no annotation.
- Turn off `--allow-unverified-identities`, or set
  `--require-namespaced-identities=false` explicitly before you upgrade to
  4.0.0.
- Check that the cluster FQDN does not end in `pod` or `svc`.

**Escape hatch (not recommended).** `--allow-unverified-identities` (Helm:
`signer.allow_unverified_identities: true`) turns off the verified identity
set. Use it with an **authorization** policy that limits which identities each
workload can request, on the input paths that are on: the request
`userAnnotations`, the pod annotations while `--allow-pod-annotations` is on,
and the CSR while `--honor-csr-sans` is on. The chart DNS SAN policy
(`admissionPolicies.dnsSANValidation`) checks syntax. It is not an
authorization policy.

> [!WARNING]
> **Breaking change (2.0.0).** Earlier releases did not compare literal
> `cn`/`san`/`ip-san`/`uris` values with a verified identity set. They also included `clientAuth` in the
> default extended key usage. Both defaults changed. The signer now denies
> unverified identities, and the default EKU is only `serverAuth`. To restore
> the previous behavior, set `signer.allow_unverified_identities: true` **and**
> add `eku: server,client`. The recommended migration is different. Change
> literal values to `${...}` interpolation, and request client authentication
> explicitly with `eku`.

### Restricting annotations with a ValidatingAdmissionPolicy

[`examples/validating-admission-policy.yaml`](https://github.com/rafpe/pod-certificate-signer/blob/main/examples/validating-admission-policy.yaml)
contains a `ValidatingAdmissionPolicy` and binding that you can apply as they
are. At admission time, they control which pods can set signer-prefixed
`userAnnotations`:

- `cn`, `san`, `ip-san` and `uris` request an identity. The policy rejects them
  unless the namespace of the pod has an allowlist label. It limits which
  namespaces can request identities. It does not limit which identity a pod in
  an allowed namespace requests, and it does not cover CSR SANs. This also applies to
  the deprecated pod `annotations` path. That path is on by default and is
  otherwise an open bypass. `--allow-pod-annotations=false` closes it at the
  signer instead.
- `eku`, `duration` and `refresh` only change a certificate that the pod can
  already get. Thus any namespace can set them.
- The policy rejects all other keys with the signer prefix as typos.

[`examples/validating-admission-policy-eku.yaml`](https://github.com/rafpe/pod-certificate-signer/blob/main/examples/validating-admission-policy-eku.yaml)
is a second, standalone example for `eku`. It uses a namespace label to control
which extended key usages a workload can request: `server`, `client`, or both.
Thus you can limit client-auth certificates to specific namespaces. Its
`profileSigner` variable is `false` by default: then a projection without an
`eku` key is always admitted, which matches a signer without
`--x509-svid-profile` (server usage only). For a signer with the flag, set
`profileSigner` to `true`: then a projection without an `eku` key needs the
namespace profile `both`, because the signer gives it client and server usage.
The policy reads only the `userAnnotations` of the projection. While
`--allow-pod-annotations` is on (the chart default until 4.0.0), the signer
reads an `eku` key that the projection does not set from the pod metadata, so
a pod metadata value `client,server` gives client usage that the policy does
not see, with or without the profile. When you enforce an EKU restriction,
turn the fallback off, or extend the policy to `object.metadata.annotations`.

[`examples/validating-admission-policy-x509-svid.yaml`](https://github.com/rafpe/pod-certificate-signer/blob/main/examples/validating-admission-policy-x509-svid.yaml)
limits which namespaces and service accounts may use a signer with
`--x509-svid-profile`. It checks every projection for the signer, also one
without annotations: the namespace needs the label
`pcs.example.org/x509-svid=true`, and the service account of the pod must be
in the namespace annotation `pcs.example.org/x509-svid-service-accounts`. It
checks Pod CREATE only: it does not judge a pod that already runs, and
removing the label does not revoke such a pod (see the rollout and the
revocation steps of [X.509-SVID profile](#x509-svid-profile)). It does not
judge a direct PodCertificateRequest writer: keep the RBAC for
PodCertificateRequests limited to the nodes.

**When to use it.** If you enable `--allow-unverified-identities`, this policy
alone does not replace the verified identity set: within an allowed namespace,
a pod author can still request any name. Add rules that limit the values each
workload can request. Also apply it with the default constraints, as defense
in depth. Admission rejects a bad pod immediately with an error. Without
the policy, the volume does not mount, and you must find the `Denied` request.

### Preventive DNS SAN admission policy

The chart can also manage a DNS SAN policy for this signer. Policies are in the
`admissionPolicies` map, so you can select each policy independently as the
catalog grows:

```yaml
admissionPolicies:
  dnsSANValidation:
    enabled: true
    validationActions:
      - Warn
      - Audit
    namespaceSelector: {}
    objectSelector: {}
```

The policy examines Pods on create and update. It applies when a projected
`podCertificate` volume names the `signer.name` of this chart and sets the
matching `-san` `userAnnotations` key. The policy expands the values that are
available at admission time: `${pod.name}`, `${pod.namespace}`,
`${pod.serviceAccountName}`, and `${cluster.fqdn}`. Then it checks the
comma-separated DNS names for label length, total length, and DNS-1123 syntax.

The policy ignores these items, which stay the responsibility of the signer:

- other signers
- Pods without an explicit SAN annotation
- CSR SANs
- generated defaults

Start with `Warn` and `Audit`, and monitor the warnings and audit events. If
necessary, use `namespaceSelector` or `objectSelector` to limit the rollout. Then
change to `Deny`. Kubernetes does not allow `Deny` and `Warn` together in one
binding, and the chart schema rejects that combination. The feature is disabled
by default. Enabling a cluster-scoped admission control is a rollout decision
for the operator.

This policy adds defense in depth. It does not replace signer validation. The
signer validates annotation, CSR, and generated DNS SANs after it selects the
source. It does this both with the default constraints and with
`--allow-unverified-identities`. That flag only turns off the verified identity
set. It does not permit malformed DNS identities. The policy is a syntax check,
not an authorization policy.

## Key types

Kubelet generates the key pair for the `keyType` of the `podCertificate`
projection. The signer issues a leaf for that public key with the configured
CA. The CA key type does not depend on the leaf key type.

| `keyType` | Leaf public key | Key usage | Kubernetes |
| --- | --- | --- | --- |
| `RSA3072`, `RSA4096` | RSA | `digitalSignature`, `keyEncipherment` | 1.37+ |
| `ECDSAP256`, `ECDSAP384`, `ECDSAP521` | ECDSA | `digitalSignature` | 1.37+ |
| `ED25519` | Ed25519 | `digitalSignature` | 1.37+ |
| `MLDSA44`, `MLDSA65`, `MLDSA87` | ML-DSA (FIPS 204) | `digitalSignature` | 1.38+, `PodCertificateMLDSA` feature gate |

The identity, lifetime and authorization rules are the same for every key
type. The signer denies a request with any other key with reason
`UnsupportedKeyType`, and a request whose stub CSR does not parse with the same
reason.

The workload selects the algorithm with `keyType`. Kube-apiserver checks the
key type, the RSA modulus size, the ECDSA curve and the ML-DSA parameter set
when it admits the pod and the PodCertificateRequest. The signer accepts each
key family of the table in an admitted request. It has no separate algorithm
policy and no flag that limits the key types.

### ML-DSA keys (Kubernetes 1.38)

Kubernetes 1.38 adds the ML-DSA key types behind the `PodCertificateMLDSA`
feature gate. The gate is beta. It is on by default only when the minimum
compatibility version of the cluster is 1.38. The gate is a prerequisite for a
new pod that requests an ML-DSA key and for the kubelet that generates the key.
Enable it on kube-apiserver and on every kubelet that runs ML-DSA workloads,
for example `--feature-gates=PodCertificateMLDSA=true`. Without the gate,
kube-apiserver refuses a new pod that requests an ML-DSA key, and kubelet
creates no request for it.

The gate does not apply to PodCertificateRequest objects. Kube-apiserver 1.38
admits a PodCertificateRequest with a valid ML-DSA stub CSR also when the gate
is off. Thus a client that is authorized to create PodCertificateRequests can
send an ML-DSA request to the signer directly.

Kubernetes 1.37 does not define the ML-DSA key types. Its kube-apiserver
rejects a pod that requests `MLDSA44`, `MLDSA65` or `MLDSA87`, and no
PodCertificateRequest reaches the signer. The other key types work as before.
Kube-apiserver 1.37.0 returns this error:

```text
spec.volumes[0].projected.sources[0].podCertificate.keyType: Unsupported value: "MLDSA65": supported values: "RSA3072", "RSA4096", "ECDSAP256", "ECDSAP384", "ECDSAP521", "ED25519"
```

Kube-apiserver 1.37.0 also rejects a Deployment whose pod template requests an
ML-DSA key. The error shows in the output of `kubectl apply`, with the field
path `spec.template.spec.volumes[0]...`. The Deployment is not created, so no
ReplicaSet and no ReplicaSet event exist.

The signer needs no flag or Helm value for ML-DSA. Signer versions before the
ML-DSA support deny these requests with reason `UnsupportedKeyType`.

```yaml
      volumes:
        - name: x509
          projected:
            sources:
              - podCertificate:
                  signerName: example.org/signer
                  keyType: MLDSA65   # or MLDSA44, MLDSA87
                  credentialBundlePath: credentialbundle.pem
```

`examples/workload-pod-mldsa.yaml` is a complete pod. The bundle holds the
ML-DSA private key in PKCS#8 form and the chain. Go 1.27 `crypto/mldsa` and
`crypto/tls` (TLS 1.3) can use it. Clients that verify the leaf must support
ML-DSA public keys. The CA signature on the leaf uses the algorithm of the CA
key. ML-DSA CA keys are out of scope and not tested.

## Validation rules

The controller does these validations by default:

1. **Required flags set.** `--signer-name` must not be empty, and
   `--cluster-fqdn` must not be empty. Otherwise the controller does not start.
2. **Cluster FQDN valid.** `--cluster-fqdn` must be a DNS-1123 subdomain. An
   invalid value stops controller startup.
   **Trust domain valid.** A given `--trust-domain` must be 1 to 255 bytes of
   labels of lowercase ASCII letters, digits, `-` and `_`, separated by single
   dots, with no empty label. An empty or invalid value stops controller
   startup.
3. **CA files present.** The mounted CA certificate and key files must exist and
   load.
4. **CA valid.** The certificate must be a CA certificate with the `certSign`
   key usage. It must not be expired. Its `NotBefore` must not be more than 5
   minutes in the future. Every certificate after it in `tls.crt` must pass the
   checks in [Intermediate CAs](#intermediate-cas): order, validity, no
   repeats, no damaged PEM block and the size limits.
5. **Request configuration.** The signer validates the
   `unverifiedUserAnnotations` (or the deprecated pod annotations). It uses the
   same constraints that the apiserver applies to the request status. Thus it
   denies misconfigurations immediately:
   - The duration is a minimum of `1h`. It is not more than the
     `spec.maxExpirationSeconds` of the request (default `24h`). The signer
     reduces the default duration to that maximum.
   - The refresh hint is in the `beginRefreshAt` range: a minimum of `10m`, and a
     maximum of the certificate duration minus `10m`.
   - `eku` accepts `client`, `server`, or both. An unknown token denies the
     request. The default is only `serverAuth`. With `--x509-svid-profile` the
     default is `clientAuth` and `serverAuth`, and only both are accepted. Certificates for non-RSA keys
     (ECDSA, Ed25519 and ML-DSA) have only the `digitalSignature` key usage.
     Certificates for RSA keys also have `keyEncipherment`.
   - Each selected DNS SAN is a DNS-1123 subdomain. Each label has a maximum of
     63 characters, and the full name a maximum of 253 characters. The signer
     rejects invalid values. It does not shorten or change them. The signer
     rejects wildcard SANs.

## Controller CLI flags

The chart sets these flags from Helm values. Usually you do not set them
directly.

```
  -allow-pod-annotations
        Fall back to the pod's own annotations for items the request's
        userAnnotations do not carry. Deprecated; removed in 4.0.0. On by
        default until then; set false to close the pod-annotation path.
  -allow-unverified-identities
        Turn off the verified identity set (see "Identity constraints" in
        docs/configuration.md). Off by default.
  -require-namespaced-identities
        Remove the short forms from the verified identity set and the default
        common name (see "Identity constraints" in docs/configuration.md).
        Needs the 3.2.1 image. Off by default; 4.0.0 turns it on.
  -audit-enabled
        Write a best-effort issuance audit record, one JSON line on stdout,
        for each signing attempt and each terminal outcome. The signer reports
        a dropped record on the operational log. On by default.
  -audit-max-copied-keys int
        Maximum number of pod labels that one record copies, and separately
        of pod annotations. 1 to 256 (default 32).
  -audit-max-record-bytes int
        Maximum size of one record line in bytes. 4096 to 262144 (default 16384).
  -audit-max-value-length int
        Maximum length in bytes of each label value, annotation value,
        supplied value and denial or failure message. The signer cuts a
        longer value to this limit and then appends "...[truncated]"
        (14 bytes). 1 to 4096 (default 256).
  -audit-pod-annotations value
        Comma-separated pod annotation keys to copy into each record. Exact
        keys or prefixes that end in "*". A bare "*" is not allowed. Empty by
        default.
  -audit-pod-labels value
        Comma-separated pod label keys to copy into each record. Exact keys or
        prefixes that end in "*". A bare "*" copies all labels. Empty by default.
  -audit-record-supplied-values
        Add the raw values of the supplied configuration annotations to the
        record. Off by default: the record has only their names.
  -ca-cert-path string        CA certificate file.
  -ca-key-path string         CA private key file.
  -check-ca
        Check the files of -ca-cert-path and -ca-key-path with the load code
        of the startup, print the result and exit: 0 when the signer accepts
        the files, 1 when it refuses them. Needs no -signer-name, no
        kubeconfig and no network. Other flags are parsed but have no
        effect.
  -cluster-fqdn string        FQDN of the cluster (default "cluster.local").
  -enable-annotation-interpolation
        Allow ${...} placeholders in certificate configuration annotations,
        resolved from the verified request fields. On by default; set false to
        deny values containing ${...} instead of resolving them.
  -health-probe-bind-address string   Probe endpoint address (default ":8081").
  -honor-csr-sans             Honor DNS/IP SANs from the kubelet PKCS#10 CSR.
  -kubeconfig string          Kubeconfig path; only for out-of-cluster runs.
  -leader-elect               Enable leader election.
  -leader-election-id string  Leader-election Lease name (default "pcs-leader-election").
  -leader-election-namespace string   Leader-election namespace (default: pod's namespace).
  -max-concurrent-reconciles int      Max concurrent reconciles (default 5).
  -max-previous-ca-certs int  Previous CAs retained across rotation (default 2).
  -metrics-bind-address string        Metrics server address (default ":9090").
  -metrics-secure
        Serve /metrics over HTTPS and require authn (TokenReview) + authz
        (SubjectAccessReview) for every scrape. On by default; set false for the
        legacy unauthenticated plaintext endpoint.
  -reconcile-timeout duration Per-reconcile timeout (default 5m0s).
  -require-ca-history
        Refuse to start when the signer's ClusterTrustBundle does not exist,
        instead of starting with an empty previous-CA history. Off by default;
        turn it on once the bundle has been published (see ADR-0004).
  -signer-name string         Only sign requests with this .spec.signerName. Required.
  -x509-svid-profile
        Issue every certificate as an X.509-SVID leaf: one URI SAN (by default
        the service-account SPIFFE ID) and the client and server extended key
        usages (see "X.509-SVID profile" in docs/configuration.md). Off by
        default.
  -trust-domain value
        SPIFFE trust domain of the two SPIFFE IDs in the verified identity set
        (see "SPIFFE trust domain" in docs/configuration.md). Unset by default:
        the trust domain is then the --cluster-fqdn value.
  -zap-* ...                  Standard zap logging flags (encoder, level, time encoding).
```

Exit code 0 of `-check-ca` means that the signer accepts the files. It does
not show that the chain covers the requested certificate lifetimes. See
[Check every certificate in tls.crt](#check-every-certificate-in-tlscrt).

The `-audit-*` flags configure the issuance audit record. The chart sets them
from the `audit` values. See [Auditing](auditing.md).

The chart sets `--leader-election-id` to the release `fullname`, not to the flag
default. The chart sets `--zap-log-level`, `--zap-encoder` and
`--zap-time-encoding` from the `log` values.

## Helm values

The [chart README](../charts/pod-certificate-signer/README.md) is the full values
reference. It gives every key, every default, and the CA source abstraction.
[`values.yaml`](../charts/pod-certificate-signer/values.yaml) also documents each
value inline. The most important values follow.

### Providing the CA

The signing CA is in `signer.ca`, with an explicit `source`:

- **`secretRef` (recommended, default).** The chart mounts an existing Secret.
  The private key stays in a Secret, and the chart adds a read-only volume for
  you. The chart projects only the CA certificate and key into the pod.
  `signer.ca.secretRef.name` is **required**. An empty name stops
  `helm install` or `helm upgrade` at render time.
- **`file` (advanced, bring your own mount).** You mount the certificate and key
  through `.Values.volumes` and `.Values.volumeMounts`. Then you set
  `signer.ca.file.certPath` and `keyPath` to their paths.

```yaml
signer:
  name: example.org/signer
  ca:
    source: secretRef
    secretRef:
      name: podcertificate-signer-ca
      certKey: tls.crt
      keyKey: tls.key
      mountPath: /app/signer/ca
```

#### Intermediate CAs

The signing CA can be an intermediate CA. Put the signing CA first in
`tls.crt` and its issuers after it, in order, as cert-manager writes `tls.crt`.
The same order applies to both CA sources of the chart, `secretRef` and `file`.
The signer returns this chain in each `certificateChain`: the leaf, the signing
CA and then its issuers. It does not return a self-signed root at the end of
`tls.crt`. Verifiers must hold that root as their trust anchor. cert-manager
usually does not write the root into `tls.crt`, and the signer does not need
it. When `tls.crt` holds only the signing CA, the chain is the leaf and the
signing CA. The signer always returns the signing CA, also when it is
self-signed.

The issued chain is not the trust bundle. The `ClusterTrustBundle` holds the
current and the previous signing CAs only, not their issuers or the root. A
workload that trusts the `ClusterTrustBundle` trusts the signing CA directly.
A verifier that trusts only the root uses the issuers in the chain.

The signer reads the chain each time that it loads the CA, so a CA reload also
reloads the chain. A change to an issuer only, with the same signing CA, is a
CA change too. The signer refuses the files in these cases:

- The first certificate in `tls.crt` does not match `tls.key`.
- A PEM block in `tls.crt` is damaged or incomplete, for example a block with
  bad base64 or without its `END` line. Text between blocks is allowed.
- A PEM block in `tls.crt` has the label `X509 CERTIFICATE` or
  `TRUSTED CERTIFICATE`. Each certificate must have the label `CERTIFICATE`.
  OpenSSL reads the other two labels as certificates, but releases up to 3.2.1
  skipped them, so an issuer could disappear from the chain. The error names
  the block number and the label. Other blocks are ignored as in 3.2.1, for
  example a private key in a combined file.
- `tls.crt` or `tls.key` is larger than 256 KiB, or more than 8 certificates
  follow the signing CA.
- A certificate does not name the certificate after it as its issuer, or is
  not signed by it.
- A certificate repeats an earlier one, or a certificate follows a self-signed
  root. A self-signed signing CA must be the only certificate.
- A certificate in `tls.crt` has expired, or its `notBefore` is more than 5
  minutes in the future. This applies to the signing CA, to each issuer and to
  a root at the end of the file.
- The signing CA and its issuers take more than 102,400 bytes of PEM, the
  limit of `status.certificateChain`. No leaf fits after them.

The 5-minute tolerance absorbs a small clock difference between the issuer of
the CA and the node. It has an effect: a certificate whose `notBefore` is less
than 5 minutes in the future loads, and the signer issues with it at once.
Verifiers apply no such tolerance and reject those chains until the
`notBefore`. Rotate to a new issuer only after its `notBefore` has passed on
the verifiers.

At startup a refused file stops the signer. On a reload it keeps the last good
CA and chain and records a failed reload. Sign also checks each link of the
chain that it returns, and the size of the chain with the leaf. A broken link,
or a chain larger than 102,400 bytes, fails the request with `SigningFailed`.
The signer then also writes a `failed` audit record, when auditing is enabled
and the `Failed` status write succeeded. Sign returns this error before the
controller writes the status, so the oversized status itself does not cause a
retry loop. Sign creates the leaf before the size check. Thus a stale read of
the request or a failed status write can still make the controller sign the
request again.

A leaf `notAfter` is never later than the earliest `notAfter` in `tls.crt`.
That certificate can be the signing CA, an intermediate, or the root. A
verifier rejects a leaf when any certificate on its path has expired. When the
requested lifetime ends after that `notAfter`, the signer does not issue a
shorter certificate. It requeues the request with the `CASignerUnusable`
reason, the same as for an expiring signing CA. The request retries with
backoff. A CA reload does not wake it, so it can take some minutes to issue
after you renew the limiting certificate. The gauge
`ca_expiration_timestamp_seconds` reports this earliest `notAfter`, also when
it belongs to a root that the signer does not return. The expiry alert in
[operations.md](operations.md#metrics) uses it.

The signer checks each link of the chain, not the whole path. It does not
check path length constraints, name constraints or certificate policies. An
issuer without a key usage extension passes the link check, and an issuer with
a key usage extension must have `keyCertSign`. The signing CA must have
`keyCertSign` in all cases. The two trust models check different things:

| Verifier trusts | Checks path length and name constraints of the issuers |
| --- | --- |
| Only the root | Yes. A leaf outside the constraints of an issuer fails. |
| The signing CA, for example through the `ClusterTrustBundle` | No. The issuers are not on its path. |

Thus a chain can load and issue, and a verifier that trusts only the root can
still reject the leaf. Check the constraints of your issuers against the SANs
that the signer issues, for example the SPIFFE trust domain. ADR-0012 records
this limit.

#### Check every certificate in tls.crt

Do this check before you upgrade to the release with this change, and before
each CA rotation. The signer checks every certificate in `tls.crt`, not only
the first one. `openssl x509` shows only the first certificate of a file.

1. Read `tls.crt` and `tls.key` from the Secret into a private directory:

   ```sh
   mkdir -m 700 ca-check && cd ca-check
   kubectl -n pcs-system get secret podcertificate-signer-ca \
     -o jsonpath='{.data.tls\.crt}' | base64 -d > tls.crt
   kubectl -n pcs-system get secret podcertificate-signer-ca \
     -o jsonpath='{.data.tls\.key}' | base64 -d > tls.key
   ```

2. Run the check mode of the signer image of the release that you upgrade to.
   `--check-ca` runs the load code of the signer startup on the two files,
   prints the result and exits. It needs no cluster and no network:

   ```sh
   docker run --rm --network none --user "$(id -u):$(id -g)" \
     -v "$PWD:/ca:ro" ghcr.io/rafpe/pod-certificate-signer:<version> \
     --check-ca --ca-cert-path=/ca/tls.crt --ca-key-path=/ca/tls.key
   ```

   The exit code is 0 when the signer accepts the files and 1 when it refuses
   them. On success, the check prints one line for each certificate with its
   subject and `notAfter`, the earliest expiry and the remaining time. It
   prints a warning, and still exits 0, when the earliest expiry is less than
   24 hours away. On failure, it prints the error that the signer logs at
   startup, for example:

   ```text
   result: the signer refuses the CA files: load CA from /ca/tls.crt and /ca/tls.key: chain certificate 1 (CN=intermediate): has expired
   ```

   The check prints no key material. Delete the `ca-check` directory after the
   check, because it holds the private key.

3. Compare the earliest expiry that the check prints with the longest
   requested lifetime plus the time of the rollout. The requested lifetime is
   the `duration` annotation (default `24h`), limited by the
   `maxExpirationSeconds` of the request. Exit code 0 does not show that the
   chain covers this time. When the earliest expiry is sooner, the signer
   does not issue such a request. The request requeues with `CASignerUnusable`
   and gets no condition. Renew the certificate with the earliest expiry
   first.

4. If you have the root, verify the path of the signing CA. The command must
   print `tls.crt: OK`:

   ```sh
   openssl verify -CAfile root.pem -untrusted tls.crt tls.crt
   ```

   This command checks the signing CA only. The signing CA is its target, so
   the path has one CA less than the path of a leaf, and it has no workload
   SANs. It prints `OK` for a chain whose intermediate has path length 0, or
   whose name constraints exclude the SPIFFE trust domain. Every leaf of such
   a chain fails at a verifier that trusts only the root.

5. Verify a workload certificate against the root. The command must print
   `leaf.pem: OK`:

   ```sh
   openssl verify -CAfile root.pem -untrusted tls.crt leaf.pem
   ```

   `leaf.pem` must have the SANs that the signer issues for your workloads,
   for example the SPIFFE ID of the trust domain. Use one of these sources:

   - A certificate that the running signer issued. Take the first certificate
     from the credential bundle of a pod. The bundle also holds the private
     key, so do not copy the whole file:

     ```sh
     kubectl exec <pod> -- cat /var/run/x509/credentialbundle.pem \
       | openssl x509 > leaf.pem
     ```

   - A test leaf that you sign with the signing CA key. Replace the SPIFFE ID
     with the ID of a workload. Add `DNS:` entries to `subjectAltName` when
     your workloads get DNS SANs:

     ```sh
     openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out leaf.key
     openssl req -new -key leaf.key -subj /CN=chain-check -out leaf.csr
     printf '%s\n' \
       'basicConstraints = critical, CA:FALSE' \
       'keyUsage = critical, digitalSignature' \
       'extendedKeyUsage = serverAuth, clientAuth' \
       'subjectAltName = URI:spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>' \
       > leaf.ext
     openssl x509 -req -in leaf.csr -CA tls.crt -CAkey tls.key -set_serial 1 \
       -days 1 -extfile leaf.ext -out leaf.pem
     ```

   The check mode and the signer do not check path length, name constraints
   or certificate policies (ADR-0012). `openssl verify` checks them for the
   leaf, so do this step even when the check mode accepts the files. A path
   length error is `error 25`, and an excluded name is `error 48`.

6. Correct `tls.crt` before the rollout. Renew an expired issuer. Remove a
   certificate that is not in the issuer chain of the signing CA, and remove a
   repeated certificate.

With Helm, `signer.ca.preUpgradeCheck.enabled: true` runs the same check as a
`pre-upgrade` hook Job with the new image. A refused file then stops
`helm upgrade` before the Deployment changes. The hook is off by default. See
[Check the CA before an upgrade](../charts/pod-certificate-signer/README.md#check-the-ca-before-an-upgrade).

Without the signer image, check each certificate with `openssl`:

1. Show each certificate. Each block must print without an error:

   ```sh
   awk '/-----BEGIN/{n++} n{print > ("cert-" n ".pem")}' tls.crt
   for f in cert-*.pem; do
     echo "== $f"
     openssl x509 -in "$f" -noout -subject -issuer -startdate -enddate
   done
   ```

2. Check the output:
   - The `issuer` of each certificate is the `subject` of the next one.
   - No certificate appears twice, and nothing follows a self-signed root
     (`subject` equal to `issuer`).
   - No `notAfter` (`enddate`) is in the past, and no `notBefore`
     (`startdate`) is in the future.
3. Make sure that the key matches the first certificate. The two commands
   must print the same digest:

   ```sh
   openssl x509 -in cert-1.pem -noout -pubkey | openssl sha256
   openssl pkey -in tls.key -pubout | openssl sha256
   ```

These `openssl` steps do not cover every check of the signer, for example the
size limit of the chain. The check mode does.

Releases up to 3.2.1 read only the first certificate in `tls.crt`. They
accepted a file with an expired intermediate or an unrelated certificate after
the signing CA. A verifier that trusts the signing CA directly still accepted
their leaves. The current release refuses such a file and does not start. A
running signer keeps its last good CA, but a new pod of the rollout has no
last good CA.

### Metrics authentication

The metrics endpoint (`:9090/metrics`) is **secure by default**
(`metrics.insecure: false`). The controller serves it over **HTTPS**. Each scrape
must have **authentication** with a Kubernetes bearer token, which a
`TokenReview` verifies. Each scrape must also have **authorization**: a
`SubjectAccessReview` for `get` on the `/metrics` nonResourceURL. Before this
change, any pod that could reach the Service could scrape the controller
metrics.

> [!WARNING]
> **Breaking change.** Unauthenticated plaintext scrapes that worked before now
> fail. A scraper must send a `ServiceAccount` token. It must also trust the
> self-signed serving certificate of the controller, or skip verification.

To let Prometheus scrape the secure endpoint, do these steps:

1. Bind the `*-metrics-reader` `ClusterRole` of the chart to the ServiceAccount
   that Prometheus uses to scrape. The role grants `get` on the `/metrics`
   nonResourceURL.

   > [!IMPORTANT]
   > **The name below uses the release name of these docs**
   > (`helm install pod-certificate-signer`). The chart `fullname` helper sets the
   > role name. The name is the release name, then the chart name, unless the
   > release name already contains the chart name. Thus a release called `pcs`
   > gets `pcs-pod-certificate-signer-metrics-reader`, not `pcs-metrics-reader`.
   > If the bound name does not exist, the `SubjectAccessReview` fails. Every
   > scrape then returns `403`, and the controller log does not show the cause.
   > Read the real name from the cluster:
   >
   > ```sh
   > kubectl get clusterrole -o name | grep metrics-reader
   > ```
   >
   > `roleRef` is immutable. To correct a binding, delete it and create it again.
   > You cannot patch it.

   ```yaml
   apiVersion: rbac.authorization.k8s.io/v1
   kind: ClusterRoleBinding
   metadata:
     name: prometheus-metrics-reader
   roleRef:
     apiGroup: rbac.authorization.k8s.io
     kind: ClusterRole
     name: pod-certificate-signer-metrics-reader
   subjects:
   - kind: ServiceAccount
     name: prometheus
     namespace: monitoring
   ```

2. Configure the scrape with the `https` scheme and the bearer token of the pod.
   Also give the serving CA, or set `insecureSkipVerify: true`. The serving
   certificate is self-signed. controller-runtime generates it in memory.

   With a Prometheus Operator `ServiceMonitor`:

   ```yaml
   endpoints:
   - port: metrics
     scheme: https
     bearerTokenFile: /var/run/secrets/kubernetes.io/serviceaccount/token
     tlsConfig:
       insecureSkipVerify: true
   ```

   Without the operator, use the equivalent `scrape_config`. The `keep` regex
   matches `<service name>;<port name>`. The service name comes from the same
   release-dependent `fullname` as the ClusterRole above:

   ```yaml
   - job_name: pod-certificate-signer
     scheme: https
     tls_config:
       insecure_skip_verify: true
     authorization:
       type: Bearer
       credentials_file: /var/run/secrets/kubernetes.io/serviceaccount/token
     kubernetes_sd_configs:
     - role: endpoints
       namespaces:
         names: [pcs-system]
     relabel_configs:
     - source_labels: [__meta_kubernetes_service_name, __meta_kubernetes_endpoint_port_name]
       action: keep
       regex: pod-certificate-signer;metrics
   ```

   Prometheus needs `get`, `list` and `watch` on `services`, `endpoints` and
   `pods` for discovery. That permission is separate from the metrics-reader
   role. The metrics-reader role only authorizes the scrape.

The chart grants the controller ServiceAccount `create` on `tokenreviews` and
`subjectaccessreviews`. The auth filter needs these permissions to call the
apiserver. Annotation-based Prometheus scraping (the `prometheus.io/*` pod
annotations) cannot send a token. Thus it cannot authenticate to the secure
endpoint. Use a `ServiceMonitor` (or equivalent) instead.

**Escape hatch.** To restore the legacy unauthenticated plaintext endpoint, set
`metrics.insecure: true`. The chart then renders `--metrics-secure=false`. Do
this only when a different control protects the metrics port, for example a
NetworkPolicy and a trusted network. The chart also has an optional
`metrics.networkPolicy` (disabled by default) that limits ingress to the metrics
port.

### Recommended production posture

The chart ships production-safe defaults, and needs no extra manifests. The
defaults are:

- the restricted Pod Security Standard: non-root, read-only root file system,
  and all capabilities dropped
- `replicaCount: 2` with leader election
- resource requests and limits
- a PodDisruptionBudget

Examine these two settings for your cluster:

- **Resource requests and limits.** The defaults fit a lightweight controller
  that is idle most of the time. Change them for the size of your cluster.
  `resources: {}` removes all limits from the container.

  ```yaml
  resources:
    requests:
      cpu: 100m
      memory: 128Mi
    limits:
      cpu: 500m
      memory: 256Mi
  ```

- **PodDisruptionBudget.** Enabled by default. The chart runs two
  leader-elected replicas. With `minAvailable: 1`, a node drain evicts one
  replica at a time, and one pod can always hold the lease.
  `unhealthyPodEvictionPolicy: AlwaysAllow` lets a drain evict a replica that is
  not Ready. Thus a bad pod cannot block the drain.

  ```yaml
  podDisruptionBudget:
    enabled: true
    minAvailable: 1
    maxUnavailable: ""   # mutually exclusive with minAvailable, which wins if both are set
    unhealthyPodEvictionPolicy: AlwaysAllow
  ```

> [!IMPORTANT]
> If you enable the HPA and it scales the Deployment down to one replica,
> `minAvailable: 1` blocks node drains for that single pod. In that case, change
> to `maxUnavailable: 1`.

## Next steps

To make sure that a setting is active, do these steps:

1. Read the flags that the chart rendered on the controller. The commands on
   this page use the `pcs-system` namespace and the
   `pod-certificate-signer` release name:

   ```sh
   kubectl -n pcs-system get deployment pod-certificate-signer \
     -o jsonpath='{.spec.template.spec.containers[0].command}'
   ```

2. Read the conditions of a `PodCertificateRequest`. A configuration error
   shows a `Denied` condition with reason `InvalidUnverifiedUserAnnotations`.
   The message gives the exact error:

   ```sh
   kubectl describe podcertificaterequest -n <namespace>
   ```

3. Read the controller logs:

   ```sh
   kubectl logs -n pcs-system deployment/pod-certificate-signer
   ```

Then continue with [Operations](./operations.md). It covers CA rotation,
metrics, alerts and troubleshooting.
