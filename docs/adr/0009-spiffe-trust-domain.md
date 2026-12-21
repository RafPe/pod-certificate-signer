---
status: accepted
date: 2026-12-21
decision-makers: RafPe
---

# Set the SPIFFE trust domain apart from the cluster FQDN with `--trust-domain`

Status note: the maintainer accepted the final implementation on 2026-12-21.

"Identity constraints" in
[docs/configuration.md](../configuration.md#spiffe-trust-domain) is the
reference for the behavior. This ADR records the decision and its reasons.

## Context and Problem Statement

The verified identity set of a request holds two SPIFFE IDs (see
[ADR-0001](0001-verified-identity-allowlist-boundary.md)):

- `spiffe://<fqdn>/ns/<ns>/sa/<sa>` for the service account of the pod.
- `spiffe://<fqdn>/ns/<ns>/pod/<pod>` for the pod.

Up to 3.2.1, `<fqdn>` is the value of `--cluster-fqdn`. That value is the DNS
suffix of the cluster. It also makes the default DNS SANs
(`<pod>.<ns>.pod.<fqdn>`, `<pod>.<ns>.svc.<fqdn>`), the DNS names in the verified
set, the `${cluster.fqdn}` placeholder and the DNS names of the optional DNS SAN
admission policy. So the SPIFFE trust domain is tied to the cluster DNS suffix.

This causes two problems:

1. **Two default installs issue the same ID.** Most clusters use the DNS suffix
   `cluster.local`. The signer issues a URI SAN only when a request asks for
   it. Pod `web` in namespace `pay`, with the service account `api`, that
   requests its service-account ID gets `spiffe://cluster.local/ns/pay/sa/api`
   in each cluster. A verifier that trusts the CAs of both clusters cannot tell
   from the ID which cluster issued it.
2. **The operator cannot choose the trust domain.** A SPIFFE trust domain is an
   administrative choice of the operator (SPIFFE-ID §2.1). SPIRE, Istio and
   cert-manager csi-driver-spiffe each let the operator set it. To change it in
   this signer, the operator must change the DNS suffix. That changes the DNS
   names of every certificate.

## Decision

Add an optional flag `--trust-domain` and the Helm value `signer.trust_domain`.

- **Unset (the default).** The trust domain is the effective `--cluster-fqdn`.
  This includes a custom cluster FQDN. A default install issues the same
  identity fields as before. The chart renders no `--trust-domain` argument
  when the key is missing.
- **Set.** The two SPIFFE IDs of the verified set use the trust domain as
  authority: `spiffe://<trust domain>/ns/<ns>/sa/<sa>` and
  `spiffe://<trust domain>/ns/<ns>/pod/<pod>`. When the authority changes
  (a trust domain other than the cluster FQDN), the IDs with the cluster FQDN
  leave the set. The signer does not keep them as aliases. A trust domain equal
  to the cluster FQDN leaves the IDs as they are.
- **Unchanged.** The full DNS names (`<pod>.<ns>.pod.<fqdn>`,
  `<pod>.<ns>.svc.<fqdn>`), the DNS SAN admission policy, the strict-mode
  cluster FQDN check of ADR-0008 and the meaning of `${cluster.fqdn}` keep the
  cluster FQDN. The names without a suffix also stay as they are: the default
  common name (the pod name) and the short forms (`<pod>`, `<pod>.<ns>`,
  `<pod>.<ns>.pod`, `<pod>.<ns>.svc`, `<sa>.<ns>`).
- **Validation.** The value uses the SPIFFE trust domain alphabet: lowercase
  ASCII letters, digits, `.`, `-` and `_`, 1 to 255 bytes. The signer applies
  a narrower rule than SPIFFE-ID §2.1: the value is one or more labels
  separated by single dots, and no label is empty. So `corp.`, `.corp`,
  `co..rp` and `.` are refused. SPIFFE allows these forms, but Go's x509
  parser refuses a URI SAN host with an empty label when it parses the signed
  certificate, so the signer could not issue an ID under them. Underscores and
  the 255-byte limit stay. The controller and the chart refuse an explicit
  empty value, a scheme, a port, a path, whitespace and uppercase. The chart
  also refuses `null` and a value that is not a string.
- **Conflict.** The controller does not start with `--trust-domain` and
  `--allow-unverified-identities` together. The chart does not render with
  `signer.trust_domain` and `signer.allow_unverified_identities: true`. With
  `--allow-unverified-identities` the signer has no verified set, so the trust
  domain would have no effect and would look like a restriction.
- **One source for the SPIFFE IDs.** `spiffeIDCandidates` in
  `internal/podcertificate` builds the two IDs as structured candidates (kind,
  trust domain, namespace, name). The verified set, the denial hints of
  `--require-namespaced-identities` and `ServiceAccountSPIFFEID` use it. The DNS
  names are built separately from the cluster FQDN. Each name fills one path
  segment, so a dotted name such as pod `api.prod` or account `api.v2` keeps one
  meaning.
- **Common name.** A requested common name that equals a SPIFFE ID follows the
  new IDs, because the common name is compared with the same set.
- **Hints.** With interpolation on, a strict-mode hint for the `uris` field
  shows `spiffe://${cluster.fqdn}/ns/${pod.namespace}/...` when the trust domain
  is unset, and `spiffe://<trust domain>/ns/${pod.namespace}/...` when it is
  set. With interpolation off, the hint shows the resolved ID. With the trust
  domain set and strict mode off, a denial lists the SPIFFE IDs of the request
  for the `uris` field. No denial advises `--allow-unverified-identities`
  while the trust domain is set.
- **Message size.** A denial names the annotation and the rule before it
  quotes the requested value. The quote holds at most 256 bytes of escaped
  text, cut after a whole escape sequence and followed by the full length of
  the value. A parser cause does not repeat the value: a URI denial keeps the
  `url.Error` cause without its copy of the input, cut at 128 bytes. A
  duration denial keeps the cause category of the `time` package error, such
  as `unknown unit "q"` or `missing unit`, cut at 64 bytes and without its copy
  of the input. The
  controller caps every condition message at the
  32,768-byte API limit (`outcome.ConditionMessage`) and every event note at
  1,024 bytes (`outcome.EventNote`), so a long value cannot make the status
  write of a terminal denial fail.
- **No new placeholder.** This change adds no interpolation variable. A
  workload that must name the trust domain in an explicit `uris` value writes it
  as a literal. A placeholder such as `${spiffe.trustDomain}`, or a whole-ID
  placeholder, is deferred. It would add a new annotation contract under
  [ADR-0002](0002-annotation-interpolation-on-by-default.md). The planned X.509
  SVID profile (`--x509-svid-profile`) takes its default URI from
  `ServiceAccountSPIFFEID`, so a workload under that profile needs no
  hard-coded URI.

The flag is opt-in, so the change is a feature (`release/minor`).

## Consequences

* Good: an operator can give each cluster its own trust domain without a
  change to the cluster DNS suffix or to any DNS name.
* Good: a default install issues the same certificates as before in the
  identity fields.
* Good: the profile of the next step reuses the same service-account ID.
* Bad: when the operator sets the flag to a value other than the cluster FQDN,
  the authority of the IDs changes. Then a workload that requests the old URI
  is denied at its next renewal. This includes a literal
  `spiffe://<cluster fqdn>/...` and a value built with
  `spiffe://${cluster.fqdn}/...`. A requested common name that equals an old ID
  is also denied. The certificate that the workload holds stays valid until it
  expires. A flag value equal to the cluster FQDN changes no ID.
* Bad: during a change of the trust domain, a verifier must accept both the old
  and the new ID, with the matching trust bundle for each trust domain, until
  the last certificate with the old ID expires.
* Neutral: two clusters that set the same trust domain issue the same IDs on
  purpose. The trust domain does not prove which cluster issued an ID. Give
  independent clusters different trust domains and different CAs.
* Neutral: the trust domain changes no CA, no key and no ClusterTrustBundle.
  A verifier binds the trust domain to the CA of this signer itself.
* Bad: a CA with URI name constraints whose permitted list is not empty and
  does not match the new trust domain, or whose excluded list matches it,
  still signs the leaf, but a verifier that checks the chain refuses it. A
  change of the trust domain can need a new CA.

## Migration

1. **Check the CA.** Read the name constraints of the signing CA and of every
   CA above it. A verifier accepts a URI SAN only with at least one match in
   each permitted list that is not empty (`permittedURIDomains`), and no match
   in an excluded list (`excludedURIDomains`). A CA that permits both trust
   domains therefore verifies both IDs. A CA whose permitted list is not empty
   and has no match for the new trust domain, or whose excluded list matches
   it, makes verifiers refuse the new leaves. The signer does not check this.
   Change the CA first, or use a second signer release with a CA whose
   constraints allow the new trust domain.
2. **Find every workload that requests a SPIFFE ID:** the `uris` value, a `cn`
   value that equals a SPIFFE ID, literal values and values with
   `${cluster.fqdn}`, in `spec.unverifiedUserAnnotations` and in the deprecated
   pod annotations.
3. **Check for shared old IDs.** If two clusters, or two signers, already
   issue the same old ID (for example both use `cluster.local`), a verifier
   that accepts that ID during the move accepts both issuers. The move to
   distinct trust domains does not separate them until the old ID is removed.
   Limit the old ID to the issuer that owns it, or plan a short overlap.
4. **Map each full ID to its issuer.** For each verifier, write down each
   old and new full ID, the trust domain, and the CA and trust bundle that may
   issue it. With one signer release, both trust domains map to the CA of this
   signer. With a second signer release, each trust domain maps to its own CA
   and its own ClusterTrustBundle, and the workloads need the new signer name
   in their projected volumes. The annotation keys start with the signer name
   (`<signer name>-uris`, `<signer name>-cn` and the others), so they change
   with it. Rename each key together with the projected volume: the new signer
   denies an old key such as `example.org/signer-uris` as an unrecognized key.
   Stage the trust bundle of the new signer in each verifier before the first
   workload moves.
5. **Configure each verifier** to accept the old and the new ID with the
   bundle of its issuer. Authorize the full IDs, not only the trust domain.
6. **Change the workloads and the signer together.** A workload that requests
   the new ID from a signer without the flag is denied. A workload that
   requests the old ID from a signer with the flag is denied. Use a second
   signer release for a staged move when the two changes cannot happen at the
   same time.
7. **Run a canary in both directions.** Before the full rollout, move one
   client and one server workload. Check that the new client connects to an old
   server and that an old client connects to the new server, with mutual TLS
   when the workloads use it.
8. **Roll out.** Set `signer.trust_domain` and roll out the controller. Check
   each replica.
9. **Wait for renewal.** The default lifetime is 24 hours, bounded by the
   `maxExpirationSeconds` of the request. Watch for Denied conditions.
10. **Remove the old ID** from the verifiers after the last certificate with
    the old ID has expired.

**Rollback.** Remove `signer.trust_domain` and restore the old workload values
together. Keep both IDs in the verifiers until the last certificate with the new
ID has expired. A request that was denied during the move stays denied: a
Denied condition is terminal. Reissue it: find the pods with a denied request
for this signer and recreate them (for example with a rollout restart), so
that the kubelet creates new requests under the restored configuration.

## Implementation Plan

* `internal/podcertificate/spiffe.go`: `spiffeID`, `spiffeIDCandidates`,
  `ServiceAccountSPIFFEID` and the trust domain grammar.
* `internal/podcertificate/identity.go`: `verifiedIdentities` and
  `shortIdentities` take the cluster FQDN and the trust domain as separate
  parameters. `Options.Validate` checks the trust domain and the conflict.
  `Options.EffectiveTrustDomain` returns the trust domain or the cluster FQDN.
* `internal/podcertificate/annotations.go`: the strict-mode `uris` hint uses the
  candidates.
* `internal/outcome/message.go`: `ConditionMessage`, `EventNote` and
  `QuoteValue` bound the denial text; `recordOutcome` in
  `internal/controller/status.go` applies the caps.
* `cmd/podcertificate-signer/main.go`: the flag and the refusal of an explicit
  empty value.
* The chart: `signer.trust_domain` as a commented key in `values.yaml`, the
  `pod-certificate-signer.trustDomain` helper and the conflict check in the
  Deployment template.

### Verification

- [x] Unit tests in `internal/podcertificate`: inheritance of the default and a
      custom cluster FQDN, both IDs move and no DNS name moves, the old literal
      and `${cluster.fqdn}` URI are denied, a common name equal to an ID, strict
      mode on and off, hints, dotted names, the grammar and the conflict.
- [x] Flag tests and offline chart renders in `cmd/podcertificate-signer`.
- [x] A signing test in `internal/authority` for each accepted trust domain
      form, and validation tests that refuse empty labels.
- [x] Denial size: a unit test, a condition validation test and an envtest
      spec with a requested URI over the 32,768-byte condition limit.
- [x] An envtest spec with a second manager that runs with a trust domain.
- [x] The Kind profile `custom-trust-domain` in `test/e2e` (Kubernetes 1.37, 2026-12-20).

## Alternatives Considered

The options come from the design review of 2026-12-20 (options B to J).

* **B. A fixed cluster segment** (`spiffe://<td>/cluster/<name>/ns/...`).
  Deferred. It separates two clusters inside one trust domain. It needs this
  flag first, and it changes the paths that Istio and other parsers expect.
  Add it only for a shared administration that needs distinct principals.
* **C. A closed path template.** Deferred. It needs a grammar, an inverse and
  fuzz tests. Reconsider it only with concrete target paths that the fixed
  forms cannot give.
* **D. An operator-owned mapping** (ConfigMap or CRD rules per selector).
  Rejected for now. It adds a new trusted input, new reads, new RBAC and
  failure modes for missing or ambiguous rules.
* **E. A choice delegated to a Namespace administrator.** Rejected. It moves
  the choice of the issuer authority to a tenant and needs a Namespace read.
* **F. A separate signer release per authority.** Not a code change. It stays
  the documented way to run two policies side by side, for example during a
  staged migration.
* **G. Extra exact URI grants per account.** Rejected. Aliases add identities
  that the verified fields do not derive, and they enter the common name set.
* **H. An external policy that limits the URIs.** Not chosen. A policy can
  narrow the set but cannot change the authority of the IDs that the signer
  issues.
* **I. No change, documentation only.** Not chosen. It leaves the collision of
  two default installs.
* **J. A service-account-only setting.** Deferred. It is a separate
  authorization decision. It combines with this flag.
* **Keep the old IDs as aliases.** Rejected. Two URIs per identity weaken the
  point of the change, and the X.509 SVID standard allows one URI SAN.
* **Pass the trust domain to the existing set builder in place of the cluster
  FQDN.** Rejected. That changes the DNS names of the set.
* **Change the meaning of `${cluster.fqdn}`.** Rejected. It would change every
  DNS name and common name that uses it.

## More Information

* [ADR-0001](0001-verified-identity-allowlist-boundary.md): the verified set
  that this decision changes.
* [ADR-0002](0002-annotation-interpolation-on-by-default.md): the
  interpolation contract that a future trust domain placeholder must follow.
* [ADR-0008](0008-single-label-short-identity-forms.md): strict mode, whose
  hints and checks use the new IDs.
* SPIFFE-ID §2.1 and §2.3: the trust domain grammar and the 255-byte limit.
