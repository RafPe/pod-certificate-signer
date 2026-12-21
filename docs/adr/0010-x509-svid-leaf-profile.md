---
status: accepted
date: 2026-12-21
decision-makers: RafPe
---

# Issue X.509-SVID leaves with the opt-in flag `--x509-svid-profile`

Status note: the maintainer accepted the decision on 2026-12-21.

"X.509-SVID profile" in
[docs/configuration.md](../configuration.md#x509-svid-profile) is the reference
for the behavior. This ADR records the decision and its reasons.

## Context and Problem Statement

The verified identity set holds two SPIFFE IDs of a request: the
service-account ID and the pod ID
([ADR-0001](0001-verified-identity-allowlist-boundary.md),
[ADR-0009](0009-spiffe-trust-domain.md)). Up to this change, a certificate
carries a SPIFFE ID only when the request asks for it in the `uris`
annotation. The signer does not make the leaf a valid X.509-SVID:

- Without a `uris` annotation, the leaf has no URI SAN.
- A `uris` value can hold two or more URIs. Each URI must be in the verified
  set, so a request can get both the service-account ID and the pod ID.
- The default extended key usage is `serverAuth` only. The `eku` annotation
  accepts `client`, `server` or both.

The X.509-SVID standard requires exactly one URI SAN (§2), a SPIFFE ID with a
non-root path (§3.1), and, when the extended key usage is present, both
`serverAuth` and `clientAuth` (§4.4).

The consumers of a SPIFFE leaf do not agree on what they check:

- go-spiffe 2.11.0 (`x509svid.ParseAndVerify`) rejects a leaf with zero or two
  URI SANs. It verifies with `ExtKeyUsageAny`, so it accepts a client-only or
  server-only leaf for each use.
- OpenSSL enforces the extended key usage. `openssl verify -purpose sslclient`
  rejects a server-only leaf.
- The SPIFFE validator of Envoy 1.40.2 takes the first URI SAN to select the
  trust domain, and assumes that a valid SVID has one URI SAN.

So a leaf that one consumer accepts can fail in another, or a two-URI leaf can
be checked against the bundle of its first URI only. A verifier cannot fix this
on its side, because each verifier sees only its own checks. Only the issuer can
give each leaf a shape that all three consumers accept. For every leaf of one
CA, this needs every signer that uses the CA to enforce that shape.

A workload that wants an SVID today must also write the SPIFFE ID into its
manifest, as a literal or with `${...}` placeholders. With
[ADR-0009](0009-spiffe-trust-domain.md), a set trust domain must be written as
a literal, so the manifest depends on the signer configuration.

## Decision

Add the opt-in flag `--x509-svid-profile` and the Helm value
`signer.x509_svid_profile`. Both are off by default. With the flag off, nothing
changes.

With the flag on, each certificate that the signer issues is an X.509-SVID
leaf:

- **Exactly one URI SAN, a SPIFFE ID with a path.** The URI has the `spiffe`
  scheme, a trust domain and a non-root path. Each path segment holds only
  letters, digits, `.`, `-` and `_`. User information, a port, a query, a
  fragment, percent encoding, an empty segment and a dot segment are denied.
- **No `uris` annotation.** The signer adds the service-account SPIFFE ID. It
  takes the ID only from `ServiceAccountSPIFFEID`, the function of ADR-0009
  that builds the same string as the verified set, under the effective trust
  domain. A request without a service account name is denied. The signer does
  not fall back to the pod ID.
- **One requested URI.** The URI must be one of the SPIFFE IDs of the verified
  set: the service-account ID or the pod ID. The profile does not exclude the
  pod ID.
- **Denied `uris` values.** Two or more URIs, the same URI two times, a token
  with a fragment delimiter `#` (also an empty fragment, which the URL parser
  drops), and a URI that is not a SPIFFE ID with a path. The denial message
  follows the form of ADR-0009: it names the annotation, the rule and the
  cause before it quotes the URI. The quoted URI and each quoted component of
  the cause (a path segment, a trust domain) hold at most 256 bytes of escaped
  text, followed by the full length when they are cut, so the `Denied`
  condition and the Event note keep the rule. A malformed URI keeps the
  `url.Error` cause without its copy of the input.
- **Extended key usage.** The default is `clientAuth` and `serverAuth`. An `eku`
  value whose tokens are not both `client` and `server` is denied, with a
  message that names the annotation. The order does not matter, and a repeated
  token counts once.
- **Advice.** A denial does not advise `--allow-unverified-identities`, which
  cannot be combined with the flag, and proposes a `${...}` placeholder only
  while interpolation is on.
- **Unchanged.** The DNS SANs, the common name, the key usage, the duration and
  the refresh hint keep their behavior.
- **Order of checks.** The signer checks each field when it resolves it, so a
  parse, interpolation or identity error of a field can deny first. The
  profile check of the final configuration runs before the SAN check of
  `--require-namespaced-identities`: a configuration that breaks both gets the
  profile denial. With both flags on, the added URI SAN satisfies the strict
  SAN check, also for a pod with no default DNS SAN.
- **Conflict.** The controller does not start with `--x509-svid-profile` and
  `--allow-unverified-identities`. The chart does not render with
  `signer.x509_svid_profile: true` and `signer.allow_unverified_identities:
  true`. Without the verified set, any pod could request the SPIFFE ID of
  another account.
- **Chart.** `values.yaml` does not set the key. A missing key is false. A
  present value must be a Go boolean spelling, else the render fails, `null`
  included. The chart renders `--x509-svid-profile=true` only when the value is
  true, so an older image does not see an unknown flag.

The flag is opt-in, so the change is a feature (`release/minor`).

The profile on by default is not planned for 4.0.0. ADR-0008 already plans
`--require-namespaced-identities` as the 4.0.0 default, and two default changes
in one major release make migration harder.

## Consequences

* Good: each new leaf from a replica with the flag has one SPIFFE ID and both
  usages, the shape that go-spiffe, OpenSSL and Envoy expect for client and for
  server use. A peer still validates the chain and must trust the CA for the
  trust domain.
* Good: a workload needs no identity annotation. The default ID follows the
  trust domain of ADR-0009 without a change to the manifest.
* Good: the default is the service-account ID, the identity that SPIRE, Istio
  and cert-manager csi-driver-spiffe give a Kubernetes workload.
* Bad: a projection without an effective `eku` key (in neither the
  projection nor, with the pod-annotation fallback, the pod metadata) gets
  `clientAuth` too. A projection without an effective `uris` key gets the
  service-account ID. The two defaults are independent. This applies in every
  namespace that can use the signer, also in a namespace that an EKU admission
  policy, such as `examples/validating-admission-policy-eku.yaml` with
  `profileSigner` false, treats as server-only. That example never reads the
  pod metadata, so with the fallback on a metadata `eku` value bypasses it,
  with or without the flag. The operator must limit which namespaces and
  service accounts may use the signer before the flag is on, for projections
  with and without annotations
  (`examples/validating-admission-policy-x509-svid.yaml`), keep server-only
  tenants on a signer without the flag, and give new client workloads a
  separate signer with the flag.
* Bad: the access policy checks Pod CREATE only. A pod that runs before the
  flag is on renews with the profile defaults, also in a namespace without the
  label, and removing the label later does not revoke a running pod. The
  rollout inventories each live projection and each pending request, and moves
  or drains the pods that must stay server-only, before the flag is on. A
  direct PodCertificateRequest writer is outside the Pod policy: only the
  nodes may create requests. The signer has no revocation list.
* Bad: after the operator turns the flag on, a workload that requests two URIs,
  one usage or a URI that is not a SPIFFE ID is denied at its next renewal.
  The certificate that it holds stays valid until it expires.
* Neutral: a request without a service account name and without `uris` is
  denied. The API server validates the service account name of each
  PodCertificateRequest, also from a writer other than kubelet, so a request
  that the API server stores is not expected to reach this case.
* Bad: with the flag on, a change of `--trust-domain` (ADR-0009) changes the
  implicit ID of each workload without an effective `uris` key at its next
  renewal, with no denial. A search for `uris` and `cn` values does not find
  these workloads, so the trust-domain migration in `docs/configuration.md`
  lists them, maps their old and new IDs, and includes them in the issuer
  bindings, the canary and the rollback.
* Neutral: a service-account SPIFFE ID names the account, not the pod. Each pod
  of the account gets the same ID. A workload that needs a pod identity
  requests the pod ID in `uris`.
* Neutral: the flag changes no CA, no key and no ClusterTrustBundle. A peer can
  rely on the leaf shape for each leaf of a CA only when every signer that uses
  that CA runs with the flag. A separate signer release with its own CA gives
  that.

## Migration

The admission policies check Pod CREATE only, so the rollout handles the pods
that already run. Keep one authorized SPIFFE ID and both usages through the
rollout. Stage the verifier permissions before any workload value changes.
Change the identity of a workload only after its peers accept the new one.

1. Inventory each pod with a `podCertificate` projection for the signer, with
   or without annotations, and each pending request of the signer. For each
   projection, read the `uris`, `eku` and `cn` keys in both sources: the
   projection and the pod metadata (the fallback, while
   `--allow-pod-annotations` is on). Note the effective values, the ID with the
   flag, and the ID that the peers authorize.
2. Apply the access and EKU policies, and verify them and the RBAC before the
   flag is on: dry-run pod creates for allowed and denied namespaces and
   accounts, `create` on PodCertificateRequests for the nodes only, and who can
   change the namespace label and annotation.
3. Move or drain each running pod that must stay server-only or that the
   access policy would not admit.
4. Stage the verifier permissions: each verifier accepts the current and the
   target ID of each workload, with the trust bundle of the trust domain.
5. While the flag is off, make each workload with explicit values valid under
   the profile: one SPIFFE ID of the pod in `uris` (the one that its peers
   authorize) and `eku: client,server`, checked in both sources. Do not remove
   a `uris` or `eku` key in this step.
6. Set `signer.x509_svid_profile: true` and roll out the controller. Check that
   each replica runs with `--x509-svid-profile=true`, because the leader can
   move to any replica.
7. Wait for each workload to renew. Check the next mounted certificate (one
   URI SAN, the expected ID, both usages), the reload of the credential bundle
   by the application, and that no request has a `Denied` condition with
   reason `InvalidUnverifiedUserAnnotations`. A profile denial names the
   annotation and `--x509-svid-profile`. Other denials, such as an identity or
   parse error, have the same reason.
8. Only for a workload that must change to the service-account ID: authorize
   that ID at its peers, clear a shadowed `uris` value in the pod metadata,
   then remove the `uris` key of the projection, and check the next mounted ID
   and the reload. With the metadata value still present, the removal does not
   select the default: two URIs there deny the renewal, and one pod ID there
   keeps the old ID (`TestX509SVIDProfileShadowedPodMetadataURI`).

**Revocation.** Removing the namespace label or an account from the list stops
new pods only. Delete or move the running pods of that namespace or account
that have a projection for the signer, and remove their IDs from the
authorization of their peers. An issued certificate stays valid until it
expires.

**Rollback.** Before you remove the flag, restore compatible values on each
workload that depends on the profile defaults, in the source that the signer
reads: a `uris` value with the ID that its peers authorize, and `eku:
client,server` where it needs client use. Then remove
`signer.x509_svid_profile` or set it to false. Without the flag, a projection
without an effective `eku` key gets the server usage only, and one without an
effective `uris` key gets no URI SAN, at its next renewal. A workload with
explicit values keeps them.

## Implementation Plan

* `internal/podcertificate/x509svid.go`: the SPIFFE ID syntax check, the URI
  count check, the usage check, `checkX509SVIDLeaf` and the default URI from
  `ServiceAccountSPIFFEID`.
* `internal/podcertificate/annotations.go`: the `uris` and `eku` resolvers
  apply the profile rules before the identity check and name the annotation.
* `internal/podcertificate/podcertificate.go`: `Options.X509SVIDProfile`, the
  default usages, and the final leaf check before the strict SAN check.
* `internal/podcertificate/identity.go`: `Options.Validate` refuses the flag
  with `AllowUnverifiedIdentities`.
* `cmd/podcertificate-signer/main.go`: the flag.
* The chart: `signer.x509_svid_profile` as a commented key in `values.yaml`,
  the `pod-certificate-signer.x509SVIDProfile` helper and the conflict check in
  the Deployment template.
* `examples/workload-pod-x509-svid.yaml`: a workload without an identity
  annotation.
* `examples/validating-admission-policy-x509-svid.yaml`: an admission policy
  that limits the namespaces and service accounts that may use a signer with
  the flag. `examples/validating-admission-policy-eku.yaml` gets a
  `profileSigner` variable for such a signer.
* `test/svidcheck`: the go-spiffe consumer of the e2e suite, in its own module.
  go-spiffe 2.11.0 in the signer `go.mod` would raise the versions of grpc,
  genproto and cel.dev/expr that the signer binary links.

### Verification

- [x] Unit tests in `internal/podcertificate`: the default ID with the trust
      domain unset and set, two URIs, a repeated URI, URIs that are not a
      SPIFFE ID, one usage, no service account name, the pod ID alone, strict
      mode on and off, dotted names, the order of checks through
      `finalChecks` and through `NewConfig`, an empty fragment, bounded
      quotes of 300-byte components with their cause and length, the advice
      of the denials, the conflict, and a `uris` value shadowed in the pod
      metadata.
- [x] Flag tests and offline chart renders in `cmd/podcertificate-signer`.
- [x] An envtest spec with a manager that runs with the profile and strict
      mode: one issued request without an annotation, and denied requests.
- [x] The Kind profile `x509-svid-profile` in `test/e2e` (Kubernetes 1.37,
      2026-12-20): a pod without an identity annotation gets a leaf that
      go-spiffe 2.11.0 `x509svid.ParseAndVerify` and `openssl verify -purpose
      sslserver` and `-purpose sslclient` accept, and a request for client only
      is denied.
- [x] Kind admission specs (Kubernetes 1.37, 2026-12-20): both policy examples
      judge dry-run pod creates, also for a projection without annotations.
- [x] Kind admission specs (Kubernetes 1.37, 2026-12-20) for the label and
      the account predicates apart: an
      unlabeled namespace that lists the account, and a listed and an unlisted
      named account under the same label and list.

## Alternatives Considered

* **A per-request profile annotation** (`<signer>-profile: x509-svid`).
  Rejected. The requester opts in, so a verifier cannot rely on the CA. Any pod
  of the same signer can still get a two-URI or client-only leaf from the CA
  that the verifier trusts.
* **A second signer name with the profile.** Not chosen as the mechanism. A
  second signer name in the same controller needs a second CA and a second
  ClusterTrustBundle, so it is the same as a second release. A second release
  with this flag stays the documented way to run SVIDs and other certificates
  side by side, with a CA that signs only SVIDs.
* **The profile on by default.** Rejected for now, and not planned for 4.0.0.
  It is a breaking change for each workload that requests two URIs or one
  usage. ADR-0008 already changes a default in 4.0.0. A later major release can
  reconsider it with its own ADR.
* **Only the default URI, without the count and usage checks.** Rejected. A
  verifier could not rely on one URI SAN and both usages, which is the point of
  the profile.
* **Build the default ID in the profile code.** Rejected. A second builder can
  drift from the verified set. The profile takes the ID from
  `ServiceAccountSPIFFEID` (ADR-0009).
* **Exclude the pod ID under the profile.** Not chosen. The pod ID is in the
  verified set and is a valid SVID. A setting that removes it is a separate
  authorization decision.

## More Information

* [ADR-0001](0001-verified-identity-allowlist-boundary.md): the verified set
  that limits the requested URI.
* [ADR-0008](0008-single-label-short-identity-forms.md): strict mode. The two
  flags are independent. The profile check comes before the strict SAN check.
* [ADR-0009](0009-spiffe-trust-domain.md): the trust domain and
  `ServiceAccountSPIFFEID`, the one source of the default ID.
* SPIFFE X509-SVID §2, §3.1 and §4.4; SPIFFE-ID §2.
