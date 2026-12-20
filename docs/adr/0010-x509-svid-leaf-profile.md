---
status: proposed
date: 2026-12-20
decision-makers: RafPe
---

# Issue X.509-SVID leaves with the opt-in flag `--x509-svid-profile`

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
make every leaf of one CA safe for all three consumers.

A workload that wants an SVID today must also write the SPIFFE ID into its
manifest, as a literal or with `${...}` placeholders. With
[ADR-0009](0009-spiffe-trust-domain.md), a set trust domain must be written as
a literal, so the manifest depends on the signer configuration.

## Decision

Add the opt-in flag `--x509-svid-profile` and the Helm value
`signer.x509_svid_profile`. Both are off by default. With the flag off, nothing
changes.

With the flag on, each issued certificate is an X.509-SVID leaf:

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
- **Denied `uris` values.** Two or more URIs, the same URI two times, and a URI
  that is not a SPIFFE ID with a path. The denial message names the annotation
  and the rule.
- **Extended key usage.** The default is `clientAuth` and `serverAuth`. An `eku`
  value that is not both is denied, with a message that names the annotation.
- **Unchanged.** The DNS SANs, the common name, the key usage, the duration and
  the refresh hint keep their behavior.
- **Order of checks.** The signer checks the final configuration against the
  profile before the SAN check of `--require-namespaced-identities`. A denial
  names the profile rule first. With both flags on, the added URI SAN satisfies
  the strict SAN check, also for a pod with no default DNS SAN.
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

* Good: a verifier can rely on the CA. Each leaf of a signer with the flag has
  one SPIFFE ID and both usages, so go-spiffe, OpenSSL and Envoy accept the same
  leaf for client and for server use.
* Good: a workload needs no identity annotation. The default ID follows the
  trust domain of ADR-0009 without a change to the manifest.
* Good: the default is the service-account ID, the identity that SPIRE, Istio
  and cert-manager csi-driver-spiffe give a Kubernetes workload.
* Bad: after the operator turns the flag on, a workload that requests two URIs,
  one usage or a URI that is not a SPIFFE ID is denied at its next renewal.
  The certificate that it holds stays valid until it expires.
* Bad: a request without a service account name and without `uris` is denied.
  Kubernetes sets a service account on each pod, so this is expected only for a
  request that a client other than kubelet writes.
* Neutral: a service-account SPIFFE ID names the account, not the pod. Each pod
  of the account gets the same ID. A workload that needs a pod identity
  requests the pod ID in `uris`.
* Neutral: the flag changes no CA, no key and no ClusterTrustBundle. The same CA
  signs SVIDs and, on another signer release, other certificates.

## Migration

1. Find each workload of the signer that sets `uris` or `eku`, in
   `spec.unverifiedUserAnnotations` and in the deprecated pod annotations.
2. Remove the values, or change them to one SPIFFE ID of the pod and
   `client,server`. A workload without the values gets the service-account ID
   and both usages.
3. Check that each verifier accepts the service-account ID with the trust
   bundle of its trust domain.
4. Set `signer.x509_svid_profile: true` and roll out the controller.
5. Watch for `Denied` requests with reason `InvalidUserConfig` and a message
   that names `--x509-svid-profile`.

**Rollback.** Remove `signer.x509_svid_profile` or set it to false. A workload
without a `uris` annotation then gets no URI SAN and the server usage only at
its next renewal. Restore its `uris` and `eku` values before the rollback when
its peers need them.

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
* `test/svidcheck`: the go-spiffe consumer of the e2e suite, in its own module.
  go-spiffe 2.11.0 in the signer `go.mod` would raise the versions of grpc,
  genproto and cel.dev/expr that the signer binary links.

### Verification

- [x] Unit tests in `internal/podcertificate`: the default ID with the trust
      domain unset and set, two URIs, a repeated URI, URIs that are not a
      SPIFFE ID, one usage, no service account name, the pod ID alone, strict
      mode on and off, dotted names, the order of checks, the final leaf check
      and the conflict.
- [x] Flag tests and offline chart renders in `cmd/podcertificate-signer`.
- [x] An envtest spec with a manager that runs with the profile and strict
      mode: one issued request without an annotation, and denied requests.
- [x] The Kind profile `x509-svid-profile` in `test/e2e` (Kubernetes 1.37,
      2026-12-20): a pod without an identity annotation gets a leaf that
      go-spiffe 2.11.0 `x509svid.ParseAndVerify` and `openssl verify -purpose
      sslserver` and `-purpose sslclient` accept, and a request for client only
      is denied.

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
