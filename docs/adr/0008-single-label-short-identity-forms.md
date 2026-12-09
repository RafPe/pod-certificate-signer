---
status: accepted
date: 2026-12-08
decision-makers: RafPe
---

# Restrict the short identity forms now, and make namespace-bound identities the 4.0.0 default

Status note: the maintainer accepted the final implementation on 2026-12-08.

"Identity constraints" in
[docs/configuration.md](../configuration.md#what-the-signer-compares) is the
reference for what the signer compares. This ADR records the decision and its
reasons, and links there for the behavior.

## Context and Problem Statement

[ADR-0001](0001-verified-identity-allowlist-boundary.md) bounds the
verified-identity allowlist. In releases 2.0.0 to 3.2.0, `verifiedIdentities`
adds these derivations for a request:

- for the pod: `<pod>`, `<pod>.<ns>`, `<pod>.<ns>.pod`, `<pod>.<ns>.svc`,
  `<pod>.<ns>.pod.<fqdn>`, `<pod>.<ns>.svc.<fqdn>`, and
  `spiffe://<fqdn>/ns/<ns>/pod/<pod>`.
- for the service account: `<sa>.<ns>` and `spiffe://<fqdn>/ns/<ns>/sa/<sa>`.

Pod and ServiceAccount names are DNS-1123 subdomains and can contain dots.
Namespace names are DNS-1123 labels. Service names are DNS-1035 labels (DNS-1123
labels with the `RelaxedServiceNameValidation` feature gate).

The pod author chooses the pod name and the service account. In 3.2.0, three
problems follow:

1. **Dotted names in forms without a fixed suffix.** A pod named
   `api.prod.svc.cluster.local`, in any namespace, can request that string as a
   DNS SAN through the bare pod name. That string is also the DNS name of the
   Service `api` in namespace `prod`. A pod named `kubernetes.default` in a
   namespace named `svc` can request `kubernetes.default.svc` through
   `<pod>.<ns>`, and a dotted service account does the same through `<sa>.<ns>`.
2. **Short names without a dot.** The signer signs `api` for a pod named `api`
   in any namespace, and `example.com` for a pod `example` in a namespace `com`.
   Removing these changes what the signer signs for single-label names.
3. **A cluster FQDN that ends in `svc` or `pod`.** Then the short form
   `<pod>.<ns>.svc` of a pod with a dotted name can be the same string as
   `<pod'>.<ns'>.svc.<fqdn>` of a pod in another namespace.

## Decision

1. **3.2.1 removes three derivations for names with a dot**: the bare pod name
   and `<pod>.<ns>` when the pod name has a dot, and `<sa>.<ns>` when the
   service-account name has a dot. The default common name rule does not
   change (see docs/configuration.md).
2. **3.2.1 adds `--require-namespaced-identities`** (Helm
   `signer.require_namespaced_identities`), off by default. It removes the
   short forms and the default common name, requires a DNS or URI SAN, and
   refuses a cluster FQDN whose final DNS label is `pod` or `svc`. The
   controller and the chart refuse it together with
   `--allow-unverified-identities`. The chart refuses a value that is not a
   boolean.
3. **Without the flag, a `ShortIdentityDeprecated` notice** goes to the event
   recorder after the Issued status write persisted, under the conditions that
   docs/configuration.md states.
4. **Start diagnostics** for a cluster FQDN that ends in `pod` or `svc`, and for
   `--allow-unverified-identities`, log at error level.
5. **The chart renders the flag only when it is true**, and reads both identity
   values as the binary reads a boolean. With the flag off, the chart renders
   the arguments of chart 3.2.0, so an image pinned to 3.2.0 still starts.
6. **4.0.0 turns the flag on by default.**

The behavior of each point is in
[docs/configuration.md](../configuration.md#identity-constraints).

### Why no default common name with the flag on

A certificate needs a common name only for peers that read or authorize it,
and RFC 9525 does not use it as an identity. A default value repeats a SAN and
invites authorization by common name. The bare pod name is not bound to a
namespace. An FQDN form fits the 64 characters of RFC 5280 for short pod and
namespace names only. A workload that needs a common name sets `cn`.

### Why a DNS or URI SAN with the flag on

Without the flag, a request with a common name and no SAN can be signed when
the default DNS SANs are omitted (a pod-name label over 63 characters), the
request asks for no SAN, and it sets a common name or the pod name has at most
64 characters. Some clients check the common name of such a
certificate as a host name. The flag exists to remove short names from that
path. Documenting the certificate instead would keep the path.

### Release decision

On 2026-12-08 the maintainer chose to ship this as **3.2.1**: the derivation
change, the new flag and the deprecation in one security release. The
maintainer knew that SemVer treats a new option and a deprecation as a minor
change. Security fixes ship as patch releases of the supported line
(`SECURITY.md`), and the flag lets an operator remove the short names before
4.0.0. The release tooling is not changed.

## Consequences

* Good, because the four reported pod names
  (`tool-server.tools`, `tool-server.tools.svc`,
  `tool-server.tools.svc.cluster.local`, `kubernetes.default.svc`) lose the
  bare-name derivation for their own names.
* Good, because an operator can remove the short forms now, and 4.0.0 makes it
  the default.
* Bad, because 3.2.1 changes a documented behavior for dotted names, and one
  denied value denies the whole request.
* Bad, because without the flag the default common name rule does not change,
  and a cluster FQDN whose final DNS label is `svc` or `pod` gives a warning.
* Bad, because the flag changes the default certificate (no common name, a
  critical SAN extension), and 4.0.0 makes that the default.
* Bad, because the flag needs the 3.2.1 image, and installations with
  `--allow-unverified-identities` must set the flag to false before 4.0.0.
* The limits that remain, and the containment steps for certificates that are
  already signed, are in
  [docs/configuration.md](../configuration.md#limits-of-the-comparison).

## Implementation Plan

* **Affected paths**: `internal/podcertificate/identity.go`,
  `annotations.go`, `podcertificate.go`;
  `internal/controller/podcertificaterequest_controller.go`;
  `internal/outcome/outcome.go`; `cmd/podcertificate-signer/main.go`; the chart
  templates and values; `examples/workload-pod-namespaced.yaml`.
  `examples/workload-pod.yaml` does not change.
* **Patterns to follow**: keep the exact-equality comparison. Decide on a form
  by where the namespace label is in it, not by the value of a name.
* **Patterns to avoid**: do not add a form in which the namespace is not in a
  fixed position before the cluster FQDN.

### Verification

- [x] Unit tests in `internal/podcertificate`, `internal/authority`,
      `internal/controller`, `cmd/podcertificate-signer` (including offline
      chart renders) and `test/hygiene`.
- [x] A Kind test with the matching local image, with the flag off and on, and
      a Helm upgrade from 3.2.0 with `--reuse-values`.

## Alternatives Considered

* **Remove every short form in 3.2.1.** Not chosen: it changes documented
  behavior for every pod. The flag gives this as an opt-in.
* **Ship the flag in 3.3.0.** Not chosen by the maintainer (release decision).
* **Deny issuance to a pod with a dotted name.** It changes the default path
  for those pods.
* **Stop the default DNS SANs for a dotted pod name.** The certificate then has
  no SAN, and a common name when the pod name has at most 64 characters.
* **Use an FQDN form as the default common name with the flag on.** See above.
* **Accept a certificate without a SAN with the flag on, and document it.** See
  above.
* **Let `--allow-unverified-identities` win over the flag.** The flag would then
  look stricter than it is.
* **Render `--require-namespaced-identities=false` by default.** A 3.2.0 binary
  exits on the unknown flag.
* **Deny a value that equals the DNS name of an existing Service.** Rejected in
  ADR-0001: mutable cluster state, a TOCTOU race and new RBAC on Services.
* **Rely on an admission policy that denies dotted names.** It covers objects
  created after it.

## More Information

* [ADR-0001](0001-verified-identity-allowlist-boundary.md): the boundary that
  this decision narrows. ADR-0001 stays accepted.
